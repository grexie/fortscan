//! Durable self-indexing recent transactions cache backed by `solid:db`.
//!
//! Hybrid low-fuel strategy (zero `serde_json::Value` DOM bloat, strictly <= 10 blocks per RPC call):
//! 1. Forward tip check: scans newly finalized blocks (`<= 10` blocks/call ≈ 640 KB) using
//!    a zero-copy streaming Serde schema that skips `bft_qc` (~52 KB/block), `witnesses`,
//!    `encrypted_notes`, and `logs` — catching 100% of native shielded transfers and contract txs.
//! 2. Instant historical backfill via `/logs?from_block=...&to_block=...&limit=100` (~15 KB
//!    sweeping 1,000 blocks in ~40ms!) + targeted `<= 8`-block range fetches to populate recent
//!    historical transactions immediately even after hundreds or thousands of empty BFT blocks.

use crate::{cache, db, dynamodb, http_client, rpc_upstreams_for_chain, verify};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};

pub const TABLE_TXS: &str = "fortscan_txs";
const STORE_SK: &str = "recent_v2";
const MAX_STORED_TXS: usize = 200;
const RPC_BLOCK_SPAN: u64 = 6;
const LOG_SWEEP_SPAN: u64 = 1_000;
const MAX_BLOCK_CALLS_PER_REQ: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedRecentTx {
    pub tx_hash: String,
    pub block_height: u64,
    pub tx_index: u32,
    pub timestamp_ms: u64,
    pub kind_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_contract: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_hex: Option<String>,
    pub nullifier_count: usize,
    pub output_count: usize,
    pub fee: String,
    pub success: bool,
    pub finalized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RecentTxStore {
    pub highest_scanned: u64,
    pub logs_scanned_down_to: u64,
    #[serde(default)]
    pub pending_heights: Vec<u64>,
    pub txs: Vec<IndexedRecentTx>,
}

// ---- Strongly-typed zero-overhead streaming Serde structs (skipping 52 KB bft_qc & witnesses) ----

#[derive(Deserialize)]
struct LightStatus {
    #[serde(default)]
    height: u64,
    #[serde(default)]
    finalized_height: u64,
}

#[derive(Deserialize)]
struct LightBlocksResp {
    #[serde(default)]
    blocks: Vec<LightBlock>,
}

#[derive(Deserialize)]
struct LightBlock {
    #[serde(default)]
    block_hash: Option<JsonHexOrBytes>,
    header: LightHeader,
    #[serde(default = "default_true")]
    finalized: bool,
    #[serde(default)]
    txs: Vec<LightTx>,
    #[serde(default)]
    receipts: Vec<LightReceipt>,
}

#[derive(Deserialize)]
struct LightHeader {
    height: u64,
    timestamp_ms: u64,
}

#[derive(Deserialize)]
struct LightTx {
    #[serde(default)]
    kind: LightTxKind,
}

#[derive(Deserialize, Default)]
struct LightTxKind {
    #[serde(rename = "Shielded")]
    shielded: Option<LightShieldedTx>,
    #[serde(rename = "System")]
    system: Option<serde::de::IgnoredAny>,
    #[serde(rename = "Public")]
    public: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct LightShieldedTx {
    #[serde(default)]
    nullifiers: Vec<JsonHexOrBytes>,
    #[serde(default)]
    output_commitments: Vec<JsonHexOrBytes>,
    #[serde(default)]
    fee: Option<JsonScalar>,
    #[serde(default)]
    caller_tag: Option<JsonHexOrBytes>,
    #[serde(default)]
    target_contract: Option<String>,
    #[serde(default)]
    deploy_salt: Option<JsonHexOrBytes>,
    #[serde(default)]
    payload: Option<JsonHexOrBytes>,
}

#[derive(Deserialize)]
struct LightReceipt {
    #[serde(default)]
    tx_hash: Option<JsonHexOrBytes>,
    #[serde(default)]
    deployed_contract: Option<String>,
    #[serde(default)]
    gas_paid: Option<JsonScalar>,
    #[serde(default)]
    fuel_consumed: Option<u64>,
    #[serde(default = "default_true")]
    success: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum JsonScalar {
    Str(String),
    U64(u64),
    U128(u128),
}

impl JsonScalar {
    fn into_string(self) -> String {
        match self {
            JsonScalar::Str(s) => s,
            JsonScalar::U64(n) => n.to_string(),
            JsonScalar::U128(n) => n.to_string(),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum JsonHexOrBytes {
    Str(String),
    Bytes(Vec<u8>),
}

impl JsonHexOrBytes {
    fn to_clean_hex(&self) -> String {
        match self {
            JsonHexOrBytes::Str(s) => s
                .trim()
                .trim_start_matches("0x")
                .trim_start_matches("0X")
                .to_ascii_lowercase(),
            JsonHexOrBytes::Bytes(b) => {
                let mut out = String::with_capacity(b.len().min(64) * 2);
                for byte in b.iter().take(64) {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{byte:02x}");
                }
                out
            }
        }
    }

    fn is_non_empty(&self) -> bool {
        match self {
            JsonHexOrBytes::Str(s) => !s.trim().trim_start_matches("0x").is_empty(),
            JsonHexOrBytes::Bytes(b) => !b.is_empty(),
        }
    }
}

#[derive(Deserialize)]
struct LightLogsResp {
    #[serde(default)]
    logs: Vec<LightLog>,
}

#[derive(Deserialize)]
struct LightLog {
    #[serde(default)]
    block_height: u64,
}

fn default_true() -> bool {
    true
}

fn store_pk(chain_id: u64) -> String {
    format!("chain:{chain_id}")
}

fn fetch_rpc_bytes(chain_id: u64, subpath: &str) -> Result<Vec<u8>, String> {
    let api_key = std::env::var("FORT_RPC_API_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    let upstreams = rpc_upstreams_for_chain(chain_id);
    let mut last_err = "upstream Fortitude Archive RPC unavailable".to_string();

    for base in &upstreams {
        let full_url = format!("{base}{subpath}");
        let mut hdrs: Vec<(&str, &str)> = vec![("accept", "application/json")];
        if let Some(ref key) = api_key {
            hdrs.push(("x-api-key", key.as_str()));
        }
        match http_client::send_request(
            "GET",
            &full_url,
            &hdrs,
            None,
            http_client::MAX_HTTP_RESP_BYTES,
        ) {
            Ok((st, bytes)) if (200..300).contains(&st) => return Ok(bytes),
            Ok((st, _)) => {
                last_err = format!("upstream {subpath} returned HTTP {st}");
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

fn fetch_tip_height(chain_id: u64) -> Result<u64, String> {
    let cache_key = format!("tx_idx_tip:{chain_id}");
    let t_now = crate::now_ms();
    if let Some(hit) = cache::get(&cache_key, t_now) {
        if let Ok(s) = std::str::from_utf8(&hit.body) {
            if let Ok(h) = s.parse::<u64>() {
                return Ok(h);
            }
        }
    }
    let bytes = fetch_rpc_bytes(chain_id, "/status")?;
    let st: LightStatus =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid /status json: {e}"))?;
    let tip = if st.finalized_height > 0 {
        st.finalized_height
    } else {
        st.height
    };
    if tip > 0 {
        cache::put(cache::CachedEntry {
            key: cache_key,
            status: 200,
            content_type: "text/plain".to_string(),
            cache_control: "no-store".to_string(),
            body: tip.to_string().into_bytes(),
            expires_at_ms: t_now.saturating_add(2_000),
        });
    }
    Ok(tip)
}

fn fetch_blocks_range(chain_id: u64, lo: u64, hi: u64) -> Result<Vec<IndexedRecentTx>, String> {
    let subpath = format!("/blocks?from={lo}&to={hi}&witnesses=false");
    let bytes = fetch_rpc_bytes(chain_id, &subpath)?;
    let resp: LightBlocksResp =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid /blocks json: {e}"))?;
    Ok(extract_txs_from_light_blocks(resp.blocks))
}

fn fetch_log_heights(chain_id: u64, lo: u64, hi: u64) -> Result<Vec<u64>, String> {
    let subpath = format!("/logs?from_block={lo}&to_block={hi}&limit=200");
    let bytes = fetch_rpc_bytes(chain_id, &subpath)?;
    let resp: LightLogsResp =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid /logs json: {e}"))?;
    let mut set = BTreeSet::new();
    for lg in resp.logs {
        if lg.block_height >= lo && lg.block_height <= hi {
            set.insert(lg.block_height);
        }
    }
    // Descending order (newest first)
    Ok(set.into_iter().rev().collect())
}

fn extract_txs_from_light_blocks(blocks: Vec<LightBlock>) -> Vec<IndexedRecentTx> {
    let mut out = Vec::new();
    for blk in blocks {
        if blk.txs.is_empty() {
            continue;
        }
        let height = blk.header.height;
        let ts_ms = blk.header.timestamp_ms;
        let finalized = blk.finalized;
        let mut receipts = blk.receipts.into_iter();
        for (i, tx) in blk.txs.into_iter().enumerate() {
            let rcpt = receipts.next();
            let tx_hash = rcpt
                .as_ref()
                .and_then(|r| r.tx_hash.as_ref())
                .map(|h| h.to_clean_hex())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{height}-{i}"));

            let deployed = rcpt
                .as_ref()
                .and_then(|r| r.deployed_contract.as_deref())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let success = rcpt.as_ref().map_or(true, |r| r.success);
            let mut fee = rcpt
                .and_then(|r| r.gas_paid)
                .map(JsonScalar::into_string)
                .unwrap_or_else(|| "0".to_string());

            let mut kind_label = "Shielded Transfer".to_string();
            let mut target_contract: Option<String> = None;
            let mut selector_hex: Option<String> = None;
            let mut nullifier_count = 0usize;
            let mut output_count = 0usize;

            if let Some(s) = tx.kind.shielded {
                nullifier_count = s.nullifiers.len();
                output_count = s.output_commitments.len();
                if let Some(f) = s.fee {
                    fee = f.into_string();
                }
                target_contract = s
                    .target_contract
                    .filter(|st| !st.is_empty())
                    .or_else(|| deployed.clone());

                let payload_hex = s
                    .payload
                    .as_ref()
                    .map(|p| p.to_clean_hex())
                    .unwrap_or_default();
                if payload_hex.len() >= 8 {
                    selector_hex = Some(format!("0x{}", &payload_hex[..8]));
                }
                let has_deploy_salt = s.deploy_salt.as_ref().is_some_and(|ds| ds.is_non_empty());
                if has_deploy_salt || deployed.is_some() {
                    if payload_hex.starts_with("464f5254434c4e31") {
                        kind_label = "Contract Clone (FORTCLN1)".to_string();
                    } else {
                        kind_label = "Contract Deploy".to_string();
                    }
                } else if target_contract.is_some() {
                    if selector_hex.as_deref() == Some("0x00000000") {
                        kind_label = "Contract Init".to_string();
                    } else {
                        kind_label = "Contract Call".to_string();
                    }
                } else {
                    kind_label = "Shielded Transfer".to_string();
                }
            } else if tx.kind.system.is_some() {
                kind_label = "System Consensus Tx".to_string();
            } else if tx.kind.public.is_some() {
                kind_label = "Legacy Public Tx".to_string();
            }

            out.push(IndexedRecentTx {
                tx_hash,
                block_height: height,
                tx_index: i as u32,
                timestamp_ms: ts_ms,
                kind_label,
                target_contract,
                selector_hex,
                nullifier_count,
                output_count,
                fee,
                success,
                finalized,
            });
        }
    }
    out
}

fn merge_and_sort(
    existing: Vec<IndexedRecentTx>,
    added: Vec<IndexedRecentTx>,
) -> Vec<IndexedRecentTx> {
    let mut by_hash: HashMap<String, IndexedRecentTx> =
        HashMap::with_capacity(existing.len() + added.len());
    for tx in existing {
        by_hash.insert(tx.tx_hash.clone(), tx);
    }
    for tx in added {
        by_hash.insert(tx.tx_hash.clone(), tx);
    }
    let mut merged: Vec<IndexedRecentTx> = by_hash.into_values().collect();
    merged.sort_by(|a, b| {
        b.block_height
            .cmp(&a.block_height)
            .then_with(|| b.tx_index.cmp(&a.tx_index))
            .then_with(|| a.tx_hash.cmp(&b.tx_hash))
    });
    merged.truncate(MAX_STORED_TXS);
    merged
}

/// Pops the highest cluster of `pending_heights` fitting within `max_span` blocks.
fn pop_next_cluster(pending: &mut Vec<u64>, max_span: u64) -> Option<(u64, u64)> {
    if pending.is_empty() {
        return None;
    }
    pending.sort_unstable_by(|a, b| b.cmp(a));
    pending.dedup();
    let hi = pending[0];
    let min_lo = hi.saturating_sub(max_span.saturating_sub(1)).max(1);
    let mut lo = hi;
    let mut consumed = 0usize;
    for &h in pending.iter() {
        if h >= min_lo {
            lo = lo.min(h);
            consumed += 1;
        } else {
            break;
        }
    }
    pending.drain(..consumed);
    Some((lo, hi))
}

/// Fetches the most recent transactions on `chain_id`, keeping a durable `solid:db` index
/// updated both forward (at tip) and backward (jumping cleanly across empty BFT spans via `/logs`).
pub fn get_recent_txs(chain_id: u64, limit: usize) -> Result<Value, String> {
    let limit = limit.clamp(1, MAX_STORED_TXS);
    let desired_target = limit.max(30).min(MAX_STORED_TXS);
    let tip = fetch_tip_height(chain_id)?;
    let pk = store_pk(chain_id);

    let mut store = db::get_json::<RecentTxStore>(TABLE_TXS, &pk, Some(STORE_SK), false)
        .ok()
        .flatten()
        .unwrap_or_default();

    if store.highest_scanned > tip {
        store = RecentTxStore::default();
    }

    let mut block_calls = 0usize;
    let mut dirty = false;
    let mut newly_found: Vec<IndexedRecentTx> = Vec::new();
    let mut last_err: Option<String> = None;

    if tip > 0 {
        // 1. Forward catch-up at the tip (up to 10 blocks in 1 tiny call)
        if store.highest_scanned == 0 {
            let lo = tip.saturating_sub(RPC_BLOCK_SPAN - 1).max(1);
            match fetch_blocks_range(chain_id, lo, tip) {
                Ok(found) => {
                    newly_found.extend(found);
                    store.highest_scanned = tip;
                    store.logs_scanned_down_to = lo;
                    dirty = true;
                    block_calls += 1;
                }
                Err(e) => last_err = Some(e),
            }
        } else if store.highest_scanned < tip {
            let cur_lo = store.highest_scanned + 1;
            let cur_hi = (cur_lo + RPC_BLOCK_SPAN - 1).min(tip);
            match fetch_blocks_range(chain_id, cur_lo, cur_hi) {
                Ok(found) => {
                    newly_found.extend(found);
                    store.highest_scanned = cur_hi;
                    dirty = true;
                    block_calls += 1;
                }
                Err(e) => last_err = Some(e),
            }
        }

        if !newly_found.is_empty() {
            store.txs = merge_and_sort(
                std::mem::take(&mut store.txs),
                std::mem::take(&mut newly_found),
            );
        }

        // 2. Fast historical discovery via `/logs` (1,000 blocks per ~15 KB call!) when we need more txs
        if store.txs.len() < desired_target
            && store.pending_heights.is_empty()
            && store.logs_scanned_down_to > 1
        {
            let hi = store.logs_scanned_down_to - 1;
            let lo = hi.saturating_sub(LOG_SWEEP_SPAN - 1).max(1);
            match fetch_log_heights(chain_id, lo, hi) {
                Ok(heights) => {
                    store.pending_heights = heights;
                    store.logs_scanned_down_to = lo;
                    dirty = true;
                }
                Err(e) => last_err = Some(e),
            }
        }

        // 3. Hydrate pending historical clusters (up to remaining `MAX_BLOCK_CALLS_PER_REQ` budget,
        //    each <= 8 blocks ≈ 520 KB — safely fast and well inside Wasm fuel limits!)
        while store.txs.len() < desired_target && block_calls < MAX_BLOCK_CALLS_PER_REQ {
            let Some((lo, hi)) = pop_next_cluster(&mut store.pending_heights, 6) else {
                break;
            };
            // Expand cluster slightly (up to 6 blocks) to also pick up adjacent deploy/init txs
            let exp_lo = hi.saturating_sub(5).min(lo).max(1);
            match fetch_blocks_range(chain_id, exp_lo, hi) {
                Ok(found) => {
                    if !found.is_empty() {
                        store.txs = merge_and_sort(std::mem::take(&mut store.txs), found);
                    }
                    // Drop any additional pending heights already covered by [exp_lo..=hi]
                    store.pending_heights.retain(|&h| h < exp_lo || h > hi);
                    dirty = true;
                    block_calls += 1;
                }
                Err(e) => {
                    last_err = Some(e);
                    break;
                }
            }
        }
    }

    if dirty {
        let _ = db::put_json(TABLE_TXS, &pk, Some(STORE_SK), &store);
    }

    if let Some(ddb) = dynamodb::DynamoConfig::from_env() {
        sync_tip_to_dynamodb(chain_id, &ddb);
    }

    let items: Vec<&IndexedRecentTx> = store.txs.iter().take(limit).collect();
    let complete = store.logs_scanned_down_to <= 1
        && store.pending_heights.is_empty()
        && store.highest_scanned >= tip;
    Ok(json!({
        "chain_id": chain_id,
        "tip_height": tip,
        "highest_scanned": store.highest_scanned,
        "lowest_scanned": store.logs_scanned_down_to,
        "pending_clusters": store.pending_heights.len(),
        "complete": complete,
        "total_cached": store.txs.len(),
        "last_error": last_err,
        "items": items
    }))
}

fn inv_height_12(height: u64) -> String {
    let inv = 999_999_999_999u64.saturating_sub(height.min(999_999_999_999));
    format!("{inv:012}")
}

fn format_now_iso_utc() -> String {
    let secs = wasi::clocks::wall_clock::now().seconds;
    let (date_stamp, amz) = dynamodb::format_amz_timestamps(secs);
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &date_stamp[0..4],
        &date_stamp[4..6],
        &date_stamp[6..8],
        &amz[9..11],
        &amz[11..13],
        &amz[13..15]
    )
}

/// Best-effort on-demand tip catch-up for Fortscan's DynamoDB secondary tables (`fortscan_<chain>_*`).
/// Throttled to once every 10s per isolate and strictly bounded to `<= 6` blocks per request so
/// `indexer_cursor`, newly deployed contracts, `contract_txs`, `commitments`, `nullifiers`, and
/// `tag_activity` automatically stay current with the chain tip inside Solid Hosted's fuel cap.
pub fn sync_tip_to_dynamodb(chain_id: u64, ddb: &dynamodb::DynamoConfig) {
    let throttle_key = format!("ddb_tip_sync:{chain_id}");
    let t_now = crate::now_ms();
    if cache::get(&throttle_key, t_now).is_some() {
        return;
    }
    cache::put(cache::CachedEntry {
        key: throttle_key,
        status: 200,
        content_type: "text/plain".to_string(),
        cache_control: "no-store".to_string(),
        body: b"1".to_vec(),
        expires_at_ms: t_now.saturating_add(10_000),
    });

    let Ok(tip) = fetch_tip_height(chain_id) else {
        return;
    };
    if tip == 0 {
        return;
    }
    let cursor_item = dynamodb::get_item_pk(ddb, chain_id, "meta", "key", "indexer_cursor")
        .ok()
        .flatten();
    let cur_h = cursor_item
        .as_ref()
        .and_then(|v| v["height"].as_u64())
        .unwrap_or(0);
    if cur_h == 0 || cur_h >= tip {
        return;
    }

    let lo = cur_h + 1;
    let hi = (lo + RPC_BLOCK_SPAN - 1).min(tip);
    let Ok(bytes) = fetch_rpc_bytes(chain_id, &format!("/blocks?from={lo}&to={hi}&witnesses=false")) else {
        return;
    };
    let Ok(resp) = serde_json::from_slice::<LightBlocksResp>(&bytes) else {
        return;
    };

    let mut highest_seen = cur_h;
    let mut last_hash = cursor_item
        .as_ref()
        .and_then(|v| v["block_hash"].as_str())
        .unwrap_or("")
        .to_string();

    for blk in resp.blocks {
        let h = blk.header.height;
        if h >= highest_seen {
            highest_seen = h;
            if let Some(bh) = blk.block_hash.as_ref().map(|x| x.to_clean_hex()).filter(|s| !s.is_empty()) {
                last_hash = bh;
            }
        }
        if blk.txs.is_empty() {
            continue;
        }
        let ts_ms = blk.header.timestamp_ms;
        let mut receipts = blk.receipts.into_iter();
        for (idx, tx) in blk.txs.into_iter().enumerate() {
            let rcpt = receipts.next();
            let tx_hash = rcpt
                .as_ref()
                .and_then(|r| r.tx_hash.as_ref())
                .map(|x| x.to_clean_hex())
                .unwrap_or_default();
            if tx_hash.is_empty() {
                continue;
            }
            let success = rcpt.as_ref().map_or(true, |r| r.success);
            let fuel = rcpt.as_ref().and_then(|r| r.fuel_consumed).unwrap_or(0);
            let deployed = rcpt
                .as_ref()
                .and_then(|r| r.deployed_contract.as_deref())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let order = format!("{}#{idx:04}", inv_height_12(h));

            if let Some(ref dep_addr) = deployed {
                if let Some(cm) = verify::fetch_onchain_code_meta(chain_id, dep_addr) {
                    if cm.has_code {
                        let c_name = format!("Contract {}...", &dep_addr[..dep_addr.len().min(12)]);
                        let _ = dynamodb::put_item(
                            ddb,
                            chain_id,
                            "contracts",
                            &json!({
                                "address": dep_addr,
                                "deploy_height": h,
                                "deploy_tx": tx_hash,
                                "code_hash": cm.code_hash,
                                "code_size": cm.code_size,
                                "interfaces": ["FIP4"],
                                "name": c_name,
                                "verified": false
                            }),
                        );
                        let _ = dynamodb::put_item(
                            ddb,
                            chain_id,
                            "directory",
                            &json!({
                                "category": "ALL",
                                "deploy_rank": format!("{}#{dep_addr}", inv_height_12(h)),
                                "address": dep_addr,
                                "name": c_name,
                                "interfaces": ["FIP4"],
                                "verified": false,
                                "deploy_height": h
                            }),
                        );
                    }
                }
            }

            if let Some(s) = tx.kind.shielded {
                for (oi, cm) in s.output_commitments.iter().enumerate() {
                    let cm_hex = cm.to_clean_hex();
                    if cm_hex.len() == 64 {
                        let _ = dynamodb::put_item(
                            ddb,
                            chain_id,
                            "commitments",
                            &json!({
                                "commitment": cm_hex,
                                "block_height": h,
                                "tx_hash": tx_hash,
                                "output_index": oi
                            }),
                        );
                    }
                }
                for (ni, nf) in s.nullifiers.iter().enumerate() {
                    let nf_hex = nf.to_clean_hex();
                    if nf_hex.len() == 64 {
                        let _ = dynamodb::put_item(
                            ddb,
                            chain_id,
                            "nullifiers",
                            &json!({
                                "nullifier": nf_hex,
                                "block_height": h,
                                "tx_hash": tx_hash,
                                "nf_index": ni
                            }),
                        );
                    }
                }
                let payload_hex = s.payload.as_ref().map(|p| p.to_clean_hex()).unwrap_or_default();
                let sel = if payload_hex.len() >= 8 {
                    Some(format!("0x{}", &payload_hex[..8]))
                } else {
                    None
                };
                let target = s
                    .target_contract
                    .as_deref()
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .or_else(|| deployed.clone());
                let caller_tag = s
                    .caller_tag
                    .as_ref()
                    .map(|c| c.to_clean_hex())
                    .filter(|c| c.len() == 64 && !c.bytes().all(|b| b == b'0'));

                if let Some(ref tgt) = target {
                    let mut ct = json!({
                        "contract_address": tgt,
                        "tx_order": order,
                        "tx_hash": tx_hash,
                        "block_height": h,
                        "success": success,
                        "fuel": fuel,
                        "timestamp_ms": ts_ms,
                        "kind": if deployed.is_some() { "deploy" } else { "call" }
                    });
                    if let Some(ref sv) = sel {
                        ct["selector"] = json!(sv);
                    }
                    if let Some(ref ctag) = caller_tag {
                        ct["caller_tag"] = json!(ctag);
                    }
                    let _ = dynamodb::put_item(ddb, chain_id, "contract_txs", &ct);

                    if let Some(ref ctag) = caller_tag {
                        let mut ta = json!({
                            "caller_tag": ctag,
                            "tx_order": order,
                            "tx_hash": tx_hash,
                            "contract_address": tgt,
                            "success": success,
                            "timestamp_ms": ts_ms,
                            "event_kind": if deployed.is_some() { "deploy" } else { "call" }
                        });
                        if let Some(ref sv) = sel {
                            ta["selector"] = json!(sv);
                        }
                        let _ = dynamodb::put_item(ddb, chain_id, "tag_activity", &ta);
                    }
                }
            }
        }
    }

    if highest_seen > cur_h {
        let mut next_cursor = cursor_item.unwrap_or_else(|| json!({ "key": "indexer_cursor" }));
        if let Some(obj) = next_cursor.as_object_mut() {
            obj.insert("key".to_string(), json!("indexer_cursor"));
            obj.insert("height".to_string(), json!(highest_seen));
            obj.insert("block_hash".to_string(), json!(last_hash));
            obj.insert("updated_at".to_string(), json!(format_now_iso_utc()));
        }
        let _ = dynamodb::put_item(ddb, chain_id, "meta", &next_cursor);
    }
}
