//! Durable self-indexing recent transactions cache backed by `solid:db`
//! and isolated on-demand DynamoDB tip catch-up.
//!
//! Security & correctness invariants:
//! - Uses a separate `"on_demand_cursor"` in DynamoDB `meta` table (NEVER collides with
//!   `index-worker`'s `"indexer_cursor"`) (`Astra FORTSCAN-004`).
//! - Verifies EVERY DynamoDB write result and advances `"on_demand_cursor"` ONLY through the
//!   highest contiguous height where all writes succeeded (`Astra FORTSCAN-004`).
//! - Preserves `verified: true` on `contracts` and `directory` via `UpdateItem` with
//!   `if_not_exists(verified, :vfalse)` (`FORTSCAN-016`).
//! - Skips writing `commitments`/`nullifiers` for failed transactions (`EXPLORER-003`).
//! - Detects chain resets via `genesis_hash` and `tip < cursor` (`EXPLORER-003`).
//! - Preserves non-zero sponsored `rcpt.gas_paid` over `s.fee == "0"` (`FORTSCAN-016`).
//! - Backfills pure native shielded transfers even across log-free block spans (`FORTSCAN-018`).

use crate::{cache, db, dynamodb, http_client, rpc_upstreams_for_chain, verify};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};

pub const TABLE_TXS: &str = "fortscan_txs";
const STORE_SK: &str = "recent_v2";
const ON_DEMAND_CURSOR_KEY: &str = "on_demand_cursor";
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
    #[serde(default)]
    pub sponsored: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_sponsor_id: Option<String>,
    pub success: bool,
    pub finalized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RecentTxStore {
    #[serde(default)]
    pub genesis_hash: String,
    pub highest_scanned: u64,
    pub logs_scanned_down_to: u64,
    #[serde(default)]
    pub pending_heights: Vec<u64>,
    pub txs: Vec<IndexedRecentTx>,
}

#[derive(Deserialize)]
struct LightStatus {
    #[serde(default)]
    height: u64,
    #[serde(default)]
    finalized_height: u64,
    #[serde(default)]
    genesis_hash: Option<String>,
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
    fee_sponsor: Option<Value>,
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

fn is_nonzero_decimal(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && t.bytes().any(|b| b != b'0')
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

fn fetch_tip_and_genesis(chain_id: u64) -> Result<(u64, String), String> {
    let cache_key = format!("tx_idx_tip_v2:{chain_id}");
    let t_now = crate::now_ms();
    if let Some(hit) = cache::get(&cache_key, t_now) {
        if let Ok(s) = std::str::from_utf8(&hit.body) {
            if let Some((h_str, gen)) = s.split_once('|') {
                if let Ok(h) = h_str.parse::<u64>() {
                    return Ok((h, gen.to_string()));
                }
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
    let genesis = st
        .genesis_hash
        .unwrap_or_default()
        .trim()
        .trim_start_matches("0x")
        .to_ascii_lowercase();
    if tip > 0 {
        cache::put(cache::CachedEntry {
            key: cache_key,
            status: 200,
            content_type: "text/plain".to_string(),
            cache_control: "no-store".to_string(),
            body: format!("{tip}|{genesis}").into_bytes(),
            expires_at_ms: t_now.saturating_add(2_000),
        });
    }
    Ok((tip, genesis))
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
            let rcpt_gas_paid = rcpt
                .and_then(|r| r.gas_paid)
                .map(JsonScalar::into_string)
                .unwrap_or_else(|| "0".to_string());

            let mut fee = rcpt_gas_paid.clone();
            let mut sponsored = false;
            let mut fee_sponsor_id: Option<String> = None;
            let mut kind_label = "Shielded Transfer".to_string();
            let mut target_contract: Option<String> = None;
            let mut selector_hex: Option<String> = None;
            let mut nullifier_count = 0usize;
            let mut output_count = 0usize;

            if let Some(s) = tx.kind.shielded {
                nullifier_count = s.nullifiers.len();
                output_count = s.output_commitments.len();
                if let Some(ref sp) = s.fee_sponsor {
                    if !sp.is_null() {
                        sponsored = true;
                        fee_sponsor_id = sp
                            .as_str()
                            .map(str::to_string)
                            .or_else(|| sp.get("sponsor_id").and_then(|v| v.as_str()).map(str::to_string))
                            .or_else(|| sp.get("sponsor").and_then(|v| v.as_str()).map(str::to_string));
                    }
                }
                // Preserve non-zero `rcpt.gas_paid` on sponsored / Mode B0 txs where `s.fee == "0"` (`FORTSCAN-016`)
                if let Some(f) = s.fee {
                    let tx_fee_str = f.into_string();
                    if is_nonzero_decimal(&tx_fee_str) || !is_nonzero_decimal(&rcpt_gas_paid) {
                        fee = tx_fee_str;
                    }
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
                sponsored,
                fee_sponsor_id,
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

/// Fetches the most recent transactions on `chain_id`, detecting chain resets via `genesis_hash`
/// and scanning both contract-log blocks and bounded backward blocks for pure shielded transfers.
pub fn get_recent_txs(chain_id: u64, limit: usize) -> Result<Value, String> {
    let limit = limit.clamp(1, MAX_STORED_TXS);
    let desired_target = limit.max(30).min(MAX_STORED_TXS);
    let (tip, genesis_hash) = fetch_tip_and_genesis(chain_id)?;
    let pk = store_pk(chain_id);

    let mut store = db::get_json::<RecentTxStore>(TABLE_TXS, &pk, Some(STORE_SK), false)
        .ok()
        .flatten()
        .unwrap_or_default();

    // Detect chain reset via genesis_hash mismatch OR tip rollback (`EXPLORER-003`)
    if store.highest_scanned > tip
        || (!genesis_hash.is_empty()
            && !store.genesis_hash.is_empty()
            && store.genesis_hash != genesis_hash)
    {
        store = RecentTxStore {
            genesis_hash: genesis_hash.clone(),
            ..Default::default()
        };
    } else if store.genesis_hash.is_empty() && !genesis_hash.is_empty() {
        store.genesis_hash = genesis_hash.clone();
    }

    let mut block_calls = 0usize;
    let mut dirty = false;
    let mut newly_found: Vec<IndexedRecentTx> = Vec::new();
    let mut last_err: Option<String> = None;

    if tip > 0 {
        // 1. Forward catch-up at tip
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

        // 2. Historical discovery via `/logs` + bounded backward block probe for pure shielded transfers (`FORTSCAN-018`)
        if store.txs.len() < desired_target
            && store.pending_heights.is_empty()
            && store.logs_scanned_down_to > 1
        {
            let hi = store.logs_scanned_down_to - 1;
            let lo = hi.saturating_sub(LOG_SWEEP_SPAN - 1).max(1);
            match fetch_log_heights(chain_id, lo, hi) {
                Ok(heights) => {
                    if !heights.is_empty() {
                        store.pending_heights = heights;
                        store.logs_scanned_down_to = lo;
                        dirty = true;
                    } else if block_calls < MAX_BLOCK_CALLS_PER_REQ {
                        // Scan bounded chunks inside log-free spans (`probe_lo..=hi`) and advance
                        // `logs_scanned_down_to` ONLY to `probe_lo` so pure native shielded transfers
                        // in log-free spans are NEVER skipped across 1,000-block jumps (`FORTSCAN-018`)!
                        let probe_lo = hi.saturating_sub(RPC_BLOCK_SPAN - 1).max(lo);
                        match fetch_blocks_range(chain_id, probe_lo, hi) {
                            Ok(found) => {
                                if !found.is_empty() {
                                    store.txs = merge_and_sort(std::mem::take(&mut store.txs), found);
                                }
                                store.logs_scanned_down_to = probe_lo;
                                dirty = true;
                                block_calls += 1;
                            }
                            Err(e) => last_err = Some(e),
                        }
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }

        // 3. Hydrate pending historical clusters
        while store.txs.len() < desired_target && block_calls < MAX_BLOCK_CALLS_PER_REQ {
            let Some((lo, hi)) = pop_next_cluster(&mut store.pending_heights, 6) else {
                break;
            };
            let exp_lo = hi.saturating_sub(5).min(lo).max(1);
            match fetch_blocks_range(chain_id, exp_lo, hi) {
                Ok(found) => {
                    if !found.is_empty() {
                        store.txs = merge_and_sort(std::mem::take(&mut store.txs), found);
                    }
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
    let secs = db::now_epoch_s();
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

/// Safe on-demand tip catch-up for Fortscan's DynamoDB secondary tables (`fortscan_<chain>_*`).
/// - Uses dedicated `meta.key = "on_demand_cursor"` (NEVER touches `index-worker`'s `"indexer_cursor"`).
/// - Checks EVERY write result and only advances `on_demand_cursor` through contiguous succeeded heights.
/// - Preserves `verified: true` via `UpdateItem` `if_not_exists(verified, :vfalse)`.
/// - Skips `commitments`/`nullifiers` on failed transactions.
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

    let Ok((tip, genesis_hash)) = fetch_tip_and_genesis(chain_id) else {
        return;
    };
    if tip == 0 {
        return;
    }
    sync_tip_to_dynamodb_inner(chain_id, ddb, tip, &genesis_hash);
}

fn sync_tip_to_dynamodb_inner(
    chain_id: u64,
    ddb: &dynamodb::DynamoConfig,
    tip: u64,
    genesis_hash: &str,
) {
    let od_item = dynamodb::get_item_pk(ddb, chain_id, "meta", "key", ON_DEMAND_CURSOR_KEY)
        .ok()
        .flatten();
    let idx_item = dynamodb::get_item_pk(ddb, chain_id, "meta", "key", "indexer_cursor")
        .ok()
        .flatten();

    let mut cur_h = od_item
        .as_ref()
        .and_then(|v| v["height"].as_u64())
        .unwrap_or(0);
    let stored_genesis = od_item
        .as_ref()
        .and_then(|v| v["genesis_hash"].as_str())
        .unwrap_or("");

    // Detect chain reset on on_demand_cursor (`EXPLORER-003`)
    if cur_h > tip || (!genesis_hash.is_empty() && !stored_genesis.is_empty() && stored_genesis != genesis_hash) {
        cur_h = 0;
    }
    if cur_h == 0 {
        let worker_h = idx_item
            .as_ref()
            .and_then(|v| v["height"].as_u64())
            .unwrap_or(0);
        if worker_h > 0 && worker_h <= tip {
            cur_h = worker_h;
        } else {
            return;
        }
    }
    if cur_h >= tip {
        return;
    }

    let lo = cur_h + 1;
    let hi = (lo + RPC_BLOCK_SPAN - 1).min(tip);
    let Ok(bytes) = fetch_rpc_bytes(chain_id, &format!("/blocks?from={lo}&to={hi}&witnesses=false")) else {
        return;
    };
    let Ok(mut resp) = serde_json::from_slice::<LightBlocksResp>(&bytes) else {
        return;
    };
    resp.blocks.sort_by_key(|b| b.header.height);

    let mut contiguous_h = cur_h;
    let mut last_hash = od_item
        .as_ref()
        .and_then(|v| v["block_hash"].as_str())
        .unwrap_or("")
        .to_string();

    for blk in resp.blocks {
        let h = blk.header.height;
        // Strict contiguity check: never skip a missing block height (`Astra FORTSCAN-004`)
        if h != contiguous_h + 1 {
            break;
        }

        let mut block_ok = true;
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
                if success {
                    match verify::fetch_onchain_code_meta(chain_id, dep_addr) {
                        Some(cm) => {
                            if cm.has_code {
                                let c_name = format!("Contract {}...", &dep_addr[..dep_addr.len().min(12)]);
                                let mut c_names = Map::new();
                                c_names.insert("#n".to_string(), json!("name"));
                                let mut c_vals = Map::new();
                                c_vals.insert(":dh".to_string(), json!(h));
                                c_vals.insert(":dt".to_string(), json!(tx_hash));
                                c_vals.insert(":ch".to_string(), json!(cm.code_hash));
                                c_vals.insert(":cs".to_string(), json!(cm.code_size));
                                c_vals.insert(":if".to_string(), json!(["FIP4"]));
                                c_vals.insert(":n".to_string(), json!(c_name));
                                c_vals.insert(":vf".to_string(), json!(false));
                                if dynamodb::update_item(
                                    ddb,
                                    chain_id,
                                    "contracts",
                                    &json!({ "address": dep_addr }),
                                    "SET deploy_height = if_not_exists(deploy_height, :dh), deploy_tx = if_not_exists(deploy_tx, :dt), code_hash = :ch, code_size = :cs, interfaces = if_not_exists(interfaces, :if), #n = if_not_exists(#n, :n), verified = if_not_exists(verified, :vf)",
                                    Some(c_names),
                                    Some(c_vals),
                                    None,
                                )
                                .is_err()
                                {
                                    block_ok = false;
                                }

                                let mut d_names = Map::new();
                                d_names.insert("#n".to_string(), json!("name"));
                                let mut d_vals = Map::new();
                                d_vals.insert(":a".to_string(), json!(dep_addr));
                                d_vals.insert(":n".to_string(), json!(c_name));
                                d_vals.insert(":if".to_string(), json!(["FIP4"]));
                                d_vals.insert(":vf".to_string(), json!(false));
                                d_vals.insert(":dh".to_string(), json!(h));
                                if dynamodb::update_item(
                                    ddb,
                                    chain_id,
                                    "directory",
                                    &json!({
                                        "category": "ALL",
                                        "deploy_rank": format!("{}#{dep_addr}", inv_height_12(h))
                                    }),
                                    "SET address = :a, #n = if_not_exists(#n, :n), interfaces = if_not_exists(interfaces, :if), verified = if_not_exists(verified, :vf), deploy_height = :dh",
                                    Some(d_names),
                                    Some(d_vals),
                                    None,
                                )
                                .is_err()
                                {
                                    block_ok = false;
                                }
                            }
                        }
                        None => {
                            // Transient RPC failure fetching deployed contract metadata -> fail block so cursor does not skip it!
                            block_ok = false;
                        }
                    }
                }
            }

            if let Some(s) = tx.kind.shielded {
                // Skip commitments/nullifiers for failed transactions (`EXPLORER-003`)
                if success {
                    for (oi, cm) in s.output_commitments.iter().enumerate() {
                        let cm_hex = cm.to_clean_hex();
                        if cm_hex.len() == 64
                            && dynamodb::put_item(
                                ddb,
                                chain_id,
                                "commitments",
                                &json!({
                                    "commitment": cm_hex,
                                    "block_height": h,
                                    "tx_hash": tx_hash,
                                    "output_index": oi
                                }),
                            )
                            .is_err()
                        {
                            block_ok = false;
                        }
                    }
                    for (ni, nf) in s.nullifiers.iter().enumerate() {
                        let nf_hex = nf.to_clean_hex();
                        if nf_hex.len() == 64
                            && dynamodb::put_item(
                                ddb,
                                chain_id,
                                "nullifiers",
                                &json!({
                                    "nullifier": nf_hex,
                                    "block_height": h,
                                    "tx_hash": tx_hash,
                                    "nf_index": ni
                                }),
                            )
                            .is_err()
                        {
                            block_ok = false;
                        }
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
                    if dynamodb::put_item(ddb, chain_id, "contract_txs", &ct).is_err() {
                        block_ok = false;
                    }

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
                        if dynamodb::put_item(ddb, chain_id, "tag_activity", &ta).is_err() {
                            block_ok = false;
                        }
                    }
                }
            }
        }

        if !block_ok {
            // Do NOT advance cursor past any block that experienced failed writes (`Astra FORTSCAN-004`)
            break;
        }
        contiguous_h = h;
        if let Some(bh) = blk
            .block_hash
            .as_ref()
            .map(|x| x.to_clean_hex())
            .filter(|s| !s.is_empty())
        {
            last_hash = bh;
        }
    }

    if contiguous_h > cur_h {
        let next_cursor = json!({
            "key": ON_DEMAND_CURSOR_KEY,
            "height": contiguous_h,
            "block_hash": last_hash,
            "genesis_hash": genesis_hash,
            "updated_at": format_now_iso_utc(),
        });
        let _ = dynamodb::put_item(ddb, chain_id, "meta", &next_cursor);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn sponsored_tx_retains_nonzero_receipt_gas_paid() {
        let blocks: Vec<LightBlock> = serde_json::from_value(json!([{
            "header": { "height": 500, "timestamp_ms": 1700000000000u64 },
            "finalized": true,
            "txs": [{
                "kind": {
                    "Shielded": {
                        "nullifiers": [],
                        "output_commitments": [],
                        "fee": "0",
                        "fee_sponsor": { "sponsor_id": "sp_fip116" },
                        "target_contract": "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877",
                        "payload": "0x3b1f033a0000"
                    }
                }
            }],
            "receipts": [{
                "tx_hash": "aa".repeat(32),
                "gas_paid": "250000000000000",
                "success": true
            }]
        }]))
        .unwrap();

        let txs = extract_txs_from_light_blocks(blocks);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].fee, "250000000000000");
        assert!(txs[0].sponsored);
        assert_eq!(txs[0].fee_sponsor_id.as_deref(), Some("sp_fip116"));
    }

    #[test]
    fn on_demand_sync_uses_separate_cursor_and_halts_on_failed_writes() {
        thread_local! {
            static RECORDED_CURSORS: RefCell<Vec<(String, u64)>> = RefCell::new(Vec::new());
            static INDEXER_CURSOR_WRITTEN: RefCell<bool> = const { RefCell::new(false) };
        }
        RECORDED_CURSORS.with(|v| v.borrow_mut().clear());
        INDEXER_CURSOR_WRITTEN.with(|v| *v.borrow_mut() = false);

        http_client::mock_http::set_handler(|_, url, headers, body| {
            if url.contains("amazonaws.com") {
                let target = headers
                    .iter()
                    .find(|(k, _)| *k == "x-amz-target")
                    .map(|(_, v)| *v)
                    .unwrap_or("");
                let val: Value = serde_json::from_slice(body.unwrap_or(b"{}")).unwrap();
                let tbl = val["TableName"].as_str().unwrap_or("");

                if target.ends_with(".GetItem") && tbl.ends_with("_meta") {
                    let key = val["Key"]["key"]["S"].as_str().unwrap_or("");
                    if key == "on_demand_cursor" {
                        return Ok((
                            200,
                            serde_json::to_vec(&json!({
                                "Item": {
                                    "key": { "S": "on_demand_cursor" },
                                    "height": { "N": "10" },
                                    "genesis_hash": { "S": "gen1" }
                                }
                            }))
                            .unwrap(),
                        ));
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".PutItem") && tbl.ends_with("_commitments") {
                    // Fail writes for block 12 while allowing block 11!
                    let h = val["Item"]["block_height"]["N"].as_str().unwrap_or("");
                    if h == "12" {
                        return Ok((500, b"{}".to_vec()));
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".PutItem") && tbl.ends_with("_meta") {
                    let k = val["Item"]["key"]["S"].as_str().unwrap_or("").to_string();
                    let h = val["Item"]["height"]["N"]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    if k == "indexer_cursor" {
                        INDEXER_CURSOR_WRITTEN.with(|f| *f.borrow_mut() = true);
                    }
                    RECORDED_CURSORS.with(|v| v.borrow_mut().push((k, h)));
                    return Ok((200, b"{}".to_vec()));
                }
                return Ok((200, b"{}".to_vec()));
            }
            // Archive RPC `/blocks?from=11&to=12`
            Ok((
                200,
                serde_json::to_vec(&json!({
                    "blocks": [
                        {
                            "block_hash": "11".repeat(32),
                            "header": { "height": 11, "timestamp_ms": 1000 },
                            "txs": [{
                                "kind": { "Shielded": { "output_commitments": ["aa".repeat(32)] } }
                            }],
                            "receipts": [{ "tx_hash": "1a".repeat(32), "success": true }]
                        },
                        {
                            "block_hash": "12".repeat(32),
                            "header": { "height": 12, "timestamp_ms": 2000 },
                            "txs": [{
                                "kind": { "Shielded": { "output_commitments": ["bb".repeat(32)] } }
                            }],
                            "receipts": [{ "tx_hash": "2b".repeat(32), "success": true }]
                        }
                    ]
                }))
                .unwrap(),
            ))
        });

        let cfg = dynamodb::DynamoConfig {
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET".into(),
            session_token: None,
            region: "eu-west-1".into(),
            table_prefix: "fortscan".into(),
        };
        sync_tip_to_dynamodb_inner(4314, &cfg, 12, "gen1");

        // Must NEVER touch `indexer_cursor` and MUST advance `on_demand_cursor` ONLY to 11 (not 12!)
        assert!(!INDEXER_CURSOR_WRITTEN.with(|f| *f.borrow()));
        RECORDED_CURSORS.with(|v| {
            let curs = v.borrow();
            assert_eq!(curs.as_slice(), &[("on_demand_cursor".to_string(), 11)]);
        });

        http_client::mock_http::clear_handler();
    }

    #[test]
    fn on_demand_sync_halts_cursor_when_deployed_code_meta_rpc_fails() {
        thread_local! {
            static CURSORS_WRITTEN: RefCell<Vec<u64>> = RefCell::new(Vec::new());
        }
        CURSORS_WRITTEN.with(|v| v.borrow_mut().clear());

        http_client::mock_http::set_handler(|_, url, headers, body| {
            if url.contains("amazonaws.com") {
                let target = headers
                    .iter()
                    .find(|(k, _)| *k == "x-amz-target")
                    .map(|(_, v)| *v)
                    .unwrap_or("");
                let val: Value = serde_json::from_slice(body.unwrap_or(b"{}")).unwrap();
                let tbl = val["TableName"].as_str().unwrap_or("");
                if target.ends_with(".GetItem") && tbl.ends_with("_meta") {
                    let key = val["Key"]["key"]["S"].as_str().unwrap_or("");
                    if key == "on_demand_cursor" {
                        return Ok((
                            200,
                            serde_json::to_vec(&json!({
                                "Item": {
                                    "key": { "S": "on_demand_cursor" },
                                    "height": { "N": "20" },
                                    "genesis_hash": { "S": "gen2" }
                                }
                            }))
                            .unwrap(),
                        ));
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".PutItem") && tbl.ends_with("_meta") {
                    let h = val["Item"]["height"]["N"]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    CURSORS_WRITTEN.with(|v| v.borrow_mut().push(h));
                }
                return Ok((200, b"{}".to_vec()));
            }
            if url.contains("/code/") {
                // Transient Archive RPC 503 for deployed contract code metadata
                return Ok((503, b"service unavailable".to_vec()));
            }
            Ok((
                200,
                serde_json::to_vec(&json!({
                    "blocks": [{
                        "block_hash": "21".repeat(32),
                        "header": { "height": 21, "timestamp_ms": 1000 },
                        "txs": [{ "kind": { "Shielded": {} } }],
                        "receipts": [{
                            "tx_hash": "9a".repeat(32),
                            "success": true,
                            "deployed_contract": "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877"
                        }]
                    }]
                }))
                .unwrap(),
            ))
        });

        let cfg = dynamodb::DynamoConfig {
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET".into(),
            session_token: None,
            region: "eu-west-1".into(),
            table_prefix: "fortscan".into(),
        };
        sync_tip_to_dynamodb_inner(4314, &cfg, 21, "gen2");

        // Block 21 failed `fetch_onchain_code_meta` so `on_demand_cursor` MUST NOT advance to 21!
        CURSORS_WRITTEN.with(|v| assert!(v.borrow().is_empty()));
        http_client::mock_http::clear_handler();
    }
}
