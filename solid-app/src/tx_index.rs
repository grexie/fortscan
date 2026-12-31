//! Durable self-indexing recent transactions cache backed by `solid:db`
//! and strictly forward-only on-demand DynamoDB tip catch-up (`FORTSCAN-001`).
//!
//! Security & correctness invariants:
//! - Public HTTP `GET` routes and read-only MCP tools NEVER invoke `purge_stale_dynamodb_tables`
//!   or `check_cursor_reset`, and NEVER modify `"indexer_cursor"`.
//! - Destructive table purges are unconditionally prohibited on Mainnet (`chain_id == 4134`),
//!   even when `force_reset = true` is passed to admin reconciliation (`FORTSCAN-001`).
//! - Transient RPC errors (`503`/timeout) and `tip = 0` / lagging RPC tips (`tip < cursor`)
//!   NEVER trigger table purges and NEVER delete `verified_sources` rows (only confirmed
//!   `Ok(OnchainCodeMeta { has_code: false })` or confirmed hash mismatch prunes stale rows).
//! - Architectural defense-in-depth: in live AWS, the `fortscan-solid-runtime` IAM user/role
//!   intentionally blocks `dynamodb:Scan`, `dynamodb:DeleteItem` (on indexed tables), and
//!   `dynamodb:BatchWriteItem` so runtime WASI workers cannot perform bulk table wipes.
//! - Uses a separate `"on_demand_cursor"` in DynamoDB `meta` table during normal steady-state
//!   syncing (NEVER collides with a healthy `index-worker`'s `"indexer_cursor"`) (`Astra FORTSCAN-004`).
//! - Verifies EVERY DynamoDB write result and advances `"on_demand_cursor"` ONLY through the
//!   highest contiguous height where all writes succeeded (`Astra FORTSCAN-004`).
//! - Preserves `verified: true` on `contracts` and `directory` via `UpdateItem` with
//!   `if_not_exists(verified, :vfalse)` (`FORTSCAN-016`).
//! - Skips writing `commitments`/`nullifiers` for failed transactions (`EXPLORER-003`).
//! - Gates `tag_activity` indexing behind opt-in `FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX=1` (default OFF)
//!   so public unauthenticated per-tag history is not silently leaked (`EXPLORER-006`).
//! - Preserves non-zero sponsored `rcpt.gas_paid` over `s.fee == "0"` (`FORTSCAN-016`).
//! - Backfills pure native shielded transfers even across log-free block spans (`FORTSCAN-018`).

use crate::{cache, db, dynamodb, http_client, rpc_upstreams_for_chain, verify};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};

pub const TABLE_TXS: &str = "fortscan_txs";
const STORE_SK: &str = "recent_v2";
const ON_DEMAND_CURSOR_KEY: &str = "on_demand_cursor";
const WORKER_CURSOR_KEY: &str = "indexer_cursor";
const MAX_STORED_TXS: usize = 200;
const RPC_BLOCK_SPAN: u64 = 6;
const DEFAULT_ON_DEMAND_MAX_BLOCKS: u64 = 24;
const LOG_SWEEP_SPAN: u64 = 1_000;
const MAX_BLOCK_CALLS_PER_REQ: usize = 2;

/// Returns `true` ONLY when per-tag caller activity indexing is explicitly opted in via
/// `FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX=1` (or `true`). Default is `false` (`EXPLORER-006`).
pub fn tag_activity_indexing_enabled() -> bool {
    std::env::var("FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX")
        .ok()
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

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
    #[serde(default)]
    pub indexed_block1_hash: String,
    pub highest_scanned: u64,
    pub logs_scanned_down_to: u64,
    #[serde(default)]
    pub pending_heights: Vec<u64>,
    pub txs: Vec<IndexedRecentTx>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub chain_id: u64,
    pub tip_height: u64,
    pub genesis_hash: String,
    pub indexed_block1_hash: String,
    pub reset_performed: bool,
    pub reset_reason: Option<String>,
    pub purged_tables: Vec<String>,
    pub previous_height: u64,
    pub new_height: u64,
    pub blocks_indexed: u64,
    pub remaining_blocks: u64,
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
struct LightBlockHashView {
    #[serde(default)]
    block_hash: Option<JsonHexOrBytes>,
    #[serde(default)]
    hash: Option<JsonHexOrBytes>,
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

fn clean_hash_str(s: &str) -> String {
    s.trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase()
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
    let genesis = clean_hash_str(st.genesis_hash.as_deref().unwrap_or(""));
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

/// Fetches the canonical 32-byte block hash at `height` using `/block/{height}?header_only=true`
/// (with fallback to `/block/{height}?witnesses=false` for older nodes).
fn fetch_block_hash_at_height(chain_id: u64, height: u64) -> Option<String> {
    if height == 0 {
        return None;
    }
    for subpath in [
        format!("/block/{height}?header_only=true"),
        format!("/block/{height}?witnesses=false"),
    ] {
        if let Ok(bytes) = fetch_rpc_bytes(chain_id, &subpath) {
            if let Ok(v) = serde_json::from_slice::<LightBlockHashView>(&bytes) {
                let h = v
                    .block_hash
                    .or(v.hash)
                    .map(|x| x.to_clean_hex())
                    .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
                if h.is_some() {
                    return h;
                }
            }
        }
    }
    None
}

/// Fetches and briefly caches live block #1's canonical hash (`indexed_block1_hash`) so chain
/// resets reusing `genesis_hash` are detected even after the new chain passes old cursor heights
/// (`EXPLORER-003`).
fn fetch_block1_hash(chain_id: u64, bypass_cache: bool) -> String {
    let cache_key = format!("tx_idx_blk1:{chain_id}");
    let t_now = crate::now_ms();
    if !bypass_cache {
        if let Some(hit) = cache::get(&cache_key, t_now) {
            if let Ok(s) = std::str::from_utf8(&hit.body) {
                if s.len() == 64 {
                    return s.to_string();
                }
            }
        }
    }
    let Some(hash) = fetch_block_hash_at_height(chain_id, 1) else {
        return String::new();
    };
    cache::put(cache::CachedEntry {
        key: cache_key,
        status: 200,
        content_type: "text/plain".to_string(),
        cache_control: "no-store".to_string(),
        body: hash.as_bytes().to_vec(),
        expires_at_ms: t_now.saturating_add(10_000),
    });
    hash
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

/// Fetches the most recent transactions on `chain_id`, detecting chain resets via `tip < cursor`,
/// `genesis_hash`, AND `indexed_block1_hash` (even when `genesis_hash` is reused!), and scanning
/// both contract-log blocks and bounded backward blocks for pure shielded transfers.
pub fn get_recent_txs(chain_id: u64, limit: usize) -> Result<Value, String> {
    let limit = limit.clamp(1, MAX_STORED_TXS);
    let desired_target = limit.max(30).min(MAX_STORED_TXS);
    let (tip, genesis_hash) = fetch_tip_and_genesis(chain_id)?;
    let live_block1_hash = if tip > 0 {
        fetch_block1_hash(chain_id, false)
    } else {
        String::new()
    };
    let pk = store_pk(chain_id);

    let mut store = db::get_json::<RecentTxStore>(TABLE_TXS, &pk, Some(STORE_SK), false)
        .ok()
        .flatten()
        .unwrap_or_default();

    // Only reset local solid:db RecentTxStore when live tip > 0 proves a new genesis or block #1 hash.
    // Never discard local cache on transient `tip == 0` or minor RPC replica lag (`FORTSCAN-001`).
    let block1_mismatch = tip > 0
        && !live_block1_hash.is_empty()
        && !store.indexed_block1_hash.is_empty()
        && store.indexed_block1_hash != live_block1_hash;
    let genesis_mismatch = tip > 0
        && !genesis_hash.is_empty()
        && !store.genesis_hash.is_empty()
        && store.genesis_hash != genesis_hash;

    if genesis_mismatch || block1_mismatch {
        store = RecentTxStore {
            genesis_hash: genesis_hash.clone(),
            indexed_block1_hash: live_block1_hash.clone(),
            ..Default::default()
        };
    } else {
        if store.genesis_hash.is_empty() && !genesis_hash.is_empty() {
            store.genesis_hash = genesis_hash.clone();
        }
        if store.indexed_block1_hash.is_empty() && !live_block1_hash.is_empty() {
            store.indexed_block1_hash = live_block1_hash.clone();
        }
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
        "indexed_block1_hash": store.indexed_block1_hash,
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

/// Purges stale secondary rows across all 8 chain-indexed DynamoDB tables AND prunes
/// `verified_sources` records ONLY when Archive RPC explicitly confirms the contract has no live
/// code (`Ok(has_code: false)`) or mismatched `code_hash`. Transient RPC errors (`Err`) NEVER delete
/// `verified_sources`, and Mainnet (`4134`) is unconditionally refused (`FORTSCAN-001`).
fn purge_stale_dynamodb_tables(
    chain_id: u64,
    ddb: &dynamodb::DynamoConfig,
) -> Result<Vec<String>, String> {
    if chain_id == 4134 {
        return Err(
            "FORTSCAN-001: destructive DynamoDB purge is unconditionally prohibited on Mainnet (chain_id 4134)"
                .to_string(),
        );
    }
    const TABLES: &[(&str, &[&str])] = &[
        ("commitments", &["commitment"]),
        ("nullifiers", &["nullifier"]),
        ("contract_txs", &["contract_address", "tx_order"]),
        ("tag_activity", &["caller_tag", "tx_order"]),
        ("token_holders", &["contract_address", "holder_tag32"]),
        ("nft_items", &["contract_address", "token_id_hex"]),
        ("contracts", &["address"]),
        ("directory", &["category", "deploy_rank"]),
    ];

    let mut purged_tables: Vec<String> = Vec::new();
    for &(suffix, key_fields) in TABLES {
        let mut esk: Option<Value> = None;
        let mut deleted_any = false;
        loop {
            let (items, next_esk) = dynamodb::scan_page(ddb, chain_id, suffix, 100, esk.as_ref())?;
            if !items.is_empty() {
                let mut keys: Vec<Value> = Vec::with_capacity(items.len());
                for it in &items {
                    let mut kmap = Map::new();
                    let mut ok = true;
                    for &kf in key_fields {
                        if let Some(v) = it.get(kf) {
                            kmap.insert(kf.to_string(), v.clone());
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        keys.push(Value::Object(kmap));
                    }
                }
                if !keys.is_empty() {
                    dynamodb::batch_delete_keys(ddb, chain_id, suffix, &keys)?;
                    deleted_any = true;
                }
            }
            match next_esk {
                Some(k) => esk = Some(k),
                None => break,
            }
        }
        if deleted_any {
            purged_tables.push(suffix.to_string());
        }
    }

    // Prune stale `verified_sources` entries whose address has no live code or mismatched `code_hash`
    let mut vs_esk: Option<Value> = None;
    let mut pruned_vs = false;
    loop {
        let (items, next_esk) =
            dynamodb::scan_page(ddb, chain_id, "verified_sources", 100, vs_esk.as_ref())?;
        let mut stale_keys: Vec<Value> = Vec::new();
        for it in &items {
            let Some(addr) = it
                .get("address")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let stored_hash = it
                .get("code_hash")
                .or_else(|| it.get("code_sha256"))
                .and_then(|v| v.as_str())
                .map(clean_hash_str)
                .filter(|s| s.len() == 64);
            let is_confirmed_stale = match (verify::fetch_onchain_code_meta_checked(chain_id, &addr), stored_hash) {
                (Ok(cm), Some(sh)) => {
                    if !cm.has_code {
                        true
                    } else if let Some(live_hash) = cm
                        .code_hash
                        .as_deref()
                        .or(cm.code_sha256.as_deref())
                        .map(clean_hash_str)
                        .filter(|s| s.len() == 64)
                    {
                        live_hash != sh
                    } else {
                        false
                    }
                }
                // Explicitly confirm no-code deletion even if stored_hash was missing/corrupt
                (Ok(cm), None) => !cm.has_code,
                // Transient RPC error (HTTP 503, timeout, etc.): NEVER delete `verified_sources` (`FORTSCAN-001`)!
                (Err(_), _) => false,
            };
            if is_confirmed_stale {
                stale_keys.push(json!({ "address": addr }));
            }
        }
        if !stale_keys.is_empty() {
            dynamodb::batch_delete_keys(ddb, chain_id, "verified_sources", &stale_keys)?;
            pruned_vs = true;
        }
        match next_esk {
            Some(k) => vs_esk = Some(k),
            None => break,
        }
    }
    if pruned_vs {
        purged_tables.push("verified_sources".to_string());
    }

    Ok(purged_tables)
}

fn check_cursor_reset(
    chain_id: u64,
    item: Option<&Value>,
    tip: u64,
    live_genesis: &str,
    live_block1_hash: &str,
) -> Option<String> {
    let cur = item?;
    let cur_h = cur["height"].as_u64().unwrap_or(0);
    let stored_genesis = cur["genesis_hash"]
        .as_str()
        .map(clean_hash_str)
        .unwrap_or_default();
    let stored_block1 = cur["indexed_block1_hash"]
        .as_str()
        .map(clean_hash_str)
        .unwrap_or_default();
    let stored_block_hash = cur["block_hash"]
        .as_str()
        .map(clean_hash_str)
        .unwrap_or_default();

    // (a) Cursor height exceeds live tip height (chain reset to lower height, e.g. 3522 > 601)
    if cur_h > tip {
        return Some(format!("cursor height {cur_h} > live tip {tip}"));
    }
    // (b) Explicit genesis_hash changed
    if !live_genesis.is_empty() && !stored_genesis.is_empty() && stored_genesis != live_genesis {
        return Some("genesis_hash mismatch".to_string());
    }
    // (c) Live block #1 hash != stored indexed_block1_hash (reused genesis_hash across reset!)
    if !live_block1_hash.is_empty() && !stored_block1.is_empty() && stored_block1 != live_block1_hash {
        return Some("indexed_block1_hash mismatch (chain reset with reused genesis_hash)".to_string());
    }
    // (d) Legacy cursor without `indexed_block1_hash`: verify stored `block_hash` at `cur_h` against live chain
    if cur_h > 0 && stored_block1.is_empty() && !stored_block_hash.is_empty() {
        if let Some(live_h_hash) = fetch_block_hash_at_height(chain_id, cur_h) {
            if live_h_hash != stored_block_hash {
                return Some(format!("block_hash mismatch at cursor height {cur_h}"));
            }
        }
    }
    None
}

/// Strictly forward-only throttled on-demand tip catch-up for public HTTP `GET` routes and
/// read-only MCP tools (`FORTSCAN-001`): NEVER calls `check_cursor_reset` or
/// `purge_stale_dynamodb_tables`, and NEVER modifies `indexer_cursor`.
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

    if let Ok((tip, genesis_hash)) = fetch_tip_and_genesis(chain_id) {
        let live_block1_hash = if tip > 0 {
            fetch_block1_hash(chain_id, false)
        } else {
            String::new()
        };
        let _ = sync_tip_to_dynamodb_inner(
            chain_id,
            ddb,
            tip,
            &genesis_hash,
            &live_block1_hash,
            false,
            DEFAULT_ON_DEMAND_MAX_BLOCKS,
            false,
        );
    }
}

/// Explicit admin-only chain-continuity reconciliation (`POST /api/v1/admin/reconcile`).
/// Unconditionally refuses resets/purges on Mainnet (`chain_id == 4134`).
pub fn reconcile_dynamodb_index(
    chain_id: u64,
    ddb: &dynamodb::DynamoConfig,
    force_reset: bool,
    max_blocks: u64,
) -> Result<SyncReport, String> {
    if chain_id == 4134 && force_reset {
        return Err(
            "FORTSCAN-001: forced chain resets and destructive DynamoDB purges are unconditionally prohibited on Mainnet (chain_id 4134)"
                .to_string(),
        );
    }
    let (tip, genesis_hash) = fetch_tip_and_genesis(chain_id)?;
    let live_block1_hash = if tip > 0 {
        fetch_block1_hash(chain_id, force_reset)
    } else {
        String::new()
    };
    sync_tip_to_dynamodb_inner(
        chain_id,
        ddb,
        tip,
        &genesis_hash,
        &live_block1_hash,
        force_reset,
        max_blocks.clamp(1, 200),
        true,
    )
}

fn sync_tip_to_dynamodb_inner(
    chain_id: u64,
    ddb: &dynamodb::DynamoConfig,
    tip: u64,
    genesis_hash: &str,
    live_block1_hash: &str,
    force_reset: bool,
    max_blocks: u64,
    allow_reset: bool,
) -> Result<SyncReport, String> {
    if chain_id == 4134 && force_reset {
        return Err(
            "FORTSCAN-001: forced chain resets and destructive DynamoDB purges are unconditionally prohibited on Mainnet (chain_id 4134)"
                .to_string(),
        );
    }

    let od_item = dynamodb::get_item_pk(ddb, chain_id, "meta", "key", ON_DEMAND_CURSOR_KEY)
        .ok()
        .flatten();
    let idx_item = dynamodb::get_item_pk(ddb, chain_id, "meta", "key", WORKER_CURSOR_KEY)
        .ok()
        .flatten();

    let od_h = od_item.as_ref().and_then(|v| v["height"].as_u64()).unwrap_or(0);
    let idx_h = idx_item.as_ref().and_then(|v| v["height"].as_u64()).unwrap_or(0);
    let previous_height = od_h.max(idx_h);

    let (od_reset_reason, idx_reset_reason) = if allow_reset {
        (
            check_cursor_reset(chain_id, od_item.as_ref(), tip, genesis_hash, live_block1_hash),
            check_cursor_reset(chain_id, idx_item.as_ref(), tip, genesis_hash, live_block1_hash),
        )
    } else {
        (None, None)
    };

    let reset_reason = if allow_reset && force_reset {
        Some("admin force_reset requested".to_string())
    } else if allow_reset && tip > 0 {
        od_reset_reason.clone().or_else(|| idx_reset_reason.clone())
    } else {
        None
    };

    if chain_id == 4134 && (reset_reason.is_some() || od_reset_reason.is_some() || idx_reset_reason.is_some()) {
        return Err(
            "FORTSCAN-001: automatic or forced chain resets are unconditionally prohibited on Mainnet (chain_id 4134)"
                .to_string(),
        );
    }

    if allow_reset && tip == 0 && !force_reset {
        return Ok(SyncReport {
            chain_id,
            tip_height: 0,
            genesis_hash: genesis_hash.to_string(),
            indexed_block1_hash: live_block1_hash.to_string(),
            reset_performed: false,
            reset_reason: None,
            purged_tables: Vec::new(),
            previous_height,
            new_height: previous_height,
            blocks_indexed: 0,
            remaining_blocks: 0,
        });
    }

    let reset_performed = allow_reset && reset_reason.is_some();

    let mut purged_tables: Vec<String> = Vec::new();
    let cur_h: u64;
    let mut last_hash = String::new();
    let mut needs_block1_anchor_backfill = false;

    if reset_performed {
        // Purge all stale secondary tables & confirmed-stale verified_sources before resetting cursors
        purged_tables = purge_stale_dynamodb_tables(chain_id, ddb)?;
        cache::clear();
        let fresh_store = RecentTxStore {
            genesis_hash: genesis_hash.to_string(),
            indexed_block1_hash: live_block1_hash.to_string(),
            ..Default::default()
        };
        let _ = db::put_json(TABLE_TXS, &store_pk(chain_id), Some(STORE_SK), &fresh_store);

        let now_iso = format_now_iso_utc();
        let zero_od = json!({
            "key": ON_DEMAND_CURSOR_KEY,
            "height": 0,
            "block_hash": "",
            "genesis_hash": genesis_hash,
            "indexed_block1_hash": live_block1_hash,
            "updated_at": now_iso,
        });
        dynamodb::put_item(ddb, chain_id, "meta", &zero_od)?;

        // Heal stale pre-reset `indexer_cursor` on explicit non-mainnet admin reset
        if idx_reset_reason.is_some() || force_reset {
            let zero_idx = json!({
                "key": WORKER_CURSOR_KEY,
                "height": 0,
                "block_hash": "",
                "genesis_hash": genesis_hash,
                "indexed_block1_hash": live_block1_hash,
                "updated_at": now_iso,
            });
            dynamodb::put_item(ddb, chain_id, "meta", &zero_idx)?;
        }
        cur_h = 0;
    } else {
        // Normal forward-only path: NEVER touch `indexer_cursor` and NEVER fall back to 0 when
        // `idx_h > tip` (e.g. 1-block RPC lag or restarting RPC `tip = 0`) (`FORTSCAN-001`).
        if od_h > 0 {
            cur_h = od_h;
            last_hash = od_item
                .as_ref()
                .and_then(|v| v["block_hash"].as_str())
                .unwrap_or("")
                .to_string();
            let od_blk1 = od_item
                .as_ref()
                .and_then(|v| v["indexed_block1_hash"].as_str())
                .unwrap_or("");
            if od_blk1.is_empty() && !live_block1_hash.is_empty() {
                needs_block1_anchor_backfill = true;
            }
        } else if idx_h > 0 {
            cur_h = idx_h;
            last_hash = idx_item
                .as_ref()
                .and_then(|v| v["block_hash"].as_str())
                .unwrap_or("")
                .to_string();
        } else {
            cur_h = 0;
        }
    }

    if tip == 0 || cur_h >= tip {
        return Ok(SyncReport {
            chain_id,
            tip_height: tip,
            genesis_hash: genesis_hash.to_string(),
            indexed_block1_hash: live_block1_hash.to_string(),
            reset_performed,
            reset_reason,
            purged_tables,
            previous_height,
            new_height: cur_h,
            blocks_indexed: 0,
            remaining_blocks: 0,
        });
    }

    let mut contiguous_h = cur_h;
    let mut blocks_budget = max_blocks;
    let mut effective_block1_hash = live_block1_hash.to_string();
    let write_tag_activity = tag_activity_indexing_enabled();

    while contiguous_h < tip && blocks_budget > 0 {
        let lo = contiguous_h + 1;
        let span = RPC_BLOCK_SPAN.min(blocks_budget);
        let hi = (lo + span - 1).min(tip);
        let Ok(bytes) = fetch_rpc_bytes(chain_id, &format!("/blocks?from={lo}&to={hi}&witnesses=false")) else {
            break;
        };
        let Ok(mut resp) = serde_json::from_slice::<LightBlocksResp>(&bytes) else {
            break;
        };
        resp.blocks.sort_by_key(|b| b.header.height);
        if resp.blocks.is_empty() {
            break;
        }

        let mut halted = false;
        for blk in resp.blocks {
            let h = blk.header.height;
            // Strict contiguity check: never skip a missing block height (`Astra FORTSCAN-004`)
            if h != contiguous_h + 1 {
                halted = true;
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
                                if cm.has_code
                                    && cm.code_size > 0
                                    && cm.code_hash.as_deref().is_some_and(|ch| !ch.is_empty())
                                {
                                    let c_name =
                                        format!("Contract {}...", &dep_addr[..dep_addr.len().min(12)]);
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
                                        "SET deploy_height = :dh, deploy_tx = :dt, code_hash = :ch, code_size = :cs, interfaces = if_not_exists(interfaces, :if), #n = if_not_exists(#n, :n), verified = if_not_exists(verified, :vf)",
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
                                    d_vals.insert(":ch".to_string(), json!(cm.code_hash));
                                    d_vals.insert(":cs".to_string(), json!(cm.code_size));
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
                                        "SET address = :a, code_hash = :ch, code_size = :cs, #n = if_not_exists(#n, :n), interfaces = if_not_exists(interfaces, :if), verified = if_not_exists(verified, :vf), deploy_height = :dh",
                                        Some(d_names),
                                        Some(d_vals),
                                        None,
                                    )
                                    .is_err()
                                    {
                                        block_ok = false;
                                    }
                                } else {
                                    // Lagging RPC replica returned empty code right after deploy (`LIVE-007`):
                                    // hold the cursor back so the next poll retries once replicas catch up.
                                    block_ok = false;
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

                        // Gate per-tag caller history indexing strictly behind explicit opt-in (`EXPLORER-006`)
                        if write_tag_activity {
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
            }

            if !block_ok {
                // Do NOT advance cursor past any block that experienced failed writes (`Astra FORTSCAN-004`)
                halted = true;
                break;
            }
            contiguous_h = h;
            blocks_budget = blocks_budget.saturating_sub(1);
            if let Some(bh) = blk
                .block_hash
                .as_ref()
                .map(|x| x.to_clean_hex())
                .filter(|s| !s.is_empty())
            {
                if h == 1 && effective_block1_hash.is_empty() {
                    effective_block1_hash = bh.clone();
                }
                last_hash = bh;
            }
        }
        if halted {
            break;
        }
    }

    if contiguous_h > cur_h || needs_block1_anchor_backfill {
        let next_cursor = json!({
            "key": ON_DEMAND_CURSOR_KEY,
            "height": contiguous_h,
            "block_hash": last_hash,
            "genesis_hash": genesis_hash,
            "indexed_block1_hash": effective_block1_hash,
            "updated_at": format_now_iso_utc(),
        });
        let _ = dynamodb::put_item(ddb, chain_id, "meta", &next_cursor);
    }

    Ok(SyncReport {
        chain_id,
        tip_height: tip,
        genesis_hash: genesis_hash.to_string(),
        indexed_block1_hash: effective_block1_hash,
        reset_performed,
        reset_reason,
        purged_tables,
        previous_height,
        new_height: contiguous_h,
        blocks_indexed: contiguous_h.saturating_sub(cur_h),
        remaining_blocks: tip.saturating_sub(contiguous_h),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dynamodb::TEST_ENV_LOCK as ENV_LOCK;
    use std::cell::RefCell;

    fn test_ddb_cfg() -> dynamodb::DynamoConfig {
        dynamodb::DynamoConfig {
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET".into(),
            session_token: None,
            region: "eu-west-1".into(),
            table_prefix: "fortscan".into(),
        }
    }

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
        let blk1 = "01".repeat(32);
        let blk1_c = blk1.clone();

        http_client::mock_http::set_handler(move |_, url, headers, body| {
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
                                    "genesis_hash": { "S": "gen1" },
                                    "indexed_block1_hash": { "S": blk1_c }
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

        let cfg = test_ddb_cfg();
        let rep = sync_tip_to_dynamodb_inner(4314, &cfg, 12, "gen1", &blk1, false, 24, false).unwrap();
        assert!(!rep.reset_performed);
        assert_eq!(rep.new_height, 11);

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
        let blk1 = "02".repeat(32);
        let blk1_c = blk1.clone();

        http_client::mock_http::set_handler(move |_, url, headers, body| {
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
                                    "genesis_hash": { "S": "gen2" },
                                    "indexed_block1_hash": { "S": blk1_c }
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

        let cfg = test_ddb_cfg();
        let _ = sync_tip_to_dynamodb_inner(4314, &cfg, 21, "gen2", &blk1, false, 24, false).unwrap();

        // Block 21 failed `fetch_onchain_code_meta` so `on_demand_cursor` MUST NOT advance to 21!
        CURSORS_WRITTEN.with(|v| assert!(v.borrow().is_empty()));
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn chain_reset_cursor_ahead_of_tip_purges_stale_tables_and_reindexes_autonomously_from_1() {
        thread_local! {
            static DELETED_TABLES: RefCell<Vec<String>> = RefCell::new(Vec::new());
            static META_WRITES: RefCell<Vec<(String, u64, String)>> = RefCell::new(Vec::new());
            static COMMITMENTS_WRITTEN: RefCell<Vec<(u64, String)>> = RefCell::new(Vec::new());
        }
        DELETED_TABLES.with(|v| v.borrow_mut().clear());
        META_WRITES.with(|v| v.borrow_mut().clear());
        COMMITMENTS_WRITTEN.with(|v| v.borrow_mut().clear());

        let same_genesis = "79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd";
        let new_blk1 = "b1".repeat(32);
        let new_blk1_c = new_blk1.clone();

        http_client::mock_http::set_handler(move |_, url, headers, body| {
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
                    if key == "indexer_cursor" {
                        // Simulate stuck pre-reset worker cursor at height 3522 while live tip is 3!
                        return Ok((
                            200,
                            serde_json::to_vec(&json!({
                                "Item": {
                                    "key": { "S": "indexer_cursor" },
                                    "height": { "N": "3522" },
                                    "genesis_hash": { "S": same_genesis },
                                    "block_hash": { "S": "dd".repeat(32) }
                                }
                            }))
                            .unwrap(),
                        ));
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".Scan") {
                    if tbl.ends_with("_directory") {
                        return Ok((
                            200,
                            serde_json::to_vec(&json!({
                                "Items": [{
                                    "category": { "S": "ALL" },
                                    "deploy_rank": { "S": "999999996566#fort1old" }
                                }]
                            }))
                            .unwrap(),
                        ));
                    }
                    if tbl.ends_with("_contracts") {
                        return Ok((
                            200,
                            serde_json::to_vec(&json!({
                                "Items": [{ "address": { "S": "fort1old" } }]
                            }))
                            .unwrap(),
                        ));
                    }
                    if tbl.ends_with("_commitments") {
                        return Ok((
                            200,
                            serde_json::to_vec(&json!({
                                "Items": [{ "commitment": { "S": "ee".repeat(32) } }]
                            }))
                            .unwrap(),
                        ));
                    }
                    return Ok((200, serde_json::to_vec(&json!({ "Items": [] })).unwrap()));
                }
                if target.ends_with(".BatchWriteItem") {
                    if let Some(req_items) = val["RequestItems"].as_object() {
                        for k in req_items.keys() {
                            DELETED_TABLES.with(|v| v.borrow_mut().push(k.clone()));
                        }
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".PutItem") && tbl.ends_with("_meta") {
                    let k = val["Item"]["key"]["S"].as_str().unwrap_or("").to_string();
                    let h = val["Item"]["height"]["N"]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let b1 = val["Item"]["indexed_block1_hash"]["S"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    META_WRITES.with(|v| v.borrow_mut().push((k, h, b1)));
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".PutItem") && tbl.ends_with("_commitments") {
                    let h = val["Item"]["block_height"]["N"]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let cm = val["Item"]["commitment"]["S"].as_str().unwrap_or("").to_string();
                    COMMITMENTS_WRITTEN.with(|v| v.borrow_mut().push((h, cm)));
                    return Ok((200, b"{}".to_vec()));
                }
                return Ok((200, b"{}".to_vec()));
            }
            // Archive RPC `/blocks?from=1&to=3`
            Ok((
                200,
                serde_json::to_vec(&json!({
                    "blocks": [
                        {
                            "block_hash": new_blk1_c,
                            "header": { "height": 1, "timestamp_ms": 1000 },
                            "txs": [{
                                "kind": { "Shielded": { "output_commitments": ["c1".repeat(32)] } }
                            }],
                            "receipts": [{ "tx_hash": "a1".repeat(32), "success": true }]
                        },
                        {
                            "block_hash": "b2".repeat(32),
                            "header": { "height": 2, "timestamp_ms": 2000 },
                            "txs": [],
                            "receipts": []
                        },
                        {
                            "block_hash": "b3".repeat(32),
                            "header": { "height": 3, "timestamp_ms": 3000 },
                            "txs": [],
                            "receipts": []
                        }
                    ]
                }))
                .unwrap(),
            ))
        });

        let cfg = test_ddb_cfg();
        let rep = sync_tip_to_dynamodb_inner(4314, &cfg, 3, same_genesis, &new_blk1, false, 24, true).unwrap();

        assert!(rep.reset_performed);
        assert_eq!(rep.previous_height, 3522);
        assert_eq!(rep.new_height, 3);
        assert_eq!(rep.blocks_indexed, 3);
        assert_eq!(rep.indexed_block1_hash, new_blk1);
        assert!(rep.purged_tables.contains(&"directory".to_string()));
        assert!(rep.purged_tables.contains(&"contracts".to_string()));
        assert!(rep.purged_tables.contains(&"commitments".to_string()));

        // Stale tables purged, stuck `indexer_cursor` healed to 0, and `on_demand_cursor` advanced autonomously to 3!
        DELETED_TABLES.with(|v| {
            let d = v.borrow();
            assert!(d.contains(&"fortscan_4314_directory".to_string()));
            assert!(d.contains(&"fortscan_4314_contracts".to_string()));
            assert!(d.contains(&"fortscan_4314_commitments".to_string()));
        });
        META_WRITES.with(|v| {
            let m = v.borrow();
            assert!(m.contains(&("indexer_cursor".to_string(), 0, new_blk1.clone())));
            assert!(m.contains(&("on_demand_cursor".to_string(), 0, new_blk1.clone())));
            assert!(m.contains(&("on_demand_cursor".to_string(), 3, new_blk1.clone())));
        });
        COMMITMENTS_WRITTEN.with(|v| {
            assert_eq!(v.borrow().as_slice(), &[(1, "c1".repeat(32))]);
        });

        http_client::mock_http::clear_handler();
    }

    #[test]
    fn chain_reset_same_genesis_hash_different_block1_hash_purges_and_reindexes() {
        thread_local! {
            static DELETED_TABLES: RefCell<Vec<String>> = RefCell::new(Vec::new());
            static FINAL_OD_CURSOR: RefCell<Option<(u64, String)>> = const { RefCell::new(None) };
            static REINDEXED_HEIGHTS: RefCell<Vec<u64>> = RefCell::new(Vec::new());
        }
        DELETED_TABLES.with(|v| v.borrow_mut().clear());
        FINAL_OD_CURSOR.with(|v| *v.borrow_mut() = None);
        REINDEXED_HEIGHTS.with(|v| v.borrow_mut().clear());

        let same_genesis = "79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd";
        let old_blk1 = "11".repeat(32);
        let new_blk1 = "99".repeat(32);
        let old_blk1_c = old_blk1.clone();
        let new_blk1_c = new_blk1.clone();

        http_client::mock_http::set_handler(move |_, url, headers, body| {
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
                        // Cursor height (2) <= live tip (3) AND SAME genesis_hash, ONLY block #1 hash changed!
                        return Ok((
                            200,
                            serde_json::to_vec(&json!({
                                "Item": {
                                    "key": { "S": "on_demand_cursor" },
                                    "height": { "N": "2" },
                                    "genesis_hash": { "S": same_genesis },
                                    "indexed_block1_hash": { "S": old_blk1_c }
                                }
                            }))
                            .unwrap(),
                        ));
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".Scan") {
                    if tbl.ends_with("_contract_txs") {
                        return Ok((
                            200,
                            serde_json::to_vec(&json!({
                                "Items": [{
                                    "contract_address": { "S": "fort1stale" },
                                    "tx_order": { "S": "999999999998#0000" }
                                }]
                            }))
                            .unwrap(),
                        ));
                    }
                    return Ok((200, serde_json::to_vec(&json!({ "Items": [] })).unwrap()));
                }
                if target.ends_with(".BatchWriteItem") {
                    if let Some(req_items) = val["RequestItems"].as_object() {
                        for k in req_items.keys() {
                            DELETED_TABLES.with(|v| v.borrow_mut().push(k.clone()));
                        }
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".PutItem") && tbl.ends_with("_meta") {
                    let k = val["Item"]["key"]["S"].as_str().unwrap_or("");
                    if k == "on_demand_cursor" {
                        let h = val["Item"]["height"]["N"]
                            .as_str()
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                        let b1 = val["Item"]["indexed_block1_hash"]["S"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        FINAL_OD_CURSOR.with(|v| *v.borrow_mut() = Some((h, b1)));
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".PutItem") && tbl.ends_with("_commitments") {
                    let h = val["Item"]["block_height"]["N"]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    REINDEXED_HEIGHTS.with(|v| v.borrow_mut().push(h));
                    return Ok((200, b"{}".to_vec()));
                }
                return Ok((200, b"{}".to_vec()));
            }
            // Must request starting from height 1 (`from=1&to=3`) after detecting block #1 hash mismatch!
            assert!(url.contains("/blocks?from=1&to=3"), "unexpected blocks URL: {url}");
            Ok((
                200,
                serde_json::to_vec(&json!({
                    "blocks": [
                        {
                            "block_hash": new_blk1_c,
                            "header": { "height": 1, "timestamp_ms": 1000 },
                            "txs": [{ "kind": { "Shielded": { "output_commitments": ["1f".repeat(32)] } } }],
                            "receipts": [{ "tx_hash": "a1".repeat(32), "success": true }]
                        },
                        {
                            "block_hash": "9a".repeat(32),
                            "header": { "height": 2, "timestamp_ms": 2000 },
                            "txs": [{ "kind": { "Shielded": { "output_commitments": ["2f".repeat(32)] } } }],
                            "receipts": [{ "tx_hash": "a2".repeat(32), "success": true }]
                        },
                        {
                            "block_hash": "9b".repeat(32),
                            "header": { "height": 3, "timestamp_ms": 3000 },
                            "txs": [{ "kind": { "Shielded": { "output_commitments": ["3f".repeat(32)] } } }],
                            "receipts": [{ "tx_hash": "a3".repeat(32), "success": true }]
                        }
                    ]
                }))
                .unwrap(),
            ))
        });

        let cfg = test_ddb_cfg();
        let rep = sync_tip_to_dynamodb_inner(4314, &cfg, 3, same_genesis, &new_blk1, false, 24, true).unwrap();

        assert!(rep.reset_performed);
        assert!(rep.reset_reason.as_deref().unwrap_or("").contains("indexed_block1_hash"));
        assert_eq!(rep.new_height, 3);
        DELETED_TABLES.with(|v| assert!(v.borrow().contains(&"fortscan_4314_contract_txs".to_string())));
        REINDEXED_HEIGHTS.with(|v| assert_eq!(v.borrow().as_slice(), &[1, 2, 3]));
        FINAL_OD_CURSOR.with(|v| assert_eq!(v.borrow().as_ref(), Some(&(3, new_blk1))));

        http_client::mock_http::clear_handler();
    }

    #[test]
    fn tag_activity_writes_disabled_by_default_and_gated_by_opt_in() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        thread_local! {
            static TAG_WRITES: RefCell<usize> = const { RefCell::new(0) };
        }

        let run_pass = || {
            TAG_WRITES.with(|c| *c.borrow_mut() = 0);
            let blk1 = "55".repeat(32);
            let blk1_c = blk1.clone();
            http_client::mock_http::set_handler(move |_, url, headers, body| {
                if url.contains("amazonaws.com") {
                    let target = headers
                        .iter()
                        .find(|(k, _)| *k == "x-amz-target")
                        .map(|(_, v)| *v)
                        .unwrap_or("");
                    let val: Value = serde_json::from_slice(body.unwrap_or(b"{}")).unwrap();
                    let tbl = val["TableName"].as_str().unwrap_or("");
                    if target.ends_with(".PutItem") && tbl.ends_with("_tag_activity") {
                        TAG_WRITES.with(|c| *c.borrow_mut() += 1);
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "blocks": [{
                            "block_hash": blk1_c,
                            "header": { "height": 1, "timestamp_ms": 1000 },
                            "txs": [{
                                "kind": {
                                    "Shielded": {
                                        "caller_tag": "77".repeat(32),
                                        "target_contract": "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877",
                                        "payload": "0x3b1f033a"
                                    }
                                }
                            }],
                            "receipts": [{ "tx_hash": "ab".repeat(32), "success": true }]
                        }]
                    }))
                    .unwrap(),
                ))
            });
            let cfg = test_ddb_cfg();
            let _ = sync_tip_to_dynamodb_inner(4314, &cfg, 1, "gen_tag", &blk1, false, 24, false).unwrap();
            http_client::mock_http::clear_handler();
            TAG_WRITES.with(|c| *c.borrow())
        };

        // Default OFF -> ZERO tag_activity writes (`EXPLORER-006`)
        std::env::remove_var("FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX");
        assert!(!tag_activity_indexing_enabled());
        assert_eq!(run_pass(), 0);

        // Explicit opt-in ON -> writes tag_activity
        std::env::set_var("FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX", "1");
        assert!(tag_activity_indexing_enabled());
        assert_eq!(run_pass(), 1);
        std::env::remove_var("FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX");
    }

    #[test]
    fn fortscan_001_public_get_sync_never_purges_on_tip_zero_or_1_block_lag() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        cache::clear();
        thread_local! {
            static DESTRUCTIVE_OPS: RefCell<Vec<String>> = RefCell::new(Vec::new());
            static INDEXER_CURSOR_HEIGHT: RefCell<u64> = const { RefCell::new(100) };
        }
        DESTRUCTIVE_OPS.with(|v| v.borrow_mut().clear());
        INDEXER_CURSOR_HEIGHT.with(|h| *h.borrow_mut() = 100);

        let scenario = |tip: u64| {
            cache::clear();
            DESTRUCTIVE_OPS.with(|v| v.borrow_mut().clear());
            http_client::mock_http::set_handler(move |_, url, headers, body| {
                if url.contains("amazonaws.com") {
                    let target = headers
                        .iter()
                        .find(|(k, _)| *k == "x-amz-target")
                        .map(|(_, v)| *v)
                        .unwrap_or("");
                    let val: Value = serde_json::from_slice(body.unwrap_or(b"{}")).unwrap();
                    let tbl = val["TableName"].as_str().unwrap_or("");
                    if target.ends_with(".Scan")
                        || target.ends_with(".DeleteItem")
                        || target.ends_with(".BatchWriteItem")
                    {
                        DESTRUCTIVE_OPS.with(|v| v.borrow_mut().push(format!("{target}:{tbl}")));
                        return Ok((403, b"AccessDeniedException".to_vec()));
                    }
                    if target.ends_with(".GetItem") && tbl.ends_with("_meta") {
                        let key = val["Key"]["key"]["S"].as_str().unwrap_or("");
                        if key == "indexer_cursor" {
                            let cur = INDEXER_CURSOR_HEIGHT.with(|h| *h.borrow());
                            return Ok((
                                200,
                                serde_json::to_vec(&json!({
                                    "Item": {
                                        "key": { "S": "indexer_cursor" },
                                        "height": { "N": cur.to_string() },
                                        "genesis_hash": { "S": "gen_live" },
                                        "indexed_block1_hash": { "S": "01".repeat(32) }
                                    }
                                }))
                                .unwrap(),
                            ));
                        }
                        return Ok((200, b"{}".to_vec()));
                    }
                    if target.ends_with(".PutItem") && tbl.ends_with("_meta") {
                        let key = val["Item"]["key"]["S"].as_str().unwrap_or("");
                        if key == "indexer_cursor" {
                            let h = val["Item"]["height"]["N"]
                                .as_str()
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(0);
                            INDEXER_CURSOR_HEIGHT.with(|c| *c.borrow_mut() = h);
                            DESTRUCTIVE_OPS.with(|v| v.borrow_mut().push(format!("overwrite_indexer_cursor:{h}")));
                        }
                        return Ok((200, b"{}".to_vec()));
                    }
                    return Ok((200, b"{}".to_vec()));
                }
                if url.contains("/status") {
                    return Ok((
                        200,
                        serde_json::to_vec(&json!({
                            "height": tip,
                            "finalized_height": tip,
                            "genesis_hash": "different_genesis_from_lagging_rpc"
                        }))
                        .unwrap(),
                    ));
                }
                if url.contains("/block/1") {
                    return Ok((
                        200,
                        serde_json::to_vec(&json!({ "block_hash": "ff".repeat(32) })).unwrap(),
                    ));
                }
                Ok((200, serde_json::to_vec(&json!({ "blocks": [] })).unwrap()))
            });

            let cfg = test_ddb_cfg();
            // Simulate public GET route calling sync_tip_to_dynamodb AND get_recent_txs
            sync_tip_to_dynamodb(4314, &cfg);
            let _ = get_recent_txs(4314, 10);
            http_client::mock_http::clear_handler();
        };

        // 1. Restarting RPC returning tip = 0 MUST perform zero DynamoDB deletes and keep indexer_cursor == 100
        scenario(0);
        DESTRUCTIVE_OPS.with(|v| assert!(v.borrow().is_empty(), "unexpected ops on tip=0: {:?}", v.borrow()));
        assert_eq!(INDEXER_CURSOR_HEIGHT.with(|h| *h.borrow()), 100);

        // 2. 1-block lag (tip = 99 < indexer_cursor = 100) MUST perform zero DynamoDB deletes and keep indexer_cursor == 100
        scenario(99);
        DESTRUCTIVE_OPS.with(|v| assert!(v.borrow().is_empty(), "unexpected ops on tip=99: {:?}", v.borrow()));
        assert_eq!(INDEXER_CURSOR_HEIGHT.with(|h| *h.borrow()), 100);
    }

    #[test]
    fn fortscan_001_mainnet_4134_unconditionally_refuses_force_reset_and_auto_reset() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        cache::clear();
        thread_local! {
            static DDB_MUTATIONS: RefCell<Vec<String>> = RefCell::new(Vec::new());
        }
        DDB_MUTATIONS.with(|v| v.borrow_mut().clear());

        http_client::mock_http::set_handler(|_, url, headers, body| {
            if url.contains("amazonaws.com") {
                let target = headers
                    .iter()
                    .find(|(k, _)| *k == "x-amz-target")
                    .map(|(_, v)| *v)
                    .unwrap_or("");
                let val: Value = serde_json::from_slice(body.unwrap_or(b"{}")).unwrap();
                let tbl = val["TableName"].as_str().unwrap_or("");
                if target.ends_with(".Scan")
                    || target.ends_with(".DeleteItem")
                    || target.ends_with(".BatchWriteItem")
                    || target.ends_with(".PutItem")
                {
                    DDB_MUTATIONS.with(|v| v.borrow_mut().push(format!("{target}:{tbl}")));
                }
                if target.ends_with(".GetItem") && tbl.ends_with("_meta") {
                    return Ok((
                        200,
                        serde_json::to_vec(&json!({
                            "Item": {
                                "key": { "S": "indexer_cursor" },
                                "height": { "N": "100" },
                                "genesis_hash": { "S": "mainnet_gen" },
                                "indexed_block1_hash": { "S": "01".repeat(32) }
                            }
                        }))
                        .unwrap(),
                    ));
                }
                return Ok((200, b"{}".to_vec()));
            }
            if url.contains("/status") {
                return Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "height": 50,
                        "finalized_height": 50,
                        "genesis_hash": "mainnet_gen"
                    }))
                    .unwrap(),
                ));
            }
            Ok((200, b"{}".to_vec()))
        });

        let cfg = test_ddb_cfg();
        // Admin force_reset = true MUST fail closed on Mainnet 4134
        let err_force = reconcile_dynamodb_index(4134, &cfg, true, 24).unwrap_err();
        assert!(err_force.contains("4134"));
        // Even auto-reset detection with allow_reset = true MUST fail closed on Mainnet 4134
        let err_auto = sync_tip_to_dynamodb_inner(
            4134,
            &cfg,
            50,
            "mainnet_gen",
            &"01".repeat(32),
            false,
            24,
            true,
        )
        .unwrap_err();
        assert!(err_auto.contains("4134"));
        DDB_MUTATIONS.with(|v| assert!(v.borrow().is_empty()));
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn fortscan_001_purge_never_deletes_verified_sources_on_transient_rpc_503() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        cache::clear();
        thread_local! {
            static DELETED_VS: RefCell<Vec<String>> = RefCell::new(Vec::new());
        }
        DELETED_VS.with(|v| v.borrow_mut().clear());

        let addr_503 = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";
        let addr_live = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
        let addr_gone = "fort139vp02lu2tqs500pp4z4u370rkf009u8ep07nnez785r0hjzpzwqjuggce";
        let matching_hash = "aa".repeat(32);
        let matching_hash_c = matching_hash.clone();

        http_client::mock_http::set_handler(move |_, url, headers, body| {
            if url.contains("amazonaws.com") {
                let target = headers
                    .iter()
                    .find(|(k, _)| *k == "x-amz-target")
                    .map(|(_, v)| *v)
                    .unwrap_or("");
                let val: Value = serde_json::from_slice(body.unwrap_or(b"{}")).unwrap();
                let tbl = val["TableName"].as_str().unwrap_or("");
                if target.ends_with(".Scan") && tbl.ends_with("_verified_sources") {
                    return Ok((
                        200,
                        serde_json::to_vec(&json!({
                            "Items": [
                                { "address": { "S": addr_503 }, "code_hash": { "S": matching_hash_c } },
                                { "address": { "S": addr_live }, "code_hash": { "S": matching_hash_c } },
                                { "address": { "S": addr_gone }, "code_hash": { "S": matching_hash_c } }
                            ]
                        }))
                        .unwrap(),
                    ));
                }
                if target.ends_with(".Scan") {
                    return Ok((200, serde_json::to_vec(&json!({ "Items": [] })).unwrap()));
                }
                if target.ends_with(".BatchWriteItem") {
                    if let Some(reqs) = val["RequestItems"]["fortscan_4314_verified_sources"].as_array() {
                        for r in reqs {
                            if let Some(a) = r["DeleteRequest"]["Key"]["address"]["S"].as_str() {
                                DELETED_VS.with(|v| v.borrow_mut().push(a.to_string()));
                            }
                        }
                    }
                }
                return Ok((200, b"{}".to_vec()));
            }
            if url.contains(addr_503) {
                return Ok((503, b"service unavailable".to_vec()));
            }
            if url.contains(addr_live) {
                return Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "has_code": true,
                        "code_hash": matching_hash_c,
                        "code_size": 100
                    }))
                    .unwrap(),
                ));
            }
            if url.contains(addr_gone) {
                return Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "has_code": false,
                        "code_hash": null,
                        "code_size": 0
                    }))
                    .unwrap(),
                ));
            }
            Ok((404, b"{}".to_vec()))
        });

        let cfg = test_ddb_cfg();
        let purged = purge_stale_dynamodb_tables(4314, &cfg).unwrap();
        assert_eq!(purged, vec!["verified_sources".to_string()]);
        // ONLY addr_gone (`has_code: false`) may be deleted; addr_503 (RPC 503) and addr_live MUST NEVER be deleted!
        DELETED_VS.with(|v| {
            assert_eq!(v.borrow().as_slice(), &[addr_gone.to_string()]);
        });

        http_client::mock_http::clear_handler();
    }
}
