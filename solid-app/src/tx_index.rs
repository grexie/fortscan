//! Durable self-indexing recent transactions cache backed by `solid:db`.
//!
//! Scans Fortitude Archive RPC `/blocks?from=...&to=...&witnesses=false` incrementally
//! (forward for new blocks, backward toward block 1 until the requested window of recent
//! transactions is populated) so `Latest Transactions` on the home page and `/txs`
//! ALWAYS display the most recent transactions on the chain even across long stretches
//! of empty BFT heartbeat blocks.

use crate::{cache, db, http_client, rpc_upstreams_for_chain};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

pub const TABLE_TXS: &str = "fortscan_txs";
const STORE_SK: &str = "recent_v1";
const MAX_STORED_TXS: usize = 200;
const RPC_BLOCK_SPAN: u64 = 100;
const MAX_BATCHES_PER_REQUEST: usize = 12;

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
    pub lowest_scanned: u64,
    pub txs: Vec<IndexedRecentTx>,
}

fn store_pk(chain_id: u64) -> String {
    format!("chain:{chain_id}")
}

fn fetch_rpc_json(chain_id: u64, subpath: &str) -> Result<Value, String> {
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
        match http_client::send_request("GET", &full_url, &hdrs, None, http_client::MAX_HTTP_RESP_BYTES)
        {
            Ok((st, bytes)) if (200..300).contains(&st) => {
                return serde_json::from_slice::<Value>(&bytes)
                    .map_err(|e| format!("invalid upstream JSON for {subpath}: {e}"));
            }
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
    let st = fetch_rpc_json(chain_id, "/status")?;
    let fin = st["finalized_height"].as_u64().unwrap_or(0);
    let h = st["height"].as_u64().unwrap_or(0);
    let tip = if fin > 0 { fin } else { h };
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

fn normalize_hex_value(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        s.trim().trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase()
    } else if let Some(arr) = v.as_array() {
        let mut out = String::with_capacity(arr.len() * 2);
        for item in arr {
            if let Some(b) = item.as_u64() {
                use std::fmt::Write as _;
                let _ = write!(out, "{:02x}", (b & 0xff) as u8);
            }
        }
        out
    } else {
        String::new()
    }
}

fn extract_txs_from_blocks_json(val: &Value) -> Vec<IndexedRecentTx> {
    let blocks = val
        .get("blocks")
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array());
    let Some(blocks) = blocks else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for blk in blocks {
        let header = &blk["header"];
        let height = header["height"].as_u64().unwrap_or(0);
        let ts_ms = header["timestamp_ms"].as_u64().unwrap_or(0);
        let finalized = blk["finalized"].as_bool().unwrap_or(true);
        let txs = match blk["txs"].as_array() {
            Some(a) if !a.is_empty() => a,
            _ => continue,
        };
        let receipts = blk["receipts"].as_array();
        for (i, tx) in txs.iter().enumerate() {
            let rcpt = receipts.and_then(|r| r.get(i));
            let tx_hash = rcpt
                .map(|r| normalize_hex_value(&r["tx_hash"]))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{height}-{i}"));
            let mut kind_label = "Shielded Transfer".to_string();
            let mut target_contract: Option<String> = None;
            let mut selector_hex: Option<String> = None;
            let mut nullifier_count = 0usize;
            let mut output_count = 0usize;
            let mut fee = rcpt
                .and_then(|r| r.get("gas_paid"))
                .map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))
                .unwrap_or_else(|| "0".to_string());

            let kind = &tx["kind"];
            if let Some(s) = kind.get("Shielded") {
                nullifier_count = s["nullifiers"].as_array().map_or(0, Vec::len);
                output_count = s["output_commitments"].as_array().map_or(0, Vec::len);
                if let Some(f) = s.get("fee") {
                    fee = f
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| f.to_string());
                }
                let deployed = rcpt
                    .and_then(|r| r["deployed_contract"].as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                target_contract = s["target_contract"]
                    .as_str()
                    .filter(|st| !st.is_empty())
                    .map(str::to_string)
                    .or_else(|| deployed.clone());

                let payload_hex = normalize_hex_value(&s["payload"]);
                if payload_hex.len() >= 8 {
                    selector_hex = Some(format!("0x{}", &payload_hex[..8]));
                }
                let has_deploy_salt = !s["deploy_salt"].is_null()
                    && !normalize_hex_value(&s["deploy_salt"]).is_empty();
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
            } else if kind.get("System").is_some() {
                kind_label = "System Consensus Tx".to_string();
            } else if kind.get("Public").is_some() {
                kind_label = "Legacy Public Tx".to_string();
            }

            let success = rcpt.and_then(|r| r["success"].as_bool()).unwrap_or(true);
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

fn merge_and_sort(existing: Vec<IndexedRecentTx>, added: Vec<IndexedRecentTx>) -> Vec<IndexedRecentTx> {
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

/// Fetches the most recent transactions on `chain_id`, incrementally indexing forward for
/// new blocks and backfilling backward toward block 1 in `solid:db` so older transactions
/// always remain visible even when recent BFT blocks are empty.
pub fn get_recent_txs(chain_id: u64, limit: usize) -> Result<Value, String> {
    let limit = limit.clamp(1, MAX_STORED_TXS);
    let desired_target = limit.max(50).min(MAX_STORED_TXS);
    let tip = fetch_tip_height(chain_id)?;
    let pk = store_pk(chain_id);

    let mut store = db::get_json::<RecentTxStore>(TABLE_TXS, &pk, Some(STORE_SK), false)
        .ok()
        .flatten()
        .unwrap_or_default();

    // Handle testnet chain reset gracefully
    if store.highest_scanned > tip {
        store = RecentTxStore::default();
    }

    let mut batches_used = 0usize;
    let mut dirty = false;
    let mut newly_found: Vec<IndexedRecentTx> = Vec::new();

    if tip > 0 {
        if store.highest_scanned == 0 {
            // Cold start: scan backwards from tip in 100-block chunks until we gather enough txs or reach block 1.
            let mut hi = tip;
            let mut lowest = tip.saturating_add(1);
            while hi >= 1 && batches_used < MAX_BATCHES_PER_REQUEST {
                let lo = hi.saturating_sub(RPC_BLOCK_SPAN - 1).max(1);
                let subpath = format!("/blocks?from={lo}&to={hi}&witnesses=false");
                if let Ok(val) = fetch_rpc_json(chain_id, &subpath) {
                    let found = extract_txs_from_blocks_json(&val);
                    newly_found.extend(found);
                    lowest = lo;
                    dirty = true;
                } else {
                    break;
                }
                batches_used += 1;
                if newly_found.len() >= desired_target || lo <= 1 {
                    break;
                }
                hi = lo - 1;
            }
            if dirty {
                store.highest_scanned = tip;
                store.lowest_scanned = lowest.min(tip);
            }
        } else {
            // 1. Forward catch-up for newly finalized blocks since last scan
            if store.highest_scanned < tip {
                let mut cur_lo = store.highest_scanned + 1;
                let max_fwd_batches = 8usize;
                while cur_lo <= tip && batches_used < max_fwd_batches {
                    let cur_hi = (cur_lo + RPC_BLOCK_SPAN - 1).min(tip);
                    let subpath = format!("/blocks?from={cur_lo}&to={cur_hi}&witnesses=false");
                    if let Ok(val) = fetch_rpc_json(chain_id, &subpath) {
                        newly_found.extend(extract_txs_from_blocks_json(&val));
                        store.highest_scanned = cur_hi;
                        dirty = true;
                    } else {
                        break;
                    }
                    batches_used += 1;
                    cur_lo = cur_hi + 1;
                }
            }

            // 2. Backfill older blocks if we still have fewer than `desired_target` txs and haven't reached block 1
            if !newly_found.is_empty() {
                store.txs = merge_and_sort(std::mem::take(&mut store.txs), std::mem::take(&mut newly_found));
            }
            while store.txs.len() < desired_target
                && store.lowest_scanned > 1
                && batches_used < MAX_BATCHES_PER_REQUEST
            {
                let hi = store.lowest_scanned - 1;
                let lo = hi.saturating_sub(RPC_BLOCK_SPAN - 1).max(1);
                let subpath = format!("/blocks?from={lo}&to={hi}&witnesses=false");
                if let Ok(val) = fetch_rpc_json(chain_id, &subpath) {
                    let found = extract_txs_from_blocks_json(&val);
                    if !found.is_empty() {
                        store.txs = merge_and_sort(std::mem::take(&mut store.txs), found);
                    }
                    store.lowest_scanned = lo;
                    dirty = true;
                } else {
                    break;
                }
                batches_used += 1;
                if lo <= 1 {
                    break;
                }
            }
        }
    }

    if !newly_found.is_empty() {
        store.txs = merge_and_sort(std::mem::take(&mut store.txs), newly_found);
    }

    if dirty {
        let _ = db::put_json(TABLE_TXS, &pk, Some(STORE_SK), &store);
    }

    let items: Vec<&IndexedRecentTx> = store.txs.iter().take(limit).collect();
    Ok(json!({
        "chain_id": chain_id,
        "tip_height": tip,
        "highest_scanned": store.highest_scanned,
        "lowest_scanned": store.lowest_scanned,
        "complete": store.lowest_scanned <= 1 && store.highest_scanned >= tip,
        "total_cached": store.txs.len(),
        "items": items
    }))
}
