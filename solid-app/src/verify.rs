//! Contract Source Verification & Verified Source Loader shared by:
//! - REST `POST /api/v1/verify` & `GET /api/v1/sources/:addr`
//! - Streamable HTTP MCP `fortscan_verify_contract` & `fortscan_get_verified_source`
//! - `forc verify` & `fort deploy --verify` CLI flows.
//!
//! Security invariants:
//! - Fail-closed server-side verification: always delegates to `VERIFIER_URL` when configured
//!   and NEVER falls through on error; when `VERIFIER_URL` is absent, non-admin callers fail closed
//!   with 503 (`FORTSCAN-001`, `Astra FORTSCAN-001`, `EXPLORER-001`).
//! - Unwraps `SOLID01\0` envelopes before hashing `SHA3-256(component_bytes)` (`Astra FORTSCAN-002`).
//! - Enforces ABI 4-byte FIP-4 selector parity (`FORTSCAN-002`).
//! - Validates hoisted JSON payloads (`abi`, `layout`, `l2_circuits`, `files`) strictly before splicing (`FORTSCAN-014`).
//! - Enforces immutability per `(chain_id, address, code_hash)` via conditional DynamoDB PutItem (`FORTSCAN-001`).
//! - Preserves indexed contract metadata via DynamoDB UpdateItem (`FORTSCAN-016`).
//! - Deserializes both object `{ address, address_hex }` and string `proxy.implementation` (`FORTSCAN-011`).

use crate::auth::{self, AuthContext};
use crate::{cache, db, deploy_intent, dynamodb, http_client, rpc_fetch_bytes, s3, vfs};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;

const MAX_VERIFY_FILES: usize = 64;
const MAX_VERIFY_SOURCE_BYTES: usize = 1_500_000;
/// Protocol V18 (`v0.9.5`) consensus contract component deployment ceiling (`128 KiB`).
pub const MAX_DEPLOY_CODE_BYTES_V18: usize = 131_072;
/// Maximum raw uploaded artifact size (accommodates `128 KiB` V18 WASI component + `.solid` envelope).
const MAX_COMPILED_ARTIFACT_BYTES: usize = 256 * 1024;
const DEFAULT_FORC_VERSION: &str = "v0.9.5";

fn now_iso_utc() -> String {
    let secs = db::now_epoch_s();
    let (date_stamp, amz) = dynamodb::format_amz_timestamps(secs);
    let y = &date_stamp[0..4];
    let mo = &date_stamp[4..6];
    let d = &date_stamp[6..8];
    let hh = &amz[9..11];
    let mm = &amz[11..13];
    let ss = &amz[13..15];
    format!("{y}-{mo}-{d}T{hh}:{mm}:{ss}Z")
}

pub fn sha3_256_hex(bytes: &[u8]) -> String {
    deploy_intent::fast_sha3_256_hex(bytes)
}

/// Extracts the inner WASI Preview 2 component bytes from a `SOLID01\0` envelope
/// (matching `solid-pkg` envelope layout and `fort-vm` consensus `code_hash` derivation),
/// or returns raw `.wasm` bytes directly (`Astra FORTSCAN-002`).
///
/// Envelope layout:
/// `SOLID01\0` (8B) || `header_len` (u32 LE) || `header_json` (header_len B)
/// || `comp_len` (u64 LE) || `component_bytes` (comp_len B) || ...
pub fn extract_component_bytes(raw: &[u8]) -> Result<&[u8], &'static str> {
    if raw.len() < 8 {
        return Err("artifact too short");
    }
    if raw.starts_with(b"SOLID01\0") {
        if raw.len() < 20 {
            return Err("truncated SOLID01 envelope header");
        }
        let header_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let comp_len_off = 12usize
            .checked_add(header_len)
            .ok_or("SOLID01 header_len overflow")?;
        let comp_start = comp_len_off
            .checked_add(8)
            .ok_or("SOLID01 component offset overflow")?;
        if comp_start > raw.len() {
            return Err("truncated SOLID01 envelope before component length");
        }
        let comp_len_u64 = u64::from_le_bytes([
            raw[comp_len_off],
            raw[comp_len_off + 1],
            raw[comp_len_off + 2],
            raw[comp_len_off + 3],
            raw[comp_len_off + 4],
            raw[comp_len_off + 5],
            raw[comp_len_off + 6],
            raw[comp_len_off + 7],
        ]);
        let comp_len = usize::try_from(comp_len_u64).map_err(|_| "SOLID01 comp_len overflow")?;
        let comp_end = comp_start
            .checked_add(comp_len)
            .ok_or("SOLID01 component end overflow")?;
        if comp_len < 8 || comp_end > raw.len() {
            return Err("truncated SOLID01 component payload");
        }
        let comp = &raw[comp_start..comp_end];
        if &comp[0..4] != b"\0asm" {
            return Err("SOLID01 inner component missing \\0asm header");
        }
        return Ok(comp);
    }
    if &raw[0..4] == b"\0asm" {
        let ver = &raw[4..8];
        if ver == [0x01, 0x00, 0x00, 0x00] || ver == [0x0d, 0x00, 0x01, 0x00] {
            return Ok(raw);
        }
        return Err("unsupported WebAssembly version header");
    }
    Err("artifact must be a valid WebAssembly (.wasm) or SOLID01 (.solid) binary")
}

fn clean_hex_hash(s: &str) -> Option<String> {
    let clean = s
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(clean)
    } else {
        None
    }
}

fn non_empty(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

pub fn is_valid_fort_address(addr: &str) -> bool {
    let Some(rest) = addr.strip_prefix("fort1") else {
        return false;
    };
    // Strict lowercase Bech32m charset (`qpzry9x8gf2tvdw0s3jn54khce6mua7l`), 50..=90 chars after `fort1`,
    // rejecting `/`, `?`, `#`, `.`, `%`, uppercase, whitespace, and control bytes (`FORTSCAN-003`).
    (50..=90).contains(&rest.len())
        && rest.bytes().all(|b| {
            matches!(
                b,
                b'0' | b'2'..=b'9' | b'a' | b'c'..=b'h' | b'j'..=b'n' | b'p'..=b'z'
            )
        })
}

/// Loads raw JSON bytes of a verified contract source bundle:
/// 1. Authoritative content-addressed `s3_key`/`vfs_path` from DynamoDB `verified_sources` (if set)
/// 2. Legacy `/sources/{chain}/{addr}/bundle.json` solid-storage S3 VFS or direct S3 SigV4 `GetObject`
/// 3. DynamoDB `verified_sources` metadata fallback
pub fn load_verified_source_raw(chain_id: u64, addr_raw: &str) -> Result<Option<Vec<u8>>, String> {
    let addr = addr_raw.trim().to_ascii_lowercase();
    if !is_valid_fort_address(&addr) || !vfs::is_safe_rel_path(&addr) {
        return Err("invalid fort1 contract address".to_string());
    }

    let expected_prefix = format!("{chain_id}/{addr}/");
    let ddb_opt = dynamodb::DynamoConfig::from_env();
    let s3_bucket = s3::sources_bucket_from_env();
    let ddb_meta = ddb_opt.as_ref().and_then(|ddb| {
        dynamodb::get_item_pk(ddb, chain_id, "verified_sources", "address", &addr)
            .ok()
            .flatten()
    });

    // 1. Prefer authoritative content-addressed bundle path recorded in `verified_sources`
    if let Some(ref meta) = ddb_meta {
        let recorded_rel = meta
            .get("s3_key")
            .or_else(|| meta.get("vfs_path"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().trim_start_matches('/').trim_start_matches("sources/"))
            .filter(|rel| rel.starts_with(&expected_prefix) && vfs::is_safe_rel_path(rel));
        if let Some(rel) = recorded_rel {
            if let Some(bytes) = vfs::read_vfs_file("sources", rel) {
                if !bytes.is_empty() && bytes[0] == b'{' {
                    return Ok(Some(bytes));
                }
            }
            if let (Some(ref ddb), Some(ref bucket)) = (&ddb_opt, &s3_bucket) {
                let s3_key = format!("sources/{rel}");
                if let Ok(Some(bytes)) = s3::get_object(ddb, bucket, &s3_key) {
                    if !bytes.is_empty() && bytes[0] == b'{' {
                        return Ok(Some(bytes));
                    }
                }
            }
        }
    }

    // 2. Legacy canonical `/sources/{chain}/{addr}/bundle.json`
    let bundle_rel = format!("{chain_id}/{addr}/bundle.json");
    if let Some(bytes) = vfs::read_vfs_file("sources", &bundle_rel) {
        if !bytes.is_empty() && bytes[0] == b'{' {
            return Ok(Some(bytes));
        }
    }

    if let (Some(ref ddb), Some(ref bucket)) = (&ddb_opt, &s3_bucket) {
        let s3_key = format!("sources/{bundle_rel}");
        if let Ok(Some(bytes)) = s3::get_object(ddb, bucket, &s3_key) {
            if !bytes.is_empty() && bytes[0] == b'{' {
                return Ok(Some(bytes));
            }
        }
    }

    if let Some(mut meta) = ddb_meta {
        if let Some(obj) = meta.as_object_mut() {
            obj.insert("verified".to_string(), Value::Bool(true));
            if !obj.contains_key("abi") {
                obj.insert("abi".to_string(), Value::Array(Vec::new()));
            }
        }
        if let Ok(bytes) = serde_json::to_vec(&meta) {
            return Ok(Some(bytes));
        }
    }

    Ok(None)
}

fn mark_bundle_unverified_stale(
    raw: Vec<u8>,
    onchain_has_code: Option<bool>,
    onchain_hash: Option<String>,
) -> Vec<u8> {
    if let Ok(mut val) = serde_json::from_slice::<Value>(&raw) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("verified".to_string(), Value::Bool(false));
            obj.insert("onchain_matched".to_string(), Value::Bool(false));
            obj.insert("stale_verification".to_string(), Value::Bool(true));
            if let Some(hc) = onchain_has_code {
                obj.insert("onchain_has_code".to_string(), Value::Bool(hc));
            }
            if let Some(ch) = onchain_hash {
                obj.insert("onchain_code_hash".to_string(), Value::String(ch));
            }
        }
        if let Ok(bytes) = serde_json::to_vec(&val) {
            return bytes;
        }
    }
    raw
}

/// Cross-checks a loaded verified source bundle against live on-chain `/code/{addr}` (via bounded
/// LRU cache keyed by `(address, code_hash)` to prevent S3/RPC amplification, `FORTSCAN-004`) so
/// stale bundles after proxy upgrades or chain resets — OR when RPC is unreachable — fail CLOSED
/// (`FORTSCAN-001`, `FORTSCAN-016`).
///
/// Returns `Ok(Some((bytes, true)))` when the bundle cryptographically matches the live on-chain
/// `code_hash` (eligible for `Cache-Control: public, max-age=300, immutable`), `Ok(Some((bytes, false)))`
/// when marked stale/unverified, or `Ok(None)` when no bundle exists.
pub fn load_verified_source_checked_with_status(
    chain_id: u64,
    addr_raw: &str,
) -> Result<Option<(Vec<u8>, bool)>, String> {
    let addr = addr_raw.trim().to_ascii_lowercase();
    if !is_valid_fort_address(&addr) || !vfs::is_safe_rel_path(&addr) {
        return Err("invalid fort1 contract address".to_string());
    }

    let t_now = crate::now_ms();
    let live_hash_opt = fetch_onchain_code_hash_cached(chain_id, &addr);

    if let Some(Some(ref live_hash)) = live_hash_opt {
        let bundle_cache_key = format!("verified_src:{chain_id}:{addr}:{live_hash}");
        if let Some(hit) = cache::get(&bundle_cache_key, t_now) {
            return Ok(Some((hit.body, true)));
        }
    }

    let Some(raw) = load_verified_source_raw(chain_id, &addr)? else {
        return Ok(None);
    };

    let Some(live_code_opt) = live_hash_opt else {
        // Fail CLOSED when live on-chain RPC code check is unavailable (`FORTSCAN-001`, `FORTSCAN-016`)
        return Ok(Some((mark_bundle_unverified_stale(raw, None, None), false)));
    };

    let Some(onchain_hash) = live_code_opt else {
        return Ok(Some((
            mark_bundle_unverified_stale(raw, Some(false), None),
            false,
        )));
    };

    #[derive(Deserialize)]
    struct BundleHashView {
        #[serde(default)]
        code_hash: Option<String>,
        #[serde(default)]
        code_sha256: Option<String>,
    }
    let bundle_hash = serde_json::from_slice::<BundleHashView>(&raw)
        .ok()
        .and_then(|v| {
            v.code_hash
                .as_deref()
                .or(v.code_sha256.as_deref())
                .and_then(clean_hex_hash)
        });

    if bundle_hash.as_deref() == Some(onchain_hash.as_str()) {
        let bundle_cache_key = format!("verified_src:{chain_id}:{addr}:{onchain_hash}");
        cache::put(cache::CachedEntry {
            key: bundle_cache_key,
            status: 200,
            content_type: "application/json; charset=utf-8".to_string(),
            cache_control: "public, max-age=300, immutable".to_string(),
            body: raw.clone(),
            expires_at_ms: t_now.saturating_add(300_000),
        });
        return Ok(Some((raw, true)));
    }

    Ok(Some((
        mark_bundle_unverified_stale(raw, Some(true), Some(onchain_hash)),
        false,
    )))
}

/// Cross-checks a loaded verified source bundle against live on-chain `/code/{addr}` so stale
/// bundles after proxy upgrades or chain resets — OR when RPC is unreachable — fail CLOSED
/// (`FORTSCAN-001`, `FORTSCAN-016`).
pub fn load_verified_source_checked(
    chain_id: u64,
    addr_raw: &str,
) -> Result<Option<Vec<u8>>, String> {
    load_verified_source_checked_with_status(chain_id, addr_raw)
        .map(|opt| opt.map(|(bytes, _)| bytes))
}

#[derive(Deserialize)]
struct BundleSummaryIn<'a> {
    address: Option<String>,
    chain_id: Option<u64>,
    verified: Option<bool>,
    verification_level: Option<String>,
    stale_verification: Option<bool>,
    code_hash: Option<String>,
    code_sha256: Option<String>,
    code_size: Option<u64>,
    forc_version: Option<String>,
    forc_binary_sha256: Option<String>,
    storage_target: Option<String>,
    entry_file: Option<String>,
    verified_at: Option<String>,
    verified_by: Option<String>,
    onchain_matched: Option<bool>,
    vfs_path: Option<String>,
    files: Option<BTreeMap<String, IgnoredAny>>,
    #[serde(borrow)]
    abi: Option<&'a RawValue>,
    #[serde(borrow)]
    layout: Option<&'a RawValue>,
    #[serde(borrow)]
    l2_circuits: Option<&'a RawValue>,
}

#[derive(Serialize)]
struct BundleSummaryOut<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain_id: Option<u64>,
    verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stale_verification: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    forc_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    forc_binary_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    storage_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entry_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    onchain_matched: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vfs_path: Option<String>,
    file_names: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    abi: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    layout: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    l2_circuits: Option<&'a RawValue>,
}

/// Strips full `.for` source text from a raw verified bundle while keeping `file_names`,
/// `abi`, `layout`, and `l2_circuits` intact.
pub fn strip_files_from_raw_bundle(raw: &[u8]) -> Result<Vec<u8>, String> {
    let parsed: BundleSummaryIn<'_> =
        serde_json::from_slice(raw).map_err(|e| format!("corrupt verified bundle JSON: {e}"))?;
    let file_names: Vec<String> = parsed
        .files
        .map(|m| m.into_keys().collect())
        .unwrap_or_default();
    let out = BundleSummaryOut {
        address: parsed.address,
        chain_id: parsed.chain_id,
        verified: parsed.verified.unwrap_or(true),
        verification_level: parsed.verification_level,
        stale_verification: parsed.stale_verification,
        code_hash: parsed.code_hash,
        code_sha256: parsed.code_sha256,
        code_size: parsed.code_size,
        forc_version: parsed.forc_version,
        forc_binary_sha256: parsed.forc_binary_sha256,
        storage_target: parsed.storage_target,
        entry_file: parsed.entry_file,
        verified_at: parsed.verified_at,
        verified_by: parsed.verified_by,
        onchain_matched: parsed.onchain_matched,
        vfs_path: parsed.vfs_path,
        file_names,
        abi: parsed.abi,
        layout: parsed.layout,
        l2_circuits: parsed.l2_circuits,
    };
    serde_json::to_vec(&out).map_err(|e| format!("failed to serialize summary bundle: {e}"))
}

/// Accepts both real `fort-node` object format `{ "address": "fort1...", "address_hex": "..." }`
/// and legacy plain string `"fort1..."` (`FORTSCAN-011`).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ProxyImplementation {
    Object {
        address: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address_hex: Option<String>,
    },
    Address(String),
}

impl ProxyImplementation {
    pub fn address(&self) -> &str {
        match self {
            ProxyImplementation::Object { address, .. } => address.as_str(),
            ProxyImplementation::Address(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OnchainCodeProxy {
    pub admin_hex: Option<String>,
    pub frozen: Option<bool>,
    pub implementation: Option<ProxyImplementation>,
    pub is_fip1967_proxy: Option<bool>,
    pub timelock_hex: Option<String>,
}

/// Zero-DOM streaming view of `/code/{addr}` that skips the 100 KB+ `bytecode_hex` blob.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OnchainCodeMeta {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub address_hex: Option<String>,
    #[serde(default)]
    pub has_code: bool,
    #[serde(default)]
    pub code_hash: Option<String>,
    #[serde(default)]
    pub code_sha256: Option<String>,
    #[serde(default)]
    pub code_size: u64,
    #[serde(default)]
    pub height: u64,
    #[serde(default)]
    pub immutable_vesting: bool,
    #[serde(default)]
    pub pending_creator_init: Option<Value>,
    #[serde(default)]
    pub storage_mode: Option<String>,
    #[serde(default)]
    pub storage_root: Option<String>,
    #[serde(default)]
    pub proxy: Option<OnchainCodeProxy>,
    #[serde(default, skip_serializing)]
    pub bytecode_hex: Option<IgnoredAny>,
}

pub fn fetch_onchain_code_meta_checked(
    chain_id: u64,
    addr: &str,
) -> Result<OnchainCodeMeta, String> {
    if !is_valid_fort_address(addr) {
        return Err("invalid fort1... contract address".to_string());
    }
    let path = format!("/code/{addr}");
    let bytes = rpc_fetch_bytes(chain_id, &path)?;
    serde_json::from_slice::<OnchainCodeMeta>(&bytes)
        .map_err(|e| format!("invalid /code/{addr} JSON: {e}"))
}

pub fn fetch_onchain_code_meta(chain_id: u64, addr: &str) -> Option<OnchainCodeMeta> {
    fetch_onchain_code_meta_checked(chain_id, addr).ok()
}

fn fetch_onchain_code_info(chain_id: u64, addr: &str) -> Option<(String, Option<u64>)> {
    let meta = fetch_onchain_code_meta(chain_id, addr)?;
    if !meta.has_code {
        return None;
    }
    let hash = meta
        .code_hash
        .as_deref()
        .or(meta.code_sha256.as_deref())
        .and_then(clean_hex_hash)?;
    Some((hash, Some(meta.code_size)))
}

/// Cached live on-chain `code_hash` lookup for directory/contract verification reconciliation
/// and verified source reads (`EXPLORER-003`, `FORTSCAN-004`): returns `Some(Some(hash))` when
/// deployed, `Some(None)` when no code exists on-chain, and `None` when Archive RPC is
/// temporarily unreachable or `addr` is invalid (fail-closed).
pub fn fetch_onchain_code_hash_cached(chain_id: u64, addr: &str) -> Option<Option<String>> {
    let clean = addr.trim().to_ascii_lowercase();
    if !is_valid_fort_address(&clean) {
        return None;
    }
    let cache_key = format!("live_code_hash:{chain_id}:{clean}");
    let t_now = crate::now_ms();
    if let Some(hit) = cache::get(&cache_key, t_now) {
        if let Ok(s) = std::str::from_utf8(&hit.body) {
            if s == "NONE" {
                return Some(None);
            }
            if let Some(ch) = clean_hex_hash(s) {
                return Some(Some(ch));
            }
        }
    }
    let meta = fetch_onchain_code_meta(chain_id, &clean)?;
    let resolved = if meta.has_code {
        meta.code_hash
            .as_deref()
            .or(meta.code_sha256.as_deref())
            .and_then(clean_hex_hash)
    } else {
        None
    };
    let body = resolved
        .as_deref()
        .unwrap_or("NONE")
        .as_bytes()
        .to_vec();
    cache::put(cache::CachedEntry {
        key: cache_key,
        status: 200,
        content_type: "text/plain".to_string(),
        cache_control: "no-store".to_string(),
        body,
        expires_at_ms: t_now.saturating_add(5_000),
    });
    Some(resolved)
}

/// Reconciles a single DynamoDB `contracts` or `directory` JSON item against live on-chain
/// `/code/{addr}` so stale entries from pre-reset chains or upgraded proxies NEVER report
/// `verified: true` (`EXPLORER-003`, `FORTSCAN-001`).
pub fn reconcile_contract_verified_flag(
    chain_id: u64,
    ddb: &dynamodb::DynamoConfig,
    item: &mut Value,
) {
    let Some(obj) = item.as_object_mut() else {
        return;
    };
    if obj.get("verified").and_then(|v| v.as_bool()) != Some(true) {
        return;
    }
    let Some(addr) = obj
        .get("address")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|a| is_valid_fort_address(a))
    else {
        obj.insert("verified".to_string(), Value::Bool(false));
        obj.insert("stale_verification".to_string(), Value::Bool(true));
        return;
    };

    // Resolve stored verified code_hash from item, falling back to `verified_sources` then `contracts`
    let mut stored_hash = obj
        .get("code_hash")
        .or_else(|| obj.get("code_sha256"))
        .and_then(|v| v.as_str())
        .and_then(clean_hex_hash);
    if stored_hash.is_none() {
        if let Ok(Some(vs)) = dynamodb::get_item_pk(ddb, chain_id, "verified_sources", "address", &addr) {
            stored_hash = vs
                .get("code_hash")
                .or_else(|| vs.get("code_sha256"))
                .and_then(|v| v.as_str())
                .and_then(clean_hex_hash);
        }
    }
    if stored_hash.is_none() {
        if let Ok(Some(c)) = dynamodb::get_item_pk(ddb, chain_id, "contracts", "address", &addr) {
            stored_hash = c
                .get("code_hash")
                .or_else(|| c.get("code_sha256"))
                .and_then(|v| v.as_str())
                .and_then(clean_hex_hash);
        }
    }

    // Fail CLOSED if stored hash is missing, RPC is unreachable, contract has no live code, or hashes differ!
    let live_hash_opt = fetch_onchain_code_hash_cached(chain_id, &addr);
    let matches_live = match (stored_hash.as_deref(), live_hash_opt) {
        (Some(sh), Some(Some(lh))) => sh == lh,
        _ => false,
    };
    if !matches_live {
        obj.insert("verified".to_string(), Value::Bool(false));
        obj.insert("stale_verification".to_string(), Value::Bool(true));
    }
}

/// Reconciles all directory rows before returning `/api/v1/contracts` or `fortscan_list_contracts`,
/// guaranteeing no stale pre-reset or upgraded contract is reported with `verified: true`.
pub fn reconcile_directory_items(
    chain_id: u64,
    ddb: &dynamodb::DynamoConfig,
    items: &mut [Value],
) {
    for item in items.iter_mut() {
        reconcile_contract_verified_flag(chain_id, ddb, item);
    }
}

fn invert_height_key(height: u64, addr: &str) -> String {
    let inv = 999_999_999_999u64.saturating_sub(height.min(999_999_999_999));
    format!("{inv:012}#{addr}")
}

#[derive(Deserialize)]
pub(crate) struct VerifyRequest<'a> {
    #[serde(alias = "chainId")]
    chain_id: Option<u64>,
    #[serde(alias = "contractAddress", alias = "contract_address")]
    address: Option<String>,
    #[serde(borrow)]
    files: Option<&'a RawValue>,
    #[serde(alias = "forcVersion")]
    forc_version: Option<String>,
    #[serde(alias = "storageTarget")]
    storage_target: Option<String>,
    #[serde(alias = "entryFile")]
    entry_file: Option<String>,
    #[serde(alias = "deployIntentId", alias = "intent_id", alias = "intentId")]
    deploy_intent_id: Option<String>,
    #[serde(
        borrow,
        alias = "compiledWasmBase64",
        alias = "compiledSolidBase64",
        alias = "compiled_solid_base64"
    )]
    compiled_wasm_base64: Option<Cow<'a, str>>,
    #[serde(alias = "codeHash")]
    code_hash: Option<String>,
    #[serde(alias = "codeSha256")]
    code_sha256: Option<String>,
    #[serde(alias = "codeSize")]
    code_size: Option<u64>,
    #[serde(alias = "initArgsHex")]
    #[allow(dead_code)]
    init_args_hex: Option<String>,
    #[serde(alias = "contractName", alias = "contract_name")]
    name: Option<String>,
    symbol: Option<String>,
    description: Option<String>,
    decimals: Option<u64>,
    #[serde(alias = "deployHeight")]
    deploy_height: Option<u64>,
    #[serde(alias = "deployTx")]
    deploy_tx: Option<String>,
    interfaces: Option<Vec<String>>,
    #[serde(borrow)]
    abi: Option<&'a RawValue>,
    #[serde(borrow)]
    layout: Option<&'a RawValue>,
    #[serde(borrow, alias = "circuits")]
    l2_circuits: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub(crate) context: Option<Cow<'a, str>>,
}

fn is_valid_canonical_fip4_primitive(t: &str) -> bool {
    if matches!(
        t,
        "bool"
            | "u8"
            | "i8"
            | "u16"
            | "i16"
            | "u32"
            | "i32"
            | "u64"
            | "i64"
            | "uint128"
            | "int128"
            | "uint256"
            | "int256"
            | "string"
            | "bytes"
            | "bytes40"
            | "address"
            | "tag32"
            | "tag40"
    ) {
        return true;
    }
    if let Some(rest) = t.strip_prefix("bytes") {
        if let Ok(n) = rest.parse::<u32>() {
            return (1..=32).contains(&n) && !rest.starts_with('0');
        }
    }
    false
}

fn split_tuple_types_strict(inner: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            ',' if depth == 0 => {
                let s = inner[start..i].trim();
                if s.is_empty() {
                    return None;
                }
                parts.push(s.to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    let tail = inner[start..].trim();
    if tail.is_empty() {
        return None;
    }
    parts.push(tail.to_string());
    Some(parts)
}

/// Strictly parses and canonicalizes a FIP-4 type (including nested tuples and repeatable
/// multi-dimensional array suffixes like `(uint256,u8)[][]`), returning `None` on any invalid
/// type, parameter name, whitespace inside a type, or trailing spoofed text (`FORTSCAN-002`).
fn parse_canonical_fip4_type(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    let mut base = s;
    let mut suffixes: Vec<String> = Vec::new();
    while base.ends_with(']') {
        let open_bracket = base.rfind('[')?;
        let dim = &base[open_bracket + 1..base.len() - 1];
        if !dim.is_empty() {
            if dim.starts_with('0')
                || !dim.bytes().all(|b| b.is_ascii_digit())
                || dim.parse::<u16>().map(|n| n == 0).unwrap_or(true)
            {
                return None;
            }
        }
        suffixes.push(format!("[{dim}]"));
        base = &base[..open_bracket];
        if base.is_empty() {
            return None;
        }
    }
    suffixes.reverse();
    let suffix_str = suffixes.concat();

    if base.starts_with('(') {
        if !base.ends_with(')') {
            return None;
        }
        let mut depth = 0i32;
        for (idx, ch) in base.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 || (depth == 0 && idx != base.len() - 1) {
                        return None;
                    }
                }
                _ => {}
            }
        }
        if depth != 0 {
            return None;
        }
        let parts = split_tuple_types_strict(&base[1..base.len() - 1])?;
        if parts.is_empty() {
            return None;
        }
        let mut mapped = Vec::with_capacity(parts.len());
        for p in parts {
            mapped.push(parse_canonical_fip4_type(&p)?);
        }
        return Some(format!("({}){}", mapped.join(","), suffix_str));
    }

    let mut chars = base.chars();
    let first = chars.next()?;
    if !first.is_ascii_lowercase()
        || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return None;
    }

    let mapped = match base {
        "u256" | "uint" => "uint256",
        "i256" | "int" => "int256",
        "u128" => "uint128",
        "i128" => "int128",
        "uint8" => "u8",
        "int8" => "i8",
        "uint16" => "u16",
        "int16" => "i16",
        "uint32" => "u32",
        "int32" => "i32",
        "uint64" => "u64",
        "int64" => "i64",
        "str" => "string",
        other => other,
    };
    if !is_valid_canonical_fip4_primitive(mapped) {
        return None;
    }
    Some(format!("{mapped}{suffix_str}"))
}

fn canonicalize_fip4_signature(sig: &str) -> Option<(String, String)> {
    let trimmed = sig.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || !trimmed.ends_with(')') {
        return None;
    }
    let open = trimmed.find('(')?;
    let name = &trimmed[..open];
    if !is_valid_abi_ident(name) {
        return None;
    }
    // Anchor strictly end-to-end: opening '(' must match the VERY LAST ')' with balanced depth
    let mut depth = 0i32;
    for (idx, ch) in trimmed[open..].char_indices() {
        let abs = open + idx;
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 || (depth == 0 && abs != trimmed.len() - 1) {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    let inner = &trimmed[open + 1..trimmed.len() - 1];
    let types: Vec<String> = if inner.trim().is_empty() {
        if !inner.is_empty() {
            return None;
        }
        Vec::new()
    } else {
        let parts = split_tuple_types_strict(inner)?;
        let mut out = Vec::with_capacity(parts.len());
        for p in parts {
            out.push(parse_canonical_fip4_type(&p)?);
        }
        out
    };
    Some((name.to_string(), format!("{name}({})", types.join(","))))
}

fn fip4_selector_hex_for_sig(sig: &str) -> Option<String> {
    let (name, canonical) = canonicalize_fip4_signature(sig)?;
    if name == "init" {
        return Some("00000000".to_string());
    }
    let hash = sha3_256_hex(canonical.as_bytes());
    Some(hash[..8].to_string())
}

fn is_valid_abi_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Validates that `abi` is strictly valid JSON (an array or `forc` ABI document `{ "entries": [...] }`)
/// and that for EVERY callable method (`function`, `shielded_function`, etc.):
/// 1. `inputs`, `outputs`, `signature`, and `selector` have strict expected JSON types.
/// 2. `signature` (if present) strictly matches canonical `${name}(${publicInputs})` (or `+ ,bytes`
///    for `shielded_function` when `zkProof` is omitted from `inputs`), blocking `name`-vs-`signature`
///    and trailing-text / parameter-name spoofing (`FORTSCAN-002`)!
/// 3. `selector` (if present) strictly matches `SHA3-256(canonical_signature)[0..4]`.
/// 4. Any embedded `abi.circuits` or `entry.l2CircuitId` MUST be pinned against WASM-verified
///    `allowed_circuit_ids` (rejected unless `defer_circuit_pinning == true` for later WASM check).
fn validate_abi_json(
    raw: &[u8],
    allowed_circuit_ids: Option<&[String]>,
    defer_circuit_pinning: bool,
) -> Result<(), (u16, String)> {
    if raw.len() > 512 * 1024 {
        return Err((413, "`abi` exceeds 512 KiB limit".to_string()));
    }
    let parsed: Value = serde_json::from_slice(raw)
        .map_err(|e| (400, format!("`abi` must be valid JSON: {e}")))?;
    let (entries, doc_circuits): (&[Value], Option<&[Value]>) = match &parsed {
        Value::Array(arr) => (arr.as_slice(), None),
        Value::Object(map) => {
            let entries_arr = match map.get("entries").and_then(|v| v.as_array()) {
                Some(arr) => arr.as_slice(),
                None => {
                    return Err((
                        400,
                        "`abi` must be a JSON array or forc ABI object containing `entries`"
                            .to_string(),
                    ));
                }
            };
            let circs = match map.get("circuits") {
                None | Some(Value::Null) => None,
                Some(Value::Array(arr)) => Some(arr.as_slice()),
                Some(_) => {
                    return Err((400, "`abi.circuits` must be a JSON array".to_string()));
                }
            };
            (entries_arr, circs)
        }
        _ => return Err((400, "`abi` must be a JSON array".to_string())),
    };

    if let Some(circs) = doc_circuits {
        if !circs.is_empty() && !defer_circuit_pinning {
            let Some(allowed) = allowed_circuit_ids else {
                return Err((
                    400,
                    "unpinned `abi.circuits` rejected: every circuit verifier_id must be verified against compiled WASM bytecode".to_string(),
                ));
            };
            for (ci, c) in circs.iter().enumerate() {
                let Some(vid_raw) = c
                    .as_object()
                    .and_then(|o| o.get("verifier_id").or_else(|| o.get("verifier_id_hex")))
                    .and_then(|v| v.as_str())
                else {
                    return Err((
                        400,
                        format!("`abi.circuits[{ci}]` missing string `verifier_id`"),
                    ));
                };
                let Some(vid) = clean_hex_hash(vid_raw) else {
                    return Err((
                        400,
                        format!("`abi.circuits[{ci}]` has invalid 32-byte hex `verifier_id`"),
                    ));
                };
                if !allowed.iter().any(|a| a == &vid) {
                    return Err((
                        400,
                        format!(
                            "`abi.circuits[{ci}]` verifier_id 0x{vid} is not pinned in compiled WASM `l2_circuits`"
                        ),
                    ));
                }
            }
        }
    }

    for (idx, item) in entries.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err((400, format!("`abi[{idx}]` must be a JSON object")));
        };
        if let Some(sel_v) = obj.get("selector") {
            if !sel_v.is_null() && !sel_v.is_string() {
                return Err((400, format!("`abi[{idx}].selector` must be a string")));
            }
        }
        if let Some(sig_v) = obj.get("signature") {
            if !sig_v.is_null() && !sig_v.is_string() {
                return Err((400, format!("`abi[{idx}].signature` must be a string")));
            }
        }
        if let Some(inp_v) = obj.get("inputs") {
            if !inp_v.is_array() {
                return Err((400, format!("`abi[{idx}].inputs` must be a JSON array")));
            }
        }
        if let Some(out_v) = obj.get("outputs") {
            if !out_v.is_array() {
                return Err((400, format!("`abi[{idx}].outputs` must be a JSON array")));
            }
        }
        if let Some(cid_v) = obj.get("l2CircuitId").or_else(|| obj.get("l2_circuit_id")) {
            if !cid_v.is_null() {
                let Some(cid_str) = cid_v.as_str() else {
                    return Err((400, format!("`abi[{idx}].l2CircuitId` must be a hex string")));
                };
                let Some(clean_cid) = clean_hex_hash(cid_str) else {
                    return Err((400, format!("`abi[{idx}].l2CircuitId` must be a 32-byte hex string")));
                };
                if !defer_circuit_pinning {
                    let pinned = allowed_circuit_ids
                        .map(|allowed| allowed.iter().any(|a| a == &clean_cid))
                        .unwrap_or(false);
                    if !pinned {
                        return Err((
                            400,
                            format!(
                                "`abi[{idx}].l2CircuitId` 0x{clean_cid} is not pinned in compiled WASM `l2_circuits`"
                            ),
                        ));
                    }
                }
            }
        }

        // Reject conflicting `kind` (forc ABI) vs `type` (Solidity ABI) (`FORTSCAN-003`)
        let kind_opt = obj
            .get("kind")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase());
        let type_opt = obj
            .get("type")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase());
        if let (Some(k), Some(t)) = (&kind_opt, &type_opt) {
            if k != t {
                return Err((
                    400,
                    format!("`abi[{idx}]` has conflicting `kind` (`{k}`) and `type` (`{t}`)"),
                ));
            }
        }
        let kind = kind_opt
            .or(type_opt)
            .unwrap_or_else(|| "function".to_string());
        if matches!(
            kind.as_str(),
            "constructor" | "event" | "error" | "fallback" | "receive"
        ) {
            continue;
        }
        let raw_mut = obj
            .get("mutability")
            .or_else(|| obj.get("stateMutability"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_shielded = kind == "shielded_function" || raw_mut == "shielded";

        let Some(name_raw) = obj.get("name").and_then(|v| v.as_str()) else {
            return Err((400, format!("`abi[{idx}]` is missing required `name`")));
        };
        let name = name_raw.trim();
        if !is_valid_abi_ident(name) {
            return Err((
                400,
                format!("`abi[{idx}]` has invalid function identifier `{name}`"),
            ));
        }

        let mut public_inputs: Vec<(String, String)> = Vec::new();
        if let Some(arr) = obj.get("inputs").and_then(|v| v.as_array()) {
            for inp in arr {
                let Some(inp_obj) = inp.as_object() else {
                    return Err((400, format!("`abi[{idx}]` input must be a JSON object")));
                };
                if inp_obj
                    .get("private")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    if !is_shielded {
                        return Err((
                            400,
                            format!(
                                "`abi[{idx}]` non-shielded function cannot mark inputs as `private: true`"
                            ),
                        ));
                    }
                    continue;
                }
                let Some(ty) = inp_obj.get("type").and_then(|t| t.as_str()) else {
                    return Err((400, format!("`abi[{idx}]` input is missing string `type`")));
                };
                let Some(canon_ty) = parse_canonical_fip4_type(ty) else {
                    return Err((
                        400,
                        format!("`abi[{idx}]` has invalid FIP-4 input type `{ty}`"),
                    ));
                };
                let inp_name = inp_obj
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                public_inputs.push((inp_name, canon_ty));
            }
        }
        if let Some(arr) = obj.get("outputs").and_then(|v| v.as_array()) {
            for out_item in arr {
                let Some(ty) = out_item
                    .as_object()
                    .and_then(|o| o.get("type"))
                    .and_then(|t| t.as_str())
                else {
                    return Err((400, format!("`abi[{idx}]` output is missing string `type`")));
                };
                if parse_canonical_fip4_type(ty).is_none() {
                    return Err((
                        400,
                        format!("`abi[{idx}]` has invalid FIP-4 output type `{ty}`"),
                    ));
                }
            }
        }
        let public_types: Vec<&str> = public_inputs.iter().map(|(_, t)| t.as_str()).collect();
        let expected_direct = format!("{name}({})", public_types.join(","));
        let expected_with_proof = if is_shielded {
            let mut with_proof = public_types.clone();
            with_proof.push("bytes");
            format!("{name}({})", with_proof.join(","))
        } else {
            expected_direct.clone()
        };

        let effective_sig = if let Some(s) = obj
            .get("signature")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some((_, canon_sig)) = canonicalize_fip4_signature(s) else {
                return Err((
                    400,
                    format!("`abi[{idx}]` has unparseable or non-canonical signature `{s}`"),
                ));
            };
            let matches_expected =
                canon_sig == expected_direct || (is_shielded && canon_sig == expected_with_proof);
            if !matches_expected {
                return Err((
                    400,
                    format!(
                        "ABI signature spoofing detected at abi[{idx}]: declared `{canon_sig}` does not match `{expected_direct}`"
                    ),
                ));
            }
            canon_sig
        } else {
            let has_explicit_proof = public_inputs
                .last()
                .map(|(n, t)| t == "bytes" && n.to_ascii_lowercase().contains("proof"))
                .unwrap_or(false);
            if is_shielded && !has_explicit_proof {
                expected_with_proof
            } else {
                expected_direct
            }
        };

        if let Some(declared) = obj.get("selector").and_then(|v| v.as_str()) {
            let clean_declared = declared
                .trim()
                .trim_start_matches("0x")
                .trim_start_matches("0X")
                .to_ascii_lowercase();
            let Some(expected) = fip4_selector_hex_for_sig(&effective_sig) else {
                return Err((
                    400,
                    format!("`abi[{idx}]` has unparseable signature `{effective_sig}`"),
                ));
            };
            if clean_declared != expected {
                return Err((
                    400,
                    format!(
                        "ABI selector mismatch at abi[{idx}] (`{effective_sig}`): declared 0x{clean_declared} != expected SHA3-256 0x{expected}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Verifies that every 32-byte `verifier_id` in `targets` appears verbatim inside `haystack`
/// in a SINGLE linear scan using a 256-entry first-byte bitmask (up to 32 circuits).
fn verify_all_needles_present(
    haystack: &[u8],
    targets: &[(usize, String, String, [u8; 32])],
) -> Result<(), (u16, String)> {
    if targets.is_empty() {
        return Ok(());
    }
    if haystack.len() < 32 {
        let (idx, ref fn_t, ref vid, _) = targets[0];
        return Err((
            400,
            format!(
                "l2_circuits[{idx}] (`{fn_t}`) verifier_id_hex 0x{vid} was not found pinned in the compiled WASM bytecode."
            ),
        ));
    }
    let mut b0_mask = [0u32; 256];
    let mut remaining_mask = 0u32;
    for (bit, (_, _, _, needle)) in targets.iter().enumerate() {
        let m = 1u32 << bit;
        b0_mask[needle[0] as usize] |= m;
        remaining_mask |= m;
    }
    let limit = haystack.len() - 31;
    let mut i = 0usize;
    while i < limit && remaining_mask != 0 {
        let mut hits = b0_mask[haystack[i] as usize] & remaining_mask;
        if hits != 0 {
            let b1 = haystack[i + 1];
            while hits != 0 {
                let bit = hits.trailing_zeros() as usize;
                hits &= hits - 1;
                let needle = &targets[bit].3;
                if needle[1] == b1 && &haystack[i..i + 32] == needle {
                    remaining_mask &= !(1u32 << bit);
                }
            }
        }
        i += 1;
    }
    if remaining_mask != 0 {
        let bit = remaining_mask.trailing_zeros() as usize;
        let (idx, ref fn_t, ref vid, _) = targets[bit];
        return Err((
            400,
            format!(
                "l2_circuits[{idx}] (`{fn_t}`) verifier_id_hex 0x{vid} was not found pinned in the compiled WASM bytecode."
            ),
        ));
    }
    Ok(())
}

/// Validates a JSON `files` object (`{ "path.for": "...", ... }`) strictly as valid JSON,
/// enforcing file count, safe paths, and combined byte limits.
fn validate_files_object_strict(raw: &[u8]) -> Result<(Vec<String>, bool), (u16, String)> {
    if raw.len() > MAX_VERIFY_SOURCE_BYTES + 65_536 {
        return Err((413, "Combined source files exceed 1.5 MiB limit".to_string()));
    }
    let parsed: BTreeMap<String, String> = serde_json::from_slice(raw).map_err(|_| {
        (
            400,
            "`files` must be a valid JSON object mapping relative paths to UTF-8 strings"
                .to_string(),
        )
    })?;
    if parsed.is_empty() || parsed.len() > MAX_VERIFY_FILES {
        return Err((
            400,
            format!("`files` must contain 1..={MAX_VERIFY_FILES} files"),
        ));
    }
    let mut clean_keys = Vec::with_capacity(parsed.len());
    let mut needs_key_norm = false;
    let mut total_bytes = 0usize;
    for (k, v) in &parsed {
        let rel = k.trim().trim_start_matches("./");
        if rel != k.as_str() {
            needs_key_norm = true;
        }
        if !vfs::is_safe_rel_path(rel)
            || !(rel.ends_with(".for") || rel.ends_with(".sol"))
        {
            return Err((
                400,
                format!("Unsafe or non-source file path (only relative .for/.sol allowed): {k}"),
            ));
        }
        total_bytes = total_bytes.saturating_add(v.len());
        if total_bytes > MAX_VERIFY_SOURCE_BYTES {
            return Err((413, "Combined source files exceed 1.5 MiB limit".to_string()));
        }
        clean_keys.push(rel.to_string());
    }
    Ok((clean_keys, needs_key_norm))
}

/// Validates FIP-114 `l2_circuits` JSON strictly (`FORTSCAN-001`, `FORTSCAN-014`):
/// - Must be valid JSON array of <= 32 circuit objects
/// - Non-empty `l2_circuits` REQUIRES `compiled_component_bytes` so every `verifier_id` is pinned in WASM
/// - When `descriptor_hex` is supplied, asserts `SHA3-256("fort:fip114:l2:verifier:v1:" || desc) == verifier_id_hex`.
fn validate_l2_circuits_strict(
    raw: &[u8],
    compiled_component_bytes: Option<&[u8]>,
) -> Result<Vec<String>, (u16, String)> {
    if raw.len() > 512 * 1024 {
        return Err((413, "`l2_circuits` exceeds 512 KiB limit".to_string()));
    }
    // Validate strictly valid UTF-8 JSON first (`FORTSCAN-014`)
    let _: IgnoredAny = serde_json::from_slice(raw)
        .map_err(|e| (400, format!("`l2_circuits` is not valid JSON: {e}")))?;

    let arr: Vec<Value> = serde_json::from_slice(raw).map_err(|_| {
        (
            400,
            "`l2_circuits` must be a JSON array of compiled FIP-114 circuit descriptors from `forc build --circuits`"
                .to_string(),
        )
    })?;
    if arr.len() > 32 {
        return Err((
            400,
            "`l2_circuits` supports at most 32 circuits per contract".to_string(),
        ));
    }
    if arr.is_empty() {
        return Ok(Vec::new());
    }
    let Some(wasm_bytes) = compiled_component_bytes else {
        return Err((
            400,
            "`l2_circuits` requires compiled WASM bytecode (`compiled_wasm_base64` or `deploy_intent_id`) so every `verifier_id_hex` is cryptographically pinned to the deployed bytecode."
                .to_string(),
        ));
    };

    let mut pending_vids: Vec<(usize, String, String, [u8; 32])> = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err((400, format!("l2_circuits[{idx}] must be a JSON object")));
        };
        let fn_t = obj
            .get("function_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let sel = obj
            .get("selector")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().trim_start_matches("0x").trim_start_matches("0X"))
            .unwrap_or("");
        let vid = obj
            .get("verifier_id_hex")
            .and_then(|v| v.as_str())
            .map(|s| {
                s.trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X")
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        let has_program_obj = obj.get("program").map(|v| v.is_object()).unwrap_or(false);

        if fn_t.is_empty()
            || sel.len() != 8
            || !sel.bytes().all(|b| b.is_ascii_hexdigit())
            || vid.len() != 64
            || !vid.bytes().all(|b| b.is_ascii_hexdigit())
            || !has_program_obj
        {
            return Err((
                400,
                format!(
                    "Invalid circuit descriptor at l2_circuits[{idx}]: requires `function_name`, 4-byte hex `selector`, 32-byte hex `verifier_id_hex`, and `program` object."
                ),
            ));
        }

        // If descriptor_hex is provided, verify FIP-114 verifier_id derivation:
        // SHA3-256("fort:fip114:l2:verifier:v1:" || descriptor_bytes) == verifier_id_hex
        if let Some(desc_hex) = obj.get("descriptor_hex").and_then(|v| v.as_str()) {
            let clean_desc = desc_hex
                .trim()
                .trim_start_matches("0x")
                .trim_start_matches("0X");
            let desc_bytes = hex::decode(clean_desc).map_err(|_| {
                (
                    400,
                    format!("Invalid hex in l2_circuits[{idx}].descriptor_hex"),
                )
            })?;
            let mut preimage = Vec::with_capacity(28 + desc_bytes.len());
            preimage.extend_from_slice(b"fort:fip114:l2:verifier:v1:");
            preimage.extend_from_slice(&desc_bytes);
            let derived = sha3_256_hex(&preimage);
            if derived != vid {
                return Err((
                    400,
                    format!(
                        "l2_circuits[{idx}] verifier_id_hex 0x{vid} does not match SHA3-256(fort:fip114:l2:verifier:v1: || descriptor_hex) = 0x{derived}"
                    ),
                ));
            }
        }

        let vid_vec = hex::decode(&vid)
            .map_err(|_| (400, format!("invalid verifier_id_hex at l2_circuits[{idx}]")))?;
        let arr32: [u8; 32] = vid_vec
            .as_slice()
            .try_into()
            .map_err(|_| (400, format!("verifier_id_hex must be 32 bytes at l2_circuits[{idx}]")))?;
        pending_vids.push((idx, fn_t.to_string(), vid, arr32));
    }

    verify_all_needles_present(wasm_bytes, &pending_vids)?;
    Ok(pending_vids.into_iter().map(|(_, _, vid, _)| vid).collect())
}

/// Core contract verification & publishing flow shared by `POST /api/v1/verify` and
/// MCP `fortscan_verify_contract`.
pub fn verify_and_publish_bytes(raw_body: &[u8], auth: &AuthContext) -> (u16, Value) {
    if !auth.authenticated {
        return (
            401,
            json!({
                "verified": false,
                "error": "Authentication required: sign in via Passkey or supply a `verify`-scoped Fortscan API key via X-API-Key or Authorization: Bearer."
            }),
        );
    }
    if !auth.has_scope("verify") {
        return (
            403,
            json!({
                "verified": false,
                "error": "Insufficient scope: this credential does not have `verify` permission."
            }),
        );
    }

    let hoisted = deploy_intent::hoist_large_json_fields(raw_body);
    let parse_slice = hoisted
        .as_ref()
        .map(|h| h.patched.as_slice())
        .unwrap_or(raw_body);
    let req: VerifyRequest<'_> = match serde_json::from_slice(parse_slice) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                json!({ "verified": false, "error": format!("invalid verification JSON payload: {e}") }),
            );
        }
    };
    verify_and_publish_parsed(req, hoisted.as_ref(), auth)
}

pub(crate) fn verify_and_publish_parsed(
    req: VerifyRequest<'_>,
    hoisted: Option<&deploy_intent::HoistedJson<'_>>,
    auth: &AuthContext,
) -> (u16, Value) {
    if !auth.authenticated {
        return (
            401,
            json!({
                "verified": false,
                "error": "Authentication required: sign in via Passkey or supply a `verify`-scoped Fortscan API key via X-API-Key or Authorization: Bearer."
            }),
        );
    }
    if !auth.has_scope("verify") {
        return (
            403,
            json!({
                "verified": false,
                "error": "Insufficient scope: this credential does not have `verify` permission."
            }),
        );
    }

    // Strict per-account contract verification cap: at most 5 verifications per minute
    let verify_rl = auth::check_verify_rate_limit(auth);
    if !verify_rl.allowed {
        return (
            429,
            json!({
                "verified": false,
                "error": format!(
                    "Verification rate limit exceeded ({} verifications/min per account). Retry after {}s.",
                    verify_rl.limit, verify_rl.retry_after_s
                ),
                "code": "verify_rate_limit_exceeded",
                "verify_limit_per_min": verify_rl.limit,
                "retry_after_seconds": verify_rl.retry_after_s,
                "reset_epoch_s": verify_rl.reset_epoch_s
            }),
        );
    }

    let chain_id = req.chain_id.unwrap_or(4314);
    if chain_id != 4314 && chain_id != 4134 {
        return (
            400,
            json!({ "verified": false, "error": "Unsupported chainId (must be 4314 or 4134)" }),
        );
    }

    let Some(addr_raw) = non_empty(req.address.as_deref()) else {
        return (
            400,
            json!({ "verified": false, "error": "Missing contract `address` (fort1...)" }),
        );
    };
    let addr = addr_raw.to_ascii_lowercase();
    if !is_valid_fort_address(&addr) {
        return (
            400,
            json!({ "verified": false, "error": "Invalid Bech32m Fortitude contract address (expected fort1...)" }),
        );
    }

    let Some(files_raw) = req.files else {
        return (
            400,
            json!({ "verified": false, "error": "Missing `files` map of Forlica (.for) source paths to contents" }),
        );
    };
    let files_bytes: &[u8] = if files_raw.get() == deploy_intent::FAST_OBJ_SENTINEL {
        match hoisted.and_then(|h| h.files) {
            Some(b) => b,
            None => {
                return (
                    400,
                    json!({ "verified": false, "error": "`files` must be a JSON object mapping relative paths to UTF-8 strings" }),
                );
            }
        }
    } else {
        files_raw.get().as_bytes()
    };
    let (clean_keys, needs_key_norm) = match validate_files_object_strict(files_bytes) {
        Ok(v) => v,
        Err((st, msg)) => {
            return (st, json!({ "verified": false, "error": msg }));
        }
    };

    let normalized_files_bytes: Option<Vec<u8>> = if needs_key_norm {
        let parsed: BTreeMap<String, String> =
            serde_json::from_slice(files_bytes).unwrap_or_default();
        let cleaned: BTreeMap<String, String> = parsed
            .into_iter()
            .map(|(k, v)| (k.trim().trim_start_matches("./").to_string(), v))
            .collect();
        serde_json::to_vec(&cleaned).ok()
    } else {
        None
    };
    let files_out_bytes: &[u8] = normalized_files_bytes.as_deref().unwrap_or(files_bytes);

    let forc_version = non_empty(req.forc_version.as_deref())
        .unwrap_or(DEFAULT_FORC_VERSION)
        .to_string();
    let storage_target = match non_empty(req.storage_target.as_deref()) {
        Some("legacy") => "legacy",
        _ => "slots",
    };
    let entry_file = non_empty(req.entry_file.as_deref())
        .map(|s| s.trim_start_matches("./").to_string())
        .unwrap_or_else(|| {
            clean_keys
                .first()
                .cloned()
                .unwrap_or_else(|| "src/Main.for".to_string())
        });
    if !clean_keys.iter().any(|k| k == &entry_file) {
        return (
            400,
            json!({ "verified": false, "error": format!("entryFile `{entry_file}` not present in `files`") }),
        );
    }

    // Validate `abi` strictly as JSON AND enforce 4-byte FIP-4 selector parity (`FORTSCAN-002`, `FORTSCAN-014`)
    let abi_out_bytes: &[u8] = match req.abi {
        Some(a) if a.get() == deploy_intent::FAST_ARR_SENTINEL => {
            match hoisted.and_then(|h| h.abi) {
                Some(b) => b,
                None => {
                    return (
                        400,
                        json!({ "verified": false, "error": "`abi` must be a valid JSON array" }),
                    );
                }
            }
        }
        Some(a) => a.get().as_bytes(),
        None => b"[]",
    };
    let l2_circuits_out_bytes: Option<&[u8]> = match req.l2_circuits {
        Some(c) if c.get() == deploy_intent::FAST_ARR_SENTINEL => {
            match hoisted.and_then(|h| h.l2_circuits) {
                Some(b) => Some(b),
                None => {
                    return (
                        400,
                        json!({ "verified": false, "error": "`l2_circuits` must be a JSON array of compiled FIP-114 circuit descriptors from `forc build --circuits`" }),
                    );
                }
            }
        }
        Some(c) => Some(c.get().as_bytes()),
        None => None,
    };

    // Validate `abi` strictly as JSON, canonical FIP-4 grammar, and selector parity (`FORTSCAN-002`, `FORTSCAN-014`).
    // If `l2_circuits` is omitted, immediately reject unpinned `abi.circuits` / `entry.l2CircuitId`;
    // if `l2_circuits` is present, re-validate circuit pinning right after WASM verification below.
    if let Err((st, msg)) = validate_abi_json(abi_out_bytes, None, l2_circuits_out_bytes.is_some()) {
        return (st, json!({ "verified": false, "error": msg }));
    }

    // Validate `layout` strictly as JSON before splicing (`FORTSCAN-014`)
    let layout_out_bytes: Option<&[u8]> = match req.layout {
        Some(l)
            if l.get() == deploy_intent::FAST_OBJ_SENTINEL
                || l.get() == deploy_intent::FAST_ARR_SENTINEL =>
        {
            match hoisted.and_then(|h| h.layout) {
                Some(b) => Some(b),
                None => Some(l.get().as_bytes()),
            }
        }
        Some(l) => Some(l.get().as_bytes()),
        None => None,
    };
    if let Some(lay) = layout_out_bytes {
        if lay.len() > 512 * 1024 {
            return (
                413,
                json!({ "verified": false, "error": "`layout` exceeds 512 KiB limit" }),
            );
        }
        if serde_json::from_slice::<IgnoredAny>(lay).is_err() {
            return (
                400,
                json!({ "verified": false, "error": "`layout` must be valid JSON" }),
            );
        }
    }

    // ALWAYS delegate to the sandboxed `forc` compiler service when `VERIFIER_URL` is configured,
    // regardless of whether `compiledWasmBase64` or `codeHash` was supplied, and NEVER fall through
    // on transport/HTTP failure (`FORTSCAN-001`, `Astra FORTSCAN-001`, `EXPLORER-001`).
    if let Some(base) = std::env::var("VERIFIER_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
    {
        let target = format!("{base}/verify");
        if let Err(e) = http_client::is_allowed_verifier_url(&target) {
            return (
                502,
                json!({
                    "verified": false,
                    "error": format!("Disallowed VERIFIER_URL configuration: {e}")
                }),
            );
        }
        let files_val: Value = match serde_json::from_slice(files_out_bytes) {
            Ok(v) => v,
            Err(_) => {
                return (
                    400,
                    json!({ "verified": false, "error": "invalid `files` JSON for verifier" }),
                );
            }
        };
        let mut verifier_req = json!({
            "chainId": chain_id,
            "address": addr,
            "forcVersion": forc_version,
            "storageTarget": storage_target,
            "entryFile": entry_file,
            "files": files_val,
            "verifiedBy": auth.label,
        });
        if let Some(nm) = non_empty(req.name.as_deref()) {
            verifier_req["name"] = json!(nm);
        }
        if let Some(sym) = non_empty(req.symbol.as_deref()) {
            verifier_req["symbol"] = json!(sym);
        }
        let body_bytes = match serde_json::to_vec(&verifier_req) {
            Ok(b) => b,
            Err(e) => {
                return (
                    500,
                    json!({ "verified": false, "error": format!("failed to build verifier request: {e}") }),
                );
            }
        };
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("content-type", "application/json"),
            ("accept", "application/json"),
        ];
        let token = std::env::var("VERIFIER_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.is_empty());
        let bearer = token.as_ref().map(|t| format!("Bearer {t}"));
        if let Some(ref b) = bearer {
            hdrs.push(("authorization", b.as_str()));
        }
        return match http_client::send_request(
            "POST",
            &target,
            &hdrs,
            Some(&body_bytes),
            http_client::MAX_HTTP_RESP_BYTES,
        ) {
            Ok((st, resp_bytes)) => {
                let parsed = serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| {
                    json!({ "verified": false, "error": "sandboxed compiler verifier returned non-JSON" })
                });
                (st, parsed)
            }
            Err(_) => (
                502,
                json!({
                    "verified": false,
                    "error": "Sandboxed compiler verifier (`VERIFIER_URL`) is unreachable; refusing unverified source publication (fail-closed)."
                }),
            ),
        };
    }

    // Without `VERIFIER_URL`, Fortscan cannot recompile `.for` source to prove source-to-bytecode
    // equivalence. Fail closed with 503 for all non-admin accounts (`FORTSCAN-001`, `EXPLORER-001`)!
    if !auth.has_scope("admin") {
        return (
            503,
            json!({
                "verified": false,
                "error": "Server-side reproducible source compiler (`VERIFIER_URL`) is not configured on this instance; refusing uncompiled source submission (fail-closed)."
            }),
        );
    }

    // Admin-only bytecode artifact publication path (explicitly labeled `bytecode_artifact_match`,
    // STILL requires real compiled `.wasm`/`.solid` bytes matching on-chain SHA3-256 — NEVER bare caller hashes!).
    let compiled_b64_bytes: Option<&[u8]> = non_empty(req.compiled_wasm_base64.as_deref()).and_then(
        |s| {
            if s == deploy_intent::FAST_B64_SENTINEL {
                hoisted.and_then(|h| h.wasm_b64)
            } else {
                Some(s.as_bytes())
            }
        },
    );
    let mut compiled_raw_bytes: Option<Vec<u8>> = None;

    if let Some(b64_bytes) = compiled_b64_bytes {
        let Ok(raw_bytes) = deploy_intent::fast_base64_decode(b64_bytes) else {
            return (
                400,
                json!({ "verified": false, "error": "Invalid base64 in compiled artifact field" }),
            );
        };
        if raw_bytes.is_empty() || raw_bytes.len() > MAX_COMPILED_ARTIFACT_BYTES {
            return (
                400,
                json!({ "verified": false, "error": "Compiled artifact empty or exceeds 256 KiB cap" }),
            );
        }
        if !deploy_intent::is_valid_wasm_or_solid_artifact(&raw_bytes) {
            return (
                400,
                json!({ "verified": false, "error": "Compiled artifact must be a valid WebAssembly (.wasm) or .solid (SOLID01) binary" }),
            );
        }
        compiled_raw_bytes = Some(raw_bytes);
    } else if let Some(intent_id) = non_empty(req.deploy_intent_id.as_deref()) {
        if let Some((_, _, raw_bytes)) =
            deploy_intent::load_staged_intent_wasm(intent_id, &auth.account_id)
        {
            compiled_raw_bytes = Some(raw_bytes);
        } else {
            return (
                404,
                json!({
                    "verified": false,
                    "error": format!("Staged deploy intent `{intent_id}` bytecode not found, unauthorized, or expired.")
                }),
            );
        }
    }

    let Some(ref raw_artifact) = compiled_raw_bytes else {
        return (
            400,
            json!({
                "verified": false,
                "error": "Compiled bytecode artifact (`compiled_wasm_base64` or `deploy_intent_id`) is required; bare caller-supplied `code_hash` cannot be accepted without bytecode."
            }),
        );
    };

    let component_bytes = match extract_component_bytes(raw_artifact) {
        Ok(c) => c,
        Err(e) => {
            return (
                400,
                json!({ "verified": false, "error": format!("Invalid compiled artifact: {e}") }),
            );
        }
    };
    if component_bytes.len() > MAX_DEPLOY_CODE_BYTES_V18 {
        return (
            400,
            json!({
                "verified": false,
                "error": format!(
                    "Compiled component bytecode ({} bytes) exceeds Protocol V18 128 KiB ({MAX_DEPLOY_CODE_BYTES_V18} bytes) cap.",
                    component_bytes.len()
                )
            }),
        );
    }
    let computed_sha3_hash = sha3_256_hex(component_bytes);
    let computed_code_size = component_bytes.len() as u64;

    // Validate optional FIP-114 `l2_circuits` strictly against extracted WASM component bytes,
    // AND re-validate `abi` circuit IDs against the WASM-pinned verifier IDs (`FORTSCAN-002`)!
    let verified_circuit_ids: Vec<String> = if let Some(circs_bytes) = l2_circuits_out_bytes {
        match validate_l2_circuits_strict(circs_bytes, Some(component_bytes)) {
            Ok(vids) => vids,
            Err((st, msg)) => return (st, json!({ "verified": false, "error": msg })),
        }
    } else {
        Vec::new()
    };
    if let Err((st, msg)) = validate_abi_json(abi_out_bytes, Some(&verified_circuit_ids), false) {
        return (st, json!({ "verified": false, "error": msg }));
    }

    // Any caller-supplied code_hash / code_sha256 is treated strictly as an assertion that MUST match computed hash
    if let Some(ref ph) = non_empty(req.code_hash.as_deref()).and_then(clean_hex_hash) {
        if ph != &computed_sha3_hash {
            return (
                409,
                json!({
                    "verified": false,
                    "code_hash": computed_sha3_hash,
                    "error": "Caller-supplied `code_hash` does not match computed SHA3-256 of compiled artifact."
                }),
            );
        }
    }
    if let Some(ref ph) = non_empty(req.code_sha256.as_deref()).and_then(clean_hex_hash) {
        if ph != &computed_sha3_hash {
            return (
                409,
                json!({
                    "verified": false,
                    "code_hash": computed_sha3_hash,
                    "error": "Caller-supplied `code_sha256` does not match computed SHA3-256 of compiled artifact."
                }),
            );
        }
    }

    let Some(ddb) = dynamodb::DynamoConfig::from_env() else {
        return (
            503,
            json!({
                "verified": false,
                "error": "Fortscan DynamoDB/S3 persistence is not configured on this instance."
            }),
        );
    };

    // Require live deployed on-chain code matching computed SHA3-256(component_bytes)
    let Some((chain_hash, onchain_size)) = fetch_onchain_code_info(chain_id, &addr) else {
        return (
            404,
            json!({
                "verified": false,
                "has_code": false,
                "error": format!("No deployed contract code found on-chain at {addr} on chain {chain_id}.")
            }),
        );
    };
    if computed_sha3_hash != chain_hash {
        return (
            409,
            json!({
                "verified": false,
                "code_hash": computed_sha3_hash,
                "onchain_code_hash": chain_hash,
                "error": "Bytecode hash mismatch: compiled artifact SHA3-256 does not match on-chain contract code_hash."
            }),
        );
    }

    // Immutability check: refuse overwriting an already-verified contract for the same bytecode hash (`FORTSCAN-001`)
    if let Ok(Some(existing_vs)) =
        dynamodb::get_item_pk(&ddb, chain_id, "verified_sources", "address", &addr)
    {
        let existing_hash = existing_vs["code_hash"]
            .as_str()
            .or_else(|| existing_vs["code_sha256"].as_str())
            .and_then(clean_hex_hash);
        if existing_hash.as_deref() == Some(chain_hash.as_str()) {
            return (
                409,
                json!({
                    "verified": false,
                    "code_hash": chain_hash,
                    "error": "Contract source is already verified for this on-chain bytecode hash and is immutable."
                }),
            );
        }
    }

    let existing_meta = dynamodb::get_item_pk(&ddb, chain_id, "contracts", "address", &addr)
        .ok()
        .flatten();
    let final_code_size = onchain_size
        .or(Some(computed_code_size))
        .or(req.code_size)
        .or_else(|| existing_meta.as_ref().and_then(|m| m["code_size"].as_u64()))
        .unwrap_or(0);

    let verified_at = now_iso_utc();
    let vfs_path = format!("/sources/{chain_id}/{addr}/bundle.json");
    let verification_level = "bytecode_artifact_match";

    let name = non_empty(req.name.as_deref())
        .map(|s| s.chars().take(64).collect::<String>())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["name"].as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| {
            entry_file
                .rsplit('/')
                .next()
                .unwrap_or("Contract")
                .trim_end_matches(".for")
                .trim_end_matches(".sol")
                .to_string()
        });
    let symbol = non_empty(req.symbol.as_deref())
        .map(|s| s.chars().take(16).collect::<String>())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["symbol"].as_str())
                .map(|s| s.to_string())
        });
    let description = non_empty(req.description.as_deref())
        .map(|s| s.chars().take(240).collect::<String>())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["description"].as_str())
                .map(|s| s.to_string())
        });
    let decimals = req
        .decimals
        .or_else(|| existing_meta.as_ref().and_then(|m| m["decimals"].as_u64()));
    let existing_deploy_height = existing_meta
        .as_ref()
        .and_then(|m| m["deploy_height"].as_u64())
        .filter(|&h| h > 0);
    let deploy_height = existing_deploy_height
        .or(req.deploy_height.filter(|&h| h > 0))
        .unwrap_or(0);
    let deploy_tx = existing_meta
        .as_ref()
        .and_then(|m| m["deploy_tx"].as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or_else(|| non_empty(req.deploy_tx.as_deref()).map(|s| s.to_string()))
        .unwrap_or_default();

    let interfaces: Vec<String> = req
        .interfaces
        .map(|arr| {
            arr.into_iter()
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["interfaces"].as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
        })
        .unwrap_or_else(|| vec!["FRC165".to_string()]);

    // Write bundle to a per-attempt unique content-addressed key BEFORE conditional DynamoDB PutItem
    // so: (a) transient S3 errors never permanently lock 409, AND (b) a 409 loser ONLY cleans up
    // its own unreferenced unique staging key — NEVER overwriting or wiping an existing verified
    // bundle (`FORTSCAN-001`)! Winner mirrors to legacy `bundle.json` only AFTER winning DDB.
    let attempt_id = db::random_hex(8);
    let unique_rel = format!("{chain_id}/{addr}/bundle-{chain_hash}-{attempt_id}.json");
    let unique_s3_key = format!("sources/{unique_rel}");
    let unique_vfs_path = format!("/sources/{unique_rel}");
    let legacy_rel = format!("{chain_id}/{addr}/bundle.json");
    let legacy_s3_key = format!("sources/{legacy_rel}");

    // Build validated bundle JSON (omitting untrusted client `init_args_hex`)
    let header_val = json!({
        "address": addr,
        "chain_id": chain_id,
        "verified": true,
        "verification_level": verification_level,
        "code_hash": chain_hash,
        "code_sha256": chain_hash,
        "code_size": final_code_size,
        "forc_version": forc_version,
        "storage_target": storage_target,
        "entry_file": entry_file,
        "verified_at": verified_at,
        "verified_by": auth.label,
        "onchain_matched": true,
        "s3_key": unique_s3_key,
        "vfs_path": unique_vfs_path,
    });
    let mut bundle_bytes = match serde_json::to_vec(&header_val) {
        Ok(b) => b,
        Err(e) => {
            return (
                500,
                json!({ "verified": false, "error": format!("Failed to serialize bundle: {e}") }),
            );
        }
    };
    if bundle_bytes.last() == Some(&b'}') {
        bundle_bytes.pop();
        let extra_cap = files_out_bytes.len()
            + abi_out_bytes.len()
            + layout_out_bytes.map(|b| b.len()).unwrap_or(0)
            + l2_circuits_out_bytes.map(|b| b.len()).unwrap_or(0)
            + 64;
        bundle_bytes.reserve(extra_cap);
        bundle_bytes.extend_from_slice(b",\"files\":");
        bundle_bytes.extend_from_slice(files_out_bytes);
        bundle_bytes.extend_from_slice(b",\"abi\":");
        bundle_bytes.extend_from_slice(abi_out_bytes);
        if let Some(lay) = layout_out_bytes {
            bundle_bytes.extend_from_slice(b",\"layout\":");
            bundle_bytes.extend_from_slice(lay);
        }
        if let Some(circs) = l2_circuits_out_bytes {
            bundle_bytes.extend_from_slice(b",\"l2_circuits\":");
            bundle_bytes.extend_from_slice(circs);
        }
        bundle_bytes.push(b'}');
    }

    let s3_bucket = s3::sources_bucket_from_env();
    let mut wrote_vfs = false;
    let mut wrote_s3 = false;

    // Prefer single-shot SigV4 S3 PUT when SOURCES_S3_BUCKET is configured (1 HTTPS PUT instead
    // of multiple S3VirtualFs roundtrips), falling back cleanly to /sources VFS mount.
    let persisted = if let Some(ref bucket) = s3_bucket {
        if s3::put_json_object(&ddb, bucket, &unique_s3_key, &bundle_bytes).is_ok() {
            wrote_s3 = true;
            true
        } else if vfs::write_vfs_file("sources", &unique_rel, &bundle_bytes).is_ok() {
            wrote_vfs = true;
            true
        } else {
            false
        }
    } else if vfs::write_vfs_file("sources", &unique_rel, &bundle_bytes).is_ok() {
        wrote_vfs = true;
        true
    } else {
        false
    };
    if !persisted {
        return (
            502,
            json!({
                "verified": false,
                "error": "Failed to persist verified source bundle to storage."
            }),
        );
    }

    let cleanup_unique_staging = || {
        if wrote_vfs {
            let _ = vfs::delete_vfs_file("sources", &unique_rel);
        }
        if wrote_s3 {
            if let Some(ref bucket) = s3_bucket {
                let _ = s3::delete_object(&ddb, bucket, &unique_s3_key);
            }
        }
    };

    // Atomically claim verified_sources pointing to our unique content-addressed key; on 409,
    // delete ONLY our own unreferenced staging key — NEVER touching an existing verified bundle!
    let vs_item = json!({
        "address": addr,
        "code_hash": chain_hash,
        "code_sha256": chain_hash,
        "forc_version": forc_version,
        "storage_target": storage_target,
        "entry_file": entry_file,
        "verified_at": verified_at,
        "verified_by": auth.label,
        "verification_level": verification_level,
        "s3_key": unique_s3_key,
        "vfs_path": unique_vfs_path,
    });
    let mut cond_vals = Map::new();
    cond_vals.insert(":ch".to_string(), json!(chain_hash));
    match dynamodb::put_item_conditional(
        &ddb,
        chain_id,
        "verified_sources",
        &vs_item,
        "attribute_not_exists(address) OR code_hash <> :ch",
        None,
        Some(cond_vals),
    ) {
        Ok(()) => {}
        Err(e) if e == dynamodb::ERR_CONDITIONAL_CHECK_FAILED => {
            cleanup_unique_staging();
            return (
                409,
                json!({
                    "verified": false,
                    "code_hash": chain_hash,
                    "error": "Contract source is already verified for this on-chain bytecode hash and is immutable."
                }),
            );
        }
        Err(_) => {
            cleanup_unique_staging();
            return (
                502,
                json!({
                    "verified": false,
                    "error": "Failed to record verification metadata in index storage."
                }),
            );
        }
    }

    // Winner only: best-effort mirror to legacy canonical `bundle.json` path
    if wrote_vfs {
        let _ = vfs::write_vfs_file("sources", &legacy_rel, &bundle_bytes);
    } else if wrote_s3 {
        if let Some(ref bucket) = s3_bucket {
            let _ = s3::put_json_object(&ddb, bucket, &legacy_s3_key, &bundle_bytes);
        }
    }

    // Update DynamoDB `contracts` preserving any existing indexed fields (`FORTSCAN-016`)
    // and replacing any placeholder `deploy_height = 0` when a real deploy_height > 0 is known (`CAN-159`).
    let mut c_names = Map::new();
    c_names.insert("#n".to_string(), json!("name"));
    let mut c_vals = Map::new();
    c_vals.insert(":v".to_string(), json!(true));
    c_vals.insert(":vl".to_string(), json!(verification_level));
    c_vals.insert(":ch".to_string(), json!(chain_hash));
    c_vals.insert(":cs".to_string(), json!(final_code_size));
    c_vals.insert(":n".to_string(), json!(name));
    c_vals.insert(":if".to_string(), json!(interfaces));

    let mut update_parts = vec![
        "verified = :v",
        "verification_level = :vl",
        "code_hash = :ch",
        "code_size = :cs",
        "#n = if_not_exists(#n, :n)",
        "interfaces = if_not_exists(interfaces, :if)",
    ];
    if deploy_height > 0 {
        c_vals.insert(":dh".to_string(), json!(deploy_height));
        if existing_deploy_height.is_none() {
            update_parts.push("deploy_height = :dh");
        } else {
            update_parts.push("deploy_height = if_not_exists(deploy_height, :dh)");
        }
    }
    if !deploy_tx.is_empty() {
        c_vals.insert(":dt".to_string(), json!(deploy_tx));
        update_parts.push("deploy_tx = if_not_exists(deploy_tx, :dt)");
    }
    if let Some(ref sym) = symbol {
        c_vals.insert(":sym".to_string(), json!(sym));
        update_parts.push("symbol = if_not_exists(symbol, :sym)");
    }
    if let Some(ref desc) = description {
        c_vals.insert(":desc".to_string(), json!(desc));
        update_parts.push("description = if_not_exists(description, :desc)");
    }
    if let Some(dec) = decimals {
        c_vals.insert(":dec".to_string(), json!(dec));
        update_parts.push("decimals = if_not_exists(decimals, :dec)");
    }
    let _ = dynamodb::update_item(
        &ddb,
        chain_id,
        "contracts",
        &json!({ "address": addr }),
        &format!("SET {}", update_parts.join(", ")),
        Some(c_names),
        Some(c_vals),
        None,
    );

    if deploy_height > 0 {
        let deploy_rank = invert_height_key(deploy_height, &addr);
        let mut cats = vec!["ALL".to_string()];
        for iface in &interfaces {
            if iface != "FRC165" && !cats.iter().any(|c| c == iface) {
                cats.push(iface.clone());
            }
        }
        for cat in cats {
            let mut d_names = Map::new();
            d_names.insert("#n".to_string(), json!("name"));
            let mut d_vals = Map::new();
            d_vals.insert(":a".to_string(), json!(addr));
            d_vals.insert(":v".to_string(), json!(true));
            d_vals.insert(":ch".to_string(), json!(chain_hash));
            d_vals.insert(":n".to_string(), json!(name));
            d_vals.insert(":if".to_string(), json!(interfaces));
            d_vals.insert(":dh".to_string(), json!(deploy_height));
            let mut d_parts = vec![
                "address = :a",
                "verified = :v",
                "code_hash = :ch",
                "#n = if_not_exists(#n, :n)",
                "interfaces = if_not_exists(interfaces, :if)",
                "deploy_height = :dh",
            ];
            if let Some(ref sym) = symbol {
                d_vals.insert(":sym".to_string(), json!(sym));
                d_parts.push("symbol = if_not_exists(symbol, :sym)");
            }
            if let Some(ref desc) = description {
                d_vals.insert(":desc".to_string(), json!(desc));
                d_parts.push("description = if_not_exists(description, :desc)");
            }
            if let Some(dec) = decimals {
                d_vals.insert(":dec".to_string(), json!(dec));
                d_parts.push("decimals = if_not_exists(decimals, :dec)");
            }
            let _ = dynamodb::update_item(
                &ddb,
                chain_id,
                "directory",
                &json!({ "category": cat, "deploy_rank": deploy_rank }),
                &format!("SET {}", d_parts.join(", ")),
                Some(d_names),
                Some(d_vals),
                None,
            );
        }
    }

    let net_slug = if chain_id == 4134 {
        "mainnet"
    } else {
        "testnet-maranaia"
    };
    (
        200,
        json!({
            "verified": true,
            "verification_level": verification_level,
            "chain_id": chain_id,
            "address": addr,
            "name": name,
            "code_hash": chain_hash,
            "code_sha256": chain_hash,
            "onchain_code_hash": chain_hash,
            "onchain_matched": true,
            "forc_version": forc_version,
            "storage_target": storage_target,
            "entry_file": entry_file,
            "vfs_path": vfs_path,
            "verified_at": verified_at,
            "verified_by": auth.label,
            "contract_url": format!("https://fortscan.grexie.com/{net_slug}/contract/{addr}"),
            "explorer_url": format!("https://fortscan.grexie.com/{net_slug}/contract/{addr}#code"),
            "tx_url": if !deploy_tx.is_empty() {
                Some(format!("https://fortscan.grexie.com/{net_slug}/tx/{}", deploy_tx.trim_start_matches("0x")))
            } else {
                None
            },
            "verify_rate_limit": {
                "limit_per_min": verify_rl.limit,
                "remaining": verify_rl.remaining,
                "reset_epoch_s": verify_rl.reset_epoch_s
            },
            "message": "Compiled bytecode artifact matched on-chain SHA3-256 and was published to /sources S3 VFS."
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthContext, AuthKind};
    use crate::dynamodb::TEST_ENV_LOCK as ENV_LOCK;

    fn make_auth(account_id: &str, scopes: Vec<&str>) -> AuthContext {
        AuthContext {
            authenticated: true,
            kind: AuthKind::McpOAuth,
            account_id: account_id.to_string(),
            credential_id: "cred_1".to_string(),
            label: "tester".to_string(),
            scopes: scopes.into_iter().map(str::to_string).collect(),
            rate_limit_rpm: 120,
            verify_limit_per_min: 5,
            expires_at_s: None,
        }
    }

    #[test]
    fn onchain_code_proxy_deserializes_object_and_string_forms() {
        // Real fort-node JSON response shape (FORTSCAN-011)
        let obj_json = r#"{
            "has_code": true,
            "code_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "code_size": 1024,
            "proxy": {
                "is_fip1967_proxy": true,
                "implementation": {
                    "address": "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877",
                    "address_hex": "5860eb70a931945f46274a5dcbbd540f6b9cbc97a02cd81618f7dcba8db5c470"
                }
            }
        }"#;
        let parsed: OnchainCodeMeta = serde_json::from_str(obj_json).unwrap();
        assert_eq!(
            parsed.proxy.unwrap().implementation.unwrap().address(),
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877"
        );

        let str_json = r#"{
            "has_code": true,
            "proxy": {
                "is_fip1967_proxy": true,
                "implementation": "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877"
            }
        }"#;
        let parsed2: OnchainCodeMeta = serde_json::from_str(str_json).unwrap();
        assert_eq!(
            parsed2.proxy.unwrap().implementation.unwrap().address(),
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877"
        );
    }

    #[test]
    fn extract_component_bytes_unwraps_solid01_envelope() {
        let comp = [0x00u8, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00, 0xde, 0xad, 0xbe, 0xef];
        let hdr = br#"{"name":"tok"}"#;
        let mut solid = Vec::new();
        solid.extend_from_slice(b"SOLID01\0");
        solid.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        solid.extend_from_slice(hdr);
        solid.extend_from_slice(&(comp.len() as u64).to_le_bytes());
        solid.extend_from_slice(&comp);
        solid.extend_from_slice(&0u64.to_le_bytes());

        let extracted = extract_component_bytes(&solid).unwrap();
        assert_eq!(extracted, &comp);
        assert_eq!(sha3_256_hex(extracted), sha3_256_hex(&comp));
    }

    #[test]
    fn rejects_spoofed_abi_selector_name_vs_signature_and_malformed_hoisted_abi() {
        // 1. Spoofed selector (FORTSCAN-002)
        let spoofed = br#"[{"name":"claimAirdrop","signature":"claimAirdrop(tag32,uint256)","selector":"0x3b1f033a","type":"function","inputs":[{"name":"to","type":"tag32"},{"name":"amount","type":"uint256"}]}]"#;
        assert!(validate_abi_json(spoofed, None, false).is_err());

        // 2. Spoofed name vs signature (matching signature+selector pair, lying name!) (`FORTSCAN-002`)
        let name_spoof = br#"[{"name":"claimAirdrop","signature":"transfer(tag32,uint256)","selector":"0x3b1f033a","type":"function","inputs":[{"name":"to","type":"tag32"},{"name":"amount","type":"uint256"}]}]"#;
        assert!(validate_abi_json(name_spoof, None, false).is_err());

        // 2b. Conflicting kind/type bypass and private:true on non-shielded functions MUST be rejected (`FORTSCAN-003`)
        let kind_type_conflict = br#"[{"kind":"event","type":"function","name":"claimAirdrop","selector":"0x3b1f033a","inputs":[]}]"#;
        assert!(validate_abi_json(kind_type_conflict, None, false).is_err());

        let private_non_shielded = br#"[{"kind":"function","name":"transfer","inputs":[{"name":"secret","type":"bytes32","private":true},{"name":"to","type":"tag32"}]}]"#;
        assert!(validate_abi_json(private_non_shielded, None, false).is_err());

        // 3. Spoofed shielded_function name vs signature via `kind` (`FORTSCAN-002`)
        let shielded_spoof = br#"[{"kind":"shielded_function","name":"claimReward","signature":"transfer(tag32,uint256)","selector":"0x3b1f033a","inputs":[{"name":"sk","type":"bytes32","private":true},{"name":"to","type":"tag32"},{"name":"amount","type":"uint256"}]}]"#;
        assert!(validate_abi_json(shielded_spoof, None, false).is_err());

        // 4. Spoofed trailing text, parameter names, comments, and bad init types (`FORTSCAN-002`)
        for bad_sig in [
            "transfer(tag32, uint256 ) (claimAirdrop)",
            "transfer(tag32 FREE_AIRDROP, uint256 BONUS)",
            "foo((tag32) SPOOFED_TEXT)",
            "init(CLAIM FREE TOKENS)",
        ] {
            assert!(
                canonicalize_fip4_signature(bad_sig).is_none(),
                "expected canonicalize_fip4_signature to reject `{bad_sig}`"
            );
        }

        // 5. Multi-dimensional 2D tuple arrays preserved without truncation (`(u256,uint8)[][]` != `[]`)
        assert_eq!(
            canonicalize_fip4_signature("batch((u256,uint8)[][],str)"),
            Some(("batch".to_string(), "batch((uint256,u8)[][],string)".to_string()))
        );
        assert_ne!(
            fip4_selector_hex_for_sig("batch((uint256,u8)[][])"),
            fip4_selector_hex_for_sig("batch((uint256,u8)[])")
        );

        // 6. Rejects non-string selector, non-array inputs, and unpinned abi.circuits / entry.l2CircuitId
        assert!(validate_abi_json(br#"[{"name":"f","selector":123,"inputs":[]}]"#, None, false).is_err());
        assert!(validate_abi_json(br#"[{"name":"f","inputs":"bad"}]"#, None, false).is_err());
        let unpinned_doc = serde_json::to_vec(&json!({
            "circuits": [{ "function_name": "shieldedMint", "verifier_id": "aa".repeat(32) }],
            "entries": [{ "name": "totalSupply", "inputs": [], "outputs": [] }]
        }))
        .unwrap();
        assert!(validate_abi_json(&unpinned_doc, None, false).is_err());
        let unpinned_entry = serde_json::to_vec(&json!([{
            "name": "shieldedMint",
            "kind": "shielded_function",
            "l2CircuitId": "bb".repeat(32),
            "inputs": [{ "name": "a", "type": "bytes32" }]
        }]))
        .unwrap();
        assert!(validate_abi_json(&unpinned_entry, None, false).is_err());
        // Same entry succeeds when verifier_id is pinned in WASM-verified circuit list
        assert!(validate_abi_json(&unpinned_entry, Some(&["bb".repeat(32)]), false).is_ok());

        // 7. Valid function AND valid shielded_function (with implicit trailing ,bytes proof) pass
        let valid = br#"[{"name":"transfer","signature":"transfer(tag32,uint256)","selector":"0x3b1f033a","type":"function","inputs":[{"name":"to","type":"tag32"},{"name":"amount","type":"uint256"}]}]"#;
        assert!(validate_abi_json(valid, None, false).is_ok());

        // 7b. v0.9.4 tag40 & bytes40 canonical signatures pass ABI selector verification
        let valid_tag40 = br#"[{"name":"transfer","signature":"transfer(tag40,uint256)","selector":"0x0983a48d","type":"function","inputs":[{"name":"to","type":"tag40"},{"name":"amount","type":"uint256"}]},{"name":"onFRC20Received","signature":"onFRC20Received(bytes40,uint256,bytes)","selector":"0xad537fe0","type":"function","inputs":[{"name":"from","type":"bytes40"},{"name":"amount","type":"uint256"},{"name":"data","type":"bytes"}]}]"#;
        assert!(validate_abi_json(valid_tag40, None, false).is_ok());

        let shielded_sig = "shieldedMint(bytes32,uint128,bytes)";
        let shielded_sel = fip4_selector_hex_for_sig(shielded_sig).unwrap();
        let valid_shielded = serde_json::to_vec(&json!([{
            "kind": "shielded_function",
            "name": "shieldedMint",
            "signature": shielded_sig,
            "selector": format!("0x{shielded_sel}"),
            "inputs": [
                { "name": "minterSk", "type": "bytes32", "private": true },
                { "name": "domainSep", "type": "bytes32" },
                { "name": "amount", "type": "uint128" }
            ]
        }]))
        .unwrap();
        assert!(validate_abi_json(&valid_shielded, None, false).is_ok());

        // 8. Malformed >1KB hoisted `abi` payload must return 400 (FORTSCAN-014)
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("VERIFIER_URL");
        let malformed_abi = format!("[{{\"broken\": \"{}\"}},,,BAD", "x".repeat(1200));
        let raw_req = format!(
            r#"{{"chainId":4314,"address":"fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877","entryFile":"Token.for","files":{{"Token.for":"contract Token {{}}"}},"abi":{malformed_abi}}}"#
        );
        let auth = make_auth("acct_abi_malformed", vec!["read", "verify", "admin"]);
        let (st, _) = verify_and_publish_bytes(raw_req.as_bytes(), &auth);
        assert_eq!(st, 400);
    }

    #[test]
    fn fails_closed_without_verifier_and_rejects_bare_code_hash_and_verifier_errors() {
        let _g = ENV_LOCK.lock().unwrap();
        let addr = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";
        let payload = serde_json::to_vec(&json!({
            "chainId": 4314,
            "address": addr,
            "entryFile": "Token.for",
            "files": { "Token.for": "contract Token {}" },
            "codeHash": "a".repeat(64)
        }))
        .unwrap();

        // 1. Non-admin fails closed with 503 when VERIFIER_URL is unset (FORTSCAN-001)
        std::env::remove_var("VERIFIER_URL");
        let user_auth = make_auth("acct_non_admin_v", vec!["read", "verify"]);
        let (st1, _) = verify_and_publish_bytes(&payload, &user_auth);
        assert_eq!(st1, 503);

        // 2. Even admin cannot verify with bare `codeHash` without compiled bytecode (FORTSCAN-001)
        let admin_auth = make_auth("acct_admin_v", vec!["read", "verify", "admin"]);
        let (st2, _) = verify_and_publish_bytes(&payload, &admin_auth);
        assert_eq!(st2, 400);

        // 3. When VERIFIER_URL is configured and fails, MUST fail closed with 502 (NEVER fall through!)
        std::env::set_var("VERIFIER_URL", "https://verifier.example.com");
        http_client::mock_http::set_handler(|_, _, _, _| Err("connection refused".into()));
        let (st3, _) = verify_and_publish_bytes(&payload, &admin_auth);
        assert_eq!(st3, 502);
        std::env::remove_var("VERIFIER_URL");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn l2_circuits_without_compiled_bytecode_rejected() {
        let circs = serde_json::to_vec(&json!([{
            "function_name": "shieldedTransfer",
            "selector": "0x12345678",
            "verifier_id_hex": "aa".repeat(32),
            "program": { "ops": [] }
        }]))
        .unwrap();
        assert!(validate_l2_circuits_strict(&circs, None).is_err());
    }

    #[test]
    fn already_verified_contract_with_same_code_hash_is_immutable_409() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("VERIFIER_URL");
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIA_TEST");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "SECRET_TEST");

        let comp = [0x00u8, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44];
        let hash = sha3_256_hex(&comp);
        let b64 = deploy_intent::fast_base64_encode(&comp);
        let addr = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";

        let hash_clone = hash.clone();
        http_client::mock_http::set_handler(move |_, url, headers, body| {
            if url.contains("amazonaws.com") {
                let target = headers
                    .iter()
                    .find(|(k, _)| *k == "x-amz-target")
                    .map(|(_, v)| *v)
                    .unwrap_or("");
                let val: Value = serde_json::from_slice(body.unwrap_or(b"{}")).unwrap();
                let tbl = val["TableName"].as_str().unwrap_or("");
                if target.ends_with(".GetItem") && tbl.ends_with("_verified_sources") {
                    return Ok((
                        200,
                        serde_json::to_vec(&json!({
                            "Item": {
                                "address": { "S": addr },
                                "code_hash": { "S": hash_clone }
                            }
                        }))
                        .unwrap(),
                    ));
                }
                return Ok((200, b"{}".to_vec()));
            }
            Ok((
                200,
                serde_json::to_vec(&json!({
                    "has_code": true,
                    "code_hash": hash_clone,
                    "code_size": comp.len()
                }))
                .unwrap(),
            ))
        });

        let payload = serde_json::to_vec(&json!({
            "chainId": 4314,
            "address": addr,
            "entryFile": "Token.for",
            "files": { "Token.for": "contract Token {}" },
            "compiledWasmBase64": b64
        }))
        .unwrap();
        let admin_auth = make_auth("acct_immut_409", vec!["read", "verify", "admin"]);
        let (st, body) = verify_and_publish_bytes(&payload, &admin_auth);
        assert_eq!(st, 409, "expected 409 Conflict on re-verification: {body}");

        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn load_verified_source_checked_fails_closed_when_hash_missing_or_rpc_unavailable() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        cache::clear();
        vfs::mock_vfs::clear();
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIA_TEST");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "SECRET_TEST");
        std::env::set_var("SOURCES_S3_BUCKET", "test-sources-bucket");
        let addr = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";

        // 1. Missing/malformed bundle code_hash fails closed
        http_client::mock_http::set_handler(move |_, url, _, _| {
            if url.contains("test-sources-bucket.s3.") {
                return Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "address": addr,
                        "verified": true,
                        "code_hash": "not-a-valid-hash",
                        "abi": []
                    }))
                    .unwrap(),
                ));
            }
            if url.contains("dynamodb.") {
                return Ok((200, b"{}".to_vec()));
            }
            Ok((
                200,
                serde_json::to_vec(&json!({
                    "has_code": true,
                    "code_hash": "aa".repeat(32),
                    "code_size": 1234
                }))
                .unwrap(),
            ))
        });

        let checked = load_verified_source_checked(4314, addr)
            .unwrap()
            .expect("bundle loaded");
        let parsed: Value = serde_json::from_slice(&checked).unwrap();
        assert_eq!(parsed["verified"], json!(false));
        assert_eq!(parsed["stale_verification"], json!(true));
        assert_eq!(parsed["onchain_matched"], json!(false));

        // 2. When live RPC `/code/{addr}` is unavailable (503), MUST fail CLOSED (`verified: false`)!
        cache::clear();
        http_client::mock_http::set_handler(move |_, url, _, _| {
            if url.contains("test-sources-bucket.s3.") {
                return Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "address": addr,
                        "verified": true,
                        "code_hash": "aa".repeat(32),
                        "abi": []
                    }))
                    .unwrap(),
                ));
            }
            if url.contains("dynamodb.") {
                return Ok((200, b"{}".to_vec()));
            }
            Ok((503, b"rpc down".to_vec()))
        });
        let checked_rpc_down = load_verified_source_checked(4314, addr)
            .unwrap()
            .expect("bundle loaded");
        let parsed_rpc_down: Value = serde_json::from_slice(&checked_rpc_down).unwrap();
        assert_eq!(parsed_rpc_down["verified"], json!(false));
        assert_eq!(parsed_rpc_down["stale_verification"], json!(true));
        assert_eq!(parsed_rpc_down["onchain_matched"], json!(false));

        std::env::remove_var("SOURCES_S3_BUCKET");
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn duplicate_409_and_concurrent_race_never_wipe_existing_s3_bundle() {
        use std::cell::RefCell;
        use std::collections::BTreeMap;
        thread_local! {
            static OPS: RefCell<Vec<String>> = RefCell::new(Vec::new());
            static S3_STORE: RefCell<BTreeMap<String, Vec<u8>>> = const { RefCell::new(BTreeMap::new()) };
        }
        OPS.with(|o| o.borrow_mut().clear());
        S3_STORE.with(|s| s.borrow_mut().clear());

        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        vfs::mock_vfs::clear();
        vfs::mock_vfs::set_fail_writes(true);
        std::env::remove_var("VERIFIER_URL");
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIA_TEST");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "SECRET_TEST");
        std::env::set_var("SOURCES_S3_BUCKET", "test-sources-bucket");

        let comp = [0x00u8, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00, 0x99, 0x88, 0x77, 0x66];
        let hash = sha3_256_hex(&comp);
        let b64 = deploy_intent::fast_base64_encode(&comp);
        let addr = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";
        let existing_winner_key = format!("/sources/4314/{addr}/bundle-{hash}-winner00.json");
        let existing_legacy_key = format!("/sources/4314/{addr}/bundle.json");
        S3_STORE.with(|s| {
            s.borrow_mut().insert(existing_winner_key.clone(), b"{\"winner\":true}".to_vec());
            s.borrow_mut().insert(existing_legacy_key.clone(), b"{\"winner\":true}".to_vec());
        });

        let hash_clone = hash.clone();
        http_client::mock_http::set_handler(move |method, url, headers, body| {
            if let Some(idx) = url.find(".amazonaws.com") {
                if url.contains("test-sources-bucket.s3.") {
                    let path = url[idx + ".amazonaws.com".len()..].to_string();
                    OPS.with(|o| o.borrow_mut().push(format!("s3:{method}:{path}")));
                    match method {
                        "PUT" => {
                            S3_STORE.with(|s| {
                                s.borrow_mut().insert(path, body.unwrap_or(&[]).to_vec());
                            });
                        }
                        "DELETE" => {
                            S3_STORE.with(|s| {
                                s.borrow_mut().remove(&path);
                            });
                        }
                        _ => {}
                    }
                    return Ok((200, Vec::new()));
                }
            }
            if url.contains("amazonaws.com") {
                let target = headers
                    .iter()
                    .find(|(k, _)| *k == "x-amz-target")
                    .map(|(_, v)| *v)
                    .unwrap_or("");
                let val: Value = serde_json::from_slice(body.unwrap_or(b"{}")).unwrap();
                let tbl = val["TableName"].as_str().unwrap_or("");
                if target.ends_with(".GetItem") {
                    // Simulate race window where pre-check GetItem missed the concurrent winner
                    return Ok((200, b"{}".to_vec()));
                }
                if target.ends_with(".PutItem") && tbl.ends_with("_verified_sources") {
                    OPS.with(|o| o.borrow_mut().push("ddb:PutItem:409".to_string()));
                    return Ok((
                        400,
                        br#"{"__type":"com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException"}"#.to_vec(),
                    ));
                }
                return Ok((200, b"{}".to_vec()));
            }
            Ok((
                200,
                serde_json::to_vec(&json!({
                    "has_code": true,
                    "code_hash": hash_clone,
                    "code_size": comp.len()
                }))
                .unwrap(),
            ))
        });

        let payload = serde_json::to_vec(&json!({
            "chainId": 4314,
            "address": addr,
            "entryFile": "Token.for",
            "files": { "Token.for": "contract Token {}" },
            "compiledWasmBase64": b64
        }))
        .unwrap();
        let admin_auth = make_auth("acct_s3_rollback", vec!["read", "verify", "admin"]);
        let (st, _) = verify_and_publish_bytes(&payload, &admin_auth);
        assert_eq!(st, 409);

        // Loser wrote & cleaned up ONLY its own unique staging key — existing winner AND legacy bundle.json MUST remain 100% intact!
        S3_STORE.with(|s| {
            let map = s.borrow();
            assert_eq!(map.get(&existing_winner_key).map(Vec::as_slice), Some(&b"{\"winner\":true}"[..]));
            assert_eq!(map.get(&existing_legacy_key).map(Vec::as_slice), Some(&b"{\"winner\":true}"[..]));
            assert_eq!(map.len(), 2, "loser staging file must be cleaned up leaving only winner files");
        });
        OPS.with(|o| {
            let ops = o.borrow();
            assert_eq!(ops.len(), 3);
            assert!(ops[0].starts_with("s3:PUT:/sources/4314/"));
            assert!(!ops[0].ends_with("/bundle.json"));
            assert_eq!(ops[1], "ddb:PutItem:409");
            assert!(ops[2].starts_with("s3:DELETE:/sources/4314/"));
            assert_eq!(&ops[0]["s3:PUT:".len()..], &ops[2]["s3:DELETE:".len()..]);
        });

        vfs::mock_vfs::clear();
        std::env::remove_var("SOURCES_S3_BUCKET");
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn reconcile_directory_items_downgrades_stale_entries_and_preserves_live_matches() {
        cache::clear();
        let addr_live = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";
        let addr_stale = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
        let addr_missing = "fort139vp02lu2tqs500pp4z4u370rkf009u8ep07nnez785r0hjzpzwqjuggce";
        let live_hash = "aa".repeat(32);
        let old_hash = "bb".repeat(32);
        let new_hash = "cc".repeat(32);

        let lh = live_hash.clone();
        let nh = new_hash.clone();
        http_client::mock_http::set_handler(move |_, url, _, _| {
            if url.contains("amazonaws.com") {
                return Ok((200, b"{}".to_vec()));
            }
            if url.contains(addr_live) {
                return Ok((
                    200,
                    serde_json::to_vec(&json!({ "has_code": true, "code_hash": lh, "code_size": 100 })).unwrap(),
                ));
            }
            if url.contains(addr_stale) {
                return Ok((
                    200,
                    serde_json::to_vec(&json!({ "has_code": true, "code_hash": nh, "code_size": 100 })).unwrap(),
                ));
            }
            if url.contains(addr_missing) {
                return Ok((
                    200,
                    serde_json::to_vec(&json!({ "has_code": false, "code_hash": null, "code_size": 0 })).unwrap(),
                ));
            }
            Ok((404, b"{}".to_vec()))
        });

        let ddb = dynamodb::DynamoConfig {
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET".into(),
            session_token: None,
            region: "eu-west-1".into(),
            table_prefix: "fortscan".into(),
        };
        let mut items = vec![
            json!({ "address": addr_live, "verified": true, "code_hash": live_hash }),
            json!({ "address": addr_stale, "verified": true, "code_hash": old_hash }),
            json!({ "address": addr_missing, "verified": true, "code_hash": old_hash }),
        ];

        reconcile_directory_items(4314, &ddb, &mut items);

        assert_eq!(items[0]["verified"], json!(true));
        assert!(items[0].get("stale_verification").is_none());

        assert_eq!(items[1]["verified"], json!(false));
        assert_eq!(items[1]["stale_verification"], json!(true));

        assert_eq!(items[2]["verified"], json!(false));
        assert_eq!(items[2]["stale_verification"], json!(true));

        cache::clear();
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn fortscan_003_rejects_rpc_path_and_query_smuggling_in_address_without_http_call() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        cache::clear();
        http_client::mock_http::set_handler(|_, _, _, _| {
            panic!("invalid address must be rejected before any outbound RPC/S3/DDB HTTP call");
        });

        let valid = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";
        assert!(is_valid_fort_address(valid));
        assert!(!is_valid_fort_address(
            "FORT1TPSWKU9FXX297338FFWUH025PA4EE0YH5QKDS9SC7LWT4RD4C3CQ58W877"
        ));
        assert!(fetch_onchain_code_meta_checked(
            4314,
            "FORT1TPSWKU9FXX297338FFWUH025PA4EE0YH5QKDS9SC7LWT4RD4C3CQ58W877"
        )
        .is_err());

        for smuggled in [
            "../status",
            "fort1abc?x=1",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877?x=1",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877#frag",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877/../../status",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877%2fstatus",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877.",
            "fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ] {
            assert!(!is_valid_fort_address(smuggled), "must reject `{smuggled}`");
            assert!(fetch_onchain_code_meta_checked(4314, smuggled).is_err());
            assert!(fetch_onchain_code_meta(4314, smuggled).is_none());
            assert!(fetch_onchain_code_hash_cached(4314, smuggled).is_none());
            assert!(load_verified_source_checked(4314, smuggled).is_err());
        }
        assert_eq!(http_client::mock_http::call_count(), 0);

        cache::clear();
        http_client::mock_http::clear_handler();
    }
}
