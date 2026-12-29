//! Contract Source Verification & Verified Source Loader shared by:
//! - REST `POST /api/v1/verify` & `GET /api/v1/sources/:addr`
//! - Streamable HTTP MCP `fortscan_verify_contract` & `fortscan_get_verified_source`
//! - `forc verify` & `fort deploy --verify` CLI flows.
//!
//! Uses typed `serde::Deserialize` + `serde_json::value::RawValue` passthrough for large
//! ABI / storage layout / L2 circuit payloads so 65 KB–250 KB verification bundles execute
//! well within Solid Hosted's per-request Wasm fuel budget.

use crate::auth::{self, AuthContext};
use crate::{deploy_intent, dynamodb, http_client, rpc_fetch_bytes, s3, vfs};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;
use wasi::clocks::wall_clock;

const MAX_VERIFY_FILES: usize = 64;
const MAX_VERIFY_SOURCE_BYTES: usize = 1_500_000;
const MAX_COMPILED_ARTIFACT_BYTES: usize = 256 * 1024;
const DEFAULT_SOURCES_BUCKET: &str = "grexie-fortscan-sources-013969385921-eu-west-1";

fn now_iso_utc() -> String {
    let secs = wall_clock::now().seconds;
    let (date_stamp, amz) = dynamodb::format_amz_timestamps(secs);
    let y = &date_stamp[0..4];
    let mo = &date_stamp[4..6];
    let d = &date_stamp[6..8];
    let hh = &amz[9..11];
    let mm = &amz[11..13];
    let ss = &amz[13..15];
    format!("{y}-{mo}-{d}T{hh}:{mm}:{ss}Z")
}

fn sha3_256_hex(bytes: &[u8]) -> String {
    deploy_intent::fast_sha3_256_hex(bytes)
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
    addr.starts_with("fort1")
        && addr.len() >= 40
        && addr.len() <= 96
        && addr
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Loads raw JSON bytes of a verified contract source bundle without re-parsing large
/// `.for` files or 80-method ABIs:
/// 1. Mounted `/sources` solid-storage S3 VFS
/// 2. Direct S3 SigV4 `GetObject` (read-after-write consistency)
/// 3. DynamoDB `verified_sources` metadata fallback
pub fn load_verified_source_raw(chain_id: u64, addr_raw: &str) -> Result<Option<Vec<u8>>, String> {
    let addr = addr_raw.trim().to_ascii_lowercase();
    if !is_valid_fort_address(&addr) || !vfs::is_safe_rel_path(&addr) {
        return Err("invalid fort1 contract address".to_string());
    }

    let bundle_rel = format!("{chain_id}/{addr}/bundle.json");
    if let Some(bytes) = vfs::read_vfs_file("sources", &bundle_rel) {
        if !bytes.is_empty() && bytes[0] == b'{' {
            return Ok(Some(bytes));
        }
    }

    if let Some(ddb) = dynamodb::DynamoConfig::from_env() {
        let bucket =
            s3::sources_bucket_from_env().unwrap_or_else(|| DEFAULT_SOURCES_BUCKET.to_string());
        let s3_key = format!("sources/{bundle_rel}");
        if let Ok(Some(bytes)) = s3::get_object(&ddb, &bucket, &s3_key) {
            if !bytes.is_empty() && bytes[0] == b'{' {
                return Ok(Some(bytes));
            }
        }

        if let Ok(Some(mut meta)) =
            dynamodb::get_item_pk(&ddb, chain_id, "verified_sources", "address", &addr)
        {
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
    }

    Ok(None)
}

#[derive(Deserialize)]
struct BundleSummaryIn<'a> {
    address: Option<String>,
    chain_id: Option<u64>,
    verified: Option<bool>,
    code_hash: Option<String>,
    code_sha256: Option<String>,
    code_size: Option<u64>,
    forc_version: Option<String>,
    storage_target: Option<String>,
    entry_file: Option<String>,
    verified_at: Option<String>,
    verified_by: Option<String>,
    onchain_matched: Option<bool>,
    vfs_path: Option<String>,
    init_args_hex: Option<String>,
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
    code_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    forc_version: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    init_args_hex: Option<String>,
    file_names: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    abi: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    layout: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    l2_circuits: Option<&'a RawValue>,
}

/// Strips full `.for` source text from a raw verified bundle while keeping `file_names`,
/// `abi`, `layout`, and `l2_circuits` intact with zero `serde_json::Value` allocations.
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
        code_hash: parsed.code_hash,
        code_sha256: parsed.code_sha256,
        code_size: parsed.code_size,
        forc_version: parsed.forc_version,
        storage_target: parsed.storage_target,
        entry_file: parsed.entry_file,
        verified_at: parsed.verified_at,
        verified_by: parsed.verified_by,
        onchain_matched: parsed.onchain_matched,
        vfs_path: parsed.vfs_path,
        init_args_hex: parsed.init_args_hex,
        file_names,
        abi: parsed.abi,
        layout: parsed.layout,
        l2_circuits: parsed.l2_circuits,
    };
    serde_json::to_vec(&out).map_err(|e| format!("failed to serialize summary bundle: {e}"))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OnchainCodeProxy {
    pub admin_hex: Option<String>,
    pub frozen: Option<bool>,
    pub implementation: Option<String>,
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

pub fn fetch_onchain_code_meta(chain_id: u64, addr: &str) -> Option<OnchainCodeMeta> {
    let path = format!("/code/{addr}");
    let bytes = rpc_fetch_bytes(chain_id, &path).ok()?;
    serde_json::from_slice::<OnchainCodeMeta>(&bytes).ok()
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

/// Fast SWAR top-level scanner for a JSON `files` object (`{ "path.for": "...", ... }`).
/// Validates UTF-8 keys and string values, enforces file count & total byte limits, and
/// returns `(clean_keys, needs_key_norm)` in ~10x less Wasm fuel than `serde_json`.
fn validate_files_object_fast(raw: &[u8]) -> Result<(Vec<String>, bool), (u16, String)> {
    let mut cur = 0usize;
    while cur < raw.len() && raw[cur].is_ascii_whitespace() {
        cur += 1;
    }
    if raw.get(cur) != Some(&b'{') {
        return Err((
            400,
            "`files` must be a JSON object mapping relative paths to UTF-8 strings".to_string(),
        ));
    }
    cur += 1;
    let mut clean_keys: Vec<String> = Vec::new();
    let mut needs_key_norm = false;
    let mut total_source_bytes = 0usize;
    loop {
        while cur < raw.len() && raw[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if raw.get(cur) == Some(&b'}') {
            cur += 1;
            break;
        }
        if raw.get(cur) != Some(&b'"') {
            return Err((
                400,
                "`files` must be a JSON object mapping relative paths to UTF-8 strings".to_string(),
            ));
        }
        let key_end = deploy_intent::skip_json_string(raw, cur).ok_or_else(|| {
            (
                400,
                "`files` contains an unterminated filename string".to_string(),
            )
        })?;
        let key_str: String = serde_json::from_slice(&raw[cur..key_end]).map_err(|_| {
            (
                400,
                "`files` contains an invalid filename string".to_string(),
            )
        })?;
        cur = key_end;
        while cur < raw.len() && raw[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if raw.get(cur) != Some(&b':') {
            return Err((
                400,
                "`files` must be a JSON object mapping relative paths to UTF-8 strings".to_string(),
            ));
        }
        cur += 1;
        while cur < raw.len() && raw[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if raw.get(cur) != Some(&b'"') {
            return Err((
                400,
                "`files` must map every relative path to a UTF-8 string".to_string(),
            ));
        }
        let val_end = deploy_intent::skip_json_string(raw, cur).ok_or_else(|| {
            (
                400,
                "`files` contains an unterminated source string".to_string(),
            )
        })?;
        if std::str::from_utf8(&raw[cur..val_end]).is_err() {
            return Err((400, "`files` source content must be valid UTF-8".to_string()));
        }
        let val_bytes = (val_end - cur).saturating_sub(2);
        let rel = key_str.trim().trim_start_matches("./");
        if rel != key_str.as_str() {
            needs_key_norm = true;
        }
        if !vfs::is_safe_rel_path(rel) {
            return Err((400, format!("Unsafe source file path: {key_str}")));
        }
        total_source_bytes = total_source_bytes.saturating_add(val_bytes);
        if total_source_bytes > MAX_VERIFY_SOURCE_BYTES {
            return Err((413, "Combined source files exceed 1.5 MiB limit".to_string()));
        }
        clean_keys.push(rel.to_string());
        if clean_keys.len() > MAX_VERIFY_FILES {
            return Err((
                400,
                format!("`files` must contain 1..={MAX_VERIFY_FILES} files"),
            ));
        }
        cur = val_end;
        while cur < raw.len() && raw[cur].is_ascii_whitespace() {
            cur += 1;
        }
        match raw.get(cur) {
            Some(&b',') => cur += 1,
            Some(&b'}') => {
                cur += 1;
                break;
            }
            _ => {
                return Err((
                    400,
                    "`files` must be a valid JSON object".to_string(),
                ));
            }
        }
    }
    while cur < raw.len() && raw[cur].is_ascii_whitespace() {
        cur += 1;
    }
    if cur != raw.len() || clean_keys.is_empty() {
        return Err((
            400,
            format!("`files` must contain 1..={MAX_VERIFY_FILES} files"),
        ));
    }
    Ok((clean_keys, needs_key_norm))
}

/// Fast SWAR validator for FIP-114 `l2_circuits` JSON arrays that skips over each circuit's
/// bulky `program` object in O(N/8) while strictly checking `function_name`, 4-byte `selector`,
/// 32-byte `verifier_id_hex`, and pinning every `verifier_id` inside `compiled_raw_bytes`.
fn validate_l2_circuits_fast(
    raw: &[u8],
    compiled_raw_bytes: Option<&[u8]>,
) -> Result<(), (u16, String)> {
    if raw.len() > 512 * 1024 {
        return Err((413, "`l2_circuits` exceeds 512 KiB limit".to_string()));
    }
    if std::str::from_utf8(raw).is_err() {
        return Err((400, "`l2_circuits` must be valid UTF-8 JSON".to_string()));
    }
    let mut cur = 0usize;
    while cur < raw.len() && raw[cur].is_ascii_whitespace() {
        cur += 1;
    }
    if raw.get(cur) != Some(&b'[') {
        return Err((
            400,
            "`l2_circuits` must be a JSON array of compiled FIP-114 circuit descriptors from `forc build --circuits`"
                .to_string(),
        ));
    }
    cur += 1;
    let mut idx = 0usize;
    let mut pending_vids: Vec<(usize, String, String, [u8; 32])> = Vec::new();
    loop {
        while cur < raw.len() && raw[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if raw.get(cur) == Some(&b']') {
            cur += 1;
            break;
        }
        if idx >= 32 {
            return Err((
                400,
                "`l2_circuits` supports at most 32 circuits per contract".to_string(),
            ));
        }
        if raw.get(cur) != Some(&b'{') {
            return Err((
                400,
                "`l2_circuits` must be a JSON array of compiled FIP-114 circuit descriptors from `forc build --circuits`"
                    .to_string(),
            ));
        }
        let elem_end = deploy_intent::skip_balanced_json(raw, cur, b'{', b'}').ok_or_else(|| {
            (
                400,
                "`l2_circuits` contains malformed circuit JSON object".to_string(),
            )
        })?;
        // Walk only the top-level fields of this circuit object, skipping large `program` with SWAR!
        let mut cpos = cur + 1;
        let obj_limit = elem_end - 1;
        let mut fn_name = String::new();
        let mut selector = String::new();
        let mut verifier_id = String::new();
        let mut has_program_obj = false;
        while cpos < obj_limit {
            while cpos < obj_limit && raw[cpos].is_ascii_whitespace() {
                cpos += 1;
            }
            if cpos >= obj_limit {
                break;
            }
            if raw[cpos] != b'"' {
                return Err((
                    400,
                    format!("Malformed key in l2_circuits[{idx}]"),
                ));
            }
            let kend = deploy_intent::skip_json_string(raw, cpos).ok_or_else(|| {
                (400, format!("Unterminated key in l2_circuits[{idx}]"))
            })?;
            let kbytes = &raw[cpos + 1..kend - 1];
            cpos = kend;
            while cpos < obj_limit && raw[cpos].is_ascii_whitespace() {
                cpos += 1;
            }
            if cpos >= obj_limit || raw[cpos] != b':' {
                return Err((400, format!("Missing ':' in l2_circuits[{idx}]")));
            }
            cpos += 1;
            while cpos < obj_limit && raw[cpos].is_ascii_whitespace() {
                cpos += 1;
            }
            if cpos >= obj_limit {
                return Err((400, format!("Missing value in l2_circuits[{idx}]")));
            }
            let vstart = cpos;
            let vend = match raw[cpos] {
                b'"' => deploy_intent::skip_json_string(raw, cpos),
                b'{' => {
                    if kbytes == b"program" {
                        has_program_obj = true;
                    }
                    deploy_intent::skip_balanced_json(raw, cpos, b'{', b'}')
                }
                b'[' => deploy_intent::skip_balanced_json(raw, cpos, b'[', b']'),
                _ => {
                    let mut p = cpos;
                    while p < obj_limit && !matches!(raw[p], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
                        p += 1;
                    }
                    Some(p)
                }
            }
            .ok_or_else(|| (400, format!("Malformed value in l2_circuits[{idx}]")))?;

            if kbytes == b"function_name" && raw[vstart] == b'"' {
                if let Ok(s) = serde_json::from_slice::<String>(&raw[vstart..vend]) {
                    fn_name = s;
                }
            } else if kbytes == b"selector" && raw[vstart] == b'"' {
                if let Ok(s) = serde_json::from_slice::<String>(&raw[vstart..vend]) {
                    selector = s;
                }
            } else if kbytes == b"verifier_id_hex" && raw[vstart] == b'"' {
                if let Ok(s) = serde_json::from_slice::<String>(&raw[vstart..vend]) {
                    verifier_id = s;
                }
            }

            cpos = vend;
            while cpos < obj_limit && raw[cpos].is_ascii_whitespace() {
                cpos += 1;
            }
            if cpos < obj_limit && raw[cpos] == b',' {
                cpos += 1;
            }
        }

        let fn_t = fn_name.trim();
        let sel = selector
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        let vid = verifier_id
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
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
        if compiled_raw_bytes.is_some() {
            if let Ok(vid_vec) = hex::decode(vid) {
                if let Ok(arr) = <[u8; 32]>::try_from(vid_vec.as_slice()) {
                    pending_vids.push((idx, fn_t.to_string(), vid.to_string(), arr));
                }
            }
        }

        idx += 1;
        cur = elem_end;
        while cur < raw.len() && raw[cur].is_ascii_whitespace() {
            cur += 1;
        }
        match raw.get(cur) {
            Some(&b',') => cur += 1,
            Some(&b']') => {
                cur += 1;
                break;
            }
            _ => {
                return Err((400, "`l2_circuits` must be a valid JSON array".to_string()));
            }
        }
    }
    while cur < raw.len() && raw[cur].is_ascii_whitespace() {
        cur += 1;
    }
    if cur != raw.len() {
        return Err((400, "`l2_circuits` contains trailing garbage".to_string()));
    }
    if let Some(wasm_bytes) = compiled_raw_bytes {
        verify_all_needles_present(wasm_bytes, &pending_vids)?;
    }
    Ok(())
}

/// Core contract verification & publishing flow shared by `POST /api/v1/verify` and
/// MCP `fortscan_verify_contract`. Parses directly from UTF-8 JSON bytes using zero-copy
/// SWAR field hoisting for `compiled_wasm_base64`, `files`, `abi`, `layout`, and `l2_circuits`
/// so large multi-file contracts + L2 circuits fit cleanly within Solid Hosted's 10M fuel cap.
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
    verify_and_publish_parsed(req, hoisted.as_ref(), Some(raw_body), auth)
}

pub(crate) fn verify_and_publish_parsed(
    req: VerifyRequest<'_>,
    hoisted: Option<&deploy_intent::HoistedJson<'_>>,
    raw_body_for_verifier: Option<&[u8]>,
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
    // across REST `POST /api/v1/verify` and MCP `fortscan_verify_contract`.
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
    let (clean_keys, needs_key_norm) = match validate_files_object_fast(files_bytes) {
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
        .unwrap_or("v0.8.3")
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
    let mut computed_sha3_hash: Option<String> = None;
    let mut computed_code_size: Option<u64> = None;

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
        computed_sha3_hash = Some(sha3_256_hex(&raw_bytes));
        computed_code_size = Some(raw_bytes.len() as u64);
        compiled_raw_bytes = Some(raw_bytes);
    } else if let Some(intent_id) = non_empty(req.deploy_intent_id.as_deref()) {
        // Reuse already-staged raw `.wasm` & precomputed SHA3-256 `code_hash` from a prior
        // `fortscan_create_deploy_intent` call — skips base64 decode & SHA3-256 while still
        // cryptographically pinning every `l2_circuits` `verifier_id` against the exact bytecode.
        if let Some((meta_hash, meta_size, raw_bytes)) =
            deploy_intent::load_staged_intent_wasm(intent_id)
        {
            computed_sha3_hash = Some(meta_hash);
            computed_code_size = Some(meta_size);
            compiled_raw_bytes = Some(raw_bytes);
        } else {
            return (
                404,
                json!({
                    "verified": false,
                    "error": format!("Staged deploy intent `{intent_id}` bytecode not found or expired.")
                }),
            );
        }
    }

    let abi_out_bytes: &[u8] = match req.abi {
        Some(a) if a.get() == deploy_intent::FAST_ARR_SENTINEL => {
            let b = hoisted.and_then(|h| h.abi).unwrap_or(b"[]");
            if std::str::from_utf8(b).is_err() {
                return (
                    400,
                    json!({ "verified": false, "error": "`abi` must be valid UTF-8 JSON" }),
                );
            }
            b
        }
        Some(a) => a.get().as_bytes(),
        None => b"[]",
    };

    let layout_out_bytes: Option<&[u8]> = match req.layout {
        Some(l)
            if l.get() == deploy_intent::FAST_OBJ_SENTINEL
                || l.get() == deploy_intent::FAST_ARR_SENTINEL =>
        {
            match hoisted.and_then(|h| h.layout) {
                Some(b) if std::str::from_utf8(b).is_ok() => Some(b),
                Some(_) => {
                    return (
                        400,
                        json!({ "verified": false, "error": "`layout` must be valid UTF-8 JSON" }),
                    );
                }
                None => Some(l.get().as_bytes()),
            }
        }
        Some(l) => Some(l.get().as_bytes()),
        None => None,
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

    // Validate optional FIP-114 `l2_circuits` descriptors using fast SWAR traversal & bytecode pinning.
    if let Some(circs_bytes) = l2_circuits_out_bytes {
        if let Err((st, msg)) = validate_l2_circuits_fast(circs_bytes, compiled_raw_bytes.as_deref()) {
            return (st, json!({ "verified": false, "error": msg }));
        }
    }

    // If no compiled artifact was provided and a sandboxed `forc` VERIFIER_URL is configured, delegate to it
    if compiled_b64_bytes.is_none() {
        if let Some(raw_body) = raw_body_for_verifier {
            if let Some(base) = std::env::var("VERIFIER_URL")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
            {
                let target = format!("{base}/verify");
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
                if let Ok((st, resp_bytes)) = http_client::send_request(
                    "POST",
                    &target,
                    &hdrs,
                    Some(raw_body),
                    http_client::MAX_HTTP_RESP_BYTES,
                ) {
                    let parsed = serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| {
                        json!({ "verified": false, "error": "verifier returned non-JSON" })
                    });
                    return (st, parsed);
                }
            }
        }
    }

    let provided_code_hash = non_empty(req.code_hash.as_deref()).and_then(clean_hex_hash);
    let provided_code_sha256 = non_empty(req.code_sha256.as_deref()).and_then(clean_hex_hash);

    let effective_code_hash = computed_sha3_hash
        .clone()
        .or_else(|| provided_code_hash.clone())
        .or_else(|| provided_code_sha256.clone());
    let effective_code_sha256 = provided_code_sha256
        .clone()
        .or_else(|| effective_code_hash.clone());

    let Some(ddb) = dynamodb::DynamoConfig::from_env() else {
        return (
            503,
            json!({
                "verified": false,
                "error": "Fortscan DynamoDB/S3 persistence is not configured on this instance."
            }),
        );
    };

    // Fetch existing contract metadata (if already indexed) & live on-chain `/code/{addr}`
    let existing_meta = dynamodb::get_item_pk(&ddb, chain_id, "contracts", "address", &addr)
        .ok()
        .flatten();
    let onchain_info = fetch_onchain_code_info(chain_id, &addr);

    // Require live deployed on-chain code — never mark a non-existent address as verified.
    let Some((chain_hash, onchain_size)) = onchain_info else {
        return (
            404,
            json!({
                "verified": false,
                "has_code": false,
                "error": format!("No deployed contract code found on-chain at {addr} on chain {chain_id}.")
            }),
        );
    };
    let expected_onchain_hash = Some(chain_hash);
    let onchain_info = expected_onchain_hash.as_ref().map(|h| (h.clone(), onchain_size));

    let mut onchain_matched = false;
    if let Some(ref chain_hash) = expected_onchain_hash {
        let mut candidates: Vec<&str> = Vec::new();
        if let Some(ref h) = computed_sha3_hash {
            candidates.push(h.as_str());
        }
        if let Some(ref h) = provided_code_hash {
            candidates.push(h.as_str());
        }
        if let Some(ref h) = provided_code_sha256 {
            candidates.push(h.as_str());
        }

        if candidates.is_empty() {
            return (
                400,
                json!({
                    "verified": false,
                    "onchain_code_hash": chain_hash,
                    "error": "Contract exists on-chain: supply `compiledWasmBase64` (from `forc build`/`fort deploy --verify`) or configure `VERIFIER_URL` to match bytecode hash."
                }),
            );
        }
        if !candidates.iter().any(|c| *c == chain_hash.as_str()) {
            return (
                409,
                json!({
                    "verified": false,
                    "code_hash": effective_code_hash,
                    "code_sha256": effective_code_sha256,
                    "onchain_code_hash": chain_hash,
                    "error": "Bytecode hash mismatch: compiled artifact does not match on-chain contract code_hash."
                }),
            );
        }
        onchain_matched = true;
    }

    let final_code_hash = expected_onchain_hash
        .clone()
        .or(effective_code_hash)
        .unwrap_or_else(|| sha3_256_hex(files_out_bytes));
    let final_code_sha256 = effective_code_sha256.unwrap_or_else(|| final_code_hash.clone());
    let final_code_size = onchain_info
        .as_ref()
        .and_then(|(_, sz)| *sz)
        .or(computed_code_size)
        .or(req.code_size)
        .or_else(|| existing_meta.as_ref().and_then(|m| m["code_size"].as_u64()))
        .unwrap_or(0);

    let verified_at = now_iso_utc();
    let vfs_path = format!("/sources/{chain_id}/{addr}/bundle.json");
    let init_args_hex = non_empty(req.init_args_hex.as_deref()).map(|s| s.to_string());

    let name = non_empty(req.name.as_deref())
        .map(|s| s.to_string())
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
        .map(|s| s.to_string())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["symbol"].as_str())
                .map(|s| s.to_string())
        });
    let description = non_empty(req.description.as_deref())
        .map(|s| s.to_string())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["description"].as_str())
                .map(|s| s.to_string())
        });
    let decimals = req
        .decimals
        .or_else(|| existing_meta.as_ref().and_then(|m| m["decimals"].as_u64()));
    let deploy_height = req
        .deploy_height
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["deploy_height"].as_u64())
        })
        .unwrap_or(0);
    let deploy_tx = non_empty(req.deploy_tx.as_deref())
        .map(|s| s.to_string())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["deploy_tx"].as_str())
                .map(|s| s.to_string())
        })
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

    // Serialize small metadata JSON header and splice raw `files`, `abi`, `layout`, `l2_circuits`
    // verbatim without cloning or re-escaping 100+ KiB of source & circuit JSON.
    let mut header_val = json!({
        "address": addr,
        "chain_id": chain_id,
        "verified": true,
        "code_hash": final_code_hash,
        "code_sha256": final_code_sha256,
        "code_size": final_code_size,
        "forc_version": forc_version,
        "storage_target": storage_target,
        "entry_file": entry_file,
        "verified_at": verified_at,
        "verified_by": auth.label,
        "onchain_matched": onchain_matched,
        "vfs_path": vfs_path,
    });
    if let Some(ref ia) = init_args_hex {
        header_val["init_args_hex"] = json!(ia);
    }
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

    let bucket =
        s3::sources_bucket_from_env().unwrap_or_else(|| DEFAULT_SOURCES_BUCKET.to_string());
    let s3_key = format!("sources/{chain_id}/{addr}/bundle.json");
    let bundle_rel = format!("{chain_id}/{addr}/bundle.json");

    // Prefer native writable `solid-storage` `/sources` VFS, falling back to direct SigV4 S3 PutObject.
    if vfs::write_vfs_file("sources", &bundle_rel, &bundle_bytes).is_err()
        && s3::put_json_object(&ddb, &bucket, &s3_key, &bundle_bytes).is_err()
    {
        return (
            502,
            json!({
                "verified": false,
                "error": "Failed to persist verified source bundle to storage."
            }),
        );
    }

    // Upsert DynamoDB `verified_sources`
    let mut vs_item = json!({
        "address": addr,
        "code_hash": final_code_hash,
        "code_sha256": final_code_sha256,
        "forc_version": forc_version,
        "storage_target": storage_target,
        "entry_file": entry_file,
        "verified_at": verified_at,
        "verified_by": auth.label,
        "vfs_path": vfs_path,
    });
    if let Some(ref ia) = init_args_hex {
        vs_item["init_args_hex"] = json!(ia);
    }
    if dynamodb::put_item(&ddb, chain_id, "verified_sources", &vs_item).is_err() {
        return (
            502,
            json!({
                "verified": false,
                "error": "Source bundle persisted, but index metadata update failed."
            }),
        );
    }

    // Upsert DynamoDB `contracts` & `directory`
    let mut contract_item = json!({
        "address": addr,
        "name": name,
        "deploy_height": deploy_height,
        "deploy_tx": deploy_tx,
        "code_hash": final_code_hash,
        "code_size": final_code_size,
        "interfaces": interfaces,
        "verified": true,
    });
    if let Some(ref sym) = symbol {
        contract_item["symbol"] = json!(sym);
    }
    if let Some(ref desc) = description {
        contract_item["description"] = json!(desc);
    }
    if let Some(dec) = decimals {
        contract_item["decimals"] = json!(dec);
    }
    let _ = dynamodb::put_item(&ddb, chain_id, "contracts", &contract_item);

    let deploy_rank = invert_height_key(deploy_height, &addr);
    let mut cats = vec!["ALL".to_string()];
    for iface in &interfaces {
        if iface != "FRC165" && !cats.iter().any(|c| c == iface) {
            cats.push(iface.clone());
        }
    }
    for cat in cats {
        let mut dir_item = json!({
            "category": cat,
            "deploy_rank": deploy_rank,
            "address": addr,
            "name": name,
            "interfaces": interfaces,
            "verified": true,
            "deploy_height": deploy_height,
        });
        if let Some(ref sym) = symbol {
            dir_item["symbol"] = json!(sym);
        }
        if let Some(ref desc) = description {
            dir_item["description"] = json!(desc);
        }
        if let Some(dec) = decimals {
            dir_item["decimals"] = json!(dec);
        }
        let _ = dynamodb::put_item(&ddb, chain_id, "directory", &dir_item);
    }

    let net_slug = if chain_id == 4134 { "mainnet" } else { "testnet-maranaia" };
    (
        200,
        json!({
            "verified": true,
            "chain_id": chain_id,
            "address": addr,
            "name": name,
            "code_hash": final_code_hash,
            "code_sha256": final_code_sha256,
            "onchain_code_hash": expected_onchain_hash,
            "onchain_matched": onchain_matched,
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
            "message": if onchain_matched {
                "Contract bytecode hash matched on-chain and verified source was published to /sources S3 VFS."
            } else {
                "Verified source bundle published to /sources S3 VFS and indexed in Fortscan DynamoDB."
            }
        }),
    )
}
