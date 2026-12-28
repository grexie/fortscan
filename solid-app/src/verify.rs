//! Contract Source Verification & Verified Source Loader shared by:
//! - REST `POST /api/v1/verify` & `GET /api/v1/sources/:addr`
//! - Streamable HTTP MCP `fortscan_verify_contract` & `fortscan_get_verified_source`
//! - `forc verify` & `fort deploy --verify` CLI flows.

use crate::auth::AuthContext;
use crate::{dynamodb, http_client, rpc_fetch_json, s3, vfs};
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use wasi::clocks::wall_clock;

const MAX_VERIFY_FILES: usize = 64;
const MAX_VERIFY_SOURCE_BYTES: usize = 1_500_000;
const MAX_COMPILED_ARTIFACT_BYTES: usize = 256 * 1024;
const DEFAULT_SOURCES_BUCKET: &str = "grexie-fortscan-sources-013969385921-eu-west-1";

fn now_iso_utc() -> String {
    let secs = wall_clock::now().seconds;
    let (date_stamp, amz) = dynamodb::format_amz_timestamps(secs);
    // YYYYMMDDTHHMMSSZ -> YYYY-MM-DDTHH:MM:SSZ
    let y = &date_stamp[0..4];
    let mo = &date_stamp[4..6];
    let d = &date_stamp[6..8];
    let hh = &amz[9..11];
    let mm = &amz[11..13];
    let ss = &amz[13..15];
    format!("{y}-{mo}-{d}T{hh}:{mm}:{ss}Z")
}

fn sha3_256_hex(bytes: &[u8]) -> String {
    let mut h = Sha3_256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn clean_hex_hash(s: &str) -> Option<String> {
    let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase();
    if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(clean)
    } else {
        None
    }
}

pub fn is_valid_fort_address(addr: &str) -> bool {
    addr.starts_with("fort1")
        && addr.len() >= 40
        && addr.len() <= 96
        && addr.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Loads a verified contract source bundle:
/// 1. Mounted `/sources` solid-storage S3 VFS
/// 2. Direct S3 SigV4 `GetObject` (read-after-write consistency for fresh verifications)
/// 3. DynamoDB `verified_sources` metadata fallback
pub fn load_verified_source(chain_id: u64, addr_raw: &str) -> Result<Option<Value>, String> {
    let addr = addr_raw.trim().to_ascii_lowercase();
    if !is_valid_fort_address(&addr) || !vfs::is_safe_rel_path(&addr) {
        return Err("invalid fort1 contract address".to_string());
    }

    let bundle_rel = format!("{chain_id}/{addr}/bundle.json");
    if let Some(bytes) = vfs::read_vfs_file("sources", &bundle_rel) {
        if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
            return Ok(Some(val));
        }
    }

    if let Some(ddb) = dynamodb::DynamoConfig::from_env() {
        let bucket = s3::sources_bucket_from_env()
            .unwrap_or_else(|| DEFAULT_SOURCES_BUCKET.to_string());
        let s3_key = format!("sources/{bundle_rel}");
        if let Ok(Some(bytes)) = s3::get_object(&ddb, &bucket, &s3_key) {
            if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                return Ok(Some(val));
            }
        }

        if let Ok(Some(mut meta)) =
            dynamodb::get_item_pk(&ddb, chain_id, "verified_sources", "address", &addr)
        {
            if let Some(obj) = meta.as_object_mut() {
                obj.insert("verified".to_string(), Value::Bool(true));
            }
            return Ok(Some(meta));
        }
    }

    Ok(None)
}

fn fetch_onchain_code_info(chain_id: u64, addr: &str) -> Option<(String, Option<u64>)> {
    let path = format!("/code/{addr}");
    let val = rpc_fetch_json(chain_id, &path).ok()?;
    let hash = val["code_hash"]
        .as_str()
        .or_else(|| val["code_sha256"].as_str())
        .and_then(clean_hex_hash)?;
    let size = val["code_size"].as_u64();
    Some((hash, size))
}

fn extract_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn invert_height_key(height: u64, addr: &str) -> String {
    let inv = 999_999_999_999u64.saturating_sub(height.min(999_999_999_999));
    format!("{inv:012}#{addr}")
}

/// Core contract verification & publishing flow shared by `POST /api/v1/verify` and MCP `fortscan_verify_contract`.
/// Returns `(http_status, json_body)`.
pub fn verify_and_publish(payload: &Value, auth: &AuthContext) -> (u16, Value) {
    if !auth.authenticated {
        return (
            401,
            json!({
                "verified": false,
                "error": "Authentication required: supply a `verify`-scoped Fortscan API key via X-API-Key or Authorization: Bearer."
            }),
        );
    }
    if !auth.has_scope("verify") {
        return (
            403,
            json!({
                "verified": false,
                "error": "Insufficient scope: this API key does not have `verify` permission."
            }),
        );
    }

    let Some(obj) = payload.as_object() else {
        return (400, json!({ "verified": false, "error": "JSON object payload expected" }));
    };

    let chain_id = obj
        .get("chainId")
        .or_else(|| obj.get("chain_id"))
        .and_then(|v| v.as_u64())
        .unwrap_or(4314);
    if chain_id != 4314 && chain_id != 4134 {
        return (
            400,
            json!({ "verified": false, "error": "Unsupported chainId (must be 4314 or 4134)" }),
        );
    }

    let Some(addr_raw) = extract_str(obj, &["address", "contractAddress", "contract_address"]) else {
        return (400, json!({ "verified": false, "error": "Missing contract `address` (fort1...)" }));
    };
    let addr = addr_raw.to_ascii_lowercase();
    if !is_valid_fort_address(&addr) {
        return (
            400,
            json!({ "verified": false, "error": "Invalid Bech32m Fortitude contract address (expected fort1...)" }),
        );
    }

    let Some(files_map) = obj.get("files").and_then(|v| v.as_object()) else {
        return (
            400,
            json!({ "verified": false, "error": "Missing `files` map of Forlica (.for) source paths to contents" }),
        );
    };
    if files_map.is_empty() || files_map.len() > MAX_VERIFY_FILES {
        return (
            400,
            json!({ "verified": false, "error": format!("`files` must contain 1..={MAX_VERIFY_FILES} files") }),
        );
    }

    let mut clean_files = Map::with_capacity(files_map.len());
    let mut total_source_bytes = 0usize;
    for (path, content_val) in files_map {
        let rel = path.trim().trim_start_matches("./");
        if !vfs::is_safe_rel_path(rel) {
            return (
                400,
                json!({ "verified": false, "error": format!("Unsafe source file path: {path}") }),
            );
        }
        let Some(content) = content_val.as_str() else {
            return (
                400,
                json!({ "verified": false, "error": format!("Source content for `{rel}` must be a UTF-8 string") }),
            );
        };
        total_source_bytes = total_source_bytes.saturating_add(content.len());
        if total_source_bytes > MAX_VERIFY_SOURCE_BYTES {
            return (
                413,
                json!({ "verified": false, "error": "Combined source files exceed 1.5 MiB limit" }),
            );
        }
        clean_files.insert(rel.to_string(), Value::String(content.to_string()));
    }

    let forc_version = extract_str(obj, &["forcVersion", "forc_version"])
        .unwrap_or("v0.8.3")
        .to_string();
    let storage_target = match extract_str(obj, &["storageTarget", "storage_target"]) {
        Some("legacy") => "legacy",
        _ => "slots",
    };
    let entry_file = extract_str(obj, &["entryFile", "entry_file"])
        .map(|s| s.trim_start_matches("./").to_string())
        .unwrap_or_else(|| {
            clean_files
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| "src/Main.for".to_string())
        });
    if !clean_files.contains_key(&entry_file) {
        return (
            400,
            json!({ "verified": false, "error": format!("entryFile `{entry_file}` not present in `files`") }),
        );
    }

    // Decode optional compiled Wasm / .solid artifact submitted by `forc verify` or `fort deploy --verify`
    let compiled_b64 = extract_str(
        obj,
        &[
            "compiledWasmBase64",
            "compiled_wasm_base64",
            "compiledSolidBase64",
            "compiled_solid_base64",
        ],
    );

    let mut computed_sha3_hash: Option<String> = None;
    let mut computed_sha256_hash: Option<String> = None;
    let mut computed_code_size: Option<u64> = None;

    if let Some(b64) = compiled_b64 {
        let Ok(raw_bytes) = base64::engine::general_purpose::STANDARD.decode(b64) else {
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
        computed_sha3_hash = Some(sha3_256_hex(&raw_bytes));
        computed_sha256_hash = Some(sha256_hex(&raw_bytes));
        computed_code_size = Some(raw_bytes.len() as u64);
    }

    // If no compiled artifact was provided and a sandboxed `forc` VERIFIER_URL is configured, delegate to it
    if compiled_b64.is_none() {
        if let Some(base) = std::env::var("VERIFIER_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
        {
            let target = format!("{base}/verify");
            let body_bytes = serde_json::to_vec(payload).unwrap_or_default();
            let mut hdrs: Vec<(&str, &str)> = vec![
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ];
            let token = std::env::var("VERIFIER_AUTH_TOKEN").ok().filter(|s| !s.is_empty());
            let bearer = token.as_ref().map(|t| format!("Bearer {t}"));
            if let Some(ref b) = bearer {
                hdrs.push(("authorization", b.as_str()));
            }
            if let Ok((st, resp_bytes)) = http_client::send_request(
                "POST",
                &target,
                &hdrs,
                Some(&body_bytes),
                http_client::MAX_HTTP_RESP_BYTES,
            ) {
                let parsed = serde_json::from_slice(&resp_bytes)
                    .unwrap_or_else(|_| json!({ "verified": false, "error": "verifier returned non-JSON" }));
                return (st, parsed);
            }
        }
    }

    let provided_code_hash = extract_str(obj, &["codeHash", "code_hash"]).and_then(clean_hex_hash);
    let provided_code_sha256 =
        extract_str(obj, &["codeSha256", "code_sha256"]).and_then(clean_hex_hash);

    let effective_code_hash = computed_sha3_hash
        .clone()
        .or(provided_code_hash.clone())
        .or(computed_sha256_hash.clone())
        .or(provided_code_sha256.clone());
    let effective_code_sha256 = computed_sha256_hash
        .clone()
        .or(provided_code_sha256.clone())
        .or(effective_code_hash.clone());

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

    let expected_onchain_hash = onchain_info
        .as_ref()
        .map(|(h, _)| h.clone())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["code_hash"].as_str())
                .and_then(clean_hex_hash)
        });

    let mut onchain_matched = false;
    if let Some(ref chain_hash) = expected_onchain_hash {
        let mut candidates: Vec<String> = Vec::new();
        if let Some(ref h) = computed_sha3_hash {
            candidates.push(h.clone());
        }
        if let Some(ref h) = computed_sha256_hash {
            candidates.push(h.clone());
        }
        if let Some(ref h) = provided_code_hash {
            candidates.push(h.clone());
        }
        if let Some(ref h) = provided_code_sha256 {
            candidates.push(h.clone());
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
        if !candidates.iter().any(|c| c == chain_hash) {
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
        .unwrap_or_else(|| {
            // Deterministic source fingerprint when verifying pre-indexing offline
            let canonical = serde_json::to_vec(&clean_files).unwrap_or_default();
            sha3_256_hex(&canonical)
        });
    let final_code_sha256 = effective_code_sha256.unwrap_or_else(|| final_code_hash.clone());
    let final_code_size = onchain_info
        .as_ref()
        .and_then(|(_, sz)| *sz)
        .or(computed_code_size)
        .or_else(|| existing_meta.as_ref().and_then(|m| m["code_size"].as_u64()))
        .unwrap_or(0);

    let verified_at = now_iso_utc();
    let vfs_path = format!("/sources/{chain_id}/{addr}/bundle.json");
    let init_args_hex = extract_str(obj, &["initArgsHex", "init_args_hex"]).map(|s| s.to_string());

    let abi_val = obj.get("abi").cloned().unwrap_or_else(|| json!([]));
    let layout_val = obj.get("layout").cloned();
    let l2_circuits_val = obj.get("l2_circuits").or_else(|| obj.get("circuits")).cloned();

    let name = extract_str(obj, &["name", "contractName", "contract_name"])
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
                .to_string()
        });
    let symbol = extract_str(obj, &["symbol"])
        .map(|s| s.to_string())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["symbol"].as_str())
                .map(|s| s.to_string())
        });
    let description = extract_str(obj, &["description"])
        .map(|s| s.to_string())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["description"].as_str())
                .map(|s| s.to_string())
        });
    let decimals = obj
        .get("decimals")
        .and_then(|v| v.as_u64())
        .or_else(|| existing_meta.as_ref().and_then(|m| m["decimals"].as_u64()));
    let deploy_height = obj
        .get("deployHeight")
        .or_else(|| obj.get("deploy_height"))
        .and_then(|v| v.as_u64())
        .or_else(|| existing_meta.as_ref().and_then(|m| m["deploy_height"].as_u64()))
        .unwrap_or(0);
    let deploy_tx = extract_str(obj, &["deployTx", "deploy_tx"])
        .map(|s| s.to_string())
        .or_else(|| {
            existing_meta
                .as_ref()
                .and_then(|m| m["deploy_tx"].as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    let interfaces: Vec<String> = obj
        .get("interfaces")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_ascii_uppercase()))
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

    let mut bundle = json!({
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
        "files": clean_files,
        "abi": abi_val,
    });
    if let Some(ref ia) = init_args_hex {
        bundle["init_args_hex"] = json!(ia);
    }
    if let Some(lay) = layout_val {
        bundle["layout"] = lay;
    }
    if let Some(circs) = l2_circuits_val {
        bundle["l2_circuits"] = circs;
    }

    let bucket = s3::sources_bucket_from_env()
        .unwrap_or_else(|| DEFAULT_SOURCES_BUCKET.to_string());
    let s3_key = format!("sources/{chain_id}/{addr}/bundle.json");
    let bundle_bytes = match serde_json::to_vec_pretty(&bundle) {
        Ok(b) => b,
        Err(e) => {
            return (
                500,
                json!({ "verified": false, "error": format!("Failed to serialize bundle: {e}") }),
            );
        }
    };

    if let Err(e) = s3::put_json_object(&ddb, &bucket, &s3_key, &bundle_bytes) {
        return (
            502,
            json!({
                "verified": false,
                "error": format!("Failed to persist verified source bundle to S3: {e}")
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
    if let Err(e) = dynamodb::put_item(&ddb, chain_id, "verified_sources", &vs_item) {
        return (
            502,
            json!({
                "verified": false,
                "error": format!("S3 bundle uploaded, but DynamoDB verified_sources PutItem failed: {e}")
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
            "explorer_url": format!("https://fortscan.grexie.com/contract/{addr}#code"),
            "message": if onchain_matched {
                "Contract bytecode hash matched on-chain and verified source was published to /sources S3 VFS."
            } else {
                "Verified source bundle published to /sources S3 VFS and indexed in Fortscan DynamoDB."
            }
        }),
    )
}
