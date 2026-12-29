//! Staged Contract Deployment Intents for Agent -> Honeypot Deep-Link Authorization.
//!
//! Enables AI agents to compile Forlica (`.for`) contracts locally with `forc`, stage the
//! compiled `.wasm`/`.solid` artifact on Fortscan (stored in `/sources` S3 VFS with a tiny
//! `<512B` metadata record in `solid:db`, 30-min TTL), and return a direct Honeypot URL:
//! `https://honeypot.grexie.com/deploy?intent=dep_...`
//!
//! The user opens the link, reviews the verified `SHA3-256` `code_hash`, estimated fee, and
//! target network inside Honeypot, confirms with their Passkey, proves the ZK-STARK locally
//! in browser memory (zero private keys ever touch Fortscan or the agent!), and broadcasts.
//! Honeypot then posts `{ tx_hash, contract_address }` back so both the user and agent get
//! direct Fortscan transaction & contract links.

use crate::auth::AuthContext;
use crate::db::{self, TABLE_AUTH};
use crate::{dynamodb, passkey, s3, verify, vfs};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::borrow::Cow;

const DEPLOY_INTENT_TTL_SECS: u64 = 1800; // 30 minutes
const MAX_DEPLOY_WASM_BYTES: usize = 256 * 1024;
const DEFAULT_SOURCES_BUCKET: &str = "grexie-fortscan-sources-013969385921-eu-west-1";
const HONEYPOT_BASE_URL: &str = "https://honeypot.grexie.com";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployIntentMeta {
    pub intent_id: String,
    pub account_id: String,
    pub chain_id: u64,
    pub name: String,
    pub symbol: Option<String>,
    pub description: Option<String>,
    pub code_hash: String,
    pub code_size: u64,
    pub estimated_fee_base_units: String,
    pub gas_limit: u64,
    #[serde(default)]
    pub init_gas_limit: Option<u64>,
    pub deploy_salt_hex: Option<String>,
    pub init_calldata_hex: Option<String>,
    pub creator_only_init: bool,
    pub status: String, // "pending" | "deployed"
    pub created_at_s: u64,
    pub expires_at_s: u64,
    pub tx_hash: Option<String>,
    pub contract_address: Option<String>,
    pub init_tx_hash: Option<String>,
    pub completed_at_s: Option<u64>,
}

#[derive(Deserialize)]
struct CreateDeployIntentReq<'a> {
    #[serde(alias = "chainId")]
    chain_id: Option<u64>,
    #[serde(
        borrow,
        alias = "compiledWasmBase64",
        alias = "compiledSolidBase64",
        alias = "compiled_solid_base64",
        alias = "bytecode_base64"
    )]
    compiled_wasm_base64: Cow<'a, str>,
    #[serde(alias = "contractName", alias = "contract_name")]
    name: Option<String>,
    symbol: Option<String>,
    description: Option<String>,
    #[serde(alias = "gasLimit")]
    gas_limit: Option<u64>,
    #[serde(alias = "initGasLimit")]
    init_gas_limit: Option<u64>,
    #[serde(alias = "deploySaltHex")]
    deploy_salt_hex: Option<String>,
    #[serde(alias = "initCalldataHex", alias = "init_args_hex", alias = "initArgsHex")]
    init_calldata_hex: Option<String>,
    #[serde(alias = "creatorOnlyInit")]
    creator_only_init: Option<bool>,
}

#[derive(Deserialize)]
struct CompleteDeployIntentReq {
    tx_hash: String,
    contract_address: String,
    #[serde(default)]
    init_tx_hash: Option<String>,
}

fn is_valid_intent_id(id: &str) -> bool {
    id.starts_with("dep_")
        && id.len() >= 20
        && id.len() <= 52
        && id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn clean_hex_exact(raw: &str, expected_bytes: usize) -> Option<String> {
    let clean = raw
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    if clean.len() == expected_bytes * 2 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(clean)
    } else {
        None
    }
}

fn clean_hex_var(raw: &str, max_bytes: usize) -> Option<String> {
    let clean = raw
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() % 2 != 0
        || clean.len() / 2 > max_bytes
        || !clean.bytes().all(|b| b.is_ascii_hexdigit())
    {
        None
    } else {
        Some(clean)
    }
}

/// FIP-100 fixed resource base fee for `Operation::ContractDeploy { code_bytes }`:
/// `250_000_000_000 + code_bytes * 1_000_000` base units (10^-18 FORT).
pub fn estimate_deploy_base_fee(code_bytes: u64) -> u128 {
    250_000_000_000u128.saturating_add((code_bytes as u128).saturating_mul(1_000_000u128))
}

fn format_iso_utc(secs: u64) -> String {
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

/// Validates that `bytes` is either a standard WebAssembly module/component (`\0asm` + v1 or component v0x0d000100)
/// or a portable `.solid` envelope (`SOLID01\0`).
pub fn is_valid_wasm_or_solid_artifact(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    if &bytes[0..4] == b"\0asm" {
        let ver = &bytes[4..8];
        // Core WebAssembly 1.0 module OR WebAssembly Component Model (WASI P2)
        return ver == [0x01, 0x00, 0x00, 0x00] || ver == [0x0d, 0x00, 0x01, 0x00];
    }
    bytes.starts_with(b"SOLID01\0")
}

pub fn create_deploy_intent(raw_body: &[u8], auth: &AuthContext, public_origin: &str) -> (u16, Value) {
    if !auth.authenticated {
        return (
            401,
            json!({ "error": "Authentication required to create a Honeypot deploy authorization link." }),
        );
    }

    let req: CreateDeployIntentReq<'_> = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                json!({ "error": format!("invalid deploy intent JSON: {e}") }),
            );
        }
    };

    let chain_id = req.chain_id.unwrap_or(4314);
    if chain_id == 4134 {
        return (
            400,
            json!({ "error": "Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027) and is not live yet. Use chain_id 4314 (Maranaia Testnet)." }),
        );
    }
    if chain_id != 4314 {
        return (
            400,
            json!({ "error": "unsupported chain_id (currently only 4314 Maranaia Testnet is live)" }),
        );
    }

    let raw_wasm = match base64::engine::general_purpose::STANDARD.decode(req.compiled_wasm_base64.trim()) {
        Ok(b) => b,
        Err(e) => {
            return (
                400,
                json!({ "error": format!("invalid base64 in compiled_wasm_base64: {e}") }),
            );
        }
    };
    if raw_wasm.is_empty() || raw_wasm.len() > MAX_DEPLOY_WASM_BYTES {
        return (
            400,
            json!({ "error": format!("compiled contract bytecode must be 1..={MAX_DEPLOY_WASM_BYTES} bytes") }),
        );
    }
    if !is_valid_wasm_or_solid_artifact(&raw_wasm) {
        return (
            400,
            json!({ "error": "compiled_wasm_base64 must decode to a valid WebAssembly (.wasm component/module with \\0asm header) or .solid (SOLID01) artifact" }),
        );
    }

    let deploy_salt_hex = match req.deploy_salt_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => match clean_hex_exact(s, 32) {
            Some(clean) => Some(clean),
            None => {
                return (
                    400,
                    json!({ "error": "deploy_salt_hex must be exactly 32 bytes (64 hex characters)" }),
                );
            }
        },
        None => None,
    };

    let init_calldata_hex = match req.init_calldata_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => match clean_hex_var(s, 65_536) {
            Some(clean) => {
                if !clean.starts_with("00000000") {
                    return (
                        400,
                        json!({
                            "error": "init_calldata_hex must begin with the 4-byte FIP-4 init selector `0x00000000` (e.g. `0x00000000` for a zero-arg constructor, or `0x00000000` + encoded constructor args)."
                        }),
                    );
                }
                Some(clean)
            }
            None => {
                return (
                    400,
                    json!({ "error": "init_calldata_hex must be valid even-length hex starting with 0x00000000 (<= 64 KiB)" }),
                );
            }
        },
        None => None,
    };

    let init_gas_limit = match req.init_gas_limit {
        None => None,
        Some(g) if (100_000..=10_000_000).contains(&g) => Some(g),
        Some(g) => {
            return (
                400,
                json!({ "error": format!("init_gas_limit must be between 100000 and 10000000 (got {g})") }),
            );
        }
    };

    let mut h = Sha3_256::new();
    h.update(&raw_wasm);
    let code_hash = hex::encode(h.finalize());
    let code_size = raw_wasm.len() as u64;
    let est_fee = estimate_deploy_base_fee(code_size);
    let gas_limit = match req.gas_limit {
        None => 5_000_000,
        Some(g) if (500_000..=50_000_000).contains(&g) => g,
        Some(g) => {
            return (
                400,
                json!({ "error": format!("gas_limit must be between 500000 and 50000000 (got {g})") }),
            );
        }
    };
    let now_s = db::now_epoch_s();
    let expires_at_s = now_s.saturating_add(DEPLOY_INTENT_TTL_SECS);
    let intent_id = format!("dep_{}", db::random_hex(12));
    let name = passkey::sanitize_label(req.name.as_deref(), "Forlica Contract");
    let symbol = req
        .symbol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| passkey::sanitize_label(Some(s), ""));
    let description = req
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(240).collect::<String>());
    let creator_only_init = req.creator_only_init.unwrap_or(init_calldata_hex.is_some());

    let meta = DeployIntentMeta {
        intent_id: intent_id.clone(),
        account_id: auth.account_id.clone(),
        chain_id,
        name: name.clone(),
        symbol: symbol.clone(),
        description: description.clone(),
        code_hash: code_hash.clone(),
        code_size,
        estimated_fee_base_units: est_fee.to_string(),
        gas_limit,
        init_gas_limit,
        deploy_salt_hex: deploy_salt_hex.clone(),
        init_calldata_hex: init_calldata_hex.clone(),
        creator_only_init,
        status: "pending".to_string(),
        created_at_s: now_s,
        expires_at_s,
        tx_hash: None,
        contract_address: None,
        init_tx_hash: None,
        completed_at_s: None,
    };

    // Store raw `.wasm` / `.solid` binary directly in `/sources` S3 VFS (single-shot write,
    // zero 78 KiB JSON re-serialization or escaping, 33% smaller, keeps solid:db item < 512 B!)
    let wasm_rel_path = format!("deploy-intents/{intent_id}.wasm");
    if let Err(vfs_err) = vfs::write_vfs_file("sources", &wasm_rel_path, &raw_wasm) {
        if let Some(ddb) = dynamodb::DynamoConfig::from_env() {
            let bucket =
                s3::sources_bucket_from_env().unwrap_or_else(|| DEFAULT_SOURCES_BUCKET.to_string());
            let s3_key = format!("sources/{wasm_rel_path}");
            if let Err(_s3_err) =
                s3::put_bytes_object(&ddb, &bucket, &s3_key, &raw_wasm, "application/wasm")
            {
                return (
                    502,
                    json!({
                        "error": "failed to persist staged contract bytecode to storage"
                    }),
                );
            }
        } else {
            // Local dev fallback when no S3 mount is attached
            if let Err(db_err) = db::put_raw(
                TABLE_AUTH,
                &format!("DEPLOY_PAYLOAD#{intent_id}"),
                None,
                req.compiled_wasm_base64.trim(),
            ) {
                return (
                    502,
                    json!({ "error": format!("failed to stage deploy intent (VFS: {vfs_err}; db: {db_err})") }),
                );
            }
        }
    }

    if let Err(e) = db::put_json(TABLE_AUTH, &format!("DEPLOY_INTENT#{intent_id}"), None, &meta) {
        return (
            500,
            json!({ "error": format!("failed to persist deploy intent metadata: {e}") }),
        );
    }

    let honeypot_base = std::env::var("HONEYPOT_PUBLIC_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| HONEYPOT_BASE_URL.to_string());

    let authorize_url = if public_origin == "https://fortscan.grexie.com" {
        format!("{honeypot_base}/deploy?intent={intent_id}")
    } else {
        format!(
            "{honeypot_base}/deploy?intent={intent_id}&source={}",
            crate::oauth::url_encode(public_origin)
        )
    };

    (
        201,
        json!({
            "intent_id": intent_id,
            "status": "pending",
            "chain_id": chain_id,
            "name": name,
            "symbol": symbol,
            "code_hash": code_hash,
            "code_size": code_size,
            "estimated_fee_base_units": est_fee.to_string(),
            "gas_limit": gas_limit,
            "init_gas_limit": init_gas_limit.unwrap_or(5_000_000),
            "creator_only_init": creator_only_init,
            "expires_at_epoch_s": expires_at_s,
            "expires_at": format_iso_utc(expires_at_s),
            "authorize_url": authorize_url,
            "status_url": format!("{public_origin}/api/v1/deploy-intents/{intent_id}"),
            "next_steps": [
                format!("Send the user this Honeypot authorization link to sign & deploy with their Passkey: {authorize_url}"),
                format!("After the user authorizes, call `fortscan_get_deploy_intent` with intent_id `{intent_id}` to retrieve `tx_hash` and `contract_address`."),
                "Then verify the contract source via `fortscan_verify_contract` (or `forc verify` with a temporary key from `fortscan_create_temp_api_key`) and share the Fortscan transaction & contract page links with the user."
            ]
        }),
    )
}

pub fn get_deploy_intent(intent_id: &str, include_payload: bool, public_origin: &str) -> (u16, Value) {
    if !is_valid_intent_id(intent_id) {
        return (400, json!({ "error": "invalid deploy intent ID" }));
    }

    let meta: DeployIntentMeta = match db::get_json(
        TABLE_AUTH,
        &format!("DEPLOY_INTENT#{intent_id}"),
        None,
        true,
    ) {
        Ok(Some(m)) => m,
        Ok(None) => return (404, json!({ "error": "deploy intent not found" })),
        Err(e) => return (500, json!({ "error": format!("deploy intent lookup failed: {e}") })),
    };

    let now_s = db::now_epoch_s();
    let expired = meta.status == "pending" && now_s > meta.expires_at_s;

    let net_slug = if meta.chain_id == 4134 { "mainnet" } else { "testnet-maranaia" };
    let mut out = json!({
        "intent_id": meta.intent_id,
        "status": if expired { "expired" } else { meta.status.as_str() },
        "chain_id": meta.chain_id,
        "name": meta.name,
        "symbol": meta.symbol,
        "description": meta.description,
        "code_hash": meta.code_hash,
        "code_size": meta.code_size,
        "estimated_fee_base_units": meta.estimated_fee_base_units,
        "gas_limit": meta.gas_limit,
        "init_gas_limit": meta.init_gas_limit.unwrap_or(5_000_000),
        "deploy_salt_hex": meta.deploy_salt_hex,
        "init_calldata_hex": meta.init_calldata_hex,
        "creator_only_init": meta.creator_only_init,
        "created_at_s": meta.created_at_s,
        "expires_at_s": meta.expires_at_s,
        "expires_at": format_iso_utc(meta.expires_at_s),
        "tx_hash": meta.tx_hash,
        "contract_address": meta.contract_address,
        "init_tx_hash": meta.init_tx_hash,
        "tx_url": meta.tx_hash.as_ref().map(|h| format!("{public_origin}/{net_slug}/tx/{h}")),
        "contract_url": meta.contract_address.as_ref().map(|a| format!("{public_origin}/{net_slug}/contract/{a}")),
        "authorize_url": format!("{HONEYPOT_BASE_URL}/deploy?intent={}", meta.intent_id),
    });

    if expired {
        return (410, out);
    }

    if include_payload {
        let wasm_rel_path = format!("deploy-intents/{intent_id}.wasm");
        let wasm_bytes_opt = vfs::read_vfs_file("sources", &wasm_rel_path).or_else(|| {
            let ddb = dynamodb::DynamoConfig::from_env()?;
            let bucket =
                s3::sources_bucket_from_env().unwrap_or_else(|| DEFAULT_SOURCES_BUCKET.to_string());
            s3::get_object(&ddb, &bucket, &format!("sources/{wasm_rel_path}"))
                .ok()
                .flatten()
        });

        if let Some(raw_wasm) = wasm_bytes_opt {
            out["compiled_wasm_base64"] =
                json!(base64::engine::general_purpose::STANDARD.encode(&raw_wasm));
        } else {
            // Legacy JSON payload fallback
            let rel_path = format!("deploy-intents/{intent_id}.json");
            let raw_opt = vfs::read_vfs_file("sources", &rel_path)
                .or_else(|| {
                    let ddb = dynamodb::DynamoConfig::from_env()?;
                    let bucket = s3::sources_bucket_from_env()
                        .unwrap_or_else(|| DEFAULT_SOURCES_BUCKET.to_string());
                    s3::get_object(&ddb, &bucket, &format!("sources/{rel_path}"))
                        .ok()
                        .flatten()
                })
                .or_else(|| {
                    db::get_raw(TABLE_AUTH, &format!("DEPLOY_PAYLOAD#{intent_id}"), None, true)
                        .ok()
                        .flatten()
                        .map(|s| s.into_bytes())
                });

            if let Some(raw) = raw_opt {
                if let Ok(payload_val) = serde_json::from_slice::<Value>(&raw) {
                    if let Some(b64) = payload_val.get("compiled_wasm_base64") {
                        out["compiled_wasm_base64"] = b64.clone();
                    }
                } else if let Ok(raw_str) = std::str::from_utf8(&raw) {
                    let trimmed = raw_str.trim();
                    if !trimmed.is_empty() {
                        out["compiled_wasm_base64"] = json!(trimmed);
                    }
                }
            }
        }
    }

    (200, out)
}

pub fn complete_deploy_intent(intent_id: &str, raw_body: &[u8], public_origin: &str) -> (u16, Value) {
    if !is_valid_intent_id(intent_id) {
        return (400, json!({ "error": "invalid deploy intent ID" }));
    }

    let req: CompleteDeployIntentReq = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(e) => return (400, json!({ "error": format!("invalid completion payload: {e}") })),
    };

    let Some(tx_hash) = clean_hex_exact(&req.tx_hash, 32) else {
        return (400, json!({ "error": "tx_hash must be a 64-character hex string" }));
    };
    let addr = req.contract_address.trim().to_ascii_lowercase();
    if !verify::is_valid_fort_address(&addr) {
        return (400, json!({ "error": "contract_address must be a valid Bech32m fort1... address" }));
    }
    let init_tx_hash = match req.init_tx_hash.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => match clean_hex_exact(h, 32) {
            Some(clean) => Some(clean),
            None => return (400, json!({ "error": "init_tx_hash must be 64-character hex" })),
        },
        None => None,
    };

    let pk = format!("DEPLOY_INTENT#{intent_id}");
    let mut meta: DeployIntentMeta = match db::get_json(TABLE_AUTH, &pk, None, true) {
        Ok(Some(m)) => m,
        Ok(None) => return (404, json!({ "error": "deploy intent not found" })),
        Err(e) => return (500, json!({ "error": format!("deploy intent lookup error: {e}") })),
    };

    let now_s = db::now_epoch_s();
    if meta.status == "pending" && now_s > meta.expires_at_s {
        return (410, json!({ "error": "deploy intent expired" }));
    }
    if meta.status == "deployed" && meta.tx_hash.as_deref() != Some(tx_hash.as_str()) {
        return (409, json!({ "error": "deploy intent was already completed with a different transaction" }));
    }

    meta.status = "deployed".to_string();
    meta.tx_hash = Some(tx_hash.clone());
    meta.contract_address = Some(addr.clone());
    if init_tx_hash.is_some() {
        meta.init_tx_hash = init_tx_hash.clone();
    }
    meta.completed_at_s = Some(now_s);

    if let Err(e) = db::put_json(TABLE_AUTH, &pk, None, &meta) {
        return (500, json!({ "error": format!("failed to update deploy intent: {e}") }));
    }

    let net_slug = if meta.chain_id == 4134 { "mainnet" } else { "testnet-maranaia" };
    let tx_url = format!("{public_origin}/{net_slug}/tx/{tx_hash}");
    let contract_url = format!("{public_origin}/{net_slug}/contract/{addr}");
    (
        200,
        json!({
            "ok": true,
            "intent_id": intent_id,
            "status": "deployed",
            "tx_hash": tx_hash,
            "contract_address": addr,
            "init_tx_hash": meta.init_tx_hash,
            "tx_url": tx_url,
            "contract_url": contract_url,
        }),
    )
}
