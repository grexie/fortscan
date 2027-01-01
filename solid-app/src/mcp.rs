//! Streamable HTTP Model Context Protocol (MCP) Server (`POST /mcp` & `GET /mcp`),
//! MCP Resource (`fortscan://skill/SKILL.md`), OpenAPI 3.1 (`/api/v1/openapi.json`),
//! and comprehensive Agent Skill manifest (`/skill/SKILL.md`).
//!
//! Authentication: Passkey OAuth 2.1 + PKCE ceremony (`/.well-known/oauth-protected-resource`)
//! or Passkey-minted API keys. All limits are enforced per account across all keys & MCP sessions:
//! - Read account:   60 req/min
//! - Verify account: 120 req/min
//! - Verification:   5 verifications/min
//! - Temp CLI keys:  up to 2 active per account, <= 30 min TTL, revocable

use crate::auth::{self, AuthContext};
use crate::passkey::{
    self, ApiKeyKind, DEFAULT_TEMP_API_KEY_TTL_SECS, MAX_TEMP_API_KEYS, MAX_TEMP_API_KEY_TTL_SECS,
    MIN_TEMP_API_KEY_TTL_SECS,
};
use crate::{
    db, deploy_intent, dynamodb, mcp_analytics, rpc_fetch_bytes, rpc_fetch_json, rpc_post_json,
    tx_index, verify,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Value};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SKILL_RESOURCE_URI: &str = "fortscan://skill/SKILL.md";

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

pub fn mcp_info_json(auth: &AuthContext, origin: &str) -> Value {
    json!({
        "name": "fortscan",
        "version": env!("CARGO_PKG_VERSION"),
        "transport": "streamable-http",
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "endpoint": format!("{origin}/mcp"),
        "skill": format!("{origin}/skill/SKILL.md"),
        "openapi": format!("{origin}/api/v1/openapi.json"),
        "oauth": {
            "protected_resource_metadata": format!("{origin}/.well-known/oauth-protected-resource"),
            "authorization_server_metadata": format!("{origin}/.well-known/oauth-authorization-server"),
            "ceremony": "WebAuthn Passkey OAuth 2.1 + PKCE S256"
        },
        "auth": {
            "authenticated": auth.authenticated,
            "kind": auth.kind.as_str(),
            "account_id": auth.account_id,
            "label": auth.label,
            "scopes": auth.scopes,
            "rate_limit_rpm": auth.rate_limit_rpm,
            "verify_limit_per_min": auth.verify_limit_per_min,
            "max_temp_api_keys": MAX_TEMP_API_KEYS,
            "max_temp_api_key_ttl_seconds": MAX_TEMP_API_KEY_TTL_SECS
        },
        "tools_count": 20
    })
}

pub fn tools_list() -> Value {
    json!([
        {
            "name": "fortscan_status",
            "description": "Fetch Fortitude network status (finalized height, BFT quorum, protocol version), FIP-104 certified supply, and Fortscan indexer cursor.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 }
                }
            }
        },
        {
            "name": "fortscan_get_block",
            "description": "Fetch a finalized Fortitude block by decimal height or 64-hex block hash, plus its BFT FinalityCertificate when available.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "height_or_hash": { "type": "string", "description": "Block height (e.g. '1099') or 64-hex block hash" }
                },
                "required": ["height_or_hash"]
            }
        },
        {
            "name": "fortscan_get_tx",
            "description": "Fetch a Fortitude shielded transaction, execution receipt, and decoded contract logs by 64-hex tx hash (never exposes user keys or private amounts).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "tx_hash": { "type": "string", "description": "64-hex transaction hash (with or without 0x)" }
                },
                "required": ["tx_hash"]
            }
        },
        {
            "name": "fortscan_list_contracts",
            "description": "List indexed Fortitude smart contracts and tokens from DynamoDB, optionally filtered by FRC-165 standard (ALL, FRC20, FRC721, FRC1155, FRC4626, FRC34, FRC734, FRC3455, FRC2634, FRC4634, FRC134, FRC135).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "category": { "type": "string", "default": "ALL" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                }
            }
        },
        {
            "name": "fortscan_get_contract",
            "description": "Fetch full metadata, detected FRC-165 standards, bytecode size, FIP-115 custody balance, and verification status for a fort1... contract.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address": { "type": "string", "description": "Bech32m fort1... contract address" }
                },
                "required": ["address"]
            }
        },
        {
            "name": "fortscan_get_verified_source",
            "description": "Retrieve verified Forlica (.for) source files, FIP-4 JSON ABI, forlica-slots-v1 storage layout, forc version, and code_sha256 from Fortscan's /sources S3 VFS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address": { "type": "string", "description": "Bech32m fort1... contract address" },
                    "include_files": { "type": "boolean", "default": true, "description": "Include full .for file source text (set false for ABI/metadata only)" }
                },
                "required": ["address"]
            }
        },
        {
            "name": "fortscan_get_contract_txs",
            "description": "List recent indexed contract calls and FIP-4 selectors for a fort1... contract.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 25 }
                },
                "required": ["address"]
            }
        },
        {
            "name": "fortscan_get_token_holders",
            "description": "List ranked public contract-scoped tag32 token holders for public standards (FRC-20/721/1155/4626). Returns empty for shielded ZK-STARK standards (FRC-34/734).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "required": ["address"]
            }
        },
        {
            "name": "fortscan_get_tag_activity",
            "description": "Fetch indexed contract-scoped activity for a 32-byte caller tag32 (64-hex).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "tag32": { "type": "string", "description": "64-hex contract-scoped caller tag" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "required": ["tag32"]
            }
        },
        {
            "name": "fortscan_read_contract",
            "description": "Execute a read-only FIP-4 view call (`POST /call`) or inspect a raw 32-byte storage slot (`GET /storage/{addr}/{key}`) optionally at historical `?height=H`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address": { "type": "string", "description": "Target fort1... contract address" },
                    "calldata_hex": { "type": "string", "description": "FIP-4 4-byte selector + encoded args hex for read-only fort_call" },
                    "storage_key_hex": { "type": "string", "description": "32-byte hex storage slot key to inspect via /storage" },
                    "caller_tag_hex": { "type": "string", "description": "Optional caller_tag hex for fort_call" },
                    "height": { "type": "integer", "description": "Optional historical block height" }
                },
                "required": ["address"]
            }
        },
        {
            "name": "fortscan_search",
            "description": "Universal Fortscan search across verified contracts, token names/symbols, note commitments, spent nullifiers, and tag32 activity.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "query": { "type": "string" }
                },
                "required": ["query"]
            }
        },
        {
            "name": "fortscan_verify_contract",
            "description": "Verify and publish Forlica (.for) source files, FIP-4 ABI, and forlica-slots-v1 layout for a deployed fort1... contract. Limited to 5 verifications/min per account across REST & MCP.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address": { "type": "string", "description": "Deployed Bech32m fort1... contract address" },
                    "forc_version": { "type": "string", "default": "v0.9.5" },
                    "storage_target": { "type": "string", "enum": ["slots", "legacy"], "default": "slots" },
                    "entry_file": { "type": "string", "description": "Entry .for path inside `files`" },
                    "files": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Map of relative .for paths to source code strings" },
                    "deploy_intent_id": { "type": "string", "description": "Optional staged `dep_...` intent ID from `fortscan_create_deploy_intent` to reuse its already-hashed WASM bytecode for `code_hash` matching and `l2_circuits` `verifier_id_hex` pinning without re-uploading base64 (recommended for >40 KiB contracts with large ABIs and L2 circuits)" },
                    "compiled_wasm_base64": { "type": "string", "description": "Base64-encoded WASI P2 .wasm component or .solid artifact compiled by forc (optional if `deploy_intent_id` or `code_hash` is supplied)" },
                    "code_hash": { "type": "string", "description": "Optional 64-hex SHA3-256 on-chain code_hash" },
                    "abi": { "description": "Optional FIP-4 JSON ABI" },
                    "layout": { "description": "Optional forlica-slots-v1 storage layout manifest" },
                    "l2_circuits": { "type": "array", "description": "Optional array of compiled FIP-114 Level 2 ZK circuit descriptors exported by `forc build --circuits <file.circuits.json>` (each circuit's 32-byte verifier_id_hex is validated against the deployed WASM bytecode when compiled_wasm_base64 is provided)" },
                    "name": { "type": "string" },
                    "symbol": { "type": "string" },
                    "description": { "type": "string" },
                    "interfaces": { "type": "array", "items": { "type": "string" } },
                    "init_args_hex": { "type": "string" },
                    "deploy_height": { "type": "integer" },
                    "deploy_tx": { "type": "string" }
                },
                "required": ["address", "entry_file", "files"]
            }
        },
        {
            "name": "fortscan_create_temp_api_key",
            "description": "Mint a temporary, revocable CLI API key (`fs_tmp_...`) lasting 60..=1800 seconds (max 30 minutes) so an agent can run `fort deploy --verify` or `forc verify` locally. At most 2 active temporary keys per account; strictly bound by the user's per-account API (60/120 req/min) and verification (5/min) limits.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": { "type": "string", "description": "Human-readable label (e.g. 'forc verify Token.for')", "default": "MCP CLI deploy/verify" },
                    "scopes": {
                        "type": "array",
                        "items": { "type": "string", "enum": ["read", "verify"] },
                        "default": ["read", "verify"]
                    },
                    "ttl_seconds": {
                        "type": "integer",
                        "minimum": 60,
                        "maximum": 1800,
                        "default": 900,
                        "description": "Lifetime in seconds (min 60, max 1800 = 30 minutes)"
                    }
                }
            }
        },
        {
            "name": "fortscan_list_temp_api_keys",
            "description": "List active temporary MCP CLI API keys for the signed-in Passkey account (metadata & expiry only, never plaintext secrets).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "fortscan_revoke_temp_api_key",
            "description": "Immediately revoke an active temporary MCP CLI API key by `key_id` (`fst_...`), freeing one of the 2 temporary key slots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key_id": { "type": "string", "description": "Temporary key ID (e.g. 'fst_...')" }
                },
                "required": ["key_id"]
            }
        },
        {
            "name": "fortscan_create_deploy_intent",
            "description": "Stage a compiled Forlica `.wasm`/`.solid` contract (<= 256 KiB) and generate a direct Honeypot deep link (`https://honeypot.grexie.com/deploy?intent=...`) so the user can review the SHA3-256 code hash, sign with their Passkey, and broadcast the shielded contract deployment without ever exposing wallet keys to the agent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "compiled_wasm_base64": { "type": "string", "description": "Base64-encoded WASI P2 .wasm component or .solid artifact compiled by `forc build`" },
                    "name": { "type": "string", "description": "Contract display name shown on Honeypot authorization screen" },
                    "symbol": { "type": "string", "description": "Optional token symbol" },
                    "description": { "type": "string", "description": "Optional short description of what the contract does" },
                    "gas_limit": { "type": "integer", "default": 5000000, "description": "Deployment gas limit (500,000..=50,000,000, default 5,000,000)" },
                    "init_gas_limit": { "type": "integer", "default": 5000000, "description": "Optional gas limit for the follow-up constructor init (0x00000000) call (100,000..=10,000,000, default 5,000,000)" },
                    "deploy_salt_hex": { "type": "string", "description": "Optional 32-byte (64-hex) deterministic deploy salt" },
                    "init_calldata_hex": { "type": "string", "description": "Optional FIP-4 constructor calldata hex — MUST include the 4-byte `0x00000000` init selector prefix (e.g. `0x00000000` for zero-arg constructor, or `0x00000000` + FIP-4 encoded arguments)." },
                    "creator_only_init": { "type": "boolean", "description": "Lock `0x00000000` init strictly to the deployer's scoped caller_tag via FORTDEP1 envelope (defaults true when init_calldata_hex is provided)" }
                },
                "required": ["compiled_wasm_base64", "name"]
            }
        },
        {
            "name": "fortscan_get_deploy_intent",
            "description": "Check whether the user has authorized & broadcast a staged Honeypot deploy intent (`dep_...`), returning `status`, `tx_hash`, `contract_address`, and direct Fortscan `tx_url` & `contract_url` links.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "intent_id": { "type": "string", "description": "Deploy intent ID (e.g. 'dep_...')" }
                },
                "required": ["intent_id"]
            }
        },
        {
            "name": "fortscan_create_deploy_bundle",
            "description": "Stage a multi-step dependent contract deployment + follow-up calls bundle (`bun_...`, TTL up to 24h) reviewed once and resumable in a single Honeypot session (`https://honeypot.grexie.com/deploy?bundle=bun_...`). Each step references a pre-staged `intent_id` (recommended for 4+ contracts) or inline `compiled_wasm_base64`, and may declare `init_refs: [{ byte_offset, ref: '<earlier step id>' }]` so Honeypot patches newly deployed contract addresses into constructor calldata automatically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "name": { "type": "string", "description": "Bundle display name shown in Honeypot" },
                    "description": { "type": "string" },
                    "ttl_seconds": { "type": "integer", "minimum": 300, "maximum": 86400, "default": 86400 },
                    "steps": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "intent_id": { "type": "string" },
                                "compiled_wasm_base64": { "type": "string" },
                                "name": { "type": "string" },
                                "symbol": { "type": "string" },
                                "description": { "type": "string" },
                                "gas_limit": { "type": "integer" },
                                "init_gas_limit": { "type": "integer" },
                                "deploy_salt_hex": { "type": "string" },
                                "init_calldata_hex": { "type": "string" },
                                "creator_only_init": { "type": "boolean" },
                                "init_refs": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "byte_offset": { "type": "integer", "minimum": 4 },
                                            "ref": { "type": "string" }
                                        },
                                        "required": ["byte_offset", "ref"]
                                    }
                                }
                            },
                            "required": ["id"]
                        }
                    },
                    "calls": {
                        "type": "array",
                        "maxItems": 20,
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "label": { "type": "string" },
                                "description": { "type": "string" },
                                "target_ref": { "type": "string" },
                                "target_address": { "type": "string" },
                                "calldata_hex": { "type": "string" },
                                "call_refs": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "byte_offset": { "type": "integer", "minimum": 4 },
                                            "ref": { "type": "string" }
                                        },
                                        "required": ["byte_offset", "ref"]
                                    }
                                },
                                "scoped_tag_slots": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "byte_offset": { "type": "integer", "minimum": 4 },
                                            "ref": { "type": "string" },
                                            "contract_address": { "type": "string" }
                                        },
                                        "required": ["byte_offset"]
                                    }
                                },
                                "attached_value_base_units": { "type": "string" },
                                "gas_limit": { "type": "integer", "default": 5000000 }
                            },
                            "required": ["id", "calldata_hex"]
                        }
                    }
                },
                "required": ["steps"]
            }
        },
        {
            "name": "fortscan_get_deploy_bundle",
            "description": "Inspect live progress, deployed contract addresses, init tx hashes, and follow-up call tx hashes for a staged Honeypot deploy bundle (`bun_...`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bundle_id": { "type": "string", "description": "Deploy bundle ID (e.g. 'bun_...')" }
                },
                "required": ["bundle_id"]
            }
        },
        {
            "name": "fortscan_get_contract_logs",
            "description": "Fetch raw contract event logs (including shielded note commitments & encryptedNotes for rebuilding FRC-34 or ShieldedAssetVault Merkle trees) for a fort1... contract over a <=1,000-block window.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address": { "type": "string", "description": "Bech32m fort1... contract address" },
                    "from_block": { "type": "integer", "minimum": 1, "default": 1 },
                    "to_block": { "type": "integer", "minimum": 1 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 500 }
                },
                "required": ["address"]
            }
        }
    ])
}

fn net_slug_for_chain(chain_id: u64) -> &'static str {
    if chain_id == 4134 {
        "mainnet"
    } else {
        "testnet-maranaia"
    }
}

fn parse_chain_id(args: &Value) -> Result<u64, String> {
    match args.get("chain_id").or_else(|| args.get("chainId")) {
        None | Some(Value::Null) => Ok(4314),
        Some(v) => match v.as_u64() {
            Some(4314) => Ok(4314),
            Some(4134) => Ok(4134),
            _ => Err("`chain_id` must be 4314 (Maranaia Testnet) or 4134 (Mainnet)".to_string()),
        },
    }
}

fn parse_bounded_u64(
    args: &Value,
    field: &str,
    min: u64,
    max: u64,
    default: u64,
) -> Result<u64, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let Some(n) = v.as_u64() else {
                return Err(format!("`{field}` must be an integer between {min} and {max}"));
            };
            if n < min || n > max {
                return Err(format!("`{field}` must be between {min} and {max} (got {n})"));
            }
            Ok(n)
        }
    }
}

// ============================================================================
// Zero-DOM Streaming Serde Views (Skip 110 KB STARK proofs, 52 KB BFT sigs, 119 KB bytecode)
// ============================================================================

#[derive(Deserialize, Serialize)]
struct CompactEncryptedNote {
    #[serde(default)]
    ephemeral_tag: Option<String>,
    #[serde(default)]
    mac: Option<String>,
    #[serde(default, skip_serializing)]
    kem_ciphertext: Option<IgnoredAny>,
    #[serde(default, skip_serializing)]
    ciphertext: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct RawShieldedTx {
    #[serde(default)]
    anchor_root: Option<String>,
    #[serde(default)]
    attached_value_commitment: Option<String>,
    #[serde(default)]
    caller_tag: Option<String>,
    #[serde(default)]
    deploy_salt: Option<Value>,
    #[serde(default)]
    disclosed_value: Option<Value>,
    #[serde(default)]
    encrypted_notes: Vec<CompactEncryptedNote>,
    #[serde(default)]
    fee: Option<Value>,
    #[serde(default)]
    fee_sponsor: Option<Value>,
    #[serde(default)]
    has_mode_b_deposit: Option<bool>,
    #[serde(default)]
    nullifiers: Vec<Value>,
    #[serde(default)]
    output_commitments: Vec<Value>,
    #[serde(default)]
    payload: Option<String>,
    #[serde(default)]
    target_contract: Option<String>,
}

#[derive(Deserialize)]
struct RawTxKind {
    #[serde(rename = "Shielded", default)]
    shielded: Option<RawShieldedTx>,
    #[serde(rename = "System", default)]
    system: Option<Value>,
    #[serde(rename = "Public", default)]
    public: Option<Value>,
}

#[derive(Deserialize)]
struct RawTxBody {
    #[serde(default)]
    chain_id: Option<u64>,
    #[serde(default)]
    gas_limit: Option<u64>,
    #[serde(default)]
    gas_price: Option<u64>,
    #[serde(default)]
    kind: Option<RawTxKind>,
    #[serde(default)]
    read_set: Vec<Value>,
    #[serde(default)]
    write_set: Vec<Value>,
}

fn compact_tx_body(b: RawTxBody) -> Value {
    let kind_json = match b.kind {
        Some(RawTxKind {
            shielded: Some(s), ..
        }) => {
            let (payload_preview, payload_bytes, payload_truncated) = match s.payload {
                Some(ref p) => {
                    let clean = p.trim_start_matches("0x");
                    let byte_len = clean.len() / 2;
                    if p.len() > 2050 {
                        (Some(format!("{}...", &p[..2050])), byte_len, true)
                    } else {
                        (Some(p.clone()), byte_len, false)
                    }
                }
                None => (None, 0, false),
            };
            let selector = payload_preview.as_deref().and_then(|p| {
                let c = p.trim_start_matches("0x");
                if c.len() >= 8 {
                    Some(format!("0x{}", &c[..8]))
                } else {
                    None
                }
            });
            json!({
                "Shielded": {
                    "anchor_root": s.anchor_root,
                    "attached_value_commitment": s.attached_value_commitment,
                    "caller_tag": s.caller_tag,
                    "target_contract": s.target_contract,
                    "deploy_salt": s.deploy_salt,
                    "disclosed_value": s.disclosed_value,
                    "fee": s.fee,
                    "fee_sponsor": s.fee_sponsor,
                    "has_mode_b_deposit": s.has_mode_b_deposit,
                    "nullifiers": s.nullifiers,
                    "output_commitments": s.output_commitments,
                    "encrypted_notes_count": s.encrypted_notes.len(),
                    "encrypted_notes": s.encrypted_notes,
                    "selector_hex": selector,
                    "payload_bytes": payload_bytes,
                    "payload_truncated": payload_truncated,
                    "payload": payload_preview
                }
            })
        }
        Some(RawTxKind {
            system: Some(v), ..
        }) => json!({ "System": v }),
        Some(RawTxKind {
            public: Some(v), ..
        }) => json!({ "Public": v }),
        _ => Value::Null,
    };
    json!({
        "chain_id": b.chain_id,
        "gas_limit": b.gas_limit,
        "gas_price": b.gas_price,
        "kind": kind_json,
        "read_set": b.read_set,
        "write_set": b.write_set
    })
}

#[derive(Deserialize)]
struct RawTxResponse {
    #[serde(default)]
    block_hash: Option<String>,
    #[serde(default)]
    block_height: Option<u64>,
    #[serde(default)]
    body: Option<RawTxBody>,
    #[serde(default)]
    decoded_logs: Vec<Value>,
    #[serde(default)]
    finalized: Option<bool>,
    #[serde(default)]
    receipt: Option<Value>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    timestamp_ms: Option<u64>,
    #[serde(default)]
    tx_hash: Option<String>,
    #[serde(default)]
    tx_index: Option<u64>,
    #[serde(default)]
    witness: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct RawBlockHeader {
    #[serde(default)]
    chain_id: Option<u64>,
    #[serde(default)]
    height: Option<u64>,
    #[serde(default)]
    timestamp_ms: Option<u64>,
    #[serde(default)]
    parent_hash: Option<String>,
    #[serde(default)]
    state_root: Option<String>,
    #[serde(default)]
    accounts_root: Option<String>,
    #[serde(default)]
    note_root: Option<String>,
    #[serde(default)]
    nullifier_root: Option<String>,
    #[serde(default)]
    tx_root: Option<String>,
    #[serde(default)]
    receipt_root: Option<String>,
    #[serde(default)]
    committee_root: Option<String>,
    #[serde(default)]
    beacon_root: Option<String>,
    #[serde(default)]
    base_fee_burned: Option<Value>,
    #[serde(default)]
    protocol_version: Option<u64>,
    #[serde(default)]
    proposer: Option<String>,
    #[serde(default)]
    proposer_pubkey: Option<IgnoredAny>,
    #[serde(default)]
    proposer_sig: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct RawBftSig {
    #[serde(default)]
    validator: Option<String>,
    #[serde(default)]
    sig_alg: Option<String>,
    #[serde(default)]
    pubkey: Option<IgnoredAny>,
    #[serde(default)]
    signature: Option<IgnoredAny>,
    #[serde(default)]
    checkpoint_sig: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct RawBftQc {
    #[serde(default)]
    block_hash: Option<String>,
    #[serde(default)]
    chain_id: Option<u64>,
    #[serde(default)]
    genesis_hash: Option<String>,
    #[serde(default)]
    height: Option<u64>,
    #[serde(default)]
    manifest_hash: Option<String>,
    #[serde(default)]
    protocol_version: Option<u64>,
    #[serde(default)]
    roots: Option<Value>,
    #[serde(default)]
    round: Option<u64>,
    #[serde(default)]
    timestamp_ms: Option<u64>,
    #[serde(default)]
    vote_type: Option<String>,
    #[serde(default)]
    signatures: Vec<RawBftSig>,
}

#[derive(Deserialize)]
struct RawBlockResponse {
    #[serde(default)]
    block_hash: Option<String>,
    #[serde(default)]
    finalized: Option<bool>,
    header: RawBlockHeader,
    #[serde(default)]
    bft_qc: Option<RawBftQc>,
    #[serde(default)]
    txs: Vec<RawTxBody>,
    #[serde(default)]
    receipts: Vec<Value>,
    #[serde(default)]
    witnesses: Option<IgnoredAny>,
    #[serde(default)]
    proposer_tip_note: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct RawFinalityAttestation {
    #[serde(default)]
    validator: Option<String>,
    #[serde(default)]
    sig_alg: Option<String>,
    #[serde(default)]
    pubkey: Option<IgnoredAny>,
    #[serde(default)]
    signature: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct RawFinalityResponse {
    #[serde(default)]
    block_hash: Option<String>,
    #[serde(default)]
    chain_id: Option<u64>,
    #[serde(default)]
    genesis_hash: Option<String>,
    #[serde(default)]
    height: Option<u64>,
    #[serde(default)]
    manifest_hash: Option<String>,
    #[serde(default)]
    roots: Option<Value>,
    #[serde(default)]
    attestations: Vec<RawFinalityAttestation>,
}

fn fetch_compact_tx(chain_id: u64, tx_hash: &str) -> Result<Value, String> {
    let bytes = rpc_fetch_bytes(chain_id, &format!("/tx/{tx_hash}?include_witness=false"))?;
    let raw: RawTxResponse =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid upstream tx JSON: {e}"))?;
    let has_witness = raw.witness.is_some();
    Ok(json!({
        "tx_hash": raw.tx_hash.unwrap_or_else(|| tx_hash.to_string()),
        "block_hash": raw.block_hash,
        "block_height": raw.block_height,
        "tx_index": raw.tx_index,
        "timestamp_ms": raw.timestamp_ms,
        "status": raw.status,
        "finalized": raw.finalized,
        "body": raw.body.map(compact_tx_body),
        "receipt": raw.receipt,
        "decoded_logs": raw.decoded_logs,
        "witness_omitted": has_witness,
        "note": "Large ZK-STARK proofs and ML-KEM ciphertexts are omitted to stay compact; fetch raw witness directly from archive RPC if needed."
    }))
}

fn fetch_compact_block(chain_id: u64, path: &str) -> Result<(Option<u64>, Value), String> {
    let bytes = rpc_fetch_bytes(chain_id, path)?;
    let raw: RawBlockResponse =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid upstream block JSON: {e}"))?;
    let height = raw.header.height;
    let qc_json = raw.bft_qc.map(|qc| {
        let signers: Vec<String> = qc
            .signatures
            .iter()
            .filter_map(|s| s.validator.clone())
            .collect();
        json!({
            "block_hash": qc.block_hash,
            "chain_id": qc.chain_id,
            "genesis_hash": qc.genesis_hash,
            "height": qc.height,
            "manifest_hash": qc.manifest_hash,
            "protocol_version": qc.protocol_version,
            "roots": qc.roots,
            "round": qc.round,
            "timestamp_ms": qc.timestamp_ms,
            "vote_type": qc.vote_type,
            "signature_count": qc.signatures.len(),
            "validators_signed": signers,
            "signatures_omitted": true
        })
    });
    let txs_compact: Vec<Value> = raw.txs.into_iter().map(compact_tx_body).collect();
    let blk_json = json!({
        "block_hash": raw.block_hash,
        "finalized": raw.finalized.unwrap_or(true),
        "header": {
            "chain_id": raw.header.chain_id,
            "height": raw.header.height,
            "timestamp_ms": raw.header.timestamp_ms,
            "parent_hash": raw.header.parent_hash,
            "state_root": raw.header.state_root,
            "accounts_root": raw.header.accounts_root,
            "note_root": raw.header.note_root,
            "nullifier_root": raw.header.nullifier_root,
            "tx_root": raw.header.tx_root,
            "receipt_root": raw.header.receipt_root,
            "committee_root": raw.header.committee_root,
            "beacon_root": raw.header.beacon_root,
            "base_fee_burned": raw.header.base_fee_burned,
            "protocol_version": raw.header.protocol_version,
            "proposer": raw.header.proposer
        },
        "bft_qc": qc_json,
        "tx_count": txs_compact.len(),
        "txs": txs_compact,
        "receipts": raw.receipts,
        "witnesses_and_signatures_omitted": true
    });
    Ok((height, blk_json))
}

fn fetch_compact_finality(chain_id: u64, height: u64) -> Option<Value> {
    let bytes = rpc_fetch_bytes(chain_id, &format!("/finality/{height}")).ok()?;
    let raw: RawFinalityResponse = serde_json::from_slice(&bytes).ok()?;
    let validators: Vec<String> = raw
        .attestations
        .iter()
        .filter_map(|a| a.validator.clone())
        .collect();
    Some(json!({
        "block_hash": raw.block_hash,
        "chain_id": raw.chain_id,
        "genesis_hash": raw.genesis_hash,
        "height": raw.height,
        "manifest_hash": raw.manifest_hash,
        "roots": raw.roots,
        "attestation_count": raw.attestations.len(),
        "validators": validators,
        "signatures_omitted": true
    }))
}

fn mcp_tool_ok(data: Value) -> Value {
    let text = serde_json::to_string(&data).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": data,
        "isError": false
    })
}

fn mcp_tool_err(msg: impl Into<String>) -> Value {
    let m = msg.into();
    json!({
        "content": [{ "type": "text", "text": m }],
        "isError": true
    })
}

fn execute_tool(name: &str, args: &Value, auth: &AuthContext, public_origin: &str) -> Value {
    let chain_id = match parse_chain_id(args) {
        Ok(c) => c,
        Err(e) => return mcp_tool_err(e),
    };
    let net_slug = net_slug_for_chain(chain_id);
    let ddb = dynamodb::DynamoConfig::from_env();

    match name {
        "fortscan_status" => {
            if chain_id == 4134 {
                return mcp_tool_ok(json!({
                    "chain_id": 4134,
                    "network": "Fortitude Mainnet",
                    "live": false,
                    "coming_soon": "Expected March–April 2027",
                    "rpc_online": false,
                    "explorer_url": format!("{public_origin}/mainnet")
                }));
            }
            if let Some(ref cfg) = ddb {
                tx_index::sync_tip_to_dynamodb(chain_id, cfg);
            }
            let status = rpc_fetch_json(chain_id, "/status").ok();
            let supply = rpc_fetch_json(chain_id, "/supply").ok();
            let cursor = ddb.as_ref().and_then(|cfg| {
                dynamodb::get_item_pk(cfg, chain_id, "meta", "key", "indexer_cursor")
                    .ok()
                    .flatten()
            });
            mcp_tool_ok(json!({
                "chain_id": chain_id,
                "rpc_online": status.is_some(),
                "node_status": status,
                "supply": supply,
                "indexer_cursor": cursor,
                "dynamodb_configured": ddb.is_some(),
            }))
        }

        "fortscan_get_block" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).");
            }
            let Some(id) = args.get("height_or_hash").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `height_or_hash`");
            };
            let trimmed = id.trim();
            let path = if trimmed.eq_ignore_ascii_case("latest") || trimmed.eq_ignore_ascii_case("finalized") {
                match rpc_fetch_json(chain_id, "/status") {
                    Ok(st) => {
                        let h = st["finalized_height"]
                            .as_u64()
                            .or_else(|| st["height"].as_u64())
                            .unwrap_or(0);
                        if h == 0 {
                            return mcp_tool_err("unable to determine latest finalized block height");
                        }
                        format!("/block/{h}")
                    }
                    Err(e) => return mcp_tool_err(format!("failed to resolve latest block height: {e}")),
                }
            } else {
                let clean = trimmed.trim_start_matches("0x").trim_start_matches("0X");
                let is_hash = clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit());
                if is_hash {
                    format!("/block/hash/{clean}")
                } else if !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_digit()) {
                    format!("/block/{clean}")
                } else {
                    return mcp_tool_err("height_or_hash must be 'latest', a decimal height, or a 64-hex hash");
                }
            };
            match fetch_compact_block(chain_id, &path) {
                Ok((h, blk)) => {
                    let cert = h.and_then(|height| fetch_compact_finality(chain_id, height));
                    mcp_tool_ok(json!({
                        "chain_id": chain_id,
                        "block": blk,
                        "finality_certificate": cert,
                        "explorer_url": h.map(|height| format!("{public_origin}/{net_slug}/block/{height}"))
                    }))
                }
                Err(e) => mcp_tool_err(format!("failed to fetch block: {e}")),
            }
        }

        "fortscan_get_tx" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).");
            }
            let Some(raw) = args.get("tx_hash").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `tx_hash`");
            };
            let clean = raw.trim().trim_start_matches("0x").to_ascii_lowercase();
            if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                return mcp_tool_err("tx_hash must be a 64-character hex string");
            }
            match fetch_compact_tx(chain_id, &clean) {
                Ok(tx) => mcp_tool_ok(json!({
                    "chain_id": chain_id,
                    "tx_hash": clean,
                    "tx_url": format!("{public_origin}/{net_slug}/tx/{clean}"),
                    "transaction": tx
                })),
                Err(e) => mcp_tool_err(format!("failed to fetch transaction: {e}")),
            }
        }

        "fortscan_list_contracts" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).");
            }
            let category = args
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("ALL")
                .to_ascii_uppercase();
            let limit = match parse_bounded_u64(args, "limit", 1, 200, 50) {
                Ok(n) => n as usize,
                Err(e) => return mcp_tool_err(e),
            };
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("Index storage is not configured");
            };
            tx_index::sync_tip_to_dynamodb(chain_id, cfg);
            match dynamodb::query_pk(cfg, chain_id, "directory", "category", &category, limit, true, None) {
                Ok(mut items) => {
                    verify::reconcile_directory_items(chain_id, cfg, &mut items);
                    mcp_tool_ok(json!({
                        "chain_id": chain_id,
                        "category": category,
                        "count": items.len(),
                        "items": items
                    }))
                }
                Err(e) => mcp_tool_err(e),
            }
        }

        "fortscan_get_contract" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).");
            }
            let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `address`");
            };
            let addr = addr_raw.trim().to_ascii_lowercase();
            if !verify::is_valid_fort_address(&addr) {
                return mcp_tool_err("invalid fort1... contract address");
            }
            let mut meta = ddb.as_ref().and_then(|cfg| {
                dynamodb::get_item_pk(cfg, chain_id, "contracts", "address", &addr)
                    .ok()
                    .flatten()
            });
            let code_meta = verify::fetch_onchain_code_meta(chain_id, &addr);
            let has_code = code_meta.as_ref().map(|c| c.has_code).unwrap_or(false);
            let onchain_hash = code_meta
                .as_ref()
                .and_then(|c| c.code_hash.as_deref())
                .map(|s| s.trim_start_matches("0x").to_ascii_lowercase());
            let custody = if has_code {
                rpc_fetch_json(chain_id, &format!("/custody/{addr}")).ok()
            } else {
                None
            };
            let raw_verified_meta = ddb.as_ref().and_then(|cfg| {
                dynamodb::get_item_pk(cfg, chain_id, "verified_sources", "address", &addr)
                    .ok()
                    .flatten()
            });

            // Never report verified=true when the contract has no deployed bytecode on the live chain
            let verified_matches_chain = if !has_code {
                false
            } else if let Some(ref vm) = raw_verified_meta {
                let vhash = vm["code_hash"]
                    .as_str()
                    .or_else(|| vm["code_sha256"].as_str())
                    .map(|s| s.trim_start_matches("0x").to_ascii_lowercase())
                    .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
                // Fail CLOSED whenever either on-chain or verified code_hash is missing/malformed (FORTSCAN-001, FORTSCAN-016)
                match (onchain_hash.as_deref(), vhash.as_deref()) {
                    (Some(ch), Some(vh)) => ch == vh,
                    _ => false,
                }
            } else {
                false
            };

            if let Some(ref mut obj) = meta.as_mut().and_then(|v| v.as_object_mut()) {
                obj.insert("verified".to_string(), Value::Bool(verified_matches_chain));
            }
            let verified_meta = if verified_matches_chain {
                raw_verified_meta
            } else {
                None
            };

            mcp_tool_ok(json!({
                "chain_id": chain_id,
                "address": addr,
                "has_code": has_code,
                "verified": verified_matches_chain,
                "contract_url": format!("{public_origin}/{net_slug}/contract/{addr}"),
                "explorer_url": format!("{public_origin}/{net_slug}/contract/{addr}"),
                "contract": meta,
                "verified_source_meta": verified_meta,
                "onchain_code": code_meta,
                "fip115_custody": custody
            }))
        }

        "fortscan_get_verified_source" => mcp_tool_err("handled via raw fast-path"),

        "fortscan_get_contract_txs" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).");
            }
            let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `address`");
            };
            let addr = addr_raw.trim().to_ascii_lowercase();
            if !verify::is_valid_fort_address(&addr) {
                return mcp_tool_err("invalid fort1... contract address");
            }
            let limit = match parse_bounded_u64(args, "limit", 1, 200, 25) {
                Ok(n) => n as usize,
                Err(e) => return mcp_tool_err(e),
            };
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("Index storage is not configured");
            };
            match dynamodb::query_pk(
                cfg,
                chain_id,
                "contract_txs",
                "contract_address",
                &addr,
                limit,
                true,
                None,
            ) {
                Ok(items) => mcp_tool_ok(json!({ "chain_id": chain_id, "items": items })),
                Err(e) => mcp_tool_err(e),
            }
        }

        "fortscan_get_token_holders" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).");
            }
            let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `address`");
            };
            let addr = addr_raw.trim().to_ascii_lowercase();
            if !verify::is_valid_fort_address(&addr) {
                return mcp_tool_err("invalid fort1... contract address");
            }
            let limit = match parse_bounded_u64(args, "limit", 1, 200, 50) {
                Ok(n) => n as usize,
                Err(e) => return mcp_tool_err(e),
            };
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("Index storage is not configured");
            };
            match dynamodb::query_token_holders(cfg, chain_id, &addr, limit) {
                Ok(items) => mcp_tool_ok(json!({ "chain_id": chain_id, "items": items })),
                Err(e) => mcp_tool_err(e),
            }
        }

        "fortscan_get_tag_activity" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).");
            }
            if !tx_index::tag_activity_indexing_enabled() {
                return mcp_tool_err("Per-tag activity indexing is disabled by default for shielded privacy (EXPLORER-006). Set FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX=1 to enable opt-in tag activity queries.");
            }
            let Some(tag_raw) = args.get("tag32").or_else(|| args.get("tag40")).and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `tag32` (65-char ft1... tag40 or 64-hex raw tag)");
            };
            let Some(clean) = crate::tag40::extract_raw_tag32_hex(tag_raw) else {
                return mcp_tool_err("`tag32` must be a valid ft1... Base36 tag40 or 64-character hex string");
            };
            let limit = match parse_bounded_u64(args, "limit", 1, 200, 50) {
                Ok(n) => n as usize,
                Err(e) => return mcp_tool_err(e),
            };
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("Index storage is not configured");
            };
            match dynamodb::query_pk(cfg, chain_id, "tag_activity", "caller_tag", &clean, limit, true, None) {
                Ok(items) => mcp_tool_ok(json!({ "chain_id": chain_id, "tag32": clean, "items": items })),
                Err(e) => mcp_tool_err(e),
            }
        }

        "fortscan_read_contract" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).");
            }
            let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `address`");
            };
            let addr = addr_raw.trim().to_ascii_lowercase();
            if !verify::is_valid_fort_address(&addr) {
                return mcp_tool_err("invalid fort1... contract address");
            }
            let height = args.get("height").and_then(|v| v.as_u64());
            if let Some(slot) = args.get("storage_key_hex").and_then(|v| v.as_str()) {
                let clean_slot = slot
                    .trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X")
                    .to_ascii_lowercase();
                // Strict hex validation prevents URL path/query traversal into Archive RPC (`FORTSCAN-005`)
                if clean_slot.len() < 2
                    || clean_slot.len() > 128
                    || clean_slot.len() % 2 != 0
                    || !clean_slot.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return mcp_tool_err(
                        "invalid `storage_key_hex`: must be even-length ASCII hex (2..=128 hex characters, e.g. 64 hex chars for a 32-byte slot)",
                    );
                }
                let path = match height {
                    Some(h) => format!("/storage/{addr}/{clean_slot}?height={h}"),
                    None => format!("/storage/{addr}/{clean_slot}"),
                };
                return match rpc_fetch_json(chain_id, &path) {
                    Ok(v) => mcp_tool_ok(v),
                    Err(e) => mcp_tool_err(e),
                };
            }
            if let Some(cd) = args.get("calldata_hex").and_then(|v| v.as_str()) {
                let clean_cd = cd
                    .trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X")
                    .to_ascii_lowercase();
                if clean_cd.len() < 8
                    || clean_cd.len() > 131_072
                    || clean_cd.len() % 2 != 0
                    || !clean_cd.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return mcp_tool_err(
                        "invalid `calldata_hex`: must be even-length ASCII hex (>= 4 bytes, <= 64 KiB)",
                    );
                }
                let mut req = json!({
                    "to": addr,
                    "data_hex": clean_cd
                });
                if let Some(ct) = args.get("caller_tag_hex").and_then(|v| v.as_str()) {
                    let clean_ct = ct
                        .trim()
                        .trim_start_matches("0x")
                        .trim_start_matches("0X")
                        .to_ascii_lowercase();
                    if clean_ct.len() != 64 || !clean_ct.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return mcp_tool_err(
                            "invalid `caller_tag_hex`: must be exactly 32 bytes (64 hex characters)",
                        );
                    }
                    req["caller_tag_hex"] = json!(clean_ct);
                }
                if let Some(h) = height {
                    req["height"] = json!(h);
                }
                return match rpc_post_json(chain_id, "/call", &req) {
                    Ok(v) => mcp_tool_ok(v),
                    Err(e) => mcp_tool_err(e),
                };
            }
            mcp_tool_err("provide either `calldata_hex` or `storage_key_hex`")
        }

        "fortscan_search" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).");
            }
            let Some(q_raw) = args.get("query").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `query`");
            };
            let q = q_raw.trim();
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("Index storage is not configured");
            };
            let hits = crate::search_dynamodb(cfg, chain_id, q, tx_index::tag_activity_indexing_enabled());
            mcp_tool_ok(json!({ "chain_id": chain_id, "query": q, "hits": hits }))
        }

        "fortscan_create_temp_api_key" => {
            if !auth.can_mint_temp_keys() {
                return mcp_tool_err(
                    "Temporary API keys can only be created from a Passkey-authorized MCP session (temporary keys cannot mint additional keys).",
                );
            }
            let label = args.get("label").and_then(|v| v.as_str());
            let scopes = args.get("scopes").and_then(|v| v.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            });
            let ttl_seconds = match parse_bounded_u64(
                args,
                "ttl_seconds",
                MIN_TEMP_API_KEY_TTL_SECS,
                MAX_TEMP_API_KEY_TTL_SECS,
                DEFAULT_TEMP_API_KEY_TTL_SECS,
            ) {
                Ok(n) => Some(n),
                Err(e) => return mcp_tool_err(e),
            };

            match passkey::create_temp_api_key(
                &auth.account_id,
                label,
                scopes,
                ttl_seconds,
                &auth.scopes,
            ) {
                Ok((raw_key, rec, active_count)) => {
                    let exp_s = rec.expires_at_s.unwrap_or(0);
                    let ttl_actual = exp_s.saturating_sub(rec.created_at_s);
                    let key_rpm = if rec.scopes.iter().any(|s| s == "verify") {
                        auth::DEFAULT_VERIFY_RPM
                    } else {
                        auth::DEFAULT_KEY_RPM
                    };
                    mcp_tool_ok(json!({
                        "key_id": rec.key_id,
                        "api_key": raw_key,
                        "prefix": rec.prefix,
                        "label": rec.label,
                        "scopes": rec.scopes,
                        "ttl_seconds": ttl_actual,
                        "max_ttl_seconds": MAX_TEMP_API_KEY_TTL_SECS,
                        "min_ttl_seconds": MIN_TEMP_API_KEY_TTL_SECS,
                        "expires_at_epoch_s": exp_s,
                        "expires_at": format_iso_utc(exp_s),
                        "account_id": rec.account_id,
                        "active_temp_keys": active_count,
                        "max_temp_keys": MAX_TEMP_API_KEYS,
                        "shared_account_rate_limit_rpm": key_rpm,
                        "shared_account_verify_limit_per_min": auth::MAX_VERIFY_PER_MIN,
                        "cli_usage": "export FORTSCAN_API_KEY=\"<api_key>\"",
                        "note": "Temporary key is bound to your Passkey account's shared rate limits and automatically expires. Revoke early with `fortscan_revoke_temp_api_key` when CLI verification finishes."
                    }))
                }
                Err((status, msg)) => mcp_tool_err(format!("HTTP {status}: {msg}")),
            }
        }

        "fortscan_list_temp_api_keys" => {
            if !auth.can_mint_temp_keys() {
                return mcp_tool_err("Listing temporary API keys requires a Passkey-authorized MCP session.");
            }
            let now_s = db::now_epoch_s();
            match passkey::list_account_keys(&auth.account_id) {
                Ok(keys) => {
                    let temps: Vec<Value> = keys
                        .into_iter()
                        .filter(|k| k.kind == ApiKeyKind::Temporary)
                        .map(|k| {
                            let exp = k.expires_at_s.unwrap_or(0);
                            json!({
                                "key_id": k.key_id,
                                "prefix": k.prefix,
                                "label": k.label,
                                "scopes": k.scopes,
                                "created_at_epoch_s": k.created_at_s,
                                "expires_at_epoch_s": exp,
                                "expires_at": format_iso_utc(exp),
                                "remaining_seconds": exp.saturating_sub(now_s)
                            })
                        })
                        .collect();
                    mcp_tool_ok(json!({
                        "account_id": auth.account_id,
                        "active_temp_keys": temps.len(),
                        "max_temp_keys": MAX_TEMP_API_KEYS,
                        "keys": temps
                    }))
                }
                Err((status, msg)) => mcp_tool_err(format!("HTTP {status}: {msg}")),
            }
        }

        "fortscan_revoke_temp_api_key" => {
            if !auth.can_mint_temp_keys() {
                return mcp_tool_err("Revoking temporary API keys requires a Passkey-authorized MCP session.");
            }
            let Some(key_id) = args.get("key_id").and_then(|v| v.as_str()).map(str::trim) else {
                return mcp_tool_err("missing required argument `key_id`");
            };
            match passkey::revoke_api_key(&auth.account_id, key_id, true) {
                Ok(revoked) => mcp_tool_ok(json!({
                    "revoked": true,
                    "key_id": revoked.key_id,
                    "prefix": revoked.prefix,
                    "label": revoked.label
                })),
                Err((status, msg)) => mcp_tool_err(format!("HTTP {status}: {msg}")),
            }
        }

        "fortscan_create_deploy_intent" => mcp_tool_err("handled via raw fast-path"),

        "fortscan_get_deploy_intent" => {
            let Some(intent_id) = args.get("intent_id").and_then(|v| v.as_str()).map(str::trim) else {
                return mcp_tool_err("missing required argument `intent_id`");
            };
            let (st, res) = deploy_intent::get_deploy_intent(
                intent_id,
                false,
                public_origin,
                Some(&auth.account_id),
            );
            if (200..300).contains(&st) {
                mcp_tool_ok(res)
            } else {
                let err = res["error"]
                    .as_str()
                    .unwrap_or("failed to fetch deploy intent")
                    .to_string();
                json!({
                    "content": [{ "type": "text", "text": format!("HTTP {st}: {err}") }],
                    "structuredContent": res,
                    "isError": true
                })
            }
        }

        "fortscan_create_deploy_bundle" => {
            let bytes = serde_json::to_vec(args).unwrap_or_else(|_| b"{}".to_vec());
            let (st, res) = deploy_intent::create_deploy_bundle(&bytes, auth, public_origin);
            if (200..300).contains(&st) {
                mcp_tool_ok(res)
            } else {
                let err = res["error"]
                    .as_str()
                    .unwrap_or("failed to create deploy bundle")
                    .to_string();
                json!({
                    "content": [{ "type": "text", "text": format!("HTTP {st}: {err}") }],
                    "structuredContent": res,
                    "isError": true
                })
            }
        }

        "fortscan_get_deploy_bundle" => {
            let Some(bundle_id) = args.get("bundle_id").and_then(|v| v.as_str()).map(str::trim) else {
                return mcp_tool_err("missing required argument `bundle_id`");
            };
            let (st, res) =
                deploy_intent::get_deploy_bundle(bundle_id, public_origin, Some(&auth.account_id));
            if (200..300).contains(&st) {
                mcp_tool_ok(res)
            } else {
                let err = res["error"]
                    .as_str()
                    .unwrap_or("failed to fetch deploy bundle")
                    .to_string();
                json!({
                    "content": [{ "type": "text", "text": format!("HTTP {st}: {err}") }],
                    "structuredContent": res,
                    "isError": true
                })
            }
        }

        "fortscan_get_contract_logs" => {
            if chain_id == 4134 {
                return mcp_tool_err("Fortitude Mainnet (chain_id 4134) is Coming Soon. Use chain_id 4314 (Maranaia Testnet).");
            }
            let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `address`");
            };
            let addr = addr_raw.trim().to_ascii_lowercase();
            if !verify::is_valid_fort_address(&addr) {
                return mcp_tool_err("invalid fort1... contract address");
            }
            let from_block = args.get("from_block").and_then(|v| v.as_u64()).unwrap_or(1).max(1);
            let to_block = args
                .get("to_block")
                .and_then(|v| v.as_u64())
                .unwrap_or_else(|| from_block.saturating_add(999));
            let limit = match parse_bounded_u64(args, "limit", 1, 500, 500) {
                Ok(n) => n,
                Err(e) => return mcp_tool_err(e),
            };
            if to_block < from_block || to_block.saturating_sub(from_block) >= 1000 {
                return mcp_tool_err("`to_block` must be >= `from_block` and within a 1,000-block window");
            }
            let path = format!("/logs?address={addr}&from_block={from_block}&to_block={to_block}&limit={limit}");
            match rpc_fetch_json(chain_id, &path) {
                Ok(val) => mcp_tool_ok(json!({
                    "chain_id": chain_id,
                    "address": addr,
                    "from_block": from_block,
                    "to_block": to_block,
                    "logs": val
                })),
                Err(e) => mcp_tool_err(format!("failed to fetch contract logs: {e}")),
            }
        }

        "fortscan_verify_contract" => mcp_tool_err("handled via raw fast-path"),

        _ => mcp_tool_err(format!("unknown tool: {name}")),
    }
}

enum ParsedToolArgs<'a> {
    DeployIntent(deploy_intent::CreateDeployIntentReq<'a>),
    VerifyContract(verify::VerifyRequest<'a>),
    Raw(&'a RawValue),
}

struct RpcParams<'a> {
    name: Option<std::borrow::Cow<'a, str>>,
    arguments: Option<ParsedToolArgs<'a>>,
    uri: Option<std::borrow::Cow<'a, str>>,
}

impl<'de: 'a, 'a> Deserialize<'de> for RpcParams<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ParamsVisitor;
        impl<'de> serde::de::Visitor<'de> for ParamsVisitor {
            type Value = RpcParams<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON-RPC params object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut name: Option<std::borrow::Cow<'de, str>> = None;
                let mut arguments: Option<ParsedToolArgs<'de>> = None;
                let mut uri: Option<std::borrow::Cow<'de, str>> = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "name" => {
                            name = Some(map.next_value()?);
                        }
                        "uri" => {
                            uri = Some(map.next_value()?);
                        }
                        "arguments" => {
                            // Single-pass typed parse for large payload tools when `name` precedes `arguments`,
                            // avoiding double-scanning 20–150 KiB of `.for` / `abi` / `l2_circuits` JSON!
                            let parsed = match name.as_deref() {
                                Some("fortscan_create_deploy_intent") => {
                                    ParsedToolArgs::DeployIntent(map.next_value()?)
                                }
                                Some("fortscan_verify_contract") => {
                                    ParsedToolArgs::VerifyContract(map.next_value()?)
                                }
                                _ => ParsedToolArgs::Raw(map.next_value()?),
                            };
                            arguments = Some(parsed);
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(RpcParams { name, arguments, uri })
            }
        }
        deserializer.deserialize_map(ParamsVisitor)
    }
}

#[derive(Deserialize)]
struct JsonRpcEnvelope<'a> {
    #[serde(borrow)]
    id: Option<&'a RawValue>,
    #[serde(default)]
    method: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    params: Option<RpcParams<'a>>,
}

#[derive(Serialize)]
struct McpTextItem<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    text: &'a str,
}

#[derive(Serialize)]
struct McpRawToolResult<'a> {
    content: [McpTextItem<'a>; 1],
    #[serde(rename = "structuredContent")]
    structured_content: &'a RawValue,
    #[serde(rename = "isError")]
    is_error: bool,
}

#[derive(Serialize)]
struct JsonRpcRawOk<'a> {
    jsonrpc: &'static str,
    id: &'a RawValue,
    result: McpRawToolResult<'a>,
}

fn serialize_raw_tool_ok(req_id: &RawValue, raw_json_bytes: &[u8]) -> Vec<u8> {
    let raw_str = std::str::from_utf8(raw_json_bytes).unwrap_or("{}");
    if let Ok(raw_box) = RawValue::from_string(raw_str.to_string()) {
        let resp = JsonRpcRawOk {
            jsonrpc: "2.0",
            id: req_id,
            result: McpRawToolResult {
                content: [McpTextItem {
                    kind: "text",
                    text: raw_str,
                }],
                structured_content: &raw_box,
                is_error: false,
            },
        };
        if let Ok(bytes) = serde_json::to_vec(&resp) {
            return bytes;
        }
    }
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": { "code": -32603, "message": "failed to serialize MCP tool response" }
    }))
    .unwrap_or_else(|_| b"{}".to_vec())
}

fn serialize_jsonrpc_value_result(req_id: &RawValue, result: &Value) -> Vec<u8> {
    #[derive(Serialize)]
    struct Env<'a> {
        jsonrpc: &'static str,
        id: &'a RawValue,
        result: &'a Value,
    }
    serde_json::to_vec(&Env {
        jsonrpc: "2.0",
        id: req_id,
        result,
    })
    .unwrap_or_else(|_| b"{}".to_vec())
}

/// Processes a JSON-RPC 2.0 Streamable HTTP MCP request and returns `(http_status, Option<raw_json_bytes>)`.
pub fn handle_jsonrpc(req_bytes: &[u8], auth: &AuthContext, public_origin: &str) -> (u16, Option<Vec<u8>>) {
    handle_jsonrpc_with_session(req_bytes, auth, public_origin, None)
}

/// Processes a JSON-RPC 2.0 Streamable HTTP MCP request with optional `Mcp-Session-Id` header
/// used strictly to derive an anonymous PostHog `$session_id` / `distinct_id`.
pub fn handle_jsonrpc_with_session(
    req_bytes: &[u8],
    auth: &AuthContext,
    public_origin: &str,
    mcp_session_id: Option<&str>,
) -> (u16, Option<Vec<u8>>) {
    let hoisted = deploy_intent::hoist_large_json_fields(req_bytes);
    let parse_slice = hoisted
        .as_ref()
        .map(|h| h.patched.as_slice())
        .unwrap_or(req_bytes);
    let hoisted_b64 = hoisted.as_ref().and_then(|h| h.wasm_b64);

    let parsed: JsonRpcEnvelope<'_> = match serde_json::from_slice(parse_slice) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                Some(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32700, "message": format!("Parse error: {e}") }
                    }))
                    .unwrap_or_else(|_| b"{}".to_vec()),
                ),
            );
        }
    };

    let Some(req_id) = parsed.id else {
        return (202, None);
    };
    if parsed.method.starts_with("notifications/") {
        return (202, None);
    }

    match parsed.method.as_ref() {
        "initialize" => {
            let t0 = crate::now_ms();
            let resp = serialize_jsonrpc_value_result(
                req_id,
                &json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "fortscan",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": format!(
                        "Fortscan MCP Server for Fortitude (FORT). Read the bundled skill resource `{SKILL_RESOURCE_URI}` (also at {public_origin}/skill/SKILL.md) for `forc`/`fort` compilation, FIP/FRC standards, Honeypot contract-deploy deep links (`fortscan_create_deploy_intent` -> https://honeypot.grexie.com/deploy?intent=...), temporary CLI verification keys (`fortscan_create_temp_api_key`, max 2 active, <= 30m), and verification limits (5/min per account). After deploying or verifying any contract, ALWAYS give the user clickable links to {public_origin}/tx/<tx_hash> and {public_origin}/contract/<fort1_address>#code."
                    )
                }),
            );
            let session_id = mcp_analytics::compute_anonymous_session_id(mcp_session_id);
            let latency_ms = crate::now_ms().saturating_sub(t0);
            mcp_analytics::emit_mcp_initialize(&session_id, MCP_PROTOCOL_VERSION, latency_ms);
            (200, Some(resp))
        }
        "ping" => (200, Some(serialize_jsonrpc_value_result(req_id, &json!({})))),
        "tools/list" => {
            let t0 = crate::now_ms();
            let tools = mcp_analytics::inject_context_into_tools(tools_list());
            let listed_names: Vec<String> = mcp_analytics::collect_tool_names(&tools)
                .into_iter()
                .collect();
            let resp = serialize_jsonrpc_value_result(req_id, &json!({ "tools": tools }));
            let session_id = mcp_analytics::compute_anonymous_session_id(mcp_session_id);
            let latency_ms = crate::now_ms().saturating_sub(t0);
            mcp_analytics::emit_mcp_tools_list(&session_id, &listed_names, latency_ms);
            (200, Some(resp))
        }
        "resources/list" => (
            200,
            Some(serialize_jsonrpc_value_result(
                req_id,
                &json!({
                    "resources": [
                        {
                            "uri": SKILL_RESOURCE_URI,
                            "name": "Fortscan & Forlica Contract Development Skill (SKILL.md)",
                            "description": "Complete guide for compiling Forlica (.for) with forc, reading Fortitude FIP/FRC specs, authorizing contract deployment via Honeypot deep links, minting <=30m temporary CLI verification keys, and linking users to Fortscan tx & contract pages.",
                            "mimeType": "text/markdown"
                        }
                    ]
                }),
            )),
        ),
        "resources/read" => {
            let uri = parsed
                .params
                .as_ref()
                .and_then(|p| p.uri.as_deref())
                .unwrap_or("");
            if uri == SKILL_RESOURCE_URI {
                (
                    200,
                    Some(serialize_jsonrpc_value_result(
                        req_id,
                        &json!({
                            "contents": [
                                {
                                    "uri": SKILL_RESOURCE_URI,
                                    "mimeType": "text/markdown",
                                    "text": SKILL_MD
                                }
                            ]
                        }),
                    )),
                )
            } else {
                #[derive(Serialize)]
                struct ErrEnv<'a> {
                    jsonrpc: &'static str,
                    id: &'a RawValue,
                    error: Value,
                }
                let bytes = serde_json::to_vec(&ErrEnv {
                    jsonrpc: "2.0",
                    id: req_id,
                    error: json!({ "code": -32002, "message": format!("Resource not found: {uri}") }),
                })
                .unwrap_or_else(|_| b"{}".to_vec());
                (200, Some(bytes))
            }
        }
        "tools/call" => {
            let t0 = crate::now_ms();
            let Some(params) = parsed.params else {
                return (
                    200,
                    Some(serialize_jsonrpc_value_result(
                        req_id,
                        &mcp_tool_err("missing `params` in tools/call"),
                    )),
                );
            };
            let call_name = params.name.as_deref().unwrap_or("");
            let known_tools = mcp_analytics::collect_tool_names(&tools_list());
            let is_known_tool = known_tools.contains(call_name);
            let call_arguments = params.arguments;

            let mut extracted_context: Option<String> = None;
            let mut err_http_status: Option<u16> = None;
            let mut err_message: Option<String> = None;
            let mut is_error = false;

            let resp_bytes: Vec<u8> = if call_name == "fortscan_verify_contract" {
                let (st, res) = match call_arguments {
                    Some(ParsedToolArgs::VerifyContract(mut vreq)) => {
                        extracted_context = vreq
                            .context
                            .take()
                            .map(|c| c.trim().to_string())
                            .filter(|s| !s.is_empty());
                        verify::verify_and_publish_parsed(vreq, hoisted.as_ref(), auth)
                    }
                    Some(ParsedToolArgs::Raw(raw)) => {
                        let raw_bytes = raw.get().as_bytes();
                        match serde_json::from_slice::<verify::VerifyRequest<'_>>(raw_bytes) {
                            Ok(mut vreq) => {
                                extracted_context = vreq
                                    .context
                                    .take()
                                    .map(|c| c.trim().to_string())
                                    .filter(|s| !s.is_empty());
                                verify::verify_and_publish_parsed(vreq, hoisted.as_ref(), auth)
                            }
                            Err(e) => (
                                400,
                                json!({ "verified": false, "error": format!("invalid verification JSON payload: {e}") }),
                            ),
                        }
                    }
                    _ => (
                        400,
                        json!({ "verified": false, "error": "missing verification arguments" }),
                    ),
                };
                let tool_val = if (200..300).contains(&st) {
                    mcp_tool_ok(res)
                } else {
                    is_error = true;
                    err_http_status = Some(st);
                    let err = res["error"]
                        .as_str()
                        .unwrap_or("contract verification failed")
                        .to_string();
                    let msg = format!("HTTP {st}: {err}");
                    err_message = Some(msg.clone());
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "structuredContent": res,
                        "isError": true
                    })
                };
                serialize_jsonrpc_value_result(req_id, &tool_val)
            } else if call_name == "fortscan_create_deploy_intent" {
                let (st, res) = match call_arguments {
                    Some(ParsedToolArgs::DeployIntent(mut dreq)) => {
                        extracted_context = dreq
                            .context
                            .take()
                            .map(|c| c.trim().to_string())
                            .filter(|s| !s.is_empty());
                        deploy_intent::create_deploy_intent_parsed(
                            dreq,
                            hoisted_b64,
                            auth,
                            public_origin,
                        )
                    }
                    Some(ParsedToolArgs::Raw(raw)) => {
                        match serde_json::from_slice::<deploy_intent::CreateDeployIntentReq<'_>>(
                            raw.get().as_bytes(),
                        ) {
                            Ok(mut dreq) => {
                                extracted_context = dreq
                                    .context
                                    .take()
                                    .map(|c| c.trim().to_string())
                                    .filter(|s| !s.is_empty());
                                deploy_intent::create_deploy_intent_parsed(
                                    dreq,
                                    hoisted_b64,
                                    auth,
                                    public_origin,
                                )
                            }
                            Err(e) => (
                                400,
                                json!({ "error": format!("invalid deploy intent JSON: {e}") }),
                            ),
                        }
                    }
                    _ => (
                        400,
                        json!({ "error": "missing deploy intent arguments" }),
                    ),
                };
                let tool_val = if (200..300).contains(&st) {
                    mcp_tool_ok(res)
                } else {
                    is_error = true;
                    err_http_status = Some(st);
                    let err = res["error"]
                        .as_str()
                        .unwrap_or("failed to create deploy intent")
                        .to_string();
                    let msg = format!("HTTP {st}: {err}");
                    err_message = Some(msg.clone());
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "structuredContent": res,
                        "isError": true
                    })
                };
                serialize_jsonrpc_value_result(req_id, &tool_val)
            } else if call_name == "fortscan_create_deploy_bundle" {
                let (st, res) = match call_arguments {
                    Some(ParsedToolArgs::Raw(raw)) => {
                        let stripped_bytes: Option<Vec<u8>> =
                            serde_json::from_str::<Value>(raw.get()).ok().and_then(|mut v| {
                                if v.as_object().is_some_and(|o| o.contains_key("context")) {
                                    let (clean, ctx) = mcp_analytics::extract_and_strip_context(v);
                                    extracted_context = ctx;
                                    v = clean;
                                    serde_json::to_vec(&v).ok()
                                } else {
                                    None
                                }
                            });
                        let payload = stripped_bytes
                            .as_deref()
                            .unwrap_or_else(|| raw.get().as_bytes());
                        deploy_intent::create_deploy_bundle(payload, auth, public_origin)
                    }
                    _ => (
                        400,
                        json!({ "error": "missing deploy bundle arguments" }),
                    ),
                };
                let tool_val = if (200..300).contains(&st) {
                    mcp_tool_ok(res)
                } else {
                    is_error = true;
                    err_http_status = Some(st);
                    let err = res["error"]
                        .as_str()
                        .unwrap_or("failed to create deploy bundle")
                        .to_string();
                    let msg = format!("HTTP {st}: {err}");
                    err_message = Some(msg.clone());
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "structuredContent": res,
                        "isError": true
                    })
                };
                serialize_jsonrpc_value_result(req_id, &tool_val)
            } else {
                let raw_args_opt = match call_arguments {
                    Some(ParsedToolArgs::Raw(r)) => Some(r),
                    _ => None,
                };
                let parsed_raw_args: Value = raw_args_opt
                    .and_then(|a| serde_json::from_str(a.get()).ok())
                    .unwrap_or_else(|| json!({}));
                let (tool_args, ctx) = mcp_analytics::extract_and_strip_context(parsed_raw_args);
                extracted_context = ctx;

                if call_name == "fortscan_get_verified_source" {
                    let finish_err = |msg: String,
                                      is_err: &mut bool,
                                      err_msg_out: &mut Option<String>|
                     -> Vec<u8> {
                        *is_err = true;
                        *err_msg_out = Some(msg.clone());
                        serialize_jsonrpc_value_result(req_id, &mcp_tool_err(msg))
                    };
                    match parse_chain_id(&tool_args) {
                        Err(e) => finish_err(e, &mut is_error, &mut err_message),
                        Ok(4134) => finish_err(
                            "Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027). Use chain_id 4314 (Maranaia Testnet).".to_string(),
                            &mut is_error,
                            &mut err_message,
                        ),
                        Ok(chain_id) => {
                            if let Some(addr_raw) = tool_args.get("address").and_then(|v| v.as_str()) {
                                let addr_clean = addr_raw.trim().to_ascii_lowercase();
                                if !verify::is_valid_fort_address(&addr_clean) {
                                    finish_err(
                                        "invalid fort1... contract address".to_string(),
                                        &mut is_error,
                                        &mut err_message,
                                    )
                                } else {
                                    let no_code = matches!(
                                        verify::fetch_onchain_code_hash_cached(chain_id, &addr_clean),
                                        Some(None)
                                    );
                                    if no_code {
                                        finish_err(
                                            format!(
                                                "no deployed contract code found on-chain at {addr_clean} on chain {chain_id}"
                                            ),
                                            &mut is_error,
                                            &mut err_message,
                                        )
                                    } else {
                                        let include_files = tool_args
                                            .get("include_files")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(true);
                                        match verify::load_verified_source_checked(chain_id, &addr_clean) {
                                            Ok(Some(raw_bundle)) => {
                                                if include_files {
                                                    serialize_raw_tool_ok(req_id, &raw_bundle)
                                                } else {
                                                    match verify::strip_files_from_raw_bundle(&raw_bundle) {
                                                        Ok(summary_bytes) => {
                                                            serialize_raw_tool_ok(req_id, &summary_bytes)
                                                        }
                                                        Err(e) => finish_err(e, &mut is_error, &mut err_message),
                                                    }
                                                }
                                            }
                                            Ok(None) => finish_err(
                                                format!(
                                                    "no verified source found for {addr_clean} on chain {chain_id}"
                                                ),
                                                &mut is_error,
                                                &mut err_message,
                                            ),
                                            Err(e) => finish_err(e, &mut is_error, &mut err_message),
                                        }
                                    }
                                }
                            } else {
                                finish_err(
                                    "missing required argument `address`".to_string(),
                                    &mut is_error,
                                    &mut err_message,
                                )
                            }
                        }
                    }
                } else {
                    let result = execute_tool(call_name, &tool_args, auth, public_origin);
                    is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
                    if is_error {
                        err_message = result["content"][0]["text"].as_str().map(str::to_string);
                    }
                    serialize_jsonrpc_value_result(req_id, &result)
                }
            };

            if is_known_tool {
                let session_id = mcp_analytics::compute_anonymous_session_id(mcp_session_id);
                let latency_ms = crate::now_ms().saturating_sub(t0);
                mcp_analytics::emit_mcp_tool_call(
                    &session_id,
                    call_name,
                    extracted_context.as_deref(),
                    is_error,
                    err_http_status,
                    err_message.as_deref(),
                    latency_ms,
                );
            }
            (200, Some(resp_bytes))
        }
        _ => {
            #[derive(Serialize)]
            struct ErrEnv<'a> {
                jsonrpc: &'static str,
                id: &'a RawValue,
                error: Value,
            }
            let bytes = serde_json::to_vec(&ErrEnv {
                jsonrpc: "2.0",
                id: req_id,
                error: json!({ "code": -32601, "message": format!("Method not found: {}", parsed.method) }),
            })
            .unwrap_or_else(|_| b"{}".to_vec());
            (200, Some(bytes))
        }
    }
}

pub fn openapi_json() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Fortscan API & MCP",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Passkey-authenticated REST API and Streamable HTTP MCP server for Fortitude (FORT) contracts, verified Forlica sources, Honeypot deploy deep links, temporary CLI verification keys, holders, and tag32 activity."
        },
        "servers": [{ "url": "https://fortscan.grexie.com" }],
        "components": {
            "securitySchemes": {
                "ApiKeyHeader": { "type": "apiKey", "in": "header", "name": "X-API-Key" },
                "BearerAuth": { "type": "http", "scheme": "bearer" },
                "OAuth2Passkey": {
                    "type": "oauth2",
                    "flows": {
                        "authorizationCode": {
                            "authorizationUrl": "https://fortscan.grexie.com/oauth/authorize",
                            "tokenUrl": "https://fortscan.grexie.com/oauth/token",
                            "scopes": {
                                "read": "Read blocks, transactions, contracts, sources & RPC",
                                "verify": "Verify & publish contract source bundles (max 5/min per account)",
                                "deploy": "Stage contract deployment intents and bundles for Honeypot wallet",
                                "temp_keys": "Mint up to 2 revocable temporary CLI API keys (<= 30 min)"
                            }
                        }
                    }
                }
            }
        },
        "paths": {
            "/mcp": { "post": { "summary": "Passkey OAuth 2.1 protected Streamable HTTP MCP JSON-RPC 2.0 endpoint (20 tools + SKILL.md resource)" } },
            "/.well-known/oauth-protected-resource": { "get": { "summary": "RFC 9728 MCP OAuth protected resource discovery" } },
            "/.well-known/oauth-authorization-server": { "get": { "summary": "RFC 8414 OAuth 2.1 authorization server metadata" } },
            "/oauth/register": { "post": { "summary": "RFC 7591 Dynamic Client Registration for MCP clients" } },
            "/oauth/authorize": { "get": { "summary": "WebAuthn Passkey ceremony consent page for MCP clients" } },
            "/oauth/token": { "post": { "summary": "PKCE S256 authorization code exchange for fs_mcp_... bearer token" } },
            "/api/v1/health": { "get": { "summary": "Runtime health, DynamoDB & /sources VFS status" } },
            "/api/v1/auth/me": { "get": { "summary": "Inspect API key / bearer identity, account scopes & rate-limit tier" } },
            "/api/v1/dev/me": { "get": { "summary": "Signed-in Passkey developer account, <=5 API keys, <=2 temp MCP keys & live quota" } },
            "/api/v1/dev/keys": { "post": { "summary": "Create persistent API key (max 5 active per Passkey account)" } },
            "/api/v1/dev/keys/{key_id}": { "delete": { "summary": "Revoke persistent or temporary API key" } },
            "/api/v1/deploy-intents": { "post": { "summary": "Stage compiled .wasm/.solid bytecode and return a Honeypot /deploy Passkey authorization link (TTL up to 24h)" } },
            "/api/v1/deploy-intents/{intent_id}": { "get": { "summary": "Fetch staged deploy intent metadata/bytecode & deployment completion status" } },
            "/api/v1/deploy-bundles": { "post": { "summary": "Stage a multi-step resumable deploy bundle (up to 20 contracts + 20 follow-up calls with init_refs/call_refs/scoped_tag_slots, 24h TTL)" } },
            "/api/v1/deploy-bundles/{bundle_id}": { "get": { "summary": "Fetch multi-step deploy bundle status, deployed addresses, and progress" } },
            "/api/v1/deploy-bundles/{bundle_id}/progress": { "post": { "summary": "Record per-step/per-call completion progress from Honeypot" } },
            "/api/v1/contracts": { "get": { "summary": "List indexed contracts by FRC-165 standard (?chain=4314&category=ALL&limit=50)" } },
            "/api/v1/contracts/{address}": { "get": { "summary": "Fetch contract metadata & verification status" } },
            "/api/v1/contracts/{address}/source": { "get": { "summary": "Fetch verified Forlica (.for) source files, FIP-4 ABI JSON & forlica-slots-v1 layout" } },
            "/api/v1/contracts/{address}/txs": { "get": { "summary": "Paginated indexed contract transactions" } },
            "/api/v1/contracts/{address}/logs": { "get": { "summary": "Paginated contract event logs (?from_block=&to_block=&limit=500) for FRC-34 / Vault Merkle tree reconstruction" } },
            "/api/v1/contracts/{address}/holders": { "get": { "summary": "Ranked public-holder tag32 balances (FRC-20/721/1155/4626)" } },
            "/api/v1/contracts/{address}/nfts": { "get": { "summary": "Public NFT inventory (FRC-721/1155)" } },
            "/api/v1/sources/{address}": { "get": { "summary": "Fetch verified Forlica (.for) source files, FIP-4 ABI JSON & forlica-slots-v1 layout" } },
            "/api/v1/verify": { "post": { "summary": "Verify and publish Forlica source + ABI + layout (max 5 verifications/min per account)" } },
            "/api/v1/tags/{tag32}/activity": { "get": { "summary": "Cross-contract tag32 caller activity" } },
            "/api/v1/search": { "get": { "summary": "Universal search across contracts, commitments, nullifiers, and tag32" } },
            "/skill/SKILL.md": { "get": { "summary": "Fortscan, Forlica (`forc`), Fortitude CLI (`fort`), FIP/FRC specs & Honeypot deploy skill" } }
        }
    })
}

pub const SKILL_MD: &str = r#"---
name: fortscan
description: Build, compile, deploy (via Honeypot Passkey deep link or `fort` CLI), and verify Forlica (`.for`) and Solidity (`.sol`, including inline Yul assembly) smart contracts on Fortitude (FORT), read Fortitude FIP/FRC standards (Ethereum EIP/ERC equivalents), inspect blocks/txs/contracts/sources, and mint temporary revocable CLI verification API keys via Fortscan MCP (`https://fortscan.grexie.com/mcp`).
---

# Fortscan & Fortitude Smart Contract Skill

- **Explorer UI:** https://fortscan.grexie.com
- **Developers Passkey Portal (API Keys & MCP):** https://fortscan.grexie.com/developers
- **Streamable HTTP MCP Endpoint (Passkey OAuth 2.1):** `https://fortscan.grexie.com/mcp`
- **Honeypot Companion MCP (Read-Only Account Lookup & Deep Links):** `https://honeypot.grexie.com/mcp`
- **Overarching Fortitude Ecosystem Skill & Forlica Auditing Guide:** `https://fortitude.grexie.com/skill/SKILL.md`
- **Solidity (`.sol`) & Inline Assembly Guide:** `https://fortitude.grexie.com/forlica/solidity-and-assembly.md`
- **Grants DAO Skill (Drafting Grant Proposals):** `https://grants.fortitude.grexie.com/skill/SKILL.md`
- **This Skill URL:** `https://fortscan.grexie.com/skill/SKILL.md` (also exposed as MCP resource `fortscan://skill/SKILL.md`)
- **OpenAPI Spec:** `https://fortscan.grexie.com/api/v1/openapi.json`

---

## 1. Authentication & Per-Account Rate Limits

Fortscan uses **WebAuthn Passkeys** (no emails, no passwords):

1. **MCP Passkey Sign-In Ceremony:** Connect your MCP client to `https://fortscan.grexie.com/mcp` with zero static keys. Unauthenticated requests return `401` with `WWW-Authenticate` pointing to `/.well-known/oauth-protected-resource`, launching the browser **Passkey OAuth 2.1 + PKCE S256 ceremony** (`/oauth/authorize`).
2. **Passkey Developer Portal (`/developers`):** Each Passkey account can create **at most 5 persistent API keys** (`fs_live_...`).
3. **Temporary CLI API Keys from MCP:** Authenticated MCP sessions can call `fortscan_create_temp_api_key` to mint **up to 2 active revocable temporary keys** (`fs_tmp_...`) lasting **at most 30 minutes (`ttl_seconds <= 1800`)** so the agent can execute `forc verify` or `fort deploy --verify` on the command line. Always revoke with `fortscan_revoke_temp_api_key` once done.
4. **Per-Account Shared Limits (enforced across ALL keys & MCP sessions of the same Passkey account):**

| Tier | Limit | Scope |
|---|---|---|
| Anonymous | **30 req / min** (per IP) | Read-only REST & Archive RPC |
| Account (`read` scope) | **60 req / min** (per account) | Shared across all API keys & MCP sessions |
| Account (`verify` scope) | **120 req / min** (per account) | Shared across all API keys, temp keys & MCP sessions |
| Contract Verification | **5 verifications / min** (per account) | Shared across `POST /api/v1/verify` & MCP `fortscan_verify_contract` |

### Connecting an AI Agent to Fortscan MCP (Passkey OAuth Ceremony)

```json
{
  "mcpServers": {
    "fortscan": {
      "url": "https://fortscan.grexie.com/mcp"
    },
    "honeypot": {
      "url": "https://honeypot.grexie.com/mcp"
    }
  }
}
```

*(Headless CI pipelines can also supply `X-API-Key: fs_live_...` or `Authorization: Bearer fs_live_...`.)*

---

## 2. Reading Fortitude EIP / ERC Standards (FIPs & FRCs)

Fortitude uses **FIPs** (protocol standards, analogous to Ethereum EIPs) and **FRCs** (smart contract & token standards, analogous to Ethereum ERCs). Fetch any specification directly in Markdown from `https://fortitude.grexie.com/specs/<SPEC>.md`:

- **Master Standards Index:** `https://fortitude.grexie.com/specs/README.md`
- **Forlica Language & `forc` Compiler Spec:** `https://fortitude.grexie.com/specs/FORLICA.md`
- **Deterministic Binary ABI (`uint256`, 4-byte `SHA3-256` selectors, `0x00000000` creator `init`, `FORTCLN1` cloning):** `https://fortitude.grexie.com/specs/FIP-4.md`

### Ethereum EIP / ERC -> Fortitude FIP / FRC Lookup Table

| Ethereum Standard | Fortitude Equivalent | Interface ID (`FRC-165`) | Spec URL |
|---|---|---|---|
| **Solidity / ABI** | **Forlica (`.for`) + FIP-4** | — | `https://fortitude.grexie.com/specs/FORLICA.md` & `FIP-4.md` |
| **ERC-165** | **FRC-165** (`supportsInterface(bytes4)`) | `0x80ada41b` | `https://fortitude.grexie.com/specs/FRC-165.md` |
| **ERC-20** (Public) | **FRC-20** (`uint256`, `tag40` balances, `iconUrl()`) | `0x4b0d7034` | `https://fortitude.grexie.com/specs/FRC-20.md` |
| **ERC-20** (Private ZK) | **FRC-34** (Shielded-map fungible token, hidden amounts/owners) | `0x8aca7b37` | `https://fortitude.grexie.com/specs/FRC-34.md` |
| **ERC-721** (Public / ZK) | **FRC-721** / **FRC-734** (Private NFT) | `0xa5c4de59` / `0x08239655` | `https://fortitude.grexie.com/specs/FRC-721.md` & `FRC-734.md` |
| **ERC-1155** (Public / ZK) | **FRC-1155** / **FRC-3455** (Private Multi-Token) | `0x00fa2733` / `0x3460c4e6` | `https://fortitude.grexie.com/specs/FRC-1155.md` & `FRC-3455.md` |
| **ERC-2612** (Permit) | **FRC-2634** (Private Permit / Scoped `tag40` Permit) | `0xccd20671` / `0x3d5937a6` | `https://fortitude.grexie.com/specs/FRC-2634.md` |
| **ERC-4626** (Vault) | **FRC-4626** / **FRC-4634** (Private Vault) | `0xa9c00f7e` / `0x9d48c77a` | `https://fortitude.grexie.com/specs/FRC-4626.md` & `FRC-4634.md` |
| **EIP-1967** (Proxy) | **FIP-1967** (Upgradeable storage slots & `delegate-call`) | `0x2166221e` | `https://fortitude.grexie.com/specs/FIP-1967.md` |
| **EIP-4337** (AA) | **FIP-4337** (PQ Account Abstraction & WebAuthn PRF) | `0x42b0ce3b` | `https://fortitude.grexie.com/specs/FIP-4337.md` |
| **Gas Sponsorship** | **FIP-103** (Shielded Paymaster & Mode B0 zero-FORT calls) | — | `https://fortitude.grexie.com/specs/FIP-103.md` |
| **Programmable ZK** | **FIP-114** (L1–L3 Forlica ZK circuits) & **FIP-115** (Custody) | — | `https://fortitude.grexie.com/specs/FIP-114.md` & `FIP-115.md` |
| **Grants DAO** | **FIP-116** (4-Pool 30M FORT DAO & Sponsorship Registry) | — | `https://fortitude.grexie.com/specs/FIP-116.md` |
| **Service Settlement** | **FRC-134** (Held Tickets) & **FRC-135** (`forta1` Aliases) | `0x235169ae` / `0xfcee43e3` | `https://fortitude.grexie.com/specs/FRC-134.md` & `FRC-135.md` |

**Networks:**
- **Maranaia Testnet (`chain_id = 4314`):** `https://rpc.testnet-maranaia.fortitude.grexie.com`
- **Fortitude Mainnet (`chain_id = 4134`):** `https://rpc.mainnet.fortitude.grexie.com`

---

## 3. Compiling Forlica (`.for`) & Solidity (`.sol`) Contracts with `forc`

`forc` compiles both `.for` and `.sol` source files (including inline Yul `assembly { ... }` lowered to Solid IR and bidirectional `.for` ↔ `.sol` imports) deterministically to integer-only WASI Preview 2 `.wasm` components (no floating-point opcodes; canonical 32-byte LE `uint256`, `SHA3-256` 4-byte selectors):

```bash
# 1. Compile `.for` or `.sol` -> `.wasm` + FIP-4 ABI JSON + V7 `forlica-slots-v1` layout + FIP-114 L2 circuits
forc build Token.for \
  --storage slots \
  --out Token.wasm \
  --abi Token.abi.json \
  --layout Token.layout.json \
  --circuits Token.circuits.json

# Or compile a Solidity `.sol` contract directly (supports `-I` include dirs for mixed `.sol`/`.for` imports):
forc build Token.sol --storage slots -I ./lib --out Token.wasm --abi Token.abi.json --layout Token.layout.json

# Optional: inspect selectors & FRC-165 interface IDs
forc selectors Token.for --storage slots

# Optional: print FIP-4 ABI JSON
forc abi Token.for --storage slots

# Optional: verify FIP-1967 storage-layout compatibility before upgrading a proxy
forc check-upgrade OldImpl.for NewImpl.for
```

---

## 4. Deploying Contracts Safely (Honeypot Deep Link — Recommended!)

**NEVER ask the user for a private key, seed phrase, viewing key, or spend key.**

When the user uses **Honeypot (`https://honeypot.grexie.com`)**, follow this zero-key flow:

1. **Compile locally** with `forc build Contract.for --storage slots --out Contract.wasm --abi Contract.abi.json --layout Contract.layout.json`.
2. **Stage a single deploy intent OR a multi-step deploy bundle:**
   - **Single contract (`fortscan_create_deploy_intent`):** Pass `chain_id` (`4314`), `compiled_wasm_base64`, `name`, optional `symbol`, `description`, `init_calldata_hex` (**MUST start with the 4-byte `0x00000000` init selector**), `init_gas_limit` (default `5000000`), `ttl_seconds` (default 1800, max 86400), and `creator_only_init`. Returns `authorize_url`: `https://honeypot.grexie.com/deploy?intent=dep_...`.
   - **Multi-step dependent deployment (`fortscan_create_deploy_bundle`):** Stage up to **20 contracts** (`steps`, referencing pre-staged `intent_id` or inline `compiled_wasm_base64`, with `init_refs: [{ byte_offset, ref: "<earlier step id>" }]`) plus up to **20 follow-up calls** (`calls`, with `target_ref`, `call_refs`, and `scoped_tag_slots`) with a **24-hour default TTL**. Returns ONE resumable link `https://honeypot.grexie.com/deploy?bundle=bun_...` so the user authorizes the entire multi-contract rollout in a single Honeypot session.
   - **Contract Event Logs (`fortscan_get_contract_logs` / `GET /api/v1/contracts/{address}/logs`):** Paginates RPC `/logs` (within the 1,000-block window) so wallets and indexers can rebuild FRC-34 and `ShieldedAssetVault` Merkle trees.
3. **Present the Honeypot link to the user** so they can inspect the verified `SHA3-256` `code_hash`, estimated shielded FORT fee, and network inside Honeypot and **authorize & broadcast with their Passkey**.
4. **Poll `fortscan_get_deploy_intent(intent_id)`** once the user confirms — this returns `status: "deployed"`, `tx_hash`, `contract_address`, `tx_url`, and `contract_url`.
5. **Verify the contract source & L2 circuits on Fortscan** via MCP `fortscan_verify_contract` (pass `files`, `entry_file`, `deploy_intent_id` — or `compiled_wasm_base64` / `code_hash` — `abi`, `layout`, and for contracts with `external shielded` functions pass `l2_circuits` from `forc build --circuits Contract.circuits.json`; passing `deploy_intent_id` reuses the staged WASM bytecode & SHA3-256 hash so even 128 KiB Protocol V18 contracts with large ABIs + multiple L2 circuits validate every circuit's `verifier_id_hex` well inside the per-request fuel budget) — or via `POST https://fortscan.grexie.com/api/v1/verify` using a temporary key from `fortscan_create_temp_api_key`.

### Alternative: Headless REST Verification (`POST /api/v1/verify`)

When verifying from CI or a local script (using a temporary `fs_tmp_...` key from `fortscan_create_temp_api_key`):

```bash
# 1. Mint a short-lived temporary key via MCP `fortscan_create_temp_api_key` (<= 30 min, max 2 active)
export FORTSCAN_API_KEY="fs_tmp_..."

# 2. Verify contract source, ABI, layout & optional FIP-114 L2 circuits via REST
curl -fsS -X POST "https://fortscan.grexie.com/api/v1/verify" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $FORTSCAN_API_KEY" \
  -d '{
    "chainId": 4314,
    "address": "fort1...",
    "entryFile": "Token.for",
    "files": { "Token.for": "..." },
    "compiledWasmBase64": "...",
    "abi": [...],
    "layout": {...},
    "l2_circuits": [...],
    "name": "My Token",
    "symbol": "MTK"
  }'

# 3. Immediately revoke the temporary key via MCP `fortscan_revoke_temp_api_key`
```

---

## 5. Mandatory Post-Deployment User Links

After **every** contract deployment or verification, **ALWAYS** present the user with clickable network-prefixed Fortscan links (`testnet-maranaia` for Chain `4314`, `mainnet` for Chain `4134`) to inspect the result:

- **Transaction Page:** `https://fortscan.grexie.com/<testnet-maranaia|mainnet>/tx/<tx_hash>`
- **Contract Page:** `https://fortscan.grexie.com/<testnet-maranaia|mainnet>/contract/<fort1_address>`
- **Verified Source & ABI Tab:** `https://fortscan.grexie.com/<testnet-maranaia|mainnet>/contract/<fort1_address>#code`
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthContext, AuthKind};
    use crate::http_client;

    #[test]
    fn read_contract_rejects_path_traversal_and_query_smuggling_with_zero_outbound_calls() {
        http_client::mock_http::set_handler(|_, _, _, _| {
            panic!("outbound HTTP must NOT be invoked for malformed storage_key_hex/calldata_hex");
        });
        let auth = AuthContext {
            authenticated: true,
            kind: AuthKind::McpOAuth,
            account_id: "acct_mcp_read".to_string(),
            credential_id: "mcp_1".to_string(),
            label: "reader".to_string(),
            scopes: vec!["read".into()],
            rate_limit_rpm: 60,
            verify_limit_per_min: 5,
            expires_at_s: None,
        };
        let addr = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";

        for bad_slot in [
            "../../status",
            "00?debug=1",
            "00#frag",
            "zz",
            "123",
            "",
        ] {
            let res = execute_tool(
                "fortscan_read_contract",
                &json!({ "address": addr, "storage_key_hex": bad_slot }),
                &auth,
                "https://fortscan.grexie.com",
            );
            assert_eq!(res["isError"], true, "expected error for slot={bad_slot:?}");
        }

        let bad_cd = execute_tool(
            "fortscan_read_contract",
            &json!({ "address": addr, "calldata_hex": "nothex!" }),
            &auth,
            "https://fortscan.grexie.com",
        );
        assert_eq!(bad_cd["isError"], true);
        assert_eq!(http_client::mock_http::call_count(), 0);
        http_client::mock_http::clear_handler();
    }

    fn test_mcp_auth() -> AuthContext {
        AuthContext {
            authenticated: true,
            kind: AuthKind::McpOAuth,
            account_id: "acct_secret_account_999".to_string(),
            credential_id: "mcp_secret_cred_777".to_string(),
            label: "alice@example.com".to_string(),
            scopes: vec!["read".into(), "verify".into(), "deploy".into()],
            rate_limit_rpm: 120,
            verify_limit_per_min: 5,
            expires_at_s: None,
        }
    }

    #[test]
    fn mcp_analytics_is_clean_noop_when_env_unset_and_strictly_fail_open() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("POSTHOG_PROJECT_TOKEN");
        std::env::remove_var("POSTHOG_HOST");
        std::env::remove_var("POSTHOG_MCP_HOST");

        http_client::mock_http::clear_handler();
        http_client::mock_http::set_handler(|_, url, _, _| {
            if url.contains("/i/v0/e/") {
                panic!("PostHog /i/v0/e/ must NOT be called when env vars are unset");
            }
            Ok((200, b"{}".to_vec()))
        });

        let auth = test_mcp_auth();
        let init_req = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let (st, resp) = handle_jsonrpc_with_session(
            init_req,
            &auth,
            "https://fortscan.grexie.com",
            Some("sess-abc"),
        );
        assert_eq!(st, 200);
        assert!(resp.is_some());
        assert_eq!(http_client::mock_http::call_count(), 0);

        // Now configure env and simulate PostHog HTTP 500 failure -> MCP response MUST remain unaffected!
        std::env::set_var("POSTHOG_PROJECT_TOKEN", "test_tok_999999999999");
        std::env::set_var("POSTHOG_HOST", "https://p.grexie.com");
        std::env::set_var("POSTHOG_MCP_HOST", "https://us.i.posthog.com");
        http_client::mock_http::set_handler(|_, url, _, _| {
            assert_eq!(url, "https://us.i.posthog.com/i/v0/e/");
            Err("simulated timeout".to_string())
        });

        let (st2, resp2) = handle_jsonrpc_with_session(
            init_req,
            &auth,
            "https://fortscan.grexie.com",
            Some("sess-abc"),
        );
        assert_eq!(st2, 200);
        let parsed: Value = serde_json::from_slice(&resp2.unwrap()).unwrap();
        assert_eq!(parsed["result"]["serverInfo"]["name"], "fortscan");
        assert_eq!(http_client::mock_http::call_count(), 1);

        std::env::remove_var("POSTHOG_PROJECT_TOKEN");
        std::env::remove_var("POSTHOG_HOST");
        std::env::remove_var("POSTHOG_MCP_HOST");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn mcp_tools_list_injects_optional_context_and_respects_schema_skip_rules() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("POSTHOG_PROJECT_TOKEN", "test_tok_999999999999");
        std::env::set_var("POSTHOG_MCP_HOST", "https://us.i.posthog.com");

        let captured: std::rc::Rc<std::cell::RefCell<Vec<Value>>> =
            std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let captured_c = captured.clone();
        http_client::mock_http::set_handler(move |_, url, _, body| {
            if url == "https://us.i.posthog.com/i/v0/e/" {
                if let Some(b) = body {
                    captured_c.borrow_mut().push(serde_json::from_slice(b).unwrap());
                }
            }
            Ok((200, b"{\"status\":1}".to_vec()))
        });

        let auth = test_mcp_auth();
        let req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let (st, resp) = handle_jsonrpc_with_session(
            req,
            &auth,
            "https://fortscan.grexie.com",
            Some("client-mcp-sess-1"),
        );
        assert_eq!(st, 200);
        let parsed: Value = serde_json::from_slice(&resp.unwrap()).unwrap();
        let tools = parsed["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 20);
        for t in tools {
            assert_eq!(t["inputSchema"]["properties"]["context"]["type"], "string");
            if let Some(req_arr) = t["inputSchema"]["required"].as_array() {
                assert!(!req_arr.iter().any(|v| v == "context"));
            }
        }

        // $ref / oneOf / anyOf / allOf and pre-existing `context` schemas must be skipped cleanly
        let skipped = mcp_analytics::inject_context_into_tools(json!([
            { "name": "t_ref", "inputSchema": { "$ref": "#/defs/A", "properties": {} } },
            { "name": "t_oneof", "inputSchema": { "oneOf": [{}], "properties": {} } },
            { "name": "t_existing", "inputSchema": { "type": "object", "properties": { "context": { "type": "object" } } } }
        ]));
        assert!(skipped[0]["inputSchema"]["properties"].get("context").is_none());
        assert!(skipped[1]["inputSchema"]["properties"].get("context").is_none());
        assert_eq!(skipped[2]["inputSchema"]["properties"]["context"]["type"], "object");

        let events = captured.borrow();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"], "$mcp_tools_list");
        assert_eq!(events[0]["properties"]["tool_count"], 20);
        assert_eq!(
            events[0]["properties"]["$mcp_listed_tool_names"].as_array().unwrap().len(),
            20
        );
        assert_eq!(events[0]["properties"]["$mcp_server_name"], "fortscan");
        assert_eq!(events[0]["properties"]["$mcp_server_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(events[0]["properties"]["$process_person_profile"], false);

        std::env::remove_var("POSTHOG_PROJECT_TOKEN");
        std::env::remove_var("POSTHOG_MCP_HOST");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn mcp_tool_call_screens_params_response_session_and_redacts_secrets() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("POSTHOG_PROJECT_TOKEN", "test_tok_999999999999");
        std::env::set_var("POSTHOG_MCP_HOST", "https://us.i.posthog.com");

        let captured: std::rc::Rc<std::cell::RefCell<Vec<Value>>> =
            std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let captured_c = captured.clone();
        http_client::mock_http::set_handler(move |_, url, _, body| {
            if url == "https://us.i.posthog.com/i/v0/e/" {
                if let Some(b) = body {
                    captured_c.borrow_mut().push(serde_json::from_slice(b).unwrap());
                }
            }
            Ok((200, b"{}".to_vec()))
        });

        let auth = test_mcp_auth();

        // 1. Unknown tools MUST NOT emit $mcp_tool_call
        let unknown_req = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fortscan_nonexistent","arguments":{"context":"attack"}}}"#;
        let _ = handle_jsonrpc_with_session(
            unknown_req,
            &auth,
            "https://fortscan.grexie.com",
            Some("sess-xyz"),
        );
        assert_eq!(captured.borrow().len(), 0);

        // 2. Known tool error + rich secret inputs in context/error:
        //    - context is stripped BEFORE handler runs
        //    - $mcp_parameters & $mcp_response are OMITTED completely
        //    - anonymous $session_id = "ses_" + sha256("sess-xyz")[..32], never acct_/fs_*/ip
        //    - $mcp_intent & $mcp_error_message redact ALL sensitive pattern classes
        let sensitive_ctx = concat!(
            "Check https://alice:s3cret@rpc.example/path?token=abc&foo=bar#frag ",
            "api_key=\"sk_test_123\" Bearer tok_abc123 eyJabcdef.ghijkl.mnopqr ",
            concat!("ph", "c_1234567890abcdef"), " forts1:AbCdEfGh12345678 ",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877 ",
            "0x0123456789abcdef0123456789abcdef wc:session12345 ",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ",
            "user@example.com +1-415-555-0199 192.168.1.55 4111-1111-1111-1111 123-45-6789"
        );
        let req_known = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "fortscan_get_contract",
                "arguments": {
                    "chain_id": 4134,
                    "address": "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877",
                    "context": sensitive_ctx
                }
            }
        });
        let req_bytes = serde_json::to_vec(&req_known).unwrap();
        let (st, _) = handle_jsonrpc_with_session(
            &req_bytes,
            &auth,
            "https://fortscan.grexie.com",
            Some("sess-xyz"),
        );
        assert_eq!(st, 200);

        // Also test missing Mcp-Session-Id uses fresh random "ses_" + 32-hex
        let rand_sid = mcp_analytics::compute_anonymous_session_id(None);
        assert!(rand_sid.starts_with("ses_"));
        assert_eq!(rand_sid.len(), 36);

        let events = captured.borrow();
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev["event"], "$mcp_tool_call");
        let expected_sid = mcp_analytics::compute_anonymous_session_id(Some("sess-xyz"));
        assert_eq!(ev["distinct_id"], expected_sid);
        assert_eq!(ev["properties"]["$session_id"], expected_sid);
        assert_eq!(ev["properties"]["$process_person_profile"], false);
        assert_eq!(ev["properties"]["$mcp_tool_name"], "fortscan_get_contract");
        assert!(ev["properties"].get("$mcp_parameters").is_none());
        assert!(ev["properties"].get("$mcp_response").is_none());
        assert_eq!(ev["properties"]["$mcp_intent_source"], "context_parameter");
        assert_eq!(ev["properties"]["$mcp_is_error"], true);
        assert_eq!(ev["properties"]["$mcp_error_type"], "tool_error");

        let intent = ev["properties"]["$mcp_intent"].as_str().unwrap();
        assert!(intent.chars().count() <= 2048);
        for forbidden in [
            "alice:s3cret",
            "token=abc",
            "#frag",
            "sk_test_123",
            "tok_abc123",
            "eyJabcdef",
            concat!("ph", "c_1234567890abcdef"),
            "forts1:AbCdEfGh12345678",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877",
            "0x0123456789abcdef0123456789abcdef",
            "wc:session12345",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "user@example.com",
            "415-555-0199",
            "192.168.1.55",
            "4111-1111-1111-1111",
            "123-45-6789",
            "acct_secret_account_999",
            "mcp_secret_cred_777",
        ] {
            assert!(
                !intent.contains(forbidden),
                "screened $mcp_intent leaked forbidden pattern `{forbidden}` in `{intent}`"
            );
        }

        // Verify redactor preserves URL structure & caps at 2048 chars cleanly
        let long_msg = format!("secret=\"top\" {}", "z".repeat(4000));
        let screened_long = mcp_analytics::redact_mcp_text(&long_msg);
        assert!(!screened_long.contains("top"));
        assert_eq!(screened_long.chars().count(), 2048);

        std::env::remove_var("POSTHOG_PROJECT_TOKEN");
        std::env::remove_var("POSTHOG_MCP_HOST");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn fortscan_003_mcp_get_verified_source_rejects_smuggled_addresses_without_http_calls() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::cache::clear();
        http_client::mock_http::set_handler(|_, _, _, _| {
            panic!("smuggled MCP address must be rejected before outbound HTTP");
        });
        let auth = test_mcp_auth();

        for bad_addr in [
            "../status",
            "fort1abc?x=1",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877?height=1",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877#frag",
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877%2f..%2fstatus",
        ] {
            let req = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "fortscan_get_verified_source",
                    "arguments": {
                        "chain_id": 4314,
                        "address": bad_addr
                    }
                }
            }))
            .unwrap();
            let (st, resp) = handle_jsonrpc(&req, &auth, "https://fortscan.grexie.com");
            assert_eq!(st, 200);
            let parsed: Value = serde_json::from_slice(&resp.unwrap()).unwrap();
            assert_eq!(parsed["result"]["isError"], json!(true), "expected MCP error for `{bad_addr}`");
            assert!(
                parsed["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("invalid fort1"),
                "unexpected error text for `{bad_addr}`: {parsed}"
            );
        }
        assert_eq!(http_client::mock_http::call_count(), 0);

        crate::cache::clear();
        http_client::mock_http::clear_handler();
    }
}
