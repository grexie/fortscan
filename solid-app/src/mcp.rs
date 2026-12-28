//! Streamable HTTP Model Context Protocol (MCP) Server (`POST /mcp` & `GET /mcp`)
//! plus OpenAPI 3.1 (`/api/v1/openapi.json`) and Agent Skill manifest (`/skill/SKILL.md`).
//!
//! Enables AI agents, `forc`, and `fort deploy` workflows to query Fortscan blocks, shielded
//! transactions, contracts, holders, `tag32` activity, and verified Forlica source code —
//! and verify newly deployed contracts with a `verify`-scoped API key.

use crate::auth::AuthContext;
use crate::{dynamodb, rpc_fetch_json, rpc_post_json, verify};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Value};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub fn mcp_info_json(auth: &AuthContext) -> Value {
    json!({
        "name": "fortscan",
        "version": "1.1.0",
        "transport": "streamable-http",
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "endpoint": "https://fortscan.grexie.com/mcp",
        "skill": "https://fortscan.grexie.com/skill/SKILL.md",
        "openapi": "https://fortscan.grexie.com/api/v1/openapi.json",
        "auth": {
            "authenticated": auth.authenticated,
            "label": auth.label,
            "scopes": auth.scopes,
            "rate_limit_rpm": auth.rate_limit_rpm,
            "headers": ["X-API-Key: fs_live_...", "Authorization: Bearer fs_live_..."]
        },
        "tools_count": 12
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
            "description": "Verify and publish Forlica (.for) source files, FIP-4 ABI, and forlica-slots-v1 layout for a deployed fort1... contract. Requires a `verify`-scoped API key.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain_id": { "type": "integer", "enum": [4314, 4134], "default": 4314 },
                    "address": { "type": "string", "description": "Deployed Bech32m fort1... contract address" },
                    "forc_version": { "type": "string", "default": "v0.8.3" },
                    "storage_target": { "type": "string", "enum": ["slots", "legacy"], "default": "slots" },
                    "entry_file": { "type": "string", "description": "Entry .for path inside `files`" },
                    "files": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Map of relative .for paths to source code strings" },
                    "compiled_wasm_base64": { "type": "string", "description": "Base64-encoded WASI P2 .wasm component or .solid artifact compiled by forc" },
                    "code_hash": { "type": "string", "description": "Optional 64-hex SHA3-256 on-chain code_hash" },
                    "abi": { "description": "Optional FIP-4 JSON ABI" },
                    "layout": { "description": "Optional forlica-slots-v1 storage layout manifest" },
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
        }
    ])
}

fn chain_from_args(args: &Value) -> u64 {
    match args
        .get("chain_id")
        .or_else(|| args.get("chainId"))
        .and_then(|v| v.as_u64())
    {
        Some(4134) => 4134,
        _ => 4314,
    }
}

fn mcp_tool_ok(data: Value) -> Value {
    let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".to_string());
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

fn execute_tool(name: &str, args: &Value, _auth: &AuthContext) -> Value {
    let chain_id = chain_from_args(args);
    let ddb = dynamodb::DynamoConfig::from_env();

    match name {
        "fortscan_status" => {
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
            let Some(id) = args.get("height_or_hash").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `height_or_hash`");
            };
            let clean = id.trim().trim_start_matches("0x");
            let is_hash = clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit());
            let path = if is_hash {
                format!("/block/hash/{clean}")
            } else if clean.bytes().all(|b| b.is_ascii_digit()) {
                format!("/block/{clean}")
            } else {
                return mcp_tool_err("height_or_hash must be a decimal height or 64-hex hash");
            };
            match rpc_fetch_json(chain_id, &path) {
                Ok(blk) => {
                    let h = blk["header"]["height"].as_u64();
                    let cert = h.and_then(|height| {
                        rpc_fetch_json(chain_id, &format!("/finality/{height}")).ok()
                    });
                    mcp_tool_ok(json!({ "block": blk, "finality_certificate": cert }))
                }
                Err(e) => mcp_tool_err(format!("failed to fetch block: {e}")),
            }
        }

        "fortscan_get_tx" => {
            let Some(raw) = args.get("tx_hash").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `tx_hash`");
            };
            let clean = raw.trim().trim_start_matches("0x").to_ascii_lowercase();
            if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                return mcp_tool_err("tx_hash must be a 64-character hex string");
            }
            match rpc_fetch_json(chain_id, &format!("/tx/{clean}?include_witness=false")) {
                Ok(tx) => mcp_tool_ok(tx),
                Err(e) => mcp_tool_err(format!("failed to fetch transaction: {e}")),
            }
        }

        "fortscan_list_contracts" => {
            let category = args
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("ALL")
                .to_ascii_uppercase();
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(50)
                .clamp(1, 200) as usize;
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("DynamoDB index not configured");
            };
            match dynamodb::query_pk(cfg, chain_id, "directory", "category", &category, limit, true, None) {
                Ok(items) => mcp_tool_ok(json!({
                    "chain_id": chain_id,
                    "category": category,
                    "count": items.len(),
                    "items": items
                })),
                Err(e) => mcp_tool_err(e),
            }
        }

        "fortscan_get_contract" => {
            let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `address`");
            };
            let addr = addr_raw.trim().to_ascii_lowercase();
            if !verify::is_valid_fort_address(&addr) {
                return mcp_tool_err("invalid fort1... contract address");
            }
            let meta = ddb.as_ref().and_then(|cfg| {
                dynamodb::get_item_pk(cfg, chain_id, "contracts", "address", &addr)
                    .ok()
                    .flatten()
            });
            let code = rpc_fetch_json(chain_id, &format!("/code/{addr}")).ok();
            let custody = rpc_fetch_json(chain_id, &format!("/custody/{addr}")).ok();
            let verified_meta = ddb.as_ref().and_then(|cfg| {
                dynamodb::get_item_pk(cfg, chain_id, "verified_sources", "address", &addr)
                    .ok()
                    .flatten()
            });
            mcp_tool_ok(json!({
                "chain_id": chain_id,
                "address": addr,
                "explorer_url": format!("https://fortscan.grexie.com/contract/{addr}"),
                "contract": meta,
                "verified_source_meta": verified_meta,
                "onchain_code": code,
                "fip115_custody": custody
            }))
        }

        "fortscan_get_verified_source" => mcp_tool_err("handled via raw fast-path"),

        "fortscan_get_contract_txs" => {
            let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `address`");
            };
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(25).clamp(1, 200) as usize;
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("DynamoDB index not configured");
            };
            match dynamodb::query_pk(
                cfg,
                chain_id,
                "contract_txs",
                "contract_address",
                &addr_raw.trim().to_ascii_lowercase(),
                limit,
                true,
                None,
            ) {
                Ok(items) => mcp_tool_ok(json!({ "chain_id": chain_id, "items": items })),
                Err(e) => mcp_tool_err(e),
            }
        }

        "fortscan_get_token_holders" => {
            let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `address`");
            };
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 200) as usize;
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("DynamoDB index not configured");
            };
            match dynamodb::query_token_holders(
                cfg,
                chain_id,
                &addr_raw.trim().to_ascii_lowercase(),
                limit,
            ) {
                Ok(items) => mcp_tool_ok(json!({ "chain_id": chain_id, "items": items })),
                Err(e) => mcp_tool_err(e),
            }
        }

        "fortscan_get_tag_activity" => {
            let Some(tag_raw) = args.get("tag32").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `tag32`");
            };
            let clean = tag_raw.trim().trim_start_matches("0x").to_ascii_lowercase();
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 200) as usize;
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("DynamoDB index not configured");
            };
            match dynamodb::query_pk(cfg, chain_id, "tag_activity", "caller_tag", &clean, limit, true, None) {
                Ok(items) => mcp_tool_ok(json!({ "chain_id": chain_id, "tag32": clean, "items": items })),
                Err(e) => mcp_tool_err(e),
            }
        }

        "fortscan_read_contract" => {
            let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `address`");
            };
            let addr = addr_raw.trim().to_ascii_lowercase();
            if !verify::is_valid_fort_address(&addr) {
                return mcp_tool_err("invalid fort1... contract address");
            }
            let height = args.get("height").and_then(|v| v.as_u64());
            if let Some(slot) = args.get("storage_key_hex").and_then(|v| v.as_str()) {
                let clean_slot = slot.trim().trim_start_matches("0x").to_ascii_lowercase();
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
                let mut req = json!({
                    "to": addr,
                    "data_hex": cd.trim().trim_start_matches("0x")
                });
                if let Some(ct) = args.get("caller_tag_hex").and_then(|v| v.as_str()) {
                    req["caller_tag_hex"] = json!(ct.trim().trim_start_matches("0x"));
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
            let Some(q_raw) = args.get("query").and_then(|v| v.as_str()) else {
                return mcp_tool_err("missing required argument `query`");
            };
            let q = q_raw.trim();
            let Some(ref cfg) = ddb else {
                return mcp_tool_err("DynamoDB index not configured");
            };
            let hits = crate::search_dynamodb(cfg, chain_id, q);
            mcp_tool_ok(json!({ "chain_id": chain_id, "query": q, "hits": hits }))
        }

        "fortscan_verify_contract" => mcp_tool_err("handled via raw fast-path"),

        _ => mcp_tool_err(format!("unknown tool: {name}")),
    }
}

#[derive(Deserialize)]
struct JsonRpcEnvelope<'a> {
    #[serde(borrow)]
    id: Option<&'a RawValue>,
    #[serde(default)]
    method: String,
    #[serde(borrow)]
    params: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct ToolCallParams<'a> {
    #[serde(default)]
    name: String,
    #[serde(borrow)]
    arguments: Option<&'a RawValue>,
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
/// Uses `RawValue` for large tool arguments/responses (`fortscan_verify_contract`,
/// `fortscan_get_verified_source`) to stay well within Solid Hosted's Wasm fuel budget.
pub fn handle_jsonrpc(req_bytes: &[u8], auth: &AuthContext) -> (u16, Option<Vec<u8>>) {
    let parsed: JsonRpcEnvelope<'_> = match serde_json::from_slice(req_bytes) {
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

    // Notifications (no id) return 202 Accepted with empty body per MCP Streamable HTTP spec
    let Some(req_id) = parsed.id else {
        return (202, None);
    };
    if parsed.method.starts_with("notifications/") {
        return (202, None);
    }

    match parsed.method.as_str() {
        "initialize" => (
            200,
            Some(serialize_jsonrpc_value_result(
                req_id,
                &json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "fortscan",
                        "version": "1.1.0"
                    },
                    "instructions": "Fortscan MCP Server for Fortitude (FORT). Query blocks, shielded transactions, contracts, holders, tag32 activity, and verified Forlica source code. Supply an API key with `verify` scope via X-API-Key or Authorization: Bearer to call `fortscan_verify_contract`."
                }),
            )),
        ),
        "ping" => (200, Some(serialize_jsonrpc_value_result(req_id, &json!({})))),
        "tools/list" => (
            200,
            Some(serialize_jsonrpc_value_result(
                req_id,
                &json!({ "tools": tools_list() }),
            )),
        ),
        "tools/call" => {
            let call: ToolCallParams<'_> = parsed
                .params
                .and_then(|p| serde_json::from_str(p.get()).ok())
                .unwrap_or(ToolCallParams {
                    name: String::new(),
                    arguments: None,
                });

            // Fast zero-Value-tree path for `fortscan_verify_contract`
            if call.name == "fortscan_verify_contract" {
                let raw_args = call
                    .arguments
                    .map(|a| a.get().as_bytes())
                    .unwrap_or(b"{}");
                let (st, res) = verify::verify_and_publish_bytes(raw_args, auth);
                let tool_val = if (200..300).contains(&st) {
                    mcp_tool_ok(res)
                } else {
                    let err = res["error"]
                        .as_str()
                        .unwrap_or("contract verification failed")
                        .to_string();
                    json!({
                        "content": [{ "type": "text", "text": format!("HTTP {st}: {err}") }],
                        "structuredContent": res,
                        "isError": true
                    })
                };
                return (200, Some(serialize_jsonrpc_value_result(req_id, &tool_val)));
            }

            // Fast zero-Value-tree path for `fortscan_get_verified_source`
            if call.name == "fortscan_get_verified_source" {
                let args: Value = call
                    .arguments
                    .and_then(|a| serde_json::from_str(a.get()).ok())
                    .unwrap_or_else(|| json!({}));
                let chain_id = chain_from_args(&args);
                let Some(addr_raw) = args.get("address").and_then(|v| v.as_str()) else {
                    return (
                        200,
                        Some(serialize_jsonrpc_value_result(
                            req_id,
                            &mcp_tool_err("missing required argument `address`"),
                        )),
                    );
                };
                let include_files = args
                    .get("include_files")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                return match verify::load_verified_source_raw(chain_id, addr_raw) {
                    Ok(Some(raw_bundle)) => {
                        if include_files {
                            (200, Some(serialize_raw_tool_ok(req_id, &raw_bundle)))
                        } else {
                            match verify::strip_files_from_raw_bundle(&raw_bundle) {
                                Ok(summary_bytes) => {
                                    (200, Some(serialize_raw_tool_ok(req_id, &summary_bytes)))
                                }
                                Err(e) => (
                                    200,
                                    Some(serialize_jsonrpc_value_result(req_id, &mcp_tool_err(e))),
                                ),
                            }
                        }
                    }
                    Ok(None) => (
                        200,
                        Some(serialize_jsonrpc_value_result(
                            req_id,
                            &mcp_tool_err(format!(
                                "no verified source found for {addr_raw} on chain {chain_id}"
                            )),
                        )),
                    ),
                    Err(e) => (
                        200,
                        Some(serialize_jsonrpc_value_result(req_id, &mcp_tool_err(e))),
                    ),
                };
            }

            let tool_args: Value = call
                .arguments
                .and_then(|a| serde_json::from_str(a.get()).ok())
                .unwrap_or_else(|| json!({}));
            let result = execute_tool(&call.name, &tool_args, auth);
            (200, Some(serialize_jsonrpc_value_result(req_id, &result)))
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
            "version": "1.1.0",
            "description": "Rate-limited REST API and Streamable HTTP MCP server for Fortitude (FORT) contracts, verified Forlica sources, holders, tag32 activity, and contract verification."
        },
        "servers": [{ "url": "https://fortscan.grexie.com" }],
        "components": {
            "securitySchemes": {
                "ApiKeyHeader": { "type": "apiKey", "in": "header", "name": "X-API-Key" },
                "BearerAuth": { "type": "http", "scheme": "bearer" }
            }
        },
        "paths": {
            "/mcp": { "post": { "summary": "Streamable HTTP MCP JSON-RPC 2.0 endpoint (12 tools)" } },
            "/api/v1/health": { "get": { "summary": "Runtime health, DynamoDB & /sources VFS status" } },
            "/api/v1/auth/me": { "get": { "summary": "Inspect current API key identity, scopes & rate-limit tier" } },
            "/api/v1/contracts": { "get": { "summary": "List indexed contracts by FRC-165 standard (?chain=4314&category=ALL&limit=50)" } },
            "/api/v1/contracts/{address}": { "get": { "summary": "Fetch contract metadata & verification status" } },
            "/api/v1/contracts/{address}/txs": { "get": { "summary": "Paginated indexed contract transactions" } },
            "/api/v1/contracts/{address}/holders": { "get": { "summary": "Ranked public-holder tag32 balances (FRC-20/721/1155/4626)" } },
            "/api/v1/contracts/{address}/nfts": { "get": { "summary": "Public NFT inventory (FRC-721/1155)" } },
            "/api/v1/sources/{address}": { "get": { "summary": "Fetch verified Forlica (.for) source files, FIP-4 ABI JSON & forlica-slots-v1 layout" } },
            "/api/v1/verify": { "post": { "summary": "Verify and publish Forlica source + ABI + layout (requires `verify`-scoped API key)" } },
            "/api/v1/tags/{tag32}/activity": { "get": { "summary": "Cross-contract tag32 caller activity" } },
            "/api/v1/search": { "get": { "summary": "Universal search across contracts, commitments, nullifiers, and tag32" } }
        }
    })
}

pub const SKILL_MD: &str = r#"---
name: fortscan
description: Query Fortitude (FORT) blocks, shielded transactions, contracts, holders, tag32 activity, and verified Forlica (.for) source code, or verify newly deployed contracts via Fortscan's rate-limited REST API and Streamable HTTP MCP server (https://fortscan.grexie.com/mcp).
---

# Fortscan — Block Explorer API, MCP & CLI Verification Skill

- **Explorer UI:** https://fortscan.grexie.com
- **Streamable HTTP MCP Endpoint:** `POST https://fortscan.grexie.com/mcp`
- **OpenAPI Spec:** `GET https://fortscan.grexie.com/api/v1/openapi.json`

## Authentication & Rate Limits

Pass your API key via either `X-API-Key: fs_live_...` or `Authorization: Bearer fs_live_...`:

| Tier | Rate Limit | Capabilities |
|---|---|---|
| Anonymous | 60 req/min / IP | Read-only REST API, Archive RPC proxy & read-only MCP tools |
| `read` API key | 600 req/min | High-throughput read queries across REST, RPC & MCP |
| `verify` API key | 1,200 req/min | All reads + `POST /api/v1/verify` & MCP `fortscan_verify_contract` |

Every API and MCP response includes `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset`.

## Connecting an AI Agent to Fortscan MCP

```json
{
  "mcpServers": {
    "fortscan": {
      "url": "https://fortscan.grexie.com/mcp",
      "headers": {
        "X-API-Key": "fs_live_YOUR_API_KEY"
      }
    }
  }
}
```

## CLI Integration (`forc` & `fort deploy`)

```bash
export FORTSCAN_API_KEY="fs_live_..."

# 1. Deploy and auto-verify in a single command
fort deploy --wallet wallet.json --contract Token.wasm --leaf-index 0 \
  --verify --source Token.for --name "My Token" --symbol MTK

# 2. Verify an already-deployed contract directly with forc
forc verify fort1... Token.for --chain 4314 --storage slots --name "My Token" --symbol MTK

# 3. Query verified source, ABI, or contract metadata from the CLI
forc fortscan source fort1... --chain 4314
forc fortscan contracts --chain 4314 --category FRC20
```
"#;
