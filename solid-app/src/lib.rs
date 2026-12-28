//! Fortscan (`fortscan.grexie.com`) — Solid Hosted WASI Preview 2 HTTP Server.
//!
//! Single portable multi-VFS `.solid` Base App providing:
//! 1. Embedded pre-gzipped Routescan-style React/Tailwind SPA (`/public`)
//! 2. Allowlisted Fortitude Archive RPC Proxy (`/rpc/*`) with in-process LRU cache &
//!    Cloudflare-for-SaaS immutable / SWR `Cache-Control` headers
//! 3. Rate-limited, API-key authenticated REST API (`/api/v1/*`) across 10 clean DynamoDB tables
//! 4. Verified Forlica `.for` source & ABI streaming/publishing on `solid-storage` S3 `/sources`
//! 5. Streamable HTTP MCP Server (`POST /mcp`, `GET /mcp`, `GET /skill/SKILL.md`) for AI agents,
//!    `forc verify`, and `fort deploy --verify`
//! 6. Zero viewing_dk or spend_sk code paths anywhere (strictly wallet-isolated).

mod auth;
mod cache;
mod dynamodb;
mod http_client;
mod mcp;
mod s3;
mod verify;
mod vfs;

use auth::{AuthContext, AuthResult, RateLimitStatus};
use serde_json::{json, Value};
use std::cell::RefCell;
use wasi::clocks::wall_clock;
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};
use wasi::io::streams::StreamError;

const DEFAULT_RPC_4314: &str = "https://rpc.testnet-maranaia.fortitude.grexie.com";
const DEFAULT_RPC_4134: &str = "https://rpc.mainnet.fortitude.grexie.com";
const MAX_REQ_BODY_BYTES: usize = 2 * 1024 * 1024;

const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https://rpc.testnet-maranaia.fortitude.grexie.com wss://rpc.testnet-maranaia.fortitude.grexie.com https://rpc.mainnet.fortitude.grexie.com wss://rpc.mainnet.fortitude.grexie.com https://honeypot.grexie.com; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

thread_local! {
    static CURRENT_META: RefCell<Option<(AuthContext, RateLimitStatus)>> = const { RefCell::new(None) };
}

struct FortscanServer;

wasi::http::proxy::export!(FortscanServer);

impl wasi::exports::http::incoming_handler::Guest for FortscanServer {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        CURRENT_META.with(|m| *m.borrow_mut() = None);

        let method = request.method();
        let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let (path, query) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path.as_str(), ""),
        };

        if path == "/healthz" || path == "/api/v1/health" {
            let (entries, bytes, hits, misses) = cache::stats();
            let ddb_ok = dynamodb::DynamoConfig::from_env().is_some();
            let sources_ok = vfs::has_mount("sources");
            send_json(
                response_out,
                200,
                "no-store",
                &json!({
                    "ok": true,
                    "service": "fortscan",
                    "version": "1.1.0",
                    "runtime": "solid-hosted-wasip2",
                    "dynamodb_configured": ddb_ok,
                    "sources_vfs_mounted": sources_ok,
                    "mcp_endpoint": "/mcp",
                    "lru": {
                        "entries": entries,
                        "bytes": bytes,
                        "hits": hits,
                        "misses": misses,
                    }
                }),
                false,
            );
            return;
        }

        if path == "/skill/SKILL.md" {
            send_bytes(
                response_out,
                200,
                "text/markdown; charset=utf-8",
                "public, max-age=300",
                mcp::SKILL_MD.as_bytes(),
                matches!(method, Method::Head),
                None,
            );
            return;
        }

        if matches!(method, Method::Options) {
            send_cors_preflight(response_out);
            return;
        }

        // Rate-limited + API-key aware surface: /mcp, /api/v1/*, /rpc/*
        if path == "/mcp" || path.starts_with("/api/v1/") || path.starts_with("/rpc/") || path == "/rpc" {
            let auth_ctx = match auth::authenticate(&request) {
                AuthResult::Ok(ctx) => ctx,
                AuthResult::InvalidKey(msg) => {
                    send_json(
                        response_out,
                        401,
                        "no-store",
                        &json!({ "error": msg, "code": "invalid_api_key" }),
                        false,
                    );
                    return;
                }
            };

            let cost = if matches!(method, Method::Post) && path == "/api/v1/verify" {
                5
            } else {
                1
            };
            let rl = auth::check_rate_limit(&auth_ctx, cost);
            CURRENT_META.with(|m| *m.borrow_mut() = Some((auth_ctx.clone(), rl.clone())));

            if !rl.allowed {
                if path == "/mcp" {
                    send_json(
                        response_out,
                        429,
                        "no-store",
                        &json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": {
                                "code": -32029,
                                "message": format!("Rate limit exceeded ({} req/min). Retry after {}s or authenticate with an X-API-Key.", rl.limit, rl.retry_after_s)
                            }
                        }),
                        false,
                    );
                } else {
                    send_json(
                        response_out,
                        429,
                        "no-store",
                        &json!({
                            "error": "rate_limit_exceeded",
                            "limit_rpm": rl.limit,
                            "retry_after_seconds": rl.retry_after_s,
                            "hint": "Provide a Fortscan API key via X-API-Key or Authorization: Bearer for higher throughput."
                        }),
                        false,
                    );
                }
                return;
            }

            if path == "/mcp" {
                handle_mcp(&method, &request, &auth_ctx, response_out);
                return;
            }
            if path.starts_with("/rpc/") || path == "/rpc" {
                handle_rpc_proxy(&method, path, query, &request, response_out);
                return;
            }
            handle_api_v1(&method, path, query, &request, &auth_ctx, response_out);
            return;
        }

        let is_head = matches!(method, Method::Head);
        if !matches!(method, Method::Get | Method::Head) {
            send_bytes(
                response_out,
                405,
                "text/plain; charset=utf-8",
                "no-store",
                b"Method Not Allowed",
                is_head,
                None,
            );
            return;
        }

        let accepts_gzip = request
            .headers()
            .get(&"accept-encoding".to_string())
            .iter()
            .any(|v| std::str::from_utf8(v).map(|s| s.contains("gzip")).unwrap_or(false));
        serve_spa_static(path, is_head, accepts_gzip, response_out);
    }
}

fn now_ms() -> u64 {
    let dt = wall_clock::now();
    dt.seconds
        .saturating_mul(1000)
        .saturating_add((dt.nanoseconds / 1_000_000) as u64)
}

fn parse_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn resolve_chain_id(query: &str) -> u64 {
    match parse_query_param(query, "chain").and_then(|s| s.parse::<u64>().ok()) {
        Some(4134) => 4134,
        _ => 4314,
    }
}

pub fn rpc_upstreams_for_chain(chain_id: u64) -> Vec<String> {
    let mut urls = Vec::new();
    let env_primary = if chain_id == 4134 {
        std::env::var("FORT_RPC_4134_URL").ok()
    } else {
        std::env::var("FORT_RPC_4314_URL").ok()
    };
    if let Some(u) = env_primary.map(|s| s.trim().trim_end_matches('/').to_string()) {
        if !u.is_empty() {
            urls.push(u);
        }
    }
    let default_url = if chain_id == 4134 {
        DEFAULT_RPC_4134
    } else {
        DEFAULT_RPC_4314
    };
    if !urls.iter().any(|u| u == default_url) {
        urls.push(default_url.to_string());
    }
    let env_fallback = if chain_id == 4134 {
        std::env::var("FORT_RPC_4134_FALLBACK_URL").ok()
    } else {
        std::env::var("FORT_RPC_4314_FALLBACK_URL").ok()
    };
    if let Some(u) = env_fallback.map(|s| s.trim().trim_end_matches('/').to_string()) {
        if !u.is_empty() && !urls.iter().any(|x| x == &u) {
            urls.push(u);
        }
    }
    urls
}

/// Internal GET helper against Fortitude Archive RPC used by MCP tools and verifier.
pub fn rpc_fetch_json(chain_id: u64, subpath_with_query: &str) -> Result<Value, String> {
    let api_key = std::env::var("FORT_RPC_API_KEY").ok().filter(|s| !s.is_empty());
    let upstreams = rpc_upstreams_for_chain(chain_id);
    let mut last_err = "upstream Fortitude Archive RPC unavailable".to_string();

    for base in &upstreams {
        let full_url = format!("{base}{subpath_with_query}");
        let mut hdrs: Vec<(&str, &str)> = vec![("accept", "application/json")];
        if let Some(ref key) = api_key {
            hdrs.push(("x-api-key", key.as_str()));
        }
        match http_client::send_request("GET", &full_url, &hdrs, None, http_client::MAX_HTTP_RESP_BYTES) {
            Ok((st, bytes)) if (200..300).contains(&st) => {
                return serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid upstream RPC JSON: {e}"));
            }
            Ok((st, _)) => last_err = format!("upstream RPC HTTP {st}"),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Internal POST helper against Fortitude Archive RPC used by MCP `fortscan_read_contract`.
pub fn rpc_post_json(chain_id: u64, subpath: &str, payload: &Value) -> Result<Value, String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let api_key = std::env::var("FORT_RPC_API_KEY").ok().filter(|s| !s.is_empty());
    let upstreams = rpc_upstreams_for_chain(chain_id);
    let mut last_err = "upstream Fortitude Archive RPC unavailable".to_string();

    for base in &upstreams {
        let full_url = format!("{base}{subpath}");
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];
        if let Some(ref key) = api_key {
            hdrs.push(("x-api-key", key.as_str()));
        }
        match http_client::send_request(
            "POST",
            &full_url,
            &hdrs,
            Some(&body),
            http_client::MAX_HTTP_RESP_BYTES,
        ) {
            Ok((st, bytes)) if (200..300).contains(&st) => {
                return serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid upstream RPC JSON: {e}"));
            }
            Ok((st, bytes)) => {
                last_err = format!(
                    "upstream RPC HTTP {st}: {}",
                    String::from_utf8_lossy(&bytes).chars().take(200).collect::<String>()
                );
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn handle_mcp(method: &Method, request: &IncomingRequest, auth: &AuthContext, out: ResponseOutparam) {
    if matches!(method, Method::Get) {
        send_json(out, 200, "no-store", &mcp::mcp_info_json(auth), false);
        return;
    }
    if !matches!(method, Method::Post) {
        send_json(out, 405, "no-store", &json!({ "error": "use POST /mcp for JSON-RPC 2.0" }), false);
        return;
    }

    let body = match read_incoming_body(request, MAX_REQ_BODY_BYTES) {
        Ok(b) => b,
        Err(e) => {
            send_json(
                out,
                413,
                "no-store",
                &json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32000, "message": e } }),
                false,
            );
            return;
        }
    };

    let (status, resp_opt) = mcp::handle_jsonrpc(&body, auth);
    match resp_opt {
        Some(v) => send_json(out, status, "no-store", &v, false),
        None => send_bytes(out, status, "application/json; charset=utf-8", "no-store", b"", false, None),
    }
}

fn is_allowed_rpc_subpath(subpath: &str) -> bool {
    if !subpath.starts_with('/')
        || subpath.starts_with("//")
        || subpath.contains("..")
        || subpath.contains('\\')
        || subpath.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }
    subpath == "/"
        || subpath == "/status"
        || subpath == "/protocol-params"
        || subpath == "/mempool"
        || subpath == "/validators"
        || subpath == "/committee"
        || subpath == "/supply"
        || subpath == "/blocks"
        || subpath == "/logs"
        || subpath == "/notes"
        || subpath == "/call"
        || subpath == "/prover/status"
        || subpath == "/archive/segments"
        || subpath == "/storage/status"
        || subpath == "/storage/sectors"
        || subpath.starts_with("/block/")
        || subpath.starts_with("/block-header/")
        || subpath.starts_with("/finality/")
        || subpath.starts_with("/tx/")
        || subpath.starts_with("/receipt/")
        || subpath.starts_with("/tx-status/")
        || subpath.starts_with("/nullifier/")
        || subpath.starts_with("/note-path/")
        || subpath.starts_with("/notes/epoch/")
        || subpath.starts_with("/account/")
        || subpath.starts_with("/code/")
        || subpath.starts_with("/storage/")
        || subpath.starts_with("/custody/")
        || subpath.starts_with("/proof/")
        || subpath.starts_with("/sponsor/")
}

fn strip_chain_from_query(query: &str) -> String {
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() || pair.starts_with("chain=") {
            continue;
        }
        parts.push(pair);
    }
    parts.join("&")
}

fn handle_rpc_proxy(
    method: &Method,
    path: &str,
    query: &str,
    request: &IncomingRequest,
    out: ResponseOutparam,
) {
    let chain_id = resolve_chain_id(query);
    let subpath = if path == "/rpc" {
        "/"
    } else {
        &path["/rpc".len()..]
    };
    if !is_allowed_rpc_subpath(subpath) {
        send_json(out, 400, "no-store", &json!({ "error": "disallowed RPC path" }), false);
        return;
    }

    let is_get = matches!(method, Method::Get);
    let is_post = matches!(method, Method::Post);
    if !is_get && !(is_post && (subpath == "/call" || subpath == "/")) {
        send_json(out, 405, "no-store", &json!({ "error": "method not allowed on RPC proxy" }), false);
        return;
    }

    let clean_q = strip_chain_from_query(query);
    let upstream_pq = if clean_q.is_empty() {
        subpath.to_string()
    } else {
        format!("{subpath}?{clean_q}")
    };

    let cache_key = format!("{chain_id}:{upstream_pq}");
    let t_now = now_ms();
    if is_get {
        if let Some(hit) = cache::get(&cache_key, t_now) {
            send_bytes(
                out,
                hit.status,
                &hit.content_type,
                &hit.cache_control,
                &hit.body,
                false,
                Some("HIT"),
            );
            return;
        }
    }

    let req_body = if is_post {
        match read_incoming_body(request, MAX_REQ_BODY_BYTES) {
            Ok(b) => Some(b),
            Err(e) => {
                send_json(out, 413, "no-store", &json!({ "error": e }), false);
                return;
            }
        }
    } else {
        None
    };

    let api_key = std::env::var("FORT_RPC_API_KEY").ok().filter(|s| !s.is_empty());
    let upstreams = rpc_upstreams_for_chain(chain_id);
    let mut last_status = 502u16;
    let mut last_body: Vec<u8> = br#"{"error":"upstream Fortitude Archive RPC unavailable"}"#.to_vec();

    for base in &upstreams {
        let full_url = format!("{base}{upstream_pq}");
        let mut hdrs: Vec<(&str, &str)> = vec![("accept", "application/json")];
        if req_body.is_some() {
            hdrs.push(("content-type", "application/json"));
        }
        if let Some(ref key) = api_key {
            hdrs.push(("x-api-key", key.as_str()));
        }
        let m_str = if is_post { "POST" } else { "GET" };
        match http_client::send_request(
            m_str,
            &full_url,
            &hdrs,
            req_body.as_deref(),
            http_client::MAX_HTTP_RESP_BYTES,
        ) {
            Ok((st, bytes)) if st < 500 && st != 404 => {
                let (cc, ttl_ms) = if is_get {
                    cache::cache_policy_for_rpc(subpath, st, &bytes)
                } else {
                    ("no-store", 0)
                };
                if is_get && ttl_ms > 0 {
                    cache::put(cache::CachedEntry {
                        key: cache_key,
                        status: st,
                        content_type: "application/json; charset=utf-8".to_string(),
                        cache_control: cc.to_string(),
                        body: bytes.clone(),
                        expires_at_ms: t_now.saturating_add(ttl_ms),
                    });
                }
                send_bytes(
                    out,
                    st,
                    "application/json; charset=utf-8",
                    cc,
                    &bytes,
                    false,
                    Some("MISS"),
                );
                return;
            }
            Ok((st, bytes)) => {
                last_status = st;
                if !bytes.is_empty() && bytes[0] == b'{' {
                    last_body = bytes;
                }
            }
            Err(e) => {
                last_status = 502;
                last_body = serde_json::to_vec(&json!({ "error": e })).unwrap_or(last_body);
            }
        }
    }

    send_bytes(
        out,
        last_status,
        "application/json; charset=utf-8",
        "no-store",
        &last_body,
        false,
        Some("BYPASS"),
    );
}

pub fn search_dynamodb(ddb: &dynamodb::DynamoConfig, chain_id: u64, q_trim: &str) -> Vec<Value> {
    let mut hits: Vec<Value> = Vec::new();
    let hex_clean = q_trim.trim_start_matches("0x").to_ascii_lowercase();

    if hex_clean.len() == 64 && hex_clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(Some(cm)) =
            dynamodb::get_item_pk(ddb, chain_id, "commitments", "commitment", &hex_clean)
        {
            if let Some(tx_h) = cm["tx_hash"].as_str() {
                hits.push(json!({
                    "kind": "commitment",
                    "id": hex_clean,
                    "title": format!("Note Commitment 0x{}…", &hex_clean[..12]),
                    "subtitle": format!("Block #{} · Tx 0x{}…", cm["block_height"], &tx_h[..tx_h.len().min(12)]),
                    "route": format!("/tx/{tx_h}"),
                    "badge": "COMMITMENT",
                }));
            }
        }
        if let Ok(Some(nf)) =
            dynamodb::get_item_pk(ddb, chain_id, "nullifiers", "nullifier", &hex_clean)
        {
            if let Some(tx_h) = nf["tx_hash"].as_str() {
                hits.push(json!({
                    "kind": "nullifier",
                    "id": hex_clean,
                    "title": format!("Spent Nullifier 0x{}…", &hex_clean[..12]),
                    "subtitle": format!("Block #{} · Tx 0x{}…", nf["block_height"], &tx_h[..tx_h.len().min(12)]),
                    "route": format!("/tx/{tx_h}"),
                    "badge": "NULLIFIER",
                }));
            }
        }
        if let Ok(acts) =
            dynamodb::query_pk(ddb, chain_id, "tag_activity", "caller_tag", &hex_clean, 1, true, None)
        {
            if !acts.is_empty() {
                hits.push(json!({
                    "kind": "tag32",
                    "id": hex_clean,
                    "title": format!("Caller tag32 0x{}…", &hex_clean[..12]),
                    "subtitle": "Indexed contract-scoped activity found",
                    "route": format!("/tag/{hex_clean}"),
                    "badge": "TAG32",
                }));
            }
        }
    } else if !q_trim.is_empty() {
        let needle = q_trim.to_ascii_lowercase();
        if let Ok(all) =
            dynamodb::query_pk(ddb, chain_id, "directory", "category", "ALL", 100, true, None)
        {
            for c in all {
                let addr = c["address"].as_str().unwrap_or("");
                let name = c["name"].as_str().unwrap_or("");
                let sym = c["symbol"].as_str().unwrap_or("");
                if addr.to_ascii_lowercase().contains(&needle)
                    || name.to_ascii_lowercase().contains(&needle)
                    || sym.to_ascii_lowercase().contains(&needle)
                {
                    hits.push(json!({
                        "kind": "contract",
                        "id": addr,
                        "title": if !sym.is_empty() { format!("{name} ({sym})") } else if !name.is_empty() { name.to_string() } else { addr.to_string() },
                        "subtitle": addr,
                        "route": format!("/contract/{addr}"),
                        "badge": "CONTRACT",
                    }));
                }
            }
        }
    }
    hits
}

fn handle_api_v1(
    method: &Method,
    path: &str,
    query: &str,
    request: &IncomingRequest,
    auth: &AuthContext,
    out: ResponseOutparam,
) {
    let chain_id = resolve_chain_id(query);

    if matches!(method, Method::Post) && path == "/api/v1/verify" {
        let body = match read_incoming_body(request, MAX_REQ_BODY_BYTES) {
            Ok(b) => b,
            Err(e) => {
                send_json(out, 413, "no-store", &json!({ "verified": false, "error": e }), false);
                return;
            }
        };
        let payload: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                send_json(
                    out,
                    400,
                    "no-store",
                    &json!({ "verified": false, "error": format!("invalid JSON payload: {e}") }),
                    false,
                );
                return;
            }
        };
        let (st, res) = verify::verify_and_publish(&payload, auth);
        send_json(out, st, "no-store", &res, false);
        return;
    }

    if !matches!(method, Method::Get) {
        send_json(out, 405, "no-store", &json!({ "error": "method not allowed" }), false);
        return;
    }

    if path == "/api/v1/openapi.json" {
        send_json(out, 200, "public, max-age=300", &mcp::openapi_json(), false);
        return;
    }

    if path == "/api/v1/auth/me" {
        send_json(
            out,
            200,
            "no-store",
            &json!({
                "authenticated": auth.authenticated,
                "label": auth.label,
                "scopes": auth.scopes,
                "rate_limit_rpm": auth.rate_limit_rpm,
                "can_verify": auth.authenticated && auth.has_scope("verify"),
            }),
            false,
        );
        return;
    }

    let limit = parse_query_param(query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 200);

    // Verified source bundle from `/sources` S3 VFS -> S3 GetObject -> DynamoDB fallback
    if let Some(addr) = path.strip_prefix("/api/v1/sources/") {
        match verify::load_verified_source(chain_id, addr) {
            Ok(Some(bundle)) => send_json(
                out,
                200,
                "public, max-age=60, stale-while-revalidate=3600",
                &bundle,
                false,
            ),
            Ok(None) => send_json(out, 404, "no-store", &json!({ "error": "verified source not found" }), false),
            Err(e) => send_json(out, 400, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    let Some(ddb) = dynamodb::DynamoConfig::from_env() else {
        send_json(
            out,
            200,
            "public, max-age=5",
            &json!({
                "items": [],
                "hits": [],
                "item": null,
                "dynamodb_configured": false
            }),
            false,
        );
        return;
    };

    if path == "/api/v1/indexer/status" {
        match dynamodb::get_item_pk(&ddb, chain_id, "meta", "key", "indexer_cursor") {
            Ok(Some(item)) => send_json(out, 200, "public, max-age=2, stale-while-revalidate=5", &item, false),
            Ok(None) => send_json(
                out,
                200,
                "public, max-age=5",
                &json!({ "height": 0, "block_hash": "", "updated_at": "" }),
                false,
            ),
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if path == "/api/v1/contracts" {
        let category = parse_query_param(query, "category")
            .unwrap_or("ALL")
            .to_ascii_uppercase();
        match dynamodb::query_pk(&ddb, chain_id, "directory", "category", &category, limit, true, None) {
            Ok(items) => send_json(
                out,
                200,
                "public, max-age=5, stale-while-revalidate=15",
                &json!({ "chain_id": chain_id, "category": category, "items": items }),
                false,
            ),
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if let Some(rest) = path.strip_prefix("/api/v1/contracts/") {
        if let Some(addr) = rest.strip_suffix("/txs") {
            match dynamodb::query_pk(
                &ddb,
                chain_id,
                "contract_txs",
                "contract_address",
                &addr.to_ascii_lowercase(),
                limit,
                true,
                None,
            ) {
                Ok(items) => send_json(
                    out,
                    200,
                    "public, max-age=2, stale-while-revalidate=5",
                    &json!({ "items": items }),
                    false,
                ),
                Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
            }
            return;
        }
        if let Some(addr) = rest.strip_suffix("/holders") {
            match dynamodb::query_token_holders(&ddb, chain_id, &addr.to_ascii_lowercase(), limit) {
                Ok(items) => send_json(
                    out,
                    200,
                    "public, max-age=5, stale-while-revalidate=15",
                    &json!({ "items": items }),
                    false,
                ),
                Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
            }
            return;
        }
        if let Some(addr) = rest.strip_suffix("/nfts") {
            match dynamodb::query_pk(
                &ddb,
                chain_id,
                "nft_items",
                "contract_address",
                &addr.to_ascii_lowercase(),
                limit,
                true,
                None,
            ) {
                Ok(items) => send_json(
                    out,
                    200,
                    "public, max-age=5, stale-while-revalidate=15",
                    &json!({ "items": items }),
                    false,
                ),
                Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
            }
            return;
        }
        match dynamodb::get_item_pk(
            &ddb,
            chain_id,
            "contracts",
            "address",
            &rest.to_ascii_lowercase(),
        ) {
            Ok(item) => send_json(
                out,
                200,
                "public, max-age=5, stale-while-revalidate=15",
                &json!({ "item": item }),
                false,
            ),
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if let Some(rest) = path.strip_prefix("/api/v1/tags/") {
        if let Some(tag_hex) = rest.strip_suffix("/activity") {
            let clean = tag_hex.trim_start_matches("0x").to_ascii_lowercase();
            match dynamodb::query_pk(&ddb, chain_id, "tag_activity", "caller_tag", &clean, limit, true, None) {
                Ok(items) => send_json(
                    out,
                    200,
                    "public, max-age=2, stale-while-revalidate=5",
                    &json!({ "caller_tag": clean, "items": items }),
                    false,
                ),
                Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
            }
            return;
        }
    }

    if let Some(cm_hex) = path.strip_prefix("/api/v1/commitments/") {
        let clean = cm_hex.trim_start_matches("0x").to_ascii_lowercase();
        match dynamodb::get_item_pk(&ddb, chain_id, "commitments", "commitment", &clean) {
            Ok(Some(item)) => {
                send_json(out, 200, "public, max-age=31536000, immutable", &item, false)
            }
            Ok(None) => send_json(out, 404, "no-store", &json!({ "error": "commitment not found" }), false),
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if let Some(nf_hex) = path.strip_prefix("/api/v1/nullifiers/") {
        let clean = nf_hex.trim_start_matches("0x").to_ascii_lowercase();
        match dynamodb::get_item_pk(&ddb, chain_id, "nullifiers", "nullifier", &clean) {
            Ok(Some(item)) => {
                send_json(out, 200, "public, max-age=31536000, immutable", &item, false)
            }
            Ok(None) => send_json(out, 404, "no-store", &json!({ "error": "nullifier not found" }), false),
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if path == "/api/v1/search" {
        let q = url_decode(parse_query_param(query, "q").unwrap_or(""));
        let hits = search_dynamodb(&ddb, chain_id, q.trim());
        send_json(out, 200, "public, max-age=5", &json!({ "hits": hits }), false);
        return;
    }

    send_json(out, 404, "no-store", &json!({ "error": "unknown api route" }), false);
}

fn serve_spa_static(path: &str, is_head: bool, accepts_gzip: bool, out: ResponseOutparam) {
    if path.contains("..")
        || path.contains('\0')
        || path.contains('\\')
        || path.starts_with("//")
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        send_bytes(out, 400, "text/plain; charset=utf-8", "no-store", b"Bad Request", is_head, None);
        return;
    }

    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "index.html" || !trimmed.contains('.') {
        send_bytes(
            out,
            200,
            "text/html; charset=utf-8",
            "public, max-age=60, stale-while-revalidate=300",
            vfs::INDEX_HTML,
            is_head,
            None,
        );
        return;
    }

    if !vfs::is_safe_rel_path(trimmed) || !vfs::is_allowed_static_extension(trimmed) {
        send_bytes(out, 404, "text/plain; charset=utf-8", "no-store", b"Not Found", is_head, None);
        return;
    }

    let cc = if trimmed.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=86400"
    };

    if accepts_gzip {
        if let Some(gz) = vfs::lookup_embedded_dist_gz(trimmed) {
            send_bytes_gzip(out, 200, vfs::content_type_for(trimmed), cc, gz, is_head);
            return;
        }
    }
    if let Some(raw) = vfs::lookup_embedded_dist(trimmed) {
        send_bytes(out, 200, vfs::content_type_for(trimmed), cc, raw, is_head, None);
        return;
    }
    if let Some(raw) = vfs::read_vfs_file("public", trimmed) {
        send_bytes(out, 200, vfs::content_type_for(trimmed), cc, &raw, is_head, None);
        return;
    }

    send_bytes(out, 404, "text/plain; charset=utf-8", "no-store", b"Not Found", is_head, None);
}

fn read_incoming_body(request: &IncomingRequest, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    let Ok(body) = request.consume() else {
        return Ok(Vec::new());
    };
    let Ok(stream) = body.stream() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    loop {
        match stream.blocking_read(16_384) {
            Ok(chunk) => {
                if !chunk.is_empty() {
                    if out.len().saturating_add(chunk.len()) > max_bytes {
                        return Err("request payload too large");
                    }
                    out.extend_from_slice(&chunk);
                }
            }
            Err(StreamError::Closed) => break,
            Err(StreamError::LastOperationFailed(_)) => return Err("body read error"),
        }
    }
    Ok(out)
}

fn security_headers(headers: &Fields, content_type: &str, cache_control: &str, body_len: usize) {
    let csp = std::env::var("CONTENT_SECURITY_POLICY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CSP.to_string());
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(&"content-length".to_string(), &[body_len.to_string().into_bytes()]);
    let _ = headers.set(&"cache-control".to_string(), &[cache_control.as_bytes().to_vec()]);
    let _ = headers.set(&"content-security-policy".to_string(), &[csp.into_bytes()]);
    let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
    let _ = headers.set(&"x-frame-options".to_string(), &[b"DENY".to_vec()]);
    let _ = headers.set(
        &"referrer-policy".to_string(),
        &[b"strict-origin-when-cross-origin".to_vec()],
    );
    let _ = headers.set(
        &"permissions-policy".to_string(),
        &[b"camera=(), microphone=(), geolocation=()".to_vec()],
    );

    CURRENT_META.with(|cell| {
        if let Some((ref ctx, ref rl)) = *cell.borrow() {
            let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
            let _ = headers.set(
                &"access-control-expose-headers".to_string(),
                &[b"X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After, X-Fortscan-Auth".to_vec()],
            );
            let _ = headers.set(&"x-ratelimit-limit".to_string(), &[rl.limit.to_string().into_bytes()]);
            let _ = headers.set(&"x-ratelimit-remaining".to_string(), &[rl.remaining.to_string().into_bytes()]);
            let _ = headers.set(&"x-ratelimit-reset".to_string(), &[rl.reset_epoch_s.to_string().into_bytes()]);
            if !rl.allowed && rl.retry_after_s > 0 {
                let _ = headers.set(&"retry-after".to_string(), &[rl.retry_after_s.to_string().into_bytes()]);
            }
            let auth_tag = if ctx.authenticated {
                format!("key:{}", ctx.label)
            } else {
                "anonymous".to_string()
            };
            let _ = headers.set(&"x-fortscan-auth".to_string(), &[auth_tag.into_bytes()]);
        }
    });
}

fn send_cors_preflight(out: ResponseOutparam) {
    let headers = Fields::new();
    security_headers(&headers, "text/plain; charset=utf-8", "no-store", 0);
    let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
    let _ = headers.set(
        &"access-control-allow-methods".to_string(),
        &[b"GET, POST, OPTIONS".to_vec()],
    );
    let _ = headers.set(
        &"access-control-allow-headers".to_string(),
        &[b"Content-Type, X-API-Key, Authorization, Mcp-Session-Id".to_vec()],
    );
    let _ = headers.set(&"access-control-max-age".to_string(), &[b"86400".to_vec()]);
    write_response(out, 204, headers, b"", false);
}

fn send_json(out: ResponseOutparam, status: u16, cache_control: &str, value: &Value, is_head: bool) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    send_bytes(
        out,
        status,
        "application/json; charset=utf-8",
        cache_control,
        &bytes,
        is_head,
        None,
    );
}

fn send_bytes(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: &str,
    body: &[u8],
    is_head: bool,
    cache_status: Option<&str>,
) {
    let headers = Fields::new();
    security_headers(&headers, content_type, cache_control, body.len());
    if let Some(cs) = cache_status {
        let _ = headers.set(&"x-fortscan-cache".to_string(), &[cs.as_bytes().to_vec()]);
    }
    write_response(out, status, headers, body, is_head);
}

fn send_bytes_gzip(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: &str,
    body: &[u8],
    is_head: bool,
) {
    let headers = Fields::new();
    security_headers(&headers, content_type, cache_control, body.len());
    let _ = headers.set(&"content-encoding".to_string(), &[b"gzip".to_vec()]);
    let _ = headers.set(&"vary".to_string(), &[b"Accept-Encoding".to_vec()]);
    write_response(out, status, headers, body, is_head);
}

fn write_response(
    out: ResponseOutparam,
    status: u16,
    headers: Fields,
    body: &[u8],
    is_head: bool,
) {
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let out_body = resp.body().expect("response body");
    ResponseOutparam::set(out, Ok(resp));
    if !is_head && !body.is_empty() {
        if let Ok(stream) = out_body.write() {
            for chunk in body.chunks(4096) {
                if stream.blocking_write_and_flush(chunk).is_err() {
                    break;
                }
            }
            drop(stream);
        }
    }
    let _ = OutgoingBody::finish(out_body, None);
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}
