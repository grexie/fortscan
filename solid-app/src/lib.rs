#![recursion_limit = "256"]
//! Fortscan (`fortscan.grexie.com`) — Solid Hosted WASI Preview 2 HTTP Server.
//!
//! Single portable multi-VFS `.solid` Base App providing:
//! 1. Embedded pre-gzipped Routescan-style React/Tailwind SPA (`/public`)
//! 2. WebAuthn Passkey Developer Portal (`/api/v1/dev/*`) — max 5 API keys per Passkey account
//! 3. MCP OAuth 2.1 + PKCE Passkey Ceremony (`/.well-known/*`, `/oauth/*`, `POST /mcp`)
//!    with up to 2 revocable temporary CLI API keys (<= 30m) bound by per-account limits
//! 4. Durable `solid:db` Per-Account Rate Limiter (10x reduced: 6/60/120 req/min + 5 verifies/min)
//! 5. Staged Honeypot Contract Deployment Authorization Intents (`/api/v1/deploy-intents/*`)
//! 6. Allowlisted Fortitude Archive RPC Proxy (`/rpc/*`) & 10-table DynamoDB REST API (`/api/v1/*`)
//! 7. Verified Forlica `.for` source & ABI streaming/publishing on `/sources` S3 VFS
//! 8. Zero viewing_dk or spend_sk code paths anywhere (strictly wallet-isolated).

mod auth;
mod cache;
mod db;
mod deploy_intent;
mod dynamodb;
mod http_client;
mod mcp;
mod oauth;
mod p256_fast;
mod passkey;
mod s3;
mod tx_index;
mod verify;
mod vfs;

use auth::{AuthContext, AuthResult, RateLimitStatus};
use passkey::ApiKeyKind;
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

fn resolve_request_host(request: &IncomingRequest) -> Option<String> {
    let candidates = [
        auth::first_header(request, "x-forwarded-host"),
        auth::first_header(request, "host"),
        request.authority().filter(|s| !s.trim().is_empty()),
    ];
    let env_rp = std::env::var("WEBAUTHN_RP_ID")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    for cand in candidates.iter().flatten() {
        let lower = cand
            .split(',')
            .next()
            .unwrap_or(cand)
            .trim()
            .to_ascii_lowercase();
        let host_only = lower.split_once(':').map(|(h, _)| h).unwrap_or(&lower);
        if matches!(host_only, "fortscan.grexie.com" | "fortscan.grexie.dev") {
            return Some(host_only.to_string());
        }
        if let Some(ref rp) = env_rp {
            if host_only == *rp || host_only.ends_with(&format!(".{rp}")) {
                return Some(host_only.to_string());
            }
        }
    }

    let is_proxied_https = auth::first_header(request, "x-forwarded-proto")
        .map(|p| p.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        || auth::first_header(request, "cf-ray").is_some();
    if !is_proxied_https {
        for cand in candidates.iter().flatten() {
            let lower = cand
                .split(',')
                .next()
                .unwrap_or(cand)
                .trim()
                .to_ascii_lowercase();
            if let Some((host_only, port)) = lower.split_once(':') {
                if matches!(host_only, "localhost" | "127.0.0.1")
                    && !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit())
                {
                    return Some(format!("{host_only}:{port}"));
                }
            }
        }
    }
    None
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
        let host_hdr = resolve_request_host(&request);
        let public_origin = oauth::resolve_public_origin(host_hdr.as_deref());
        let rp_id = passkey::resolve_rp_id(host_hdr.as_deref());

        if matches!(method, Method::Options) {
            send_cors_preflight(response_out);
            return;
        }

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
                    "version": "1.2.0",
                    "runtime": "solid-hosted-wasip2",
                    "dynamodb_configured": ddb_ok,
                    "sources_vfs_mounted": sources_ok,
                    "mcp_endpoint": "/mcp",
                    "skill": "/skill/SKILL.md",
                    "auth": "webauthn-passkey-oauth2.1",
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

        // Agent skill in obvious locations alongside MCP
        if path == "/skill/SKILL.md" || path == "/SKILL.md" || path == "/.well-known/skill.md" {
            send_bytes_with_headers(
                response_out,
                200,
                "text/markdown; charset=utf-8",
                "public, max-age=300",
                mcp::SKILL_MD.as_bytes(),
                matches!(method, Method::Head),
                None,
                &[("access-control-allow-origin", "*")],
            );
            return;
        }

        // MCP OAuth 2.1 Discovery (RFC 9728 + RFC 8414)
        if matches!(method, Method::Get | Method::Head)
            && (path == "/.well-known/oauth-protected-resource"
                || path == "/.well-known/oauth-protected-resource/mcp")
        {
            send_json_with_headers(
                response_out,
                200,
                "public, max-age=300",
                &oauth::protected_resource_metadata(&public_origin),
                matches!(method, Method::Head),
                &[("access-control-allow-origin", "*")],
            );
            return;
        }

        if matches!(method, Method::Get | Method::Head)
            && (path == "/.well-known/oauth-authorization-server"
                || path == "/.well-known/openid-configuration")
        {
            send_json_with_headers(
                response_out,
                200,
                "public, max-age=300",
                &oauth::authorization_server_metadata(&public_origin),
                matches!(method, Method::Head),
                &[("access-control-allow-origin", "*")],
            );
            return;
        }

        // MCP OAuth 2.1 Ceremony Endpoints (/oauth/* and /api/v1/oauth/*)
        if path == "/oauth/register"
            || path == "/oauth/authorize"
            || path == "/oauth/approve"
            || path == "/oauth/token"
            || path.starts_with("/api/v1/oauth/")
        {
            handle_oauth_route(&method, path, query, &request, response_out);
            return;
        }

        // Passkey Developer Portal Endpoints (/api/v1/dev/*) — separate anti-abuse auth bucket
        if path.starts_with("/api/v1/dev/") {
            handle_dev_passkey_api(&method, path, &request, &rp_id, response_out);
            return;
        }

        // Public Honeypot Deploy-Bundle Read & Step-Progress Callback (CORS-enabled for honeypot.grexie.com)
        if let Some(rest) = path.strip_prefix("/api/v1/deploy-bundles/") {
            if matches!(method, Method::Get) && !rest.contains('/') {
                let (st, res) = deploy_intent::get_deploy_bundle(rest, &public_origin);
                send_json_with_headers(
                    response_out,
                    st,
                    "no-store",
                    &res,
                    false,
                    &[("access-control-allow-origin", "*")],
                );
                return;
            }
            if let Some(bundle_id) = rest
                .strip_suffix("/progress")
                .or_else(|| rest.strip_suffix("/step"))
            {
                if matches!(method, Method::Post) && !bundle_id.contains('/') {
                    let ip = auth::extract_client_ip(&request);
                    let rl = auth::check_auth_ip_rate_limit(&ip);
                    if !rl.allowed {
                        send_json_with_headers(
                            response_out,
                            429,
                            "no-store",
                            &json!({ "error": "rate limit exceeded", "retry_after_seconds": rl.retry_after_s }),
                            false,
                            &[("access-control-allow-origin", "*")],
                        );
                        return;
                    }
                    let body = match read_incoming_body(&request, 64 * 1024) {
                        Ok(b) => b,
                        Err(e) => {
                            send_json_with_headers(
                                response_out,
                                413,
                                "no-store",
                                &json!({ "error": e }),
                                false,
                                &[("access-control-allow-origin", "*")],
                            );
                            return;
                        }
                    };
                    let (st, res) =
                        deploy_intent::record_deploy_bundle_progress(bundle_id, &body, &public_origin);
                    send_json_with_headers(
                        response_out,
                        st,
                        "no-store",
                        &res,
                        false,
                        &[("access-control-allow-origin", "*")],
                    );
                    return;
                }
            }
        }

        // Public Honeypot Deploy-Intent Read & Completion Callback (CORS-enabled for honeypot.grexie.com)
        if let Some(rest) = path.strip_prefix("/api/v1/deploy-intents/") {
            if matches!(method, Method::Get) && !rest.contains('/') {
                let include_payload = parse_query_param(query, "meta") != Some("1");
                let (st, raw_bytes) =
                    deploy_intent::get_deploy_intent_bytes(rest, include_payload, &public_origin);
                send_bytes_with_headers(
                    response_out,
                    st,
                    "application/json; charset=utf-8",
                    "no-store",
                    &raw_bytes,
                    false,
                    None,
                    &[("access-control-allow-origin", "*")],
                );
                return;
            }
            if let Some(intent_id) = rest.strip_suffix("/complete") {
                if matches!(method, Method::Post) && !intent_id.contains('/') {
                    let ip = auth::extract_client_ip(&request);
                    let rl = auth::check_auth_ip_rate_limit(&ip);
                    if !rl.allowed {
                        send_json_with_headers(
                            response_out,
                            429,
                            "no-store",
                            &json!({ "error": "rate limit exceeded", "retry_after_seconds": rl.retry_after_s }),
                            false,
                            &[("access-control-allow-origin", "*")],
                        );
                        return;
                    }
                    let body = match read_incoming_body(&request, 64 * 1024) {
                        Ok(b) => b,
                        Err(e) => {
                            send_json_with_headers(
                                response_out,
                                413,
                                "no-store",
                                &json!({ "error": e }),
                                false,
                                &[("access-control-allow-origin", "*")],
                            );
                            return;
                        }
                    };
                    let (st, res) = deploy_intent::complete_deploy_intent(intent_id, &body, &public_origin);
                    send_json_with_headers(
                        response_out,
                        st,
                        "no-store",
                        &res,
                        false,
                        &[("access-control-allow-origin", "*")],
                    );
                    return;
                }
            }
        }

        // Rate-limited + Per-Account Authenticated Surface: /mcp, /api/v1/*, /rpc/*
        if path == "/mcp" || path.starts_with("/api/v1/") || path.starts_with("/rpc/") || path == "/rpc" {
            // `/api/v1/auth/me` tests explicit X-API-Key/Bearer headers (unless `?use_session=1`)
            let allow_cookie = if path == "/api/v1/auth/me" {
                parse_query_param(query, "use_session") == Some("1")
            } else {
                path != "/mcp"
            };

            let auth_ctx = match auth::authenticate(&request, allow_cookie) {
                AuthResult::Ok(ctx) => ctx,
                AuthResult::InvalidKey(msg) => {
                    if path == "/mcp" {
                        send_unauthorized_mcp(response_out, &public_origin, &msg);
                    } else {
                        send_json_with_headers(
                            response_out,
                            401,
                            "no-store",
                            &json!({ "error": msg, "code": "invalid_api_key" }),
                            false,
                            &[("access-control-allow-origin", "*")],
                        );
                    }
                    return;
                }
            };

            // MCP strictly requires a Passkey OAuth 2.1 ceremony (or valid Passkey-minted API key)
            if path == "/mcp" && !auth_ctx.authenticated {
                send_unauthorized_mcp(
                    response_out,
                    &public_origin,
                    "Unauthorized: complete the Fortscan Passkey OAuth 2.1 sign-in ceremony or supply a valid Bearer / X-API-Key credential.",
                );
                return;
            }

            let rl = auth::check_rate_limit(&auth_ctx, 1);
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
                                "message": format!(
                                    "Per-account rate limit exceeded ({} req/min across all keys & MCP sessions). Retry after {}s.",
                                    rl.limit, rl.retry_after_s
                                )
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
                            "scope": if auth_ctx.authenticated { "account" } else { "ip" },
                            "hint": if auth_ctx.authenticated {
                                "Rate limits are shared across all API keys and MCP sessions for your Passkey account."
                            } else {
                                "Sign in with a Passkey on /developers and pass X-API-Key or Authorization: Bearer for 60–120 req/min."
                            }
                        }),
                        false,
                    );
                }
                return;
            }

            if path == "/mcp" {
                handle_mcp(&method, &request, &auth_ctx, &public_origin, response_out);
                return;
            }
            if path.starts_with("/rpc/") || path == "/rpc" {
                handle_rpc_proxy(&method, path, query, &request, response_out);
                return;
            }
            handle_api_v1(&method, path, query, &request, &auth_ctx, &public_origin, response_out);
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

fn send_unauthorized_mcp(out: ResponseOutparam, public_origin: &str, message: &str) {
    let www = oauth::www_authenticate_header(public_origin);
    send_json_with_headers(
        out,
        401,
        "no-store",
        &json!({
            "error": "unauthorized",
            "error_description": message
        }),
        false,
        &[
            ("www-authenticate", &www),
            ("access-control-allow-origin", "*"),
            ("access-control-expose-headers", "WWW-Authenticate"),
        ],
    );
}

fn handle_oauth_route(
    method: &Method,
    path: &str,
    query: &str,
    request: &IncomingRequest,
    out: ResponseOutparam,
) {
    if path == "/oauth/authorize" && matches!(method, Method::Get | Method::Head) {
        let params = oauth::parse_form_or_query(query);
        let redirect_uri = params.get("redirect_uri").map(|s| s.as_str()).unwrap_or("");
        if !redirect_uri.is_empty() && !oauth::is_allowed_redirect_uri(redirect_uri) {
            send_json(
                out,
                400,
                "no-store",
                &json!({ "error": "invalid_request", "error_description": "disallowed redirect_uri" }),
                false,
            );
            return;
        }
        // Serve Fortscan's React SPA (strict CSP `script-src 'self'`, zero inline scripts!)
        send_bytes(
            out,
            200,
            "text/html; charset=utf-8",
            "no-store",
            vfs::INDEX_HTML,
            matches!(method, Method::Head),
            None,
        );
        return;
    }

    if let Some(client_id) = path.strip_prefix("/api/v1/oauth/client/") {
        if !matches!(method, Method::Get) {
            send_json(out, 405, "no-store", &json!({ "error": "method not allowed" }), false);
            return;
        }
        let client = oauth::get_client(client_id.trim());
        send_json(
            out,
            200,
            "no-store",
            &json!({
                "found": client.is_some(),
                "client_id": client_id.trim(),
                "client_name": client.as_ref().map(|c| c.client_name.as_str()).unwrap_or("MCP Client"),
                "redirect_uris": client.map(|c| c.redirect_uris).unwrap_or_default()
            }),
            false,
        );
        return;
    }

    let ip = auth::extract_client_ip(request);
    let rl = auth::check_auth_ip_rate_limit(&ip);
    if !rl.allowed {
        send_json_with_headers(
            out,
            429,
            "no-store",
            &json!({ "error": "too_many_requests", "retry_after_seconds": rl.retry_after_s }),
            false,
            &[("access-control-allow-origin", "*")],
        );
        return;
    }

    if path == "/oauth/register" && matches!(method, Method::Post) {
        let body = match read_incoming_body(request, 64 * 1024) {
            Ok(b) => b,
            Err(e) => {
                send_json_with_headers(
                    out,
                    413,
                    "no-store",
                    &json!({ "error": e }),
                    false,
                    &[("access-control-allow-origin", "*")],
                );
                return;
            }
        };
        let (st, res) = oauth::register_client(&body);
        send_json_with_headers(
            out,
            st,
            "no-store",
            &res,
            false,
            &[("access-control-allow-origin", "*")],
        );
        return;
    }

    if path == "/oauth/approve" && matches!(method, Method::Post) {
        let Some(sess_tok) = auth::extract_session_token(request) else {
            send_json(
                out,
                401,
                "no-store",
                &json!({ "error": "sign in with your Passkey first" }),
                false,
            );
            return;
        };
        let Some((acct, sess)) = passkey::resolve_session(&sess_tok) else {
            send_json(
                out,
                401,
                "no-store",
                &json!({ "error": "session expired — sign in with your Passkey again" }),
                false,
            );
            return;
        };
        let body = match read_incoming_body(request, 64 * 1024) {
            Ok(b) => b,
            Err(e) => {
                send_json(out, 413, "no-store", &json!({ "error": e }), false);
                return;
            }
        };
        let (st, res) = oauth::approve_authorization(&acct.account_id, sess.last_passkey_auth_at_s, &body);
        send_json(out, st, "no-store", &res, false);
        return;
    }

    if path == "/oauth/token" && matches!(method, Method::Post) {
        let body = match read_incoming_body(request, 64 * 1024) {
            Ok(b) => b,
            Err(e) => {
                send_json_with_headers(
                    out,
                    413,
                    "no-store",
                    &json!({ "error": e }),
                    false,
                    &[("access-control-allow-origin", "*")],
                );
                return;
            }
        };
        let (st, res) = oauth::exchange_token(&body);
        send_json_with_headers(
            out,
            st,
            "no-store",
            &res,
            false,
            &[("access-control-allow-origin", "*")],
        );
        return;
    }

    send_json(out, 405, "no-store", &json!({ "error": "method not allowed" }), false);
}

fn handle_dev_passkey_api(
    method: &Method,
    path: &str,
    request: &IncomingRequest,
    rp_id: &str,
    out: ResponseOutparam,
) {
    let ip = auth::extract_client_ip(request);
    let rl = auth::check_auth_ip_rate_limit(&ip);
    if !rl.allowed {
        send_json(
            out,
            429,
            "no-store",
            &json!({
                "error": "too_many_auth_requests",
                "retry_after_seconds": rl.retry_after_s
            }),
            false,
        );
        return;
    }

    if matches!(method, Method::Post) && path == "/api/v1/dev/passkey/register/options" {
        let body = read_incoming_body(request, 16 * 1024).unwrap_or_default();
        let req: passkey::RegisterOptionsReq =
            serde_json::from_slice(&body).unwrap_or(passkey::RegisterOptionsReq { handle: None });
        match passkey::begin_register(rp_id, req) {
            Ok(opts) => send_json(out, 200, "no-store", &opts, false),
            Err((st, msg)) => send_json(out, st, "no-store", &json!({ "error": msg }), false),
        }
        return;
    }

    if matches!(method, Method::Post) && path == "/api/v1/dev/passkey/register/verify" {
        let body = match read_incoming_body(request, 64 * 1024) {
            Ok(b) => b,
            Err(e) => {
                send_json(out, 413, "no-store", &json!({ "error": e }), false);
                return;
            }
        };
        let req: passkey::RegisterVerifyReq = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                send_json(out, 400, "no-store", &json!({ "error": format!("invalid JSON: {e}") }), false);
                return;
            }
        };
        match passkey::finish_register(rp_id, req) {
            Ok(ok) => {
                let cookie = passkey::build_session_set_cookie(&ok.session_token, rp_id);
                send_json_with_headers(
                    out,
                    200,
                    "no-store",
                    &json!({
                        "ok": true,
                        "session_token": ok.session_token,
                        "account": ok.account,
                        "credential_label": ok.credential.label,
                        "fresh_passkey_ceremony": true,
                        "expires_at_epoch_s": ok.session.expires_at_s
                    }),
                    false,
                    &[("set-cookie", &cookie)],
                );
            }
            Err((st, msg)) => send_json(out, st, "no-store", &json!({ "error": msg }), false),
        }
        return;
    }

    if matches!(method, Method::Post) && path == "/api/v1/dev/passkey/login/options" {
        match passkey::begin_login(rp_id) {
            Ok(opts) => send_json(out, 200, "no-store", &opts, false),
            Err((st, msg)) => send_json(out, st, "no-store", &json!({ "error": msg }), false),
        }
        return;
    }

    if matches!(method, Method::Post) && path == "/api/v1/dev/passkey/login/verify" {
        let body = match read_incoming_body(request, 64 * 1024) {
            Ok(b) => b,
            Err(e) => {
                send_json(out, 413, "no-store", &json!({ "error": e }), false);
                return;
            }
        };
        let req: passkey::LoginVerifyReq = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                send_json(out, 400, "no-store", &json!({ "error": format!("invalid JSON: {e}") }), false);
                return;
            }
        };
        match passkey::finish_login(rp_id, req) {
            Ok(ok) => {
                let cookie = passkey::build_session_set_cookie(&ok.session_token, rp_id);
                send_json_with_headers(
                    out,
                    200,
                    "no-store",
                    &json!({
                        "ok": true,
                        "session_token": ok.session_token,
                        "account": ok.account,
                        "credential_label": ok.credential.label,
                        "fresh_passkey_ceremony": true,
                        "expires_at_epoch_s": ok.session.expires_at_s
                    }),
                    false,
                    &[("set-cookie", &cookie)],
                );
            }
            Err((st, msg)) => send_json(out, st, "no-store", &json!({ "error": msg }), false),
        }
        return;
    }

    if matches!(method, Method::Post) && path == "/api/v1/dev/logout" {
        if let Some(tok) = auth::extract_session_token(request) {
            passkey::revoke_session(&tok);
        }
        let clear = passkey::build_clear_session_cookie(rp_id);
        send_json_with_headers(
            out,
            200,
            "no-store",
            &json!({ "ok": true }),
            false,
            &[("set-cookie", &clear)],
        );
        return;
    }

    // All routes below require an authenticated Passkey session
    let Some(sess_tok) = auth::extract_session_token(request) else {
        send_json(
            out,
            401,
            "no-store",
            &json!({ "authenticated": false, "error": "Passkey sign-in required" }),
            false,
        );
        return;
    };
    let Some((acct, sess)) = passkey::resolve_session(&sess_tok) else {
        let clear = passkey::build_clear_session_cookie(rp_id);
        send_json_with_headers(
            out,
            401,
            "no-store",
            &json!({ "authenticated": false, "error": "Session expired — sign in with your Passkey" }),
            false,
            &[("set-cookie", &clear)],
        );
        return;
    };

    if matches!(method, Method::Get) && path == "/api/v1/dev/me" {
        let now_s = db::now_epoch_s();
        let all_keys = passkey::list_account_keys(&acct.account_id).unwrap_or_default();
        let persistent_keys: Vec<Value> = all_keys
            .iter()
            .filter(|k| k.kind == ApiKeyKind::Persistent)
            .map(|k| {
                json!({
                    "key_id": k.key_id,
                    "prefix": k.prefix,
                    "label": k.label,
                    "scopes": k.scopes,
                    "kind": "persistent",
                    "created_at_epoch_s": k.created_at_s
                })
            })
            .collect();
        let temp_keys: Vec<Value> = all_keys
            .iter()
            .filter(|k| k.kind == ApiKeyKind::Temporary)
            .map(|k| {
                let exp = k.expires_at_s.unwrap_or(0);
                json!({
                    "key_id": k.key_id,
                    "prefix": k.prefix,
                    "label": k.label,
                    "scopes": k.scopes,
                    "kind": "temporary",
                    "created_at_epoch_s": k.created_at_s,
                    "expires_at_epoch_s": exp,
                    "remaining_seconds": exp.saturating_sub(now_s)
                })
            })
            .collect();
        let mcp_tokens: Vec<Value> = passkey::list_account_mcp_tokens(&acct.account_id)
            .unwrap_or_default()
            .into_iter()
            .map(|t| {
                json!({
                    "token_id": t.token_id,
                    "prefix": t.prefix,
                    "client_name": t.client_name,
                    "scopes": t.scopes,
                    "created_at_epoch_s": t.created_at_s,
                    "expires_at_epoch_s": t.expires_at_s
                })
            })
            .collect();

        let (api_used, verify_used, reset_epoch_s) = auth::peek_account_usage(&acct.account_id);
        let fresh = now_s.saturating_sub(sess.last_passkey_auth_at_s) <= passkey::FRESH_PASSKEY_WINDOW_SECS;

        send_json(
            out,
            200,
            "no-store",
            &json!({
                "authenticated": true,
                "account": acct,
                "fresh_passkey_ceremony": fresh,
                "limits": {
                    "max_api_keys": passkey::MAX_PERSISTENT_API_KEYS,
                    "max_temp_api_keys": passkey::MAX_TEMP_API_KEYS,
                    "max_temp_api_key_ttl_seconds": passkey::MAX_TEMP_API_KEY_TTL_SECS,
                    "anon_rpm": auth::DEFAULT_ANON_RPM,
                    "read_rpm": auth::DEFAULT_KEY_RPM,
                    "verify_rpm": auth::DEFAULT_VERIFY_RPM,
                    "verify_per_min": auth::MAX_VERIFY_PER_MIN
                },
                "usage": {
                    "api_used_this_minute": api_used,
                    "verify_used_this_minute": verify_used,
                    "reset_epoch_s": reset_epoch_s
                },
                "api_keys": persistent_keys,
                "temp_api_keys": temp_keys,
                "mcp_sessions": mcp_tokens
            }),
            false,
        );
        return;
    }

    if matches!(method, Method::Post) && path == "/api/v1/dev/keys" {
        let body = match read_incoming_body(request, 16 * 1024) {
            Ok(b) => b,
            Err(e) => {
                send_json(out, 413, "no-store", &json!({ "error": e }), false);
                return;
            }
        };
        #[derive(serde::Deserialize, Default)]
        struct CreateKeyReq {
            #[serde(default)]
            label: Option<String>,
            #[serde(default)]
            scopes: Option<Vec<String>>,
        }
        let req: CreateKeyReq = serde_json::from_slice(&body).unwrap_or_default();
        match passkey::create_persistent_api_key(&acct.account_id, req.label.as_deref(), req.scopes) {
            Ok((raw_key, rec)) => send_json(
                out,
                201,
                "no-store",
                &json!({
                    "key_id": rec.key_id,
                    "api_key": raw_key,
                    "prefix": rec.prefix,
                    "label": rec.label,
                    "scopes": rec.scopes,
                    "kind": "persistent",
                    "created_at_epoch_s": rec.created_at_s,
                    "rate_limit_rpm": if rec.scopes.iter().any(|s| s == "verify") { auth::DEFAULT_VERIFY_RPM } else { auth::DEFAULT_KEY_RPM },
                    "verify_limit_per_min": auth::MAX_VERIFY_PER_MIN
                }),
                false,
            ),
            Err((st, msg)) => send_json(out, st, "no-store", &json!({ "error": msg }), false),
        }
        return;
    }

    if matches!(method, Method::Delete) {
        if let Some(key_id) = path.strip_prefix("/api/v1/dev/keys/") {
            match passkey::revoke_api_key(&acct.account_id, key_id.trim(), false) {
                Ok(rec) => send_json(
                    out,
                    200,
                    "no-store",
                    &json!({ "revoked": true, "key_id": rec.key_id }),
                    false,
                ),
                Err((st, msg)) => send_json(out, st, "no-store", &json!({ "error": msg }), false),
            }
            return;
        }
        if let Some(token_id) = path.strip_prefix("/api/v1/dev/mcp-tokens/") {
            match passkey::revoke_mcp_token(&acct.account_id, token_id.trim()) {
                Ok(rec) => send_json(
                    out,
                    200,
                    "no-store",
                    &json!({ "revoked": true, "token_id": rec.token_id }),
                    false,
                ),
                Err((st, msg)) => send_json(out, st, "no-store", &json!({ "error": msg }), false),
            }
            return;
        }
    }

    send_json(out, 404, "no-store", &json!({ "error": "unknown developer route" }), false);
}

pub(crate) fn now_ms() -> u64 {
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

/// Raw GET helper against Fortitude Archive RPC (avoids `serde_json::Value` DOM bloat on 100 KB+ responses).
pub fn rpc_fetch_bytes(chain_id: u64, subpath_with_query: &str) -> Result<Vec<u8>, String> {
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
            Ok((st, bytes)) if (200..300).contains(&st) => return Ok(bytes),
            Ok((404, _)) => return Err("not found on chain".to_string()),
            Ok((st, _)) => last_err = format!("upstream RPC HTTP {st}"),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Internal GET helper against Fortitude Archive RPC used by MCP tools and verifier.
pub fn rpc_fetch_json(chain_id: u64, subpath_with_query: &str) -> Result<Value, String> {
    let bytes = rpc_fetch_bytes(chain_id, subpath_with_query)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid upstream RPC JSON: {e}"))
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

fn handle_mcp(
    method: &Method,
    request: &IncomingRequest,
    auth: &AuthContext,
    public_origin: &str,
    out: ResponseOutparam,
) {
    if matches!(method, Method::Get) {
        send_json(out, 200, "no-store", &mcp::mcp_info_json(auth, public_origin), false);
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

    let (status, resp_opt) = mcp::handle_jsonrpc(&body, auth, public_origin);
    match resp_opt {
        Some(bytes) => send_bytes(
            out,
            status,
            "application/json; charset=utf-8",
            "no-store",
            &bytes,
            false,
            None,
        ),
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
    let hex_clean = q_trim.trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase();
    let net_slug = if chain_id == 4134 { "mainnet" } else { "testnet-maranaia" };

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
                    "route": format!("/{net_slug}/tx/{tx_h}"),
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
                    "route": format!("/{net_slug}/tx/{tx_h}"),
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
                    "route": format!("/{net_slug}/tag/{hex_clean}"),
                    "badge": "TAG32",
                }));
            }
        }
        // Also resolve live transaction hashes and block hashes via zero-DOM RPC lookup
        if hits.is_empty() {
            #[derive(serde::Deserialize)]
            struct TinyTx {
                #[serde(default)]
                block_height: Option<u64>,
                #[serde(default)]
                status: Option<String>,
            }
            if let Ok(bytes) = rpc_fetch_bytes(chain_id, &format!("/tx/{hex_clean}?include_witness=false")) {
                if let Ok(t) = serde_json::from_slice::<TinyTx>(&bytes) {
                    if let Some(h) = t.block_height {
                        hits.push(json!({
                            "kind": "tx",
                            "id": hex_clean,
                            "title": format!("Transaction 0x{}…", &hex_clean[..12]),
                            "subtitle": format!("Block #{h} · {}", t.status.as_deref().unwrap_or("finalized")),
                            "route": format!("/{net_slug}/tx/{hex_clean}"),
                            "badge": "TX",
                        }));
                    }
                }
            }
        }
        if hits.is_empty() {
            #[derive(serde::Deserialize)]
            struct TinyHdr {
                #[serde(default)]
                height: Option<u64>,
            }
            #[derive(serde::Deserialize)]
            struct TinyBlk {
                #[serde(default)]
                header: Option<TinyHdr>,
            }
            if let Ok(bytes) = rpc_fetch_bytes(chain_id, &format!("/block/hash/{hex_clean}")) {
                if let Ok(b) = serde_json::from_slice::<TinyBlk>(&bytes) {
                    if let Some(h) = b.header.and_then(|hdr| hdr.height) {
                        hits.push(json!({
                            "kind": "block",
                            "id": h.to_string(),
                            "title": format!("Block #{h}"),
                            "subtitle": format!("Hash 0x{}…", &hex_clean[..12]),
                            "route": format!("/{net_slug}/block/{h}"),
                            "badge": "BLOCK",
                        }));
                    }
                }
            }
        }
    } else if !q_trim.is_empty() && q_trim.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(h) = q_trim.parse::<u64>() {
            if rpc_fetch_bytes(chain_id, &format!("/block-header/{h}")).is_ok() {
                hits.push(json!({
                    "kind": "block",
                    "id": h.to_string(),
                    "title": format!("Block #{h}"),
                    "subtitle": "Finalized Fortitude block",
                    "route": format!("/{net_slug}/block/{h}"),
                    "badge": "BLOCK",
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
                        "route": format!("/{net_slug}/contract/{addr}"),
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
    public_origin: &str,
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
        let (st, res) = verify::verify_and_publish_bytes(&body, auth);
        send_json(out, st, "no-store", &res, false);
        return;
    }

    if matches!(method, Method::Post) && path == "/api/v1/deploy-intents" {
        let body = match read_incoming_body(request, MAX_REQ_BODY_BYTES) {
            Ok(b) => b,
            Err(e) => {
                send_json(out, 413, "no-store", &json!({ "error": e }), false);
                return;
            }
        };
        let (st, res) = deploy_intent::create_deploy_intent(&body, auth, public_origin);
        send_json(out, st, "no-store", &res, false);
        return;
    }

    if matches!(method, Method::Post) && path == "/api/v1/deploy-bundles" {
        let body = match read_incoming_body(request, 2 * 1024 * 1024) {
            Ok(b) => b,
            Err(e) => {
                send_json(out, 413, "no-store", &json!({ "error": e }), false);
                return;
            }
        };
        let (st, res) = deploy_intent::create_deploy_bundle(&body, auth, public_origin);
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
                "kind": auth.kind.as_str(),
                "account_id": if auth.authenticated { Some(auth.account_id.as_str()) } else { None },
                "label": auth.label,
                "scopes": auth.scopes,
                "rate_limit_rpm": auth.rate_limit_rpm,
                "rate_limit_scope": if auth.authenticated { "account" } else { "ip" },
                "verify_limit_per_min": auth.verify_limit_per_min,
                "can_verify": auth.authenticated && auth.has_scope("verify"),
                "expires_at_epoch_s": auth.expires_at_s,
            }),
            false,
        );
        return;
    }

    let limit = match parse_query_param(query, "limit") {
        None => 50usize,
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) if (1..=200).contains(&n) => n,
            _ => {
                send_json(
                    out,
                    400,
                    "no-store",
                    &json!({ "error": "query parameter `limit` must be an integer between 1 and 200" }),
                    false,
                );
                return;
            }
        },
    };

    if path == "/api/v1/txs" {
        match tx_index::get_recent_txs(chain_id, limit) {
            Ok(body) => send_json(
                out,
                200,
                "public, max-age=2, stale-while-revalidate=5",
                &body,
                false,
            ),
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if let Some(addr) = path
        .strip_prefix("/api/v1/contracts/")
        .and_then(|r| r.strip_suffix("/logs"))
    {
        let clean_addr = addr.trim().to_ascii_lowercase();
        if !verify::is_valid_fort_address(&clean_addr) {
            send_json(out, 400, "no-store", &json!({ "error": "invalid fort1... contract address" }), false);
            return;
        }
        let from_block: u64 = parse_query_param(query, "from_block")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let to_block: u64 = parse_query_param(query, "to_block")
            .and_then(|s| s.parse().ok())
            .unwrap_or(from_block.saturating_add(999));
        let log_limit: u64 = parse_query_param(query, "limit")
            .and_then(|s| s.parse().ok())
            .unwrap_or(500)
            .clamp(1, 500);
        if to_block < from_block || to_block.saturating_sub(from_block) >= 1000 {
            send_json(
                out,
                400,
                "no-store",
                &json!({ "error": "to_block must be >= from_block and within a 1,000-block window" }),
                false,
            );
            return;
        }
        let rpc_path = format!(
            "/logs?address={clean_addr}&from_block={from_block}&to_block={to_block}&limit={log_limit}"
        );
        match rpc_fetch_bytes(chain_id, &rpc_path) {
            Ok(bytes) => send_bytes_with_headers(
                out,
                200,
                "application/json; charset=utf-8",
                "public, max-age=2, stale-while-revalidate=5",
                &bytes,
                false,
                None,
                &[("access-control-allow-origin", "*")],
            ),
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if let Some(addr) = path.strip_prefix("/api/v1/sources/") {
        match verify::load_verified_source_raw(chain_id, addr) {
            Ok(Some(raw_bytes)) => send_bytes(
                out,
                200,
                "application/json; charset=utf-8",
                "public, max-age=60, stale-while-revalidate=3600",
                &raw_bytes,
                false,
                None,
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
        if chain_id == 4314 {
            tx_index::sync_tip_to_dynamodb(chain_id, &ddb);
        }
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
    let hint = auth::first_header(request, "content-length")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|n| n.min(max_bytes))
        .unwrap_or(0);
    let Ok(body) = request.consume() else {
        return Ok(Vec::new());
    };
    let Ok(stream) = body.stream() else {
        return Ok(Vec::new());
    };
    let mut out = if hint > 0 {
        Vec::with_capacity(hint)
    } else {
        Vec::new()
    };
    loop {
        match stream.blocking_read(65_536) {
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
                &[b"X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After, X-Fortscan-Auth, WWW-Authenticate".to_vec()],
            );
            let _ = headers.set(&"x-ratelimit-limit".to_string(), &[rl.limit.to_string().into_bytes()]);
            let _ = headers.set(&"x-ratelimit-remaining".to_string(), &[rl.remaining.to_string().into_bytes()]);
            let _ = headers.set(&"x-ratelimit-reset".to_string(), &[rl.reset_epoch_s.to_string().into_bytes()]);
            if !rl.allowed && rl.retry_after_s > 0 {
                let _ = headers.set(&"retry-after".to_string(), &[rl.retry_after_s.to_string().into_bytes()]);
            }
            let auth_tag = if ctx.authenticated {
                format!("{}:{}", ctx.kind.as_str(), ctx.label)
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
        &[b"GET, POST, DELETE, OPTIONS".to_vec()],
    );
    let _ = headers.set(
        &"access-control-allow-headers".to_string(),
        &[b"Content-Type, X-API-Key, Authorization, Mcp-Session-Id, X-Fortscan-Session".to_vec()],
    );
    let _ = headers.set(&"access-control-max-age".to_string(), &[b"86400".to_vec()]);
    write_response(out, 204, headers, b"", false);
}

fn send_json(out: ResponseOutparam, status: u16, cache_control: &str, value: &Value, is_head: bool) {
    send_json_with_headers(out, status, cache_control, value, is_head, &[]);
}

fn send_json_with_headers(
    out: ResponseOutparam,
    status: u16,
    cache_control: &str,
    value: &Value,
    is_head: bool,
    extra: &[(&str, &str)],
) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    send_bytes_with_headers(
        out,
        status,
        "application/json; charset=utf-8",
        cache_control,
        &bytes,
        is_head,
        None,
        extra,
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
    send_bytes_with_headers(out, status, content_type, cache_control, body, is_head, cache_status, &[]);
}

fn send_bytes_with_headers(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: &str,
    body: &[u8],
    is_head: bool,
    cache_status: Option<&str>,
    extra: &[(&str, &str)],
) {
    let headers = Fields::new();
    security_headers(&headers, content_type, cache_control, body.len());
    if let Some(cs) = cache_status {
        let _ = headers.set(&"x-fortscan-cache".to_string(), &[cs.as_bytes().to_vec()]);
    }
    for (k, v) in extra {
        let _ = headers.set(&k.to_string(), &[v.as_bytes().to_vec()]);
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

pub fn url_decode(s: &str) -> String {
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
