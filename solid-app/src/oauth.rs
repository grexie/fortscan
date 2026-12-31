//! MCP OAuth 2.1 + PKCE (RFC 9728, RFC 8414, RFC 7591) backed by Fortscan Passkeys.
//!
//! Enables AI agents (Antigravity, Claude, Cursor, Codex) to discover OAuth metadata via
//! `401 WWW-Authenticate` on `/mcp`, run a dedicated WebAuthn Passkey UV step-up ceremony
//! on `/oauth/authorize`, and receive a per-account bearer token (`fs_mcp_...`) bound to the
//! user's Passkey account and per-account rate limits (120 req/min, 5 verifications/min,
//! max 2 temp CLI keys <= 30m, max 20 active MCP tokens).

use crate::db::{self, TABLE_AUTH};
use crate::passkey::{self, McpTokenRecord, SessionRecord, MAX_MCP_TOKENS};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;

const AUTH_CODE_TTL_SECS: u64 = 300;
const MCP_TOKEN_TTL_SECS: u64 = 30 * 86_400; // 30 days
const DCR_CLIENT_TTL_SECS: u64 = 30 * 86_400; // 30 days
const MAX_DCR_REDIRECT_URIS: usize = 8;
const MAX_DCR_URI_LEN: usize = 512;
const MAX_CONSUMED_CODES: usize = 4096;
pub const ALLOWED_OAUTH_SCOPES: &[&str] = &["read", "verify", "deploy", "temp_keys"];

thread_local! {
    // Store `code_sha256 -> expires_at_s` and NEVER insert bogus codes or `.clear()` active ones!
    static CONSUMED_OAUTH_CODES: RefCell<HashMap<String, u64>> = RefCell::new(HashMap::new());
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub created_at_s: u64,
    #[serde(default)]
    pub expires_at_s: u64,
    #[serde(default)]
    pub ttl_epoch_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthAuthCode {
    pub code_sha256: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub account_id: String,
    pub scopes: Vec<String>,
    pub expires_at_s: u64,
    pub consumed: bool,
}

pub fn resolve_public_origin(host_header: Option<&str>) -> String {
    if let Ok(explicit) = std::env::var("FORTSCAN_PUBLIC_URL") {
        let trimmed = explicit.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(raw_host) = host_header.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let lower = raw_host
            .split(',')
            .next()
            .unwrap_or(raw_host)
            .trim()
            .to_ascii_lowercase();
        let (host_only, port_opt) = match lower.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (lower.as_str(), None),
        };
        if matches!(host_only, "fortscan.grexie.com" | "fortscan.solid.grexie.com") {
            return format!("https://{host_only}");
        }
        if matches!(host_only, "localhost" | "127.0.0.1") {
            if let Some(port) = port_opt.filter(|p| {
                !p.is_empty()
                    && p.len() <= 5
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u16>().map(|v| v > 0).unwrap_or(false)
            }) {
                return format!("http://{host_only}:{port}");
            }
        }
    }
    "https://fortscan.grexie.com".to_string()
}

pub fn www_authenticate_header(origin: &str) -> String {
    format!(
        r#"Bearer realm="fortscan", resource_metadata="{origin}/.well-known/oauth-protected-resource""#
    )
}

pub fn protected_resource_metadata(origin: &str) -> Value {
    json!({
        "resource": format!("{origin}/mcp"),
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["read", "verify", "deploy", "temp_keys"],
        "resource_documentation": format!("{origin}/skill/SKILL.md")
    })
}

pub fn authorization_server_metadata(origin: &str) -> Value {
    json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/oauth/authorize"),
        "token_endpoint": format!("{origin}/oauth/token"),
        "registration_endpoint": format!("{origin}/oauth/register"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "scopes_supported": ["read", "verify", "deploy", "temp_keys"],
        "service_documentation": format!("{origin}/skill/SKILL.md")
    })
}

fn is_loopback_boundary(rest: &str) -> bool {
    let authority_tail = match rest.find(|c| c == '/' || c == '?') {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority_tail.contains('@') {
        return false;
    }
    if authority_tail.is_empty() {
        return true;
    }
    let Some(port) = authority_tail.strip_prefix(':') else {
        return false;
    };
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

/// Strict RFC 3986 redirect URI validator:
/// - Rejects `@` anywhere in the authority (`https://legit.com:x@evil.com/cb`!) (`FORTSCAN-004`)
/// - Validates optional `:port` strictly as 1..=65535
/// - Blocks IP literals and internal hosts under `https://`
pub fn is_allowed_redirect_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || trimmed.contains('#')
        || trimmed.contains('\\')
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("http://127.0.0.1") {
        return is_loopback_boundary(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("http://localhost") {
        return is_loopback_boundary(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("http://[::1]") {
        return is_loopback_boundary(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let auth_end = rest.find(|c| c == '/' || c == '?').unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if authority.is_empty() || authority.contains('@') || authority.contains('[') || authority.contains(']') {
            return false;
        }
        let (host, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if let Some(port) = port_opt {
            if port.is_empty()
                || port.len() > 5
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().map(|p| p == 0).unwrap_or(true)
            {
                return false;
            }
        }
        let lower_host = host.to_ascii_lowercase();
        if lower_host.is_empty()
            || !lower_host.contains('.')
            || lower_host.starts_with('.')
            || lower_host.ends_with('.')
            || lower_host.starts_with('-')
            || lower_host.ends_with('-')
            || lower_host.contains("..")
            || !lower_host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return false;
        }
        if lower_host.parse::<IpAddr>().is_ok()
            || crate::http_client::looks_like_obfuscated_ip(&lower_host)
        {
            return false;
        }
        if lower_host == "localhost"
            || lower_host.ends_with(".localhost")
            || lower_host.ends_with(".internal")
            || lower_host.ends_with(".local")
            || lower_host.ends_with(".localdomain")
        {
            return false;
        }
        return true;
    }
    for scheme in ["vscode://", "antigravity://", "cursor://"] {
        if let Some(rest) = trimmed.strip_prefix(scheme) {
            let auth_end = rest.find(|c| c == '/' || c == '?').unwrap_or(rest.len());
            let authority = &rest[..auth_end];
            return !authority.is_empty() && !authority.contains('@');
        }
    }
    false
}

/// RFC 7591 Dynamic Client Registration (`POST /oauth/register`).
pub fn register_client(raw_body: &[u8]) -> (u16, Value) {
    #[derive(Deserialize)]
    struct RegReq {
        #[serde(default)]
        client_name: Option<String>,
        #[serde(default)]
        redirect_uris: Vec<String>,
    }
    let req: RegReq = match serde_json::from_slice(raw_body) {
        Ok(r) => r,
        Err(_) => {
            return (
                400,
                json!({
                    "error": "invalid_client_metadata",
                    "error_description": "request body must be a valid JSON object"
                }),
            );
        }
    };
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > MAX_DCR_REDIRECT_URIS {
        return (
            400,
            json!({
                "error": "invalid_redirect_uri",
                "error_description": format!("redirect_uris must be a non-empty array of 1..={MAX_DCR_REDIRECT_URIS} valid URI strings")
            }),
        );
    }
    for uri in &req.redirect_uris {
        if uri.len() > MAX_DCR_URI_LEN || !is_allowed_redirect_uri(uri) {
            return (
                400,
                json!({
                    "error": "invalid_redirect_uri",
                    "error_description": format!("disallowed or oversized redirect_uri: {uri}")
                }),
            );
        }
    }

    let now_s = db::now_epoch_s();
    let expires_at_s = now_s.saturating_add(DCR_CLIENT_TTL_SECS);
    let client_id = format!("fcid_{}", db::random_hex(12));
    let client_name = passkey::sanitize_label(req.client_name.as_deref(), "MCP Client");
    let client = OAuthClient {
        client_id: client_id.clone(),
        client_name: client_name.clone(),
        redirect_uris: req.redirect_uris.clone(),
        created_at_s: now_s,
        expires_at_s,
        ttl_epoch_s: expires_at_s,
    };

    if let Err(e) = db::put_json(TABLE_AUTH, &format!("OAUTH_CLIENT#{client_id}"), None, &client) {
        return (
            500,
            json!({ "error": "server_error", "error_description": format!("failed to persist OAuth client: {e}") }),
        );
    }

    (
        201,
        json!({
            "client_id": client.client_id,
            "client_name": client.client_name,
            "redirect_uris": client.redirect_uris,
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "client_id_issued_at": client.created_at_s,
            "client_id_expires_at": client.expires_at_s
        }),
    )
}

pub fn get_client(client_id: &str) -> Option<OAuthClient> {
    let cid = client_id.trim();
    if cid.is_empty() {
        return None;
    }
    let pk = format!("OAUTH_CLIENT#{cid}");
    let client: OAuthClient = db::get_json(TABLE_AUTH, &pk, None, true).ok().flatten()?;
    if client.expires_at_s > 0 && db::now_epoch_s() > client.expires_at_s {
        let _ = db::delete_item(TABLE_AUTH, &pk, None);
        return None;
    }
    Some(client)
}

/// Strictly parses & validates requested OAuth scopes against `ALLOWED_OAUTH_SCOPES`.
/// Omitted/empty scope defaults strictly to least-privilege `["read"]` (`FORTSCAN-005`).
pub fn resolve_requested_oauth_scopes(
    scope_str: Option<&str>,
    scopes_arr: Option<&[String]>,
) -> Result<Vec<String>, (u16, Value)> {
    let mut tokens: Vec<&str> = Vec::new();
    if let Some(s) = scope_str {
        tokens.extend(s.split_whitespace().filter(|t| !t.is_empty()));
    }
    if let Some(arr) = scopes_arr {
        for item in arr {
            tokens.extend(item.split_whitespace().filter(|t| !t.is_empty()));
        }
    }
    if tokens.is_empty() {
        return Ok(vec!["read".to_string()]);
    }
    let mut out: Vec<String> = Vec::new();
    for raw in tokens {
        let norm = raw.trim().to_ascii_lowercase();
        let Some(&canon) = ALLOWED_OAUTH_SCOPES.iter().find(|&&a| a == norm) else {
            return Err((
                400,
                json!({
                    "error": "invalid_scope",
                    "error_description": format!("unsupported OAuth scope `{raw}` (supported: read, verify, deploy, temp_keys)")
                }),
            ));
        };
        if !out.iter().any(|s| s == canon) {
            out.push(canon.to_string());
        }
    }
    Ok(out)
}

/// Validates that `client_id` is registered and `redirect_uri` is an exact registered match.
pub fn validate_registered_client_redirect(
    client_id: &str,
    redirect_uri: &str,
) -> Result<OAuthClient, (u16, Value)> {
    let cid = client_id.trim();
    if cid.is_empty() {
        return Err((
            400,
            json!({
                "error": "invalid_client",
                "error_description": "registered client_id is required"
            }),
        ));
    }
    let Some(client) = get_client(cid) else {
        return Err((
            400,
            json!({
                "error": "invalid_client",
                "error_description": "unregistered client_id (register via /oauth/register first)"
            }),
        ));
    };
    if !is_allowed_redirect_uri(redirect_uri)
        || !client.redirect_uris.iter().any(|u| u == redirect_uri)
    {
        return Err((
            400,
            json!({
                "error": "invalid_request",
                "error_description": "redirect_uri is not registered for this client_id"
            }),
        ));
    }
    Ok(client)
}

/// Approves an OAuth 2.1 MCP authorization request after verifying:
/// 1. `client_id` is registered and `redirect_uri` matches an exact registered URI (fail-closed)
/// 2. The caller completed a dedicated fresh WebAuthn Passkey UV step-up ceremony (consumed once).
pub fn approve_authorization(sess: &SessionRecord, raw_body: &[u8]) -> (u16, Value) {
    #[derive(Deserialize)]
    struct ApproveReq {
        #[serde(default)]
        client_id: String,
        redirect_uri: String,
        #[serde(default)]
        state: String,
        #[serde(default)]
        code_challenge: String,
        #[serde(default)]
        code_challenge_method: Option<String>,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        scopes: Option<Vec<String>>,
    }

    let req: ApproveReq = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                json!({ "error": "invalid_request", "error_description": format!("malformed approve body: {e}") }),
            );
        }
    };

    let granted_scopes = match resolve_requested_oauth_scopes(
        req.scope.as_deref(),
        req.scopes.as_deref(),
    ) {
        Ok(s) => s,
        Err((st, body)) => return (st, body),
    };

    let client = match validate_registered_client_redirect(&req.client_id, &req.redirect_uri) {
        Ok(c) => c,
        Err((st, body)) => return (st, body),
    };

    let method = req
        .code_challenge_method
        .as_deref()
        .unwrap_or("S256")
        .trim();
    if req.code_challenge.trim().len() < 32 || !method.eq_ignore_ascii_case("S256") {
        return (
            400,
            json!({
                "error": "invalid_request",
                "error_description": "PKCE code_challenge with code_challenge_method=S256 is required"
            }),
        );
    }

    if let Err((st, msg)) = passkey::consume_oauth_stepup(sess) {
        return (
            st,
            json!({
                "error": "passkey_ceremony_required",
                "error_description": msg
            }),
        );
    }

    let now_s = db::now_epoch_s();
    let raw_code = format!("fac_{}", db::random_hex(24));
    let code_sha256 = passkey::sha256_hex(raw_code.as_bytes());
    let rec = OAuthAuthCode {
        code_sha256: code_sha256.clone(),
        client_id: client.client_id,
        redirect_uri: req.redirect_uri.clone(),
        code_challenge: req.code_challenge.trim().to_string(),
        code_challenge_method: "S256".to_string(),
        account_id: sess.account_id.clone(),
        scopes: granted_scopes,
        expires_at_s: now_s.saturating_add(AUTH_CODE_TTL_SECS),
        consumed: false,
    };

    if let Err(e) = db::put_json(TABLE_AUTH, &format!("OAUTH_CODE#{code_sha256}"), None, &rec) {
        return (
            500,
            json!({ "error": "server_error", "error_description": format!("failed to persist auth code: {e}") }),
        );
    }

    let sep = if req.redirect_uri.contains('?') { "&" } else { "?" };
    let redirect_to = if req.state.is_empty() {
        format!("{}{sep}code={raw_code}", req.redirect_uri)
    } else {
        format!(
            "{}{sep}code={raw_code}&state={}",
            req.redirect_uri,
            url_encode(&req.state)
        )
    };

    (200, json!({ "redirect_to": redirect_to }))
}

/// Exchanges a single-use OAuth authorization code + PKCE `code_verifier` for an MCP bearer token.
/// Strictly requires matching non-empty `redirect_uri` & `client_id` and enforces the 20-token cap.
pub fn exchange_token(raw_body: &[u8]) -> (u16, Value) {
    let params: HashMap<String, String> =
        if let Ok(v) = serde_json::from_slice::<Value>(raw_body) {
            v.as_object()
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            parse_form_or_query(&String::from_utf8_lossy(raw_body))
        };

    let grant = params.get("grant_type").map(|s| s.as_str()).unwrap_or("");
    if grant != "authorization_code" {
        return (
            400,
            json!({
                "error": "unsupported_grant_type",
                "error_description": "only authorization_code is supported"
            }),
        );
    }

    let code = params.get("code").map(|s| s.as_str()).unwrap_or("").trim();
    let redirect_uri = params.get("redirect_uri").map(|s| s.as_str()).unwrap_or("").trim();
    let client_id = params.get("client_id").map(|s| s.as_str()).unwrap_or("").trim();
    let verifier = params.get("code_verifier").map(|s| s.as_str()).unwrap_or("").trim();

    if code.is_empty() {
        return (
            400,
            json!({ "error": "invalid_grant", "error_description": "missing authorization code" }),
        );
    }
    if redirect_uri.is_empty() {
        return (
            400,
            json!({ "error": "invalid_request", "error_description": "redirect_uri is required" }),
        );
    }
    if client_id.is_empty() {
        return (
            400,
            json!({ "error": "invalid_client", "error_description": "client_id is required" }),
        );
    }

    let now_s = db::now_epoch_s();
    let code_sha256 = passkey::sha256_hex(code.as_bytes());
    let already_local = CONSUMED_OAUTH_CODES.with(|cell| {
        let mut map = cell.borrow_mut();
        map.retain(|_, exp| *exp > now_s);
        map.contains_key(&code_sha256)
    });
    if already_local {
        return (
            400,
            json!({ "error": "invalid_grant", "error_description": "authorization code already used" }),
        );
    }

    let pk = format!("OAUTH_CODE#{code_sha256}");
    let rec: OAuthAuthCode = match db::get_json(TABLE_AUTH, &pk, None, true) {
        Ok(Some(r)) => r,
        _ => {
            return (
                400,
                json!({ "error": "invalid_grant", "error_description": "invalid or already used authorization code" }),
            );
        }
    };

    // Cross-worker atomic claim via DynamoDB conditional tombstone (`FORTSCAN-004`)
    let tombstone_key = format!("USED_CODE#{code_sha256}");
    if let Err(e) = crate::dynamodb::claim_single_use_tombstone(&tombstone_key, rec.expires_at_s) {
        if e == crate::dynamodb::ERR_CONDITIONAL_CHECK_FAILED {
            return (
                400,
                json!({ "error": "invalid_grant", "error_description": "authorization code already used" }),
            );
        }
        return (
            503,
            json!({ "error": "temporarily_unavailable", "error_description": "unable to verify authorization code single-use state" }),
        );
    }

    let exp = rec.expires_at_s.max(now_s.saturating_add(AUTH_CODE_TTL_SECS));
    let raced_local = CONSUMED_OAUTH_CODES.with(|cell| {
        let mut map = cell.borrow_mut();
        map.retain(|_, v| *v > now_s);
        if map.contains_key(&code_sha256) {
            return true;
        }
        if map.len() < MAX_CONSUMED_CODES {
            map.insert(code_sha256.clone(), exp);
        }
        false
    });
    if raced_local {
        return (
            400,
            json!({ "error": "invalid_grant", "error_description": "authorization code already used" }),
        );
    }

    // Immediately consume & delete single-use authorization code
    let _ = db::delete_item(TABLE_AUTH, &pk, None);

    if rec.consumed || now_s > rec.expires_at_s {
        return (
            400,
            json!({ "error": "invalid_grant", "error_description": "authorization code expired or already used" }),
        );
    }
    if redirect_uri != rec.redirect_uri {
        return (
            400,
            json!({ "error": "invalid_grant", "error_description": "redirect_uri mismatch" }),
        );
    }
    if client_id != rec.client_id {
        return (
            400,
            json!({ "error": "invalid_grant", "error_description": "client_id mismatch" }),
        );
    }
    if !verify_pkce_s256(verifier, &rec.code_challenge) {
        return (
            400,
            json!({ "error": "invalid_grant", "error_description": "PKCE S256 verification failed" }),
        );
    }

    // Enforce bounded active MCP token cap per Passkey account (`FORTSCAN-018`)
    let existing_tokens = match passkey::list_account_mcp_tokens(&rec.account_id) {
        Ok(t) => t,
        Err((st, msg)) => {
            return (st, json!({ "error": "server_error", "error_description": msg }));
        }
    };
    if existing_tokens.len() >= MAX_MCP_TOKENS {
        return (
            409,
            json!({
                "error": "too_many_tokens",
                "error_description": format!(
                    "Maximum of {MAX_MCP_TOKENS} active MCP sessions per account reached. Revoke an unused session on /developers first."
                )
            }),
        );
    }

    let client_name = get_client(&rec.client_id)
        .map(|c| c.client_name)
        .unwrap_or_else(|| "MCP Client".to_string());

    let raw_token = format!("fs_mcp_{}", db::random_hex(24));
    let token_sha256 = passkey::sha256_hex(raw_token.as_bytes());
    let token_id = format!("mcp_{}", db::random_hex(6));
    let prefix = format!("{}...", &raw_token[..13]);

    let tok_rec = McpTokenRecord {
        token_id: token_id.clone(),
        token_sha256: token_sha256.clone(),
        prefix,
        account_id: rec.account_id.clone(),
        client_id: rec.client_id,
        client_name,
        scopes: rec.scopes.clone(),
        created_at_s: now_s,
        expires_at_s: now_s.saturating_add(MCP_TOKEN_TTL_SECS),
        revoked: false,
    };

    if let Err(e) = db::put_json(TABLE_AUTH, &format!("MCPTOK#{token_sha256}"), None, &tok_rec) {
        return (
            500,
            json!({ "error": "server_error", "error_description": format!("failed to persist MCP token: {e}") }),
        );
    }
    if let Err(e) = db::put_json(
        TABLE_AUTH,
        &format!("ACCTMCP#{}", rec.account_id),
        Some(&token_id),
        &tok_rec,
    ) {
        return (
            500,
            json!({ "error": "server_error", "error_description": format!("failed to index MCP token: {e}") }),
        );
    }

    (
        200,
        json!({
            "access_token": raw_token,
            "token_type": "Bearer",
            "expires_in": MCP_TOKEN_TTL_SECS,
            "scope": rec.scopes.join(" ")
        }),
    )
}

pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if code_verifier.len() < 43 || code_verifier.len() > 128 {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = B64U.encode(digest);
    passkey::ct_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

pub fn parse_form_or_query(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(crate::url_decode(k), crate::url_decode(v));
        }
    }
    map
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uri_blocks_userinfo_authority_confusion_and_invalid_ports() {
        // Exact attack vector from FORTSCAN-004
        assert!(!is_allowed_redirect_uri("https://legit.com:x@evil.com/cb"));
        assert!(!is_allowed_redirect_uri("https://user@evil.com/cb"));
        assert!(!is_allowed_redirect_uri("https://legit.com:notaport/cb"));
        assert!(!is_allowed_redirect_uri("https://127.0.0.1/cb"));
        assert!(!is_allowed_redirect_uri("https://169.254.169.254/cb"));
        assert!(!is_allowed_redirect_uri("https://localhost.internal/cb"));
        assert!(!is_allowed_redirect_uri("http://localhost:8080@evil.com/cb"));
        assert!(!is_allowed_redirect_uri("vscode://user@evil/cb"));
        assert!(!is_allowed_redirect_uri("http://evil.com/cb"));

        // Valid URIs
        assert!(is_allowed_redirect_uri("https://client.example.com/oauth/callback"));
        assert!(is_allowed_redirect_uri("https://client.example.com:8443/cb"));
        assert!(is_allowed_redirect_uri("http://127.0.0.1:43123/callback"));
        assert!(is_allowed_redirect_uri("http://localhost:3000/cb"));
        assert!(is_allowed_redirect_uri("vscode://grexie.fortscan/callback"));
    }

    #[test]
    fn oauth_fails_closed_on_unregistered_client_missing_params_and_enforces_token_cap() {
        let _env_guard = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now_s = db::now_epoch_s();
        let (_, sess) = passkey::create_session("acct_oauth_cap", now_s, true, true).unwrap();

        let verifier = "a".repeat(64);
        let challenge = B64U.encode(Sha256::digest(verifier.as_bytes()));

        // 1. Unregistered client_id MUST fail closed (FORTSCAN-004)
        let (st_unreg, _) = approve_authorization(
            &sess,
            serde_json::to_vec(&json!({
                "client_id": "unregistered_client",
                "redirect_uri": "https://client.example.com/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256"
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_unreg, 400);

        // 2. Register legitimate client
        let (st_reg, reg_val) = register_client(
            serde_json::to_vec(&json!({
                "client_name": "Test MCP",
                "redirect_uris": ["https://client.example.com/cb"]
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_reg, 201);
        let cid = reg_val["client_id"].as_str().unwrap().to_string();

        // 3. Approve succeeds once and consumes one-time step-up
        let (st_app, app_val) = approve_authorization(
            &sess,
            serde_json::to_vec(&json!({
                "client_id": cid,
                "redirect_uri": "https://client.example.com/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256"
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_app, 200);
        let redirect_to = app_val["redirect_to"].as_str().unwrap();
        let code = redirect_to.split("code=").nth(1).unwrap().to_string();

        // Reusing same step-up session for a second approval fails 403
        let (st_reuse, _) = approve_authorization(
            &sess,
            serde_json::to_vec(&json!({
                "client_id": cid,
                "redirect_uri": "https://client.example.com/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256"
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_reuse, 403);

        // 4. Token exchange omitting redirect_uri or client_id fails 400 (FORTSCAN-004)
        let (st_no_redir, _) = exchange_token(
            serde_json::to_vec(&json!({
                "grant_type": "authorization_code",
                "code": code,
                "client_id": cid,
                "code_verifier": verifier
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_no_redir, 400);

        // 5. Valid exchange succeeds once, replay fails 400
        let (st_ok, tok_val) = exchange_token(
            serde_json::to_vec(&json!({
                "grant_type": "authorization_code",
                "code": code,
                "client_id": cid,
                "redirect_uri": "https://client.example.com/cb",
                "code_verifier": verifier
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_ok, 200);
        assert!(tok_val["access_token"].as_str().unwrap().starts_with("fs_mcp_"));

        let (st_replay, _) = exchange_token(
            serde_json::to_vec(&json!({
                "grant_type": "authorization_code",
                "code": code,
                "client_id": cid,
                "redirect_uri": "https://client.example.com/cb",
                "code_verifier": verifier
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_replay, 400);

        // 6. Verify MAX_MCP_TOKENS (20) enforcement (FORTSCAN-018)
        for i in 1..MAX_MCP_TOKENS {
            let tid = format!("mcp_cap_{i}");
            let rec = McpTokenRecord {
                token_id: tid.clone(),
                token_sha256: format!("{i:064x}"),
                prefix: "fs_mcp_test...".to_string(),
                account_id: "acct_oauth_cap".to_string(),
                client_id: cid.clone(),
                client_name: "Test MCP".to_string(),
                scopes: vec!["read".into()],
                created_at_s: now_s,
                expires_at_s: now_s + 3600,
                revoked: false,
            };
            db::put_json(TABLE_AUTH, "ACCTMCP#acct_oauth_cap", Some(&tid), &rec).unwrap();
        }
        let (_, sess2) = passkey::create_session("acct_oauth_cap", now_s, true, true).unwrap();
        let (_, app2) = approve_authorization(
            &sess2,
            serde_json::to_vec(&json!({
                "client_id": cid,
                "redirect_uri": "https://client.example.com/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256"
            }))
            .unwrap()
            .as_slice(),
        );
        let code2 = app2["redirect_to"].as_str().unwrap().split("code=").nth(1).unwrap();
        let (st_cap, cap_body) = exchange_token(
            serde_json::to_vec(&json!({
                "grant_type": "authorization_code",
                "code": code2,
                "client_id": cid,
                "redirect_uri": "https://client.example.com/cb",
                "code_verifier": verifier
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_cap, 409);
        assert_eq!(cap_body["error"], "too_many_tokens");

        // 7. Discovery metadata includes "deploy" scope, origin allowlist matches .com/.solid.grexie.com,
        // and obfuscated IPv4 redirect URIs are blocked (`FORTSCAN-004`, `FORTSCAN-015`)
        let prm = protected_resource_metadata("https://fortscan.grexie.com");
        let asm = authorization_server_metadata("https://fortscan.grexie.com");
        assert!(prm["scopes_supported"].as_array().unwrap().iter().any(|s| s == "deploy"));
        assert!(asm["scopes_supported"].as_array().unwrap().iter().any(|s| s == "deploy"));
        assert_eq!(
            resolve_public_origin(Some("fortscan.solid.grexie.com")),
            "https://fortscan.solid.grexie.com"
        );
        assert_eq!(
            resolve_public_origin(Some("fortscan.grexie.dev")),
            "https://fortscan.grexie.com"
        );
        for obf in [
            "https://2130706433/cb",
            "https://0x7f000001/cb",
            "https://0177.0.0.1/cb",
            "https://0x7f.0.0.1/cb",
        ] {
            assert!(!is_allowed_redirect_uri(obf), "expected obfuscated IP redirect blocked: {obf}");
        }

        // 8. Spamming 5,000 bogus codes MUST NOT flush consumed code tombstones
        for i in 0..5000 {
            let _ = exchange_token(
                serde_json::to_vec(&json!({
                    "grant_type": "authorization_code",
                    "code": format!("fac_bogus_spam_{i}"),
                    "client_id": cid,
                    "redirect_uri": "https://client.example.com/cb",
                    "code_verifier": verifier
                }))
                .unwrap()
                .as_slice(),
            );
        }
        let (st_still_used, _) = exchange_token(
            serde_json::to_vec(&json!({
                "grant_type": "authorization_code",
                "code": code,
                "client_id": cid,
                "redirect_uri": "https://client.example.com/cb",
                "code_verifier": verifier
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_still_used, 400);
    }

    #[test]
    fn oauth_enforces_requested_scopes_and_dcr_client_ttl() {
        let _env_guard = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now_s = db::now_epoch_s();

        // 1. Unsupported scope (e.g. "admin") MUST fail 400
        assert!(resolve_requested_oauth_scopes(Some("read admin"), None).is_err());
        assert_eq!(
            resolve_requested_oauth_scopes(None, None).unwrap(),
            vec!["read".to_string()]
        );

        // 2. Register DCR client and verify issued TTL
        let (st_reg, reg_val) = register_client(
            serde_json::to_vec(&json!({
                "client_name": "Scoped MCP",
                "redirect_uris": ["https://client.example.com/cb"]
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_reg, 201);
        let cid = reg_val["client_id"].as_str().unwrap().to_string();
        assert!(reg_val["client_id_expires_at"].as_u64().unwrap() > now_s);

        // 3. Approve ONLY `scope="read"`
        let verifier = "b".repeat(64);
        let challenge = B64U.encode(Sha256::digest(verifier.as_bytes()));
        let (_, sess) = passkey::create_session("acct_scoped_oauth", now_s, true, true).unwrap();
        let (st_app, app_val) = approve_authorization(
            &sess,
            serde_json::to_vec(&json!({
                "client_id": cid,
                "redirect_uri": "https://client.example.com/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "read"
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_app, 200);
        let code = app_val["redirect_to"].as_str().unwrap().split("code=").nth(1).unwrap().to_string();
        let (st_tok, tok_val) = exchange_token(
            serde_json::to_vec(&json!({
                "grant_type": "authorization_code",
                "code": code,
                "client_id": cid,
                "redirect_uri": "https://client.example.com/cb",
                "code_verifier": verifier
            }))
            .unwrap()
            .as_slice(),
        );
        assert_eq!(st_tok, 200);
        assert_eq!(tok_val["scope"], "read");

        let raw_tok = tok_val["access_token"].as_str().unwrap();
        let tok_rec = passkey::lookup_mcp_token_by_hash(&passkey::sha256_hex(raw_tok.as_bytes()), now_s)
            .expect("token persisted");
        assert_eq!(tok_rec.scopes, vec!["read".to_string()]);

        let read_only_auth = crate::auth::AuthContext {
            authenticated: true,
            kind: crate::auth::AuthKind::McpOAuth,
            account_id: tok_rec.account_id,
            credential_id: tok_rec.token_id,
            label: tok_rec.client_name,
            scopes: tok_rec.scopes,
            rate_limit_rpm: 60,
            verify_limit_per_min: 0,
            expires_at_s: Some(tok_rec.expires_at_s),
        };
        assert!(read_only_auth.has_scope("read"));
        assert!(!read_only_auth.has_scope("verify"));
        assert!(!read_only_auth.has_scope("deploy"));
        assert!(!read_only_auth.can_mint_temp_keys());

        // Verify `verify` endpoint rejects read-only MCP token with 403
        let (st_ver, _) = crate::verify::verify_and_publish_bytes(
            br#"{"chainId":4314,"address":"fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877","files":{"Main.for":"contract Main {}"}}"#,
            &read_only_auth,
        );
        assert_eq!(st_ver, 403);

        // 4. Expired DCR client is rejected and evicted
        let expired_cid = "fcid_expired_01";
        db::put_json(
            TABLE_AUTH,
            &format!("OAUTH_CLIENT#{expired_cid}"),
            None,
            &OAuthClient {
                client_id: expired_cid.to_string(),
                client_name: "Expired".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                created_at_s: now_s.saturating_sub(100),
                expires_at_s: now_s.saturating_sub(10),
                ttl_epoch_s: now_s.saturating_sub(10),
            },
        )
        .unwrap();
        assert!(get_client(expired_cid).is_none());
    }
}
