//! MCP OAuth 2.1 + PKCE (RFC 9728, RFC 8414, RFC 7591) backed by Fortscan Passkeys.
//!
//! Enables AI agents (Antigravity, Claude, Cursor, Codex) to discover OAuth metadata via
//! `401 WWW-Authenticate` on `/mcp`, run a WebAuthn Passkey ceremony on `/oauth/authorize`,
//! and receive a per-account bearer token (`fs_mcp_...`) bound to the user's Passkey account
//! and per-account rate limits (120 req/min, 5 verifications/min, max 2 temp CLI keys <= 30m).

use crate::db::{self, TABLE_AUTH};
use crate::passkey::{self, McpTokenRecord, FRESH_PASSKEY_WINDOW_SECS};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const AUTH_CODE_TTL_SECS: u64 = 300;
const MCP_TOKEN_TTL_SECS: u64 = 30 * 86_400; // 30 days

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub created_at_s: u64,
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
        if matches!(host_only, "fortscan.grexie.com" | "fortscan.grexie.dev") {
            return format!("https://{host_only}");
        }
        if matches!(host_only, "localhost" | "127.0.0.1") {
            if let Some(port) = port_opt.filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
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
        "scopes_supported": ["read", "verify", "temp_keys"],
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
        "scopes_supported": ["read", "verify", "temp_keys"],
        "service_documentation": format!("{origin}/skill/SKILL.md")
    })
}

fn is_loopback_boundary(rest: &str) -> bool {
    match rest.as_bytes().first() {
        None | Some(b'/') | Some(b'?') => true,
        Some(b':') => {
            let after_colon = &rest[1..];
            let port_end = after_colon
                .find(|c| c == '/' || c == '?')
                .unwrap_or(after_colon.len());
            let port = &after_colon[..port_end];
            !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    }
}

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
        let host_end = rest.find(|c| c == '/' || c == '?' || c == ':').unwrap_or(rest.len());
        let host = &rest[..host_end];
        return !host.is_empty()
            && !host.contains('@')
            && host.contains('.')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    }
    for scheme in ["vscode://", "antigravity://", "cursor://"] {
        if let Some(rest) = trimmed.strip_prefix(scheme) {
            return !rest.is_empty();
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
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 16 {
        return (
            400,
            json!({
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uris must be a non-empty array of 1..=16 valid URI strings"
            }),
        );
    }
    for uri in &req.redirect_uris {
        if !is_allowed_redirect_uri(uri) {
            return (
                400,
                json!({
                    "error": "invalid_redirect_uri",
                    "error_description": format!("disallowed redirect_uri: {uri}")
                }),
            );
        }
    }

    let now_s = db::now_epoch_s();
    let client_id = format!("fcid_{}", db::random_hex(12));
    let client_name = passkey::sanitize_label(req.client_name.as_deref(), "MCP Client");
    let client = OAuthClient {
        client_id: client_id.clone(),
        client_name: client_name.clone(),
        redirect_uris: req.redirect_uris.clone(),
        created_at_s: now_s,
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
            "client_id_issued_at": client.created_at_s
        }),
    )
}

pub fn get_client(client_id: &str) -> Option<OAuthClient> {
    if client_id.trim().is_empty() {
        return None;
    }
    db::get_json(TABLE_AUTH, &format!("OAUTH_CLIENT#{client_id}"), None, true)
        .ok()
        .flatten()
}

/// Approves an OAuth 2.1 MCP authorization request after a verified fresh Passkey ceremony.
pub fn approve_authorization(
    account_id: &str,
    last_passkey_auth_at_s: u64,
    raw_body: &[u8],
) -> (u16, Value) {
    let now_s = db::now_epoch_s();
    if now_s.saturating_sub(last_passkey_auth_at_s) > FRESH_PASSKEY_WINDOW_SECS {
        return (
            403,
            json!({
                "error": "passkey_ceremony_required",
                "error_description": "A fresh Passkey confirmation is required to authorize MCP access."
            }),
        );
    }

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

    if !is_allowed_redirect_uri(&req.redirect_uri) {
        return (
            400,
            json!({ "error": "invalid_request", "error_description": "disallowed redirect_uri" }),
        );
    }

    // If client was dynamically registered with explicit redirect_uris, require an exact match
    if let Some(client) = get_client(&req.client_id) {
        if !client.redirect_uris.is_empty()
            && !client.redirect_uris.iter().any(|u| u == &req.redirect_uri)
        {
            return (
                400,
                json!({ "error": "invalid_request", "error_description": "redirect_uri not registered for this client_id" }),
            );
        }
    }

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

    let raw_code = format!("fac_{}", db::random_hex(24));
    let code_sha256 = passkey::sha256_hex(raw_code.as_bytes());
    let rec = OAuthAuthCode {
        code_sha256: code_sha256.clone(),
        client_id: req.client_id,
        redirect_uri: req.redirect_uri.clone(),
        code_challenge: req.code_challenge.trim().to_string(),
        code_challenge_method: "S256".to_string(),
        account_id: account_id.to_string(),
        scopes: vec![
            "read".to_string(),
            "verify".to_string(),
            "temp_keys".to_string(),
        ],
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

    let code_sha256 = passkey::sha256_hex(code.as_bytes());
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

    // Immediately consume & delete single-use authorization code
    let _ = db::delete_item(TABLE_AUTH, &pk, None);
    let now_s = db::now_epoch_s();

    if rec.consumed || now_s > rec.expires_at_s {
        return (
            400,
            json!({ "error": "invalid_grant", "error_description": "authorization code expired or already used" }),
        );
    }
    if !redirect_uri.is_empty() && redirect_uri != rec.redirect_uri {
        return (
            400,
            json!({ "error": "invalid_grant", "error_description": "redirect_uri mismatch" }),
        );
    }
    if !client_id.is_empty() && !rec.client_id.is_empty() && client_id != rec.client_id {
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
