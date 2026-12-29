//! Per-Account Authentication (Passkey Sessions, Persistent API Keys, Temporary MCP Keys,
//! MCP OAuth Tokens, plus Legacy Env/DynamoDB Fallback) & `solid:db`-backed Per-Account
//! Rate Limiter (10x reduced RPM + strict 5 verifications/min cap).
//!
//! Rate-limit tiers (per minute):
//! - Anonymous (per IP):                 6 req / min
//! - Account (`read` scope):            60 req / min  (shared across ALL keys & MCP sessions)
//! - Account (`verify` scope):         120 req / min  (shared across ALL keys & MCP sessions)
//! - Contract Verifications (account):   5 / min      (shared across REST & MCP verify)

use crate::db::{self, TABLE_RL};
use crate::dynamodb;
use crate::passkey::{self, ApiKeyKind, SESSION_COOKIE_NAME};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use wasi::http::types::IncomingRequest;

pub const DEFAULT_ANON_RPM: u32 = 30;
pub const DEFAULT_KEY_RPM: u32 = 60;
pub const DEFAULT_VERIFY_RPM: u32 = 120;
pub const MAX_VERIFY_PER_MIN: u32 = 5;
pub const AUTH_ENDPOINT_RPM: u32 = 30;
const RATE_WINDOW_SECS: u64 = 60;
const MAX_RATE_BUCKETS: usize = 4096;
const KEY_CACHE_TTL_SECS: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthKind {
    Anonymous,
    PasskeySession,
    PersistentApiKey,
    TempApiKey,
    McpOAuth,
    EnvApiKey,
    LegacyDdbApiKey,
}

impl AuthKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthKind::Anonymous => "anonymous",
            AuthKind::PasskeySession => "passkey_session",
            AuthKind::PersistentApiKey => "api_key",
            AuthKind::TempApiKey => "temp_api_key",
            AuthKind::McpOAuth => "mcp_oauth",
            AuthKind::EnvApiKey => "env_api_key",
            AuthKind::LegacyDdbApiKey => "legacy_api_key",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuthContext {
    pub authenticated: bool,
    pub kind: AuthKind,
    /// Shared per-account principal (`acct_...` for all Passkey keys/sessions/MCP tokens,
    /// `ip:<addr>` for anonymous, or `env:<label>` for legacy env keys).
    pub account_id: String,
    #[allow(dead_code)]
    pub credential_id: String,
    pub label: String,
    pub scopes: Vec<String>,
    pub rate_limit_rpm: u32,
    pub verify_limit_per_min: u32,
    pub expires_at_s: Option<u64>,
}

impl AuthContext {
    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes
            .iter()
            .any(|s| s.eq_ignore_ascii_case(required) || s.eq_ignore_ascii_case("admin"))
    }

    /// Only Passkey-authorized MCP OAuth sessions (or Passkey web sessions / admin keys)
    /// may mint temporary CLI API keys — temporary keys themselves CANNOT chain new keys.
    pub fn can_mint_temp_keys(&self) -> bool {
        if !self.authenticated {
            return false;
        }
        match self.kind {
            AuthKind::McpOAuth | AuthKind::PasskeySession => {
                self.account_id.starts_with("acct_")
            }
            AuthKind::PersistentApiKey => {
                self.account_id.starts_with("acct_") && self.has_scope("verify")
            }
            AuthKind::TempApiKey => false,
            AuthKind::EnvApiKey | AuthKind::LegacyDdbApiKey | AuthKind::Anonymous => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RateLimitStatus {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    #[allow(dead_code)]
    pub used: u32,
    pub reset_epoch_s: u64,
    pub retry_after_s: u64,
}

pub enum AuthResult {
    Ok(AuthContext),
    InvalidKey(String),
}

#[derive(Clone)]
struct CachedKeyEntry {
    ctx: Option<AuthContext>,
    expires_at_s: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct RateBucket {
    #[serde(rename = "w")]
    window_start_s: u64,
    #[serde(rename = "c")]
    count: u32,
}

thread_local! {
    static KEY_CACHE: RefCell<HashMap<String, CachedKeyEntry>> = RefCell::new(HashMap::new());
    static FALLBACK_RATE_BUCKETS: RefCell<HashMap<String, RateBucket>> = RefCell::new(HashMap::new());
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn first_header(request: &IncomingRequest, name: &str) -> Option<String> {
    let hdrs = request.headers();
    let vals = hdrs.get(&name.to_string());
    vals.first()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn extract_session_token(request: &IncomingRequest) -> Option<String> {
    if let Some(tok) = first_header(request, "x-fortscan-session") {
        if tok.starts_with("fs_sess_") {
            return Some(tok);
        }
    }
    if let Some(auth) = first_header(request, "authorization") {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let trimmed = tok.trim();
            if trimmed.starts_with("fs_sess_") {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(cookie) = first_header(request, "cookie") {
        if let Some(tok) = passkey::extract_cookie(&cookie, SESSION_COOKIE_NAME) {
            if tok.starts_with("fs_sess_") {
                return Some(tok);
            }
        }
    }
    None
}

pub fn extract_api_key(request: &IncomingRequest) -> Option<String> {
    if let Some(k) = first_header(request, "x-api-key") {
        return Some(k);
    }
    if let Some(auth) = first_header(request, "authorization") {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let t = tok.trim();
            if !t.is_empty() && !t.starts_with("fs_sess_") {
                return Some(t.to_string());
            }
        }
    }
    None
}

pub fn extract_client_ip(request: &IncomingRequest) -> String {
    if let Some(ip) = first_header(request, "cf-connecting-ip") {
        return ip;
    }
    if let Some(xff) = first_header(request, "x-forwarded-for") {
        if let Some(first) = xff.split(',').next() {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Some(ip) = first_header(request, "x-real-ip") {
        return ip;
    }
    "anonymous".to_string()
}

fn rpm_for_scopes(scopes: &[String]) -> u32 {
    if scopes
        .iter()
        .any(|s| s.eq_ignore_ascii_case("verify") || s.eq_ignore_ascii_case("admin"))
    {
        DEFAULT_VERIFY_RPM
    } else {
        DEFAULT_KEY_RPM
    }
}

fn lookup_env_key(raw_key: &str, key_hash: &str) -> Option<AuthContext> {
    let raw_env = std::env::var("FORTSCAN_API_KEYS").ok()?;
    for entry in raw_env.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = entry.split(':').collect();
        if parts.is_empty() {
            continue;
        }
        let spec_key = parts[0].trim();
        let matched = if spec_key.len() == 64 && spec_key.bytes().all(|b| b.is_ascii_hexdigit()) {
            ct_eq(spec_key.to_ascii_lowercase().as_bytes(), key_hash.as_bytes())
        } else {
            ct_eq(spec_key.as_bytes(), raw_key.as_bytes())
        };
        if !matched {
            continue;
        }
        let scopes: Vec<String> = parts
            .get(1)
            .map(|s| {
                s.split('+')
                    .map(|p| p.trim().to_ascii_lowercase())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["read".to_string(), "verify".to_string()]);
        let label = parts
            .get(2)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "env-key".to_string());
        let default_rpm = rpm_for_scopes(&scopes);
        let rpm = parts
            .get(3)
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&v| v > 0)
            .map(|v| v.min(default_rpm))
            .unwrap_or(default_rpm);
        return Some(AuthContext {
            authenticated: true,
            kind: AuthKind::EnvApiKey,
            account_id: format!("env:{label}"),
            credential_id: format!("key:{}", &key_hash[..12]),
            label,
            scopes,
            rate_limit_rpm: rpm,
            verify_limit_per_min: MAX_VERIFY_PER_MIN,
            expires_at_s: None,
        });
    }
    None
}

fn lookup_ddb_key(key_hash: &str, now_s: u64) -> Option<AuthContext> {
    let cached = KEY_CACHE.with(|c| {
        let map = c.borrow();
        map.get(key_hash).and_then(|e| {
            if now_s < e.expires_at_s {
                Some(e.ctx.clone())
            } else {
                None
            }
        })
    });
    if let Some(hit) = cached {
        return hit;
    }

    let ddb = dynamodb::DynamoConfig::from_env()?;
    let table_name = format!("{}_api_keys", ddb.table_prefix);
    let found = match dynamodb::get_global_item_pk(&ddb, &table_name, "key_hash", key_hash) {
        Ok(Some(item)) => {
            let enabled = item["enabled"].as_bool().unwrap_or(true);
            if !enabled {
                None
            } else {
                let label = item["label"].as_str().unwrap_or("api-key").to_string();
                let scopes: Vec<String> = item["scopes"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
                            .collect()
                    })
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .unwrap_or_else(|| vec!["read".to_string()]);
                let default_rpm = rpm_for_scopes(&scopes);
                let rpm = item["rpm"]
                    .as_u64()
                    .map(|v| (v as u32).clamp(6, default_rpm))
                    .unwrap_or(default_rpm);
                let account_id = item["account_id"]
                    .as_str()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("ddb:{}", &key_hash[..12]));
                Some(AuthContext {
                    authenticated: true,
                    kind: AuthKind::LegacyDdbApiKey,
                    account_id,
                    credential_id: format!("key:{}", &key_hash[..12]),
                    label,
                    scopes,
                    rate_limit_rpm: rpm,
                    verify_limit_per_min: MAX_VERIFY_PER_MIN,
                    expires_at_s: None,
                })
            }
        }
        _ => None,
    };

    KEY_CACHE.with(|c| {
        let mut map = c.borrow_mut();
        if map.len() > 256 {
            map.retain(|_, v| now_s < v.expires_at_s);
        }
        map.insert(
            key_hash.to_string(),
            CachedKeyEntry {
                ctx: found.clone(),
                expires_at_s: now_s.saturating_add(KEY_CACHE_TTL_SECS),
            },
        );
    });
    found
}

/// Authenticates an incoming request from `X-API-Key` / `Authorization: Bearer` first,
/// optionally falling back to a `fortscan_session` Passkey browser cookie.
pub fn authenticate(request: &IncomingRequest, allow_cookie_session: bool) -> AuthResult {
    let now_s = db::now_epoch_s();
    let anon_rpm = std::env::var("FORTSCAN_ANON_RPM")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_ANON_RPM);

    if let Some(raw_key) = extract_api_key(request) {
        let key_hash = sha256_hex(raw_key.as_bytes());

        // 1. MCP OAuth Passkey bearer token (`fs_mcp_...`)
        if raw_key.starts_with("fs_mcp_") {
            if let Some(tok) = passkey::lookup_mcp_token_by_hash(&key_hash, now_s) {
                let rpm = rpm_for_scopes(&tok.scopes);
                return AuthResult::Ok(AuthContext {
                    authenticated: true,
                    kind: AuthKind::McpOAuth,
                    account_id: tok.account_id,
                    credential_id: tok.token_id,
                    label: format!("{} (MCP)", tok.client_name),
                    scopes: tok.scopes,
                    rate_limit_rpm: rpm,
                    verify_limit_per_min: MAX_VERIFY_PER_MIN,
                    expires_at_s: Some(tok.expires_at_s),
                });
            }
            return AuthResult::InvalidKey("invalid, expired, or revoked Fortscan MCP bearer token".to_string());
        }

        // 2. Passkey-created persistent (`fs_live_...`) or MCP temporary (`fs_tmp_...`) API key in solid:db
        if raw_key.starts_with("fs_live_") || raw_key.starts_with("fs_tmp_") {
            if let Some(rec) = passkey::lookup_api_key_by_hash(&key_hash, now_s) {
                let rpm = rpm_for_scopes(&rec.scopes);
                let kind = match rec.kind {
                    ApiKeyKind::Persistent => AuthKind::PersistentApiKey,
                    ApiKeyKind::Temporary => AuthKind::TempApiKey,
                };
                return AuthResult::Ok(AuthContext {
                    authenticated: true,
                    kind,
                    account_id: rec.account_id,
                    credential_id: rec.key_id,
                    label: rec.label,
                    scopes: rec.scopes,
                    rate_limit_rpm: rpm,
                    verify_limit_per_min: MAX_VERIFY_PER_MIN,
                    expires_at_s: rec.expires_at_s,
                });
            }
        }

        // 3. Passkey session token passed explicitly as Bearer
        if raw_key.starts_with("fs_sess_") {
            if let Some((acct, sess)) = passkey::resolve_session(&raw_key) {
                return AuthResult::Ok(AuthContext {
                    authenticated: true,
                    kind: AuthKind::PasskeySession,
                    account_id: acct.account_id,
                    credential_id: "passkey-session".to_string(),
                    label: acct.handle,
                    scopes: vec!["read".to_string(), "verify".to_string(), "temp_keys".to_string()],
                    rate_limit_rpm: DEFAULT_VERIFY_RPM,
                    verify_limit_per_min: MAX_VERIFY_PER_MIN,
                    expires_at_s: Some(sess.expires_at_s),
                });
            }
            return AuthResult::InvalidKey("invalid or expired Fortscan Passkey session".to_string());
        }

        // 4. Legacy env var & AWS DynamoDB API key fallback
        if let Some(ctx) = lookup_env_key(&raw_key, &key_hash) {
            return AuthResult::Ok(ctx);
        }
        if let Some(ctx) = lookup_ddb_key(&key_hash, now_s) {
            return AuthResult::Ok(ctx);
        }

        return AuthResult::InvalidKey("invalid, expired, or revoked Fortscan API key".to_string());
    }

    if allow_cookie_session {
        if let Some(sess_tok) = extract_session_token(request) {
            if let Some((acct, sess)) = passkey::resolve_session(&sess_tok) {
                return AuthResult::Ok(AuthContext {
                    authenticated: true,
                    kind: AuthKind::PasskeySession,
                    account_id: acct.account_id,
                    credential_id: "passkey-session".to_string(),
                    label: acct.handle,
                    scopes: vec!["read".to_string(), "verify".to_string(), "temp_keys".to_string()],
                    rate_limit_rpm: DEFAULT_VERIFY_RPM,
                    verify_limit_per_min: MAX_VERIFY_PER_MIN,
                    expires_at_s: Some(sess.expires_at_s),
                });
            }
        }
    }

    let ip = extract_client_ip(request);
    AuthResult::Ok(AuthContext {
        authenticated: false,
        kind: AuthKind::Anonymous,
        account_id: format!("ip:{ip}"),
        credential_id: format!("ip:{ip}"),
        label: "anonymous".to_string(),
        scopes: vec!["read".to_string()],
        rate_limit_rpm: anon_rpm,
        verify_limit_per_min: 0,
        expires_at_s: None,
    })
}

/// Increments a fixed-window rolling per-minute bucket persisted in `solid:db`
/// (in-place overwrite on `bucket_key` so DB storage remains tiny & bounded).
fn check_bucket(bucket_key: &str, limit: u32, cost: u32) -> RateLimitStatus {
    let now_s = db::now_epoch_s();
    let window_start_s = (now_s / RATE_WINDOW_SECS) * RATE_WINDOW_SECS;
    let reset_epoch_s = window_start_s.saturating_add(RATE_WINDOW_SECS);
    let retry_after_s = reset_epoch_s.saturating_sub(now_s).max(1);
    let limit = limit.max(1);
    let cost = cost.max(1);

    // Try authoritative multi-replica `solid:db` first; fall back to local memory only on host error.
    match db::get_json::<RateBucket>(TABLE_RL, bucket_key, None, true) {
        Ok(existing) => {
            let current_count = match existing {
                Some(b) if b.window_start_s == window_start_s => b.count,
                _ => 0,
            };
            if current_count.saturating_add(cost) > limit {
                return RateLimitStatus {
                    allowed: false,
                    limit,
                    remaining: 0,
                    used: current_count,
                    reset_epoch_s,
                    retry_after_s,
                };
            }
            let next_count = current_count.saturating_add(cost);
            let next_bucket = RateBucket {
                window_start_s,
                count: next_count,
            };
            if db::put_json(TABLE_RL, bucket_key, None, &next_bucket).is_ok() {
                return RateLimitStatus {
                    allowed: true,
                    limit,
                    remaining: limit.saturating_sub(next_count),
                    used: next_count,
                    reset_epoch_s,
                    retry_after_s: 0,
                };
            }
        }
        Err(_) => {}
    }

    FALLBACK_RATE_BUCKETS.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= MAX_RATE_BUCKETS {
            map.retain(|_, b| b.window_start_s == window_start_s);
            if map.len() >= MAX_RATE_BUCKETS {
                map.clear();
            }
        }
        let bucket = map.entry(bucket_key.to_string()).or_insert(RateBucket {
            window_start_s,
            count: 0,
        });
        if bucket.window_start_s != window_start_s {
            bucket.window_start_s = window_start_s;
            bucket.count = 0;
        }
        if bucket.count.saturating_add(cost) > limit {
            return RateLimitStatus {
                allowed: false,
                limit,
                remaining: 0,
                used: bucket.count,
                reset_epoch_s,
                retry_after_s,
            };
        }
        bucket.count = bucket.count.saturating_add(cost);
        RateLimitStatus {
            allowed: true,
            limit,
            remaining: limit.saturating_sub(bucket.count),
            used: bucket.count,
            reset_epoch_s,
            retry_after_s: 0,
        }
    })
}

/// Per-account general API / RPC / MCP rate limit (shared across all keys & MCP tokens of `account_id`).
pub fn check_rate_limit(ctx: &AuthContext, cost: u32) -> RateLimitStatus {
    let key = format!("API#{}", ctx.account_id);
    check_bucket(&key, ctx.rate_limit_rpm, cost)
}

/// Dedicated per-account contract verification rate limit: strictly <= 5 verifications/min.
pub fn check_verify_rate_limit(ctx: &AuthContext) -> RateLimitStatus {
    let key = format!("VER#{}", ctx.account_id);
    let limit = ctx.verify_limit_per_min.max(1).min(MAX_VERIFY_PER_MIN);
    check_bucket(&key, limit, 1)
}

/// Separate anti-abuse rate limit for Passkey auth & OAuth ceremony routes (per IP).
pub fn check_auth_ip_rate_limit(ip: &str) -> RateLimitStatus {
    let key = format!("AUTH#{ip}");
    check_bucket(&key, AUTH_ENDPOINT_RPM, 1)
}

/// Read-only inspection of current-minute per-account API & verify usage for `/api/v1/dev/me`.
pub fn peek_account_usage(account_id: &str) -> (u32, u32, u64) {
    let now_s = db::now_epoch_s();
    let window_start_s = (now_s / RATE_WINDOW_SECS) * RATE_WINDOW_SECS;
    let reset_epoch_s = window_start_s.saturating_add(RATE_WINDOW_SECS);

    let api_used = db::get_json::<RateBucket>(TABLE_RL, &format!("API#{account_id}"), None, true)
        .ok()
        .flatten()
        .filter(|b| b.window_start_s == window_start_s)
        .map(|b| b.count)
        .unwrap_or(0);

    let verify_used = db::get_json::<RateBucket>(TABLE_RL, &format!("VER#{account_id}"), None, true)
        .ok()
        .flatten()
        .filter(|b| b.window_start_s == window_start_s)
        .map(|b| b.count)
        .unwrap_or(0);

    (api_used, verify_used, reset_epoch_s)
}
