//! Per-Account Authentication (Passkey Sessions, Persistent API Keys, Temporary MCP Keys,
//! MCP OAuth Tokens, plus Legacy Env/DynamoDB Fallback) & `solid:db`-backed Per-Account
//! Rate Limiter (10x reduced RPM + strict 5 verifications/min cap).
//!
//! Rate-limit tiers:
//! - Anonymous (per IP):                 30 req / min
//! - Account (`read` scope):             60 req / min  (shared across ALL keys & MCP sessions)
//! - Account (`verify` scope):          120 req / min  (shared across ALL keys & MCP sessions)
//! - Contract Verifications (account):    5 / min      (shared across REST & MCP verify)
//! - Passkey Registrations (per IP):      5 / hour
//! - Deploy Staging (per account):       20 / hour

use crate::db::{self, TABLE_RL};
use crate::dynamodb;
use crate::passkey::{self, ApiKeyKind, SESSION_COOKIE_NAME, SESSION_COOKIE_NAME_HOST};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;

#[cfg(target_arch = "wasm32")]
use wasi::http::types::IncomingRequest;

pub const DEFAULT_ANON_RPM: u32 = 30;
pub const DEFAULT_KEY_RPM: u32 = 60;
pub const DEFAULT_VERIFY_RPM: u32 = 120;
pub const MAX_VERIFY_PER_MIN: u32 = 5;
pub const AUTH_ENDPOINT_RPM: u32 = 30;
pub const GITHUB_RATIONALE_RPM: u32 = 30;
pub const REGISTER_IP_PER_HOUR: u32 = 5;
pub const REGISTER_ANONYMOUS_DEV_PER_HOUR: u32 = 20;
pub const DCR_IP_PER_HOUR: u32 = 10;
pub const DEPLOY_STAGE_PER_HOUR: u32 = 20;
const RATE_WINDOW_SECS: u64 = 60;
const HOUR_WINDOW_SECS: u64 = 3_600;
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

    /// Only credentials explicitly granted the `temp_keys` scope (Passkey-authorized MCP OAuth
    /// sessions or Passkey browser sessions — NEVER `verify`-only persistent keys or temporary keys!)
    /// may mint temporary CLI API keys (`FORTSCAN-018`).
    pub fn can_mint_temp_keys(&self) -> bool {
        if !self.authenticated || !self.account_id.starts_with("acct_") {
            return false;
        }
        match self.kind {
            AuthKind::McpOAuth | AuthKind::PasskeySession | AuthKind::PersistentApiKey => {
                self.has_scope("temp_keys")
            }
            AuthKind::TempApiKey
            | AuthKind::EnvApiKey
            | AuthKind::LegacyDdbApiKey
            | AuthKind::Anonymous => false,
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
    #[serde(rename = "e", default)]
    expires_at_s: u64,
}

thread_local! {
    static KEY_CACHE: RefCell<HashMap<String, CachedKeyEntry>> = RefCell::new(HashMap::new());
    static LOCAL_RATE_BUCKETS: RefCell<HashMap<String, RateBucket>> = RefCell::new(HashMap::new());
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

fn parse_valid_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    trimmed.parse::<IpAddr>().ok()
}

/// Pure client IP extractor honoring host-injected `x-solid-client-ip` first and ignoring
/// spoofable proxy headers (`X-Forwarded-For`, `CF-Connecting-IP`, `X-Real-IP`) unless
/// `trust_proxy_headers` is explicitly enabled (`FORTSCAN_TRUST_PROXY_HEADERS=1`) (`FORTSCAN-009`).
pub fn extract_client_ip_from_headers(
    solid_client_ip: Option<&str>,
    cf_connecting_ip: Option<&str>,
    xff: Option<&str>,
    x_real_ip: Option<&str>,
    trust_proxy_headers: bool,
) -> String {
    if let Some(raw) = solid_client_ip {
        if let Some(ip) = parse_valid_ip(raw) {
            return ip.to_string();
        }
    }
    if trust_proxy_headers {
        if let Some(raw) = cf_connecting_ip {
            if let Some(ip) = parse_valid_ip(raw) {
                return ip.to_string();
            }
        }
        if let Some(raw_xff) = xff {
            // Take the rightmost non-private valid IP appended by the trusted edge proxy
            let mut last_valid: Option<IpAddr> = None;
            for part in raw_xff.rsplit(',') {
                if let Some(ip) = parse_valid_ip(part) {
                    if !crate::http_client::is_blocked_ip(ip) {
                        return ip.to_string();
                    }
                    if last_valid.is_none() {
                        last_valid = Some(ip);
                    }
                }
            }
            if let Some(ip) = last_valid {
                return ip.to_string();
            }
        }
        if let Some(raw) = x_real_ip {
            if let Some(ip) = parse_valid_ip(raw) {
                return ip.to_string();
            }
        }
    }
    "anonymous".to_string()
}

#[cfg(target_arch = "wasm32")]
pub fn first_header(request: &IncomingRequest, name: &str) -> Option<String> {
    let hdrs = request.headers();
    let vals = hdrs.get(&name.to_string());
    vals.first()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Extracts Passkey session token strictly from HttpOnly cookies (`__Host-fortscan_session`
/// preferred, falling back to `fortscan_session` on localhost). Never accepts JS-accessible
/// `x-fortscan-session` or `Bearer fs_sess_` headers (`FORTSCAN-013`).
#[cfg(target_arch = "wasm32")]
pub fn extract_session_token(request: &IncomingRequest) -> Option<String> {
    let cookie = first_header(request, "cookie")?;
    if let Some(tok) = passkey::extract_cookie(&cookie, SESSION_COOKIE_NAME_HOST) {
        if tok.starts_with("fs_sess_") {
            return Some(tok);
        }
    }
    if let Some(tok) = passkey::extract_cookie(&cookie, SESSION_COOKIE_NAME) {
        if tok.starts_with("fs_sess_") {
            return Some(tok);
        }
    }
    None
}

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
pub fn extract_client_ip(request: &IncomingRequest) -> String {
    let trust_proxy = std::env::var("FORTSCAN_TRUST_PROXY_HEADERS")
        .ok()
        .map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let solid_ip = first_header(request, "x-solid-client-ip");
    let cf_ip = first_header(request, "cf-connecting-ip");
    let xff = first_header(request, "x-forwarded-for");
    let real_ip = first_header(request, "x-real-ip");
    extract_client_ip_from_headers(
        solid_ip.as_deref(),
        cf_ip.as_deref(),
        xff.as_deref(),
        real_ip.as_deref(),
        trust_proxy,
    )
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
/// optionally falling back to an HttpOnly Passkey session cookie.
#[cfg(target_arch = "wasm32")]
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
            return AuthResult::InvalidKey(
                "invalid, expired, or revoked Fortscan MCP bearer token".to_string(),
            );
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

        // 3. Legacy env var & AWS DynamoDB API key fallback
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
                    scopes: vec![
                        "read".to_string(),
                        "verify".to_string(),
                        "deploy".to_string(),
                        "temp_keys".to_string(),
                    ],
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

/// Atomically increments a fixed-window bucket using a monotonic local floor combined with
/// durable `solid:db` persistence so concurrent bursts never bypass `limit` (`FORTSCAN-009`).
fn check_bucket_with_window(
    bucket_key: &str,
    limit: u32,
    cost: u32,
    window_secs: u64,
) -> RateLimitStatus {
    let now_s = db::now_epoch_s();
    let window_start_s = (now_s / window_secs) * window_secs;
    let reset_epoch_s = window_start_s.saturating_add(window_secs);
    let retry_after_s = reset_epoch_s.saturating_sub(now_s).max(1);
    let limit = limit.max(1);
    let cost = cost.max(1);

    let db_count = db::get_json::<RateBucket>(TABLE_RL, bucket_key, None, true)
        .ok()
        .flatten()
        .filter(|b| b.window_start_s == window_start_s)
        .map(|b| b.count)
        .unwrap_or(0);

    let decision = LOCAL_RATE_BUCKETS.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= MAX_RATE_BUCKETS {
            // Retain all unexpired buckets across ALL window durations (e.g. 60s AND 3600s) (`FORTSCAN-005`)
            map.retain(|_, b| b.expires_at_s > now_s);
            if map.len() >= MAX_RATE_BUCKETS {
                // Evict soonest-expiring short-window buckets first, preserving 3600s buckets
                let mut entries: Vec<(String, u64)> =
                    map.iter().map(|(k, v)| (k.clone(), v.expires_at_s)).collect();
                entries.sort_by_key(|(_, exp)| *exp);
                let to_drop = entries.len().saturating_sub(MAX_RATE_BUCKETS / 2);
                for (k, _) in entries.into_iter().take(to_drop) {
                    map.remove(&k);
                }
            }
        }
        let bucket = map.entry(bucket_key.to_string()).or_insert(RateBucket {
            window_start_s,
            count: 0,
            expires_at_s: reset_epoch_s,
        });
        if bucket.window_start_s != window_start_s {
            bucket.window_start_s = window_start_s;
            bucket.count = 0;
        }
        bucket.expires_at_s = reset_epoch_s;
        let current = bucket.count.max(db_count);
        if current.saturating_add(cost) > limit {
            bucket.count = current;
            return (false, current);
        }
        let next = current.saturating_add(cost);
        bucket.count = next;
        (true, next)
    });

    if !decision.0 {
        return RateLimitStatus {
            allowed: false,
            limit,
            remaining: 0,
            used: decision.1,
            reset_epoch_s,
            retry_after_s,
        };
    }

    let next_bucket = RateBucket {
        window_start_s,
        count: decision.1,
        expires_at_s: reset_epoch_s,
    };
    let _ = db::put_json(TABLE_RL, bucket_key, None, &next_bucket);

    RateLimitStatus {
        allowed: true,
        limit,
        remaining: limit.saturating_sub(decision.1),
        used: decision.1,
        reset_epoch_s,
        retry_after_s: 0,
    }
}

/// Per-account general API / RPC / MCP rate limit (shared across all keys & MCP tokens of `account_id`).
pub fn check_rate_limit(ctx: &AuthContext, cost: u32) -> RateLimitStatus {
    let key = format!("API#{}", ctx.account_id);
    check_bucket_with_window(&key, ctx.rate_limit_rpm, cost, RATE_WINDOW_SECS)
}

/// Dedicated per-account contract verification rate limit: strictly <= 5 verifications/min.
pub fn check_verify_rate_limit(ctx: &AuthContext) -> RateLimitStatus {
    let key = format!("VER#{}", ctx.account_id);
    let limit = ctx.verify_limit_per_min.max(1).min(MAX_VERIFY_PER_MIN);
    check_bucket_with_window(&key, limit, 1, RATE_WINDOW_SECS)
}

/// Separate anti-abuse rate limit for Passkey auth & OAuth ceremony routes (per IP).
pub fn check_auth_ip_rate_limit(ip: &str) -> RateLimitStatus {
    let key = format!("AUTH#{ip}");
    check_bucket_with_window(&key, AUTH_ENDPOINT_RPM, 1, RATE_WINDOW_SECS)
}

/// Dedicated rate limit for server-side GitHub commit-pinned rationale verification (`FIP-119`).
pub fn check_github_rationale_rate_limit(principal: &str) -> RateLimitStatus {
    let key = format!("GHRAT#{principal}");
    check_bucket_with_window(&key, GITHUB_RATIONALE_RPM, 1, RATE_WINDOW_SECS)
}

/// Strict per-IP registration rate limit (5 registrations/hour) to prevent Sybil passkey account farms (`FORTSCAN-009`).
/// Production Solid Hosted (`solid-daemon`) injects host-verified `x-solid-client-ip` on every request;
/// in local dev without `x-solid-client-ip` (`ip == "anonymous"`), allow a slightly higher fallback
/// bucket (`20/hr`) instead of sharing a tight `5/hr` bucket globally across local testers.
pub fn check_register_ip_rate_limit(ip: &str) -> RateLimitStatus {
    let (key, limit) = if ip == "anonymous" {
        ("REG_IP#anonymous_dev".to_string(), REGISTER_ANONYMOUS_DEV_PER_HOUR)
    } else {
        (format!("REG_IP#{ip}"), REGISTER_IP_PER_HOUR)
    };
    check_bucket_with_window(&key, limit, 1, HOUR_WINDOW_SECS)
}

/// Per-account deploy staging cap (20 staged artifacts/hour) to prevent S3/DB flooding (`FORTSCAN-014`).
pub fn check_deploy_stage_rate_limit(account_id: &str) -> RateLimitStatus {
    let key = format!("STAGE#{account_id}");
    check_bucket_with_window(&key, DEPLOY_STAGE_PER_HOUR, 1, HOUR_WINDOW_SECS)
}

/// Per-IP Dynamic Client Registration cap (10 registrations/hour) (`FORTSCAN-005`).
pub fn check_dcr_ip_rate_limit(ip: &str) -> RateLimitStatus {
    let (key, limit) = if ip == "anonymous" {
        ("DCR_IP#anonymous_dev".to_string(), DCR_IP_PER_HOUR * 2)
    } else {
        (format!("DCR_IP#{ip}"), DCR_IP_PER_HOUR)
    };
    check_bucket_with_window(&key, limit, 1, HOUR_WINDOW_SECS)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_trusted_solid_client_ip_over_spoofed_proxy_headers() {
        // Spoofed X-Forwarded-For and CF-Connecting-IP must be ignored when x-solid-client-ip is set (FORTSCAN-009)
        let ip = extract_client_ip_from_headers(
            Some("198.51.100.77"),
            Some("203.0.113.1"),
            Some("1.2.3.4, 5.6.7.8"),
            Some("9.9.9.9"),
            false,
        );
        assert_eq!(ip, "198.51.100.77");

        // Without trust_proxy_headers, spoofed XFF/CF headers cannot forge arbitrary per-request buckets
        let anon = extract_client_ip_from_headers(
            None,
            Some("203.0.113.1"),
            Some("1.2.3.4"),
            Some("9.9.9.9"),
            false,
        );
        assert_eq!(anon, "anonymous");

        // With trust_proxy_headers=true, uses rightmost public IP in XFF
        let proxied = extract_client_ip_from_headers(
            None,
            None,
            Some("8.8.8.8, 1.1.1.1, 10.0.0.1"),
            None,
            true,
        );
        assert_eq!(proxied, "1.1.1.1");
    }

    #[test]
    fn burst_rate_limit_enforces_exact_cap_without_losing_updates() {
        let ctx = AuthContext {
            authenticated: true,
            kind: AuthKind::McpOAuth,
            account_id: "acct_burst_test_5".to_string(),
            credential_id: "mcp_1".to_string(),
            label: "burst".to_string(),
            scopes: vec!["read".into(), "verify".into(), "temp_keys".into()],
            rate_limit_rpm: 120,
            verify_limit_per_min: 5,
            expires_at_s: None,
        };
        let mut allowed = 0;
        let mut denied = 0;
        for _ in 0..20 {
            let st = check_verify_rate_limit(&ctx);
            if st.allowed {
                allowed += 1;
            } else {
                denied += 1;
            }
        }
        assert_eq!(allowed, 5);
        assert_eq!(denied, 15);
    }

    #[test]
    fn persistent_key_without_temp_keys_scope_cannot_mint_temp_keys() {
        let verify_only_key = AuthContext {
            authenticated: true,
            kind: AuthKind::PersistentApiKey,
            account_id: "acct_123".to_string(),
            credential_id: "fsk_1".to_string(),
            label: "ci".to_string(),
            scopes: vec!["read".into(), "verify".into()],
            rate_limit_rpm: 120,
            verify_limit_per_min: 5,
            expires_at_s: None,
        };
        assert!(!verify_only_key.can_mint_temp_keys());

        let mcp_with_scope = AuthContext {
            kind: AuthKind::McpOAuth,
            scopes: vec!["read".into(), "verify".into(), "temp_keys".into()],
            ..verify_only_key.clone()
        };
        assert!(mcp_with_scope.can_mint_temp_keys());

        let temp_key = AuthContext {
            kind: AuthKind::TempApiKey,
            scopes: vec!["read".into(), "verify".into(), "temp_keys".into()],
            ..verify_only_key
        };
        assert!(!temp_key.can_mint_temp_keys());
    }

    #[test]
    fn rate_bucket_compaction_retains_unexpired_hourly_buckets() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let hourly = check_register_ip_rate_limit("198.51.100.88");
        assert!(hourly.allowed);
        assert_eq!(hourly.used, 1);

        // Fill > MAX_RATE_BUCKETS 60s buckets to trigger compaction
        for i in 0..(MAX_RATE_BUCKETS + 50) {
            let _ = check_bucket_with_window(&format!("API#ip:10.0.{}.{}", i / 256, i % 256), 30, 1, 60);
        }

        // The active 3600s hourly bucket MUST NOT have been evicted!
        let hourly_after = check_register_ip_rate_limit("198.51.100.88");
        assert!(hourly_after.allowed);
        assert_eq!(hourly_after.used, 2);
    }
}
