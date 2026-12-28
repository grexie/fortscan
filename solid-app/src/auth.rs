//! API-Key Authentication (SHA-256 hashed, constant-time verified) &
//! Per-Identity Sliding-Window Rate Limiter for Fortscan REST API & Streamable HTTP MCP.
//!
//! Sources for valid API keys:
//! 1. `FORTSCAN_API_KEYS` write-only Solid Hosted secret env var:
//!    comma-separated entries: `<sha256_or_raw_key>:<scopes_plus_sep>:<label>[:<rpm>]`
//!    e.g. `9f86d0...:read+verify+admin:fort-deploy-ci:1200`
//! 2. AWS DynamoDB table `<DYNAMODB_TABLE_PREFIX>_api_keys` (PK `key_hash` = SHA-256 hex),
//!    cached in-process for 60 seconds.
//!
//! Anonymous requests are permitted on read-only endpoints/tools at 60 req/min per client IP.
//! Verification / publishing endpoints (`POST /api/v1/verify`, MCP `fortscan_verify_contract`)
//! require a valid API key carrying the `verify` or `admin` scope.

use crate::dynamodb;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use wasi::clocks::wall_clock;
use wasi::http::types::IncomingRequest;

const DEFAULT_ANON_RPM: u32 = 60;
const DEFAULT_KEY_RPM: u32 = 600;
const DEFAULT_VERIFY_RPM: u32 = 1200;
const RATE_WINDOW_SECS: u64 = 60;
const MAX_RATE_BUCKETS: usize = 4096;
const KEY_CACHE_TTL_SECS: u64 = 60;

#[derive(Clone, Debug)]
pub struct AuthContext {
    pub authenticated: bool,
    pub label: String,
    pub key_id: String,
    pub scopes: Vec<String>,
    pub rate_limit_rpm: u32,
}

impl AuthContext {
    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes
            .iter()
            .any(|s| s.eq_ignore_ascii_case(required) || s.eq_ignore_ascii_case("admin"))
    }
}

#[derive(Clone, Debug)]
pub struct RateLimitStatus {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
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

#[derive(Clone)]
struct RateBucket {
    window_start_s: u64,
    count: u32,
}

thread_local! {
    static KEY_CACHE: RefCell<HashMap<String, CachedKeyEntry>> = RefCell::new(HashMap::new());
    static RATE_BUCKETS: RefCell<HashMap<String, RateBucket>> = RefCell::new(HashMap::new());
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

fn first_header(request: &IncomingRequest, name: &str) -> Option<String> {
    let hdrs = request.headers();
    let vals = hdrs.get(&name.to_string());
    vals.first()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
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
            if !t.is_empty() {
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
        let default_rpm = if scopes.iter().any(|s| s == "verify" || s == "admin") {
            DEFAULT_VERIFY_RPM
        } else {
            DEFAULT_KEY_RPM
        };
        let rpm = parts
            .get(3)
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(default_rpm);
        return Some(AuthContext {
            authenticated: true,
            label,
            key_id: format!("key:{}", &key_hash[..12]),
            scopes,
            rate_limit_rpm: rpm,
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
                let label = item["label"]
                    .as_str()
                    .unwrap_or("api-key")
                    .to_string();
                let scopes: Vec<String> = item["scopes"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
                            .collect()
                    })
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .unwrap_or_else(|| vec!["read".to_string()]);
                let default_rpm = if scopes.iter().any(|s| s == "verify" || s == "admin") {
                    DEFAULT_VERIFY_RPM
                } else {
                    DEFAULT_KEY_RPM
                };
                let rpm = item["rpm"]
                    .as_u64()
                    .map(|v| v.clamp(10, 100_000) as u32)
                    .unwrap_or(default_rpm);
                Some(AuthContext {
                    authenticated: true,
                    label,
                    key_id: format!("key:{}", &key_hash[..12]),
                    scopes,
                    rate_limit_rpm: rpm,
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

pub fn authenticate(request: &IncomingRequest) -> AuthResult {
    let now_s = wall_clock::now().seconds;
    let anon_rpm = std::env::var("FORTSCAN_ANON_RPM")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_ANON_RPM);

    let Some(raw_key) = extract_api_key(request) else {
        let ip = extract_client_ip(request);
        return AuthResult::Ok(AuthContext {
            authenticated: false,
            label: "anonymous".to_string(),
            key_id: format!("ip:{ip}"),
            scopes: vec!["read".to_string()],
            rate_limit_rpm: anon_rpm,
        });
    };

    let key_hash = sha256_hex(raw_key.as_bytes());
    if let Some(ctx) = lookup_env_key(&raw_key, &key_hash) {
        return AuthResult::Ok(ctx);
    }
    if let Some(ctx) = lookup_ddb_key(&key_hash, now_s) {
        return AuthResult::Ok(ctx);
    }
    AuthResult::InvalidKey("invalid or disabled Fortscan API key".to_string())
}

pub fn check_rate_limit(ctx: &AuthContext, cost: u32) -> RateLimitStatus {
    let now_s = wall_clock::now().seconds;
    let limit = ctx.rate_limit_rpm.max(1);
    let cost = cost.max(1);

    RATE_BUCKETS.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= MAX_RATE_BUCKETS {
            map.retain(|_, b| now_s.saturating_sub(b.window_start_s) < RATE_WINDOW_SECS);
            if map.len() >= MAX_RATE_BUCKETS {
                map.clear();
            }
        }

        let bucket = map.entry(ctx.key_id.clone()).or_insert(RateBucket {
            window_start_s: now_s,
            count: 0,
        });

        if now_s.saturating_sub(bucket.window_start_s) >= RATE_WINDOW_SECS {
            bucket.window_start_s = now_s;
            bucket.count = 0;
        }

        let reset_epoch_s = bucket.window_start_s.saturating_add(RATE_WINDOW_SECS);
        let retry_after_s = reset_epoch_s.saturating_sub(now_s).max(1);

        if bucket.count.saturating_add(cost) > limit {
            return RateLimitStatus {
                allowed: false,
                limit,
                remaining: 0,
                reset_epoch_s,
                retry_after_s,
            };
        }

        bucket.count = bucket.count.saturating_add(cost);
        RateLimitStatus {
            allowed: true,
            limit,
            remaining: limit.saturating_sub(bucket.count),
            reset_epoch_s,
            retry_after_s: 0,
        }
    })
}
