//! WebAuthn Passkey Accounts, Sessions, Persistent API Keys (max 5/account),
//! and Temporary MCP API Keys (max 2/account, <= 30 min TTL) backed by `solid:db`.
//!
//! Zero email, zero password: every developer identity is a hardware-backed
//! Passkey credential (ES256 P-256 `-7` or Ed25519 `-8`) verified cryptographically
//! inside WASI Preview 2.

use crate::db::{self, TABLE_AUTH};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;

pub const MAX_PERSISTENT_API_KEYS: usize = 5;
pub const MAX_TEMP_API_KEYS: usize = 2;
pub const MAX_MCP_TOKENS: usize = 20;
pub const MIN_TEMP_API_KEY_TTL_SECS: u64 = 60;
pub const MAX_TEMP_API_KEY_TTL_SECS: u64 = 1800; // 30 minutes hard cap
pub const DEFAULT_TEMP_API_KEY_TTL_SECS: u64 = 900; // 15 minutes
pub const CHALLENGE_TTL_SECS: u64 = 300;
pub const SESSION_TTL_SECS: u64 = 7 * 86_400;
pub const FRESH_PASSKEY_WINDOW_SECS: u64 = 300;
pub const SESSION_COOKIE_NAME: &str = "fortscan_session";
pub const SESSION_COOKIE_NAME_HOST: &str = "__Host-fortscan_session";

const MAX_CBOR_DEPTH: usize = 8;
const MAX_CBOR_ITEMS: usize = 64;
const MAX_CBOR_BYTES: usize = 16_384;
const MAX_CONSUMED_CACHE: usize = 4096;

thread_local! {
    // Store `key -> expires_at_s` so we only prune expired entries and NEVER flush active entries
    // when unauthenticated callers spam bogus challenges/codes (`FORTSCAN-004`, `FORTSCAN-010`).
    static CONSUMED_CHALLENGES: RefCell<HashMap<String, u64>> = RefCell::new(HashMap::new());
    static CONSUMED_STEPUP_SESSIONS: RefCell<HashMap<String, u64>> = RefCell::new(HashMap::new());
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevAccount {
    pub account_id: String,
    pub handle: String,
    pub created_at_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub credential_id: String,
    pub account_id: String,
    pub rp_id: String,
    pub alg: i32,
    pub public_key_hex: String,
    pub sign_count: u32,
    pub label: String,
    pub created_at_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingChallenge {
    pub kind: String, // "register" | "login"
    pub rp_id: String,
    pub handle: Option<String>,
    pub user_id: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>, // "login" | "oauth_approve"
    pub expires_at_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub token_sha256: String,
    pub account_id: String,
    pub created_at_s: u64,
    pub last_passkey_auth_at_s: u64,
    pub expires_at_s: u64,
    #[serde(default)]
    pub user_verified: bool,
    #[serde(default)]
    pub oauth_stepup_available: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyKind {
    Persistent,
    Temporary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub key_id: String,
    pub key_sha256: String,
    pub prefix: String,
    pub account_id: String,
    pub label: String,
    pub scopes: Vec<String>,
    pub kind: ApiKeyKind,
    pub created_via: String, // "passkey" | "mcp"
    pub created_at_s: u64,
    pub expires_at_s: Option<u64>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTokenRecord {
    pub token_id: String,
    pub token_sha256: String,
    pub prefix: String,
    pub account_id: String,
    pub client_id: String,
    pub client_name: String,
    pub scopes: Vec<String>,
    pub created_at_s: u64,
    pub expires_at_s: u64,
    pub revoked: bool,
}

#[derive(Debug, Deserialize, Default)]
pub struct RegisterOptionsReq {
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct LoginOptionsReq {
    #[serde(default)]
    pub purpose: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterVerifyReq {
    pub challenge: String,
    pub id: String,
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginVerifyReq {
    pub challenge: String,
    pub id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

pub struct PasskeyAuthSuccess {
    pub account: DevAccount,
    pub session_token: String,
    pub session: SessionRecord,
    pub credential: PasskeyCredential,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn random_b64u(num_bytes: usize) -> String {
    B64U.encode(db::random_bytes(num_bytes))
}

/// Resolves the WebAuthn RP ID strictly from an allowlist matching the request Host.
pub fn resolve_rp_id(host_header: Option<&str>) -> String {
    let env_rp = std::env::var("WEBAUTHN_RP_ID")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let (host_only, has_numeric_port) = host_header
        .map(|h| {
            let trimmed = h
                .split(',')
                .next()
                .unwrap_or(h)
                .trim()
                .to_ascii_lowercase();
            if let Some((hostname, port)) = trimmed.split_once(':') {
                let numeric = !port.is_empty()
                    && port.len() <= 5
                    && port.bytes().all(|b| b.is_ascii_digit())
                    && port.parse::<u16>().map(|p| p > 0).unwrap_or(false);
                (hostname.to_string(), numeric)
            } else {
                (trimmed, false)
            }
        })
        .unwrap_or_default();

    if matches!(host_only.as_str(), "fortscan.grexie.com" | "fortscan.solid.grexie.com") {
        return host_only;
    }
    if matches!(host_only.as_str(), "localhost" | "127.0.0.1") && has_numeric_port {
        return host_only;
    }
    if let Some(ref rp) = env_rp {
        if host_only == *rp || host_only.ends_with(&format!(".{rp}")) {
            return rp.clone();
        }
    }
    env_rp.unwrap_or_else(|| "fortscan.grexie.com".to_string())
}

pub fn is_local_rp(rp_id: &str) -> bool {
    matches!(rp_id, "localhost" | "127.0.0.1")
}

pub fn sanitize_handle(raw: Option<&str>) -> String {
    let clean: String = raw
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
        .take(32)
        .collect();
    let trimmed = clean.trim();
    if trimmed.len() >= 2 {
        trimmed.to_string()
    } else {
        format!("dev-{}", db::random_hex(3))
    }
}

pub fn sanitize_label(raw: Option<&str>, default_label: &str) -> String {
    let clean: String = raw
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        default_label.to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn normalize_scopes(
    raw: Option<Vec<String>>,
    default_verify: bool,
) -> Result<Vec<String>, (u16, String)> {
    let Some(items) = raw else {
        return Ok(if default_verify {
            vec!["read".to_string(), "verify".to_string()]
        } else {
            vec!["read".to_string()]
        });
    };
    let mut out = vec!["read".to_string()];
    for s in items {
        let lower = s.trim().to_ascii_lowercase();
        if lower.is_empty() || lower == "read" {
            continue;
        }
        if lower == "verify" || lower == "deploy" {
            if !out.iter().any(|x| x == &lower) {
                out.push(lower);
            }
        } else {
            return Err((
                400,
                format!("unsupported scope `{lower}` (allowed: `read`, `verify`, `deploy`)"),
            ));
        }
    }
    Ok(out)
}

pub fn extract_cookie(header_val: &str, name: &str) -> Option<String> {
    for part in header_val.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Issues a strict HttpOnly SameSite=Strict cookie (`__Host-fortscan_session` over HTTPS).
pub fn build_session_set_cookie(session_token: &str, rp_id: &str) -> String {
    if is_local_rp(rp_id) {
        format!(
            "{SESSION_COOKIE_NAME}={session_token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECS}"
        )
    } else {
        format!(
            "{SESSION_COOKIE_NAME_HOST}={session_token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECS}; Secure"
        )
    }
}

pub fn build_clear_session_cookie(rp_id: &str) -> String {
    if is_local_rp(rp_id) {
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
    } else {
        format!("{SESSION_COOKIE_NAME_HOST}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure")
    }
}

/// Atomically claims a single-use WebAuthn challenge across both local worker memory and
/// shared DynamoDB conditional tombstone (when configured), preventing multi-worker replay
/// AND refusing to evict active tombstones on unauthenticated bogus challenge spam (`FORTSCAN-010`).
fn consume_challenge(challenge: &str) -> Result<PendingChallenge, (u16, String)> {
    let ch = challenge.trim();
    if ch.is_empty() || ch.len() > 256 {
        return Err((400, "invalid WebAuthn challenge".to_string()));
    }
    let now_s = db::now_epoch_s();

    // Check in-process consumed map first (read-only; NEVER insert bogus unauthenticated values!)
    let already_local = CONSUMED_CHALLENGES.with(|cell| {
        let mut map = cell.borrow_mut();
        map.retain(|_, exp| *exp > now_s);
        map.contains_key(ch)
    });
    if already_local {
        return Err((400, "WebAuthn challenge has already been consumed".to_string()));
    }

    let ch_pk = format!("CH#{ch}");
    let pending: PendingChallenge = db::get_json(TABLE_AUTH, &ch_pk, None, true)
        .map_err(|e| (500, format!("challenge lookup error: {e}")))?
        .ok_or_else(|| (400, "invalid or expired WebAuthn challenge".to_string()))?;

    // Cross-worker atomic claim via DynamoDB conditional PutItem (`attribute_not_exists(#k)`)
    let tombstone_key = format!("USED_CH#{}", sha256_hex(ch.as_bytes()));
    if let Err(e) = crate::dynamodb::claim_single_use_tombstone(&tombstone_key, pending.expires_at_s) {
        if e == crate::dynamodb::ERR_CONDITIONAL_CHECK_FAILED {
            return Err((400, "WebAuthn challenge has already been consumed".to_string()));
        }
        return Err((503, "unable to verify challenge single-use state".to_string()));
    }

    let exp = pending.expires_at_s.max(now_s.saturating_add(CHALLENGE_TTL_SECS));
    let raced_local = CONSUMED_CHALLENGES.with(|cell| {
        let mut map = cell.borrow_mut();
        map.retain(|_, v| *v > now_s);
        if map.contains_key(ch) {
            return true;
        }
        if map.len() < MAX_CONSUMED_CACHE {
            map.insert(ch.to_string(), exp);
        }
        false
    });
    if raced_local {
        return Err((400, "WebAuthn challenge has already been consumed".to_string()));
    }

    let _ = db::delete_item(TABLE_AUTH, &ch_pk, None);
    Ok(pending)
}

/// Step 1 of Passkey registration: generates 32-byte challenge persisted in `solid:db`.
/// Supports explicit `purpose: "oauth_approve"` so creating a new Passkey directly inside
/// `/oauth/authorize` can satisfy the OAuth UV step-up ceremony (`FORTSCAN-004`, `FORTSCAN-010`).
pub fn begin_register(
    rp_id: &str,
    req: RegisterOptionsReq,
) -> Result<serde_json::Value, (u16, String)> {
    let now_s = db::now_epoch_s();
    let challenge = random_b64u(32);
    let account_id = format!("acct_{}", db::random_hex(10));
    let handle = sanitize_handle(req.handle.as_deref());
    let clean_purpose = match req.purpose.as_deref().map(str::trim) {
        Some("oauth_approve") => "oauth_approve".to_string(),
        _ => "register".to_string(),
    };

    let pending = PendingChallenge {
        kind: "register".to_string(),
        rp_id: rp_id.to_string(),
        handle: Some(handle.clone()),
        user_id: Some(account_id.clone()),
        purpose: Some(clean_purpose),
        expires_at_s: now_s.saturating_add(CHALLENGE_TTL_SECS),
    };
    db::put_json(TABLE_AUTH, &format!("CH#{challenge}"), None, &pending)
        .map_err(|e| (500, format!("failed to persist WebAuthn challenge: {e}")))?;

    Ok(serde_json::json!({
        "challenge": challenge,
        "rp": { "name": "Fortscan", "id": rp_id },
        "user": {
            "id": B64U.encode(account_id.as_bytes()),
            "name": handle,
            "displayName": handle,
        },
        "pubKeyCredParams": [
            { "type": "public-key", "alg": -7 },
            { "type": "public-key", "alg": -8 }
        ],
        "timeout": 120000,
        "attestation": "none",
        "authenticatorSelection": {
            "residentKey": "required",
            "requireResidentKey": true,
            "userVerification": "required"
        }
    }))
}

/// Step 2 of Passkey registration: validates clientDataJSON + CBOR attestationObject.
pub fn finish_register(
    rp_id: &str,
    req: RegisterVerifyReq,
) -> Result<PasskeyAuthSuccess, (u16, String)> {
    let now_s = db::now_epoch_s();
    let pending = consume_challenge(&req.challenge)?;

    if pending.kind != "register" || pending.rp_id != rp_id || now_s > pending.expires_at_s {
        return Err((
            400,
            "invalid or expired WebAuthn registration challenge".to_string(),
        ));
    }

    let client_data_bytes = B64U
        .decode(&req.client_data_json)
        .map_err(|e| (400, format!("invalid client_data_json base64url: {e}")))?;
    verify_client_data(&client_data_bytes, "webauthn.create", &req.challenge, rp_id)
        .map_err(|e| (400, e))?;

    let att_bytes = B64U
        .decode(&req.attestation_object)
        .map_err(|e| (400, format!("invalid attestation_object base64url: {e}")))?;
    let auth_data = extract_auth_data_from_attestation(&att_bytes).map_err(|e| (400, e))?;
    let (cred_id_bytes, alg, pubkey_bytes, sign_count, uv) =
        parse_attested_credential_data(&auth_data, rp_id).map_err(|e| (400, e))?;

    if !uv {
        return Err((
            403,
            "user verification (UV) is required for passkey registration".to_string(),
        ));
    }

    let cred_id_b64u = B64U.encode(&cred_id_bytes);
    if !req.id.is_empty() && req.id != cred_id_b64u {
        return Err((
            400,
            "credential ID mismatch between response and authData".to_string(),
        ));
    }

    // Prevent overwriting an already-registered credential ID
    let cred_pk = format!("CRED#{cred_id_b64u}");
    if let Ok(Some(_)) = db::get_raw(TABLE_AUTH, &cred_pk, None, true) {
        return Err((
            409,
            "this passkey credential is already registered; sign in instead".to_string(),
        ));
    }

    let account_id = pending
        .user_id
        .unwrap_or_else(|| format!("acct_{}", db::random_hex(10)));
    let handle = pending
        .handle
        .unwrap_or_else(|| format!("dev-{}", db::random_hex(3)));

    let account = DevAccount {
        account_id: account_id.clone(),
        handle: handle.clone(),
        created_at_s: now_s,
    };
    let cred = PasskeyCredential {
        credential_id: cred_id_b64u,
        account_id: account_id.clone(),
        rp_id: rp_id.to_string(),
        alg,
        public_key_hex: hex::encode(pubkey_bytes),
        sign_count,
        label: sanitize_label(req.label.as_deref(), &format!("{handle} passkey")),
        created_at_s: now_s,
    };

    db::put_json(TABLE_AUTH, &format!("ACCT#{account_id}"), None, &account)
        .map_err(|e| (500, format!("failed to store account: {e}")))?;
    db::put_json(TABLE_AUTH, &cred_pk, None, &cred)
        .map_err(|e| (500, format!("failed to store passkey credential: {e}")))?;

    let allow_oauth_stepup = uv && pending.purpose.as_deref() == Some("oauth_approve");
    let (session_token, session) = create_session(&account_id, now_s, uv, allow_oauth_stepup)?;
    Ok(PasskeyAuthSuccess {
        account,
        session_token,
        session,
        credential: cred,
    })
}

/// Step 1 of Passkey sign-in: discoverable resident key (zero email/username required).
/// Pass `purpose = Some("oauth_approve")` for dedicated WebAuthn UV step-up before OAuth approval.
pub fn begin_login(rp_id: &str, purpose: Option<&str>) -> Result<serde_json::Value, (u16, String)> {
    let now_s = db::now_epoch_s();
    let challenge = random_b64u(32);
    let clean_purpose = match purpose.map(str::trim) {
        Some("oauth_approve") => "oauth_approve".to_string(),
        _ => "login".to_string(),
    };
    let pending = PendingChallenge {
        kind: "login".to_string(),
        rp_id: rp_id.to_string(),
        handle: None,
        user_id: None,
        purpose: Some(clean_purpose),
        expires_at_s: now_s.saturating_add(CHALLENGE_TTL_SECS),
    };
    db::put_json(TABLE_AUTH, &format!("CH#{challenge}"), None, &pending)
        .map_err(|e| (500, format!("failed to persist login challenge: {e}")))?;

    Ok(serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id,
        "timeout": 120000,
        "userVerification": "required",
        "allowCredentials": []
    }))
}

/// Step 2 of Passkey sign-in: verifies WebAuthn P-256 ES256 / Ed25519 signature, UV, & sign_count.
pub fn finish_login(
    rp_id: &str,
    req: LoginVerifyReq,
) -> Result<PasskeyAuthSuccess, (u16, String)> {
    let now_s = db::now_epoch_s();
    let pending = consume_challenge(&req.challenge)?;

    if pending.kind != "login" || pending.rp_id != rp_id || now_s > pending.expires_at_s {
        return Err((
            400,
            "invalid or expired WebAuthn login challenge".to_string(),
        ));
    }

    let cred_pk = format!("CRED#{}", req.id);
    let mut cred: PasskeyCredential = db::get_json(TABLE_AUTH, &cred_pk, None, true)
        .map_err(|e| (500, format!("credential lookup error: {e}")))?
        .ok_or_else(|| {
            (
                401,
                "unknown passkey credential — register a Fortscan passkey first".to_string(),
            )
        })?;

    if cred.rp_id != rp_id {
        return Err((
            401,
            "passkey belongs to a different domain RP ID".to_string(),
        ));
    }

    let client_data_bytes = B64U
        .decode(&req.client_data_json)
        .map_err(|e| (400, format!("invalid client_data_json: {e}")))?;
    verify_client_data(&client_data_bytes, "webauthn.get", &req.challenge, rp_id)
        .map_err(|e| (400, e))?;

    let auth_data = B64U
        .decode(&req.authenticator_data)
        .map_err(|e| (400, format!("invalid authenticator_data: {e}")))?;
    if auth_data.len() < 37 {
        return Err((400, "authenticator_data too short".to_string()));
    }
    let expected_rp_hash = Sha256::digest(rp_id.as_bytes());
    if !ct_eq(&auth_data[..32], &expected_rp_hash) {
        return Err((401, "RP ID hash mismatch".to_string()));
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err((401, "user presence (UP) flag not set".to_string()));
    }
    let uv = (flags & 0x04) != 0;
    if !uv {
        return Err((
            401,
            "user verification (UV) is required for passkey sign-in".to_string(),
        ));
    }
    let is_oauth_stepup = pending.purpose.as_deref() == Some("oauth_approve");

    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    // WebAuthn Level 2 §7.2.21: if either stored or reported sign_count is non-zero,
    // new_sign_count MUST strictly exceed cred.sign_count (catches cloned-key 5 -> 0 resets!).
    if (cred.sign_count > 0 || new_sign_count > 0) && new_sign_count <= cred.sign_count {
        return Err((
            401,
            "passkey sign_count did not advance (possible cloned authenticator)".to_string(),
        ));
    }

    let sig_bytes = B64U
        .decode(&req.signature)
        .map_err(|e| (400, format!("invalid signature base64url: {e}")))?;
    let client_data_hash = Sha256::digest(&client_data_bytes);
    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(&client_data_hash);

    verify_passkey_signature(cred.alg, &cred.public_key_hex, &signed_msg, &sig_bytes)
        .map_err(|e| (401, e))?;

    if new_sign_count > cred.sign_count {
        cred.sign_count = new_sign_count;
        let _ = db::put_json(TABLE_AUTH, &cred_pk, None, &cred);
    }

    let account = get_account(&cred.account_id)?
        .ok_or_else(|| (404, "developer account not found".to_string()))?;

    let (session_token, session) = create_session(&account.account_id, now_s, uv, is_oauth_stepup)?;
    Ok(PasskeyAuthSuccess {
        account,
        session_token,
        session,
        credential: cred,
    })
}

pub fn create_session(
    account_id: &str,
    now_s: u64,
    user_verified: bool,
    oauth_stepup_available: bool,
) -> Result<(String, SessionRecord), (u16, String)> {
    let raw_token = format!("fs_sess_{}", db::random_hex(24));
    let token_sha256 = sha256_hex(raw_token.as_bytes());
    let rec = SessionRecord {
        token_sha256: token_sha256.clone(),
        account_id: account_id.to_string(),
        created_at_s: now_s,
        last_passkey_auth_at_s: now_s,
        expires_at_s: now_s.saturating_add(SESSION_TTL_SECS),
        user_verified,
        oauth_stepup_available,
    };
    db::put_json(TABLE_AUTH, &format!("SESS#{token_sha256}"), None, &rec)
        .map_err(|e| (500, format!("failed to persist session: {e}")))?;
    Ok((raw_token, rec))
}

/// Atomically verifies & consumes the one-time WebAuthn UV step-up flag on a session
/// so a single Passkey ceremony can approve at most one OAuth authorization request.
pub fn consume_oauth_stepup(sess: &SessionRecord) -> Result<(), (u16, String)> {
    let now_s = db::now_epoch_s();
    if !sess.user_verified
        || !sess.oauth_stepup_available
        || now_s.saturating_sub(sess.last_passkey_auth_at_s) > FRESH_PASSKEY_WINDOW_SECS
    {
        return Err((
            403,
            "A fresh Passkey user-verification (UV) confirmation is required to authorize MCP access."
                .to_string(),
        ));
    }

    let already_used = CONSUMED_STEPUP_SESSIONS.with(|cell| {
        let mut map = cell.borrow_mut();
        map.retain(|_, exp| *exp > now_s);
        map.contains_key(&sess.token_sha256)
    });
    if already_used {
        return Err((
            403,
            "Passkey confirmation already used; complete a fresh Passkey ceremony.".to_string(),
        ));
    }

    let pk = format!("SESS#{}", sess.token_sha256);
    let mut stored: SessionRecord = db::get_json(TABLE_AUTH, &pk, None, true)
        .map_err(|e| (500, format!("session lookup error: {e}")))?
        .ok_or_else(|| (401, "session expired — sign in with your Passkey again".to_string()))?;

    if !stored.user_verified || !stored.oauth_stepup_available {
        return Err((
            403,
            "Passkey confirmation already used; complete a fresh Passkey ceremony.".to_string(),
        ));
    }

    // Cross-worker atomic claim via DynamoDB conditional PutItem (`FORTSCAN-004`)
    let stepup_key = format!("USED_STEPUP#{}", sess.token_sha256);
    if let Err(e) = crate::dynamodb::claim_single_use_tombstone(&stepup_key, stored.expires_at_s) {
        if e == crate::dynamodb::ERR_CONDITIONAL_CHECK_FAILED {
            return Err((
                403,
                "Passkey confirmation already used; complete a fresh Passkey ceremony.".to_string(),
            ));
        }
        return Err((503, "unable to verify step-up single-use state".to_string()));
    }

    let exp = stored.expires_at_s.max(now_s.saturating_add(FRESH_PASSKEY_WINDOW_SECS));
    CONSUMED_STEPUP_SESSIONS.with(|cell| {
        let mut map = cell.borrow_mut();
        map.retain(|_, v| *v > now_s);
        if map.len() < MAX_CONSUMED_CACHE {
            map.insert(sess.token_sha256.clone(), exp);
        }
    });

    stored.oauth_stepup_available = false;
    db::put_json(TABLE_AUTH, &pk, None, &stored)
        .map_err(|e| (500, format!("failed to consume step-up session flag: {e}")))?;
    Ok(())
}

pub fn resolve_session(raw_token: &str) -> Option<(DevAccount, SessionRecord)> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() || !trimmed.starts_with("fs_sess_") {
        return None;
    }
    let now_s = db::now_epoch_s();
    let hash = sha256_hex(trimmed.as_bytes());
    let pk = format!("SESS#{hash}");
    let sess: SessionRecord = db::get_json(TABLE_AUTH, &pk, None, true).ok()??;
    if now_s >= sess.expires_at_s {
        let _ = db::delete_item(TABLE_AUTH, &pk, None);
        return None;
    }
    let acct = get_account(&sess.account_id).ok()??;
    Some((acct, sess))
}

pub fn revoke_session(raw_token: &str) {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return;
    }
    let hash = sha256_hex(trimmed.as_bytes());
    let _ = db::delete_item(TABLE_AUTH, &format!("SESS#{hash}"), None);
}

pub fn get_account(account_id: &str) -> Result<Option<DevAccount>, (u16, String)> {
    db::get_json(TABLE_AUTH, &format!("ACCT#{account_id}"), None, true)
        .map_err(|e| (500, format!("account lookup error: {e}")))
}

/// Lists all active keys for `account_id` (both persistent & temporary), lazily purging expired temp keys.
pub fn list_account_keys(account_id: &str) -> Result<Vec<ApiKeyRecord>, (u16, String)> {
    let now_s = db::now_epoch_s();
    let pk = format!("ACCTKEYS#{account_id}");
    let items: Vec<(Option<String>, ApiKeyRecord)> =
        db::query_json(TABLE_AUTH, &pk, None, Some(50), true)
            .map_err(|e| (500, format!("failed to list account API keys: {e}")))?;

    let mut active = Vec::new();
    for (_sk, rec) in items {
        if rec.revoked {
            let _ = db::delete_item(TABLE_AUTH, &pk, Some(&rec.key_id));
            let _ = db::delete_item(TABLE_AUTH, &format!("KEYHASH#{}", rec.key_sha256), None);
            continue;
        }
        if let Some(exp) = rec.expires_at_s {
            if now_s >= exp {
                let _ = db::delete_item(TABLE_AUTH, &pk, Some(&rec.key_id));
                let _ = db::delete_item(TABLE_AUTH, &format!("KEYHASH#{}", rec.key_sha256), None);
                continue;
            }
        }
        active.push(rec);
    }
    active.sort_by(|a, b| b.created_at_s.cmp(&a.created_at_s));
    Ok(active)
}

/// Creates a persistent Passkey-owned API key (`fs_live_...`), enforcing the strict 5-key per-account cap.
pub fn create_persistent_api_key(
    account_id: &str,
    label: Option<&str>,
    scopes: Option<Vec<String>>,
) -> Result<(String, ApiKeyRecord), (u16, String)> {
    let existing = list_account_keys(account_id)?;
    let persistent_count = existing
        .iter()
        .filter(|k| k.kind == ApiKeyKind::Persistent && !k.revoked)
        .count();
    if persistent_count >= MAX_PERSISTENT_API_KEYS {
        return Err((
            409,
            format!(
                "Maximum of {MAX_PERSISTENT_API_KEYS} active API keys per Passkey account reached. Revoke an existing key first."
            ),
        ));
    }

    let scopes = normalize_scopes(scopes, true)?;
    let now_s = db::now_epoch_s();
    let raw_key = format!("fs_live_{}", db::random_hex(24));
    let key_sha256 = sha256_hex(raw_key.as_bytes());
    let key_id = format!("fsk_{}", db::random_hex(6));
    let prefix = format!("{}...", &raw_key[..14]);
    let rec = ApiKeyRecord {
        key_id: key_id.clone(),
        key_sha256: key_sha256.clone(),
        prefix,
        account_id: account_id.to_string(),
        label: sanitize_label(label, "API Key"),
        scopes,
        kind: ApiKeyKind::Persistent,
        created_via: "passkey".to_string(),
        created_at_s: now_s,
        expires_at_s: None,
        revoked: false,
    };

    db::put_json(TABLE_AUTH, &format!("KEYHASH#{key_sha256}"), None, &rec)
        .map_err(|e| (500, format!("failed to store API key hash: {e}")))?;
    db::put_json(
        TABLE_AUTH,
        &format!("ACCTKEYS#{account_id}"),
        Some(&key_id),
        &rec,
    )
    .map_err(|e| (500, format!("failed to index API key on account: {e}")))?;

    Ok((raw_key, rec))
}

/// Creates a temporary revocable API key (`fs_tmp_...`) via MCP, enforcing:
/// - at most 2 active temporary keys per account
/// - TTL strictly between 60s and 1800s (30 minutes max)
/// - scopes attenuated to subset of caller's scopes
/// - bound to the exact same `account_id` rate-limit buckets.
pub fn create_temp_api_key(
    account_id: &str,
    label: Option<&str>,
    scopes: Option<Vec<String>>,
    ttl_seconds: Option<u64>,
    caller_scopes: &[String],
) -> Result<(String, ApiKeyRecord, usize), (u16, String)> {
    let ttl = ttl_seconds.unwrap_or(DEFAULT_TEMP_API_KEY_TTL_SECS);
    if ttl < MIN_TEMP_API_KEY_TTL_SECS || ttl > MAX_TEMP_API_KEY_TTL_SECS {
        return Err((
            400,
            format!(
                "ttl_seconds must be between {MIN_TEMP_API_KEY_TTL_SECS} and {MAX_TEMP_API_KEY_TTL_SECS} (max 30 minutes)."
            ),
        ));
    }

    let existing = list_account_keys(account_id)?;
    let active_temps: Vec<&ApiKeyRecord> = existing
        .iter()
        .filter(|k| k.kind == ApiKeyKind::Temporary && !k.revoked)
        .collect();
    if active_temps.len() >= MAX_TEMP_API_KEYS {
        let ids: Vec<&str> = active_temps.iter().map(|k| k.key_id.as_str()).collect();
        return Err((
            409,
            format!(
                "Account already has the maximum of {MAX_TEMP_API_KEYS} active temporary API keys ({}). Revoke one with `fortscan_revoke_temp_api_key` first.",
                ids.join(", ")
            ),
        ));
    }

    let requested_scopes = normalize_scopes(scopes, true)?;
    for req_scope in &requested_scopes {
        let allowed = caller_scopes
            .iter()
            .any(|cs| cs.eq_ignore_ascii_case(req_scope) || cs.eq_ignore_ascii_case("admin"));
        if !allowed {
            return Err((
                403,
                format!("caller lacks `{req_scope}` scope required for requested temporary key"),
            ));
        }
    }

    let now_s = db::now_epoch_s();
    let raw_key = format!("fs_tmp_{}", db::random_hex(24));
    let key_sha256 = sha256_hex(raw_key.as_bytes());
    let key_id = format!("fst_{}", db::random_hex(6));
    let prefix = format!("{}...", &raw_key[..13]);
    let rec = ApiKeyRecord {
        key_id: key_id.clone(),
        key_sha256: key_sha256.clone(),
        prefix,
        account_id: account_id.to_string(),
        label: sanitize_label(label, "MCP CLI deploy/verify"),
        scopes: requested_scopes,
        kind: ApiKeyKind::Temporary,
        created_via: "mcp".to_string(),
        created_at_s: now_s,
        expires_at_s: Some(now_s.saturating_add(ttl)),
        revoked: false,
    };

    db::put_json(TABLE_AUTH, &format!("KEYHASH#{key_sha256}"), None, &rec)
        .map_err(|e| (500, format!("failed to store temporary API key: {e}")))?;
    db::put_json(
        TABLE_AUTH,
        &format!("ACCTKEYS#{account_id}"),
        Some(&key_id),
        &rec,
    )
    .map_err(|e| (500, format!("failed to index temporary API key: {e}")))?;

    Ok((raw_key, rec, active_temps.len() + 1))
}

pub fn revoke_api_key(
    account_id: &str,
    key_id: &str,
    temp_only: bool,
) -> Result<ApiKeyRecord, (u16, String)> {
    let idx_pk = format!("ACCTKEYS#{account_id}");
    let rec: ApiKeyRecord = db::get_json(TABLE_AUTH, &idx_pk, Some(key_id), true)
        .map_err(|e| (500, format!("key lookup error: {e}")))?
        .ok_or_else(|| (404, format!("API key `{key_id}` not found for this account")))?;

    if temp_only && rec.kind != ApiKeyKind::Temporary {
        return Err((
            403,
            "MCP can only revoke temporary API keys; revoke persistent keys from /developers"
                .to_string(),
        ));
    }

    let _ = db::delete_item(TABLE_AUTH, &format!("KEYHASH#{}", rec.key_sha256), None);
    let _ = db::delete_item(TABLE_AUTH, &idx_pk, Some(key_id));
    Ok(rec)
}

pub fn lookup_api_key_by_hash(key_sha256: &str, now_s: u64) -> Option<ApiKeyRecord> {
    let pk = format!("KEYHASH#{key_sha256}");
    let rec: ApiKeyRecord = db::get_json(TABLE_AUTH, &pk, None, true).ok()??;
    if rec.revoked {
        let _ = db::delete_item(TABLE_AUTH, &pk, None);
        return None;
    }
    if let Some(exp) = rec.expires_at_s {
        if now_s >= exp {
            let _ = db::delete_item(TABLE_AUTH, &pk, None);
            let _ = db::delete_item(
                TABLE_AUTH,
                &format!("ACCTKEYS#{}", rec.account_id),
                Some(&rec.key_id),
            );
            return None;
        }
    }
    Some(rec)
}

pub fn lookup_mcp_token_by_hash(token_sha256: &str, now_s: u64) -> Option<McpTokenRecord> {
    let pk = format!("MCPTOK#{token_sha256}");
    let rec: McpTokenRecord = db::get_json(TABLE_AUTH, &pk, None, true).ok()??;
    if rec.revoked || now_s >= rec.expires_at_s {
        let _ = db::delete_item(TABLE_AUTH, &pk, None);
        let _ = db::delete_item(
            TABLE_AUTH,
            &format!("ACCTMCP#{}", rec.account_id),
            Some(&rec.token_id),
        );
        return None;
    }
    Some(rec)
}

pub fn list_account_mcp_tokens(account_id: &str) -> Result<Vec<McpTokenRecord>, (u16, String)> {
    let now_s = db::now_epoch_s();
    let pk = format!("ACCTMCP#{account_id}");
    let items: Vec<(Option<String>, McpTokenRecord)> =
        db::query_json(TABLE_AUTH, &pk, None, Some(100), true)
            .map_err(|e| (500, format!("failed to list MCP tokens: {e}")))?;

    let mut out = Vec::new();
    for (_sk, rec) in items {
        if rec.revoked || now_s >= rec.expires_at_s {
            let _ = db::delete_item(TABLE_AUTH, &pk, Some(&rec.token_id));
            let _ = db::delete_item(TABLE_AUTH, &format!("MCPTOK#{}", rec.token_sha256), None);
            continue;
        }
        out.push(rec);
    }
    out.sort_by(|a, b| b.created_at_s.cmp(&a.created_at_s));
    Ok(out)
}

pub fn revoke_mcp_token(account_id: &str, token_id: &str) -> Result<McpTokenRecord, (u16, String)> {
    let pk = format!("ACCTMCP#{account_id}");
    let rec: McpTokenRecord = db::get_json(TABLE_AUTH, &pk, Some(token_id), true)
        .map_err(|e| (500, format!("MCP token lookup error: {e}")))?
        .ok_or_else(|| (404, format!("MCP session `{token_id}` not found")))?;
    let _ = db::delete_item(TABLE_AUTH, &format!("MCPTOK#{}", rec.token_sha256), None);
    let _ = db::delete_item(TABLE_AUTH, &pk, Some(token_id));
    Ok(rec)
}

fn is_valid_local_origin(origin: &str, rp_id: &str) -> bool {
    let bare = format!("http://{rp_id}");
    if origin == bare {
        return true;
    }
    let with_colon = format!("http://{rp_id}:");
    let Some(port_str) = origin.strip_prefix(&with_colon) else {
        return false;
    };
    !port_str.is_empty()
        && port_str.len() <= 5
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

fn verify_client_data(
    client_data_bytes: &[u8],
    expected_type: &str,
    expected_challenge: &str,
    rp_id: &str,
) -> Result<(), String> {
    #[derive(Deserialize)]
    struct ClientData {
        #[serde(rename = "type")]
        kind: String,
        challenge: String,
        origin: String,
        #[serde(rename = "crossOrigin", default)]
        cross_origin: Option<bool>,
    }
    let cd: ClientData = serde_json::from_slice(client_data_bytes)
        .map_err(|e| format!("malformed clientDataJSON: {e}"))?;
    if cd.cross_origin == Some(true) {
        return Err("cross-origin WebAuthn ceremonies are disallowed".to_string());
    }
    if cd.kind != expected_type {
        return Err(format!(
            "unexpected clientData type '{}' (expected '{}')",
            cd.kind, expected_type
        ));
    }
    if !ct_eq(cd.challenge.as_bytes(), expected_challenge.as_bytes()) {
        return Err("WebAuthn challenge mismatch".to_string());
    }
    let origin_ok = if is_local_rp(rp_id) {
        is_valid_local_origin(&cd.origin, rp_id)
    } else {
        cd.origin == format!("https://{rp_id}")
    };
    if !origin_ok {
        return Err(format!(
            "disallowed WebAuthn origin '{}' for RP '{}'",
            cd.origin, rp_id
        ));
    }
    Ok(())
}

pub fn verify_passkey_signature(
    alg: i32,
    pubkey_hex: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let pk_bytes =
        hex::decode(pubkey_hex).map_err(|e| format!("invalid stored public key: {e}"))?;
    match alg {
        -7 => crate::p256_fast::verify_es256_der(&pk_bytes, message, signature),
        -8 => {
            let pk_arr: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| "invalid Ed25519 public key length".to_string())?;
            let sig_arr: [u8; 64] = signature
                .try_into()
                .map_err(|_| "invalid Ed25519 signature length".to_string())?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr)
                .map_err(|e| format!("invalid Ed25519 key: {e}"))?;
            let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
            vk.verify_strict(message, &sig)
                .map_err(|_| "Ed25519 passkey signature verification failed".to_string())
        }
        other => Err(format!("unsupported COSE algorithm {other}")),
    }
}

fn parse_attested_credential_data(
    auth_data: &[u8],
    rp_id: &str,
) -> Result<(Vec<u8>, i32, Vec<u8>, u32, bool), String> {
    if auth_data.len() < 55 {
        return Err("authData too short for attested credential data".to_string());
    }
    let expected_rp_hash = Sha256::digest(rp_id.as_bytes());
    if !ct_eq(&auth_data[..32], &expected_rp_hash) {
        return Err("authData RP ID hash mismatch".to_string());
    }
    if (auth_data[32] & 0x01) == 0 {
        return Err("UP (user presence) flag missing".to_string());
    }
    if (auth_data[32] & 0x40) == 0 {
        return Err("AT (attested credential data) flag missing".to_string());
    }
    let uv = (auth_data[32] & 0x04) != 0;
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_end = 55usize
        .checked_add(cred_len)
        .ok_or_else(|| "credential length overflow".to_string())?;
    if cred_len == 0 || auth_data.len() <= cred_end {
        return Err("authData truncated inside credentialId".to_string());
    }
    let cred_id = auth_data[55..cred_end].to_vec();
    let (alg, pubkey) = parse_cose_public_key(&auth_data[cred_end..])?;
    Ok((cred_id, alg, pubkey, sign_count, uv))
}

#[derive(Debug, Clone)]
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    #[allow(dead_code)]
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Other,
}

fn decode_cbor(data: &[u8], pos: &mut usize, depth: usize) -> Result<Cbor, String> {
    if data.len() > MAX_CBOR_BYTES {
        return Err("CBOR payload exceeds maximum allowed size".to_string());
    }
    if depth > MAX_CBOR_DEPTH {
        return Err("CBOR nesting depth limit exceeded".to_string());
    }
    if *pos >= data.len() {
        return Err("unexpected EOF in CBOR".to_string());
    }
    let head = data[*pos];
    *pos += 1;
    let major = head >> 5;
    let val = read_cbor_uint(data, pos, head & 0x1f)?;
    match major {
        0 => {
            let n = i64::try_from(val).map_err(|_| "CBOR positive integer overflow".to_string())?;
            Ok(Cbor::Int(n))
        }
        1 => {
            let n = i64::try_from(val).map_err(|_| "CBOR negative integer overflow".to_string())?;
            Ok(Cbor::Int(
                (-1i64)
                    .checked_sub(n)
                    .ok_or_else(|| "CBOR negative integer overflow".to_string())?,
            ))
        }
        2 => {
            let n = usize::try_from(val).map_err(|_| "CBOR bstr length overflow".to_string())?;
            if n > MAX_CBOR_BYTES {
                return Err("CBOR bstr exceeds size limit".to_string());
            }
            let end = pos
                .checked_add(n)
                .ok_or_else(|| "CBOR bstr offset overflow".to_string())?;
            if end > data.len() {
                return Err("CBOR bstr truncated".to_string());
            }
            let out = data[*pos..end].to_vec();
            *pos = end;
            Ok(Cbor::Bytes(out))
        }
        3 => {
            let n = usize::try_from(val).map_err(|_| "CBOR tstr length overflow".to_string())?;
            if n > MAX_CBOR_BYTES {
                return Err("CBOR tstr exceeds size limit".to_string());
            }
            let end = pos
                .checked_add(n)
                .ok_or_else(|| "CBOR tstr offset overflow".to_string())?;
            if end > data.len() {
                return Err("CBOR tstr truncated".to_string());
            }
            let out = std::str::from_utf8(&data[*pos..end])
                .map_err(|e| format!("invalid UTF-8 in CBOR text: {e}"))?
                .to_string();
            *pos = end;
            Ok(Cbor::Text(out))
        }
        4 => {
            if val > MAX_CBOR_ITEMS as u64 {
                return Err("CBOR array item limit exceeded".to_string());
            }
            let n = val as usize;
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(decode_cbor(data, pos, depth + 1)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            if val > MAX_CBOR_ITEMS as u64 {
                return Err("CBOR map entry limit exceeded".to_string());
            }
            let n = val as usize;
            let mut pairs = Vec::with_capacity(n);
            for _ in 0..n {
                let k = decode_cbor(data, pos, depth + 1)?;
                let v = decode_cbor(data, pos, depth + 1)?;
                pairs.push((k, v));
            }
            Ok(Cbor::Map(pairs))
        }
        6 => decode_cbor(data, pos, depth + 1),
        7 => Ok(Cbor::Other),
        _ => Err("invalid CBOR major type".to_string()),
    }
}

fn read_cbor_uint(data: &[u8], pos: &mut usize, ai: u8) -> Result<u64, String> {
    match ai {
        0..=23 => Ok(ai as u64),
        24 => {
            let b = *data.get(*pos).ok_or_else(|| "CBOR eof".to_string())?;
            *pos += 1;
            Ok(b as u64)
        }
        25 => {
            let end = pos.checked_add(2).ok_or_else(|| "CBOR eof".to_string())?;
            if end > data.len() {
                return Err("CBOR eof".to_string());
            }
            let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos = end;
            Ok(v)
        }
        26 => {
            let end = pos.checked_add(4).ok_or_else(|| "CBOR eof".to_string())?;
            if end > data.len() {
                return Err("CBOR eof".to_string());
            }
            let v = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]])
                as u64;
            *pos = end;
            Ok(v)
        }
        27 => {
            let end = pos.checked_add(8).ok_or_else(|| "CBOR eof".to_string())?;
            if end > data.len() {
                return Err("CBOR eof".to_string());
            }
            let v = u64::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
                data[*pos + 4],
                data[*pos + 5],
                data[*pos + 6],
                data[*pos + 7],
            ]);
            *pos = end;
            Ok(v)
        }
        _ => Err(format!("unsupported CBOR additional info {ai}")),
    }
}

fn extract_auth_data_from_attestation(att_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0;
    let Cbor::Map(pairs) = decode_cbor(att_bytes, &mut pos, 0)? else {
        return Err("attestationObject is not a CBOR map".to_string());
    };
    for (k, v) in pairs {
        if let (Cbor::Text(key), Cbor::Bytes(b)) = (k, v) {
            if key == "authData" {
                return Ok(b);
            }
        }
    }
    Err("attestationObject missing authData field".to_string())
}

fn parse_cose_public_key(cose_bytes: &[u8]) -> Result<(i32, Vec<u8>), String> {
    let mut pos = 0;
    let Cbor::Map(pairs) = decode_cbor(cose_bytes, &mut pos, 0)? else {
        return Err("COSE key is not a CBOR map".to_string());
    };
    let mut kty: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut crv: Option<i64> = None;
    let mut x: Option<Vec<u8>> = None;
    let mut y: Option<Vec<u8>> = None;
    for (k, v) in pairs {
        if let Cbor::Int(key) = k {
            match (key, v) {
                (1, Cbor::Int(n)) => kty = Some(n),
                (3, Cbor::Int(n)) => alg = Some(n),
                (-1, Cbor::Int(n)) => crv = Some(n),
                (-2, Cbor::Bytes(b)) => x = Some(b),
                (-3, Cbor::Bytes(b)) => y = Some(b),
                _ => {}
            }
        }
    }
    match (kty, alg, crv) {
        (Some(2), Some(-7), Some(1)) => {
            let xb = x.ok_or_else(|| "COSE ES256 key missing x".to_string())?;
            let yb = y.ok_or_else(|| "COSE ES256 key missing y".to_string())?;
            if xb.len() != 32 || yb.len() != 32 {
                return Err("COSE P-256 coordinates must be 32 bytes each".to_string());
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&xb);
            sec1.extend_from_slice(&yb);
            crate::p256_fast::validate_sec1_public_key(&sec1)?;
            Ok((-7, sec1))
        }
        (Some(1), Some(-8), Some(6)) => {
            let xb = x.ok_or_else(|| "COSE Ed25519 key missing x".to_string())?;
            let pk_arr: [u8; 32] = xb
                .as_slice()
                .try_into()
                .map_err(|_| "COSE Ed25519 public key must be 32 bytes".to_string())?;
            ed25519_dalek::VerifyingKey::from_bytes(&pk_arr)
                .map_err(|e| format!("invalid COSE Ed25519 public key: {e}"))?;
            Ok((-8, xb))
        }
        other => Err(format!("unsupported or mismatched COSE key (kty/alg/crv): {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_rejects_deep_nesting_and_length_overflow_dos() {
        // 2,000 nested 1-element CBOR arrays (0x81) must fail depth check cleanly without stack overflow (FORTSCAN-010)
        let deep = vec![0x81u8; 2000];
        let mut pos = 0;
        assert!(decode_cbor(&deep, &mut pos, 0).is_err());

        // Huge bstr length 0xffffffff (u32::MAX) and 2^32 (0x1_0000_0000) must fail without wraparound
        let huge_u32 = [0x5au8, 0xff, 0xff, 0xff, 0xff, 0x00];
        let mut pos2 = 0;
        assert!(decode_cbor(&huge_u32, &mut pos2, 0).is_err());

        let huge_u64 = [0x5bu8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xaa];
        let mut pos3 = 0;
        assert!(decode_cbor(&huge_u64, &mut pos3, 0).is_err());

        // Huge map count (> MAX_CBOR_ITEMS) must reject immediately
        let huge_map = [0xbbu8, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff];
        let mut pos4 = 0;
        assert!(decode_cbor(&huge_map, &mut pos4, 0).is_err());
    }

    #[test]
    fn local_origin_validation_blocks_localhost_subdomain_trick() {
        assert!(is_valid_local_origin("http://localhost", "localhost"));
        assert!(is_valid_local_origin("http://localhost:5173", "localhost"));
        assert!(!is_valid_local_origin("http://localhost:evil.com", "localhost"));
        assert!(!is_valid_local_origin("http://localhost:0", "localhost"));
        assert!(!is_valid_local_origin("http://localhost:99999", "localhost"));
        assert!(!is_valid_local_origin("http://localhost.evil.com", "localhost"));
        assert!(!is_valid_local_origin("https://localhost:5173", "localhost"));
    }

    #[test]
    fn cose_key_parser_requires_matching_crv_and_on_curve_point() {
        // Build COSE map with kty=2, alg=-7, crv=2 (WRONG curve, P-384 instead of P-256)
        let mut bad_crv = vec![0xa5u8]; // 5-pair map
        bad_crv.extend_from_slice(&[0x01, 0x02]); // 1: 2 (EC2)
        bad_crv.extend_from_slice(&[0x03, 0x26]); // 3: -7 (ES256)
        bad_crv.extend_from_slice(&[0x20, 0x02]); // -1: 2 (wrong crv!)
        bad_crv.extend_from_slice(&[0x21, 0x58, 0x20]);
        bad_crv.extend_from_slice(&hex::decode("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296").unwrap());
        bad_crv.extend_from_slice(&[0x22, 0x58, 0x20]);
        bad_crv.extend_from_slice(&hex::decode("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5").unwrap());
        assert!(parse_cose_public_key(&bad_crv).is_err());

        // Fix crv=1 (P-256) with valid generator G -> succeeds
        let mut ok_p256 = bad_crv.clone();
        ok_p256[6] = 0x01;
        assert!(parse_cose_public_key(&ok_p256).is_ok());

        // Corrupt y coordinate -> off-curve point rejected at registration time
        let mut off_curve = ok_p256.clone();
        *off_curve.last_mut().unwrap() ^= 1;
        assert!(parse_cose_public_key(&off_curve).is_err());
    }

    #[test]
    fn sign_count_clone_reset_and_atomic_challenge_replay_fail() {
        let _env_guard = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Test challenge single-use
        let ch_val = begin_login("fortscan.grexie.com", Some("oauth_approve")).unwrap();
        let ch = ch_val["challenge"].as_str().unwrap().to_string();
        assert_eq!(ch_val["userVerification"], "required");
        assert!(consume_challenge(&ch).is_ok());
        assert!(consume_challenge(&ch).is_err());

        // Test sign_count 5 -> 0 clone reset rejection in finish_login
        let ch2 = begin_login("fortscan.grexie.com", None).unwrap()["challenge"]
            .as_str()
            .unwrap()
            .to_string();
        let cred_id = "cred_clone_test";
        db::put_json(
            TABLE_AUTH,
            &format!("CRED#{cred_id}"),
            None,
            &PasskeyCredential {
                credential_id: cred_id.to_string(),
                account_id: "acct_clone".to_string(),
                rp_id: "fortscan.grexie.com".to_string(),
                alg: -8,
                public_key_hex: hex::encode([0u8; 32]),
                sign_count: 5,
                label: "test".to_string(),
                created_at_s: 1,
            },
        )
        .unwrap();
        let cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": ch2,
            "origin": "https://fortscan.grexie.com"
        });
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(b"fortscan.grexie.com"));
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&0u32.to_be_bytes()); // sign_count reset 5 -> 0!
        let err = finish_login(
            "fortscan.grexie.com",
            LoginVerifyReq {
                challenge: ch2,
                id: cred_id.to_string(),
                client_data_json: B64U.encode(cd.to_string()),
                authenticator_data: B64U.encode(&auth_data),
                signature: B64U.encode([0u8; 64]),
            },
        )
        .err()
        .expect("5 -> 0 sign_count reset must be rejected");
        assert_eq!(err.0, 401);
        assert!(err.1.contains("sign_count"));
    }

    #[test]
    fn session_cookie_uses_host_prefix_and_samesite_strict_on_https() {
        let https_cookie = build_session_set_cookie("fs_sess_abc", "fortscan.grexie.com");
        assert!(https_cookie.starts_with("__Host-fortscan_session=fs_sess_abc;"));
        assert!(https_cookie.contains("SameSite=Strict"));
        assert!(https_cookie.contains("HttpOnly"));
        assert!(https_cookie.contains("Secure"));
        assert!(https_cookie.contains("Path=/"));

        let local_cookie = build_session_set_cookie("fs_sess_abc", "localhost");
        assert!(local_cookie.starts_with("fortscan_session=fs_sess_abc;"));
        assert!(local_cookie.contains("SameSite=Strict"));
        assert!(!local_cookie.contains("Secure"));
    }

    #[test]
    fn registration_enforces_uv_supports_oauth_approve_and_resists_bogus_challenge_eviction() {
        let _env_guard = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Helper to build a minimal valid CBOR attestationObject (`{"authData": <bytes>}`)
        let build_att = |rp_id: &str, flags: u8, cred_id: &[u8]| -> String {
            let mut cose_p256 = vec![0xa5u8];
            cose_p256.extend_from_slice(&[0x01, 0x02]); // kty: EC2
            cose_p256.extend_from_slice(&[0x03, 0x26]); // alg: ES256 (-7)
            cose_p256.extend_from_slice(&[0x20, 0x01]); // crv: P-256 (1)
            cose_p256.extend_from_slice(&[0x21, 0x58, 0x20]);
            cose_p256.extend_from_slice(
                &hex::decode("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
                    .unwrap(),
            );
            cose_p256.extend_from_slice(&[0x22, 0x58, 0x20]);
            cose_p256.extend_from_slice(
                &hex::decode("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
                    .unwrap(),
            );

            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
            auth_data.push(flags); // UP(0x01) | UV(0x04) | AT(0x40)
            auth_data.extend_from_slice(&1u32.to_be_bytes()); // sign_count
            auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
            auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
            auth_data.extend_from_slice(cred_id);
            auth_data.extend_from_slice(&cose_p256);

            let mut cbor = vec![0xa1u8]; // 1-entry map
            cbor.push(0x68); // tstr(8) "authData"
            cbor.extend_from_slice(b"authData");
            cbor.push(0x58); // bstr(u8 len)
            cbor.push(auth_data.len() as u8);
            cbor.extend_from_slice(&auth_data);
            B64U.encode(&cbor)
        };

        let rp_id = "fortscan.grexie.com";

        // 1. Registration with UV=false (0x41 = UP|AT, no UV) MUST be rejected with 403 (`FORTSCAN-010`)
        let reg1 = begin_register(
            rp_id,
            RegisterOptionsReq {
                handle: Some("no-uv-user".into()),
                purpose: Some("oauth_approve".into()),
            },
        )
        .unwrap();
        let ch1 = reg1["challenge"].as_str().unwrap().to_string();
        let cd1 = serde_json::json!({
            "type": "webauthn.create",
            "challenge": ch1,
            "origin": "https://fortscan.grexie.com"
        });
        let err_uv = finish_register(
            rp_id,
            RegisterVerifyReq {
                challenge: ch1,
                id: B64U.encode(b"cred_no_uv_01"),
                client_data_json: B64U.encode(cd1.to_string()),
                attestation_object: build_att(rp_id, 0x41, b"cred_no_uv_01"),
                label: None,
            },
        )
        .err()
        .expect("registration without UV must fail");
        assert_eq!(err_uv.0, 403);

        // 2. Registration with UV=true (0x45 = UP|UV|AT) & purpose="oauth_approve" enables one-time OAuth approval (`FORTSCAN-004`)
        let reg2 = begin_register(
            rp_id,
            RegisterOptionsReq {
                handle: Some("oauth-new-user".into()),
                purpose: Some("oauth_approve".into()),
            },
        )
        .unwrap();
        let ch2 = reg2["challenge"].as_str().unwrap().to_string();
        let cd2 = serde_json::json!({
            "type": "webauthn.create",
            "challenge": ch2,
            "origin": "https://fortscan.grexie.com"
        });
        let ok_reg = finish_register(
            rp_id,
            RegisterVerifyReq {
                challenge: ch2.clone(),
                id: B64U.encode(b"cred_oauth_reg_01"),
                client_data_json: B64U.encode(cd2.to_string()),
                attestation_object: build_att(rp_id, 0x45, b"cred_oauth_reg_01"),
                label: None,
            },
        )
        .expect("UV registration with oauth_approve must succeed");
        assert!(ok_reg.session.user_verified);
        assert!(ok_reg.session.oauth_stepup_available);
        assert!(consume_oauth_stepup(&ok_reg.session).is_ok());
        assert!(consume_oauth_stepup(&ok_reg.session).is_err());

        // 3. Spamming 5,000 bogus challenges MUST NOT evict the consumed challenge `ch2`!
        for i in 0..5000 {
            let _ = consume_challenge(&format!("bogus_spam_challenge_{i}"));
        }
        assert!(
            consume_challenge(&ch2).is_err(),
            "bogus spam must never flush consumed challenge tombstones"
        );

        // 4. RP ID allowlist aligns to .com & .solid.grexie.com (never .dev)
        assert_eq!(resolve_rp_id(Some("fortscan.solid.grexie.com")), "fortscan.solid.grexie.com");
        assert_eq!(resolve_rp_id(Some("fortscan.grexie.dev")), "fortscan.grexie.com");
    }

    #[test]
    fn finish_login_enforces_uv_unconditionally_and_rejects_cross_origin() {
        let _env_guard = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rp_id = "fortscan.grexie.com";
        let cred_id = "cred_uv_login_test";
        // Valid NIST P-256 generator G as SEC1 uncompressed point (0x04 || Gx || Gy)
        let gx_gy = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        db::put_json(
            TABLE_AUTH,
            &format!("CRED#{cred_id}"),
            None,
            &PasskeyCredential {
                credential_id: cred_id.to_string(),
                account_id: "acct_uv_test".to_string(),
                rp_id: rp_id.to_string(),
                alg: -7,
                public_key_hex: gx_gy.to_string(),
                sign_count: 1,
                label: "uv-test".to_string(),
                created_at_s: 1,
            },
        )
        .unwrap();

        // 1. Login with flags = 0x01 (UP=1, UV=0) for standard purpose = "login" MUST fail 401 (`FORTSCAN-002`)
        let ch = begin_login(rp_id, Some("login")).unwrap()["challenge"]
            .as_str()
            .unwrap()
            .to_string();
        let cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": ch,
            "origin": "https://fortscan.grexie.com"
        });
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(0x01); // UP=1, UV=0
        auth_data.extend_from_slice(&2u32.to_be_bytes());
        let err_no_uv = finish_login(
            rp_id,
            LoginVerifyReq {
                challenge: ch,
                id: cred_id.to_string(),
                client_data_json: B64U.encode(cd.to_string()),
                authenticator_data: B64U.encode(&auth_data),
                signature: B64U.encode([0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]),
            },
        )
        .err()
        .expect("standard login without UV must be rejected");
        assert_eq!(err_no_uv.0, 401);
        assert!(err_no_uv.1.contains("UV"));

        // 2. crossOrigin: true MUST be rejected in verify_client_data and finish_login (`FORTSCAN-002`)
        let ch_co = begin_login(rp_id, Some("login")).unwrap()["challenge"]
            .as_str()
            .unwrap()
            .to_string();
        let cd_co = serde_json::json!({
            "type": "webauthn.get",
            "challenge": ch_co,
            "origin": "https://fortscan.grexie.com",
            "crossOrigin": true
        });
        assert!(verify_client_data(
            cd_co.to_string().as_bytes(),
            "webauthn.get",
            &ch_co,
            rp_id
        )
        .is_err());

        let mut auth_data_uv = Vec::new();
        auth_data_uv.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data_uv.push(0x05); // UP=1, UV=1
        auth_data_uv.extend_from_slice(&2u32.to_be_bytes());
        let err_co = finish_login(
            rp_id,
            LoginVerifyReq {
                challenge: ch_co,
                id: cred_id.to_string(),
                client_data_json: B64U.encode(cd_co.to_string()),
                authenticator_data: B64U.encode(&auth_data_uv),
                signature: B64U.encode([0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]),
            },
        )
        .err()
        .expect("crossOrigin=true must be rejected");
        assert_eq!(err_co.0, 400);
        assert!(err_co.1.contains("cross-origin"));
    }
}
