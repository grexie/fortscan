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

pub const MAX_PERSISTENT_API_KEYS: usize = 5;
pub const MAX_TEMP_API_KEYS: usize = 2;
pub const MIN_TEMP_API_KEY_TTL_SECS: u64 = 60;
pub const MAX_TEMP_API_KEY_TTL_SECS: u64 = 1800; // 30 minutes hard cap
pub const DEFAULT_TEMP_API_KEY_TTL_SECS: u64 = 900; // 15 minutes
pub const CHALLENGE_TTL_SECS: u64 = 300;
pub const SESSION_TTL_SECS: u64 = 7 * 86_400;
pub const FRESH_PASSKEY_WINDOW_SECS: u64 = 300;
pub const SESSION_COOKIE_NAME: &str = "fortscan_session";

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
    pub expires_at_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub token_sha256: String,
    pub account_id: String,
    pub created_at_s: u64,
    pub last_passkey_auth_at_s: u64,
    pub expires_at_s: u64,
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

#[derive(Debug, Deserialize)]
pub struct RegisterOptionsReq {
    #[serde(default)]
    pub handle: Option<String>,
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
            // Strip port (safe for IPv4 / DNS hostnames)
            if let Some((hostname, port)) = trimmed.split_once(':') {
                let numeric = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
                (hostname.to_string(), numeric)
            } else {
                (trimmed, false)
            }
        })
        .unwrap_or_default();

    if matches!(host_only.as_str(), "fortscan.grexie.com" | "fortscan.grexie.dev") {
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

pub fn normalize_scopes(raw: Option<Vec<String>>, default_verify: bool) -> Result<Vec<String>, (u16, String)> {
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
        if lower == "verify" {
            if !out.iter().any(|x| x == "verify") {
                out.push("verify".to_string());
            }
        } else {
            return Err((
                400,
                format!("unsupported scope `{lower}` (allowed: `read`, `verify`)"),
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

pub fn build_session_set_cookie(session_token: &str, rp_id: &str) -> String {
    let secure = if is_local_rp(rp_id) { "" } else { "; Secure" };
    format!(
        "{SESSION_COOKIE_NAME}={session_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}{secure}"
    )
}

pub fn build_clear_session_cookie(rp_id: &str) -> String {
    let secure = if is_local_rp(rp_id) { "" } else { "; Secure" };
    format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}")
}

/// Step 1 of Passkey registration: generates 32-byte challenge persisted in `solid:db`.
pub fn begin_register(
    rp_id: &str,
    req: RegisterOptionsReq,
) -> Result<serde_json::Value, (u16, String)> {
    let now_s = db::now_epoch_s();
    let challenge = random_b64u(32);
    let account_id = format!("acct_{}", db::random_hex(10));
    let handle = sanitize_handle(req.handle.as_deref());

    let pending = PendingChallenge {
        kind: "register".to_string(),
        rp_id: rp_id.to_string(),
        handle: Some(handle.clone()),
        user_id: Some(account_id.clone()),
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
            "userVerification": "preferred"
        }
    }))
}

/// Step 2 of Passkey registration: validates clientDataJSON + CBOR attestationObject.
pub fn finish_register(
    rp_id: &str,
    req: RegisterVerifyReq,
) -> Result<PasskeyAuthSuccess, (u16, String)> {
    let now_s = db::now_epoch_s();
    let ch_pk = format!("CH#{}", req.challenge);
    let pending: PendingChallenge = db::get_json(TABLE_AUTH, &ch_pk, None, true)
        .map_err(|e| (500, format!("challenge lookup error: {e}")))?
        .ok_or_else(|| (400, "invalid or expired WebAuthn challenge".to_string()))?;
    let _ = db::delete_item(TABLE_AUTH, &ch_pk, None);

    if pending.kind != "register" || pending.rp_id != rp_id || now_s > pending.expires_at_s {
        return Err((400, "invalid or expired WebAuthn registration challenge".to_string()));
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
    let (cred_id_bytes, alg, pubkey_bytes, sign_count) =
        parse_attested_credential_data(&auth_data, rp_id).map_err(|e| (400, e))?;

    let cred_id_b64u = B64U.encode(&cred_id_bytes);
    if !req.id.is_empty() && req.id != cred_id_b64u {
        return Err((400, "credential ID mismatch between response and authData".to_string()));
    }

    // Prevent overwriting an already-registered credential ID
    let cred_pk = format!("CRED#{cred_id_b64u}");
    if let Ok(Some(_)) = db::get_raw(TABLE_AUTH, &cred_pk, None, true) {
        return Err((409, "this passkey credential is already registered; sign in instead".to_string()));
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

    let (session_token, session) = create_session(&account_id, now_s)?;
    Ok(PasskeyAuthSuccess {
        account,
        session_token,
        session,
        credential: cred,
    })
}

/// Step 1 of Passkey sign-in: discoverable resident key (zero email/username required).
pub fn begin_login(rp_id: &str) -> Result<serde_json::Value, (u16, String)> {
    let now_s = db::now_epoch_s();
    let challenge = random_b64u(32);
    let pending = PendingChallenge {
        kind: "login".to_string(),
        rp_id: rp_id.to_string(),
        handle: None,
        user_id: None,
        expires_at_s: now_s.saturating_add(CHALLENGE_TTL_SECS),
    };
    db::put_json(TABLE_AUTH, &format!("CH#{challenge}"), None, &pending)
        .map_err(|e| (500, format!("failed to persist login challenge: {e}")))?;

    Ok(serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id,
        "timeout": 120000,
        "userVerification": "preferred",
        "allowCredentials": []
    }))
}

/// Step 2 of Passkey sign-in: verifies WebAuthn P-256 ES256 / Ed25519 signature & sign_count.
pub fn finish_login(
    rp_id: &str,
    req: LoginVerifyReq,
) -> Result<PasskeyAuthSuccess, (u16, String)> {
    let now_s = db::now_epoch_s();
    let ch_pk = format!("CH#{}", req.challenge);
    let pending: PendingChallenge = db::get_json(TABLE_AUTH, &ch_pk, None, true)
        .map_err(|e| (500, format!("challenge lookup error: {e}")))?
        .ok_or_else(|| (400, "invalid or expired WebAuthn challenge".to_string()))?;
    let _ = db::delete_item(TABLE_AUTH, &ch_pk, None);

    if pending.kind != "login" || pending.rp_id != rp_id || now_s > pending.expires_at_s {
        return Err((400, "invalid or expired WebAuthn login challenge".to_string()));
    }

    let cred_pk = format!("CRED#{}", req.id);
    let mut cred: PasskeyCredential = db::get_json(TABLE_AUTH, &cred_pk, None, true)
        .map_err(|e| (500, format!("credential lookup error: {e}")))?
        .ok_or_else(|| (401, "unknown passkey credential — register a Fortscan passkey first".to_string()))?;

    if cred.rp_id != rp_id {
        return Err((401, "passkey belongs to a different domain RP ID".to_string()));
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
    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if cred.sign_count > 0 && new_sign_count > 0 && new_sign_count <= cred.sign_count {
        return Err((401, "passkey sign_count did not advance".to_string()));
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

    if new_sign_count != cred.sign_count {
        cred.sign_count = new_sign_count;
        let _ = db::put_json(TABLE_AUTH, &cred_pk, None, &cred);
    }

    let account = get_account(&cred.account_id)?
        .ok_or_else(|| (404, "developer account not found".to_string()))?;

    let (session_token, session) = create_session(&account.account_id, now_s)?;
    Ok(PasskeyAuthSuccess {
        account,
        session_token,
        session,
        credential: cred,
    })
}

pub fn create_session(account_id: &str, now_s: u64) -> Result<(String, SessionRecord), (u16, String)> {
    let raw_token = format!("fs_sess_{}", db::random_hex(24));
    let token_sha256 = sha256_hex(raw_token.as_bytes());
    let rec = SessionRecord {
        token_sha256: token_sha256.clone(),
        account_id: account_id.to_string(),
        created_at_s: now_s,
        last_passkey_auth_at_s: now_s,
        expires_at_s: now_s.saturating_add(SESSION_TTL_SECS),
    };
    db::put_json(TABLE_AUTH, &format!("SESS#{token_sha256}"), None, &rec)
        .map_err(|e| (500, format!("failed to persist session: {e}")))?;
    Ok((raw_token, rec))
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
    let items: Vec<(Option<String>, ApiKeyRecord)> = db::query_json(TABLE_AUTH, &pk, None, Some(50), true)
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
        db::query_json(TABLE_AUTH, &pk, None, Some(50), true)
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
    }
    let cd: ClientData =
        serde_json::from_slice(client_data_bytes).map_err(|e| format!("malformed clientDataJSON: {e}"))?;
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
        cd.origin == format!("http://{rp_id}")
            || cd.origin.starts_with(&format!("http://{rp_id}:"))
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
    let pk_bytes = hex::decode(pubkey_hex).map_err(|e| format!("invalid stored public key: {e}"))?;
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
) -> Result<(Vec<u8>, i32, Vec<u8>, u32), String> {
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
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_end = 55 + cred_len;
    if auth_data.len() <= cred_end {
        return Err("authData truncated inside credentialId".to_string());
    }
    let cred_id = auth_data[55..cred_end].to_vec();
    let (alg, pubkey) = parse_cose_public_key(&auth_data[cred_end..])?;
    Ok((cred_id, alg, pubkey, sign_count))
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

fn decode_cbor(data: &[u8], pos: &mut usize) -> Result<Cbor, String> {
    if *pos >= data.len() {
        return Err("unexpected EOF in CBOR".to_string());
    }
    let head = data[*pos];
    *pos += 1;
    let major = head >> 5;
    let val = read_cbor_uint(data, pos, head & 0x1f)?;
    match major {
        0 => Ok(Cbor::Int(val as i64)),
        1 => Ok(Cbor::Int(-1 - (val as i64))),
        2 => {
            let n = val as usize;
            if *pos + n > data.len() {
                return Err("CBOR bstr truncated".to_string());
            }
            let out = data[*pos..*pos + n].to_vec();
            *pos += n;
            Ok(Cbor::Bytes(out))
        }
        3 => {
            let n = val as usize;
            if *pos + n > data.len() {
                return Err("CBOR tstr truncated".to_string());
            }
            let out = std::str::from_utf8(&data[*pos..*pos + n])
                .map_err(|e| format!("invalid UTF-8 in CBOR text: {e}"))?
                .to_string();
            *pos += n;
            Ok(Cbor::Text(out))
        }
        4 => {
            let n = (val as usize).min(256);
            let mut items = Vec::with_capacity(n);
            for _ in 0..val {
                items.push(decode_cbor(data, pos)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            let n = (val as usize).min(256);
            let mut pairs = Vec::with_capacity(n);
            for _ in 0..val {
                let k = decode_cbor(data, pos)?;
                let v = decode_cbor(data, pos)?;
                pairs.push((k, v));
            }
            Ok(Cbor::Map(pairs))
        }
        6 => decode_cbor(data, pos),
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
            if *pos + 2 > data.len() {
                return Err("CBOR eof".to_string());
            }
            let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos += 2;
            Ok(v)
        }
        26 => {
            if *pos + 4 > data.len() {
                return Err("CBOR eof".to_string());
            }
            let v = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]])
                as u64;
            *pos += 4;
            Ok(v)
        }
        27 => {
            if *pos + 8 > data.len() {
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
            *pos += 8;
            Ok(v)
        }
        _ => Err(format!("unsupported CBOR additional info {ai}")),
    }
}

fn extract_auth_data_from_attestation(att_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0;
    let Cbor::Map(pairs) = decode_cbor(att_bytes, &mut pos)? else {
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
    let Cbor::Map(pairs) = decode_cbor(cose_bytes, &mut pos)? else {
        return Err("COSE key is not a CBOR map".to_string());
    };
    let mut kty: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut x: Option<Vec<u8>> = None;
    let mut y: Option<Vec<u8>> = None;
    for (k, v) in pairs {
        if let Cbor::Int(key) = k {
            match (key, v) {
                (1, Cbor::Int(n)) => kty = Some(n),
                (3, Cbor::Int(n)) => alg = Some(n),
                (-2, Cbor::Bytes(b)) => x = Some(b),
                (-3, Cbor::Bytes(b)) => y = Some(b),
                _ => {}
            }
        }
    }
    match (kty, alg) {
        (Some(2), Some(-7)) => {
            let xb = x.ok_or_else(|| "COSE ES256 key missing x".to_string())?;
            let yb = y.ok_or_else(|| "COSE ES256 key missing y".to_string())?;
            if xb.len() != 32 || yb.len() != 32 {
                return Err("COSE P-256 coordinates must be 32 bytes each".to_string());
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&xb);
            sec1.extend_from_slice(&yb);
            Ok((-7, sec1))
        }
        (Some(1), Some(-8)) => {
            let xb = x.ok_or_else(|| "COSE Ed25519 key missing x".to_string())?;
            if xb.len() != 32 {
                return Err("COSE Ed25519 public key must be 32 bytes".to_string());
            }
            Ok((-8, xb))
        }
        other => Err(format!("unsupported COSE key type/alg: {other:?}")),
    }
}
