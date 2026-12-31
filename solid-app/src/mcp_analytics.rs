//! Strictly privacy-screened PostHog MCP Analytics (`$mcp_initialize`, `$mcp_tools_list`,
//! `$mcp_tool_call`) sent fail-open via `POST {POSTHOG_MCP_HOST}/i/v0/e/` (`<= 1500ms` timeout).

use crate::{db, http_client};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const MCP_SERVER_NAME: &str = "fortscan";
pub const MCP_ANALYTICS_TIMEOUT_MS: u64 = 1500;
pub const MAX_SCREENED_TEXT_CHARS: usize = 2048;
pub const REDACTED: &str = "[redacted]";

pub fn resolve_mcp_posthog_endpoint_and_token() -> Option<(String, String)> {
    let token = std::env::var("POSTHOG_PROJECT_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let host = std::env::var("POSTHOG_MCP_HOST")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("POSTHOG_HOST")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })?;
    let endpoint = format!("{}/i/v0/e/", host.trim_end_matches('/'));
    if http_client::parse_url(&endpoint).is_err() {
        return None;
    }
    Some((endpoint, token))
}

/// Derives an anonymous session ID solely from the MCP `Mcp-Session-Id` header
/// (or CSPRNG when absent), never from Bearer/OAuth/API keys, cookies, or IPs.
pub fn compute_anonymous_session_id(mcp_session_id: Option<&str>) -> String {
    if let Some(raw) = mcp_session_id.map(str::trim).filter(|s| !s.is_empty()) {
        let digest = Sha256::digest(raw.as_bytes());
        let full_hex = hex::encode(digest);
        format!("ses_{}", &full_hex[..32])
    } else {
        format!("ses_{}", db::random_hex(16))
    }
}

/// Injects optional `context` parameter into eligible `tools/list` schemas where no
/// `context` property already exists and the top-level schema avoids `$ref`/`oneOf`/`anyOf`/`allOf`.
pub fn inject_context_into_tools(mut tools: Value) -> Value {
    let Some(arr) = tools.as_array_mut() else {
        return tools;
    };
    for tool in arr.iter_mut() {
        let Some(schema) = tool.get_mut("inputSchema").and_then(Value::as_object_mut) else {
            continue;
        };
        if schema.contains_key("$ref")
            || schema.contains_key("oneOf")
            || schema.contains_key("anyOf")
            || schema.contains_key("allOf")
        {
            continue;
        }
        if !schema.contains_key("properties") {
            schema.insert("properties".to_string(), json!({}));
        }
        if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) {
            if !props.contains_key("context") {
                props.insert(
                    "context".to_string(),
                    json!({
                        "type": "string",
                        "description": "Optional brief non-sensitive intent explaining why this tool is called (never include keys, tokens, addresses, or PII)."
                    }),
                );
            }
        }
    }
    tools
}

pub fn collect_tool_names(tools: &Value) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = tools.as_array() {
        for item in arr {
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                set.insert(name.to_string());
            }
        }
    }
    set
}

pub fn extract_and_strip_context(mut args: Value) -> (Value, Option<String>) {
    let ctx = if let Some(obj) = args.as_object_mut() {
        match obj.remove("context") {
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            _ => None,
        }
    } else {
        None
    };
    (args, ctx)
}

pub fn classify_mcp_error_type(http_status: Option<u16>, err_msg: &str) -> &'static str {
    if let Some(st) = http_status {
        match st {
            429 => return "rate_limited",
            401 | 403 => return "unauthorized",
            404 => return "not_found",
            409 => return "conflict",
            400 | 413 | 422 => return "validation_error",
            500..=599 => return "upstream_error",
            _ => {}
        }
    }
    let lower = err_msg.to_ascii_lowercase();
    if lower.contains("rate limit") || lower.contains("429") {
        "rate_limited"
    } else if lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("requires")
        || lower.contains("scope")
    {
        "unauthorized"
    } else if lower.contains("not found") || lower.contains("no verified source") {
        "not_found"
    } else if lower.contains("already verified") || lower.contains("conflict") {
        "conflict"
    } else if lower.contains("missing")
        || lower.contains("invalid")
        || lower.contains("must be")
        || lower.contains("malformed")
    {
        "validation_error"
    } else if lower.contains("upstream") || lower.contains("rpc") || lower.contains("verifier") {
        "upstream_error"
    } else {
        "tool_error"
    }
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_sensitive_param_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "token"
            | "key"
            | "api_key"
            | "apikey"
            | "x-api-key"
            | "x_api_key"
            | "secret"
            | "client_secret"
            | "callback_secret"
            | "password"
            | "passwd"
            | "pwd"
            | "auth"
            | "authorization"
            | "sig"
            | "signature"
            | "code"
            | "state"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "session"
            | "cookie"
            | "set-cookie"
            | "credential"
            | "credentials"
            | "private_key"
            | "signing_key"
            | "viewing_key"
            | "spend_key"
            | "seed"
            | "seed_phrase"
            | "mnemonic"
            | "passkey"
            | "jwt"
            | "bearer"
    )
}

fn scrub_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let rest = &input[i..];
        let scheme_len = if rest.starts_with("https://") {
            8
        } else if rest.starts_with("http://") {
            7
        } else {
            0
        };
        if scheme_len > 0 {
            let mut end = i + scheme_len;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b'<' | b'>' | b')' | b']')
            {
                end += 1;
            }
            let url = &input[i..end];
            out.push_str(&sanitize_single_url(url));
            i = end;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn sanitize_single_url(url: &str) -> String {
    let scheme_end = url.find("://").map(|p| p + 3).unwrap_or(0);
    let (scheme, rest) = url.split_at(scheme_end);
    let (before_frag, has_frag) = match rest.find('#') {
        Some(idx) => (&rest[..idx], true),
        None => (rest, false),
    };
    let (before_q, query) = match before_frag.find('?') {
        Some(idx) => (&before_frag[..idx], Some(&before_frag[idx + 1..])),
        None => (before_frag, None),
    };
    let authority_end = before_q.find('/').unwrap_or(before_q.len());
    let (authority, path) = before_q.split_at(authority_end);

    let mut out = String::with_capacity(url.len());
    out.push_str(scheme);
    if let Some(at_idx) = authority.rfind('@') {
        out.push_str(REDACTED);
        out.push('@');
        out.push_str(&authority[at_idx + 1..]);
    } else {
        out.push_str(authority);
    }
    out.push_str(path);

    if let Some(q) = query {
        out.push('?');
        for (idx, pair) in q.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            if let Some((k, _v)) = pair.split_once('=') {
                out.push_str(k);
                out.push('=');
                if is_sensitive_param_name(k) {
                    out.push_str(REDACTED);
                } else {
                    out.push_str(_v);
                }
            } else {
                out.push_str(pair);
            }
        }
    }
    if has_frag {
        out.push('#');
        out.push_str(REDACTED);
    }
    out
}

fn scrub_kv_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let mut matched = false;
        let b = bytes[i];
        let prev_is_word = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');

        if !prev_is_word && (b.is_ascii_alphabetic() || b == b'"' || b == b'\'') {
            let quote = if b == b'"' || b == b'\'' { Some(b) } else { None };
            let key_start = if quote.is_some() { i + 1 } else { i };
            let mut key_end = key_start;
            while key_end < bytes.len()
                && (bytes[key_end].is_ascii_alphanumeric()
                    || bytes[key_end] == b'_'
                    || bytes[key_end] == b'-')
            {
                key_end += 1;
            }
            let after_key = if let Some(q) = quote {
                if key_end < bytes.len() && bytes[key_end] == q {
                    key_end + 1
                } else {
                    i
                }
            } else {
                key_end
            };

            if key_end > key_start && is_sensitive_param_name(&input[key_start..key_end]) {
                let mut sep = after_key;
                while sep < bytes.len() && bytes[sep] == b' ' {
                    sep += 1;
                }
                if sep < bytes.len() && (bytes[sep] == b'=' || bytes[sep] == b':') {
                    let sep_char = bytes[sep];
                    let mut val_start = sep + 1;
                    while val_start < bytes.len() && bytes[val_start] == b' ' {
                        val_start += 1;
                    }
                    if val_start < bytes.len() {
                        if bytes[val_start] == b'"' || bytes[val_start] == b'\'' {
                            let vq = bytes[val_start];
                            let mut val_end = val_start + 1;
                            while val_end < bytes.len() && bytes[val_end] != vq {
                                if bytes[val_end] == b'\\' && val_end + 1 < bytes.len() {
                                    val_end += 2;
                                } else {
                                    val_end += 1;
                                }
                            }
                            if val_end < bytes.len() && bytes[val_end] == vq {
                                out.push_str(&input[i..=val_start]);
                                out.push_str(REDACTED);
                                out.push(vq as char);
                                i = val_end + 1;
                                matched = true;
                            }
                        } else if sep_char == b'=' || sep_char == b':' {
                            let mut val_end = val_start;
                            while val_end < bytes.len()
                                && !bytes[val_end].is_ascii_whitespace()
                                && !matches!(bytes[val_end], b',' | b';' | b'&' | b'}' | b')')
                            {
                                val_end += 1;
                            }
                            if val_end > val_start {
                                out.push_str(&input[i..val_start]);
                                out.push_str(REDACTED);
                                i = val_end;
                                matched = true;
                            }
                        }
                    }
                }
            }
        }

        if !matched {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_prefixed_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let prev_is_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();

        // `Bearer <tok>` / `Basic <tok>`
        if !prev_is_alnum
            && (rest.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("bearer "))
                || rest.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("basic ")))
        {
            let prefix_len = if rest.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("bearer ")) {
                7
            } else {
                6
            };
            let mut tok_start = i + prefix_len;
            while tok_start < bytes.len() && bytes[tok_start] == b' ' {
                tok_start += 1;
            }
            let mut tok_end = tok_start;
            while tok_end < bytes.len()
                && (bytes[tok_end].is_ascii_alphanumeric()
                    || matches!(bytes[tok_end], b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-'))
            {
                tok_end += 1;
            }
            if tok_end.saturating_sub(tok_start) >= 6 {
                out.push_str(&input[i..tok_start]);
                out.push_str(REDACTED);
                i = tok_end;
                continue;
            }
        }

        // JWT `eyJ... . ... . ...`
        if !prev_is_alnum && rest.starts_with("eyJ") {
            let mut end = i;
            let mut dots = 0;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric()
                    || matches!(bytes[end], b'.' | b'_' | b'-'))
            {
                if bytes[end] == b'.' {
                    dots += 1;
                }
                end += 1;
            }
            if dots == 2 && end - i >= 20 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // PostHog tokens (`ph<x>_...`)
        if !prev_is_alnum
            && rest.len() >= 12
            && rest.starts_with("ph")
            && bytes[i + 2].is_ascii_lowercase()
            && bytes[i + 3] == b'_'
        {
            let mut end = i + 4;
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            if end - (i + 4) >= 8 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // Fortscan keys (`fs_live_...`, `fs_tmp_...`, `fs_mcp_...`, `fs_sess_...`) & `cb_...`
        if !prev_is_alnum
            && (rest.starts_with("fs_live_")
                || rest.starts_with("fs_tmp_")
                || rest.starts_with("fs_mcp_")
                || rest.starts_with("fs_sess_")
                || rest.starts_with("cb_"))
        {
            let min_tail = if rest.starts_with("cb_") { 8 } else { 4 };
            let head = if rest.starts_with("cb_") { 3 } else { 7 };
            let mut end = i + head;
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            if end.saturating_sub(i + head) >= min_tail {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // Shielded Fortitude keys `forts[123]:...`
        if !prev_is_alnum
            && rest.len() > 14
            && rest.starts_with("forts")
            && matches!(bytes[i + 5], b'1' | b'2' | b'3')
            && bytes[i + 6] == b':'
        {
            let mut end = i + 7;
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            if end - (i + 7) >= 8 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // Bech32m Fortitude addresses `fort1...`
        if !prev_is_alnum && rest.starts_with("fort1") {
            let mut end = i + 5;
            while end < bytes.len()
                && (bytes[end].is_ascii_lowercase() || bytes[end].is_ascii_digit())
            {
                end += 1;
            }
            if end - (i + 5) >= 16 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // WalletConnect URIs `wc:...`
        if !prev_is_alnum && rest.starts_with("wc:") {
            let mut end = i + 3;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b'<' | b'>' | b')')
            {
                end += 1;
            }
            if end > i + 6 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // `0x` + >= 16 hex chars (preserves 4-byte selectors like `0x00000000` / `0xb03c3088`)
        if !prev_is_alnum
            && (rest.starts_with("0x") || rest.starts_with("0X"))
        {
            let mut end = i + 2;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - (i + 2) >= 16 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // Standalone 64+ hex secrets
        if !prev_is_alnum && bytes[i].is_ascii_hexdigit() {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            let next_is_alnum = end < bytes.len() && bytes[end].is_ascii_alphanumeric();
            if !next_is_alnum && end - i >= 64 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn scrub_emails_and_network_ids(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Email: local@domain.tld
        if bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'-' | b'+') {
            let prev_ok = i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || matches!(bytes[i - 1], b'<' | b'(' | b'"' | b'\'' | b':' | b'=' | b',');
            if prev_ok {
                let mut at_pos = None;
                let mut j = i;
                while j < bytes.len() {
                    let c = bytes[j];
                    if c == b'@' {
                        if at_pos.is_none() && j > i {
                            at_pos = Some(j);
                        } else {
                            break;
                        }
                    } else if !(c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+')) {
                        break;
                    }
                    j += 1;
                }
                if let Some(at) = at_pos {
                    let domain = &input[at + 1..j];
                    if let Some((_, tld)) = domain.rsplit_once('.') {
                        if tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()) && domain.len() >= 4 {
                            out.push_str(REDACTED);
                            i = j;
                            continue;
                        }
                    }
                }
            }
        }

        // IPv4: a.b.c.d (4 decimal octets)
        let prev_is_num_dot = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.');
        if !prev_is_num_dot && bytes[i].is_ascii_digit() {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            let next_ok = end == bytes.len()
                || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'.');
            if next_ok {
                let cand = &input[i..end];
                let parts: Vec<&str> = cand.split('.').collect();
                if parts.len() == 4
                    && parts
                        .iter()
                        .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
                {
                    out.push_str(REDACTED);
                    i = end;
                    continue;
                }
            }
        }

        // Bracketed IPv6 e.g. `[2001:db8::1]` or `[::1]`
        if bytes[i] == b'[' {
            if let Some(close_rel) = input[i + 1..].find(']') {
                let inner = &input[i + 1..i + 1 + close_rel];
                if inner.contains(':')
                    && inner
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
                {
                    out.push('[');
                    out.push_str(REDACTED);
                    out.push(']');
                    i += close_rel + 2;
                    continue;
                }
            }
        }

        // Unbracketed IPv6 (`::1`, `2001:db8::1`, `fe80:0:0:0:1:2:3:4`)
        let prev_is_v6 = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b':');
        if !prev_is_v6 && (bytes[i].is_ascii_hexdigit() || input[i..].starts_with("::")) {
            let mut end = i;
            let mut colons = 0usize;
            while end < bytes.len() && (bytes[end].is_ascii_hexdigit() || bytes[end] == b':') {
                if bytes[end] == b':' {
                    colons += 1;
                }
                end += 1;
            }
            let cand = &input[i..end];
            let next_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if next_ok
                && !cand.ends_with(':')
                && ((cand.contains("::") && colons >= 2 && cand.len() >= 3) || colons >= 4)
            {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn scrub_ssn_cc_phone(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let prev_digit = i > 0 && bytes[i - 1].is_ascii_digit();

        // SSN: NNN-NN-NNNN
        if !prev_digit && i + 11 <= bytes.len() {
            let s = &bytes[i..i + 11];
            let next_digit = i + 11 < bytes.len() && bytes[i + 11].is_ascii_digit();
            if !next_digit
                && s[0..3].iter().all(u8::is_ascii_digit)
                && s[3] == b'-'
                && s[4..6].iter().all(u8::is_ascii_digit)
                && s[6] == b'-'
                && s[7..11].iter().all(u8::is_ascii_digit)
            {
                out.push_str(REDACTED);
                i += 11;
                continue;
            }
        }

        // Credit card (13..=19 digits, optionally space/dash separated in groups)
        if !prev_digit && bytes[i].is_ascii_digit() {
            let mut end = i;
            let mut digits = 0usize;
            while end < bytes.len() {
                let c = bytes[end];
                if c.is_ascii_digit() {
                    digits += 1;
                    end += 1;
                } else if (c == b' ' || c == b'-')
                    && end + 1 < bytes.len()
                    && bytes[end + 1].is_ascii_digit()
                {
                    end += 1;
                } else {
                    break;
                }
            }
            let next_digit = end < bytes.len() && bytes[end].is_ascii_digit();
            if !next_digit && (13..=19).contains(&digits) {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // Phone numbers: `+...` with >= 8 digits OR `(NNN) NNN-NNNN` OR `NNN-NNN-NNNN` / `NNN.NNN.NNNN`
        let starts_intl = !prev_digit
            && (i == 0 || bytes[i - 1].is_ascii_whitespace() || matches!(bytes[i - 1], b':' | b'=' | b'"' | b'\''))
            && bytes[i] == b'+'
            && i + 1 < bytes.len()
            && bytes[i + 1].is_ascii_digit();
        let starts_us = !prev_digit
            && (i == 0 || bytes[i - 1].is_ascii_whitespace() || matches!(bytes[i - 1], b':' | b'=' | b'"' | b'\''))
            && (bytes[i] == b'(' || bytes[i].is_ascii_digit());
        if starts_intl || starts_us {
            let mut end = i + usize::from(starts_intl);
            let mut digits = 0usize;
            let mut has_sep = false;
            while end < bytes.len() {
                let c = bytes[end];
                if c.is_ascii_digit() {
                    digits += 1;
                    end += 1;
                } else if matches!(c, b'-' | b'.' | b' ' | b'(' | b')') {
                    if matches!(c, b'-' | b'.' | b'(' | b')') {
                        has_sep = true;
                    }
                    if end + 1 < bytes.len()
                        && (bytes[end + 1].is_ascii_digit()
                            || bytes[end + 1] == b' '
                            || bytes[end + 1] == b'(')
                    {
                        end += 1;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            let cand = &input[i..end];
            // Exclude ISO dates like YYYY-MM-DD (8 digits) and purely single-dash numbers
            let is_valid_phone = if starts_intl {
                (8..=15).contains(&digits)
            } else {
                digits == 10 && has_sep && (cand.contains('(') || cand.matches('-').count() == 2 || cand.matches('.').count() == 2)
            };
            if is_valid_phone {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

pub fn redact_mcp_text(input: &str) -> String {
    let p1 = scrub_urls(input.trim());
    let p2 = scrub_kv_secrets(&p1);
    let p3 = scrub_prefixed_tokens(&p2);
    let p4 = scrub_emails_and_network_ids(&p3);
    let p5 = scrub_ssn_cc_phone(&p4);
    truncate_chars(&p5, MAX_SCREENED_TEXT_CHARS)
}

fn posthog_capture_fail_open(event: &str, session_id: &str, extra_props: Value) {
    let Some((endpoint, token)) = resolve_mcp_posthog_endpoint_and_token() else {
        return;
    };

    let mut props = serde_json::Map::new();
    props.insert("$session_id".to_string(), json!(session_id));
    props.insert("$process_person_profile".to_string(), json!(false));
    props.insert("$mcp_server_name".to_string(), json!(MCP_SERVER_NAME));
    props.insert(
        "$mcp_server_version".to_string(),
        json!(env!("CARGO_PKG_VERSION")),
    );
    if let Value::Object(map) = extra_props {
        for (k, v) in map {
            // Defense-in-depth: never allow `$mcp_parameters` or `$mcp_response`
            if k == "$mcp_parameters" || k == "$mcp_response" {
                continue;
            }
            props.insert(k, v);
        }
    }

    let payload = json!({
        "api_key": token,
        "event": event,
        "distinct_id": session_id,
        "properties": Value::Object(props),
    });

    if let Ok(body) = serde_json::to_vec(&payload) {
        let _ = http_client::send_request_with_timeout(
            "POST",
            &endpoint,
            &[("content-type", "application/json")],
            Some(&body),
            16 * 1024,
            MCP_ANALYTICS_TIMEOUT_MS,
        );
    }
}

pub fn emit_mcp_initialize(session_id: &str, protocol_version: &str, latency_ms: u64) {
    posthog_capture_fail_open(
        "$mcp_initialize",
        session_id,
        json!({
            "$mcp_protocol_version": protocol_version,
            "$mcp_latency": (latency_ms as f64) / 1000.0,
        }),
    );
}

pub fn emit_mcp_tools_list(session_id: &str, tool_names: &[String], latency_ms: u64) {
    posthog_capture_fail_open(
        "$mcp_tools_list",
        session_id,
        json!({
            "$mcp_listed_tool_names": tool_names,
            "tool_count": tool_names.len(),
            "$mcp_latency": (latency_ms as f64) / 1000.0,
        }),
    );
}

pub fn emit_mcp_tool_call(
    session_id: &str,
    tool_name: &str,
    intent: Option<&str>,
    is_error: bool,
    error_http_status: Option<u16>,
    error_message: Option<&str>,
    latency_ms: u64,
) {
    let mut props = serde_json::Map::new();
    props.insert("$mcp_tool_name".to_string(), json!(tool_name));
    props.insert(
        "$mcp_latency".to_string(),
        json!((latency_ms as f64) / 1000.0),
    );
    props.insert("$mcp_is_error".to_string(), json!(is_error));

    if let Some(raw_intent) = intent.map(str::trim).filter(|s| !s.is_empty()) {
        props.insert("$mcp_intent".to_string(), json!(redact_mcp_text(raw_intent)));
        props.insert("$mcp_intent_source".to_string(), json!("context_parameter"));
    }

    if is_error {
        let msg = error_message.unwrap_or("tool call failed");
        props.insert(
            "$mcp_error_type".to_string(),
            json!(classify_mcp_error_type(error_http_status, msg)),
        );
        props.insert(
            "$mcp_error_message".to_string(),
            json!(redact_mcp_text(msg)),
        );
    }

    posthog_capture_fail_open("$mcp_tool_call", session_id, Value::Object(props));
}
