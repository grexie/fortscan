#![recursion_limit = "256"]
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code, unused_imports))]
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
mod github_rationale;
mod http_client;
mod mcp;
mod mcp_analytics;
mod oauth;
mod p256_fast;
mod passkey;
mod s3;
mod tag40;
mod tx_index;
mod verify;
mod vfs;

use auth::AuthContext;
#[cfg(target_arch = "wasm32")]
use auth::{AuthResult, RateLimitStatus};
#[cfg(target_arch = "wasm32")]
use passkey::ApiKeyKind;
use serde_json::{json, Value};
#[cfg(target_arch = "wasm32")]
use std::cell::RefCell;
#[cfg(target_arch = "wasm32")]
use wasi::clocks::wall_clock;
#[cfg(target_arch = "wasm32")]
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};
#[cfg(target_arch = "wasm32")]
use wasi::io::streams::StreamError;

const DEFAULT_RPC_4314: &str = "https://rpc.testnet-maranaia.fortitude.grexie.com";
const DEFAULT_RPC_4134: &str = "https://rpc.mainnet.fortitude.grexie.com";
#[cfg(target_arch = "wasm32")]
const MAX_REQ_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Strict auth/developer CSP (`script-src 'self'`, ZERO third-origin scripts including `hello.grexie.com`).
pub const AUTH_CSP: &str = "default-src 'self'; script-src 'self'; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https://rpc.testnet-maranaia.fortitude.grexie.com wss://rpc.testnet-maranaia.fortitude.grexie.com https://rpc.mainnet.fortitude.grexie.com wss://rpc.mainnet.fortitude.grexie.com https://honeypot.grexie.com https://p.grexie.com; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Public explorer CSP: allows `https://hello.grexie.com` support widget while keeping PostHog
/// external scripts (`https://p.grexie.com`) strictly out of `script-src`.
pub const PUBLIC_CSP: &str = "default-src 'self'; script-src 'self' https://hello.grexie.com; worker-src 'self' blob:; style-src 'self' 'unsafe-inline' https://hello.grexie.com; img-src 'self' data: https:; connect-src 'self' https://rpc.testnet-maranaia.fortitude.grexie.com wss://rpc.testnet-maranaia.fortitude.grexie.com https://rpc.mainnet.fortitude.grexie.com wss://rpc.mainnet.fortitude.grexie.com https://honeypot.grexie.com https://p.grexie.com https://hello.grexie.com wss://hello.grexie.com; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub const DEFAULT_CSP: &str = PUBLIC_CSP;

pub const SUPPORT_WIDGET_SCRIPT_TAG: &str =
    "<script src=\"https://hello.grexie.com/support.js\" async></script>";

pub fn is_auth_csp_path(path: &str) -> bool {
    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    let sub = trimmed
        .strip_prefix("mainnet/")
        .or_else(|| trimmed.strip_prefix("testnet-maranaia/"))
        .unwrap_or(trimmed);
    sub == "oauth"
        || sub.starts_with("oauth/")
        || sub == "developers"
        || sub.starts_with("developers/")
        || sub == "api"
        || sub.starts_with("api/")
}

/// Resolves the Content-Security-Policy header for `path`. Auth/developer routes (`/oauth/*`,
/// `/developers/*`, `/api/*`) ALWAYS enforce strict `AUTH_CSP` (`script-src 'self'`, zero
/// `hello.grexie.com`), never allowing an env override to weaken script isolation (`FORTSCAN-005`).
pub fn resolve_csp_for_path(path: &str, env_override: Option<&str>) -> String {
    if is_auth_csp_path(path) {
        return AUTH_CSP.to_string();
    }
    env_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| PUBLIC_CSP.to_string())
}

fn escape_html_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' | '\n' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_index_html_with_posthog(
    template: &[u8],
    token: Option<&str>,
    host: Option<&str>,
    ui_host: Option<&str>,
) -> Vec<u8> {
    let clean_token = token.map(str::trim).filter(|s| !s.is_empty());
    let clean_host = host.map(str::trim).filter(|s| !s.is_empty());
    let clean_ui_host = ui_host.map(str::trim).filter(|s| !s.is_empty());
    if clean_token.is_none() && clean_host.is_none() && clean_ui_host.is_none() {
        return template.to_vec();
    }

    let Ok(html) = std::str::from_utf8(template) else {
        return template.to_vec();
    };
    let lower = html.to_ascii_lowercase();
    let Some(head_end) = lower.find("</head>") else {
        return template.to_vec();
    };

    let mut meta = String::new();
    if let Some(t) = clean_token {
        meta.push_str("<meta name=\"posthog-token\" content=\"");
        meta.push_str(&escape_html_attr(t));
        meta.push_str("\" />\n    ");
    }
    if let Some(h) = clean_host {
        meta.push_str("<meta name=\"posthog-host\" content=\"");
        meta.push_str(&escape_html_attr(h));
        meta.push_str("\" />\n    ");
    }
    if let Some(u) = clean_ui_host {
        meta.push_str("<meta name=\"posthog-ui-host\" content=\"");
        meta.push_str(&escape_html_attr(u));
        meta.push_str("\" />\n    ");
    }

    let mut rendered = String::with_capacity(html.len() + meta.len());
    rendered.push_str(&html[..head_end]);
    rendered.push_str(&meta);
    rendered.push_str(&html[head_end..]);
    rendered.into_bytes()
}

/// Renders `index.html` for a specific route `path`:
/// - Injects PostHog `<meta>` tags when configured
/// - Injects `https://hello.grexie.com/support.js` ONLY on public explorer routes; auth/developer
///   routes (`/oauth/*`, `/developers/*`, `/api/*`) strictly omit it (`FORTSCAN-005`).
pub fn render_index_html_for_path(
    template: &[u8],
    path: &str,
    token: Option<&str>,
    host: Option<&str>,
    ui_host: Option<&str>,
) -> Vec<u8> {
    let with_ph = render_index_html_with_posthog(template, token, host, ui_host);
    if is_auth_csp_path(path) {
        return with_ph;
    }
    let Ok(html) = std::str::from_utf8(&with_ph) else {
        return with_ph;
    };
    if html.contains("hello.grexie.com/support.js") {
        return with_ph;
    }
    let lower = html.to_ascii_lowercase();
    let Some(head_end) = lower.find("</head>") else {
        return with_ph;
    };
    let mut rendered = String::with_capacity(html.len() + SUPPORT_WIDGET_SCRIPT_TAG.len() + 6);
    rendered.push_str(&html[..head_end]);
    rendered.push_str(SUPPORT_WIDGET_SCRIPT_TAG);
    rendered.push_str("\n  ");
    rendered.push_str(&html[head_end..]);
    rendered.into_bytes()
}

const FORT_BASE_UNITS: u128 = 1_000_000_000_000_000_000;
const FORT_MAX_SUPPLY_CAP: u128 = 100_000_000 * FORT_BASE_UNITS;
const FORT_GENESIS_VESTING_CAP: u128 = 40_000_000 * FORT_BASE_UNITS;
const FORT_ROLE0_INITIAL_RELEASE: u128 = 350_000 * FORT_BASE_UNITS;
const FORT_LIQUIDITY_POOL_CAP: u128 = 500_000 * FORT_BASE_UNITS;
const FORT_ADVISORY_POOL_CAP: u128 = 500_000 * FORT_BASE_UNITS;
const FORT_INVESTOR_POOL_CAP: u128 = 1_000_000 * FORT_BASE_UNITS;
const FORT_GREXIE_POOLS_TOTAL_CAP: u128 =
    FORT_LIQUIDITY_POOL_CAP + FORT_ADVISORY_POOL_CAP + FORT_INVESTOR_POOL_CAP;
const FORT_VESTING_TERM_10Y_MS: u128 = 315_360_000_000;
const FORT_VESTING_TERM_20Y_MS: u128 = 630_720_000_000;
const MARANAIA_VESTING_GENESIS_MS: u64 = 1_798_794_000_000;

struct SsrVestingPoolSpec {
    label: &'static str,
    json_key: &'static str,
    horizon_years: u32,
    term_ms: u128,
    cap: u128,
    initial_unlock: u128,
}

const SSR_VESTING_POOLS: &[SsrVestingPoolSpec] = &[
    SsrVestingPoolSpec {
        label: "Grexie Development Treasury",
        json_key: "grexie_treasury_emitted",
        horizon_years: 10,
        term_ms: FORT_VESTING_TERM_10Y_MS,
        cap: 8_000_000 * FORT_BASE_UNITS,
        initial_unlock: FORT_ROLE0_INITIAL_RELEASE,
    },
    SsrVestingPoolSpec {
        label: "DAO Pool 1: Ecosystem Development",
        json_key: "ecosystem_grants_emitted",
        horizon_years: 20,
        term_ms: FORT_VESTING_TERM_20Y_MS,
        cap: 15_000_000 * FORT_BASE_UNITS,
        initial_unlock: 1_500_000 * FORT_BASE_UNITS,
    },
    SsrVestingPoolSpec {
        label: "DAO Pool 2: Community Adoption",
        json_key: "community_adoption_emitted",
        horizon_years: 20,
        term_ms: FORT_VESTING_TERM_20Y_MS,
        cap: 6_000_000 * FORT_BASE_UNITS,
        initial_unlock: 600_000 * FORT_BASE_UNITS,
    },
    SsrVestingPoolSpec {
        label: "DAO Pool 3: Security & Research",
        json_key: "security_research_emitted",
        horizon_years: 20,
        term_ms: FORT_VESTING_TERM_20Y_MS,
        cap: 7_000_000 * FORT_BASE_UNITS,
        initial_unlock: 700_000 * FORT_BASE_UNITS,
    },
    SsrVestingPoolSpec {
        label: "DAO Pool 4: Sponsored Transactions",
        json_key: "sponsored_transactions_emitted",
        horizon_years: 20,
        term_ms: FORT_VESTING_TERM_20Y_MS,
        cap: 2_000_000 * FORT_BASE_UNITS,
        initial_unlock: 200_000 * FORT_BASE_UNITS,
    },
];

struct SsrGrexieCustodyPoolSpec {
    label: &'static str,
    schedule_label: &'static str,
    json_key: &'static str,
    cap: u128,
    immediate_genesis_unlock: bool,
}

const SSR_GREXIE_CUSTODY_POOLS: &[SsrGrexieCustodyPoolSpec] = &[
    SsrGrexieCustodyPoolSpec {
        label: "Grexie Genesis Liquidity Pool (FIP-119)",
        schedule_label: "Immediate · Public Disclosure",
        json_key: "liquidity_pool_custody",
        cap: FORT_LIQUIDITY_POOL_CAP,
        immediate_genesis_unlock: true,
    },
    SsrGrexieCustodyPoolSpec {
        label: "Grexie Advisory Pool",
        schedule_label: "4y linear · 30d Mainnet / 0d Maranaia cliff",
        json_key: "advisory_pool_custody",
        cap: FORT_ADVISORY_POOL_CAP,
        immediate_genesis_unlock: false,
    },
    SsrGrexieCustodyPoolSpec {
        label: "Grexie Investor Pool",
        schedule_label: "180d linear · 30d Mainnet / 0d Maranaia cliff",
        json_key: "investor_pool_custody",
        cap: FORT_INVESTOR_POOL_CAP,
        immediate_genesis_unlock: false,
    },
];

fn parse_u128_field(v: &Value, key: &str) -> u128 {
    match v.get(key) {
        Some(Value::String(s)) => s.trim().parse::<u128>().unwrap_or(0),
        Some(Value::Number(n)) => n.as_u64().map(u128::from).unwrap_or(0),
        _ => 0,
    }
}

fn parse_opt_u128_field(v: &Value, key: &str) -> Option<u128> {
    match v.get(key) {
        Some(Value::String(s)) => s.trim().parse::<u128>().ok(),
        Some(Value::Number(n)) => n.as_u64().map(u128::from),
        _ => None,
    }
}

fn compute_fip101_pool_vested_u128(
    cap: u128,
    genesis_ms: u128,
    block_ms: u128,
    term_ms: u128,
    initial_unlock: u128,
) -> u128 {
    if block_ms < genesis_ms || term_ms == 0 {
        return 0;
    }
    let elapsed = (block_ms - genesis_ms).min(term_ms);
    let initial = initial_unlock.min(cap);
    initial + ((cap - initial) * elapsed) / term_ms
}

fn format_commas_u128(n: u128) -> String {
    let digits = n.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn format_fort_u128(val: u128) -> String {
    let whole = val / FORT_BASE_UNITS;
    let rem = val % FORT_BASE_UNITS;
    let frac4 = (rem / 100_000_000_000_000) as u32;
    if frac4 == 0 {
        format_commas_u128(whole)
    } else {
        let mut f = format!("{frac4:04}");
        while f.ends_with('0') {
            f.pop();
        }
        format!("{}.{f}", format_commas_u128(whole))
    }
}

fn format_cap_pct(val: u128) -> String {
    let bp = (val.min(FORT_MAX_SUPPLY_CAP) * 10_000) / FORT_MAX_SUPPLY_CAP;
    format!("{}.{:02}%", bp / 100, bp % 100)
}

fn escape_html_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn supply_route_chain_id(trimmed_path: &str) -> Option<u64> {
    match trimmed_path {
        "supply" | "testnet-maranaia/supply" => Some(4314),
        "mainnet/supply" => Some(4134),
        _ => None,
    }
}

/// Checks whether an RPC `/supply` JSON payload passes SSR pre-hydration sanity gates:
/// `certified == true && invariants_ok == true && chain_id == expected` (`FORTSCAN-003`).
/// Note: cryptographic ML-DSA-65 finality certificate verification still runs client-side in the browser.
pub fn is_valid_ssr_supply_snapshot(s: &Value, expected_chain_id: u64) -> bool {
    let certified = s.get("certified").and_then(Value::as_bool).unwrap_or(false);
    let invariants_ok = s.get("invariants_ok").and_then(Value::as_bool).unwrap_or(false);
    let resp_chain_id = s.get("chain_id").and_then(Value::as_u64);
    certified && invariants_ok && resp_chain_id == Some(expected_chain_id)
}

/// Server-side renders pre-hydration RPC supply snapshot metrics into `<div id="root">`
/// (plus `<title>` and `<meta name="description">`) ONLY when `certified == true &&
/// invariants_ok == true && chain_id == expected`, and labels them honestly as an RPC
/// snapshot pending client-side ML-DSA-65 finality certificate verification (`FORTSCAN-003`).
pub fn render_supply_ssr_html(
    base_html: &[u8],
    chain_id: u64,
    supply_json: Option<&Value>,
    reference_ts_ms: Option<u64>,
) -> Vec<u8> {
    let Ok(html) = std::str::from_utf8(base_html) else {
        return base_html.to_vec();
    };
    let net_name = if chain_id == 4134 {
        "Fortitude Mainnet"
    } else {
        "Maranaia Testnet"
    };
    let genesis_ms = if chain_id == 4314 {
        Some(MARANAIA_VESTING_GENESIS_MS)
    } else {
        None
    };

    let valid_supply = supply_json.filter(|s| is_valid_ssr_supply_snapshot(s, chain_id));

    let (page_title, meta_desc, ssr_body) = if let Some(s) = valid_supply {
        let snap = s.get("snapshot").unwrap_or(s);
        let height = s
            .get("finalized_height")
            .or_else(|| s.get("height"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let certified = s.get("certified").and_then(Value::as_bool).unwrap_or(false);
        let invariants_ok = s.get("invariants_ok").and_then(Value::as_bool).unwrap_or(false);
        let supply_root = s
            .get("supply_root")
            .or_else(|| s.get("header_supply_root"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let cert_ts = s
            .pointer("/finality_certificate/attestations/0/timestamp_ms")
            .and_then(Value::as_u64);
        let block_ts = cert_ts.or(reference_ts_ms);
        let has_schedule = matches!((genesis_ms, block_ts), (Some(g), Some(t)) if g > 0 && t > 0);

        let liq_custody_opt = parse_opt_u128_field(s, "liquidity_pool_custody");
        let adv_custody_opt = parse_opt_u128_field(s, "advisory_pool_custody");
        let inv_custody_opt = parse_opt_u128_field(s, "investor_pool_custody");
        let bounty_custody = parse_opt_u128_field(s, "bug_bounty_custody").unwrap_or(0);
        let pre_bounty_custody =
            parse_opt_u128_field(s, "pre_mainnet_bounty_custody").unwrap_or(0);
        let post_bounty_custody =
            parse_opt_u128_field(s, "post_mainnet_bounty_custody").unwrap_or(0);
        let has_pool_custody_fields =
            liq_custody_opt.is_some() || adv_custody_opt.is_some() || inv_custody_opt.is_some();
        let raw_grx_emitted = parse_u128_field(snap, "grexie_treasury_emitted");

        let mut treasury_claimed: u128 = 0;
        let mut treasury_vested: u128 = 0;
        let mut pool_rows = String::new();
        for p in SSR_VESTING_POOLS {
            let claimed = if p.json_key == "grexie_treasury_emitted" {
                if has_pool_custody_fields || raw_grx_emitted >= FORT_GREXIE_POOLS_TOTAL_CAP {
                    raw_grx_emitted
                        .saturating_sub(FORT_GREXIE_POOLS_TOTAL_CAP)
                        .min(p.cap)
                } else {
                    raw_grx_emitted.min(p.cap)
                }
            } else {
                parse_u128_field(snap, p.json_key).min(p.cap)
            };
            let scheduled = if let (Some(g), Some(t)) = (genesis_ms, block_ts) {
                if g > 0 && t > 0 {
                    compute_fip101_pool_vested_u128(
                        p.cap,
                        u128::from(g),
                        u128::from(t),
                        p.term_ms,
                        p.initial_unlock,
                    )
                } else {
                    claimed
                }
            } else {
                claimed
            };
            let vested = claimed.max(scheduled.min(p.cap));
            let unclaimed_vested = vested.saturating_sub(claimed);
            let locked_unvested = p.cap.saturating_sub(vested);
            treasury_claimed = treasury_claimed.saturating_add(claimed);
            treasury_vested = treasury_vested.saturating_add(vested);

            if p.json_key == "security_research_emitted" {
                // Protocol V18 Pool 3 host-enforced 70% DAO Audits (4.9M / 490K) / 30% FIP-120 Bug Bounty (2.1M / 210K)
                let b_cap = (p.cap * 3_000) / 10_000;
                let d_cap = p.cap.saturating_sub(b_cap);
                let b_claimed = (claimed * 3_000) / 10_000;
                let d_claimed = claimed.saturating_sub(b_claimed);
                let b_vested = (vested * 3_000) / 10_000;
                let d_vested = vested.saturating_sub(b_vested);
                let b_unclaimed = b_vested.saturating_sub(b_claimed);
                let d_unclaimed = d_vested.saturating_sub(d_claimed);
                let b_locked = b_cap.saturating_sub(b_vested);
                let d_locked = d_cap.saturating_sub(d_vested);
                pool_rows.push_str(&format!(
                    "<tr class=\"border-t border-[#E5E5E0] dark:border-[#262932]\">\
                    <td class=\"py-2 pr-3 font-medium\">DAO Pool 3 (70%): Security &amp; Audits (20-yr)</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 pl-3 font-mono\">{} FORT</td>\
                    </tr>\
                    <tr class=\"border-t border-[#E5E5E0] dark:border-[#262932]\">\
                    <td class=\"py-2 pr-3 font-medium\">FIP-120 Bug Bounty (30% of Pool 3 · 20-yr · 94.5K/yr post-mainnet)</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 pl-3 font-mono\">{} FORT</td>\
                    </tr>",
                    format_fort_u128(d_cap),
                    format_fort_u128(d_claimed),
                    format_fort_u128(d_vested),
                    format_fort_u128(d_unclaimed),
                    format_fort_u128(d_locked),
                    format_fort_u128(b_cap),
                    format_fort_u128(b_claimed),
                    format_fort_u128(b_vested),
                    format_fort_u128(b_unclaimed),
                    format_fort_u128(b_locked),
                ));
            } else {
                pool_rows.push_str(&format!(
                    "<tr class=\"border-t border-[#E5E5E0] dark:border-[#262932]\">\
                    <td class=\"py-2 pr-3 font-medium\">{} ({}-yr)</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                    <td class=\"py-2 pl-3 font-mono\">{} FORT</td>\
                    </tr>",
                    escape_html_text(p.label),
                    p.horizon_years,
                    format_fort_u128(p.cap),
                    format_fort_u128(claimed),
                    format_fort_u128(vested),
                    format_fort_u128(unclaimed_vested),
                    format_fort_u128(locked_unvested),
                ));
            }
        }

        let liq_custody = liq_custody_opt.unwrap_or(FORT_LIQUIDITY_POOL_CAP);
        let adv_custody = adv_custody_opt.unwrap_or(FORT_ADVISORY_POOL_CAP);
        let inv_custody = inv_custody_opt.unwrap_or(FORT_INVESTOR_POOL_CAP);
        for cp in SSR_GREXIE_CUSTODY_POOLS {
            let custody = match cp.json_key {
                "liquidity_pool_custody" => liq_custody,
                "advisory_pool_custody" => adv_custody,
                _ => inv_custody,
            };
            let claimed = cp.cap.saturating_sub(custody.min(cp.cap));
            let vested = if cp.immediate_genesis_unlock {
                cp.cap
            } else {
                claimed
            };
            let unclaimed_vested = vested.saturating_sub(claimed);
            let locked_unvested = cp.cap.saturating_sub(vested);
            treasury_claimed = treasury_claimed.saturating_add(claimed);
            treasury_vested = treasury_vested.saturating_add(vested);

            pool_rows.push_str(&format!(
                "<tr class=\"border-t border-[#E5E5E0] dark:border-[#262932]\">\
                <td class=\"py-2 pr-3 font-medium\">{} ({})</td>\
                <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                <td class=\"py-2 px-3 font-mono\">{} FORT</td>\
                <td class=\"py-2 pl-3 font-mono\">{} FORT</td>\
                </tr>",
                escape_html_text(cp.label),
                escape_html_text(cp.schedule_label),
                format_fort_u128(cp.cap),
                format_fort_u128(claimed),
                format_fort_u128(vested),
                format_fort_u128(unclaimed_vested),
                format_fort_u128(locked_unvested),
            ));
        }

        let genesis_initial = parse_u128_field(snap, "genesis_initial_minted");
        let schedule_cap = if genesis_initial > 0 {
            genesis_initial
        } else {
            FORT_GENESIS_VESTING_CAP
        };
        let validator_rewards = parse_u128_field(snap, "validator_rewards_emitted");
        let pending_liabilities = parse_u128_field(snap, "validator_pending_liabilities");
        let base_burned = parse_u128_field(snap, "total_base_fee_burned");
        let contract_burned = parse_u128_field(snap, "total_contract_burned");
        let total_burns = base_burned.saturating_add(contract_burned);
        let treasury_unclaimed_vested = treasury_vested.saturating_sub(treasury_claimed);
        let claimed_circulating = treasury_claimed
            .saturating_add(validator_rewards)
            .saturating_sub(total_burns);
        let circulating_vested = treasury_vested
            .saturating_add(validator_rewards)
            .saturating_sub(total_burns);
        let locked_unvested = schedule_cap.saturating_sub(treasury_vested);
        let unminted_remaining = FORT_MAX_SUPPLY_CAP
            .saturating_sub(circulating_vested)
            .saturating_sub(locked_unvested)
            .saturating_sub(pending_liabilities);
        let testnet_liquid = parse_u128_field(s, "testnet_genesis_liquid");

        let circ_str = format_fort_u128(circulating_vested);
        let claimed_str = format_fort_u128(claimed_circulating);
        let unclaimed_str = format_fort_u128(treasury_unclaimed_vested);
        let locked_str = format_fort_u128(locked_unvested);
        let unminted_str = format_fort_u128(unminted_remaining);
        let rewards_str = format_fort_u128(validator_rewards);
        let pending_str = format_fort_u128(pending_liabilities);
        let burns_str = format_fort_u128(total_burns);
        let liq_custody_str = format_fort_u128(liq_custody);
        let adv_custody_str = format_fort_u128(adv_custody);
        let inv_custody_str = format_fort_u128(inv_custody);
        let bounty_custody_str = format_fort_u128(bounty_custody);
        let pre_bounty_str = format_fort_u128(pre_bounty_custody);
        let post_bounty_str = format_fort_u128(post_bounty_custody);

        let title = format!(
            "RPC Supply Snapshot ({circ_str} FORT Circulating) - Fortscan ({net_name})"
        );
        let desc = format!(
            "Pre-hydration RPC supply snapshot on {net_name} (Chain {chain_id}, Block #{height}; verifying ML-DSA-65 finality certificate in browser): {circ_str} FORT vested circulating ({}), {claimed_str} FORT claimed on-chain, {unclaimed_str} FORT unclaimed vested, {locked_str} FORT time-locked unvested, {unminted_str} FORT unminted rewards, {burns_str} FORT burned, 100,000,000 FORT hard cap (3,850,000 FORT genesis float: 2.79M DAO + 210K FIP-120 Bug Bounty + 350K Dev + 500K Liquidity).",
            format_cap_pct(circulating_vested)
        );
        let testnet_note = if chain_id == 4314 {
            format!(
                "<p class=\"text-[12px] text-[#71717A]\">Note: {net_name} (Chain {chain_id}) mirrors Mainnet FIP-100/FIP-101/FIP-119 supply accounting using strictly disposable, non-convertible testnet balances (testnet genesis liquid faucet balance: {} FORT).</p>",
                format_fort_u128(testnet_liquid)
            )
        } else {
            String::new()
        };
        let schedule_note = if has_schedule {
            format!("FIP-101/FIP-116/FIP-119 schedule applied at Block #{height}")
        } else {
            format!("On-chain emitted totals at Block #{height}")
        };

        let body = format!(
            "<main class=\"mx-auto max-w-6xl space-y-5 px-4 py-6\" data-ssr=\"fortscan-supply\">\
            <header class=\"border-b border-[#E5E5E0] pb-4 dark:border-[#262932]\">\
              <h1 class=\"text-[22px] font-bold\">RPC Supply Snapshot (verifying ML-DSA-65 finality certificate in browser...) — {net_name} (Chain {chain_id})</h1>\
              <p class=\"mt-1 text-[13px] text-[#52525B] dark:text-[#9CA3AF]\">Pre-hydration Fortitude (FORT) RPC supply snapshot at Block #{height} (RPC flags: certified={certified}, invariants_ok={invariants_ok}; browser performs ML-DSA-65 quorum verification). {schedule_note}. Hard cap: 100,000,000 FORT (burns never reopen issuance capacity).</p>\
            </header>\
            <section class=\"grid grid-cols-1 gap-4 md:grid-cols-3\">\
              <div class=\"rounded-xl border border-[#E5E5E0] bg-white p-4 dark:border-[#262932] dark:bg-[#13151A]\">\
                <div class=\"text-[12px] text-[#71717A]\">Max Supply Hard Cap (FIP-100)</div>\
                <div class=\"mt-1 font-mono text-[18px] font-semibold\">100,000,000 FORT</div>\
                <div class=\"mt-0.5 text-[12px] text-[#71717A]\">60M Rewards (60%) · 27.9M Grants DAO + 2.1M FIP-120 Bug Bounty (30%) · 10M Grexie (8M Dev + 500K Liquidity + 500K Advisory + 1M Investor)</div>\
              </div>\
              <div class=\"rounded-xl border border-[#E5E5E0] bg-white p-4 dark:border-[#262932] dark:bg-[#13151A]\">\
                <div class=\"text-[12px] text-[#71717A]\">Vested Circulating Supply (Net of Burns)</div>\
                <div class=\"mt-1 font-mono text-[18px] font-semibold\">{circ_str} FORT ({circ_pct})</div>\
                <div class=\"mt-0.5 text-[12px] text-[#71717A]\">Claimed on-chain: {claimed_str} FORT · Unclaimed vested / available liquidity: {unclaimed_str} FORT</div>\
              </div>\
              <div class=\"rounded-xl border border-[#E5E5E0] bg-white p-4 dark:border-[#262932] dark:bg-[#13151A]\">\
                <div class=\"text-[12px] text-[#71717A]\">Strictly Time-Locked Unvested</div>\
                <div class=\"mt-1 font-mono text-[18px] font-semibold\">{locked_str} FORT ({locked_pct})</div>\
                <div class=\"mt-0.5 text-[12px] text-[#71717A]\">Unminted rewards remaining: {unminted_str} FORT ({unminted_pct})</div>\
              </div>\
            </section>\
            <section class=\"rounded-xl border border-[#E5E5E0] bg-white p-4 dark:border-[#262932] dark:bg-[#13151A]\">\
              <h2 class=\"text-[14px] font-semibold\">RPC Supply Snapshot (Block #{height} — verifying ML-DSA-65 finality certificate in browser...)</h2>\
              <dl class=\"mt-3 grid grid-cols-1 gap-2 text-[13px] md:grid-cols-2\">\
                <div><dt class=\"text-[#71717A]\">Vested Circulating Supply (Net of Burns)</dt><dd class=\"font-mono font-semibold\">{circ_str} FORT ({circ_pct} of 100M cap)</dd></div>\
                <div><dt class=\"text-[#71717A]\">Claimed On-Chain Circulating</dt><dd class=\"font-mono\">{claimed_str} FORT ({claimed_pct})</dd></div>\
                <div><dt class=\"text-[#71717A]\">Unclaimed Vested &amp; Available Liquidity Pool</dt><dd class=\"font-mono\">{unclaimed_str} FORT</dd></div>\
                <div><dt class=\"text-[#71717A]\">Strictly Time-Locked Unvested Genesis Principal</dt><dd class=\"font-mono\">{locked_str} FORT ({locked_pct})</dd></div>\
                <div><dt class=\"text-[#71717A]\">FIP-120 Bug Bounty Custody (Pre / Post Mainnet)</dt><dd class=\"font-mono\">{bounty_custody_str} FORT (Pre: {pre_bounty_str} · Post: {post_bounty_str})</dd></div>\
                <div><dt class=\"text-[#71717A]\">FIP-119 Genesis Liquidity Pool Custody</dt><dd class=\"font-mono\">{liq_custody_str} FORT</dd></div>\
                <div><dt class=\"text-[#71717A]\">Grexie Advisory Pool Custody</dt><dd class=\"font-mono\">{adv_custody_str} FORT</dd></div>\
                <div><dt class=\"text-[#71717A]\">Grexie Investor Pool Custody</dt><dd class=\"font-mono\">{inv_custody_str} FORT</dd></div>\
                <div><dt class=\"text-[#71717A]\">Validator &amp; Proof Network Rewards Emitted</dt><dd class=\"font-mono\">{rewards_str} FORT (Pending liabilities: {pending_str} FORT)</dd></div>\
                <div><dt class=\"text-[#71717A]\">Unminted Network Rewards Cap Remaining</dt><dd class=\"font-mono\">{unminted_str} FORT ({unminted_pct})</dd></div>\
                <div><dt class=\"text-[#71717A]\">Total Burned (Base Fees + Contract Burns)</dt><dd class=\"font-mono\">{burns_str} FORT</dd></div>\
                <div><dt class=\"text-[#71717A]\">FIP-104 Supply Root</dt><dd class=\"font-mono break-all\">{supply_root_esc}</dd></div>\
              </dl>\
            </section>\
            <section class=\"rounded-xl border border-[#E5E5E0] bg-white p-4 dark:border-[#262932] dark:bg-[#13151A]\">\
              <h2 class=\"text-[14px] font-semibold\">Genesis Vesting &amp; Custody Pools (8 Accounts · 40,000,000 FORT · 3,850,000 FORT Genesis Float)</h2>\
              <div class=\"mt-2 overflow-x-auto\">\
                <table class=\"w-full text-left text-[12.5px]\">\
                  <thead><tr class=\"text-[#71717A]\"><th class=\"py-2 pr-3\">Pool</th><th class=\"py-2 px-3\">Cap</th><th class=\"py-2 px-3\">Claimed / Disbursed</th><th class=\"py-2 px-3\">Vested / Unlocked</th><th class=\"py-2 px-3\">Unclaimed / Available</th><th class=\"py-2 pl-3\">Time-Locked Unvested</th></tr></thead>\
                  <tbody>{pool_rows}</tbody>\
                </table>\
              </div>\
            </section>\
            {testnet_note}\
            </main>",
            net_name = escape_html_text(net_name),
            schedule_note = escape_html_text(&schedule_note),
            circ_pct = format_cap_pct(circulating_vested),
            claimed_pct = format_cap_pct(claimed_circulating),
            locked_pct = format_cap_pct(locked_unvested),
            unminted_pct = format_cap_pct(unminted_remaining),
            supply_root_esc = escape_html_text(supply_root),
        );
        (title, desc, body)
    } else {
        let title = format!("RPC Supply Snapshot - Fortscan ({net_name})");
        let desc = format!(
            "Fortitude (FORT) monetary policy for {net_name} (Chain {chain_id}): fixed 100,000,000 FORT max supply cap (60M Permissionless Network Rewards, 30M Fortitude Grants DAO, 10M Grexie: 8M Dev 10y + 500K FIP-119 Liquidity + 500K Advisory + 1M Investor)."
        );
        let status_line = if chain_id == 4134 {
            "Fortitude Mainnet (Chain 4134) is not yet live; live testnet supply is available on Maranaia Testnet (Chain 4314) at https://fortscan.grexie.com/supply."
        } else {
            "No valid certified RPC supply snapshot is currently available; verifying ML-DSA-65 finality certificate in browser."
        };
        let body = format!(
            "<main class=\"mx-auto max-w-6xl space-y-4 px-4 py-6\" data-ssr=\"fortscan-supply\">\
              <h1 class=\"text-[22px] font-bold\">RPC Supply Snapshot (verifying ML-DSA-65 finality certificate in browser...) — {net_name} (Chain {chain_id})</h1>\
              <p class=\"text-[13px] text-[#52525B] dark:text-[#9CA3AF]\">{status_line}</p>\
              <p class=\"text-[13px]\">Max Supply Cap (FIP-100): <strong>100,000,000 FORT</strong> (60% Permissionless Rewards / 30% Fortitude Grants DAO / 10% Grexie: 8M Dev 10y + 500K FIP-119 Liquidity + 500K Advisory + 1M Investor).</p>\
            </main>",
            net_name = escape_html_text(net_name),
            status_line = escape_html_text(status_line),
        );
        (title, desc, body)
    };

    let mut out = html.to_string();
    if let (Some(ts), Some(te)) = (out.find("<title>"), out.find("</title>")) {
        if te > ts + 7 {
            out.replace_range(ts + 7..te, &escape_html_text(&page_title));
        }
    }
    if let Some(root_idx) = out.find("<div id=\"root\"></div>") {
        let replacement = format!("<div id=\"root\">{ssr_body}</div>");
        out.replace_range(root_idx..root_idx + "<div id=\"root\"></div>".len(), &replacement);
    }
    if let Some(head_end) = out.to_ascii_lowercase().find("</head>") {
        let meta_override = format!(
            "<meta property=\"og:title\" content=\"{}\" />\n    <meta property=\"og:description\" content=\"{}\" />\n    ",
            escape_html_attr(&page_title),
            escape_html_attr(&meta_desc)
        );
        out.insert_str(head_end, &meta_override);
    }
    out.into_bytes()
}

pub fn render_index_html_for(path: &str) -> Vec<u8> {
    let token = std::env::var("POSTHOG_PROJECT_TOKEN").ok();
    let host = std::env::var("POSTHOG_HOST").ok();
    let ui_host = std::env::var("POSTHOG_UI_HOST").ok();
    render_index_html_for_path(
        vfs::INDEX_HTML,
        path,
        token.as_deref(),
        host.as_deref(),
        ui_host.as_deref(),
    )
}

pub fn render_index_html() -> Vec<u8> {
    render_index_html_for("/")
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    static CURRENT_META: RefCell<Option<(AuthContext, RateLimitStatus)>> = const { RefCell::new(None) };
    static CURRENT_PATH: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Strictly validates the request `Origin` against the allowlisted Honeypot wallet origin
/// for deploy-intent & deploy-bundle CORS responses (never emits wildcard `*`) (`FORTSCAN-003`).
pub fn allowed_honeypot_cors_origin(origin_hdr: Option<&str>) -> Option<String> {
    let origin = origin_hdr?.trim().trim_end_matches('/');
    if origin.is_empty() {
        return None;
    }
    if origin == "https://honeypot.grexie.com" {
        return Some(origin.to_string());
    }
    if let Ok(custom) = std::env::var("HONEYPOT_PUBLIC_URL") {
        let clean = custom.trim().trim_end_matches('/');
        if !clean.is_empty() && origin == clean {
            return Some(origin.to_string());
        }
    }
    None
}

/// Strict same-origin CSRF defense for cookie-authenticated mutations (`FORTSCAN-013`):
/// 1. If `Sec-Fetch-Site` is present, requires exact `"same-origin"` (blocks `"same-site"`, `"cross-site"`).
/// 2. Requires `Origin` header matching `public_origin` exactly.
/// 3. When `require_json_ct` is true, requires `Content-Type: application/json` (blocks simple form/text/plain POSTs).
pub fn verify_cookie_csrf_headers(
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    content_type: Option<&str>,
    public_origin: &str,
    require_json_ct: bool,
) -> Result<(), &'static str> {
    if let Some(sfs) = sec_fetch_site.map(str::trim).filter(|s| !s.is_empty()) {
        if !sfs.eq_ignore_ascii_case("same-origin") {
            return Err("cross-site or same-site cookie mutation rejected (Sec-Fetch-Site must be same-origin)");
        }
    }
    let Some(orig) = origin.map(|s| s.trim().trim_end_matches('/')).filter(|s| !s.is_empty()) else {
        return Err("missing Origin header on cookie-authenticated mutation");
    };
    if orig != public_origin.trim_end_matches('/') {
        return Err("Origin header does not match Fortscan public origin");
    }
    if require_json_ct {
        let ct = content_type.map(str::trim).unwrap_or("");
        let media = ct.split(';').next().unwrap_or("").trim();
        if !media.eq_ignore_ascii_case("application/json") {
            return Err("Content-Type must be application/json for cookie-authenticated mutations");
        }
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn verify_cookie_csrf(
    request: &IncomingRequest,
    public_origin: &str,
    require_json_ct: bool,
) -> Result<(), &'static str> {
    let origin = auth::first_header(request, "origin");
    let sfs = auth::first_header(request, "sec-fetch-site");
    let ct = auth::first_header(request, "content-type");
    verify_cookie_csrf_headers(
        origin.as_deref(),
        sfs.as_deref(),
        ct.as_deref(),
        public_origin,
        require_json_ct,
    )
}

#[cfg(target_arch = "wasm32")]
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
        if matches!(host_only, "fortscan.grexie.com" | "fortscan.solid.grexie.com") {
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

/// Rate-limited public handler for `GET /api/v1/deploy-bundles/:id` (`FORTSCAN-004`).
pub fn handle_public_deploy_bundle_get(
    bundle_id: &str,
    client_ip: &str,
    public_origin: &str,
) -> (u16, Value) {
    let rl = auth::check_auth_ip_rate_limit(client_ip);
    if !rl.allowed {
        return (
            429,
            json!({ "error": "rate limit exceeded", "retry_after_seconds": rl.retry_after_s }),
        );
    }
    deploy_intent::get_deploy_bundle(bundle_id, public_origin, None)
}

/// Rate-limited public handler for `GET /api/v1/deploy-intents/:id` (`FORTSCAN-004`).
pub fn handle_public_deploy_intent_get(
    intent_id: &str,
    include_payload: bool,
    client_ip: &str,
    public_origin: &str,
) -> (u16, Vec<u8>) {
    let rl = auth::check_auth_ip_rate_limit(client_ip);
    if !rl.allowed {
        return (
            429,
            serde_json::to_vec(
                &json!({ "error": "rate limit exceeded", "retry_after_seconds": rl.retry_after_s }),
            )
            .unwrap_or_else(|_| b"{}".to_vec()),
        );
    }
    deploy_intent::get_deploy_intent_bytes(intent_id, include_payload, public_origin)
}

/// Rate-limited public handler for `GET /api/v1/oauth/client/:id` (`FORTSCAN-004`).
pub fn handle_public_oauth_client_get(client_id: &str, client_ip: &str) -> (u16, Value) {
    let rl = auth::check_auth_ip_rate_limit(client_ip);
    if !rl.allowed {
        return (
            429,
            json!({ "error": "too_many_requests", "retry_after_seconds": rl.retry_after_s }),
        );
    }
    let cid = client_id.trim();
    let client = oauth::get_client(cid);
    (
        200,
        json!({
            "found": client.is_some(),
            "client_id": cid,
            "client_name": client.as_ref().map(|c| c.client_name.as_str()).unwrap_or("MCP Client"),
            "redirect_uris": client.map(|c| c.redirect_uris).unwrap_or_default()
        }),
    )
}

/// Shared verified-source lookup backing BOTH `/api/v1/sources/:addr` and `/api/v1/contracts/:addr/source`
/// (`FORTSCAN-005`, `FORTSCAN-004`). Returns `(bytes, cache_control)` where matched verified bundles
/// receive `public, max-age=300, immutable` from the `(address, code_hash)` bounded cache and stale /
/// unverified responses receive `no-store`.
pub fn handle_verified_source_get_with_cache(
    chain_id: u64,
    addr: &str,
) -> Result<(Vec<u8>, &'static str), (u16, String)> {
    match verify::load_verified_source_checked_with_status(chain_id, addr) {
        Ok(Some((raw_bytes, true))) => Ok((raw_bytes, "public, max-age=300, immutable")),
        Ok(Some((raw_bytes, false))) => Ok((raw_bytes, "no-store")),
        Ok(None) => Err((404, "verified source not found".to_string())),
        Err(e) => Err((400, e)),
    }
}

/// Shared verified-source lookup backing BOTH `/api/v1/sources/:addr` and `/api/v1/contracts/:addr/source` (`FORTSCAN-005`).
pub fn handle_verified_source_get(chain_id: u64, addr: &str) -> Result<Vec<u8>, (u16, String)> {
    handle_verified_source_get_with_cache(chain_id, addr).map(|(bytes, _)| bytes)
}

#[cfg(target_arch = "wasm32")]
struct FortscanServer;

#[cfg(target_arch = "wasm32")]
wasi::http::proxy::export!(FortscanServer);

#[cfg(target_arch = "wasm32")]
impl wasi::exports::http::incoming_handler::Guest for FortscanServer {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        CURRENT_META.with(|m| *m.borrow_mut() = None);

        let method = request.method();
        let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let (path, query) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path.as_str(), ""),
        };
        CURRENT_PATH.with(|p| *p.borrow_mut() = path.to_string());
        let host_hdr = resolve_request_host(&request);
        let public_origin = oauth::resolve_public_origin(host_hdr.as_deref());
        let rp_id = passkey::resolve_rp_id(host_hdr.as_deref());

        if matches!(method, Method::Options) {
            let origin_hdr = auth::first_header(&request, "origin");
            send_cors_preflight(response_out, path, origin_hdr.as_deref());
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
                    "version": env!("CARGO_PKG_VERSION"),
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
            handle_oauth_route(&method, path, query, &request, &public_origin, response_out);
            return;
        }

        // Passkey Developer Portal Endpoints (/api/v1/dev/*) — separate anti-abuse auth bucket
        if path.starts_with("/api/v1/dev/") {
            handle_dev_passkey_api(&method, path, &request, &rp_id, &public_origin, response_out);
            return;
        }

        // Honeypot Deploy-Bundle Read & Authenticated Step-Progress Callback (CORS restricted strictly to Honeypot origin, `FORTSCAN-003`)
        if let Some(rest) = path.strip_prefix("/api/v1/deploy-bundles/") {
            let origin_hdr = auth::first_header(&request, "origin");
            let allowed_cors = allowed_honeypot_cors_origin(origin_hdr.as_deref());
            let mut cors_hdrs: Vec<(&str, &str)> = vec![("vary", "Origin")];
            if let Some(ref o) = allowed_cors {
                cors_hdrs.push(("access-control-allow-origin", o.as_str()));
            }
            if matches!(method, Method::Get) && !rest.contains('/') {
                let ip = auth::extract_client_ip(&request);
                let (st, res) = handle_public_deploy_bundle_get(rest, &ip, &public_origin);
                send_json_with_headers(response_out, st, "no-store", &res, false, &cors_hdrs);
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
                            &cors_hdrs,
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
                                &cors_hdrs,
                            );
                            return;
                        }
                    };
                    let cb_secret_hdr = auth::first_header(&request, "x-callback-secret");
                    let (st, res) = deploy_intent::record_deploy_bundle_progress(
                        bundle_id,
                        &body,
                        cb_secret_hdr.as_deref(),
                        &public_origin,
                    );
                    send_json_with_headers(response_out, st, "no-store", &res, false, &cors_hdrs);
                    return;
                }
            }
        }

        // Honeypot Deploy-Intent Read & Authenticated Completion Callback (CORS restricted strictly to Honeypot origin, `FORTSCAN-003`)
        if let Some(rest) = path.strip_prefix("/api/v1/deploy-intents/") {
            let origin_hdr = auth::first_header(&request, "origin");
            let allowed_cors = allowed_honeypot_cors_origin(origin_hdr.as_deref());
            let mut cors_hdrs: Vec<(&str, &str)> = vec![("vary", "Origin")];
            if let Some(ref o) = allowed_cors {
                cors_hdrs.push(("access-control-allow-origin", o.as_str()));
            }
            if matches!(method, Method::Get) && !rest.contains('/') {
                let ip = auth::extract_client_ip(&request);
                let include_payload = parse_query_param(query, "meta") != Some("1");
                let (st, raw_bytes) =
                    handle_public_deploy_intent_get(rest, include_payload, &ip, &public_origin);
                send_bytes_with_headers(
                    response_out,
                    st,
                    "application/json; charset=utf-8",
                    "no-store",
                    &raw_bytes,
                    false,
                    None,
                    &cors_hdrs,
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
                            &cors_hdrs,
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
                                &cors_hdrs,
                            );
                            return;
                        }
                    };
                    let cb_secret_hdr = auth::first_header(&request, "x-callback-secret");
                    let (st, res) = deploy_intent::complete_deploy_intent(
                        intent_id,
                        &body,
                        cb_secret_hdr.as_deref(),
                        &public_origin,
                    );
                    send_json_with_headers(response_out, st, "no-store", &res, false, &cors_hdrs);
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

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
fn handle_oauth_route(
    method: &Method,
    path: &str,
    query: &str,
    request: &IncomingRequest,
    public_origin: &str,
    out: ResponseOutparam,
) {
    if path == "/oauth/authorize" && matches!(method, Method::Get | Method::Head) {
        let params = oauth::parse_form_or_query(query);
        let client_id = params.get("client_id").map(|s| s.as_str()).unwrap_or("");
        let redirect_uri = params.get("redirect_uri").map(|s| s.as_str()).unwrap_or("");
        // Fail closed on unregistered client_id or mismatched redirect_uri (`FORTSCAN-004`)
        if !client_id.is_empty() || !redirect_uri.is_empty() {
            if let Err((st, body)) =
                oauth::validate_registered_client_redirect(client_id, redirect_uri)
            {
                send_json(out, st, "no-store", &body, false);
                return;
            }
        }
        let html = render_index_html_for(path);
        send_bytes(
            out,
            200,
            "text/html; charset=utf-8",
            "no-store",
            &html,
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
        let ip = auth::extract_client_ip(request);
        let (st, res) = handle_public_oauth_client_get(client_id, &ip);
        send_json(out, st, "no-store", &res, false);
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
        let dcr_rl = auth::check_dcr_ip_rate_limit(&ip);
        if !dcr_rl.allowed {
            send_json_with_headers(
                out,
                429,
                "no-store",
                &json!({ "error": "too_many_registrations", "retry_after_seconds": dcr_rl.retry_after_s }),
                false,
                &[("access-control-allow-origin", "*")],
            );
            return;
        }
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
        if let Err(msg) = verify_cookie_csrf(request, public_origin, true) {
            send_json(out, 403, "no-store", &json!({ "error": msg }), false);
            return;
        }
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
        let Some((_acct, sess)) = passkey::resolve_session(&sess_tok) else {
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
        let (st, res) = oauth::approve_authorization(&sess, &body);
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

#[cfg(target_arch = "wasm32")]
fn handle_dev_passkey_api(
    method: &Method,
    path: &str,
    request: &IncomingRequest,
    rp_id: &str,
    public_origin: &str,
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
        let reg_rl = auth::check_register_ip_rate_limit(&ip);
        if !reg_rl.allowed {
            send_json(
                out,
                429,
                "no-store",
                &json!({
                    "error": "too_many_registrations",
                    "retry_after_seconds": reg_rl.retry_after_s
                }),
                false,
            );
            return;
        }
        let body = read_incoming_body(request, 16 * 1024).unwrap_or_default();
        let req: passkey::RegisterOptionsReq =
            serde_json::from_slice(&body).unwrap_or_default();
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
                // HttpOnly SameSite=Strict session cookie ONLY — NEVER leak `session_token` in JSON (`FORTSCAN-013`)
                let cookie = passkey::build_session_set_cookie(&ok.session_token, rp_id);
                send_json_with_headers(
                    out,
                    200,
                    "no-store",
                    &json!({
                        "ok": true,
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
        let body = read_incoming_body(request, 16 * 1024).unwrap_or_default();
        let req: passkey::LoginOptionsReq =
            serde_json::from_slice(&body).unwrap_or_default();
        match passkey::begin_login(rp_id, req.purpose.as_deref()) {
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
                // HttpOnly SameSite=Strict session cookie ONLY — NEVER leak `session_token` in JSON (`FORTSCAN-013`)
                let cookie = passkey::build_session_set_cookie(&ok.session_token, rp_id);
                send_json_with_headers(
                    out,
                    200,
                    "no-store",
                    &json!({
                        "ok": true,
                        "account": ok.account,
                        "credential_label": ok.credential.label,
                        "fresh_passkey_ceremony": true,
                        "user_verified": ok.session.user_verified,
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
        if let Err(msg) = verify_cookie_csrf(request, public_origin, false) {
            send_json(out, 403, "no-store", &json!({ "error": msg }), false);
            return;
        }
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
        if let Err(msg) = verify_cookie_csrf(request, public_origin, true) {
            send_json(out, 403, "no-store", &json!({ "error": msg }), false);
            return;
        }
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
        if let Err(msg) = verify_cookie_csrf(request, public_origin, false) {
            send_json(out, 403, "no-store", &json!({ "error": msg }), false);
            return;
        }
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
    #[cfg(target_arch = "wasm32")]
    {
        let dt = wall_clock::now();
        dt.seconds
            .saturating_mul(1000)
            .saturating_add((dt.nanoseconds / 1_000_000) as u64)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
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

    let mcp_session_id = auth::first_header(request, "mcp-session-id");
    let (status, resp_opt) =
        mcp::handle_jsonrpc_with_session(&body, auth, public_origin, mcp_session_id.as_deref());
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

fn is_hex_64(s: &str) -> bool {
    let c = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_decimal_u64(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok()
}

fn is_even_hex_range(s: &str, min_hex: usize, max_hex: usize) -> bool {
    let c = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    c.len() >= min_hex
        && c.len() <= max_hex
        && c.len() % 2 == 0
        && c.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Strictly validates RPC proxy subpaths, blocking percent-encoding (`%`), query/fragment/semicolon
/// smuggling (`?`, `#`, `;`), traversal (`..`), and validating every dynamic path parameter (`FORTSCAN-006`).
pub fn is_allowed_rpc_subpath(subpath: &str) -> bool {
    if !subpath.starts_with('/')
        || subpath.starts_with("//")
        || subpath.contains("..")
        || subpath.contains("//")
        || subpath.contains('\\')
        || subpath.contains('%')
        || subpath.contains('#')
        || subpath.contains('?')
        || subpath.contains(';')
        || subpath.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }
    if matches!(
        subpath,
        "/" | "/status"
            | "/protocol-params"
            | "/mempool"
            | "/validators"
            | "/committee"
            | "/supply"
            | "/deferred"
            | "/blocks"
            | "/logs"
            | "/notes"
            | "/call"
            | "/prover/status"
            | "/archive/segments"
            | "/storage/status"
            | "/storage/sectors"
            | "/finality/latest"
            | "/finality/list"
    ) {
        return true;
    }

    let segs: Vec<&str> = subpath.trim_start_matches('/').split('/').collect();
    match segs.as_slice() {
        ["block", id] => *id == "latest" || *id == "pending" || is_decimal_u64(id),
        ["block", h, "receipts"] => is_decimal_u64(h),
        ["block", "hash", h] => is_hex_64(h),
        ["block-header", h] => is_decimal_u64(h),
        ["finality", h] => is_decimal_u64(h),
        ["tx", h] | ["receipt", h] | ["tx-status", h] | ["nullifier", h] | ["proof", h] | ["deferred", h] => {
            is_hex_64(h)
        }
        ["proof", "storage", a, slot] => {
            verify::is_valid_fort_address(a) && is_even_hex_range(slot, 2, 128)
        }
        ["note-path", idx] => is_decimal_u64(idx),
        ["notes", "epoch", ep] => is_decimal_u64(ep),
        ["account", a] | ["code", a] | ["custody", a] => verify::is_valid_fort_address(a),
        ["custody", a, "bucket", b] => {
            verify::is_valid_fort_address(a) && is_even_hex_range(b, 2, 128)
        }
        ["storage", a, slot] => {
            verify::is_valid_fort_address(a) && is_even_hex_range(slot, 2, 128)
        }
        ["sponsor", id] => verify::is_valid_fort_address(id) || is_hex_64(id),
        _ => false,
    }
}

/// Strictly allowlists read-only JSON-RPC methods on `POST /rpc` and rejects batch arrays (`FORTSCAN-006`).
pub fn validate_jsonrpc_readonly_request(body: &[u8]) -> Result<(), (u16, Value)> {
    const ALLOWED_READ_METHODS: &[&str] = &[
        "fort_status",
        "fort_chainId",
        "fort_blockNumber",
        "fort_getBlockByNumber",
        "fort_getBlockByHash",
        "fort_getTransactionByHash",
        "fort_getTransactionReceipt",
        "fort_call",
        "fort_getCode",
        "fort_getStorageAt",
        "fort_getLogs",
        "fort_getSupply",
        "fort_getValidators",
        "fort_getCommittee",
        "fort_getFinalityCertificate",
        "fort_getNullifierStatus",
        "fort_getProtocolParams",
        "fort_estimateFee",
        "eth_chainId",
        "eth_blockNumber",
        "net_version",
        "web3_clientVersion",
    ];
    let parsed: Value = serde_json::from_slice(body).map_err(|_| {
        (
            400,
            json!({ "error": "JSON-RPC body must be a valid single JSON object" }),
        )
    })?;
    let Some(obj) = parsed.as_object() else {
        return Err((
            403,
            json!({ "error": "JSON-RPC batch arrays and non-object payloads are forbidden on the explorer proxy" }),
        ));
    };
    let Some(method) = obj.get("method").and_then(|v| v.as_str()).map(str::trim) else {
        return Err((400, json!({ "error": "missing JSON-RPC `method` field" })));
    };
    if !ALLOWED_READ_METHODS.iter().any(|m| *m == method) {
        return Err((
            403,
            json!({
                "error": format!("JSON-RPC method `{method}` is not permitted on the read-only explorer proxy")
            }),
        ));
    }
    Ok(())
}

/// Validates `POST /rpc/call` read-only contract call payload (`FORTSCAN-006`).
pub fn validate_rpc_call_body(body: &[u8]) -> Result<(), (u16, Value)> {
    let parsed: Value = serde_json::from_slice(body)
        .map_err(|_| (400, json!({ "error": "/rpc/call body must be a valid JSON object" })))?;
    let Some(obj) = parsed.as_object() else {
        return Err((400, json!({ "error": "/rpc/call body must be a JSON object" })));
    };
    let to = obj
        .get("to")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !verify::is_valid_fort_address(&to) {
        return Err((400, json!({ "error": "/rpc/call `to` must be a valid fort1... address" })));
    }
    let data = obj
        .get("data_hex")
        .or_else(|| obj.get("data"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !is_even_hex_range(data.trim(), 8, 131_072) {
        return Err((
            400,
            json!({ "error": "/rpc/call `data_hex` must be even-length hex (4..=65536 bytes)" }),
        ));
    }
    Ok(())
}

/// Strictly allowlists query parameters per `/rpc/*` route and rejects `#`, `%`, control chars,
/// duplicate keys, unknown parameters, or unbounded scan ranges (`FORTSCAN-006`, `EXPLORER-005`).
pub fn validate_rpc_query(subpath: &str, clean_q: &str) -> Result<(), &'static str> {
    if clean_q.is_empty() {
        return Ok(());
    }
    if clean_q.len() > 512
        || clean_q
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'#' | b'%' | b'\\' | b';'))
    {
        return Err("disallowed characters in RPC query string");
    }

    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for raw_pair in clean_q.split('&') {
        if raw_pair.is_empty() {
            return Err("empty query parameter");
        }
        let Some((k, v)) = raw_pair.split_once('=') else {
            return Err("malformed query parameter (expected key=value)");
        };
        if k.is_empty() || v.is_empty() || pairs.iter().any(|(ek, _)| *ek == k) {
            return Err("duplicate or empty query parameter");
        }
        pairs.push((k, v));
    }

    let is_bool_str = |v: &str| matches!(v, "true" | "false");
    let is_bit_or_bool = |v: &str| matches!(v, "0" | "1" | "true" | "false");
    let is_ident_event = |v: &str| {
        !v.is_empty()
            && v.len() <= 64
            && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };

    let segs: Vec<&str> = subpath.trim_start_matches('/').split('/').collect();
    match (subpath, segs.as_slice()) {
        ("/blocks", _) => {
            let mut from_v: Option<u64> = None;
            let mut to_v: Option<u64> = None;
            for &(k, v) in &pairs {
                match k {
                    "from" => {
                        if !is_decimal_u64(v) {
                            return Err("invalid `from` block height");
                        }
                        from_v = v.parse::<u64>().ok();
                    }
                    "to" => {
                        if !is_decimal_u64(v) {
                            return Err("invalid `to` block height");
                        }
                        to_v = v.parse::<u64>().ok();
                    }
                    "witnesses" => {
                        if !is_bool_str(v) {
                            return Err("invalid `witnesses` boolean");
                        }
                    }
                    _ => return Err("unknown query parameter on /blocks"),
                }
            }
            if from_v.is_some() != to_v.is_some() {
                return Err("/blocks requires both `from` and `to` when specifying a block range");
            }
            if let (Some(f), Some(t)) = (from_v, to_v) {
                if t < f || t.saturating_sub(f) > 100 {
                    return Err("/blocks range must satisfy 0 <= to - from <= 100");
                }
            }
            Ok(())
        }
        ("/logs", _) => {
            let mut from_b: Option<u64> = None;
            let mut to_b: Option<u64> = None;
            for &(k, v) in &pairs {
                match k {
                    "address" => {
                        if !verify::is_valid_fort_address(&v.to_ascii_lowercase()) {
                            return Err("invalid `address` on /logs");
                        }
                    }
                    "from_block" => {
                        if !is_decimal_u64(v) {
                            return Err("invalid `from_block` on /logs");
                        }
                        from_b = v.parse::<u64>().ok();
                    }
                    "to_block" => {
                        if !is_decimal_u64(v) {
                            return Err("invalid `to_block` on /logs");
                        }
                        to_b = v.parse::<u64>().ok();
                    }
                    "topic0" => {
                        if !is_hex_64(v) {
                            return Err("invalid `topic0` hex on /logs");
                        }
                    }
                    "event" => {
                        if !is_ident_event(v) {
                            return Err("invalid `event` filter on /logs");
                        }
                    }
                    "limit" => {
                        let Ok(n) = v.parse::<u64>() else {
                            return Err("invalid `limit` on /logs");
                        };
                        if !(1..=500).contains(&n) {
                            return Err("/logs `limit` must be 1..=500");
                        }
                    }
                    _ => return Err("unknown query parameter on /logs"),
                }
            }
            if from_b.is_some() != to_b.is_some() {
                return Err("/logs requires both `from_block` and `to_block` when specifying a block range");
            }
            if let (Some(f), Some(t)) = (from_b, to_b) {
                if t < f || t.saturating_sub(f) > 10_000 {
                    return Err("/logs range must satisfy 0 <= to_block - from_block <= 10000");
                }
            }
            Ok(())
        }
        ("/notes", _) => {
            for &(k, v) in &pairs {
                match k {
                    "from" => {
                        if !is_decimal_u64(v) {
                            return Err("invalid `from` on /notes");
                        }
                    }
                    "limit" => {
                        let Ok(n) = v.parse::<u64>() else {
                            return Err("invalid `limit` on /notes");
                        };
                        if !(1..=200).contains(&n) {
                            return Err("/notes `limit` must be 1..=200");
                        }
                    }
                    "compact" | "envelope" => {
                        if !is_bit_or_bool(v) {
                            return Err("invalid flag on /notes");
                        }
                    }
                    _ => return Err("unknown query parameter on /notes"),
                }
            }
            Ok(())
        }
        ("/finality/list", _) => {
            for &(k, v) in &pairs {
                match k {
                    "after" => {
                        if !is_decimal_u64(v) {
                            return Err("invalid `after` on /finality/list");
                        }
                    }
                    "limit" => {
                        let Ok(n) = v.parse::<u64>() else {
                            return Err("invalid `limit` on /finality/list");
                        };
                        if !(1..=200).contains(&n) {
                            return Err("/finality/list `limit` must be 1..=200");
                        }
                    }
                    _ => return Err("unknown query parameter on /finality/list"),
                }
            }
            Ok(())
        }
        (_, ["block", _]) | (_, ["block", "hash", _]) => {
            for &(k, v) in &pairs {
                if !matches!(k, "witnesses" | "header_only") || !is_bool_str(v) {
                    return Err("only `witnesses` / `header_only` booleans are allowed on /block/*");
                }
            }
            Ok(())
        }
        (_, ["tx", _]) => {
            for &(k, v) in &pairs {
                if !matches!(k, "witnesses" | "include_witness") || !is_bool_str(v) {
                    return Err("only `witnesses` / `include_witness` booleans are allowed on /tx/*");
                }
            }
            Ok(())
        }
        (_, ["account", _])
        | (_, ["code", _])
        | (_, ["storage", _, _])
        | (_, ["custody", _])
        | (_, ["custody", _, "bucket", _]) => {
            for &(k, v) in &pairs {
                if k != "height" || !is_decimal_u64(v) {
                    return Err("only decimal `height` is allowed on state lookup routes");
                }
            }
            Ok(())
        }
        _ => Err("query parameters are not permitted on this RPC route"),
    }
}

pub fn strip_chain_from_query(query: &str) -> String {
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() || pair == "chain" || pair.starts_with("chain=") {
            continue;
        }
        parts.push(pair);
    }
    parts.join("&")
}

/// Enforces opt-in + authentication privacy gate for per-tag caller history (`EXPLORER-006`):
/// 1. Disabled by default (`FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX=1` required) -> 403.
/// 2. Even when opted in, requires authenticated credential -> 401 for anonymous public callers.
pub fn check_tag_activity_access(
    auth: &AuthContext,
    opt_in_enabled: bool,
) -> Result<(), (u16, Value)> {
    if !opt_in_enabled {
        return Err((
            403,
            json!({
                "error": "Per-tag activity indexing is disabled by default for shielded privacy (EXPLORER-006). Set FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX=1 and authenticate to query tag activity.",
                "code": "tag_activity_disabled",
                "items": []
            }),
        ));
    }
    if !auth.authenticated {
        return Err((
            401,
            json!({
                "error": "Authentication required to query per-tag activity history.",
                "code": "auth_required",
                "items": []
            }),
        ));
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn cached_genesis_prefix(chain_id: u64) -> String {
    let gk = format!("genesis_pfx:{chain_id}");
    let t_now = now_ms();
    if let Some(hit) = cache::get(&gk, t_now) {
        if let Ok(s) = std::str::from_utf8(&hit.body) {
            return s.to_string();
        }
    }
    if let Ok(bytes) = rpc_fetch_bytes(chain_id, "/status") {
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(gh) = v.get("genesis_hash").and_then(|x| x.as_str()) {
                let clean = gh.trim().trim_start_matches("0x").to_ascii_lowercase();
                let pfx: String = clean.chars().take(12).collect();
                if !pfx.is_empty() {
                    cache::put(cache::CachedEntry {
                        key: gk,
                        status: 200,
                        content_type: "text/plain".to_string(),
                        cache_control: "no-store".to_string(),
                        body: pfx.as_bytes().to_vec(),
                        expires_at_ms: t_now.saturating_add(15_000),
                    });
                    return pfx;
                }
            }
        }
    }
    "nog".to_string()
}

#[cfg(target_arch = "wasm32")]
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
    if let Err(msg) = validate_rpc_query(subpath, &clean_q) {
        send_json(out, 400, "no-store", &json!({ "error": msg }), false);
        return;
    }
    let upstream_pq = if clean_q.is_empty() {
        subpath.to_string()
    } else {
        format!("{subpath}?{clean_q}")
    };

    let gen_pfx = if subpath == "/status" {
        "st".to_string()
    } else {
        cached_genesis_prefix(chain_id)
    };
    let cache_key = format!("{chain_id}:{gen_pfx}:{upstream_pq}");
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
            Ok(b) => {
                // Strictly enforce read-only JSON-RPC allowlist and `/call` schema (`FORTSCAN-006`)
                let check = if subpath == "/" {
                    validate_jsonrpc_readonly_request(&b)
                } else {
                    validate_rpc_call_body(&b)
                };
                if let Err((st, body_err)) = check {
                    send_json(out, st, "no-store", &body_err, false);
                    return;
                }
                Some(b)
            }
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

pub fn search_dynamodb(
    ddb: &dynamodb::DynamoConfig,
    chain_id: u64,
    q_trim: &str,
    allow_tag_activity: bool,
) -> Vec<Value> {
    let mut hits: Vec<Value> = Vec::new();
    let net_slug = if chain_id == 4134 { "mainnet" } else { "testnet-maranaia" };

    // Support direct ft1... Base36 tag40 search
    if q_trim.starts_with("ft1") || q_trim.starts_with("FT1") {
        if let Some(raw_hex) = tag40::extract_raw_tag32_hex(q_trim) {
            let canon_tag40 = q_trim.to_ascii_lowercase();
            if allow_tag_activity {
                if let Ok(acts) =
                    dynamodb::query_pk(ddb, chain_id, "tag_activity", "caller_tag", &raw_hex, 1, true, None)
                {
                    if !acts.is_empty() {
                        hits.push(json!({
                            "kind": "tag32",
                            "id": canon_tag40,
                            "title": format!("Caller tag40 {}…", &canon_tag40[..14]),
                            "subtitle": "Indexed contract-scoped activity found",
                            "route": format!("/{net_slug}/tag/{canon_tag40}"),
                            "badge": "TAG40",
                        }));
                        return hits;
                    }
                }
            }
            hits.push(json!({
                "kind": "tag32",
                "id": canon_tag40,
                "title": format!("Caller tag40 {}…", &canon_tag40[..14]),
                "subtitle": format!("Raw tag 0x{}…", &raw_hex[..16]),
                "route": format!("/{net_slug}/tag/{canon_tag40}"),
                "badge": "TAG40",
            }));
            return hits;
        }
    }

    let hex_clean = q_trim.trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase();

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
        if allow_tag_activity {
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

#[cfg(target_arch = "wasm32")]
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

    // Enforce same-origin CSRF check whenever a Passkey cookie session performs a POST mutation (`FORTSCAN-013`)
    if matches!(method, Method::Post) && auth.kind == auth::AuthKind::PasskeySession {
        if let Err(msg) = verify_cookie_csrf(request, public_origin, true) {
            send_json(out, 403, "no-store", &json!({ "error": msg }), false);
            return;
        }
    }

    if path == "/api/v1/github/rationale" {
        if matches!(method, Method::Get) {
            let url_raw = url_decode(parse_query_param(query, "url").unwrap_or(""));
            let expected_raw = url_decode(parse_query_param(query, "expected_hash").unwrap_or(""));
            let (st, res) = github_rationale::verify_github_rationale(
                &url_raw,
                &expected_raw,
                &auth.account_id,
            );
            let cc = if st == 200 && res["status"].as_str() != Some("unavailable") {
                "public, max-age=300"
            } else {
                "no-store"
            };
            send_json(out, st, cc, &res, false);
            return;
        }
        if matches!(method, Method::Post) {
            let body = match read_incoming_body(request, 8 * 1024) {
                Ok(b) => b,
                Err(e) => {
                    send_json(out, 413, "no-store", &json!({ "error": e }), false);
                    return;
                }
            };
            #[derive(serde::Deserialize)]
            struct RationaleReq {
                url: String,
                expected_hash: String,
            }
            let parsed: RationaleReq = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    send_json(
                        out,
                        400,
                        "no-store",
                        &json!({ "error": format!("invalid rationale JSON body: {e}") }),
                        false,
                    );
                    return;
                }
            };
            let (st, res) = github_rationale::verify_github_rationale(
                &parsed.url,
                &parsed.expected_hash,
                &auth.account_id,
            );
            send_json(out, st, "no-store", &res, false);
            return;
        }
        send_json(out, 405, "no-store", &json!({ "error": "method not allowed" }), false);
        return;
    }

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

    if matches!(method, Method::Post) && path == "/api/v1/admin/reconcile" {
        if !auth.authenticated || !auth.has_scope("admin") {
            send_json(
                out,
                403,
                "no-store",
                &json!({ "error": "admin scope required for index reconciliation" }),
                false,
            );
            return;
        }
        let Some(ddb) = dynamodb::DynamoConfig::from_env() else {
            send_json(
                out,
                503,
                "no-store",
                &json!({ "error": "DynamoDB is not configured on this instance" }),
                false,
            );
            return;
        };
        let body = read_incoming_body(request, 16 * 1024).unwrap_or_default();
        let req_val: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
        let force_reset = req_val["force_reset"].as_bool().unwrap_or(false);
        let max_blocks = req_val["max_blocks"]
            .as_u64()
            .unwrap_or(100)
            .clamp(1, 200);
        match tx_index::reconcile_dynamodb_index(chain_id, &ddb, force_reset, max_blocks) {
            Ok(report) => send_json(out, 200, "no-store", &json!(report), false),
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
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

    if let Some(addr) = path.strip_prefix("/api/v1/sources/").or_else(|| {
        path.strip_prefix("/api/v1/contracts/")
            .and_then(|r| r.strip_suffix("/source"))
    }) {
        match handle_verified_source_get_with_cache(chain_id, addr) {
            Ok((raw_bytes, cc)) => send_bytes(
                out,
                200,
                "application/json; charset=utf-8",
                cc,
                &raw_bytes,
                false,
                None,
            ),
            Err((st, msg)) => send_json(out, st, "no-store", &json!({ "error": msg }), false),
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
        let idx_cursor = dynamodb::get_item_pk(&ddb, chain_id, "meta", "key", "indexer_cursor");
        let od_cursor = dynamodb::get_item_pk(&ddb, chain_id, "meta", "key", "on_demand_cursor")
            .ok()
            .flatten();
        match idx_cursor {
            Ok(idx_opt) => {
                let idx_h = idx_opt
                    .as_ref()
                    .and_then(|v| v["height"].as_u64())
                    .unwrap_or(0);
                let od_h = od_cursor
                    .as_ref()
                    .and_then(|v| v["height"].as_u64())
                    .unwrap_or(0);
                let primary = if od_h >= idx_h && od_cursor.is_some() {
                    od_cursor.clone()
                } else {
                    idx_opt.clone()
                };
                let mut payload = primary.unwrap_or_else(|| {
                    json!({ "height": 0, "block_hash": "", "indexed_block1_hash": "", "updated_at": "" })
                });
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert(
                        "indexer_cursor".to_string(),
                        idx_opt.unwrap_or(Value::Null),
                    );
                    obj.insert(
                        "on_demand_cursor".to_string(),
                        od_cursor.unwrap_or(Value::Null),
                    );
                }
                send_json(
                    out,
                    200,
                    "public, max-age=2, stale-while-revalidate=5",
                    &payload,
                    false,
                );
            }
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if path == "/api/v1/contracts" {
        if chain_id == 4314 {
            tx_index::sync_tip_to_dynamodb(chain_id, &ddb);
        }
        let category = parse_query_param(query, "category")
            .unwrap_or("ALL")
            .to_ascii_uppercase();
        match dynamodb::query_pk(&ddb, chain_id, "directory", "category", &category, limit, true, None) {
            Ok(mut items) => {
                verify::reconcile_directory_items(chain_id, &ddb, &mut items);
                send_json(
                    out,
                    200,
                    "public, max-age=5, stale-while-revalidate=15",
                    &json!({ "chain_id": chain_id, "category": category, "items": items }),
                    false,
                );
            }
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
            Ok(mut item) => {
                if let Some(ref mut v) = item {
                    verify::reconcile_contract_verified_flag(chain_id, &ddb, v);
                }
                send_json(
                    out,
                    200,
                    "public, max-age=5, stale-while-revalidate=15",
                    &json!({ "item": item }),
                    false,
                );
            }
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if let Some(rest) = path.strip_prefix("/api/v1/tags/") {
        if let Some(tag_hex) = rest.strip_suffix("/activity") {
            if let Err((st, body)) =
                check_tag_activity_access(auth, tx_index::tag_activity_indexing_enabled())
            {
                send_json(out, st, "no-store", &body, false);
                return;
            }
            let Some(clean) = tag40::extract_raw_tag32_hex(tag_hex) else {
                send_json(
                    out,
                    400,
                    "no-store",
                    &json!({ "error": "invalid tag (expected ft1... tag40 or 64-hex raw tag)" }),
                    false,
                );
                return;
            };
            match dynamodb::query_pk(&ddb, chain_id, "tag_activity", "caller_tag", &clean, limit, true, None) {
                Ok(items) => send_json(
                    out,
                    200,
                    "private, no-store",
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
                send_json(out, 200, "public, max-age=300, stale-while-revalidate=3600", &item, false)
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
                send_json(out, 200, "public, max-age=300, stale-while-revalidate=3600", &item, false)
            }
            Ok(None) => send_json(out, 404, "no-store", &json!({ "error": "nullifier not found" }), false),
            Err(e) => send_json(out, 502, "no-store", &json!({ "error": e }), false),
        }
        return;
    }

    if path == "/api/v1/search" {
        if chain_id == 4314 {
            tx_index::sync_tip_to_dynamodb(chain_id, &ddb);
        }
        let q = url_decode(parse_query_param(query, "q").unwrap_or(""));
        let allow_tag = auth.authenticated && tx_index::tag_activity_indexing_enabled();
        let hits = search_dynamodb(&ddb, chain_id, q.trim(), allow_tag);
        send_json(out, 200, if allow_tag { "private, no-store" } else { "public, max-age=5" }, &json!({ "hits": hits }), false);
        return;
    }

    send_json(out, 404, "no-store", &json!({ "error": "unknown api route" }), false);
}

#[cfg(target_arch = "wasm32")]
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
    if let Some(chain_id) = supply_route_chain_id(trimmed) {
        let now = now_ms();
        let cache_key = format!("ssr:supply:{chain_id}");
        if let Some(hit) = cache::get(&cache_key, now) {
            send_bytes(
                out,
                hit.status,
                &hit.content_type,
                &hit.cache_control,
                &hit.body,
                is_head,
                None,
            );
            return;
        }
        let supply_opt = rpc_fetch_json(chain_id, "/supply").ok();
        let valid_snapshot = supply_opt
            .as_ref()
            .is_some_and(|s| is_valid_ssr_supply_snapshot(s, chain_id));
        let html = render_supply_ssr_html(&render_index_html_for(path), chain_id, supply_opt.as_ref(), Some(now));
        let cc = if valid_snapshot {
            "public, max-age=5, stale-while-revalidate=15"
        } else {
            "no-store"
        };
        if valid_snapshot {
            cache::put(cache::CachedEntry {
                key: cache_key,
                status: 200,
                content_type: "text/html; charset=utf-8".to_string(),
                cache_control: cc.to_string(),
                body: html.clone(),
                expires_at_ms: now.saturating_add(5_000),
            });
        }
        send_bytes(out, 200, "text/html; charset=utf-8", cc, &html, is_head, None);
        return;
    }

    if trimmed.is_empty() || trimmed == "index.html" || !trimmed.contains('.') {
        let html = render_index_html_for(path);
        let cc = if is_auth_csp_path(path) {
            "no-store"
        } else {
            "public, max-age=60, stale-while-revalidate=300"
        };
        send_bytes(
            out,
            200,
            "text/html; charset=utf-8",
            cc,
            &html,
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

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
fn security_headers(headers: &Fields, content_type: &str, cache_control: &str, body_len: usize) {
    let env_csp = std::env::var("CONTENT_SECURITY_POLICY").ok();
    let csp = CURRENT_PATH.with(|p| resolve_csp_for_path(&p.borrow(), env_csp.as_deref()));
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

    let is_public_cacheable = cache_control.starts_with("public");

    CURRENT_META.with(|cell| {
        if let Some((ref ctx, ref rl)) = *cell.borrow() {
            let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
            if !is_public_cacheable {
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
                // Never emit user-specific `X-Fortscan-Auth` on `Cache-Control: public` responses (`FORTSCAN-018`)
                let auth_tag = if ctx.authenticated {
                    format!("{}:{}", ctx.kind.as_str(), ctx.label)
                } else {
                    "anonymous".to_string()
                };
                let _ = headers.set(&"x-fortscan-auth".to_string(), &[auth_tag.into_bytes()]);
                let _ = headers.set(&"vary".to_string(), &[b"Authorization, X-API-Key, Cookie".to_vec()]);
            }
        }
    });
}

#[cfg(target_arch = "wasm32")]
fn send_cors_preflight(out: ResponseOutparam, path: &str, origin_hdr: Option<&str>) {
    let headers = Fields::new();
    security_headers(&headers, "text/plain; charset=utf-8", "no-store", 0);
    let is_deploy_route = path.starts_with("/api/v1/deploy-intents/")
        || path.starts_with("/api/v1/deploy-bundles/");
    if is_deploy_route {
        let _ = headers.set(&"vary".to_string(), &[b"Origin".to_vec()]);
        if let Some(allowed) = allowed_honeypot_cors_origin(origin_hdr) {
            let _ = headers.set(&"access-control-allow-origin".to_string(), &[allowed.into_bytes()]);
            let _ = headers.set(
                &"access-control-allow-headers".to_string(),
                &[b"Content-Type, X-Callback-Secret".to_vec()],
            );
        }
    } else {
        let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
        let _ = headers.set(
            &"access-control-allow-headers".to_string(),
            &[b"Content-Type, X-API-Key, Authorization, Mcp-Session-Id".to_vec()],
        );
    }
    let _ = headers.set(
        &"access-control-allow-methods".to_string(),
        &[b"GET, POST, DELETE, OPTIONS".to_vec()],
    );
    let _ = headers.set(&"access-control-max-age".to_string(), &[b"86400".to_vec()]);
    write_response(out, 204, headers, b"", false);
}

#[cfg(target_arch = "wasm32")]
fn send_json(out: ResponseOutparam, status: u16, cache_control: &str, value: &Value, is_head: bool) {
    send_json_with_headers(out, status, cache_control, value, is_head, &[]);
}

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_proxy_subpath_blocks_percent_traversal_and_smuggling() {
        let valid_addr = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";
        let valid_hash = "aa".repeat(32);

        // Allowed canonical routes
        assert!(is_allowed_rpc_subpath("/status"));
        assert!(is_allowed_rpc_subpath("/block/123"));
        assert!(is_allowed_rpc_subpath("/block/123/receipts"));
        assert!(is_allowed_rpc_subpath(&format!("/block/hash/{valid_hash}")));
        assert!(is_allowed_rpc_subpath(&format!("/tx/{valid_hash}")));
        assert!(is_allowed_rpc_subpath(&format!("/code/{valid_addr}")));
        assert!(is_allowed_rpc_subpath(&format!("/storage/{valid_addr}/{valid_hash}")));
        assert!(is_allowed_rpc_subpath(&format!("/proof/storage/{valid_addr}/{valid_hash}")));
        assert!(is_allowed_rpc_subpath(&format!("/custody/{valid_addr}/bucket/{valid_hash}")));

        // Disallowed traversal, percent-encoding, query/fragment smuggling (`FORTSCAN-006`)
        for bad in [
            "/block/%2e%2e/admin",
            "/tx/abc#frag",
            "/tx/abc?foo=bar",
            "/tx/abc;admin",
            "/block/../status",
            "/storage/fort1abc/../../admin",
            "/code/not_a_fort_addr",
            "/admin/peers",
            "/block/123/extra",
        ] {
            assert!(!is_allowed_rpc_subpath(bad), "expected disallowed subpath: {bad}");
        }
    }

    #[test]
    fn rpc_proxy_query_allowlist_blocks_smuggling_and_unbounded_scans() {
        let valid_addr = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";
        let valid_hash = "aa".repeat(32);

        // Allowed queries
        assert!(validate_rpc_query("/status", "").is_ok());
        assert!(validate_rpc_query("/blocks", "from=100&to=120&witnesses=false").is_ok());
        assert!(validate_rpc_query(
            "/logs",
            &format!("address={valid_addr}&from_block=1&to_block=500&limit=50")
        )
        .is_ok());
        assert!(validate_rpc_query(&format!("/storage/{valid_addr}/{valid_hash}"), "height=100").is_ok());
        assert!(validate_rpc_query(&format!("/account/{valid_addr}"), "height=42").is_ok());
        assert!(validate_rpc_query(&format!("/tx/{valid_hash}"), "witnesses=false").is_ok());
        assert!(validate_rpc_query("/notes", "from=0&limit=25&compact=1&envelope=1").is_ok());
        assert!(validate_rpc_query("/finality/list", "after=0&limit=100").is_ok());

        // Disallowed query smuggling, unknown params, fragments, percent-encoding, oversized ranges (`FORTSCAN-006`, `EXPLORER-005`)
        for (route, q) in [
            ("/status", "admin=1"),
            ("/code/fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877", "foo=bar"),
            ("/code/fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877", "height=10#frag"),
            ("/code/fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877", "height=%31%30"),
            ("/blocks", "from=1&to=999999"),
            ("/blocks", "from=100&to=50"),
            ("/blocks", "from=1"),
            ("/blocks", "to=100"),
            ("/blocks", "from=1&admin=1"),
            ("/logs", "limit=999999"),
            ("/logs", "from_block=1&to_block=999999"),
            ("/logs", "from_block=1"),
            ("/logs", "to_block=100"),
            ("/logs", "from=1&to=10"),
            ("/logs", "from_block=1&from=999999&to_block=1000000"),
            ("/tx/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "height=1"),
            ("/supply", "debug=true"),
        ] {
            assert!(
                validate_rpc_query(route, q).is_err(),
                "expected query rejected for {route}?{q}"
            );
        }
    }

    #[test]
    fn rpc_proxy_jsonrpc_blocks_admin_write_and_batch_requests() {
        // Allowed read-only method passes
        let ok_req = br#"{"jsonrpc":"2.0","id":1,"method":"fort_status","params":[]}"#;
        assert!(validate_jsonrpc_readonly_request(ok_req).is_ok());

        // Write/admin/arbitrary methods rejected with 403 (`FORTSCAN-006`)
        for bad_method in ["admin_setPeers", "fort_submitTx", "eth_sendRawTransaction", "debug_traceBlock"] {
            let req = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": bad_method,
                "params": []
            }))
            .unwrap();
            let err = validate_jsonrpc_readonly_request(&req).unwrap_err();
            assert_eq!(err.0, 403);
        }

        // Batch JSON-RPC arrays rejected with 403 (`FORTSCAN-006`)
        let batch = br#"[{"jsonrpc":"2.0","id":1,"method":"fort_status"}]"#;
        assert_eq!(validate_jsonrpc_readonly_request(batch).unwrap_err().0, 403);
    }

    #[test]
    fn cookie_csrf_enforces_exact_origin_same_origin_and_json_ct() {
        let pub_orig = "https://fortscan.grexie.com";

        // Valid same-origin JSON mutation passes
        assert!(verify_cookie_csrf_headers(
            Some(pub_orig),
            Some("same-origin"),
            Some("application/json; charset=utf-8"),
            pub_orig,
            true
        )
        .is_ok());

        // Sibling subdomain (`same-site`) rejected (`FORTSCAN-013`)
        assert!(verify_cookie_csrf_headers(
            Some("https://other.grexie.com"),
            Some("same-site"),
            Some("application/json"),
            pub_orig,
            true
        )
        .is_err());

        // `text/plain` simple POST rejected (`FORTSCAN-013`)
        assert!(verify_cookie_csrf_headers(
            Some(pub_orig),
            Some("same-origin"),
            Some("text/plain"),
            pub_orig,
            true
        )
        .is_err());

        // Missing Origin rejected
        assert!(verify_cookie_csrf_headers(
            None,
            Some("same-origin"),
            Some("application/json"),
            pub_orig,
            true
        )
        .is_err());
    }

    #[test]
    fn deploy_cors_allows_only_honeypot_origin() {
        assert_eq!(
            allowed_honeypot_cors_origin(Some("https://honeypot.grexie.com")).as_deref(),
            Some("https://honeypot.grexie.com")
        );
        assert!(allowed_honeypot_cors_origin(Some("https://evil.example")).is_none());
        assert!(allowed_honeypot_cors_origin(Some("https://honeypot.grexie.com.evil.com")).is_none());
        assert!(allowed_honeypot_cors_origin(None).is_none());
    }

    #[test]
    fn strip_chain_from_query_strips_routing_param_before_upstream_rpc() {
        // Tip routes like /supply, /committee, /status MUST receive zero query string so fort-node STORAGE-002 never returns 400!
        assert_eq!(strip_chain_from_query("chain=4314"), "");
        assert_eq!(strip_chain_from_query("chain=4134"), "");
        assert_eq!(strip_chain_from_query("chain"), "");
        assert!(validate_rpc_query("/supply", &strip_chain_from_query("chain=4314")).is_ok());
        assert!(validate_rpc_query("/committee", &strip_chain_from_query("chain=4314")).is_ok());
        assert!(validate_rpc_query("/status", &strip_chain_from_query("chain=4314")).is_ok());

        // Multi-param queries preserve non-chain params cleanly
        assert_eq!(
            strip_chain_from_query("from=1&to=10&witnesses=false&chain=4314"),
            "from=1&to=10&witnesses=false"
        );
        assert_eq!(
            strip_chain_from_query("chain=4314&header_only=true"),
            "header_only=true"
        );
        assert!(validate_rpc_query("/block/1", &strip_chain_from_query("chain=4314&header_only=true")).is_ok());
    }

    #[test]
    fn tag_activity_access_blocks_unauthenticated_and_non_opt_in_requests() {
        let anon = AuthContext {
            authenticated: false,
            kind: auth::AuthKind::Anonymous,
            account_id: "ip:1.2.3.4".into(),
            credential_id: "ip:1.2.3.4".into(),
            label: "anonymous".into(),
            scopes: vec!["read".into()],
            rate_limit_rpm: 30,
            verify_limit_per_min: 0,
            expires_at_s: None,
        };
        let authed = AuthContext {
            authenticated: true,
            kind: auth::AuthKind::PasskeySession,
            account_id: "acct_123".into(),
            credential_id: "sess_1".into(),
            label: "alice".into(),
            scopes: vec!["read".into()],
            rate_limit_rpm: 60,
            verify_limit_per_min: 0,
            expires_at_s: None,
        };

        // Disabled by default (opt_in_enabled == false) -> 403 for both anon and authed
        assert_eq!(check_tag_activity_access(&anon, false).unwrap_err().0, 403);
        assert_eq!(check_tag_activity_access(&authed, false).unwrap_err().0, 403);

        // Enabled via opt-in -> STILL 401 for unauthenticated public callers; 200 Ok for authenticated callers
        assert_eq!(check_tag_activity_access(&anon, true).unwrap_err().0, 401);
        assert!(check_tag_activity_access(&authed, true).is_ok());
    }

    #[test]
    fn public_deploy_intent_bundle_and_oauth_client_gets_rate_limit_before_s3_or_db() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIA_TEST");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "SECRET_TEST");
        std::env::set_var("SOURCES_S3_BUCKET", "test-rl-bucket");
        http_client::mock_http::clear_handler();
        http_client::mock_http::set_handler(|_, _, _, _| Ok((404, Vec::new())));

        let ip = "198.51.100.200";
        for _ in 0..auth::AUTH_ENDPOINT_RPM {
            let (st_i, _) =
                handle_public_deploy_intent_get("dep_missing_1234", true, ip, "https://fortscan.grexie.com");
            assert_ne!(st_i, 429);
        }

        // Next request from same IP MUST return 429 BEFORE touching S3 or DynamoDB!
        let calls_before = http_client::mock_http::call_count();
        let (st_over_intent, body_over_intent) =
            handle_public_deploy_intent_get("dep_missing_1234", true, ip, "https://fortscan.grexie.com");
        assert_eq!(st_over_intent, 429);
        assert!(String::from_utf8_lossy(&body_over_intent).contains("rate limit exceeded"));

        let (st_over_bundle, _) =
            handle_public_deploy_bundle_get("bun_missing_1234", ip, "https://fortscan.grexie.com");
        assert_eq!(st_over_bundle, 429);

        let (st_over_oauth, _) = handle_public_oauth_client_get("fcid_missing_1234", ip);
        assert_eq!(st_over_oauth, 429);

        assert_eq!(
            http_client::mock_http::call_count(),
            calls_before,
            "429 responses must short-circuit before any outbound S3/DB call"
        );

        std::env::remove_var("SOURCES_S3_BUCKET");
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn contracts_source_route_reconciles_verified_bundle_with_sources_route() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache::clear();
        vfs::mock_vfs::clear();
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIA_TEST");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "SECRET_TEST");
        std::env::set_var("SOURCES_S3_BUCKET", "test-src-bucket");
        let addr = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
        let code_hash = "ab".repeat(32);
        let ch_c = code_hash.clone();
        http_client::mock_http::set_handler(move |_, url, _, _| {
            if url.contains("test-src-bucket.s3.") {
                return Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "address": addr,
                        "verified": true,
                        "code_hash": ch_c,
                        "abi": []
                    }))
                    .unwrap(),
                ));
            }
            if url.contains("dynamodb.") {
                return Ok((200, b"{}".to_vec()));
            }
            Ok((
                200,
                serde_json::to_vec(&json!({
                    "has_code": true,
                    "code_hash": ch_c,
                    "code_size": 1024
                }))
                .unwrap(),
            ))
        });

        let (raw, cc) =
            handle_verified_source_get_with_cache(4314, addr).expect("verified bundle resolved");
        assert_eq!(cc, "public, max-age=300, immutable");
        let parsed: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed["verified"], json!(true));
        assert_eq!(parsed["address"], json!(addr));

        // FORTSCAN-004: Repeat read MUST hit bounded (address, code_hash) LRU cache with 0 extra HTTP calls!
        let calls_after_first = http_client::mock_http::call_count();
        let (raw2, cc2) =
            handle_verified_source_get_with_cache(4314, addr).expect("cached bundle resolved");
        assert_eq!(cc2, "public, max-age=300, immutable");
        assert_eq!(raw2, raw);
        assert_eq!(http_client::mock_http::call_count(), calls_after_first);

        cache::clear();
        std::env::remove_var("SOURCES_S3_BUCKET");
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn posthog_csp_allows_only_managed_proxy_without_unsafe_inline_or_script_blob() {
        let parse_csp = |raw: &str| -> std::collections::BTreeMap<String, String> {
            raw.split(';')
                .filter_map(|part| {
                    let p = part.trim();
                    p.split_once(' ')
                        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                })
                .collect()
        };

        // 1. Public explorer CSP allows hello.grexie.com support widget while keeping PostHog external scripts disabled.
        let pub_dirs = parse_csp(PUBLIC_CSP);
        let pub_script_src = pub_dirs.get("script-src").expect("public script-src directive");
        assert_eq!(pub_script_src, "'self' https://hello.grexie.com");
        assert!(!pub_script_src.contains("https://p.grexie.com"));
        assert!(!pub_script_src.contains("us-assets.i.posthog.com"));
        assert!(!pub_script_src.contains("us.i.posthog.com"));
        assert!(!pub_script_src.contains("'unsafe-inline'"));
        assert!(!pub_script_src.contains("blob:"));

        let pub_style_src = pub_dirs.get("style-src").expect("public style-src directive");
        assert!(pub_style_src.contains("https://hello.grexie.com"));

        let pub_worker_src = pub_dirs.get("worker-src").expect("public worker-src directive");
        assert!(pub_worker_src.contains("'self'"));
        assert!(pub_worker_src.contains("blob:"));

        let pub_connect_src = pub_dirs.get("connect-src").expect("public connect-src directive");
        assert!(pub_connect_src.contains("https://p.grexie.com"));
        assert!(pub_connect_src.contains("https://hello.grexie.com"));
        assert!(pub_connect_src.contains("wss://hello.grexie.com"));
        assert!(!pub_connect_src.contains("us-assets.i.posthog.com"));
        assert!(!pub_connect_src.contains("us.i.posthog.com"));
        assert!(!pub_connect_src.contains("blob:"));

        for pub_path in ["/", "/testnet-maranaia", "/testnet-maranaia/blocks", "/mainnet/tx/0xabc"] {
            assert!(!is_auth_csp_path(pub_path));
            let resolved = resolve_csp_for_path(pub_path, None);
            let dirs = parse_csp(&resolved);
            assert_eq!(
                dirs.get("script-src").map(String::as_str),
                Some("'self' https://hello.grexie.com")
            );
        }

        // 2. FORTSCAN-005: Auth & developer routes (/oauth/*, /developers/*, /api/*) strictly enforce AUTH_CSP
        // (`script-src 'self'`, zero hello.grexie.com anywhere) even if CONTENT_SECURITY_POLICY env override attempts to relax it!
        let auth_base_dirs = parse_csp(AUTH_CSP);
        assert_eq!(auth_base_dirs.get("script-src").map(String::as_str), Some("'self'"));
        assert!(!AUTH_CSP.contains("hello.grexie.com"));
        assert!(!AUTH_CSP.contains("us.i.posthog.com"));
        assert!(!AUTH_CSP.contains("us-assets.i.posthog.com"));

        let relaxed_env = Some("default-src 'self'; script-src 'self' https://hello.grexie.com https://evil.example");
        for auth_path in [
            "/oauth",
            "/oauth/authorize",
            "/oauth/callback",
            "/developers",
            "/developers/keys",
            "/testnet-maranaia/developers",
            "/mainnet/developers",
            "/api",
            "/api/v1/status",
        ] {
            assert!(is_auth_csp_path(auth_path), "expected auth CSP path for `{auth_path}`");
            let resolved = resolve_csp_for_path(auth_path, relaxed_env);
            let auth_dirs = parse_csp(&resolved);
            assert_eq!(
                auth_dirs.get("script-src").map(String::as_str),
                Some("'self'"),
                "auth path `{auth_path}` must strictly enforce script-src 'self'"
            );
            assert!(
                !resolved.contains("hello.grexie.com"),
                "auth path `{auth_path}` must strictly forbid hello.grexie.com"
            );
        }
    }

    #[test]
    fn render_index_html_injects_escaped_posthog_meta_and_gates_support_js_by_route() {
        let tpl = b"<!doctype html><html><head><title>Fortscan</title></head><body></body></html>";
        assert_eq!(render_index_html_with_posthog(tpl, None, None, None), tpl);
        assert_eq!(
            render_index_html_with_posthog(tpl, Some("  "), Some(""), Some("  ")),
            tpl
        );

        let injected = render_index_html_with_posthog(
            tpl,
            Some("test_tok_\"<script>"),
            Some("https://p.grexie.com"),
            Some("https://us.posthog.com"),
        );
        let html = String::from_utf8(injected).unwrap();
        assert!(html.contains("<meta name=\"posthog-token\" content=\"test_tok_&quot;&lt;script&gt;\" />"));
        assert!(html.contains("<meta name=\"posthog-host\" content=\"https://p.grexie.com\" />"));
        assert!(html.contains("<meta name=\"posthog-ui-host\" content=\"https://us.posthog.com\" />"));
        assert!(!html.contains("POSTHOG_MCP_HOST"));
        assert!(html.find("posthog-token").unwrap() < html.find("</head>").unwrap());

        // Public explorer routes inject support.js in <head>
        for pub_path in ["/", "/testnet-maranaia/blocks", "/testnet-maranaia/contract/fort1abc"] {
            let out = render_index_html_for_path(tpl, pub_path, None, None, None);
            let s = String::from_utf8(out).unwrap();
            assert!(
                s.contains(SUPPORT_WIDGET_SCRIPT_TAG),
                "public route `{pub_path}` must include support.js"
            );
            assert!(s.find("support.js").unwrap() < s.find("</head>").unwrap());
        }

        // Auth/developer routes MUST NEVER inject support.js
        for auth_path in [
            "/oauth",
            "/oauth/authorize",
            "/developers",
            "/developers/keys",
            "/testnet-maranaia/developers",
            "/mainnet/developers",
            "/api",
        ] {
            let out = render_index_html_for_path(tpl, auth_path, None, None, None);
            let s = String::from_utf8(out).unwrap();
            assert!(
                !s.contains("hello.grexie.com/support.js"),
                "auth route `{auth_path}` must NEVER include support.js"
            );
        }
    }

    #[test]
    fn render_supply_ssr_html_computes_exact_fip104_breakdown() {
        let tpl = b"<!doctype html><html><head><title>Fortscan</title></head><body><div id=\"root\"></div></body></html>";
        // Exact v0.9.5 Block-0 genesis snapshot (t = MARANAIA_VESTING_GENESIS_MS):
        // 350K Dev + 500K Liquidity + 500K Advisory + 1M Investor = 2,350,000 FORT grexie_treasury_emitted
        // Genesis float = 350K Dev + 500K Liquidity + 3M DAO = 3,850,000 FORT; locked = 36,150,000 FORT
        let block0 = json!({
            "chain_id": 4314,
            "height": 1,
            "finalized_height": 1,
            "certified": true,
            "invariants_ok": true,
            "supply_root": "0x8334887dd996715b78461be8d3a702ec65e1abf3bcae85e44d4afa1133b36bd1",
            "liquidity_pool_custody": "500000000000000000000000",
            "advisory_pool_custody": "500000000000000000000000",
            "investor_pool_custody": "1000000000000000000000000",
            "bug_bounty_custody": "210000000000000000000000",
            "pre_mainnet_bounty_custody": "105000000000000000000000",
            "post_mainnet_bounty_custody": "105000000000000000000000",
            "testnet_genesis_liquid": "1000000000000000000000000",
            "finality_certificate": {
                "attestations": [{ "timestamp_ms": MARANAIA_VESTING_GENESIS_MS }]
            },
            "snapshot": {
                "grexie_treasury_emitted": "2350000000000000000000000",
                "ecosystem_grants_emitted": "0",
                "community_adoption_emitted": "0",
                "security_research_emitted": "0",
                "sponsored_transactions_emitted": "0",
                "genesis_initial_minted": "0",
                "validator_rewards_emitted": "0",
                "validator_pending_liabilities": "0",
                "total_base_fee_burned": "0",
                "total_contract_burned": "0"
            }
        });
        let rendered0 = render_supply_ssr_html(tpl, 4314, Some(&block0), None);
        let html0 = String::from_utf8(rendered0).unwrap();
        assert!(html0.contains("data-ssr=\"fortscan-supply\""));
        assert!(html0.contains("RPC Supply Snapshot (verifying ML-DSA-65 finality certificate in browser...)"));
        assert!(!html0.contains("FIP-104 Certified Supply"));
        assert!(html0.contains("100,000,000 FORT"));
        assert!(html0.contains("350,000 FORT")); // Role 0 claimed at Block 0
        assert!(html0.contains("3,850,000 FORT")); // Exact v0.9.5 genesis float (3M DAO + 350K Dev + 500K Liquidity)
        assert!(html0.contains("36,150,000 FORT")); // Exact Block-0 strictly time-locked principal (27M DAO + 7.65M Dev + 500K Adv + 1M Inv)
        assert!(html0.contains("60,000,000 FORT")); // unminted rewards
        assert!(html0.contains("Grexie Development Treasury (10-yr)"));
        assert!(html0.contains("8,000,000 FORT")); // Role 0 8M cap (NOT stale 10M!)
        assert!(html0.contains("Grexie Genesis Liquidity Pool (FIP-119)"));
        assert!(html0.contains("Grexie Advisory Pool"));
        assert!(html0.contains("Grexie Investor Pool"));
        assert!(html0.contains("FIP-119 Genesis Liquidity Pool Custody"));
        assert!(html0.contains("FIP-120 Bug Bounty Custody (Pre / Post Mainnet)"));
        assert!(html0.contains("210,000 FORT (Pre: 105,000 · Post: 105,000)"));
        assert!(html0.contains("4,900,000 FORT")); // 70% Pool 3 DAO Audits
        assert!(html0.contains("2,100,000 FORT")); // 30% Pool 3 FIP-120 Bug Bounty
        assert!(html0.contains("0x8334887dd996715b78461be8d3a702ec65e1abf3bcae85e44d4afa1133b36bd1"));

        // Verify Role 0 5-year midpoint = 4,175,000 FORT and 10-year cap = 8,000,000 FORT
        assert_eq!(
            compute_fip101_pool_vested_u128(
                8_000_000 * FORT_BASE_UNITS,
                0,
                FORT_VESTING_TERM_10Y_MS / 2,
                FORT_VESTING_TERM_10Y_MS,
                FORT_ROLE0_INITIAL_RELEASE,
            ),
            4_175_000 * FORT_BASE_UNITS
        );
        assert_eq!(
            compute_fip101_pool_vested_u128(
                8_000_000 * FORT_BASE_UNITS,
                0,
                FORT_VESTING_TERM_10Y_MS,
                FORT_VESTING_TERM_10Y_MS,
                FORT_ROLE0_INITIAL_RELEASE,
            ),
            8_000_000 * FORT_BASE_UNITS
        );

        // FORTSCAN-003: Uncertified, broken-invariant, or mismatched chain_id snapshots MUST NOT render numbers
        for bad in [
            json!({ "chain_id": 4314, "height": 793, "certified": false, "invariants_ok": true, "supply_root": "0xdeadbeef" }),
            json!({ "chain_id": 4314, "height": 793, "certified": true, "invariants_ok": false, "supply_root": "0xdeadbeef" }),
            json!({ "chain_id": 9999, "height": 793, "certified": true, "invariants_ok": true, "supply_root": "0xdeadbeef" }),
        ] {
            let bad_html = String::from_utf8(render_supply_ssr_html(tpl, 4314, Some(&bad), None)).unwrap();
            assert!(!bad_html.contains("0xdeadbeef"));
            assert!(!bad_html.contains("FIP-104 Certified Supply"));
            assert!(bad_html.contains("RPC Supply Snapshot (verifying ML-DSA-65 finality certificate in browser...)"));
        }
    }
}
