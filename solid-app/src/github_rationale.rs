//! Strict, SSRF-safe, rate-limited GitHub commit-pinned rationale verifier for FIP-119
//! (`FortitudeLiquidityPool`) and FIP-116 (`FortitudeGrantsDAO`) public disclosures.
//!
//! Security invariants:
//! - Accepts ONLY commit-pinned `https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>` URLs.
//! - Rejects branches, tags, short SHAs, uppercase SHAs, non-github hosts, plaintext `http://`,
//!   path traversal (`.` / `..` / `%2e`), empty/double segments, query strings (`?`), fragments (`#`),
//!   backslashes (`\`), percent-encoding (`%`), whitespace, and control characters.
//! - Rewrites strictly to `https://raw.githubusercontent.com/<owner>/<repo>/<40-hex>/<path>`.
//! - Rejects ALL HTTP redirects (`3xx`) — never follows redirects to arbitrary hosts.
//! - Caps response payload strictly at `256 KiB` (`262_144` bytes).
//! - Computes NIST FIPS 202 `SHA3-256` (`deploy_intent::fast_sha3_256_hex`) and compares against
//!   the caller-supplied 32-byte non-zero `expected_hash`.

use crate::{auth, cache, deploy_intent, http_client};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MAX_RATIONALE_URL_BYTES: usize = 512;
pub const MIN_RATIONALE_URL_BYTES: usize = 70;
pub const MAX_RATIONALE_BODY_BYTES: usize = 256 * 1024; // 256 KiB
const MAX_EXCERPT_CHARS: usize = 420;
const FETCH_TIMEOUT_MS: u64 = 10_000;
const CACHE_TTL_FOUND_MS: u64 = 300_000; // 5 min for immutable commit-pinned content
const CACHE_TTL_UNAVAILABLE_MS: u64 = 30_000; // 30s negative cache

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGithubBlobUrl {
    pub owner: String,
    pub repo: String,
    pub commit_sha: String,
    pub path: String,
    pub raw_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedRationaleFetch {
    available: bool,
    actual_sha3_256: Option<String>,
    bytes_len: usize,
    excerpt: Option<String>,
    reason: Option<String>,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn is_lower_hex_byte(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn is_safe_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b'+' | b'~' | b':')
}

fn is_dot_segment(seg: &str) -> bool {
    seg == "." || seg == ".."
}

/// Strictly validates a commit-pinned GitHub blob URL and rewrites it to
/// `https://raw.githubusercontent.com/<owner>/<repo>/<40-lower-hex>/<path>`.
pub fn parse_and_rewrite_github_blob_url(raw: &str) -> Result<ParsedGithubBlobUrl, String> {
    if raw.len() < MIN_RATIONALE_URL_BYTES || raw.len() > MAX_RATIONALE_URL_BYTES {
        return Err(
            "rationale URL must be 70..=512 bytes matching https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>"
                .to_string(),
        );
    }

    // Printable non-whitespace ASCII only; strictly forbid `?`, `#`, `\`, `%`
    if raw.bytes().any(|b| {
        !(0x21..=0x7e).contains(&b) || matches!(b, b'?' | b'#' | b'\\' | b'%')
    }) {
        return Err(
            "rationale URL contains forbidden characters (whitespace, control chars, ?, #, \\, or %)"
                .to_string(),
        );
    }

    let Some(rest) = raw.strip_prefix("https://github.com/") else {
        return Err("rationale URL must start with exact https://github.com/ prefix".to_string());
    };

    let Some((owner, after_owner)) = rest.split_once('/') else {
        return Err("rationale URL missing <owner> segment".to_string());
    };
    if owner.is_empty()
        || owner.len() > 39
        || is_dot_segment(owner)
        || owner.starts_with('.')
        || owner.ends_with('.')
        || !owner.bytes().all(is_ident_byte)
    {
        return Err("rationale URL has invalid GitHub <owner>".to_string());
    }

    let Some((repo, after_repo)) = after_owner.split_once('/') else {
        return Err("rationale URL missing <repo> segment".to_string());
    };
    if repo.is_empty()
        || repo.len() > 100
        || is_dot_segment(repo)
        || !repo.bytes().all(is_ident_byte)
    {
        return Err("rationale URL has invalid GitHub <repo>".to_string());
    }

    let Some(after_blob) = after_repo.strip_prefix("blob/") else {
        return Err("rationale URL must contain literal /blob/ segment".to_string());
    };

    let Some((commit_sha, file_path)) = after_blob.split_once('/') else {
        return Err("rationale URL missing commit SHA or file path".to_string());
    };
    if commit_sha.len() != 40 || !commit_sha.bytes().all(is_lower_hex_byte) {
        return Err(
            "rationale URL must pin a full 40-character lowercase hex commit SHA (branches, tags, and short SHAs are rejected)"
                .to_string(),
        );
    }

    if file_path.is_empty() || file_path.starts_with('/') || file_path.ends_with('/') {
        return Err("rationale URL has invalid file path".to_string());
    }
    for seg in file_path.split('/') {
        if seg.is_empty() || is_dot_segment(seg) || !seg.bytes().all(is_safe_path_byte) {
            return Err("rationale URL path contains invalid or traversal segment".to_string());
        }
    }

    let raw_url = format!("https://raw.githubusercontent.com/{owner}/{repo}/{commit_sha}/{file_path}");
    // Double-check rewritten URL against outbound HTTPS SSRF parser
    let parsed_https = http_client::parse_url(&raw_url)?;
    if parsed_https.host != "raw.githubusercontent.com" {
        return Err("rewritten host failed strict raw.githubusercontent.com check".to_string());
    }

    Ok(ParsedGithubBlobUrl {
        owner: owner.to_string(),
        repo: repo.to_string(),
        commit_sha: commit_sha.to_string(),
        path: file_path.to_string(),
        raw_url,
    })
}

pub fn normalize_expected_sha3_256(raw: &str) -> Result<String, String> {
    let clean = raw
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected_hash must be a 32-byte (64-hex) SHA3-256 digest".to_string());
    }
    if clean.bytes().all(|b| b == b'0') {
        return Err("expected_hash must be non-zero".to_string());
    }
    Ok(clean)
}

fn sanitize_plain_excerpt(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    let mut count = 0usize;
    for ch in text.chars() {
        if count >= MAX_EXCERPT_CHARS {
            out.push('…');
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' || (!ch.is_control() && ch != '\u{2028}' && ch != '\u{2029}') {
            out.push(ch);
            count += 1;
        }
    }
    out.trim().to_string()
}

/// Verifies a commit-pinned GitHub rationale document against an expected NIST FIPS 202 `SHA3-256`
/// hash, returning `(http_status, json_body)`.
pub fn verify_github_rationale(
    url_raw: &str,
    expected_hash_raw: &str,
    rate_limit_principal: &str,
) -> (u16, Value) {
    let rl = auth::check_github_rationale_rate_limit(rate_limit_principal);
    if !rl.allowed {
        return (
            429,
            json!({
                "error": "rate_limit_exceeded",
                "retry_after_seconds": rl.retry_after_s
            }),
        );
    }

    let parsed = match parse_and_rewrite_github_blob_url(url_raw.trim()) {
        Ok(p) => p,
        Err(msg) => return (400, json!({ "error": msg })),
    };

    let expected_hex = match normalize_expected_sha3_256(expected_hash_raw) {
        Ok(h) => h,
        Err(msg) => return (400, json!({ "error": msg })),
    };

    let t_now = crate::now_ms();
    let cache_key = format!("gh_rationale:{}", parsed.raw_url);
    let fetched = if let Some(hit) = cache::get(&cache_key, t_now) {
        serde_json::from_slice::<CachedRationaleFetch>(&hit.body).ok()
    } else {
        None
    };

    let result = match fetched {
        Some(c) => c,
        None => {
            let hdrs = [
                ("accept", "text/plain, text/markdown;q=0.9, */*;q=0.1"),
                ("cache-control", "no-transform"),
            ];
            let computed = match http_client::send_request_with_timeout(
                "GET",
                &parsed.raw_url,
                &hdrs,
                None,
                MAX_RATIONALE_BODY_BYTES,
                FETCH_TIMEOUT_MS,
            ) {
                Ok((st, _bytes)) if (300..400).contains(&st) => CachedRationaleFetch {
                    available: false,
                    actual_sha3_256: None,
                    bytes_len: 0,
                    excerpt: None,
                    reason: Some(format!("upstream redirect rejected (HTTP {st})")),
                },
                Ok((200, bytes)) => {
                    if bytes.len() > MAX_RATIONALE_BODY_BYTES {
                        CachedRationaleFetch {
                            available: false,
                            actual_sha3_256: None,
                            bytes_len: bytes.len(),
                            excerpt: None,
                            reason: Some("rationale document exceeds 256 KiB cap".to_string()),
                        }
                    } else {
                        let actual = deploy_intent::fast_sha3_256_hex(&bytes);
                        let excerpt = sanitize_plain_excerpt(&bytes);
                        CachedRationaleFetch {
                            available: true,
                            actual_sha3_256: Some(actual),
                            bytes_len: bytes.len(),
                            excerpt: Some(excerpt),
                            reason: None,
                        }
                    }
                }
                Ok((st, _)) => CachedRationaleFetch {
                    available: false,
                    actual_sha3_256: None,
                    bytes_len: 0,
                    excerpt: None,
                    reason: Some(format!("GitHub returned HTTP {st}")),
                },
                Err(e) => CachedRationaleFetch {
                    available: false,
                    actual_sha3_256: None,
                    bytes_len: 0,
                    excerpt: None,
                    reason: Some(e),
                },
            };

            let ttl = if computed.available {
                CACHE_TTL_FOUND_MS
            } else {
                CACHE_TTL_UNAVAILABLE_MS
            };
            if let Ok(ser) = serde_json::to_vec(&computed) {
                cache::put(cache::CachedEntry {
                    key: cache_key,
                    status: 200,
                    content_type: "application/json".to_string(),
                    cache_control: "no-store".to_string(),
                    body: ser,
                    expires_at_ms: t_now.saturating_add(ttl),
                });
            }
            computed
        }
    };

    if !result.available {
        return (
            200,
            json!({
                "status": "unavailable",
                "expected_sha3_256": format!("0x{expected_hex}"),
                "actual_sha3_256": null,
                "bytes_len": result.bytes_len,
                "excerpt": null,
                "reason": result.reason.unwrap_or_else(|| "rationale document currently unavailable".to_string()),
            }),
        );
    }

    let actual_hex = result.actual_sha3_256.unwrap_or_default();
    let status = if actual_hex == expected_hex {
        "matched"
    } else {
        "mismatch"
    };

    (
        200,
        json!({
            "status": status,
            "expected_sha3_256": format!("0x{expected_hex}"),
            "actual_sha3_256": format!("0x{actual_hex}"),
            "bytes_len": result.bytes_len,
            "excerpt": result.excerpt.unwrap_or_default(),
            "raw_url": parsed.raw_url,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const VALID_URL: &str = "https://github.com/grexie/fortitude-disclosures/blob/0123456789abcdef0123456789abcdef01234567/liquidity/2027-01-launch.md";

    #[test]
    fn parses_and_rewrites_valid_commit_pinned_github_blob_urls() {
        let p = parse_and_rewrite_github_blob_url(VALID_URL).expect("valid commit-pinned blob URL");
        assert_eq!(p.owner, "grexie");
        assert_eq!(p.repo, "fortitude-disclosures");
        assert_eq!(p.commit_sha, VALID_SHA);
        assert_eq!(p.path, "liquidity/2027-01-launch.md");
        assert_eq!(
            p.raw_url,
            "https://raw.githubusercontent.com/grexie/fortitude-disclosures/0123456789abcdef0123456789abcdef01234567/liquidity/2027-01-launch.md"
        );
    }

    #[test]
    fn rejects_branches_tags_short_shas_ssrf_traversal_and_query_fragments() {
        let bad_urls = [
            // Plaintext HTTP
            "http://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md",
            // Non-github host / raw host / subdomain spoof / port / userinfo
            "https://raw.githubusercontent.com/grexie/repo/0123456789abcdef0123456789abcdef01234567/doc.md",
            "https://evil.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md",
            "https://github.com.evil.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md",
            "https://github.com:443/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md",
            "https://user@github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md",
            // Branches, tags, short SHAs, uppercase SHAs
            "https://github.com/grexie/repo/blob/main/doc.md",
            "https://github.com/grexie/repo/blob/v1.0.0/doc.md",
            "https://github.com/grexie/repo/blob/0123456789abcdef/doc.md",
            "https://github.com/grexie/repo/blob/0123456789ABCDEF0123456789abcdef01234567/doc.md",
            // Non-blob routes
            "https://github.com/grexie/repo/raw/0123456789abcdef0123456789abcdef01234567/doc.md",
            "https://github.com/grexie/repo/tree/0123456789abcdef0123456789abcdef01234567/doc.md",
            // Traversal & empty segments
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/../secret.md",
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/./doc.md",
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/a//doc.md",
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/dir/",
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/%2e%2e/secret.md",
            // Query, fragment, backslash, control char, whitespace
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md?raw=1",
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md#L10",
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/a\\b.md",
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md\n",
            "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc name.md",
        ];
        for bad in bad_urls {
            assert!(
                parse_and_rewrite_github_blob_url(bad).is_err(),
                "expected URL to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn verifies_sha3_256_match_mismatch_redirect_and_256k_cap() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache::clear();
        http_client::mock_http::clear_handler();

        let doc = b"# FIP-119 Liquidity Disclosure\n\nAllocation for initial launch depth.\n";
        let expected_hash = deploy_intent::fast_sha3_256_hex(doc);

        // 1. Exact SHA3-256 match
        http_client::mock_http::set_handler(move |method, url, _, _| {
            assert_eq!(method, "GET");
            assert_eq!(
                url,
                "https://raw.githubusercontent.com/grexie/fortitude-disclosures/0123456789abcdef0123456789abcdef01234567/liquidity/2027-01-launch.md"
            );
            Ok((200, doc.to_vec()))
        });
        let (st, body) = verify_github_rationale(VALID_URL, &format!("0x{expected_hash}"), "test:match");
        assert_eq!(st, 200);
        assert_eq!(body["status"], "matched");
        assert_eq!(body["actual_sha3_256"], format!("0x{expected_hash}"));
        assert_eq!(body["bytes_len"], doc.len());
        assert!(body["excerpt"].as_str().unwrap().contains("FIP-119 Liquidity Disclosure"));

        // 2. Hash mismatch (uses cached body without re-fetching)
        let wrong_hash = "ff".repeat(32);
        let (st2, body2) = verify_github_rationale(VALID_URL, &wrong_hash, "test:match");
        assert_eq!(st2, 200);
        assert_eq!(body2["status"], "mismatch");
        assert_eq!(body2["actual_sha3_256"], format!("0x{expected_hash}"));

        // 3. Upstream 302 redirect MUST be rejected as unavailable
        cache::clear();
        http_client::mock_http::set_handler(|_, _, _, _| Ok((302, Vec::new())));
        let (st3, body3) = verify_github_rationale(VALID_URL, &expected_hash, "test:redir");
        assert_eq!(st3, 200);
        assert_eq!(body3["status"], "unavailable");
        assert!(body3["reason"].as_str().unwrap().contains("redirect"));

        // 4. Payload exceeding 256 KiB cap MUST fail as unavailable
        cache::clear();
        http_client::mock_http::set_handler(|_, _, _, _| Ok((200, vec![b'a'; MAX_RATIONALE_BODY_BYTES + 1])));
        let (st4, body4) = verify_github_rationale(VALID_URL, &expected_hash, "test:big");
        assert_eq!(st4, 200);
        assert_eq!(body4["status"], "unavailable");
        assert!(body4["reason"].as_str().unwrap().contains("256 KiB"));

        // 5. Zero hash rejected with 400
        let (st5, _) = verify_github_rationale(VALID_URL, &"00".repeat(32), "test:zero");
        assert_eq!(st5, 400);

        // 6. Rate limiting rejects bursts above GITHUB_RATIONALE_RPM with 429 before any outbound HTTP call
        cache::clear();
        http_client::mock_http::set_handler(move |_, _, _, _| Ok((200, doc.to_vec())));
        let rl_principal = "test:rl_gh_burst";
        for _ in 0..auth::GITHUB_RATIONALE_RPM {
            let (st, _) = verify_github_rationale(VALID_URL, &expected_hash, rl_principal);
            assert_eq!(st, 200);
        }
        let calls_before = http_client::mock_http::call_count();
        let (st_rl, body_rl) = verify_github_rationale(VALID_URL, &expected_hash, rl_principal);
        assert_eq!(st_rl, 429);
        assert_eq!(body_rl["error"], "rate_limit_exceeded");
        assert_eq!(http_client::mock_http::call_count(), calls_before);

        cache::clear();
        http_client::mock_http::clear_handler();
    }
}
