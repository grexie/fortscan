//! Strict HTTPS-only outgoing HTTP client over WASI Preview 2 `wasi:http/outgoing-handler`
//! with SSRF protection (blocks plaintext HTTP, IPv4/IPv6 loopback, link-local / IMDS,
//! RFC 1918 private networks, CGNAT, IPv6 ULA, IPv4-mapped IPv6, and internal domains).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(target_arch = "wasm32")]
use wasi::http::outgoing_handler;
#[cfg(target_arch = "wasm32")]
use wasi::http::types::{Fields, Method, OutgoingBody, OutgoingRequest, RequestOptions, Scheme};
#[cfg(target_arch = "wasm32")]
use wasi::io::streams::StreamError;

pub const MAX_HTTP_RESP_BYTES: usize = 4 * 1024 * 1024;

/// WASI Preview 2 `wasi:io/streams.output-stream.blocking-write-and-flush` enforces a hard
/// 4,096-byte upper bound per call (`wasmtime-wasi-io` traps the guest immediately with
/// `Buffer too large for blocking-write-and-flush (expected at most 4096)` if exceeded).
pub const MAX_WASI_BLOCKING_WRITE_BYTES: usize = 4096;

pub const DEFAULT_CONNECT_TIMEOUT_NS: u64 = 10_000_000_000;
pub const DEFAULT_FIRST_BYTE_TIMEOUT_NS: u64 = 15_000_000_000;
pub const DEFAULT_BETWEEN_BYTES_TIMEOUT_NS: u64 = 15_000_000_000;

/// Returns `(connect_ns, first_byte_ns, between_bytes_ns)` applied to WASI `RequestOptions` (`FORTSCAN-005`).
pub const fn default_wasi_timeouts_ns() -> (u64, u64, u64) {
    (
        DEFAULT_CONNECT_TIMEOUT_NS,
        DEFAULT_FIRST_BYTE_TIMEOUT_NS,
        DEFAULT_BETWEEN_BYTES_TIMEOUT_NS,
    )
}

#[cfg(target_arch = "wasm32")]
fn build_wasi_request_options_ms(timeout_ms: Option<u64>) -> Result<RequestOptions, String> {
    let (connect_ns, first_byte_ns, between_bytes_ns) = match timeout_ms {
        Some(ms) => {
            let ns = ms.saturating_mul(1_000_000).max(1_000_000);
            (ns, ns, ns)
        }
        None => default_wasi_timeouts_ns(),
    };
    let opts = RequestOptions::new();
    opts.set_connect_timeout(Some(connect_ns))
        .map_err(|_| "failed to set WASI connect timeout".to_string())?;
    opts.set_first_byte_timeout(Some(first_byte_ns))
        .map_err(|_| "failed to set WASI first-byte timeout".to_string())?;
    opts.set_between_bytes_timeout(Some(between_bytes_ns))
        .map_err(|_| "failed to set WASI between-bytes timeout".to_string())?;
    Ok(opts)
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedHttpsUrl<'a> {
    pub authority: &'a str,
    pub host: String,
    pub path_with_query: String,
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback() // 127.0.0.0/8
        || ip.is_private() // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local() // 169.254.0.0/16 (incl. AWS IMDS 169.254.169.254 & ECS 169.254.170.2)
        || ip.is_unspecified() // 0.0.0.0
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT / Tailscale
        || ip.is_broadcast() // 255.255.255.255
        || ip.is_multicast() // 224.0.0.0/4
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2)) // IETF / TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_blocked_ipv4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback() // ::1
        || ip.is_unspecified() // ::
        || ip.is_multicast() // ff00::/8
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local (incl. AWS IPv6 IMDS fd00:ec2::254!)
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // documentation
        || segs[0] == 0x2002 // 2002::/16 6to4 (can embed RFC1918/loopback IPv4!)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2] == 0 || segs[2] == 1)) // NAT64 64:ff9b::/96 & 64:ff9b:1::/48
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

/// Detects non-standard numeric/octal/hex IPv4 representations (e.g. `2130706433`, `0x7f000001`,
/// `0177.0.0.1`) that some resolvers interpret as IPv4 addresses.
pub fn looks_like_obfuscated_ip(host: &str) -> bool {
    if host.is_empty() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 4
        && labels.iter().all(|lbl| {
            !lbl.is_empty()
                && (lbl.bytes().all(|b| b.is_ascii_digit())
                    || (lbl.starts_with("0x")
                        && lbl.len() > 2
                        && lbl[2..].bytes().all(|b| b.is_ascii_hexdigit())))
        })
    {
        return true;
    }
    false
}

/// Validates a verifier URL against HTTPS + SSRF rules AND an optional comma-separated
/// `VERIFIER_ALLOWED_HOSTS` allowlist (if configured in env, host MUST match one of the entries).
pub fn is_allowed_verifier_url(url: &str) -> Result<ParsedHttpsUrl<'_>, String> {
    let parsed = parse_url(url)?;
    if let Ok(raw_allow) = std::env::var("VERIFIER_ALLOWED_HOSTS") {
        let allowed: Vec<String> = raw_allow
            .split(',')
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !allowed.is_empty() && !allowed.iter().any(|h| h == &parsed.host) {
            return Err(format!(
                "verifier host `{}` is not in VERIFIER_ALLOWED_HOSTS allowlist",
                parsed.host
            ));
        }
    }
    Ok(parsed)
}

/// Strictly parses and validates an outbound HTTPS URL, blocking plaintext HTTP and SSRF targets.
pub fn parse_url(url: &str) -> Result<ParsedHttpsUrl<'_>, String> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("URL must start with https:// (plaintext http:// is forbidden)".into());
    };
    if url.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\') {
        return Err("invalid URL control characters".into());
    }
    let (authority, tail) = match rest.find(&['/', '?', '#'][..]) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid URL authority".into());
    }

    let (raw_host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err("unclosed IPv6 bracket in authority".into());
        };
        let ipv6_host = &after_open[..close_idx];
        let after_close = &after_open[close_idx + 1..];
        if after_close.is_empty() {
            (ipv6_host, None)
        } else if let Some(p) = after_close.strip_prefix(':') {
            (ipv6_host, Some(p))
        } else {
            return Err("invalid characters after IPv6 authority bracket".into());
        }
    } else if let Some((h, p)) = authority.split_once(':') {
        if p.contains(':') {
            return Err("unbracketed IPv6 address in authority".into());
        }
        (h, Some(p))
    } else {
        (authority, None)
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("invalid port in URL authority".into());
        }
        let port: u16 = port_str.parse().map_err(|_| "port out of range".to_string())?;
        if port == 0 {
            return Err("port 0 is disallowed".into());
        }
    }

    // Strip any trailing FQDN dots (`localhost.` -> `localhost`) before checking.
    let host_clean = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host_clean.is_empty() {
        return Err("empty URL host".into());
    }

    // Check IPv4/IPv6 literal targets.
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(format!("blocked private/internal upstream IP: {ip}"));
        }
    } else {
        if raw_host.starts_with('[') || host_clean.contains(':') {
            return Err("invalid IPv6 literal in URL".into());
        }
        if looks_like_obfuscated_ip(&host_clean) {
            return Err("obfuscated numeric IP host is blocked".into());
        }
        if !host_clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            || host_clean.starts_with('.')
            || host_clean.starts_with('-')
            || host_clean.ends_with('-')
            || host_clean.contains("..")
        {
            return Err("invalid DNS hostname".into());
        }
        if host_clean == "localhost"
            || host_clean == "metadata"
            || host_clean == "metadata.google.internal"
            || host_clean.ends_with(".localhost")
            || host_clean.ends_with(".internal")
            || host_clean.ends_with(".local")
            || host_clean.ends_with(".localdomain")
            || host_clean.ends_with(".home.arpa")
        {
            return Err("blocked internal upstream host".into());
        }
    }

    let pq = tail.split('#').next().unwrap_or("");
    let path_with_query = if pq.is_empty() {
        "/".to_string()
    } else if pq.starts_with('/') {
        pq.to_string()
    } else {
        format!("/{pq}")
    };
    Ok(ParsedHttpsUrl {
        authority,
        host: host_clean,
        path_with_query,
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub mod mock_http {
    use std::cell::RefCell;

    pub type MockHandler = Box<dyn Fn(&str, &str, &[(&str, &str)], Option<&[u8]>) -> Result<(u16, Vec<u8>), String>>;

    thread_local! {
        static HANDLER: RefCell<Option<MockHandler>> = RefCell::new(None);
        static CALL_COUNT: RefCell<usize> = const { RefCell::new(0) };
    }

    pub fn set_handler<F>(f: F)
    where
        F: Fn(&str, &str, &[(&str, &str)], Option<&[u8]>) -> Result<(u16, Vec<u8>), String> + 'static,
    {
        CALL_COUNT.with(|c| *c.borrow_mut() = 0);
        HANDLER.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub fn clear_handler() {
        CALL_COUNT.with(|c| *c.borrow_mut() = 0);
        HANDLER.with(|h| *h.borrow_mut() = None);
    }

    pub fn call_count() -> usize {
        CALL_COUNT.with(|c| *c.borrow())
    }

    pub fn dispatch(
        method: &str,
        url: &str,
        headers_kv: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        CALL_COUNT.with(|c| *c.borrow_mut() += 1);
        HANDLER.with(|h| {
            let guard = h.borrow();
            match guard.as_ref() {
                Some(f) => f(method, url, headers_kv, body),
                None => Err(format!("mock_http: no handler configured for {method} {url}")),
            }
        })
    }
}

pub fn send_request(
    method_str: &str,
    url: &str,
    headers_kv: &[(&str, &str)],
    body: Option<&[u8]>,
    max_resp: usize,
) -> Result<(u16, Vec<u8>), String> {
    send_request_inner(method_str, url, headers_kv, body, max_resp, None)
}

pub fn send_request_with_timeout(
    method_str: &str,
    url: &str,
    headers_kv: &[(&str, &str)],
    body: Option<&[u8]>,
    max_resp: usize,
    timeout_ms: u64,
) -> Result<(u16, Vec<u8>), String> {
    send_request_inner(method_str, url, headers_kv, body, max_resp, Some(timeout_ms))
}

fn send_request_inner(
    method_str: &str,
    url: &str,
    headers_kv: &[(&str, &str)],
    body: Option<&[u8]>,
    max_resp: usize,
    timeout_ms: Option<u64>,
) -> Result<(u16, Vec<u8>), String> {
    let parsed = parse_url(url)?;

    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (parsed, max_resp, timeout_ms);
        return mock_http::dispatch(method_str, url, headers_kv, body);
    }

    #[cfg(target_arch = "wasm32")]
    {
        let fields = Fields::new();
        let _ = fields.set(
            &"user-agent".to_string(),
            &[concat!("Fortscan/", env!("CARGO_PKG_VERSION"), " (SolidHosted)").as_bytes().to_vec()],
        );
        for (k, v) in headers_kv {
            let _ = fields.set(&k.to_ascii_lowercase(), &[v.as_bytes().to_vec()]);
        }
        if let Some(b) = body {
            let _ = fields.set(
                &"content-length".to_string(),
                &[b.len().to_string().into_bytes()],
            );
        }

        let req = OutgoingRequest::new(fields);
        let m = match method_str {
            "POST" => Method::Post,
            "PUT" => Method::Put,
            "DELETE" => Method::Delete,
            "HEAD" => Method::Head,
            _ => Method::Get,
        };
        req.set_method(&m)
            .map_err(|_| "invalid HTTP method".to_string())?;
        req.set_scheme(Some(&Scheme::Https))
            .map_err(|_| "invalid scheme".to_string())?;
        req.set_authority(Some(parsed.authority))
            .map_err(|_| "invalid authority".to_string())?;
        req.set_path_with_query(Some(&parsed.path_with_query))
            .map_err(|_| "invalid path".to_string())?;

        let ob = if body.is_some() {
            Some(
                req.body()
                    .map_err(|_| "failed to open outgoing body".to_string())?,
            )
        } else {
            None
        };

        let opts = build_wasi_request_options_ms(timeout_ms)?;
        let fut = outgoing_handler::handle(req, Some(opts))
            .map_err(|e| format!("egress tunnel error: {e:?}"))?;

        if let (Some(b), Some(ob)) = (body, ob) {
            {
                let stream = ob
                    .write()
                    .map_err(|_| "outgoing body stream err".to_string())?;
                for chunk in b.chunks(MAX_WASI_BLOCKING_WRITE_BYTES) {
                    stream
                        .blocking_write_and_flush(chunk)
                        .map_err(|_| "outgoing body write err".to_string())?;
                }
            }
            OutgoingBody::finish(ob, None)
                .map_err(|_| "outgoing body finish err".to_string())?;
        }

        fut.subscribe().block();
        let incoming = fut
            .get()
            .ok_or_else(|| "missing upstream response".to_string())?
            .map_err(|_| "response already consumed".to_string())?
            .map_err(|e| format!("upstream request failed: {e:?}"))?;

        let status = incoming.status();
        let in_body = incoming
            .consume()
            .map_err(|_| "failed to consume upstream body".to_string())?;
        let stream = in_body
            .stream()
            .map_err(|_| "failed to open upstream stream".to_string())?;

        let mut out = Vec::with_capacity(8192);
        loop {
            match stream.blocking_read(16_384) {
                Ok(chunk) => {
                    if !chunk.is_empty() {
                        if out.len().saturating_add(chunk.len()) > max_resp {
                            return Err("upstream response exceeded size cap".into());
                        }
                        out.extend_from_slice(&chunk);
                    }
                }
                Err(StreamError::Closed) => break,
                Err(StreamError::LastOperationFailed(_)) => {
                    return Err("upstream stream read failed".into());
                }
            }
        }

        Ok((status, out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_plaintext_http_and_ssrf_targets() {
        // Plaintext HTTP must be rejected (FORTSCAN-015)
        assert!(parse_url("http://rpc.testnet-maranaia.fortitude.grexie.com/status").is_err());
        assert!(parse_url("http://127.0.0.1:8080/verify").is_err());

        // IPv6 loopback, AWS IPv6 IMDS, IPv4 IMDS, ECS task metadata, RFC1918, CGNAT, localhost.
        for bad in [
            "https://[::1]/verify",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://[fe80::1]/",
            "https://[::ffff:169.254.169.254]/",
            "https://[2002:7f00:0001::1]/",
            "https://[2002:a9fe:a9fe::1]/",
            "https://[64:ff9b::169.254.169.254]/",
            "https://[64:ff9b:1::10.0.0.1]/",
            "https://169.254.169.254/latest/meta-data/",
            "https://169.254.170.2/v2/credentials",
            "https://127.0.0.2/",
            "https://10.0.0.1/",
            "https://172.16.0.1/",
            "https://192.168.1.1/",
            "https://100.64.0.1/",
            "https://0.0.0.0/",
            "https://localhost./",
            "https://foo.localhost/",
            "https://svc.cluster.local/",
            "https://metadata.google.internal/",
            "https://2130706433/",
            "https://0x7f000001/",
            "https://legit.com@169.254.169.254/",
        ] {
            assert!(
                parse_url(bad).is_err(),
                "expected SSRF URL to be rejected: {bad}"
            );
        }

        // Valid public HTTPS endpoints succeed
        let ok = parse_url("https://rpc.testnet-maranaia.fortitude.grexie.com/status?x=1").unwrap();
        assert_eq!(ok.authority, "rpc.testnet-maranaia.fortitude.grexie.com");
        assert_eq!(ok.path_with_query, "/status?x=1");

        // VERIFIER_ALLOWED_HOSTS allowlist enforcement
        let _env_guard = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VERIFIER_ALLOWED_HOSTS", "verifier.fortscan.grexie.com,verifier2.example.com");
        assert!(is_allowed_verifier_url("https://verifier.fortscan.grexie.com/verify").is_ok());
        assert!(is_allowed_verifier_url("https://evil.example.com/verify").is_err());
        std::env::remove_var("VERIFIER_ALLOWED_HOSTS");
    }

    #[test]
    fn outgoing_blocking_write_chunk_respects_wasi_4096_byte_ceiling() {
        assert!(
            MAX_WASI_BLOCKING_WRITE_BYTES > 0 && MAX_WASI_BLOCKING_WRITE_BYTES <= 4096,
            "wasi:io/streams blocking-write-and-flush traps above 4096 bytes"
        );
        for size in [17_487usize, 26_208, 62_000] {
            let payload = vec![0x42u8; size];
            let chunks: Vec<&[u8]> = payload.chunks(MAX_WASI_BLOCKING_WRITE_BYTES).collect();
            assert!(chunks.iter().all(|c| c.len() <= 4096));
            assert_eq!(chunks.iter().map(|c| c.len()).sum::<usize>(), size);
        }
    }

    #[test]
    fn configures_non_zero_wasi_request_options_timeouts() {
        let (connect_ns, first_byte_ns, between_bytes_ns) = default_wasi_timeouts_ns();
        assert!(connect_ns >= 1_000_000_000);
        assert!(first_byte_ns >= 1_000_000_000);
        assert!(between_bytes_ns >= 1_000_000_000);
    }
}
