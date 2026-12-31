//! Pure-Rust AWS SigV4 (`AWS4-HMAC-SHA256`) S3 Client for `/sources` verified bundles.
//!
//! Enables Fortscan to persist verified Forlica source bundles (`sources/<chain>/<addr>/bundle.json`)
//! directly to S3 on `POST /api/v1/verify` and MCP `fortscan_verify_contract`, and read-after-write
//! seamlessly alongside the `/sources` `solid-storage` VFS mount.

use crate::dynamodb::{format_amz_timestamps, hmac_sha256, sha256_hex, DynamoConfig};
use crate::{db, http_client};

pub fn sources_bucket_from_env() -> Option<String> {
    std::env::var("SOURCES_S3_BUCKET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn s3_sign_and_send(
    cfg: &DynamoConfig,
    bucket: &str,
    key: &str,
    method: &str,
    body: Option<&[u8]>,
    content_type: Option<&str>,
) -> Result<(u16, Vec<u8>), String> {
    let clean_key = key.trim_start_matches('/');
    let host = format!("{bucket}.s3.{}.amazonaws.com", cfg.region);
    let canonical_uri = format!("/{clean_key}");
    let url = format!("https://{host}{canonical_uri}");

    let now_secs = db::now_epoch_s();
    let (date_stamp, amz_date) = format_amz_timestamps(now_secs);
    // Over strictly enforced HTTPS (`http_client::parse_url`), AWS S3 SigV4 natively supports
    // `UNSIGNED-PAYLOAD`, avoiding multi-million-fuel pure-Rust SHA-256 over 16–256 KiB binary blobs.
    let payload_hash = match body {
        Some(b) if b.len() > 4096 => "UNSIGNED-PAYLOAD".to_string(),
        Some(b) => sha256_hex(b),
        None => sha256_hex(b""),
    };

    let mut canonical_headers = String::new();
    let mut signed_headers = Vec::new();
    if let Some(ct) = content_type {
        canonical_headers.push_str(&format!("content-type:{ct}\n"));
        signed_headers.push("content-type");
    }
    canonical_headers.push_str(&format!("host:{host}\n"));
    signed_headers.push("host");
    canonical_headers.push_str(&format!("x-amz-content-sha256:{payload_hash}\n"));
    signed_headers.push("x-amz-content-sha256");
    canonical_headers.push_str(&format!("x-amz-date:{amz_date}\n"));
    signed_headers.push("x-amz-date");
    if let Some(ref tok) = cfg.session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
        signed_headers.push("x-amz-security-token");
    }

    let signed_headers_str = signed_headers.join(";");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"
    );
    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, cfg.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers_str}, Signature={signature}",
        cfg.access_key_id
    );

    let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(6);
    if let Some(ct) = content_type {
        hdrs.push(("content-type", ct));
    }
    hdrs.push(("host", &host));
    hdrs.push(("x-amz-content-sha256", &payload_hash));
    hdrs.push(("x-amz-date", &amz_date));
    hdrs.push(("authorization", &auth_header));
    if let Some(ref tok) = cfg.session_token {
        hdrs.push(("x-amz-security-token", tok.as_str()));
    }

    http_client::send_request(method, &url, &hdrs, body, http_client::MAX_HTTP_RESP_BYTES)
}

pub fn put_json_object(
    cfg: &DynamoConfig,
    bucket: &str,
    key: &str,
    body: &[u8],
) -> Result<(), String> {
    put_bytes_object(cfg, bucket, key, body, "application/json; charset=utf-8")
}

pub fn sanitize_s3_error_code(resp: &[u8]) -> Option<String> {
    let raw = std::str::from_utf8(resp).ok()?;
    let start = raw.find("<Code>")? + "<Code>".len();
    let end = raw[start..].find("</Code>")? + start;
    let code = raw[start..end].trim();
    if !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(code.to_string())
    } else {
        None
    }
}

pub fn put_bytes_object(
    cfg: &DynamoConfig,
    bucket: &str,
    key: &str,
    body: &[u8],
    content_type: &str,
) -> Result<(), String> {
    let (status, resp) = s3_sign_and_send(
        cfg,
        bucket,
        key,
        "PUT",
        Some(body),
        Some(content_type),
    )?;
    if (200..300).contains(&status) {
        Ok(())
    } else if let Some(code) = sanitize_s3_error_code(&resp) {
        Err(format!("S3 PutObject HTTP {status} ({code})"))
    } else {
        Err(format!("S3 PutObject HTTP {status}"))
    }
}

pub fn get_object(cfg: &DynamoConfig, bucket: &str, key: &str) -> Result<Option<Vec<u8>>, String> {
    let (status, resp) = s3_sign_and_send(cfg, bucket, key, "GET", None, None)?;
    if (200..300).contains(&status) {
        Ok(Some(resp))
    } else if status == 404 {
        Ok(None)
    } else {
        Err(format!("S3 GetObject HTTP {status}"))
    }
}

pub fn delete_object(cfg: &DynamoConfig, bucket: &str, key: &str) -> Result<(), String> {
    let (status, _) = s3_sign_and_send(cfg, bucket, key, "DELETE", None, None)?;
    if (200..300).contains(&status) || status == 404 {
        Ok(())
    } else {
        Err(format!("S3 DeleteObject HTTP {status}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_bytes_object_sanitizes_s3_xml_error_bodies() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        http_client::mock_http::set_handler(|_, _, _, _| {
            Ok((
                403,
                br#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied to internal-bucket</Message><RequestId>SECRETREQ123</RequestId></Error>"#.to_vec(),
            ))
        });
        let cfg = DynamoConfig {
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET".into(),
            session_token: None,
            region: "eu-west-1".into(),
            table_prefix: "fortscan".into(),
        };
        let err = put_bytes_object(&cfg, "bkt", "sources/k", b"{}", "application/json").unwrap_err();
        assert_eq!(err, "S3 PutObject HTTP 403 (AccessDenied)");
        assert!(!err.contains("<Error>"));
        assert!(!err.contains("SECRETREQ123"));
        http_client::mock_http::clear_handler();
    }
}
