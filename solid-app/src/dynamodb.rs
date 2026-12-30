//! Pure-Rust AWS SigV4 (`AWS4-HMAC-SHA256`) DynamoDB Client for Fortscan's
//! 10 Clean Purpose-Built Tables (`fortscan_<chainId>_*`).
//!
//! Tables (Spec Section 3.1):
//! 1. fortscan_<id>_contracts
//! 2. fortscan_<id>_directory
//! 3. fortscan_<id>_token_holders (optional sparse GSI `by_balance`)
//! 4. fortscan_<id>_nft_items
//! 5. fortscan_<id>_commitments
//! 6. fortscan_<id>_nullifiers
//! 7. fortscan_<id>_contract_txs
//! 8. fortscan_<id>_tag_activity
//! 9. fortscan_<id>_verified_sources
//! 10. fortscan_<id>_meta

use crate::{db, http_client};
use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const ERR_CONDITIONAL_CHECK_FAILED: &str = "ConditionalCheckFailed";

/// Process-wide test lock for tests that mutate or depend on `AWS_*` / `VERIFIER_*` env vars.
#[cfg(test)]
pub static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

type HmacSha256 = Hmac<Sha256>;

pub struct DynamoConfig {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub region: String,
    pub table_prefix: String,
}

impl DynamoConfig {
    pub fn from_env() -> Option<Self> {
        let access_key_id = std::env::var("AWS_ACCESS_KEY_ID").ok()?.trim().to_string();
        let secret_access_key = std::env::var("AWS_SECRET_ACCESS_KEY").ok()?.trim().to_string();
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            return None;
        }
        let session_token = std::env::var("AWS_SESSION_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let region = std::env::var("AWS_REGION")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "eu-west-1".to_string());
        let table_prefix = std::env::var("DYNAMODB_TABLE_PREFIX")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "fortscan".to_string());
        Some(Self {
            access_key_id,
            secret_access_key,
            session_token,
            region,
            table_prefix,
        })
    }

    pub fn table(&self, chain_id: u64, suffix: &str) -> String {
        format!("{}_{}_{}", self.table_prefix, chain_id, suffix)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

/// Converts Unix timestamp (seconds) into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` UTC strings.
pub fn format_amz_timestamps(secs: u64) -> (String, String) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant civil_from_days algorithm (UTC Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

pub fn dynamodb_call(cfg: &DynamoConfig, target_op: &str, payload: &Value) -> Result<Value, String> {
    let body_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let host = format!("dynamodb.{}.amazonaws.com", cfg.region);
    let url = format!("https://{host}/");
    let target = format!("DynamoDB_20120810.{target_op}");

    let now_secs = db::now_epoch_s();
    let (date_stamp, amz_date) = format_amz_timestamps(now_secs);
    let payload_hash = sha256_hex(&body_bytes);

    let mut canonical_headers = format!(
        "content-type:application/x-amz-json-1.0\nhost:{host}\nx-amz-date:{amz_date}\n"
    );
    let mut signed_headers = String::from("content-type;host;x-amz-date");
    if let Some(ref tok) = cfg.session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
        signed_headers.push_str(";x-amz-security-token");
    }
    canonical_headers.push_str(&format!("x-amz-target:{target}\n"));
    signed_headers.push_str(";x-amz-target");

    let canonical_request = format!(
        "POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let credential_scope = format!("{date_stamp}/{}/dynamodb/aws4_request", cfg.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, cfg.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"dynamodb");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key_id
    );

    let mut hdrs: Vec<(&str, &str)> = vec![
        ("content-type", "application/x-amz-json-1.0"),
        ("host", &host),
        ("x-amz-date", &amz_date),
        ("x-amz-target", &target),
        ("authorization", &auth_header),
    ];
    if let Some(ref tok) = cfg.session_token {
        hdrs.push(("x-amz-security-token", tok.as_str()));
    }

    let (status, resp_bytes) = http_client::send_request(
        "POST",
        &url,
        &hdrs,
        Some(&body_bytes),
        http_client::MAX_HTTP_RESP_BYTES,
    )?;

    let parsed: Value =
        serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&resp_bytes) }));
    if (200..300).contains(&status) {
        Ok(parsed)
    } else {
        let err_type = parsed
            .get("__type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if err_type.contains("ConditionalCheckFailedException") {
            return Err(ERR_CONDITIONAL_CHECK_FAILED.to_string());
        }
        // Never leak raw AWS/DynamoDB table names, ARNs, or internal exception strings to callers.
        if (400..500).contains(&status) {
            Err("index query rejected (invalid parameter or resource)".to_string())
        } else {
            Err("index storage temporarily unavailable".to_string())
        }
    }
}

/// Converts a DynamoDB AttributeValue JSON map into a plain JSON object.
pub fn unmarshal_attr(v: &Value) -> Value {
    let Some(obj) = v.as_object() else {
        return Value::Null;
    };
    if let Some(s) = obj.get("S").and_then(|x| x.as_str()) {
        return Value::String(s.to_string());
    }
    if let Some(n) = obj.get("N").and_then(|x| x.as_str()) {
        if let Ok(u) = n.parse::<u64>() {
            return Value::Number(u.into());
        }
        if let Ok(i) = n.parse::<i64>() {
            return Value::Number(i.into());
        }
        return Value::String(n.to_string());
    }
    if let Some(b) = obj.get("BOOL").and_then(|x| x.as_bool()) {
        return Value::Bool(b);
    }
    if obj.get("NULL").and_then(|x| x.as_bool()) == Some(true) {
        return Value::Null;
    }
    if let Some(list) = obj.get("L").and_then(|x| x.as_array()) {
        return Value::Array(list.iter().map(unmarshal_attr).collect());
    }
    if let Some(ss) = obj.get("SS").and_then(|x| x.as_array()) {
        return Value::Array(ss.clone());
    }
    if let Some(m) = obj.get("M").and_then(|x| x.as_object()) {
        return Value::Object(unmarshal_item_map(m));
    }
    Value::Null
}

pub fn unmarshal_item_map(m: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::with_capacity(m.len());
    for (k, v) in m {
        out.insert(k.clone(), unmarshal_attr(v));
    }
    out
}

pub fn unmarshal_item(v: &Value) -> Option<Value> {
    v.as_object().map(|m| Value::Object(unmarshal_item_map(m)))
}

pub fn marshal_attr(v: &Value) -> Value {
    match v {
        Value::Null => json!({ "NULL": true }),
        Value::Bool(b) => json!({ "BOOL": b }),
        Value::Number(n) => json!({ "N": n.to_string() }),
        Value::String(s) => json!({ "S": s }),
        Value::Array(arr) => json!({ "L": arr.iter().map(marshal_attr).collect::<Vec<_>>() }),
        Value::Object(map) => {
            let mut m = Map::with_capacity(map.len());
            for (k, val) in map {
                m.insert(k.clone(), marshal_attr(val));
            }
            json!({ "M": m })
        }
    }
}

pub fn marshal_item(v: &Value) -> Result<Map<String, Value>, String> {
    let obj = v.as_object().ok_or_else(|| "DynamoDB item must be a JSON object".to_string())?;
    let mut out = Map::with_capacity(obj.len());
    for (k, val) in obj {
        out.insert(k.clone(), marshal_attr(val));
    }
    Ok(out)
}

pub fn get_global_item_pk(
    cfg: &DynamoConfig,
    table_name: &str,
    pk_name: &str,
    pk_val: &str,
) -> Result<Option<Value>, String> {
    let mut key = Map::new();
    key.insert(pk_name.to_string(), json!({ "S": pk_val }));
    let resp = dynamodb_call(
        cfg,
        "GetItem",
        &json!({
            "TableName": table_name,
            "Key": key,
        }),
    )?;
    Ok(resp.get("Item").and_then(unmarshal_item))
}

pub fn put_item(
    cfg: &DynamoConfig,
    chain_id: u64,
    table_suffix: &str,
    item: &Value,
) -> Result<(), String> {
    let marshaled = marshal_item(item)?;
    dynamodb_call(
        cfg,
        "PutItem",
        &json!({
            "TableName": cfg.table(chain_id, table_suffix),
            "Item": marshaled,
        }),
    )?;
    Ok(())
}

pub fn put_item_conditional(
    cfg: &DynamoConfig,
    chain_id: u64,
    table_suffix: &str,
    item: &Value,
    condition_expression: &str,
    expr_attr_names: Option<Map<String, Value>>,
    expr_attr_values: Option<Map<String, Value>>,
) -> Result<(), String> {
    let marshaled = marshal_item(item)?;
    let mut payload = json!({
        "TableName": cfg.table(chain_id, table_suffix),
        "Item": marshaled,
        "ConditionExpression": condition_expression,
    });
    if let Some(names) = expr_attr_names {
        if !names.is_empty() {
            payload["ExpressionAttributeNames"] = Value::Object(names);
        }
    }
    if let Some(vals) = expr_attr_values {
        if !vals.is_empty() {
            let mut m = Map::with_capacity(vals.len());
            for (k, v) in vals {
                m.insert(k, marshal_attr(&v));
            }
            payload["ExpressionAttributeValues"] = Value::Object(m);
        }
    }
    dynamodb_call(cfg, "PutItem", &payload)?;
    Ok(())
}

pub fn update_item(
    cfg: &DynamoConfig,
    chain_id: u64,
    table_suffix: &str,
    key: &Value,
    update_expression: &str,
    expr_attr_names: Option<Map<String, Value>>,
    expr_attr_values: Option<Map<String, Value>>,
    condition_expression: Option<&str>,
) -> Result<(), String> {
    let marshaled_key = marshal_item(key)?;
    let mut payload = json!({
        "TableName": cfg.table(chain_id, table_suffix),
        "Key": marshaled_key,
        "UpdateExpression": update_expression,
    });
    if let Some(names) = expr_attr_names {
        if !names.is_empty() {
            payload["ExpressionAttributeNames"] = Value::Object(names);
        }
    }
    if let Some(vals) = expr_attr_values {
        if !vals.is_empty() {
            let mut m = Map::with_capacity(vals.len());
            for (k, v) in vals {
                m.insert(k, marshal_attr(&v));
            }
            payload["ExpressionAttributeValues"] = Value::Object(m);
        }
    }
    if let Some(cond) = condition_expression {
        payload["ConditionExpression"] = json!(cond);
    }
    dynamodb_call(cfg, "UpdateItem", &payload)?;
    Ok(())
}

pub fn get_item_pk(
    cfg: &DynamoConfig,
    chain_id: u64,
    table_suffix: &str,
    pk_name: &str,
    pk_val: &str,
) -> Result<Option<Value>, String> {
    let mut key = Map::new();
    key.insert(pk_name.to_string(), json!({ "S": pk_val }));
    let resp = dynamodb_call(
        cfg,
        "GetItem",
        &json!({
            "TableName": cfg.table(chain_id, table_suffix),
            "Key": key,
        }),
    )?;
    Ok(resp.get("Item").and_then(unmarshal_item))
}

pub fn query_pk(
    cfg: &DynamoConfig,
    chain_id: u64,
    table_suffix: &str,
    pk_name: &str,
    pk_val: &str,
    limit: usize,
    scan_forward: bool,
    index_name: Option<&str>,
) -> Result<Vec<Value>, String> {
    let mut req = json!({
        "TableName": cfg.table(chain_id, table_suffix),
        "KeyConditionExpression": "#pk = :pk",
        "ExpressionAttributeNames": { "#pk": pk_name },
        "ExpressionAttributeValues": { ":pk": { "S": pk_val } },
        "Limit": limit.clamp(1, 200),
        "ScanIndexForward": scan_forward,
    });
    if let Some(idx) = index_name {
        req["IndexName"] = json!(idx);
    }
    let resp = dynamodb_call(cfg, "Query", &req)?;
    let items = resp
        .get("Items")
        .and_then(|x| x.as_array())
        .map(|arr| arr.iter().filter_map(unmarshal_item).collect())
        .unwrap_or_default();
    Ok(items)
}

pub fn delete_item_conditional(
    cfg: &DynamoConfig,
    chain_id: u64,
    table_suffix: &str,
    key: &Value,
    condition_expression: &str,
    expr_attr_names: Option<Map<String, Value>>,
) -> Result<(), String> {
    let marshaled_key = marshal_item(key)?;
    let mut payload = json!({
        "TableName": cfg.table(chain_id, table_suffix),
        "Key": marshaled_key,
        "ConditionExpression": condition_expression,
    });
    if let Some(names) = expr_attr_names {
        if !names.is_empty() {
            payload["ExpressionAttributeNames"] = Value::Object(names);
        }
    }
    dynamodb_call(cfg, "DeleteItem", &payload)?;
    Ok(())
}

/// Atomically claims a cross-worker single-use tombstone in DynamoDB `fortscan_4314_meta`
/// (`ConditionExpression: attribute_not_exists(#k)`) when AWS credentials are configured
/// (`FORTSCAN-004`, `FORTSCAN-010`). Returns `Err(ERR_CONDITIONAL_CHECK_FAILED)` if another
/// worker already consumed this token/challenge/code. Falls back cleanly to `Ok(())` when
/// DynamoDB is unconfigured (local dev / unit tests backed by `solid:db`).
pub fn claim_single_use_tombstone(tombstone_key: &str, expires_at_s: u64) -> Result<(), String> {
    let Some(cfg) = DynamoConfig::from_env() else {
        return Ok(());
    };
    let mut names = Map::new();
    names.insert("#k".to_string(), json!("key"));
    put_item_conditional(
        &cfg,
        4314,
        "meta",
        &json!({
            "key": tombstone_key,
            "expires_at_s": expires_at_s,
            "ttl_epoch_s": expires_at_s.saturating_add(3600),
        }),
        "attribute_not_exists(#k)",
        Some(names),
        None,
    )
}

pub fn query_token_holders(
    cfg: &DynamoConfig,
    chain_id: u64,
    contract_address: &str,
    limit: usize,
) -> Result<Vec<Value>, String> {
    // Prefer ranked GSI `by_balance` (descending); gracefully fall back to primary PK query.
    match query_pk(
        cfg,
        chain_id,
        "token_holders",
        "contract_address",
        contract_address,
        limit,
        false,
        Some("by_balance"),
    ) {
        Ok(items) => Ok(items),
        Err(_) => query_pk(
            cfg,
            chain_id,
            "token_holders",
            "contract_address",
            contract_address,
            limit,
            true,
            None,
        ),
    }
}

/// Scans one page (up to `limit` items) from `fortscan_<chain_id>_<table_suffix>`, returning
/// `(unmarshaled_items, optional_raw_last_evaluated_key)` for pagination.
pub fn scan_page(
    cfg: &DynamoConfig,
    chain_id: u64,
    table_suffix: &str,
    limit: usize,
    exclusive_start_key: Option<&Value>,
) -> Result<(Vec<Value>, Option<Value>), String> {
    let mut req = json!({
        "TableName": cfg.table(chain_id, table_suffix),
        "Limit": limit.clamp(1, 200),
    });
    if let Some(esk) = exclusive_start_key {
        if !esk.is_null() {
            req["ExclusiveStartKey"] = esk.clone();
        }
    }
    let resp = dynamodb_call(cfg, "Scan", &req)?;
    let items = resp
        .get("Items")
        .and_then(|x| x.as_array())
        .map(|arr| arr.iter().filter_map(unmarshal_item).collect())
        .unwrap_or_default();
    let last_key = resp
        .get("LastEvaluatedKey")
        .filter(|v| v.is_object())
        .cloned();
    Ok((items, last_key))
}

/// Deletes keys in 25-item DynamoDB `BatchWriteItem` chunks with bounded retries on
/// `UnprocessedItems`. Fails closed if any unprocessed delete remains (`EXPLORER-003`).
pub fn batch_delete_keys(
    cfg: &DynamoConfig,
    chain_id: u64,
    table_suffix: &str,
    keys: &[Value],
) -> Result<usize, String> {
    if keys.is_empty() {
        return Ok(0);
    }
    let table_name = cfg.table(chain_id, table_suffix);
    let mut deleted = 0usize;
    for chunk in keys.chunks(25) {
        let mut reqs: Vec<Value> = Vec::with_capacity(chunk.len());
        for k in chunk {
            let marshaled = marshal_item(k)?;
            reqs.push(json!({ "DeleteRequest": { "Key": marshaled } }));
        }
        let mut pending = json!({ table_name.clone(): reqs });
        let mut attempts = 0usize;
        loop {
            let resp = dynamodb_call(cfg, "BatchWriteItem", &json!({ "RequestItems": pending }))?;
            let remaining = resp
                .get("UnprocessedItems")
                .and_then(|v| v.as_object())
                .filter(|m| !m.is_empty());
            match remaining {
                None => break,
                Some(unproc) => {
                    attempts += 1;
                    if attempts >= 5 {
                        return Err(format!(
                            "DynamoDB BatchWriteItem delete failed with unprocessed items on {table_suffix}"
                        ));
                    }
                    pending = Value::Object(unproc.clone());
                }
            }
        }
        deleted += chunk.len();
    }
    Ok(deleted)
}
