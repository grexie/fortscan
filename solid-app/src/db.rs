//! Thin `solid:db/store@0.1.0` wrapper for durable multi-replica state on Solid Hosted.
//!
//! Tables used by Fortscan:
//! - `fortscan_auth`: Passkey accounts, WebAuthn credentials, challenges, sessions,
//!   persistent & temporary API keys, OAuth clients/codes, MCP tokens, deploy intents.
//! - `fortscan_rl`: Fixed-key rolling per-account & per-IP rate-limit buckets
//!   (in-place overwrite so storage never grows unboundedly).

use serde::de::DeserializeOwned;
use serde::Serialize;

#[cfg(target_arch = "wasm32")]
wit_bindgen::generate!({
    path: "wit/db.wit",
    world: "db-host",
});

#[cfg(target_arch = "wasm32")]
use solid::db::store as host_db;

#[cfg(not(target_arch = "wasm32"))]
mod mock_db {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    thread_local! {
        static STORE: RefCell<BTreeMap<(String, String, String), String>> = const { RefCell::new(BTreeMap::new()) };
    }

    pub fn get(table: &str, pk: &str, sk: Option<&str>) -> Result<Option<String>, String> {
        Ok(STORE.with(|s| {
            s.borrow()
                .get(&(
                    table.to_string(),
                    pk.to_string(),
                    sk.unwrap_or("").to_string(),
                ))
                .cloned()
        }))
    }

    pub fn put(table: &str, pk: &str, sk: Option<&str>, json: &str) -> Result<(), String> {
        // Mirror real `solid:db/store.put_item` host validation: `attributes_json` must be valid JSON.
        serde_json::from_str::<serde_json::Value>(json)
            .map_err(|e| format!("invalid JSON attributes: {e}"))?;
        STORE.with(|s| {
            s.borrow_mut().insert(
                (
                    table.to_string(),
                    pk.to_string(),
                    sk.unwrap_or("").to_string(),
                ),
                json.to_string(),
            );
        });
        Ok(())
    }

    pub fn delete(table: &str, pk: &str, sk: Option<&str>) -> Result<(), String> {
        STORE.with(|s| {
            s.borrow_mut().remove(&(
                table.to_string(),
                pk.to_string(),
                sk.unwrap_or("").to_string(),
            ));
        });
        Ok(())
    }

    pub fn query(
        table: &str,
        pk: &str,
        sk_prefix: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Vec<(Option<String>, String)>, String> {
        let cap = limit.unwrap_or(200) as usize;
        Ok(STORE.with(|s| {
            s.borrow()
                .iter()
                .filter(|((t, p, sk), _)| {
                    t == table
                        && p == pk
                        && sk_prefix.map(|pfx| sk.starts_with(pfx)).unwrap_or(true)
                })
                .take(cap)
                .map(|((_, _, sk), v)| {
                    let sk_opt = if sk.is_empty() {
                        None
                    } else {
                        Some(sk.clone())
                    };
                    (sk_opt, v.clone())
                })
                .collect()
        }))
    }
}

pub const TABLE_AUTH: &str = "fortscan_auth";
pub const TABLE_RL: &str = "fortscan_rl";

pub fn get_json<T: DeserializeOwned>(
    table: &str,
    pk: &str,
    sk: Option<&str>,
    consistent: bool,
) -> Result<Option<T>, String> {
    let raw_opt = get_raw(table, pk, sk, consistent)?;
    match raw_opt {
        Some(raw) => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| format!("corrupt solid:db json for {pk}: {e}")),
        None => Ok(None),
    }
}

pub fn get_raw(
    table: &str,
    pk: &str,
    sk: Option<&str>,
    consistent: bool,
) -> Result<Option<String>, String> {
    #[cfg(target_arch = "wasm32")]
    {
        let key = host_db::KeyValue {
            pk: pk.to_string(),
            sk: sk.map(|s| s.to_string()),
        };
        match host_db::get_item(table, &key, consistent) {
            Ok(Some(item)) => Ok(Some(item.attributes_json)),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = consistent;
        mock_db::get(table, pk, sk)
    }
}

pub fn put_json<T: Serialize>(
    table: &str,
    pk: &str,
    sk: Option<&str>,
    value: &T,
) -> Result<(), String> {
    let json = serde_json::to_string(value).map_err(|e| format!("serialize error: {e}"))?;
    put_raw(table, pk, sk, &json)
}

pub fn put_raw(table: &str, pk: &str, sk: Option<&str>, json: &str) -> Result<(), String> {
    #[cfg(target_arch = "wasm32")]
    {
        let item = host_db::Item {
            pk: pk.to_string(),
            sk: sk.map(|s| s.to_string()),
            attributes_json: json.to_string(),
        };
        host_db::put_item(table, &item)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        mock_db::put(table, pk, sk, json)
    }
}

pub fn delete_item(table: &str, pk: &str, sk: Option<&str>) -> Result<(), String> {
    #[cfg(target_arch = "wasm32")]
    {
        let key = host_db::KeyValue {
            pk: pk.to_string(),
            sk: sk.map(|s| s.to_string()),
        };
        host_db::delete_item(table, &key)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        mock_db::delete(table, pk, sk)
    }
}

pub fn query_json<T: DeserializeOwned>(
    table: &str,
    pk: &str,
    sk_prefix: Option<&str>,
    limit: Option<u32>,
    consistent: bool,
) -> Result<Vec<(Option<String>, T)>, String> {
    let raw_items = query_raw(table, pk, sk_prefix, limit, consistent)?;
    let mut out = Vec::with_capacity(raw_items.len());
    for (sk, raw) in raw_items {
        if let Ok(parsed) = serde_json::from_str::<T>(&raw) {
            out.push((sk, parsed));
        }
    }
    Ok(out)
}

pub fn query_raw(
    table: &str,
    pk: &str,
    sk_prefix: Option<&str>,
    limit: Option<u32>,
    consistent: bool,
) -> Result<Vec<(Option<String>, String)>, String> {
    #[cfg(target_arch = "wasm32")]
    {
        let req = host_db::QueryRequest {
            table: table.to_string(),
            pk: pk.to_string(),
            sk_prefix: sk_prefix.map(|s| s.to_string()),
            limit,
            consistent_read: consistent,
        };
        let res = host_db::query(&req)?;
        Ok(res
            .items
            .into_iter()
            .map(|it| (it.sk, it.attributes_json))
            .collect())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = consistent;
        mock_db::query(table, pk, sk_prefix, limit)
    }
}

/// Cryptographically secure random bytes using WASI `wasi:random/random`.
pub fn random_bytes(len: usize) -> Vec<u8> {
    #[cfg(target_arch = "wasm32")]
    {
        wasi::random::random::get_random_bytes(len as u64)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use sha2::{Digest, Sha256};
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let mut h = Sha256::new();
            h.update(n.to_le_bytes());
            h.update(t.to_le_bytes());
            out.extend_from_slice(&h.finalize());
        }
        out.truncate(len);
        out
    }
}

pub fn random_hex(num_bytes: usize) -> String {
    hex::encode(random_bytes(num_bytes))
}

pub fn now_epoch_s() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        wasi::clocks::wall_clock::now().seconds
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}
