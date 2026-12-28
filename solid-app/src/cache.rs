//! In-process bounded LRU cache and Fortitude Archive RPC Cache-Control policy mapper.
//!
//! Implements Spec Section 2.1 edge + LRU caching conventions:
//! - Node & Tip (`/status`, `/protocol-params`, `/mempool`, `/finality/latest`): `max-age=1, stale-while-revalidate=3`
//! - Consensus & Supply (`/validators`, `/committee`, `/supply`, `/storage/*`, `/custody/*`): `max-age=2, stale-while-revalidate=5`
//! - Finalized Blocks, Txs, Receipts, Finality Certs, Spent Nullifiers, Non-Proxy Code: `max-age=31536000, immutable`
//! - Note paths & lists: `max-age=60, stale-while-revalidate=60`
//! - 404s, errors, and non-idempotent POST routes: `no-store`

use std::cell::RefCell;
use std::collections::VecDeque;

const MAX_ENTRIES: usize = 192;
const MAX_TOTAL_BYTES: usize = 6 * 1024 * 1024;
const MAX_SINGLE_ENTRY_BYTES: usize = 512 * 1024;

#[derive(Clone)]
pub struct CachedEntry {
    pub key: String,
    pub status: u16,
    pub content_type: String,
    pub cache_control: String,
    pub body: Vec<u8>,
    pub expires_at_ms: u64,
}

struct LruCacheState {
    entries: VecDeque<CachedEntry>,
    total_bytes: usize,
    hits: u64,
    misses: u64,
}

impl LruCacheState {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            total_bytes: 0,
            hits: 0,
            misses: 0,
        }
    }
}

thread_local! {
    static LRU: RefCell<LruCacheState> = const { RefCell::new(LruCacheState::new()) };
}

pub fn get(key: &str, now_ms: u64) -> Option<CachedEntry> {
    LRU.with(|cell| {
        let mut st = cell.borrow_mut();
        if let Some(pos) = st.entries.iter().position(|e| e.key == key) {
            if st.entries[pos].expires_at_ms > now_ms {
                let item = st.entries.remove(pos).unwrap();
                st.entries.push_front(item.clone());
                st.hits = st.hits.saturating_add(1);
                return Some(item);
            }
            if let Some(expired) = st.entries.remove(pos) {
                st.total_bytes = st.total_bytes.saturating_sub(expired.body.len());
            }
        }
        st.misses = st.misses.saturating_add(1);
        None
    })
}

pub fn put(entry: CachedEntry) {
    if entry.body.len() > MAX_SINGLE_ENTRY_BYTES {
        return;
    }
    LRU.with(|cell| {
        let mut st = cell.borrow_mut();
        if let Some(pos) = st.entries.iter().position(|e| e.key == entry.key) {
            if let Some(old) = st.entries.remove(pos) {
                st.total_bytes = st.total_bytes.saturating_sub(old.body.len());
            }
        }
        while st.entries.len() >= MAX_ENTRIES
            || st.total_bytes.saturating_add(entry.body.len()) > MAX_TOTAL_BYTES
        {
            match st.entries.pop_back() {
                Some(evicted) => {
                    st.total_bytes = st.total_bytes.saturating_sub(evicted.body.len());
                }
                None => break,
            }
        }
        st.total_bytes = st.total_bytes.saturating_add(entry.body.len());
        st.entries.push_front(entry);
    });
}

pub fn stats() -> (usize, usize, u64, u64) {
    LRU.with(|cell| {
        let st = cell.borrow();
        (st.entries.len(), st.total_bytes, st.hits, st.misses)
    })
}

/// Computes `(cache_control_header, lru_ttl_ms)` for a Fortitude RPC response per Spec Section 2.1.
pub fn cache_policy_for_rpc(path: &str, status: u16, body: &[u8]) -> (&'static str, u64) {
    if status != 200 {
        return ("no-store", 0);
    }

    if path == "/status"
        || path == "/protocol-params"
        || path == "/mempool"
        || path == "/finality/latest"
    {
        return ("public, max-age=1, stale-while-revalidate=3", 1_000);
    }

    if path == "/validators"
        || path == "/committee"
        || path == "/supply"
        || path == "/prover/status"
        || path == "/archive/segments"
        || path == "/storage/status"
        || path == "/storage/sectors"
        || path.starts_with("/account/")
        || path.starts_with("/storage/")
        || path.starts_with("/custody/")
        || path == "/logs"
        || path.starts_with("/logs?")
        || path == "/finality/list"
    {
        return ("public, max-age=2, stale-while-revalidate=5", 2_000);
    }

    if path.starts_with("/note-path/") || path.starts_with("/notes") {
        return ("public, max-age=60, stale-while-revalidate=60", 60_000);
    }

    if path.starts_with("/nullifier/") {
        if let Ok(s) = std::str::from_utf8(body) {
            if s.contains("\"spent\":true") {
                return ("public, max-age=31536000, immutable", 3_600_000);
            }
        }
        return ("public, max-age=2, stale-while-revalidate=5", 2_000);
    }

    if path.starts_with("/code/") {
        if let Ok(s) = std::str::from_utf8(body) {
            if s.contains("\"has_code\":true") && s.contains("\"is_fip1967_proxy\":false") {
                return ("public, max-age=31536000, immutable", 3_600_000);
            }
        }
        return ("public, max-age=5, stale-while-revalidate=15", 5_000);
    }

    if path.starts_with("/block/")
        || path.starts_with("/block-header/")
        || path.starts_with("/tx/")
        || path.starts_with("/receipt/")
        || (path.starts_with("/finality/") && path != "/finality/latest" && path != "/finality/list")
    {
        if path.starts_with("/block/latest") || path.starts_with("/block/pending") {
            return ("public, max-age=1, stale-while-revalidate=3", 1_000);
        }
        if let Ok(s) = std::str::from_utf8(body) {
            // Pending or unfinalized txs/blocks must NOT be cached immutable.
            if s.contains("\"status\":\"pending\"") || s.contains("\"finalized\":false") {
                return ("public, max-age=1, stale-while-revalidate=3", 1_000);
            }
        }
        return ("public, max-age=31536000, immutable", 3_600_000);
    }

    if path == "/blocks" {
        return ("public, max-age=2, stale-while-revalidate=5", 2_000);
    }

    ("no-store", 0)
}
