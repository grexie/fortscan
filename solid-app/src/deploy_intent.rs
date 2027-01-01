//! Staged Contract Deployment Intents & Multi-Step Deploy Bundles for Agent -> Honeypot
//! Deep-Link Authorization.
//!
//! Security invariants:
//! - Staging requires `verify` or `deploy` scope (`read`-only keys rejected with 403) and is
//!   rate-limited per account (`20/hour`) (`FORTSCAN-014`).
//! - `hoist_large_json_fields` is depth/array-aware and NEVER hoists inside `steps: [...]` (`FORTSCAN-014`).
//! - `load_staged_intent_wasm` enforces strict `account_id` ownership and TTL expiry (`FORTSCAN-014`).
//! - Completion/progress callbacks require a 256-bit `callback_secret` (returned once as `#cb=...`
//!   fragment on `authorize_url`, stored only as SHA-256 hash), are immutable once finalized (`409`),
//!   and verify the real transaction receipt + on-chain `/code/{addr}` `code_hash` against Archive
//!   RPC (`422` on forged/mismatched completions) (`FORTSCAN-003`).

use crate::auth::{self, AuthContext};
use crate::db::{self, TABLE_AUTH};
use crate::{cache, dynamodb, passkey, rpc_fetch_bytes, s3, verify, vfs};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::borrow::Cow;

const DEPLOY_INTENT_TTL_SECS: u64 = 1800; // 30 minutes
const MAX_DEPLOY_INTENT_TTL_SECS: u64 = 86_400; // 24 hours
/// Protocol V18 (`v0.9.5`) consensus contract component deployment ceiling (`128 KiB`).
pub const MAX_DEPLOY_CODE_BYTES_V18: usize = 131_072;
/// Raw staged artifact envelope ceiling (accommodates `128 KiB` V18 WASI component + `.solid` wrapper).
const MAX_DEPLOY_WASM_BYTES: usize = 256 * 1024;
const MAX_BUNDLE_STEPS: usize = 20;
const MAX_BUNDLE_CALLS: usize = 20;
const HONEYPOT_BASE_URL: &str = "https://honeypot.grexie.com";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployIntentMeta {
    pub intent_id: String,
    pub account_id: String,
    pub chain_id: u64,
    pub name: String,
    pub symbol: Option<String>,
    pub description: Option<String>,
    pub code_hash: String,
    pub code_size: u64,
    pub estimated_fee_base_units: String,
    pub gas_limit: u64,
    #[serde(default)]
    pub init_gas_limit: Option<u64>,
    pub deploy_salt_hex: Option<String>,
    pub init_calldata_hex: Option<String>,
    pub creator_only_init: bool,
    pub status: String, // "pending" | "deployed"
    pub created_at_s: u64,
    pub expires_at_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_secret_sha256: Option<String>,
    pub tx_hash: Option<String>,
    pub contract_address: Option<String>,
    pub init_tx_hash: Option<String>,
    pub completed_at_s: Option<u64>,
}

pub const FAST_B64_SENTINEL: &str = "__FAST_B64_SENTINEL__";
pub const FAST_OBJ_SENTINEL: &str = r#"{"__H__":1}"#;
pub const FAST_ARR_SENTINEL: &str = r#"["__H__"]"#;

#[derive(Default)]
pub struct HoistedJson<'a> {
    pub patched: Vec<u8>,
    pub wasm_b64: Option<&'a [u8]>,
    pub files: Option<&'a [u8]>,
    pub abi: Option<&'a [u8]>,
    pub layout: Option<&'a [u8]>,
    pub l2_circuits: Option<&'a [u8]>,
}

#[inline]
pub fn skip_json_string(json: &[u8], open_quote: usize) -> Option<usize> {
    let mut cur = open_quote + 1;
    let len = json.len();
    let short_end = (cur + 16).min(len);
    while cur < short_end {
        let b = json[cur];
        if b == b'"' {
            return Some(cur + 1);
        }
        if b == b'\\' {
            cur += 2;
            break;
        }
        cur += 1;
    }
    while cur < len {
        let rel = find_quote_or_backslash(&json[cur..])?;
        let hit = cur + rel;
        if json[hit] == b'"' {
            return Some(hit + 1);
        }
        cur = hit + 2;
    }
    None
}

pub fn skip_balanced_json(json: &[u8], start: usize, open: u8, close: u8) -> Option<usize> {
    if json.get(start) != Some(&open) {
        return None;
    }
    let mut depth = 1usize;
    let mut cur = start + 1;
    let len = json.len();
    while cur < len {
        let b = json[cur];
        if b == b'"' {
            cur = skip_json_string(json, cur)?;
            continue;
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(cur + 1);
            }
        }
        cur += 1;
    }
    None
}

const B64_DEC_LUT: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 26 {
        t[(b'A' as usize) + i] = i as u8;
        t[(b'a' as usize) + i] = (26 + i) as u8;
        i += 1;
    }
    let mut d = 0usize;
    while d < 10 {
        t[(b'0' as usize) + d] = (52 + d) as u8;
        d += 1;
    }
    t[b'+' as usize] = 62;
    t[b'/' as usize] = 63;
    t
};

const B64_ENC_LUT: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[inline(always)]
fn has_zero_byte_u64(x: u64) -> bool {
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080 != 0
}

#[inline]
fn find_quote_or_backslash(bytes: &[u8]) -> Option<usize> {
    const QMASK: u64 = 0x2222_2222_2222_2222;
    const SMASK: u64 = 0x5C5C_5C5C_5C5C_5C5C;
    let mut i = 0usize;
    if bytes.len() >= 16 {
        let end8 = bytes.len() & !7;
        while i < end8 {
            let w = u64::from_ne_bytes(bytes[i..i + 8].try_into().unwrap());
            if has_zero_byte_u64(w ^ QMASK) || has_zero_byte_u64(w ^ SMASK) {
                for j in 0..8 {
                    let b = bytes[i + j];
                    if b == b'"' || b == b'\\' {
                        return Some(i + j);
                    }
                }
            }
            i += 8;
        }
    }
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\\' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
pub fn find_byte_swar(bytes: &[u8], needle: u8) -> Option<usize> {
    let mut i = 0usize;
    if bytes.len() >= 16 {
        let mask = u64::from_ne_bytes([needle; 8]);
        let end8 = bytes.len() & !7;
        while i < end8 {
            let w = u64::from_ne_bytes(bytes[i..i + 8].try_into().unwrap());
            if has_zero_byte_u64(w ^ mask) {
                for j in 0..8 {
                    if bytes[i + j] == needle {
                        return Some(i + j);
                    }
                }
            }
            i += 8;
        }
    }
    while i < bytes.len() {
        if bytes[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Scalar-register NIST FIPS 202 SHA3-256 (rate 136 bytes, domain 0x06).
pub fn fast_sha3_256(data: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
        0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
        0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
        0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
        0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
        0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
    ];

    let mut a00 = 0u64; let mut a01 = 0u64; let mut a02 = 0u64; let mut a03 = 0u64; let mut a04 = 0u64;
    let mut a05 = 0u64; let mut a06 = 0u64; let mut a07 = 0u64; let mut a08 = 0u64; let mut a09 = 0u64;
    let mut a10 = 0u64; let mut a11 = 0u64; let mut a12 = 0u64; let mut a13 = 0u64; let mut a14 = 0u64;
    let mut a15 = 0u64; let mut a16 = 0u64; let mut a17 = 0u64; let mut a18 = 0u64; let mut a19 = 0u64;
    let mut a20 = 0u64; let mut a21 = 0u64; let mut a22 = 0u64; let mut a23 = 0u64; let mut a24 = 0u64;

    #[inline(always)]
    fn rd64(b: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
    }

    macro_rules! keccak_p {
        () => {
            for &rc in &RC {
                let c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20;
                let c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21;
                let c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22;
                let c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23;
                let c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;

                let d0 = c4 ^ c1.rotate_left(1);
                let d1 = c0 ^ c2.rotate_left(1);
                let d2 = c1 ^ c3.rotate_left(1);
                let d3 = c2 ^ c4.rotate_left(1);
                let d4 = c3 ^ c0.rotate_left(1);

                a00 ^= d0; a05 ^= d0; a10 ^= d0; a15 ^= d0; a20 ^= d0;
                a01 ^= d1; a06 ^= d1; a11 ^= d1; a16 ^= d1; a21 ^= d1;
                a02 ^= d2; a07 ^= d2; a12 ^= d2; a17 ^= d2; a22 ^= d2;
                a03 ^= d3; a08 ^= d3; a13 ^= d3; a18 ^= d3; a23 ^= d3;
                a04 ^= d4; a09 ^= d4; a14 ^= d4; a19 ^= d4; a24 ^= d4;

                let b00 = a00;
                let b10 = a01.rotate_left(1);
                let b20 = a02.rotate_left(62);
                let b05 = a03.rotate_left(28);
                let b15 = a04.rotate_left(27);
                let b16 = a05.rotate_left(36);
                let b01 = a06.rotate_left(44);
                let b11 = a07.rotate_left(6);
                let b21 = a08.rotate_left(55);
                let b06 = a09.rotate_left(20);
                let b07 = a10.rotate_left(3);
                let b17 = a11.rotate_left(10);
                let b02 = a12.rotate_left(43);
                let b12 = a13.rotate_left(25);
                let b22 = a14.rotate_left(39);
                let b23 = a15.rotate_left(41);
                let b08 = a16.rotate_left(45);
                let b18 = a17.rotate_left(15);
                let b03 = a18.rotate_left(21);
                let b13 = a19.rotate_left(8);
                let b14 = a20.rotate_left(18);
                let b24 = a21.rotate_left(2);
                let b09 = a22.rotate_left(61);
                let b19 = a23.rotate_left(56);
                let b04 = a24.rotate_left(14);

                a00 = (b00 ^ (!b01 & b02)) ^ rc;
                a01 = b01 ^ (!b02 & b03);
                a02 = b02 ^ (!b03 & b04);
                a03 = b03 ^ (!b04 & b00);
                a04 = b04 ^ (!b00 & b01);

                a05 = b05 ^ (!b06 & b07);
                a06 = b06 ^ (!b07 & b08);
                a07 = b07 ^ (!b08 & b09);
                a08 = b08 ^ (!b09 & b05);
                a09 = b09 ^ (!b05 & b06);

                a10 = b10 ^ (!b11 & b12);
                a11 = b11 ^ (!b12 & b13);
                a12 = b12 ^ (!b13 & b14);
                a13 = b13 ^ (!b14 & b10);
                a14 = b14 ^ (!b10 & b11);

                a15 = b15 ^ (!b16 & b17);
                a16 = b16 ^ (!b17 & b18);
                a17 = b17 ^ (!b18 & b19);
                a18 = b18 ^ (!b19 & b15);
                a19 = b19 ^ (!b15 & b16);

                a20 = b20 ^ (!b21 & b22);
                a21 = b21 ^ (!b22 & b23);
                a22 = b22 ^ (!b23 & b24);
                a23 = b23 ^ (!b24 & b20);
                a24 = b24 ^ (!b20 & b21);
            }
        };
    }

    let chunks = data.chunks_exact(136);
    let rem = chunks.remainder();
    for blk in chunks {
        a00 ^= rd64(blk, 0);   a01 ^= rd64(blk, 8);   a02 ^= rd64(blk, 16);  a03 ^= rd64(blk, 24);
        a04 ^= rd64(blk, 32);  a05 ^= rd64(blk, 40);  a06 ^= rd64(blk, 48);  a07 ^= rd64(blk, 56);
        a08 ^= rd64(blk, 64);  a09 ^= rd64(blk, 72);  a10 ^= rd64(blk, 80);  a11 ^= rd64(blk, 88);
        a12 ^= rd64(blk, 96);  a13 ^= rd64(blk, 104); a14 ^= rd64(blk, 112); a15 ^= rd64(blk, 120);
        a16 ^= rd64(blk, 128);
        keccak_p!();
    }

    let mut last = [0u8; 136];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] ^= 0x06;
    last[135] ^= 0x80;
    a00 ^= rd64(&last, 0);   a01 ^= rd64(&last, 8);   a02 ^= rd64(&last, 16);  a03 ^= rd64(&last, 24);
    a04 ^= rd64(&last, 32);  a05 ^= rd64(&last, 40);  a06 ^= rd64(&last, 48);  a07 ^= rd64(&last, 56);
    a08 ^= rd64(&last, 64);  a09 ^= rd64(&last, 72);  a10 ^= rd64(&last, 80);  a11 ^= rd64(&last, 88);
    a12 ^= rd64(&last, 96);  a13 ^= rd64(&last, 104); a14 ^= rd64(&last, 112); a15 ^= rd64(&last, 120);
    a16 ^= rd64(&last, 128);
    keccak_p!();

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a00.to_le_bytes());
    out[8..16].copy_from_slice(&a01.to_le_bytes());
    out[16..24].copy_from_slice(&a02.to_le_bytes());
    out[24..32].copy_from_slice(&a03.to_le_bytes());
    out
}

pub fn fast_sha3_256_hex(data: &[u8]) -> String {
    hex::encode(fast_sha3_256(data))
}

pub fn fast_base64_decode(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut start = 0usize;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let s = &raw[start..end];
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() >= 4 && s.len() % 4 == 0 {
        let full_len = s.len() - 4;
        let pad = if s[s.len() - 1] == b'=' {
            if s[s.len() - 2] == b'=' { 2 } else { 1 }
        } else {
            0
        };
        let out_len = (s.len() / 4) * 3 - pad;
        let mut out = vec![0u8; out_len];
        let full_out = (full_len / 4) * 3;
        let mut invalid = 0u8;
        let pair_in = (full_len / 8) * 8;
        let pair_out = (full_len / 8) * 6;
        for (inp, dst) in s[..pair_in]
            .chunks_exact(8)
            .zip(out[..pair_out].chunks_exact_mut(6))
        {
            let [i0, i1, i2, i3, i4, i5, i6, i7] = <[u8; 8]>::try_from(inp).unwrap();
            let d: &mut [u8; 6] = dst.try_into().unwrap();
            let a0 = B64_DEC_LUT[i0 as usize];
            let b0 = B64_DEC_LUT[i1 as usize];
            let c0 = B64_DEC_LUT[i2 as usize];
            let d0 = B64_DEC_LUT[i3 as usize];
            let a1 = B64_DEC_LUT[i4 as usize];
            let b1 = B64_DEC_LUT[i5 as usize];
            let c1 = B64_DEC_LUT[i6 as usize];
            let d1 = B64_DEC_LUT[i7 as usize];
            invalid |= a0 | b0 | c0 | d0 | a1 | b1 | c1 | d1;
            let v0 = ((a0 as u32) << 18) | ((b0 as u32) << 12) | ((c0 as u32) << 6) | (d0 as u32);
            let v1 = ((a1 as u32) << 18) | ((b1 as u32) << 12) | ((c1 as u32) << 6) | (d1 as u32);
            d[0] = (v0 >> 16) as u8;
            d[1] = (v0 >> 8) as u8;
            d[2] = v0 as u8;
            d[3] = (v1 >> 16) as u8;
            d[4] = (v1 >> 8) as u8;
            d[5] = v1 as u8;
        }
        if pair_in < full_len {
            let inp = &s[pair_in..full_len];
            let dst = &mut out[pair_out..full_out];
            let a0 = B64_DEC_LUT[inp[0] as usize];
            let b0 = B64_DEC_LUT[inp[1] as usize];
            let c0 = B64_DEC_LUT[inp[2] as usize];
            let d0 = B64_DEC_LUT[inp[3] as usize];
            invalid |= a0 | b0 | c0 | d0;
            let v0 = ((a0 as u32) << 18) | ((b0 as u32) << 12) | ((c0 as u32) << 6) | (d0 as u32);
            dst[0] = (v0 >> 16) as u8;
            dst[1] = (v0 >> 8) as u8;
            dst[2] = v0 as u8;
        }
        if (invalid & 0x80) == 0 {
            let tail = &s[full_len..];
            let a = B64_DEC_LUT[tail[0] as usize];
            let b = B64_DEC_LUT[tail[1] as usize];
            if ((a | b) & 0x80) == 0 {
                if pad == 2 {
                    if (b & 0x0F) == 0 {
                        out[full_out] = (a << 2) | (b >> 4);
                        return Ok(out);
                    }
                } else if pad == 1 {
                    let c = B64_DEC_LUT[tail[2] as usize];
                    if (c & 0x80) == 0 && (c & 0x03) == 0 {
                        out[full_out] = (a << 2) | (b >> 4);
                        out[full_out + 1] = (b << 4) | (c >> 2);
                        return Ok(out);
                    }
                } else {
                    let c = B64_DEC_LUT[tail[2] as usize];
                    let d = B64_DEC_LUT[tail[3] as usize];
                    if ((c | d) & 0x80) == 0 {
                        let v = ((a as u32) << 18)
                            | ((b as u32) << 12)
                            | ((c as u32) << 6)
                            | (d as u32);
                        out[full_out] = (v >> 16) as u8;
                        out[full_out + 1] = (v >> 8) as u8;
                        out[full_out + 2] = v as u8;
                        return Ok(out);
                    }
                }
            }
        }
    }
    if s.iter().any(|b| b.is_ascii_whitespace()) {
        let compact: Vec<u8> = s
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        return base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .map_err(|e| e.to_string());
    }
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| e.to_string())
}

pub fn fast_base64_encode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let out_len = bytes.len().div_ceil(3) * 4;
    let mut out = vec![0u8; out_len];
    let full_in = (bytes.len() / 3) * 3;
    let full_out = (bytes.len() / 3) * 4;
    for (inp, dst) in bytes[..full_in]
        .chunks_exact(3)
        .zip(out[..full_out].chunks_exact_mut(4))
    {
        let v = ((inp[0] as usize) << 16) | ((inp[1] as usize) << 8) | (inp[2] as usize);
        dst[0] = B64_ENC_LUT[(v >> 18) & 63];
        dst[1] = B64_ENC_LUT[(v >> 12) & 63];
        dst[2] = B64_ENC_LUT[(v >> 6) & 63];
        dst[3] = B64_ENC_LUT[v & 63];
    }
    let rem = &bytes[full_in..];
    if rem.len() == 1 {
        let v = (rem[0] as usize) << 16;
        out[full_out] = B64_ENC_LUT[(v >> 18) & 63];
        out[full_out + 1] = B64_ENC_LUT[(v >> 12) & 63];
        out[full_out + 2] = b'=';
        out[full_out + 3] = b'=';
    } else if rem.len() == 2 {
        let v = ((rem[0] as usize) << 16) | ((rem[1] as usize) << 8);
        out[full_out] = B64_ENC_LUT[(v >> 18) & 63];
        out[full_out + 1] = B64_ENC_LUT[(v >> 12) & 63];
        out[full_out + 2] = B64_ENC_LUT[(v >> 6) & 63];
        out[full_out + 3] = b'=';
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Depth- and structure-aware single-pass hoister for large (>= 1 KiB) fields in REST (`depth == 1`)
/// and MCP JSON-RPC `params.arguments` (`depth == 3`). NEVER hoists inside arrays (e.g. `steps: [...]`)
/// or unrelated nested objects (`FORTSCAN-014`).
pub fn hoist_large_json_fields(json: &[u8]) -> Option<HoistedJson<'_>> {
    if json.len() < 1024 {
        return None;
    }
    #[derive(Clone, Copy)]
    enum FieldSlot {
        WasmB64,
        Files,
        Abi,
        Layout,
        L2Circuits,
    }
    const KEYS: &[(&[u8], FieldSlot)] = &[
        (b"compiled_wasm_base64", FieldSlot::WasmB64),
        (b"compiledWasmBase64", FieldSlot::WasmB64),
        (b"compiled_solid_base64", FieldSlot::WasmB64),
        (b"compiledSolidBase64", FieldSlot::WasmB64),
        (b"bytecode_base64", FieldSlot::WasmB64),
        (b"files", FieldSlot::Files),
        (b"abi", FieldSlot::Abi),
        (b"layout", FieldSlot::Layout),
        (b"l2_circuits", FieldSlot::L2Circuits),
        (b"circuits", FieldSlot::L2Circuits),
    ];

    let mut replacements: Vec<(usize, usize, &'static [u8])> = Vec::with_capacity(5);
    let mut wasm_b64: Option<&[u8]> = None;
    let mut files: Option<&[u8]> = None;
    let mut abi: Option<&[u8]> = None;
    let mut layout: Option<&[u8]> = None;
    let mut l2_circuits: Option<&[u8]> = None;

    // Track structural nesting: container kind stack (`true` = object, `false` = array)
    // and whether we entered `params` at depth 1 and `arguments` at depth 2.
    let mut obj_depth = 0usize;
    let mut arr_depth = 0usize;
    let mut in_params = false;
    let mut in_arguments = false;
    let mut pending_params = false;
    let mut pending_arguments = false;
    let mut seen_slots: u8 = 0;

    let mut pos = 0usize;
    let len = json.len();
    while pos < len {
        let b = json[pos];
        match b {
            b'{' => {
                obj_depth += 1;
                if arr_depth == 0 && obj_depth == 2 && pending_params {
                    in_params = true;
                } else if arr_depth == 0 && obj_depth == 3 && in_params && pending_arguments {
                    in_arguments = true;
                }
                pending_params = false;
                pending_arguments = false;
                pos += 1;
            }
            b'}' => {
                if arr_depth == 0 {
                    if obj_depth == 3 {
                        in_arguments = false;
                    } else if obj_depth == 2 {
                        in_params = false;
                    }
                }
                obj_depth = obj_depth.saturating_sub(1);
                pending_params = false;
                pending_arguments = false;
                pos += 1;
            }
            b'[' => {
                pending_params = false;
                pending_arguments = false;
                // Fast-skip entire arrays that aren't eligible (e.g. `steps: [...]`)!
                if let Some(end) = skip_balanced_json(json, pos, b'[', b']') {
                    pos = end;
                } else {
                    arr_depth += 1;
                    pos += 1;
                }
            }
            b']' => {
                arr_depth = arr_depth.saturating_sub(1);
                pending_params = false;
                pending_arguments = false;
                pos += 1;
            }
            b'"' => {
                pending_params = false;
                pending_arguments = false;
                let quote_pos = pos;
                let Some(key_end) = skip_json_string(json, quote_pos) else {
                    break;
                };
                if key_end < quote_pos + 2 || key_end > len {
                    break;
                }
                let key_slice = &json[quote_pos + 1..key_end - 1];
                let mut cur = key_end;
                while cur < len && json[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur >= len || json[cur] != b':' {
                    pos = cur;
                    continue;
                }
                cur += 1;
                while cur < len && json[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur >= len {
                    break;
                }

                // Track `params` -> `arguments` path for MCP JSON-RPC 2.0 ONLY when the immediate
                // value begins with `{` so primitive values like `"params": 123` never leak state (`FORTSCAN-014`)!
                if arr_depth == 0 && obj_depth == 1 && key_slice == b"params" {
                    pending_params = json[cur] == b'{';
                    pos = cur;
                    continue;
                }
                if arr_depth == 0 && obj_depth == 2 && in_params && key_slice == b"arguments" {
                    pending_arguments = json[cur] == b'{';
                    pos = cur;
                    continue;
                }

                let hoist_eligible =
                    arr_depth == 0 && (obj_depth == 1 || (obj_depth == 3 && in_arguments));
                if !hoist_eligible {
                    pos = cur;
                    continue;
                }

                let mut matched: Option<FieldSlot> = None;
                if let Some(&first) = key_slice.first() {
                    if matches!(first, b'c' | b'b' | b'f' | b'a' | b'l') {
                        for &(k, slot) in KEYS {
                            if key_slice == k {
                                matched = Some(slot);
                                break;
                            }
                        }
                    }
                }
                let Some(slot) = matched else {
                    pos = cur;
                    continue;
                };

                // Reject duplicate hoisted keys at the eligible level by aborting hoisting (`FORTSCAN-014`)
                let slot_bit: u8 = match slot {
                    FieldSlot::WasmB64 => 1 << 0,
                    FieldSlot::Files => 1 << 1,
                    FieldSlot::Abi => 1 << 2,
                    FieldSlot::Layout => 1 << 3,
                    FieldSlot::L2Circuits => 1 << 4,
                };
                if (seen_slots & slot_bit) != 0 {
                    return None;
                }
                seen_slots |= slot_bit;

                match slot {
                    FieldSlot::WasmB64 if wasm_b64.is_none() && json[cur] == b'"' => {
                        let val_start = cur + 1;
                        let Some(vrel) = find_quote_or_backslash(&json[val_start..]) else {
                            break;
                        };
                        if json[val_start + vrel] == b'"' {
                            let val_end = val_start + vrel;
                            if val_end - val_start >= 1024 {
                                wasm_b64 = Some(&json[val_start..val_end]);
                                replacements.push((
                                    val_start,
                                    val_end,
                                    FAST_B64_SENTINEL.as_bytes(),
                                ));
                            }
                            pos = val_end + 1;
                        } else {
                            pos = skip_json_string(json, cur).unwrap_or(len);
                        }
                    }
                    FieldSlot::Files if files.is_none() && json[cur] == b'{' => {
                        if let Some(end) = skip_balanced_json(json, cur, b'{', b'}') {
                            if end - cur >= 1024 {
                                files = Some(&json[cur..end]);
                                replacements.push((cur, end, FAST_OBJ_SENTINEL.as_bytes()));
                            }
                            pos = end;
                        } else {
                            pos = cur + 1;
                        }
                    }
                    FieldSlot::Abi if abi.is_none() && json[cur] == b'[' => {
                        if let Some(end) = skip_balanced_json(json, cur, b'[', b']') {
                            if end - cur >= 1024 {
                                abi = Some(&json[cur..end]);
                                replacements.push((cur, end, FAST_ARR_SENTINEL.as_bytes()));
                            }
                            pos = end;
                        } else {
                            pos = cur + 1;
                        }
                    }
                    FieldSlot::Layout
                        if layout.is_none() && (json[cur] == b'{' || json[cur] == b'[') =>
                    {
                        let (o, c, sent) = if json[cur] == b'{' {
                            (b'{', b'}', FAST_OBJ_SENTINEL.as_bytes())
                        } else {
                            (b'[', b']', FAST_ARR_SENTINEL.as_bytes())
                        };
                        if let Some(end) = skip_balanced_json(json, cur, o, c) {
                            if end - cur >= 1024 {
                                layout = Some(&json[cur..end]);
                                replacements.push((cur, end, sent));
                            }
                            pos = end;
                        } else {
                            pos = cur + 1;
                        }
                    }
                    FieldSlot::L2Circuits if l2_circuits.is_none() && json[cur] == b'[' => {
                        if let Some(end) = skip_balanced_json(json, cur, b'[', b']') {
                            if end - cur >= 1024 {
                                l2_circuits = Some(&json[cur..end]);
                                replacements.push((cur, end, FAST_ARR_SENTINEL.as_bytes()));
                            }
                            pos = end;
                        } else {
                            pos = cur + 1;
                        }
                    }
                    _ => {
                        pos = cur;
                    }
                }
            }
            _ => {
                if !b.is_ascii_whitespace() {
                    pending_params = false;
                    pending_arguments = false;
                }
                pos += 1;
            }
        }
    }

    if replacements.is_empty() {
        return None;
    }

    // Defensive bounds & monotonicity check so hoisting can never panic on malformed input.
    let mut prev_end = 0usize;
    let mut removed = 0usize;
    let mut added = 0usize;
    for &(s, e, rep) in &replacements {
        if s < prev_end || s > e || e > json.len() {
            return None;
        }
        removed = removed.saturating_add(e - s);
        added = added.saturating_add(rep.len());
        prev_end = e;
    }
    let mut patched = Vec::with_capacity(json.len().saturating_sub(removed).saturating_add(added));
    let mut last = 0usize;
    for (s, e, rep) in replacements {
        patched.extend_from_slice(&json[last..s]);
        patched.extend_from_slice(rep);
        last = e;
    }
    patched.extend_from_slice(&json[last..]);

    Some(HoistedJson {
        patched,
        wasm_b64,
        files,
        abi,
        layout,
        l2_circuits,
    })
}

pub fn hoist_large_base64_field(json: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let h = hoist_large_json_fields(json)?;
    let b64 = h.wasm_b64?;
    Some((h.patched, b64))
}

#[derive(Deserialize)]
pub(crate) struct CreateDeployIntentReq<'a> {
    #[serde(alias = "chainId")]
    chain_id: Option<u64>,
    #[serde(
        borrow,
        alias = "compiledWasmBase64",
        alias = "compiledSolidBase64",
        alias = "compiled_solid_base64",
        alias = "bytecode_base64"
    )]
    compiled_wasm_base64: Cow<'a, str>,
    #[serde(alias = "contractName", alias = "contract_name")]
    name: Option<String>,
    symbol: Option<String>,
    description: Option<String>,
    #[serde(alias = "gasLimit")]
    gas_limit: Option<u64>,
    #[serde(alias = "initGasLimit")]
    init_gas_limit: Option<u64>,
    #[serde(alias = "deploySaltHex")]
    deploy_salt_hex: Option<String>,
    #[serde(alias = "initCalldataHex", alias = "init_args_hex", alias = "initArgsHex")]
    init_calldata_hex: Option<String>,
    #[serde(alias = "creatorOnlyInit")]
    creator_only_init: Option<bool>,
    #[serde(alias = "ttlSeconds")]
    ttl_seconds: Option<u64>,
    #[serde(default, borrow)]
    pub(crate) context: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct CompleteDeployIntentReq {
    tx_hash: String,
    contract_address: String,
    #[serde(default)]
    init_tx_hash: Option<String>,
    #[serde(default)]
    callback_secret: Option<String>,
}

fn is_valid_intent_id(id: &str) -> bool {
    id.starts_with("dep_")
        && id.len() >= 20
        && id.len() <= 52
        && id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn clean_hex_exact(raw: &str, expected_bytes: usize) -> Option<String> {
    let clean = raw
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    if clean.len() == expected_bytes * 2 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(clean)
    } else {
        None
    }
}

fn clean_hex_var(raw: &str, max_bytes: usize) -> Option<String> {
    let clean = raw
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() % 2 != 0
        || clean.len() / 2 > max_bytes
        || !clean.bytes().all(|b| b.is_ascii_hexdigit())
    {
        None
    } else {
        Some(clean)
    }
}

pub fn estimate_deploy_base_fee(code_bytes: u64) -> u128 {
    250_000_000_000u128.saturating_add((code_bytes as u128).saturating_mul(1_000_000u128))
}

fn format_iso_utc(secs: u64) -> String {
    let (date_stamp, amz) = dynamodb::format_amz_timestamps(secs);
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &date_stamp[0..4],
        &date_stamp[4..6],
        &date_stamp[6..8],
        &amz[9..11],
        &amz[11..13],
        &amz[13..15]
    )
}

pub fn is_valid_wasm_or_solid_artifact(bytes: &[u8]) -> bool {
    verify::extract_component_bytes(bytes).is_ok()
}

fn verify_callback_secret(
    expected_sha256: Option<&str>,
    hdr_secret: Option<&str>,
    body_secret: Option<&str>,
) -> bool {
    let Some(expected) = expected_sha256.filter(|s| s.len() == 64) else {
        return false;
    };
    let supplied = hdr_secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| body_secret.map(str::trim).filter(|s| !s.is_empty()));
    let Some(raw) = supplied else {
        return false;
    };
    let computed = passkey::sha256_hex(raw.as_bytes());
    passkey::ct_eq(computed.as_bytes(), expected.as_bytes())
}

#[derive(Deserialize)]
struct TxVerifyReceipt {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    deployed_contract: Option<String>,
}

#[derive(Deserialize)]
struct TxVerifyShielded {
    #[serde(default)]
    target_contract: Option<String>,
}

#[derive(Deserialize)]
struct TxVerifyKind {
    #[serde(rename = "Shielded", default)]
    shielded: Option<TxVerifyShielded>,
}

#[derive(Deserialize)]
struct TxVerifyBody {
    #[serde(default)]
    kind: Option<TxVerifyKind>,
}

#[derive(Deserialize)]
struct TxVerifyResp {
    #[serde(default)]
    body: Option<TxVerifyBody>,
    #[serde(default)]
    receipt: Option<TxVerifyReceipt>,
}

/// Verifies against Fortitude Archive RPC that `tx_hash` succeeded on-chain, deployed
/// `contract_address`, and `/code/{contract_address}` matches `expected_code_hash` (`FORTSCAN-003`).
fn verify_deploy_onchain(
    chain_id: u64,
    tx_hash: &str,
    contract_address: &str,
    expected_code_hash: &str,
) -> Result<(), String> {
    let tx_bytes = rpc_fetch_bytes(chain_id, &format!("/tx/{tx_hash}?include_witness=false"))
        .map_err(|_| format!("deployment transaction 0x{tx_hash} not found on chain {chain_id}"))?;
    let tx: TxVerifyResp = serde_json::from_slice(&tx_bytes)
        .map_err(|_| "malformed transaction receipt from Archive RPC".to_string())?;
    let Some(rcpt) = tx.receipt else {
        return Err(format!("transaction 0x{tx_hash} has no finalized receipt yet"));
    };
    if !rcpt.success {
        return Err(format!("transaction 0x{tx_hash} failed on-chain"));
    }
    let deployed = rcpt
        .deployed_contract
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if deployed != contract_address {
        return Err(format!(
            "transaction 0x{tx_hash} did not deploy contract {contract_address}"
        ));
    }
    let Some(code_meta) = verify::fetch_onchain_code_meta(chain_id, contract_address) else {
        return Err(format!(
            "unable to verify on-chain bytecode at {contract_address}"
        ));
    };
    let onchain_hash = code_meta
        .code_hash
        .as_deref()
        .or(code_meta.code_sha256.as_deref())
        .map(|s| s.trim().trim_start_matches("0x").to_ascii_lowercase())
        .unwrap_or_default();
    if !code_meta.has_code || onchain_hash != expected_code_hash {
        return Err(format!(
            "on-chain bytecode hash at {contract_address} does not match staged intent code_hash"
        ));
    }
    Ok(())
}

/// Verifies against Fortitude Archive RPC that an init or follow-up call `tx_hash` succeeded
/// on-chain AND targeted `expected_target` when provided (`FORTSCAN-003`, `FORTSCAN-014`).
fn verify_tx_succeeded_onchain(
    chain_id: u64,
    tx_hash: &str,
    expected_target: Option<&str>,
) -> Result<(), String> {
    let tx_bytes = rpc_fetch_bytes(chain_id, &format!("/tx/{tx_hash}?include_witness=false"))
        .map_err(|_| format!("transaction 0x{tx_hash} not found on chain {chain_id}"))?;
    let tx: TxVerifyResp = serde_json::from_slice(&tx_bytes)
        .map_err(|_| "malformed transaction receipt from Archive RPC".to_string())?;
    let Some(rcpt) = tx.receipt else {
        return Err(format!("transaction 0x{tx_hash} has no finalized receipt yet"));
    };
    if !rcpt.success {
        return Err(format!("transaction 0x{tx_hash} failed on-chain"));
    }
    if let Some(exp) = expected_target.map(|s| s.trim().to_ascii_lowercase()) {
        let actual_target = tx
            .body
            .and_then(|b| b.kind)
            .and_then(|k| k.shielded)
            .and_then(|s| s.target_contract)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if actual_target != exp {
            return Err(format!(
                "transaction 0x{tx_hash} targeted `{actual_target}` instead of expected contract `{exp}`"
            ));
        }
    }
    Ok(())
}

pub fn create_deploy_intent(raw_body: &[u8], auth: &AuthContext, public_origin: &str) -> (u16, Value) {
    if !auth.authenticated {
        return (
            401,
            json!({ "error": "Authentication required to create a Honeypot deploy authorization link." }),
        );
    }
    if !(auth.has_scope("verify") || auth.has_scope("deploy")) {
        return (
            403,
            json!({ "error": "Insufficient scope: staging deploy artifacts requires `verify` or `deploy` scope." }),
        );
    }

    let hoisted = hoist_large_base64_field(raw_body);
    let parse_slice = hoisted
        .as_ref()
        .map(|(p, _)| p.as_slice())
        .unwrap_or(raw_body);
    let req: CreateDeployIntentReq<'_> = match serde_json::from_slice(parse_slice) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                json!({ "error": format!("invalid deploy intent JSON: {e}") }),
            );
        }
    };
    create_deploy_intent_parsed(
        req,
        hoisted.as_ref().map(|(_, b64)| *b64),
        auth,
        public_origin,
    )
}

pub(crate) fn create_deploy_intent_parsed(
    req: CreateDeployIntentReq<'_>,
    hoisted_b64: Option<&[u8]>,
    auth: &AuthContext,
    public_origin: &str,
) -> (u16, Value) {
    create_deploy_intent_internal(req, hoisted_b64, auth, public_origin, true)
}

fn create_deploy_intent_internal(
    req: CreateDeployIntentReq<'_>,
    hoisted_b64: Option<&[u8]>,
    auth: &AuthContext,
    public_origin: &str,
    enforce_stage_rl: bool,
) -> (u16, Value) {
    if !auth.authenticated {
        return (
            401,
            json!({ "error": "Authentication required to create a Honeypot deploy authorization link." }),
        );
    }
    if !(auth.has_scope("verify") || auth.has_scope("deploy")) {
        return (
            403,
            json!({ "error": "Insufficient scope: staging deploy artifacts requires `verify` or `deploy` scope." }),
        );
    }
    if enforce_stage_rl {
        let rl = auth::check_deploy_stage_rate_limit(&auth.account_id);
        if !rl.allowed {
            return (
                429,
                json!({
                    "error": format!("Deploy staging rate limit exceeded ({}/hour per account). Retry after {}s.", rl.limit, rl.retry_after_s),
                    "retry_after_seconds": rl.retry_after_s
                }),
            );
        }
    }

    let chain_id = req.chain_id.unwrap_or(4314);
    if chain_id == 4134 {
        return (
            400,
            json!({ "error": "Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027) and is not live yet. Use chain_id 4314 (Maranaia Testnet)." }),
        );
    }
    if chain_id != 4314 {
        return (
            400,
            json!({ "error": "unsupported chain_id (currently only 4314 Maranaia Testnet is live)" }),
        );
    }

    let b64_bytes: &[u8] = if req.compiled_wasm_base64.as_ref() == FAST_B64_SENTINEL {
        match hoisted_b64 {
            Some(raw) => raw,
            None => {
                return (
                    400,
                    json!({ "error": "invalid base64 in compiled_wasm_base64" }),
                );
            }
        }
    } else {
        req.compiled_wasm_base64.as_bytes()
    };

    let raw_wasm = match fast_base64_decode(b64_bytes) {
        Ok(b) => b,
        Err(e) => {
            return (
                400,
                json!({ "error": format!("invalid base64 in compiled_wasm_base64: {e}") }),
            );
        }
    };
    if raw_wasm.is_empty() || raw_wasm.len() > MAX_DEPLOY_WASM_BYTES {
        return (
            400,
            json!({ "error": format!("compiled contract bytecode must be 1..={MAX_DEPLOY_WASM_BYTES} bytes") }),
        );
    }
    let component_bytes = match verify::extract_component_bytes(&raw_wasm) {
        Ok(c) => c,
        Err(_) => {
            return (
                400,
                json!({ "error": "compiled_wasm_base64 must decode to a valid WebAssembly (.wasm component/module with \\0asm header) or .solid (SOLID01) artifact" }),
            );
        }
    };
    if component_bytes.len() > MAX_DEPLOY_CODE_BYTES_V18 {
        return (
            400,
            json!({
                "error": format!(
                    "compiled contract component ({} bytes) exceeds Protocol V18 128 KiB ({MAX_DEPLOY_CODE_BYTES_V18} bytes) deploy cap",
                    component_bytes.len()
                )
            }),
        );
    }

    let deploy_salt_hex = match req
        .deploy_salt_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => match clean_hex_exact(s, 32) {
            Some(clean) => Some(clean),
            None => {
                return (
                    400,
                    json!({ "error": "deploy_salt_hex must be exactly 32 bytes (64 hex characters)" }),
                );
            }
        },
        None => None,
    };

    let init_calldata_hex = match req
        .init_calldata_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => match clean_hex_var(s, 65_536) {
            Some(clean) => {
                if !clean.starts_with("00000000") {
                    return (
                        400,
                        json!({
                            "error": "init_calldata_hex must begin with the 4-byte FIP-4 init selector `0x00000000` (e.g. `0x00000000` for a zero-arg constructor, or `0x00000000` + encoded constructor args)."
                        }),
                    );
                }
                Some(clean)
            }
            None => {
                return (
                    400,
                    json!({ "error": "init_calldata_hex must be valid even-length hex starting with 0x00000000 (<= 64 KiB)" }),
                );
            }
        },
        None => None,
    };

    let init_gas_limit = match req.init_gas_limit {
        None => None,
        Some(g) if (100_000..=10_000_000).contains(&g) => Some(g),
        Some(g) => {
            return (
                400,
                json!({ "error": format!("init_gas_limit must be between 100000 and 10000000 (got {g})") }),
            );
        }
    };

    let code_hash = fast_sha3_256_hex(component_bytes);
    let code_size = component_bytes.len() as u64;
    let est_fee = estimate_deploy_base_fee(code_size);
    let gas_limit = match req.gas_limit {
        None => 5_000_000,
        Some(g) if (500_000..=50_000_000).contains(&g) => g,
        Some(g) => {
            return (
                400,
                json!({ "error": format!("gas_limit must be between 500000 and 50000000 (got {g})") }),
            );
        }
    };
    let ttl_secs = match req.ttl_seconds {
        None => DEPLOY_INTENT_TTL_SECS,
        Some(t) if (60..=MAX_DEPLOY_INTENT_TTL_SECS).contains(&t) => t,
        Some(t) => {
            return (
                400,
                json!({ "error": format!("ttl_seconds must be between 60 and {MAX_DEPLOY_INTENT_TTL_SECS} (got {t})") }),
            );
        }
    };
    let now_s = db::now_epoch_s();
    let expires_at_s = now_s.saturating_add(ttl_secs);
    let intent_id = format!("dep_{}", db::random_hex(12));
    let callback_secret = format!("cb_{}", db::random_hex(24));
    let callback_secret_sha256 = passkey::sha256_hex(callback_secret.as_bytes());

    let name = passkey::sanitize_label(req.name.as_deref(), "Forlica Contract");
    let symbol = req
        .symbol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| passkey::sanitize_label(Some(s), ""));
    let description = req
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(240).collect::<String>());
    let creator_only_init = req.creator_only_init.unwrap_or(init_calldata_hex.is_some());

    let meta = DeployIntentMeta {
        intent_id: intent_id.clone(),
        account_id: auth.account_id.clone(),
        chain_id,
        name: name.clone(),
        symbol: symbol.clone(),
        description: description.clone(),
        code_hash: code_hash.clone(),
        code_size,
        estimated_fee_base_units: est_fee.to_string(),
        gas_limit,
        init_gas_limit,
        deploy_salt_hex: deploy_salt_hex.clone(),
        init_calldata_hex: init_calldata_hex.clone(),
        creator_only_init,
        status: "pending".to_string(),
        created_at_s: now_s,
        expires_at_s,
        callback_secret_sha256: Some(callback_secret_sha256),
        tx_hash: None,
        contract_address: None,
        init_tx_hash: None,
        completed_at_s: None,
    };

    let wasm_rel_path = format!("deploy-intents/{intent_id}.wasm");
    let mut staged_ok = false;
    let mut stage_errs: Vec<String> = Vec::new();

    // 1. When AWS S3 credentials + SOURCES_S3_BUCKET are configured (Solid Hosted production),
    //    write directly via single-shot SigV4 S3 PUT (~40ms, 1 HTTPS call instead of multiple
    //    S3VirtualFs roundtrips).
    if let (Some(ddb), Some(bucket)) =
        (dynamodb::DynamoConfig::from_env(), s3::sources_bucket_from_env())
    {
        let s3_key = format!("sources/{wasm_rel_path}");
        match s3::put_bytes_object(&ddb, &bucket, &s3_key, &raw_wasm, "application/wasm") {
            Ok(()) => staged_ok = true,
            Err(e) => stage_errs.push(format!("S3: {e}")),
        }
    }

    // 2. Local dev / mounted VFS fallback (`/sources/deploy-intents/{id}.wasm`).
    if !staged_ok {
        match vfs::write_vfs_file("sources", &wasm_rel_path, &raw_wasm) {
            Ok(()) => staged_ok = true,
            Err(e) => stage_errs.push(format!("VFS: {e}")),
        }
    }

    // 3. Durable `solid:db` fallback for payloads <= 200 KiB (fits safely inside 400 KiB item cap).
    //    `solid:db/store.put_item` requires valid JSON `attributes_json`, so wrap base64 in an object!
    if !staged_ok {
        if raw_wasm.len() <= 200 * 1024 {
            let fallback_b64 = fast_base64_encode(&raw_wasm);
            let mut payload_json = String::with_capacity(fallback_b64.len() + 32);
            payload_json.push_str("{\"compiled_wasm_base64\":\"");
            payload_json.push_str(&fallback_b64);
            payload_json.push_str("\"}");
            match db::put_raw(
                TABLE_AUTH,
                &format!("DEPLOY_PAYLOAD#{intent_id}"),
                None,
                &payload_json,
            ) {
                Ok(()) => staged_ok = true,
                Err(e) => stage_errs.push(format!("db: {e}")),
            }
        } else {
            stage_errs.push("db: payload exceeds 200 KiB inline fallback cap".to_string());
        }
    }

    if !staged_ok {
        return (
            502,
            json!({
                "error": format!(
                    "failed to persist staged contract bytecode to storage ({})",
                    stage_errs.join("; ")
                )
            }),
        );
    }

    if let Err(e) = db::put_json(TABLE_AUTH, &format!("DEPLOY_INTENT#{intent_id}"), None, &meta) {
        return (
            500,
            json!({ "error": format!("failed to persist deploy intent metadata: {e}") }),
        );
    }

    let honeypot_base = std::env::var("HONEYPOT_PUBLIC_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| HONEYPOT_BASE_URL.to_string());

    // Callback secret is passed ONLY once inside the URL fragment `#cb=...` (never in HTTP Referer/logs or GET responses)
    let authorize_url = if public_origin == "https://fortscan.grexie.com" {
        format!("{honeypot_base}/deploy?intent={intent_id}#cb={callback_secret}")
    } else {
        format!(
            "{honeypot_base}/deploy?intent={intent_id}&source={}#cb={callback_secret}",
            crate::oauth::url_encode(public_origin)
        )
    };

    (
        201,
        json!({
            "intent_id": intent_id,
            "status": "pending",
            "chain_id": chain_id,
            "name": name,
            "symbol": symbol,
            "code_hash": code_hash,
            "code_size": code_size,
            "estimated_fee_base_units": est_fee.to_string(),
            "gas_limit": gas_limit,
            "init_gas_limit": init_gas_limit.unwrap_or(5_000_000),
            "creator_only_init": creator_only_init,
            "expires_at_epoch_s": expires_at_s,
            "expires_at": format_iso_utc(expires_at_s),
            "authorize_url": authorize_url,
            "status_url": format!("{public_origin}/api/v1/deploy-intents/{intent_id}"),
            "next_steps": [
                format!("Send the user this Honeypot authorization link to sign & deploy with their Passkey: {authorize_url}"),
                format!("After the user authorizes, call `fortscan_get_deploy_intent` with intent_id `{intent_id}` to retrieve `tx_hash` and `contract_address`."),
                "Then verify the contract source via `fortscan_verify_contract` (or `forc verify` with a temporary key from `fortscan_create_temp_api_key`) and share the Fortscan transaction & contract page links with the user."
            ]
        }),
    )
}

/// Loads `(code_hash, code_size, raw_wasm_bytes)` for a previously staged deploy intent,
/// strictly verifying `meta.account_id == caller_account_id` AND non-expiry (`FORTSCAN-014`).
pub fn load_staged_intent_wasm(
    intent_id: &str,
    caller_account_id: &str,
) -> Option<(String, u64, Vec<u8>)> {
    if !is_valid_intent_id(intent_id) {
        return None;
    }
    let meta: DeployIntentMeta = db::get_json(
        TABLE_AUTH,
        &format!("DEPLOY_INTENT#{intent_id}"),
        None,
        true,
    )
    .ok()
    .flatten()?;
    if meta.account_id != caller_account_id || db::now_epoch_s() > meta.expires_at_s {
        return None;
    }
    let wasm_rel_path = format!("deploy-intents/{intent_id}.wasm");
    let raw_wasm = load_staged_wasm_bytes(intent_id, &wasm_rel_path)?;
    Some((meta.code_hash, meta.code_size, raw_wasm))
}

fn cache_staged_wasm(intent_id: &str, bytes: &[u8]) {
    if bytes.is_empty() || bytes.len() > MAX_DEPLOY_WASM_BYTES {
        return;
    }
    let t_now = crate::now_ms();
    cache::put(cache::CachedEntry {
        key: format!("staged_wasm:{intent_id}"),
        status: 200,
        content_type: "application/wasm".to_string(),
        cache_control: "no-store".to_string(),
        body: bytes.to_vec(),
        expires_at_ms: t_now.saturating_add(60_000),
    });
}

fn load_staged_wasm_bytes(intent_id: &str, wasm_rel_path: &str) -> Option<Vec<u8>> {
    let cache_key = format!("staged_wasm:{intent_id}");
    if let Some(hit) = cache::get(&cache_key, crate::now_ms()) {
        return Some(hit.body);
    }
    if let (Some(ddb), Some(bucket)) =
        (dynamodb::DynamoConfig::from_env(), s3::sources_bucket_from_env())
    {
        if let Ok(Some(bytes)) =
            s3::get_object(&ddb, &bucket, &format!("sources/{wasm_rel_path}"))
        {
            cache_staged_wasm(intent_id, &bytes);
            return Some(bytes);
        }
    }
    if let Some(bytes) = vfs::read_vfs_file("sources", wasm_rel_path) {
        cache_staged_wasm(intent_id, &bytes);
        return Some(bytes);
    }
    if let Ok(Some(raw_entry)) =
        db::get_raw(TABLE_AUTH, &format!("DEPLOY_PAYLOAD#{intent_id}"), None, true)
    {
        let trimmed = raw_entry.trim();
        let b64_owned: String;
        let b64_slice: &[u8] = if trimmed.starts_with('{') {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                if let Some(s) = val.get("compiled_wasm_base64").and_then(|v| v.as_str()) {
                    b64_owned = s.to_string();
                    b64_owned.as_bytes()
                } else {
                    return None;
                }
            } else {
                return None;
            }
        } else {
            trimmed.as_bytes()
        };
        if let Ok(decoded) = fast_base64_decode(b64_slice) {
            if !decoded.is_empty() {
                cache_staged_wasm(intent_id, &decoded);
                return Some(decoded);
            }
        }
    }
    None
}

pub fn get_deploy_intent_bytes(
    intent_id: &str,
    include_payload: bool,
    public_origin: &str,
) -> (u16, Vec<u8>) {
    if !include_payload {
        let (st, val) = get_deploy_intent(intent_id, false, public_origin, None);
        return (st, serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec()));
    }
    let (st, meta_val) = get_deploy_intent(intent_id, false, public_origin, None);
    if st != 200 {
        return (
            st,
            serde_json::to_vec(&meta_val).unwrap_or_else(|_| b"{}".to_vec()),
        );
    }
    let wasm_rel_path = format!("deploy-intents/{intent_id}.wasm");
    let wasm_bytes_opt = load_staged_wasm_bytes(intent_id, &wasm_rel_path);
    if let Some(raw_wasm) = wasm_bytes_opt {
        let b64 = fast_base64_encode(&raw_wasm);
        let mut bytes = serde_json::to_vec(&meta_val).unwrap_or_else(|_| b"{}".to_vec());
        if bytes.last() == Some(&b'}') {
            bytes.pop();
            bytes.reserve(b64.len() + 32);
            bytes.extend_from_slice(b",\"compiled_wasm_base64\":\"");
            bytes.extend_from_slice(b64.as_bytes());
            bytes.extend_from_slice(b"\"}");
            return (200, bytes);
        }
    }
    let (st_full, val_full) = get_deploy_intent(intent_id, true, public_origin, None);
    (
        st_full,
        serde_json::to_vec(&val_full).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

pub fn get_deploy_intent(
    intent_id: &str,
    include_payload: bool,
    public_origin: &str,
    require_owner_account: Option<&str>,
) -> (u16, Value) {
    if !is_valid_intent_id(intent_id) {
        return (400, json!({ "error": "invalid deploy intent ID" }));
    }

    let meta: DeployIntentMeta = match db::get_json(
        TABLE_AUTH,
        &format!("DEPLOY_INTENT#{intent_id}"),
        None,
        true,
    ) {
        Ok(Some(m)) => m,
        Ok(None) => return (404, json!({ "error": "deploy intent not found" })),
        Err(e) => return (500, json!({ "error": format!("deploy intent lookup failed: {e}") })),
    };

    if let Some(owner) = require_owner_account {
        if meta.account_id != owner {
            return (
                403,
                json!({ "error": "deploy intent belongs to a different account" }),
            );
        }
    }

    let now_s = db::now_epoch_s();
    let expired = meta.status == "pending" && now_s > meta.expires_at_s;

    let net_slug = if meta.chain_id == 4134 {
        "mainnet"
    } else {
        "testnet-maranaia"
    };
    let mut out = json!({
        "intent_id": meta.intent_id,
        "status": if expired { "expired" } else { meta.status.as_str() },
        "chain_id": meta.chain_id,
        "name": meta.name,
        "symbol": meta.symbol,
        "description": meta.description,
        "code_hash": meta.code_hash,
        "code_size": meta.code_size,
        "estimated_fee_base_units": meta.estimated_fee_base_units,
        "gas_limit": meta.gas_limit,
        "init_gas_limit": meta.init_gas_limit.unwrap_or(5_000_000),
        "deploy_salt_hex": meta.deploy_salt_hex,
        "init_calldata_hex": meta.init_calldata_hex,
        "creator_only_init": meta.creator_only_init,
        "created_at_s": meta.created_at_s,
        "expires_at_s": meta.expires_at_s,
        "expires_at": format_iso_utc(meta.expires_at_s),
        "tx_hash": meta.tx_hash,
        "contract_address": meta.contract_address,
        "init_tx_hash": meta.init_tx_hash,
        "tx_url": meta.tx_hash.as_ref().map(|h| format!("{public_origin}/{net_slug}/tx/{h}")),
        "contract_url": meta.contract_address.as_ref().map(|a| format!("{public_origin}/{net_slug}/contract/{a}")),
        "authorize_url": format!("{HONEYPOT_BASE_URL}/deploy?intent={}", meta.intent_id),
    });

    if expired {
        return (410, out);
    }

    if include_payload {
        let wasm_rel_path = format!("deploy-intents/{intent_id}.wasm");
        let wasm_bytes_opt = vfs::read_vfs_file("sources", &wasm_rel_path).or_else(|| {
            let ddb = dynamodb::DynamoConfig::from_env()?;
            let bucket = s3::sources_bucket_from_env()?;
            s3::get_object(&ddb, &bucket, &format!("sources/{wasm_rel_path}"))
                .ok()
                .flatten()
        });

        if let Some(raw_wasm) = wasm_bytes_opt {
            out["compiled_wasm_base64"] = json!(fast_base64_encode(&raw_wasm));
        } else {
            let rel_path = format!("deploy-intents/{intent_id}.json");
            let raw_opt = vfs::read_vfs_file("sources", &rel_path)
                .or_else(|| {
                    let ddb = dynamodb::DynamoConfig::from_env()?;
                    let bucket = s3::sources_bucket_from_env()?;
                    s3::get_object(&ddb, &bucket, &format!("sources/{rel_path}"))
                        .ok()
                        .flatten()
                })
                .or_else(|| {
                    db::get_raw(TABLE_AUTH, &format!("DEPLOY_PAYLOAD#{intent_id}"), None, true)
                        .ok()
                        .flatten()
                        .map(|s| s.into_bytes())
                });

            if let Some(raw) = raw_opt {
                if let Ok(payload_val) = serde_json::from_slice::<Value>(&raw) {
                    if let Some(b64) = payload_val.get("compiled_wasm_base64") {
                        out["compiled_wasm_base64"] = b64.clone();
                    }
                } else if let Ok(raw_str) = std::str::from_utf8(&raw) {
                    let trimmed = raw_str.trim();
                    if !trimmed.is_empty() {
                        out["compiled_wasm_base64"] = json!(trimmed);
                    }
                }
            }
        }
    }

    (200, out)
}

/// Completes a staged deploy intent ONLY when:
/// 1. `callback_secret` matches `meta.callback_secret_sha256` (401 otherwise)
/// 2. Intent is not already finalized with different tx/address (409 otherwise)
/// 3. Archive RPC confirms `tx_hash` succeeded, deployed `contract_address`, and on-chain `code_hash`
///    equals `meta.code_hash` (422 otherwise) (`FORTSCAN-003`).
pub fn complete_deploy_intent(
    intent_id: &str,
    raw_body: &[u8],
    callback_secret_hdr: Option<&str>,
    public_origin: &str,
) -> (u16, Value) {
    if !is_valid_intent_id(intent_id) {
        return (400, json!({ "error": "invalid deploy intent ID" }));
    }

    let req: CompleteDeployIntentReq = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(e) => return (400, json!({ "error": format!("invalid completion payload: {e}") })),
    };

    let Some(tx_hash) = clean_hex_exact(&req.tx_hash, 32) else {
        return (400, json!({ "error": "tx_hash must be a 64-character hex string" }));
    };
    let addr = req.contract_address.trim().to_ascii_lowercase();
    if !verify::is_valid_fort_address(&addr) {
        return (400, json!({ "error": "contract_address must be a valid Bech32m fort1... address" }));
    }
    let init_tx_hash = match req.init_tx_hash.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => match clean_hex_exact(h, 32) {
            Some(clean) => Some(clean),
            None => return (400, json!({ "error": "init_tx_hash must be 64-character hex" })),
        },
        None => None,
    };

    let pk = format!("DEPLOY_INTENT#{intent_id}");
    let mut meta: DeployIntentMeta = match db::get_json(TABLE_AUTH, &pk, None, true) {
        Ok(Some(m)) => m,
        Ok(None) => return (404, json!({ "error": "deploy intent not found" })),
        Err(e) => return (500, json!({ "error": format!("deploy intent lookup error: {e}") })),
    };

    if !verify_callback_secret(
        meta.callback_secret_sha256.as_deref(),
        callback_secret_hdr,
        req.callback_secret.as_deref(),
    ) {
        return (
            401,
            json!({ "error": "unauthorized: valid callback_secret is required to complete deploy intent" }),
        );
    }

    let now_s = db::now_epoch_s();
    if meta.status == "pending" && now_s > meta.expires_at_s {
        return (410, json!({ "error": "deploy intent expired" }));
    }
    if meta.status == "deployed" {
        if meta.tx_hash.as_deref() != Some(tx_hash.as_str())
            || meta.contract_address.as_deref() != Some(addr.as_str())
        {
            return (
                409,
                json!({ "error": "deploy intent was already completed and is immutable" }),
            );
        }
        if let Some(ref new_init) = init_tx_hash {
            if let Some(ref existing_init) = meta.init_tx_hash {
                if existing_init != new_init {
                    return (
                        409,
                        json!({ "error": "deploy intent init_tx_hash is already recorded and immutable" }),
                    );
                }
            }
        }
    }

    // Verify deployment & bytecode hash against live Fortitude Archive RPC (`FORTSCAN-003`)
    if let Err(msg) = verify_deploy_onchain(meta.chain_id, &tx_hash, &addr, &meta.code_hash) {
        return (422, json!({ "error": msg }));
    }
    if let Some(ref init_h) = init_tx_hash {
        if let Err(msg) = verify_tx_succeeded_onchain(meta.chain_id, init_h, Some(&addr)) {
            return (422, json!({ "error": msg }));
        }
    }

    meta.status = "deployed".to_string();
    meta.tx_hash = Some(tx_hash.clone());
    meta.contract_address = Some(addr.clone());
    if init_tx_hash.is_some() {
        meta.init_tx_hash = init_tx_hash.clone();
    }
    meta.completed_at_s = Some(now_s);

    if let Err(e) = db::put_json(TABLE_AUTH, &pk, None, &meta) {
        return (500, json!({ "error": format!("failed to update deploy intent: {e}") }));
    }

    let net_slug = if meta.chain_id == 4134 {
        "mainnet"
    } else {
        "testnet-maranaia"
    };
    let tx_url = format!("{public_origin}/{net_slug}/tx/{tx_hash}");
    let contract_url = format!("{public_origin}/{net_slug}/contract/{addr}");
    (
        200,
        json!({
            "ok": true,
            "intent_id": intent_id,
            "status": "deployed",
            "tx_hash": tx_hash,
            "contract_address": addr,
            "init_tx_hash": meta.init_tx_hash,
            "tx_url": tx_url,
            "contract_url": contract_url,
        }),
    )
}

// ============================================================================
// B7: Multi-Step Dependent Deploy Bundles (24h TTL, single resumable Honeypot session)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployBundleRef {
    pub byte_offset: u32,
    #[serde(rename = "ref", alias = "step_ref")]
    pub step_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployBundleScopedTagSlot {
    pub byte_offset: u32,
    #[serde(rename = "ref", alias = "step_ref", default)]
    pub step_ref: Option<String>,
    #[serde(default)]
    pub contract_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployBundleStepMeta {
    pub id: String,
    pub intent_id: String,
    pub name: String,
    pub symbol: Option<String>,
    pub description: Option<String>,
    pub code_hash: String,
    pub code_size: u64,
    pub estimated_fee_base_units: String,
    pub gas_limit: u64,
    #[serde(default)]
    pub init_gas_limit: Option<u64>,
    pub deploy_salt_hex: Option<String>,
    pub init_calldata_hex: Option<String>,
    pub creator_only_init: bool,
    #[serde(default)]
    pub init_refs: Vec<DeployBundleRef>,
    pub status: String, // "pending" | "deployed" | "initialized"
    pub tx_hash: Option<String>,
    pub contract_address: Option<String>,
    pub init_tx_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployBundleCallMeta {
    pub id: String,
    pub label: String,
    pub description: Option<String>,
    pub target_ref: Option<String>,
    pub target_address: Option<String>,
    pub calldata_hex: String,
    #[serde(default)]
    pub call_refs: Vec<DeployBundleRef>,
    #[serde(default)]
    pub scoped_tag_slots: Vec<DeployBundleScopedTagSlot>,
    pub attached_value_base_units: Option<String>,
    pub gas_limit: u64,
    pub status: String, // "pending" | "completed"
    pub tx_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployBundleMeta {
    pub bundle_id: String,
    pub account_id: String,
    pub chain_id: u64,
    pub name: String,
    pub description: Option<String>,
    pub status: String, // "pending" | "in_progress" | "completed"
    pub created_at_s: u64,
    pub expires_at_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_secret_sha256: Option<String>,
    pub steps: Vec<DeployBundleStepMeta>,
    #[serde(default)]
    pub calls: Vec<DeployBundleCallMeta>,
}

#[derive(Deserialize)]
struct CreateBundleStepReq {
    id: String,
    #[serde(alias = "intentId")]
    intent_id: Option<String>,
    #[serde(
        alias = "compiledWasmBase64",
        alias = "compiledSolidBase64",
        alias = "compiled_solid_base64",
        alias = "bytecode_base64"
    )]
    compiled_wasm_base64: Option<String>,
    #[serde(alias = "contractName", alias = "contract_name")]
    name: Option<String>,
    symbol: Option<String>,
    description: Option<String>,
    #[serde(alias = "gasLimit")]
    gas_limit: Option<u64>,
    #[serde(alias = "initGasLimit")]
    init_gas_limit: Option<u64>,
    #[serde(alias = "deploySaltHex")]
    deploy_salt_hex: Option<String>,
    #[serde(alias = "initCalldataHex", alias = "init_args_hex", alias = "initArgsHex")]
    init_calldata_hex: Option<String>,
    #[serde(alias = "creatorOnlyInit")]
    creator_only_init: Option<bool>,
    #[serde(default, alias = "initRefs")]
    init_refs: Vec<DeployBundleRef>,
}

#[derive(Deserialize)]
struct CreateBundleCallReq {
    id: String,
    label: Option<String>,
    description: Option<String>,
    #[serde(alias = "targetRef")]
    target_ref: Option<String>,
    #[serde(alias = "targetAddress", alias = "contract_address")]
    target_address: Option<String>,
    #[serde(alias = "calldataHex")]
    calldata_hex: String,
    #[serde(default, alias = "callRefs")]
    call_refs: Vec<DeployBundleRef>,
    #[serde(default, alias = "scopedTagSlots")]
    scoped_tag_slots: Vec<DeployBundleScopedTagSlot>,
    #[serde(alias = "attachedValueBaseUnits")]
    attached_value_base_units: Option<String>,
    #[serde(alias = "gasLimit")]
    gas_limit: Option<u64>,
}

#[derive(Deserialize)]
struct CreateDeployBundleReq {
    #[serde(alias = "chainId")]
    chain_id: Option<u64>,
    name: Option<String>,
    description: Option<String>,
    #[serde(alias = "ttlSeconds")]
    ttl_seconds: Option<u64>,
    steps: Vec<CreateBundleStepReq>,
    #[serde(default)]
    calls: Vec<CreateBundleCallReq>,
}

#[derive(Deserialize)]
struct BundleProgressReq {
    step_id: Option<String>,
    call_id: Option<String>,
    tx_hash: Option<String>,
    contract_address: Option<String>,
    init_tx_hash: Option<String>,
    #[serde(default)]
    callback_secret: Option<String>,
}

fn is_valid_bundle_id(id: &str) -> bool {
    id.starts_with("bun_")
        && id.len() >= 20
        && id.len() <= 52
        && id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_step_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn bundle_json(
    meta: &DeployBundleMeta,
    public_origin: &str,
    expired: bool,
    creation_cb_secret: Option<&str>,
) -> Value {
    let net_slug = if meta.chain_id == 4134 {
        "mainnet"
    } else {
        "testnet-maranaia"
    };
    let honeypot_base = std::env::var("HONEYPOT_PUBLIC_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| HONEYPOT_BASE_URL.to_string());
    let cb_frag = creation_cb_secret
        .map(|s| format!("#cb={s}"))
        .unwrap_or_default();
    let authorize_url = if public_origin == "https://fortscan.grexie.com" {
        format!("{honeypot_base}/deploy?bundle={}{cb_frag}", meta.bundle_id)
    } else {
        format!(
            "{honeypot_base}/deploy?bundle={}&source={}{cb_frag}",
            meta.bundle_id,
            crate::oauth::url_encode(public_origin)
        )
    };
    let steps_val: Vec<Value> = meta
        .steps
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "intent_id": s.intent_id,
                "name": s.name,
                "symbol": s.symbol,
                "description": s.description,
                "code_hash": s.code_hash,
                "code_size": s.code_size,
                "estimated_fee_base_units": s.estimated_fee_base_units,
                "gas_limit": s.gas_limit,
                "init_gas_limit": s.init_gas_limit.unwrap_or(5_000_000),
                "deploy_salt_hex": s.deploy_salt_hex,
                "init_calldata_hex": s.init_calldata_hex,
                "creator_only_init": s.creator_only_init,
                "init_refs": s.init_refs,
                "status": s.status,
                "tx_hash": s.tx_hash,
                "contract_address": s.contract_address,
                "init_tx_hash": s.init_tx_hash,
                "tx_url": s.tx_hash.as_ref().map(|h| format!("{public_origin}/{net_slug}/tx/{h}")),
                "contract_url": s.contract_address.as_ref().map(|a| format!("{public_origin}/{net_slug}/contract/{a}")),
                "init_tx_url": s.init_tx_hash.as_ref().map(|h| format!("{public_origin}/{net_slug}/tx/{h}")),
            })
        })
        .collect();
    let calls_val: Vec<Value> = meta
        .calls
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "label": c.label,
                "description": c.description,
                "target_ref": c.target_ref,
                "target_address": c.target_address,
                "calldata_hex": c.calldata_hex,
                "call_refs": c.call_refs,
                "scoped_tag_slots": c.scoped_tag_slots,
                "attached_value_base_units": c.attached_value_base_units,
                "gas_limit": c.gas_limit,
                "status": c.status,
                "tx_hash": c.tx_hash,
                "tx_url": c.tx_hash.as_ref().map(|h| format!("{public_origin}/{net_slug}/tx/{h}")),
            })
        })
        .collect();

    json!({
        "bundle_id": meta.bundle_id,
        "status": if expired { "expired" } else { meta.status.as_str() },
        "chain_id": meta.chain_id,
        "name": meta.name,
        "description": meta.description,
        "created_at_s": meta.created_at_s,
        "expires_at_s": meta.expires_at_s,
        "expires_at": format_iso_utc(meta.expires_at_s),
        "authorize_url": authorize_url,
        "status_url": format!("{public_origin}/api/v1/deploy-bundles/{}", meta.bundle_id),
        "steps": steps_val,
        "calls": calls_val,
    })
}

pub fn create_deploy_bundle(
    raw_body: &[u8],
    auth: &AuthContext,
    public_origin: &str,
) -> (u16, Value) {
    if !auth.authenticated {
        return (
            401,
            json!({ "error": "Authentication required to create a Honeypot deploy bundle." }),
        );
    }
    if !(auth.has_scope("verify") || auth.has_scope("deploy")) {
        return (
            403,
            json!({ "error": "Insufficient scope: staging deploy bundles requires `verify` or `deploy` scope." }),
        );
    }
    let rl = auth::check_deploy_stage_rate_limit(&auth.account_id);
    if !rl.allowed {
        return (
            429,
            json!({
                "error": format!("Deploy staging rate limit exceeded ({}/hour per account). Retry after {}s.", rl.limit, rl.retry_after_s),
                "retry_after_seconds": rl.retry_after_s
            }),
        );
    }

    let req: CreateDeployBundleReq = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(e) => return (400, json!({ "error": format!("invalid deploy bundle JSON: {e}") })),
    };

    let chain_id = req.chain_id.unwrap_or(4314);
    if chain_id == 4134 {
        return (
            400,
            json!({ "error": "Fortitude Mainnet (chain_id 4134) is Coming Soon. Use chain_id 4314 (Maranaia Testnet)." }),
        );
    }
    if chain_id != 4314 {
        return (
            400,
            json!({ "error": "unsupported chain_id (only 4314 Maranaia Testnet is live)" }),
        );
    }
    if req.steps.is_empty() || req.steps.len() > MAX_BUNDLE_STEPS {
        return (
            400,
            json!({ "error": format!("bundle `steps` must contain 1..={MAX_BUNDLE_STEPS} steps") }),
        );
    }
    if req.calls.len() > MAX_BUNDLE_CALLS {
        return (
            400,
            json!({ "error": format!("bundle `calls` supports at most {MAX_BUNDLE_CALLS} follow-up calls") }),
        );
    }
    let ttl_secs = match req.ttl_seconds {
        None => MAX_DEPLOY_INTENT_TTL_SECS,
        Some(t) if (300..=MAX_DEPLOY_INTENT_TTL_SECS).contains(&t) => t,
        Some(t) => {
            return (
                400,
                json!({ "error": format!("ttl_seconds must be between 300 and {MAX_DEPLOY_INTENT_TTL_SECS} (got {t})") }),
            );
        }
    };
    let now_s = db::now_epoch_s();
    let expires_at_s = now_s.saturating_add(ttl_secs);

    let mut seen_step_ids: Vec<String> = Vec::with_capacity(req.steps.len());
    let mut steps_out: Vec<DeployBundleStepMeta> = Vec::with_capacity(req.steps.len());

    for sreq in req.steps {
        let sid = sreq.id.trim().to_string();
        if !is_valid_step_id(&sid) {
            return (
                400,
                json!({ "error": format!("invalid step id `{sid}` (1..=48 ASCII alphanumeric, _, -)") }),
            );
        }
        if seen_step_ids.iter().any(|x| x == &sid) {
            return (
                400,
                json!({ "error": format!("duplicate step id `{sid}`") }),
            );
        }

        let mut sub_meta: DeployIntentMeta = if let Some(ref existing_id) = sreq.intent_id {
            let clean_id = existing_id.trim();
            if !is_valid_intent_id(clean_id) {
                return (
                    400,
                    json!({ "error": format!("step `{sid}` has invalid intent_id `{clean_id}`") }),
                );
            }
            let pk = format!("DEPLOY_INTENT#{clean_id}");
            let mut m: DeployIntentMeta = match db::get_json(TABLE_AUTH, &pk, None, true) {
                Ok(Some(v)) => v,
                Ok(None) => {
                    return (
                        404,
                        json!({ "error": format!("step `{sid}` intent_id `{clean_id}` not found") }),
                    );
                }
                Err(e) => {
                    return (
                        500,
                        json!({ "error": format!("step `{sid}` lookup failed: {e}") }),
                    );
                }
            };
            if m.account_id != auth.account_id {
                return (
                    403,
                    json!({ "error": format!("step `{sid}` intent_id `{clean_id}` belongs to a different account") }),
                );
            }
            if m.chain_id != chain_id {
                return (
                    400,
                    json!({ "error": format!("step `{sid}` intent chain_id ({}) != bundle chain_id ({chain_id})", m.chain_id) }),
                );
            }
            if m.expires_at_s < expires_at_s {
                m.expires_at_s = expires_at_s;
                let _ = db::put_json(TABLE_AUTH, &pk, None, &m);
            }
            m
        } else if let Some(b64) = sreq.compiled_wasm_base64 {
            let sub_req = CreateDeployIntentReq {
                chain_id: Some(chain_id),
                compiled_wasm_base64: Cow::Owned(b64),
                name: sreq.name.clone().or_else(|| Some(sid.clone())),
                symbol: sreq.symbol.clone(),
                description: sreq.description.clone(),
                gas_limit: sreq.gas_limit,
                init_gas_limit: sreq.init_gas_limit,
                deploy_salt_hex: sreq.deploy_salt_hex.clone(),
                init_calldata_hex: sreq.init_calldata_hex.clone(),
                creator_only_init: sreq.creator_only_init,
                ttl_seconds: Some(ttl_secs),
                context: None,
            };
            let (st, val) =
                create_deploy_intent_internal(sub_req, None, auth, public_origin, false);
            if !(200..300).contains(&st) {
                return (
                    st,
                    json!({ "error": format!("step `{sid}` failed: {}", val["error"].as_str().unwrap_or("invalid deploy intent")) }),
                );
            }
            let iid = val["intent_id"].as_str().unwrap_or_default();
            match db::get_json::<DeployIntentMeta>(
                TABLE_AUTH,
                &format!("DEPLOY_INTENT#{iid}"),
                None,
                true,
            ) {
                Ok(Some(m)) => m,
                _ => {
                    return (
                        500,
                        json!({ "error": format!("step `{sid}` failed to reload staged intent") }),
                    );
                }
            }
        } else {
            return (
                400,
                json!({ "error": format!("step `{sid}` requires either `intent_id` or `compiled_wasm_base64`") }),
            );
        };

        if let Some(ref ic) = sreq.init_calldata_hex {
            let t = ic.trim();
            if !t.is_empty() {
                match clean_hex_var(t, 65_536) {
                    Some(c) if c.starts_with("00000000") => sub_meta.init_calldata_hex = Some(c),
                    _ => {
                        return (
                            400,
                            json!({ "error": format!("step `{sid}` init_calldata_hex must start with 0x00000000") }),
                        );
                    }
                }
            }
        }
        if let Some(g) = sreq.gas_limit {
            if !(500_000..=50_000_000).contains(&g) {
                return (
                    400,
                    json!({ "error": format!("step `{sid}` gas_limit out of range") }),
                );
            }
            sub_meta.gas_limit = g;
        }
        if let Some(ig) = sreq.init_gas_limit {
            if !(100_000..=10_000_000).contains(&ig) {
                return (
                    400,
                    json!({ "error": format!("step `{sid}` init_gas_limit out of range") }),
                );
            }
            sub_meta.init_gas_limit = Some(ig);
        }
        if let Some(ref nm) = sreq.name {
            if !nm.trim().is_empty() {
                sub_meta.name = passkey::sanitize_label(Some(nm), &sub_meta.name);
            }
        }

        if !sreq.init_refs.is_empty() {
            let Some(ref ic) = sub_meta.init_calldata_hex else {
                return (
                    400,
                    json!({ "error": format!("step `{sid}` defines `init_refs` without `init_calldata_hex`") }),
                );
            };
            let init_len = (ic.len() / 2) as u32;
            for r in &sreq.init_refs {
                if !seen_step_ids.iter().any(|prev| prev == &r.step_ref) {
                    return (
                        400,
                        json!({ "error": format!("step `{sid}` init_ref `{}` must reference an earlier step id", r.step_ref) }),
                    );
                }
                if r.byte_offset < 4 || r.byte_offset.saturating_add(32) > init_len {
                    return (
                        400,
                        json!({ "error": format!("step `{sid}` init_ref byte_offset {} out of bounds for init_calldata ({init_len}B)", r.byte_offset) }),
                    );
                }
            }
        }

        let step_status = if sub_meta.status == "deployed" {
            if sub_meta.init_calldata_hex.is_some() && sub_meta.init_tx_hash.is_none() {
                "deployed"
            } else {
                "initialized"
            }
        } else {
            "pending"
        };

        seen_step_ids.push(sid.clone());
        steps_out.push(DeployBundleStepMeta {
            id: sid,
            intent_id: sub_meta.intent_id,
            name: sub_meta.name,
            symbol: sub_meta.symbol,
            description: sub_meta.description,
            code_hash: sub_meta.code_hash,
            code_size: sub_meta.code_size,
            estimated_fee_base_units: sub_meta.estimated_fee_base_units,
            gas_limit: sub_meta.gas_limit,
            init_gas_limit: sub_meta.init_gas_limit,
            deploy_salt_hex: sub_meta.deploy_salt_hex,
            init_calldata_hex: sub_meta.init_calldata_hex,
            creator_only_init: sub_meta.creator_only_init,
            init_refs: sreq.init_refs,
            status: step_status.to_string(),
            tx_hash: sub_meta.tx_hash,
            contract_address: sub_meta.contract_address,
            init_tx_hash: sub_meta.init_tx_hash,
        });
    }

    let mut seen_call_ids: Vec<String> = Vec::with_capacity(req.calls.len());
    let mut calls_out: Vec<DeployBundleCallMeta> = Vec::with_capacity(req.calls.len());
    for creq in req.calls {
        let cid = creq.id.trim().to_string();
        if !is_valid_step_id(&cid) || seen_call_ids.iter().any(|x| x == &cid) {
            return (
                400,
                json!({ "error": format!("invalid or duplicate call id `{cid}`") }),
            );
        }
        let target_ref = creq
            .target_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let target_address = creq
            .target_address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        match (&target_ref, &target_address) {
            (Some(r), None) => {
                if !seen_step_ids.iter().any(|x| x == r) {
                    return (
                        400,
                        json!({ "error": format!("call `{cid}` target_ref `{r}` does not match any step id") }),
                    );
                }
            }
            (None, Some(a)) => {
                if !verify::is_valid_fort_address(a) {
                    return (
                        400,
                        json!({ "error": format!("call `{cid}` has invalid fort1... target_address") }),
                    );
                }
            }
            _ => {
                return (
                    400,
                    json!({ "error": format!("call `{cid}` must specify exactly one of `target_ref` or `target_address`") }),
                );
            }
        }
        let Some(clean_cd) = clean_hex_var(&creq.calldata_hex, 32_768) else {
            return (
                400,
                json!({ "error": format!("call `{cid}` has invalid calldata_hex") }),
            );
        };
        let cd_len = (clean_cd.len() / 2) as u32;
        if cd_len < 4 {
            return (
                400,
                json!({ "error": format!("call `{cid}` calldata_hex must be >= 4 bytes") }),
            );
        }
        for r in &creq.call_refs {
            if !seen_step_ids.iter().any(|x| x == &r.step_ref) {
                return (
                    400,
                    json!({ "error": format!("call `{cid}` call_ref `{}` does not match any step id", r.step_ref) }),
                );
            }
            if r.byte_offset < 4 || r.byte_offset.saturating_add(32) > cd_len {
                return (
                    400,
                    json!({ "error": format!("call `{cid}` call_ref byte_offset {} out of bounds", r.byte_offset) }),
                );
            }
        }
        for slot in &creq.scoped_tag_slots {
            if slot.byte_offset < 4 || slot.byte_offset.saturating_add(32) > cd_len {
                return (
                    400,
                    json!({ "error": format!("call `{cid}` scoped_tag_slot byte_offset {} out of bounds", slot.byte_offset) }),
                );
            }
            match (&slot.step_ref, &slot.contract_address) {
                (Some(r), None) => {
                    if !seen_step_ids.iter().any(|x| x == r) {
                        return (
                            400,
                            json!({ "error": format!("call `{cid}` scoped_tag_slot ref `{r}` not found") }),
                        );
                    }
                }
                (None, Some(a)) => {
                    if !verify::is_valid_fort_address(&a.trim().to_ascii_lowercase()) {
                        return (
                            400,
                            json!({ "error": format!("call `{cid}` scoped_tag_slot invalid fort1... contract_address") }),
                        );
                    }
                }
                _ => {
                    return (
                        400,
                        json!({ "error": format!("call `{cid}` scoped_tag_slot requires `ref` or `contract_address`") }),
                    );
                }
            }
        }
        let gas_limit = match creq.gas_limit {
            None => 5_000_000,
            Some(g) if (100_000..=10_000_000).contains(&g) => g,
            Some(g) => {
                return (
                    400,
                    json!({ "error": format!("call `{cid}` gas_limit must be 100000..=10000000 (got {g})") }),
                );
            }
        };
        let attached = match creq
            .attached_value_base_units
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => None,
            Some(s) if s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u128>().is_ok() => {
                Some(s.to_string())
            }
            Some(_) => {
                return (
                    400,
                    json!({ "error": format!("call `{cid}` attached_value_base_units must be a u128 decimal integer string") }),
                );
            }
        };
        seen_call_ids.push(cid.clone());
        calls_out.push(DeployBundleCallMeta {
            id: cid.clone(),
            label: passkey::sanitize_label(creq.label.as_deref(), &cid),
            description: creq
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(240).collect()),
            target_ref,
            target_address,
            calldata_hex: clean_cd,
            call_refs: creq.call_refs,
            scoped_tag_slots: creq.scoped_tag_slots,
            attached_value_base_units: attached,
            gas_limit,
            status: "pending".to_string(),
            tx_hash: None,
        });
    }

    let bundle_id = format!("bun_{}", db::random_hex(12));
    let callback_secret = format!("cb_{}", db::random_hex(24));
    let callback_secret_sha256 = passkey::sha256_hex(callback_secret.as_bytes());
    let meta = DeployBundleMeta {
        bundle_id: bundle_id.clone(),
        account_id: auth.account_id.clone(),
        chain_id,
        name: passkey::sanitize_label(req.name.as_deref(), "Fortitude Deploy Bundle"),
        description: req
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(240).collect()),
        status: "pending".to_string(),
        created_at_s: now_s,
        expires_at_s,
        callback_secret_sha256: Some(callback_secret_sha256),
        steps: steps_out,
        calls: calls_out,
    };

    if let Err(e) = db::put_json(
        TABLE_AUTH,
        &format!("DEPLOY_BUNDLE#{bundle_id}"),
        None,
        &meta,
    ) {
        return (
            500,
            json!({ "error": format!("failed to persist deploy bundle: {e}") }),
        );
    }

    (201, bundle_json(&meta, public_origin, false, Some(&callback_secret)))
}

pub fn get_deploy_bundle(
    bundle_id: &str,
    public_origin: &str,
    require_owner_account: Option<&str>,
) -> (u16, Value) {
    if !is_valid_bundle_id(bundle_id) {
        return (400, json!({ "error": "invalid deploy bundle ID (expected bun_...)" }));
    }
    let meta: DeployBundleMeta = match db::get_json(
        TABLE_AUTH,
        &format!("DEPLOY_BUNDLE#{bundle_id}"),
        None,
        true,
    ) {
        Ok(Some(m)) => m,
        Ok(None) => return (404, json!({ "error": "deploy bundle not found" })),
        Err(e) => return (500, json!({ "error": format!("deploy bundle lookup failed: {e}") })),
    };
    if let Some(owner) = require_owner_account {
        if meta.account_id != owner {
            return (
                403,
                json!({ "error": "deploy bundle belongs to a different account" }),
            );
        }
    }
    let expired = meta.status != "completed" && db::now_epoch_s() > meta.expires_at_s;
    if expired {
        (410, bundle_json(&meta, public_origin, true, None))
    } else {
        (200, bundle_json(&meta, public_origin, false, None))
    }
}

/// Records deploy bundle step/call progress ONLY when:
/// 1. `callback_secret` matches `meta.callback_secret_sha256` (401 otherwise)
/// 2. Already-deployed steps / completed calls cannot be overwritten (409 otherwise)
/// 3. Archive RPC confirms every submitted `tx_hash`, `contract_address`, `code_hash`, and `init_tx_hash`
///    on-chain (422 otherwise) (`FORTSCAN-003`).
pub fn record_deploy_bundle_progress(
    bundle_id: &str,
    raw_body: &[u8],
    callback_secret_hdr: Option<&str>,
    public_origin: &str,
) -> (u16, Value) {
    if !is_valid_bundle_id(bundle_id) {
        return (400, json!({ "error": "invalid deploy bundle ID" }));
    }
    let req: BundleProgressReq = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(e) => return (400, json!({ "error": format!("invalid progress payload: {e}") })),
    };
    let pk = format!("DEPLOY_BUNDLE#{bundle_id}");
    let mut meta: DeployBundleMeta = match db::get_json(TABLE_AUTH, &pk, None, true) {
        Ok(Some(m)) => m,
        Ok(None) => return (404, json!({ "error": "deploy bundle not found" })),
        Err(e) => return (500, json!({ "error": format!("deploy bundle lookup failed: {e}") })),
    };

    if !verify_callback_secret(
        meta.callback_secret_sha256.as_deref(),
        callback_secret_hdr,
        req.callback_secret.as_deref(),
    ) {
        return (
            401,
            json!({ "error": "unauthorized: valid callback_secret is required to update deploy bundle progress" }),
        );
    }

    if meta.status != "completed" && db::now_epoch_s() > meta.expires_at_s {
        return (410, json!({ "error": "deploy bundle expired" }));
    }

    let chain_id = meta.chain_id;

    if let Some(ref sid) = req.step_id {
        let Some(step) = meta.steps.iter_mut().find(|s| s.id == *sid) else {
            return (404, json!({ "error": format!("bundle step `{sid}` not found") }));
        };

        let next_tx = match req.tx_hash.as_deref() {
            Some(raw_tx) => match clean_hex_exact(raw_tx, 32) {
                Some(clean) => Some(clean),
                None => return (400, json!({ "error": "tx_hash must be 64-character hex" })),
            },
            None => None,
        };
        let next_addr = match req.contract_address.as_deref() {
            Some(raw_addr) => {
                let addr = raw_addr.trim().to_ascii_lowercase();
                if !verify::is_valid_fort_address(&addr) {
                    return (400, json!({ "error": "contract_address must be valid fort1..." }));
                }
                Some(addr)
            }
            None => None,
        };
        let next_init = match req.init_tx_hash.as_deref() {
            Some(raw_init) => match clean_hex_exact(raw_init, 32) {
                Some(clean) => Some(clean),
                None => return (400, json!({ "error": "init_tx_hash must be 64-character hex" })),
            },
            None => None,
        };

        // Immutability checks (`FORTSCAN-003`)
        if let (Some(ref prev), Some(ref new_tx)) = (&step.tx_hash, &next_tx) {
            if prev != new_tx {
                return (
                    409,
                    json!({ "error": format!("bundle step `{sid}` tx_hash is already recorded and immutable") }),
                );
            }
        }
        if let (Some(ref prev), Some(ref new_addr)) = (&step.contract_address, &next_addr) {
            if prev != new_addr {
                return (
                    409,
                    json!({ "error": format!("bundle step `{sid}` contract_address is already recorded and immutable") }),
                );
            }
        }
        if let (Some(ref prev), Some(ref new_init)) = (&step.init_tx_hash, &next_init) {
            if prev != new_init {
                return (
                    409,
                    json!({ "error": format!("bundle step `{sid}` init_tx_hash is already recorded and immutable") }),
                );
            }
        }

        // Verify on-chain before mutating state
        let eff_tx = next_tx.as_ref().or(step.tx_hash.as_ref());
        let eff_addr = next_addr.as_ref().or(step.contract_address.as_ref());
        if next_tx.is_some() || next_addr.is_some() {
            let (Some(txh), Some(ca)) = (eff_tx, eff_addr) else {
                return (
                    400,
                    json!({ "error": "step deployment progress requires both `tx_hash` and `contract_address`" }),
                );
            };
            if let Err(msg) = verify_deploy_onchain(chain_id, txh, ca, &step.code_hash) {
                return (422, json!({ "error": msg }));
            }
        }
        if let Some(ref init_h) = next_init {
            let Some(ca) = eff_addr else {
                return (
                    400,
                    json!({ "error": "step `init_tx_hash` requires the step's deployed `contract_address`" }),
                );
            };
            if let Err(msg) = verify_tx_succeeded_onchain(chain_id, init_h, Some(ca.as_str())) {
                return (422, json!({ "error": msg }));
            }
        }

        if let Some(txh) = next_tx {
            step.tx_hash = Some(txh);
        }
        if let Some(ca) = next_addr {
            step.contract_address = Some(ca);
        }
        if let Some(ih) = next_init {
            step.init_tx_hash = Some(ih);
        }

        if step.contract_address.is_some() && step.tx_hash.is_some() {
            if step.init_calldata_hex.is_some() && step.init_tx_hash.is_none() {
                step.status = "deployed".to_string();
            } else {
                step.status = "initialized".to_string();
            }
            // Mirror verified progress directly to underlying DEPLOY_INTENT record
            let sub_pk = format!("DEPLOY_INTENT#{}", step.intent_id);
            if let Ok(Some(mut sub)) = db::get_json::<DeployIntentMeta>(TABLE_AUTH, &sub_pk, None, true) {
                sub.status = "deployed".to_string();
                sub.tx_hash = step.tx_hash.clone();
                sub.contract_address = step.contract_address.clone();
                if step.init_tx_hash.is_some() {
                    sub.init_tx_hash = step.init_tx_hash.clone();
                }
                sub.completed_at_s = Some(db::now_epoch_s());
                let _ = db::put_json(TABLE_AUTH, &sub_pk, None, &sub);
            }
        }
    } else if let Some(ref cid) = req.call_id {
        // Resolve expected target contract for this bundle call before mutating
        let expected_call_target: Option<String> = {
            let Some(call_ro) = meta.calls.iter().find(|c| c.id == *cid) else {
                return (404, json!({ "error": format!("bundle call `{cid}` not found") }));
            };
            if let Some(ref addr) = call_ro.target_address {
                Some(addr.clone())
            } else if let Some(ref tref) = call_ro.target_ref {
                meta.steps
                    .iter()
                    .find(|s| s.id == *tref)
                    .and_then(|s| s.contract_address.clone())
            } else {
                None
            }
        };
        let Some(ref expected_target) = expected_call_target else {
            return (
                400,
                json!({ "error": format!("bundle call `{cid}` target step has not been deployed yet") }),
            );
        };
        let Some(call) = meta.calls.iter_mut().find(|c| c.id == *cid) else {
            return (404, json!({ "error": format!("bundle call `{cid}` not found") }));
        };
        let Some(raw_tx) = req.tx_hash.as_deref() else {
            return (400, json!({ "error": "call progress requires tx_hash" }));
        };
        let Some(clean_tx) = clean_hex_exact(raw_tx, 32) else {
            return (400, json!({ "error": "tx_hash must be 64-character hex" }));
        };
        if call.status == "completed" {
            if call.tx_hash.as_deref() != Some(clean_tx.as_str()) {
                return (
                    409,
                    json!({ "error": format!("bundle call `{cid}` is already completed and immutable") }),
                );
            }
            return (200, bundle_json(&meta, public_origin, false, None));
        }
        if let Err(msg) =
            verify_tx_succeeded_onchain(chain_id, &clean_tx, Some(expected_target.as_str()))
        {
            return (422, json!({ "error": msg }));
        }
        call.tx_hash = Some(clean_tx);
        call.status = "completed".to_string();
    } else {
        return (400, json!({ "error": "provide either `step_id` or `call_id`" }));
    }

    let all_steps_done = meta.steps.iter().all(|s| s.status == "initialized");
    let all_calls_done = meta.calls.iter().all(|c| c.status == "completed");
    let any_started = meta.steps.iter().any(|s| s.status != "pending")
        || meta.calls.iter().any(|c| c.status != "pending");
    meta.status = if all_steps_done && all_calls_done {
        "completed".to_string()
    } else if any_started {
        "in_progress".to_string()
    } else {
        "pending".to_string()
    };

    if let Err(e) = db::put_json(TABLE_AUTH, &pk, None, &meta) {
        return (500, json!({ "error": format!("failed to update deploy bundle: {e}") }));
    }
    (200, bundle_json(&meta, public_origin, false, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthKind;
    use crate::http_client;

    fn make_wasm_b64(extra_byte: u8) -> (String, Vec<u8>, String) {
        let mut wasm = vec![0x00, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00];
        wasm.extend_from_slice(&vec![extra_byte; 1200]);
        let h = fast_sha3_256_hex(&wasm);
        (fast_base64_encode(&wasm), wasm, h)
    }

    fn make_auth(account_id: &str, scopes: Vec<&str>) -> AuthContext {
        AuthContext {
            authenticated: true,
            kind: AuthKind::McpOAuth,
            account_id: account_id.to_string(),
            credential_id: "cred_di".to_string(),
            label: "deployer".to_string(),
            scopes: scopes.into_iter().map(str::to_string).collect(),
            rate_limit_rpm: 120,
            verify_limit_per_min: 5,
            expires_at_s: None,
        }
    }

    #[test]
    fn hoist_ignores_nested_steps_array_in_deploy_bundle() {
        let (b64, _, _) = make_wasm_b64(0x42);
        let bundle_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "fortscan_create_deploy_bundle",
                "arguments": {
                    "name": "Multi",
                    "steps": [
                        { "id": "tok", "compiled_wasm_base64": b64 }
                    ]
                }
            }
        }))
        .unwrap();
        // Must NOT hoist `compiled_wasm_base64` inside `steps[0]` (FORTSCAN-014)!
        assert!(hoist_large_json_fields(&bundle_req).is_none());

        // Top-level MCP `params.arguments.compiled_wasm_base64` SHOULD still hoist cleanly
        let intent_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fortscan_create_deploy_intent",
                "arguments": {
                    "name": "Single",
                    "compiled_wasm_base64": b64
                }
            }
        }))
        .unwrap();
        let hoisted = hoist_large_json_fields(&intent_req).expect("should hoist arguments field");
        assert!(hoisted.wasm_b64.is_some());

        // Primitive `"params": 123` MUST NOT leak `pending_params` into subsequent sibling object (`FORTSCAN-014`)!
        let leaked_params = format!(
            r#"{{"params": 123, "other": {{ "arguments": {{ "compiled_wasm_base64": "{b64}" }} }}}}"#
        );
        assert!(
            hoist_large_json_fields(leaked_params.as_bytes()).is_none(),
            "primitive params must reset pending_params and never hoist nested sibling"
        );

        // Duplicate hoisted key MUST abort hoisting so strict serde_json handles it cleanly (`FORTSCAN-014`)
        let dup_keys = format!(
            r#"{{"compiled_wasm_base64": "{b64}", "compiled_wasm_base64": "{b64}"}}"#
        );
        assert!(
            hoist_large_json_fields(dup_keys.as_bytes()).is_none(),
            "duplicate hoisted keys must abort hoisting"
        );
    }

    #[test]
    fn verify_tx_succeeded_onchain_enforces_expected_target_contract() {
        let target_a = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";
        let target_b = "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9";
        let tx_h = "ee".repeat(32);

        http_client::mock_http::set_handler(move |_, _, _, _| {
            Ok((
                200,
                serde_json::to_vec(&json!({
                    "body": { "kind": { "Shielded": { "target_contract": target_a } } },
                    "receipt": { "success": true }
                }))
                .unwrap(),
            ))
        });

        assert!(verify_tx_succeeded_onchain(4314, &tx_h, Some(target_a)).is_ok());
        assert!(
            verify_tx_succeeded_onchain(4314, &tx_h, Some(target_b)).is_err(),
            "mismatched target_contract must be rejected"
        );
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn read_only_key_blocked_and_cross_account_load_blocked() {
        let (b64, _, _) = make_wasm_b64(0x11);
        let body = serde_json::to_vec(&json!({
            "chain_id": 4314,
            "name": "ReadOnlyTest",
            "compiled_wasm_base64": b64
        }))
        .unwrap();

        // Read-only key gets 403 (FORTSCAN-014)
        let ro = make_auth("acct_ro_di", vec!["read"]);
        let (st_ro, _) = create_deploy_intent(&body, &ro, "https://fortscan.grexie.com");
        assert_eq!(st_ro, 403);

        // Authorized user stages intent
        let owner = make_auth("acct_owner_di", vec!["read", "verify"]);
        let (st_ok, val) = create_deploy_intent(&body, &owner, "https://fortscan.grexie.com");
        assert_eq!(st_ok, 201);
        let iid = val["intent_id"].as_str().unwrap();

        // Owner can load staged wasm; another account gets None (IDOR blocked, FORTSCAN-014)
        assert!(load_staged_intent_wasm(iid, "acct_owner_di").is_some());
        assert!(load_staged_intent_wasm(iid, "acct_attacker_di").is_none());
    }

    #[test]
    fn deploy_completion_requires_callback_secret_onchain_proof_and_immutability() {
        let (b64, _, code_hash) = make_wasm_b64(0x77);
        let owner = make_auth("acct_cb_sec", vec!["read", "deploy"]);
        let body = serde_json::to_vec(&json!({
            "chain_id": 4314,
            "name": "SecureDeploy",
            "compiled_wasm_base64": b64
        }))
        .unwrap();
        let (st, created) = create_deploy_intent(&body, &owner, "https://fortscan.grexie.com");
        assert_eq!(st, 201);
        let iid = created["intent_id"].as_str().unwrap().to_string();
        let auth_url = created["authorize_url"].as_str().unwrap();
        let cb_secret = auth_url.split("#cb=").nth(1).expect("fragment #cb= secret").to_string();

        // GET must NEVER expose callback_secret
        let (_, fetched) = get_deploy_intent(&iid, false, "https://fortscan.grexie.com", None);
        assert!(!fetched.to_string().contains(&cb_secret));

        let addr = "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877";
        let real_tx = "aa".repeat(32);
        let fake_tx = "bb".repeat(32);

        // 1. Missing/wrong callback_secret returns 401 (FORTSCAN-003)
        let comp_body = serde_json::to_vec(&json!({
            "tx_hash": real_tx,
            "contract_address": addr
        }))
        .unwrap();
        let (st_unauth, _) = complete_deploy_intent(&iid, &comp_body, None, "https://fortscan.grexie.com");
        assert_eq!(st_unauth, 401);
        let (st_wrong, _) = complete_deploy_intent(&iid, &comp_body, Some("cb_wrong"), "https://fortscan.grexie.com");
        assert_eq!(st_wrong, 401);

        // 2. Valid callback_secret but forged tx/code_hash returns 422 (FORTSCAN-003)
        let ch_mismatch = "cc".repeat(32);
        let addr_clone = addr.to_string();
        http_client::mock_http::set_handler(move |_, url, _, _| {
            if url.contains("/tx/") {
                Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "receipt": { "success": true, "deployed_contract": addr_clone }
                    }))
                    .unwrap(),
                ))
            } else {
                Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "has_code": true,
                        "code_hash": ch_mismatch
                    }))
                    .unwrap(),
                ))
            }
        });
        let (st_forged, _) = complete_deploy_intent(&iid, &comp_body, Some(&cb_secret), "https://fortscan.grexie.com");
        assert_eq!(st_forged, 422);

        // 3. Valid callback_secret + verified Archive RPC tx & matching code_hash succeeds 200
        let addr_clone2 = addr.to_string();
        let ch_ok = code_hash.clone();
        http_client::mock_http::set_handler(move |_, url, _, _| {
            if url.contains("/tx/") {
                Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "receipt": { "success": true, "deployed_contract": addr_clone2 }
                    }))
                    .unwrap(),
                ))
            } else {
                Ok((
                    200,
                    serde_json::to_vec(&json!({
                        "has_code": true,
                        "code_hash": ch_ok
                    }))
                    .unwrap(),
                ))
            }
        });
        let (st_ok, _) = complete_deploy_intent(&iid, &comp_body, Some(&cb_secret), "https://fortscan.grexie.com");
        assert_eq!(st_ok, 200);

        // 4. Attempting to overwrite completed intent with a different tx returns 409 Conflict!
        let overwrite_body = serde_json::to_vec(&json!({
            "tx_hash": fake_tx,
            "contract_address": addr
        }))
        .unwrap();
        let (st_dup, _) = complete_deploy_intent(&iid, &overwrite_body, Some(&cb_secret), "https://fortscan.grexie.com");
        assert_eq!(st_dup, 409);

        http_client::mock_http::clear_handler();
    }

    fn make_sized_wasm(total_bytes: usize, seed: u8) -> (String, Vec<u8>, String) {
        assert!(total_bytes >= 8);
        let mut wasm = Vec::with_capacity(total_bytes);
        wasm.extend_from_slice(&[0x00, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00]);
        for i in 8..total_bytes {
            wasm.push(seed.wrapping_add((i & 0xff) as u8).wrapping_mul(31));
        }
        let code_hash = fast_sha3_256_hex(&wasm);
        let b64 = fast_base64_encode(&wasm);
        (b64, wasm, code_hash)
    }

    #[test]
    fn mcp_create_deploy_intent_17487b_and_62000b_with_init_and_sha3_parity() {
        use std::cell::RefCell;
        use std::collections::BTreeMap;
        thread_local! {
            static S3_BLOBS: RefCell<BTreeMap<String, Vec<u8>>> = const { RefCell::new(BTreeMap::new()) };
        }
        S3_BLOBS.with(|m| m.borrow_mut().clear());

        let _env_guard = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        vfs::mock_vfs::clear();
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIA_TEST_R51");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "SECRET_TEST_R51");
        std::env::set_var("AWS_REGION", "eu-west-1");
        std::env::set_var("SOURCES_S3_BUCKET", "test-r51-sources");

        http_client::mock_http::set_handler(|method, url, _hdrs, body| {
            if let Some(idx) = url.find(".amazonaws.com") {
                let path = url[idx + ".amazonaws.com".len()..].to_string();
                match method {
                    "PUT" => {
                        let bytes = body.unwrap_or(&[]).to_vec();
                        S3_BLOBS.with(|m| {
                            m.borrow_mut().insert(path, bytes);
                        });
                        return Ok((200, Vec::new()));
                    }
                    "GET" => {
                        let found = S3_BLOBS.with(|m| m.borrow().get(&path).cloned());
                        return match found {
                            Some(b) => Ok((200, b)),
                            None => Ok((404, Vec::new())),
                        };
                    }
                    _ => {}
                }
            }
            Ok((404, Vec::new()))
        });

        let owner = make_auth("acct_r51_mcp", vec!["read", "verify", "deploy"]);

        // 1. 17,487-byte WASM with NO init calldata via MCP tools/call
        let (b64_17k, wasm_17k, expected_hash_17k) = make_sized_wasm(17_487, 0x33);
        let rpc_17k = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "fortscan_create_deploy_intent",
                "arguments": {
                    "chain_id": 4314,
                    "name": "SmallContract17K",
                    "compiled_wasm_base64": b64_17k
                }
            }
        }))
        .unwrap();
        let (http_st1, resp_opt1) =
            crate::mcp::handle_jsonrpc(&rpc_17k, &owner, "https://fortscan.grexie.com");
        assert_eq!(http_st1, 200);
        let resp1: Value = serde_json::from_slice(&resp_opt1.unwrap()).unwrap();
        assert_eq!(resp1["result"]["isError"], json!(false));
        let sc1 = &resp1["result"]["structuredContent"];
        assert_eq!(sc1["code_size"], json!(17_487));
        assert_eq!(sc1["code_hash"], json!(expected_hash_17k));
        assert_eq!(sc1["creator_only_init"], json!(false));
        let iid1 = sc1["intent_id"].as_str().unwrap();
        assert!(iid1.starts_with("dep_"));
        assert!(sc1["authorize_url"].as_str().unwrap().contains("#cb="));

        // Verify Honeypot fetch round-trip returns exact 17,487 B bytecode & SHA3-256 parity
        let (get_st1, get_raw1) =
            get_deploy_intent_bytes(iid1, true, "https://fortscan.grexie.com");
        assert_eq!(get_st1, 200);
        let fetched1: Value = serde_json::from_slice(&get_raw1).unwrap();
        let decoded1 = fast_base64_decode(
            fetched1["compiled_wasm_base64"].as_str().unwrap().as_bytes(),
        )
        .unwrap();
        assert_eq!(decoded1, wasm_17k);
        assert_eq!(fast_sha3_256_hex(&decoded1), expected_hash_17k);

        // 2. 62,000-byte WASM WITH init calldata (0x00000000...) via MCP tools/call
        let (b64_62k, wasm_62k, expected_hash_62k) = make_sized_wasm(62_000, 0x99);
        let init_cd = format!("0x00000000{}", "ab".repeat(96));
        let rpc_62k = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "fortscan_create_deploy_intent",
                "arguments": {
                    "chain_id": 4314,
                    "name": "LargeContract62K",
                    "symbol": "LG62",
                    "compiled_wasm_base64": b64_62k,
                    "init_calldata_hex": init_cd,
                    "gas_limit": 12_000_000,
                    "init_gas_limit": 4_000_000
                }
            }
        }))
        .unwrap();
        let (http_st2, resp_opt2) =
            crate::mcp::handle_jsonrpc(&rpc_62k, &owner, "https://fortscan.grexie.com");
        assert_eq!(http_st2, 200);
        let resp2: Value = serde_json::from_slice(&resp_opt2.unwrap()).unwrap();
        assert_eq!(resp2["result"]["isError"], json!(false));
        let sc2 = &resp2["result"]["structuredContent"];
        assert_eq!(sc2["code_size"], json!(62_000));
        assert_eq!(sc2["code_hash"], json!(expected_hash_62k));
        assert_eq!(sc2["creator_only_init"], json!(true));
        let iid2 = sc2["intent_id"].as_str().unwrap();

        let (get_st2, get_raw2) =
            get_deploy_intent_bytes(iid2, true, "https://fortscan.grexie.com");
        assert_eq!(get_st2, 200);
        let fetched2: Value = serde_json::from_slice(&get_raw2).unwrap();
        let decoded2 = fast_base64_decode(
            fetched2["compiled_wasm_base64"].as_str().unwrap().as_bytes(),
        )
        .unwrap();
        assert_eq!(decoded2, wasm_62k);
        assert_eq!(fast_sha3_256_hex(&decoded2), expected_hash_62k);

        // Confirm direct S3 PUT stored both exact binary payloads
        S3_BLOBS.with(|m| {
            let map = m.borrow();
            assert_eq!(
                map.get(&format!("/sources/deploy-intents/{iid1}.wasm")).map(Vec::len),
                Some(17_487)
            );
            assert_eq!(
                map.get(&format!("/sources/deploy-intents/{iid2}.wasm")).map(Vec::len),
                Some(62_000)
            );
        });

        // 3. When S3 PUT fails AND VFS fails, falls back cleanly to solid:db (no panic/502 trap!)
        vfs::mock_vfs::set_fail_writes(true);
        http_client::mock_http::set_handler(|_, _, _, _| Ok((500, b"S3 transient failure".to_vec())));
        let (http_st3, resp_opt3) =
            crate::mcp::handle_jsonrpc(&rpc_17k, &owner, "https://fortscan.grexie.com");
        assert_eq!(http_st3, 200);
        let resp3: Value = serde_json::from_slice(&resp_opt3.unwrap()).unwrap();
        assert_eq!(resp3["result"]["isError"], json!(false));
        let iid3 = resp3["result"]["structuredContent"]["intent_id"].as_str().unwrap();
        let loaded3 = load_staged_intent_wasm(iid3, "acct_r51_mcp").expect("db fallback load");
        assert_eq!(loaded3.0, expected_hash_17k);
        assert_eq!(loaded3.2, wasm_17k);

        vfs::mock_vfs::clear();
        std::env::remove_var("SOURCES_S3_BUCKET");
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");
        std::env::remove_var("AWS_REGION");
        http_client::mock_http::clear_handler();
    }

    #[test]
    fn mcp_create_deploy_bundle_10_steps_with_init_refs_and_sha3_parity() {
        let _env_guard = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        vfs::mock_vfs::clear();
        std::env::remove_var("SOURCES_S3_BUCKET");
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");

        let owner = make_auth("acct_r51_bundle10", vec!["read", "verify", "deploy"]);

        // Pre-stage steps 0..5 via individual deploy intents and inline steps 5..10 in the bundle
        let mut expected_hashes: Vec<String> = Vec::with_capacity(10);
        let mut steps_json: Vec<Value> = Vec::with_capacity(10);

        for i in 0..10usize {
            let wasm_len = 17_487 + i * 2_048;
            let (b64, _wasm, hash) = make_sized_wasm(wasm_len, (i as u8) + 1);
            expected_hashes.push(hash.clone());
            let sid = format!("step_{i}");
            let init_cd = format!("0x00000000{}", "00".repeat(32));

            if i < 5 {
                let stage_body = serde_json::to_vec(&json!({
                    "chain_id": 4314,
                    "name": format!("BundleContract{i}"),
                    "compiled_wasm_base64": b64
                }))
                .unwrap();
                let (st, created) =
                    create_deploy_intent(&stage_body, &owner, "https://fortscan.grexie.com");
                assert_eq!(st, 201);
                let iid = created["intent_id"].as_str().unwrap().to_string();
                let mut step_obj = json!({
                    "id": sid,
                    "intent_id": iid,
                    "name": format!("BundleContract{i}"),
                });
                if i > 0 {
                    step_obj["init_calldata_hex"] = json!(init_cd);
                    step_obj["init_refs"] = json!([{
                        "byte_offset": 4,
                        "ref": format!("step_{}", i - 1)
                    }]);
                }
                steps_json.push(step_obj);
            } else {
                steps_json.push(json!({
                    "id": sid,
                    "name": format!("BundleContract{i}"),
                    "compiled_wasm_base64": b64,
                    "init_calldata_hex": init_cd,
                    "init_refs": [{
                        "byte_offset": 4,
                        "ref": format!("step_{}", i - 1)
                    }]
                }));
            }
        }

        let rpc_bundle = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "fortscan_create_deploy_bundle",
                "arguments": {
                    "chain_id": 4314,
                    "name": "TenStepProtocolRollout",
                    "ttl_seconds": 86400,
                    "steps": steps_json
                }
            }
        }))
        .unwrap();

        let (http_st, resp_opt) =
            crate::mcp::handle_jsonrpc(&rpc_bundle, &owner, "https://fortscan.grexie.com");
        assert_eq!(http_st, 200);
        let resp: Value = serde_json::from_slice(&resp_opt.unwrap()).unwrap();
        assert_eq!(resp["result"]["isError"], json!(false), "resp={resp}");
        let sc = &resp["result"]["structuredContent"];
        let bid = sc["bundle_id"].as_str().unwrap();
        assert!(bid.starts_with("bun_"));
        assert!(sc["authorize_url"].as_str().unwrap().contains("#cb="));

        let returned_steps = sc["steps"].as_array().unwrap();
        assert_eq!(returned_steps.len(), 10);
        for (i, step) in returned_steps.iter().enumerate() {
            assert_eq!(step["id"], json!(format!("step_{i}")));
            assert_eq!(step["code_hash"], json!(expected_hashes[i]));
            assert_eq!(step["code_size"], json!(17_487 + i * 2_048));
            assert!(step["intent_id"].as_str().unwrap().starts_with("dep_"));
        }

        // Round-trip GET deploy bundle never leaks callback_secret and preserves all 10 steps
        let (get_st, fetched) =
            get_deploy_bundle(bid, "https://fortscan.grexie.com", Some(&owner.account_id));
        assert_eq!(get_st, 200);
        assert!(!fetched["authorize_url"].as_str().unwrap().contains("#cb="));
        assert_eq!(fetched["steps"].as_array().unwrap().len(), 10);
    }

    #[test]
    fn staged_wasm_bytes_use_short_ttl_in_memory_cache() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache::clear();
        vfs::mock_vfs::clear();
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIA_TEST");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "SECRET_TEST");
        std::env::set_var("SOURCES_S3_BUCKET", "test-intent-bucket");

        let wasm = [0x00u8, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00, 0xca, 0xfe, 0xba, 0xbe];
        let wasm_c = wasm.to_vec();
        thread_local! {
            static S3_GETS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        }
        S3_GETS.with(|c| c.set(0));
        crate::http_client::mock_http::set_handler(move |_, url, _, _| {
            if url.contains("test-intent-bucket.s3.") {
                S3_GETS.with(|c| c.set(c.get() + 1));
                return Ok((200, wasm_c.clone()));
            }
            Ok((404, Vec::new()))
        });

        let iid = "dep_cache_test_01";
        let rel = format!("deploy-intents/{iid}.wasm");
        assert_eq!(load_staged_wasm_bytes(iid, &rel).as_deref(), Some(&wasm[..]));
        assert_eq!(S3_GETS.with(|c| c.get()), 1);

        // Second read hits in-memory short-TTL cache with ZERO S3 calls (`FORTSCAN-004`)
        assert_eq!(load_staged_wasm_bytes(iid, &rel).as_deref(), Some(&wasm[..]));
        assert_eq!(S3_GETS.with(|c| c.get()), 1);

        std::env::remove_var("SOURCES_S3_BUCKET");
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");
        crate::http_client::mock_http::clear_handler();
        cache::clear();
    }

    #[test]
    fn enforces_protocol_v18_128kib_component_deploy_cap() {
        let _g = crate::dynamodb::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        vfs::mock_vfs::clear();
        let owner = auth::AuthContext {
            authenticated: true,
            kind: auth::AuthKind::McpOAuth,
            account_id: "acct_v18_cap_test".into(),
            credential_id: "mcp_v18".into(),
            label: "v18".into(),
            scopes: vec!["read".into(), "verify".into(), "deploy".into()],
            rate_limit_rpm: 120,
            verify_limit_per_min: 5,
            expires_at_s: None,
        };

        // Exactly 128 KiB (131,072 bytes) component passes V18 deploy staging
        let mut ok_wasm = vec![0x00u8, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00];
        ok_wasm.resize(MAX_DEPLOY_CODE_BYTES_V18, 0x42);
        let ok_body = serde_json::to_vec(&json!({
            "chain_id": 4314,
            "name": "GrantsDAOv095",
            "compiled_wasm_base64": fast_base64_encode(&ok_wasm),
        }))
        .unwrap();
        let (st_ok, res_ok) = create_deploy_intent(&ok_body, &owner, "https://fortscan.grexie.com");
        assert_eq!(st_ok, 201, "128 KiB component must be accepted: {res_ok}");
        assert_eq!(res_ok["code_size"], json!(MAX_DEPLOY_CODE_BYTES_V18));

        // 128 KiB + 1 byte (131,073 bytes) component MUST be rejected with 400
        let mut big_wasm = vec![0x00u8, b'a', b's', b'm', 0x0d, 0x00, 0x01, 0x00];
        big_wasm.resize(MAX_DEPLOY_CODE_BYTES_V18 + 1, 0x42);
        let big_body = serde_json::to_vec(&json!({
            "chain_id": 4314,
            "name": "OversizedContract",
            "compiled_wasm_base64": fast_base64_encode(&big_wasm),
        }))
        .unwrap();
        let (st_big, res_big) = create_deploy_intent(&big_body, &owner, "https://fortscan.grexie.com");
        assert_eq!(st_big, 400);
        assert!(res_big["error"].as_str().unwrap_or("").contains("128 KiB"));
    }
}
