//! Contract-and-chain-bound 40-byte caller tags (`tag40`, `ft1...` Base36).
//!
//! Byte-for-byte mirror of `crates/fort-crypto/src/tag40.rs` (`FIP-4` / `FIP-115` / `FIP-116`)
//! using Fortscan's zero-dependency `deploy_intent::fast_sha3_256`.

#![allow(dead_code)]

use crate::deploy_intent::fast_sha3_256;

pub const TAG40_DOMAIN_SEP: &[u8] = b"fort:tag40:v1:";
pub const TAG40_PREFIX: &str = "ft1";
pub const TAG40_BASE36_LEN: usize = 62;
pub const TAG40_STR_LEN: usize = 65;

const BASE36_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc830a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

/// Decodes a canonical lowercase Bech32m `fort1...` contract address into 32 raw bytes.
pub fn decode_fort1_address(addr: &str) -> Result<[u8; 32], String> {
    let trimmed = addr.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed != lower && trimmed != trimmed.to_ascii_uppercase() {
        return Err("mixed-case Bech32m fort1 address is invalid".to_string());
    }
    let Some(data_part) = lower.strip_prefix("fort1") else {
        return Err("expected fort1... Bech32m address".to_string());
    };
    if data_part.len() < 7 {
        return Err("fort1 address too short".to_string());
    }
    let mut data5 = Vec::with_capacity(data_part.len());
    for ch in data_part.bytes() {
        let pos = BECH32_CHARSET
            .iter()
            .position(|&c| c == ch)
            .ok_or_else(|| format!("invalid Bech32m character '{}'", ch as char))?;
        data5.push(pos as u8);
    }
    // HRP expansion for "fort"
    let mut chk_input = Vec::with_capacity(4 + 1 + 4 + data5.len());
    for b in b"fort" {
        chk_input.push(b >> 5);
    }
    chk_input.push(0);
    for b in b"fort" {
        chk_input.push(b & 31);
    }
    chk_input.extend_from_slice(&data5);
    if bech32_polymod(&chk_input) != BECH32M_CONST {
        return Err("invalid fort1 Bech32m checksum".to_string());
    }
    let payload5 = &data5[..data5.len() - 6];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(32);
    for &val in payload5 {
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return Err("non-zero Bech32m padding bits".to_string());
    }
    out.try_into()
        .map_err(|_| "fort1 address payload must be 32 bytes".to_string())
}

/// Computes the 8-byte contract-and-chain-bound FIPS 202 SHA3-256 checksum for a non-zero 32-byte `raw_tag`.
pub fn tag40_checksum(chain_id: u64, contract_addr: &[u8; 32], raw_tag: &[u8; 32]) -> [u8; 8] {
    let mut preimage = [0u8; 14 + 8 + 32 + 32];
    preimage[0..14].copy_from_slice(TAG40_DOMAIN_SEP);
    preimage[14..22].copy_from_slice(&chain_id.to_le_bytes());
    preimage[22..54].copy_from_slice(contract_addr);
    preimage[54..86].copy_from_slice(raw_tag);
    let digest = fast_sha3_256(&preimage);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[0..8]);
    out
}

/// Derives the canonical 40-byte `tag40` for `(raw_tag, chain_id, contract_addr)`.
pub fn derive_tag40(raw_tag: [u8; 32], chain_id: u64, contract_addr: &[u8; 32]) -> [u8; 40] {
    if raw_tag == [0u8; 32] {
        return [0u8; 40];
    }
    let cksum = tag40_checksum(chain_id, contract_addr, &raw_tag);
    let mut out = [0u8; 40];
    out[0..32].copy_from_slice(&raw_tag);
    out[32..40].copy_from_slice(&cksum);
    out
}

/// Verifies `tag40` against `(chain_id, contract_addr)`. Rejects `[0; 32] || nonzero`.
pub fn verify_tag40(tag40: &[u8; 40], chain_id: u64, contract_addr: &[u8; 32]) -> bool {
    let raw: &[u8; 32] = tag40[0..32].try_into().expect("32 bytes");
    if *raw == [0u8; 32] {
        return tag40[32..40] == [0u8; 8];
    }
    tag40[32..40] == tag40_checksum(chain_id, contract_addr, raw)
}

/// Encodes a 40-byte `tag40` into canonical 65-char `"ft1" + 62-char lowercase Base36`.
pub fn encode_tag40_base36(tag40: &[u8; 40]) -> String {
    let mut buf = *tag40;
    let mut digits = [b'0'; TAG40_BASE36_LEN];
    for pos in (0..TAG40_BASE36_LEN).rev() {
        let mut rem: u32 = 0;
        for byte in buf.iter_mut() {
            let acc = (rem << 8) | (*byte as u32);
            *byte = (acc / 36) as u8;
            rem = acc % 36;
        }
        digits[pos] = BASE36_ALPHABET[rem as usize];
    }
    let mut out = String::with_capacity(TAG40_STR_LEN);
    out.push_str(TAG40_PREFIX);
    out.push_str(std::str::from_utf8(&digits).expect("ASCII base36"));
    out
}

/// Decodes a `"ft1" + 62-char Base36` string into raw 40 bytes without checking contract binding.
pub fn decode_tag40_base36_unchecked(s: &str) -> Result<[u8; 40], String> {
    let trimmed = s.trim();
    let body = trimmed
        .strip_prefix(TAG40_PREFIX)
        .or_else(|| trimmed.strip_prefix("FT1"))
        .ok_or_else(|| format!("tag40 must start with '{TAG40_PREFIX}' prefix"))?;
    if body.len() != TAG40_BASE36_LEN {
        return Err(format!(
            "tag40 must be {TAG40_STR_LEN} characters, got {}",
            trimmed.len()
        ));
    }
    let mut out = [0u8; 40];
    for ch in body.bytes() {
        let digit: u32 = match ch {
            b'0'..=b'9' => (ch - b'0') as u32,
            b'a'..=b'z' => (ch - b'a' + 10) as u32,
            b'A'..=b'Z' => (ch - b'A' + 10) as u32,
            _ => return Err(format!("invalid base36 character '{}' in tag40", ch as char)),
        };
        let mut carry = digit;
        for byte in out.iter_mut().rev() {
            let acc = (*byte as u32) * 36 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            return Err("tag40 base36 value overflows 40 bytes (320 bits)".to_string());
        }
    }
    if out[0..32] == [0u8; 32] && out[32..40] != [0u8; 8] {
        return Err("malformed zero tag40 with non-zero checksum".to_string());
    }
    Ok(out)
}

/// Decodes a `"ft1..."` Base36 `tag40` and verifies its 8-byte checksum against `(chain_id, contract_addr)`.
pub fn decode_tag40_base36(
    s: &str,
    chain_id: u64,
    contract_addr: &[u8; 32],
) -> Result<[u8; 40], String> {
    let bytes = decode_tag40_base36_unchecked(s)?;
    if !verify_tag40(&bytes, chain_id, contract_addr) {
        return Err(format!(
            "tag40 checksum mismatch for target contract on chain {chain_id}"
        ));
    }
    Ok(bytes)
}

/// Extracts a normalized 64-char lowercase raw 32-byte tag hex from either a `ft1...` Base36 `tag40`,
/// an 80-hex `tag40`, or a 64-hex raw tag.
pub fn extract_raw_tag32_hex(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.starts_with(TAG40_PREFIX) || trimmed.starts_with("FT1") {
        let bytes = decode_tag40_base36_unchecked(trimmed).ok()?;
        return Some(hex::encode(&bytes[0..32]));
    }
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if clean.len() == 80 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(clean[0..64].to_string());
    }
    if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(clean);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag40_matches_v094_ground_truth_vectors() {
        let dao_4314 =
            decode_fort1_address("fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h")
                .unwrap();
        let advisory_4314 =
            decode_fort1_address("fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g")
                .unwrap();
        let investor_4314 =
            decode_fort1_address("fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu")
                .unwrap();

        let dao_auth_str = "ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l";
        let dao_auth = decode_tag40_base36(dao_auth_str, 4314, &dao_4314).unwrap();
        assert_eq!(encode_tag40_base36(&dao_auth), dao_auth_str);
        assert!(decode_tag40_base36(dao_auth_str, 4314, &advisory_4314).is_err());
        assert!(decode_tag40_base36(dao_auth_str, 4134, &dao_4314).is_err());

        let adv_raw: [u8; 32] =
            hex::decode("789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b")
                .unwrap()
                .try_into()
                .unwrap();
        let adv_tag = derive_tag40(adv_raw, 4314, &advisory_4314);
        assert_eq!(
            encode_tag40_base36(&adv_tag),
            "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse"
        );
        assert_eq!(
            extract_raw_tag32_hex("ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse").as_deref(),
            Some("789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b")
        );

        let inv_raw: [u8; 32] =
            hex::decode("6d252a3eae68c666ef4e0d242d326b4720c9da6554ca5f5caa881863d151513a")
                .unwrap()
                .try_into()
                .unwrap();
        let inv_tag = derive_tag40(inv_raw, 4314, &investor_4314);
        assert_eq!(
            encode_tag40_base36(&inv_tag),
            "ft1al93qwhnh1bds8r2crxpxftq9h9lr4twirbslp6rp8t1z05wi4y338yk7ij8hc"
        );

        // Zero sentinel & overflow checks
        let z = derive_tag40([0u8; 32], 4314, &dao_4314);
        assert_eq!(encode_tag40_base36(&z), format!("ft1{}", "0".repeat(62)));
        assert!(decode_tag40_base36_unchecked(&format!("ft1{}", "z".repeat(62))).is_err());
    }
}
