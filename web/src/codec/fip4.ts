/**
 * @fortscan/codec: FIP-4 Deterministic Binary ABI, SHA3-256 Method Selectors,
 * Bech32m `fort1...` Address Codec, and `forlica-slots-v1` Mapping Slot Helper.
 *
 * Verified 1-for-1 against Fortitude specs/FIP-4.md, specs/FIXTURES.json,
 * and STORAGE-SLOTS.md.
 */

import { keccak_256, sha3_256 } from "@noble/hashes/sha3";
import { bech32m } from "@scure/base";
import {
  TAG40_BYTE_LEN,
  decodeTag40Base36,
  decodeTag40Base36Unchecked,
  deriveTag40,
  encodeTag40Base36,
  verifyTag40,
} from "./tag40";

export * from "./tag40";

export const FORT_HRP = "fort";
export const FORT_DECIMALS = 18;
export const INIT_SELECTOR_HEX = "0x00000000";

const te = new TextEncoder();
const td = new TextDecoder();

export function bytesToHex(bytes: Uint8Array, prefix = false): string {
  let out = prefix ? "0x" : "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Invalid hex string: "${hex.slice(0, 24)}"`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function normalizeHex(hex: string | number[] | Uint8Array | null | undefined, prefix = false): string {
  if (!hex) return "";
  if (typeof hex === "string") {
    const clean = hex.trim().replace(/^0x/i, "").toLowerCase();
    return prefix ? `0x${clean}` : clean;
  }
  const bytes = hex instanceof Uint8Array ? hex : Uint8Array.from(hex);
  return bytesToHex(bytes, prefix);
}

export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

const CANONICAL_FIP4_PRIMITIVES = new Set([
  "bool",
  "u8",
  "i8",
  "u16",
  "i16",
  "u32",
  "i32",
  "u64",
  "i64",
  "uint128",
  "int128",
  "uint256",
  "int256",
  "string",
  "bytes",
  "bytes40",
  "address",
  "tag32",
  "tag40",
]);

function isValidCanonicalFip4Primitive(t: string): boolean {
  if (CANONICAL_FIP4_PRIMITIVES.has(t)) return true;
  const m = t.match(/^bytes([1-9]\d*)$/);
  if (m) {
    const n = Number(m[1]);
    return n >= 1 && n <= 32;
  }
  return false;
}

/** Splits top-level comma-separated types inside a tuple `(T1,T2,...)`, respecting nested parens. */
export function splitTupleTypes(inner: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "(") depth++;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    else if (ch === "," && depth === 0) {
      const piece = inner.slice(start, i).trim();
      if (piece) parts.push(piece);
      start = i + 1;
    }
  }
  const tail = inner.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function splitTopLevelCommasStrict(inner: string): string[] | null {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "(") {
      depth++;
    } else if (ch === ")") {
      depth--;
      if (depth < 0) return null;
    } else if (ch === "," && depth === 0) {
      const piece = inner.slice(start, i).trim();
      if (!piece) return null;
      parts.push(piece);
      start = i + 1;
    }
  }
  if (depth !== 0) return null;
  const tail = inner.slice(start).trim();
  if (!tail) return null;
  parts.push(tail);
  return parts;
}

/**
 * Strictly parses and canonicalizes a FIP-4 type (including nested tuples and repeatable
 * multi-dimensional arrays like `(uint256,u8)[][]`), returning `null` on any invalid type,
 * parameter name, comment, or trailing spoof text (`FORTSCAN-002`).
 */
export function parseCanonicalFip4Type(raw: string): string | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!s) return null;

  let base = s;
  const suffixes: string[] = [];
  while (base.endsWith("]")) {
    const openBracket = base.lastIndexOf("[");
    if (openBracket < 0) return null;
    const dim = base.slice(openBracket + 1, -1);
    if (dim !== "" && (!/^[1-9]\d*$/.test(dim) || Number(dim) > 65535)) {
      return null;
    }
    suffixes.push(`[${dim}]`);
    base = base.slice(0, openBracket);
    if (!base) return null;
  }
  const suffixStr = suffixes.reverse().join("");

  if (base.startsWith("(")) {
    if (!base.endsWith(")")) return null;
    let depth = 0;
    for (let i = 0; i < base.length; i++) {
      if (base[i] === "(") depth++;
      else if (base[i] === ")") {
        depth--;
        if (depth === 0 && i !== base.length - 1) return null;
        if (depth < 0) return null;
      }
    }
    if (depth !== 0) return null;
    const elems = splitTopLevelCommasStrict(base.slice(1, -1));
    if (!elems || elems.length === 0) return null;
    const mapped: string[] = [];
    for (const el of elems) {
      const c = parseCanonicalFip4Type(el);
      if (!c) return null;
      mapped.push(c);
    }
    return `(${mapped.join(",")})${suffixStr}`;
  }

  if (!/^[a-z][a-z0-9]*$/.test(base)) {
    return null;
  }

  let mapped: string;
  switch (base) {
    case "uint8": mapped = "u8"; break;
    case "int8": mapped = "i8"; break;
    case "uint16": mapped = "u16"; break;
    case "int16": mapped = "i16"; break;
    case "uint32": mapped = "u32"; break;
    case "int32": mapped = "i32"; break;
    case "uint64": mapped = "u64"; break;
    case "int64": mapped = "i64"; break;
    case "u128": mapped = "uint128"; break;
    case "i128": mapped = "int128"; break;
    case "u256":
    case "uint": mapped = "uint256"; break;
    case "i256":
    case "int": mapped = "int256"; break;
    case "str": mapped = "string"; break;
    default: mapped = base; break;
  }

  if (!isValidCanonicalFip4Primitive(mapped)) {
    return null;
  }
  return `${mapped}${suffixStr}`;
}

/** Canonicalize integer/string/tuple/array type aliases per FIP-4 (`uint64` -> `u64`, `str` -> `string`, etc.). */
export function canonicalizeType(t: string): string {
  const strict = parseCanonicalFip4Type(t);
  if (strict !== null) return strict;
  // Preserve private witness types like `merkle20` cleanly when called outside public ABI validation
  return t.trim();
}

/**
 * Strictly parses and canonicalizes a FIP-4 function signature anchored end-to-end (`FORTSCAN-002`).
 * Rejects trailing tokens after `)`, unbalanced parens, parameter names, comments, or unknown types.
 */
export function parseCanonicalFip4Signature(sig: string): string | null {
  if (typeof sig !== "string") return null;
  const trimmed = sig.trim();
  if (!trimmed || trimmed.length > 256) return null;
  const open = trimmed.indexOf("(");
  if (open <= 0 || !trimmed.endsWith(")")) return null;
  const name = trimmed.slice(0, open);
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return null;

  let depth = 0;
  for (let i = open; i < trimmed.length; i++) {
    if (trimmed[i] === "(") depth++;
    else if (trimmed[i] === ")") {
      depth--;
      if (depth === 0 && i !== trimmed.length - 1) return null;
      if (depth < 0) return null;
    }
  }
  if (depth !== 0) return null;

  const rawArgs = trimmed.slice(open + 1, -1);
  if (rawArgs.trim() === "") {
    return rawArgs === "" ? `${name}()` : null;
  }
  const parts = splitTopLevelCommasStrict(rawArgs);
  if (!parts) return null;
  const canonArgs: string[] = [];
  for (const p of parts) {
    const c = parseCanonicalFip4Type(p);
    if (!c) return null;
    canonArgs.push(c);
  }
  return `${name}(${canonArgs.join(",")})`;
}

export function canonicalizeSignature(sig: string): string {
  const parsed = parseCanonicalFip4Signature(sig);
  if (!parsed) {
    throw new Error(`Invalid FIP-4 signature: "${sig.slice(0, 64)}"`);
  }
  return parsed;
}

/** Safely escapes a string for placement inside POSIX single quotes (`'...'`). */
export function shellSingleQuoteEscape(value: string): string {
  return value.replace(/'/g, "'\\''");
}

/**
 * Computes canonical 4-byte FIP-4 method selector:
 * - `init` / `init(...)` -> permanently reserved `0x00000000`
 * - Regular methods -> `SHA3-256(UTF8(canonical_sig))[0..4]`
 */
export function fip4Selector(signature: string): Uint8Array {
  const canon = canonicalizeSignature(signature);
  if (canon === "init" || canon.startsWith("init(")) {
    return new Uint8Array([0, 0, 0, 0]);
  }
  return sha3_256(te.encode(canon)).slice(0, 4);
}

export function fip4SelectorHex(signature: string): string {
  return bytesToHex(fip4Selector(signature), true);
}

/** Computes canonical 4-byte FRC-165 interface ID (bitwise XOR of core selectors). */
export function frc165InterfaceId(signatures: readonly string[]): Uint8Array {
  const out = new Uint8Array(4);
  for (const sig of signatures) {
    const sel = fip4Selector(sig);
    for (let i = 0; i < 4; i++) out[i] ^= sel[i];
  }
  return out;
}

export function frc165InterfaceIdHex(signatures: readonly string[]): string {
  return bytesToHex(frc165InterfaceId(signatures), true);
}

// --- Bech32m `fort1...` Address Codec ---

export function encodeFortAddress(bytes: Uint8Array): string {
  if (bytes.length !== 32) {
    throw new Error(`Fortitude address must be 32 bytes (got ${bytes.length})`);
  }
  return bech32m.encode(FORT_HRP, bech32m.toWords(bytes));
}

export function decodeFortAddress(input: string): Uint8Array {
  const trimmed = input.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith(`${FORT_HRP}1`)) {
    if (trimmed !== lower && trimmed !== trimmed.toUpperCase()) {
      throw new Error("Mixed-case Bech32m Fortitude address is invalid");
    }
    const decoded = bech32m.decode(lower as `${string}1${string}`);
    if (decoded.prefix !== FORT_HRP) {
      throw new Error(`Unexpected HRP "${decoded.prefix}"`);
    }
    const bytes = new Uint8Array(bech32m.fromWords(decoded.words));
    if (bytes.length !== 32) {
      throw new Error(`Invalid Fortitude address length: ${bytes.length} bytes`);
    }
    return bytes;
  }
  const bytes = hexToBytes(trimmed);
  if (bytes.length !== 32) {
    throw new Error(`Address must be fort1... Bech32m or 32-byte hex`);
  }
  return bytes;
}

export function isValidFortAddress(input: string): boolean {
  try {
    const t = input.trim().toLowerCase();
    if (!t.startsWith("fort1")) return false;
    return decodeFortAddress(t).length === 32;
  } catch {
    return false;
  }
}

// --- Integer LE helpers ---

function encodeUnsignedLe(value: bigint, byteLen: number): Uint8Array {
  const max = 1n << BigInt(byteLen * 8);
  if (value < 0n || value >= max) {
    throw new Error(`Unsigned integer out of range for ${byteLen * 8}-bit type`);
  }
  const out = new Uint8Array(byteLen);
  let v = value;
  for (let i = 0; i < byteLen; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function decodeUnsignedLe(bytes: Uint8Array, offset: number, byteLen: number): bigint {
  if (offset + byteLen > bytes.length) {
    throw new Error(`Truncated ${byteLen}-byte unsigned integer at offset ${offset}`);
  }
  let v = 0n;
  for (let i = byteLen - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[offset + i]);
  }
  return v;
}

function encodeSignedLe(value: bigint, byteLen: number): Uint8Array {
  const bits = BigInt(byteLen * 8);
  const min = -(1n << (bits - 1n));
  const max = (1n << (bits - 1n)) - 1n;
  if (value < min || value > max) {
    throw new Error(`Signed integer out of range for i${bits}`);
  }
  const unsigned = value < 0n ? (1n << bits) + value : value;
  return encodeUnsignedLe(unsigned, byteLen);
}

function decodeSignedLe(bytes: Uint8Array, offset: number, byteLen: number): bigint {
  const bits = BigInt(byteLen * 8);
  const u = decodeUnsignedLe(bytes, offset, byteLen);
  return u >= 1n << (bits - 1n) ? u - (1n << bits) : u;
}

function parseBigIntInput(raw: string | number | bigint): bigint {
  if (typeof raw === "bigint") return raw;
  if (typeof raw === "number") return BigInt(Math.trunc(raw));
  const s = raw.trim();
  if (!s) return 0n;
  return BigInt(s);
}

export interface EncodeFip4Options {
  /**
   * Must ONLY be set true after verifying on-chain that a `fort1...` target is a deployed
   * smart contract (`has_code === true`). User wallets MUST NEVER pass raw `fort1...` into `tag32`/`tag40`.
   */
  allowContractAddressHashForTag32?: boolean;
  /** Target chain ID for verifying `tag40` contract+chain checksums. */
  chainId?: number | bigint;
  /** Target contract `fort1...` address for verifying `tag40` contract+chain checksums. */
  contractAddress?: string;
}

export function encodeFip4Arg(
  rawType: string,
  value: unknown,
  isTrailingZkProof = false,
  options?: EncodeFip4Options
): Uint8Array {
  const type = canonicalizeType(rawType);

  if (type.startsWith("(") && type.endsWith(")")) {
    const elemTypes = splitTupleTypes(type.slice(1, -1));
    const items = Array.isArray(value)
      ? value
      : typeof value === "string"
        ? value.trim().startsWith("[")
          ? JSON.parse(value)
          : value
              .trim()
              .replace(/^\(/, "")
              .replace(/\)$/, "")
              .split(",")
              .map((x) => x.trim())
        : [];
    if (items.length !== elemTypes.length) {
      throw new Error(`Tuple ${type} expects ${elemTypes.length} values (got ${items.length})`);
    }
    return concatBytes(...elemTypes.map((et, idx) => encodeFip4Arg(et, items[idx], false, options)));
  }

  if (type.endsWith("[]")) {
    const elemType = type.slice(0, -2);
    const items = Array.isArray(value)
      ? value
      : typeof value === "string"
        ? value.trim().startsWith("[")
          ? JSON.parse(value)
          : value
              .split(",")
              .map((x) => x.trim())
              .filter(Boolean)
        : [];
    if (items.length > 0xffff) throw new Error("FIP-4 array exceeds u16 length");
    const lenBuf = encodeUnsignedLe(BigInt(items.length), 2);
    return concatBytes(lenBuf, ...items.map((item: unknown) => encodeFip4Arg(elemType, item, false, options)));
  }

  switch (type) {
    case "bool": {
      const b =
        typeof value === "boolean"
          ? value
          : String(value).trim().toLowerCase() === "true" || String(value).trim() === "1";
      return new Uint8Array([b ? 1 : 0]);
    }
    case "u8":
      return encodeUnsignedLe(parseBigIntInput(value as string), 1);
    case "i8":
      return encodeSignedLe(parseBigIntInput(value as string), 1);
    case "u16":
      return encodeUnsignedLe(parseBigIntInput(value as string), 2);
    case "i16":
      return encodeSignedLe(parseBigIntInput(value as string), 2);
    case "u32":
      return encodeUnsignedLe(parseBigIntInput(value as string), 4);
    case "i32":
      return encodeSignedLe(parseBigIntInput(value as string), 4);
    case "u64":
      return encodeUnsignedLe(parseBigIntInput(value as string), 8);
    case "i64":
      return encodeSignedLe(parseBigIntInput(value as string), 8);
    case "uint128":
      return encodeUnsignedLe(parseBigIntInput(value as string), 16);
    case "int128":
      return encodeSignedLe(parseBigIntInput(value as string), 16);
    case "uint256":
      return encodeUnsignedLe(parseBigIntInput(value as string), 32);
    case "int256":
      return encodeSignedLe(parseBigIntInput(value as string), 32);
    case "bytes4": {
      const b = value instanceof Uint8Array ? value : hexToBytes(String(value ?? ""));
      if (b.length !== 4) throw new Error(`bytes4 requires 4 bytes (got ${b.length})`);
      return b;
    }
    case "bytes32": {
      const s = String(value ?? "").trim();
      const b = value instanceof Uint8Array ? value : hexToBytes(s);
      if (b.length !== 32) throw new Error(`bytes32 requires 32 bytes (got ${b.length})`);
      return b;
    }
    case "tag32": {
      if (value instanceof Uint8Array) {
        if (value.length !== 32) throw new Error("tag32 requires 32 bytes");
        return value;
      }
      const s = String(value ?? "").trim();
      if (s.toLowerCase().startsWith(`${FORT_HRP}1`)) {
        if (options?.allowContractAddressHashForTag32) {
          return decodeFortAddress(s);
        }
        throw new Error(
          "tag32 MUST be a contract-scoped 32-byte hex tag (0x + 64 hex), NOT a user fort1... address. Passing a raw user fort1... address hash into tag32 permanently burns tokens!"
        );
      }
      const b = hexToBytes(s);
      if (b.length !== 32) {
        throw new Error(`tag32 requires a 32-byte (64-hex) contract-scoped tag (got ${b.length} bytes)`);
      }
      return b;
    }
    case "tag40": {
      const hasContext = options?.chainId !== undefined && Boolean(options?.contractAddress);
      if (value instanceof Uint8Array) {
        if (value.length !== TAG40_BYTE_LEN) throw new Error("tag40 requires 40 bytes");
        if (hasContext && !verifyTag40(value, options!.chainId!, options!.contractAddress!)) {
          throw new Error("tag40 checksum mismatch for target contract and chain");
        }
        return value;
      }
      const s = String(value ?? "").trim();
      if (/^ft1/i.test(s)) {
        if (hasContext) {
          return decodeTag40Base36(s, options!.chainId!, options!.contractAddress!);
        }
        const raw = decodeTag40Base36Unchecked(s);
        let rawNonZero = 0;
        let cksumNonZero = 0;
        for (let i = 0; i < 32; i++) rawNonZero |= raw[i];
        for (let i = 32; i < 40; i++) cksumNonZero |= raw[i];
        if (rawNonZero === 0 && cksumNonZero !== 0) {
          throw new Error("Malformed zero tag40 with non-zero checksum");
        }
        return raw;
      }
      if (s.toLowerCase().startsWith(`${FORT_HRP}1`)) {
        if (options?.allowContractAddressHashForTag32 && hasContext) {
          return deriveTag40(decodeFortAddress(s), options!.chainId!, options!.contractAddress!);
        }
        throw new Error(
          "tag40 MUST be a contract-and-chain-bound 65-char ft1... Base36 tag (from Honeypot), NOT a user fort1... address. Passing a raw user fort1... address burns tokens permanently!"
        );
      }
      const b = hexToBytes(s);
      if (b.length === TAG40_BYTE_LEN) {
        if (hasContext && !verifyTag40(b, options!.chainId!, options!.contractAddress!)) {
          throw new Error("tag40 hex checksum mismatch for target contract and chain");
        }
        return b;
      }
      throw new Error(
        `tag40 requires a 65-char ft1... Base36 tag (or 40-byte verified hex tag40, got ${b.length} bytes)`
      );
    }
    case "bytes40": {
      const hasContext = options?.chainId !== undefined && Boolean(options?.contractAddress);
      if (value instanceof Uint8Array) {
        if (value.length !== TAG40_BYTE_LEN) throw new Error("bytes40 requires 40 bytes");
        return value;
      }
      const s = String(value ?? "").trim();
      if (/^ft1/i.test(s)) {
        return hasContext
          ? decodeTag40Base36(s, options!.chainId!, options!.contractAddress!)
          : decodeTag40Base36Unchecked(s);
      }
      const b = hexToBytes(s);
      if (b.length !== TAG40_BYTE_LEN) {
        throw new Error(`bytes40 requires 40 bytes or ft1... tag40 (got ${b.length} bytes)`);
      }
      return b;
    }
    case "address": {
      if (value instanceof Uint8Array) {
        if (value.length !== 32) throw new Error("address requires 32 bytes");
        return value;
      }
      return decodeFortAddress(String(value ?? ""));
    }
    case "string": {
      const b = te.encode(String(value ?? ""));
      if (b.length > 0xffff) throw new Error("FIP-4 string exceeds u16 length");
      return concatBytes(encodeUnsignedLe(BigInt(b.length), 2), b);
    }
    case "bytes": {
      const b = value instanceof Uint8Array ? value : hexToBytes(String(value ?? ""));
      if (isTrailingZkProof) {
        if (b.length > 262_144) throw new Error("L2 zkProof exceeds 262,144-byte cap");
        return concatBytes(encodeUnsignedLe(BigInt(b.length), 4), b);
      }
      if (b.length > 0xffff) throw new Error("FIP-4 bytes exceeds u16 length");
      return concatBytes(encodeUnsignedLe(BigInt(b.length), 2), b);
    }
    default: {
      const fixedBytes = /^bytes([1-9]|[12][0-9]|3[0-2])$/.exec(type);
      if (fixedBytes) {
        const expected = Number(fixedBytes[1]);
        const b = value instanceof Uint8Array ? value : hexToBytes(String(value ?? ""));
        if (b.length !== expected) throw new Error(`${type} requires ${expected} bytes (got ${b.length})`);
        return b;
      }
      throw new Error(`Unsupported FIP-4 type: ${rawType}`);
    }
  }
}

export function decodeFip4Value(
  rawType: string,
  bytes: Uint8Array,
  offset = 0,
  isTrailingZkProof = false
): { value: unknown; formatted: string; nextOffset: number } {
  const type = canonicalizeType(rawType);

  if (type.startsWith("(") && type.endsWith(")")) {
    const elemTypes = splitTupleTypes(type.slice(1, -1));
    let cur = offset;
    const vals: unknown[] = [];
    const fmts: string[] = [];
    for (const et of elemTypes) {
      const r = decodeFip4Value(et, bytes, cur);
      vals.push(r.value);
      fmts.push(r.formatted);
      cur = r.nextOffset;
    }
    return { value: vals, formatted: `(${fmts.join(", ")})`, nextOffset: cur };
  }

  if (type.endsWith("[]")) {
    const elemType = type.slice(0, -2);
    const count = Number(decodeUnsignedLe(bytes, offset, 2));
    let cur = offset + 2;
    const vals: unknown[] = [];
    const fmts: string[] = [];
    for (let i = 0; i < count; i++) {
      const r = decodeFip4Value(elemType, bytes, cur);
      vals.push(r.value);
      fmts.push(r.formatted);
      cur = r.nextOffset;
    }
    return { value: vals, formatted: `[${fmts.join(", ")}]`, nextOffset: cur };
  }

  switch (type) {
    case "bool": {
      if (offset + 1 > bytes.length) throw new Error("Truncated bool");
      const v = bytes[offset] !== 0;
      return { value: v, formatted: v ? "true" : "false", nextOffset: offset + 1 };
    }
    case "u8":
    case "u16":
    case "u32":
    case "u64":
    case "uint128":
    case "uint256": {
      const sz =
        type === "u8" ? 1 : type === "u16" ? 2 : type === "u32" ? 4 : type === "u64" ? 8 : type === "uint128" ? 16 : 32;
      const v = decodeUnsignedLe(bytes, offset, sz);
      return { value: v, formatted: v.toString(), nextOffset: offset + sz };
    }
    case "i8":
    case "i16":
    case "i32":
    case "i64":
    case "int128":
    case "int256": {
      const sz =
        type === "i8" ? 1 : type === "i16" ? 2 : type === "i32" ? 4 : type === "i64" ? 8 : type === "int128" ? 16 : 32;
      const v = decodeSignedLe(bytes, offset, sz);
      return { value: v, formatted: v.toString(), nextOffset: offset + sz };
    }
    case "bytes4": {
      if (offset + 4 > bytes.length) throw new Error("Truncated bytes4");
      const hex = bytesToHex(bytes.slice(offset, offset + 4), true);
      return { value: hex, formatted: hex, nextOffset: offset + 4 };
    }
    case "bytes32":
    case "tag32": {
      if (offset + 32 > bytes.length) throw new Error(`Truncated ${type}`);
      const hex = bytesToHex(bytes.slice(offset, offset + 32), true);
      return { value: hex, formatted: hex, nextOffset: offset + 32 };
    }
    case "tag40": {
      if (offset + TAG40_BYTE_LEN > bytes.length) throw new Error("Truncated tag40");
      const slice = bytes.slice(offset, offset + TAG40_BYTE_LEN);
      let rawNonZero = 0;
      let cksumNonZero = 0;
      for (let i = 0; i < 32; i++) rawNonZero |= slice[i];
      for (let i = 32; i < 40; i++) cksumNonZero |= slice[i];
      if (rawNonZero === 0 && cksumNonZero !== 0) {
        throw new Error("Malformed zero tag40 with non-zero checksum");
      }
      const b36 = encodeTag40Base36(slice);
      return { value: b36, formatted: b36, nextOffset: offset + TAG40_BYTE_LEN };
    }
    case "bytes40": {
      if (offset + TAG40_BYTE_LEN > bytes.length) throw new Error("Truncated bytes40");
      const hex = bytesToHex(bytes.slice(offset, offset + TAG40_BYTE_LEN), true);
      return { value: hex, formatted: hex, nextOffset: offset + TAG40_BYTE_LEN };
    }
    case "address": {
      if (offset + 32 > bytes.length) throw new Error("Truncated address");
      const addr = encodeFortAddress(bytes.slice(offset, offset + 32));
      return { value: addr, formatted: addr, nextOffset: offset + 32 };
    }
    case "string": {
      const len = Number(decodeUnsignedLe(bytes, offset, 2));
      const start = offset + 2;
      if (start + len > bytes.length) throw new Error("Truncated string");
      const str = td.decode(bytes.slice(start, start + len));
      return { value: str, formatted: str, nextOffset: start + len };
    }
    case "bytes": {
      const lenSize = isTrailingZkProof ? 4 : 2;
      const len = Number(decodeUnsignedLe(bytes, offset, lenSize));
      const start = offset + lenSize;
      if (start + len > bytes.length) throw new Error("Truncated bytes");
      const hex = bytesToHex(bytes.slice(start, start + len), true);
      return { value: hex, formatted: hex, nextOffset: start + len };
    }
    default: {
      const fixedBytes = /^bytes([1-9]|[12][0-9]|3[0-2])$/.exec(type);
      if (fixedBytes) {
        const expected = Number(fixedBytes[1]);
        if (offset + expected > bytes.length) throw new Error(`Truncated ${type}`);
        const hex = bytesToHex(bytes.slice(offset, offset + expected), true);
        return { value: hex, formatted: hex, nextOffset: offset + expected };
      }
      throw new Error(`Unsupported FIP-4 return type: ${rawType}`);
    }
  }
}

export interface AbiParam {
  name: string;
  type: string;
  private?: boolean;
}

export interface AbiMethod {
  name: string;
  mutability: "view" | "nonpayable" | "payable" | "shielded";
  inputs: AbiParam[];
  outputs: AbiParam[];
  signature?: string;
  selector?: string;
  l2CircuitId?: string;
  description?: string;
}

export function methodCanonicalSignature(method: AbiMethod): string {
  const isShielded = method.mutability === "shielded";
  if (!isShielded && method.inputs.some((i) => i.private === true)) {
    throw new Error(`Non-shielded method "${method.name}" cannot mark inputs as private`);
  }
  const publicInputs = method.inputs.filter((i) => !i.private);
  const publicTypes = publicInputs.map((i) => {
    const parsed = parseCanonicalFip4Type(i.type);
    if (!parsed) throw new Error(`Invalid FIP-4 input type "${i.type}" on ${method.name}`);
    return parsed;
  });
  const expectedDirect = `${method.name}(${publicTypes.join(",")})`;
  const expectedWithProof = isShielded
    ? `${method.name}(${[...publicTypes, "bytes"].join(",")})`
    : expectedDirect;

  if (method.signature && method.signature.trim() !== "") {
    const canonSig = canonicalizeSignature(method.signature);
    if (canonSig !== expectedDirect && !(isShielded && canonSig === expectedWithProof)) {
      throw new Error(
        `ABI signature spoofing detected for ${method.name}: declared "${canonSig}" does not match "${expectedDirect}"`
      );
    }
    return canonSig;
  }
  const lastPublic = publicInputs.at(-1);
  const hasExplicitProofArg =
    lastPublic?.type === "bytes" && /proof/i.test(lastPublic.name || "");
  return isShielded && !hasExplicitProofArg ? expectedWithProof : expectedDirect;
}

export function encodeMethodCall(
  method: AbiMethod,
  argValues: unknown[],
  options?: EncodeFip4Options
): Uint8Array {
  const sig = methodCanonicalSignature(method);
  const sel = fip4Selector(sig);
  if (method.selector) {
    const declared = `0x${method.selector.trim().replace(/^0x/i, "").toLowerCase()}`;
    const expected = bytesToHex(sel, true);
    if (declared !== expected) {
      throw new Error(
        `ABI selector mismatch for ${sig}: declared ${declared} != SHA3-256 selector ${expected}`
      );
    }
  }
  const publicInputs = method.inputs.filter((i) => !i.private);
  const encodedArgs = publicInputs.map((inp, idx) =>
    encodeFip4Arg(
      inp.type,
      argValues[idx],
      method.mutability === "shielded" && idx === publicInputs.length - 1 && inp.type === "bytes",
      options
    )
  );
  return concatBytes(sel, ...encodedArgs);
}

export function decodeMethodOutputs(
  method: AbiMethod,
  outputHex: string
): Array<{ name: string; type: string; value: unknown; formatted: string }> {
  const bytes = hexToBytes(outputHex);
  if (method.outputs.length === 0) return [];
  let offset = 0;
  return method.outputs.map((out, idx) => {
    const res = decodeFip4Value(out.type, bytes, offset);
    offset = res.nextOffset;
    return {
      name: out.name || `out_${idx}`,
      type: out.type,
      value: res.value,
      formatted: res.formatted,
    };
  });
}

// --- forlica-slots-v1 Mapping Slot Helper (STORAGE-SLOTS.md) ---

/** Encodes a 32-byte big-endian word for `solid:chain-state/slots` base slot index. */
export function encodeSlotWordBe(slotIndex: bigint | number): Uint8Array {
  let v = BigInt(slotIndex);
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Computes `mapping-slot(K, P) = keccak256(K || P)` per STORAGE-SLOTS.md.
 * `keyType`: `"tag40" | "tag32" | "fort1" | "bytes32" | "uint256"`.
 * Note: Forlica `mapping(tag40 => ...)` stores keys by their 32-byte raw tag (`tag40[0..32]`).
 */
export function computeMappingSlotKey(
  parentSlotHexOrIndex: string | number | bigint,
  keyInput: string,
  keyType: "tag40" | "tag32" | "fort1" | "bytes32" | "uint256" = "tag40"
): string {
  let parentWord: Uint8Array;
  if (typeof parentSlotHexOrIndex === "string" && parentSlotHexOrIndex.trim().startsWith("0x")) {
    const raw = hexToBytes(parentSlotHexOrIndex);
    parentWord = new Uint8Array(32);
    parentWord.set(raw, 32 - raw.length);
  } else {
    parentWord = encodeSlotWordBe(BigInt(parentSlotHexOrIndex));
  }

  let keyWord: Uint8Array;
  const trimmedKey = keyInput.trim();
  if (keyType === "uint256") {
    keyWord = encodeSlotWordBe(BigInt(trimmedKey || "0"));
  } else if (keyType === "tag40" || /^ft1/i.test(trimmedKey)) {
    if (/^ft1/i.test(trimmedKey)) {
      keyWord = decodeTag40Base36Unchecked(trimmedKey).slice(0, 32);
    } else {
      const raw = hexToBytes(trimmedKey);
      if (raw.length === 40) {
        keyWord = raw.slice(0, 32);
      } else if (raw.length <= 32) {
        keyWord = new Uint8Array(32);
        keyWord.set(raw, 32 - raw.length);
      } else {
        throw new Error("tag40 mapping key must be ft1... Base36, 40-byte hex, or 32-byte raw hex");
      }
    }
  } else if (keyType === "fort1" || trimmedKey.toLowerCase().startsWith("fort1")) {
    keyWord = decodeFortAddress(trimmedKey);
  } else {
    const raw = hexToBytes(trimmedKey);
    if (raw.length > 32) throw new Error("Mapping key exceeds 32 bytes");
    keyWord = new Uint8Array(32);
    keyWord.set(raw, 32 - raw.length);
  }

  return bytesToHex(keccak_256(concatBytes(keyWord, parentWord)), true);
}

/** Computes legacy KV FRC-20 balance key: `b:<tag32_32bytes>` in hex. */
export function computeLegacyBalanceKeyHex(tag32OrAddr: string): string {
  const tagBytes = decodeFortAddress(tag32OrAddr);
  return bytesToHex(concatBytes(te.encode("b:"), tagBytes), false);
}

// --- Human-Readable Unit Formatting ---

export function formatUnits(
  raw: bigint | string | number,
  decimals = FORT_DECIMALS,
  maxFrac = 6
): string {
  const val = typeof raw === "bigint" ? raw : BigInt(String(raw || "0").trim());
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const frac = abs % base;
  const wholeFormatted = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const sign = neg ? "-" : "";
  if (decimals === 0 || frac === 0n || maxFrac === 0) return `${sign}${wholeFormatted}`;
  const fracStr = frac
    .toString()
    .padStart(decimals, "0")
    .slice(0, maxFrac)
    .replace(/0+$/, "");
  return fracStr ? `${sign}${wholeFormatted}.${fracStr}` : `${sign}${wholeFormatted}`;
}

export function formatCompactFort(raw: bigint | string | number): string {
  const val = typeof raw === "bigint" ? raw : BigInt(String(raw || "0").trim());
  const fort = Number(val / 10n ** 14n) / 10_000;
  if (fort >= 1_000_000) return `${(fort / 1_000_000).toFixed(2)}M`;
  if (fort >= 1_000) return `${(fort / 1_000).toFixed(2)}K`;
  return formatUnits(val, FORT_DECIMALS, 4);
}

export function parseUnits(input: string, decimals = FORT_DECIMALS): bigint {
  const clean = input.trim();
  if (clean.includes(",")) {
    throw new Error("Commas are disallowed in token amounts; use digits and optional '.'");
  }
  if (!/^\d+(\.\d+)?$/.test(clean)) {
    throw new Error("Enter a valid non-negative decimal number");
  }
  const [w, f = ""] = clean.split(".");
  if (f.length > decimals) {
    throw new Error(`Maximum ${decimals} decimal places allowed`);
  }
  return BigInt(w) * 10n ** BigInt(decimals) + BigInt(f.padEnd(decimals, "0") || "0");
}

export function shortenHash(hash: string | null | undefined, start = 8, end = 6): string {
  if (!hash) return "—";
  if (hash.length <= start + end + 3) return hash;
  return `${hash.slice(0, start)}…${hash.slice(-end)}`;
}

export function formatRelativeTime(timestampMs: number, nowMs: number = Date.now()): string {
  if (!timestampMs) return "—";
  const diffSec = Math.max(0, Math.floor((nowMs - timestampMs) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ${diffSec % 60}s ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ${diffMin % 60}m ago`;
  const diffDays = Math.floor(diffHr / 24);
  return `${diffDays}d ago`;
}
