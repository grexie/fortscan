/**
 * @fortscan/fort-wallet-rpc
 *
 * Canonical TypeScript interfaces & Zod schemas for Fortscan's origin-isolated
 * Wallet View Oracle (read-only viewing_dk) and Contract Write Bridge (per-tx
 * user-confirmed spend_sk) with Honeypot (https://honeypot.grexie.com).
 *
 * CRITICAL SECURITY INVARIANT:
 * Neither `viewing_dk` nor `spend_sk` — NOR decrypted plaintext per-transaction values,
 * balances, directions, memos, or per-note `blinding` / `shared_secret` — may EVER leave
 * the isolated wallet origin (`https://honeypot.grexie.com`) or enter Fortscan JS memory (`EXPLORER-006`).
 * Plaintext decrypted amounts, directions, memos, and balances are rendered strictly inside
 * the isolated Honeypot wallet origin window; the explorer origin receives ONLY non-sensitive
 * match/summary flags and optional opaque wallet-encrypted blobs.
 */

import { sha3_256 } from "@noble/hashes/sha3";
import { z } from "zod";

export const FORTSCAN_BRIDGE_PROTOCOL = "fortitude-wallet-bridge-v1" as const;
export const DEFAULT_VIEW_TTL_SECONDS = 1800; // 30 minutes
export const MAX_VIEW_TTL_SECONDS = 14400; // 4 hours hard ceiling
export const DEFAULT_WRITE_TTL_SECONDS = 900; // 15 minutes (`INTERCHAIN-002`)
export const MAX_WRITE_TTL_SECONDS = 3600; // 1 hour hard ceiling
export const MAX_NOTES_PER_DECRYPT_REQUEST = 64;

// Single canonical Honeypot wallet origin (EXPLORER-006)
export const ALLOWED_WALLET_ORIGINS = [
  "https://honeypot.grexie.com",
] as const;

const te = new TextEncoder();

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
  const m = t.match(/^bytes(\d+)$/);
  if (m) {
    const n = Number(m[1]);
    return n >= 1 && n <= 32;
  }
  return false;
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

export function parseCanonicalFip4Type(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;

  // Strip repeatable array suffixes (`[]` or `[N]`) from the right without truncating multi-dim arrays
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
    // Ensure opening '(' matches the VERY LAST ')' (reject `(tag32) SPOOFED` or `(u8)(u8)`)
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
    const canonElems: string[] = [];
    for (const el of elems) {
      const c = parseCanonicalFip4Type(el);
      if (!c) return null;
      canonElems.push(c);
    }
    return `(${canonElems.join(",")})${suffixStr}`;
  }

  // Primitive/alias token must contain zero whitespace or punctuation (`FORTSCAN-002`)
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

export function parseCanonicalFip4Signature(sig: string): string | null {
  if (typeof sig !== "string") return null;
  const trimmed = sig.trim();
  if (!trimmed || trimmed.length > 256) return null;
  const open = trimmed.indexOf("(");
  if (open <= 0 || !trimmed.endsWith(")")) return null;
  const name = trimmed.slice(0, open);
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return null;

  // Verify the opening '(' matches the VERY LAST ')' with balanced depth throughout!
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

export function canonicalizeFip4Signature(sig: string): string {
  const parsed = parseCanonicalFip4Signature(sig);
  if (!parsed) {
    throw new Error(`Invalid FIP-4 signature: "${sig.slice(0, 64)}"`);
  }
  return parsed;
}

export function computeFip4SelectorHex(signature: string): string {
  const canon = canonicalizeFip4Signature(signature);
  if (canon === "init" || canon.startsWith("init(")) {
    return "0x00000000";
  }
  const digest = sha3_256(te.encode(canon)).slice(0, 4);
  let out = "0x";
  for (let i = 0; i < 4; i++) {
    out += digest[i].toString(16).padStart(2, "0");
  }
  return out;
}

export interface DecodedFip4Arg {
  index: number;
  type: string;
  value: string | boolean | unknown[];
  formatted: string;
}

const tdStrict = new TextDecoder("utf-8", { fatal: true });

function hexToBytesStrict(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hex calldata");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHexPrefixed(bytes: Uint8Array): string {
  let out = "0x";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

const TAG40_BASE36_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz";

function encodeTag40Base36Bytes(tag40: Uint8Array): string {
  if (tag40.length !== 40) throw new Error(`tag40 must be 40 bytes (got ${tag40.length})`);
  // Reject malformed zero sentinel `[0; 32] || nonzero`
  let rawNonZero = 0;
  for (let i = 0; i < 32; i++) rawNonZero |= tag40[i];
  if (rawNonZero === 0) {
    let cksumNonZero = 0;
    for (let i = 32; i < 40; i++) cksumNonZero |= tag40[i];
    if (cksumNonZero !== 0) {
      throw new Error("Malformed zero tag40 with non-zero checksum");
    }
  }
  const buf = new Uint8Array(tag40);
  const digits = new Array<string>(62);
  for (let pos = 61; pos >= 0; pos--) {
    let rem = 0;
    for (let i = 0; i < 40; i++) {
      const acc = (rem << 8) | buf[i];
      buf[i] = Math.floor(acc / 36);
      rem = acc % 36;
    }
    digits[pos] = TAG40_BASE36_ALPHABET[rem];
  }
  return `ft1${digits.join("")}`;
}

function readUnsignedLe(bytes: Uint8Array, offset: number, byteLen: number): bigint {
  if (offset + byteLen > bytes.length) {
    throw new Error(`Truncated ${byteLen}-byte unsigned integer at offset ${offset}`);
  }
  let v = 0n;
  for (let i = byteLen - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[offset + i]);
  }
  return v;
}

function readSignedLe(bytes: Uint8Array, offset: number, byteLen: number): bigint {
  const bits = BigInt(byteLen * 8);
  const u = readUnsignedLe(bytes, offset, byteLen);
  return u >= 1n << (bits - 1n) ? u - (1n << bits) : u;
}

function decodeFip4ArgAt(
  canonType: string,
  bytes: Uint8Array,
  offset: number
): { value: string | boolean | unknown[]; formatted: string; nextOffset: number } {
  if (canonType.endsWith("]")) {
    const open = canonType.lastIndexOf("[");
    if (open < 0) throw new Error(`Invalid array type ${canonType}`);
    const elemType = canonType.slice(0, open);
    const dimStr = canonType.slice(open + 1, -1);
    let count: number;
    let cur: number;
    if (dimStr === "") {
      count = Number(readUnsignedLe(bytes, offset, 2));
      cur = offset + 2;
      if (count > bytes.length - cur) {
        throw new Error(`Dynamic array length ${count} exceeds remaining calldata`);
      }
    } else {
      count = Number(dimStr);
      cur = offset;
    }
    const vals: unknown[] = [];
    const fmts: string[] = [];
    for (let i = 0; i < count; i++) {
      const dec = decodeFip4ArgAt(elemType, bytes, cur);
      vals.push(dec.value);
      fmts.push(dec.formatted);
      cur = dec.nextOffset;
    }
    return { value: vals, formatted: `[${fmts.join(", ")}]`, nextOffset: cur };
  }

  if (canonType.startsWith("(") && canonType.endsWith(")")) {
    const parts = splitTopLevelCommasStrict(canonType.slice(1, -1));
    if (!parts) throw new Error(`Invalid tuple type ${canonType}`);
    let cur = offset;
    const vals: unknown[] = [];
    const fmts: string[] = [];
    for (const part of parts) {
      const dec = decodeFip4ArgAt(part, bytes, cur);
      vals.push(dec.value);
      fmts.push(dec.formatted);
      cur = dec.nextOffset;
    }
    return { value: vals, formatted: `(${fmts.join(", ")})`, nextOffset: cur };
  }

  switch (canonType) {
    case "bool": {
      if (offset + 1 > bytes.length) throw new Error("Truncated bool");
      const raw = bytes[offset];
      if (raw !== 0 && raw !== 1) {
        throw new Error(`Invalid bool byte 0x${raw.toString(16)}`);
      }
      const v = raw === 1;
      return { value: v, formatted: v ? "true" : "false", nextOffset: offset + 1 };
    }
    case "u8":
    case "u16":
    case "u32":
    case "u64":
    case "uint128":
    case "uint256": {
      const sz =
        canonType === "u8"
          ? 1
          : canonType === "u16"
            ? 2
            : canonType === "u32"
              ? 4
              : canonType === "u64"
                ? 8
                : canonType === "uint128"
                  ? 16
                  : 32;
      const v = readUnsignedLe(bytes, offset, sz).toString();
      return { value: v, formatted: v, nextOffset: offset + sz };
    }
    case "i8":
    case "i16":
    case "i32":
    case "i64":
    case "int128":
    case "int256": {
      const sz =
        canonType === "i8"
          ? 1
          : canonType === "i16"
            ? 2
            : canonType === "i32"
              ? 4
              : canonType === "i64"
                ? 8
                : canonType === "int128"
                  ? 16
                  : 32;
      const v = readSignedLe(bytes, offset, sz).toString();
      return { value: v, formatted: v, nextOffset: offset + sz };
    }
    case "bytes32":
    case "tag32":
    case "address": {
      if (offset + 32 > bytes.length) throw new Error(`Truncated ${canonType}`);
      const h = bytesToHexPrefixed(bytes.subarray(offset, offset + 32));
      return { value: h, formatted: h, nextOffset: offset + 32 };
    }
    case "tag40": {
      if (offset + 40 > bytes.length) throw new Error("Truncated tag40");
      const b36 = encodeTag40Base36Bytes(bytes.subarray(offset, offset + 40));
      return { value: b36, formatted: b36, nextOffset: offset + 40 };
    }
    case "bytes40": {
      if (offset + 40 > bytes.length) throw new Error("Truncated bytes40");
      const h = bytesToHexPrefixed(bytes.subarray(offset, offset + 40));
      return { value: h, formatted: h, nextOffset: offset + 40 };
    }
    case "string": {
      const len = Number(readUnsignedLe(bytes, offset, 2));
      const start = offset + 2;
      if (start + len > bytes.length) throw new Error("Truncated string");
      const str = tdStrict.decode(bytes.subarray(start, start + len));
      return { value: str, formatted: str, nextOffset: start + len };
    }
    case "bytes": {
      const len = Number(readUnsignedLe(bytes, offset, 2));
      const start = offset + 2;
      if (start + len > bytes.length) throw new Error("Truncated bytes");
      const h = bytesToHexPrefixed(bytes.subarray(start, start + len));
      return { value: h, formatted: h, nextOffset: start + len };
    }
    default: {
      const m = /^bytes([1-9]|[12][0-9]|3[0-2])$/.exec(canonType);
      if (m) {
        const sz = Number(m[1]);
        if (offset + sz > bytes.length) throw new Error(`Truncated ${canonType}`);
        const h = bytesToHexPrefixed(bytes.subarray(offset, offset + sz));
        return { value: h, formatted: h, nextOffset: offset + sz };
      }
      throw new Error(`Unsupported FIP-4 argument type: ${canonType}`);
    }
  }
}

/**
 * Locally decodes FIP-4 `calldataHex` strictly against `methodSignature`, rejecting any
 * truncated, extra-byte, or malformed argument encoding (`INTERCHAIN-002`).
 */
export function decodeFip4CalldataArgs(
  methodSignature: string,
  calldataHex: string
): DecodedFip4Arg[] {
  const canon = parseCanonicalFip4Signature(methodSignature);
  if (!canon || methodSignature !== canon) {
    throw new Error(`Invalid canonical methodSignature: "${methodSignature}"`);
  }
  const bytes = hexToBytesStrict(calldataHex);
  const open = canon.indexOf("(");
  const inner = canon.slice(open + 1, -1);
  if (inner === "") {
    if (bytes.length !== 0) {
      throw new Error(`Zero-argument method "${canon}" received ${bytes.length} non-empty calldata bytes`);
    }
    return [];
  }
  const argTypes = splitTopLevelCommasStrict(inner);
  if (!argTypes) {
    throw new Error(`Failed to parse argument types from "${canon}"`);
  }
  const out: DecodedFip4Arg[] = [];
  let offset = 0;
  for (let idx = 0; idx < argTypes.length; idx++) {
    const ty = argTypes[idx];
    const dec = decodeFip4ArgAt(ty, bytes, offset);
    out.push({
      index: idx,
      type: ty,
      value: dec.value,
      formatted: dec.formatted,
    });
    offset = dec.nextOffset;
  }
  if (offset !== bytes.length) {
    throw new Error(
      `calldataHex byte length mismatch for "${canon}": consumed ${offset} bytes, got ${bytes.length} bytes`
    );
  }
  return out;
}

const hexRe = (byteLen?: number) =>
  byteLen !== undefined
    ? new RegExp(`^(0x)?[0-9a-fA-F]{${byteLen * 2}}$`)
    : /^(0x)?([0-9a-fA-F]{2})*$/;

export const FortAddressSchema = z
  .string()
  .regex(/^fort1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{50,80}$/, "invalid fort1 Bech32m address");

export const Hex32Schema = z.string().regex(hexRe(32), "expected 32-byte hex");
export const Hex4Schema = z.string().regex(hexRe(4), "expected 4-byte hex");
export const HexDynamicSchema = z.string().regex(hexRe(), "expected even-length hex");

export const EncryptedNoteWireSchema = z.object({
  outputIndex: z.number().int().min(0),
  kemAlg: z.number().int().optional(),
  kemCiphertextHex: z.string().regex(hexRe(1568), "expected 1,568-byte ML-KEM-1024 ciphertext"),
  ephemeralTagHex: z.string().regex(hexRe(4), "expected 4-byte ephemeral tag"),
  ciphertextHex: z.string().regex(hexRe(144), "expected 144-byte SHAKE256-CTR payload"),
  macHex: z.string().regex(hexRe(32), "expected 32-byte SHA3-256 MAC"),
  commitmentHex: Hex32Schema.optional(),
});

export interface EncryptedNoteWire {
  outputIndex: number;
  kemAlg?: number; // 2 = ML-KEM-1024 (FIP-118)
  kemCiphertextHex: string; // 1,568 bytes ML-KEM-1024 ciphertext
  ephemeralTagHex: string; // 4 bytes per-tx ephemeral tag
  ciphertextHex: string; // 144 bytes SHAKE256-CTR payload
  macHex: string; // 32 bytes SHA3-256 MAC
  commitmentHex?: string;
}

// --- 1. READ-ONLY VIEW ORACLE (viewing_dk only; zero spend_sk access) ---

export const ConnectViewSessionParamsSchema = z.object({
  chainId: z.number().int().refine((id) => id === 4314 || id === 4134, {
    message: "supported Fortitude chainId: 4314 (Maranaia Testnet) or 4134 (Mainnet)",
  }),
  ttlSeconds: z
    .number()
    .int()
    .min(60)
    .max(MAX_VIEW_TTL_SECONDS)
    .optional(),
  scope: z
    .object({
      minBlockHeight: z.number().int().min(0).optional(),
      maxBlockHeight: z.number().int().min(0).optional(),
      contractAddresses: z.array(FortAddressSchema).max(64).optional(),
    })
    .optional(),
});

export interface ConnectViewSessionParams {
  chainId: number; // 4314 (Maranaia Testnet) | 4134 (Mainnet)
  ttlSeconds?: number; // Default 1800 (30m), hard max 14400 (4h)
  scope?: { minBlockHeight?: number; maxBlockHeight?: number; contractAddresses?: string[] };
}

export const ViewSessionGrantSchema = z.object({
  sessionId: z.string().min(8).max(128),
  chainId: z.number().int(),
  walletLabel: z.string().min(1).max(64),
  expiresAtMs: z.number().int().positive(),
  maxNotesPerRequest: z.number().int().min(1).max(MAX_NOTES_PER_DECRYPT_REQUEST),
  capabilities: z.tuple([
    z.literal("decrypt_notes"),
    z.literal("decrypt_contract_activity"),
    z.literal("export_audit_receipt"),
  ]),
});

export interface ViewSessionGrant {
  sessionId: string;
  chainId: number;
  walletLabel: string;
  expiresAtMs: number;
  maxNotesPerRequest: number; // Enforced by wallet (default 64)
  capabilities: ["decrypt_notes", "decrypt_contract_activity", "export_audit_receipt"];
}

export const DecryptNotesParamsSchema = z.object({
  sessionId: z.string().min(8).max(128),
  txHash: Hex32Schema,
  blockHeight: z.number().int().min(0),
  notes: z.array(EncryptedNoteWireSchema).min(1).max(MAX_NOTES_PER_DECRYPT_REQUEST),
});

export interface DecryptNotesParams {
  sessionId: string;
  txHash: string;
  blockHeight: number;
  notes: EncryptedNoteWire[];
}

/**
 * Explorer-side redacted response for `fort_decryptNotes` (`EXPLORER-006`).
 * Strictly rejects plaintext `valueBaseUnits`, `direction`, `memoUtf8`, `assetIdHex`,
 * `blinding`, `shared_secret`, `viewing_dk`, and `spend_sk` — plaintext values and
 * directions are rendered strictly inside the isolated Honeypot wallet origin.
 */
export const DecryptedNoteViewSchema = z
  .object({
    outputIndex: z.number().int().min(0),
    matched: z.boolean(),
    renderedInWalletOrigin: z.literal(true),
    leafIndex: z.number().int().min(0).optional(),
    opaqueWalletBlobHex: HexDynamicSchema.optional(),
  })
  .strict();

export interface DecryptedNoteView {
  outputIndex: number;
  matched: boolean;
  renderedInWalletOrigin: true;
  leafIndex?: number;
  opaqueWalletBlobHex?: string;
}

/**
 * Wallet-origin internal plaintext representation rendered ONLY inside `https://honeypot.grexie.com`.
 * MUST NEVER be serialized across `MessageChannel` to the explorer origin!
 */
export interface WalletInternalDecryptedNote {
  outputIndex: number;
  matched: boolean;
  valueBaseUnits?: string;
  assetIdHex?: string;
  memoUtf8?: string;
  direction?: "in" | "change" | "self";
  leafIndex?: number;
  opaqueWalletBlobHex?: string;
}

/** Strips all plaintext values, directions, memos, assets, and secrets before crossing to explorer origin. */
export function redactNoteViewForExplorer(
  note: WalletInternalDecryptedNote | Record<string, unknown>
): DecryptedNoteView {
  const n = note as Record<string, unknown>;
  const out: Record<string, unknown> = {
    outputIndex: n.outputIndex,
    matched: Boolean(n.matched),
    renderedInWalletOrigin: true,
  };
  if (typeof n.leafIndex === "number") {
    out.leafIndex = n.leafIndex;
  }
  if (typeof n.opaqueWalletBlobHex === "string" && n.opaqueWalletBlobHex.length > 0) {
    out.opaqueWalletBlobHex = n.opaqueWalletBlobHex;
  }
  return DecryptedNoteViewSchema.parse(out);
}

export const DecryptContractActivityParamsSchema = z.object({
  sessionId: z.string().min(8).max(128),
  contractAddress: FortAddressSchema,
  standard: z.enum(["FRC-34", "FRC-734", "FRC-3455", "FRC-2634", "FRC-4634"]),
  logs: z
    .array(
      z.object({
        txHash: Hex32Schema,
        blockHeight: z.number().int().min(0),
        logIndex: z.number().int().min(0),
        eventName: z.string().max(128).optional(),
        dataHex: HexDynamicSchema,
      })
    )
    .max(MAX_NOTES_PER_DECRYPT_REQUEST),
});

export interface DecryptContractActivityParams {
  sessionId: string;
  contractAddress: string;
  standard: "FRC-34" | "FRC-734" | "FRC-3455" | "FRC-2634" | "FRC-4634";
  logs: Array<{
    txHash: string;
    blockHeight: number;
    logIndex: number;
    eventName?: string;
    dataHex: string;
  }>;
}

/**
 * Explorer-side redacted response for `fort_decryptContractActivity` (`EXPLORER-006`).
 * Strictly rejects `totalBalanceBaseUnits`, `tokenIdsHex`, per-transaction `items`,
 * `valueBaseUnits`, and `direction` so decrypted shielded balances & activity history
 * NEVER enter the explorer origin.
 */
export const DecryptedContractActivityViewSchema = z
  .object({
    contractAddress: FortAddressSchema,
    standard: z.enum(["FRC-34", "FRC-734", "FRC-3455", "FRC-2634", "FRC-4634"]),
    renderedInWalletOrigin: z.literal(true),
    matchedNotesCount: z.number().int().min(0),
    summaryFlags: z
      .object({
        hasHoldings: z.boolean(),
        hasMatchedActivity: z.boolean(),
      })
      .strict(),
    opaqueWalletBlobHex: HexDynamicSchema.optional(),
  })
  .strict();

export interface DecryptedContractActivityView {
  contractAddress: string;
  standard: "FRC-34" | "FRC-734" | "FRC-3455" | "FRC-2634" | "FRC-4634";
  renderedInWalletOrigin: true;
  matchedNotesCount: number;
  summaryFlags: {
    hasHoldings: boolean;
    hasMatchedActivity: boolean;
  };
  opaqueWalletBlobHex?: string;
}

/**
 * Wallet-origin internal plaintext activity rendered ONLY inside `https://honeypot.grexie.com`.
 * MUST NEVER be sent across `MessageChannel` to the explorer origin!
 */
export interface WalletInternalContractActivity {
  contractAddress: string;
  standard: "FRC-34" | "FRC-734" | "FRC-3455" | "FRC-2634" | "FRC-4634";
  totalBalanceBaseUnits?: string;
  tokenIdsHex?: string[];
  matchedNotesCount: number;
  items: Array<{
    txHash: string;
    blockHeight: number;
    logIndex: number;
    direction: "in" | "out" | "self";
    valueBaseUnits?: string;
    tokenIdHex?: string;
    spent?: boolean;
  }>;
  opaqueWalletBlobHex?: string;
}

/** Strips all plaintext balances, token IDs, and per-tx directions/values before crossing to explorer origin. */
export function redactContractActivityForExplorer(
  activity: WalletInternalContractActivity | Record<string, unknown>
): DecryptedContractActivityView {
  const a = activity as Record<string, unknown>;
  const matchedNotesCount =
    typeof a.matchedNotesCount === "number" && Number.isInteger(a.matchedNotesCount) && a.matchedNotesCount >= 0
      ? a.matchedNotesCount
      : 0;
  const totalBal =
    typeof a.totalBalanceBaseUnits === "string" && /^\d+$/.test(a.totalBalanceBaseUnits)
      ? BigInt(a.totalBalanceBaseUnits)
      : 0n;
  const tokenIds = Array.isArray(a.tokenIdsHex) ? a.tokenIdsHex : [];
  const rawItems = Array.isArray(a.items) ? a.items : [];
  const existingFlags =
    a.summaryFlags && typeof a.summaryFlags === "object"
      ? (a.summaryFlags as Record<string, unknown>)
      : null;
  const hasHoldings =
    typeof existingFlags?.hasHoldings === "boolean"
      ? existingFlags.hasHoldings
      : totalBal > 0n || tokenIds.length > 0;
  const hasMatchedActivity =
    typeof existingFlags?.hasMatchedActivity === "boolean"
      ? existingFlags.hasMatchedActivity
      : matchedNotesCount > 0 || rawItems.length > 0;

  const out: Record<string, unknown> = {
    contractAddress: a.contractAddress,
    standard: a.standard,
    renderedInWalletOrigin: true,
    matchedNotesCount,
    summaryFlags: {
      hasHoldings,
      hasMatchedActivity,
    },
  };
  if (typeof a.opaqueWalletBlobHex === "string" && a.opaqueWalletBlobHex.length > 0) {
    out.opaqueWalletBlobHex = a.opaqueWalletBlobHex;
  }
  return DecryptedContractActivityViewSchema.parse(out);
}

export const ExportAuditReceiptParamsSchema = z.object({
  sessionId: z.string().min(8).max(128),
  txHash: Hex32Schema,
  blockHeight: z.number().int().min(0),
  outputIndex: z.number().int().min(0),
  note: EncryptedNoteWireSchema,
  merklePath: z
    .object({
      leafIndex: z.number().int().min(0),
      rootHex: Hex32Schema,
      siblingsHex: z.array(Hex32Schema).max(64),
    })
    .optional(),
});

export interface ExportAuditReceiptParams {
  sessionId: string;
  txHash: string;
  blockHeight: number;
  outputIndex: number;
  note: EncryptedNoteWire;
  merklePath?: { leafIndex: number; rootHex: string; siblingsHex: string[] };
}

export const AuditReceiptBundleSchema = z.object({
  version: z.literal("fort-audit-receipt-v1"),
  chainId: z.number().int(),
  txHash: Hex32Schema,
  blockHeight: z.number().int().min(0),
  commitmentHex: Hex32Schema,
  valueBaseUnits: z.string().regex(/^\d+$/),
  assetIdHex: Hex32Schema,
  memoUtf8: z.string().max(256),
  blindingHex: Hex32Schema, // Single-note opening only; viewing_dk remains isolated
  merklePath: z.object({
    leafIndex: z.number().int().min(0),
    rootHex: Hex32Schema,
    siblingsHex: z.array(Hex32Schema).max(64),
  }),
});

export interface AuditReceiptBundle {
  version: "fort-audit-receipt-v1";
  chainId: number;
  txHash: string;
  blockHeight: number;
  commitmentHex: string;
  valueBaseUnits: string;
  assetIdHex: string;
  memoUtf8: string;
  blindingHex: string; // Single-note opening only; exported directly from Honeypot origin
  merklePath: { leafIndex: number; rootHex: string; siblingsHex: string[] };
}

/**
 * Explorer-side acknowledgment returned by `fort_exportAuditReceipt` (`EXPLORER-006`).
 * The file download / audit bundle export executes strictly inside the isolated Honeypot
 * wallet origin so `blindingHex`, `valueBaseUnits`, and `memoUtf8` never enter explorer JS.
 */
export const AuditReceiptExportAckSchema = z
  .object({
    exportedInWalletOrigin: z.literal(true),
    txHash: Hex32Schema,
    outputIndex: z.number().int().min(0),
    commitmentHex: Hex32Schema.optional(),
  })
  .strict();

export interface AuditReceiptExportAck {
  exportedInWalletOrigin: true;
  txHash: string;
  outputIndex: number;
  commitmentHex?: string;
}

// --- 2. CONTRACT WRITE BRIDGE (per-tx explicit user confirmation in Honeypot) ---

export const ConnectWriteSessionParamsSchema = z.object({
  chainId: z.number().int().refine((id) => id === 4314 || id === 4134),
  contractAllowlist: z.array(FortAddressSchema).max(32).optional(),
});

export interface ConnectWriteSessionParams {
  chainId: number;
  contractAllowlist?: string[]; // Optional fort1... contracts
}

export const WriteSessionGrantSchema = z
  .object({
    writeSessionId: z.string().min(8).max(128),
    chainId: z.number().int(),
    walletLabel: z.string().min(1).max(64),
    expiresAtMs: z.number().int().positive().optional(),
  })
  .strict(); // Strictly rejects cross-contract `callerTagByContract` or secret fields (EXPLORER-006)

export interface WriteSessionGrant {
  writeSessionId: string;
  chainId: number;
  walletLabel: string;
  expiresAtMs?: number;
}

export const MethodSignatureSchema = z
  .string()
  .min(3)
  .max(256)
  .refine((sig) => {
    const canon = parseCanonicalFip4Signature(sig);
    return canon !== null && sig === canon;
  }, {
    message:
      "methodSignature must be a strict canonical FIP-4 signature with zero whitespace, aliases, or parameter names (e.g. transfer(tag32,uint256))",
  });

export const WriteCallRequestSchema = z
  .object({
    writeSessionId: z.string().min(8).max(128),
    chainId: z.number().int().refine((id) => id === 4314 || id === 4134, {
      message: "supported Fortitude chainId: 4314 (Maranaia Testnet) or 4134 (Mainnet)",
    }),
    contractAddress: FortAddressSchema,
    methodSignature: MethodSignatureSchema,
    selectorHex: Hex4Schema,
    calldataHex: HexDynamicSchema,
    attachedFortBaseUnits: z.string().regex(/^\d+$/).optional(),
    l2CircuitId: Hex32Schema.optional(),
    privateWitnessHint: z.record(z.string().max(64), z.string().max(256)).optional(),
  })
  .superRefine((val, ctx) => {
    const canon = parseCanonicalFip4Signature(val.methodSignature);
    if (!canon || val.methodSignature !== canon) {
      ctx.addIssue({
        code: "custom",
        path: ["methodSignature"],
        message: `non-canonical or invalid FIP-4 methodSignature "${val.methodSignature}"`,
      });
      return;
    }
    const normSel = `0x${val.selectorHex.trim().replace(/^0x/i, "").toLowerCase()}`;
    const expectedSel = computeFip4SelectorHex(canon);
    if (normSel !== expectedSel) {
      ctx.addIssue({
        code: "custom",
        path: ["selectorHex"],
        message: `selectorHex ${normSel} does not match SHA3-256 FIP-4 selector ${expectedSel} for methodSignature "${val.methodSignature}"`,
      });
    }
    try {
      decodeFip4CalldataArgs(canon, val.calldataHex);
    } catch (err) {
      ctx.addIssue({
        code: "custom",
        path: ["calldataHex"],
        message: err instanceof Error ? err.message : "invalid FIP-4 calldataHex",
      });
    }
  });

export interface WriteCallRequest {
  writeSessionId: string;
  chainId: number;
  contractAddress: string; // Target fort1... contract
  methodSignature: string; // Canonical FIP-4 sig e.g. "transfer(tag32,uint256)"
  selectorHex: string; // 4-byte SHA3-256 selector
  calldataHex: string; // Encoded FIP-4 public args (excluding L2 zkProof)
  attachedFortBaseUnits?: string; // Optional FIP-115 shielded custody attachment
  l2CircuitId?: string; // Optional FTL2DS01 verifier ID for external shielded calls
  privateWitnessHint?: Record<string, string>; // Untrusted hint — NEVER rendered as verified args
}

export const WriteCallReceiptSchema = z.object({
  txHash: Hex32Schema,
  submittedHeight: z.number().int().min(0),
  status: z.enum(["submitted", "finalized"]),
});

export interface WriteCallReceipt {
  txHash: string;
  submittedHeight: number;
  status: "submitted" | "finalized";
}

// --- 3. MESSAGE ENVELOPE OVER ORIGIN-ISOLATED MESSAGECHANNEL ---

export type WalletBridgeMethod =
  | "fort_connectViewSession"
  | "fort_revokeViewSession"
  | "fort_decryptNotes"
  | "fort_decryptContractActivity"
  | "fort_exportAuditReceipt"
  | "fort_connectWriteSession"
  | "fort_revokeWriteSession"
  | "fort_requestWriteCall";

export interface WalletBridgeRequest {
  protocol: typeof FORTSCAN_BRIDGE_PROTOCOL;
  id: string;
  method: WalletBridgeMethod;
  params: unknown;
}

export interface WalletBridgeResponse<T = unknown> {
  protocol: typeof FORTSCAN_BRIDGE_PROTOCOL;
  id: string;
  ok: boolean;
  result?: T;
  error?: { code: string; message: string };
}
