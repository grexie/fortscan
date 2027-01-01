/**
 * Fortscan Secondary Indexer (`index-worker`)
 *
 * Consumes Fortitude Archive RPC (`newBlocks` WebSocket + historical backfill)
 * and writes compact (<1 KB) secondary records into Fortscan's 10 clean AWS DynamoDB
 * tables (`fortscan_<chainId>_*`).
 *
 * Integrity & Cost Guardrail Invariants (FORTSCAN-016, FORTSCAN-018, Astra FORTSCAN-004, EXPLORER-003):
 * 1. `batchPut` deduplicates items by primary key and FAILS CLOSED (throws) if `UnprocessedItems`
 *    remain after retries — never silently dropping rows.
 * 2. Contract/directory writes use conditional `UpdateCommand` with `if_not_exists(verified, :false)`
 *    so indexing NEVER overwrites `verified: true` or clobbers verified metadata.
 * 3. `name` (<= 64 chars) and `symbol` (<= 16 chars) are bounded before DynamoDB persistence.
 * 4. Failed transactions never pollute `commitments` or `nullifiers`.
 * 5. Serialized contiguous cursor (`indexer_cursor` stores `{ height, block_hash, genesis_hash }`):
 *    - Live WS frames never leapfrog gaps (`height > cursor + 1` triggers contiguous `catchUp`).
 *    - Chain resets (`genesis_hash` mismatch, `tip < cursor`, or `block_hash` mismatch at cursor)
 *      reset the cursor cleanly to 0.
 *    - Empty blocks advance the watermark in batches (every 50 blocks or at tip) so 30s backfill
 *      never loops re-fetching empty blocks while keeping empty-block writes near-zero.
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  BatchWriteCommand,
  DeleteCommand,
  DynamoDBDocumentClient,
  GetCommand,
  PutCommand,
  ScanCommand,
  UpdateCommand,
} from "@aws-sdk/lib-dynamodb";
import { sha3_256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { bech32m } from "@scure/base";
import WebSocket from "ws";

export const MARANAIA_TRUSTED_VALIDATORS: readonly string[] = [
  "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
  "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
  "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
  "fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd",
];

const CKPT_DOMAIN = new TextEncoder().encode("fort:ckpt:v2:");
const FORT_SIG_CONTEXT = new TextEncoder().encode("fort:sig:v1");
const MAX_FINALITY_ATTESTATIONS = 256;

const mlDsa65PublicVerify = ml_dsa65.verify as unknown as (
  publicKey: Uint8Array,
  msg: Uint8Array,
  sig: Uint8Array,
  ctx?: Uint8Array
) => boolean;

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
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

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

function u64le(n: bigint | number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
}

function eqBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function toCheckedBytes(input: unknown, expectedLen?: number, label = "bytes"): Uint8Array {
  if (input instanceof Uint8Array) {
    if (expectedLen !== undefined && input.length !== expectedLen) {
      throw new Error(`${label} must be ${expectedLen} bytes, got ${input.length}`);
    }
    return input;
  }
  if (typeof input === "string") {
    const clean = input.trim().replace(/^0x/i, "");
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
      throw new Error(`${label} is not valid hex`);
    }
    const bytes = Uint8Array.from(Buffer.from(clean, "hex"));
    if (expectedLen !== undefined && bytes.length !== expectedLen) {
      throw new Error(`${label} must be ${expectedLen} bytes, got ${bytes.length}`);
    }
    return bytes;
  }
  if (Array.isArray(input)) {
    if (expectedLen !== undefined && input.length !== expectedLen) {
      throw new Error(`${label} must be ${expectedLen} bytes, got ${input.length}`);
    }
    const out = new Uint8Array(input.length);
    for (let i = 0; i < input.length; i++) {
      const v = input[i];
      if (!Number.isInteger(v) || v < 0 || v > 255) {
        throw new Error(`${label}[${i}] is not a valid byte`);
      }
      out[i] = v;
    }
    return out;
  }
  throw new Error(`${label} must be hex string or byte array`);
}

function decodeFortAddress(addr: string): Uint8Array {
  const decoded = bech32m.decode(addr.trim().toLowerCase() as `${string}1${string}`, 128);
  if (decoded.prefix !== "fort") {
    throw new Error(`Invalid Fortitude address prefix: ${decoded.prefix}`);
  }
  const bytes = Uint8Array.from(bech32m.fromWords(decoded.words));
  if (bytes.length !== 32) {
    throw new Error(`Fortitude address must decode to 32 bytes, got ${bytes.length}`);
  }
  return bytes;
}

export function deriveFortAddressFromPubkey(pubkey: Uint8Array): string {
  const digest = sha3_256(concatBytes(new TextEncoder().encode("fort:addr:v1:"), pubkey));
  return bech32m.encode("fort", bech32m.toWords(digest), 128);
}

/**
 * Cryptographically verifies a consensus `FinalityCertificate` (`fort:ckpt:v2:` + FIPS 204
 * ML-DSA-65 `fort:sig:v1`) against a pinned validator roster (`EXPLORER-010`).
 * Fails closed on empty roster, malformed roots, mismatched genesis/chain_id, unknown signer,
 * pubkey derivation mismatch, invalid ML-DSA-65 signature, or sub-quorum signers.
 */
export function verifyFinalityCertificateQuorum(
  rawCert: any,
  expectedChainId: number,
  expectedGenesisHex: string,
  trustedValidators: readonly string[]
): {
  verifiedSigners: string[];
  quorumRequired: number;
  height: number;
  minTimestampMs: number;
  maxTimestampMs: number;
} {
  const roster = new Set(
    trustedValidators.map((v) => v.trim().toLowerCase()).filter((v) => v.length > 0)
  );
  if (roster.size === 0) {
    throw new Error(
      `EXPLORER-010: no pinned trusted validator roster configured for chain ${expectedChainId}; refusing destructive purge`
    );
  }
  const quorumRequired = Math.floor((roster.size * 2) / 3) + 1;

  const cert = rawCert?.certificate ?? rawCert;
  if (
    !cert ||
    typeof cert !== "object" ||
    !cert.roots ||
    typeof cert.roots !== "object" ||
    !Array.isArray(cert.attestations)
  ) {
    throw new Error(
      "EXPLORER-010: /finality/latest malformed (missing nested roots or attestations); refusing destructive purge"
    );
  }
  const certHeight = Number(cert.height);
  if (!Number.isSafeInteger(certHeight) || certHeight < 1) {
    throw new Error(
      `EXPLORER-010: /finality/latest returned invalid height (${cert.height}); refusing destructive purge`
    );
  }
  if (Number(cert.chain_id) !== expectedChainId) {
    throw new Error(
      `EXPLORER-010: /finality/latest chain_id (${cert.chain_id}) != expected (${expectedChainId}); refusing destructive purge`
    );
  }
  if (cert.attestations.length === 0 || cert.attestations.length > MAX_FINALITY_ATTESTATIONS) {
    throw new Error(
      `EXPLORER-010: /finality/latest invalid attestation count (${cert.attestations.length}); refusing destructive purge`
    );
  }

  let expectedGenesis: Uint8Array;
  let certGenesis: Uint8Array;
  let certBlockHash: Uint8Array;
  let certManifestHash: Uint8Array;
  let certStateRoot: Uint8Array;
  let certAccountsRoot: Uint8Array;
  let certNoteRoot: Uint8Array;
  let certNullifierRoot: Uint8Array;
  try {
    expectedGenesis = toCheckedBytes(expectedGenesisHex, 32, "expectedGenesis");
    certGenesis = toCheckedBytes(cert.genesis_hash, 32, "cert.genesis_hash");
    certBlockHash = toCheckedBytes(cert.block_hash, 32, "cert.block_hash");
    certManifestHash = toCheckedBytes(cert.manifest_hash, 32, "cert.manifest_hash");
    certStateRoot = toCheckedBytes(cert.roots.state_root, 32, "cert.roots.state_root");
    certAccountsRoot = toCheckedBytes(cert.roots.accounts_root, 32, "cert.roots.accounts_root");
    certNoteRoot = toCheckedBytes(cert.roots.note_root, 32, "cert.roots.note_root");
    certNullifierRoot = toCheckedBytes(cert.roots.nullifier_root, 32, "cert.roots.nullifier_root");
  } catch (err: any) {
    throw new Error(
      `EXPLORER-010: /finality/latest invalid field encoding (${err?.message || err}); refusing destructive purge`
    );
  }

  if (!eqBytes(certGenesis, expectedGenesis)) {
    throw new Error(
      `EXPLORER-010: /finality/latest genesis_hash != /status genesis_hash (${expectedGenesisHex}); refusing destructive purge`
    );
  }

  const seen = new Set<string>();
  const verifiedSigners: string[] = [];
  let minTimestampMs = Number.POSITIVE_INFINITY;
  let maxTimestampMs = 0;

  for (const att of cert.attestations) {
    if (!att || typeof att !== "object" || !att.roots || typeof att.roots !== "object") {
      continue;
    }
    const valRaw = typeof att.validator === "string" ? att.validator.trim() : "";
    const valNorm = valRaw.toLowerCase();
    if (!valNorm || seen.has(valNorm) || !roster.has(valNorm)) {
      continue;
    }
    if (att.sig_alg !== "MlDsa65") {
      continue;
    }
    if (
      !Number.isSafeInteger(att.timestamp_ms) ||
      att.timestamp_ms < 0 ||
      !Number.isInteger(att.protocol_version) ||
      att.protocol_version <= 0 ||
      att.protocol_version > 0xffffffff
    ) {
      continue;
    }
    if ((expectedChainId === 4314 || expectedChainId === 4134) && att.protocol_version < 10) {
      continue;
    }

    try {
      const attGenesis = toCheckedBytes(att.genesis_hash, 32, "att.genesis_hash");
      const attBlock = toCheckedBytes(att.block_hash, 32, "att.block_hash");
      const attManifest = toCheckedBytes(att.manifest_hash, 32, "att.manifest_hash");
      const attState = toCheckedBytes(att.roots.state_root, 32, "att.roots.state_root");
      const attAccounts = toCheckedBytes(att.roots.accounts_root, 32, "att.roots.accounts_root");
      const attNote = toCheckedBytes(att.roots.note_root, 32, "att.roots.note_root");
      const attNullifier = toCheckedBytes(att.roots.nullifier_root, 32, "att.roots.nullifier_root");
      const pk = toCheckedBytes(att.pubkey, undefined, "att.pubkey");
      const sig = toCheckedBytes(att.signature, undefined, "att.signature");
      const validatorBytes = decodeFortAddress(valRaw);

      if (
        Number(att.chain_id) !== expectedChainId ||
        Number(att.height) !== certHeight ||
        !eqBytes(attGenesis, expectedGenesis) ||
        !eqBytes(attBlock, certBlockHash) ||
        !eqBytes(attManifest, certManifestHash) ||
        !eqBytes(attState, certStateRoot) ||
        !eqBytes(attAccounts, certAccountsRoot) ||
        !eqBytes(attNote, certNoteRoot) ||
        !eqBytes(attNullifier, certNullifierRoot)
      ) {
        continue;
      }

      const derived = deriveFortAddressFromPubkey(pk).toLowerCase();
      if (derived !== valNorm) {
        continue;
      }

      const ckptDigest = sha3_256(
        concatBytes(
          CKPT_DOMAIN,
          u64le(expectedChainId),
          attGenesis,
          u32le(att.protocol_version),
          u64le(certHeight),
          u64le(att.timestamp_ms),
          attBlock,
          attState,
          attAccounts,
          attNote,
          attNullifier,
          attManifest,
          validatorBytes
        )
      );

      if (mlDsa65PublicVerify(pk, ckptDigest, sig, FORT_SIG_CONTEXT)) {
        seen.add(valNorm);
        verifiedSigners.push(valRaw);
        if (att.timestamp_ms < minTimestampMs) minTimestampMs = att.timestamp_ms;
        if (att.timestamp_ms > maxTimestampMs) maxTimestampMs = att.timestamp_ms;
      }
    } catch {
      continue;
    }
  }

  if (verifiedSigners.length < quorumRequired) {
    throw new Error(
      `EXPLORER-010: /finality/latest failed ML-DSA-65 quorum verification (${verifiedSigners.length}/${quorumRequired} verified pinned signers); refusing destructive purge`
    );
  }

  return { verifiedSigners, quorumRequired, height: certHeight, minTimestampMs, maxTimestampMs };
}

const CHAIN_ID = Number(process.env.FORT_CHAIN_ID || "4314");
const RPC_HTTP = (
  process.env.FORT_RPC_URL || "https://rpc.testnet-maranaia.fortitude.grexie.com"
).replace(/\/$/, "");
const RPC_WS = process.env.FORT_RPC_WS_URL || RPC_HTTP.replace(/^http/, "ws") + "/ws";
const AWS_REGION = process.env.AWS_REGION || "eu-west-1";
const TABLE_PREFIX = process.env.DYNAMODB_TABLE_PREFIX || "fortscan";
const RPC_API_KEY = process.env.FORT_RPC_API_KEY || "";

const MAX_NAME_LEN = 64;
const MAX_SYMBOL_LEN = 16;
const EMPTY_BLOCK_FLUSH_INTERVAL = 50;
const DEFAULT_CODE_FETCH_RETRY_DELAYS_MS: readonly number[] = [250, 500, 1000, 1500];
const MAX_CODE_FETCH_RETRIES = 4;
const RECONCILE_MISSING_CODE_INTERVAL_MS = 5 * 60 * 1000;
const DEFAULT_MAX_CONTRACT_CACHE_ENTRIES = 2_000;
const DEFAULT_MAX_RECONCILE_FAILURES_PER_CONTRACT = 5;
const DEFAULT_RECONCILE_MAX_REPAIRS_PER_PASS = 25;
const DEFAULT_RECONCILE_MAX_PAGES_PER_PASS = 20;
const DEFAULT_RPC_TIMEOUT_MS = 5_000;

export class BoundedLruMap<K, V> {
  private readonly map = new Map<K, V>();
  readonly maxEntries: number;

  constructor(maxEntries: number) {
    this.maxEntries = Math.max(1, Math.floor(maxEntries));
  }

  get size(): number {
    return this.map.size;
  }

  has(key: K): boolean {
    return this.map.has(key);
  }

  get(key: K): V | undefined {
    if (!this.map.has(key)) return undefined;
    const val = this.map.get(key)!;
    this.map.delete(key);
    this.map.set(key, val);
    return val;
  }

  set(key: K, value: V): void {
    if (this.map.has(key)) {
      this.map.delete(key);
    } else if (this.map.size >= this.maxEntries) {
      const oldest = this.map.keys().next().value;
      if (oldest !== undefined) {
        this.map.delete(oldest);
      }
    }
    this.map.set(key, value);
  }

  delete(key: K): boolean {
    return this.map.delete(key);
  }

  clear(): void {
    this.map.clear();
  }
}

class BoundedLruSet<K> {
  private readonly map: BoundedLruMap<K, true>;

  constructor(maxEntries: number) {
    this.map = new BoundedLruMap<K, true>(maxEntries);
  }

  get size(): number {
    return this.map.size;
  }

  has(key: K): boolean {
    return this.map.get(key) !== undefined;
  }

  add(key: K): void {
    this.map.set(key, true);
  }

  delete(key: K): boolean {
    return this.map.delete(key);
  }

  clear(): void {
    this.map.clear();
  }
}

const defaultDdb = DynamoDBDocumentClient.from(new DynamoDBClient({ region: AWS_REGION }), {
  marshallOptions: { removeUndefinedValues: true },
});

const MAX_H = 999_999_999_999n;
const te = new TextEncoder();

export function invHeight12(height: number): string {
  return (MAX_H - BigInt(height)).toString().padStart(12, "0");
}

export function txOrderKey(height: number, txIndex: number): string {
  return `${invHeight12(height)}#${String(txIndex).padStart(4, "0")}`;
}

export function deployRankKey(height: number, address: string): string {
  return `${invHeight12(height)}#${address.toLowerCase()}`;
}

export function balanceRankHex(balanceStr: string): string {
  return BigInt(balanceStr || "0").toString(16).padStart(64, "0");
}

export function sanitizeMetadataString(raw: string | undefined, maxLen: number): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.replace(/[\u0000-\u001F\u007F]/g, "").trim();
  if (!cleaned) return undefined;
  return cleaned.slice(0, maxLen);
}

function normHex(v: unknown): string {
  if (!v) return "";
  if (typeof v === "string") return v.replace(/^0x/i, "").toLowerCase();
  if (Array.isArray(v)) {
    return Buffer.from(v as number[]).toString("hex");
  }
  return "";
}

function selectorHex(sig: string): string {
  if (sig === "init" || sig.startsWith("init(")) return "00000000";
  return Buffer.from(sha3_256(te.encode(sig)).slice(0, 4)).toString("hex");
}

const TAG40_DOMAIN = new TextEncoder().encode("fort:tag40:v1:");

/**
 * Derives the 40-byte contract-and-chain-bound `tag40` hex (`raw_tag32 || SHA3-256("fort:tag40:v1:" || u64le(chainId) || contract[32] || raw_tag[32])[0..8]`).
 */
export function deriveTag40Hex(rawTagHex: string, chainId: number, contractAddr: string): string {
  const clean = rawTagHex.replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`rawTagHex must be 64 hex chars, got ${clean.length}`);
  }
  if (/^0+$/.test(clean)) {
    return "00".repeat(40);
  }
  const rawBytes = Uint8Array.from(Buffer.from(clean, "hex"));
  const contractBytes = decodeFortAddress(contractAddr);
  const preimage = concatBytes(TAG40_DOMAIN, u64le(chainId), contractBytes, rawBytes);
  const cksum = sha3_256(preimage).slice(0, 8);
  return clean + Buffer.from(cksum).toString("hex");
}

const FRC_PROBES: Array<{ id: string; hex: string }> = [
  { id: "FRC165", hex: "80ada41b" },
  // Canonical v0.9.4 tag40 interface IDs
  { id: "FRC20", hex: "4b0d7034" },
  { id: "FRC20Push", hex: "5c766278" },
  { id: "FRC20Receiver", hex: "ad537fe0" },
  { id: "FRC721", hex: "a5c4de59" },
  { id: "FRC721Push", hex: "58708dd5" },
  { id: "FRC721Receiver", hex: "1394f8fe" },
  { id: "FRC1155", hex: "00fa2733" },
  { id: "FRC1155Push", hex: "a5459cbf" },
  { id: "FRC1155Receiver", hex: "f2b481dc" },
  { id: "FRC4626", hex: "a9c00f7e" },
  { id: "FRC34", hex: "8aca7b37" },
  { id: "FRC734", hex: "08239655" },
  { id: "FRC3455", hex: "3460c4e6" },
  { id: "FRC2634", hex: "ccd20671" },
  { id: "FRC2634ScopedPermit", hex: "3d5937a6" },
  { id: "FRC4634", hex: "9d48c77a" },
  { id: "FRC134", hex: "235169ae" },
  { id: "FRC135", hex: "fcee43e3" },
  { id: "FIP4337", hex: "42b0ce3b" },
  { id: "FIP1967", hex: "2166221e" },
  // Legacy pre-v0.9.4 tag32 interface IDs (deduplicated into canonical id)
  { id: "FRC20", hex: "b03c3088" },
  { id: "FRC721", hex: "7e275a3a" },
  { id: "FRC1155", hex: "08726523" },
  { id: "FRC4626", hex: "8f78cd9b" },
];

const PUBLIC_HOLDER_STANDARDS = new Set(["FRC20", "FRC721", "FRC1155", "FRC4626"]);
const NFT_STANDARDS = new Set(["FRC721", "FRC1155"]);

// v0.9.4 tag40 selectors
const SEL_TRANSFER_40 = `0x${selectorHex("transfer(tag40,uint256)")}`;
const SEL_TRANSFER_FROM_40 = `0x${selectorHex("transferFrom(tag40,tag40,uint256)")}`;
const SEL_MINT_2_40 = `0x${selectorHex("mint(tag40,uint256)")}`;
const SEL_MINT_NFT_40 = `0x${selectorHex("mint(tag40,uint256,string)")}`;
const SEL_SAFE_TRANSFER_721_40 = `0x${selectorHex("safeTransferFrom(tag40,tag40,uint256,bytes)")}`;
const SEL_SAFE_TRANSFER_1155_40 = `0x${selectorHex("safeTransferFrom(tag40,tag40,uint256,uint256,bytes)")}`;

// Legacy tag32 selectors (for historical blocks)
const SEL_TRANSFER = `0x${selectorHex("transfer(tag32,uint256)")}`;
const SEL_TRANSFER_FROM = `0x${selectorHex("transferFrom(tag32,tag32,uint256)")}`;
const SEL_MINT_2 = `0x${selectorHex("mint(tag32,uint256)")}`;
const SEL_MINT_NFT = `0x${selectorHex("mint(tag32,uint256,string)")}`;
const SEL_SAFE_TRANSFER_1155 = `0x${selectorHex("safeTransferFrom(tag32,tag32,uint256,uint256,bytes)")}`;

export interface IndexerCursor {
  height: number;
  block_hash: string;
  genesis_hash: string;
  indexed_block1_hash: string;
  last_certified_timestamp_ms?: number;
}

export interface DdbLike {
  send(command: any): Promise<any>;
}

export interface IndexerConfig {
  chainId: number;
  tablePrefix: string;
  ddb: DdbLike;
  rpcFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
  retryBaseDelayMs?: number;
  /** Backoff delays (ms) for retrying `/code/{addr}` when an RPC replica lags behind a deploy (`LIVE-007`). */
  codeFetchRetryDelaysMs?: readonly number[];
  /** Opt-in gate for per-tag caller history indexing (`EXPLORER-006`). Default `false` unless FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX=1. */
  enableTagActivityIndex?: boolean;
  /** Explicit opt-in for destructive chain-reset purge on non-mainnet chains (`EXPLORER-008`). ALWAYS refused on Mainnet 4134. */
  allowChainResetPurge?: boolean;
  /** Consecutive poll confirmations required before executing a testnet reset purge (`EXPLORER-008`, default 3). */
  resetConfirmPolls?: number;
  /** Pinned trusted validator `fort1...` roster for cryptographic ML-DSA-65 finality verification (`EXPLORER-010`). */
  trustedValidators?: readonly string[];
  /** Bounded LRU cap for in-memory contract caches (`FORTSCAN-004`, default 2000). */
  maxCacheEntries?: number;
  /** Max consecutive failed LIVE-007 repair attempts per contract before pausing retries (`FORTSCAN-004`, default 5). */
  maxReconcileFailuresPerContract?: number;
  /** Max LIVE-007 repair attempts executed per background reconcile pass (`FORTSCAN-004`, default 25). */
  reconcileMaxRepairsPerPass?: number;
  /** Max DynamoDB scan pages read per background reconcile pass (`FORTSCAN-004`, default 20). */
  reconcileMaxPagesPerPass?: number;
}

export function hasValidContractCode(code: unknown): code is { code_hash: string; code_size: number } {
  if (!code || typeof code !== "object") return false;
  const c = code as { has_code?: unknown; code_hash?: unknown; code_size?: unknown };
  if (c.has_code === false) return false;
  const hash = normHex(c.code_hash);
  const size = Number(c.code_size ?? 0);
  return hash.length > 0 && Number.isFinite(size) && size > 0;
}

export function hasMissingContractCode(item: Record<string, unknown> | undefined | null): boolean {
  if (!item) return false;
  const hash = normHex(item.code_hash);
  const size = Number(item.code_size ?? 0);
  return !hash || !Number.isFinite(size) || size <= 0;
}

export function dedupeByKeys(
  items: Record<string, unknown>[],
  keyFields?: string[]
): Record<string, unknown>[] {
  if (!keyFields || keyFields.length === 0) return items;
  const seen = new Map<string, Record<string, unknown>>();
  for (const item of items) {
    const k = keyFields.map((f) => String(item[f] ?? "")).join("\0");
    seen.set(k, item);
  }
  return Array.from(seen.values());
}

/**
 * Deduplicates by primary key and writes in 25-item DynamoDB batches.
 * THROWS if any `UnprocessedItems` remain after exponential backoff retries (Astra FORTSCAN-004).
 */
export async function batchPutWithClient(
  ddbClient: DdbLike,
  tableName: string,
  items: Record<string, unknown>[],
  keyFields?: string[],
  retryBaseDelayMs = 150
): Promise<void> {
  const deduped = dedupeByKeys(items, keyFields);
  if (deduped.length === 0) return;
  for (let i = 0; i < deduped.length; i += 25) {
    const chunk = deduped.slice(i, i + 25);
    let unprocessed: Record<string, any[]> | undefined = {
      [tableName]: chunk.map((Item) => ({ PutRequest: { Item } })),
    };
    let attempt = 0;
    while (unprocessed && Object.keys(unprocessed).length > 0 && attempt < 6) {
      const resp: { UnprocessedItems?: Record<string, any[]> } = await ddbClient.send(
        new BatchWriteCommand({ RequestItems: unprocessed })
      );
      unprocessed = resp?.UnprocessedItems;
      if (unprocessed && Object.keys(unprocessed).length > 0) {
        attempt++;
        if (attempt < 6 && retryBaseDelayMs > 0) {
          await new Promise((r) => setTimeout(r, retryBaseDelayMs * (1 << attempt)));
        }
      }
    }
    const remaining = unprocessed
      ? Object.values(unprocessed).reduce((acc, arr) => acc + (arr?.length ?? 0), 0)
      : 0;
    if (remaining > 0) {
      throw new Error(
        `DynamoDB BatchWrite failed: ${remaining} unprocessed item(s) remained for ${tableName} after retries`
      );
    }
  }
}

export async function batchPut(
  tableName: string,
  items: Record<string, unknown>[],
  keyFields?: string[]
): Promise<void> {
  return batchPutWithClient(defaultDdb, tableName, items, keyFields);
}

function decodeFip4String(buf: Buffer | null): string | undefined {
  if (!buf || buf.length < 2) return undefined;
  const len = buf.readUInt16LE(0);
  if (2 + len > buf.length) return undefined;
  return buf.subarray(2, 2 + len).toString("utf8").trim() || undefined;
}

function decodeU256Le(buf: Buffer | null): bigint | undefined {
  if (!buf || buf.length < 32) return undefined;
  let v = 0n;
  for (let i = 31; i >= 0; i--) {
    v = (v << 8n) | BigInt(buf[i]);
  }
  return v;
}

function u256LeHexToBigInt(hex64: string): bigint {
  const buf = Buffer.from(hex64, "hex");
  return decodeU256Le(buf) ?? 0n;
}

export function createIndexer(cfg: IndexerConfig) {
  const tbl = (suffix: string) => `${cfg.tablePrefix}_${cfg.chainId}_${suffix}`;
  const retryDelay = cfg.retryBaseDelayMs ?? 150;
  const rawCodeRetryDelays: readonly number[] =
    cfg.codeFetchRetryDelaysMs ?? (retryDelay === 0 ? [0, 0, 0, 0] : DEFAULT_CODE_FETCH_RETRY_DELAYS_MS);
  const codeRetryDelays: readonly number[] = rawCodeRetryDelays.slice(0, MAX_CODE_FETCH_RETRIES);
  const enableTagActivityIndex =
    cfg.enableTagActivityIndex ??
    (process.env.FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX === "1" ||
      process.env.FORTSCAN_ENABLE_TAG_ACTIVITY_INDEX?.toLowerCase() === "true");
  const maxCacheEntries = Math.max(1, Math.floor(cfg.maxCacheEntries ?? DEFAULT_MAX_CONTRACT_CACHE_ENTRIES));
  const maxReconcileFailures = Math.max(
    1,
    Math.floor(cfg.maxReconcileFailuresPerContract ?? DEFAULT_MAX_RECONCILE_FAILURES_PER_CONTRACT)
  );
  const reconcileMaxRepairsPerPass = Math.max(
    1,
    Math.floor(cfg.reconcileMaxRepairsPerPass ?? DEFAULT_RECONCILE_MAX_REPAIRS_PER_PASS)
  );
  const reconcileMaxPagesPerPass = Math.max(
    1,
    Math.floor(cfg.reconcileMaxPagesPerPass ?? DEFAULT_RECONCILE_MAX_PAGES_PER_PASS)
  );
  const contractInterfacesCache = new BoundedLruMap<string, string[]>(maxCacheEntries);
  const contractCodeVerifiedCache = new BoundedLruSet<string>(maxCacheEntries);
  const reconcileFailureCounts = new BoundedLruMap<string, number>(maxCacheEntries);
  let cursorState: IndexerCursor | null = null;
  let emptyBlocksSincePersist = 0;
  let serializedQueue: Promise<void> = Promise.resolve();
  let catchUpInFlight: Promise<number> | null = null;
  let reconcileInFlight: Promise<{
    scanned: number;
    missing: number;
    repaired: number;
    failed: number;
  }> | null = null;

  async function fetchCodeOnce(addrLower: string, deployHeight?: number): Promise<any> {
    const encoded = encodeURIComponent(addrLower);
    if (deployHeight && deployHeight > 0) {
      try {
        return await cfg.rpcFetch<any>(`/code/${encoded}?height=${deployHeight}`);
      } catch {
        // `/code/{addr}?height=H` returns HTTP 400 if H exceeds a lagging replica's tip,
        // is older than `earliest_historical_state_height`, or is unsupported; fall back to latest.
        return cfg.rpcFetch<any>(`/code/${encoded}`).catch(() => null);
      }
    }
    return cfg.rpcFetch<any>(`/code/${encoded}`).catch(() => null);
  }

  /**
   * Fetches `/code/{addr}` with bounded backoff retries so an ALB-routed lagging RPC replica
   * returning `has_code: false` / `code_size: 0` right after a deploy does not permanently stick
   * the contract at `code_size: 0` with no `code_hash` (`LIVE-007`).
   */
  async function fetchCodeWithRetry(
    address: string,
    deployHeight?: number
  ): Promise<{ code_hash: string; code_size: number } | null> {
    const addrLower = address.toLowerCase();
    for (let attempt = 0; attempt <= codeRetryDelays.length; attempt++) {
      const code = await fetchCodeOnce(addrLower, deployHeight);
      if (hasValidContractCode(code)) {
        return {
          code_hash: normHex(code.code_hash),
          code_size: Number(code.code_size),
        };
      }
      if (attempt < codeRetryDelays.length) {
        const delayMs = codeRetryDelays[attempt];
        if (delayMs > 0) {
          await new Promise((r) => setTimeout(r, delayMs));
        }
      }
    }
    return null;
  }

  async function fetchBlockHashAt(height: number): Promise<string> {
    if (height <= 0) return "";
    // Prefer `/block/{h}?header_only=true` (fort-node includes `block_hash`), with graceful fallbacks
    for (const p of [`/block/${height}?header_only=true`, `/block/${height}?witnesses=false`, `/block-header/${height}`]) {
      try {
        const resp = await cfg.rpcFetch<any>(p);
        const h = normHex(resp?.block_hash || resp?.hash || "");
        if (h.length === 64) return h;
      } catch {
        // try next fallback
      }
    }
    return "";
  }

  async function callContractRead(address: string, dataHex: string): Promise<Buffer | null> {
    try {
      const res = await cfg.rpcFetch<{ output_hex: string }>("/call", {
        method: "POST",
        body: JSON.stringify({ to: address, data_hex: dataHex }),
      });
      return Buffer.from((res.output_hex || "").replace(/^0x/i, ""), "hex");
    } catch {
      return null;
    }
  }

  async function detectAndIndexContract(
    address: string,
    deployHeight: number,
    deployTx: string
  ): Promise<string[]> {
    const addrLower = address.toLowerCase();
    const code = await fetchCodeWithRetry(addrLower, deployHeight);
    const existingContract = await cfg.ddb
      .send(new GetCommand({ TableName: tbl("contracts"), Key: { address: addrLower } }))
      .then((r: any) => r?.Item as Record<string, unknown> | undefined)
      .catch(() => undefined);

    const interfaces: string[] = [];

    for (const probe of FRC_PROBES) {
      if (interfaces.includes(probe.id)) continue;
      const out = await callContractRead(addrLower, `80ada41b${probe.hex}`);
      if (out && out.length > 0 && out[0] === 1) {
        interfaces.push(probe.id);
      }
    }

    const name = sanitizeMetadataString(
      decodeFip4String(await callContractRead(addrLower, selectorHex("name()"))),
      MAX_NAME_LEN
    );
    const symbol = sanitizeMetadataString(
      decodeFip4String(await callContractRead(addrLower, selectorHex("symbol()"))),
      MAX_SYMBOL_LEN
    );
    const decBuf = await callContractRead(addrLower, selectorHex("decimals()"));
    const decimals = decBuf && decBuf.length >= 1 ? decBuf[0] : undefined;

    // CAN-159: Replace an existing placeholder `deploy_height = 0` (or empty `deploy_tx`) when
    // indexing the real deploy height > 0, while preserving verified=true & verified metadata (FORTSCAN-016)!
    const existingDeployHeight = Number(existingContract?.deploy_height ?? 0);
    const overwriteDeployHeight =
      deployHeight > 0 && (!Number.isFinite(existingDeployHeight) || existingDeployHeight <= 0);
    const existingDeployTx =
      typeof existingContract?.deploy_tx === "string" ? existingContract.deploy_tx.trim() : "";
    const overwriteDeployTx = Boolean(deployTx) && !existingDeployTx;

    const setClauses = [
      overwriteDeployHeight ? "deploy_height = :dh" : "deploy_height = if_not_exists(deploy_height, :dh)",
      overwriteDeployTx ? "deploy_tx = :dt" : "deploy_tx = if_not_exists(deploy_tx, :dt)",
      "interfaces = :ifaces",
      "verified = if_not_exists(verified, :vfalse)",
    ];
    const exprNames: Record<string, string> = {};
    const exprVals: Record<string, unknown> = {
      ":dh": deployHeight,
      ":dt": deployTx,
      ":ifaces": interfaces,
      ":vfalse": false,
    };
    // LIVE-007: Only persist non-empty code_hash and strictly positive code_size (> 0).
    if (code) {
      setClauses.push("code_hash = :ch");
      exprVals[":ch"] = code.code_hash;
      setClauses.push("code_size = :cs");
      exprVals[":cs"] = code.code_size;
    }
    if (name !== undefined) {
      setClauses.push("#n = if_not_exists(#n, :n)");
      exprNames["#n"] = "name";
      exprVals[":n"] = name;
    }
    if (symbol !== undefined) {
      setClauses.push("symbol = if_not_exists(symbol, :sym)");
      exprVals[":sym"] = symbol;
    }
    if (decimals !== undefined) {
      setClauses.push("decimals = if_not_exists(decimals, :dec)");
      exprVals[":dec"] = decimals;
    }

    await cfg.ddb.send(
      new UpdateCommand({
        TableName: tbl("contracts"),
        Key: { address: addrLower },
        UpdateExpression: `SET ${setClauses.join(", ")}`,
        ...(Object.keys(exprNames).length > 0 ? { ExpressionAttributeNames: exprNames } : {}),
        ExpressionAttributeValues: exprVals,
      })
    );

    if (code) {
      contractCodeVerifiedCache.add(addrLower);
    } else {
      contractCodeVerifiedCache.delete(addrLower);
    }

    if (deployHeight > 0) {
      const categories = Array.from(
        new Set(["ALL", ...interfaces.filter((i) => i !== "FRC165")])
      );
      const deployRank = deployRankKey(deployHeight, addrLower);
      const preservedVerified = existingContract?.verified === true;
      const effectiveName =
        name ??
        (typeof existingContract?.name === "string" && existingContract.name.trim()
          ? sanitizeMetadataString(existingContract.name, MAX_NAME_LEN)
          : undefined);
      const effectiveSymbol =
        symbol ??
        (typeof existingContract?.symbol === "string" && existingContract.symbol.trim()
          ? sanitizeMetadataString(existingContract.symbol, MAX_SYMBOL_LEN)
          : undefined);
      const effectiveDecimals =
        decimals ??
        (typeof existingContract?.decimals === "number" ? existingContract.decimals : undefined);

      for (const category of categories) {
        const dirSet = [
          "address = :addr",
          "interfaces = :ifaces",
          "deploy_height = :dh",
          "verified = if_not_exists(verified, :vdefault)",
        ];
        const dirNames: Record<string, string> = {};
        const dirVals: Record<string, unknown> = {
          ":addr": addrLower,
          ":ifaces": interfaces,
          ":dh": deployHeight,
          ":vdefault": preservedVerified,
        };
        if (code) {
          dirSet.push("code_hash = :ch");
          dirVals[":ch"] = code.code_hash;
          dirSet.push("code_size = :cs");
          dirVals[":cs"] = code.code_size;
        }
        if (effectiveName !== undefined) {
          dirSet.push("#n = if_not_exists(#n, :n)");
          dirNames["#n"] = "name";
          dirVals[":n"] = effectiveName;
        }
        if (effectiveSymbol !== undefined) {
          dirSet.push("symbol = if_not_exists(symbol, :sym)");
          dirVals[":sym"] = effectiveSymbol;
        }
        if (effectiveDecimals !== undefined) {
          dirSet.push("decimals = if_not_exists(decimals, :dec)");
          dirVals[":dec"] = effectiveDecimals;
        }
        await cfg.ddb.send(
          new UpdateCommand({
            TableName: tbl("directory"),
            Key: { category, deploy_rank: deployRank },
            UpdateExpression: `SET ${dirSet.join(", ")}`,
            ...(Object.keys(dirNames).length > 0 ? { ExpressionAttributeNames: dirNames } : {}),
            ExpressionAttributeValues: dirVals,
          })
        );
      }

      // CAN-159: Clean up any stale `999999999999#<addr>` (deploy_height=0) directory rows.
      const staleZeroRank = deployRankKey(0, addrLower);
      const existingIfaces = Array.isArray(existingContract?.interfaces)
        ? (existingContract!.interfaces as string[])
        : [];
      const staleCategories = Array.from(
        new Set([
          ...categories,
          ...existingIfaces.filter((i) => typeof i === "string" && i !== "FRC165"),
        ])
      );
      for (const category of staleCategories) {
        await cfg.ddb.send(
          new DeleteCommand({
            TableName: tbl("directory"),
            Key: { category, deploy_rank: staleZeroRank },
          })
        );
      }
    }

    return interfaces;
  }

  /**
   * Re-fetches `/code/{addr}` for an existing contract row missing `code_hash` or `code_size > 0`
   * and updates both `contracts` and `directory` tables without clobbering verified metadata (`LIVE-007`).
   */
  async function repairContractCodeRecord(item: Record<string, unknown>): Promise<boolean> {
    const addrLower = String(item.address || "").trim().toLowerCase();
    if (!addrLower) return false;
    const priorFailures = reconcileFailureCounts.get(addrLower) ?? 0;
    if (priorFailures >= maxReconcileFailures) {
      return false;
    }
    const code = await fetchCodeWithRetry(addrLower);
    if (!code) {
      reconcileFailureCounts.set(addrLower, priorFailures + 1);
      return false;
    }

    await cfg.ddb.send(
      new UpdateCommand({
        TableName: tbl("contracts"),
        Key: { address: addrLower },
        UpdateExpression: "SET code_hash = :ch, code_size = :cs",
        ExpressionAttributeValues: {
          ":ch": code.code_hash,
          ":cs": code.code_size,
        },
      })
    );

    const deployHeight = Number(item.deploy_height ?? 0);
    if (Number.isFinite(deployHeight) && deployHeight > 0) {
      const interfaces = Array.isArray(item.interfaces) ? (item.interfaces as string[]) : [];
      const categories = Array.from(
        new Set(["ALL", ...interfaces.filter((i) => typeof i === "string" && i !== "FRC165")])
      );
      const deployRank = deployRankKey(deployHeight, addrLower);
      for (const category of categories) {
        await cfg.ddb.send(
          new UpdateCommand({
            TableName: tbl("directory"),
            Key: { category, deploy_rank: deployRank },
            UpdateExpression:
              "SET address = :addr, code_hash = :ch, code_size = :cs, deploy_height = :dh, interfaces = if_not_exists(interfaces, :ifaces), verified = if_not_exists(verified, :vdefault)",
            ExpressionAttributeValues: {
              ":addr": addrLower,
              ":ch": code.code_hash,
              ":cs": code.code_size,
              ":dh": deployHeight,
              ":ifaces": interfaces,
              ":vdefault": item.verified === true,
            },
          })
        );
      }
    }

    reconcileFailureCounts.delete(addrLower);
    contractCodeVerifiedCache.add(addrLower);
    return true;
  }

  /**
   * Scans `contracts` in a bounded background task (OFF `serializedQueue`, deduplicated via
   * `reconcileInFlight`, capped pages & repairs per pass, capped per-contract retries) and repairs
   * rows with missing `code_hash` or `code_size === 0` without starving live block indexing (`LIVE-007`, `FORTSCAN-004`).
   */
  function reconcileMissingContractCode(): Promise<{
    scanned: number;
    missing: number;
    repaired: number;
    failed: number;
  }> {
    if (reconcileInFlight) return reconcileInFlight;
    reconcileInFlight = (async () => {
      let scanned = 0;
      let missing = 0;
      let repaired = 0;
      let failed = 0;
      let pages = 0;
      let attempted = 0;
      let exclusiveStartKey: Record<string, unknown> | undefined;

      do {
        if (pages >= reconcileMaxPagesPerPass || attempted >= reconcileMaxRepairsPerPass) {
          break;
        }
        pages++;
        const scanResp = await cfg.ddb.send(
          new ScanCommand({
            TableName: tbl("contracts"),
            ExclusiveStartKey: exclusiveStartKey,
            Limit: 100,
          })
        );
        const items: Record<string, unknown>[] = scanResp?.Items || [];
        for (const item of items) {
          if (attempted >= reconcileMaxRepairsPerPass) break;
          scanned++;
          const addrLower = String(item.address || "").trim().toLowerCase();
          if (!addrLower) continue;
          if (!hasMissingContractCode(item)) {
            contractCodeVerifiedCache.add(addrLower);
            reconcileFailureCounts.delete(addrLower);
            continue;
          }
          missing++;
          if ((reconcileFailureCounts.get(addrLower) ?? 0) >= maxReconcileFailures) {
            failed++;
            continue;
          }
          attempted++;
          try {
            const ok = await repairContractCodeRecord(item);
            if (ok) {
              repaired++;
              console.log(`[index-worker] LIVE-007 repaired missing code metadata for ${addrLower}`);
            } else {
              failed++;
            }
          } catch (err: any) {
            const prev = reconcileFailureCounts.get(addrLower) ?? 0;
            reconcileFailureCounts.set(addrLower, prev + 1);
            failed++;
            console.warn(
              `[index-worker] LIVE-007 reconcile repair error for ${addrLower}:`,
              err?.message || err
            );
          }
        }
        exclusiveStartKey = scanResp?.LastEvaluatedKey;
      } while (exclusiveStartKey);

      return { scanned, missing, repaired, failed };
    })().finally(() => {
      reconcileInFlight = null;
    });
    return reconcileInFlight;
  }

  async function getContractInterfaces(addr: string): Promise<string[]> {
    const lower = addr.toLowerCase();
    const cached = contractInterfacesCache.get(lower);
    if (cached && contractCodeVerifiedCache.has(lower)) return cached;
    const res = await cfg.ddb.send(
      new GetCommand({ TableName: tbl("contracts"), Key: { address: lower } })
    );
    const item = res?.Item as Record<string, unknown> | undefined;
    const ifaces = (item?.interfaces as string[] | undefined) || cached || [];
    contractInterfacesCache.set(lower, ifaces);

    if (item) {
      if (hasMissingContractCode(item)) {
        await repairContractCodeRecord(item).catch((err) => {
          console.warn(
            `[index-worker] LIVE-007 interaction code repair failed for ${lower}:`,
            err?.message || err
          );
        });
      } else {
        contractCodeVerifiedCache.add(lower);
      }
    }
    return ifaces;
  }

  async function refreshPublicHolderBalance(
    contractAddr: string,
    holderTag32Hex: string,
    height: number
  ): Promise<Record<string, unknown> | null> {
    const tagClean = holderTag32Hex.replace(/^0x/i, "").toLowerCase();
    if (tagClean.length !== 64 || /^0+$/.test(tagClean)) return null;
    // Prefer canonical v0.9.4 `balanceOf(tag40)` with contract+chain-bound 40B tag, falling back to legacy `balanceOf(tag32)`.
    let bal: bigint | undefined;
    try {
      const tag40Hex = deriveTag40Hex(tagClean, cfg.chainId, contractAddr);
      const out40 = await callContractRead(contractAddr, `${selectorHex("balanceOf(tag40)")}${tag40Hex}`);
      bal = decodeU256Le(out40);
    } catch {
      bal = undefined;
    }
    if (bal === undefined) {
      const out32 = await callContractRead(contractAddr, `${selectorHex("balanceOf(tag32)")}${tagClean}`);
      bal = decodeU256Le(out32);
    }
    if (bal === undefined) return null;
    const balStr = bal.toString();
    return {
      contract_address: contractAddr.toLowerCase(),
      holder_tag32: tagClean,
      balance_u256: balStr,
      balance_rank: balanceRankHex(balStr),
      last_height: height,
    };
  }

  async function persistCursor(cursor: IndexerCursor): Promise<void> {
    await cfg.ddb.send(
      new PutCommand({
        TableName: tbl("meta"),
        Item: {
          key: "indexer_cursor",
          height: cursor.height,
          block_hash: cursor.block_hash,
          genesis_hash: cursor.genesis_hash,
          indexed_block1_hash: cursor.indexed_block1_hash,
          last_certified_timestamp_ms: cursor.last_certified_timestamp_ms ?? 0,
          updated_at: new Date().toISOString(),
        },
      })
    );
    cursorState = { ...cursor };
    emptyBlocksSincePersist = 0;
  }

  async function loadCursor(): Promise<IndexerCursor> {
    if (cursorState) return cursorState;
    const res = await cfg.ddb.send(
      new GetCommand({ TableName: tbl("meta"), Key: { key: "indexer_cursor" } })
    );
    cursorState = {
      height: Number(res?.Item?.height ?? 0),
      block_hash: String(res?.Item?.block_hash ?? ""),
      genesis_hash: String(res?.Item?.genesis_hash ?? ""),
      indexed_block1_hash: String(res?.Item?.indexed_block1_hash ?? ""),
      last_certified_timestamp_ms: Number(res?.Item?.last_certified_timestamp_ms ?? 0),
    };
    return cursorState;
  }

  /**
   * Purges stale rows across chain-scoped secondary tables upon a `genesis_hash` reset so old
   * commitments, nullifiers, txs, contracts, and directory records from a wiped testnet never
   * bleed into the new genesis chain (`EXPLORER-003`).
   */
  async function purgeStaleTablesOnReset(): Promise<void> {
    const tablesToPurge: Array<{ suffix: string; keys: string[] }> = [
      { suffix: "commitments", keys: ["commitment"] },
      { suffix: "nullifiers", keys: ["nullifier"] },
      { suffix: "contract_txs", keys: ["contract_address", "tx_order"] },
      { suffix: "tag_activity", keys: ["caller_tag", "tx_order"] },
      { suffix: "token_holders", keys: ["contract_address", "holder_tag32"] },
      { suffix: "nft_items", keys: ["contract_address", "token_id_hex"] },
      { suffix: "contracts", keys: ["address"] },
      { suffix: "directory", keys: ["category", "deploy_rank"] },
    ];

    for (const { suffix, keys } of tablesToPurge) {
      const tableName = tbl(suffix);
      let exclusiveStartKey: Record<string, unknown> | undefined;
      do {
        const scanResp = await cfg.ddb.send(
          new ScanCommand({
            TableName: tableName,
            ExclusiveStartKey: exclusiveStartKey,
            Limit: 100,
          })
        );
        const items: Record<string, unknown>[] = scanResp?.Items || [];
        for (let i = 0; i < items.length; i += 25) {
          const chunk = items.slice(i, i + 25);
          let unprocessed: Record<string, any[]> | undefined = {
            [tableName]: chunk.map((it) => {
              const Key: Record<string, unknown> = {};
              for (const k of keys) Key[k] = it[k];
              return { DeleteRequest: { Key } };
            }),
          };
          let attempt = 0;
          while (unprocessed && Object.keys(unprocessed).length > 0 && attempt < 6) {
            const resp: { UnprocessedItems?: Record<string, any[]> } = await cfg.ddb.send(
              new BatchWriteCommand({ RequestItems: unprocessed })
            );
            unprocessed = resp?.UnprocessedItems;
            if (unprocessed && Object.keys(unprocessed).length > 0) {
              attempt++;
              if (attempt < 6 && retryDelay > 0) {
                await new Promise((r) => setTimeout(r, retryDelay * (1 << attempt)));
              }
            }
          }
          const remaining = unprocessed
            ? Object.values(unprocessed).reduce((acc, arr) => acc + (arr?.length ?? 0), 0)
            : 0;
          if (remaining > 0) {
            throw new Error(
              `DynamoDB chain-reset purge failed: ${remaining} unprocessed delete(s) on ${tableName}`
            );
          }
        }
        exclusiveStartKey = scanResp?.LastEvaluatedKey;
      } while (exclusiveStartKey);
    }
  }

  const allowResetPurge = cfg.allowChainResetPurge === true;
  const requiredResetPolls = Math.max(1, Math.floor(cfg.resetConfirmPolls ?? 3));
  const trustedValidators: readonly string[] =
    cfg.trustedValidators ?? (cfg.chainId === 4314 ? MARANAIA_TRUSTED_VALIDATORS : []);
  let pendingResetFingerprint: string | null = null;
  let pendingResetCount = 0;

  async function verifyFinalityCertificateForReset(
    expectedGenesis: string,
    tip: number,
    cur: IndexerCursor,
    liveBlock1Hash: string
  ): Promise<{ minTimestampMs: number; maxTimestampMs: number }> {
    // Defense-in-depth: automatic genesis resets are unconditionally disabled on Mainnet 4134 (`EXPLORER-008`, `FORTSCAN-001`)
    if (cfg.chainId === 4134) {
      throw new Error(
        `EXPLORER-008: refusing automatic destructive DynamoDB purge on Mainnet chain 4134`
      );
    }
    let rawCert: any;
    try {
      rawCert = await cfg.rpcFetch<any>("/finality/latest");
    } catch (err: any) {
      throw new Error(
        `EXPLORER-008: /finality/latest unavailable while confirming chain reset (${err?.message || err}); refusing destructive purge`
      );
    }
    const res = verifyFinalityCertificateQuorum(
      rawCert,
      cfg.chainId,
      expectedGenesis,
      trustedValidators
    );
    // PQ-001: Require cert.height === tip so stale historical certificates cannot authorize resets
    if (res.height !== tip) {
      throw new Error(
        `PQ-001: /finality/latest height (${res.height}) != /status tip (${tip}); refusing destructive purge`
      );
    }
    // FORTSCAN-001: NEVER skip strictly monotonic validator-signed timestamp check on cross-genesis resets!
    // Every reset (same-genesis OR different genesis_hash) MUST carry a strictly newer certified timestamp.
    const lastTs = cur.last_certified_timestamp_ms ?? 0;
    if (res.minTimestampMs <= lastTs) {
      throw new Error(
        `FORTSCAN-001 / PQ-001: reset certificate timestamp (${res.minTimestampMs}) is not strictly newer than last certified cursor timestamp (${lastTs}); refusing destructive purge`
      );
    }
    const isGenesisReset = Boolean(cur.genesis_hash && expectedGenesis !== cur.genesis_hash);
    if (!isGenesisReset) {
      const hasConflictingBlock1 = Boolean(
        cur.indexed_block1_hash && liveBlock1Hash && liveBlock1Hash !== cur.indexed_block1_hash
      );
      if (!hasConflictingBlock1) {
        throw new Error(
          `PQ-001: reset certificate lacks a conflicting block #1 hash; refusing destructive purge`
        );
      }
    }
    return { minTimestampMs: res.minTimestampMs, maxTimestampMs: res.maxTimestampMs };
  }

  /**
   * Detects chain resets by comparing stored `height > tip`, `genesis_hash`, `indexed_block1_hash`
   * (catches resets even when `genesis_hash` is reused and new tip >= old height!), and stored
   * `block_hash` at `cursor.height` against live RPC (`EXPLORER-003`, hardened by `EXPLORER-008`).
   *
   * Safety guards (`EXPLORER-008`):
   * 1. Rejects malformed `/status` or transient `tip === 0` responses without purging.
   * 2. UNCONDITIONALLY refuses destructive purge on Mainnet (`chainId === 4134`).
   * 3. On non-mainnet chains, requires explicit `ALLOW_CHAIN_RESET_PURGE=1`, a verified
   *    `/finality/latest` certificate matching `liveGenesis` & `chainId`, AND `resetConfirmPolls`
   *    (default 3) consecutive matching polls before wiping DynamoDB.
   */
  async function ensureChainContinuity(): Promise<{
    cursor: IndexerCursor;
    tip: number;
    genesisHash: string;
    block1Hash: string;
  }> {
    const status = await cfg.rpcFetch<any>("/status");
    const rawTip = status?.finalized_height ?? status?.height;
    const tip = Number(rawTip);
    if (rawTip === undefined || rawTip === null || !Number.isSafeInteger(tip) || tip < 0) {
      throw new Error(
        `EXPLORER-008: malformed /status response missing valid finalized_height/height (${String(rawTip)})`
      );
    }
    const liveGenesis = normHex(status?.genesis_hash || "");
    if (!/^[0-9a-f]{64}$/.test(liveGenesis)) {
      throw new Error(
        `EXPLORER-008: malformed /status response missing valid 64-hex genesis_hash`
      );
    }
    let cur = await loadCursor();
    if (cur.height > 0 && tip === 0) {
      throw new Error(
        `EXPLORER-008: RPC reported tip=0 while cursor is at height ${cur.height} (likely restarting/lagging replica); refusing destructive purge`
      );
    }
    const liveBlock1Hash = tip >= 1 ? await fetchBlockHashAt(1) : "";

    let resetNeeded = false;
    let resetReason = "";
    if (cur.height > tip) {
      resetNeeded = true;
      resetReason = `cursor height ${cur.height} > live tip ${tip}`;
    } else if (cur.genesis_hash && liveGenesis && cur.genesis_hash !== liveGenesis) {
      resetNeeded = true;
      resetReason = "genesis_hash mismatch";
    } else if (cur.indexed_block1_hash && liveBlock1Hash && cur.indexed_block1_hash !== liveBlock1Hash) {
      resetNeeded = true;
      resetReason = "indexed_block1_hash mismatch (reused genesis_hash across reset)";
    } else if (cur.height > 0 && cur.block_hash) {
      const liveHash = await fetchBlockHashAt(cur.height);
      if (liveHash && liveHash !== cur.block_hash) {
        resetNeeded = true;
        resetReason = `block_hash mismatch at cursor height ${cur.height}`;
      }
    }

    if (resetNeeded) {
      // EXPLORER-008 Rule 1: NEVER auto-purge Mainnet (Chain 4134) under any circumstances!
      if (cfg.chainId === 4134) {
        pendingResetFingerprint = null;
        pendingResetCount = 0;
        console.error(
          `[index-worker] CRITICAL EXPLORER-008: Chain discontinuity detected on MAINNET 4134 (${resetReason}). Refusing automatic destructive DynamoDB purge; manual operator intervention required.`
        );
        throw new Error(
          `EXPLORER-008: refusing automatic destructive DynamoDB purge on Mainnet chain 4134 (${resetReason})`
        );
      }

      // EXPLORER-008 Rule 2: Require explicit opt-in ALLOW_CHAIN_RESET_PURGE=1 even on testnet.
      if (!allowResetPurge) {
        pendingResetFingerprint = null;
        pendingResetCount = 0;
        console.error(
          `[index-worker] EXPLORER-008: Chain reset detected on chain ${cfg.chainId} (${resetReason}) but ALLOW_CHAIN_RESET_PURGE is disabled; refusing destructive purge.`
        );
        throw new Error(
          `EXPLORER-008: chain reset detected on chain ${cfg.chainId} (${resetReason}) but ALLOW_CHAIN_RESET_PURGE is disabled`
        );
      }

      // EXPLORER-008 + PQ-001 Rule 3: Cross-check verified /finality/latest at exact tip & monotonic timestamp.
      const resetCert = await verifyFinalityCertificateForReset(
        liveGenesis,
        tip,
        cur,
        liveBlock1Hash
      );

      // EXPLORER-008 Rule 4: Require consecutive matching polls before executing destructive purge.
      const fingerprint = `${liveGenesis}:${liveBlock1Hash}:${resetReason}`;
      if (pendingResetFingerprint === fingerprint) {
        pendingResetCount += 1;
      } else {
        pendingResetFingerprint = fingerprint;
        pendingResetCount = 1;
      }
      if (pendingResetCount < requiredResetPolls) {
        console.warn(
          `[index-worker] EXPLORER-008: Chain reset candidate on chain ${cfg.chainId} (${resetReason}); confirmation ${pendingResetCount}/${requiredResetPolls} — deferring purge.`
        );
        throw new Error(
          `EXPLORER-008: chain reset confirmation pending (${pendingResetCount}/${requiredResetPolls}) on chain ${cfg.chainId}: ${resetReason}`
        );
      }

      pendingResetFingerprint = null;
      pendingResetCount = 0;
      console.warn(
        `[index-worker] Confirmed chain reset on chain ${cfg.chainId} (${resetReason}) after ${requiredResetPolls} polls + finality verification. Purging stale rows and resetting cursor.`
      );
      contractInterfacesCache.clear();
      contractCodeVerifiedCache.clear();
      reconcileFailureCounts.clear();
      await purgeStaleTablesOnReset();
      cur = {
        height: 0,
        block_hash: "",
        genesis_hash: liveGenesis,
        indexed_block1_hash: liveBlock1Hash,
        last_certified_timestamp_ms: resetCert.minTimestampMs,
      };
      await persistCursor(cur);
      // Also clear on_demand_cursor so the Solid app restarts cleanly on the new chain
      await cfg.ddb.send(
        new PutCommand({
          TableName: tbl("meta"),
          Item: {
            key: "on_demand_cursor",
            height: 0,
            block_hash: "",
            genesis_hash: liveGenesis,
            indexed_block1_hash: liveBlock1Hash,
            updated_at: new Date().toISOString(),
          },
        })
      );
    } else {
      pendingResetFingerprint = null;
      pendingResetCount = 0;
      let updated = false;
      if (!cur.genesis_hash && liveGenesis) {
        cur = { ...cur, genesis_hash: liveGenesis };
        updated = true;
      }
      if (!cur.indexed_block1_hash && liveBlock1Hash) {
        cur = { ...cur, indexed_block1_hash: liveBlock1Hash };
        updated = true;
      }
      if (updated) {
        cursorState = cur;
      }
    }

    return { cursor: cur, tip, genesisHash: liveGenesis, block1Hash: liveBlock1Hash };
  }

  /**
   * Indexes a single block's secondary tables (DOES NOT advance cursor on its own —
   * caller advances the contiguous cursor ONLY after every write succeeds!).
   */
  async function indexBlockRows(block: any): Promise<{ writes: number }> {
    const height: number = block?.header?.height ?? 0;
    const timestampMs: number = block?.header?.timestamp_ms ?? Date.now();
    const txs: any[] = block?.txs || [];
    const receipts: any[] = block?.receipts || [];

    if (txs.length === 0) {
      return { writes: 0 };
    }

    const commitments: Record<string, unknown>[] = [];
    const nullifiers: Record<string, unknown>[] = [];
    const contractTxs: Record<string, unknown>[] = [];
    const tagActivities: Record<string, unknown>[] = [];
    const holdersMap = new Map<string, Record<string, unknown>>();
    const nftItemsMap = new Map<string, Record<string, unknown>>();

    for (let i = 0; i < txs.length; i++) {
      const tx = txs[i];
      const rcpt = receipts[i];
      const txHash = normHex(rcpt?.tx_hash);
      const success = Boolean(rcpt?.success);
      const fuel = Number(rcpt?.fuel_consumed ?? 0);
      const order = txOrderKey(height, i);

      if (success && rcpt?.deployed_contract) {
        const ifaces = await detectAndIndexContract(rcpt.deployed_contract, height, txHash);
        contractInterfacesCache.set(String(rcpt.deployed_contract).toLowerCase(), ifaces);
      }

      if (tx?.kind?.Shielded) {
        const s = tx.kind.Shielded;
        // Only index output commitments & spent nullifiers for SUCCEEDED transactions (EXPLORER-003)
        if (success) {
          const cms: unknown[] = s.output_commitments || [];
          cms.forEach((cm, idx) => {
            const cmHex = normHex(cm);
            if (cmHex.length === 64) {
              commitments.push({
                commitment: cmHex,
                block_height: height,
                tx_hash: txHash,
                output_index: idx,
              });
            }
          });

          const nfs: unknown[] = s.nullifiers || [];
          nfs.forEach((nf, idx) => {
            const nfHex = normHex(nf);
            if (nfHex.length === 64) {
              nullifiers.push({
                nullifier: nfHex,
                block_height: height,
                tx_hash: txHash,
                nf_index: idx,
              });
            }
          });
        }

        const payloadHex = normHex(s.payload);
        const sel = payloadHex.length >= 8 ? `0x${payloadHex.slice(0, 8)}` : undefined;
        const target = (s.target_contract || rcpt?.deployed_contract || "").toLowerCase();
        const callerTag = normHex(s.caller_tag);

        if (target) {
          contractTxs.push({
            contract_address: target,
            tx_order: order,
            tx_hash: txHash,
            block_height: height,
            selector: sel,
            caller_tag: callerTag && !/^0+$/.test(callerTag) ? callerTag : undefined,
            success,
            fuel,
            timestamp_ms: timestampMs,
            kind: rcpt?.deployed_contract ? "deploy" : "call",
          });

          // Gate per-tag caller history indexing strictly behind explicit opt-in (`EXPLORER-006`)
          if (enableTagActivityIndex && callerTag && !/^0+$/.test(callerTag)) {
            tagActivities.push({
              caller_tag: callerTag,
              tx_order: order,
              tx_hash: txHash,
              contract_address: target,
              selector: sel,
              success,
              timestamp_ms: timestampMs,
              event_kind: rcpt?.deployed_contract ? "deploy" : "call",
            });
          }

          if (success) {
            const ifaces = await getContractInterfaces(target);
            if (ifaces.some((std) => PUBLIC_HOLDER_STANDARDS.has(std))) {
              const candidateTags = new Set<string>();
              if (callerTag && !/^0+$/.test(callerTag)) candidateTags.add(callerTag);
              // Extract raw 32B participant tags from v0.9.4 tag40 (40B = 80 hex) and legacy tag32 (32B = 64 hex) calls
              if (sel === SEL_TRANSFER_40 && payloadHex.length >= 8 + 80) {
                candidateTags.add(payloadHex.slice(8, 72));
              } else if (
                (sel === SEL_TRANSFER_FROM_40 ||
                  sel === SEL_SAFE_TRANSFER_721_40 ||
                  sel === SEL_SAFE_TRANSFER_1155_40) &&
                payloadHex.length >= 8 + 160
              ) {
                candidateTags.add(payloadHex.slice(8, 72));
                candidateTags.add(payloadHex.slice(88, 152));
              } else if ((sel === SEL_MINT_2_40 || sel === SEL_MINT_NFT_40) && payloadHex.length >= 8 + 80) {
                candidateTags.add(payloadHex.slice(8, 72));
              } else if (sel === SEL_TRANSFER && payloadHex.length >= 8 + 64) {
                candidateTags.add(payloadHex.slice(8, 72));
              } else if (sel === SEL_TRANSFER_FROM && payloadHex.length >= 8 + 128) {
                candidateTags.add(payloadHex.slice(8, 72));
                candidateTags.add(payloadHex.slice(72, 136));
              } else if ((sel === SEL_MINT_2 || sel === SEL_MINT_NFT) && payloadHex.length >= 8 + 64) {
                candidateTags.add(payloadHex.slice(8, 72));
              } else if (sel === SEL_SAFE_TRANSFER_1155 && payloadHex.length >= 8 + 128) {
                candidateTags.add(payloadHex.slice(8, 72));
                candidateTags.add(payloadHex.slice(72, 136));
              }
              for (const tag of candidateTags) {
                const holderRow = await refreshPublicHolderBalance(target, tag, height);
                if (holderRow) {
                  holdersMap.set(`${target}:${tag}`, holderRow);
                }
              }
            }

            // Populate nft_items for FRC-721 / FRC-1155 transfers & mints (EXPLORER-003, v0.9.4 tag40 + legacy tag32)
            if (ifaces.some((std) => NFT_STANDARDS.has(std))) {
              let tokenIdHex: string | null = null;
              let ownerTag: string | null = null;
              let supply = "1";
              if (
                (sel === SEL_TRANSFER_FROM_40 || sel === SEL_SAFE_TRANSFER_721_40) &&
                payloadHex.length >= 8 + 160 + 64
              ) {
                ownerTag = payloadHex.slice(88, 152);
                tokenIdHex = payloadHex.slice(168, 232);
              } else if ((sel === SEL_MINT_2_40 || sel === SEL_MINT_NFT_40) && payloadHex.length >= 8 + 80 + 64) {
                ownerTag = payloadHex.slice(8, 72);
                tokenIdHex = payloadHex.slice(88, 152);
              } else if (sel === SEL_SAFE_TRANSFER_1155_40 && payloadHex.length >= 8 + 160 + 128) {
                ownerTag = payloadHex.slice(88, 152);
                tokenIdHex = payloadHex.slice(168, 232);
                supply = u256LeHexToBigInt(payloadHex.slice(232, 296)).toString();
              } else if (sel === SEL_TRANSFER_FROM && payloadHex.length >= 8 + 192) {
                ownerTag = payloadHex.slice(72, 136);
                tokenIdHex = payloadHex.slice(136, 200);
              } else if ((sel === SEL_MINT_2 || sel === SEL_MINT_NFT) && payloadHex.length >= 8 + 128) {
                ownerTag = payloadHex.slice(8, 72);
                tokenIdHex = payloadHex.slice(72, 136);
              } else if (sel === SEL_SAFE_TRANSFER_1155 && payloadHex.length >= 8 + 256) {
                ownerTag = payloadHex.slice(72, 136);
                tokenIdHex = payloadHex.slice(136, 200);
                supply = u256LeHexToBigInt(payloadHex.slice(200, 264)).toString();
              }
              if (tokenIdHex && ownerTag && !/^0+$/.test(ownerTag)) {
                nftItemsMap.set(`${target}:${tokenIdHex}`, {
                  contract_address: target,
                  token_id_hex: tokenIdHex,
                  owner_tag32: ownerTag,
                  supply,
                  last_height: height,
                });
              }
            }
          }
        }
      }
    }

    // All secondary table writes MUST succeed before caller advances the contiguous cursor!
    await Promise.all([
      batchPutWithClient(cfg.ddb, tbl("commitments"), commitments, ["commitment"], retryDelay),
      batchPutWithClient(cfg.ddb, tbl("nullifiers"), nullifiers, ["nullifier"], retryDelay),
      batchPutWithClient(
        cfg.ddb,
        tbl("contract_txs"),
        contractTxs,
        ["contract_address", "tx_order"],
        retryDelay
      ),
      batchPutWithClient(
        cfg.ddb,
        tbl("tag_activity"),
        tagActivities,
        ["caller_tag", "tx_order"],
        retryDelay
      ),
      batchPutWithClient(
        cfg.ddb,
        tbl("token_holders"),
        Array.from(holdersMap.values()),
        ["contract_address", "holder_tag32"],
        retryDelay
      ),
      batchPutWithClient(
        cfg.ddb,
        tbl("nft_items"),
        Array.from(nftItemsMap.values()),
        ["contract_address", "token_id_hex"],
        retryDelay
      ),
    ]);

    return {
      writes:
        commitments.length +
        nullifiers.length +
        contractTxs.length +
        tagActivities.length +
        holdersMap.size +
        nftItemsMap.size,
    };
  }

  /**
   * Processes one block strictly in contiguous order. Rejects out-of-order leaps AND parent-hash
   * mismatches so `indexer_cursor` NEVER skips a missed block or appends onto a forked chain
   * (`Astra FORTSCAN-004`, `EXPLORER-003`).
   */
  async function processContiguousBlock(
    block: any,
    genesisHash: string,
    forceFlushEmpty = false,
    block1Hash = ""
  ): Promise<{ indexed: boolean; gapDetected: boolean; parentMismatch: boolean; writes: number }> {
    const height = Number(block?.header?.height ?? 0);
    const cur = await loadCursor();

    if (height <= cur.height) {
      return { indexed: false, gapDetected: false, parentMismatch: false, writes: 0 };
    }
    if (height > cur.height + 1) {
      return { indexed: false, gapDetected: true, parentMismatch: false, writes: 0 };
    }
    const parentHash = normHex(block?.header?.parent_hash || "");
    if (cur.height > 0 && cur.block_hash && parentHash && parentHash !== cur.block_hash) {
      return { indexed: false, gapDetected: false, parentMismatch: true, writes: 0 };
    }

    const { writes } = await indexBlockRows(block);
    const blockHash = normHex(block?.block_hash || "");
    const resolvedBlock1 =
      height === 1 && blockHash
        ? blockHash
        : block1Hash || cur.indexed_block1_hash;
    // FORTSCAN-001: NEVER advance `last_certified_timestamp_ms` from unsigned `block.header.timestamp_ms`;
    // it MUST advance exclusively from cryptographically verified ML-DSA-65 `FinalityCertificate` fields.
    const nextCursor: IndexerCursor = {
      height,
      block_hash: blockHash,
      genesis_hash: genesisHash || cur.genesis_hash,
      indexed_block1_hash: resolvedBlock1,
      last_certified_timestamp_ms: cur.last_certified_timestamp_ms ?? 0,
    };

    if (writes > 0) {
      await persistCursor(nextCursor);
      return { indexed: true, gapDetected: false, parentMismatch: false, writes: writes + 1 };
    }

    // Empty block: advance in-memory cursor immediately and flush periodically to stop infinite 30s re-fetch!
    cursorState = nextCursor;
    emptyBlocksSincePersist++;
    if (forceFlushEmpty || emptyBlocksSincePersist >= EMPTY_BLOCK_FLUSH_INTERVAL) {
      await persistCursor(nextCursor);
      return { indexed: true, gapDetected: false, parentMismatch: false, writes: 1 };
    }
    return { indexed: true, gapDetected: false, parentMismatch: false, writes: 0 };
  }

  function enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const p = serializedQueue.then(fn, fn);
    serializedQueue = p.then(
      () => undefined,
      () => undefined
    );
    return p;
  }

  /**
   * Advances `last_certified_timestamp_ms` strictly from a cryptographically verified
   * ML-DSA-65 `/finality/latest` quorum certificate (`FORTSCAN-001`). Unsigned block headers
   * are never trusted to advance this anti-replay watermark.
   */
  async function syncCertifiedTimestamp(genesisHash: string, tip: number): Promise<void> {
    if (tip < 1 || trustedValidators.length === 0) return;
    try {
      const rawCert = await cfg.rpcFetch<any>("/finality/latest");
      const res = verifyFinalityCertificateQuorum(
        rawCert,
        cfg.chainId,
        genesisHash,
        trustedValidators
      );
      if (res.height > tip) return;
      const cur = await loadCursor();
      const prevTs = cur.last_certified_timestamp_ms ?? 0;
      if (res.minTimestampMs > prevTs) {
        await persistCursor({
          ...cur,
          genesis_hash: genesisHash || cur.genesis_hash,
          last_certified_timestamp_ms: res.minTimestampMs,
        });
      }
    } catch {
      // Best-effort during normal catchUp; reset verification fails closed in verifyFinalityCertificateForReset.
    }
  }

  async function catchUp(): Promise<number> {
    if (catchUpInFlight) return catchUpInFlight;
    catchUpInFlight = enqueue(async () => {
      const { cursor, tip, genesisHash, block1Hash } = await ensureChainContinuity();
      let curH = cursor.height;
      console.log(`[index-worker] Chain ${cfg.chainId}: cursor=#${curH}, tip=#${tip}`);

      while (curH < tip) {
        const from = curH + 1;
        const to = Math.min(tip, from + 19);
        const batch = await cfg.rpcFetch<{ blocks: any[] }>(
          `/blocks?from=${from}&to=${to}&witnesses=false`
        );
        const blocks = (batch.blocks || []).sort(
          (a, b) => Number(a?.header?.height ?? 0) - Number(b?.header?.height ?? 0)
        );
        if (blocks.length === 0) break;

        for (const blk of blocks) {
          const blkH = Number(blk?.header?.height ?? 0);
          const isAtTip = blkH >= tip;
          const res = await processContiguousBlock(blk, genesisHash, isAtTip, block1Hash);
          if (res.gapDetected) {
            throw new Error(
              `RPC /blocks gap detected: expected height ${curH + 1}, received ${blkH}`
            );
          }
          if (res.parentMismatch) {
            throw new Error(
              `RPC /blocks parent_hash mismatch at height ${blkH}; chain continuity check required`
            );
          }
          if (res.indexed) {
            curH = blkH;
            if (res.writes > 1) {
              console.log(`[index-worker] Indexed block #${blkH} (${res.writes} writes)`);
            }
          }
        }
      }
      await syncCertifiedTimestamp(genesisHash, tip);
      return curH;
    }).finally(() => {
      catchUpInFlight = null;
    });
    return catchUpInFlight;
  }

  async function handleLiveBlock(
    block: any
  ): Promise<{ indexed: boolean; gapDetected: boolean; parentMismatch: boolean; writes: number }> {
    const res = await enqueue(async () => {
      const cur = await loadCursor();
      return processContiguousBlock(block, cur.genesis_hash, false);
    });
    if (res.gapDetected || res.parentMismatch) {
      await catchUp();
    }
    return res;
  }

  return {
    indexBlock: indexBlockRows,
    detectAndIndexContract,
    fetchCodeWithRetry,
    reconcileMissingContractCode,
    loadCursor,
    ensureChainContinuity,
    processContiguousBlock,
    catchUp,
    handleLiveBlock,
  };
}

async function defaultRpcFetch<T>(rpcPath: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    accept: "application/json",
    ...(init?.body ? { "content-type": "application/json" } : {}),
    ...(RPC_API_KEY ? { "x-api-key": RPC_API_KEY } : {}),
  };
  const res = await fetch(`${RPC_HTTP}${rpcPath}`, {
    ...init,
    headers,
    signal: init?.signal ?? AbortSignal.timeout(DEFAULT_RPC_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`RPC ${rpcPath} HTTP ${res.status}`);
  return (await res.json()) as T;
}

const CONFIGURED_TRUSTED_VALIDATORS = process.env.FORTSCAN_TRUSTED_VALIDATORS
  ? process.env.FORTSCAN_TRUSTED_VALIDATORS.split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  : undefined;

const defaultIndexer = createIndexer({
  chainId: CHAIN_ID,
  tablePrefix: TABLE_PREFIX,
  ddb: defaultDdb,
  rpcFetch: defaultRpcFetch,
  allowChainResetPurge: process.env.ALLOW_CHAIN_RESET_PURGE === "1",
  resetConfirmPolls: Math.max(1, Number(process.env.FORTSCAN_RESET_CONFIRM_POLLS || "3")),
  trustedValidators: CONFIGURED_TRUSTED_VALIDATORS,
});

export const indexBlock = defaultIndexer.indexBlock;

function startWsLoop() {
  let ws: WebSocket | null = null;
  const connect = () => {
    console.log(`[index-worker] Connecting WS ${RPC_WS}...`);
    ws = new WebSocket(RPC_WS, {
      headers: RPC_API_KEY ? { "x-api-key": RPC_API_KEY } : undefined,
    });
    ws.on("open", () => {
      console.log("[index-worker] Subscribed to newBlocks");
      ws?.send(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "fort_subscribe", params: ["newBlocks"] }));
    });
    ws.on("message", async (raw) => {
      try {
        const msg = JSON.parse(raw.toString());
        if (msg?.method === "fort_subscription" && msg.params?.result?.header) {
          const res = await defaultIndexer.handleLiveBlock(msg.params.result);
          if (res.indexed && res.writes > 1) {
            console.log(
              `[index-worker] Live indexed block #${msg.params.result.header.height} (${res.writes} writes)`
            );
          }
        }
      } catch (err) {
        console.error("[index-worker] WS message error:", err);
      }
    });
    ws.on("close", () => {
      console.warn("[index-worker] WS closed; reconnecting in 5s");
      setTimeout(connect, 5_000);
    });
    ws.on("error", (err) => {
      console.warn("[index-worker] WS error:", err.message);
    });
  };
  connect();

  // Serialized safety backfill poll every 30s
  setInterval(() => {
    defaultIndexer
      .catchUp()
      .catch((err) => console.warn("[index-worker] backfill poll:", err.message));
  }, 30_000);

  // Periodic LIVE-007 repair for any contract rows missing code_hash or code_size > 0
  setInterval(() => {
    defaultIndexer
      .reconcileMissingContractCode()
      .then((r) => {
        if (r.repaired > 0 || r.failed > 0) {
          console.log(
            `[index-worker] LIVE-007 periodic code reconcile: scanned=${r.scanned} missing=${r.missing} repaired=${r.repaired} failed=${r.failed}`
          );
        }
      })
      .catch((err) => console.warn("[index-worker] code reconcile poll:", err.message));
  }, RECONCILE_MISSING_CODE_INTERVAL_MS);
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  defaultIndexer
    .catchUp()
    .catch((err) => console.warn("[index-worker] initial catchUp warning:", err.message))
    .finally(() => {
      startWsLoop();
      // Run initial LIVE-007 reconcile asynchronously in the background so WS ingestion starts immediately
      void defaultIndexer
        .reconcileMissingContractCode()
        .then((r) => {
          if (r.missing > 0) {
            console.log(
              `[index-worker] LIVE-007 startup code reconcile: scanned=${r.scanned} missing=${r.missing} repaired=${r.repaired} failed=${r.failed}`
            );
          }
        })
        .catch((err) => console.warn("[index-worker] initial code reconcile warning:", err.message));
    });
}
