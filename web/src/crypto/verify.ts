/**
 * Client-Side Cryptographic Verification for Fortscan:
 * 1. FIP-104 `supply_root` (v1/v2/v3/v4) recomputation & 100M FORT conservation invariant checks
 * 2. Multi-validator ML-DSA-65 `FinalityCertificate` verification (`fort:ckpt:v2:` + `fort:sig:v1`)
 *    matching `fort-node/src/sync.rs` and `libfortitude/src/rpc.ts` byte-for-byte
 * 3. Canonical `BlockHeader` (`fort:blk:hdr:v3:`..`v7:`, including V15 `genesis_hash`-bound v7)
 *    hash verification & header-to-certificate `supply_root` binding
 */

import { sha3_256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import {
  bytesToHex,
  concatBytes,
  decodeFortAddress,
  encodeFortAddress,
  hexToBytes,
  normalizeHex,
} from "../codec/fip4";

const te = new TextEncoder();

export const FORT_BASE = 10n ** 18n;
export const MAX_SUPPLY_CAP = 100_000_000n * FORT_BASE;
export const GENESIS_VESTING_CAP = 40_000_000n * FORT_BASE;
export const REWARDS_POOL_CAP = 60_000_000n * FORT_BASE;

/** Role 0 Grexie Development Treasury 10y vesting cap (`8,000,000 FORT`). */
export const ROLE0_GREXIE_DEV_CAP = 8_000_000n * FORT_BASE;
/** Explicit Block-0 genesis release for Role 0 Grexie Development Treasury (`350,000 FORT`, NOT `cap / 10`). */
export const ROLE0_INITIAL_RELEASE_FORT = 350_000n * FORT_BASE;
/** Immutable Block-0 `FIP-119` Genesis Liquidity Pool cap (`500,000 FORT`, immediate at genesis). */
export const LIQUIDITY_POOL_CAP = 500_000n * FORT_BASE;
/** Immutable Block-0 Grexie Advisory Pool cap (`500,000 FORT`). */
export const ADVISORY_POOL_CAP = 500_000n * FORT_BASE;
/** Immutable Block-0 Grexie Investor Pool cap (`1,000,000 FORT`). */
export const INVESTOR_POOL_CAP = 1_000_000n * FORT_BASE;
/** Combined Block-0 Grexie custody pools (`500K Liquidity + 500K Advisory + 1M Investor = 2,000,000 FORT`). */
export const GREXIE_POOLS_TOTAL_CAP =
  LIQUIDITY_POOL_CAP + ADVISORY_POOL_CAP + INVESTOR_POOL_CAP;
/** Block-0 `SupplySnapshot.grexie_treasury_emitted` (`350K Dev + 2M Grexie pools = 2,350,000 FORT`). */
export const GREXIE_GENESIS_EMITTED_FORT =
  ROLE0_INITIAL_RELEASE_FORT + GREXIE_POOLS_TOTAL_CAP;
/** Total Block-0 genesis float (`2.79M DAO + 210K FIP-120 Bug Bounty + 350K Dev + 500K FIP-119 Liquidity = 3,850,000 FORT`). */
export const GENESIS_FLOAT_FORT = 3_850_000n * FORT_BASE;
/** Grants DAO lifetime custody after Pool 3 host-enforced 70/30 split (`15M + 6M + 4.9M + 2M = 27,900,000 FORT`). */
export const DAO_TOTAL_CAP = 27_900_000n * FORT_BASE;
/** Grants DAO Block-0 genesis release (`1.5M + 600K + 490K + 200K = 2,790,000 FORT`). */
export const DAO_GENESIS_UNLOCK_FORT = 2_790_000n * FORT_BASE;
/** Pool 3 Grants DAO Security & Audits 70% share (`4,900,000 FORT` lifetime, `490,000 FORT` genesis). */
export const DAO_POOL3_AUDITS_CAP = 4_900_000n * FORT_BASE;
export const DAO_POOL3_AUDITS_GENESIS_FORT = 490_000n * FORT_BASE;
/** Pool 3 FIP-120 Bug Bounty 30% share (`2,100,000 FORT` lifetime, `210,000 FORT` genesis = `105K` pre-mainnet + `105K` post-mainnet, `94.5K/yr` post-mainnet). */
export const BUG_BOUNTY_CAP = 2_100_000n * FORT_BASE;
export const BUG_BOUNTY_GENESIS_FORT = 210_000n * FORT_BASE;
export const BUG_BOUNTY_PRE_MAINNET_GENESIS_FORT = 105_000n * FORT_BASE;
export const BUG_BOUNTY_POST_MAINNET_GENESIS_FORT = 105_000n * FORT_BASE;
export const BUG_BOUNTY_ANNUAL_LINEAR_FORT = 94_500n * FORT_BASE;

export const PROTOCOL_VERSION_V10_BFT = 10;
export const PROTOCOL_VERSION_V11_GENESIS_ECON = 11;
export const PROTOCOL_VERSION_V13_080 = 13;
export const PROTOCOL_VERSION_V14_083 = 14;
export const PROTOCOL_VERSION_V15_088 = 15;
export const PROTOCOL_VERSION_V16_089 = 16;
export const PROTOCOL_VERSION_V17_090 = 17;
export const PROTOCOL_VERSION_V18_095 = 18;

export const MARANAIA_TRUSTED_VALIDATORS: readonly string[] = [
  "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
  "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
  "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
  "fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd",
];

const GENESIS_DOMAIN = te.encode("fort:genesis:v1:");
const CKPT_DOMAIN = te.encode("fort:ckpt:v2:");
const FORT_SIG_CONTEXT = te.encode("fort:sig:v1");
const STATE_ROOT_DOMAIN = te.encode("fort:state-root:v1:");
const CUSTODY_STATE_FOLD_DOMAIN = te.encode("fort:state:v2:custody:");
const CUSTODY_NOTES_STATE_FOLD_DOMAIN = te.encode("fort:state:v3:modeb:");
const SPONSOR_STATE_FOLD_DOMAIN = te.encode("fort:state:v4:sponsor:");
const DEFERRED_STATE_FOLD_DOMAIN = te.encode("fort:state:v4:deferred:");
const CHAIN_META_STATE_FOLD_DOMAIN = te.encode("fort:state:v5:meta:");

const MAX_FINALITY_ATTESTATIONS = 256;

// `@noble/post-quantum@0.4.1` runtime public API takes `(pk, msg, sig, ctx?)`
// and wipes the framed message buffer before returning.
const mlDsa65PublicVerify = ml_dsa65.verify as unknown as (
  publicKey: Uint8Array,
  msg: Uint8Array,
  sig: Uint8Array,
  ctx?: Uint8Array
) => boolean;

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

function u128le(n: bigint | string | number): Uint8Array {
  let v = BigInt(n || 0);
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}

function eqBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export type BytesLikeJson = string | number[] | Uint8Array;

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
    const bytes = hexToBytes(clean);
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

/** Canonical chain genesis hash `SHA3-256("fort:genesis:v1:" || u64_le(chainId))`. */
export function defaultGenesisHash(chainId: number): Uint8Array {
  return sha3_256(concatBytes(GENESIS_DOMAIN, u64le(chainId)));
}

/** Base unified state root `SHA3-256("fort:state-root:v1:" || accounts || note || nullifier)`. */
export function computeBaseStateRoot(
  accountsRoot: BytesLikeJson,
  noteRoot: BytesLikeJson,
  nullifierRoot: BytesLikeJson
): Uint8Array {
  return sha3_256(
    concatBytes(
      STATE_ROOT_DOMAIN,
      toCheckedBytes(accountsRoot, 32, "accounts_root"),
      toCheckedBytes(noteRoot, 32, "note_root"),
      toCheckedBytes(nullifierRoot, 32, "nullifier_root")
    )
  );
}

/** Folds optional FIP-115 Mode A `custody_root` (`fort:state:v2:custody:`). */
export function foldCustodyIntoStateRoot(
  baseStateRoot: Uint8Array,
  custodyRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(baseStateRoot, 32, "baseStateRoot");
  if (custodyRoot == null) return base;
  const cust = toCheckedBytes(custodyRoot, 32, "custodyRoot");
  return sha3_256(concatBytes(CUSTODY_STATE_FOLD_DOMAIN, base, cust));
}

/** Folds optional Protocol V13 FIP-115 Mode B `custody_notes_root` (`fort:state:v3:modeb:`). */
export function foldCustodyNotesIntoStateRoot(
  stateRoot: Uint8Array,
  custodyNotesRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(stateRoot, 32, "stateRoot");
  if (custodyNotesRoot == null) return base;
  const cn = toCheckedBytes(custodyNotesRoot, 32, "custodyNotesRoot");
  return sha3_256(concatBytes(CUSTODY_NOTES_STATE_FOLD_DOMAIN, base, cn));
}

/** Folds optional FIP-103 `sponsor_root` (`fort:state:v4:sponsor:`). */
export function foldSponsorIntoStateRoot(
  stateRoot: Uint8Array,
  sponsorRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(stateRoot, 32, "stateRoot");
  if (sponsorRoot == null) return base;
  const sr = toCheckedBytes(sponsorRoot, 32, "sponsorRoot");
  return sha3_256(concatBytes(SPONSOR_STATE_FOLD_DOMAIN, base, sr));
}

/** Folds optional Protocol V15 FIP-117 `deferred_root` (`fort:state:v4:deferred:`). */
export function foldDeferredIntoStateRoot(
  stateRoot: Uint8Array,
  deferredRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(stateRoot, 32, "stateRoot");
  if (deferredRoot == null) return base;
  const dr = toCheckedBytes(deferredRoot, 32, "deferredRoot");
  return sha3_256(concatBytes(DEFERRED_STATE_FOLD_DOMAIN, base, dr));
}

/** Folds optional Protocol V15 `chain_meta_root` (`fort:state:v5:meta:`). */
export function foldChainMetaIntoStateRoot(
  stateRoot: Uint8Array,
  chainMetaRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(stateRoot, 32, "stateRoot");
  if (chainMetaRoot == null) return base;
  const mr = toCheckedBytes(chainMetaRoot, 32, "chainMetaRoot");
  return sha3_256(concatBytes(CHAIN_META_STATE_FOLD_DOMAIN, base, mr));
}

// =========================================================================
// 1. FIP-104 SupplySnapshot `supply_root` & Conservation Verifier
// =========================================================================

export interface SupplySnapshotJson {
  genesis_initial_minted: string;
  validator_rewards_emitted: string;
  validator_pending_liabilities: string;
  ecosystem_grants_emitted: string;
  community_adoption_emitted: string;
  grexie_treasury_emitted: string;
  security_research_emitted: string;
  sponsored_transactions_emitted?: string;
  total_base_fee_burned: string;
  total_contract_burned?: string;
  total_contract_custody?: string;
  total_priority_tips_paid: string;
  legacy_v5_frozen_public_tips: string;
  total_emitted: string;
  issued_net_of_burns: string;
}

export interface SupplyExtJson {
  unspent_sponsor_budgets?: string;
  testnet_genesis_liquid?: string;
  deferred_escrow_total?: string;
}

export interface SupplyVerificationResult {
  schemaVersion: "fort:supply:v1:" | "fort:supply:v2:" | "fort:supply:v3:" | "fort:supply:v4:";
  computedSupplyRoot: string;
  computedSupplyRootV2: string;
  matchesReportedRoot: boolean;
  matchesHeaderRoot: boolean;
  invariantsPassed: boolean;
  checks: Array<{ label: string; passed: boolean; detail: string }>;
}

/**
 * Recomputes `SHA3-256("fort:supply:v3:" || 17 x u128_le)` byte-for-byte
 * matching `crates/fort-state/src/provider.rs::SupplyState::supply_root_v3`.
 */
export function computeFip104SupplyRootV3(
  snap: SupplySnapshotJson,
  ext?: SupplyExtJson
): string {
  const ordered = [
    snap.genesis_initial_minted,
    snap.validator_rewards_emitted,
    snap.validator_pending_liabilities,
    snap.ecosystem_grants_emitted,
    snap.community_adoption_emitted,
    snap.grexie_treasury_emitted,
    snap.security_research_emitted,
    snap.sponsored_transactions_emitted ?? "0",
    snap.total_base_fee_burned,
    snap.total_contract_burned ?? "0",
    snap.total_contract_custody ?? "0",
    snap.total_priority_tips_paid,
    snap.legacy_v5_frozen_public_tips,
    snap.total_emitted,
    snap.issued_net_of_burns,
    ext?.unspent_sponsor_budgets ?? "0",
    ext?.testnet_genesis_liquid ?? "0",
  ];
  const chunks = [te.encode("fort:supply:v3:"), ...ordered.map((v) => u128le(v))];
  return bytesToHex(sha3_256(concatBytes(...chunks)), true);
}

/**
 * Recomputes `SHA3-256("fort:supply:v4:" || 18 x u128_le)` byte-for-byte
 * matching `crates/fort-state/src/provider.rs::SupplyState::supply_root_v4`
 * (FIP-117 Protocol V15 deferred execution escrow commitment).
 */
export function computeFip104SupplyRootV4(
  snap: SupplySnapshotJson,
  ext?: SupplyExtJson
): string {
  const ordered = [
    snap.genesis_initial_minted,
    snap.validator_rewards_emitted,
    snap.validator_pending_liabilities,
    snap.ecosystem_grants_emitted,
    snap.community_adoption_emitted,
    snap.grexie_treasury_emitted,
    snap.security_research_emitted,
    snap.sponsored_transactions_emitted ?? "0",
    snap.total_base_fee_burned,
    snap.total_contract_burned ?? "0",
    snap.total_contract_custody ?? "0",
    snap.total_priority_tips_paid,
    snap.legacy_v5_frozen_public_tips,
    snap.total_emitted,
    snap.issued_net_of_burns,
    ext?.unspent_sponsor_budgets ?? "0",
    ext?.testnet_genesis_liquid ?? "0",
    ext?.deferred_escrow_total ?? "0",
  ];
  const chunks = [te.encode("fort:supply:v4:"), ...ordered.map((v) => u128le(v))];
  return bytesToHex(sha3_256(concatBytes(...chunks)), true);
}

/**
 * Recomputes `SHA3-256("fort:supply:v2:" || 15 x u128_le)` byte-for-byte
 * matching `crates/fort-state/src/provider.rs::SupplyState::supply_root_v2`
 * (FIP-104 v2 / FIP-116 monetary policy upgrade adding `sponsored_transactions_emitted`).
 */
export function computeFip104SupplyRootV2(snap: SupplySnapshotJson): string {
  const ordered = [
    snap.genesis_initial_minted,
    snap.validator_rewards_emitted,
    snap.validator_pending_liabilities,
    snap.ecosystem_grants_emitted,
    snap.community_adoption_emitted,
    snap.grexie_treasury_emitted,
    snap.security_research_emitted,
    snap.sponsored_transactions_emitted ?? "0",
    snap.total_base_fee_burned,
    snap.total_contract_burned ?? "0",
    snap.total_contract_custody ?? "0",
    snap.total_priority_tips_paid,
    snap.legacy_v5_frozen_public_tips,
    snap.total_emitted,
    snap.issued_net_of_burns,
  ];
  const chunks = [te.encode("fort:supply:v2:"), ...ordered.map((v) => u128le(v))];
  return bytesToHex(sha3_256(concatBytes(...chunks)), true);
}

/**
 * Recomputes canonical `FIP-104` `supply_root` byte-for-byte matching
 * `crates/fort-state/src/provider.rs::SupplyState::supply_root_with_ext`:
 * - Uses `fort:supply:v4:` when `ext.deferred_escrow_total > 0`
 * - Uses `fort:supply:v3:` when `ext.unspent_sponsor_budgets > 0` or `ext.testnet_genesis_liquid > 0`
 * - Uses `fort:supply:v2:` when `sponsored_transactions_emitted > 0`
 * - Uses `fort:supply:v1:` otherwise for replay compatibility.
 */
export function computeFip104SupplyRoot(
  snap: SupplySnapshotJson,
  ext?: SupplyExtJson
): string {
  if (BigInt(ext?.deferred_escrow_total || "0") > 0n) {
    return computeFip104SupplyRootV4(snap, ext);
  }
  if (
    BigInt(ext?.unspent_sponsor_budgets || "0") > 0n ||
    BigInt(ext?.testnet_genesis_liquid || "0") > 0n
  ) {
    return computeFip104SupplyRootV3(snap, ext);
  }
  if (BigInt(snap.sponsored_transactions_emitted || "0") > 0n) {
    return computeFip104SupplyRootV2(snap);
  }
  const ordered = [
    snap.genesis_initial_minted,
    snap.validator_rewards_emitted,
    snap.validator_pending_liabilities,
    snap.ecosystem_grants_emitted,
    snap.community_adoption_emitted,
    snap.grexie_treasury_emitted,
    snap.security_research_emitted,
    snap.total_base_fee_burned,
    snap.total_contract_burned ?? "0",
    snap.total_contract_custody ?? "0",
    snap.total_priority_tips_paid,
    snap.legacy_v5_frozen_public_tips,
    snap.total_emitted,
    snap.issued_net_of_burns,
  ];
  const chunks = [te.encode("fort:supply:v1:"), ...ordered.map((v) => u128le(v))];
  return bytesToHex(sha3_256(concatBytes(...chunks)), true);
}

export function verifySupplySnapshotClientSide(
  snap: SupplySnapshotJson,
  chainId: number,
  reportedSupplyRoot?: string | null,
  headerSupplyRoot?: string | null,
  ext?: SupplyExtJson
): SupplyVerificationResult {
  const sponsored = BigInt(snap.sponsored_transactions_emitted || "0");
  const unspentSponsor = BigInt(ext?.unspent_sponsor_budgets || "0");
  const testnetLiquid = BigInt(ext?.testnet_genesis_liquid || "0");
  const deferredEscrow = BigInt(ext?.deferred_escrow_total || "0");

  const computedV1OrAuto = computeFip104SupplyRoot(snap);
  const computedV2 = computeFip104SupplyRootV2(snap);
  const computedV3 = computeFip104SupplyRootV3(snap, ext);
  const computedV4 = computeFip104SupplyRootV4(snap, ext);

  const normReported = reportedSupplyRoot ? normalizeHex(reportedSupplyRoot, true) : null;
  const normHeader = headerSupplyRoot ? normalizeHex(headerSupplyRoot, true) : null;

  const matchedV4Explicit =
    (normReported !== null && normReported === computedV4) ||
    (normHeader !== null && normHeader === computedV4);
  const matchedV3Explicit =
    (normReported !== null && normReported === computedV3) ||
    (normHeader !== null && normHeader === computedV3);
  const matchedV2Explicit =
    (normReported !== null && normReported === computedV2) ||
    (normHeader !== null && normHeader === computedV2);

  let schemaVersion: "fort:supply:v1:" | "fort:supply:v2:" | "fort:supply:v3:" | "fort:supply:v4:";
  let computed: string;
  if (deferredEscrow > 0n || matchedV4Explicit) {
    schemaVersion = "fort:supply:v4:";
    computed = computedV4;
  } else if (unspentSponsor > 0n || testnetLiquid > 0n || matchedV3Explicit) {
    schemaVersion = "fort:supply:v3:";
    computed = computedV3;
  } else if (sponsored > 0n || matchedV2Explicit) {
    schemaVersion = "fort:supply:v2:";
    computed = computedV2;
  } else {
    schemaVersion = "fort:supply:v1:";
    computed = computedV1OrAuto;
  }

  const g = BigInt(snap.genesis_initial_minted || "0");
  const vr = BigInt(snap.validator_rewards_emitted || "0");
  const vp = BigInt(snap.validator_pending_liabilities || "0");
  const eco = BigInt(snap.ecosystem_grants_emitted || "0");
  const com = BigInt(snap.community_adoption_emitted || "0");
  const grx = BigInt(snap.grexie_treasury_emitted || "0");
  const sec = BigInt(snap.security_research_emitted || "0");
  const baseBurn = BigInt(snap.total_base_fee_burned || "0");
  const contractBurn = BigInt(snap.total_contract_burned || "0");
  const custody = BigInt(snap.total_contract_custody || "0");
  const totalEmitted = BigInt(snap.total_emitted || "0");
  const issuedNet = BigInt(snap.issued_net_of_burns || "0");

  const isMonetaryPolicyChain = chainId === 4134 || chainId === 4314;
  const totalBurns = baseBurn + contractBurn;
  const treasuryVested = grx + eco + com + sec + sponsored;
  // Support canonical v0.9+ accounting (genesis_initial_minted == 0, total_emitted includes
  // vested releases) as well as legacy pre-v0.9 snapshots where genesis_initial_minted == 40M.
  const isLegacyPrefunded = g > 0n && totalEmitted === g + vr;
  const expectedEmitted = isLegacyPrefunded ? g + vr : g + treasuryVested + vr;
  const expectedNet =
    chainId === 4134 && totalEmitted >= totalBurns
      ? totalEmitted - totalBurns
      : totalEmitted > totalBurns
        ? totalEmitted - totalBurns
        : 0n;

  const checks = [
    {
      label: "100M FORT Lifetime Hard Cap",
      passed: totalEmitted + vp <= MAX_SUPPLY_CAP,
      detail: "total_emitted + pending <= 100,000,000 FORT",
    },
    {
      label: "40M Genesis Cap (10M Grexie Split + 30M DAO)",
      passed:
        (isLegacyPrefunded ? g <= GENESIS_VESTING_CAP : g + treasuryVested <= GENESIS_VESTING_CAP) &&
        grx <= 10_000_000n * FORT_BASE &&
        eco <= 15_000_000n * FORT_BASE &&
        com <= 6_000_000n * FORT_BASE &&
        sec <= 7_000_000n * FORT_BASE &&
        sponsored <= 2_000_000n * FORT_BASE,
      detail:
        "Grexie 10M (8M Dev 10y [350K Block-0 + 7.65M linear] + 500K FIP-119 Liquidity + 500K Advisory + 1M Investor) + 4 ring-fenced FIP-116 DAO pools (15M / 6M / 7M / 2M, 20y)",
    },
    {
      label: "60M Five-Pillar Rewards Pool Cap",
      passed: vr + vp <= REWARDS_POOL_CAP,
      detail: "validator_rewards_emitted + pending <= 60,000,000 FORT",
    },
    {
      label: "Emission Accounting Equation",
      passed: totalEmitted === expectedEmitted,
      detail: isLegacyPrefunded
        ? "total_emitted == genesis_initial_minted + validator_rewards_emitted (pre-v0.9)"
        : "total_emitted == genesis_initial_minted + treasury_vested_emitted + validator_rewards_emitted",
    },
    {
      label: "Net Burn Conservation Equation",
      passed:
        issuedNet === expectedNet &&
        (chainId !== 4134 || testnetLiquid === 0n) &&
        (!(isMonetaryPolicyChain && (issuedNet > 0n || testnetLiquid > 0n)) ||
          custody + unspentSponsor + deferredEscrow <= issuedNet + testnetLiquid),
      detail:
        chainId === 4134
          ? "issued_net_of_burns == total_emitted - total_burns, testnet_genesis_liquid == 0, and custody + sponsor + deferred <= issued_net_of_burns"
          : "issued_net_of_burns == total_emitted - total_burns and custody + sponsor + deferred <= issued_net_of_burns + testnet_genesis_liquid",
    },
  ];

  return {
    schemaVersion,
    computedSupplyRoot: computed,
    computedSupplyRootV2: computedV2,
    matchesReportedRoot: normReported !== null && computed === normReported,
    matchesHeaderRoot: normHeader !== null && computed === normHeader,
    invariantsPassed: checks.every((c) => c.passed),
    checks,
  };
}

/** 10 nominal 365-day years in ms (Role 0 Grexie Development Treasury). */
export const VESTING_TERM_10Y_MS = 315_360_000_000n;
/** 20 nominal 365-day years in ms (Roles 1..=4 Fortitude Grants DAO pools). */
export const VESTING_TERM_20Y_MS = 630_720_000_000n;

export type VestingPoolKey =
  | "grexie_treasury"
  | "ecosystem_grants"
  | "community_adoption"
  | "security_research"
  | "sponsored_transactions";

export interface Fip101VestingPoolSpec {
  role: 0 | 1 | 2 | 3 | 4;
  key: VestingPoolKey;
  label: string;
  horizonYears: 10 | 20;
  termMs: bigint;
  cap: bigint;
  initialUnlock: bigint;
}

export const FIP101_VESTING_POOLS: readonly Fip101VestingPoolSpec[] = [
  {
    role: 0,
    key: "grexie_treasury",
    label: "Grexie Development Treasury",
    horizonYears: 10,
    termMs: VESTING_TERM_10Y_MS,
    cap: ROLE0_GREXIE_DEV_CAP,
    initialUnlock: ROLE0_INITIAL_RELEASE_FORT,
  },
  {
    role: 1,
    key: "ecosystem_grants",
    label: "DAO Pool 1: Ecosystem Development",
    horizonYears: 20,
    termMs: VESTING_TERM_20Y_MS,
    cap: 15_000_000n * FORT_BASE,
    initialUnlock: 1_500_000n * FORT_BASE,
  },
  {
    role: 2,
    key: "community_adoption",
    label: "DAO Pool 2: Community Adoption",
    horizonYears: 20,
    termMs: VESTING_TERM_20Y_MS,
    cap: 6_000_000n * FORT_BASE,
    initialUnlock: 600_000n * FORT_BASE,
  },
  {
    role: 3,
    key: "security_research",
    label: "DAO Pool 3: Security & Research",
    horizonYears: 20,
    termMs: VESTING_TERM_20Y_MS,
    cap: 7_000_000n * FORT_BASE,
    initialUnlock: 700_000n * FORT_BASE,
  },
  {
    role: 4,
    key: "sponsored_transactions",
    label: "DAO Pool 4: Sponsored Transactions",
    horizonYears: 20,
    termMs: VESTING_TERM_20Y_MS,
    cap: 2_000_000n * FORT_BASE,
    initialUnlock: 200_000n * FORT_BASE,
  },
];

export type GrexieCustodyPoolKey =
  | "grexie_liquidity_pool"
  | "grexie_advisory_pool"
  | "grexie_investor_pool";

export interface GrexieCustodyPoolSpec {
  key: GrexieCustodyPoolKey;
  label: string;
  scheduleLabel: string;
  cap: bigint;
  immediateGenesisUnlock: boolean;
}

export const GREXIE_CUSTODY_POOLS: readonly GrexieCustodyPoolSpec[] = [
  {
    key: "grexie_liquidity_pool",
    label: "Grexie Genesis Liquidity Pool (FIP-119)",
    scheduleLabel: "Immediate · Public Disclosure",
    cap: LIQUIDITY_POOL_CAP,
    immediateGenesisUnlock: true,
  },
  {
    key: "grexie_advisory_pool",
    label: "Grexie Advisory Pool",
    scheduleLabel: "4y linear · 30d Mainnet / 0d Maranaia cliff",
    cap: ADVISORY_POOL_CAP,
    immediateGenesisUnlock: false,
  },
  {
    key: "grexie_investor_pool",
    label: "Grexie Investor Pool",
    scheduleLabel: "180d linear · 30d Mainnet / 0d Maranaia cliff",
    cap: INVESTOR_POOL_CAP,
    immediateGenesisUnlock: false,
  },
];

/** Storage key `"fip101:v1:config"` hex-encoded for Role 0 vesting contract lookup. */
export const FIP101_CONFIG_STORAGE_KEY_HEX = "6669703130313a76313a636f6e666967";

/**
 * Parses `genesis_ms` (u64 little-endian at bytes `[1..9]`) from on-chain Role 0
 * `fip101:v1:config` storage (`role: u8 || genesis_ms: u64_le || ...`).
 */
export function parseFip101ConfigGenesisMs(valueHex: string | null | undefined): number | null {
  if (!valueHex) return null;
  const clean = valueHex.trim().replace(/^0x/i, "");
  if (clean.length < 18 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  let ms = 0n;
  for (let i = 0; i < 8; i++) {
    const byteHex = clean.slice(2 + i * 2, 4 + i * 2);
    ms |= BigInt(parseInt(byteHex, 16)) << BigInt(i * 8);
  }
  const num = Number(ms);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

/**
 * Exact integer FIP-101 / FIP-116 / FIP-119 cumulative vested entitlement matching
 * `crates/fort-state/src/vesting.rs::vested` bit-for-bit:
 * - Role 0 (`grexie_treasury`, `8M` cap): explicit `350,000 FORT` initial unlock at genesis +
 *   `7,650,000 FORT` linear over `10y` (`4,175,000 FORT` @ 5y, `8,000,000 FORT` @ 10y).
 * - Roles 1..4 (DAO pools): `cap / 10` (10%) initial unlock at genesis + 90% linear over `20y`.
 */
export function computeFip101PoolVestedAt(
  cap: bigint,
  genesisMs: number | bigint,
  blockTimestampMs: number | bigint,
  termMs: bigint,
  initialUnlock?: bigint
): bigint {
  const g = BigInt(Math.trunc(Number(genesisMs)));
  const t = BigInt(Math.trunc(Number(blockTimestampMs)));
  if (t < g || termMs <= 0n) return 0n;
  const elapsedRaw = t - g;
  const elapsed = elapsedRaw > termMs ? termMs : elapsedRaw;
  const rawInitial = initialUnlock !== undefined ? initialUnlock : cap / 10n;
  const initial = rawInitial > cap ? cap : rawInitial;
  return initial + ((cap - initial) * elapsed) / termMs;
}

export interface VestingPoolBreakdown {
  role: 0 | 1 | 2 | 3 | 4;
  key: VestingPoolKey;
  label: string;
  horizonYears: 10 | 20;
  cap: bigint;
  /** Already claimed / released on-chain (reflected in `SupplySnapshot.*_emitted`). */
  claimed: bigint;
  /** Total vested (no longer time-locked) at the reference block timestamp (`max(claimed, scheduled)`). */
  vested: bigint;
  /** Unlocked & claimable at any time, still sitting inside the vesting contract (`vested - claimed`). */
  unclaimedVested: bigint;
  /** Strictly time-locked unvested principal (`cap - vested`). */
  lockedUnvested: bigint;
}

export interface GrexieCustodyPoolBreakdown {
  key: GrexieCustodyPoolKey;
  label: string;
  scheduleLabel: string;
  cap: bigint;
  /** Live FIP-115 custody balance currently held by this contract (`GET /supply`). */
  custody: bigint;
  /** Net FORT released / disbursed out of custody (`max(0, cap - custody)`). */
  claimed: bigint;
  /** Unlocked / vested principal (`cap` for immediate Liquidity Pool; `claimed` for Advisory/Investor). */
  vested: bigint;
  /** Unlocked FORT currently available inside contract custody (`vested - claimed`). */
  unclaimedVested: bigint;
  /** Strictly locked principal still in vesting custody (`cap - vested`). */
  lockedUnvested: bigint;
  immediateGenesisUnlock: boolean;
}

export interface Pool3HostSplitBreakdown {
  /** 70% share -> Fortitude Grants DAO Security & Audits (4.9M lifetime, 490K genesis). */
  daoAudits: {
    cap: bigint;
    claimed: bigint;
    vested: bigint;
    unclaimedVested: bigint;
    lockedUnvested: bigint;
  };
  /** 30% share -> FIP-120 FortitudeBugBountyProxy (2.1M lifetime, 210K genesis = 105K pre + 105K post, 94.5K/yr). */
  bugBounty: {
    cap: bigint;
    claimed: bigint;
    vested: bigint;
    unclaimedVested: bigint;
    lockedUnvested: bigint;
    custody: bigint;
    preMainnetCustody: bigint;
    postMainnetCustody: bigint;
  };
}

export interface VestedSupplyScheduleOpts {
  vestingGenesisMs?: number | null;
  blockTimestampMs?: number | null;
  liquidityPoolCustody?: string | bigint | null;
  advisoryPoolCustody?: string | bigint | null;
  investorPoolCustody?: string | bigint | null;
  bugBountyCustody?: string | bigint | null;
  preMainnetBountyCustody?: string | bigint | null;
  postMainnetBountyCustody?: string | bigint | null;
}

export interface VestedSupplyBreakdown {
  /** Sum of claimed/released genesis allocations outside contract custody across all 8 accounts. */
  treasuryClaimed: bigint;
  /** Sum of already-vested, unlocked, claimable-now genesis vesting + available Liquidity Pool custody. */
  treasuryUnclaimedVested: bigint;
  /** Total vested / unlocked genesis allocation (`treasuryClaimed + treasuryUnclaimedVested`). */
  treasuryVested: bigint;
  validatorRewards: bigint;
  totalBurns: bigint;
  /** On-chain claimed/released supply outside custody net of burns (`treasuryClaimed + validatorRewards - totalBurns`). */
  claimedCirculating: bigint;
  /** Total vested circulating supply net of burns (`treasuryVested + validatorRewards - totalBurns`). */
  circulatingVested: bigint;
  /** Strictly time-locked unvested genesis principal (`scheduleCap - treasuryVested`). */
  lockedUnvested: bigint;
  /** Live FIP-115 custody balances of the 3 immutable Block-0 Grexie pools (`GET /supply`). */
  liquidityPoolCustody: bigint;
  advisoryPoolCustody: bigint;
  investorPoolCustody: bigint;
  /** Live FIP-120 Bug Bounty custody (`GET /supply`: total, pre-mainnet bucket, post-mainnet bucket). */
  bugBountyCustody: bigint;
  preMainnetBountyCustody: bigint;
  postMainnetBountyCustody: bigint;
  /** Exact Protocol V18 Pool 3 host-enforced 70% DAO Audits / 30% FIP-120 Bug Bounty split. */
  pool3Split: Pool3HostSplitBreakdown;
  /** Whether the consensus vesting schedule at `(vestingGenesisMs, blockTimestampMs)` was applied. */
  scheduleApplied: boolean;
  /** Per-pool breakdown across the 5 FIP-101 / FIP-116 linear vesting contracts. */
  pools: VestingPoolBreakdown[];
  /** Per-pool breakdown across the 3 immutable Block-0 Grexie custody pools (Liquidity / Advisory / Investor). */
  grexiePools: GrexieCustodyPoolBreakdown[];
}

function parseOptionalBigInt(v: string | bigint | null | undefined): bigint | undefined {
  if (v === null || v === undefined || v === "") return undefined;
  try {
    return typeof v === "bigint" ? v : BigInt(v);
  } catch {
    return undefined;
  }
}

/**
 * Separates total vested circulating supply (claimed on-chain + unlocked releasable vesting +
 * immediate FIP-119 Liquidity Pool) from strictly time-locked unvested genesis principal across
 * all 8 genesis accounts (5 linear vesting contracts + 3 Block-0 Grexie custody pools = 40M FORT,
 * 3,850,000 FORT genesis float).
 */
export function computeVestedSupplyBreakdown(
  snap?: SupplySnapshotJson | null,
  scheduleOpts?: VestedSupplyScheduleOpts
): VestedSupplyBreakdown {
  const emptyPools: VestingPoolBreakdown[] = FIP101_VESTING_POOLS.map((p) => ({
    role: p.role,
    key: p.key,
    label: p.label,
    horizonYears: p.horizonYears,
    cap: p.cap,
    claimed: 0n,
    vested: 0n,
    unclaimedVested: 0n,
    lockedUnvested: p.cap,
  }));
  const emptyGrexiePools: GrexieCustodyPoolBreakdown[] = GREXIE_CUSTODY_POOLS.map((p) => ({
    key: p.key,
    label: p.label,
    scheduleLabel: p.scheduleLabel,
    cap: p.cap,
    custody: p.cap,
    claimed: 0n,
    vested: p.immediateGenesisUnlock ? p.cap : 0n,
    unclaimedVested: p.immediateGenesisUnlock ? p.cap : 0n,
    lockedUnvested: p.immediateGenesisUnlock ? 0n : p.cap,
    immediateGenesisUnlock: p.immediateGenesisUnlock,
  }));
  const emptyPool3Split: Pool3HostSplitBreakdown = {
    daoAudits: {
      cap: DAO_POOL3_AUDITS_CAP,
      claimed: 0n,
      vested: 0n,
      unclaimedVested: 0n,
      lockedUnvested: DAO_POOL3_AUDITS_CAP,
    },
    bugBounty: {
      cap: BUG_BOUNTY_CAP,
      claimed: 0n,
      vested: 0n,
      unclaimedVested: 0n,
      lockedUnvested: BUG_BOUNTY_CAP,
      custody: 0n,
      preMainnetCustody: 0n,
      postMainnetCustody: 0n,
    },
  };
  if (!snap) {
    return {
      treasuryClaimed: 0n,
      treasuryUnclaimedVested: 0n,
      treasuryVested: 0n,
      validatorRewards: 0n,
      totalBurns: 0n,
      claimedCirculating: 0n,
      circulatingVested: 0n,
      lockedUnvested: 0n,
      liquidityPoolCustody: 0n,
      advisoryPoolCustody: 0n,
      investorPoolCustody: 0n,
      bugBountyCustody: 0n,
      preMainnetBountyCustody: 0n,
      postMainnetBountyCustody: 0n,
      pool3Split: emptyPool3Split,
      scheduleApplied: false,
      pools: emptyPools,
      grexiePools: emptyGrexiePools,
    };
  }

  const liqOpt = parseOptionalBigInt(scheduleOpts?.liquidityPoolCustody);
  const advOpt = parseOptionalBigInt(scheduleOpts?.advisoryPoolCustody);
  const invOpt = parseOptionalBigInt(scheduleOpts?.investorPoolCustody);
  const hasPoolCustodyFields =
    liqOpt !== undefined || advOpt !== undefined || invOpt !== undefined;

  const rawGrxEmitted = BigInt(snap.grexie_treasury_emitted || "0");
  // In v0.9.5, `grexie_treasury_emitted` includes Block-0 funding of the 3 Grexie custody pools (2M FORT)
  // plus Role 0 linear releases (350K at genesis + 7.65M over 10y -> 10M lifetime).
  const role0ClaimedRaw =
    hasPoolCustodyFields || rawGrxEmitted >= GREXIE_POOLS_TOTAL_CAP
      ? rawGrxEmitted > GREXIE_POOLS_TOTAL_CAP
        ? rawGrxEmitted - GREXIE_POOLS_TOTAL_CAP
        : 0n
      : rawGrxEmitted;
  const role0Claimed =
    role0ClaimedRaw > ROLE0_GREXIE_DEV_CAP ? ROLE0_GREXIE_DEV_CAP : role0ClaimedRaw;

  const claimedByPool: Record<VestingPoolKey, bigint> = {
    grexie_treasury: role0Claimed,
    ecosystem_grants: BigInt(snap.ecosystem_grants_emitted || "0"),
    community_adoption: BigInt(snap.community_adoption_emitted || "0"),
    security_research: BigInt(snap.security_research_emitted || "0"),
    sponsored_transactions: BigInt(snap.sponsored_transactions_emitted || "0"),
  };

  const genesisMs = scheduleOpts?.vestingGenesisMs;
  const blockMs = scheduleOpts?.blockTimestampMs;
  const hasSchedule =
    typeof genesisMs === "number" &&
    Number.isFinite(genesisMs) &&
    genesisMs > 0 &&
    typeof blockMs === "number" &&
    Number.isFinite(blockMs) &&
    blockMs > 0;

  let treasuryClaimed = 0n;
  let treasuryVested = 0n;
  const pools: VestingPoolBreakdown[] = FIP101_VESTING_POOLS.map((p) => {
    const claimed = claimedByPool[p.key] > p.cap ? p.cap : claimedByPool[p.key];
    const scheduled = hasSchedule
      ? computeFip101PoolVestedAt(p.cap, genesisMs!, blockMs!, p.termMs, p.initialUnlock)
      : claimed;
    const vestedClamped = scheduled > p.cap ? p.cap : scheduled;
    const vested = claimed > vestedClamped ? claimed : vestedClamped;
    const unclaimedVested = vested > claimed ? vested - claimed : 0n;
    const lockedUnvested = p.cap > vested ? p.cap - vested : 0n;
    treasuryClaimed += claimed;
    treasuryVested += vested;
    return {
      role: p.role,
      key: p.key,
      label: p.label,
      horizonYears: p.horizonYears,
      cap: p.cap,
      claimed,
      vested,
      unclaimedVested,
      lockedUnvested,
    };
  });

  const liquidityPoolCustody = liqOpt ?? LIQUIDITY_POOL_CAP;
  const advisoryPoolCustody = advOpt ?? ADVISORY_POOL_CAP;
  const investorPoolCustody = invOpt ?? INVESTOR_POOL_CAP;

  // Protocol V18 Pool 3 host-enforced 70% DAO Security & Audits / 30% FIP-120 Bug Bounty split.
  const pool3 = pools.find((p) => p.role === 3)!;
  const bountyClaimed = (pool3.claimed * 3_000n) / 10_000n;
  const dao3Claimed = pool3.claimed - bountyClaimed;
  const bountyVested = (pool3.vested * 3_000n) / 10_000n;
  const dao3Vested = pool3.vested - bountyVested;
  const bountyUnclaimed = bountyVested > bountyClaimed ? bountyVested - bountyClaimed : 0n;
  const dao3Unclaimed = dao3Vested > dao3Claimed ? dao3Vested - dao3Claimed : 0n;
  const bountyLocked = BUG_BOUNTY_CAP > bountyVested ? BUG_BOUNTY_CAP - bountyVested : 0n;
  const dao3Locked = DAO_POOL3_AUDITS_CAP > dao3Vested ? DAO_POOL3_AUDITS_CAP - dao3Vested : 0n;

  const bugBountyCustody = parseOptionalBigInt(scheduleOpts?.bugBountyCustody) ?? 0n;
  const preMainnetBountyCustody = parseOptionalBigInt(scheduleOpts?.preMainnetBountyCustody) ?? 0n;
  const postMainnetBountyCustody = parseOptionalBigInt(scheduleOpts?.postMainnetBountyCustody) ?? 0n;

  const pool3Split: Pool3HostSplitBreakdown = {
    daoAudits: {
      cap: DAO_POOL3_AUDITS_CAP,
      claimed: dao3Claimed,
      vested: dao3Vested,
      unclaimedVested: dao3Unclaimed,
      lockedUnvested: dao3Locked,
    },
    bugBounty: {
      cap: BUG_BOUNTY_CAP,
      claimed: bountyClaimed,
      vested: bountyVested,
      unclaimedVested: bountyUnclaimed,
      lockedUnvested: bountyLocked,
      custody: bugBountyCustody,
      preMainnetCustody: preMainnetBountyCustody,
      postMainnetCustody: postMainnetBountyCustody,
    },
  };

  const custodyByKey: Record<GrexieCustodyPoolKey, bigint> = {
    grexie_liquidity_pool: liquidityPoolCustody,
    grexie_advisory_pool: advisoryPoolCustody,
    grexie_investor_pool: investorPoolCustody,
  };

  const grexiePools: GrexieCustodyPoolBreakdown[] = GREXIE_CUSTODY_POOLS.map((p) => {
    const custody = custodyByKey[p.key];
    const cappedCustody = custody > p.cap ? p.cap : custody;
    const claimed = p.cap - cappedCustody;
    const vested = p.immediateGenesisUnlock ? p.cap : claimed;
    const unclaimedVested = vested > claimed ? vested - claimed : 0n;
    const lockedUnvested = p.cap > vested ? p.cap - vested : 0n;
    treasuryClaimed += claimed;
    treasuryVested += vested;
    return {
      key: p.key,
      label: p.label,
      scheduleLabel: p.scheduleLabel,
      cap: p.cap,
      custody,
      claimed,
      vested,
      unclaimedVested,
      lockedUnvested,
      immediateGenesisUnlock: p.immediateGenesisUnlock,
    };
  });

  const scheduleCap =
    BigInt(snap.genesis_initial_minted || "0") > 0n
      ? BigInt(snap.genesis_initial_minted || "0")
      : GENESIS_VESTING_CAP;
  const validatorRewards = BigInt(snap.validator_rewards_emitted || "0");
  const totalBurns =
    BigInt(snap.total_base_fee_burned || "0") +
    BigInt(snap.total_contract_burned || "0");
  const treasuryUnclaimedVested =
    treasuryVested > treasuryClaimed ? treasuryVested - treasuryClaimed : 0n;
  const grossClaimed = treasuryClaimed + validatorRewards;
  const claimedCirculating = grossClaimed > totalBurns ? grossClaimed - totalBurns : 0n;
  const grossCirculating = treasuryVested + validatorRewards;
  const circulatingVested = grossCirculating > totalBurns ? grossCirculating - totalBurns : 0n;
  const lockedUnvested = scheduleCap > treasuryVested ? scheduleCap - treasuryVested : 0n;

  return {
    treasuryClaimed,
    treasuryUnclaimedVested,
    treasuryVested,
    validatorRewards,
    totalBurns,
    claimedCirculating,
    circulatingVested,
    lockedUnvested,
    liquidityPoolCustody,
    advisoryPoolCustody,
    investorPoolCustody,
    bugBountyCustody,
    preMainnetBountyCustody,
    postMainnetBountyCustody,
    pool3Split,
    scheduleApplied: hasSchedule,
    pools,
    grexiePools,
  };
}

// =========================================================================
// 2. Client-Side ML-DSA-65 FinalityCertificate Verifier (`fort:ckpt:v2:`)
// =========================================================================

export interface StateRootsJson {
  state_root: BytesLikeJson;
  accounts_root: BytesLikeJson;
  note_root: BytesLikeJson;
  nullifier_root: BytesLikeJson;
  custody_root?: BytesLikeJson | null;
  custody_notes_root?: BytesLikeJson | null;
  sponsor_root?: BytesLikeJson | null;
  deferred_root?: BytesLikeJson | null;
  chain_meta_root?: BytesLikeJson | null;
}

export interface StateCheckpointJson {
  chain_id: number;
  genesis_hash: BytesLikeJson;
  protocol_version: number;
  height: number;
  timestamp_ms: number;
  block_hash: BytesLikeJson;
  roots: StateRootsJson;
  manifest_hash: BytesLikeJson;
  validator: string;
  sig_alg: string;
  pubkey: BytesLikeJson;
  signature: BytesLikeJson;
}

export type FinalityAttestationJson = StateCheckpointJson;

export interface FinalityCertificateJson {
  chain_id: number;
  genesis_hash: BytesLikeJson;
  height: number;
  block_hash: BytesLikeJson;
  roots: StateRootsJson;
  manifest_hash: BytesLikeJson;
  attestations: StateCheckpointJson[];
}

export interface FinalityVerificationExpected {
  height?: number;
  blockHash?: string;
  genesisHash?: string;
  /**
   * Optional block header to cryptographically bind `computeBlockHeaderHash(header) == cert.block_hash`
   * AND `header.supply_root == expected.supplyRoot` (since consensus `fort:ckpt:v2:` commits to
   * `block_hash`, not `supply_root` directly!).
   */
  blockHeader?: Record<string, any> | null;
  supplyRoot?: string;
  weightedSeats?: ReadonlyArray<{ validator: string; weight: number }>;
  quorumWeight?: number;
}

export interface CommitteeForFinalityInput {
  allow_weighted_bft_committee?: boolean;
  frozen_fallback?: boolean;
  committee_root?: string | null;
  quorum_weight?: string | number | null;
  seats?: ReadonlyArray<{
    validator: string;
    operator_id?: string;
    weight: number;
  }>;
}

/**
 * Cryptographically recomputes Fortitude V13 FIP-109 weighted committee root matching
 * `crates/fort-node/src/committee.rs::compute_weighted_committee_root` (`fort:bft:wcomm:v2:`)
 * byte-for-byte:
 * `SHA3-256("fort:bft:wcomm:v2:" || u32_le(seats.len) || sorted_by_validator(validator_32 || operator_id_32 || weight_u64_le))`
 */
export function computeWeightedCommitteeRoot(
  seats: ReadonlyArray<{ validator: string; operator_id?: string; weight: number }>
): string | null {
  if (!Array.isArray(seats) || seats.length === 0) return null;
  const decoded: Array<{ validatorBytes: Uint8Array; operatorBytes: Uint8Array; weight: bigint }> = [];
  const seen = new Set<string>();
  for (const s of seats) {
    const valStr = typeof s.validator === "string" ? s.validator.trim() : "";
    const wNum = Number(s.weight);
    if (!valStr || !Number.isSafeInteger(wNum) || wNum <= 0) return null;
    let validatorBytes: Uint8Array;
    try {
      validatorBytes = decodeFortAddress(valStr);
    } catch {
      return null;
    }
    const keyHex = bytesToHex(validatorBytes);
    if (seen.has(keyHex)) return null; // duplicate validator rejected
    seen.add(keyHex);

    const opRaw = typeof s.operator_id === "string" ? s.operator_id.trim() : "";
    let operatorBytes: Uint8Array;
    try {
      operatorBytes = opRaw.toLowerCase().startsWith("fort1")
        ? decodeFortAddress(opRaw)
        : hexToBytes(opRaw);
    } catch {
      return null;
    }
    if (operatorBytes.length !== 32) return null;

    decoded.push({ validatorBytes, operatorBytes, weight: BigInt(wNum) });
  }

  decoded.sort((a, b) => {
    for (let i = 0; i < 32; i++) {
      if (a.validatorBytes[i] !== b.validatorBytes[i]) {
        return a.validatorBytes[i] - b.validatorBytes[i];
      }
    }
    return 0;
  });

  const chunks: Uint8Array[] = [te.encode("fort:bft:wcomm:v2:"), u32le(decoded.length)];
  for (const d of decoded) {
    chunks.push(d.validatorBytes, d.operatorBytes, u64le(d.weight));
  }
  return bytesToHex(sha3_256(concatBytes(...chunks)), true);
}

/**
 * Selects validated weighted committee seats from `/committee` for client-side finality
 * verification (`FORTSCAN-008`, `CODEX:FORTSCAN-002`, `EXPLORER-004`).
 */
export function selectCommitteeForFinality(
  committee: CommitteeForFinalityInput | null | undefined,
  _pinnedValidators: readonly string[],
  headerCommitteeRoot?: string | number[] | null,
  trustedCommitteeRoots: readonly string[] = []
): Pick<FinalityVerificationExpected, "weightedSeats" | "quorumWeight"> {
  if (!committee || committee.frozen_fallback || !committee.allow_weighted_bft_committee) {
    return {};
  }
  const seats = committee.seats;
  if (!Array.isArray(seats) || seats.length === 0) {
    return {};
  }

  const pinnedRoots = new Set(
    trustedCommitteeRoots.map((r) => normalizeHex(r, false)).filter((h) => h.length === 64)
  );
  // Fail closed to full pinnedValidators equal-weight quorum whenever no committee root is pinned!
  if (pinnedRoots.size === 0) {
    return {};
  }

  const recomputed = computeWeightedCommitteeRoot(seats);
  if (!recomputed) {
    return {};
  }
  const recomputedNorm = normalizeHex(recomputed, false);
  if (!pinnedRoots.has(recomputedNorm)) {
    return {};
  }

  if (committee.committee_root) {
    const reportedNorm = normalizeHex(committee.committee_root, false);
    if (reportedNorm !== recomputedNorm) {
      return {};
    }
  }
  if (headerCommitteeRoot) {
    const hdrRootNorm = normalizeHex(headerCommitteeRoot, false);
    if (!hdrRootNorm || hdrRootNorm !== recomputedNorm) {
      return {};
    }
  }

  const validSeats: Array<{ validator: string; weight: number }> = [];
  for (const s of seats) {
    const w = Math.floor(Number(s.weight));
    const val = typeof s.validator === "string" ? s.validator.trim() : "";
    if (!val || !Number.isSafeInteger(w) || w <= 0) {
      return {};
    }
    validSeats.push({ validator: val, weight: w });
  }

  const parsedQuorum = Number(committee.quorum_weight ?? 0);
  return {
    weightedSeats: validSeats,
    quorumWeight: Number.isFinite(parsedQuorum) && parsedQuorum > 0 ? Math.floor(parsedQuorum) : undefined,
  };
}

export interface FinalityVerificationResult {
  valid: boolean;
  quorumMode: "pinned-roster" | "epoch-weighted" | "unconfigured";
  verifiedSigners: string[];
  failedSigners: Array<{ validator: string; reason: string }>;
  quorumRequired: number;
  verifiedWeight: number;
  quorumWeightRequired: number;
  stateRootRecomputed: string;
  stateRootMode?: "exact-base" | "exact-folded" | "quorum-committed";
  stateRootMatches: boolean;
  genesisMatches: boolean;
  heightMatches: boolean;
  blockHashMatches: boolean;
  headerBound: boolean;
  supplyRootMatches: boolean;
  protocolVersion?: number;
  reason?: string;
}

export function deriveFortAddressFromPubkey(pubkey: Uint8Array): string {
  const digest = sha3_256(concatBytes(te.encode("fort:addr:v1:"), pubkey));
  return encodeFortAddress(digest);
}

/**
 * Verifies a real consensus `FinalityCertificate` (`fort:ckpt:v2:` + FIPS 204 ML-DSA-65 `fort:sig:v1`)
 * matching `fort-node/src/sync.rs::StateCheckpoint::signing_preimage` and `libfortitude/src/rpc.ts::finalityRejection`.
 *
 * - Never crashes on malformed or legacy payloads (always returns a structured `{ valid: false, reason }`).
 * - Validates `cert.genesis_hash` against `expected.genesisHash` (or `defaultGenesisHash(expectedChainId)`).
 * - Verifies every attestation's nested `roots`, `manifest_hash`, `timestamp_ms`, `protocol_version`,
 *   `validator`, pubkey derivation, committee membership, and ML-DSA-65 `fort:sig:v1` signature.
 * - Verifies unified / custody-folded / V15-folded `state_root` per active protocol version.
 * - Binds `supply_root` cryptographically via `expected.blockHeader` (`computeBlockHeaderHash(header) == cert.block_hash`
 *   AND `header.supply_root == expected.supplyRoot`).
 */
export function verifyFinalityCertificateClientSide(
  cert: FinalityCertificateJson,
  expectedChainId: number,
  trustedValidators: readonly string[] = MARANAIA_TRUSTED_VALIDATORS,
  expected?: FinalityVerificationExpected
): FinalityVerificationResult {
  const useWeighted = Boolean(expected?.weightedSeats && expected.weightedSeats.length > 0);
  const weightByValidator = new Map<string, number>();
  let totalWeight = 0;
  let duplicateValidatorDetected = false;
  if (useWeighted) {
    for (const s of expected!.weightedSeats!) {
      const key = s.validator.trim().toLowerCase();
      const w = Math.floor(Number(s.weight));
      if (!key || !Number.isSafeInteger(w) || w <= 0) {
        continue;
      }
      if (weightByValidator.has(key)) {
        duplicateValidatorDetected = true;
        break;
      }
      weightByValidator.set(key, w);
      totalWeight += w;
    }
  } else {
    for (const v of trustedValidators) {
      const key = v.trim().toLowerCase();
      if (key && !weightByValidator.has(key)) {
        weightByValidator.set(key, 1);
        totalWeight += 1;
      }
    }
  }

  const strictBftQuorum = (n: number) => Math.floor((n * 2) / 3) + 1;
  const quorumWeightRequired = useWeighted
    ? Math.max(expected?.quorumWeight ?? 0, strictBftQuorum(totalWeight))
    : totalWeight > 0
      ? strictBftQuorum(totalWeight)
      : 0;
  const quorumRequired = quorumWeightRequired;

  const failEarly = (
    reason: string,
    quorumMode: "pinned-roster" | "epoch-weighted" | "unconfigured" = useWeighted
      ? "epoch-weighted"
      : weightByValidator.size > 0
        ? "pinned-roster"
        : "unconfigured",
    overrides?: Partial<FinalityVerificationResult>
  ): FinalityVerificationResult => ({
    valid: false,
    quorumMode,
    verifiedSigners: [],
    failedSigners: [],
    quorumRequired: quorumMode === "unconfigured" ? 0 : quorumRequired,
    verifiedWeight: 0,
    quorumWeightRequired: quorumMode === "unconfigured" ? 0 : quorumWeightRequired,
    stateRootRecomputed: "",
    stateRootMatches: false,
    genesisMatches: false,
    heightMatches: false,
    blockHashMatches: false,
    headerBound: false,
    supplyRootMatches: false,
    reason,
    ...overrides,
  });

  if (duplicateValidatorDetected) {
    return failEarly(
      "Duplicate validator address in weightedSeats is disallowed (fail-closed)",
      "epoch-weighted",
      { quorumRequired: 0, quorumWeightRequired: 0 }
    );
  }

  if (weightByValidator.size === 0 || totalWeight === 0) {
    return failEarly(
      "No pinned trusted validator roster configured for this network (fail-closed)",
      "unconfigured"
    );
  }

  const quorumMode: "pinned-roster" | "epoch-weighted" = useWeighted
    ? "epoch-weighted"
    : "pinned-roster";

  if (
    !cert ||
    typeof cert !== "object" ||
    !cert.roots ||
    typeof cert.roots !== "object" ||
    !Number.isSafeInteger(cert.height) ||
    cert.height < 0 ||
    !Array.isArray(cert.attestations)
  ) {
    return failEarly(
      "Malformed FinalityCertificate: missing nested `roots`, valid `height`, or `attestations` array",
      quorumMode
    );
  }
  if (cert.attestations.length > MAX_FINALITY_ATTESTATIONS) {
    return failEarly(
      `FinalityCertificate exceeds maximum ${MAX_FINALITY_ATTESTATIONS} attestations`,
      quorumMode
    );
  }

  if (cert.chain_id !== expectedChainId) {
    return failEarly(
      `chain_id mismatch: expected ${expectedChainId}, got ${cert.chain_id}`,
      quorumMode
    );
  }

  let certGenesisHash: Uint8Array;
  let certBlockHash: Uint8Array;
  let certManifestHash: Uint8Array;
  let certStateRoot: Uint8Array;
  let certAccountsRoot: Uint8Array;
  let certNoteRoot: Uint8Array;
  let certNullifierRoot: Uint8Array;
  let certCustodyRoot: Uint8Array | null = null;
  let certCustodyNotesRoot: Uint8Array | null = null;
  let certSponsorRoot: Uint8Array | null = null;
  let certDeferredRoot: Uint8Array | null = null;
  let certChainMetaRoot: Uint8Array | null = null;
  let expectedGenesis: Uint8Array;

  try {
    certGenesisHash = toCheckedBytes(cert.genesis_hash, 32, "cert.genesis_hash");
    certBlockHash = toCheckedBytes(cert.block_hash, 32, "cert.block_hash");
    certManifestHash = toCheckedBytes(cert.manifest_hash, 32, "cert.manifest_hash");
    certStateRoot = toCheckedBytes(cert.roots.state_root, 32, "cert.roots.state_root");
    certAccountsRoot = toCheckedBytes(cert.roots.accounts_root, 32, "cert.roots.accounts_root");
    certNoteRoot = toCheckedBytes(cert.roots.note_root, 32, "cert.roots.note_root");
    certNullifierRoot = toCheckedBytes(cert.roots.nullifier_root, 32, "cert.roots.nullifier_root");
    if (cert.roots.custody_root != null) {
      certCustodyRoot = toCheckedBytes(cert.roots.custody_root, 32, "cert.roots.custody_root");
    }
    if (cert.roots.custody_notes_root != null) {
      certCustodyNotesRoot = toCheckedBytes(
        cert.roots.custody_notes_root,
        32,
        "cert.roots.custody_notes_root"
      );
    }
    if (cert.roots.sponsor_root != null) {
      certSponsorRoot = toCheckedBytes(cert.roots.sponsor_root, 32, "cert.roots.sponsor_root");
    }
    if (cert.roots.deferred_root != null) {
      certDeferredRoot = toCheckedBytes(cert.roots.deferred_root, 32, "cert.roots.deferred_root");
    }
    if (cert.roots.chain_meta_root != null) {
      certChainMetaRoot = toCheckedBytes(
        cert.roots.chain_meta_root,
        32,
        "cert.roots.chain_meta_root"
      );
    }
    expectedGenesis =
      expected?.genesisHash && expected.genesisHash.trim().length > 0
        ? toCheckedBytes(expected.genesisHash, 32, "expected.genesisHash")
        : defaultGenesisHash(expectedChainId);
  } catch (err) {
    return failEarly(
      `Invalid FinalityCertificate encoding: ${err instanceof Error ? err.message : "malformed bytes"}`,
      quorumMode
    );
  }

  const genesisMatches = eqBytes(certGenesisHash, expectedGenesis);
  const heightMatches =
    expected?.height === undefined ? true : Number(cert.height) === Number(expected.height);
  const certBlockHashHex = bytesToHex(certBlockHash, true);

  let headerBound = false;
  let headerBlockHashOk = true;
  let headerSupplyRootHex: string | null = null;
  let headerStateRootOk = true;
  let headerHeightOk = true;
  if (expected?.blockHeader) {
    try {
      const hdr = expected.blockHeader;
      const computedHdrHash = computeBlockHeaderHash(hdr);
      headerBlockHashOk = computedHdrHash === certBlockHashHex;
      headerHeightOk = Number(hdr.height) === Number(cert.height);
      const hdrStateBytes = toCheckedBytes(hdr.state_root, 32, "header.state_root");
      headerStateRootOk = eqBytes(hdrStateBytes, certStateRoot);
      headerSupplyRootHex =
        hdr.supply_root !== null && hdr.supply_root !== undefined && hdr.supply_root !== ""
          ? normalizeHex(hdr.supply_root, true)
          : null;
      headerBound = headerBlockHashOk && headerHeightOk && headerStateRootOk;
    } catch {
      headerBlockHashOk = false;
      headerBound = false;
    }
  }

  const expectedBlockHashOk =
    expected?.blockHash === undefined
      ? true
      : certBlockHashHex === normalizeHex(expected.blockHash, true);
  const blockHashMatches = expectedBlockHashOk && headerBlockHashOk && headerHeightOk;

  // Consensus `fort:ckpt:v2:` commits to `block_hash`, NOT `supply_root` directly.
  // Therefore binding `expected.supplyRoot` cryptographically requires a verified `blockHeader`
  // whose canonical hash equals `cert.block_hash` AND whose `header.supply_root == expected.supplyRoot`!
  const supplyRootMatches =
    expected?.supplyRoot === undefined
      ? true
      : headerBound &&
        headerSupplyRootHex !== null &&
        headerSupplyRootHex === normalizeHex(expected.supplyRoot, true);

  const seen = new Set<string>();
  const verifiedSigners: string[] = [];
  const failedSigners: Array<{ validator: string; reason: string }> = [];
  let verifiedWeight = 0;
  let verifiedProtocolVersion: number | null = null;
  let firstAttestationPv: number | null = null;
  let protocolVersionConflict = false;

  for (const att of cert.attestations) {
    const valRaw = typeof att?.validator === "string" ? att.validator.trim() : "";
    const valNorm = valRaw.toLowerCase();
    if (!att || typeof att !== "object" || !att.roots || typeof att.roots !== "object") {
      failedSigners.push({ validator: valRaw || "unknown", reason: "malformed attestation object" });
      continue;
    }
    if (
      !Number.isSafeInteger(att.timestamp_ms) ||
      att.timestamp_ms < 0 ||
      !Number.isInteger(att.protocol_version) ||
      att.protocol_version <= 0 ||
      att.protocol_version > 0xffffffff
    ) {
      failedSigners.push({ validator: valRaw || "unknown", reason: "invalid timestamp_ms or protocol_version" });
      continue;
    }
    if (firstAttestationPv === null) {
      firstAttestationPv = att.protocol_version;
    }
    if (seen.has(valNorm)) {
      failedSigners.push({ validator: valRaw, reason: "duplicate signer" });
      continue;
    }
    const weight = weightByValidator.get(valNorm);
    if (!weight) {
      failedSigners.push({ validator: valRaw, reason: "not in pinned committee" });
      continue;
    }
    if (att.sig_alg !== "MlDsa65") {
      failedSigners.push({ validator: valRaw, reason: `unsupported alg ${att.sig_alg}` });
      continue;
    }
    if (
      (expectedChainId === 4314 || expectedChainId === 4134) &&
      att.protocol_version < PROTOCOL_VERSION_V10_BFT
    ) {
      failedSigners.push({
        validator: valRaw,
        reason: `disallowed pre-V10 protocol_version ${att.protocol_version}`,
      });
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

      if (att.chain_id !== expectedChainId || !eqBytes(attGenesis, expectedGenesis)) {
        failedSigners.push({ validator: valRaw, reason: "attestation chain_id or genesis_hash mismatch" });
        continue;
      }
      if (
        att.height !== cert.height ||
        !eqBytes(attBlock, certBlockHash) ||
        !eqBytes(attManifest, certManifestHash) ||
        !eqBytes(attState, certStateRoot) ||
        !eqBytes(attAccounts, certAccountsRoot) ||
        !eqBytes(attNote, certNoteRoot) ||
        !eqBytes(attNullifier, certNullifierRoot)
      ) {
        failedSigners.push({ validator: valRaw, reason: "attestation statement disagrees with certificate" });
        continue;
      }

      // Cross-check any optional folded roots present on the attestation against outer certificate
      const optChecks: Array<[BytesLikeJson | null | undefined, Uint8Array | null, string]> = [
        [att.roots.custody_root, certCustodyRoot, "custody_root"],
        [att.roots.custody_notes_root, certCustodyNotesRoot, "custody_notes_root"],
        [att.roots.sponsor_root, certSponsorRoot, "sponsor_root"],
        [att.roots.deferred_root, certDeferredRoot, "deferred_root"],
        [att.roots.chain_meta_root, certChainMetaRoot, "chain_meta_root"],
      ];
      let optMismatch = false;
      for (const [attOpt, certOpt, label] of optChecks) {
        if (attOpt != null) {
          const attOptBytes = toCheckedBytes(attOpt, 32, `att.roots.${label}`);
          if (certOpt === null || !eqBytes(attOptBytes, certOpt)) {
            failedSigners.push({ validator: valRaw, reason: `attestation ${label} mismatch` });
            optMismatch = true;
            break;
          }
        }
      }
      if (optMismatch) continue;

      const derived = deriveFortAddressFromPubkey(pk).toLowerCase();
      if (derived !== valNorm) {
        failedSigners.push({ validator: valRaw, reason: "pubkey does not derive validator address" });
        continue;
      }

      // Exact consensus `fort:ckpt:v2:` digest (`fort-node/src/sync.rs:180-196`)
      const ckptDigest = sha3_256(
        concatBytes(
          CKPT_DOMAIN,
          u64le(att.chain_id),
          attGenesis,
          u32le(att.protocol_version),
          u64le(att.height),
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

      // Strictly enforce FIPS 204 ML-DSA-65 domain context framing `fort:sig:v1` (NO unframed fallback!)
      let ok = false;
      try {
        ok = mlDsa65PublicVerify(pk, ckptDigest, sig, FORT_SIG_CONTEXT);
      } catch {
        ok = false;
      }

      if (ok) {
        if (verifiedProtocolVersion === null) {
          verifiedProtocolVersion = att.protocol_version;
        } else if (verifiedProtocolVersion !== att.protocol_version) {
          protocolVersionConflict = true;
          failedSigners.push({
            validator: valRaw,
            reason: `conflicting protocol_version ${att.protocol_version} != ${verifiedProtocolVersion}`,
          });
          continue;
        }
        seen.add(valNorm);
        verifiedSigners.push(valRaw);
        verifiedWeight += weight;
      } else {
        failedSigners.push({ validator: valRaw, reason: "ML-DSA-65 fort:sig:v1 signature check failed" });
      }
    } catch (err) {
      failedSigners.push({
        validator: valRaw || "unknown",
        reason: err instanceof Error ? err.message : "verification error",
      });
    }
  }

  // Unified & folded state_root verification matching `libfortitude/src/rpc.ts::finalityRejection`
  const expectedBaseStateRoot = computeBaseStateRoot(
    certAccountsRoot,
    certNoteRoot,
    certNullifierRoot
  );
  const effectivePv = verifiedProtocolVersion ?? firstAttestationPv ?? 0;
  let stateRootRecomputed = bytesToHex(expectedBaseStateRoot, true);
  let stateRootMode: "exact-base" | "exact-folded" | "quorum-committed" = "exact-base";
  let stateRootMatches = false;

  if (effectivePv < PROTOCOL_VERSION_V11_GENESIS_ECON) {
    if (
      certCustodyRoot !== null ||
      certCustodyNotesRoot !== null ||
      certSponsorRoot !== null ||
      certDeferredRoot !== null ||
      certChainMetaRoot !== null
    ) {
      stateRootMatches = false;
    } else {
      stateRootMatches = eqBytes(certStateRoot, expectedBaseStateRoot);
    }
  } else if (effectivePv < PROTOCOL_VERSION_V13_080) {
    if (
      certCustodyNotesRoot !== null ||
      certSponsorRoot !== null ||
      certDeferredRoot !== null ||
      certChainMetaRoot !== null
    ) {
      stateRootMatches = false;
    } else if (certCustodyRoot !== null) {
      const folded = foldCustodyIntoStateRoot(expectedBaseStateRoot, certCustodyRoot);
      stateRootRecomputed = bytesToHex(folded, true);
      stateRootMode = "exact-folded";
      stateRootMatches = eqBytes(certStateRoot, folded);
    } else {
      stateRootRecomputed = bytesToHex(certStateRoot, true);
      stateRootMode = "quorum-committed";
      stateRootMatches = !certStateRoot.every((b) => b === 0);
    }
  } else {
    if (effectivePv < PROTOCOL_VERSION_V15_088 && certDeferredRoot !== null) {
      stateRootMatches = false;
    } else if (
      certCustodyRoot !== null ||
      certCustodyNotesRoot !== null ||
      certSponsorRoot !== null ||
      certDeferredRoot !== null ||
      certChainMetaRoot !== null
    ) {
      const folded = foldChainMetaIntoStateRoot(
        foldDeferredIntoStateRoot(
          foldSponsorIntoStateRoot(
            foldCustodyNotesIntoStateRoot(
              foldCustodyIntoStateRoot(expectedBaseStateRoot, certCustodyRoot),
              certCustodyNotesRoot
            ),
            certSponsorRoot
          ),
          certDeferredRoot
        ),
        certChainMetaRoot
      );
      stateRootRecomputed = bytesToHex(folded, true);
      stateRootMode = "exact-folded";
      stateRootMatches = eqBytes(certStateRoot, folded);
    } else {
      // Live V13–V15 `fort-node` `StateRoots` omits internal folded sub-roots while committing the
      // folded `state_root` directly inside every validator's `fort:ckpt:v2:` attestation.
      stateRootRecomputed = bytesToHex(certStateRoot, true);
      stateRootMode = "quorum-committed";
      stateRootMatches = !certStateRoot.every((b) => b === 0);
    }
  }

  if (!headerStateRootOk) {
    stateRootMatches = false;
  }

  const quorumMet = verifiedWeight >= quorumWeightRequired;
  const valid =
    genesisMatches &&
    stateRootMatches &&
    heightMatches &&
    blockHashMatches &&
    supplyRootMatches &&
    quorumMet &&
    !protocolVersionConflict;

  let reason: string | undefined;
  if (!genesisMatches) {
    reason = "certificate genesis_hash does not match expected chain genesis";
  } else if (protocolVersionConflict) {
    reason = "attestations disagree on protocol_version";
  } else if (!stateRootMatches) {
    reason = !headerStateRootOk
      ? "certificate state_root does not match block header state_root"
      : "state_root failed protocol-version folding verification";
  } else if (!heightMatches) {
    reason = `certificate height ${cert.height} does not match expected block height ${expected?.height}`;
  } else if (!blockHashMatches) {
    reason = "certificate block_hash does not match canonical block header hash";
  } else if (!supplyRootMatches) {
    reason = expected?.blockHeader
      ? "block header supply_root does not match recomputed FIP-104 supply_root"
      : "supply_root binding requires a verified BlockHeader matching cert.block_hash";
  } else if (!quorumMet) {
    reason = `verified ${verifiedWeight}/${quorumWeightRequired} required quorum ${useWeighted ? "weight" : "signers"}`;
  }

  return {
    valid,
    quorumMode,
    verifiedSigners,
    failedSigners,
    quorumRequired,
    verifiedWeight,
    quorumWeightRequired,
    stateRootRecomputed,
    stateRootMode,
    stateRootMatches,
    genesisMatches,
    heightMatches,
    blockHashMatches,
    headerBound,
    supplyRootMatches,
    protocolVersion: verifiedProtocolVersion ?? undefined,
    reason,
  };
}

// =========================================================================
// 3. Canonical BlockHeader (`fort:blk:hdr:v3:`..`v7:`) Hash Recomputer
// =========================================================================

/**
 * Recomputes canonical SHA3-256 block hash matching `fort-node::BlockHeader::block_hash()`
 * and `libfortitude::computeBlockHeaderHash()`:
 * - When `header.genesis_hash` is present (`v0.8.7+` / `CONSENSUS-010`): uses `fort:blk:hdr:v7:`
 *   binding `genesis_hash` directly after `chain_id` plus all V4..V6 optional root fields.
 * - Otherwise preserves historical `v3` (`V1..=V9`), `v4` (`V10`), `v5` (`V11..=V12`), `v6` (`V13+`).
 */
export function computeBlockHeaderHash(header: Record<string, any>): string {
  const hasGenesisHash =
    header.genesis_hash !== null &&
    header.genesis_hash !== undefined &&
    header.genesis_hash !== "";
  const pv = Number(header.protocol_version ?? 1);
  const isV6 = hasGenesisHash || pv >= PROTOCOL_VERSION_V13_080;
  const isV5 = hasGenesisHash || pv >= PROTOCOL_VERSION_V11_GENESIS_ECON;
  const isV4 = hasGenesisHash || pv >= PROTOCOL_VERSION_V10_BFT;

  const domain = hasGenesisHash
    ? "fort:blk:hdr:v7:"
    : isV6
      ? "fort:blk:hdr:v6:"
      : isV5
        ? "fort:blk:hdr:v5:"
        : isV4
          ? "fort:blk:hdr:v4:"
          : "fort:blk:hdr:v3:";

  const chunks: Uint8Array[] = [te.encode(domain), u64le(header.chain_id ?? 4314)];
  if (hasGenesisHash) {
    chunks.push(toCheckedBytes(header.genesis_hash, 32, "header.genesis_hash"));
  }
  chunks.push(u32le(pv));

  if (header.upgrade_signal !== null && header.upgrade_signal !== undefined) {
    chunks.push(new Uint8Array([1]), u32le(Number(header.upgrade_signal)));
  } else {
    chunks.push(new Uint8Array([0]));
  }

  chunks.push(
    u64le(header.height ?? 0),
    u64le(header.timestamp_ms ?? 0),
    toCheckedBytes(header.parent_hash, 32, "header.parent_hash"),
    toCheckedBytes(header.state_root, 32, "header.state_root"),
    toCheckedBytes(header.accounts_root, 32, "header.accounts_root"),
    toCheckedBytes(header.note_root, 32, "header.note_root"),
    toCheckedBytes(header.nullifier_root, 32, "header.nullifier_root"),
    toCheckedBytes(header.txs_root, 32, "header.txs_root"),
    toCheckedBytes(header.witness_root, 32, "header.witness_root"),
    toCheckedBytes(header.receipts_root, 32, "header.receipts_root"),
    u128le(header.base_fee_burned ?? 0),
    u128le(header.priority_tips ?? 0),
    decodeFortAddress(String(header.proposer))
  );

  const algTag =
    header.proposer_sig_alg === "MlDsa87"
      ? 2
      : header.proposer_sig_alg === "SlhDsaShake128f"
        ? 3
        : 1;
  chunks.push(new Uint8Array([algTag]));
  const pk = toCheckedBytes(header.proposer_pubkey, undefined, "header.proposer_pubkey");
  chunks.push(u32le(pk.length), pk);

  const pushOpt32 = (v: unknown, label: string) => {
    if (v !== null && v !== undefined && v !== "") {
      chunks.push(new Uint8Array([1]), toCheckedBytes(v, 32, label));
    } else {
      chunks.push(new Uint8Array([0]));
    }
  };

  if (isV4) {
    chunks.push(u32le(Number(header.round ?? 0)));
    pushOpt32(header.parent_qc_hash, "header.parent_qc_hash");
    pushOpt32(header.evidence_root, "header.evidence_root");
    pushOpt32(header.committee_root, "header.committee_root");
  }
  if (isV5) {
    pushOpt32(header.supply_root, "header.supply_root");
  }
  if (isV6) {
    pushOpt32(header.batch_seal_root, "header.batch_seal_root");
    pushOpt32(header.beacon_root, "header.beacon_root");
    pushOpt32(header.storage_root, "header.storage_root");
    pushOpt32(header.archive_manifest_root, "header.archive_manifest_root");
  }

  return bytesToHex(sha3_256(concatBytes(...chunks)), true);
}

/**
 * Computes whether SupplyPage may render the green ML-DSA-65 quorum-verified badge (`PQ-002`).
 * Requires invariants/root match AND cryptographic certificate binding to both block header and supply_root.
 */
export function isSupplyBadgeFullyVerified(
  verifyResult: Pick<
    SupplyVerificationResult,
    "invariantsPassed" | "matchesReportedRoot" | "matchesHeaderRoot"
  > | null,
  certResult: Pick<FinalityVerificationResult, "valid" | "headerBound" | "supplyRootMatches"> | null
): boolean {
  if (!verifyResult) return false;
  const rootAndHeaderOk =
    verifyResult.invariantsPassed &&
    verifyResult.matchesReportedRoot &&
    verifyResult.matchesHeaderRoot;
  return (
    rootAndHeaderOk &&
    Boolean(certResult?.valid && certResult?.headerBound && certResult?.supplyRootMatches)
  );
}
