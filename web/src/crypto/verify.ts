/**
 * Client-Side Cryptographic Verification for Fortscan:
 * 1. FIP-104 `supply_root` recomputation & 100M FORT conservation invariant checks
 * 2. Multi-validator ML-DSA-65 `FinalityCertificate` verification (fort:ckpt:v2:)
 * 3. BlockHeader V13/V14 (`fort:blk:hdr:v6:`) canonical hash verification
 */

import { sha3_256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { getMessage } from "@noble/post-quantum/utils";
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

export const MARANAIA_TRUSTED_VALIDATORS: readonly string[] = [
  "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
  "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
  "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
  "fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd",
];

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
 * `crates/fort-state/src/provider.rs::SupplyState::supply_root`:
 * - Uses `fort:supply:v2:` (15 x u128 LE) when `sponsored_transactions_emitted > 0`
 * - Uses `fort:supply:v1:` (14 x u128 LE) otherwise for replay compatibility.
 */
export function computeFip104SupplyRoot(snap: SupplySnapshotJson): string {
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
      label: "40M Genesis Vesting Cap (10M Grexie + 30M DAO)",
      passed:
        (isLegacyPrefunded ? g <= GENESIS_VESTING_CAP : g + treasuryVested <= GENESIS_VESTING_CAP) &&
        grx <= 10_000_000n * FORT_BASE &&
        eco <= 15_000_000n * FORT_BASE &&
        com <= 5_000_000n * FORT_BASE &&
        sec <= 5_000_000n * FORT_BASE &&
        sponsored <= 5_000_000n * FORT_BASE,
      detail: "Grexie (10M, 10y) + 4 ring-fenced FIP-116 DAO pools (15M / 5M / 5M / 5M, 20y)",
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
      passed: issuedNet === expectedNet && (!(isMonetaryPolicyChain && issuedNet > 0n) || custody <= issuedNet),
      detail: "issued_net_of_burns == total_emitted - total_base_fee_burned - total_contract_burned",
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

export interface VestedSupplyBreakdown {
  treasuryVested: bigint;
  validatorRewards: bigint;
  totalBurns: bigint;
  circulatingVested: bigint;
  lockedUnvested: bigint;
}

/**
 * Separates actually vested & circulating supply from time-locked unvested
 * genesis vesting principal (`genesis_initial_minted` = 40M prefunded schedule).
 */
export function computeVestedSupplyBreakdown(
  snap?: SupplySnapshotJson | null
): VestedSupplyBreakdown {
  if (!snap) {
    return {
      treasuryVested: 0n,
      validatorRewards: 0n,
      totalBurns: 0n,
      circulatingVested: 0n,
      lockedUnvested: 0n,
    };
  }
  const scheduleCap =
    BigInt(snap.genesis_initial_minted || "0") > 0n
      ? BigInt(snap.genesis_initial_minted || "0")
      : GENESIS_VESTING_CAP;
  const validatorRewards = BigInt(snap.validator_rewards_emitted || "0");
  const treasuryVested =
    BigInt(snap.ecosystem_grants_emitted || "0") +
    BigInt(snap.community_adoption_emitted || "0") +
    BigInt(snap.security_research_emitted || "0") +
    BigInt(snap.sponsored_transactions_emitted || "0") +
    BigInt(snap.grexie_treasury_emitted || "0");
  const totalBurns =
    BigInt(snap.total_base_fee_burned || "0") +
    BigInt(snap.total_contract_burned || "0");
  const grossCirculating = treasuryVested + validatorRewards;
  const circulatingVested = grossCirculating > totalBurns ? grossCirculating - totalBurns : 0n;
  const lockedUnvested =
    scheduleCap > treasuryVested ? scheduleCap - treasuryVested : 0n;
  return {
    treasuryVested,
    validatorRewards,
    totalBurns,
    circulatingVested,
    lockedUnvested,
  };
}

// =========================================================================
// 2. Client-Side ML-DSA-65 FinalityCertificate Verifier
// =========================================================================

export interface FinalityAttestationJson {
  validator: string;
  sig_alg: string;
  pubkey: string | number[];
  signature: string | number[];
  timestamp_ms?: number;
}

export interface FinalityCertificateJson {
  chain_id: number;
  protocol_version?: number;
  height: number;
  block_hash: string | number[];
  state_root: string | number[];
  accounts_root: string | number[];
  note_root: string | number[];
  nullifier_root: string | number[];
  supply_root?: string | number[] | null;
  attestations: FinalityAttestationJson[];
}

export interface FinalityVerificationExpected {
  height?: number;
  blockHash?: string;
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
 *
 * Security invariants:
 * - NEVER trusts RPC-supplied seat weights or validator subsets unless `committee_root` is
 *   **cryptographically recomputed** from `seats` (`fort:bft:wcomm:v2:`) AND matched against
 *   a pinned `trustedCommitteeRoots` checkpoint (preventing a compromised RPC from returning
 *   `[{ V1, weight: 1_000_000 }]` or `[{ V1, 1 }]` to collapse a 3-of-4 quorum into 1-of-4!).
 * - When `trustedCommitteeRoots` is empty or does not match the recomputed root, returns `{}`
 *   so verification strictly enforces uniform 1-vote-per-validator supermajority over the FULL
 *   `pinnedValidators` roster.
 * - Requires `recomputedRoot` to match `headerCommitteeRoot` (when provided) and `committee.committee_root`.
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
  stateRootMatches: boolean;
  heightMatches: boolean;
  blockHashMatches: boolean;
  supplyRootMatches: boolean;
  reason?: string;
}

export function deriveFortAddressFromPubkey(pubkey: Uint8Array): string {
  const digest = sha3_256(concatBytes(te.encode("fort:addr:v1:"), pubkey));
  return encodeFortAddress(digest);
}

function toBytes(v: string | number[] | Uint8Array): Uint8Array {
  if (v instanceof Uint8Array) return v;
  if (Array.isArray(v)) return Uint8Array.from(v);
  return hexToBytes(v);
}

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
  const quorumRequired = useWeighted ? quorumWeightRequired : quorumWeightRequired;

  const accountsRoot = toBytes(cert.accounts_root);
  const noteRoot = toBytes(cert.note_root);
  const nullifierRoot = toBytes(cert.nullifier_root);
  const declaredStateRoot = toBytes(cert.state_root);

  // Unified state_root recomputation: SHA3-256("fort:state:v1:" || accounts || note || nullifier)
  const recomputedState = sha3_256(
    concatBytes(te.encode("fort:state:v1:"), accountsRoot, noteRoot, nullifierRoot)
  );
  const stateRootRecomputed = bytesToHex(recomputedState, true);
  const stateRootMatches =
    recomputedState.length === declaredStateRoot.length &&
    recomputedState.every((b, i) => b === declaredStateRoot[i]);

  const heightMatches =
    expected?.height === undefined ? true : Number(cert.height) === Number(expected.height);
  const certBlockHashHex = normalizeHex(cert.block_hash, true);
  const blockHashMatches =
    expected?.blockHash === undefined
      ? true
      : certBlockHashHex === normalizeHex(expected.blockHash, true);
  const certSupplyRootHex = cert.supply_root ? normalizeHex(cert.supply_root, true) : "";
  const supplyRootMatches =
    expected?.supplyRoot === undefined
      ? true
      : Boolean(certSupplyRootHex) && certSupplyRootHex === normalizeHex(expected.supplyRoot, true);

  // Fail closed when duplicate validator entries are supplied in weightedSeats (`FORTSCAN-008`)
  if (duplicateValidatorDetected) {
    return {
      valid: false,
      quorumMode: "epoch-weighted",
      verifiedSigners: [],
      failedSigners: [],
      quorumRequired: 0,
      verifiedWeight: 0,
      quorumWeightRequired: 0,
      stateRootRecomputed,
      stateRootMatches,
      heightMatches,
      blockHashMatches,
      supplyRootMatches,
      reason: "Duplicate validator address in weightedSeats is disallowed (fail-closed)",
    };
  }

  // Fail closed when no trusted validator roster is pinned (FORTSCAN-008, EXPLORER-004)
  if (weightByValidator.size === 0 || totalWeight === 0) {
    return {
      valid: false,
      quorumMode: "unconfigured",
      verifiedSigners: [],
      failedSigners: [],
      quorumRequired: 0,
      verifiedWeight: 0,
      quorumWeightRequired: 0,
      stateRootRecomputed,
      stateRootMatches,
      heightMatches,
      blockHashMatches,
      supplyRootMatches,
      reason: "No pinned trusted validator roster configured for this network (fail-closed)",
    };
  }

  const quorumMode: "pinned-roster" | "epoch-weighted" = useWeighted
    ? "epoch-weighted"
    : "pinned-roster";

  if (cert.chain_id !== expectedChainId) {
    return {
      valid: false,
      quorumMode,
      verifiedSigners: [],
      failedSigners: [],
      quorumRequired,
      verifiedWeight: 0,
      quorumWeightRequired,
      stateRootRecomputed,
      stateRootMatches,
      heightMatches,
      blockHashMatches,
      supplyRootMatches,
      reason: `chain_id mismatch: expected ${expectedChainId}, got ${cert.chain_id}`,
    };
  }

  const blockHash = toBytes(cert.block_hash);
  const protoVer = cert.protocol_version ?? 14;
  // Build fort:ckpt:v2: digest
  const digestParts: Uint8Array[] = [
    te.encode("fort:ckpt:v2:"),
    u64le(cert.chain_id),
    u32le(protoVer),
    u64le(cert.height),
    blockHash,
    declaredStateRoot,
    accountsRoot,
    noteRoot,
    nullifierRoot,
  ];
  if (cert.supply_root) {
    digestParts.push(toBytes(cert.supply_root));
  }
  const ckptDigest = sha3_256(concatBytes(...digestParts));
  const sigContext = te.encode("fort:sig:v1");

  const seen = new Set<string>();
  const verifiedSigners: string[] = [];
  const failedSigners: Array<{ validator: string; reason: string }> = [];
  let verifiedWeight = 0;

  for (const att of cert.attestations || []) {
    const valNorm = att.validator.toLowerCase();
    if (seen.has(valNorm)) {
      failedSigners.push({ validator: att.validator, reason: "duplicate signer" });
      continue;
    }
    const weight = weightByValidator.get(valNorm);
    if (!weight) {
      failedSigners.push({ validator: att.validator, reason: "not in pinned committee" });
      continue;
    }
    if (att.sig_alg !== "MlDsa65") {
      failedSigners.push({ validator: att.validator, reason: `unsupported alg ${att.sig_alg}` });
      continue;
    }
    try {
      const pk = toBytes(att.pubkey);
      const sig = toBytes(att.signature);
      const derived = deriveFortAddressFromPubkey(pk).toLowerCase();
      if (derived !== valNorm) {
        failedSigners.push({ validator: att.validator, reason: "pubkey does not derive validator address" });
        continue;
      }
      // Strictly enforce FIPS 204 ML-DSA-65 domain context framing `fort:sig:v1` (NO unframed fallback!)
      let ok = false;
      try {
        const framed = getMessage(ckptDigest, sigContext);
        ok = ml_dsa65.internal.verify(pk, framed, sig);
      } catch {
        ok = false;
      }
      if (ok) {
        seen.add(valNorm);
        verifiedSigners.push(att.validator);
        verifiedWeight += weight;
      } else {
        failedSigners.push({ validator: att.validator, reason: "ML-DSA-65 fort:sig:v1 signature check failed" });
      }
    } catch (err) {
      failedSigners.push({
        validator: att.validator,
        reason: err instanceof Error ? err.message : "verification error",
      });
    }
  }

  const quorumMet = verifiedWeight >= quorumWeightRequired;
  const valid =
    stateRootMatches && heightMatches && blockHashMatches && supplyRootMatches && quorumMet;

  let reason: string | undefined;
  if (!stateRootMatches) {
    reason = "state_root does not match SHA3-256(fort:state:v1: || accounts || note || nullifier)";
  } else if (!heightMatches) {
    reason = `certificate height ${cert.height} does not match expected block height ${expected?.height}`;
  } else if (!blockHashMatches) {
    reason = "certificate block_hash does not match displayed block header hash";
  } else if (!supplyRootMatches) {
    reason = "certificate supply_root does not match recomputed FIP-104 supply_root";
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
    stateRootMatches,
    heightMatches,
    blockHashMatches,
    supplyRootMatches,
    reason,
  };
}

// =========================================================================
// 3. BlockHeader V13/V14 (`fort:blk:hdr:v6:`) Hash Recomputer
// =========================================================================

export function computeBlockHeaderHash(header: Record<string, any>): string {
  const pv = Number(header.protocol_version ?? 1);
  const isV6 = pv >= 13;
  const isV5 = pv >= 11;
  const isV4 = pv >= 10;

  const domain = isV6
    ? "fort:blk:hdr:v6:"
    : isV5
      ? "fort:blk:hdr:v5:"
      : isV4
        ? "fort:blk:hdr:v4:"
        : "fort:blk:hdr:v3:";

  const chunks: Uint8Array[] = [
    te.encode(domain),
    u64le(header.chain_id ?? 4314),
    u32le(pv),
  ];

  if (header.upgrade_signal !== null && header.upgrade_signal !== undefined) {
    chunks.push(new Uint8Array([1]), u32le(Number(header.upgrade_signal)));
  } else {
    chunks.push(new Uint8Array([0]));
  }

  chunks.push(
    u64le(header.height ?? 0),
    u64le(header.timestamp_ms ?? 0),
    toBytes(header.parent_hash),
    toBytes(header.state_root),
    toBytes(header.accounts_root),
    toBytes(header.note_root),
    toBytes(header.nullifier_root),
    toBytes(header.txs_root),
    toBytes(header.witness_root),
    toBytes(header.receipts_root),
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
  const pk = toBytes(header.proposer_pubkey);
  chunks.push(u32le(pk.length), pk);

  const pushOpt32 = (v: any) => {
    if (v) {
      chunks.push(new Uint8Array([1]), toBytes(v));
    } else {
      chunks.push(new Uint8Array([0]));
    }
  };

  if (isV4) {
    chunks.push(u32le(Number(header.round ?? 0)));
    pushOpt32(header.parent_qc_hash);
    pushOpt32(header.evidence_root);
    pushOpt32(header.committee_root);
  }
  if (isV5) {
    pushOpt32(header.supply_root);
  }
  if (isV6) {
    pushOpt32(header.batch_seal_root);
    pushOpt32(header.beacon_root);
    pushOpt32(header.storage_root);
    pushOpt32(header.archive_manifest_root);
  }

  return bytesToHex(sha3_256(concatBytes(...chunks)), true);
}
