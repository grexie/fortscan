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

export interface SupplyVerificationResult {
  schemaVersion: "fort:supply:v1:" | "fort:supply:v2:";
  computedSupplyRoot: string;
  computedSupplyRootV2: string;
  matchesReportedRoot: boolean;
  matchesHeaderRoot: boolean;
  invariantsPassed: boolean;
  checks: Array<{ label: string; passed: boolean; detail: string }>;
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
  headerSupplyRoot?: string | null
): SupplyVerificationResult {
  const sponsored = BigInt(snap.sponsored_transactions_emitted || "0");
  const computedV1OrAuto = computeFip104SupplyRoot(snap);
  const computedV2 = computeFip104SupplyRootV2(snap);

  const normReported = reportedSupplyRoot ? normalizeHex(reportedSupplyRoot, true) : null;
  const normHeader = headerSupplyRoot ? normalizeHex(headerSupplyRoot, true) : null;

  // Match either canonical auto root (v1 when sponsored==0, v2 when sponsored>0) or explicit v2 root
  const matchedV2Explicit =
    (normReported !== null && normReported === computedV2) ||
    (normHeader !== null && normHeader === computedV2);
  const schemaVersion: "fort:supply:v1:" | "fort:supply:v2:" =
    sponsored > 0n || matchedV2Explicit ? "fort:supply:v2:" : "fort:supply:v1:";
  const computed = schemaVersion === "fort:supply:v2:" ? computedV2 : computedV1OrAuto;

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
    matchesReportedRoot: normReported ? computed === normReported : true,
    matchesHeaderRoot: normHeader ? computed === normHeader : false,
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

export interface FinalityVerificationResult {
  valid: boolean;
  verifiedSigners: string[];
  failedSigners: Array<{ validator: string; reason: string }>;
  quorumRequired: number;
  stateRootRecomputed: string;
  stateRootMatches: boolean;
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
  trustedValidators: readonly string[] = MARANAIA_TRUSTED_VALIDATORS
): FinalityVerificationResult {
  const quorumRequired =
    trustedValidators.length > 0 ? Math.floor((trustedValidators.length * 2) / 3) + 1 : 3;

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

  if (cert.chain_id !== expectedChainId) {
    return {
      valid: false,
      verifiedSigners: [],
      failedSigners: [],
      quorumRequired,
      stateRootRecomputed,
      stateRootMatches,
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

  const trustedSet = new Set(trustedValidators.map((v) => v.toLowerCase()));
  const seen = new Set<string>();
  const verifiedSigners: string[] = [];
  const failedSigners: Array<{ validator: string; reason: string }> = [];

  for (const att of cert.attestations || []) {
    const valNorm = att.validator.toLowerCase();
    if (seen.has(valNorm)) {
      failedSigners.push({ validator: att.validator, reason: "duplicate signer" });
      continue;
    }
    if (trustedSet.size > 0 && !trustedSet.has(valNorm)) {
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
      // Verify FIPS 204 ML-DSA-65 signature with Fortitude domain context `fort:sig:v1`
      let ok = false;
      try {
        const framed = getMessage(ckptDigest, sigContext);
        ok = ml_dsa65.internal.verify(pk, framed, sig);
      } catch {
        ok = false;
      }
      if (!ok) {
        try {
          ok = ml_dsa65.verify(pk, ckptDigest, sig);
        } catch {
          ok = false;
        }
      }
      if (ok) {
        seen.add(valNorm);
        verifiedSigners.push(att.validator);
      } else {
        failedSigners.push({ validator: att.validator, reason: "ML-DSA-65 signature check failed" });
      }
    } catch (err) {
      failedSigners.push({
        validator: att.validator,
        reason: err instanceof Error ? err.message : "verification error",
      });
    }
  }

  const valid = verifiedSigners.length >= quorumRequired;
  return {
    valid,
    verifiedSigners,
    failedSigners,
    quorumRequired,
    stateRootRecomputed,
    stateRootMatches,
    reason: valid
      ? undefined
      : `verified ${verifiedSigners.length}/${quorumRequired} quorum signers`,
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
