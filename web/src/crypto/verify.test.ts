import { describe, expect, it } from "vitest";
import { sha3_256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { getMessage } from "@noble/post-quantum/utils";
import {
  computeFip104SupplyRoot,
  computeFip104SupplyRootV2,
  computeWeightedCommitteeRoot,
  deriveFortAddressFromPubkey,
  selectCommitteeForFinality,
  verifyFinalityCertificateClientSide,
  verifySupplySnapshotClientSide,
  type FinalityCertificateJson,
  type SupplySnapshotJson,
} from "./verify";
import { bytesToHex, concatBytes } from "../codec/fip4";

const te = new TextEncoder();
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

describe("client-side FIP-104 v1/v2 supply_root verification", () => {
  const genesisPolicy: SupplySnapshotJson = {
    genesis_initial_minted: "40000000000000000000000000",
    validator_rewards_emitted: "0",
    validator_pending_liabilities: "0",
    ecosystem_grants_emitted: "1500000000000000000000000",
    community_adoption_emitted: "500000000000000000000000",
    grexie_treasury_emitted: "1000000000000000000000000",
    security_research_emitted: "500000000000000000000000",
    sponsored_transactions_emitted: "0",
    total_base_fee_burned: "1482000000000000000000",
    total_contract_burned: "0",
    total_contract_custody: "84000000000000000000000",
    total_priority_tips_paid: "0",
    legacy_v5_frozen_public_tips: "0",
    total_emitted: "40000000000000000000000000",
    issued_net_of_burns: "39998518000000000000000000",
  };

  it("recomputes deterministic v1 supply_root when sponsored_transactions_emitted == 0", () => {
    const root = computeFip104SupplyRoot(genesisPolicy);
    expect(root).toMatch(/^0x[0-9a-f]{64}$/);

    const result = verifySupplySnapshotClientSide(genesisPolicy, 4314, root, root);
    expect(result.schemaVersion).toBe("fort:supply:v1:");
    expect(result.invariantsPassed).toBe(true);
    expect(result.matchesReportedRoot).toBe(true);
    expect(result.matchesHeaderRoot).toBe(true);
  });

  it("switches to FIP-104 v2 (fort:supply:v2:) when sponsored_transactions_emitted > 0", () => {
    const withSponsor: SupplySnapshotJson = {
      ...genesisPolicy,
      sponsored_transactions_emitted: "500000000000000000000000",
    };
    const rootAuto = computeFip104SupplyRoot(withSponsor);
    const rootV2 = computeFip104SupplyRootV2(withSponsor);
    expect(rootAuto).toBe(rootV2);

    const result = verifySupplySnapshotClientSide(withSponsor, 4314, rootV2, rootV2);
    expect(result.schemaVersion).toBe("fort:supply:v2:");
    expect(result.invariantsPassed).toBe(true);
    expect(result.matchesReportedRoot).toBe(true);
    expect(result.matchesHeaderRoot).toBe(true);
  });

  it("fails closed on matchesReportedRoot when reportedSupplyRoot is missing (EXPLORER-004)", () => {
    const result = verifySupplySnapshotClientSide(genesisPolicy, 4314, undefined, undefined);
    expect(result.matchesReportedRoot).toBe(false);
    expect(result.matchesHeaderRoot).toBe(false);
  });

  it("detects inflation above the 100M FORT hard cap or 5M FIP-116 pool cap", () => {
    const inflated: SupplySnapshotJson = {
      ...genesisPolicy,
      validator_rewards_emitted: "70000000000000000000000000",
      total_emitted: "110000000000000000000000000",
      issued_net_of_burns: "109998518000000000000000000",
    };
    const result = verifySupplySnapshotClientSide(inflated, 4134);
    expect(result.invariantsPassed).toBe(false);
    expect(result.checks[0].passed).toBe(false);

    const overCapSponsor: SupplySnapshotJson = {
      ...genesisPolicy,
      sponsored_transactions_emitted: "6000000000000000000000000",
    };
    const resSponsor = verifySupplySnapshotClientSide(overCapSponsor, 4314);
    expect(resSponsor.invariantsPassed).toBe(false);
    expect(resSponsor.checks[1].passed).toBe(false);
  });
});

describe("client-side ML-DSA-65 FinalityCertificate verification (FORTSCAN-008, Codex FORTSCAN-002, EXPLORER-004)", () => {
  function makeSignedCert(opts?: {
    tamperStateRoot?: boolean;
    unframedSig?: boolean;
    signerCount?: number;
  }) {
    const keys = [1, 2, 3, 4].map((i) => {
      const seed = new Uint8Array(32).fill(i * 17);
      const kp = ml_dsa65.keygen(seed);
      return {
        validator: deriveFortAddressFromPubkey(kp.publicKey),
        publicKey: kp.publicKey,
        secretKey: kp.secretKey,
      };
    });

    const accountsRoot = new Uint8Array(32).fill(0x11);
    const noteRoot = new Uint8Array(32).fill(0x22);
    const nullifierRoot = new Uint8Array(32).fill(0x33);
    const blockHash = new Uint8Array(32).fill(0x44);
    const supplyRoot = new Uint8Array(32).fill(0x55);
    const validStateRoot = sha3_256(
      concatBytes(te.encode("fort:state:v1:"), accountsRoot, noteRoot, nullifierRoot)
    );
    const stateRoot = opts?.tamperStateRoot ? new Uint8Array(32).fill(0x99) : validStateRoot;

    const ckptDigest = sha3_256(
      concatBytes(
        te.encode("fort:ckpt:v2:"),
        u64le(4314),
        u32le(14),
        u64le(12345),
        blockHash,
        stateRoot,
        accountsRoot,
        noteRoot,
        nullifierRoot,
        supplyRoot
      )
    );
    const framed = getMessage(ckptDigest, te.encode("fort:sig:v1"));
    const count = opts?.signerCount ?? 3;

    const attestations = keys.slice(0, count).map((k) => {
      const sig = opts?.unframedSig
        ? ml_dsa65.sign(k.secretKey, ckptDigest)
        : ml_dsa65.internal.sign(k.secretKey, framed);
      return {
        validator: k.validator,
        sig_alg: "MlDsa65",
        pubkey: bytesToHex(k.publicKey),
        signature: bytesToHex(sig),
      };
    });

    const cert: FinalityCertificateJson = {
      chain_id: 4314,
      protocol_version: 14,
      height: 12345,
      block_hash: bytesToHex(blockHash, true),
      state_root: bytesToHex(stateRoot, true),
      accounts_root: bytesToHex(accountsRoot, true),
      note_root: bytesToHex(noteRoot, true),
      nullifier_root: bytesToHex(nullifierRoot, true),
      supply_root: bytesToHex(supplyRoot, true),
      attestations,
    };

    return {
      cert,
      roster: keys.map((k) => k.validator),
      blockHashHex: bytesToHex(blockHash, true),
      supplyRootHex: bytesToHex(supplyRoot, true),
    };
  }

  it("verifies a valid 3-of-4 pinned-roster ML-DSA-65 certificate and binds height/blockHash/supplyRoot", () => {
    const { cert, roster, blockHashHex, supplyRootHex } = makeSignedCert();
    const res = verifyFinalityCertificateClientSide(cert, 4314, roster, {
      height: 12345,
      blockHash: blockHashHex,
      supplyRoot: supplyRootHex,
    });
    expect(res.valid).toBe(true);
    expect(res.quorumMode).toBe("pinned-roster");
    expect(res.verifiedSigners).toHaveLength(3);
    expect(res.stateRootMatches).toBe(true);
    expect(res.heightMatches).toBe(true);
    expect(res.blockHashMatches).toBe(true);
    expect(res.supplyRootMatches).toBe(true);
  });

  it("supports epoch-weighted BFT quorum verification", () => {
    const { cert, roster, blockHashHex, supplyRootHex } = makeSignedCert({ signerCount: 2 });
    const res = verifyFinalityCertificateClientSide(cert, 4314, [], {
      height: 12345,
      blockHash: blockHashHex,
      supplyRoot: supplyRootHex,
      weightedSeats: [
        { validator: roster[0], weight: 40 },
        { validator: roster[1], weight: 40 },
        { validator: roster[2], weight: 10 },
        { validator: roster[3], weight: 10 },
      ],
      quorumWeight: 67,
    });
    expect(res.valid).toBe(true);
    expect(res.quorumMode).toBe("epoch-weighted");
    expect(res.verifiedWeight).toBe(80);
  });

  it("fails closed when trustedValidators roster is empty (FORTSCAN-008)", () => {
    const { cert } = makeSignedCert();
    const res = verifyFinalityCertificateClientSide(cert, 4314, []);
    expect(res.valid).toBe(false);
    expect(res.quorumMode).toBe("unconfigured");
  });

  it("rejects tampered state_root even with 3 valid signatures (Codex FORTSCAN-002)", () => {
    const { cert, roster } = makeSignedCert({ tamperStateRoot: true });
    const res = verifyFinalityCertificateClientSide(cert, 4314, roster);
    expect(res.stateRootMatches).toBe(false);
    expect(res.valid).toBe(false);
  });

  it("rejects mismatched height, blockHash, or supplyRoot bindings (FORTSCAN-008, EXPLORER-004)", () => {
    const { cert, roster, blockHashHex, supplyRootHex } = makeSignedCert();
    expect(
      verifyFinalityCertificateClientSide(cert, 4314, roster, {
        height: 99999,
        blockHash: blockHashHex,
        supplyRoot: supplyRootHex,
      }).valid
    ).toBe(false);
    expect(
      verifyFinalityCertificateClientSide(cert, 4314, roster, {
        height: 12345,
        blockHash: "0x" + "00".repeat(32),
        supplyRoot: supplyRootHex,
      }).valid
    ).toBe(false);
    expect(
      verifyFinalityCertificateClientSide(cert, 4314, roster, {
        height: 12345,
        blockHash: blockHashHex,
        supplyRoot: "0x" + "ff".repeat(32),
      }).valid
    ).toBe(false);
  });

  it("rejects unframed context-less ML-DSA-65 signatures missing fort:sig:v1 (FORTSCAN-008)", () => {
    const { cert, roster } = makeSignedCert({ unframedSig: true });
    const res = verifyFinalityCertificateClientSide(cert, 4314, roster);
    expect(res.valid).toBe(false);
    expect(res.verifiedSigners).toHaveLength(0);
  });

  it("blocks untrusted RPC weight-manipulation quorum collapse and verifies cryptographic fort:bft:wcomm:v2: roots (FORTSCAN-008, CODEX:FORTSCAN-002)", () => {
    const { cert: cert1of4, roster, blockHashHex, supplyRootHex } = makeSignedCert({ signerCount: 1 });
    const { cert: cert2of4 } = makeSignedCert({ signerCount: 2 });
    const op = (n: number) => n.toString(16).padStart(64, "0");

    // 1. Malicious RPC tries to collapse 3-of-4 quorum into 1-of-4 via weight inflation [{ V1, 1000000 }, ...]
    //    or single-validator subset [{ V1, 1 }] WITHOUT a pinned committee root -> MUST return {} and FAIL 1-of-4 cert!
    const inflatedSeats = [
      { validator: roster[0], operator_id: op(1), weight: 1_000_000 },
      { validator: roster[1], operator_id: op(2), weight: 1 },
      { validator: roster[2], operator_id: op(3), weight: 1 },
      { validator: roster[3], operator_id: op(4), weight: 1 },
    ];
    const inflatedRoot = computeWeightedCommitteeRoot(inflatedSeats)!;
    const unpinnedOpts = selectCommitteeForFinality(
      {
        allow_weighted_bft_committee: true,
        frozen_fallback: false,
        committee_root: inflatedRoot,
        quorum_weight: "666669",
        seats: inflatedSeats,
      },
      roster,
      inflatedRoot,
      [] // No pinned committee root!
    );
    expect(unpinnedOpts.weightedSeats).toBeUndefined();
    const res1of4 = verifyFinalityCertificateClientSide(cert1of4, 4314, roster, {
      height: 12345,
      blockHash: blockHashHex,
      supplyRoot: supplyRootHex,
      ...unpinnedOpts,
    });
    expect(res1of4.valid).toBe(false);
    expect(res1of4.quorumMode).toBe("pinned-roster");

    const subsetSeats = [{ validator: roster[0], operator_id: op(1), weight: 1 }];
    const subsetOpts = selectCommitteeForFinality(
      {
        allow_weighted_bft_committee: true,
        frozen_fallback: false,
        committee_root: computeWeightedCommitteeRoot(subsetSeats)!,
        quorum_weight: "1",
        seats: subsetSeats,
      },
      roster,
      computeWeightedCommitteeRoot(subsetSeats)!,
      []
    );
    expect(subsetOpts.weightedSeats).toBeUndefined();

    // 2. Duplicate validator inside weightedSeats MUST fail closed
    const dupRes = verifyFinalityCertificateClientSide(cert1of4, 4314, roster, {
      height: 12345,
      blockHash: blockHashHex,
      supplyRoot: supplyRootHex,
      weightedSeats: [
        { validator: roster[0], weight: 50 },
        { validator: roster[0], weight: 50 },
      ],
      quorumWeight: 67,
    });
    expect(dupRes.valid).toBe(false);

    // 3. Genuine fort:bft:wcomm:v2: weighted committee matching pinned trustedCommitteeRoots AND header root succeeds
    const genuineSeats = [
      { validator: roster[0], operator_id: op(1), weight: 40 },
      { validator: roster[1], operator_id: op(2), weight: 40 },
      { validator: roster[2], operator_id: op(3), weight: 10 },
      { validator: roster[3], operator_id: op(4), weight: 10 },
    ];
    const genuineRoot = computeWeightedCommitteeRoot(genuineSeats)!;
    const pinnedOpts = selectCommitteeForFinality(
      {
        allow_weighted_bft_committee: true,
        frozen_fallback: false,
        committee_root: genuineRoot,
        quorum_weight: "67",
        seats: genuineSeats,
      },
      roster,
      genuineRoot,
      [genuineRoot]
    );
    expect(pinnedOpts.weightedSeats).toHaveLength(4);
    const verified = verifyFinalityCertificateClientSide(cert2of4, 4314, roster, {
      height: 12345,
      blockHash: blockHashHex,
      supplyRoot: supplyRootHex,
      ...pinnedOpts,
    });
    expect(verified.valid).toBe(true);
    expect(verified.quorumMode).toBe("epoch-weighted");
    expect(verified.verifiedWeight).toBe(80);

    // 4. Tampering a single seat weight breaks recomputed fort:bft:wcomm:v2: root even if RPC claims genuineRoot!
    const tamperedSeats = genuineSeats.map((s, i) => (i === 0 ? { ...s, weight: 999 } : s));
    expect(
      selectCommitteeForFinality(
        {
          allow_weighted_bft_committee: true,
          frozen_fallback: false,
          committee_root: genuineRoot,
          quorum_weight: "67",
          seats: tamperedSeats,
        },
        roster,
        genuineRoot,
        [genuineRoot]
      ).weightedSeats
    ).toBeUndefined();

    // 5. Epoch header committee_root mismatch must NOT apply tip committee to historical block
    expect(
      selectCommitteeForFinality(
        {
          allow_weighted_bft_committee: true,
          frozen_fallback: false,
          committee_root: genuineRoot,
          quorum_weight: "67",
          seats: genuineSeats,
        },
        roster,
        "0x" + "cd".repeat(32),
        [genuineRoot]
      ).weightedSeats
    ).toBeUndefined();
  });
});
