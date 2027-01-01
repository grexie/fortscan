import { describe, expect, it } from "vitest";
import { sha3_256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import {
  ADVISORY_POOL_CAP,
  BUG_BOUNTY_CAP,
  BUG_BOUNTY_GENESIS_FORT,
  BUG_BOUNTY_POST_MAINNET_GENESIS_FORT,
  BUG_BOUNTY_PRE_MAINNET_GENESIS_FORT,
  computeBaseStateRoot,
  computeBlockHeaderHash,
  computeFip101PoolVestedAt,
  computeFip104SupplyRoot,
  computeFip104SupplyRootV2,
  computeFip104SupplyRootV3,
  computeFip104SupplyRootV4,
  computeVestedSupplyBreakdown,
  computeWeightedCommitteeRoot,
  DAO_GENESIS_UNLOCK_FORT,
  DAO_POOL3_AUDITS_CAP,
  DAO_POOL3_AUDITS_GENESIS_FORT,
  DAO_TOTAL_CAP,
  defaultGenesisHash,
  deriveFortAddressFromPubkey,
  FORT_BASE,
  GENESIS_FLOAT_FORT,
  GENESIS_VESTING_CAP,
  GREXIE_GENESIS_EMITTED_FORT,
  INVESTOR_POOL_CAP,
  isSupplyBadgeFullyVerified,
  LIQUIDITY_POOL_CAP,
  foldChainMetaIntoStateRoot,
  foldCustodyIntoStateRoot,
  foldCustodyNotesIntoStateRoot,
  foldDeferredIntoStateRoot,
  foldSponsorIntoStateRoot,
  parseFip101ConfigGenesisMs,
  PROTOCOL_VERSION_V10_BFT,
  PROTOCOL_VERSION_V13_080,
  PROTOCOL_VERSION_V14_083,
  PROTOCOL_VERSION_V15_088,
  PROTOCOL_VERSION_V18_095,
  ROLE0_GREXIE_DEV_CAP,
  ROLE0_INITIAL_RELEASE_FORT,
  selectCommitteeForFinality,
  VESTING_TERM_10Y_MS,
  VESTING_TERM_20Y_MS,
  verifyFinalityCertificateClientSide,
  verifySupplySnapshotClientSide,
  type FinalityCertificateJson,
  type StateRootsJson,
  type SupplySnapshotJson,
} from "./verify";
import { bytesToHex, concatBytes, decodeFortAddress, hexToBytes } from "../codec/fip4";

const te = new TextEncoder();
const FORT_SIG_CONTEXT = te.encode("fort:sig:v1");
const mlDsa65PublicSign = ml_dsa65.sign as unknown as (
  secretKey: Uint8Array,
  msg: Uint8Array,
  ctx?: Uint8Array,
  random?: Uint8Array
) => Uint8Array;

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

// Real live Maranaia Testnet (Chain 4314) Block #601 — first certified Protocol V15 (FIP-117) block.
const MARANAIA_BLOCK_601_HEADER = {
  accounts_root: "0x65330894a70bdcfabeb83ad3e0ca28e2a8c722e6e4125cdb8f027a6fdeb37e31",
  archive_manifest_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
  base_fee_burned: 0,
  beacon_root: "0xd26c1d275f1651393298f18df79aa35d178e45337f512cac58cc6a3cdfc7e760",
  chain_id: 4314,
  committee_root: "0xd7f9288a0529fdedadc0c555beb4f25a02b0cf77c901306be0a6a4c43cac8330",
  evidence_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
  genesis_hash: "0x79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd",
  height: 601,
  note_root: "0x39d9f324fda8612099da44180330a9796d23630c1ac0621fdc00226dede0ff34",
  nullifier_root: "0x5fb72725944f698ae9146e4bda3651cc64ac384baa01504673c9fa0bd4d9791e",
  parent_hash: "0xa9a695011b32e41ad713b557c857e5b394ce92197011ff58e0ccf2c270adbb2a",
  parent_qc_hash: "0x2cdcdebeda2cfedbd055f65a5b9b4adc78e47ec8ddfed63820fbceb495092454",
  priority_tips: 0,
  proposer: "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
  proposer_pubkey:
    "0x7493b27e14fcfd259627fac810350998ab29db1f9896439b1f9f873d7914cd16a47475efb2f8029ff28b5f1e6ea677690c308ac1ab59e77b5450dbd879d32af1860d689f94d089b985a5133a4a00dbc051e0f53f21d096b4abadfa28bda750a4fd7c2691447944990524e501361d1abe48193209edacc97ecec2b00139916f78a409f01499842aab7d5e36f957cea821a99bb0127f97dcab49d8b377e996cd2318f3f7fc647f12e552be5b71993958e49606c0371b2641552e4c5746e30e9c5f875ab278279cd521d0a6e31a06184fadf5c6fef9077ac358a70bc74af5f9ab81da85aad406c7753e1c9e5eedf3f110605e90dbb4a849f0cfb76e37059a005dc27339b9d2a770d1725cefcdf7f4b85a6adbd37c40ea6f2c339a17da19fcdbaac30db0ef6813dc80252d216eb46c1bb97a0f47d54375746d20a379a671d91062eeafa3f254fbdf8141e28639439093b9c0d5de9d0c766f173c6598eeb12c28b2d929bc47b9f9024804f2cb6d84042c98fb1e010d6dd57f30d20a0ff26be26115737b5b6fc1cb3a51915a4f647181a99a1d073aadf824dfca3ec23a8535fc1d86b32dc45f8da02bd297e9cae37f00a89675a1a63645d7a853bff757ef1202de19b3c7b9faa4115ee28bd39192e9c44d2e05e57c90f7e89ec3262184369b200add1296629a6ccb13eb2b689596ef9d98093c3efaf319a8f2d8d748873f7423a6b2daea602fbf44c54f81cca8d93493e7c7af198452a6c057fdec3989eb1b9361749a8ef392bdc495469db5366b4ef0eae66a9285b3fa594278c0d3768d567b560f593caf86a6464ac2b926206201b8672b612ded36bdc7f009f3964f195eeb0ee6c38b947052622955daedc6281a1bca5284e754f84293483c9b4cf72c669980b2bb536db63568ac3446b270f29393836dd293345defa9b3f746ee55de2bb2b698dc69ce75e09e2adf5893b1a81bf9ce377c4fc579c366ad0a07f2a540189e02c522c139e3a2a08486ca00e821adce9ff236c9a2f184cda4d5b63b9c505352ae53dff2ae910ef8a29dfe54d32e8417736c8329d5400dcd56c0a0f11dea7270d8d0ea52e26b3a497ee699477cf47707a3190322b8346c70388571f016b369a09f1cb36ea8a29d2aad9baf862e2b805023692d6f35efd61aed7abd7f8283ec900066ae45a8d167701be1121f8819ba52e80569eb5b9804505fcaba0de26187551991a8e8d81c3a48e310f88c2cbe67e1dffae2bc01da1908a7d47be4ba581ee57b3bcf9b7b2650baf591e856fdb5981c92313e9c1b6128497c4d67c0e92a6b3f7f966e9a47e408bd7b7d980b399e9cb10ca99fabf019cbd619fd63b397b1d818c1f5205235af2766d0586ed50d66e3f5d6965977b3218532f45b395930c7e32790413504435fe7105f482ed268afc04abe706d17166a4860d449e95694c050ab9f6540948af5fa7f60576d2d544de3932072497750dad9f36a2e9853f152d1720b8ed5f28c00ccccf0b9e4214af3899dbed329c957fc28bc7069ea943395dd774792e5433451d1b7e4a8deb94c194889fb46eea4c8923f6490fe69dba59bfff78d29f9b9d34390f303756f78d49670edd0d44f96cd1327a4cc6550be453e953d5f123114add3a8371e91008f6debe38823d7bc218d6b08f5e4e98b99a4711e718711d484116bba381f6edac4a7bc301b50f824f306f2be9d291ff728b92baa970f3620ce485954cb234fbc1025d29c76c344982efda30b6cf2bb7fe0f1b1c4afb55e6853f5d51be0d889fccd3dc699cccbedfdfeeb910639160945588aacee21243b184f865f1383c5d33310fa0f57bc8f8e5a2a92187b9269c7973741498d467210864bbc44191c611149ef9bdd9d4f38ddba34475742d03e2a945364858a70580b95a118489a89d57b8e3e4a88711da4709e311b27a2ebf9583a07c0ec85f25e5a6a8d470b2b29ef00782abf292c94dcc9fd8c20c128608fa93b1a04b29c5ad05c5a985b0dd0c9812f8dafbb77f19984a4b9c9bdd77eb740e4edf0d2fa80163421eee11b803f6552d325ff57f3e595ea420bd3e4b74d9ba16522d10383aa5364440cb856c58364cec04f49327808e897eb6054e635f9e38dbed6995d2cf89c2d75512fe03874c4348f3d50a885eec02ffbfd25e77288a45a3c0e23bc551304a911e84c5db1541723fba83bfe40e80d7f5341ac6894a35d36346073075feb5227d1d49223c284a1c4961d40caec6e393e243004e6a97618091e7668b717d27d580c342e0438f9b55ee910d6e36c106ebd98f0b64ec7196f268dfede0384dd8f571844eea45df83eec4559ceae92f2a3b1866374f0c4c1b8c0e38efa05e0e200562882c1b5902c0da15a4446115868dcafc2891ed50cd62dbbd4cb265b79c96d359df298b4fbfa75be41631299fb667026b0715584a4b1db4edb5b0e86ce6c3c6809720a17568272ecce15b4cea6ffc93a195f8a28d60c9d9328bcab890b9c8f15a39656ccae6c54a6a8e80c6b95fb3729aeef451b76b366a7c3ea96250aadc96426cc61c0d5b9f46cafe815e42b46732b118ec2a91340eb7fa661c2769c2a7a9c13e1c6c40ea00aeb40f2f78337822c829af7b15a7cecb43b8998e3b9265f1d7737a4fc539f1b57e060dd4cbfcf2b9702805050b25d935bb03fc82636b34c3934e217ba53bfab1655d7f798fe38248e892ccd0b663f8a197fe6830c613f58cf326d382a43224ec177a9d05f5f3dd2bb3b37d8ce3ed0ebc699ce8a39f3a22e839bf82e",
  proposer_sig_alg: "MlDsa65",
  protocol_version: 15,
  receipts_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
  state_root: "0xfbf44dc7dcfc633210dcd85a256a4b3e64cfbbf27610f83f8ba20f841609fe5f",
  storage_root: "0x9ef52264bfef095e4f573c37f6f589385091f51d04fef4bf2419465abc93f685",
  supply_root: "0xb4bc8e48ed83946a80512e7b5848e44a9d52382a5c983a1e1833277574273c73",
  timestamp_ms: 1798595383736,
  txs_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
  upgrade_signal: 15,
  witness_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
};

const MARANAIA_BLOCK_601_HASH =
  "0x7c4e9b5aa4ba37aed941e34d8814a46d9f8be6263972f80cf86823cc33db6877";

// Real live Maranaia Testnet (Chain 4314) /supply snapshot at block #601.
const MARANAIA_SUPPLY_601: SupplySnapshotJson = {
  community_adoption_emitted: "500683762385844748858447",
  ecosystem_grants_emitted: "1502051212435787671232876",
  genesis_initial_minted: "0",
  grexie_treasury_emitted: "1002739386929223744292237",
  issued_net_of_burns: "4006841981302571125406390",
  legacy_v5_frozen_public_tips: "0",
  security_research_emitted: "500683795077054794520547",
  sponsored_transactions_emitted: "500683824800228310502283",
  total_base_fee_burned: "325568144000000",
  total_contract_burned: "0",
  total_contract_custody: "2994102694698915525114153",
  total_emitted: "4006841981628139269406390",
  total_priority_tips_paid: "899028039000000",
  validator_pending_liabilities: "0",
  validator_rewards_emitted: "0",
};

const MARANAIA_SUPPLY_601_EXT = {
  unspent_sponsor_budgets: "9999999998846869000000",
  testnet_genesis_liquid: "1000000000000000000000000",
  deferred_escrow_total: "0",
};

const MARANAIA_SUPPLY_601_ROOT =
  "0xb4bc8e48ed83946a80512e7b5848e44a9d52382a5c983a1e1833277574273c73";

describe("client-side BlockHeader fort:blk:hdr:v7: & FIP-104 v1/v2/v3/v4 supply_root verification (EXPLORER-004)", () => {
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

  it("matches live Maranaia block #601 canonical fort:blk:hdr:v7: header hash byte-for-byte", () => {
    expect(computeBlockHeaderHash(MARANAIA_BLOCK_601_HEADER)).toBe(MARANAIA_BLOCK_601_HASH);

    // Removing genesis_hash falls back to fort:blk:hdr:v6: (distinct digest)
    const { genesis_hash: _omit, ...legacyV6 } = MARANAIA_BLOCK_601_HEADER;
    const v6Hash = computeBlockHeaderHash(legacyV6);
    expect(v6Hash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(v6Hash).not.toBe(MARANAIA_BLOCK_601_HASH);
  });

  it("matches live Maranaia #601 fort:supply:v3: root and switches to fort:supply:v4: on non-zero deferred_escrow_total", () => {
    expect(computeFip104SupplyRootV3(MARANAIA_SUPPLY_601, MARANAIA_SUPPLY_601_EXT)).toBe(
      MARANAIA_SUPPLY_601_ROOT
    );
    expect(computeFip104SupplyRoot(MARANAIA_SUPPLY_601, MARANAIA_SUPPLY_601_EXT)).toBe(
      MARANAIA_SUPPLY_601_ROOT
    );

    const verifiedV3 = verifySupplySnapshotClientSide(
      MARANAIA_SUPPLY_601,
      4314,
      MARANAIA_SUPPLY_601_ROOT,
      MARANAIA_BLOCK_601_HEADER.supply_root,
      MARANAIA_SUPPLY_601_EXT
    );
    expect(verifiedV3.schemaVersion).toBe("fort:supply:v3:");
    expect(verifiedV3.computedSupplyRoot).toBe(MARANAIA_SUPPLY_601_ROOT);
    expect(verifiedV3.matchesReportedRoot).toBe(true);
    expect(verifiedV3.matchesHeaderRoot).toBe(true);
    expect(verifiedV3.invariantsPassed).toBe(true);

    // FIP-117 deferred_escrow_total > 0 activates fort:supply:v4:
    const extV4 = { ...MARANAIA_SUPPLY_601_EXT, deferred_escrow_total: "525000000000000000" };
    const rootV4 = computeFip104SupplyRootV4(MARANAIA_SUPPLY_601, extV4);
    expect(computeFip104SupplyRoot(MARANAIA_SUPPLY_601, extV4)).toBe(rootV4);
    expect(rootV4).not.toBe(MARANAIA_SUPPLY_601_ROOT);
    const verifiedV4 = verifySupplySnapshotClientSide(
      MARANAIA_SUPPLY_601,
      4314,
      rootV4,
      rootV4,
      extV4
    );
    expect(verifiedV4.schemaVersion).toBe("fort:supply:v4:");
    expect(verifiedV4.matchesReportedRoot).toBe(true);
    expect(verifiedV4.matchesHeaderRoot).toBe(true);
    expect(verifiedV4.invariantsPassed).toBe(true);
  });

  it("recomputes deterministic v1/v2 supply_root and detects conservation violations", () => {
    const root = computeFip104SupplyRoot(genesisPolicy);
    expect(root).toMatch(/^0x[0-9a-f]{64}$/);

    const result = verifySupplySnapshotClientSide(genesisPolicy, 4314, root, root);
    expect(result.schemaVersion).toBe("fort:supply:v1:");
    expect(result.invariantsPassed).toBe(true);
    expect(result.matchesReportedRoot).toBe(true);
    expect(result.matchesHeaderRoot).toBe(true);

    const withSponsor: SupplySnapshotJson = {
      ...genesisPolicy,
      sponsored_transactions_emitted: "500000000000000000000000",
    };
    const rootV2 = computeFip104SupplyRootV2(withSponsor);
    expect(computeFip104SupplyRoot(withSponsor)).toBe(rootV2);
    const resV2 = verifySupplySnapshotClientSide(withSponsor, 4314, rootV2, rootV2);
    expect(resV2.schemaVersion).toBe("fort:supply:v2:");
    expect(resV2.invariantsPassed).toBe(true);

    // Missing reportedSupplyRoot fails closed
    const missing = verifySupplySnapshotClientSide(genesisPolicy, 4314, undefined, undefined);
    expect(missing.matchesReportedRoot).toBe(false);
    expect(missing.matchesHeaderRoot).toBe(false);

    // Inflation above 100M cap or 2M sponsor pool cap fails invariants; 6M community / 7M security pass (v0.8.9)
    const inflated: SupplySnapshotJson = {
      ...genesisPolicy,
      validator_rewards_emitted: "70000000000000000000000000",
      total_emitted: "110000000000000000000000000",
      issued_net_of_burns: "109998518000000000000000000",
    };
    expect(verifySupplySnapshotClientSide(inflated, 4134).invariantsPassed).toBe(false);

    const v089Split: SupplySnapshotJson = {
      ...genesisPolicy,
      community_adoption_emitted: "6000000000000000000000000",
      security_research_emitted: "7000000000000000000000000",
      sponsored_transactions_emitted: "2000000000000000000000000",
    };
    expect(verifySupplySnapshotClientSide(v089Split, 4314).invariantsPassed).toBe(true);

    const overCapSponsor: SupplySnapshotJson = {
      ...genesisPolicy,
      sponsored_transactions_emitted: "2500000000000000000000000",
    };
    expect(verifySupplySnapshotClientSide(overCapSponsor, 4314).invariantsPassed).toBe(false);

    // Mainnet MUST reject non-zero testnet_genesis_liquid; Testnet allows custody <= issuedNet + testnetLiquid
    expect(
      verifySupplySnapshotClientSide(genesisPolicy, 4134, undefined, undefined, {
        testnet_genesis_liquid: "1000000000000000000",
      }).invariantsPassed
    ).toBe(false);
    const faucetCustody: SupplySnapshotJson = {
      ...genesisPolicy,
      genesis_initial_minted: "0",
      ecosystem_grants_emitted: "0",
      community_adoption_emitted: "0",
      grexie_treasury_emitted: "0",
      security_research_emitted: "0",
      sponsored_transactions_emitted: "0",
      total_base_fee_burned: "0",
      total_emitted: "0",
      issued_net_of_burns: "0",
      total_contract_custody: "500000000000000000",
    };
    expect(
      verifySupplySnapshotClientSide(faucetCustody, 4314, undefined, undefined, {
        testnet_genesis_liquid: "1000000000000000000",
      }).invariantsPassed
    ).toBe(true);
  });
});

describe("client-side ML-DSA-65 FinalityCertificate verification (real consensus fort:ckpt:v2:, EXPLORER-004)", () => {
  const keys = [1, 2, 3, 4].map((i) => {
    const seed = new Uint8Array(32).fill(i * 17);
    const kp = ml_dsa65.keygen(seed);
    return {
      validator: deriveFortAddressFromPubkey(kp.publicKey),
      publicKey: kp.publicKey,
      secretKey: kp.secretKey,
    };
  });
  const roster = keys.map((k) => k.validator);

  function makeConsensusCert(opts?: {
    chainId?: number;
    genesisHash?: Uint8Array;
    protocolVersion?: number;
    height?: number;
    timestampMs?: number;
    blockHash?: Uint8Array;
    roots?: StateRootsJson;
    manifestHash?: Uint8Array;
    tamperStateRoot?: boolean;
    unframedSig?: boolean;
    signerCount?: number;
  }) {
    const chainId = opts?.chainId ?? 4314;
    const genesis = opts?.genesisHash ?? defaultGenesisHash(chainId);
    const protocolVersion = opts?.protocolVersion ?? PROTOCOL_VERSION_V10_BFT;
    const height = opts?.height ?? 12345;
    const timestampMs = opts?.timestampMs ?? 1798600000000;
    const accountsRoot = new Uint8Array(32).fill(0x11);
    const noteRoot = new Uint8Array(32).fill(0x22);
    const nullifierRoot = new Uint8Array(32).fill(0x33);
    const blockHash = opts?.blockHash ?? new Uint8Array(32).fill(0x44);
    const manifestHash = opts?.manifestHash ?? new Uint8Array(32).fill(0x55);

    const baseState = computeBaseStateRoot(accountsRoot, noteRoot, nullifierRoot);
    const roots: StateRootsJson = opts?.roots ?? {
      state_root: bytesToHex(
        opts?.tamperStateRoot ? new Uint8Array(32).fill(0x99) : baseState,
        true
      ),
      accounts_root: bytesToHex(accountsRoot, true),
      note_root: bytesToHex(noteRoot, true),
      nullifier_root: bytesToHex(nullifierRoot, true),
    };

    const stateRootBytes = hexToBytes(roots.state_root as string);
    const accBytes = hexToBytes(roots.accounts_root as string);
    const noteBytes = hexToBytes(roots.note_root as string);
    const nfBytes = hexToBytes(roots.nullifier_root as string);
    const count = opts?.signerCount ?? 3;

    const attestations = keys.slice(0, count).map((k, idx) => {
      const attTs = timestampMs + idx * 10; // Distinct per-validator timestamp_ms matching real consensus!
      const ckptDigest = sha3_256(
        concatBytes(
          te.encode("fort:ckpt:v2:"),
          u64le(chainId),
          genesis,
          u32le(protocolVersion),
          u64le(height),
          u64le(attTs),
          blockHash,
          stateRootBytes,
          accBytes,
          noteBytes,
          nfBytes,
          manifestHash,
          decodeFortAddress(k.validator)
        )
      );
      const sig = opts?.unframedSig
        ? mlDsa65PublicSign(k.secretKey, ckptDigest, undefined, new Uint8Array(32))
        : mlDsa65PublicSign(k.secretKey, ckptDigest, FORT_SIG_CONTEXT, new Uint8Array(32));
      return {
        chain_id: chainId,
        genesis_hash: bytesToHex(genesis, true),
        protocol_version: protocolVersion,
        height,
        timestamp_ms: attTs,
        block_hash: bytesToHex(blockHash, true),
        roots,
        manifest_hash: bytesToHex(manifestHash, true),
        validator: k.validator,
        sig_alg: "MlDsa65",
        pubkey: bytesToHex(k.publicKey),
        signature: bytesToHex(sig),
      };
    });

    const cert: FinalityCertificateJson = {
      chain_id: chainId,
      genesis_hash: bytesToHex(genesis, true),
      height,
      block_hash: bytesToHex(blockHash, true),
      roots,
      manifest_hash: bytesToHex(manifestHash, true),
      attestations,
    };

    return {
      cert,
      blockHashHex: bytesToHex(blockHash, true),
      genesisHex: bytesToHex(genesis, true),
    };
  }

  it("verifies a real Maranaia block #601 V15 fort:ckpt:v2: certificate bound to block header & FIP-104 v3 supply_root", () => {
    const blockHashBytes = hexToBytes(MARANAIA_BLOCK_601_HASH);
    const genesisBytes = hexToBytes(MARANAIA_BLOCK_601_HEADER.genesis_hash);

    // Live `fort-node` emits 4-field `StateRoots` in FinalityCertificate (without internal folded sub-roots)
    const { cert } = makeConsensusCert({
      chainId: 4314,
      genesisHash: genesisBytes,
      protocolVersion: PROTOCOL_VERSION_V15_088,
      height: MARANAIA_BLOCK_601_HEADER.height,
      timestampMs: MARANAIA_BLOCK_601_HEADER.timestamp_ms,
      blockHash: blockHashBytes,
      roots: {
        state_root: MARANAIA_BLOCK_601_HEADER.state_root,
        accounts_root: MARANAIA_BLOCK_601_HEADER.accounts_root,
        note_root: MARANAIA_BLOCK_601_HEADER.note_root,
        nullifier_root: MARANAIA_BLOCK_601_HEADER.nullifier_root,
      },
    });

    const res = verifyFinalityCertificateClientSide(cert, 4314, roster, {
      height: 601,
      genesisHash: MARANAIA_BLOCK_601_HEADER.genesis_hash,
      blockHash: MARANAIA_BLOCK_601_HASH,
      blockHeader: MARANAIA_BLOCK_601_HEADER,
      supplyRoot: MARANAIA_SUPPLY_601_ROOT,
    });
    expect(res.valid).toBe(true);
    expect(res.quorumMode).toBe("pinned-roster");
    expect(res.verifiedSigners).toHaveLength(3);
    expect(res.genesisMatches).toBe(true);
    expect(res.stateRootMatches).toBe(true);
    expect(res.stateRootMode).toBe("quorum-committed");
    expect(res.heightMatches).toBe(true);
    expect(res.blockHashMatches).toBe(true);
    expect(res.headerBound).toBe(true);
    expect(res.supplyRootMatches).toBe(true);
    expect(res.protocolVersion).toBe(15);

    // Requesting `supplyRoot` verification WITHOUT `blockHeader` MUST fail closed (fort:ckpt:v2: has no supply_root field!)
    const unbound = verifyFinalityCertificateClientSide(cert, 4314, roster, {
      height: 601,
      supplyRoot: MARANAIA_SUPPLY_601_ROOT,
    });
    expect(unbound.valid).toBe(false);
    expect(unbound.supplyRootMatches).toBe(false);

    // Tampered supply_root mismatching header.supply_root MUST fail
    const badSupply = verifyFinalityCertificateClientSide(cert, 4314, roster, {
      height: 601,
      blockHeader: MARANAIA_BLOCK_601_HEADER,
      supplyRoot: "0x" + "ff".repeat(32),
    });
    expect(badSupply.valid).toBe(false);
    expect(badSupply.supplyRootMatches).toBe(false);

    // PQ-002: Forged /supply + real FinalityCertificate while getBlock(H) rejects (matchingHeader=null)
    // MUST fail closed (`valid === false`) and MUST NOT render the green verified badge!
    const forgedSnapshot = {
      genesis_initial_minted: "0",
      validator_rewards_emitted: "0",
      validator_pending_liabilities: "0",
      ecosystem_grants_emitted: "0",
      community_adoption_emitted: "0",
      grexie_treasury_emitted: (99_000_000n * FORT_BASE).toString(),
      security_research_emitted: "0",
      sponsored_transactions_emitted: "0",
      total_base_fee_burned: "0",
      total_contract_burned: "0",
      total_contract_custody: "0",
      total_priority_tips_paid: "0",
      legacy_v5_frozen_public_tips: "0",
      total_emitted: (99_000_000n * FORT_BASE).toString(),
      issued_net_of_burns: (99_000_000n * FORT_BASE).toString(),
    };
    const forgedSv = verifySupplySnapshotClientSide(forgedSnapshot, 4314, "", "");
    const forgedSvSelfConsistent = verifySupplySnapshotClientSide(
      forgedSnapshot,
      4314,
      forgedSv.computedSupplyRoot,
      forgedSv.computedSupplyRoot
    );
    const certWhenGetBlockRejects = verifyFinalityCertificateClientSide(cert, 4314, roster, {
      height: 601,
      genesisHash: MARANAIA_BLOCK_601_HEADER.genesis_hash,
      blockHeader: null,
      supplyRoot: forgedSvSelfConsistent.computedSupplyRoot,
    });
    expect(certWhenGetBlockRejects.valid).toBe(false);
    expect(certWhenGetBlockRejects.headerBound).toBe(false);
    expect(certWhenGetBlockRejects.supplyRootMatches).toBe(false);
    expect(isSupplyBadgeFullyVerified(forgedSvSelfConsistent, certWhenGetBlockRejects)).toBe(false);
    expect(
      isSupplyBadgeFullyVerified(forgedSvSelfConsistent, {
        valid: true,
        headerBound: false,
        supplyRootMatches: false,
      })
    ).toBe(false);
  });

  it("verifies V15 full state-root folding order and rejects pre-V15 deferred_root", () => {
    const accountsRoot = sha3_256(new Uint8Array([1]));
    const noteRoot = sha3_256(new Uint8Array([2]));
    const nullifierRoot = sha3_256(new Uint8Array([3]));
    const custodyRoot = sha3_256(new Uint8Array([4]));
    const custodyNotesRoot = sha3_256(new Uint8Array([5]));
    const sponsorRoot = sha3_256(new Uint8Array([6]));
    const deferredRoot = sha3_256(new Uint8Array([7]));
    const chainMetaRoot = sha3_256(new Uint8Array([8]));

    const base = computeBaseStateRoot(accountsRoot, noteRoot, nullifierRoot);
    const fullFolded = foldChainMetaIntoStateRoot(
      foldDeferredIntoStateRoot(
        foldSponsorIntoStateRoot(
          foldCustodyNotesIntoStateRoot(foldCustodyIntoStateRoot(base, custodyRoot), custodyNotesRoot),
          sponsorRoot
        ),
        deferredRoot
      ),
      chainMetaRoot
    );

    const v15Roots: StateRootsJson = {
      state_root: bytesToHex(fullFolded, true),
      accounts_root: bytesToHex(accountsRoot, true),
      note_root: bytesToHex(noteRoot, true),
      nullifier_root: bytesToHex(nullifierRoot, true),
      custody_root: bytesToHex(custodyRoot, true),
      custody_notes_root: bytesToHex(custodyNotesRoot, true),
      sponsor_root: bytesToHex(sponsorRoot, true),
      deferred_root: bytesToHex(deferredRoot, true),
      chain_meta_root: bytesToHex(chainMetaRoot, true),
    };

    const { cert: v15Cert } = makeConsensusCert({
      protocolVersion: PROTOCOL_VERSION_V15_088,
      roots: v15Roots,
    });
    const resV15 = verifyFinalityCertificateClientSide(v15Cert, 4314, roster);
    expect(resV15.valid).toBe(true);
    expect(resV15.stateRootMode).toBe("exact-folded");

    // Pre-V15 certificate MUST reject deferred_root
    const { cert: badV14 } = makeConsensusCert({
      protocolVersion: PROTOCOL_VERSION_V14_083,
      roots: v15Roots,
    });
    const resBadV14 = verifyFinalityCertificateClientSide(badV14, 4314, roster);
    expect(resBadV14.valid).toBe(false);
    expect(resBadV14.stateRootMatches).toBe(false);

    // V13 certificate with sponsor_root (no deferred_root) MUST verify
    const v13Folded = foldSponsorIntoStateRoot(
      foldCustodyNotesIntoStateRoot(foldCustodyIntoStateRoot(base, custodyRoot), custodyNotesRoot),
      sponsorRoot
    );
    const { cert: v13Cert } = makeConsensusCert({
      protocolVersion: PROTOCOL_VERSION_V13_080,
      roots: {
        state_root: bytesToHex(v13Folded, true),
        accounts_root: bytesToHex(accountsRoot, true),
        note_root: bytesToHex(noteRoot, true),
        nullifier_root: bytesToHex(nullifierRoot, true),
        custody_root: bytesToHex(custodyRoot, true),
        custody_notes_root: bytesToHex(custodyNotesRoot, true),
        sponsor_root: bytesToHex(sponsorRoot, true),
      },
    });
    expect(verifyFinalityCertificateClientSide(v13Cert, 4314, roster).valid).toBe(true);
  });

  it("supports epoch-weighted BFT quorum verification and fails closed on empty roster, tampered state_root, bad genesis, unframed sigs, or malformed payloads", () => {
    const { cert: cert2, blockHashHex } = makeConsensusCert({ signerCount: 2 });
    const weighted = verifyFinalityCertificateClientSide(cert2, 4314, [], {
      height: 12345,
      blockHash: blockHashHex,
      weightedSeats: [
        { validator: roster[0], weight: 40 },
        { validator: roster[1], weight: 40 },
        { validator: roster[2], weight: 10 },
        { validator: roster[3], weight: 10 },
      ],
      quorumWeight: 67,
    });
    expect(weighted.valid).toBe(true);
    expect(weighted.quorumMode).toBe("epoch-weighted");
    expect(weighted.verifiedWeight).toBe(80);

    // Empty trustedValidators fails closed
    const { cert } = makeConsensusCert();
    const emptyRes = verifyFinalityCertificateClientSide(cert, 4314, []);
    expect(emptyRes.valid).toBe(false);
    expect(emptyRes.quorumMode).toBe("unconfigured");

    // Tampered state_root on V10 fails even with 3 valid signatures
    const { cert: tamperedCert } = makeConsensusCert({ tamperStateRoot: true });
    const tamperedRes = verifyFinalityCertificateClientSide(tamperedCert, 4314, roster);
    expect(tamperedRes.stateRootMatches).toBe(false);
    expect(tamperedRes.valid).toBe(false);

    // Wrong genesis_hash fails
    const wrongGenRes = verifyFinalityCertificateClientSide(cert, 4314, roster, {
      genesisHash: "0x" + "ee".repeat(32),
    });
    expect(wrongGenRes.genesisMatches).toBe(false);
    expect(wrongGenRes.valid).toBe(false);

    // Unframed context-less signature fails
    const { cert: unframedCert } = makeConsensusCert({ unframedSig: true });
    const unframedRes = verifyFinalityCertificateClientSide(unframedCert, 4314, roster);
    expect(unframedRes.valid).toBe(false);
    expect(unframedRes.verifiedSigners).toHaveLength(0);

    // Malformed legacy flat cert returns structured error without throwing
    const malformedRes = verifyFinalityCertificateClientSide(
      { chain_id: 4314, height: 1, attestations: [] } as unknown as FinalityCertificateJson,
      4314,
      roster
    );
    expect(malformedRes.valid).toBe(false);
    expect(malformedRes.reason).toContain("Malformed");
  });

  it("blocks untrusted RPC weight-manipulation quorum collapse and verifies cryptographic fort:bft:wcomm:v2: roots (FORTSCAN-008, CODEX:FORTSCAN-002)", () => {
    const { cert: cert1of4, blockHashHex } = makeConsensusCert({ signerCount: 1 });
    const { cert: cert2of4 } = makeConsensusCert({ signerCount: 2 });
    const op = (n: number) => n.toString(16).padStart(64, "0");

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
      []
    );
    expect(unpinnedOpts.weightedSeats).toBeUndefined();
    const res1of4 = verifyFinalityCertificateClientSide(cert1of4, 4314, roster, {
      height: 12345,
      blockHash: blockHashHex,
      ...unpinnedOpts,
    });
    expect(res1of4.valid).toBe(false);
    expect(res1of4.quorumMode).toBe("pinned-roster");

    // Duplicate validator inside weightedSeats MUST fail closed
    const dupRes = verifyFinalityCertificateClientSide(cert1of4, 4314, roster, {
      height: 12345,
      blockHash: blockHashHex,
      weightedSeats: [
        { validator: roster[0], weight: 50 },
        { validator: roster[0], weight: 50 },
      ],
      quorumWeight: 67,
    });
    expect(dupRes.valid).toBe(false);

    // Genuine pinned fort:bft:wcomm:v2: weighted committee succeeds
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
      ...pinnedOpts,
    });
    expect(verified.valid).toBe(true);
    expect(verified.quorumMode).toBe("epoch-weighted");
    expect(verified.verifiedWeight).toBe(80);

    // Tampered seat weight breaks recomputed root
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

    // Historical header committee_root mismatch fails closed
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

describe("FIP-101 / FIP-116 / FIP-119 deterministic vested circulating supply breakdown (v0.9.5)", () => {
  // Exact v0.9.5 Block-0 snapshot: 350K Role 0 Dev + 500K Liquidity + 500K Advisory + 1M Investor = 2,350,000 FORT
  const freshBlock0Snap: SupplySnapshotJson = {
    genesis_initial_minted: "0",
    validator_rewards_emitted: "0",
    validator_pending_liabilities: "0",
    ecosystem_grants_emitted: "0",
    community_adoption_emitted: "0",
    grexie_treasury_emitted: GREXIE_GENESIS_EMITTED_FORT.toString(),
    security_research_emitted: "0",
    sponsored_transactions_emitted: "0",
    total_base_fee_burned: "0",
    total_contract_burned: "0",
    total_contract_custody: (LIQUIDITY_POOL_CAP + ADVISORY_POOL_CAP + INVESTOR_POOL_CAP).toString(),
    total_priority_tips_paid: "0",
    legacy_v5_frozen_public_tips: "0",
    total_emitted: GREXIE_GENESIS_EMITTED_FORT.toString(),
    issued_net_of_burns: GREXIE_GENESIS_EMITTED_FORT.toString(),
  };

  it("parses live Maranaia Role 0 fip101:v1:config genesis_ms byte-for-byte", () => {
    // Live storage prefix from Role 0 vesting contract on Maranaia 4314: role=0x00, genesis_ms=1798484400000 (u64 LE)
    expect(parseFip101ConfigGenesisMs("00801706bea20100004d225245")).toBe(1_798_484_400_000);
    expect(parseFip101ConfigGenesisMs("0x00801706bea2010000")).toBe(1_798_484_400_000);
    expect(parseFip101ConfigGenesisMs(null)).toBeNull();
    expect(parseFip101ConfigGenesisMs("00")).toBeNull();
  });

  it("enforces Role 0 8M cap with 350K genesis unlock (4,175,000 @ 5y, 8,000,000 @ 10y) and exact 3.85M genesis float across 8 accounts", () => {
    const genesisMs = 1_798_484_400_000;
    expect(PROTOCOL_VERSION_V18_095).toBe(18);
    expect(ROLE0_GREXIE_DEV_CAP).toBe(8_000_000n * FORT_BASE);
    expect(ROLE0_INITIAL_RELEASE_FORT).toBe(350_000n * FORT_BASE);
    expect(GENESIS_FLOAT_FORT).toBe(3_850_000n * FORT_BASE);

    // Exact Role 0 linear schedule milestones
    expect(
      computeFip101PoolVestedAt(
        ROLE0_GREXIE_DEV_CAP,
        genesisMs,
        genesisMs,
        VESTING_TERM_10Y_MS,
        ROLE0_INITIAL_RELEASE_FORT
      )
    ).toBe(350_000n * FORT_BASE);
    expect(
      computeFip101PoolVestedAt(
        ROLE0_GREXIE_DEV_CAP,
        genesisMs,
        genesisMs + Number(VESTING_TERM_10Y_MS / 2n),
        VESTING_TERM_10Y_MS,
        ROLE0_INITIAL_RELEASE_FORT
      )
    ).toBe(4_175_000n * FORT_BASE);
    expect(
      computeFip101PoolVestedAt(
        ROLE0_GREXIE_DEV_CAP,
        genesisMs,
        genesisMs + Number(VESTING_TERM_10Y_MS),
        VESTING_TERM_10Y_MS,
        ROLE0_INITIAL_RELEASE_FORT
      )
    ).toBe(8_000_000n * FORT_BASE);

    // Block 0 across all genesis accounts including Pool 3 70/30 host split (27.9M DAO + 2.1M FIP-120 Bug Bounty)
    expect(DAO_TOTAL_CAP).toBe(27_900_000n * FORT_BASE);
    expect(DAO_GENESIS_UNLOCK_FORT).toBe(2_790_000n * FORT_BASE);
    expect(DAO_POOL3_AUDITS_CAP).toBe(4_900_000n * FORT_BASE);
    expect(DAO_POOL3_AUDITS_GENESIS_FORT).toBe(490_000n * FORT_BASE);
    expect(BUG_BOUNTY_CAP).toBe(2_100_000n * FORT_BASE);
    expect(BUG_BOUNTY_GENESIS_FORT).toBe(210_000n * FORT_BASE);
    expect(BUG_BOUNTY_PRE_MAINNET_GENESIS_FORT + BUG_BOUNTY_POST_MAINNET_GENESIS_FORT).toBe(
      BUG_BOUNTY_GENESIS_FORT
    );
    expect(
      DAO_GENESIS_UNLOCK_FORT + BUG_BOUNTY_GENESIS_FORT + ROLE0_INITIAL_RELEASE_FORT + LIQUIDITY_POOL_CAP
    ).toBe(GENESIS_FLOAT_FORT);

    const res = computeVestedSupplyBreakdown(freshBlock0Snap, {
      vestingGenesisMs: genesisMs,
      blockTimestampMs: genesisMs,
      liquidityPoolCustody: LIQUIDITY_POOL_CAP,
      advisoryPoolCustody: ADVISORY_POOL_CAP,
      investorPoolCustody: INVESTOR_POOL_CAP,
      bugBountyCustody: BUG_BOUNTY_GENESIS_FORT,
      preMainnetBountyCustody: BUG_BOUNTY_PRE_MAINNET_GENESIS_FORT,
      postMainnetBountyCustody: BUG_BOUNTY_POST_MAINNET_GENESIS_FORT,
    });
    expect(res.scheduleApplied).toBe(true);
    expect(res.pools).toHaveLength(5);
    expect(res.grexiePools).toHaveLength(3);
    expect(res.pool3Split.daoAudits.cap).toBe(4_900_000n * FORT_BASE);
    expect(res.pool3Split.daoAudits.vested).toBe(490_000n * FORT_BASE);
    expect(res.pool3Split.bugBounty.cap).toBe(2_100_000n * FORT_BASE);
    expect(res.pool3Split.bugBounty.vested).toBe(210_000n * FORT_BASE);
    expect(res.pool3Split.bugBounty.custody).toBe(210_000n * FORT_BASE);
    expect(res.pool3Split.bugBounty.preMainnetCustody).toBe(105_000n * FORT_BASE);
    expect(res.pool3Split.bugBounty.postMainnetCustody).toBe(105_000n * FORT_BASE);
    expect(res.pool3Split.daoAudits.vested + res.pool3Split.bugBounty.vested).toBe(res.pools[3].vested);
    expect(res.pools[0].cap).toBe(8_000_000n * FORT_BASE);
    expect(res.pools[0].claimed).toBe(350_000n * FORT_BASE);
    expect(res.pools[0].vested).toBe(350_000n * FORT_BASE);
    expect(res.pools[0].unclaimedVested).toBe(0n);
    expect(res.pools[0].lockedUnvested).toBe(7_650_000n * FORT_BASE);
    expect(res.pools[1].unclaimedVested).toBe(1_500_000n * FORT_BASE);
    expect(res.pools[2].unclaimedVested).toBe(600_000n * FORT_BASE);
    expect(res.pools[3].unclaimedVested).toBe(700_000n * FORT_BASE);
    expect(res.pools[4].unclaimedVested).toBe(200_000n * FORT_BASE);
    expect(res.grexiePools[0].vested).toBe(500_000n * FORT_BASE); // FIP-119 Liquidity Pool immediate
    expect(res.grexiePools[0].lockedUnvested).toBe(0n);
    expect(res.grexiePools[1].lockedUnvested).toBe(500_000n * FORT_BASE); // Advisory custody
    expect(res.grexiePools[2].lockedUnvested).toBe(1_000_000n * FORT_BASE); // Investor custody

    expect(res.treasuryClaimed).toBe(350_000n * FORT_BASE);
    expect(res.treasuryUnclaimedVested).toBe(3_500_000n * FORT_BASE); // 3M DAO + 500K Liquidity Pool
    expect(res.treasuryVested).toBe(GENESIS_FLOAT_FORT); // 3,850,000 FORT
    expect(res.claimedCirculating).toBe(350_000n * FORT_BASE);
    expect(res.circulatingVested).toBe(GENESIS_FLOAT_FORT);
    expect(res.lockedUnvested).toBe(36_150_000n * FORT_BASE);
    expect(res.circulatingVested + res.lockedUnvested).toBe(GENESIS_VESTING_CAP);

    // Verify 5y Role 0 midpoint (4,175,000 FORT) & custody disbursement tracking
    const at5y = computeVestedSupplyBreakdown(freshBlock0Snap, {
      vestingGenesisMs: genesisMs,
      blockTimestampMs: genesisMs + Number(VESTING_TERM_10Y_MS / 2n),
      liquidityPoolCustody: 400_000n * FORT_BASE, // 100K disbursed from Liquidity Pool
      advisoryPoolCustody: 250_000n * FORT_BASE, // 250K claimed by advisors
      investorPoolCustody: 0n, // 1M fully claimed by investors
    });
    expect(at5y.pools[0].vested).toBe(4_175_000n * FORT_BASE);
    expect(at5y.grexiePools[0].claimed).toBe(100_000n * FORT_BASE);
    expect(at5y.grexiePools[1].claimed).toBe(250_000n * FORT_BASE);
    expect(at5y.grexiePools[2].claimed).toBe(1_000_000n * FORT_BASE);
    expect(at5y.circulatingVested + at5y.lockedUnvested).toBe(GENESIS_VESTING_CAP);
  });

  it("matches multi-horizon linear vesting at 10y (Grexie 100%, DAO 55%) and 20y (all 40M vested, 0 locked)", () => {
    const genesisMs = 1_798_484_400_000;
    const at10y = computeVestedSupplyBreakdown(
      {
        ...freshBlock0Snap,
        validator_rewards_emitted: (500_000n * FORT_BASE).toString(),
        total_base_fee_burned: (25_000n * FORT_BASE).toString(),
      },
      {
        vestingGenesisMs: genesisMs,
        blockTimestampMs: genesisMs + Number(VESTING_TERM_10Y_MS),
        liquidityPoolCustody: 0n,
        advisoryPoolCustody: 0n,
        investorPoolCustody: 0n,
      }
    );
    // At 10y: Role 0 Dev = 8M + Grexie Pools = 2M -> 10M Grexie (100%); DAO = 3M initial + 13.5M = 16.5M -> 26.5M vested, 13.5M locked
    expect(at10y.pools[0].vested).toBe(8_000_000n * FORT_BASE);
    expect(at10y.pools[0].lockedUnvested).toBe(0n);
    expect(at10y.treasuryVested).toBe(26_500_000n * FORT_BASE);
    expect(at10y.lockedUnvested).toBe(13_500_000n * FORT_BASE);
    expect(at10y.circulatingVested).toBe((26_500_000n + 500_000n - 25_000n) * FORT_BASE);
    expect(at10y.circulatingVested + at10y.totalBurns + at10y.lockedUnvested).toBe(
      GENESIS_VESTING_CAP + at10y.validatorRewards
    );

    // At 20y+ (with Advisory & Investor pools fully claimed): all 40M vested, 0 locked
    const at25y = computeVestedSupplyBreakdown(freshBlock0Snap, {
      vestingGenesisMs: genesisMs,
      blockTimestampMs: genesisMs + Number(VESTING_TERM_20Y_MS) + 10_000_000,
      liquidityPoolCustody: 0n,
      advisoryPoolCustody: 0n,
      investorPoolCustody: 0n,
    });
    expect(at25y.treasuryVested).toBe(GENESIS_VESTING_CAP);
    expect(at25y.lockedUnvested).toBe(0n);
    expect(
      computeFip101PoolVestedAt(
        ROLE0_GREXIE_DEV_CAP,
        genesisMs,
        genesisMs - 1,
        VESTING_TERM_10Y_MS,
        ROLE0_INITIAL_RELEASE_FORT
      )
    ).toBe(0n);
  });

  it("stays backwards-compatible (claimed-only for linear pools) when scheduleOpts is omitted", () => {
    const res = computeVestedSupplyBreakdown(freshBlock0Snap);
    expect(res.scheduleApplied).toBe(false);
    expect(res.treasuryClaimed).toBe(350_000n * FORT_BASE);
    expect(res.treasuryUnclaimedVested).toBe(500_000n * FORT_BASE); // Immediate FIP-119 Liquidity Pool
    expect(res.circulatingVested).toBe(850_000n * FORT_BASE);
    expect(res.lockedUnvested).toBe(39_150_000n * FORT_BASE);
  });
});
