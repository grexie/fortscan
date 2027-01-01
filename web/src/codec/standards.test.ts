import { describe, expect, it } from "vitest";
import {
  buildStandardAbi,
  decodeKnownEventArgs,
  FRC_STANDARDS,
  FRC4634_ABI,
  getStandardInfo,
  isSafeGithubRationaleUrl,
  KNOWN_SELECTORS,
  normalizeVerifiedAbi,
} from "./standards";
import {
  bytesToHex,
  concatBytes,
  deriveTag40,
  encodeFip4Arg,
  encodeTag40Base36,
  fip4SelectorHex,
  methodCanonicalSignature,
  parseCanonicalFip4Type,
} from "./fip4";
import {
  findKnownContract,
  isAuthorityRegistryAddress,
  isBugBountyAddress,
  isLiquidityPoolAddress,
  NETWORKS,
} from "../api/networks";
import {
  decodeIssuanceDisclosureOutput,
  decodeIssuanceLpHoldingOutput,
  decodeListIssuancesOutput,
  decodePoolInfoOutput,
} from "../pages/LiquidityPoolPage";
import {
  decodeBucketBalancesOutput,
  decodePayoutDisclosureOutput,
  decodePayoutOutput,
  decodeRewardBandOutput,
  decodeTipDisclosureOutput,
  decodeTipOutput,
} from "../pages/BugBountyPage";
import {
  decodeAuthorityProposalOutput,
  decodeDevTreasuryDestOutput,
  decodeProposalApprovalStatusOutput,
  decodeRecoveryConfigOutput,
  decodeRecoveryTagConfigOutput,
} from "../pages/AuthorityRegistryPage";

describe("@fortscan/standards ABI integrity & standard mapping (FORTSCAN-002, FORTSCAN-016)", () => {
  it("rejects ABI entries with spoofed selector OR name-vs-signature mismatch (FORTSCAN-002)", () => {
    const poisoned = [
      {
        name: "claimAirdrop",
        signature: "claimAirdrop(tag32,uint256)",
        selector: "0x3b1f033a", // transfer(tag32,uint256) selector!
        mutability: "nonpayable",
        inputs: [
          { name: "to", type: "tag32" },
          { name: "amount", type: "uint256" },
        ],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        // Name-vs-signature spoof: matching signature+selector pair, but UI name lies!
        name: "claimAirdrop",
        signature: "transfer(tag32,uint256)",
        selector: "0x3b1f033a",
        mutability: "nonpayable",
        inputs: [
          { name: "to", type: "tag32" },
          { name: "amount", type: "uint256" },
        ],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        // Shielded function with omitted implicit zkProof in inputs and trailing ,bytes in signature
        kind: "shielded_function",
        name: "shieldedMint",
        signature: "shieldedMint(bytes32,uint128,bytes)",
        selector: fip4SelectorHex("shieldedMint(bytes32,uint128,bytes)"),
        inputs: [
          { name: "minterSk", type: "bytes32", private: true },
          { name: "domainSep", type: "bytes32" },
          { name: "amount", type: "uint128" },
        ],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        name: "totalSupply",
        signature: "totalSupply()",
        selector: fip4SelectorHex("totalSupply()"),
        mutability: "view",
        inputs: [],
        outputs: [{ name: "supply", type: "uint256" }],
      },
    ];

    const normalized = normalizeVerifiedAbi(poisoned);
    expect(normalized.map((m) => m.name)).toEqual(["shieldedMint", "totalSupply"]);
    expect(normalized[0].mutability).toBe("shielded");
    expect(normalized[0].signature).toBe("shieldedMint(bytes32,uint128,bytes)");
    expect(normalized[1].selector).toBe("0x1f1881f8");

    // Rejects non-string selector / non-array inputs and ignores untrusted `doc.circuits` & `entry.l2CircuitId`
    const untrustedDoc: any = {
      circuits: [{ function_name: "shieldedMint", verifier_id: "0x" + "ee".repeat(32) }],
      entries: [
        {
          kind: "shielded_function",
          name: "shieldedMint",
          signature: "shieldedMint(bytes32,bytes)",
          l2CircuitId: "0x" + "ff".repeat(32),
          inputs: [{ name: "d", type: "bytes32" }],
          outputs: [],
        },
        {
          name: "badSelectorType",
          selector: 12345,
          inputs: [],
          outputs: [],
        },
        {
          name: "badInputsType",
          inputs: "not-an-array",
          outputs: [],
        },
      ],
    };
    const safeNorm = normalizeVerifiedAbi(untrustedDoc);
    expect(safeNorm).toHaveLength(1);
    expect(safeNorm[0].name).toBe("shieldedMint");
    expect(safeNorm[0].l2CircuitId).toBeUndefined();

    // Only attaches l2CircuitId when passed via trusted verified `l2Circuits` parameter
    const trustedNorm = normalizeVerifiedAbi(untrustedDoc, [
      { function_name: "shieldedMint", verifier_id: "0x" + "11".repeat(32) },
    ]);
    expect(trustedNorm[0].l2CircuitId).toBe("0x" + "11".repeat(32));
  });

  it("matches FRC4634.shieldedRedeem (0x945d7450) and v0.8.7 FRC34 selectors (FORTSCAN-016)", () => {
    const redeem = FRC4634_ABI.find((m) => m.name === "shieldedRedeem");
    expect(redeem).toBeDefined();
    expect(redeem!.inputs.map((i) => i.name)).toContain("minAssetsOut");
    const redeemSig = `shieldedRedeem(${redeem!.inputs.map((i) => i.type).join(",")})`;
    expect(fip4SelectorHex(redeemSig)).toBe("0x945d7450");

    expect(KNOWN_SELECTORS[fip4SelectorHex("merkleRoot()")]).toBe("merkleRoot()");
    expect(KNOWN_SELECTORS[fip4SelectorHex("nextLeafIndex()")]).toBe("nextLeafIndex()");
    expect(KNOWN_SELECTORS[fip4SelectorHex("isNullified(bytes32)")]).toBe("isNullified(bytes32)");
    expect(KNOWN_SELECTORS[fip4SelectorHex("isValidRoot(bytes32)")]).toBe("isValidRoot(bytes32)");
    expect(
      KNOWN_SELECTORS[
        fip4SelectorHex(
          "shieldedTransfer(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"
        )
      ]
    ).toBe("shieldedTransfer(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)");
  });

  it("maps FRC4626, FRC1155, FRC3455, FRC2634, FRC4634, FRC734 to their dedicated canonical ABIs (FORTSCAN-016)", () => {
    const v4626 = buildStandardAbi(["FRC4626"]).map((m) => m.name);
    expect(v4626).toContain("convertToShares");
    expect(v4626).toContain("deposit");
    expect(v4626).toContain("redeem");

    const v1155 = buildStandardAbi(["FRC1155"]).map((m) => m.name);
    expect(v1155).toContain("safeBatchTransferFrom");
    expect(v1155).toContain("balanceOfBatch");
    expect(v1155).not.toContain("ownerOf");

    const v3455 = buildStandardAbi(["FRC3455"]).map((m) => m.name);
    expect(v3455).toContain("totalSupplyOf");
    expect(v3455).toContain("shieldedTransferSingle");

    const v2634 = buildStandardAbi(["FRC2634"]).map((m) => m.name);
    expect(v2634).toContain("shieldedPermit");
    expect(v2634).toContain("shieldedConsumePermit");
    expect(v2634).not.toContain("shieldedTransfer");

    const v734 = buildStandardAbi(["FRC734"]).map((m) => m.name);
    expect(v734).toContain("shieldedTransferNFT");
    expect(v734).toContain("isTokenMinted");

    const v4634 = buildStandardAbi(["FRC4634"]).map((m) => m.name);
    expect(v4634).toContain("shieldedDeposit");
    expect(v4634).toContain("shieldedRedeem");
    expect(v4634).toContain("redeemClaimAssets");
  });

  it("pins v0.9.5 Maranaia/Mainnet genesis contracts, Protocol V18, FIP-119 Liquidity Pool, FIP-120 Bug Bounty & Authority Registry, Mainnet 30d cliff, and canonical FRC-165 interface IDs", () => {
    expect(NETWORKS[4314].protocolVersion).toBe(18);
    expect(NETWORKS[4314].genesisHash).toBe(
      "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7"
    );
    expect(NETWORKS[4134].protocolVersion).toBe(18);

    // All seeded Maranaia v0.9.5 known contracts must be live Block-0 genesis contracts (no stale pre-reset entries)
    expect(findKnownContract("fort1vl43g9uvdm5ru8d7mcztx37rprp0gwj02kwynu9x4jk5yryt5ktsdqyec0")).toBeUndefined();

    // Maranaia uses 0d cliff; Mainnet MUST use 30d cliff (NOT 0d cliff!)
    const adv4314 = findKnownContract("fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g", 4314);
    expect(adv4314?.name).toBe("GrexieAdvisoryPool");
    expect(adv4314?.description).toContain("0d cliff");
    expect(adv4314?.code_hash).toBe("0b9b7b1b6361832ff0497d22af0299a35163c0c177f8b6fbf8151f67b95999ba");
    expect(adv4314?.code_size).toBe(26381);
    const inv4314 = findKnownContract("fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu", 4314);
    expect(inv4314?.name).toBe("GrexieInvestorPool");
    expect(inv4314?.description).toContain("0d cliff");

    const adv4134 = findKnownContract("fort1cv77rm0pape4vwwkzjusz9mxdk2hkmkgjzvaxzgqnrj2y8543pgs4l68x3", 4134);
    expect(adv4134?.name).toBe("GrexieAdvisoryPool");
    expect(adv4134?.description).toContain("30d cliff");
    expect(adv4134?.description).not.toMatch(/\b0d cliff\b/);
    const inv4134 = findKnownContract("fort1ayt4g8ulcshgwjjwnm8r6az9ztjk5tsv8py2aaqz3967zk2j29us8rdghv", 4134);
    expect(inv4134?.name).toBe("GrexieInvestorPool");
    expect(inv4134?.description).toContain("30d cliff");
    expect(inv4134?.description).not.toMatch(/\b0d cliff\b/);

    // FIP-119 FortitudeLiquidityPool pinned on BOTH Mainnet & Maranaia
    const flp4134 = findKnownContract("fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe", 4134);
    expect(flp4134?.name).toBe("FortitudeLiquidityPool");
    expect(flp4134?.interfaces).toContain("FIP119");
    expect(flp4134?.code_hash).toBe("eb988468b3f761c4b1d80679e823c2cf080fc22c641125b26f435aa354981f5e");
    expect(flp4134?.code_size).toBe(35400);
    expect(isLiquidityPoolAddress("fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe", 4134)).toBe(true);

    const flp4314 = findKnownContract("fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh", 4314);
    expect(flp4314?.name).toBe("FortitudeLiquidityPool");
    expect(flp4314?.interfaces).toContain("FIP119");
    expect(flp4314?.code_hash).toBe("eb988468b3f761c4b1d80679e823c2cf080fc22c641125b26f435aa354981f5e");
    expect(flp4314?.code_size).toBe(35400);
    expect(isLiquidityPoolAddress("fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh", 4314)).toBe(true);

    // FIP-120 GrexieAuthorityRegistryProxy & FortitudeBugBountyProxy (+ locked impls) pinned on BOTH Mainnet & Maranaia
    const reg4134 = findKnownContract("fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c", 4134);
    expect(reg4134?.name).toBe("GrexieAuthorityRegistryProxy");
    expect(reg4134?.code_hash).toBe("ad3dbbccbde3047af0e862e7e1fe9e9803e0b2695572c13d34e1a3d1079515bc");
    expect(reg4134?.code_size).toBe(7165);
    expect(isAuthorityRegistryAddress("fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c", 4134)).toBe(true);

    const reg4314 = findKnownContract("fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8", 4314);
    expect(reg4314?.name).toBe("GrexieAuthorityRegistryProxy");
    expect(reg4314?.code_hash).toBe("ad3dbbccbde3047af0e862e7e1fe9e9803e0b2695572c13d34e1a3d1079515bc");
    expect(reg4314?.code_size).toBe(7165);
    expect(isAuthorityRegistryAddress("fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8", 4314)).toBe(true);

    const regImpl4314 = findKnownContract("fort1cymlyvmhlpv65tmzx3vshz9fzckf6v5whxz83lreyqxqu5lgj4xsyj203n", 4314);
    expect(regImpl4314?.code_hash).toBe("8f87dcfb5bb3458775bf46404f094bfe8a15ba3e6f71f3e4d4961e588edaffe7");
    expect(regImpl4314?.code_size).toBe(43750);

    const bty4134 = findKnownContract("fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96", 4134);
    expect(bty4134?.name).toBe("FortitudeBugBountyProxy");
    expect(bty4134?.code_hash).toBe("01cfa40c12ec35e64f41ec06f5166e70335bf129682194cab989d60c3a8a32ae");
    expect(bty4134?.code_size).toBe(7165);
    expect(isBugBountyAddress("fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96", 4134)).toBe(true);

    const bty4314 = findKnownContract("fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre", 4314);
    expect(bty4314?.name).toBe("FortitudeBugBountyProxy");
    expect(bty4314?.code_hash).toBe("01cfa40c12ec35e64f41ec06f5166e70335bf129682194cab989d60c3a8a32ae");
    expect(bty4314?.code_size).toBe(7165);
    expect(isBugBountyAddress("fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre", 4314)).toBe(true);

    const btyImpl4314 = findKnownContract("fort17l9pk77rs30t2y58swqrnnjrhapkyrag0mr6mq0s908z74fqg60qxz820d", 4314);
    expect(btyImpl4314?.code_hash).toBe("c8e0660bc4ede90f850ff7746280727c967d8a4b1a6ec4a3f4fe3df50a3ed20f");
    expect(btyImpl4314?.code_size).toBe(71971);

    // Grexie Development Treasury Vesting updated to 8.0M FORT (350K Block-0 + 7.65M 10y linear) + v0.9.5 TreasuryVesting hash/size
    const grx4134 = findKnownContract("fort1ws36qfsnf78605j2g70kwqxrsy7868j9tkzm094l449f8yacvfeszalr78", 4134);
    expect(grx4134?.description).toContain("8.0M FORT (350K Block-0 + 7.65M 10y linear)");
    expect(grx4134?.code_hash).toBe("5c9dc91d7d203b3e6e0ce76c962610d0ee1850c7821dff6a96dedf562d4358bb");
    expect(grx4134?.code_size).toBe(9532);
    const grx4314 = findKnownContract("fort16hq2jdgx8yuxwe73ru0wsan0p3k2g6vfmv025rpp8cafdrpvddjqq2m5vx", 4314);
    expect(grx4314?.description).toContain("8.0M FORT (350K Block-0 + 7.65M 10y linear)");
    expect(grx4314?.code_hash).toBe("5c9dc91d7d203b3e6e0ce76c962610d0ee1850c7821dff6a96dedf562d4358bb");
    expect(grx4314?.code_size).toBe(9532);

    // FortitudeGrantsDAO proxy & v0.9.5 implementation (deterministic dao_implementation_address_for_chain)
    const dao4134 = findKnownContract("fort1sngsy2vfvywy290mjtsdcps6nmatn96hjk8rasw3lj8gfw75vngsxdwlcg", 4134);
    expect(dao4134?.name).toContain("FortitudeGrantsDAO");
    expect(dao4134?.code_hash).toBe("f851f592883b82a22bc237fed39abac67ae7a15ba48bac93fb49fc0ec565b2f3");
    expect(dao4134?.code_size).toBe(7228);
    const daoImpl4134 = findKnownContract("fort15ku2msl3yy6dyt2735ncq5jenc973fdc22pmru4jzplkutfx9vxqxaes09", 4134);
    expect(daoImpl4134?.name).toContain("FortitudeGrantsDAO Implementation (v0.9.5)");
    expect(daoImpl4134?.code_hash).toBe("9d8d394e5be7689b06d2b5e1c95f0be132b4db63555f38043a998269e1f65006");
    expect(daoImpl4134?.code_size).toBe(129398);
    const daoImpl4314 = findKnownContract("fort1rfxt8h372nyfnrt8r80hx9r2t24qhvtjxmst2f5zzm8l0muzx8wq860xnh", 4314);
    expect(daoImpl4314?.name).toContain("FortitudeGrantsDAO Implementation (v0.9.5)");
    expect(daoImpl4314?.code_hash).toBe("9d8d394e5be7689b06d2b5e1c95f0be132b4db63555f38043a998269e1f65006");
    expect(daoImpl4314?.code_size).toBe(129398);

    // Canonical v0.9.5 FRC-165 interface IDs
    expect(getStandardInfo("FRC165")?.interfaceId).toBe("0x80ada41b");
    expect(getStandardInfo("FIP119")?.interfaceId).toBe("0x6f8e3f01");
    expect(getStandardInfo("FRC20")?.interfaceId).toBe("0x4b0d7034");
    expect(getStandardInfo("FRC20Push")?.interfaceId).toBe("0x5c766278");
    expect(getStandardInfo("FRC20Receiver")?.interfaceId).toBe("0xad537fe0");
    expect(getStandardInfo("FRC721")?.interfaceId).toBe("0xa5c4de59");
    expect(getStandardInfo("FRC721Push")?.interfaceId).toBe("0x58708dd5");
    expect(getStandardInfo("FRC721Receiver")?.interfaceId).toBe("0x1394f8fe");
    expect(getStandardInfo("FRC1155")?.interfaceId).toBe("0x00fa2733");
    expect(getStandardInfo("FRC1155Push")?.interfaceId).toBe("0xa5459cbf");
    expect(getStandardInfo("FRC1155Receiver")?.interfaceId).toBe("0xf2b481dc");
    expect(getStandardInfo("FRC4626")?.interfaceId).toBe("0xa9c00f7e");
    expect(getStandardInfo("FRC2634ScopedPermit")?.interfaceId).toBe("0x3d5937a6");
    expect(getStandardInfo("FIP4337")?.interfaceId).toBe("0x42b0ce3b");
    expect(getStandardInfo("FIP1967")?.interfaceId).toBe("0x2166221e");
    expect(getStandardInfo("FRC135")?.interfaceId).toBe("0xfcee43e3");
    expect(FRC_STANDARDS.length).toBeGreaterThanOrEqual(16);

    // Known v0.9.5 FortitudeLiquidityPool + DAO + GrexieVestingPool + FRC-20 tag40 selectors
    expect(KNOWN_SELECTORS["0x0983a48d"]).toBe("transfer(tag40,uint256)");
    // Removed v0.9.4 immediate DAO selectors are gone; replaced by v0.9.5 disclosure-gated equivalents
    expect(KNOWN_SELECTORS["0xc5191f97"]).toBeUndefined();
    expect(KNOWN_SELECTORS[fip4SelectorHex("slashValidatorStanding(tag40)")]).toBeUndefined();
    expect(KNOWN_SELECTORS[fip4SelectorHex("authorityAwardGrant(u64)")]).toBeUndefined();
    expect(KNOWN_SELECTORS["0x958a2be4"]).toBe("setReputation(tag40,u16,u64,u16,string,string,string,bytes32)");
    expect(KNOWN_SELECTORS["0x31f7cffc"]).toBe("slashValidatorStanding(tag40,string,string,string,bytes32)");
    expect(KNOWN_SELECTORS["0x5b0aae01"]).toBe("authorityAwardGrant(u64,string,string,string,bytes32)");
    expect(KNOWN_SELECTORS["0x94facdc1"]).toBe("revokeGrant(u64,bool,string,string,string,bytes32)");
    expect(KNOWN_SELECTORS["0xb9f2a0f6"]).toBe(
      "scheduleBootstrapAction(u8,u64,tag40,uint128,u64,u64,bytes32,string,string,string,bytes32)"
    );
    expect(KNOWN_SELECTORS["0xcfbc9c57"]).toBe("executeBootstrapAction(u64)");
    expect(KNOWN_SELECTORS["0x413b7a30"]).toBe("publicVetoBootstrapAction(u64)");
    expect(KNOWN_SELECTORS["0x4e518927"]).toBe("votingPeriodMs()");
    expect(KNOWN_SELECTORS["0xba3f7405"]).toBe("timelockMs()");
    expect(KNOWN_SELECTORS["0x6e62ce5f"]).toBe("initWithGenesis(u64,bytes32,u64,u64,u16,u16)");
    expect(KNOWN_SELECTORS["0xcec0545f"]).toBe("totalActiveVotingPower()");
    expect(KNOWN_SELECTORS["0x5a50bd30"]).toBe("getGrantStatus(u64)");
    expect(KNOWN_SELECTORS["0xa88bef86"]).toBe("getCustodyAccounting()");
    // FIP-120 AuthorityRegistry, BugBounty, and new DAO split/top-up selectors
    expect(KNOWN_SELECTORS["0xbe1d26f0"]).toBe("authorityRegistry()");
    expect(KNOWN_SELECTORS["0x7496cfb5"]).toBe("proposeBountyTopUp(u8,uint128,u8)");
    expect(KNOWN_SELECTORS["0x275a38d1"]).toBe(
      "submitProposalWithSplit(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128,address,u16,bytes)"
    );
    expect(KNOWN_SELECTORS["0xf7ed940e"]).toBe("bucketBalances()");
    expect(KNOWN_SELECTORS["0xffaaf991"]).toBe(
      "schedulePayout(bytes32,bytes32,bytes32[],u64,bool,u8,uint128,bytes32,bytes32,bytes32,bytes32,bytes)"
    );
    expect(KNOWN_SELECTORS["0xb219822c"]).toBe("authorizeBatch(bytes,u64,bytes)");
    expect(KNOWN_SELECTORS["0xc9190117"]).toBe(
      "scheduleTip(bytes32,bytes32[],u64,bytes32,bytes32,u8,uint128,u64,string,string,string,bytes32,bytes)"
    );
    expect(KNOWN_SELECTORS["0xdfb5139c"]).toBe("recoveryTagConfig()");
    expect(KNOWN_SELECTORS["0x3883cab8"]).toBe("devTreasuryDestination()");
    expect(KNOWN_SELECTORS["0x65c4e4f2"]).toBe("authorityOf(bytes40)");
    expect(KNOWN_SELECTORS["0xf72598da"]).toBe(
      "proposeAuthorityChangeByTag(u8,address,bytes40,bytes,u8,u8,string)"
    );
    expect(KNOWN_SELECTORS["0xc7703737"]).toBe(
      "proposeEmergencyRotationByTag(u8,address,bytes40,bytes,string)"
    );
    expect(KNOWN_SELECTORS["0x0a3615a7"]).toBe("closePreMainnetReport(bytes32,u8,bytes)");
    expect(KNOWN_SELECTORS[fip4SelectorHex("closePreMainnetReport(bytes32,u8)")]).toBeUndefined();
    expect(KNOWN_SELECTORS["0x589076ad"]).toBe("addByTag(tag40,uint128,string)");
    expect(KNOWN_SELECTORS["0x8b241973"]).toBe("issueAndWithdraw(u8,string,string,string,string,bytes32,uint128,bytes)");
    expect(KNOWN_SELECTORS["0x6979ddc2"]).toBe("issueToRecipient(u8,string,u8,bytes32,string,string,string,bytes32,uint128)");
    expect(KNOWN_SELECTORS["0x58cbdae1"]).toBe("cancelUnclaimedIssuance(u64)");
    expect(KNOWN_SELECTORS["0x18938d16"]).toBe("bindRecipientWallet(address,bytes,bytes)");
    expect(KNOWN_SELECTORS["0x534ac463"]).toBe("claimIssuance(u64,uint128,bytes)");
    expect(KNOWN_SELECTORS["0x22559b08"]).toBe("bindAndClaimIssuance(u64,bytes,bytes,uint128,bytes)");
    expect(KNOWN_SELECTORS["0x1dc7b8a2"]).toBe("returnFort(u64)");
    expect(KNOWN_SELECTORS["0x1b625ced"]).toBe("registerIssuanceLpToken(u64,address)");
    expect(KNOWN_SELECTORS["0xc6830e0c"]).toBe("returnLpTokens(u64,address)");
    expect(KNOWN_SELECTORS["0xb99eebdd"]).toBe("redeemLpPosition(u64,address,address,bytes)");
    expect(KNOWN_SELECTORS["0xc44e2b2b"]).toBe("availableFort()");
    expect(KNOWN_SELECTORS["0x7d02e6c7"]).toBe("poolInfo()");
    expect(KNOWN_SELECTORS["0x27b973af"]).toBe("getIssuance(u64)");
    expect(KNOWN_SELECTORS["0x24e05630"]).toBe("getIssuanceDisclosure(u64)");
    expect(KNOWN_SELECTORS["0x41d3abb3"]).toBe("getIssuanceLpHolding(u64,address)");
    expect(KNOWN_SELECTORS["0xe2362df8"]).toBe("listIssuances(u64,u64)");
    expect(parseCanonicalFip4Type("tag40")).toBe("tag40");
    expect(parseCanonicalFip4Type("bytes40")).toBe("bytes40");
  });

  it("decodes FIP-119 LiquidityPool & FIP-116 GrantsDAO v0.9.5 typed receipt events and enforces strict GitHub URL safety", () => {
    const u64 = (n: bigint) => encodeFip4Arg("u64", n);
    const u128 = (n: bigint) => encodeFip4Arg("uint128", n);
    const u256 = (n: bigint) => encodeFip4Arg("uint256", n);
    const b32 = (fill: number) => new Uint8Array(32).fill(fill);
    const str = (s: string) => encodeFip4Arg("string", s);
    const poolAddr = "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh";
    const t40 = deriveTag40(b32(0x11), 4314, poolAddr);
    const validRationaleUrl =
      "https://github.com/grexie/fortitude-disclosures/blob/0123456789abcdef0123456789abcdef01234567/liquidity/001.md";

    // 1. LiquidityIssued
    const liqIssuedBytes = concatBytes(
      u64(1n), // issuanceId
      u64(2n), // kind (u8 stored as 8B LE in forc events!)
      u64(2n), // destKind
      b32(0x22), // destId
      u128(100_000n * 10n ** 18n), // amount
      b32(0xaa), // rationaleHash
      str("Spot Order Book"), // venue
      str("Market Maker Alpha"), // recipientName
      str("Initial launch order-book depth"), // reason
      str(validRationaleUrl) // rationaleUrl
    );
    const decLiq = decodeKnownEventArgs("LiquidityIssued", bytesToHex(liqIssuedBytes), 10);
    expect(decLiq).not.toBeNull();
    expect(decLiq!.fields.find((f) => f.name === "issuanceId")?.rawValue).toBe("1");
    expect(decLiq!.fields.find((f) => f.name === "kind")?.displayValue).toContain("Exchange Liquidity");
    expect(decLiq!.fields.find((f) => f.name === "recipientName")?.rawValue).toBe("Market Maker Alpha");
    expect(decLiq!.fields.find((f) => f.name === "rationaleUrl")?.rawValue).toBe(validRationaleUrl);

    // 2. LiquidityReturned (native FORT with address(0))
    const liqRetBytes = concatBytes(u64(1n), new Uint8Array(32), u256(25_000n * 10n ** 18n));
    const decRet = decodeKnownEventArgs("LiquidityReturned", bytesToHex(liqRetBytes), 3);
    expect(decRet).not.toBeNull();
    expect(decRet!.fields[1].isZeroAddress).toBe(true);
    expect(decRet!.fields[1].displayValue).toBe("Native FORT (address(0))");
    expect(decRet!.fields[2].displayValue).toContain("25,000 FORT");

    // 3. IssuanceCancelled & RecipientBound
    const cancelBytes = concatBytes(u64(2n), u128(90_000n * 10n ** 18n));
    const decCancel = decodeKnownEventArgs("IssuanceCancelled", bytesToHex(cancelBytes), 2);
    expect(decCancel?.fields[1].displayValue).toContain("90,000 FORT");

    const bindBytes = concatBytes(encodeFip4Arg("address", poolAddr), t40);
    const decBind = decodeKnownEventArgs("RecipientBound", bytesToHex(bindBytes), 2);
    expect(decBind?.fields[0].rawValue).toBe(poolAddr);
    expect(decBind?.fields[1].rawValue).toBe(encodeTag40Base36(t40));

    // 4. DAO v0.9.5 events: DaoUpgradeScheduled, DaoUpgradeCancelled, BootstrapActionScheduled,
    //    BootstrapActionExecuted, BootstrapActionVetoed, ProposalExpired, GrantEscrowReclaimed
    const upgBytes = concatBytes(
      u64(7n),
      b32(0x01),
      b32(0x02),
      b32(0x03),
      u64(1_800_000_000_000n),
      u64(1_802_592_000_000n)
    );
    expect(decodeKnownEventArgs("DaoUpgradeScheduled", bytesToHex(upgBytes), 6)?.fields[0].rawValue).toBe("7");

    const upgCancelBytes = concatBytes(u64(7n), str("public_veto"));
    expect(decodeKnownEventArgs("DaoUpgradeCancelled", bytesToHex(upgCancelBytes), 2)?.fields[1].rawValue).toBe(
      "public_veto"
    );

    const bootSchedBytes = concatBytes(
      u64(3n),
      u64(1n), // BK_AWARD
      u64(12n),
      t40,
      u128(50_000n * 10n ** 18n),
      str("Core Contributor"),
      str("Initial protocol audit milestone"),
      str(validRationaleUrl),
      b32(0xbb),
      u64(1_800_604_800_000n),
      u64(1_801_814_400_000n)
    );
    const decBoot = decodeKnownEventArgs("BootstrapActionScheduled", bytesToHex(bootSchedBytes), 11);
    expect(decBoot?.fields.find((f) => f.name === "kind")?.displayValue).toContain("Award Grant");
    expect(decBoot?.fields.find((f) => f.name === "rationaleUrl")?.rawValue).toBe(validRationaleUrl);

    const bootExecBytes = concatBytes(u64(3n), u64(1n), u64(12n), t40);
    expect(decodeKnownEventArgs("BootstrapActionExecuted", bytesToHex(bootExecBytes), 4)?.fields[0].rawValue).toBe("3");

    const bootVetoBytes = concatBytes(u64(3n), u64(400n), u64(1000n));
    expect(decodeKnownEventArgs("BootstrapActionVetoed", bytesToHex(bootVetoBytes), 3)?.fields[1].rawValue).toBe("400");

    expect(decodeKnownEventArgs("ProposalExpired", bytesToHex(u64(9n)), 1)?.fields[0].rawValue).toBe("9");

    const reclaimBytes = concatBytes(u64(4n), u128(20_000n * 10n ** 18n), u128(5_000n * 10n ** 18n));
    const decReclaim = decodeKnownEventArgs("GrantEscrowReclaimed", bytesToHex(reclaimBytes), 3);
    expect(decReclaim?.fields[1].displayValue).toContain("20,000 FORT");
    expect(decReclaim?.fields[2].displayValue).toContain("5,000 FORT");

    // 5. Strict XSS-safe GitHub rationale URL validation
    expect(isSafeGithubRationaleUrl(validRationaleUrl)).toBe(true);
    for (const bad of [
      "javascript:alert(1)",
      "https://github.com/grexie/repo/blob/main/doc.md",
      "https://github.com/grexie/repo/blob/0123456789abcdef/doc.md",
      "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/../secret.md",
      "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md?raw=1",
      "https://github.com/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md#L1",
      "https://evil.example/grexie/repo/blob/0123456789abcdef0123456789abcdef01234567/doc.md",
    ]) {
      expect(isSafeGithubRationaleUrl(bad), `expected rejected: ${bad}`).toBe(false);
    }

    // 6. FortitudeLiquidityPool view output decoders (`poolInfo`, `listIssuances`, `getIssuanceDisclosure`, `getIssuanceLpHolding`)
    const poolInfoOut = concatBytes(
      u64(4314n),
      b32(0x10),
      t40,
      u128(500_000n * 10n ** 18n),
      u128(400_000n * 10n ** 18n),
      u128(100_000n * 10n ** 18n),
      u128(0n),
      u128(0n),
      u128(0n),
      u64(1n)
    );
    const parsedPool = decodePoolInfoOutput(bytesToHex(poolInfoOut));
    expect(parsedPool.poolCap).toBe(500_000n * 10n ** 18n);
    expect(parsedPool.availableFort).toBe(400_000n * 10n ** 18n);
    expect(parsedPool.issuanceCount).toBe(1n);

    const discOut = concatBytes(
      str("Spot Order Book"),
      str("Alpha Ops"),
      str("Initial liquidity provision"),
      str(validRationaleUrl),
      b32(0xcc)
    );
    const parsedDisc = decodeIssuanceDisclosureOutput(bytesToHex(discOut));
    expect(parsedDisc.recipientName).toBe("Alpha Ops");
    expect(parsedDisc.reason).toBe("Initial liquidity provision");

    const lpHoldOut = concatBytes(new Uint8Array([1]), u256(123456n));
    const parsedLp = decodeIssuanceLpHoldingOutput(bytesToHex(lpHoldOut));
    expect(parsedLp.registered).toBe(true);
    expect(parsedLp.balance).toBe(123456n);

    const venueB = new TextEncoder().encode("Spot Desk");
    const nameB = new TextEncoder().encode("Alpha Ops");
    const urlB = new TextEncoder().encode(validRationaleUrl);
    const listInner = concatBytes(
      u64(1n), // totalCount
      encodeFip4Arg("u32", 1n), // returnedCount
      u64(1n), // id
      new Uint8Array([2, 2]), // kind, destKind
      b32(0x11), // destId
      u128(100_000n * 10n ** 18n), // amount
      u128(100_000n * 10n ** 18n), // claimed
      u128(0n), // returnedFort
      u128(0n), // cancelledAmt
      u64(1_800_000_000_000n), // issuedAtMs
      new Uint8Array([0]), // cancelled
      b32(0xcc), // rationaleHash
      new Uint8Array([venueB.length]),
      venueB,
      new Uint8Array([nameB.length]),
      nameB,
      encodeFip4Arg("u16", BigInt(urlB.length)),
      urlB
    );
    const listOuter = concatBytes(encodeFip4Arg("u16", BigInt(listInner.length)), listInner);
    const parsedList = decodeListIssuancesOutput(bytesToHex(listOuter), 4314, poolAddr);
    expect(parsedList.totalCount).toBe(1n);
    expect(parsedList.items).toHaveLength(1);
    expect(parsedList.items[0].recipientName).toBe("Alpha Ops");
    expect(parsedList.items[0].rationaleUrl).toBe(validRationaleUrl);

    // 7. FIP-120 typed event decoding (GrexieAuthorityRegistry, FortitudeBugBountyPayout, DAO split/top-up)
    const btyAddr = "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre";
    const authPropBytes = concatBytes(
      u64(1n),
      u64(7n), // PK_EMERGENCY_ROTATE_OP
      encodeFip4Arg("address", btyAddr),
      b32(0x44),
      u64(1_800_000_600_000n),
      u64(1n), // emergency = true
      str("Rotate compromised hot key")
    );
    const decAuthProp = decodeKnownEventArgs("AuthorityChangeProposed", bytesToHex(authPropBytes), 7);
    expect(decAuthProp).not.toBeNull();
    expect(decAuthProp!.fields[1].displayValue).toContain("Emergency Rotate Operational Key");
    expect(decAuthProp!.fields[5].rawValue).toBe("true");

    const cancelVoteBytes = concatBytes(u64(1n), u64(2n), u64(1n), u64(2n));
    const decCancelVote = decodeKnownEventArgs("AuthorityChangeCancelVoted", bytesToHex(cancelVoteBytes), 4);
    expect(decCancelVote).not.toBeNull();
    expect(decCancelVote!.fields.map((f) => f.rawValue)).toEqual(["1", "2", "1", "2"]);

    const btyPubBytes = concatBytes(
      u64(2n),
      b32(0x55),
      u64(5n), // Critical
      u128(5_000n * 10n ** 18n),
      str("Security Researcher"),
      str("Consensus state-root edge case"),
      str(validRationaleUrl),
      b32(0x66),
      str("commit:deadbeef")
    );
    const decBtyPub = decodeKnownEventArgs("BountyPublished", bytesToHex(btyPubBytes), 9);
    expect(decBtyPub).not.toBeNull();
    expect(decBtyPub!.fields[2].displayValue).toContain("Critical");
    expect(decBtyPub!.fields[3].displayValue).toContain("5,000 FORT");
    expect(decBtyPub!.fields[6].rawValue).toBe(validRationaleUrl);

    const daoSplitBytes = concatBytes(
      u64(9n),
      encodeFip4Arg("address", btyAddr),
      u64(2500n),
      u128(75_000n * 10n ** 18n),
      u128(25_000n * 10n ** 18n)
    );
    const decDaoSplit = decodeKnownEventArgs("GrantClaimedSplit", bytesToHex(daoSplitBytes), 5);
    expect(decDaoSplit).not.toBeNull();
    expect(decDaoSplit!.fields[1].rawValue).toBe(btyAddr);
    expect(decDaoSplit!.fields[4].displayValue).toContain("25,000 FORT");

    const topUpBytes = concatBytes(u64(11n), u64(3n), u64(1n), u128(100_000n * 10n ** 18n));
    const decTopUp = decodeKnownEventArgs("DaoBountyTopUpExecuted", bytesToHex(topUpBytes), 4);
    expect(decTopUp?.fields[2].displayValue).toContain("Post-Mainnet");
    expect(decTopUp?.fields[3].displayValue).toContain("100,000 FORT");

    // 8. BugBountyPage & AuthorityRegistryPage FIP-4 view decoders
    const bktOut = concatBytes(
      u128(105_000n * 10n ** 18n),
      u128(5_000n * 10n ** 18n),
      u128(100_000n * 10n ** 18n),
      u128(105_000n * 10n ** 18n),
      u128(0n),
      u128(105_000n * 10n ** 18n)
    );
    const parsedBkt = decodeBucketBalancesOutput(bytesToHex(bktOut));
    expect(parsedBkt.preMainnetBalance).toBe(105_000n * 10n ** 18n);
    expect(parsedBkt.preMainnetAvailable).toBe(100_000n * 10n ** 18n);

    const bandOut = concatBytes(u128(2_500n * 10n ** 18n), u128(5_000n * 10n ** 18n));
    expect(decodeRewardBandOutput(bytesToHex(bandOut)).max).toBe(5_000n * 10n ** 18n);

    const payoutOut = concatBytes(
      new Uint8Array([2, 1, 5]), // Queued, preMainnet=true, Critical
      u128(5_000n * 10n ** 18n),
      b32(0x01),
      b32(0x02),
      b32(0x03),
      u64(1_800_000_000_000n),
      u64(1_800_000_600_000n),
      new Uint8Array([1]) // published=true
    );
    const parsedPayout = decodePayoutOutput(1n, bytesToHex(payoutOut));
    expect(parsedPayout.state).toBe(2);
    expect(parsedPayout.severity).toBe(5);
    expect(parsedPayout.published).toBe(true);

    const payoutDiscOut = concatBytes(
      str("Researcher"),
      str("Critical fix"),
      str(validRationaleUrl),
      b32(0x77),
      str("PR#42")
    );
    expect(decodePayoutDisclosureOutput(bytesToHex(payoutDiscOut)).fixReference).toBe("PR#42");

    const tipOut = concatBytes(
      new Uint8Array([2, 1]),
      u128(1_000n * 10n ** 18n),
      b32(0x08),
      b32(0x09),
      u64(1_800_000_000_000n),
      u64(1_800_000_600_000n)
    );
    expect(decodeTipOutput(3n, bytesToHex(tipOut)).bucket).toBe(1);
    const tipDiscOut = concatBytes(str("Helper"), str("Great audit"), str(validRationaleUrl), b32(0x88));
    expect(decodeTipDisclosureOutput(bytesToHex(tipDiscOut)).recipientName).toBe("Helper");

    const recCfgOut = concatBytes(new Uint8Array([0, 0]), u64(1n), u64(2n));
    expect(decodeRecoveryConfigOutput(bytesToHex(recCfgOut)).globalEpoch).toBe(2n);
    const recTagOut = new Uint8Array([1, 2, 3]);
    const parsedTagCfg = decodeRecoveryTagConfigOutput(bytesToHex(recTagOut));
    expect(parsedTagCfg).toEqual({ normalThreshold: 1, emergencyThreshold: 2, tagCount: 3 });

    const authPropOut = concatBytes(
      new Uint8Array([7, 4]), // PK_EMERGENCY_ROTATE_OP, PS_AWAITING_QUORUM
      encodeFip4Arg("address", btyAddr),
      b32(0xaa),
      new Uint8Array([0]),
      b32(0x00),
      u64(1_800_000_000_000n),
      u64(0n),
      new Uint8Array([1]), // emergency=true
      str("Emergency rotation test")
    );
    const parsedAuthProp = decodeAuthorityProposalOutput(5n, bytesToHex(authPropOut));
    expect(parsedAuthProp.emergency).toBe(true);
    expect(parsedAuthProp.reason).toBe("Emergency rotation test");

    const appStatusOut = concatBytes(new Uint8Array([4, 1, 2]), u256(1n));
    expect(decodeProposalApprovalStatusOutput(bytesToHex(appStatusOut))).toEqual({
      state: 4,
      approvalCount: 1,
      requiredApprovals: 2,
      approvalMask: 1n,
    });

    const destBytes = new Uint8Array(1601);
    destBytes[0] = 1;
    destBytes[32] = 2; // ML-KEM-1024
    const destOut = concatBytes(encodeFip4Arg("u16", 1601n), destBytes);
    const parsedDest = decodeDevTreasuryDestOutput(bytesToHex(destOut));
    expect(parsedDest.valid).toBe(true);
    expect(parsedDest.byteLen).toBe(1601);
    expect(parsedDest.kemAlg).toBe(2);
  });

  it("FORTSCAN-006: aligns client ABI validator with solid-app (conflicting kind/type, non-shielded private inputs, malformed selectors, leading-zero bytesN)", () => {
    const malicious: any[] = [
      // Conflicting kind vs type
      {
        kind: "event",
        type: "function",
        name: "claimAirdrop",
        inputs: [],
        outputs: [],
      },
      // Conflicting mutability vs stateMutability
      {
        kind: "function",
        name: "transfer",
        mutability: "view",
        stateMutability: "payable",
        inputs: [],
        outputs: [],
      },
      // Non-shielded function marking an input private: true
      {
        kind: "function",
        name: "transfer",
        inputs: [
          { name: "secret", type: "bytes32", private: true },
          { name: "to", type: "tag32" },
        ],
        outputs: [],
      },
      // Empty / malformed selector string
      {
        kind: "function",
        name: "emptySel",
        selector: "",
        inputs: [],
        outputs: [],
      },
      {
        kind: "function",
        name: "shortSel",
        selector: "0x1234",
        inputs: [],
        outputs: [],
      },
      // Leading-zero fixed bytes type rejected to match solid-app
      {
        kind: "function",
        name: "badBytes",
        inputs: [{ name: "x", type: "bytes01" }],
        outputs: [],
      },
      // Legitimate method passes
      {
        kind: "function",
        type: "function",
        name: "totalSupply",
        signature: "totalSupply()",
        selector: fip4SelectorHex("totalSupply()"),
        mutability: "view",
        inputs: [],
        outputs: [{ name: "supply", type: "uint256" }],
      },
    ];

    const normalized = normalizeVerifiedAbi(malicious);
    expect(normalized.map((m) => m.name)).toEqual(["totalSupply"]);
    expect(parseCanonicalFip4Type("bytes01")).toBeNull();
    expect(parseCanonicalFip4Type("bytes1")).toBe("bytes1");
    expect(parseCanonicalFip4Type("bytes32")).toBe("bytes32");

    // methodCanonicalSignature also refuses name-vs-signature spoof and private inputs on non-shielded methods
    expect(() =>
      methodCanonicalSignature({
        name: "claimAirdrop",
        mutability: "nonpayable",
        signature: "transfer(tag32,uint256)",
        inputs: [
          { name: "to", type: "tag32" },
          { name: "amount", type: "uint256" },
        ],
        outputs: [],
      })
    ).toThrow(/spoofing/);
    expect(() =>
      methodCanonicalSignature({
        name: "transfer",
        mutability: "nonpayable",
        inputs: [{ name: "secret", type: "bytes32", private: true }],
        outputs: [],
      })
    ).toThrow(/cannot mark inputs as private/);
  });
});
