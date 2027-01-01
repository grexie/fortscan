import { describe, expect, it } from "vitest";
import {
  buildStandardAbi,
  FRC4634_ABI,
  KNOWN_SELECTORS,
  normalizeVerifiedAbi,
} from "./standards";
import { fip4SelectorHex, methodCanonicalSignature, parseCanonicalFip4Type } from "./fip4";
import { findKnownContract } from "../api/networks";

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

  it("pins sUSD decimals to 6 instead of 18 in MARANAIA_KNOWN_CONTRACTS (FORTSCAN-016)", () => {
    const susd = findKnownContract("fort1vl43g9uvdm5ru8d7mcztx37rprp0gwj02kwynu9x4jk5yryt5ktsdqyec0");
    expect(susd?.symbol).toBe("sUSD");
    expect(susd?.decimals).toBe(6);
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
