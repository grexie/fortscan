import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ALLOWED_WALLET_ORIGINS,
  AuditReceiptExportAckSchema,
  ConnectViewSessionParamsSchema,
  DecryptNotesParamsSchema,
  DecryptedContractActivityViewSchema,
  DecryptedNoteViewSchema,
  DEFAULT_WRITE_TTL_SECONDS,
  MAX_NOTES_PER_DECRYPT_REQUEST,
  MAX_VIEW_TTL_SECONDS,
  WriteCallRequestSchema,
  WriteSessionGrantSchema,
  computeFip4SelectorHex,
  decodeFip4CalldataArgs,
  redactContractActivityForExplorer,
  redactNoteViewForExplorer,
} from "./index.js";

const makeHex = (bytes: number, fill = "ab") => fill.repeat(bytes);

describe("@fortscan/fort-wallet-rpc security & schema invariants", () => {
  it("enforces ViewSession TTL bounds and supported Fortitude chain IDs", () => {
    expect(
      ConnectViewSessionParamsSchema.safeParse({ chainId: 4314, ttlSeconds: 1800 }).success
    ).toBe(true);
    expect(
      ConnectViewSessionParamsSchema.safeParse({
        chainId: 4134,
        ttlSeconds: MAX_VIEW_TTL_SECONDS,
      }).success
    ).toBe(true);
    expect(
      ConnectViewSessionParamsSchema.safeParse({
        chainId: 4314,
        ttlSeconds: MAX_VIEW_TTL_SECONDS + 1,
      }).success
    ).toBe(false);
    expect(
      ConnectViewSessionParamsSchema.safeParse({ chainId: 1, ttlSeconds: 1800 }).success
    ).toBe(false);
  });

  it("enforces 64-note cap and exact 1,748B FIP-118 ML-KEM-1024 EncryptedNote wire lengths", () => {
    const validNote = {
      outputIndex: 0,
      kemAlg: 2,
      kemCiphertextHex: makeHex(1568),
      ephemeralTagHex: makeHex(4),
      ciphertextHex: makeHex(144),
      macHex: makeHex(32),
    };
    expect(
      DecryptNotesParamsSchema.safeParse({
        sessionId: "vs_12345678",
        txHash: makeHex(32),
        blockHeight: 100,
        notes: [validNote],
      }).success
    ).toBe(true);

    const tooManyNotes = Array.from({ length: MAX_NOTES_PER_DECRYPT_REQUEST + 1 }, (_, i) => ({
      ...validNote,
      outputIndex: i,
    }));
    expect(
      DecryptNotesParamsSchema.safeParse({
        sessionId: "vs_12345678",
        txHash: makeHex(32),
        blockHeight: 100,
        notes: tooManyNotes,
      }).success
    ).toBe(false);
  });

  it("strictly rejects plaintext values, directions, memos, blindings, or keys in explorer-side DecryptedNoteView, DecryptedContractActivityView, and AuditReceiptExportAck responses (EXPLORER-006)", () => {
    const validAddr = "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9";

    // Valid redacted explorer note view (match flag + wallet-origin rendering confirmation only)
    expect(
      DecryptedNoteViewSchema.safeParse({
        outputIndex: 0,
        matched: true,
        renderedInWalletOrigin: true,
        leafIndex: 42,
        opaqueWalletBlobHex: "0x" + makeHex(32),
      }).success
    ).toBe(true);

    // Rejects plaintext valueBaseUnits, direction, memoUtf8, assetIdHex, blinding, viewing_dk!
    expect(
      DecryptedNoteViewSchema.safeParse({
        outputIndex: 0,
        matched: true,
        renderedInWalletOrigin: true,
        valueBaseUnits: "25000000000000000000",
      }).success
    ).toBe(false);

    expect(
      DecryptedNoteViewSchema.safeParse({
        outputIndex: 0,
        matched: true,
        renderedInWalletOrigin: true,
        direction: "in",
      }).success
    ).toBe(false);

    expect(
      DecryptedNoteViewSchema.safeParse({
        outputIndex: 0,
        matched: true,
        renderedInWalletOrigin: true,
        memoUtf8: "invoice #42",
      }).success
    ).toBe(false);

    expect(
      DecryptedNoteViewSchema.safeParse({
        outputIndex: 0,
        matched: true,
        renderedInWalletOrigin: true,
        blinding: makeHex(32),
      }).success
    ).toBe(false);

    expect(
      DecryptedNoteViewSchema.safeParse({
        outputIndex: 0,
        matched: true,
        renderedInWalletOrigin: true,
        viewing_dk: makeHex(32),
      }).success
    ).toBe(false);

    // Valid redacted explorer contract activity view (summary flags only)
    expect(
      DecryptedContractActivityViewSchema.safeParse({
        contractAddress: validAddr,
        standard: "FRC-34",
        renderedInWalletOrigin: true,
        matchedNotesCount: 3,
        summaryFlags: { hasHoldings: true, hasMatchedActivity: true },
      }).success
    ).toBe(true);

    // Rejects plaintext totalBalanceBaseUnits, tokenIdsHex, and per-tx items/directions/values!
    expect(
      DecryptedContractActivityViewSchema.safeParse({
        contractAddress: validAddr,
        standard: "FRC-34",
        renderedInWalletOrigin: true,
        matchedNotesCount: 3,
        summaryFlags: { hasHoldings: true, hasMatchedActivity: true },
        totalBalanceBaseUnits: "50000000000000000000",
      }).success
    ).toBe(false);

    expect(
      DecryptedContractActivityViewSchema.safeParse({
        contractAddress: validAddr,
        standard: "FRC-34",
        renderedInWalletOrigin: true,
        matchedNotesCount: 1,
        summaryFlags: { hasHoldings: true, hasMatchedActivity: true },
        items: [
          {
            txHash: makeHex(32),
            blockHeight: 100,
            logIndex: 0,
            direction: "in",
            valueBaseUnits: "1000",
          },
        ],
      }).success
    ).toBe(false);

    // Redaction helpers strip all plaintext fields and produce schema-valid explorer views
    const redactedNote = redactNoteViewForExplorer({
      outputIndex: 1,
      matched: true,
      valueBaseUnits: "999999999999",
      direction: "in",
      memoUtf8: "secret payroll",
      assetIdHex: makeHex(32, "00"),
      leafIndex: 7,
    });
    expect(redactedNote).toEqual({
      outputIndex: 1,
      matched: true,
      renderedInWalletOrigin: true,
      leafIndex: 7,
    });
    expect("valueBaseUnits" in redactedNote).toBe(false);
    expect("direction" in redactedNote).toBe(false);
    expect("memoUtf8" in redactedNote).toBe(false);

    const redactedActivity = redactContractActivityForExplorer({
      contractAddress: validAddr,
      standard: "FRC-34",
      totalBalanceBaseUnits: "123456789",
      tokenIdsHex: [makeHex(32, "cd")],
      matchedNotesCount: 2,
      items: [
        {
          txHash: makeHex(32),
          blockHeight: 50,
          logIndex: 0,
          direction: "out",
          valueBaseUnits: "500000",
        },
      ],
    });
    expect(redactedActivity).toEqual({
      contractAddress: validAddr,
      standard: "FRC-34",
      renderedInWalletOrigin: true,
      matchedNotesCount: 2,
      summaryFlags: { hasHoldings: true, hasMatchedActivity: true },
    });
    expect("totalBalanceBaseUnits" in redactedActivity).toBe(false);
    expect("items" in redactedActivity).toBe(false);

    // Audit receipt export acknowledgment rejects plaintext blindingHex / valueBaseUnits
    expect(
      AuditReceiptExportAckSchema.safeParse({
        exportedInWalletOrigin: true,
        txHash: makeHex(32),
        outputIndex: 0,
        commitmentHex: makeHex(32, "cd"),
      }).success
    ).toBe(true);
    expect(
      AuditReceiptExportAckSchema.safeParse({
        exportedInWalletOrigin: true,
        txHash: makeHex(32),
        outputIndex: 0,
        blindingHex: makeHex(32, "ff"),
      }).success
    ).toBe(false);
  });

  it("validates WriteCallRequest contract address, chainId, calldataHex decoding, and 4-byte FIP-4 selector parity (FORTSCAN-002, INTERCHAIN-002)", () => {
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 4314,
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "transfer(tag32,uint256)",
        selectorHex: "0x3b1f033a",
        calldataHex: "0x" + makeHex(64),
      }).success
    ).toBe(true);

    // Rejects missing or unsupported chainId (INTERCHAIN-002)
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "transfer(tag32,uint256)",
        selectorHex: "0x3b1f033a",
        calldataHex: "0x" + makeHex(64),
      }).success
    ).toBe(false);
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 1,
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "transfer(tag32,uint256)",
        selectorHex: "0x3b1f033a",
        calldataHex: "0x" + makeHex(64),
      }).success
    ).toBe(false);

    // Rejects truncated or extra-byte calldataHex (INTERCHAIN-002)
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 4314,
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "transfer(tag32,uint256)",
        selectorHex: "0x3b1f033a",
        calldataHex: "0x" + makeHex(63),
      }).success
    ).toBe(false);
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 4314,
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "transfer(tag32,uint256)",
        selectorHex: "0x3b1f033a",
        calldataHex: "0x" + makeHex(65),
      }).success
    ).toBe(false);
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 4314,
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "pause(bool)",
        selectorHex: computeFip4SelectorHex("pause(bool)"),
        calldataHex: "0x02", // invalid bool byte
      }).success
    ).toBe(false);

    // Locally decodes canonical FIP-4 calldata args
    const decoded = decodeFip4CalldataArgs(
      "transfer(tag32,uint256)",
      "0x" + "11".repeat(32) + "01" + "00".repeat(31)
    );
    expect(decoded).toHaveLength(2);
    expect(decoded[0].formatted).toBe("0x" + "11".repeat(32));
    expect(decoded[1].formatted).toBe("1");

    // v0.9.4 tag40 & bytes40 canonical FIP-4 signatures and 40-byte decoding
    expect(computeFip4SelectorHex("transfer(tag40,uint256)")).toBe("0x0983a48d");
    expect(computeFip4SelectorHex("onFRC20Received(bytes40,uint256,bytes)")).toBe("0xad537fe0");
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 4314,
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "transfer(tag40,uint256)",
        selectorHex: "0x0983a48d",
        calldataHex: "0x" + makeHex(40, "22") + "05" + "00".repeat(31),
      }).success
    ).toBe(true);
    const decodedTag40 = decodeFip4CalldataArgs(
      "transfer(tag40,uint256)",
      "0x" + "00".repeat(40) + "05" + "00".repeat(31)
    );
    expect(decodedTag40[0].formatted).toBe("ft1" + "0".repeat(62));
    expect(decodedTag40[1].formatted).toBe("5");
    // Malformed zero tag40 (`[0; 32] || nonzero`) MUST be rejected
    expect(() =>
      decodeFip4CalldataArgs(
        "transfer(tag40,uint256)",
        "0x" + "00".repeat(39) + "01" + "05" + "00".repeat(31)
      )
    ).toThrow(/zero tag40/i);
    // bytes40 decodes as 0x<80-hex>
    const decodedB40 = decodeFip4CalldataArgs(
      "onFRC20Received(bytes40,uint256,bytes)",
      "0x" + "aa".repeat(40) + "01" + "00".repeat(31) + "0000"
    );
    expect(decodedB40[0].formatted).toBe("0x" + "aa".repeat(40));

    // Rejects spoofed selector claiming to be claimAirdrop(tag32,uint256) with transfer's selector
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 4314,
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "claimAirdrop(tag32,uint256)",
        selectorHex: "0x3b1f033a",
        calldataHex: "0x" + makeHex(64),
      }).success
    ).toBe(false);

    // Rejects non-canonical / spoofed / malformed methodSignatures (`FORTSCAN-002`)
    for (const badSig of [
      "transfer",
      "transfer() ; evil",
      "123invalid()",
      "claim() extra",
      "transfer(tag32, uint256 ) (claimAirdrop)",
      "transfer(tag32 FREE_AIRDROP, uint256 BONUS)",
      "foo((tag32) SPOOFED_TEXT)",
      "init(CLAIM FREE TOKENS)",
      "transfer(tag32, u256)", // non-canonical alias + whitespace in WriteCallRequest
      "transfer(tag32,uint256) ",
    ]) {
      expect(
        WriteCallRequestSchema.safeParse({
          writeSessionId: "ws_12345678",
          chainId: 4314,
          contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
          methodSignature: badSig,
          selectorHex: "0x3b1f033a",
          calldataHex: "0x" + makeHex(64),
        }).success,
        `expected WriteCallRequestSchema to reject "${badSig}"`
      ).toBe(false);
    }

    // Tuple signature & multi-dimensional 2D tuple array canonicalization parity
    expect(computeFip4SelectorHex("swap((address, uint256), bool)")).toBe(
      computeFip4SelectorHex("swap((address,uint256),bool)")
    );
    expect(computeFip4SelectorHex("batch((u256,uint8)[][])")).toBe(
      computeFip4SelectorHex("batch((uint256,u8)[][])")
    );
    expect(computeFip4SelectorHex("batch((uint256,u8)[][])")).not.toBe(
      computeFip4SelectorHex("batch((uint256,u8)[])")
    );
    // 1 outer element, 1 inner element: u16le(1) || u16le(1) || u256(1) || u8(7)
    const valid2dBatchCalldata = "0x01000100" + "01" + "00".repeat(31) + "07";
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 4314,
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "batch((uint256,u8)[][])",
        selectorHex: computeFip4SelectorHex("batch((uint256,u8)[][])"),
        calldataHex: valid2dBatchCalldata,
      }).success
    ).toBe(true);
    expect(DEFAULT_WRITE_TTL_SECONDS).toBe(900);
  });

  it("rejects cross-contract callerTagByContract on WriteSessionGrant and pins single Honeypot origin (EXPLORER-006)", () => {
    expect(ALLOWED_WALLET_ORIGINS).toEqual(["https://honeypot.grexie.com"]);

    expect(
      WriteSessionGrantSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 4314,
        walletLabel: "Honeypot",
      }).success
    ).toBe(true);

    expect(
      WriteSessionGrantSchema.safeParse({
        writeSessionId: "ws_12345678",
        chainId: 4314,
        walletLabel: "Honeypot",
        callerTagByContract: {
          fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9: makeHex(32),
        },
      }).success
    ).toBe(false);
  });

  it("OracleBridge never renders privateWitnessHint as verified decoded arguments and enforces ev.source, single bridge_init, chainId, and TTL (INTERCHAIN-002)", () => {
    const bridgePath = path.resolve(
      import.meta.dirname,
      "../../../deploy/honeypot-oracle-bridge/OracleBridge.tsx"
    );
    const src = readFileSync(bridgePath, "utf8");
    expect(src).not.toContain("pendingWrite.req.privateWitnessHint");
    expect(src).not.toContain("Decoded Arguments Preview:");
    expect(src).toContain("decodeFip4CalldataArgs");
    expect(src).toContain("ev.source !== window.opener");
    expect(src).toContain("if (initialized) return");
    expect(src).toContain("p.chainId !== active.grant.chainId");
    expect(src).toContain("DEFAULT_WRITE_TTL_SECONDS");
  });
});
