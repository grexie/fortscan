import { describe, expect, it } from "vitest";
import {
  ALLOWED_WALLET_ORIGINS,
  ConnectViewSessionParamsSchema,
  DecryptNotesParamsSchema,
  DecryptedNoteViewSchema,
  MAX_NOTES_PER_DECRYPT_REQUEST,
  MAX_VIEW_TTL_SECONDS,
  WriteCallRequestSchema,
  WriteSessionGrantSchema,
  computeFip4SelectorHex,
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

  it("enforces 64-note cap and exact 1,268B EncryptedNote wire lengths", () => {
    const validNote = {
      outputIndex: 0,
      kemCiphertextHex: makeHex(1088),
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

  it("strictly rejects blinding or key fields in DecryptedNoteView display responses", () => {
    expect(
      DecryptedNoteViewSchema.safeParse({
        outputIndex: 0,
        matched: true,
        valueBaseUnits: "25000000000000000000",
        assetIdHex: makeHex(32, "00"),
        memoUtf8: "invoice #42",
        direction: "in",
      }).success
    ).toBe(true);

    expect(
      DecryptedNoteViewSchema.safeParse({
        outputIndex: 0,
        matched: true,
        valueBaseUnits: "100",
        blinding: makeHex(32),
      }).success
    ).toBe(false);

    expect(
      DecryptedNoteViewSchema.safeParse({
        outputIndex: 0,
        matched: true,
        viewing_dk: makeHex(32),
      }).success
    ).toBe(false);
  });

  it("validates WriteCallRequest contract address and 4-byte FIP-4 selector parity (FORTSCAN-002)", () => {
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "transfer(tag32,uint256)",
        selectorHex: "0x3b1f033a",
        calldataHex: "0x" + makeHex(64),
      }).success
    ).toBe(true);

    // Rejects spoofed selector claiming to be claimAirdrop(tag32,uint256) with transfer's selector
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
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
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "batch((uint256,u8)[][])",
        selectorHex: computeFip4SelectorHex("batch((uint256,u8)[][])"),
        calldataHex: "0x" + makeHex(64),
      }).success
    ).toBe(true);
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
});
