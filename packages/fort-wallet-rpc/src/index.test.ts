import { describe, expect, it } from "vitest";
import {
  ConnectViewSessionParamsSchema,
  DecryptNotesParamsSchema,
  DecryptedNoteViewSchema,
  MAX_NOTES_PER_DECRYPT_REQUEST,
  MAX_VIEW_TTL_SECONDS,
  WriteCallRequestSchema,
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

  it("validates WriteCallRequest contract address and 4-byte FIP-4 selector", () => {
    expect(
      WriteCallRequestSchema.safeParse({
        writeSessionId: "ws_12345678",
        contractAddress: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
        methodSignature: "transfer(tag32,uint256)",
        selectorHex: "0x3b1f033a",
        calldataHex: "0x" + makeHex(64),
      }).success
    ).toBe(true);
  });
});
