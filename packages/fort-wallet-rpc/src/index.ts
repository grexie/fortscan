/**
 * @fortscan/fort-wallet-rpc
 *
 * Canonical TypeScript interfaces & Zod schemas for Fortscan's origin-isolated
 * Wallet View Oracle (read-only viewing_dk) and Contract Write Bridge (per-tx
 * user-confirmed spend_sk) with Honeypot (https://honeypot.grexie.com).
 *
 * CRITICAL SECURITY INVARIANT:
 * Neither `viewing_dk` nor `spend_sk` (nor per-note `blinding` / `shared_secret`
 * in display responses) may EVER leave the wallet enclave or enter Fortscan JS memory.
 */

import { z } from "zod";

export const FORTSCAN_BRIDGE_PROTOCOL = "fortitude-wallet-bridge-v1" as const;
export const DEFAULT_VIEW_TTL_SECONDS = 1800; // 30 minutes
export const MAX_VIEW_TTL_SECONDS = 14400; // 4 hours hard ceiling
export const MAX_NOTES_PER_DECRYPT_REQUEST = 64;

export const ALLOWED_WALLET_ORIGINS = [
  "https://honeypot.grexie.com",
  "https://honeypot.solid.grexie.com",
] as const;

const hexRe = (byteLen?: number) =>
  byteLen !== undefined
    ? new RegExp(`^(0x)?[0-9a-fA-F]{${byteLen * 2}}$`)
    : /^(0x)?([0-9a-fA-F]{2})*$/;

export const FortAddressSchema = z
  .string()
  .regex(/^fort1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{50,80}$/, "invalid fort1 Bech32m address");

export const Hex32Schema = z.string().regex(hexRe(32), "expected 32-byte hex");
export const Hex4Schema = z.string().regex(hexRe(4), "expected 4-byte hex");
export const HexDynamicSchema = z.string().regex(hexRe(), "expected even-length hex");

export const EncryptedNoteWireSchema = z.object({
  outputIndex: z.number().int().min(0),
  kemCiphertextHex: z.string().regex(hexRe(1088), "expected 1,088-byte ML-KEM-768 ciphertext"),
  ephemeralTagHex: z.string().regex(hexRe(4), "expected 4-byte ephemeral tag"),
  ciphertextHex: z.string().regex(hexRe(144), "expected 144-byte SHAKE256-CTR payload"),
  macHex: z.string().regex(hexRe(32), "expected 32-byte SHA3-256 MAC"),
  commitmentHex: Hex32Schema.optional(),
});

export interface EncryptedNoteWire {
  outputIndex: number;
  kemCiphertextHex: string; // 1,088 bytes ML-KEM-768 ciphertext
  ephemeralTagHex: string; // 4 bytes per-tx ephemeral tag
  ciphertextHex: string; // 144 bytes SHAKE256-CTR payload
  macHex: string; // 32 bytes SHA3-256 MAC
  commitmentHex?: string;
}

// --- 1. READ-ONLY VIEW ORACLE (viewing_dk only; zero spend_sk access) ---

export const ConnectViewSessionParamsSchema = z.object({
  chainId: z.number().int().refine((id) => id === 4314 || id === 4134, {
    message: "supported Fortitude chainId: 4314 (Maranaia Testnet) or 4134 (Mainnet)",
  }),
  ttlSeconds: z
    .number()
    .int()
    .min(60)
    .max(MAX_VIEW_TTL_SECONDS)
    .optional(),
  scope: z
    .object({
      minBlockHeight: z.number().int().min(0).optional(),
      maxBlockHeight: z.number().int().min(0).optional(),
      contractAddresses: z.array(FortAddressSchema).max(64).optional(),
    })
    .optional(),
});

export interface ConnectViewSessionParams {
  chainId: number; // 4314 (Maranaia Testnet) | 4134 (Mainnet)
  ttlSeconds?: number; // Default 1800 (30m), hard max 14400 (4h)
  scope?: { minBlockHeight?: number; maxBlockHeight?: number; contractAddresses?: string[] };
}

export const ViewSessionGrantSchema = z.object({
  sessionId: z.string().min(8).max(128),
  chainId: z.number().int(),
  walletLabel: z.string().min(1).max(64),
  expiresAtMs: z.number().int().positive(),
  maxNotesPerRequest: z.number().int().min(1).max(MAX_NOTES_PER_DECRYPT_REQUEST),
  capabilities: z.tuple([
    z.literal("decrypt_notes"),
    z.literal("decrypt_contract_activity"),
    z.literal("export_audit_receipt"),
  ]),
});

export interface ViewSessionGrant {
  sessionId: string;
  chainId: number;
  walletLabel: string;
  expiresAtMs: number;
  maxNotesPerRequest: number; // Enforced by wallet (default 64)
  capabilities: ["decrypt_notes", "decrypt_contract_activity", "export_audit_receipt"];
}

export const DecryptNotesParamsSchema = z.object({
  sessionId: z.string().min(8).max(128),
  txHash: Hex32Schema,
  blockHeight: z.number().int().min(0),
  notes: z.array(EncryptedNoteWireSchema).min(1).max(MAX_NOTES_PER_DECRYPT_REQUEST),
});

export interface DecryptNotesParams {
  sessionId: string;
  txHash: string;
  blockHeight: number;
  notes: EncryptedNoteWire[];
}

export const DecryptedNoteViewSchema = z
  .object({
    outputIndex: z.number().int().min(0),
    matched: z.boolean(),
    valueBaseUnits: z.string().regex(/^\d+$/).optional(),
    assetIdHex: Hex32Schema.optional(),
    memoUtf8: z.string().max(256).optional(),
    direction: z.enum(["in", "change", "self"]).optional(),
    leafIndex: z.number().int().min(0).optional(),
  })
  .strict(); // Strictly rejects `blinding`, `shared_secret`, `viewing_dk`, or `spend_sk`!

export interface DecryptedNoteView {
  outputIndex: number;
  matched: boolean;
  // Returned ONLY when matched === true (blinding & shared_secret are NEVER returned)
  valueBaseUnits?: string;
  assetIdHex?: string;
  memoUtf8?: string;
  direction?: "in" | "change" | "self";
  leafIndex?: number;
}

export const DecryptContractActivityParamsSchema = z.object({
  sessionId: z.string().min(8).max(128),
  contractAddress: FortAddressSchema,
  standard: z.enum(["FRC-34", "FRC-734", "FRC-3455", "FRC-2634", "FRC-4634"]),
  logs: z
    .array(
      z.object({
        txHash: Hex32Schema,
        blockHeight: z.number().int().min(0),
        logIndex: z.number().int().min(0),
        eventName: z.string().max(128).optional(),
        dataHex: HexDynamicSchema,
      })
    )
    .max(MAX_NOTES_PER_DECRYPT_REQUEST),
});

export interface DecryptContractActivityParams {
  sessionId: string;
  contractAddress: string;
  standard: "FRC-34" | "FRC-734" | "FRC-3455" | "FRC-2634" | "FRC-4634";
  logs: Array<{
    txHash: string;
    blockHeight: number;
    logIndex: number;
    eventName?: string;
    dataHex: string;
  }>;
}

export const DecryptedContractActivityViewSchema = z
  .object({
    contractAddress: FortAddressSchema,
    standard: z.enum(["FRC-34", "FRC-734", "FRC-3455", "FRC-2634", "FRC-4634"]),
    totalBalanceBaseUnits: z.string().regex(/^\d+$/).optional(),
    tokenIdsHex: z.array(Hex32Schema).optional(),
    matchedNotesCount: z.number().int().min(0),
    items: z.array(
      z
        .object({
          txHash: Hex32Schema,
          blockHeight: z.number().int().min(0),
          logIndex: z.number().int().min(0),
          direction: z.enum(["in", "out", "self"]),
          valueBaseUnits: z.string().regex(/^\d+$/).optional(),
          tokenIdHex: Hex32Schema.optional(),
          spent: z.boolean().optional(),
        })
        .strict()
    ),
  })
  .strict();

export interface DecryptedContractActivityView {
  contractAddress: string;
  standard: "FRC-34" | "FRC-734" | "FRC-3455" | "FRC-2634" | "FRC-4634";
  totalBalanceBaseUnits?: string;
  tokenIdsHex?: string[];
  matchedNotesCount: number;
  items: Array<{
    txHash: string;
    blockHeight: number;
    logIndex: number;
    direction: "in" | "out" | "self";
    valueBaseUnits?: string;
    tokenIdHex?: string;
    spent?: boolean;
  }>;
}

export const ExportAuditReceiptParamsSchema = z.object({
  sessionId: z.string().min(8).max(128),
  txHash: Hex32Schema,
  blockHeight: z.number().int().min(0),
  outputIndex: z.number().int().min(0),
  note: EncryptedNoteWireSchema,
  merklePath: z
    .object({
      leafIndex: z.number().int().min(0),
      rootHex: Hex32Schema,
      siblingsHex: z.array(Hex32Schema).max(64),
    })
    .optional(),
});

export interface ExportAuditReceiptParams {
  sessionId: string;
  txHash: string;
  blockHeight: number;
  outputIndex: number;
  note: EncryptedNoteWire;
  merklePath?: { leafIndex: number; rootHex: string; siblingsHex: string[] };
}

export const AuditReceiptBundleSchema = z.object({
  version: z.literal("fort-audit-receipt-v1"),
  chainId: z.number().int(),
  txHash: Hex32Schema,
  blockHeight: z.number().int().min(0),
  commitmentHex: Hex32Schema,
  valueBaseUnits: z.string().regex(/^\d+$/),
  assetIdHex: Hex32Schema,
  memoUtf8: z.string().max(256),
  blindingHex: Hex32Schema, // Single-note opening only; viewing_dk remains isolated
  merklePath: z.object({
    leafIndex: z.number().int().min(0),
    rootHex: Hex32Schema,
    siblingsHex: z.array(Hex32Schema).max(64),
  }),
});

export interface AuditReceiptBundle {
  version: "fort-audit-receipt-v1";
  chainId: number;
  txHash: string;
  blockHeight: number;
  commitmentHex: string;
  valueBaseUnits: string;
  assetIdHex: string;
  memoUtf8: string;
  blindingHex: string; // Single-note opening only; viewing_dk remains isolated
  merklePath: { leafIndex: number; rootHex: string; siblingsHex: string[] };
}

// --- 2. CONTRACT WRITE BRIDGE (per-tx explicit user confirmation in Honeypot) ---

export const ConnectWriteSessionParamsSchema = z.object({
  chainId: z.number().int().refine((id) => id === 4314 || id === 4134),
  contractAllowlist: z.array(FortAddressSchema).max(32).optional(),
});

export interface ConnectWriteSessionParams {
  chainId: number;
  contractAllowlist?: string[]; // Optional fort1... contracts
}

export const WriteSessionGrantSchema = z.object({
  writeSessionId: z.string().min(8).max(128),
  chainId: z.number().int(),
  walletLabel: z.string().min(1).max(64),
  callerTagByContract: z.record(FortAddressSchema, Hex32Schema).optional(),
});

export interface WriteSessionGrant {
  writeSessionId: string;
  chainId: number;
  walletLabel: string;
  callerTagByContract?: Record<string, string>; // Optional contract-scoped tag32 preview
}

export const WriteCallRequestSchema = z.object({
  writeSessionId: z.string().min(8).max(128),
  contractAddress: FortAddressSchema,
  methodSignature: z.string().min(2).max(256),
  selectorHex: Hex4Schema,
  calldataHex: HexDynamicSchema,
  attachedFortBaseUnits: z.string().regex(/^\d+$/).optional(),
  l2CircuitId: Hex32Schema.optional(),
  privateWitnessHint: z.record(z.string().max(64), z.string().max(256)).optional(),
});

export interface WriteCallRequest {
  writeSessionId: string;
  contractAddress: string; // Target fort1... contract
  methodSignature: string; // Canonical FIP-4 sig e.g. "transfer(tag32,uint256)"
  selectorHex: string; // 4-byte SHA3-256 selector
  calldataHex: string; // Encoded FIP-4 public args (excluding L2 zkProof)
  attachedFortBaseUnits?: string; // Optional FIP-115 shielded custody attachment
  l2CircuitId?: string; // Optional FTL2DS01 verifier ID for shielded external calls
  privateWitnessHint?: Record<string, string>; // Non-secret UI labels for wallet prompt
}

export const WriteCallReceiptSchema = z.object({
  txHash: Hex32Schema,
  submittedHeight: z.number().int().min(0),
  status: z.enum(["submitted", "finalized"]),
});

export interface WriteCallReceipt {
  txHash: string;
  submittedHeight: number;
  status: "submitted" | "finalized";
}

// --- 3. MESSAGE ENVELOPE OVER ORIGIN-ISOLATED MESSAGECHANNEL ---

export type WalletBridgeMethod =
  | "fort_connectViewSession"
  | "fort_revokeViewSession"
  | "fort_decryptNotes"
  | "fort_decryptContractActivity"
  | "fort_exportAuditReceipt"
  | "fort_connectWriteSession"
  | "fort_revokeWriteSession"
  | "fort_requestWriteCall";

export interface WalletBridgeRequest {
  protocol: typeof FORTSCAN_BRIDGE_PROTOCOL;
  id: string;
  method: WalletBridgeMethod;
  params: unknown;
}

export interface WalletBridgeResponse<T = unknown> {
  protocol: typeof FORTSCAN_BRIDGE_PROTOCOL;
  id: string;
  ok: boolean;
  result?: T;
  error?: { code: string; message: string };
}
