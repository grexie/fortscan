/**
 * Canonical Fortitude FRC-165 Interface IDs, Known FIP-4 4-Byte Method Selectors,
 * and Built-In ABI Presets for Public-Holder & Shielded ZK-STARK Standards.
 */

import type { RawForcAbiDocument, RawForcAbiEntry } from "../api/types";
import {
  type AbiMethod,
  canonicalizeType,
  fip4SelectorHex,
  parseCanonicalFip4Signature,
  parseCanonicalFip4Type,
} from "./fip4";

export type StandardPrivacyClass = "public-holders" | "shielded-l2" | "settlement" | "infrastructure";

export interface FrcStandardInfo {
  id: string; // e.g. "FRC20"
  label: string; // e.g. "FRC-20"
  interfaceId: string; // 0x + 8 hex
  privacyClass: StandardPrivacyClass;
  title: string;
  description: string;
}

export const FRC_STANDARDS: readonly FrcStandardInfo[] = [
  {
    id: "FRC20",
    label: "FRC-20",
    interfaceId: "0x4b0d7034",
    privacyClass: "public-holders",
    title: "Fungible Token (Contract-Scoped tag40)",
    description: "Public holder balances keyed by contract-and-chain-bound tag40 (ft1... Base36).",
  },
  {
    id: "FRC20Push",
    label: "FRC-20 Push",
    interfaceId: "0x5c766278",
    privacyClass: "public-holders",
    title: "FRC-20 Contract Push Extension",
    description: "Single-tx transferAndCall(address,uint256,bytes) push to FRC-20 receiver contracts.",
  },
  {
    id: "FRC20Receiver",
    label: "FRC-20 Receiver",
    interfaceId: "0xad537fe0",
    privacyClass: "infrastructure",
    title: "FRC-20 Receiver Hook",
    description: "Accepts atomic onFRC20Received(bytes40,uint256,bytes) token pushes.",
  },
  {
    id: "FRC721",
    label: "FRC-721",
    interfaceId: "0xa5c4de59",
    privacyClass: "public-holders",
    title: "Non-Fungible Token (Contract-Scoped tag40)",
    description: "Unique NFT items with public tag40 owners and tokenURI metadata.",
  },
  {
    id: "FRC721Push",
    label: "FRC-721 Push",
    interfaceId: "0x58708dd5",
    privacyClass: "public-holders",
    title: "FRC-721 Contract Push Extension",
    description: "Single-tx transferAndCall(address,uint256,bytes) push to FRC-721 receiver contracts.",
  },
  {
    id: "FRC721Receiver",
    label: "FRC-721 Receiver",
    interfaceId: "0x1394f8fe",
    privacyClass: "infrastructure",
    title: "FRC-721 Receiver Hook",
    description: "Accepts atomic onFRC721Received(bytes40,bytes40,uint256,bytes) NFT pushes.",
  },
  {
    id: "FRC1155",
    label: "FRC-1155",
    interfaceId: "0x00fa2733",
    privacyClass: "public-holders",
    title: "Multi-Token Standard (Contract-Scoped tag40)",
    description: "Fungible and non-fungible token IDs tracked per contract-bound tag40.",
  },
  {
    id: "FRC1155Push",
    label: "FRC-1155 Push",
    interfaceId: "0xa5459cbf",
    privacyClass: "public-holders",
    title: "FRC-1155 Contract Push Extension",
    description: "Single-tx transferAndCall / batchTransferAndCall push to FRC-1155 receivers.",
  },
  {
    id: "FRC1155Receiver",
    label: "FRC-1155 Receiver",
    interfaceId: "0xf2b481dc",
    privacyClass: "infrastructure",
    title: "FRC-1155 Receiver Hook",
    description: "Accepts atomic single and batch FRC-1155 receiver hooks.",
  },
  {
    id: "FRC4626",
    label: "FRC-4626",
    interfaceId: "0xa9c00f7e",
    privacyClass: "public-holders",
    title: "Tokenized Vault (Contract-Scoped tag40)",
    description: "Yield/share vault exposing ERC-4626-style share & asset accounting with tag40.",
  },
  {
    id: "FRC34",
    label: "FRC-34",
    interfaceId: "0x8aca7b37",
    privacyClass: "shielded-l2",
    title: "Shielded Fungible Token (FIP-114 L2)",
    description: "Zero-knowledge shielded-map token; balances & holders stay hidden inside ZK-STARK notes.",
  },
  {
    id: "FRC734",
    label: "FRC-734",
    interfaceId: "0x08239655",
    privacyClass: "shielded-l2",
    title: "Shielded Private NFT (FIP-114 L2)",
    description: "Private NFT ownership and transfers proven with Fip114L2Air STARKs.",
  },
  {
    id: "FRC3455",
    label: "FRC-3455",
    interfaceId: "0x3460c4e6",
    privacyClass: "shielded-l2",
    title: "Shielded Multi-Token (FIP-114 L2)",
    description: "Shielded multi-asset notes with hidden balances and stealth note tags.",
  },
  {
    id: "FRC2634",
    label: "FRC-2634",
    interfaceId: "0xccd20671",
    privacyClass: "shielded-l2",
    title: "Shielded Permit & Authorization (FIP-114 L2)",
    description: "Post-quantum shielded spend/delegation permits without address linkage.",
  },
  {
    id: "FRC2634ScopedPermit",
    label: "FRC-2634 Scoped",
    interfaceId: "0x3d5937a6",
    privacyClass: "shielded-l2",
    title: "FRC-2634 Scoped Permit (tag40)",
    description: "Contract-scoped tag40 shielded permit delegation.",
  },
  {
    id: "FRC4634",
    label: "FRC-4634",
    interfaceId: "0x9d48c77a",
    privacyClass: "shielded-l2",
    title: "Shielded Tokenized Vault (FIP-114 L2)",
    description: "Private deposit/redeem share vault built on FIP-114 Level 2 shielded maps.",
  },
  {
    id: "FRC134",
    label: "FRC-134",
    interfaceId: "0x235169ae",
    privacyClass: "settlement",
    title: "Decentralised Service Settlement",
    description: "FIP-115 reservation buckets, HeldTickets, consumer veto windows & Tier 1/2 batch settlement.",
  },
  {
    id: "FRC135",
    label: "FRC-135",
    interfaceId: "0xfcee43e3",
    privacyClass: "infrastructure",
    title: "Human-Readable Alias Registry",
    description: "Decentralised alias & shielded payment address resolution.",
  },
  {
    id: "FIP4337",
    label: "FIP-4337",
    interfaceId: "0x42b0ce3b",
    privacyClass: "infrastructure",
    title: "Account Abstraction Smart Account",
    description: "FIP-4337 smart contract account interface.",
  },
  {
    id: "FIP1967",
    label: "FIP-1967",
    interfaceId: "0x2166221e",
    privacyClass: "infrastructure",
    title: "UUPS Upgradeable Proxy",
    description: "FIP-1967 UUPS upgradeable proxy / logic implementation interface.",
  },
  {
    id: "FRC165",
    label: "FRC-165",
    interfaceId: "0x80ada41b",
    privacyClass: "infrastructure",
    title: "Standard Interface Introspection",
    description: "Canonical supportsInterface(bytes4) XOR interface detection.",
  },
];

export const SHIELDED_STANDARD_IDS = new Set([
  "FRC34",
  "FRC734",
  "FRC3455",
  "FRC2634",
  "FRC4634",
]);

export const PUBLIC_HOLDER_STANDARD_IDS = new Set([
  "FRC20",
  "FRC721",
  "FRC1155",
  "FRC4626",
]);

export function getStandardInfo(idOrHex: string): FrcStandardInfo | undefined {
  const norm = idOrHex.trim().toLowerCase().replace(/^frc-/, "frc");
  return FRC_STANDARDS.find(
    (s) =>
      s.id.toLowerCase() === norm ||
      s.label.toLowerCase() === idOrHex.trim().toLowerCase() ||
      s.interfaceId.toLowerCase() === norm
  );
}

export function isShieldedContract(interfaces: string[]): boolean {
  return interfaces.some((i) => SHIELDED_STANDARD_IDS.has(i.toUpperCase().replace("-", "")));
}

export function isPublicHolderContract(interfaces: string[]): boolean {
  return interfaces.some((i) => PUBLIC_HOLDER_STANDARD_IDS.has(i.toUpperCase().replace("-", "")));
}

export function isFrc134Contract(interfaces: string[]): boolean {
  return interfaces.some((i) => i.toUpperCase().replace("-", "") === "FRC134");
}

// --- Built-In Standard ABIs (for Read / Write / Selector Decoding) ---

export const FRC165_ABI: AbiMethod[] = [
  {
    name: "supportsInterface",
    mutability: "view",
    inputs: [{ name: "interfaceId", type: "bytes4" }],
    outputs: [{ name: "supported", type: "bool" }],
    description: "Check whether this contract implements a given 4-byte FRC-165 interface ID.",
  },
];

export const FRC20_ABI: AbiMethod[] = [
  { name: "name", mutability: "view", inputs: [], outputs: [{ name: "name", type: "string" }] },
  { name: "symbol", mutability: "view", inputs: [], outputs: [{ name: "symbol", type: "string" }] },
  { name: "decimals", mutability: "view", inputs: [], outputs: [{ name: "decimals", type: "u8" }] },
  { name: "iconUrl", mutability: "view", inputs: [], outputs: [{ name: "url", type: "string" }] },
  { name: "totalSupply", mutability: "view", inputs: [], outputs: [{ name: "supply", type: "uint256" }] },
  {
    name: "balanceOf",
    mutability: "view",
    inputs: [{ name: "owner", type: "tag40" }],
    outputs: [{ name: "balance", type: "uint256" }],
  },
  {
    name: "allowance",
    mutability: "view",
    inputs: [
      { name: "owner", type: "tag40" },
      { name: "spender", type: "tag40" },
    ],
    outputs: [{ name: "remaining", type: "uint256" }],
  },
  {
    name: "transfer",
    mutability: "nonpayable",
    inputs: [
      { name: "to", type: "tag40" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "approve",
    mutability: "nonpayable",
    inputs: [
      { name: "spender", type: "tag40" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "transferFrom",
    mutability: "nonpayable",
    inputs: [
      { name: "from", type: "tag40" },
      { name: "to", type: "tag40" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "transferAndCall",
    mutability: "nonpayable",
    inputs: [
      { name: "receiver", type: "address" },
      { name: "amount", type: "uint256" },
      { name: "data", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC721_ABI: AbiMethod[] = [
  { name: "name", mutability: "view", inputs: [], outputs: [{ name: "name", type: "string" }] },
  { name: "symbol", mutability: "view", inputs: [], outputs: [{ name: "symbol", type: "string" }] },
  { name: "iconUrl", mutability: "view", inputs: [], outputs: [{ name: "url", type: "string" }] },
  {
    name: "balanceOf",
    mutability: "view",
    inputs: [{ name: "owner", type: "tag40" }],
    outputs: [{ name: "count", type: "uint256" }],
  },
  {
    name: "ownerOf",
    mutability: "view",
    inputs: [{ name: "tokenId", type: "uint256" }],
    outputs: [{ name: "owner", type: "tag40" }],
  },
  {
    name: "getApproved",
    mutability: "view",
    inputs: [{ name: "tokenId", type: "uint256" }],
    outputs: [{ name: "approved", type: "tag40" }],
  },
  {
    name: "isApprovedForAll",
    mutability: "view",
    inputs: [
      { name: "owner", type: "tag40" },
      { name: "operator", type: "tag40" },
    ],
    outputs: [{ name: "approved", type: "bool" }],
  },
  {
    name: "tokenURI",
    mutability: "view",
    inputs: [{ name: "tokenId", type: "uint256" }],
    outputs: [{ name: "uri", type: "string" }],
  },
  {
    name: "approve",
    mutability: "nonpayable",
    inputs: [
      { name: "approved", type: "tag40" },
      { name: "tokenId", type: "uint256" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "setApprovalForAll",
    mutability: "nonpayable",
    inputs: [
      { name: "operator", type: "tag40" },
      { name: "approved", type: "bool" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "transferFrom",
    mutability: "nonpayable",
    inputs: [
      { name: "from", type: "tag40" },
      { name: "to", type: "tag40" },
      { name: "tokenId", type: "uint256" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "safeTransferFrom",
    mutability: "nonpayable",
    inputs: [
      { name: "from", type: "tag40" },
      { name: "to", type: "tag40" },
      { name: "tokenId", type: "uint256" },
      { name: "data", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "mint",
    mutability: "nonpayable",
    inputs: [
      { name: "to", type: "tag40" },
      { name: "tokenId", type: "uint256" },
      { name: "uri", type: "string" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC1155_ABI: AbiMethod[] = [
  {
    name: "balanceOf",
    mutability: "view",
    inputs: [
      { name: "account", type: "tag40" },
      { name: "id", type: "uint256" },
    ],
    outputs: [{ name: "balance", type: "uint256" }],
  },
  {
    name: "balanceOfBatch",
    mutability: "view",
    inputs: [
      { name: "accounts", type: "tag40[]" },
      { name: "ids", type: "uint256[]" },
    ],
    outputs: [{ name: "balances", type: "uint256[]" }],
  },
  {
    name: "isApprovedForAll",
    mutability: "view",
    inputs: [
      { name: "account", type: "tag40" },
      { name: "operator", type: "tag40" },
    ],
    outputs: [{ name: "approved", type: "bool" }],
  },
  {
    name: "uri",
    mutability: "view",
    inputs: [{ name: "id", type: "uint256" }],
    outputs: [{ name: "uri", type: "string" }],
  },
  {
    name: "setApprovalForAll",
    mutability: "nonpayable",
    inputs: [
      { name: "operator", type: "tag40" },
      { name: "approved", type: "bool" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "safeTransferFrom",
    mutability: "nonpayable",
    inputs: [
      { name: "from", type: "tag40" },
      { name: "to", type: "tag40" },
      { name: "id", type: "uint256" },
      { name: "amount", type: "uint256" },
      { name: "data", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "safeBatchTransferFrom",
    mutability: "nonpayable",
    inputs: [
      { name: "from", type: "tag40" },
      { name: "to", type: "tag40" },
      { name: "ids", type: "uint256[]" },
      { name: "amounts", type: "uint256[]" },
      { name: "data", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "mint",
    mutability: "nonpayable",
    inputs: [
      { name: "to", type: "tag40" },
      { name: "id", type: "uint256" },
      { name: "amount", type: "uint256" },
      { name: "tokenUri", type: "string" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC4626_ABI: AbiMethod[] = [
  ...FRC20_ABI,
  { name: "asset", mutability: "view", inputs: [], outputs: [{ name: "asset", type: "address" }] },
  { name: "totalAssets", mutability: "view", inputs: [], outputs: [{ name: "assets", type: "uint256" }] },
  {
    name: "convertToShares",
    mutability: "view",
    inputs: [{ name: "assets", type: "uint256" }],
    outputs: [{ name: "shares", type: "uint256" }],
  },
  {
    name: "convertToAssets",
    mutability: "view",
    inputs: [{ name: "shares", type: "uint256" }],
    outputs: [{ name: "assets", type: "uint256" }],
  },
  {
    name: "deposit",
    mutability: "nonpayable",
    inputs: [
      { name: "assets", type: "uint256" },
      { name: "receiver", type: "tag40" },
    ],
    outputs: [{ name: "shares", type: "uint256" }],
  },
  {
    name: "mint",
    mutability: "nonpayable",
    inputs: [
      { name: "shares", type: "uint256" },
      { name: "receiver", type: "tag40" },
    ],
    outputs: [{ name: "assets", type: "uint256" }],
  },
  {
    name: "withdraw",
    mutability: "nonpayable",
    inputs: [
      { name: "assets", type: "uint256" },
      { name: "receiver", type: "bytes40" },
      { name: "owner", type: "tag40" },
    ],
    outputs: [{ name: "shares", type: "uint256" }],
  },
  {
    name: "redeem",
    mutability: "nonpayable",
    inputs: [
      { name: "shares", type: "uint256" },
      { name: "receiver", type: "bytes40" },
      { name: "owner", type: "tag40" },
    ],
    outputs: [{ name: "assets", type: "uint256" }],
  },
];

export const FRC34_ABI: AbiMethod[] = [
  { name: "name", mutability: "view", inputs: [], outputs: [{ name: "name", type: "string" }] },
  { name: "symbol", mutability: "view", inputs: [], outputs: [{ name: "symbol", type: "string" }] },
  { name: "decimals", mutability: "view", inputs: [], outputs: [{ name: "decimals", type: "u8" }] },
  { name: "iconUrl", mutability: "view", inputs: [], outputs: [{ name: "url", type: "string" }] },
  { name: "domainSeparator", mutability: "view", inputs: [], outputs: [{ name: "domainSep", type: "bytes32" }] },
  { name: "totalSupply", mutability: "view", inputs: [], outputs: [{ name: "supply", type: "uint128" }] },
  { name: "maxSupply", mutability: "view", inputs: [], outputs: [{ name: "maxSupply", type: "uint128" }] },
  { name: "minterCommitment", mutability: "view", inputs: [], outputs: [{ name: "minter", type: "bytes32" }] },
  { name: "merkleRoot", mutability: "view", inputs: [], outputs: [{ name: "root", type: "bytes32" }] },
  { name: "nextLeafIndex", mutability: "view", inputs: [], outputs: [{ name: "index", type: "u64" }] },
  {
    name: "isValidRoot",
    mutability: "view",
    inputs: [{ name: "root", type: "bytes32" }],
    outputs: [{ name: "valid", type: "bool" }],
  },
  {
    name: "isNullified",
    mutability: "view",
    inputs: [{ name: "nullifier", type: "bytes32" }],
    outputs: [{ name: "spent", type: "bool" }],
  },
  {
    name: "shieldedMint",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "amount", type: "uint128" },
      { name: "minterComm", type: "bytes32" },
      { name: "mintNf", type: "bytes32" },
      { name: "outCm0", type: "bytes32" },
      { name: "outCm1", type: "bytes32" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedNotes", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "shieldedTransfer",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "anchorRoot", type: "bytes32" },
      { name: "nf0", type: "bytes32" },
      { name: "nf1", type: "bytes32" },
      { name: "outCm0", type: "bytes32" },
      { name: "outCm1", type: "bytes32" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedNotes", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
    description: "Private FIP-114 Level 2 shielded transfer proven locally in Honeypot with Fip114L2Air.",
  },
  {
    name: "shieldedBurn",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "anchorRoot", type: "bytes32" },
      { name: "nf0", type: "bytes32" },
      { name: "nf1", type: "bytes32" },
      { name: "changeCm", type: "bytes32" },
      { name: "burnAmount", type: "uint128" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedNotes", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC734_ABI: AbiMethod[] = [
  { name: "name", mutability: "view", inputs: [], outputs: [{ name: "name", type: "string" }] },
  { name: "symbol", mutability: "view", inputs: [], outputs: [{ name: "symbol", type: "string" }] },
  { name: "iconUrl", mutability: "view", inputs: [], outputs: [{ name: "url", type: "string" }] },
  { name: "domainSeparator", mutability: "view", inputs: [], outputs: [{ name: "domainSep", type: "bytes32" }] },
  { name: "totalMinted", mutability: "view", inputs: [], outputs: [{ name: "totalMinted", type: "u64" }] },
  { name: "totalBurned", mutability: "view", inputs: [], outputs: [{ name: "totalBurned", type: "u64" }] },
  { name: "merkleRoot", mutability: "view", inputs: [], outputs: [{ name: "root", type: "bytes32" }] },
  { name: "nextLeafIndex", mutability: "view", inputs: [], outputs: [{ name: "index", type: "u64" }] },
  {
    name: "isValidRoot",
    mutability: "view",
    inputs: [{ name: "root", type: "bytes32" }],
    outputs: [{ name: "valid", type: "bool" }],
  },
  {
    name: "isNullified",
    mutability: "view",
    inputs: [{ name: "nullifier", type: "bytes32" }],
    outputs: [{ name: "spent", type: "bool" }],
  },
  {
    name: "isTokenMinted",
    mutability: "view",
    inputs: [{ name: "tokenIdHash", type: "bytes32" }],
    outputs: [{ name: "minted", type: "bool" }],
  },
  {
    name: "tokenURI",
    mutability: "view",
    inputs: [{ name: "tokenIdHash", type: "bytes32" }],
    outputs: [{ name: "uri", type: "string" }],
  },
  {
    name: "shieldedMintNFT",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "minterComm", type: "bytes32" },
      { name: "tokenIdHash", type: "bytes32" },
      { name: "outCm", type: "bytes32" },
      { name: "uri", type: "string" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedNote", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "shieldedTransferNFT",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "anchorRoot", type: "bytes32" },
      { name: "nf", type: "bytes32" },
      { name: "outCm", type: "bytes32" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedNote", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "shieldedBurnNFT",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "anchorRoot", type: "bytes32" },
      { name: "nf", type: "bytes32" },
      { name: "auxHash", type: "bytes32" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC3455_ABI: AbiMethod[] = [
  { name: "name", mutability: "view", inputs: [], outputs: [{ name: "name", type: "string" }] },
  { name: "symbol", mutability: "view", inputs: [], outputs: [{ name: "symbol", type: "string" }] },
  { name: "iconUrl", mutability: "view", inputs: [], outputs: [{ name: "url", type: "string" }] },
  { name: "domainSeparator", mutability: "view", inputs: [], outputs: [{ name: "domainSep", type: "bytes32" }] },
  { name: "merkleRoot", mutability: "view", inputs: [], outputs: [{ name: "root", type: "bytes32" }] },
  { name: "nextLeafIndex", mutability: "view", inputs: [], outputs: [{ name: "index", type: "u64" }] },
  {
    name: "totalSupplyOf",
    mutability: "view",
    inputs: [{ name: "tokenClassHash", type: "bytes32" }],
    outputs: [{ name: "supply", type: "uint128" }],
  },
  {
    name: "uri",
    mutability: "view",
    inputs: [{ name: "tokenClassHash", type: "bytes32" }],
    outputs: [{ name: "uri", type: "string" }],
  },
  {
    name: "isValidRoot",
    mutability: "view",
    inputs: [{ name: "root", type: "bytes32" }],
    outputs: [{ name: "valid", type: "bool" }],
  },
  {
    name: "isNullified",
    mutability: "view",
    inputs: [{ name: "nullifier", type: "bytes32" }],
    outputs: [{ name: "spent", type: "bool" }],
  },
  {
    name: "shieldedTransferSingle",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "anchorRoot", type: "bytes32" },
      { name: "nf0", type: "bytes32" },
      { name: "nf1", type: "bytes32" },
      { name: "outCm0", type: "bytes32" },
      { name: "outCm1", type: "bytes32" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedNotes", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC2634_ABI: AbiMethod[] = [
  { name: "domainSeparator", mutability: "view", inputs: [], outputs: [{ name: "domainSep", type: "bytes32" }] },
  { name: "merkleRoot", mutability: "view", inputs: [], outputs: [{ name: "root", type: "bytes32" }] },
  { name: "nextLeafIndex", mutability: "view", inputs: [], outputs: [{ name: "index", type: "u64" }] },
  { name: "totalPermitsConsumed", mutability: "view", inputs: [], outputs: [{ name: "count", type: "u64" }] },
  {
    name: "isValidRoot",
    mutability: "view",
    inputs: [{ name: "root", type: "bytes32" }],
    outputs: [{ name: "valid", type: "bool" }],
  },
  {
    name: "isNullified",
    mutability: "view",
    inputs: [{ name: "nullifier", type: "bytes32" }],
    outputs: [{ name: "spent", type: "bool" }],
  },
  {
    name: "permitDeadline",
    mutability: "view",
    inputs: [{ name: "permitCm", type: "bytes32" }],
    outputs: [{ name: "deadline", type: "u64" }],
  },
  {
    name: "shieldedPermit",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "ownerCommit", type: "bytes32" },
      { name: "permitNf", type: "bytes32" },
      { name: "permitCm", type: "bytes32" },
      { name: "deadlineHeight", type: "u64" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedPermit", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "shieldedConsumePermit",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "anchorRoot", type: "bytes32" },
      { name: "consumeNf", type: "bytes32" },
      { name: "spendCommit", type: "bytes32" },
      { name: "minBlock", type: "u64" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedReceipt", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC4634_ABI: AbiMethod[] = [
  { name: "name", mutability: "view", inputs: [], outputs: [{ name: "name", type: "string" }] },
  { name: "symbol", mutability: "view", inputs: [], outputs: [{ name: "symbol", type: "string" }] },
  { name: "decimals", mutability: "view", inputs: [], outputs: [{ name: "decimals", type: "u8" }] },
  { name: "iconUrl", mutability: "view", inputs: [], outputs: [{ name: "url", type: "string" }] },
  { name: "domainSeparator", mutability: "view", inputs: [], outputs: [{ name: "domainSep", type: "bytes32" }] },
  { name: "asset", mutability: "view", inputs: [], outputs: [{ name: "asset", type: "bytes32" }] },
  { name: "totalAssets", mutability: "view", inputs: [], outputs: [{ name: "assets", type: "uint128" }] },
  { name: "totalShares", mutability: "view", inputs: [], outputs: [{ name: "shares", type: "uint128" }] },
  { name: "merkleRoot", mutability: "view", inputs: [], outputs: [{ name: "root", type: "bytes32" }] },
  { name: "nextLeafIndex", mutability: "view", inputs: [], outputs: [{ name: "index", type: "u64" }] },
  {
    name: "convertToShares",
    mutability: "view",
    inputs: [{ name: "assets", type: "uint256" }],
    outputs: [{ name: "shares", type: "uint256" }],
  },
  {
    name: "convertToAssets",
    mutability: "view",
    inputs: [{ name: "shares", type: "uint256" }],
    outputs: [{ name: "assets", type: "uint256" }],
  },
  {
    name: "isValidRoot",
    mutability: "view",
    inputs: [{ name: "root", type: "bytes32" }],
    outputs: [{ name: "valid", type: "bool" }],
  },
  {
    name: "isNullified",
    mutability: "view",
    inputs: [{ name: "nullifier", type: "bytes32" }],
    outputs: [{ name: "spent", type: "bool" }],
  },
  {
    name: "redeemClaimAssets",
    mutability: "view",
    inputs: [{ name: "claimCommitment", type: "bytes32" }],
    outputs: [{ name: "assets", type: "uint128" }],
  },
  {
    name: "shieldedDeposit",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "stewardComm", type: "bytes32" },
      { name: "depositNf", type: "bytes32" },
      { name: "assets", type: "uint128" },
      { name: "sharesOut", type: "uint128" },
      { name: "minSharesOut", type: "uint128" },
      { name: "shareCm0", type: "bytes32" },
      { name: "shareCm1", type: "bytes32" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedNotes", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "shares", type: "uint128" }],
  },
  {
    name: "shieldedRedeem",
    mutability: "shielded",
    inputs: [
      { name: "domainSep", type: "bytes32" },
      { name: "anchorRoot", type: "bytes32" },
      { name: "nf0", type: "bytes32" },
      { name: "nf1", type: "bytes32" },
      { name: "changeCm", type: "bytes32" },
      { name: "sharesToRedeem", type: "uint128" },
      { name: "minAssetsOut", type: "uint128" },
      { name: "claimCommitment", type: "bytes32" },
      { name: "auxHash", type: "bytes32" },
      { name: "encryptedNotes", type: "bytes" },
      { name: "zkProof", type: "bytes" },
    ],
    outputs: [{ name: "assets", type: "uint128" }],
  },
];

export const FRC134_ABI: AbiMethod[] = [
  {
    name: "registerKey",
    mutability: "nonpayable",
    inputs: [{ name: "pk", type: "bytes" }],
    outputs: [{ name: "pkHash", type: "bytes32" }],
    description: "Register a 1,952-byte ML-DSA-65 public key once under its 32-byte pk_hash.",
  },
  {
    name: "openBucket",
    mutability: "payable",
    inputs: [
      { name: "bucketId", type: "bytes32" },
      { name: "ownerPkHash", type: "bytes32" },
      { name: "beneficiaryPkHash", type: "bytes32" },
      { name: "amount", type: "uint128" },
      { name: "acceptanceExpiry", type: "u64" },
      { name: "graceBlocks", type: "u64" },
    ],
    outputs: [],
  },
  {
    name: "reclaimExpired",
    mutability: "nonpayable",
    inputs: [{ name: "bucketId", type: "bytes32" }],
    outputs: [],
  },
];

export const FRC135_ABI: AbiMethod[] = [
  {
    name: "resolve",
    mutability: "view",
    inputs: [{ name: "alias", type: "string" }],
    outputs: [{ name: "target", type: "bytes" }],
  },
  {
    name: "ownerOf",
    mutability: "view",
    inputs: [{ name: "alias", type: "string" }],
    outputs: [{ name: "owner", type: "tag32" }],
  },
  {
    name: "register",
    mutability: "nonpayable",
    inputs: [
      { name: "alias", type: "string" },
      { name: "target", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

/**
 * Normalizes any verified ABI shape returned by Fortscan into executable `AbiMethod[]`:
 * - `forc` ContractAbi document `{ compiler, contract, interface_ids, entries, circuits }`
 * - Raw `forc` `AbiEntry[]` array
 * - Solidity ABI JSON array (`{ type: "function", stateMutability, ... }`)
 * - Pre-normalized `AbiMethod[]`
 */
export function normalizeVerifiedAbi(
  rawAbi?: AbiMethod[] | RawForcAbiEntry[] | RawForcAbiDocument | null,
  l2Circuits?: Array<{ name?: string; function_name?: string; verifier_id: string }> | null
): AbiMethod[] {
  if (!rawAbi) return [];

  const doc = !Array.isArray(rawAbi) && typeof rawAbi === "object" ? rawAbi : null;
  const rawEntries: RawForcAbiEntry[] = Array.isArray(rawAbi)
    ? rawAbi
    : Array.isArray(doc?.entries)
      ? doc.entries
      : [];

  if (rawEntries.length === 0) return [];

  // FORTSCAN-002: ONLY trust bytecode-verified `l2Circuits` parameter (IGNORE untrusted `doc.circuits` & `entry.l2CircuitId`!)
  const circuitMap = new Map<string, string>();
  for (const c of l2Circuits || []) {
    if (!c || typeof c !== "object") continue;
    const fnName = typeof c.function_name === "string" ? c.function_name : typeof c.name === "string" ? c.name : "";
    const vid = typeof c.verifier_id === "string" ? c.verifier_id.trim() : "";
    if (fnName && /^(0x)?[0-9a-fA-F]{64}$/.test(vid)) {
      circuitMap.set(fnName, vid);
      const short = fnName.includes("::") ? fnName.split("::").pop()! : fnName;
      circuitMap.set(short, vid);
    }
  }

  const out: AbiMethod[] = [];
  const seen = new Set<string>();

  for (const entry of rawEntries) {
    if (!entry || typeof entry !== "object") continue;
    if (entry.selector !== undefined && entry.selector !== null && typeof entry.selector !== "string") {
      continue;
    }
    if (entry.signature !== undefined && entry.signature !== null && typeof entry.signature !== "string") {
      continue;
    }
    if (entry.kind !== undefined && entry.kind !== null && typeof entry.kind !== "string") {
      continue;
    }
    if (entry.type !== undefined && entry.type !== null && typeof entry.type !== "string") {
      continue;
    }
    if (entry.mutability !== undefined && entry.mutability !== null && typeof entry.mutability !== "string") {
      continue;
    }
    if (
      entry.stateMutability !== undefined &&
      entry.stateMutability !== null &&
      typeof entry.stateMutability !== "string"
    ) {
      continue;
    }
    if (entry.inputs !== undefined && !Array.isArray(entry.inputs)) {
      continue;
    }
    if (entry.outputs !== undefined && !Array.isArray(entry.outputs)) {
      continue;
    }

    // FORTSCAN-006: Align with solid-app validator — reject conflicting `kind` (forc ABI) vs `type` (Solidity ABI)
    const kindOpt =
      typeof entry.kind === "string" && entry.kind.trim() !== ""
        ? entry.kind.trim().toLowerCase()
        : undefined;
    const typeOpt =
      typeof entry.type === "string" && entry.type.trim() !== ""
        ? entry.type.trim().toLowerCase()
        : undefined;
    if (kindOpt && typeOpt && kindOpt !== typeOpt) {
      continue;
    }
    const kind = kindOpt ?? typeOpt ?? "function";
    const name = typeof entry.name === "string" ? entry.name.trim() : "";
    if (!name || name === "init" || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) continue;
    if (
      kind === "constructor" ||
      kind === "event" ||
      kind === "error" ||
      kind === "fallback" ||
      kind === "receive"
    ) {
      continue;
    }

    const mutOpt =
      typeof entry.mutability === "string" && entry.mutability.trim() !== ""
        ? entry.mutability.trim().toLowerCase()
        : undefined;
    const stateMutOpt =
      typeof entry.stateMutability === "string" && entry.stateMutability.trim() !== ""
        ? entry.stateMutability.trim().toLowerCase()
        : undefined;
    if (mutOpt && stateMutOpt && mutOpt !== stateMutOpt) {
      continue;
    }
    const rawMut = mutOpt ?? stateMutOpt ?? "nonpayable";
    let mutability: AbiMethod["mutability"];
    if (kind === "shielded_function" || rawMut === "shielded") {
      mutability = "shielded";
    } else if (rawMut === "view" || rawMut === "pure") {
      mutability = "view";
    } else if (rawMut === "payable") {
      mutability = "payable";
    } else {
      mutability = "nonpayable";
    }

    let invalidIo = false;
    const inputs: Array<{ name: string; type: string; private?: boolean }> = [];
    for (let idx = 0; idx < (entry.inputs || []).length; idx++) {
      const inp = entry.inputs![idx];
      if (!inp || typeof inp !== "object" || typeof inp.type !== "string") {
        invalidIo = true;
        break;
      }
      const isPriv = inp.private === true;
      // FORTSCAN-006: Non-shielded functions MUST NOT mark inputs as `private: true`
      if (isPriv && mutability !== "shielded") {
        invalidIo = true;
        break;
      }
      const canonTy = isPriv ? canonicalizeType(inp.type) : parseCanonicalFip4Type(inp.type);
      if (!canonTy) {
        invalidIo = true;
        break;
      }
      inputs.push({
        name: typeof inp.name === "string" && inp.name.trim() ? inp.name.trim() : `arg${idx}`,
        type: canonTy,
        ...(isPriv ? { private: true } : {}),
      });
    }
    const outputs: Array<{ name: string; type: string }> = [];
    for (let idx = 0; idx < (entry.outputs || []).length; idx++) {
      const o = entry.outputs![idx];
      if (!o || typeof o !== "object" || typeof o.type !== "string") {
        invalidIo = true;
        break;
      }
      const canonTy = parseCanonicalFip4Type(o.type);
      if (!canonTy) {
        invalidIo = true;
        break;
      }
      outputs.push({
        name: typeof o.name === "string" && o.name.trim() ? o.name.trim() : `out${idx}`,
        type: canonTy,
      });
    }
    if (invalidIo) continue;

    const publicInputTypes = inputs.filter((i) => !i.private).map((i) => i.type);
    const expectedDirect = `${name}(${publicInputTypes.join(",")})`;
    const isShielded = mutability === "shielded";
    const expectedWithProof = isShielded
      ? `${name}(${[...publicInputTypes, "bytes"].join(",")})`
      : expectedDirect;

    let sig: string;
    if (entry.signature !== undefined && entry.signature !== null && entry.signature.trim() !== "") {
      const rawSig = entry.signature.trim();
      const canonSig = parseCanonicalFip4Signature(rawSig);
      if (!canonSig) {
        // Reject malformed or non-FIP-4 ABI signature (FORTSCAN-002)
        continue;
      }
      // FORTSCAN-002: reject name-vs-signature spoofing (e.g. name="claimAirdrop", signature="transfer(tag32,uint256)")
      const matchesExpected =
        canonSig === expectedDirect || (isShielded && canonSig === expectedWithProof);
      if (!matchesExpected) {
        continue;
      }
      sig = canonSig;
    } else {
      const lastPublic = inputs.filter((i) => !i.private).at(-1);
      const hasExplicitProofArg =
        lastPublic?.type === "bytes" && /proof/i.test(lastPublic.name || "");
      sig = isShielded && !hasExplicitProofArg ? expectedWithProof : expectedDirect;
    }

    // FORTSCAN-002 / FORTSCAN-006: strictly verify declared ABI selector against SHA3-256(canonical_sig)
    const computedSelector = fip4SelectorHex(sig);
    if (entry.selector !== undefined && entry.selector !== null) {
      const rawSel = entry.selector.trim();
      if (!/^(?:0x)?[0-9a-fA-F]{8}$/.test(rawSel)) {
        continue;
      }
      const declaredSelector = `0x${rawSel.replace(/^0x/i, "").toLowerCase()}`;
      if (declaredSelector !== computedSelector) {
        // Reject spoofed/poisoned ABI entry whose selector disagrees with its signature
        continue;
      }
    }

    if (seen.has(sig)) continue;
    seen.add(sig);

    out.push({
      name,
      mutability,
      inputs,
      outputs,
      signature: sig,
      selector: computedSelector,
      // Strictly derived from bytecode-verified `l2Circuits`, NEVER untrusted `entry.l2CircuitId` or `doc.circuits`
      l2CircuitId: circuitMap.get(name),
      description: typeof entry.description === "string" ? entry.description : undefined,
    });
  }

  return out;
}

export function buildStandardAbi(
  interfaces: string[],
  customAbi?: AbiMethod[] | RawForcAbiEntry[] | RawForcAbiDocument | null,
  l2Circuits?: Array<{ name?: string; function_name?: string; verifier_id: string }> | null
): AbiMethod[] {
  const normalized = normalizeVerifiedAbi(customAbi, l2Circuits);
  if (normalized.length > 0) return normalized;
  const byName = new Map<string, AbiMethod>();
  const addAll = (list: AbiMethod[]) => {
    for (const m of list) {
      const k = `${m.name}(${m.inputs.map((i) => i.type).join(",")})`;
      if (!byName.has(k)) byName.set(k, m);
    }
  };
  addAll(FRC165_ABI);
  for (const raw of interfaces) {
    const id = raw.toUpperCase().replace("-", "");
    if (id === "FRC20") addAll(FRC20_ABI);
    else if (id === "FRC4626") addAll(FRC4626_ABI);
    else if (id === "FRC721") addAll(FRC721_ABI);
    else if (id === "FRC1155") addAll(FRC1155_ABI);
    else if (id === "FRC34") addAll(FRC34_ABI);
    else if (id === "FRC3455") addAll(FRC3455_ABI);
    else if (id === "FRC2634") addAll(FRC2634_ABI);
    else if (id === "FRC734") addAll(FRC734_ABI);
    else if (id === "FRC4634") addAll(FRC4634_ABI);
    else if (id === "FRC134") addAll(FRC134_ABI);
    else if (id === "FRC135") addAll(FRC135_ABI);
  }
  return Array.from(byName.values());
}

// --- Known 4-Byte Selector Lookup Table ---

const KNOWN_SIGNATURES = [
  "init()",
  "supportsInterface(bytes4)",
  "name()",
  "symbol()",
  "decimals()",
  "iconUrl()",
  "totalSupply()",
  // v0.9.4 tag40 FRC-20 / FRC-721 / FRC-1155 / FRC-4626 selectors
  "balanceOf(tag40)",
  "transfer(tag40,uint256)",
  "approve(tag40,uint256)",
  "allowance(tag40,tag40)",
  "transferFrom(tag40,tag40,uint256)",
  "transferAndCall(address,uint256,bytes)",
  "onFRC20Received(bytes40,uint256,bytes)",
  "setApprovalForAll(tag40,bool)",
  "isApprovedForAll(tag40,tag40)",
  "safeTransferFrom(tag40,tag40,uint256,bytes)",
  "onFRC721Received(bytes40,bytes40,uint256,bytes)",
  "balanceOf(tag40,uint256)",
  "balanceOfBatch(tag40[],uint256[])",
  "safeTransferFrom(tag40,tag40,uint256,uint256,bytes)",
  "safeBatchTransferFrom(tag40,tag40,uint256[],uint256[],bytes)",
  "transferAndCall(address,uint256,uint256,bytes)",
  "batchTransferAndCall(address,uint256[],uint256[],bytes)",
  "onFRC1155Received(bytes40,bytes40,uint256,uint256,bytes)",
  "onFRC1155BatchReceived(bytes40,bytes40,uint256[],uint256[],bytes)",
  "deposit(uint256,tag40)",
  "mint(uint256,tag40)",
  "withdraw(uint256,bytes40,tag40)",
  "redeem(uint256,bytes40,tag40)",
  "mint(tag40,uint256)",
  "mint(tag40,uint256,string)",
  "mint(tag40,uint256,uint256,string)",
  // FortitudeGrantsDAO v0.9.4 tag40 + DaoUpgradeProxy selectors
  "grantAuthority()",
  "transferGrantAuthority(tag40)",
  "setReputation(tag40,u16,u64,u16)",
  "slashValidatorStanding(tag40)",
  "syncDecayedReputation(tag40)",
  "proposeGovAction(u8,tag40,u16,u64,u16)",
  "govUpdateReputation(u64)",
  "isModerator(tag40)",
  "setModerator(tag40,bool)",
  "setProposalBlacklist(tag40,bool)",
  "isProposalBlacklisted(tag40)",
  "effectiveVotingPower(tag40)",
  "getParticipant(tag40)",
  "participantAt(u64)",
  "tagByDisplayAddr(bytes32)",
  "getProposal(u64)",
  "registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)",
  "linkDisplayAddress(bytes32,bytes,bytes)",
  "updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)",
  "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
  "castVote(u64,u8)",
  "queueProposal(u64)",
  "vetoProposal(u64)",
  "finalizeAndAward(u64)",
  "authorityAwardGrant(u64)",
  "approveMilestone(u64)",
  "challengeMilestone(u64)",
  "claimGrantVested(u64,uint128,bytes)",
  "voteRevokeGrant(u64,bool)",
  "bridgePool4ToL1(bytes32,bytes32,bytes,bytes)",
  "implementation()",
  "pendingImplementation()",
  "proxiableUUID()",
  "isFrozen()",
  // GrexieVestingPool (GrexieAdvisoryPool / GrexieInvestorPool) v0.9.4 selectors
  "admin()",
  "pendingAdmin()",
  "poolCap()",
  "cliffMs()",
  "termMs()",
  "revocable()",
  "totalAllocated()",
  "totalClaimed()",
  "grantCount()",
  "initWithGenesis(bytes32)",
  "transferAdmin(tag40)",
  "acceptAdmin()",
  "addByAddress(address,uint128,string)",
  "addByTag(tag40,uint128,string)",
  "addBeneficiariesBatch(bytes)",
  "removeBeneficiary(u64)",
  "bindBeneficiaryWallet(address,bytes,bytes)",
  "claimVested(u64,uint128,bytes)",
  "bindAndClaimVested(u64,bytes,bytes,uint128,bytes)",
  "vestedOf(u64)",
  "claimableOf(u64)",
  "poolInfo()",
  "getGrant(u64)",
  "boundTagOf(address)",
  "beneficiaryGrantCount(u8,bytes32)",
  "beneficiaryGrantAt(u8,bytes32,u64)",
  "listGrants(u64,u64)",
  // Legacy tag32 selectors preserved for historical tx decoding
  "balanceOf(tag32)",
  "transfer(tag32,uint256)",
  "approve(tag32,uint256)",
  "allowance(tag32,tag32)",
  "transferFrom(tag32,tag32,uint256)",
  "mint(tag32,uint256)",
  "burn(uint256)",
  "ownerOf(uint256)",
  "tokenURI(uint256)",
  "domainSeparator()",
  "maxSupply()",
  "minterCommitment()",
  "merkleRoot()",
  "nextLeafIndex()",
  "isNullified(bytes32)",
  "isValidRoot(bytes32)",
  "kvMerkleRoot()",
  "kvNextLeafIndex()",
  "isValidKvRoot(bytes32)",
  "isKvNullified(bytes32)",
  "shieldedMint(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedTransfer(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedBurn(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
  "shieldedMapCreate(bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedMapUpdate(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedRedeem(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,bytes32,bytes32,bytes,bytes)",
  "registerKey(bytes)",
  "openBucket(bytes32,bytes32,bytes32,uint128,u64,u64)",
  "reclaimExpired(bytes32)",
  "resolve(string)",
  "register(string,bytes)",
  "configureFaucet(tag32,uint256)",
  "fundBucket(bytes32,uint128)",
];

export const KNOWN_SELECTORS: Record<string, string> = (() => {
  const map: Record<string, string> = {
    "0x00000000": "init(...)",
  };
  for (const sig of KNOWN_SIGNATURES) {
    if (sig.startsWith("init(")) continue;
    map[fip4SelectorHex(sig)] = sig;
  }
  return map;
})();

export function lookupSelectorName(selectorHex: string | undefined | null): string | null {
  if (!selectorHex) return null;
  const clean = `0x${selectorHex.trim().replace(/^0x/i, "").toLowerCase().slice(0, 8)}`;
  return KNOWN_SELECTORS[clean] ?? null;
}
