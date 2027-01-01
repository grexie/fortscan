/**
 * Canonical Fortitude FRC-165 Interface IDs, Known FIP-4 4-Byte Method Selectors,
 * and Built-In ABI Presets for Public-Holder & Shielded ZK-STARK Standards.
 */

import type { RawForcAbiDocument, RawForcAbiEntry } from "../api/types";
import {
  type AbiMethod,
  bytesToHex,
  canonicalizeType,
  decodeFip4Value,
  encodeFortAddress,
  encodeTag40Base36,
  fip4SelectorHex,
  formatUnits,
  hexToBytes,
  parseCanonicalFip4Signature,
  parseCanonicalFip4Type,
} from "./fip4";

/**
 * Strict commit-pinned GitHub blob URL regex for XSS-safe linking of on-chain FIP-119 / FIP-116
 * rationale disclosures. Only URLs matching this pattern (and passing traversal checks) may be
 * rendered as clickable `<a href>` links; everything else renders strictly as escaped plain text.
 */
export const GITHUB_RATIONALE_URL_REGEX =
  /^https:\/\/github\.com\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\/blob\/[0-9a-f]{40}\/[^\s?#]+$/;

export function isSafeGithubRationaleUrl(raw: string | null | undefined): boolean {
  if (typeof raw !== "string") return false;
  if (raw.length < 70 || raw.length > 512) return false;
  if (!GITHUB_RATIONALE_URL_REGEX.test(raw)) return false;
  if (raw.includes("\\") || raw.includes("%")) return false;
  const rest = raw.slice("https://github.com/".length);
  const parts = rest.split("/");
  // owner, repo, "blob", 40-hex, ...pathSegments (at least 1)
  if (parts.length < 5) return false;
  const [owner, repo, blobLit, sha, ...pathSegs] = parts;
  if (
    !owner ||
    owner === "." ||
    owner === ".." ||
    owner.startsWith(".") ||
    owner.endsWith(".") ||
    !repo ||
    repo === "." ||
    repo === ".." ||
    blobLit !== "blob" ||
    !/^[0-9a-f]{40}$/.test(sha)
  ) {
    return false;
  }
  for (const seg of pathSegs) {
    if (!seg || seg === "." || seg === "..") return false;
  }
  return true;
}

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
    id: "FIP119",
    label: "FIP-119",
    interfaceId: "0x6f8e3f01",
    privacyClass: "infrastructure",
    title: "Immutable Genesis Liquidity Pool",
    description:
      "FIP-119 immutable 500,000 FORT Block-0 liquidity custody with mandatory 4-field on-chain public disclosure.",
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

export const FIP119_LIQUIDITY_POOL_ABI: AbiMethod[] = [
  { name: "chainId", mutability: "view", inputs: [], outputs: [{ name: "chainId", type: "u64" }] },
  { name: "genesisHash", mutability: "view", inputs: [], outputs: [{ name: "genesisHash", type: "bytes32" }] },
  { name: "issuer", mutability: "view", inputs: [], outputs: [{ name: "issuer", type: "tag40" }] },
  { name: "poolCap", mutability: "view", inputs: [], outputs: [{ name: "poolCap", type: "uint128" }] },
  { name: "availableFort", mutability: "view", inputs: [], outputs: [{ name: "available", type: "uint128" }] },
  { name: "totalDisbursed", mutability: "view", inputs: [], outputs: [{ name: "totalDisbursed", type: "uint128" }] },
  { name: "totalReserved", mutability: "view", inputs: [], outputs: [{ name: "totalReserved", type: "uint128" }] },
  { name: "totalReturnedFort", mutability: "view", inputs: [], outputs: [{ name: "totalReturnedFort", type: "uint128" }] },
  { name: "totalCancelled", mutability: "view", inputs: [], outputs: [{ name: "totalCancelled", type: "uint128" }] },
  { name: "issuanceCount", mutability: "view", inputs: [], outputs: [{ name: "issuanceCount", type: "u64" }] },
  {
    name: "poolInfo",
    mutability: "view",
    inputs: [],
    outputs: [
      {
        name: "info",
        type: "(u64,bytes32,tag40,uint128,uint128,uint128,uint128,uint128,uint128,u64)",
      },
    ],
  },
  {
    name: "getIssuance",
    mutability: "view",
    inputs: [{ name: "id", type: "u64" }],
    outputs: [
      {
        name: "issuance",
        type: "(u8,u8,bytes32,uint128,uint128,uint128,uint128,u64,bool)",
      },
    ],
  },
  {
    name: "getIssuanceDisclosure",
    mutability: "view",
    inputs: [{ name: "id", type: "u64" }],
    outputs: [
      {
        name: "disclosure",
        type: "(string,string,string,string,bytes32)",
      },
    ],
  },
  {
    name: "getIssuanceLpHolding",
    mutability: "view",
    inputs: [
      { name: "id", type: "u64" },
      { name: "lpToken", type: "address" },
    ],
    outputs: [{ name: "holding", type: "(bool,uint256)" }],
  },
  {
    name: "boundTagOf",
    mutability: "view",
    inputs: [{ name: "recipientAddr", type: "address" }],
    outputs: [{ name: "boundTag", type: "tag40" }],
  },
  {
    name: "listIssuances",
    mutability: "view",
    inputs: [
      { name: "offset", type: "u64" },
      { name: "limit", type: "u64" },
    ],
    outputs: [{ name: "packed", type: "bytes" }],
  },
  {
    name: "initWithGenesis",
    mutability: "nonpayable",
    inputs: [{ name: "_genesisHash", type: "bytes32" }],
    outputs: [],
  },
  {
    name: "issueAndWithdraw",
    mutability: "nonpayable",
    inputs: [
      { name: "kind", type: "u8" },
      { name: "venue", type: "string" },
      { name: "recipientName", type: "string" },
      { name: "reason", type: "string" },
      { name: "rationaleUrl", type: "string" },
      { name: "rationaleHash", type: "bytes32" },
      { name: "amount", type: "uint128" },
      { name: "sealedEnvelope", type: "bytes" },
    ],
    outputs: [{ name: "issuanceId", type: "u64" }],
  },
  {
    name: "issueToRecipient",
    mutability: "nonpayable",
    inputs: [
      { name: "kind", type: "u8" },
      { name: "venue", type: "string" },
      { name: "destKind", type: "u8" },
      { name: "destId", type: "bytes32" },
      { name: "recipientName", type: "string" },
      { name: "reason", type: "string" },
      { name: "rationaleUrl", type: "string" },
      { name: "rationaleHash", type: "bytes32" },
      { name: "amount", type: "uint128" },
    ],
    outputs: [{ name: "issuanceId", type: "u64" }],
  },
  {
    name: "cancelUnclaimedIssuance",
    mutability: "nonpayable",
    inputs: [{ name: "id", type: "u64" }],
    outputs: [{ name: "returnedToAvailable", type: "uint128" }],
  },
  {
    name: "bindRecipientWallet",
    mutability: "nonpayable",
    inputs: [
      { name: "recipientAddr", type: "address" },
      { name: "pk", type: "bytes" },
      { name: "sig", type: "bytes" },
    ],
    outputs: [],
  },
  {
    name: "claimIssuance",
    mutability: "nonpayable",
    inputs: [
      { name: "id", type: "u64" },
      { name: "amount", type: "uint128" },
      { name: "sealedEnvelope", type: "bytes" },
    ],
    outputs: [{ name: "claimed", type: "uint128" }],
  },
  {
    name: "bindAndClaimIssuance",
    mutability: "nonpayable",
    inputs: [
      { name: "id", type: "u64" },
      { name: "pk", type: "bytes" },
      { name: "sig", type: "bytes" },
      { name: "amount", type: "uint128" },
      { name: "sealedEnvelope", type: "bytes" },
    ],
    outputs: [{ name: "claimed", type: "uint128" }],
  },
  {
    name: "returnFort",
    mutability: "payable",
    inputs: [{ name: "issuanceId", type: "u64" }],
    outputs: [{ name: "accepted", type: "uint128" }],
  },
  {
    name: "registerIssuanceLpToken",
    mutability: "nonpayable",
    inputs: [
      { name: "issuanceId", type: "u64" },
      { name: "lpToken", type: "address" },
    ],
    outputs: [],
  },
  {
    name: "returnLpTokens",
    mutability: "nonpayable",
    inputs: [
      { name: "issuanceId", type: "u64" },
      { name: "lpToken", type: "address" },
    ],
    outputs: [{ name: "delta", type: "uint256" }],
  },
  {
    name: "redeemLpPosition",
    mutability: "nonpayable",
    inputs: [
      { name: "issuanceId", type: "u64" },
      { name: "lpToken", type: "address" },
      { name: "router", type: "address" },
      { name: "redeemCalldata", type: "bytes" },
    ],
    outputs: [{ name: "fortReturned", type: "uint128" }],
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

    // FORTSCAN-006: Align with solid-app validator - reject conflicting `kind` (forc ABI) vs `type` (Solidity ABI)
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
    else if (id === "FIP119") addAll(FIP119_LIQUIDITY_POOL_ABI);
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
  // FortitudeLiquidityPool (FIP-119, v0.9.5) selectors
  "chainId()",
  "genesisHash()",
  "issuer()",
  "totalDisbursed()",
  "totalReserved()",
  "totalReturnedFort()",
  "totalCancelled()",
  "issuanceCount()",
  "issueAndWithdraw(u8,string,string,string,string,bytes32,uint128,bytes)",
  "issueToRecipient(u8,string,u8,bytes32,string,string,string,bytes32,uint128)",
  "cancelUnclaimedIssuance(u64)",
  "bindRecipientWallet(address,bytes,bytes)",
  "claimIssuance(u64,uint128,bytes)",
  "bindAndClaimIssuance(u64,bytes,bytes,uint128,bytes)",
  "returnFort(u64)",
  "registerIssuanceLpToken(u64,address)",
  "returnLpTokens(u64,address)",
  "redeemLpPosition(u64,address,address,bytes)",
  "availableFort()",
  "getIssuance(u64)",
  "getIssuanceDisclosure(u64)",
  "getIssuanceLpHolding(u64,address)",
  "listIssuances(u64,u64)",
  // FortitudeGrantsDAO v0.9.5 hardened governance selectors (all 104 non-constructor ABI entries)
  "grantAuthority()",
  "bootstrapMode()",
  "bootstrapSunsetMs()",
  "votingPeriodMs()",
  "timelockMs()",
  "quorumBps()",
  "approvalBps()",
  "poolAvailable(u8)",
  "participantCount()",
  "tagByDisplayAddr(bytes32)",
  "proposalCount()",
  "bootstrapActionCount()",
  "bondEscrow()",
  "aliasRegistry()",
  "initProxyCore(u64,u64,u64,u16,u16)",
  "initWithGenesis(u64,bytes32,u64,u64,u16,u16)",
  "totalActiveVotingPower()",
  "fundPool(u8)",
  "scheduleBootstrapAction(u8,u64,tag40,uint128,u64,u64,bytes32,string,string,string,bytes32)",
  "authorityAwardGrant(u64,string,string,string,bytes32)",
  "revokeGrant(u64,bool,string,string,string,bytes32)",
  "setReputation(tag40,u16,u64,u16,string,string,string,bytes32)",
  "slashValidatorStanding(tag40,string,string,string,bytes32)",
  "setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)",
  "setGovernanceParams(u64,u64,u16,u16,string,string,string,bytes32)",
  "scheduleSetModerator(tag40,string,string,string,bytes32)",
  "scheduleUnblacklist(tag40,bytes32,string,string,string,bytes32)",
  "scheduleTransferGrantAuthority(tag40,string,string,string,bytes32)",
  "scheduleBridgePool4ToL1(bytes32,bytes32,bytes,bytes,string,string,string,bytes32)",
  "recordSponsoredUsage(bytes32,uint128,string,string,string,bytes32)",
  "scheduleSetAliasRegistry(address,string,string,string,bytes32)",
  "transferGrantAuthority(tag40)",
  "acceptGrantAuthority(u64)",
  "advanceBootstrapSnapshot(u64,u64)",
  "executeBootstrapAction(u64)",
  "cancelBootstrapAction(u64)",
  "authorityVetoBootstrapAction(u64,string)",
  "expireBootstrapAction(u64)",
  "publicVetoBootstrapAction(u64)",
  "authorityVetoProposal(u64,string)",
  "enablePermissionlessDaoMode()",
  "renounceGrantAuthority()",
  "registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)",
  "linkDisplayAddress(bytes32,bytes,bytes)",
  "linkAlias(bytes32,bytes,bytes)",
  "updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)",
  "syncDecayedReputation(tag40)",
  "refreshMyActivity()",
  "proposeGovAction(u8,tag40,u16,u64,u16)",
  "govUpdateReputation(u64)",
  "isModerator(tag40)",
  "moderatorExpiry(tag40)",
  "setModerator(tag40,bool)",
  "setProposalBlacklist(tag40,bool)",
  "setDisplayAddrProposalBlacklist(bytes32,bool)",
  "isProposalBlacklisted(tag40)",
  "effectiveVotingPower(tag40)",
  "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
  "castVote(u64,u8)",
  "advanceProposalSnapshot(u64,u64)",
  "advanceProposalTally(u64,u64)",
  "queueProposal(u64)",
  "vetoProposal(u64)",
  "finalizeAndAward(u64)",
  "expireProposal(u64)",
  "isProposalExpired(u64)",
  "requiredChallengeBond(u64)",
  "approveMilestone(u64)",
  "advanceMilestoneSnapshot(u64,u64)",
  "challengeMilestone(u64)",
  "finalizeMilestone(u64)",
  "claimChallengeBondRefund(u64,u8,bytes)",
  "claimableGrant(u64)",
  "claimGrantVested(u64,uint128,bytes)",
  "grantClawbackDeadline(u64)",
  "reclaimExpiredGrant(u64)",
  "voteRevokeGrant(u64,bool)",
  "bridgePool4ToL1(bytes32,bytes32,bytes,bytes)",
  "reclaimExpiredSponsorship(bytes32)",
  "participantAt(u64)",
  "getParticipant(tag40)",
  "getProposal(u64)",
  "getProposalVesting(u64)",
  "getProposalVotes(u64)",
  "getProposalTally(u64)",
  "getGrantStatus(u64)",
  "getBootstrapAction(u64)",
  "getBootstrapActionDisclosure(u64)",
  "getCustodyAccounting()",
  "getMilestoneBondState(u64,u8,tag40)",
  "getApplicantAllocation180d(tag40)",
  "getPoolAccounting(u8)",
  "getSponsoredContract(bytes32)",
  "getProposalSponsorship(u64)",
  "sponsorIdGrant(bytes32)",
  "bootstrapRetired()",
  "authorityRegistry()",
  "bugBountyProxy()",
  "initAuthorityConfig(address,address)",
  "currentGrantAuthority()",
  "recoveryCancelBootstrapAction(u64,string,bytes,bytes)",
  "proposeBountyTopUp(u8,uint128,u8)",
  "submitProposalWithSplit(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128,address,u16,bytes)",
  "getProposalContractSplit(u64)",
  "proxiableUUID()",
  "implementation()",
  "pendingImplementation()",
  "pendingUpgradeCodeHash(u64)",
  "isFrozen()",
  // GrexieAuthorityRegistry (v0.9.5 / FIP-120) selectors (all 44 non-constructor ABI entries)
  "initialized()",
  "recoveryThreshold()",
  "recoveryKeyCount()",
  "globalEpoch()",
  "recoverySetEpoch()",
  "proposalNonce()",
  "activeUpgradeProposalId()",
  "defaultOpRaw()",
  "recoveryTagsInitialized()",
  "recoveryTagThreshold()",
  "recoveryEmergencyThreshold()",
  "recoveryTagCount()",
  "initGenesis(u64,bytes,bytes,u8,bytes)",
  "initRecoveryTags(u8,u8,bytes)",
  "authorityOf(bytes40)",
  "isOperational(bytes40,bytes40)",
  "isRecovery(bytes40,bytes40)",
  "recoveryTagConfig()",
  "recoveryTagAt(u8)",
  "proposalApprovalStatus(u64)",
  "authorityEpochOf(bytes40)",
  "devTreasuryDestination()",
  "verifyRecoverySignatures(bytes32,bytes,bytes,bool)",
  "recoveryConfig()",
  "recoveryKeyAt(u8)",
  "proposeAuthorityChange(u8,address,bytes40,bytes,u8,string,bytes,bytes)",
  "proposeEmergencyRotation(u8,address,bytes40,bytes,string,bytes,bytes)",
  "executeAuthorityChange(u64)",
  "cancelAuthorityChange(u64,string,bytes,bytes)",
  "verifyAndRecordRecoveryCancel(bytes32,bytes,bytes)",
  "proposeAuthorityChangeByTag(u8,address,bytes40,bytes,u8,u8,string)",
  "proposeEmergencyRotationByTag(u8,address,bytes40,bytes,string)",
  "approveAuthorityChangeByTag(u64)",
  "cancelAuthorityChangeByTag(u64,string)",
  "authorizeExternalCancelByTag(address,bytes32)",
  "consumeExternalCancelByTag(bytes32)",
  // FortitudeBugBountyPayout (FIP-120, v0.9.5) selectors (all 86 non-constructor ABI entries)
  "genesisMs()",
  "daoProxy()",
  "preMainnetBalance()",
  "postMainnetBalance()",
  "preMainnetReserved()",
  "postMainnetReserved()",
  "totalPaid()",
  "totalVestingCredited()",
  "totalTopUps()",
  "backendPubKey()",
  "rewardTableVersion()",
  "preMainnetImportFinalized()",
  "preMainnetRolledOver()",
  "preMainnetTotalReports()",
  "preMainnetImportNonce()",
  "preMainnetAnchorCount()",
  "preMainnetAnchoredReports()",
  "resolvedPreMainnetReports()",
  "preMainnetManifestUrl()",
  "preMainnetManifestHash()",
  "postMainnetAnchorNonce()",
  "postMainnetAnchorCount()",
  "postMainnetAnchoredReports()",
  "pendingRewardTableActive()",
  "pendingRewardTableEta()",
  "pendingUpgradeActive()",
  "pendingUpgradeImpl()",
  "pendingUpgradeCodeHash()",
  "pendingUpgradeEta()",
  "pendingUpgradeLayoutVersion()",
  "pendingBackendKeyActive()",
  "pendingBackendKeyEta()",
  "payoutCount()",
  "nextBatchNonce()",
  "tipCount()",
  "nextTipBatchNonce()",
  "initProxyCore(u64,address,address,u64,uint128,uint128,bytes)",
  "topUpPostMainnet()",
  "topUpFromDao(u8)",
  "syncBountyVesting()",
  "importPreMainnetAnchors(bytes,bytes)",
  "finalizePreMainnetImport(u32,string,bytes32,bytes)",
  "anchorReports(bytes32,u32,bytes)",
  "amendPayee(bytes32,bytes32,u64,bytes,bytes)",
  "schedulePayout(bytes32,bytes32,bytes32[],u64,bool,u8,uint128,bytes32,bytes32,bytes32,bytes32,bytes)",
  "withdrawPending(u64,bytes)",
  "expirePendingPayout(u64)",
  "authorizeBatch(bytes,u64,bytes)",
  "cancelPayout(u64,string,u8,bytes,bytes)",
  "publishPayout(u64,string,string,string,bytes32,u8,string,bytes,bytes32,bytes32,bytes32,bytes32,bytes32,bytes)",
  "claimPayout(u64,bytes,bytes)",
  "registerReportOpening(bytes32,bool,bytes32,bytes32,bytes32,bytes32)",
  "scheduleTip(bytes32,bytes32[],u64,bytes32,bytes32,u8,uint128,u64,string,string,string,bytes32,bytes)",
  "withdrawPendingTip(u64,bytes)",
  "expirePendingTip(u64)",
  "authorizeTipBatch(bytes,u64,bytes)",
  "cancelTip(u64,string,u8,bytes,bytes)",
  "claimTip(u64,bytes,bytes)",
  "scheduleRewardTable(bytes)",
  "revokeRewardTable(string,bytes,bytes)",
  "executeRewardTable()",
  "scheduleUpgrade(address,string,string,string,u32)",
  "revokeUpgrade(string,bytes,bytes)",
  "executeUpgrade()",
  "scheduleBackendKeyRotation(bytes)",
  "cancelBackendKeyRotation(string,bytes,bytes)",
  "executeBackendKeyRotation()",
  "closePreMainnetReport(bytes32,u8,bytes)",
  "rolloverPreMainnet()",
  "bucketBalances()",
  "getRewardBand(u64,bool,u8)",
  "getAnchor(bytes32)",
  "getAnchorBlockTsa(bytes32)",
  "latestPayeeAmendment(bytes32,bytes32)",
  "getPayout(u64)",
  "getPayoutDisclosure(u64)",
  "isReportPaid(bytes32)",
  "getTip(u64)",
  "getTipDisclosure(u64)",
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

// --- Typed Contract Event Decoding (FIP-119 Liquidity Pool & FIP-116 Grants DAO v0.9.5) ---

export function formatLiquidityKind(kind: number): string {
  switch (kind) {
    case 1:
      return "Market Maker Loan";
    case 2:
      return "Exchange Liquidity";
    case 3:
      return "DEX Liquidity";
    case 4:
      return "Bridge / Other Liquidity";
    default:
      return `Kind #${kind}`;
  }
}

export function formatLiquidityDestKind(destKind: number): string {
  switch (destKind) {
    case 0:
      return "Recipient Address (fort1...)";
    case 1:
      return "Recipient Tag (tag40)";
    case 2:
      return "Direct Issuer Withdrawal";
    default:
      return `DestKind #${destKind}`;
  }
}

export function formatBootstrapActionKind(kind: number): string {
  switch (kind) {
    case 1:
      return "Award Grant";
    case 2:
      return "Revoke Grant";
    case 3:
      return "Set Reputation";
    case 4:
      return "Set Pool Quarterly Cap";
    case 5:
      return "Set Governance Params";
    case 6:
      return "Add Moderator";
    case 7:
      return "Unblacklist Participant";
    case 8:
      return "Transfer Grant Authority";
    case 9:
      return "Bridge Pool 4 to L1";
    case 10:
      return "Record Pool 4 Usage";
    case 11:
      return "Set Alias Registry";
    default:
      return `Action Kind #${kind}`;
  }
}

export function formatBountySeverity(severity: number): string {
  switch (severity) {
    case 1:
      return "Informational";
    case 2:
      return "Low";
    case 3:
      return "Medium";
    case 4:
      return "High";
    case 5:
      return "Critical";
    default:
      return `Severity #${severity}`;
  }
}

export function formatBountyBucket(bucket: number): string {
  switch (bucket) {
    case 0:
      return "Pre-Mainnet";
    case 1:
      return "Post-Mainnet";
    default:
      return `Bucket #${bucket}`;
  }
}

export function formatBountyPayoutState(state: number): string {
  switch (state) {
    case 1:
      return "Pending";
    case 2:
      return "Queued";
    case 3:
      return "Claimed";
    case 4:
      return "Cancelled";
    case 5:
      return "Expired";
    default:
      return `State #${state}`;
  }
}

export function formatAuthorityProposalKind(kind: number): string {
  switch (kind) {
    case 1:
      return "Set Operational Key";
    case 2:
      return "Remove Operational Key";
    case 3:
      return "Set Default Operational Key";
    case 4:
      return "Set Dev Treasury Destination";
    case 5:
      return "Rotate ML-DSA-65 Recovery Set";
    case 6:
      return "Upgrade Authority Registry";
    case 7:
      return "Emergency Rotate Operational Key";
    case 8:
      return "Emergency Rotate Dev Destination";
    case 9:
      return "Rotate Recovery tag40 Multisig";
    default:
      return `Proposal Kind #${kind}`;
  }
}

export function formatAuthorityProposalState(state: number): string {
  switch (state) {
    case 1:
      return "Pending Timelock";
    case 2:
      return "Executed";
    case 3:
      return "Cancelled";
    case 4:
      return "Awaiting Quorum";
    default:
      return `State #${state}`;
  }
}

export type EventFieldWireType =
  | "u8"
  | "u16"
  | "u32"
  | "u64"
  | "bool"
  | "uint128"
  | "uint256"
  | "address"
  | "bytes32"
  | "tag40"
  | "string"
  | "bytes";

export type EventFieldSemantic =
  | "plain"
  | "fort"
  | "timestamp_ms"
  | "address"
  | "asset_or_fort"
  | "tag40"
  | "bytes32"
  | "rationale_url"
  | "liquidity_kind"
  | "liquidity_dest_kind"
  | "bootstrap_kind"
  | "bounty_severity"
  | "bounty_bucket"
  | "authority_proposal_kind";

export interface EventFieldSchema {
  name: string;
  type: EventFieldWireType;
  semantic?: EventFieldSemantic;
}

export interface DecodedEventField {
  name: string;
  type: EventFieldWireType;
  semantic: EventFieldSemantic;
  rawValue: string;
  displayValue: string;
  isZeroAddress?: boolean;
}

export interface DecodedEventRecord {
  eventName: string;
  fields: DecodedEventField[];
}

/**
 * Known typed event schemas matching `FortitudeLiquidityPool.for` and `FortitudeGrantsDAO.for`
 * (`v0.9.5` / Protocol V18). `forc` `Stmt::Emit` encodes scalars <= 64 bits as 8-byte LE slots,
 * `uint128` as 16-byte LE, `uint256` as 32-byte LE, `address`/`bytes32` as 32 bytes, `tag40` as
 * 40 bytes, and `string`/`bytes` as `u16_le(len) || data`.
 */
export const KNOWN_EVENT_SCHEMAS: Record<string, readonly EventFieldSchema[]> = {
  // --- FIP-119 FortitudeLiquidityPool events ---
  LiquidityIssued: [
    { name: "issuanceId", type: "u64" },
    { name: "kind", type: "u8", semantic: "liquidity_kind" },
    { name: "destKind", type: "u8", semantic: "liquidity_dest_kind" },
    { name: "destId", type: "bytes32", semantic: "bytes32" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "rationaleHash", type: "bytes32", semantic: "bytes32" },
    { name: "venue", type: "string" },
    { name: "recipientName", type: "string" },
    { name: "reason", type: "string" },
    { name: "rationaleUrl", type: "string", semantic: "rationale_url" },
  ],
  IssuanceClaimed: [
    { name: "issuanceId", type: "u64" },
    { name: "callerTag", type: "tag40", semantic: "tag40" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "totalClaimed", type: "uint128", semantic: "fort" },
  ],
  IssuanceCancelled: [
    { name: "issuanceId", type: "u64" },
    { name: "returnedToAvailable", type: "uint128", semantic: "fort" },
  ],
  RecipientBound: [
    { name: "recipientAddr", type: "address", semantic: "address" },
    { name: "callerTag", type: "tag40", semantic: "tag40" },
  ],
  LiquidityReturned: [
    { name: "issuanceId", type: "u64" },
    { name: "asset", type: "address", semantic: "asset_or_fort" },
    { name: "amount", type: "uint256" },
  ],
  IssuanceLpTokenRegistered: [
    { name: "issuanceId", type: "u64" },
    { name: "lpToken", type: "address", semantic: "address" },
  ],
  LpPositionRedeemed: [
    { name: "issuanceId", type: "u64" },
    { name: "lpToken", type: "address", semantic: "address" },
    { name: "router", type: "address", semantic: "address" },
    { name: "lpSpent", type: "uint256" },
    { name: "fortReturned", type: "uint128", semantic: "fort" },
  ],

  // --- FIP-116 FortitudeGrantsDAO v0.9.5 events ---
  Upgraded: [{ name: "implementation", type: "bytes32", semantic: "bytes32" }],
  ImplementationFrozen: [{ name: "implementation", type: "bytes32", semantic: "bytes32" }],
  DaoUpgradeScheduled: [
    { name: "proposalId", type: "u64" },
    { name: "currentImpl", type: "bytes32", semantic: "bytes32" },
    { name: "newImpl", type: "bytes32", semantic: "bytes32" },
    { name: "newCodeHash", type: "bytes32", semantic: "bytes32" },
    { name: "scheduledAt", type: "u64", semantic: "timestamp_ms" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
  ],
  DaoFreezeScheduled: [
    { name: "proposalId", type: "u64" },
    { name: "currentImpl", type: "bytes32", semantic: "bytes32" },
    { name: "currentCodeHash", type: "bytes32", semantic: "bytes32" },
    { name: "scheduledAt", type: "u64", semantic: "timestamp_ms" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
  ],
  DaoUpgradeCancelled: [
    { name: "proposalId", type: "u64" },
    { name: "reason", type: "string" },
  ],
  BootstrapActionScheduled: [
    { name: "actionId", type: "u64" },
    { name: "kind", type: "u8", semantic: "bootstrap_kind" },
    { name: "targetId", type: "u64" },
    { name: "targetTag", type: "tag40", semantic: "tag40" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "targetName", type: "string" },
    { name: "reason", type: "string" },
    { name: "rationaleUrl", type: "string", semantic: "rationale_url" },
    { name: "rationaleHash", type: "bytes32", semantic: "bytes32" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
    { name: "expiresAt", type: "u64", semantic: "timestamp_ms" },
  ],
  BootstrapActionExecuted: [
    { name: "actionId", type: "u64" },
    { name: "kind", type: "u8", semantic: "bootstrap_kind" },
    { name: "targetId", type: "u64" },
    { name: "targetTag", type: "tag40", semantic: "tag40" },
  ],
  BootstrapActionCancelled: [
    { name: "actionId", type: "u64" },
    { name: "reason", type: "string" },
  ],
  BootstrapActionVetoed: [
    { name: "actionId", type: "u64" },
    { name: "vetoWeight", type: "u64" },
    { name: "snapshotPower", type: "u64" },
  ],
  AuthorityVetoed: [
    { name: "proposalId", type: "u64" },
    { name: "reason", type: "string" },
  ],
  BootstrapEnded: [
    { name: "endedAt", type: "u64", semantic: "timestamp_ms" },
    { name: "caller", type: "tag40", semantic: "tag40" },
  ],
  DelayedExecutionVetoWindowOpened: [
    { name: "proposalId", type: "u64" },
    { name: "renewedVetoEndsAt", type: "u64", semantic: "timestamp_ms" },
  ],
  ProposalExpired: [{ name: "proposalId", type: "u64" }],
  GrantEscrowReclaimed: [
    { name: "grantId", type: "u64" },
    { name: "returnedAmount", type: "uint128", semantic: "fort" },
    { name: "preservedClaimable", type: "uint128", semantic: "fort" },
  ],
  MilestoneChallenged: [
    { name: "grantId", type: "u64" },
    { name: "milestoneIdx", type: "u8" },
    { name: "cycle", type: "u8" },
    { name: "challenger", type: "tag40", semantic: "tag40" },
    { name: "weight", type: "u64" },
    { name: "bond", type: "uint128", semantic: "fort" },
    { name: "cumulativeWeight", type: "u64" },
    { name: "snapshotPower", type: "u64" },
  ],
  MilestoneReopened: [
    { name: "grantId", type: "u64" },
    { name: "milestoneIdx", type: "u8" },
  ],
  MilestoneDisputeOpened: [
    { name: "grantId", type: "u64" },
    { name: "milestoneIdx", type: "u8" },
    { name: "disputeProposalId", type: "u64" },
  ],
  MilestoneDisputeClosed: [
    { name: "grantId", type: "u64" },
    { name: "milestoneIdx", type: "u8" },
    { name: "returnedEscrow", type: "uint128", semantic: "fort" },
    { name: "preservedClaimable", type: "uint128", semantic: "fort" },
  ],
  ChallengeBondsSlashed: [
    { name: "grantId", type: "u64" },
    { name: "milestoneIdx", type: "u8" },
    { name: "poolId", type: "u8" },
    { name: "amount", type: "uint128", semantic: "fort" },
  ],
  ChallengeBondsRefundable: [
    { name: "grantId", type: "u64" },
    { name: "milestoneIdx", type: "u8" },
    { name: "totalAmount", type: "uint128", semantic: "fort" },
  ],
  ChallengeBondRefunded: [
    { name: "grantId", type: "u64" },
    { name: "milestoneIdx", type: "u8" },
    { name: "challenger", type: "tag40", semantic: "tag40" },
    { name: "amount", type: "uint128", semantic: "fort" },
  ],

  // --- FIP-101 GrexieVestingPool (Advisory / Investor Pool) events ---
  BeneficiaryAdded: [
    { name: "grantId", type: "u64" },
    { name: "idKind", type: "u8", semantic: "liquidity_dest_kind" },
    { name: "beneficiaryId", type: "bytes32", semantic: "bytes32" },
    { name: "allocation", type: "uint128", semantic: "fort" },
    { name: "startMs", type: "u64", semantic: "timestamp_ms" },
  ],
  BeneficiaryRemoved: [
    { name: "grantId", type: "u64" },
    { name: "frozenVested", type: "uint128", semantic: "fort" },
    { name: "returnedUnvested", type: "uint128", semantic: "fort" },
    { name: "removedAtMs", type: "u64", semantic: "timestamp_ms" },
  ],
  BeneficiaryBound: [
    { name: "beneficiaryAddr", type: "address", semantic: "address" },
    { name: "callerTag", type: "tag40", semantic: "tag40" },
  ],
  VestedClaimed: [
    { name: "grantId", type: "u64" },
    { name: "callerTag", type: "tag40", semantic: "tag40" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "totalGrantClaimed", type: "uint128", semantic: "fort" },
  ],
  AdminTransferStarted: [
    { name: "currentAdmin", type: "tag40", semantic: "tag40" },
    { name: "pendingAdmin", type: "tag40", semantic: "tag40" },
  ],
  AdminTransferred: [
    { name: "previousAdmin", type: "tag40", semantic: "tag40" },
    { name: "newAdmin", type: "tag40", semantic: "tag40" },
  ],

  // --- FIP-116 FortitudeGrantsDAO v0.9.5 FIP-120 integration events ---
  DaoBountyTopUpExecuted: [
    { name: "proposalId", type: "u64" },
    { name: "poolId", type: "u8" },
    { name: "bucket", type: "u8", semantic: "bounty_bucket" },
    { name: "amount", type: "uint128", semantic: "fort" },
  ],
  GrantClaimedSplit: [
    { name: "grantId", type: "u64" },
    { name: "contractRecipient", type: "address", semantic: "address" },
    { name: "contractShareBps", type: "u16" },
    { name: "walletAmount", type: "uint128", semantic: "fort" },
    { name: "contractAmount", type: "uint128", semantic: "fort" },
  ],

  // --- FIP-120 GrexieAuthorityRegistry events ---
  AuthorityChangeProposed: [
    { name: "proposalId", type: "u64" },
    { name: "kind", type: "u8", semantic: "authority_proposal_kind" },
    { name: "targetContract", type: "address", semantic: "address" },
    { name: "newRaw", type: "bytes32", semantic: "bytes32" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
    { name: "emergency", type: "bool" },
    { name: "reason", type: "string" },
  ],
  AuthorityChangeApproved: [
    { name: "proposalId", type: "u64" },
    { name: "signerIdx", type: "u8" },
    { name: "approvalCount", type: "u8" },
    { name: "requiredApprovals", type: "u8" },
  ],
  AuthorityChangeQuorumReached: [
    { name: "proposalId", type: "u64" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
  ],
  AuthorityChangeCancelVoted: [
    { name: "proposalId", type: "u64" },
    { name: "signerIdx", type: "u8" },
    { name: "cancelCount", type: "u8" },
    { name: "requiredCancels", type: "u8" },
  ],
  AuthorityChangeCancelled: [
    { name: "proposalId", type: "u64" },
    { name: "reason", type: "string" },
  ],
  AuthorityChangeExecuted: [
    { name: "proposalId", type: "u64" },
    { name: "kind", type: "u8", semantic: "authority_proposal_kind" },
    { name: "targetContract", type: "address", semantic: "address" },
    { name: "newRaw", type: "bytes32", semantic: "bytes32" },
    { name: "newEpoch", type: "u64" },
  ],
  RecoveryExternalCancelAuthorized: [
    { name: "consumerContract", type: "address", semantic: "address" },
    { name: "actionDigest", type: "bytes32", semantic: "bytes32" },
  ],
  ExternalCancelAuthorizedByTag: [
    { name: "consumerContract", type: "address", semantic: "address" },
    { name: "actionDigest", type: "bytes32", semantic: "bytes32" },
    { name: "signerIdx", type: "u8" },
  ],

  // --- FIP-120 FortitudeBugBountyPayout events (all 28) ---
  BountyToppedUp: [
    { name: "caller", type: "address", semantic: "address" },
    { name: "bucket", type: "u8", semantic: "bounty_bucket" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "fromDao", type: "bool" },
  ],
  BountyVestingSynced: [{ name: "credited", type: "uint128", semantic: "fort" }],
  BountyTipPending: [
    { name: "tipId", type: "u64" },
    { name: "reportCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "recipientCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "bucket", type: "u8", semantic: "bounty_bucket" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "expiresAt", type: "u64", semantic: "timestamp_ms" },
    { name: "recipientName", type: "string" },
    { name: "reason", type: "string" },
    { name: "rationaleUrl", type: "string", semantic: "rationale_url" },
    { name: "rationaleHash", type: "bytes32", semantic: "bytes32" },
  ],
  BountyTipQueued: [
    { name: "tipId", type: "u64" },
    { name: "recipientCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
    { name: "batchNonce", type: "u64" },
  ],
  BountyTipCancelled: [
    { name: "tipId", type: "u64" },
    { name: "reason", type: "string" },
  ],
  BountyTipExpired: [{ name: "tipId", type: "u64" }],
  BountyTipClaimed: [
    { name: "tipId", type: "u64" },
    { name: "recipientCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "bucket", type: "u8", semantic: "bounty_bucket" },
    { name: "amount", type: "uint128", semantic: "fort" },
  ],
  PreMainnetAnchorImported: [
    { name: "root", type: "bytes32", semantic: "bytes32" },
    { name: "timestampMs", type: "u64", semantic: "timestamp_ms" },
    { name: "count", type: "u32" },
    { name: "blocktsaSha3", type: "bytes32", semantic: "bytes32" },
    { name: "awardCommitment", type: "bytes32", semantic: "bytes32" },
  ],
  PreMainnetImportFinalized: [
    { name: "totalReports", type: "u32" },
    { name: "manifestUrl", type: "string", semantic: "rationale_url" },
    { name: "manifestHash", type: "bytes32", semantic: "bytes32" },
  ],
  ReportsAnchored: [
    { name: "root", type: "bytes32", semantic: "bytes32" },
    { name: "count", type: "u32" },
    { name: "timestampMs", type: "u64", semantic: "timestamp_ms" },
    { name: "rewardTableVersion", type: "u64" },
  ],
  PayeeAmended: [
    { name: "reportCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "amendmentKeyHash", type: "bytes32", semantic: "bytes32" },
    { name: "newPayeeCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "seq", type: "u64" },
  ],
  PayoutPending: [
    { name: "payoutId", type: "u64" },
    { name: "anchorRoot", type: "bytes32", semantic: "bytes32" },
    { name: "reportCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "isPreMainnet", type: "bool" },
    { name: "severity", type: "u8", semantic: "bounty_severity" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "payeeCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "expiresAt", type: "u64", semantic: "timestamp_ms" },
  ],
  PayoutQueued: [
    { name: "payoutId", type: "u64" },
    { name: "reportCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
    { name: "batchNonce", type: "u64" },
  ],
  PayoutCancelled: [
    { name: "payoutId", type: "u64" },
    { name: "reason", type: "string" },
  ],
  PayoutExpired: [{ name: "payoutId", type: "u64" }],
  BountyPublished: [
    { name: "payoutId", type: "u64" },
    { name: "reportCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "severity", type: "u8", semantic: "bounty_severity" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "recipientName", type: "string" },
    { name: "reason", type: "string" },
    { name: "rationaleUrl", type: "string", semantic: "rationale_url" },
    { name: "rationaleHash", type: "bytes32", semantic: "bytes32" },
    { name: "fixReference", type: "string" },
  ],
  PayoutClaimed: [
    { name: "payoutId", type: "u64" },
    { name: "reportCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "amount", type: "uint128", semantic: "fort" },
    { name: "isPreMainnet", type: "bool" },
  ],
  BountyRewardTableScheduled: [
    { name: "nextVersion", type: "u64" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
    { name: "bandsHash", type: "bytes32", semantic: "bytes32" },
  ],
  BountyRewardTableRevoked: [
    { name: "targetVersion", type: "u64" },
    { name: "reason", type: "string" },
  ],
  BountyRewardTableActivated: [{ name: "version", type: "u64" }],
  BountyUpgradeScheduled: [
    { name: "newImpl", type: "address", semantic: "address" },
    { name: "codeHash", type: "bytes32", semantic: "bytes32" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
    { name: "layoutVersion", type: "u32" },
    { name: "sourceUrl", type: "string", semantic: "rationale_url" },
    { name: "summary", type: "string" },
    { name: "auditUrl", type: "string", semantic: "rationale_url" },
  ],
  BountyUpgradeRevoked: [
    { name: "newImpl", type: "address", semantic: "address" },
    { name: "reason", type: "string" },
  ],
  BountyUpgraded: [
    { name: "newImpl", type: "address", semantic: "address" },
    { name: "codeHash", type: "bytes32", semantic: "bytes32" },
    { name: "layoutVersion", type: "u32" },
  ],
  BackendKeyRotationScheduled: [
    { name: "newKeyHash", type: "bytes32", semantic: "bytes32" },
    { name: "executeAfter", type: "u64", semantic: "timestamp_ms" },
  ],
  BackendKeyRotationCancelled: [{ name: "reason", type: "string" }],
  BackendKeyRotated: [{ name: "newKeyHash", type: "bytes32", semantic: "bytes32" }],
  PreMainnetReportClosed: [
    { name: "reportCommitment", type: "bytes32", semantic: "bytes32" },
    { name: "resolutionKind", type: "u8" },
    { name: "totalResolved", type: "u64" },
  ],
  BountyPreMainnetRollover: [
    { name: "movedToPostMainnet", type: "uint128", semantic: "fort" },
    { name: "preservedReserved", type: "uint128", semantic: "fort" },
    { name: "timestampMs", type: "u64", semantic: "timestamp_ms" },
  ],
};

function readEventU64Le(bytes: Uint8Array, offset: number): bigint {
  if (offset + 8 > bytes.length) throw new Error("Truncated 8-byte event scalar");
  let v = 0n;
  for (let i = 7; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[offset + i]);
  }
  return v;
}

function formatEventTimestampMs(ms: bigint): string {
  const n = Number(ms);
  if (!Number.isSafeInteger(n) || n <= 0) return ms.toString();
  try {
    return `${new Date(n).toISOString()} (${ms.toString()} ms)`;
  } catch {
    return ms.toString();
  }
}

/**
 * Decodes `forc` typed receipt event arguments (`args_hex` from `DecodedLogRpc`) into structured
 * fields for known FIP-119 `FortitudeLiquidityPool` and FIP-116 `FortitudeGrantsDAO` events.
 * Returns `null` if the event name is unknown or bytes do not match the exact expected schema.
 */
export function decodeKnownEventArgs(
  eventName: string | null | undefined,
  argsHex: string | null | undefined,
  argc?: number | null
): DecodedEventRecord | null {
  if (!eventName || argsHex === null || argsHex === undefined) return null;
  const schema = KNOWN_EVENT_SCHEMAS[eventName];
  if (!schema) return null;
  if (argc !== null && argc !== undefined && argc !== schema.length) return null;

  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(argsHex);
  } catch {
    return null;
  }

  let offset = 0;
  const fields: DecodedEventField[] = [];
  let liquidityReturnedIsNativeFort = false;

  try {
    for (const f of schema) {
      const semantic: EventFieldSemantic = f.semantic ?? "plain";
      let rawValue = "";
      let displayValue = "";
      let isZeroAddress: boolean | undefined;

      if (
        f.type === "u8" ||
        f.type === "u16" ||
        f.type === "u32" ||
        f.type === "u64" ||
        f.type === "bool"
      ) {
        const v = readEventU64Le(bytes, offset);
        offset += 8;
        if (f.type === "bool") {
          rawValue = v !== 0n ? "true" : "false";
          displayValue = rawValue;
        } else {
          rawValue = v.toString();
          if (semantic === "liquidity_kind") {
            displayValue = `${formatLiquidityKind(Number(v))} (${rawValue})`;
          } else if (semantic === "liquidity_dest_kind") {
            displayValue = `${formatLiquidityDestKind(Number(v))} (${rawValue})`;
          } else if (semantic === "bootstrap_kind") {
            displayValue = `${formatBootstrapActionKind(Number(v))} (${rawValue})`;
          } else if (semantic === "bounty_severity") {
            displayValue = `${formatBountySeverity(Number(v))} (${rawValue})`;
          } else if (semantic === "bounty_bucket") {
            displayValue = `${formatBountyBucket(Number(v))} (${rawValue})`;
          } else if (semantic === "authority_proposal_kind") {
            displayValue = `${formatAuthorityProposalKind(Number(v))} (${rawValue})`;
          } else if (semantic === "timestamp_ms") {
            displayValue = formatEventTimestampMs(v);
          } else {
            displayValue = rawValue;
          }
        }
      } else if (f.type === "uint128" || f.type === "uint256") {
        const r = decodeFip4Value(f.type, bytes, offset);
        offset = r.nextOffset;
        rawValue = r.formatted;
        if (
          semantic === "fort" ||
          (eventName === "LiquidityReturned" && f.name === "amount" && liquidityReturnedIsNativeFort)
        ) {
          displayValue = `${formatUnits(rawValue, 18, 4)} FORT (${rawValue})`;
        } else {
          displayValue = rawValue;
        }
      } else if (f.type === "address") {
        if (offset + 32 > bytes.length) throw new Error("Truncated event address");
        const slice = bytes.slice(offset, offset + 32);
        offset += 32;
        const zero = slice.every((b) => b === 0);
        isZeroAddress = zero;
        if (zero) {
          rawValue = "0x" + "00".repeat(32);
          if (semantic === "asset_or_fort") {
            liquidityReturnedIsNativeFort = true;
            displayValue = "Native FORT (address(0))";
          } else {
            displayValue = "address(0)";
          }
        } else {
          const addr = encodeFortAddress(slice);
          rawValue = addr;
          displayValue = addr;
        }
      } else if (f.type === "bytes32") {
        if (offset + 32 > bytes.length) throw new Error("Truncated event bytes32");
        const hex = bytesToHex(bytes.slice(offset, offset + 32), true);
        offset += 32;
        rawValue = hex;
        displayValue = hex;
      } else if (f.type === "tag40") {
        if (offset + 40 > bytes.length) throw new Error("Truncated event tag40");
        const slice = bytes.slice(offset, offset + 40);
        offset += 40;
        const allZero = slice.every((b) => b === 0);
        if (allZero) {
          rawValue = "0x" + "00".repeat(40);
          displayValue = "tag40(0)";
        } else {
          try {
            const b36 = encodeTag40Base36(slice);
            rawValue = b36;
            displayValue = b36;
          } catch {
            const hex = bytesToHex(slice, true);
            rawValue = hex;
            displayValue = hex;
          }
        }
      } else {
        const r = decodeFip4Value(f.type, bytes, offset);
        offset = r.nextOffset;
        rawValue = r.formatted;
        displayValue = r.formatted;
      }

      fields.push({
        name: f.name,
        type: f.type,
        semantic,
        rawValue,
        displayValue,
        ...(isZeroAddress !== undefined ? { isZeroAddress } : {}),
      });
    }
  } catch {
    return null;
  }

  if (offset !== bytes.length) return null;
  return { eventName, fields };
}
