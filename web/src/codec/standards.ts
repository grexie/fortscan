/**
 * Canonical Fortitude FRC-165 Interface IDs, Known FIP-4 4-Byte Method Selectors,
 * and Built-In ABI Presets for Public-Holder & Shielded ZK-STARK Standards.
 */

import { type AbiMethod, fip4SelectorHex } from "./fip4";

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
    interfaceId: "0xb03c3088",
    privacyClass: "public-holders",
    title: "Fungible Token (Contract-Scoped)",
    description: "Public holder balances keyed by contract-scoped tag32.",
  },
  {
    id: "FRC721",
    label: "FRC-721",
    interfaceId: "0x7e275a3a",
    privacyClass: "public-holders",
    title: "Non-Fungible Token (Contract-Scoped)",
    description: "Unique NFT items with public tag32 owners and tokenURI metadata.",
  },
  {
    id: "FRC1155",
    label: "FRC-1155",
    interfaceId: "0x08726523",
    privacyClass: "public-holders",
    title: "Multi-Token Standard (Contract-Scoped)",
    description: "Fungible and non-fungible token IDs tracked per contract-scoped tag32.",
  },
  {
    id: "FRC4626",
    label: "FRC-4626",
    interfaceId: "0x8f78cd9b",
    privacyClass: "public-holders",
    title: "Tokenized Vault (Contract-Scoped)",
    description: "Yield/share vault exposing ERC-4626-style share & asset accounting.",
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
    inputs: [{ name: "owner", type: "tag32" }],
    outputs: [{ name: "balance", type: "uint256" }],
  },
  {
    name: "allowance",
    mutability: "view",
    inputs: [
      { name: "owner", type: "tag32" },
      { name: "spender", type: "tag32" },
    ],
    outputs: [{ name: "remaining", type: "uint256" }],
  },
  {
    name: "transfer",
    mutability: "nonpayable",
    inputs: [
      { name: "to", type: "tag32" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "approve",
    mutability: "nonpayable",
    inputs: [
      { name: "spender", type: "tag32" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "transferFrom",
    mutability: "nonpayable",
    inputs: [
      { name: "from", type: "tag32" },
      { name: "to", type: "tag32" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC721_ABI: AbiMethod[] = [
  { name: "name", mutability: "view", inputs: [], outputs: [{ name: "name", type: "string" }] },
  { name: "symbol", mutability: "view", inputs: [], outputs: [{ name: "symbol", type: "string" }] },
  { name: "totalSupply", mutability: "view", inputs: [], outputs: [{ name: "supply", type: "uint256" }] },
  {
    name: "balanceOf",
    mutability: "view",
    inputs: [{ name: "owner", type: "tag32" }],
    outputs: [{ name: "count", type: "uint256" }],
  },
  {
    name: "ownerOf",
    mutability: "view",
    inputs: [{ name: "tokenId", type: "uint256" }],
    outputs: [{ name: "owner", type: "tag32" }],
  },
  {
    name: "tokenURI",
    mutability: "view",
    inputs: [{ name: "tokenId", type: "uint256" }],
    outputs: [{ name: "uri", type: "string" }],
  },
  {
    name: "transferFrom",
    mutability: "nonpayable",
    inputs: [
      { name: "from", type: "tag32" },
      { name: "to", type: "tag32" },
      { name: "tokenId", type: "uint256" },
    ],
    outputs: [],
  },
];

export const FRC34_ABI: AbiMethod[] = [
  { name: "name", mutability: "view", inputs: [], outputs: [{ name: "name", type: "string" }] },
  { name: "symbol", mutability: "view", inputs: [], outputs: [{ name: "symbol", type: "string" }] },
  { name: "decimals", mutability: "view", inputs: [], outputs: [{ name: "decimals", type: "u8" }] },
  { name: "totalSupply", mutability: "view", inputs: [], outputs: [{ name: "supply", type: "uint256" }] },
  { name: "shieldedRoot", mutability: "view", inputs: [], outputs: [{ name: "root", type: "bytes32" }] },
  { name: "noteCount", mutability: "view", inputs: [], outputs: [{ name: "count", type: "u64" }] },
  {
    name: "isNullifierSpent",
    mutability: "view",
    inputs: [{ name: "nullifier", type: "bytes32" }],
    outputs: [{ name: "spent", type: "bool" }],
  },
  {
    name: "shieldedTransfer",
    mutability: "shielded",
    inputs: [
      { name: "anchorRoot", type: "bytes32" },
      { name: "nullifier", type: "bytes32" },
      { name: "outCommitment0", type: "bytes32" },
      { name: "outCommitment1", type: "bytes32" },
      { name: "encryptedPayload", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
    description: "Private FIP-114 Level 2 shielded transfer proven locally in Honeypot with Fip114L2Air.",
  },
  {
    name: "shieldedBurn",
    mutability: "shielded",
    inputs: [
      { name: "anchorRoot", type: "bytes32" },
      { name: "nullifier", type: "bytes32" },
      { name: "changeCommitment", type: "bytes32" },
      { name: "burnAmount", type: "uint256" },
      { name: "encryptedChange", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC734_ABI: AbiMethod[] = [
  { name: "name", mutability: "view", inputs: [], outputs: [{ name: "name", type: "string" }] },
  { name: "symbol", mutability: "view", inputs: [], outputs: [{ name: "symbol", type: "string" }] },
  { name: "totalSupply", mutability: "view", inputs: [], outputs: [{ name: "supply", type: "uint256" }] },
  { name: "shieldedRoot", mutability: "view", inputs: [], outputs: [{ name: "root", type: "bytes32" }] },
  {
    name: "shieldedTransferNft",
    mutability: "shielded",
    inputs: [
      { name: "anchorRoot", type: "bytes32" },
      { name: "nullifier", type: "bytes32" },
      { name: "newCommitment", type: "bytes32" },
      { name: "encryptedNote", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
];

export const FRC4634_ABI: AbiMethod[] = [
  ...FRC34_ABI,
  { name: "totalAssets", mutability: "view", inputs: [], outputs: [{ name: "assets", type: "uint256" }] },
  {
    name: "shieldedDeposit",
    mutability: "shielded",
    inputs: [
      { name: "assets", type: "uint256" },
      { name: "shareCommitment", type: "bytes32" },
      { name: "encryptedNote", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    name: "shieldedRedeem",
    mutability: "shielded",
    inputs: [
      { name: "anchorRoot", type: "bytes32" },
      { name: "nullifier", type: "bytes32" },
      { name: "changeCommitment", type: "bytes32" },
      { name: "shares", type: "uint256" },
      { name: "encryptedChange", type: "bytes" },
    ],
    outputs: [{ name: "ok", type: "bool" }],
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

export function buildStandardAbi(interfaces: string[], customAbi?: AbiMethod[] | null): AbiMethod[] {
  if (customAbi && customAbi.length > 0) return customAbi;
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
    if (id === "FRC20" || id === "FRC4626") addAll(FRC20_ABI);
    else if (id === "FRC721" || id === "FRC1155") addAll(FRC721_ABI);
    else if (id === "FRC34" || id === "FRC3455" || id === "FRC2634") addAll(FRC34_ABI);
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
  "balanceOf(tag32)",
  "transfer(tag32,uint256)",
  "approve(tag32,uint256)",
  "allowance(tag32,tag32)",
  "transferFrom(tag32,tag32,uint256)",
  "mint(tag32,uint256)",
  "burn(uint256)",
  "ownerOf(uint256)",
  "tokenURI(uint256)",
  "shieldedRoot()",
  "noteCount()",
  "isNullifierSpent(bytes32)",
  "shieldedTransfer(bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedBurn(bytes32,bytes32,bytes32,uint256,bytes,bytes)",
  "shieldedMint(bytes32,uint256,bytes)",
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
