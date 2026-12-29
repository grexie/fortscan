/**
 * Fortitude Network Definitions (Maranaia Testnet 4314 & Mainnet 4134)
 * plus pinned Maranaia v0.8.7 protocol fixtures from specs/FIXTURES.json.
 */

export type ChainId = 4314 | 4134;

export interface NetworkDef {
  chainId: ChainId;
  name: string;
  shortName: string;
  slug: string;
  isTestnet: boolean;
  live: boolean;
  rpcUrl: string;
  wsUrl: string;
  genesisHash: string;
  protocolVersion: number;
  consensusMode: string;
  trustedValidators: readonly string[];
  trustedCommitteeRoots?: readonly string[];
  quorumThreshold: number;
  symbol: string;
  decimals: number;
}

export const NETWORKS: Record<ChainId, NetworkDef> = {
  4314: {
    chainId: 4314,
    name: "Maranaia Testnet",
    shortName: "Maranaia",
    slug: "testnet-maranaia",
    isTestnet: true,
    live: true,
    rpcUrl: "https://rpc.testnet-maranaia.fortitude.grexie.com",
    wsUrl: "wss://rpc.testnet-maranaia.fortitude.grexie.com/ws",
    genesisHash: "79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd",
    protocolVersion: 14,
    consensusMode: "Chained HotStuff BFT",
    trustedValidators: [
      "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
      "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
      "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
      "fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd",
    ],
    trustedCommitteeRoots: [],
    quorumThreshold: 3,
    symbol: "FORT",
    decimals: 18,
  },
  4134: {
    chainId: 4134,
    name: "Fortitude Mainnet",
    shortName: "Mainnet",
    slug: "mainnet",
    isTestnet: false,
    live: false,
    rpcUrl: "https://rpc.mainnet.fortitude.grexie.com",
    wsUrl: "wss://rpc.mainnet.fortitude.grexie.com/ws",
    genesisHash: "",
    protocolVersion: 14,
    consensusMode: "Chained HotStuff BFT",
    trustedValidators: [],
    trustedCommitteeRoots: [],
    quorumThreshold: 3,
    symbol: "FORT",
    decimals: 18,
  },
};

export function networkSlug(chainId: ChainId): "mainnet" | "testnet-maranaia" {
  return chainId === 4134 ? "mainnet" : "testnet-maranaia";
}

export function chainIdFromSlug(slug: string | undefined): ChainId | null {
  if (!slug) return null;
  const s = slug.toLowerCase();
  if (s === "mainnet") return 4134;
  if (s === "testnet-maranaia") return 4314;
  return null;
}

export function chainIdFromPath(pathname: string): ChainId | null {
  const seg = pathname.replace(/^\/+/, "").split("/")[0];
  return chainIdFromSlug(seg);
}

export function stripNetworkPrefix(pathname: string): string {
  const m = pathname.match(/^\/(mainnet|testnet-maranaia)(\/.*)?$/i);
  if (!m) return pathname || "/";
  return m[2] && m[2].length > 0 ? m[2] : "/";
}

export function netPath(chainId: ChainId, subPath: string): string {
  if (!subPath || subPath.startsWith("#") || /^https?:\/\//i.test(subPath)) {
    return subPath;
  }
  const slug = networkSlug(chainId);
  if (/^\/(mainnet|testnet-maranaia)(\/|$|\?|#)/i.test(subPath)) {
    return subPath;
  }
  const normalized = subPath.startsWith("/") ? subPath : `/${subPath}`;
  if (normalized === "/") {
    return `/${slug}`;
  }
  return `/${slug}${normalized}`;
}

export function switchNetworkPath(
  pathname: string,
  search: string,
  hash: string,
  targetChainId: ChainId
): string {
  const clean = stripNetworkPrefix(pathname);
  const nextBase = netPath(targetChainId, clean);
  return `${nextBase}${search || ""}${hash || ""}`;
}

export interface SeedContractInfo {
  address: string;
  name: string;
  symbol?: string;
  decimals?: number;
  interfaces: string[];
  deploy_height: number;
  deploy_tx?: string;
  code_hash?: string;
  code_size?: number;
  verified: boolean;
  description: string;
}

/**
 * Live Maranaia Testnet (Chain 4314, Protocol V14) genesis policy & reference contracts.
 * Every address listed here has live deployed code on Chain 4314 (`genesis_hash: 79c5bed5...`).
 */
export const MARANAIA_KNOWN_CONTRACTS: readonly SeedContractInfo[] = [
  {
    address: "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
    name: "FortitudeGrantsDAO",
    interfaces: ["FIP116", "FIP115"],
    deploy_height: 0,
    code_hash: "efd441534d83cc653b468782652fee78863a6c4b8385c3aafd74faccfaedeafb",
    code_size: 59397,
    verified: true,
    description: "FIP-116 30M FORT 20-year Grants DAO treasury, reputation governance, and Pool 4 sponsorship registry.",
  },
  {
    address: "fort139vp02lu2tqs500pp4z4u370rkf009u8ep07nnez785r0hjzpzwqjuggce",
    name: "Pool 1 — Ecosystem Development Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101 20-year linear vesting contract (15M FORT) feeding Grants DAO Pool 1.",
  },
  {
    address: "fort1f6k6u80mzafr5fkpyvx4faav0vq6nvmhkuq93cygswhw4wg9wt5sm7l6cl",
    name: "Pool 2 — Community Adoption Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101 20-year linear vesting contract (5M FORT) feeding Grants DAO Pool 2.",
  },
  {
    address: "fort1z9y57ydhdjf4gh3gpk4eac0uq0a2rh7r9dmhhzjxr02r6gjwk8gqngqw78",
    name: "Pool 3 — Security & Audits Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101 20-year linear vesting contract (5M FORT) feeding Grants DAO Pool 3.",
  },
  {
    address: "fort194f9z8dhxhse8qywg355cxfztdcnxqqr5lu9dpdl9nudffn4t9ns7zhdg8",
    name: "Pool 4 — Sponsored Tx Pool Vesting",
    interfaces: ["FIP101", "FIP103"],
    deploy_height: 0,
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101/FIP-103 20-year linear vesting contract (5M FORT) for non-extractable gas sponsorship.",
  },
  {
    address: "fort16hq2jdgx8yuxwe73ru0wsan0p3k2g6vfmv025rpp8cafdrpvddjqq2m5vx",
    name: "Grexie Development Treasury Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101 10-year linear vesting contract (10M FORT) for Grexie core development.",
  },
  {
    address: "fort1vl43g9uvdm5ru8d7mcztx37rprp0gwj02kwynu9x4jk5yryt5ktsdqyec0",
    name: "Shielded USD (sUSD)",
    symbol: "sUSD",
    decimals: 6,
    interfaces: ["FRC165", "FRC34"],
    deploy_height: 3434,
    deploy_tx: "09faf3e5583abd774d247b7dda626168eeb201426a19a4abe7e4e8947383ded4",
    code_hash: "8958ec4795ac8033800da3df7e4491f745f3263778c19168823ddad6177a2e43",
    code_size: 38504,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded FRC-34 token with escrow adapter (FortSwap RI).",
  },
  {
    address: "fort1vnfamy4cv55q5gwfkeutswpatn7zhsa0yrhp7rsch2pw3qy85r7q2eh0vq",
    name: "FortSwap ShieldedAssetVault",
    interfaces: ["FRC165", "FIP114"],
    deploy_height: 3383,
    deploy_tx: "2590b072a5a7676beab9eb76e043e92d754e2c3ab7b6c20493c658be0da68f65",
    code_hash: "d7daa32662a708af0226e6d30308dedbd9f354f4f0866cb28fe2d2f678cc143d",
    code_size: 47468,
    verified: true,
    description: "Unified shielded custody vault supporting FRC-20 and FRC-34 pairs (FortSwap RI).",
  },
  {
    address: "fort1q3jzx6chg58jxsf86tkcs5zvw8k0jpcdtqeqms24346kpk49x4ds7mc6n0",
    name: "FortSwap V4 PoolManager",
    interfaces: ["FRC165"],
    deploy_height: 3416,
    deploy_tx: "9a9c147695056becb9787787770a1a4c0bb9eada8a76cd2fb31b4c7b1a9c9893",
    code_hash: "9674cf17fdc3dd4433395973a42a27c4525bfb14fb41d975bca4573b3f159050",
    code_size: 60768,
    verified: true,
    description: "Shielded Uniswap V4 singleton pool manager with hook lifecycle & flash accounting (FortSwap RI).",
  },
  {
    address: "fort12wq54hyutarr0tlv8jdsgsna4yjmyjetlf0m42esd0alhr67v8usu6mt0h",
    name: "FortSwap V4 Router",
    interfaces: ["FRC165", "FIP114"],
    deploy_height: 3428,
    deploy_tx: "2c74c30765cc05a246326765a4278d5bd0340315efd362723fec200a3fa3391c",
    code_hash: "d762b4180c80987f2234442a14030a717caa20f75929cf202e2ce492129e095a",
    code_size: 39138,
    verified: true,
    description: "Shielded Uniswap V4 swap and liquidity router with ZK slippage protection (FortSwap RI).",
  },
];

export function findKnownContract(address: string): SeedContractInfo | undefined {
  const norm = address.trim().toLowerCase();
  return MARANAIA_KNOWN_CONTRACTS.find((c) => c.address.toLowerCase() === norm);
}
