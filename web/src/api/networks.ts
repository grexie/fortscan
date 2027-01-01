/**
 * Fortitude Network Definitions (Maranaia Testnet 4314 & Mainnet 4134)
 * plus pinned Maranaia v0.8.10 (Protocol V16 / FIP-118) fixtures from specs/FIXTURES.json.
 */

export type ChainId = 4314 | 4134;

export interface VestingPoolContractDef {
  role: 0 | 1 | 2 | 3 | 4;
  key:
    | "grexie_treasury"
    | "ecosystem_grants"
    | "community_adoption"
    | "security_research"
    | "sponsored_transactions";
  label: string;
  horizonYears: 10 | 20;
  address: string;
}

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
  /** Canonical FIP-101/FIP-116 vesting schedule genesis timestamp (ms); loaded from Role 0 storage if omitted. */
  vestingGenesisMs?: number;
  vestingContracts: readonly VestingPoolContractDef[];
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
    genesisHash: "d3ea96d20030ba39d0af8a32b6e37ed7feca0c63b565992120583c6669002aad",
    vestingGenesisMs: 1_798_484_400_000,
    vestingContracts: [
      {
        role: 0,
        key: "grexie_treasury",
        label: "Grexie Development Treasury",
        horizonYears: 10,
        address: "fort16hq2jdgx8yuxwe73ru0wsan0p3k2g6vfmv025rpp8cafdrpvddjqq2m5vx",
      },
      {
        role: 1,
        key: "ecosystem_grants",
        label: "DAO Pool 1: Ecosystem Development",
        horizonYears: 20,
        address: "fort139vp02lu2tqs500pp4z4u370rkf009u8ep07nnez785r0hjzpzwqjuggce",
      },
      {
        role: 2,
        key: "community_adoption",
        label: "DAO Pool 2: Community Adoption",
        horizonYears: 20,
        address: "fort1f6k6u80mzafr5fkpyvx4faav0vq6nvmhkuq93cygswhw4wg9wt5sm7l6cl",
      },
      {
        role: 3,
        key: "security_research",
        label: "DAO Pool 3: Security & Research",
        horizonYears: 20,
        address: "fort1z9y57ydhdjf4gh3gpk4eac0uq0a2rh7r9dmhhzjxr02r6gjwk8gqngqw78",
      },
      {
        role: 4,
        key: "sponsored_transactions",
        label: "DAO Pool 4: Sponsored Transactions",
        horizonYears: 20,
        address: "fort194f9z8dhxhse8qywg355cxfztdcnxqqr5lu9dpdl9nudffn4t9ns7zhdg8",
      },
    ],
    protocolVersion: 16,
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
    vestingContracts: [
      {
        role: 0,
        key: "grexie_treasury",
        label: "Grexie Development Treasury",
        horizonYears: 10,
        address: "fort1ws36qfsnf78605j2g70kwqxrsy7868j9tkzm094l449f8yacvfeszalr78",
      },
      {
        role: 1,
        key: "ecosystem_grants",
        label: "DAO Pool 1: Ecosystem Development",
        horizonYears: 20,
        address: "fort137tlhw0lxxzszpd5m9ct4waxd5xg542k89h45elq2wjdtacdnfds2a7te6",
      },
      {
        role: 2,
        key: "community_adoption",
        label: "DAO Pool 2: Community Adoption",
        horizonYears: 20,
        address: "fort1gtm5mafsy52xtyfvcny5rvp0k89xkcrcae6qdn79vksdvktgwy8q8gzusd",
      },
      {
        role: 3,
        key: "security_research",
        label: "DAO Pool 3: Security & Research",
        horizonYears: 20,
        address: "fort1ld4qq80kaw3swpajwh3rm3evs0pgkqt4gpnaa62zep88sq6htalqtrqvtc",
      },
      {
        role: 4,
        key: "sponsored_transactions",
        label: "DAO Pool 4: Sponsored Transactions",
        horizonYears: 20,
        address: "fort15yesn88vdnf46tszddvdr3f0naxp8c9dshag03ndt60j2x397jyqltuxp6",
      },
    ],
    protocolVersion: 16,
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
 * Live Maranaia Testnet (Chain 4314, Protocol V16) genesis policy contracts.
 * `verified` is always `false` in static fallback metadata until verified live against `/api/v1/sources/:addr`
 * and on-chain `/code/:addr` (`EXPLORER-003`).
 */
export const MARANAIA_KNOWN_CONTRACTS: readonly SeedContractInfo[] = [
  {
    address: "fort1jtayf3yme06e4d58znjxgk0yk8znkullhpym23xfypd4jnyj78sq6u4ww7",
    name: "FortitudeGrantsDAO (v0.9.3)",
    interfaces: ["FIP116", "FIP115"],
    deploy_height: 2876,
    code_hash: "d97eddba59d68909ba13c8b73ce262ad073aec53df13c8aa8954ffa3b0e9593b",
    code_size: 57915,
    verified: false,
    description: "Active v0.9.3 FIP-116 Grants DAO with PoP-verified participant registration, capped quorum math, and milestone snapshots.",
  },
  {
    address: "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
    name: "FortitudeGrantsDAO (Genesis v0.8.10)",
    interfaces: ["FIP116", "FIP115"],
    deploy_height: 0,
    code_hash: "8c10769e32a51930e443cc0526b289a072450fdba99e3709cd58f8d792b2340c",
    code_size: 65273,
    verified: false,
    description: "Historical genesis FIP-116 Grants DAO contract (superseded by v0.9.3 deployment).",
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
    description: "Immutable FIP-101 20-year linear vesting contract (6M FORT) feeding Grants DAO Pool 2.",
  },
  {
    address: "fort1z9y57ydhdjf4gh3gpk4eac0uq0a2rh7r9dmhhzjxr02r6gjwk8gqngqw78",
    name: "Pool 3 — Security & Audits Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101 20-year linear vesting contract (7M FORT) feeding Grants DAO Pool 3.",
  },
  {
    address: "fort194f9z8dhxhse8qywg355cxfztdcnxqqr5lu9dpdl9nudffn4t9ns7zhdg8",
    name: "Pool 4 — Sponsored Tx Pool Vesting",
    interfaces: ["FIP101", "FIP103"],
    deploy_height: 0,
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101/FIP-103 20-year linear vesting contract (2M FORT) for non-extractable gas sponsorship.",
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
    verified: false,
    description: "Reference FIP-114 Level 2 shielded FRC-34 token with escrow adapter (FortSwap RI).",
  },
];

export function findKnownContract(address: string): SeedContractInfo | undefined {
  const norm = address.trim().toLowerCase();
  return MARANAIA_KNOWN_CONTRACTS.find((c) => c.address.toLowerCase() === norm);
}
