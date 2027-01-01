/**
 * Fortitude Network Definitions (Maranaia Testnet 4314 & Mainnet 4134)
 * plus pinned Maranaia v0.9.4 (Protocol V17 / FIP-118 / tag40) fixtures from specs/FIXTURES.json.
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
    genesisHash: "9052935d74fd616017059ba7fc7b0806faef44e462da5f7f3a28db51668460ec",
    vestingGenesisMs: 1_798_794_000_000,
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
    protocolVersion: 17,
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
    protocolVersion: 17,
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
 * Live Maranaia Testnet (Chain 4314, Protocol V17 / v0.9.4) genesis policy contracts.
 * `verified` is always `false` in static fallback metadata until verified live against `/api/v1/sources/:addr`
 * and on-chain `/code/:addr` (`EXPLORER-003`).
 */
export const MARANAIA_KNOWN_CONTRACTS: readonly SeedContractInfo[] = [
  {
    address: "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
    name: "FortitudeGrantsDAO (FIP-1967 Proxy)",
    interfaces: ["FIP1967", "FIP116", "FIP115"],
    deploy_height: 0,
    code_hash: "f851f592883b82a22bc237fed39abac67ae7a15ba48bac93fb49fc0ec565b2f3",
    code_size: 7228,
    verified: false,
    description: "Canonical Block-0 self-governed FIP-1967 DaoUpgradeProxy receiving all 4 FIP-101 vesting pools (30M FORT) and delegating to FortitudeGrantsDAO (tag40 ABI).",
  },
  {
    address: "fort1rfxt8h372nyfnrt8r80hx9r2t24qhvtjxmst2f5zzm8l0muzx8wq860xnh",
    name: "FortitudeGrantsDAO Implementation (v0.9.4)",
    interfaces: ["FIP116", "FIP115", "FIP1967"],
    deploy_height: 0,
    code_hash: "1fe53cb0a33551ccc118e6f768ac289ccd77f1b6d3bb8350032ce51b6ba3e4bc",
    code_size: 63078,
    verified: false,
    description: "Locked Block-0 FortitudeGrantsDAO v0.9.4 UUPS logic implementation (tag40 contract+chain checksums, Tier 4 upgrade governance, PoP participant registration, capped quorum math, milestone snapshots).",
  },
  {
    address: "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g",
    name: "GrexieAdvisoryPool",
    interfaces: ["FIP101", "FIP115"],
    deploy_height: 0,
    code_hash: "4fbc134ee7a2b012c5d8d9792fc6b832f69b4233f589303352c91fea0e6941d5",
    code_size: 25429,
    verified: false,
    description: "Canonical Block-0 Grexie Advisory Vesting Pool (500K FORT, 0d cliff, 4-year linear, revocable unvested, tag40 admin).",
  },
  {
    address: "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu",
    name: "GrexieInvestorPool",
    interfaces: ["FIP101", "FIP115"],
    deploy_height: 0,
    code_hash: "4fbc134ee7a2b012c5d8d9792fc6b832f69b4233f589303352c91fea0e6941d5",
    code_size: 25429,
    verified: false,
    description: "Canonical Block-0 Grexie Investor Vesting Pool (1M FORT, 0d cliff, 180-day linear, irrevocable, tag40 admin).",
  },
  {
    address: "fort139vp02lu2tqs500pp4z4u370rkf009u8ep07nnez785r0hjzpzwqjuggce",
    name: "Pool 1 — Ecosystem Development Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101 20-year linear vesting contract (15M FORT) feeding Grants DAO Pool 1.",
  },
  {
    address: "fort1f6k6u80mzafr5fkpyvx4faav0vq6nvmhkuq93cygswhw4wg9wt5sm7l6cl",
    name: "Pool 2 — Community Adoption Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101 20-year linear vesting contract (6M FORT) feeding Grants DAO Pool 2.",
  },
  {
    address: "fort1z9y57ydhdjf4gh3gpk4eac0uq0a2rh7r9dmhhzjxr02r6gjwk8gqngqw78",
    name: "Pool 3 — Security & Audits Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101 20-year linear vesting contract (7M FORT) feeding Grants DAO Pool 3.",
  },
  {
    address: "fort194f9z8dhxhse8qywg355cxfztdcnxqqr5lu9dpdl9nudffn4t9ns7zhdg8",
    name: "Pool 4 — Sponsored Tx Pool Vesting",
    interfaces: ["FIP101", "FIP103"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101/FIP-103 20-year linear vesting contract (2M FORT) for non-extractable gas sponsorship.",
  },
  {
    address: "fort16hq2jdgx8yuxwe73ru0wsan0p3k2g6vfmv025rpp8cafdrpvddjqq2m5vx",
    name: "Grexie Development Treasury Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable FIP-101 10-year linear vesting contract (8.5M FORT) for Grexie core development.",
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

/**
 * Deterministic Mainnet (Chain 4134, Protocol V17 / v0.9.4) genesis policy contracts.
 */
export const MAINNET_KNOWN_CONTRACTS: readonly SeedContractInfo[] = [
  {
    address: "fort1sngsy2vfvywy290mjtsdcps6nmatn96hjk8rasw3lj8gfw75vngsxdwlcg",
    name: "FortitudeGrantsDAO (FIP-1967 Proxy)",
    interfaces: ["FIP1967", "FIP116", "FIP115"],
    deploy_height: 0,
    code_hash: "f851f592883b82a22bc237fed39abac67ae7a15ba48bac93fb49fc0ec565b2f3",
    code_size: 7228,
    verified: false,
    description: "Canonical Mainnet Block-0 self-governed FIP-1967 DaoUpgradeProxy receiving all 4 FIP-101 vesting pools (30M FORT).",
  },
  {
    address: "fort15ku2msl3yy6dyt2735ncq5jenc973fdc22pmru4jzplkutfx9vxqxaes09",
    name: "FortitudeGrantsDAO Implementation (v0.9.4)",
    interfaces: ["FIP116", "FIP115", "FIP1967"],
    deploy_height: 0,
    code_hash: "1fe53cb0a33551ccc118e6f768ac289ccd77f1b6d3bb8350032ce51b6ba3e4bc",
    code_size: 63078,
    verified: false,
    description: "Locked Mainnet Block-0 FortitudeGrantsDAO v0.9.4 UUPS logic implementation (tag40 ABI).",
  },
  {
    address: "fort1cv77rm0pape4vwwkzjusz9mxdk2hkmkgjzvaxzgqnrj2y8543pgs4l68x3",
    name: "GrexieAdvisoryPool",
    interfaces: ["FIP101", "FIP115"],
    deploy_height: 0,
    code_hash: "4fbc134ee7a2b012c5d8d9792fc6b832f69b4233f589303352c91fea0e6941d5",
    code_size: 25429,
    verified: false,
    description: "Canonical Mainnet Block-0 Grexie Advisory Vesting Pool (500K FORT, 0d cliff, 4-year linear, revocable unvested).",
  },
  {
    address: "fort1ayt4g8ulcshgwjjwnm8r6az9ztjk5tsv8py2aaqz3967zk2j29us8rdghv",
    name: "GrexieInvestorPool",
    interfaces: ["FIP101", "FIP115"],
    deploy_height: 0,
    code_hash: "4fbc134ee7a2b012c5d8d9792fc6b832f69b4233f589303352c91fea0e6941d5",
    code_size: 25429,
    verified: false,
    description: "Canonical Mainnet Block-0 Grexie Investor Vesting Pool (1M FORT, 0d cliff, 180-day linear, irrevocable).",
  },
  {
    address: "fort137tlhw0lxxzszpd5m9ct4waxd5xg542k89h45elq2wjdtacdnfds2a7te6",
    name: "Pool 1 — Ecosystem Development Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable Mainnet FIP-101 20-year linear vesting contract (15M FORT) feeding Grants DAO Pool 1.",
  },
  {
    address: "fort1gtm5mafsy52xtyfvcny5rvp0k89xkcrcae6qdn79vksdvktgwy8q8gzusd",
    name: "Pool 2 — Community Adoption Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable Mainnet FIP-101 20-year linear vesting contract (6M FORT) feeding Grants DAO Pool 2.",
  },
  {
    address: "fort1ld4qq80kaw3swpajwh3rm3evs0pgkqt4gpnaa62zep88sq6htalqtrqvtc",
    name: "Pool 3 — Security & Audits Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable Mainnet FIP-101 20-year linear vesting contract (7M FORT) feeding Grants DAO Pool 3.",
  },
  {
    address: "fort15yesn88vdnf46tszddvdr3f0naxp8c9dshag03ndt60j2x397jyqltuxp6",
    name: "Pool 4 — Sponsored Tx Pool Vesting",
    interfaces: ["FIP101", "FIP103"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable Mainnet FIP-101/FIP-103 20-year linear vesting contract (2M FORT) for non-extractable gas sponsorship.",
  },
  {
    address: "fort1ws36qfsnf78605j2g70kwqxrsy7868j9tkzm094l449f8yacvfeszalr78",
    name: "Grexie Development Treasury Vesting",
    interfaces: ["FIP101"],
    deploy_height: 0,
    code_hash: "a057d6693fb74537953e2fa48107ee7f1b8d720239028d6380a8a0dbbd6b0697",
    code_size: 9511,
    verified: false,
    description: "Immutable Mainnet FIP-101 10-year linear vesting contract (8.5M FORT) for Grexie core development.",
  },
];

export function knownContractsForChain(chainId: ChainId): readonly SeedContractInfo[] {
  return chainId === 4134 ? MAINNET_KNOWN_CONTRACTS : MARANAIA_KNOWN_CONTRACTS;
}

export function findKnownContract(address: string, chainId?: ChainId): SeedContractInfo | undefined {
  const norm = address.trim().toLowerCase();
  if (chainId !== undefined) {
    return knownContractsForChain(chainId).find((c) => c.address.toLowerCase() === norm);
  }
  return (
    MARANAIA_KNOWN_CONTRACTS.find((c) => c.address.toLowerCase() === norm) ??
    MAINNET_KNOWN_CONTRACTS.find((c) => c.address.toLowerCase() === norm)
  );
}
