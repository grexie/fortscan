/**
 * Fortitude Network Definitions (Maranaia Testnet 4314 & Mainnet 4134)
 * plus pinned Maranaia v0.8.3 protocol fixtures from specs/FIXTURES.json.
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
 * Canonical Maranaia v0.8.3 contracts pinned from `specs/FIXTURES.json`.
 * Used to enrich contract names/labels and provide immediate directory entries
 * alongside DynamoDB secondary indexes.
 */
export const MARANAIA_KNOWN_CONTRACTS: readonly SeedContractInfo[] = [
  {
    address: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
    name: "Testnet FRC-20 Token",
    symbol: "tFRC20",
    decimals: 18,
    interfaces: ["FRC165", "FRC20"],
    deploy_height: 302,
    deploy_tx: "44b9b36b9de52b15",
    code_hash: "dfc3bf1d1b932db972d2992e6213b52d82a82bb36515da0de449286fa57b7231",
    code_size: 18960,
    verified: true,
    description: "Reference contract-scoped public-holder FRC-20 token & testnet faucet token.",
  },
  {
    address: "fort1hj0u036hp3r8m4q42djfxfa2uxd3y4rl50wvp7v6l475t28kv7tqgjetrx",
    name: "Shielded Fungible Token (FRC-34)",
    symbol: "sFRC34",
    decimals: 18,
    interfaces: ["FRC165", "FRC34"],
    deploy_height: 406,
    code_size: 30256,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded-map fungible token (zero public balances).",
  },
  {
    address: "fort1lxvmqwa04n4h4l6uwm54kqxv83wvcje86043mz4tdr9pwpqemcrsx83u68",
    name: "Shielded Private NFT (FRC-734)",
    symbol: "sNFT",
    interfaces: ["FRC165", "FRC734"],
    deploy_height: 473,
    code_size: 24083,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded non-fungible token collection.",
  },
  {
    address: "fort18rp9vwz2kvqxrcr2ts0lz2thlj9qgr8m325fa2aarjc2r5jq9k9qddnxsl",
    name: "Shielded Multi-Token (FRC-3455)",
    symbol: "sMULTI",
    interfaces: ["FRC165", "FRC3455"],
    deploy_height: 534,
    code_size: 29114,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded multi-token standard.",
  },
  {
    address: "fort17c7yrtknfcwwarcs9xqcs4uqce2fr7fk9rrju0846ftz7w4g5r8q3yv4u2",
    name: "Shielded Permit Token (FRC-2634)",
    symbol: "sPERM",
    decimals: 18,
    interfaces: ["FRC165", "FRC2634"],
    deploy_height: 593,
    code_size: 20884,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded permit authorization contract.",
  },
  {
    address: "fort1cmh2adakerjm9dtz8gppllc9kydcayldmgdf5dcn7q6wsgj637hsu8fwly",
    name: "Shielded Tokenized Vault (FRC-4634)",
    symbol: "svFORT",
    decimals: 18,
    interfaces: ["FRC165", "FRC4634"],
    deploy_height: 669,
    code_size: 31942,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded deposit/redeem share vault.",
  },
  {
    address: "fort10r974ha5q907yassnjg7uqend2jyam8vrsxvcl297ryea4ysuwqqkffa4v",
    name: "FIP-115 Shielded Custody Vault",
    interfaces: ["FRC165"],
    deploy_height: 884,
    verified: true,
    description: "FIP-115 Mode A shielded custody vault with reserved buckets.",
  },
  {
    address: "fort1c029slclwp266qknuu8up0kgxvmw07phxucsxyx0vzvxvw6rrtpq9uq85h",
    name: "FRC-134 Service Settlement",
    interfaces: ["FRC165", "FRC134"],
    deploy_height: 957,
    code_size: 38148,
    verified: true,
    description: "Decentralised service settlement, held tickets, consumer veto windows & Tier 1/2 batching.",
  },
  {
    address: "fort1hk35u2r62e8qpy8ah2mu0k8mctq4exrl20t84ndk3vkqev3kh8fqfvjs86",
    name: "FRC-135 Alias Registry",
    interfaces: ["FRC165", "FRC135"],
    deploy_height: 1021,
    code_size: 32989,
    verified: true,
    description: "Human-readable Fortitude alias registry and stealth address directory.",
  },
  {
    address: "fort1n83tgdnml058y5u5qcm77z7s64apaycsdylerfw7enactxgegjpqmk3spy",
    name: "V12 FORTCLN1 Cloned Token",
    symbol: "cFRC20",
    decimals: 18,
    interfaces: ["FRC165", "FRC20"],
    deploy_height: 1079,
    verified: true,
    description: "Protocol V12 deterministic FORTCLN1 bytecode clone of reference tFRC20.",
  },
];

export function findKnownContract(address: string): SeedContractInfo | undefined {
  const norm = address.trim().toLowerCase();
  return MARANAIA_KNOWN_CONTRACTS.find((c) => c.address.toLowerCase() === norm);
}
