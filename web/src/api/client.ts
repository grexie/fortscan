/**
 * Fortscan API & Archive RPC Client + Live WebSocket Manager.
 *
 * Read-only Archive RPC calls hit the public CORS-enabled Fortitude RPC endpoint directly
 * (avoiding proxy contention on parallel `/call` bursts) with automatic fallback to Solid Hosted's
 * `/rpc/*` proxy on network/CORS errors. Secondary indexes (contracts, holders, NFTs, tag40,
 * commitments, nullifiers, verified sources) come from `/api/v1/*` backed by the 10-table AWS
 * DynamoDB index & `/sources` S3 VFS.
 */

import { knownContractsForChain, NETWORKS, type ChainId } from "./networks";
import type {
  BlockRpc,
  CodeInfoRpc,
  CommitteeResponse,
  ContractRecord,
  ContractTxRecord,
  CustodyBucketRpc,
  CustodyInfoRpc,
  DecodedLogRpc,
  GithubRationaleVerifyResponse,
  MempoolInfo,
  NftItemRecord,
  NodeStatus,
  SupplyResponse,
  TagActivityRecord,
  TokenHolderRecord,
  TxLookupRpc,
  UniversalSearchHit,
  ValidatorsResponse,
  VerifiedSourceBundle,
} from "./types";
import type { FinalityCertificateJson } from "../crypto/verify";
import {
  extractRawTag32FromTag40,
  isValidFortAddress,
  isValidTag40Format,
} from "../codec/fip4";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly payload?: unknown
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      accept: "application/json",
      ...(init?.body ? { "content-type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });
  const text = await res.text();
  let parsed: any = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    throw new ApiError(res.status, `HTTP ${res.status}: ${text.slice(0, 140)}`);
  }
  if (!res.ok) {
    throw new ApiError(res.status, parsed?.error || parsed?.message || `HTTP ${res.status}`, parsed);
  }
  return parsed as T;
}

function withChain(path: string, chainId: ChainId): string {
  const sep = path.includes("?") ? "&" : "?";
  return `${path}${sep}chain=${chainId}`;
}

async function fetchRpcJson<T>(
  chainId: ChainId,
  rpcPath: string,
  init?: RequestInit
): Promise<T> {
  const cleanPath = rpcPath.startsWith("/") ? rpcPath : `/${rpcPath}`;
  const base = NETWORKS[chainId]?.rpcUrl?.replace(/\/+$/, "");
  if (base && base.startsWith("https://")) {
    try {
      return await fetchJson<T>(`${base}${cleanPath}`, init);
    } catch (err) {
      if (err instanceof ApiError && err.status < 500) {
        throw err;
      }
    }
  }
  return fetchJson<T>(withChain(`/rpc${cleanPath}`, chainId), init);
}

export const fortscanApi = {
  // ---- Archive RPC (direct CORS Fortitude RPC with `/rpc/*` fallback) ----

  getStatus(chainId: ChainId): Promise<NodeStatus> {
    return fetchRpcJson<NodeStatus>(chainId, "/status");
  },

  getProtocolParams(chainId: ChainId): Promise<Record<string, any>> {
    return fetchRpcJson(chainId, "/protocol-params");
  },

  getMempool(chainId: ChainId): Promise<MempoolInfo> {
    return fetchRpcJson<MempoolInfo>(chainId, "/mempool");
  },

  getSupply(chainId: ChainId): Promise<SupplyResponse> {
    return fetchRpcJson<SupplyResponse>(chainId, "/supply");
  },

  getValidators(chainId: ChainId): Promise<ValidatorsResponse> {
    return fetchRpcJson<ValidatorsResponse>(chainId, "/validators");
  },

  getCommittee(chainId: ChainId): Promise<CommitteeResponse> {
    return fetchRpcJson<CommitteeResponse>(chainId, "/committee");
  },

  getStorageNetworkStatus(chainId: ChainId): Promise<Record<string, any>> {
    return fetchRpcJson(chainId, "/storage/status");
  },

  getProverStatus(chainId: ChainId): Promise<Record<string, any>> {
    return fetchRpcJson(chainId, "/prover/status");
  },

  getArchiveSegments(chainId: ChainId): Promise<Record<string, any>> {
    return fetchRpcJson(chainId, "/archive/segments");
  },

  getBlocks(chainId: ChainId, from: number, to: number): Promise<{ from: number; to: number; count: number; blocks: BlockRpc[] }> {
    return fetchRpcJson(chainId, `/blocks?from=${from}&to=${to}&witnesses=false`);
  },

  getBlock(chainId: ChainId, heightOrTag: string | number, witnesses = false): Promise<BlockRpc> {
    return fetchRpcJson(
      chainId,
      `/block/${encodeURIComponent(String(heightOrTag))}${witnesses ? "" : "?witnesses=false"}`
    );
  },

  getBlockByHash(chainId: ChainId, hash: string): Promise<BlockRpc> {
    return fetchRpcJson(chainId, `/block/hash/${encodeURIComponent(hash)}?witnesses=false`);
  },

  getBlockReceipts(chainId: ChainId, height: number): Promise<{ receipts: any[]; decoded_logs: DecodedLogRpc[] }> {
    return fetchRpcJson(chainId, `/block/${height}/receipts`);
  },

  getFinalityCertificate(chainId: ChainId, height: number): Promise<FinalityCertificateJson> {
    return fetchRpcJson(chainId, `/finality/${height}`);
  },

  getLatestFinality(chainId: ChainId): Promise<FinalityCertificateJson> {
    return fetchRpcJson(chainId, "/finality/latest");
  },

  getFinalityList(chainId: ChainId, after = 0, limit = 100): Promise<{ count: number; heights: number[]; has_more: boolean; next_after?: number }> {
    return fetchRpcJson(chainId, `/finality/list?after=${after}&limit=${limit}`);
  },

  getTx(chainId: ChainId, hash: string, includeWitness = true): Promise<TxLookupRpc> {
    return fetchRpcJson(
      chainId,
      `/tx/${encodeURIComponent(hash)}${includeWitness ? "" : "?witnesses=false"}`
    );
  },

  getTxStatus(chainId: ChainId, hash: string): Promise<{ status: string; receipt?: any }> {
    return fetchRpcJson(chainId, `/tx-status/${encodeURIComponent(hash)}`);
  },

  getNullifier(chainId: ChainId, hex: string): Promise<{ nullifier: string; spent: boolean }> {
    return fetchRpcJson(chainId, `/nullifier/${encodeURIComponent(hex)}`);
  },

  getNotes(chainId: ChainId, from = 0, limit = 25): Promise<any> {
    return fetchRpcJson(chainId, `/notes?from=${from}&limit=${limit}&compact=1&envelope=1`);
  },

  getNotePath(chainId: ChainId, leafIndex: number): Promise<any> {
    return fetchRpcJson(chainId, `/note-path/${leafIndex}`);
  },

  getAccount(chainId: ChainId, addr: string, height?: number): Promise<any> {
    const q = height !== undefined ? `?height=${height}` : "";
    return fetchRpcJson(chainId, `/account/${encodeURIComponent(addr)}${q}`);
  },

  getCode(chainId: ChainId, addr: string, height?: number): Promise<CodeInfoRpc> {
    const q = height !== undefined ? `?height=${height}` : "";
    return fetchRpcJson(chainId, `/code/${encodeURIComponent(addr)}${q}`);
  },

  getStorageAt(
    chainId: ChainId,
    addr: string,
    keyHex: string,
    height?: number
  ): Promise<{ value_hex: string | null; height: number; state_root: string }> {
    const cleanKey = keyHex.trim().replace(/^0x/i, "");
    const q = height !== undefined ? `?height=${height}` : "";
    return fetchRpcJson(
      chainId,
      `/storage/${encodeURIComponent(addr)}/${encodeURIComponent(cleanKey)}${q}`
    );
  },

  getStorageProof(chainId: ChainId, addr: string, keyHex: string): Promise<any> {
    const cleanKey = keyHex.trim().replace(/^0x/i, "");
    return fetchRpcJson(
      chainId,
      `/proof/storage/${encodeURIComponent(addr)}/${encodeURIComponent(cleanKey)}`
    );
  },

  getCustody(chainId: ChainId, addr: string, height?: number): Promise<CustodyInfoRpc> {
    const q = height !== undefined ? `?height=${height}` : "";
    return fetchRpcJson(chainId, `/custody/${encodeURIComponent(addr)}${q}`);
  },

  getCustodyBucket(
    chainId: ChainId,
    addr: string,
    bucketIdHex: string,
    height?: number
  ): Promise<CustodyBucketRpc> {
    const cleanBucket = bucketIdHex.trim().replace(/^0x/i, "");
    const q = height !== undefined ? `?height=${height}` : "";
    return fetchRpcJson(
      chainId,
      `/custody/${encodeURIComponent(addr)}/bucket/${encodeURIComponent(cleanBucket)}${q}`
    );
  },

  callContract(
    chainId: ChainId,
    params: { to: string; data_hex: string; caller_tag_hex?: string; height?: number }
  ): Promise<{ output_hex: string; caller_tag_hex: string; height: number; state_root: string }> {
    return fetchRpcJson(chainId, "/call", {
      method: "POST",
      body: JSON.stringify(params),
    });
  },

  getLogs(
    chainId: ChainId,
    params: { address?: string; from_block?: number; to_block?: number; event?: string; limit?: number }
  ): Promise<{ from_block: number; to_block: number; count: number; truncated: boolean; logs: DecodedLogRpc[] }> {
    const qs = new URLSearchParams();
    if (params.address) qs.set("address", params.address);
    if (params.from_block !== undefined) qs.set("from_block", String(params.from_block));
    if (params.to_block !== undefined) qs.set("to_block", String(params.to_block));
    if (params.event) qs.set("event", params.event);
    if (params.limit !== undefined) qs.set("limit", String(params.limit));
    return fetchRpcJson(chainId, `/logs?${qs.toString()}`);
  },

  // ---- Secondary Indexes via Fortscan `/api/v1/*` (10-Table AWS DynamoDB + `/sources` VFS) ----

  getRecentTxs(
    chainId: ChainId,
    limit = 100
  ): Promise<{
    chain_id: number;
    tip_height: number;
    highest_scanned: number;
    lowest_scanned: number;
    complete: boolean;
    total_cached: number;
    items: Array<{
      tx_hash: string;
      block_height: number;
      tx_index: number;
      timestamp_ms: number;
      kind_label: string;
      target_contract?: string;
      selector_hex?: string;
      nullifier_count: number;
      output_count: number;
      fee: string;
      success: boolean;
      finalized: boolean;
    }>;
  }> {
    return fetchJson(withChain(`/api/v1/txs?limit=${limit}`, chainId));
  },

  async getContractsDirectory(
    chainId: ChainId,
    category = "ALL",
    limit = 50
  ): Promise<{ items: ContractRecord[]; source: "dynamodb" | "seed" }> {
    try {
      const resp = await fetchJson<{ items: ContractRecord[] }>(
        withChain(`/api/v1/contracts?category=${encodeURIComponent(category)}&limit=${limit}`, chainId)
      );
      if (resp.items && resp.items.length > 0) {
        return { items: resp.items, source: "dynamodb" };
      }
    } catch {
      // Fallback to seeded Maranaia fixtures if DynamoDB table is empty
    }
    if (chainId === 4314) {
      const cat = category.toUpperCase();
      // Only fall back to genesis-level (height 0) policy contracts when DynamoDB directory is empty
      // so stale pre-reset contracts never reappear after a testnet reset (`EXPLORER-003`).
      const filtered = knownContractsForChain(chainId).filter(
        (c) =>
          c.deploy_height === 0 &&
          (cat === "ALL" || c.interfaces.some((i) => i.toUpperCase() === cat))
      );
      return { items: filtered, source: "seed" };
    }
    return { items: [], source: "dynamodb" };
  },

  async getContractMeta(chainId: ChainId, address: string): Promise<ContractRecord | null> {
    try {
      const resp = await fetchJson<{ item: ContractRecord | null }>(
        withChain(`/api/v1/contracts/${encodeURIComponent(address)}`, chainId)
      );
      if (resp.item) return resp.item;
    } catch {
      // Fall through to known fixtures
    }
    const match = knownContractsForChain(chainId).find(
      (c) => c.address.toLowerCase() === address.trim().toLowerCase()
    );
    if (match) return match;
    return null;
  },

  async getContractTxs(
    chainId: ChainId,
    address: string,
    limit = 25
  ): Promise<{ items: ContractTxRecord[]; nextCursor?: string }> {
    try {
      return await fetchJson(
        withChain(`/api/v1/contracts/${encodeURIComponent(address)}/txs?limit=${limit}`, chainId)
      );
    } catch {
      return { items: [] };
    }
  },

  async getTokenHolders(
    chainId: ChainId,
    address: string,
    limit = 50
  ): Promise<{ items: TokenHolderRecord[]; nextCursor?: string }> {
    try {
      return await fetchJson(
        withChain(`/api/v1/contracts/${encodeURIComponent(address)}/holders?limit=${limit}`, chainId)
      );
    } catch {
      return { items: [] };
    }
  },

  async getNftItems(
    chainId: ChainId,
    address: string,
    limit = 48
  ): Promise<{ items: NftItemRecord[]; nextCursor?: string }> {
    try {
      return await fetchJson(
        withChain(`/api/v1/contracts/${encodeURIComponent(address)}/nfts?limit=${limit}`, chainId)
      );
    } catch {
      return { items: [] };
    }
  },

  async getTagActivity(
    chainId: ChainId,
    tagHexOrBase36: string,
    limit = 50
  ): Promise<{ items: TagActivityRecord[]; nextCursor?: string; restrictedReason?: string }> {
    try {
      const trimmed = tagHexOrBase36.trim();
      const rawFromTag40 = /^ft1/i.test(trimmed) ? extractRawTag32FromTag40(trimmed) : null;
      const clean = rawFromTag40 ?? trimmed.replace(/^0x/i, "").toLowerCase();
      return await fetchJson(
        withChain(`/api/v1/tags/${encodeURIComponent(clean)}/activity?limit=${limit}`, chainId)
      );
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        return { items: [], restrictedReason: err.message };
      }
      return { items: [] };
    }
  },

  async getVerifiedSource(chainId: ChainId, address: string): Promise<VerifiedSourceBundle | null> {
    try {
      return await fetchJson<VerifiedSourceBundle>(
        withChain(`/api/v1/sources/${encodeURIComponent(address)}`, chainId)
      );
    } catch {
      return null;
    }
  },

  async verifyContractSource(
    payload: {
      chainId: ChainId;
      address: string;
      forcVersion: string;
      storageTarget: "slots" | "legacy";
      entryFile: string;
      files: Record<string, string>;
      initArgsHex?: string;
      compiledWasmBase64?: string;
    },
    apiKey?: string
  ): Promise<{
    verified: boolean;
    address: string;
    code_hash?: string;
    code_sha256?: string;
    onchain_code_hash?: string;
    message?: string;
    error?: string;
  }> {
    const headers: Record<string, string> = {};
    if (apiKey?.trim()) headers["X-API-Key"] = apiKey.trim();
    return fetchJson("/api/v1/verify", {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    });
  },

  async getIndexerMeta(chainId: ChainId): Promise<{ height: number; block_hash: string; updated_at: string } | null> {
    try {
      return await fetchJson(withChain("/api/v1/indexer/status", chainId));
    } catch {
      return null;
    }
  },

  verifyGithubRationale(
    url: string,
    expectedHash: string
  ): Promise<GithubRationaleVerifyResponse> {
    const qs = new URLSearchParams({
      url,
      expected_hash: expectedHash,
    });
    return fetchJson<GithubRationaleVerifyResponse>(
      `/api/v1/github/rationale?${qs.toString()}`
    );
  },

  /**
   * Universal Search (Spec Section 6.1):
   * - Decimal integer -> /block/:h
   * - Bech32m fort1... -> /contract/:addr
   * - 64-hex -> parallel probe tx, block/hash, commitments, nullifiers, tag32
   * - Text -> verified token/contract prefix match
   */
  async universalSearch(chainId: ChainId, rawQuery: string): Promise<UniversalSearchHit[]> {
    const q = rawQuery.trim();
    if (!q) return [];
    const hits: UniversalSearchHit[] = [];

    // 1. Decimal block height
    if (/^\d+$/.test(q)) {
      hits.push({
        kind: "block",
        id: q,
        title: `Block #${Number(q).toLocaleString()}`,
        subtitle: "Jump directly to finalized block height",
        route: `/block/${q}`,
        badge: "BLOCK",
      });
      return hits;
    }

    // 2. Bech32m fort1... contract / validator address
    if (isValidFortAddress(q)) {
      const addr = q.toLowerCase();
      const known = knownContractsForChain(chainId).find((c) => c.address === addr);
      hits.push({
        kind: "contract",
        id: addr,
        title: known ? `${known.name}${known.symbol ? ` (${known.symbol})` : ""}` : addr,
        subtitle: known ? addr : "Inspect Fortitude contract, storage, holders & code",
        route: `/contract/${addr}`,
        badge: known?.interfaces.find((i) => i !== "FRC165") ?? "CONTRACT",
      });
      return hits;
    }

    // 2b. Contract-and-chain-bound ft1... Base36 tag40
    if (/^ft1/i.test(q) && isValidTag40Format(q)) {
      const canonTag40 = q.toLowerCase();
      const rawHex = extractRawTag32FromTag40(canonTag40);
      if (rawHex) {
        hits.push({
          kind: "tag32",
          id: canonTag40,
          title: `Caller tag40 ${canonTag40.slice(0, 14)}…${canonTag40.slice(-8)}`,
          subtitle: `Raw tag 0x${rawHex.slice(0, 16)}…`,
          route: `/tag/${canonTag40}`,
          badge: "TAG40",
        });
        return hits;
      }
    }

    // 3. 64-hex parallel probe (tx, block/hash, commitment, nullifier, tag32)
    const hexClean = q.replace(/^0x/i, "").toLowerCase();
    if (/^[0-9a-f]{64}$/.test(hexClean)) {
      const [backendRes, txRes, blkRes, nfRes] = await Promise.allSettled([
        fetchJson<{ hits: UniversalSearchHit[] }>(
          withChain(`/api/v1/search?q=${encodeURIComponent(hexClean)}`, chainId)
        ),
        this.getTx(chainId, hexClean, false),
        this.getBlockByHash(chainId, hexClean),
        this.getNullifier(chainId, hexClean),
      ]);

      if (txRes.status === "fulfilled" && txRes.value?.tx_hash) {
        hits.push({
          kind: "tx",
          id: hexClean,
          title: `Transaction 0x${hexClean.slice(0, 12)}…`,
          subtitle: txRes.value.block_height
            ? `Block #${txRes.value.block_height.toLocaleString()}, ${txRes.value.status}`
            : txRes.value.status,
          route: `/tx/${hexClean}`,
          badge: "TX",
        });
      }
      if (blkRes.status === "fulfilled" && blkRes.value?.header) {
        hits.push({
          kind: "block",
          id: String(blkRes.value.header.height),
          title: `Block #${blkRes.value.header.height.toLocaleString()}`,
          subtitle: `Hash 0x${hexClean.slice(0, 16)}…`,
          route: `/block/${blkRes.value.header.height}`,
          badge: "BLOCK",
        });
      }
      if (backendRes.status === "fulfilled" && Array.isArray(backendRes.value?.hits)) {
        for (const h of backendRes.value.hits) {
          if (!hits.some((x) => x.route === h.route && x.kind === h.kind)) {
            hits.push(h);
          }
        }
      }
      if (nfRes.status === "fulfilled" && nfRes.value?.spent) {
        if (!hits.some((x) => x.kind === "nullifier")) {
          hits.push({
            kind: "nullifier",
            id: hexClean,
            title: `Spent Nullifier 0x${hexClean.slice(0, 14)}…`,
            subtitle: "Verified spent in on-chain nullifier SMT",
            route: `/tag/${hexClean}`,
            badge: "SPENT NULLIFIER",
          });
        }
      }
      // Always offer direct tx / tag32 lookup if probe found nothing
      if (hits.length === 0) {
        hits.push(
          {
            kind: "tx",
            id: hexClean,
            title: `Lookup Transaction 0x${hexClean.slice(0, 14)}…`,
            subtitle: "Open transaction detail view",
            route: `/tx/${hexClean}`,
            badge: "TX",
          },
          {
            kind: "tag32",
            id: hexClean,
            title: `Inspect tag32 0x${hexClean.slice(0, 14)}…`,
            subtitle: "View cross-contract caller tag & note-tag activity",
            route: `/tag/${hexClean}`,
            badge: "TAG32",
          }
        );
      }
      return hits;
    }

    // 4. Text prefix match against DynamoDB directory + known contracts
    const qLower = q.toLowerCase();
    try {
      const srv = await fetchJson<{ hits: UniversalSearchHit[] }>(
        withChain(`/api/v1/search?q=${encodeURIComponent(q)}`, chainId)
      );
      if (srv.hits?.length) hits.push(...srv.hits);
    } catch {
      // ignore backend fallback
    }
    for (const c of knownContractsForChain(chainId)) {
      const hay = `${c.name} ${c.symbol ?? ""} ${c.interfaces.join(" ")} ${c.address}`.toLowerCase();
      if (hay.includes(qLower) && !hits.some((h) => h.id === c.address)) {
        hits.push({
          kind: "contract",
          id: c.address,
          title: `${c.name}${c.symbol ? ` (${c.symbol})` : ""}`,
          subtitle: c.address,
          route: `/contract/${c.address}`,
          badge: c.interfaces.find((i) => i !== "FRC165") ?? "CONTRACT",
        });
      }
    }
    return hits.slice(0, 12);
  },
};

// --- Direct Archive RPC WebSocket Manager (JSON-RPC 2.0 + Push Subscriptions, Zero Polling) ---

export type WsConnectionState = "connecting" | "live" | "polling" | "offline";

export interface FortitudeWsCallbacks {
  onState: (state: WsConnectionState) => void;
  onStatus?: (status: NodeStatus) => void;
  onSupply?: (supply: SupplyResponse) => void;
  onInitialBlocks?: (blocks: BlockRpc[]) => void;
  onBlock?: (block: BlockRpc) => void;
  onPendingTx?: (txHash: string) => void;
  onError?: (message: string) => void;
}

export class FortitudeWsClient {
  private ws: WebSocket | null = null;
  private closed = false;
  private retryTimer: number | null = null;
  private retryDelayMs = 1_000;
  private nextId = 1;
  private pending = new Map<
    number,
    {
      resolve: (val: any) => void;
      reject: (err: Error) => void;
      timer: number;
    }
  >();
  private blocksSubId: string | null = null;
  private pendingTxSubId: string | null = null;

  constructor(
    private readonly chainId: ChainId,
    private readonly callbacks: FortitudeWsCallbacks
  ) {}

  get isOpen(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  connect() {
    const net = NETWORKS[this.chainId];
    if (!net?.live || !net.wsUrl) {
      this.callbacks.onState("offline");
      return;
    }
    this.closed = false;
    const base = net.wsUrl;
    const url = base.includes("?") ? `${base}&mode=rpc` : `${base}?mode=rpc`;
    this.openSocket(url);
  }

  /** Executes a JSON-RPC 2.0 call directly over the active WebSocket (zero HTTP overhead). */
  call<T = any>(method: string, params: unknown[] = [], timeoutMs = 12_000): Promise<T> {
    return new Promise((resolve, reject) => {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        reject(new Error("WebSocket not connected"));
        return;
      }
      const id = this.nextId++;
      const timer = window.setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`WS RPC timeout for ${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.ws.send(JSON.stringify({ jsonrpc: "2.0", id, method, params }));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async refreshStatusAndSupply(): Promise<void> {
    if (!this.isOpen) return;
    const [stRes, supRes] = await Promise.allSettled([
      this.call<NodeStatus>("fort_status", []),
      this.call<SupplyResponse>("fort_getSupply", []),
    ]);
    if (stRes.status === "fulfilled" && stRes.value) {
      this.callbacks.onStatus?.(stRes.value);
    }
    if (supRes.status === "fulfilled" && supRes.value) {
      this.callbacks.onSupply?.(supRes.value);
    }
  }

  async refreshSupply(): Promise<void> {
    if (!this.isOpen) return;
    try {
      const sup = await this.call<SupplyResponse>("fort_getSupply", []);
      if (sup) this.callbacks.onSupply?.(sup);
    } catch {
      // ignore transient WS RPC error
    }
  }

  private rejectAllPending(reason: string) {
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error(reason));
    }
    this.pending.clear();
  }

  private async subscribeOverWs() {
    if (!this.isOpen || this.closed) return;
    try {
      const [blkSubRes, mpSubRes] = await Promise.allSettled([
        this.call<string>("fort_subscribe", ["newBlocks", { include_witnesses: false }]),
        this.call<string>("fort_subscribe", ["newPendingTransactions"]),
      ]);

      if (blkSubRes.status === "fulfilled" && typeof blkSubRes.value === "string") {
        this.blocksSubId = blkSubRes.value;
      } else if (blkSubRes.status === "rejected") {
        this.callbacks.onError?.(blkSubRes.reason?.message || "WebSocket newBlocks subscribe failed");
      }
      if (mpSubRes.status === "fulfilled" && typeof mpSubRes.value === "string") {
        this.pendingTxSubId = mpSubRes.value;
      }
    } catch {
      // ignore
    }
  }

  private openSocket(wsUrl: string) {
    if (this.closed) return;
    try {
      this.callbacks.onState("connecting");
      const ws = new WebSocket(wsUrl);
      this.ws = ws;
      this.blocksSubId = null;
      this.pendingTxSubId = null;

      ws.onopen = () => {
        if (this.closed || this.ws !== ws) return;
        this.retryDelayMs = 1_000;
        this.callbacks.onState("live");
        void this.subscribeOverWs();
      };

      ws.onmessage = (ev) => {
        if (this.closed || this.ws !== ws) return;
        let msg: any;
        try {
          msg = JSON.parse(String(ev.data));
        } catch {
          return;
        }

        // 1. Correlated JSON-RPC response
        if (typeof msg?.id === "number" && this.pending.has(msg.id)) {
          const entry = this.pending.get(msg.id)!;
          this.pending.delete(msg.id);
          clearTimeout(entry.timer);
          if (msg.error) {
            entry.reject(new Error(msg.error.message || `RPC error ${msg.error.code}`));
          } else {
            entry.resolve(msg.result);
          }
          return;
        }

        // 2. Push subscription notification (`fort_subscription`)
        if (msg?.method === "fort_subscription" && msg.params?.result) {
          const subId = msg.params.subscription;
          const res = msg.params.result;
          if (subId === this.blocksSubId || (res && typeof res === "object" && "header" in res)) {
            this.callbacks.onBlock?.(res as BlockRpc);
          } else if (
            subId === this.pendingTxSubId ||
            (res && typeof res === "object" && typeof res.tx_hash === "string")
          ) {
            this.callbacks.onPendingTx?.(res.tx_hash);
          }
        }
      };

      ws.onerror = () => {
        if (this.closed || this.ws !== ws) return;
        this.callbacks.onState("polling");
      };

      ws.onclose = () => {
        if (this.ws === ws) {
          this.ws = null;
        }
        this.rejectAllPending("WebSocket closed");
        if (this.closed) return;
        this.callbacks.onState("polling");
        const delay = this.retryDelayMs;
        this.retryDelayMs = Math.min(15_000, this.retryDelayMs * 2);
        this.retryTimer = window.setTimeout(() => this.openSocket(wsUrl), delay);
      };
    } catch {
      this.callbacks.onState("polling");
    }
  }

  disconnect() {
    this.closed = true;
    if (this.retryTimer !== null) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    this.rejectAllPending("WebSocket disconnected");
    if (this.ws) {
      const ws = this.ws;
      this.ws = null;
      try {
        ws.close();
      } catch {
        // ignore
      }
    }
  }
}
