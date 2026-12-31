import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { FortitudeWsClient, fortscanApi, type WsConnectionState } from "../api/client";
import {
  NETWORKS,
  chainIdFromPath,
  netPath as buildNetPath,
  switchNetworkPath,
  type ChainId,
  type NetworkDef,
} from "../api/networks";
import type { BlockRpc, MempoolInfo, NodeStatus, SupplyResponse } from "../api/types";
import {
  honeypotClient,
  type DecryptedNoteView,
  type EncryptedNoteWire,
  type ViewSessionGrant,
  type WriteCallReceipt,
  type WriteCallRequest,
  type WriteSessionGrant,
} from "../wallet/client";
import { normalizeHex } from "../codec/fip4";
import { FIP101_CONFIG_STORAGE_KEY_HEX, parseFip101ConfigGenesisMs } from "../crypto/verify";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";

export interface RecentTxSummary {
  tx_hash: string;
  block_height: number;
  timestamp_ms: number;
  kindLabel: string;
  targetContract?: string;
  selectorHex?: string;
  nullifierCount: number;
  outputCount: number;
  fee: string;
  success: boolean;
  finalized: boolean;
  encryptedNotes: EncryptedNoteWire[];
}

interface AppContextValue {
  chainId: ChainId;
  network: NetworkDef;
  setChainId: (id: ChainId) => void;
  netPath: (subPath: string) => string;
  theme: "light" | "dark";
  toggleTheme: () => void;
  status: NodeStatus | null;
  supply: SupplyResponse | null;
  vestingGenesisMs: number | null;
  latestBlockTimestampMs: number | null;
  mempool: MempoolInfo | null;
  latestBlocks: BlockRpc[];
  latestTxs: RecentTxSummary[];
  freshBlockHeights: ReadonlySet<number>;
  freshTxHashes: ReadonlySet<string>;
  rpcError: string | null;
  wsState: WsConnectionState;
  loadingTip: boolean;
  refreshTip: () => Promise<void>;
  // Origin-isolated Honeypot sessions (ZERO keys in Fortscan!)
  viewSession: ViewSessionGrant | null;
  viewRemainingMin: number;
  writeSession: WriteSessionGrant | null;
  walletBusy: boolean;
  walletError: string | null;
  connectViewSession: () => Promise<ViewSessionGrant | null>;
  revokeViewSession: () => Promise<void>;
  connectWriteSession: (contractAllowlist?: string[]) => Promise<WriteSessionGrant | null>;
  revokeWriteSession: () => Promise<void>;
  requestWriteCall: (req: Omit<WriteCallRequest, "writeSessionId">) => Promise<WriteCallReceipt>;
  decryptTxNotes: (
    txHash: string,
    blockHeight: number,
    notes: EncryptedNoteWire[]
  ) => Promise<DecryptedNoteView[]>;
  decryptedCache: Record<string, DecryptedNoteView[]>;
}

const AppContext = createContext<AppContextValue | null>(null);

export function extractRecentTxsFromBlocks(blocks: BlockRpc[]): RecentTxSummary[] {
  const out: RecentTxSummary[] = [];
  for (const blk of blocks) {
    const h = blk.header.height;
    const ts = blk.header.timestamp_ms;
    const finalized = Boolean(blk.finalized);
    const receipts = blk.receipts || [];
    const txs = blk.txs || [];
    for (let i = 0; i < txs.length; i++) {
      const tx = txs[i];
      const rcpt = receipts[i];
      const txHash = rcpt ? normalizeHex(rcpt.tx_hash, false) : `${h}-${i}`;
      let kindLabel = "Shielded Transfer";
      let targetContract: string | undefined;
      let selectorHex: string | undefined;
      let nullifierCount = 0;
      let outputCount = 0;
      let fee = rcpt ? String(rcpt.gas_paid ?? "0") : "0";
      const encryptedNotes: EncryptedNoteWire[] = [];

      if (tx && typeof tx.kind === "object" && "Shielded" in tx.kind) {
        const s = tx.kind.Shielded;
        nullifierCount = s.nullifiers?.length ?? 0;
        outputCount = s.output_commitments?.length ?? 0;
        // Preserve non-zero sponsored rcpt.gas_paid instead of overwriting with s.fee == "0" (FORTSCAN-016)
        const sFeeStr = s.fee !== undefined && s.fee !== null ? String(s.fee) : "";
        if ((fee === "0" || !fee) && sFeeStr && sFeeStr !== "0") {
          fee = sFeeStr;
        }
        targetContract = s.target_contract ?? rcpt?.deployed_contract ?? undefined;
        const payloadHex = normalizeHex(s.payload, false);
        if (payloadHex.length >= 8) {
          selectorHex = `0x${payloadHex.slice(0, 8)}`;
        }
        if (s.deploy_salt || rcpt?.deployed_contract) {
          kindLabel = payloadHex.startsWith("464f5254434c4e31")
            ? "Contract Clone (FORTCLN1)"
            : "Contract Deploy";
        } else if (targetContract) {
          kindLabel = selectorHex === "0x00000000" ? "Contract Init" : "Contract Call";
        } else {
          kindLabel = "Shielded Transfer";
        }
        (s.encrypted_notes || []).forEach((n, idx) => {
          const kem = normalizeHex(n.kem_ciphertext, false);
          const tag = normalizeHex(n.ephemeral_tag, false);
          const ct = normalizeHex(n.ciphertext, false);
          const mac = normalizeHex(n.mac, false);
          const cm = s.output_commitments?.[idx]
            ? normalizeHex(s.output_commitments[idx], false)
            : undefined;
          if (
            (kem.length === 3136 || kem.length === 2176) &&
            tag.length === 8 &&
            ct.length === 288 &&
            mac.length === 64
          ) {
            encryptedNotes.push({
              outputIndex: idx,
              kemCiphertextHex: kem,
              ephemeralTagHex: tag,
              ciphertextHex: ct,
              macHex: mac,
              commitmentHex: cm,
            });
          }
        });
      } else if (tx && typeof tx.kind === "object" && "System" in tx.kind) {
        kindLabel = "System Consensus Tx";
      } else if (tx && typeof tx.kind === "object" && "Public" in tx.kind) {
        kindLabel = "Legacy Public Tx";
      }

      out.push({
        tx_hash: txHash,
        block_height: h,
        timestamp_ms: ts,
        kindLabel,
        targetContract,
        selectorHex,
        nullifierCount,
        outputCount,
        fee,
        success: rcpt ? Boolean(rcpt.success) : true,
        finalized,
        encryptedNotes,
      });
    }
  }
  return out;
}

function mergeRecentTxs(
  incoming: RecentTxSummary[],
  existing: RecentTxSummary[]
): RecentTxSummary[] {
  const byHash = new Map<string, RecentTxSummary>();
  for (const tx of existing) {
    byHash.set(tx.tx_hash, tx);
  }
  for (const tx of incoming) {
    const prev = byHash.get(tx.tx_hash);
    if (prev) {
      byHash.set(tx.tx_hash, {
        ...tx,
        encryptedNotes: tx.encryptedNotes.length > 0 ? tx.encryptedNotes : prev.encryptedNotes,
      });
    } else {
      byHash.set(tx.tx_hash, tx);
    }
  }
  return Array.from(byHash.values())
    .sort((a, b) => {
      if (b.block_height !== a.block_height) return b.block_height - a.block_height;
      if (b.timestamp_ms !== a.timestamp_ms) return b.timestamp_ms - a.timestamp_ms;
      return a.tx_hash.localeCompare(b.tx_hash);
    })
    .slice(0, 100);
}

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const location = useLocation();
  const navigate = useNavigate();

  const [chainId, setChainIdState] = useState<ChainId>(() => {
    if (typeof window !== "undefined") {
      const fromUrl = chainIdFromPath(window.location.pathname);
      if (fromUrl !== null) return fromUrl;
      const saved = localStorage.getItem("fortscan_chain");
      if (saved === "4134") return 4134;
    }
    return 4314;
  });

  const [theme, setTheme] = useState<"light" | "dark">(() => {
    if (typeof window === "undefined") return "light";
    const saved = localStorage.getItem("fortscan_theme");
    if (saved === "dark" || saved === "light") return saved;
    return "light";
  });

  const [status, setStatus] = useState<NodeStatus | null>(null);
  const [supply, setSupply] = useState<SupplyResponse | null>(null);
  const [vestingGenesisMs, setVestingGenesisMs] = useState<number | null>(
    () => NETWORKS[chainId].vestingGenesisMs ?? null
  );
  const [mempool, setMempool] = useState<MempoolInfo | null>(null);
  const [latestBlocks, setLatestBlocks] = useState<BlockRpc[]>([]);
  const [latestTxs, setLatestTxs] = useState<RecentTxSummary[]>([]);
  const [freshBlockHeights, setFreshBlockHeights] = useState<Set<number>>(() => new Set());
  const [freshTxHashes, setFreshTxHashes] = useState<Set<string>>(() => new Set());
  const [rpcError, setRpcError] = useState<string | null>(null);
  const [wsState, setWsState] = useState<WsConnectionState>("connecting");
  const [loadingTip, setLoadingTip] = useState(true);

  const [viewSession, setViewSession] = useState<ViewSessionGrant | null>(null);
  const [writeSession, setWriteSession] = useState<WriteSessionGrant | null>(null);
  const [walletBusy, setWalletBusy] = useState(false);
  const [walletError, setWalletError] = useState<string | null>(null);
  const [decryptedCache, setDecryptedCache] = useState<Record<string, DecryptedNoteView[]>>({});
  const [nowMs, setNowMs] = useState(() => Date.now());

  const network = NETWORKS[chainId];
  const fetchingRef = useRef(false);
  const wsRef = useRef<FortitudeWsClient | null>(null);
  const pendingTxSetRef = useRef<Set<string>>(new Set());
  const initialRestLoadedRef = useRef(false);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") root.classList.add("dark");
    else root.classList.remove("dark");
    localStorage.setItem("fortscan_theme", theme);
  }, [theme]);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 15_000);
    return () => clearInterval(id);
  }, []);

  // Auto-expire viewSession locally when TTL elapses
  useEffect(() => {
    if (viewSession && nowMs >= viewSession.expiresAtMs) {
      setViewSession(null);
    }
  }, [viewSession, nowMs]);

  const markFreshBlock = useCallback((height: number) => {
    setFreshBlockHeights((prev) => {
      const next = new Set(prev);
      next.add(height);
      return next;
    });
    window.setTimeout(() => {
      setFreshBlockHeights((prev) => {
        if (!prev.has(height)) return prev;
        const next = new Set(prev);
        next.delete(height);
        return next;
      });
    }, 1300);
  }, []);

  const markFreshTxs = useCallback((hashes: string[]) => {
    if (hashes.length === 0) return;
    setFreshTxHashes((prev) => {
      const next = new Set(prev);
      for (const h of hashes) next.add(h);
      return next;
    });
    window.setTimeout(() => {
      setFreshTxHashes((prev) => {
        let changed = false;
        const next = new Set(prev);
        for (const h of hashes) {
          if (next.delete(h)) changed = true;
        }
        return changed ? next : prev;
      });
    }, 1300);
  }, []);

  // Keep chainId synced whenever the user navigates to a `/mainnet/...` or `/testnet-maranaia/...` deep link
  useEffect(() => {
    const fromUrl = chainIdFromPath(location.pathname);
    if (fromUrl !== null && fromUrl !== chainId) {
      setChainIdState(fromUrl);
      localStorage.setItem("fortscan_chain", String(fromUrl));
      setStatus(null);
      setSupply(null);
      setVestingGenesisMs(NETWORKS[fromUrl].vestingGenesisMs ?? null);
      setMempool(null);
      setLatestBlocks([]);
      setLatestTxs([]);
      setFreshBlockHeights(new Set());
      setFreshTxHashes(new Set());
      setRpcError(null);
    }
  }, [location.pathname, chainId]);

  const setChainId = useCallback(
    (id: ChainId) => {
      if (!location.pathname.startsWith("/oauth/")) {
        const nextUrl = switchNetworkPath(location.pathname, location.search, location.hash, id);
        const currentUrl = `${location.pathname}${location.search}${location.hash}`;
        if (nextUrl !== currentUrl) {
          navigate(nextUrl);
        }
      }
      if (id === chainId) {
        return;
      }
      setChainIdState(id);
      localStorage.setItem("fortscan_chain", String(id));
      setStatus(null);
      setSupply(null);
      setVestingGenesisMs(NETWORKS[id].vestingGenesisMs ?? null);
      setMempool(null);
      setLatestBlocks([]);
      setLatestTxs([]);
      setFreshBlockHeights(new Set());
      setFreshTxHashes(new Set());
      setRpcError(null);
    },
    [chainId, location.pathname, location.search, location.hash, navigate]
  );

  const netPath = useCallback((subPath: string) => buildNetPath(chainId, subPath), [chainId]);

  const toggleTheme = useCallback(() => {
    setTheme((t) => (t === "dark" ? "light" : "dark"));
  }, []);

  const refreshTipHttp = useCallback(async () => {
    if (fetchingRef.current) return;
    if (!NETWORKS[chainId].live) {
      setLoadingTip(false);
      setRpcError(null);
      return;
    }
    fetchingRef.current = true;
    try {
      const [stRes, supRes, mpRes, txsRes] = await Promise.allSettled([
        fortscanApi.getStatus(chainId),
        fortscanApi.getSupply(chainId),
        fortscanApi.getMempool(chainId),
        fortscanApi.getRecentTxs(chainId, 100),
      ]);

      if (txsRes.status === "fulfilled" && Array.isArray(txsRes.value.items)) {
        const applyIndexed = (items: typeof txsRes.value.items) => {
          const mapped: RecentTxSummary[] = items.map((it) => ({
            tx_hash: normalizeHex(it.tx_hash, false),
            block_height: it.block_height,
            timestamp_ms: it.timestamp_ms,
            kindLabel: it.kind_label,
            targetContract: it.target_contract,
            selectorHex: it.selector_hex,
            nullifierCount: it.nullifier_count,
            outputCount: it.output_count,
            fee: it.fee,
            success: it.success,
            finalized: it.finalized,
            encryptedNotes: [],
          }));
          setLatestTxs((prev) => mergeRecentTxs(mapped, prev));
        };
        applyIndexed(txsRes.value.items);
        if (!txsRes.value.complete && txsRes.value.items.length < 15) {
          void fortscanApi
            .getRecentTxs(chainId, 100)
            .then((next) => {
              if (Array.isArray(next.items) && next.items.length > 0) {
                applyIndexed(next.items);
              }
            })
            .catch(() => {});
        }
      }

      if (stRes.status === "fulfilled") {
        const st = stRes.value;
        setStatus((prev) => {
          if (!prev) return st;
          // Preserve any newer block height already pushed via WebSocket while merging full status fields
          return {
            ...st,
            height: Math.max(st.height, prev.height),
            finalized_height: Math.max(st.finalized_height, prev.finalized_height),
          };
        });
        setRpcError(null);
        const tip = st.finalized_height || st.height;
        if (tip > 0) {
          const from = Math.max(1, tip - 14);
          try {
            const batch = await fortscanApi.getBlocks(chainId, from, tip);
            const fetched = batch.blocks || [];
            if (fetched.length > 0) {
              initialRestLoadedRef.current = true;
            }
            setLatestBlocks((prev) => {
              const byHeight = new Map<number, BlockRpc>();
              for (const b of fetched) byHeight.set(b.header.height, b);
              for (const b of prev) byHeight.set(b.header.height, b);
              const merged = Array.from(byHeight.values())
                .sort((a, b) => b.header.height - a.header.height)
                .slice(0, 25);
              const blockTxs = extractRecentTxsFromBlocks(merged);
              if (blockTxs.length > 0) {
                setLatestTxs((prevTxs) => mergeRecentTxs(blockTxs, prevTxs));
              }
              return merged;
            });
          } catch (err) {
            console.error("[fortscan:rpc] getBlocksBatch failed", formatErrorLogMeta(err));
          }
        }
      } else {
        console.error("[fortscan:rpc] getStatus failed", formatErrorLogMeta(stRes.reason));
        const msg =
          stRes.reason instanceof Error
            ? stRes.reason.message
            : "Upstream Maranaia RPC temporarily syncing quorum";
        setRpcError(msg);
      }

      if (supRes.status === "fulfilled") setSupply(supRes.value);
      if (mpRes.status === "fulfilled") {
        const mp = mpRes.value;
        pendingTxSetRef.current = new Set(
          (mp.tx_hashes || []).map((h) => normalizeHex(h, false))
        );
        setMempool(mp);
      }
    } finally {
      setLoadingTip(false);
      fetchingRef.current = false;
    }
  }, [chainId]);

  const refreshTip = useCallback(async () => {
    if (!NETWORKS[chainId].live) return;
    if (wsRef.current?.isOpen) {
      await Promise.allSettled([
        wsRef.current.refreshStatusAndSupply(),
        fortscanApi.getRecentTxs(chainId, 100).then((res) => {
          if (Array.isArray(res.items)) {
            const mapped: RecentTxSummary[] = res.items.map((it) => ({
              tx_hash: normalizeHex(it.tx_hash, false),
              block_height: it.block_height,
              timestamp_ms: it.timestamp_ms,
              kindLabel: it.kind_label,
              targetContract: it.target_contract,
              selectorHex: it.selector_hex,
              nullifierCount: it.nullifier_count,
              outputCount: it.output_count,
              fee: it.fee,
              success: it.success,
              finalized: it.finalized,
              encryptedNotes: [],
            }));
            setLatestTxs((prev) => mergeRecentTxs(mapped, prev));
          }
        }),
      ]);
      return;
    }
    await refreshTipHttp();
  }, [chainId, refreshTipHttp]);

  // Load authoritative on-chain FIP-101 vesting genesis timestamp from Role 0 config storage once per chain.
  // Falls back immediately to `NETWORKS[chainId].vestingGenesisMs` so first paint has zero flicker.
  useEffect(() => {
    const net = NETWORKS[chainId];
    setVestingGenesisMs(net.vestingGenesisMs ?? null);
    if (!net.live) return;
    const role0 = net.vestingContracts.find((c) => c.role === 0);
    if (!role0) return;
    let active = true;
    fortscanApi
      .getStorageAt(chainId, role0.address, FIP101_CONFIG_STORAGE_KEY_HEX)
      .then((res) => {
        if (!active) return;
        const parsed = parseFip101ConfigGenesisMs(res?.value_hex);
        if (parsed !== null) {
          setVestingGenesisMs(parsed);
        }
      })
      .catch(() => {
        // Keep static fallback from NETWORKS[chainId].vestingGenesisMs
      });
    return () => {
      active = false;
    };
  }, [chainId]);

  // 1. Fetch initial view ONCE over REST (cached status, supply, mempool, latest 25 blocks, and recent txs index).
  // 2. Stream all subsequent live updates strictly over WebSocket (`newBlocks` + `newPendingTransactions` + `fort_getSupply`)
  //    with zero ongoing REST polling.
  useEffect(() => {
    if (!NETWORKS[chainId].live) {
      setWsState("offline");
      setLoadingTip(false);
      setRpcError(null);
      return;
    }

    setLoadingTip(true);
    pendingTxSetRef.current.clear();
    initialRestLoadedRef.current = false;

    // Immediate one-shot REST snapshot so all 25 recent blocks, KPIs, and supply render on first paint
    void refreshTipHttp();

    let lastSupplyWsRefreshAt = 0;
    let trailingSupplyTimer: number | null = null;
    let hadConnectedOnce = false;

    const scheduleSupplyWsRefresh = () => {
      const now = Date.now();
      const elapsed = now - lastSupplyWsRefreshAt;
      if (elapsed >= 1_000) {
        lastSupplyWsRefreshAt = now;
        if (trailingSupplyTimer !== null) {
          clearTimeout(trailingSupplyTimer);
          trailingSupplyTimer = null;
        }
        void ws.refreshSupply();
      } else if (trailingSupplyTimer === null) {
        trailingSupplyTimer = window.setTimeout(() => {
          trailingSupplyTimer = null;
          lastSupplyWsRefreshAt = Date.now();
          void ws.refreshSupply();
        }, 1_000 - elapsed);
      }
    };

    const ws = new FortitudeWsClient(chainId, {
      onState: (next) => {
        setWsState(next);
        if (next === "polling") {
          initialRestLoadedRef.current = false;
        } else if (next === "live") {
          if (!initialRestLoadedRef.current) {
            // Backfill once over REST if initial load occurred while upstream RPC was restarting
            void refreshTipHttp();
          } else if (hadConnectedOnce) {
            // Reconnected after a drop: resync status & supply immediately over WS
            void ws.refreshStatusAndSupply();
          }
          hadConnectedOnce = true;
        }
      },
      onStatus: (st) => {
        setStatus(st);
        const hashes = Array.from(pendingTxSetRef.current);
        setMempool({
          count: st.mempool_len ?? hashes.length,
          bytes: 0,
          tx_hashes: hashes,
        });
        setRpcError(null);
        setLoadingTip(false);
      },
      onSupply: (sup) => {
        setSupply(sup);
      },
      onBlock: (blk) => {
        setRpcError(null);
        setLoadingTip(false);

        const h = blk.header.height;
        const includedHashes: string[] = Array.isArray((blk as any).tx_hashes)
          ? (blk as any).tx_hashes
          : [];
        for (const txH of includedHashes) {
          pendingTxSetRef.current.delete(normalizeHex(txH, false));
        }
        const remainingHashes = Array.from(pendingTxSetRef.current);
        const remainingPending = remainingHashes.length;

        setMempool((prev) => ({
          count: remainingPending,
          bytes: remainingPending === 0 ? 0 : (prev?.bytes ?? 0),
          tx_hashes: remainingHashes,
        }));
        setStatus((prev) => {
          if (!prev) return prev;
          const nextHeight = Math.max(prev.height, h);
          const nextFinalized = blk.finalized
            ? Math.max(prev.finalized_height, h)
            : prev.finalized_height;
          return {
            ...prev,
            protocol_version: blk.header.protocol_version ?? prev.protocol_version,
            height: nextHeight,
            finalized_height: nextFinalized,
            state_root: blk.header.state_root ? normalizeHex(blk.header.state_root, false) : prev.state_root,
            accounts_root: blk.header.accounts_root ? normalizeHex(blk.header.accounts_root, false) : prev.accounts_root,
            note_root: blk.header.note_root ? normalizeHex(blk.header.note_root, false) : prev.note_root,
            nullifier_root: blk.header.nullifier_root ? normalizeHex(blk.header.nullifier_root, false) : prev.nullifier_root,
            bft_round: blk.header.round ?? prev.bft_round,
            mempool_len: remainingPending,
          };
        });

        setLatestBlocks((prev) => {
          const isNew = prev.length > 0 && !prev.some((b) => b.header.height === h);
          if (isNew) {
            markFreshBlock(h);
          }
          const byHeight = new Map<number, BlockRpc>();
          byHeight.set(h, blk);
          for (const b of prev) {
            if (!byHeight.has(b.header.height)) byHeight.set(b.header.height, b);
          }
          return Array.from(byHeight.values())
            .sort((a, b) => b.header.height - a.header.height)
            .slice(0, 25);
        });

        const blockTxs = extractRecentTxsFromBlocks([blk]);
        if (blockTxs.length > 0) {
          setLatestTxs((prev) => {
            const existingHashes = new Set(prev.map((t) => t.tx_hash));
            const newlyArrived = blockTxs
              .map((t) => t.tx_hash)
              .filter((txh) => !existingHashes.has(txh));
            if (prev.length > 0 && newlyArrived.length > 0) {
              markFreshTxs(newlyArrived);
            }
            return mergeRecentTxs(blockTxs, prev);
          });
        }

        // Keep supply live over the SAME WebSocket on every new block (throttled to <=1 req/s during bursts)
        scheduleSupplyWsRefresh();
      },
      onPendingTx: (txHash) => {
        pendingTxSetRef.current.add(normalizeHex(txHash, false));
        const hashes = Array.from(pendingTxSetRef.current);
        setMempool((prev) => ({
          count: hashes.length,
          bytes: prev?.bytes ?? 0,
          tx_hashes: hashes,
        }));
        setStatus((prev) => (prev ? { ...prev, mempool_len: hashes.length } : prev));
      },
      onError: (msg) => {
        setRpcError(msg);
      },
    });

    wsRef.current = ws;
    ws.connect();

    return () => {
      if (trailingSupplyTimer !== null) {
        clearTimeout(trailingSupplyTimer);
        trailingSupplyTimer = null;
      }
      ws.disconnect();
      if (wsRef.current === ws) wsRef.current = null;
    };
  }, [chainId, refreshTipHttp]);

  // Fallback HTTP polling activates ONLY if WebSocket drops (`wsState === "polling"`)
  // and stops immediately as soon as WebSocket reconnects (`wsState === "live"`).
  useEffect(() => {
    if (wsState !== "polling" || !NETWORKS[chainId].live) return;
    const fallbackPoll = window.setInterval(() => {
      void refreshTipHttp();
    }, 15_000);
    return () => clearInterval(fallbackPoll);
  }, [wsState, chainId, refreshTipHttp]);

  const connectViewSession = useCallback(async () => {
    setWalletBusy(true);
    setWalletError(null);
    try {
      const grant = await honeypotClient.connectViewSession({
        chainId,
        ttlSeconds: 1800,
      });
      setViewSession(grant);
      return grant;
    } catch (err) {
      console.error("[fortscan:wallet] connectViewSession failed", formatErrorLogMeta(err));
      setWalletError(err instanceof Error ? err.message : "Failed to connect Honeypot view session");
      return null;
    } finally {
      setWalletBusy(false);
    }
  }, [chainId]);

  const revokeViewSession = useCallback(async () => {
    if (viewSession) {
      await honeypotClient.revokeViewSession(viewSession.sessionId);
    }
    setViewSession(null);
    setDecryptedCache({});
  }, [viewSession]);

  const connectWriteSession = useCallback(
    async (contractAllowlist?: string[]) => {
      setWalletBusy(true);
      setWalletError(null);
      try {
        const grant = await honeypotClient.connectWriteSession({
          chainId,
          contractAllowlist,
        });
        setWriteSession(grant);
        return grant;
      } catch (err) {
        console.error("[fortscan:wallet] connectWriteSession failed", formatErrorLogMeta(err));
        setWalletError(
          err instanceof Error ? err.message : "Failed to connect Honeypot write session"
        );
        return null;
      } finally {
        setWalletBusy(false);
      }
    },
    [chainId]
  );

  const revokeWriteSession = useCallback(async () => {
    if (writeSession) {
      await honeypotClient.revokeWriteSession(writeSession.writeSessionId);
    }
    setWriteSession(null);
  }, [writeSession]);

  const decryptTxNotes = useCallback(
    async (txHash: string, blockHeight: number, notes: EncryptedNoteWire[]) => {
      let session = viewSession;
      if (!session || Date.now() >= session.expiresAtMs) {
        session = await connectViewSession();
        if (!session) throw new Error("Honeypot view session required");
      }
      const res = await honeypotClient.decryptNotes({
        sessionId: session.sessionId,
        txHash,
        blockHeight,
        notes,
      });
      setDecryptedCache((prev) => ({ ...prev, [txHash]: res }));
      return res;
    },
    [viewSession, connectViewSession]
  );

  const requestWriteCall = useCallback(
    async (req: Omit<WriteCallRequest, "writeSessionId">) => {
      let session = writeSession;
      if (
        !session ||
        session.chainId !== chainId ||
        (session.expiresAtMs !== undefined && Date.now() >= session.expiresAtMs)
      ) {
        session = await connectWriteSession([req.contractAddress]);
        if (!session) throw new Error("Honeypot write session required");
      }
      return honeypotClient.requestWriteCall({
        ...req,
        writeSessionId: session.writeSessionId,
      });
    },
    [writeSession, chainId, connectWriteSession]
  );

  const viewRemainingMin = viewSession
    ? Math.max(0, Math.ceil((viewSession.expiresAtMs - nowMs) / 60_000))
    : 0;

  const latestBlockTimestampMs = useMemo(() => {
    const blkTs = latestBlocks[0]?.header.timestamp_ms;
    if (typeof blkTs === "number" && Number.isFinite(blkTs) && blkTs > 0) {
      return blkTs;
    }
    const attTs = supply?.finality_certificate?.attestations?.[0]?.timestamp_ms;
    if (typeof attTs === "number" && Number.isFinite(attTs) && attTs > 0) {
      return attTs;
    }
    return null;
  }, [latestBlocks, supply]);

  const value = useMemo<AppContextValue>(
    () => ({
      chainId,
      network,
      setChainId,
      netPath,
      theme,
      toggleTheme,
      status,
      supply,
      vestingGenesisMs,
      latestBlockTimestampMs,
      mempool,
      latestBlocks,
      latestTxs,
      freshBlockHeights,
      freshTxHashes,
      rpcError,
      wsState,
      loadingTip,
      refreshTip,
      viewSession,
      viewRemainingMin,
      writeSession,
      walletBusy,
      walletError,
      connectViewSession,
      revokeViewSession,
      connectWriteSession,
      revokeWriteSession,
      requestWriteCall,
      decryptTxNotes,
      decryptedCache,
    }),
    [
      chainId,
      network,
      setChainId,
      netPath,
      theme,
      toggleTheme,
      status,
      supply,
      vestingGenesisMs,
      latestBlockTimestampMs,
      mempool,
      latestBlocks,
      latestTxs,
      freshBlockHeights,
      freshTxHashes,
      rpcError,
      wsState,
      loadingTip,
      refreshTip,
      viewSession,
      viewRemainingMin,
      writeSession,
      walletBusy,
      walletError,
      connectViewSession,
      revokeViewSession,
      connectWriteSession,
      revokeWriteSession,
      requestWriteCall,
      decryptTxNotes,
      decryptedCache,
    ]
  );

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
};

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error("useApp must be used inside AppProvider");
  return ctx;
}
