import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { FortitudeWsClient, fortscanApi, type WsConnectionState } from "../api/client";
import { NETWORKS, type ChainId, type NetworkDef } from "../api/networks";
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
  theme: "light" | "dark";
  toggleTheme: () => void;
  status: NodeStatus | null;
  supply: SupplyResponse | null;
  mempool: MempoolInfo | null;
  latestBlocks: BlockRpc[];
  latestTxs: RecentTxSummary[];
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
        fee = String(s.fee ?? fee);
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
          if (kem.length === 2176 && tag.length === 8 && ct.length === 288 && mac.length === 64) {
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

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [chainId, setChainIdState] = useState<ChainId>(() => {
    const saved = typeof window !== "undefined" ? localStorage.getItem("fortscan_chain") : null;
    return saved === "4134" ? 4134 : 4314;
  });

  const [theme, setTheme] = useState<"light" | "dark">(() => {
    if (typeof window === "undefined") return "light";
    const saved = localStorage.getItem("fortscan_theme");
    if (saved === "dark" || saved === "light") return saved;
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  });

  const [status, setStatus] = useState<NodeStatus | null>(null);
  const [supply, setSupply] = useState<SupplyResponse | null>(null);
  const [mempool, setMempool] = useState<MempoolInfo | null>(null);
  const [latestBlocks, setLatestBlocks] = useState<BlockRpc[]>([]);
  const [latestTxs, setLatestTxs] = useState<RecentTxSummary[]>([]);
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

  const setChainId = useCallback((id: ChainId) => {
    setChainIdState(id);
    localStorage.setItem("fortscan_chain", String(id));
    setStatus(null);
    setSupply(null);
    setMempool(null);
    setLatestBlocks([]);
    setLatestTxs([]);
    setRpcError(null);
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((t) => (t === "dark" ? "light" : "dark"));
  }, []);

  const refreshTip = useCallback(async () => {
    if (fetchingRef.current) return;
    if (!NETWORKS[chainId].live) {
      setLoadingTip(false);
      setRpcError("Mainnet (Chain 4134) is pre-genesis — switch to Maranaia Testnet (4314) for live chain data.");
      return;
    }
    fetchingRef.current = true;
    try {
      const [stRes, supRes, mpRes] = await Promise.allSettled([
        fortscanApi.getStatus(chainId),
        fortscanApi.getSupply(chainId),
        fortscanApi.getMempool(chainId),
      ]);

      if (stRes.status === "fulfilled") {
        const st = stRes.value;
        setStatus(st);
        setRpcError(null);
        const tip = st.finalized_height || st.height;
        if (tip > 0) {
          const from = Math.max(1, tip - 14);
          try {
            const batch = await fortscanApi.getBlocks(chainId, from, tip);
            const sorted = [...(batch.blocks || [])].sort(
              (a, b) => b.header.height - a.header.height
            );
            setLatestBlocks(sorted);
            setLatestTxs(extractRecentTxsFromBlocks(sorted));
          } catch {
            // Keep prior blocks if batch temporarily throttled
          }
        }
      } else {
        const msg =
          stRes.reason instanceof Error
            ? stRes.reason.message
            : "Upstream Maranaia RPC temporarily syncing quorum";
        setRpcError(msg);
      }

      if (supRes.status === "fulfilled") setSupply(supRes.value);
      if (mpRes.status === "fulfilled") setMempool(mpRes.value);
    } finally {
      setLoadingTip(false);
      fetchingRef.current = false;
    }
  }, [chainId]);

  useEffect(() => {
    setLoadingTip(true);
    void refreshTip();
    const poll = window.setInterval(() => {
      void refreshTip();
    }, 6_000);

    const ws = new FortitudeWsClient(
      chainId,
      () => {
        void refreshTip();
      },
      setWsState
    );
    ws.connect();

    return () => {
      clearInterval(poll);
      ws.disconnect();
    };
  }, [chainId, refreshTip]);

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
      if (!session || session.chainId !== chainId) {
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

  const value = useMemo<AppContextValue>(
    () => ({
      chainId,
      network,
      setChainId,
      theme,
      toggleTheme,
      status,
      supply,
      mempool,
      latestBlocks,
      latestTxs,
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
      theme,
      toggleTheme,
      status,
      supply,
      mempool,
      latestBlocks,
      latestTxs,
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
