import React, { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import {
  CheckCircle2,
  Code2,
  Database,
  Download,
  Eye,
  FileCode2,
  Image as ImageIcon,
  Layers,
  Lock,
  Play,
  Send,
  ShieldCheck,
  Sparkles,
  Users,
} from "lucide-react";
import { fortscanApi } from "../api/client";
import type {
  CodeInfoRpc,
  ContractRecord,
  ContractTxRecord,
  CustodyInfoRpc,
  DecodedLogRpc,
  NftItemRecord,
  TokenHolderRecord,
  VerifiedSourceBundle,
} from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge, StandardPill } from "../components/PrivacyBadge";
import { ContractStorageTab } from "../components/contract/ContractStorageTab";
import { ContractReadTab, ContractWriteTab } from "../components/contract/ContractReadWriteTabs";
import {
  bytesToHex,
  decodeFip4Value,
  encodeFip4Arg,
  fip4Selector,
  formatRelativeTime,
  formatUnits,
  hexToBytes,
} from "../codec/fip4";
import {
  buildStandardAbi,
  FRC_STANDARDS,
  isFrc134Contract,
  isPublicHolderContract,
  isShieldedContract,
  lookupSelectorName,
} from "../codec/standards";
import { honeypotClient, type DecryptedContractActivityView } from "../wallet/client";

type ContractTabId = "txs" | "holders" | "code" | "storage" | "read" | "write";

const MAX_CODE_BYTES = 65_536;

export const ContractDetailPage: React.FC = () => {
  const { addr = "" } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const { chainId, viewSession, connectViewSession } = useApp();

  const initialTab = (): ContractTabId => {
    const h = location.hash.replace(/^#/, "") as ContractTabId;
    if (["txs", "holders", "code", "storage", "read", "write"].includes(h)) return h;
    return "txs";
  };

  const [tab, setTab] = useState<ContractTabId>(initialTab);
  const [meta, setMeta] = useState<ContractRecord | null>(null);
  const [codeInfo, setCodeInfo] = useState<CodeInfoRpc | null>(null);
  const [custody, setCustody] = useState<CustodyInfoRpc | null>(null);
  const [sourceBundle, setSourceBundle] = useState<VerifiedSourceBundle | null>(null);
  const [detectedStandards, setDetectedStandards] = useState<string[]>([]);
  const [txs, setTxs] = useState<ContractTxRecord[]>([]);
  const [holders, setHolders] = useState<TokenHolderRecord[]>([]);
  const [nfts, setNfts] = useState<NftItemRecord[]>([]);
  const [logs, setLogs] = useState<DecodedLogRpc[]>([]);
  const [totalSupply, setTotalSupply] = useState<string | null>(null);
  const [shieldedRoot, setShieldedRoot] = useState<string | null>(null);
  const [noteCount, setNoteCount] = useState<string | null>(null);
  const [selectedSourceFile, setSelectedSourceFile] = useState<string>("");
  const [loading, setLoading] = useState(true);

  // Shielded personal decryption state via Honeypot View Oracle
  const [shieldedHoldings, setShieldedHoldings] = useState<DecryptedContractActivityView | null>(
    null
  );
  const [decryptingHoldings, setDecryptingHoldings] = useState(false);
  const [holdingsErr, setHoldingsErr] = useState<string | null>(null);

  useEffect(() => {
    const h = location.hash.replace(/^#/, "") as ContractTabId;
    if (["txs", "holders", "code", "storage", "read", "write"].includes(h)) setTab(h);
  }, [location.hash]);

  const selectTab = (next: ContractTabId) => {
    setTab(next);
    navigate(`#${next}`, { replace: true });
  };

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      setShieldedHoldings(null);
      setHoldingsErr(null);

      const [metaR, codeR, custR, srcR, txsR, holdR, nftR, logsR] = await Promise.allSettled([
        fortscanApi.getContractMeta(chainId, addr),
        fortscanApi.getCode(chainId, addr),
        fortscanApi.getCustody(chainId, addr),
        fortscanApi.getVerifiedSource(chainId, addr),
        fortscanApi.getContractTxs(chainId, addr, 50),
        fortscanApi.getTokenHolders(chainId, addr, 100),
        fortscanApi.getNftItems(chainId, addr, 48),
        fortscanApi.getLogs(chainId, { address: addr, limit: 50 }),
      ]);
      if (!active) return;

      const loadedMeta = metaR.status === "fulfilled" ? metaR.value : null;
      setMeta(loadedMeta);
      if (codeR.status === "fulfilled") setCodeInfo(codeR.value);
      if (custR.status === "fulfilled") setCustody(custR.value);
      if (srcR.status === "fulfilled" && srcR.value) {
        setSourceBundle(srcR.value);
        const firstFile = Object.keys(srcR.value.files || {})[0] || "";
        setSelectedSourceFile(firstFile);
      } else {
        setSourceBundle(null);
      }
      if (txsR.status === "fulfilled") setTxs(txsR.value.items || []);
      if (holdR.status === "fulfilled") setHolders(holdR.value.items || []);
      if (nftR.status === "fulfilled") setNfts(nftR.value.items || []);
      if (logsR.status === "fulfilled") setLogs(logsR.value.logs || []);

      // Live FRC-165 interface probe + totalSupply() / shieldedRoot() / noteCount()
      const detected = new Set<string>(loadedMeta?.interfaces || []);
      try {
        const supportsSel = fip4Selector("supportsInterface(bytes4)");
        const probes = await Promise.allSettled(
          FRC_STANDARDS.map(async (std) => {
            const callData = bytesToHex(
              new Uint8Array([...supportsSel, ...encodeFip4Arg("bytes4", std.interfaceId)]),
              false
            );
            const res = await fortscanApi.callContract(chainId, { to: addr, data_hex: callData });
            const out = hexToBytes(res.output_hex);
            return out.length > 0 && out[0] === 1 ? std.id : null;
          })
        );
        for (const p of probes) {
          if (p.status === "fulfilled" && p.value) detected.add(p.value);
        }
      } catch {
        // RPC offline fallback keeps metadata standards
      }

      if (active) setDetectedStandards(Array.from(detected));

      // Query aggregate supply / shieldedRoot / noteCount best-effort
      const readSimple = async (sig: string, retType: string) => {
        const res = await fortscanApi.callContract(chainId, {
          to: addr,
          data_hex: bytesToHex(fip4Selector(sig), false),
        });
        return decodeFip4Value(retType, hexToBytes(res.output_hex)).formatted;
      };
      const [tsR, srR, ncR] = await Promise.allSettled([
        readSimple("totalSupply()", "uint256"),
        readSimple("shieldedRoot()", "bytes32"),
        readSimple("noteCount()", "u64"),
      ]);
      if (!active) return;
      if (tsR.status === "fulfilled") setTotalSupply(tsR.value);
      if (srR.status === "fulfilled") setShieldedRoot(srR.value);
      if (ncR.status === "fulfilled") setNoteCount(ncR.value);

      setLoading(false);
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId, addr]);

  const interfaces = useMemo(() => {
    const s = new Set([...(meta?.interfaces || []), ...detectedStandards]);
    return Array.from(s);
  }, [meta, detectedStandards]);

  const shielded = isShieldedContract(interfaces);
  const publicHolder = isPublicHolderContract(interfaces);
  const isFrc134 = isFrc134Contract(interfaces);
  const isNft = interfaces.some((i) => ["FRC721", "FRC1155"].includes(i.toUpperCase()));
  const decimals = meta?.decimals ?? 18;
  const abi = useMemo(
    () => buildStandardAbi(interfaces, sourceBundle?.abi),
    [interfaces, sourceBundle]
  );

  const onViewMyShieldedHoldings = async () => {
    setDecryptingHoldings(true);
    setHoldingsErr(null);
    try {
      let session = viewSession;
      if (!session || Date.now() >= session.expiresAtMs) {
        session = await connectViewSession();
        if (!session) throw new Error("Connect Honeypot View-Only Session to decrypt personal holdings.");
      }
      const std = (interfaces.find((i) =>
        ["FRC34", "FRC734", "FRC3455", "FRC2634", "FRC4634"].includes(i.toUpperCase())
      ) || "FRC34")
        .toUpperCase()
        .replace(/^FRC/, "FRC-") as any;

      const res = await honeypotClient.decryptContractActivity({
        sessionId: session.sessionId,
        contractAddress: addr,
        standard: std,
        logs: logs.slice(0, 64).map((l) => ({
          txHash: l.tx_hash,
          blockHeight: l.block_height,
          logIndex: l.log_index,
          eventName: l.event_name ?? undefined,
          dataHex: l.data_hex,
        })),
      });
      setShieldedHoldings(res);
    } catch (err) {
      setHoldingsErr(err instanceof Error ? err.message : "Failed to decrypt shielded holdings");
    } finally {
      setDecryptingHoldings(false);
    }
  };

  const downloadAbi = () => {
    const blob = new Blob([JSON.stringify(abi, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${meta?.symbol || addr.slice(0, 12)}-fip4-abi.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const codeSize = codeInfo?.code_size ?? meta?.code_size ?? 0;
  const codeSizePct = Math.min(100, (codeSize / MAX_CODE_BYTES) * 100);
  const codeHash = codeInfo?.code_hash || meta?.code_hash || sourceBundle?.code_sha256 || null;
  const isVerified = Boolean(sourceBundle?.verified || meta?.verified);
  const totalSupplyBig = totalSupply ? BigInt(totalSupply) : 0n;

  const tabs: Array<{ id: ContractTabId; label: string; icon: React.ReactNode; badge?: string | number }> = [
    { id: "txs", label: "Transactions", icon: <Layers className="h-3.5 w-3.5" />, badge: txs.length || undefined },
    {
      id: "holders",
      label: shielded ? "Shielded Activity & Holdings" : isNft ? "Holders & NFTs" : "Holders / tag32",
      icon: shielded ? <Lock className="h-3.5 w-3.5" /> : <Users className="h-3.5 w-3.5" />,
      badge: !shielded && holders.length > 0 ? holders.length : undefined,
    },
    {
      id: "code",
      label: "Code & ABI",
      icon: <Code2 className="h-3.5 w-3.5" />,
      badge: isVerified ? "✓" : undefined,
    },
    { id: "storage", label: "Storage & FIP-115 Custody", icon: <Database className="h-3.5 w-3.5" /> },
    { id: "read", label: "Read Contract", icon: <Play className="h-3.5 w-3.5" /> },
    { id: "write", label: "Write Contract", icon: <Send className="h-3.5 w-3.5" /> },
  ];

  return (
    <div className="space-y-5">
      {/* Contract Header Card */}
      <div className="fs-card p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-bold text-slate-900 dark:text-white">
                {meta?.name || "Fortitude Smart Contract"}
                {meta?.symbol ? (
                  <span className="ml-2 font-mono text-sm font-semibold text-slate-500">
                    ({meta.symbol})
                  </span>
                ) : null}
              </h1>
              {shielded ? (
                <PrivacyBadge kind="shielded" />
              ) : (
                <PrivacyBadge kind="scoped" />
              )}
              {isVerified && <PrivacyBadge kind="verified" label="VERIFIED SOURCE" />}
              {codeInfo?.proxy?.is_fip1967_proxy && <PrivacyBadge kind="proxy" />}
            </div>

            <div className="mt-2 text-xs">
              <HashText value={addr} full />
            </div>
            {meta?.description && (
              <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                {meta.description}
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {interfaces
              .filter((i) => i !== "FRC165")
              .map((i) => (
                <StandardPill key={i} standard={i} />
              ))}
            {!isVerified && (
              <Link to={`/verify?address=${addr}`} className="fs-btn-secondary">
                <ShieldCheck className="h-3.5 w-3.5" /> Verify Source
              </Link>
            )}
          </div>
        </div>

        {/* FIP-1967 Proxy Banner */}
        {codeInfo?.proxy?.is_fip1967_proxy && codeInfo.proxy.implementation && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-indigo-200 bg-indigo-50/70 px-4 py-2.5 text-xs text-indigo-900 dark:border-indigo-500/30 dark:bg-indigo-500/10 dark:text-indigo-200">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-indigo-500" />
              <span>
                <strong>FIP-1967 Upgradeable Proxy</strong> ({codeInfo.proxy.frozen ? "Frozen" : "Active"}) —
                Implementation:
              </span>
              <HashText
                value={codeInfo.proxy.implementation.address}
                to={`/contract/${codeInfo.proxy.implementation.address}`}
              />
            </div>
          </div>
        )}

        {/* Quick Telemetry Grid */}
        <div className="grid grid-cols-2 gap-3 pt-1 sm:grid-cols-4 text-xs">
          <div className="rounded-lg border border-slate-100 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/40">
            <div className="fs-label">Total Supply</div>
            <div className="mt-1 font-mono font-bold text-slate-900 dark:text-white">
              {totalSupply ? `${formatUnits(totalSupply, decimals, 4)} ${meta?.symbol ?? ""}` : "—"}
            </div>
          </div>
          <div className="rounded-lg border border-slate-100 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/40">
            <div className="fs-label">FIP-115 Custody</div>
            <div className="mt-1 font-mono font-bold text-slate-900 dark:text-white">
              {custody ? `${formatUnits(custody.custody_balance, 18, 4)} FORT` : "0 FORT"}
            </div>
          </div>
          <div className="rounded-lg border border-slate-100 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/40">
            <div className="fs-label">Bytecode Size (64 KiB Cap)</div>
            <div className="mt-1 font-mono font-bold text-slate-900 dark:text-white">
              {codeSize > 0 ? `${(codeSize / 1024).toFixed(2)} KiB` : loading ? "…" : "—"}
            </div>
          </div>
          <div className="rounded-lg border border-slate-100 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/40">
            <div className="fs-label">Storage / Deploy</div>
            <div className="mt-1 font-mono font-bold text-slate-900 dark:text-white">
              {codeInfo?.storage_mode || sourceBundle?.storage_target || "slots"} ·{" "}
              {meta?.deploy_height ? `#${meta.deploy_height.toLocaleString()}` : "Live"}
            </div>
          </div>
        </div>
      </div>

      {/* 6 Flagship Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-slate-200 dark:border-slate-800">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => selectTab(t.id)}
            className={`inline-flex items-center gap-1.5 border-b-2 px-3.5 py-2.5 text-xs font-semibold transition ${
              tab === t.id
                ? "border-brand-600 text-brand-600 dark:border-brand-400 dark:text-brand-400"
                : "border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
            }`}
          >
            {t.icon}
            {t.label}
            {t.badge !== undefined && (
              <span className="rounded-full bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                {t.badge}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* TAB 1: Transactions */}
      {tab === "txs" && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <span className="text-xs font-bold uppercase tracking-wider text-slate-500">
              Contract Transactions · fortscan_{chainId}_contract_txs
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Tx Hash</th>
                  <th className="px-4 py-3">Method (FIP-4)</th>
                  <th className="px-4 py-3">Caller tag32</th>
                  <th className="px-4 py-3">Age</th>
                  <th className="px-4 py-3">Fuel</th>
                  <th className="px-4 py-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {txs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                      {loading
                        ? "Querying contract transaction history..."
                        : "No indexed calls recorded yet for this contract."}
                    </td>
                  </tr>
                ) : (
                  txs.map((t) => {
                    const selName = lookupSelectorName(t.selector);
                    return (
                      <tr key={t.tx_order + t.tx_hash} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                        <td className="px-4 py-3">
                          <HashText value={`0x${t.tx_hash}`} to={`/tx/${t.tx_hash}`} />
                        </td>
                        <td className="px-4 py-3">
                          <span className="fs-pill-scoped font-mono">
                            {selName ? selName.split("(")[0] : t.selector || t.kind}
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          {t.caller_tag ? (
                            <HashText value={`0x${t.caller_tag}`} to={`/tag/${t.caller_tag}`} />
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3 text-slate-500 dark:text-slate-400">
                          {formatRelativeTime(t.timestamp_ms)}
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums">
                          {t.fuel.toLocaleString()}
                        </td>
                        <td className="px-4 py-3">
                          {t.success ? (
                            <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                              Success
                            </span>
                          ) : (
                            <span className="font-semibold text-rose-600 dark:text-rose-400">
                              Failed
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: Holders / tag32 & NFTs OR Shielded ZK-STARK Personal Decryption */}
      {tab === "holders" &&
        (shielded ? (
          <div className="space-y-4 text-xs">
            {/* CRITICAL SPEC INVARIANT: Never fake a public holder leaderboard for shielded tokens! */}
            <div className="fs-card border-emerald-200/80 p-5 dark:border-emerald-500/30">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="max-w-2xl">
                  <PrivacyBadge kind="shielded" label="ZERO-KNOWLEDGE SHIELDED STANDARD" />
                  <h3 className="mt-2 text-sm font-bold text-slate-900 dark:text-white">
                    Private Balances Are Cryptographically Hidden (No Public Holder Leaderboard)
                  </h3>
                  <p className="mt-1 leading-relaxed text-slate-600 dark:text-slate-300">
                    This contract implements a FIP-114 Level 2 shielded standard (
                    <code>{interfaces.filter((i) => i !== "FRC165").join(", ")}</code>). Individual
                    balances, owners, and token IDs are encrypted inside ML-KEM-768 notes and proven
                    with <code>Fip114L2Air</code> ZK-STARKs. Connect Honeypot to decrypt{" "}
                    <strong>only your own holdings</strong> locally inside Honeypot's isolated
                    origin.
                  </p>
                </div>

                <button
                  type="button"
                  disabled={decryptingHoldings}
                  onClick={() => void onViewMyShieldedHoldings()}
                  className="fs-btn-primary shrink-0"
                >
                  <Eye className="h-4 w-4" />
                  {decryptingHoldings ? "Decrypting in Honeypot..." : "View My Shielded Holdings"}
                </button>
              </div>

              {holdingsErr && (
                <div className="mt-3 rounded-lg border border-rose-200 bg-rose-50 p-3 text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
                  {holdingsErr}
                </div>
              )}

              {shieldedHoldings && (
                <div className="mt-4 rounded-xl border border-emerald-200 bg-emerald-50/70 p-4 dark:border-emerald-500/30 dark:bg-emerald-500/10">
                  <div className="font-bold text-emerald-800 dark:text-emerald-200">
                    Your Local Decrypted Holdings (Matched {shieldedHoldings.matchedNotesCount} notes)
                  </div>
                  {shieldedHoldings.totalBalanceBaseUnits && (
                    <div className="mt-1 font-mono text-lg font-bold text-slate-900 dark:text-white">
                      {formatUnits(shieldedHoldings.totalBalanceBaseUnits, decimals, 6)}{" "}
                      {meta?.symbol ?? ""}
                    </div>
                  )}
                  {shieldedHoldings.tokenIdsHex && shieldedHoldings.tokenIdsHex.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {shieldedHoldings.tokenIdsHex.map((tid) => (
                        <span key={tid} className="fs-pill-shielded font-mono">
                          NFT #{tid.slice(0, 10)}…
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Aggregate Public Shielded Pool Metrics */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="fs-card p-4">
                <div className="fs-label">Aggregate Supply</div>
                <div className="mt-1 font-mono text-base font-bold">
                  {totalSupply ? `${formatUnits(totalSupply, decimals, 4)} ${meta?.symbol ?? ""}` : "Shielded"}
                </div>
              </div>
              <div className="fs-card p-4">
                <div className="fs-label">Shielded Map Merkle Root</div>
                <div className="mt-1">
                  {shieldedRoot ? <HashText value={shieldedRoot} /> : <span className="text-slate-400">—</span>}
                </div>
              </div>
              <div className="fs-card p-4">
                <div className="fs-label">Shielded Note Leaves</div>
                <div className="mt-1 font-mono text-base font-bold">{noteCount ?? logs.length}</div>
              </div>
            </div>

            {/* Commitment / Nullifier / Note-Tag Activity Stream */}
            <div className="fs-card overflow-hidden">
              <div className="fs-card-header">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500">
                  Shielded Note-Tag & Commitment Event Stream ({logs.length})
                </span>
              </div>
              {logs.length === 0 ? (
                <div className="px-5 py-8 text-center text-slate-500">
                  No recent shielded contract events in the active log window.
                </div>
              ) : (
                <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {logs.map((l) => (
                    <div
                      key={`${l.tx_hash}-${l.log_index}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-5 py-3"
                    >
                      <div className="flex items-center gap-2">
                        <span className="fs-pill-shielded font-mono">
                          {l.event_name || "ShieldedEvent"}
                        </span>
                        <HashText value={`0x${l.tx_hash}`} to={`/tx/${l.tx_hash}`} />
                      </div>
                      <span className="font-mono text-[11px] text-slate-400">
                        Block #{l.block_height.toLocaleString()} · {l.data_hex.length / 2}B
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="space-y-5">
            {/* Public-Holder Ranked Table */}
            <div className="fs-card overflow-hidden">
              <div className="fs-card-header">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500">
                  Ranked Public Holders (Contract-Scoped tag32) · fortscan_{chainId}_token_holders
                </span>
                <PrivacyBadge kind="scoped" />
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
                    <tr>
                      <th className="px-4 py-3">Rank</th>
                      <th className="px-4 py-3">Holder (tag32 / fort1)</th>
                      <th className="px-4 py-3">Balance / Count</th>
                      <th className="px-4 py-3">% Share</th>
                      <th className="px-4 py-3">Last Active Block</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                    {holders.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                          {publicHolder
                            ? "No indexed token holders yet — index-worker updates holders live on every Transfer/Mint/Burn."
                            : "This contract does not expose a public holder standard."}
                        </td>
                      </tr>
                    ) : (
                      holders.map((h, idx) => {
                        const bal = BigInt(h.balance_u256 || "0");
                        const pct =
                          totalSupplyBig > 0n
                            ? Number((bal * 10_000n) / totalSupplyBig) / 100
                            : 0;
                        const tagRoute = h.holder_tag32.startsWith("fort1")
                          ? `/contract/${h.holder_tag32}`
                          : `/tag/${h.holder_tag32.replace(/^0x/i, "")}`;
                        return (
                          <tr key={h.holder_tag32} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                            <td className="px-4 py-3 font-mono text-slate-400">#{idx + 1}</td>
                            <td className="px-4 py-3">
                              <HashText value={h.holder_tag32} to={tagRoute} start={12} end={6} />
                            </td>
                            <td className="px-4 py-3 font-mono font-bold tabular-nums">
                              {formatUnits(bal, isNft ? 0 : decimals, isNft ? 0 : 4)}{" "}
                              {meta?.symbol ?? ""}
                            </td>
                            <td className="px-4 py-3">
                              <div className="flex items-center gap-2">
                                <div className="h-1.5 w-20 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                                  <div
                                    className="h-full bg-brand-600"
                                    style={{ width: `${Math.min(100, pct)}%` }}
                                  />
                                </div>
                                <span className="font-mono text-[11px] tabular-nums">
                                  {pct.toFixed(2)}%
                                </span>
                              </div>
                            </td>
                            <td className="px-4 py-3 font-mono tabular-nums">
                              <Link
                                to={`/block/${h.last_height}`}
                                className="text-brand-600 hover:underline dark:text-brand-400"
                              >
                                #{h.last_height.toLocaleString()}
                              </Link>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* NFT Inventory Grid for FRC-721 / FRC-1155 */}
            {isNft && (
              <div className="fs-card p-5">
                <div className="mb-3 flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-500">
                  <ImageIcon className="h-4 w-4 text-brand-500" />
                  NFT Inventory Grid ({nfts.length}) · fortscan_{chainId}_nft_items
                </div>
                {nfts.length === 0 ? (
                  <div className="py-6 text-center text-xs text-slate-500">
                    No minted NFT items indexed yet.
                  </div>
                ) : (
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">
                    {nfts.map((item) => (
                      <div
                        key={item.token_id_hex}
                        className="rounded-xl border border-slate-200 p-3 text-xs dark:border-slate-800"
                      >
                        <div className="flex aspect-square items-center justify-center rounded-lg bg-slate-100 font-mono text-xs text-slate-400 dark:bg-slate-900">
                          #{item.token_id_hex.slice(-8)}
                        </div>
                        <div className="mt-2 font-mono font-bold text-slate-900 dark:text-white">
                          ID 0x{item.token_id_hex.slice(0, 8)}…
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-500">
                          Owner:{" "}
                          <HashText
                            value={item.owner_tag32}
                            to={`/tag/${item.owner_tag32.replace(/^0x/i, "")}`}
                            start={6}
                            end={4}
                            copy={false}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        ))}

      {/* TAB 3: Code & Verified Source */}
      {tab === "code" && (
        <div className="space-y-4 text-xs">
          <div className="fs-card p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                {isVerified ? (
                  <CheckCircle2 className="h-5 w-5 text-emerald-500" />
                ) : (
                  <FileCode2 className="h-5 w-5 text-slate-400" />
                )}
                <div>
                  <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                    {isVerified
                      ? "Forlica Source Deterministically Verified (code_sha256 Match)"
                      : "Contract Bytecode (Unverified Source)"}
                  </h3>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                    {sourceBundle
                      ? `forc ${sourceBundle.forc_version} · --storage ${sourceBundle.storage_target} · Verified ${sourceBundle.verified_at}`
                      : `Storage Mode: ${codeInfo?.storage_mode ?? "unknown"}`}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <button type="button" onClick={downloadAbi} className="fs-btn-secondary">
                  <Download className="h-3.5 w-3.5" />
                  Download FIP-4 ABI JSON
                </button>
                <Link to={`/verify?address=${addr}`} className="fs-btn-primary">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {isVerified ? "Re-Verify" : "Verify Source"}
                </Link>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="rounded-lg border border-slate-200/80 p-3 dark:border-slate-800">
                <div className="fs-label">On-Chain Code SHA-256</div>
                <div className="mt-1">
                  {codeHash ? <HashText value={`0x${codeHash.replace(/^0x/i, "")}`} full /> : "—"}
                </div>
              </div>
              <div className="rounded-lg border border-slate-200/80 p-3 dark:border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="fs-label">Bytecode Cap ({codeSize.toLocaleString()} / 65,536 B)</span>
                  <span className="font-mono text-[11px]">{codeSizePct.toFixed(1)}%</span>
                </div>
                <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                  <div className="h-full bg-brand-600" style={{ width: `${codeSizePct}%` }} />
                </div>
              </div>
            </div>

            {sourceBundle?.init_args_hex && (
              <div className="rounded-lg border border-slate-200/80 p-3 dark:border-slate-800">
                <div className="fs-label">Constructor init (0x00000000) Args</div>
                <div className="mt-1 font-mono text-[11px] break-all">
                  {sourceBundle.init_args_hex}
                </div>
              </div>
            )}

            {sourceBundle?.l2_circuits && sourceBundle.l2_circuits.length > 0 && (
              <div className="rounded-lg border border-emerald-200/80 bg-emerald-50/50 p-3 dark:border-emerald-500/30 dark:bg-emerald-500/10">
                <div className="fs-label text-emerald-700 dark:text-emerald-300">
                  FIP-114 Level 2 FTL2DS01 Circuit Verifier IDs
                </div>
                <div className="mt-2 space-y-1">
                  {sourceBundle.l2_circuits.map((c) => (
                    <div key={c.verifier_id} className="flex justify-between font-mono text-[11px]">
                      <span>{c.name}</span>
                      <HashText value={c.verifier_id} />
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Multi-file Forlica Source Viewer */}
          {sourceBundle?.files && Object.keys(sourceBundle.files).length > 0 && (
            <div className="fs-card overflow-hidden">
              <div className="flex flex-wrap items-center gap-1 border-b border-slate-200 bg-slate-50 px-3 py-2 dark:border-slate-800 dark:bg-slate-900/60">
                {Object.keys(sourceBundle.files).map((fname) => (
                  <button
                    key={fname}
                    type="button"
                    onClick={() => setSelectedSourceFile(fname)}
                    className={`rounded-md px-2.5 py-1 font-mono text-[11px] font-semibold ${
                      (selectedSourceFile || Object.keys(sourceBundle.files!)[0]) === fname
                        ? "bg-brand-600 text-white"
                        : "text-slate-600 hover:bg-slate-200/70 dark:text-slate-300 dark:hover:bg-slate-800"
                    }`}
                  >
                    {fname}
                  </button>
                ))}
              </div>
              <pre className="max-h-[520px] overflow-auto bg-slate-950 p-4 font-mono text-[11px] leading-relaxed text-slate-100">
                {sourceBundle.files[selectedSourceFile || Object.keys(sourceBundle.files)[0]]}
              </pre>
            </div>
          )}

          {/* Bytecode / Component Inspector */}
          {codeInfo?.bytecode_hex && (
            <div className="fs-card overflow-hidden">
              <div className="fs-card-header">
                <span className="font-mono font-bold text-slate-700 dark:text-slate-200">
                  Deployed WebAssembly Component Bytecode (wasm32-wasip2 · {codeInfo.code_size.toLocaleString()} bytes)
                </span>
              </div>
              <pre className="max-h-60 overflow-auto bg-slate-950 p-4 font-mono text-[10px] text-slate-300 break-all whitespace-pre-wrap">
                0x{codeInfo.bytecode_hex.slice(0, 4096)}
                {codeInfo.bytecode_hex.length > 4096 ? "\n... (truncated preview)" : ""}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: State, Storage & FIP-115 Custody */}
      {tab === "storage" && (
        <ContractStorageTab
          chainId={chainId}
          address={addr}
          storageMode={codeInfo?.storage_mode ?? sourceBundle?.storage_target ?? null}
          custody={custody}
          sourceBundle={sourceBundle}
          isFrc134={isFrc134}
        />
      )}

      {/* TAB 5: Read Contract */}
      {tab === "read" && (
        <ContractReadTab chainId={chainId} address={addr} abi={abi} decimals={decimals} />
      )}

      {/* TAB 6: Write Contract via Honeypot */}
      {tab === "write" && (
        <ContractWriteTab chainId={chainId} address={addr} abi={abi} decimals={decimals} />
      )}
    </div>
  );
};
