import React, { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { CheckCircle2, Download, Eye, ShieldCheck } from "lucide-react";
import { fortscanApi } from "../api/client";
import {
  isAuthorityRegistryAddress,
  isBugBountyAddress,
  isLiquidityPoolAddress,
} from "../api/networks";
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
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";
import { CopyButton, HashText } from "../components/CopyButton";
import { RelativeTime } from "../components/RelativeTime";
import { PrivacyBadge, StandardPill } from "../components/PrivacyBadge";
import { CodeHighlighter } from "../components/contract/CodeHighlighter";
import { ContractStorageTab } from "../components/contract/ContractStorageTab";
import { ContractReadTab, ContractWriteTab } from "../components/contract/ContractReadWriteTabs";
import {
  bytesToHex,
  decodeFip4Value,
  encodeFip4Arg,
  fip4Selector,
  formatTag40,
  formatUnits,
  hexToBytes,
  isValidFortAddress,
  normalizeHex,
} from "../codec/fip4";
import {
  buildStandardAbi,
  FRC_STANDARDS,
  isFrc134Contract,
  isPublicHolderContract,
  isShieldedContract,
  lookupSelectorName,
  normalizeVerifiedAbi,
} from "../codec/standards";
import { honeypotClient, type DecryptedContractActivityView } from "../wallet/client";

type ContractTabId = "txs" | "holders" | "code" | "storage" | "read" | "write";

const MAX_CODE_BYTES = 131_072;

export const ContractDetailPage: React.FC = () => {
  const { addr = "" } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const { chainId, netPath, viewSession, connectViewSession } = useApp();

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
  const [onchainDecimals, setOnchainDecimals] = useState<number | null>(null);
  const [shieldedRoot, setShieldedRoot] = useState<string | null>(null);
  const [noteCount, setNoteCount] = useState<string | null>(null);
  const [selectedSourceFile, setSelectedSourceFile] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const validAddr = isValidFortAddress(addr);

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
    if (!validAddr) {
      setLoading(false);
      return;
    }
    let active = true;
    const load = async () => {
      setLoading(true);
      setShieldedHoldings(null);
      setHoldingsErr(null);
      setOnchainDecimals(null);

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

      const readSimple = async (sig: string, retType: string) => {
        const res = await fortscanApi.callContract(chainId, {
          to: addr,
          data_hex: bytesToHex(fip4Selector(sig), false),
        });
        const outBytes = hexToBytes(res.output_hex);
        const effectiveType =
          retType === "uint256" && outBytes.length === 16
            ? "uint128"
            : retType === "uint256" && outBytes.length === 8
              ? "u64"
              : retType;
        return decodeFip4Value(effectiveType, outBytes).formatted;
      };
      const [tsR, decR, srR, mrR, ncR, nlR] = await Promise.allSettled([
        readSimple("totalSupply()", "uint256"),
        readSimple("decimals()", "u8"),
        readSimple("shieldedRoot()", "bytes32"),
        readSimple("merkleRoot()", "bytes32"),
        readSimple("noteCount()", "u64"),
        readSimple("nextLeafIndex()", "u64"),
      ]);
      if (!active) return;
      setTotalSupply(tsR.status === "fulfilled" ? tsR.value : null);
      if (decR.status === "fulfilled") {
        const parsedDec = Number(decR.value);
        if (Number.isInteger(parsedDec) && parsedDec >= 0 && parsedDec <= 36) {
          setOnchainDecimals(parsedDec);
        }
      }
      setShieldedRoot(
        srR.status === "fulfilled"
          ? srR.value
          : mrR.status === "fulfilled"
            ? mrR.value
            : null
      );
      setNoteCount(
        ncR.status === "fulfilled"
          ? ncR.value
          : nlR.status === "fulfilled"
            ? nlR.value
            : null
      );

      setLoading(false);
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId, addr, validAddr]);

  const interfaces = useMemo(() => {
    const s = new Set([...(meta?.interfaces || []), ...detectedStandards]);
    return Array.from(s);
  }, [meta, detectedStandards]);

  const shielded = isShieldedContract(interfaces);
  const publicHolder = isPublicHolderContract(interfaces);
  const isFrc134 = isFrc134Contract(interfaces);
  const isNft = interfaces.some((i) => ["FRC721", "FRC1155"].includes(i.toUpperCase()));
  const decimals = onchainDecimals ?? meta?.decimals ?? 18;
  const codeSize = codeInfo?.code_size ?? meta?.code_size ?? 0;
  const codeSizePct = Math.min(100, (codeSize / MAX_CODE_BYTES) * 100);
  const onchainCodeHash = codeInfo?.code_hash ? normalizeHex(codeInfo.code_hash, false) : null;
  const bundleCodeHash = sourceBundle
    ? normalizeHex(sourceBundle.code_hash || sourceBundle.code_sha256, false) || null
    : null;
  const codeHash = onchainCodeHash || meta?.code_hash || bundleCodeHash || null;

  // FORTSCAN-001, FORTSCAN-016 & Codex FORTSCAN-001: fail CLOSED when hash is missing/malformed
  // and compute `isVerified` BEFORE deriving trusted ABI / L2 circuits!
  const onchainMatchesBundle =
    codeInfo?.has_code === true &&
    Boolean(onchainCodeHash && bundleCodeHash && onchainCodeHash === bundleCodeHash);
  const isStaleVerification = Boolean(
    sourceBundle?.stale_verification ||
      (sourceBundle?.verified &&
        (codeInfo?.has_code === false ||
          (onchainCodeHash && bundleCodeHash && onchainCodeHash !== bundleCodeHash)))
  );
  const isVerified = Boolean(
    sourceBundle?.verified && !isStaleVerification && onchainMatchesBundle
  );
  const verificationLevel = sourceBundle?.verification_level;
  const isReproducibleBuild =
    isVerified && verificationLevel === "reproducible_source_match";
  const verificationBadgeLabel = isReproducibleBuild
    ? "Verified Source (Reproducible Build)"
    : isVerified
      ? "Bytecode Artifact Matched"
      : isStaleVerification
        ? "Stale Verification (Bytecode Changed)"
        : null;

  // Gate verified ABI & L2 circuits strictly on `isVerified` so stale/unverified bundles never drive writes
  const trustedAbi = isVerified ? sourceBundle?.abi : undefined;
  const trustedCircuits = isVerified ? sourceBundle?.l2_circuits : undefined;
  const hasVerifiedAbi = useMemo(
    () => normalizeVerifiedAbi(trustedAbi, trustedCircuits).length > 0,
    [trustedAbi, trustedCircuits]
  );
  const abi = useMemo(
    () => buildStandardAbi(interfaces, trustedAbi, trustedCircuits),
    [interfaces, trustedAbi, trustedCircuits]
  );

  const onViewMyShieldedHoldings = async () => {
    setDecryptingHoldings(true);
    setHoldingsErr(null);
    try {
      let session = viewSession;
      if (!session || Date.now() >= session.expiresAtMs) {
        session = await connectViewSession();
        if (!session) throw new Error("Connect Honeypot View-Only Session to decrypt holdings.");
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
      console.error("[fortscan:contract] decryptShieldedHoldings failed", formatErrorLogMeta(err));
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

  const totalSupplyBig = totalSupply ? BigInt(totalSupply) : 0n;

  if (!validAddr) {
    return (
      <div className="fs-card p-8 text-center">
        <div className="text-[14px] font-semibold text-[#DC2626] dark:text-[#F87171]">
          Invalid Fortitude Contract Address
        </div>
        <p className="mt-1 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
          Expected a valid Bech32m <code>fort1...</code> contract address.
        </p>
        <Link to={netPath("/contracts")} className="fs-btn-secondary mt-4 inline-flex">
          Back to Contracts
        </Link>
      </div>
    );
  }

  const tabs: Array<{ id: ContractTabId; label: string; check?: boolean; count?: number }> = [
    { id: "txs", label: "Transactions", count: txs.length || undefined },
    {
      id: "holders",
      label: shielded ? "Shielded Holdings" : isNft ? "Holders & NFTs" : "Holders",
      count: !shielded && holders.length > 0 ? holders.length : undefined,
    },
    { id: "code", label: "Contract", check: isVerified },
    { id: "storage", label: "Storage & Custody" },
    { id: "read", label: "Read Contract" },
    { id: "write", label: "Write Contract" },
  ];

  return (
    <div className="space-y-4">
      {/* Classic Etherscan / Routescan Contract Address Header */}
      <div className="border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
          <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
            Contract
          </h1>
          <HashText
            value={addr}
            full
            className="text-[13.5px] text-[#4B5563] dark:text-[#C9D1D9]"
          />
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          {meta?.name && (
            <span className="fs-pill-scoped font-semibold text-[#111113] dark:text-white">
              {meta.name}
              {meta.symbol ? ` (${meta.symbol})` : ""}
            </span>
          )}
          <PrivacyBadge kind={shielded ? "shielded" : "scoped"} />
          {verificationBadgeLabel && (
            <PrivacyBadge
              kind={isReproducibleBuild ? "verified" : "scoped"}
              label={verificationBadgeLabel}
            />
          )}
          {codeInfo?.proxy?.is_fip1967_proxy && <PrivacyBadge kind="proxy" />}
          {interfaces
            .filter((i) => i !== "FRC165")
            .map((i) => (
              <StandardPill key={i} standard={i} />
            ))}
        </div>
      </div>

      {/* FIP-119 Genesis Liquidity Pool Dashboard Banner */}
      {isLiquidityPoolAddress(addr, chainId) && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] px-4 py-3 text-[12.5px] text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
          <div>
            <strong>FIP-119 Immutable Genesis Liquidity Pool</strong> — View live disbursed
            balances, mandatory 4-field public disclosures, held LP positions, and live GitHub
            SHA3-256 rationale verifications.
          </div>
          <Link to={netPath("/liquidity-pool")} className="fs-btn-primary shrink-0">
            Open Liquidity Pool Dashboard →
          </Link>
        </div>
      )}

      {/* FIP-120 Bug Bounty Proxy Dashboard Banner */}
      {isBugBountyAddress(addr, chainId) && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] px-4 py-3 text-[12.5px] text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
          <div>
            <strong>FIP-120 Fortitude Bug Bounty Treasury</strong> — View live pre-mainnet &amp;
            post-mainnet buckets (30% of Pool 3), anchored report roots, scheduled &amp; paid
            bounties, and discretionary tips with verified GitHub disclosures.
          </div>
          <Link to={netPath("/bug-bounty")} className="fs-btn-primary shrink-0">
            Open Bug Bounty Dashboard →
          </Link>
        </div>
      )}

      {/* FIP-120 Grexie Authority Registry Dashboard Banner */}
      {isAuthorityRegistryAddress(addr, chainId) && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#CFE2F3] bg-[#F0F7FC] px-4 py-3 text-[12.5px] text-[#065A87] dark:border-[#1F3A52] dark:bg-[#102030] dark:text-[#DDD6FE]">
          <div>
            <strong>Grexie Authority Registry</strong> — View live operational keys across all 6
            genesis surfaces, Role 0 Dev Treasury destination (slot 0), native{" "}
            <code>tag40</code> recovery multisig status, and active authority/emergency proposals.
          </div>
          <Link to={netPath("/authority-registry")} className="fs-btn-primary shrink-0">
            Open Authority Registry Dashboard →
          </Link>
        </div>
      )}

      {/* FIP-1967 Proxy Banner */}
      {codeInfo?.proxy?.is_fip1967_proxy && codeInfo.proxy.implementation && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-[#CFE2F3] bg-[#F0F7FC] px-4 py-2.5 text-[12.5px] text-[#065A87] dark:border-[#1F3A52] dark:bg-[#102030] dark:text-[#DDD6FE]">
          <strong>FIP-1967 Proxy</strong> ({codeInfo.proxy.frozen ? "Frozen" : "Upgradeable"}) —
          Implementation:{" "}
          <HashText
            value={codeInfo.proxy.implementation.address}
            to={netPath(`/contract/${codeInfo.proxy.implementation.address}`)}
          />
        </div>
      )}

      {/* Etherscan / Routescan 2-Column Overview & More Info Cards */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="fs-card p-4">
          <div className="mb-3 text-[13px] font-semibold text-[#111113] dark:text-white">
            Overview
          </div>
          <div className="space-y-3 text-[13px]">
            <div>
              <div className="fs-label">Total Supply</div>
              <div className="mt-0.5 font-mono font-medium tabular-nums text-[#111113] dark:text-white">
                {totalSupply ? `${formatUnits(totalSupply, decimals, 4)} ${meta?.symbol ?? ""}` : "—"}
              </div>
            </div>
            <div>
              <div className="fs-label">FIP-115 Shielded Custody</div>
              <div className="mt-0.5 font-mono font-medium tabular-nums text-[#111113] dark:text-white">
                {custody ? `${formatUnits(custody.custody_balance, 18, 4)} FORT` : "0 FORT"}
              </div>
            </div>
            <div>
              <div className="fs-label">Bytecode Size (128 KiB Cap)</div>
              <div className="mt-0.5 font-mono text-[12.5px] text-[#4B5563] dark:text-[#C9D1D9]">
                {codeSize > 0
                  ? `${codeSize.toLocaleString()} bytes (${(codeSize / 1024).toFixed(2)} KiB)`
                  : loading
                    ? "Loading…"
                    : "—"}
              </div>
            </div>
          </div>
        </div>

        <div className="fs-card p-4">
          <div className="mb-3 flex items-center justify-between">
            <span className="text-[13px] font-semibold text-[#111113] dark:text-white">
              More Info
            </span>
            {!isVerified && (
              <Link to={netPath(`/verify?address=${addr}`)} className="fs-link text-[12px] font-medium">
                Verify Source →
              </Link>
            )}
          </div>
          <div className="space-y-3 text-[13px]">
            <div>
              <div className="fs-label">Deploy Block & Storage Mode</div>
              <div className="mt-0.5 flex items-center gap-2 font-mono text-[12.5px]">
                {meta?.deploy_height ? (
                  <Link to={netPath(`/block/${meta.deploy_height}`)} className="fs-link">
                    Block #{meta.deploy_height.toLocaleString()}
                  </Link>
                ) : (
                  <span className="text-[#71717A]">Live</span>
                )}
                <span className="text-[#9CA3AF]">·</span>
                <span className="text-[#4B5563] dark:text-[#C9D1D9]">
                  --storage {codeInfo?.storage_mode || sourceBundle?.storage_target || "slots"}
                </span>
              </div>
            </div>
            <div>
              <div className="fs-label">Code SHA3-256</div>
              <div className="mt-0.5 text-[12.5px]">
                {codeHash ? (
                  <HashText value={`0x${codeHash.replace(/^0x/i, "")}`} start={14} end={10} />
                ) : (
                  <span className="text-[#71717A]">—</span>
                )}
              </div>
            </div>
            {meta?.description && (
              <div>
                <div className="fs-label">Description</div>
                <div className="mt-0.5 text-[12.5px] text-[#4B5563] dark:text-[#9CA3AF]">
                  {meta.description}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Routescan / Etherscan Pill Tab Strip */}
      <div className="flex flex-wrap items-center gap-1.5 pt-1">
        {tabs.map((t) => {
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => selectTab(t.id)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[12.5px] font-medium transition-colors ${
                active
                  ? "bg-[#4E2A9E] text-white dark:bg-[#4E2A9E]"
                  : "border border-[#E5E5E0] bg-white text-[#374151] hover:bg-[#F3F4F6] dark:border-[#242830] dark:bg-[#13151A] dark:text-[#C9D1D9] dark:hover:bg-[#1C2029]"
              }`}
            >
              <span>{t.label}</span>
              {t.check && (
                <CheckCircle2
                  className={`h-3.5 w-3.5 ${active ? "text-white" : "text-[#198754] dark:text-[#56D39A]"}`}
                />
              )}
              {t.count !== undefined && (
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] ${
                    active
                      ? "bg-white/20 text-white"
                      : "bg-[#F3F4F6] text-[#71717A] dark:bg-[#1F242E] dark:text-[#8B949E]"
                  }`}
                >
                  {t.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* TAB 1: Transactions */}
      {tab === "txs" && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <span className="text-[13px] font-medium text-[#4B5563] dark:text-[#9CA3AF]">
              Latest Contract Transactions
            </span>
            <span className="font-mono text-[11px] text-[#8B949E]">
              fortscan_{chainId}_contract_txs
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Txn Hash</th>
                  <th>Method</th>
                  <th>Caller tag40</th>
                  <th>Age</th>
                  <th>Fuel</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {txs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-[#71717A] dark:text-[#8B949E]">
                      {loading ? "Loading contract transactions…" : "No indexed contract calls yet."}
                    </td>
                  </tr>
                ) : (
                  txs.map((t) => {
                    const selName = lookupSelectorName(t.selector);
                    return (
                      <tr key={t.tx_order + t.tx_hash}>
                        <td>
                          <HashText value={`0x${t.tx_hash}`} to={`/tx/${t.tx_hash}`} />
                        </td>
                        <td>
                          <span className="fs-pill-scoped font-mono">
                            {selName ? selName.split("(")[0] : t.selector || t.kind}
                          </span>
                        </td>
                        <td>
                          {t.caller_tag ? (
                            (() => {
                              const rawTag = t.caller_tag.replace(/^0x/i, "").toLowerCase();
                              const displayTag =
                                /^[0-9a-f]{64}$/.test(rawTag) && isValidFortAddress(addr)
                                  ? formatTag40(rawTag, chainId, addr)
                                  : `0x${rawTag}`;
                              return <HashText value={displayTag} to={`/tag/${displayTag}`} />;
                            })()
                          ) : (
                            <span className="text-[#9CA3AF]">—</span>
                          )}
                        </td>
                        <td className="whitespace-nowrap tabular-nums text-[#71717A] dark:text-[#8B949E]">
                          <RelativeTime timestampMs={t.timestamp_ms} />
                        </td>
                        <td className="font-mono tabular-nums">{t.fuel.toLocaleString()}</td>
                        <td>
                          {t.success ? (
                            <span className="text-[12px] font-medium text-[#198754] dark:text-[#56D39A]">
                              Success
                            </span>
                          ) : (
                            <span className="text-[12px] font-medium text-[#DC2626] dark:text-[#F87171]">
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

      {/* TAB 2: Holders / tag32 & NFTs OR Shielded ZK-STARK Holdings */}
      {tab === "holders" &&
        (shielded ? (
          <div className="space-y-4">
            <div className="fs-card p-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="max-w-2xl">
                  <div className="flex items-center gap-2">
                    <h3 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                      Shielded Token Balances (No Public Holder Leaderboard)
                    </h3>
                    <PrivacyBadge kind="shielded" />
                  </div>
                  <p className="mt-1.5 text-[12.5px] leading-relaxed text-[#4B5563] dark:text-[#9CA3AF]">
                    This contract implements{" "}
                    <code className="font-mono">{interfaces.filter((i) => i !== "FRC165").join(", ")}</code>{" "}
                    (FIP-114 Level 2). Balances and ownership notes are encrypted with ML-KEM-1024 and
                    verified via ZK-STARKs. Use Honeypot to decrypt only your own holdings inside its
                    isolated origin.
                  </p>
                </div>

                <button
                  type="button"
                  disabled={decryptingHoldings}
                  onClick={() => void onViewMyShieldedHoldings()}
                  className="fs-btn-primary shrink-0"
                >
                  <Eye className="h-3.5 w-3.5" />
                  {decryptingHoldings ? "Decrypting..." : "View My Shielded Holdings"}
                </button>
              </div>

              {holdingsErr && (
                <div
                  data-pii="true"
                  className="ph-no-capture mt-3 rounded-md border border-[#F5C2C7] bg-[#F8D7DA] px-3 py-2 text-[12px] text-[#842029] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#F5A3AB]"
                >
                  {holdingsErr}
                </div>
              )}

              {shieldedHoldings && (
                <div
                  data-pii="true"
                  className="ph-no-capture mt-4 rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] p-4 dark:border-[#1E3A2F] dark:bg-[#10241C]"
                >
                  <div className="text-[12.5px] font-semibold text-[#0F5132] dark:text-[#56D39A]">
                    Isolated Wallet Summary ({shieldedHoldings.matchedNotesCount} matched shielded notes)
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[12px]">
                    <span className="fs-pill-shielded">
                      {shieldedHoldings.summaryFlags.hasHoldings
                        ? "Holdings Detected"
                        : "No Unspent Holdings Detected"}
                    </span>
                    <span className="fs-pill-muted">
                      {shieldedHoldings.summaryFlags.hasMatchedActivity
                        ? "Matched Activity Rendered in Honeypot Window"
                        : "No Matched Activity in Window"}
                    </span>
                  </div>
                  <p className="mt-2 text-[11.5px] text-[#0F5132]/85 dark:text-[#56D39A]/85">
                    Plaintext balances, token IDs, and per-transaction directions are rendered strictly
                    inside your isolated <code>honeypot.grexie.com</code> window and never exposed to
                    explorer scripts.
                  </p>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="fs-card p-4">
                <div className="fs-label">Aggregate Supply</div>
                <div className="mt-1 font-mono text-[15px] font-semibold">
                  {totalSupply
                    ? `${formatUnits(totalSupply, decimals, 4)} ${meta?.symbol ?? ""}`
                    : "Shielded"}
                </div>
              </div>
              <div className="fs-card p-4">
                <div className="fs-label">Shielded Map Root</div>
                <div className="mt-1 text-[12.5px]">
                  {shieldedRoot ? <HashText value={shieldedRoot} /> : <span className="text-[#9CA3AF]">—</span>}
                </div>
              </div>
              <div className="fs-card p-4">
                <div className="fs-label">Shielded Note Leaves</div>
                <div className="mt-1 font-mono text-[15px] font-semibold">
                  {noteCount ?? logs.length}
                </div>
              </div>
            </div>

            <div className="fs-card overflow-hidden">
              <div className="fs-card-header">
                <span className="text-[13px] font-medium text-[#4B5563] dark:text-[#9CA3AF]">
                  Shielded Note-Tag & Commitment Event Stream ({logs.length})
                </span>
              </div>
              {logs.length === 0 ? (
                <div className="px-4 py-10 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
                  No recent shielded contract events in the active log window.
                </div>
              ) : (
                <div className="divide-y divide-[#F0F1F3] dark:divide-[#1E222A]">
                  {logs.map((l) => (
                    <div
                      key={`${l.tx_hash}-${l.log_index}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-[12.5px]"
                    >
                      <div className="flex items-center gap-2">
                        <span className="fs-pill-shielded font-mono">
                          {l.event_name || "ShieldedEvent"}
                        </span>
                        <HashText value={`0x${l.tx_hash}`} to={`/tx/${l.tx_hash}`} />
                      </div>
                      <span className="font-mono text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
                        Block #{l.block_height.toLocaleString()}, {l.data_hex.length / 2}B
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="fs-card overflow-hidden">
              <div className="fs-card-header">
                <span className="text-[13px] font-medium text-[#4B5563] dark:text-[#9CA3AF]">
                  Token Holders (Contract-Scoped tag40)
                </span>
                <span className="font-mono text-[11px] text-[#8B949E]">
                  fortscan_{chainId}_token_holders
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="fs-table">
                  <thead>
                    <tr>
                      <th>Rank</th>
                      <th>Holder (tag40 / fort1)</th>
                      <th>Quantity</th>
                      <th>Percentage</th>
                      <th>Last Active</th>
                    </tr>
                  </thead>
                  <tbody>
                    {holders.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-10 text-center text-[#71717A] dark:text-[#8B949E]">
                          {publicHolder
                            ? "No indexed token holders yet: index-worker updates holders on Transfer/Mint/Burn."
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
                        const rawHolder = h.holder_tag32.trim();
                        const rawHex = rawHolder.replace(/^0x/i, "").toLowerCase();
                        const holderDisplay = rawHolder.startsWith("fort1")
                          ? rawHolder
                          : /^[0-9a-f]{64}$/.test(rawHex) && isValidFortAddress(addr)
                            ? formatTag40(rawHex, chainId, addr)
                            : rawHolder;
                        const tagRoute = rawHolder.startsWith("fort1")
                          ? `/contract/${rawHolder}`
                          : `/tag/${holderDisplay.replace(/^0x/i, "")}`;
                        return (
                          <tr key={h.holder_tag32}>
                            <td className="font-mono text-[#71717A]">{idx + 1}</td>
                            <td>
                              <HashText value={holderDisplay} to={tagRoute} start={12} end={6} />
                            </td>
                            <td className="font-mono font-medium tabular-nums">
                              {formatUnits(bal, isNft ? 0 : decimals, isNft ? 0 : 4)}{" "}
                              {meta?.symbol ?? ""}
                            </td>
                            <td>
                              <div className="flex items-center gap-2">
                                <div className="h-1.5 w-20 overflow-hidden rounded-full bg-[#E5E5E0] dark:bg-[#242830]">
                                  <div
                                    className="h-full bg-[#4E2A9E] dark:bg-[#C4B5FD]"
                                    style={{ width: `${Math.min(100, pct)}%` }}
                                  />
                                </div>
                                <span className="font-mono text-[12px] tabular-nums">
                                  {pct.toFixed(2)}%
                                </span>
                              </div>
                            </td>
                            <td className="font-mono tabular-nums">
                              <Link to={netPath(`/block/${h.last_height}`)} className="fs-link">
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

            {isNft && (
              <div className="fs-card p-4">
                <div className="mb-3 text-[13px] font-semibold text-[#111113] dark:text-white">
                  NFT Inventory ({nfts.length})
                </div>
                {nfts.length === 0 ? (
                  <div className="py-6 text-center text-[13px] text-[#71717A]">
                    No minted NFT items indexed yet.
                  </div>
                ) : (
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">
                    {nfts.map((item) => (
                      <div
                        key={item.token_id_hex}
                        className="rounded-lg border border-[#E5E5E0] p-3 text-[12px] dark:border-[#242830]"
                      >
                        <div className="flex aspect-square items-center justify-center rounded bg-[#F3F4F6] font-mono text-[#71717A] dark:bg-[#1B1F27]">
                          #{item.token_id_hex.slice(-8)}
                        </div>
                        <div className="mt-2 font-mono font-semibold text-[#111113] dark:text-white">
                          0x{item.token_id_hex.slice(0, 8)}…
                        </div>
                        <div className="mt-0.5 text-[11px] text-[#71717A]">
                          Owner:{" "}
                          {(() => {
                            const rawOwner = item.owner_tag32.replace(/^0x/i, "").toLowerCase();
                            const ownerDisplay =
                              /^[0-9a-f]{64}$/.test(rawOwner) && isValidFortAddress(addr)
                                ? formatTag40(rawOwner, chainId, addr)
                                : item.owner_tag32;
                            return (
                              <HashText
                                value={ownerDisplay}
                                to={`/tag/${ownerDisplay.replace(/^0x/i, "")}`}
                                start={8}
                                end={6}
                                copy={false}
                              />
                            );
                          })()}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        ))}

      {/* TAB 3: Contract Code & Verified Source */}
      {tab === "code" && (
        <div className="space-y-4">
          <div className="fs-card p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                {isVerified && (
                  <CheckCircle2 className="h-4 w-4 text-[#198754] dark:text-[#56D39A]" />
                )}
                <div>
                  <div className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
                    {isReproducibleBuild
                      ? "Contract Source Code Verified (Reproducible Build Match)"
                      : isVerified
                        ? "Bytecode Artifact Matched (Source Not Independently Rebuilt)"
                        : isStaleVerification
                          ? "Verification Stale (On-Chain Bytecode Changed)"
                          : "Contract Bytecode (Source Not Verified)"}
                  </div>
                  <div className="mt-0.5 font-mono text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
                    {sourceBundle
                      ? `Compiler: forc ${sourceBundle.forc_version}, Target: --storage ${sourceBundle.storage_target}${sourceBundle.forc_binary_sha256 ? `, Binary SHA-256: ${sourceBundle.forc_binary_sha256.slice(0, 12)}…` : ""}`
                      : `Storage Mode: ${codeInfo?.storage_mode ?? "slots"}`}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <button type="button" onClick={downloadAbi} className="fs-btn-secondary">
                  <Download className="h-3.5 w-3.5" />
                  Export FIP-4 ABI
                </button>
                <Link to={netPath(`/verify?address=${addr}`)} className="fs-btn-primary">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {isVerified ? "Re-Verify" : "Verify Source"}
                </Link>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 border-t border-[#E5E5E0] pt-3 sm:grid-cols-2 dark:border-[#20242C]">
              <div>
                <div className="fs-label">On-Chain Code SHA3-256</div>
                <div className="mt-1 text-[12.5px]">
                  {codeHash ? <HashText value={`0x${codeHash.replace(/^0x/i, "")}`} full /> : "—"}
                </div>
              </div>
              <div>
                <div className="flex items-center justify-between">
                  <span className="fs-label">
                    Wasm Component Cap ({codeSize.toLocaleString()} / 131,072 B)
                  </span>
                  <span className="font-mono text-[11.5px] text-[#71717A]">
                    {codeSizePct.toFixed(1)}%
                  </span>
                </div>
                <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#E5E5E0] dark:bg-[#242830]">
                  <div
                    className="h-full bg-[#4E2A9E] dark:bg-[#C4B5FD]"
                    style={{ width: `${codeSizePct}%` }}
                  />
                </div>
              </div>
            </div>

            {isVerified && sourceBundle?.init_args_hex && (
              <div className="border-t border-[#E5E5E0] pt-3 dark:border-[#20242C]">
                <div className="fs-label">Constructor init (0x00000000) Arguments</div>
                <div className="mt-1 break-all font-mono text-[12px] text-[#374151] dark:text-[#C9D1D9]">
                  {sourceBundle.init_args_hex}
                </div>
              </div>
            )}

            {trustedCircuits && trustedCircuits.length > 0 && (
              <div className="border-t border-[#E5E5E0] pt-3 dark:border-[#20242C]">
                <div className="fs-label">FIP-114 Level 2 Circuit Verifier IDs</div>
                <div className="mt-1.5 space-y-1">
                  {trustedCircuits.map((c) => (
                    <div key={c.verifier_id} className="flex justify-between font-mono text-[12px]">
                      <span>{c.name || c.function_name}</span>
                      <HashText value={c.verifier_id} />
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {sourceBundle?.files && Object.keys(sourceBundle.files).length > 0 && (() => {
            const fileNames = Object.keys(sourceBundle.files);
            const activeFileName =
              selectedSourceFile && sourceBundle.files[selectedSourceFile] !== undefined
                ? selectedSourceFile
                : fileNames[0];
            const activeCode = sourceBundle.files[activeFileName] ?? "";
            const ext = activeFileName.toLowerCase().split(".").pop() ?? "";
            const langLabel =
              ext === "for"
                ? "Forlica"
                : ext === "sol"
                  ? "Solidity"
                  : ext === "rs"
                    ? "Rust"
                    : ext === "json"
                      ? "JSON"
                      : null;
            return (
              <div className="fs-card overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E5E5E0] bg-[#F7F7F5] px-3 py-2 dark:border-[#23272F] dark:bg-[#171A21]">
                  <div className="flex flex-wrap items-center gap-1">
                    {fileNames.map((fname) => {
                      const activeFile = activeFileName === fname;
                      return (
                        <button
                          key={fname}
                          type="button"
                          onClick={() => setSelectedSourceFile(fname)}
                          className={`rounded px-2.5 py-1 font-mono text-[11.5px] font-medium ${
                            activeFile
                              ? "bg-[#111113] text-white dark:bg-[#EAECEF] dark:text-[#0C0D10]"
                              : "text-[#4B5563] hover:bg-[#E5E5E0]/60 dark:text-[#9CA3AF] dark:hover:bg-[#232833]"
                          }`}
                        >
                          {fname}
                        </button>
                      );
                    })}
                  </div>
                  <div className="flex items-center gap-2">
                    {langLabel && (
                      <span className="rounded border border-[#E5E5E0] bg-white px-2 py-0.5 font-mono text-[10.5px] text-[#6B7280] dark:border-[#2A303C] dark:bg-[#12151B] dark:text-[#9CA3AF]">
                        {langLabel}
                      </span>
                    )}
                    <CopyButton
                      value={activeCode}
                      label="Copy"
                      className="rounded border border-[#E5E5E0] bg-white px-2 py-1 text-[#4B5563] hover:text-[#111113] dark:border-[#2A303C] dark:bg-[#12151B] dark:text-[#9CA3AF] dark:hover:text-white"
                    />
                  </div>
                </div>
                <CodeHighlighter code={activeCode} filename={activeFileName} />
              </div>
            );
          })()}

          {codeInfo?.bytecode_hex && (
            <div className="fs-card overflow-hidden">
              <div className="fs-card-header">
                <span className="text-[13px] font-semibold text-[#111113] dark:text-white">
                  Deployed Bytecode (wasm32-wasip2, {codeInfo.code_size.toLocaleString()} bytes)
                </span>
              </div>
              <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all bg-[#0F1117] p-4 font-mono text-[11px] text-[#C9D1D9]">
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
          storageMode={codeInfo?.storage_mode ?? (isVerified ? sourceBundle?.storage_target : null) ?? null}
          custody={custody}
          sourceBundle={isVerified ? sourceBundle : null}
          isFrc134={isFrc134}
        />
      )}

      {/* TAB 5: Read Contract */}
      {tab === "read" && (
        <ContractReadTab
          chainId={chainId}
          address={addr}
          abi={abi}
          decimals={decimals}
          verifiedAbi={hasVerifiedAbi}
        />
      )}

      {/* TAB 6: Write Contract via Honeypot */}
      {tab === "write" && (
        <ContractWriteTab
          chainId={chainId}
          address={addr}
          abi={abi}
          decimals={decimals}
          verifiedAbi={hasVerifiedAbi}
        />
      )}
    </div>
  );
};
