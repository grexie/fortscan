import React, { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ExternalLink,
  HelpCircle,
  Loader2,
  RefreshCw,
  Search,
  XCircle,
} from "lucide-react";
import { fortscanApi } from "../api/client";
import type { CustodyInfoRpc, GithubRationaleVerifyResponse } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { RelativeTime } from "../components/RelativeTime";
import {
  bytesToHex,
  concatBytes,
  decodeFip4Value,
  encodeFip4Arg,
  encodeFortAddress,
  fip4Selector,
  formatTag40,
  formatUnits,
  hexToBytes,
  isValidFortAddress,
} from "../codec/fip4";
import {
  decodeKnownEventArgs,
  formatLiquidityKind,
  isSafeGithubRationaleUrl,
} from "../codec/standards";
import { LIQUIDITY_POOL_CAP } from "../crypto/verify";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";

const td = new TextDecoder();

export interface LiquidityPoolInfo {
  chainId: bigint;
  genesisHash: string;
  issuer: string;
  poolCap: bigint;
  availableFort: bigint;
  totalDisbursed: bigint;
  totalReserved: bigint;
  totalReturnedFort: bigint;
  totalCancelled: bigint;
  issuanceCount: bigint;
}

export interface LiquidityIssuanceRecord {
  id: bigint;
  kind: number;
  destKind: number;
  destIdHex: string;
  destDisplay: string;
  amount: bigint;
  claimed: bigint;
  returnedFort: bigint;
  cancelledAmt: bigint;
  issuedAtMs: number;
  cancelled: boolean;
  rationaleHash: string;
  venue: string;
  recipientName: string;
  reason: string;
  rationaleUrl: string;
}

export interface LpHoldingRecord {
  issuanceId: bigint;
  lpToken: string;
  registered: boolean;
  balance: bigint;
}

function readU16Le(b: Uint8Array, off: number): number {
  if (off + 2 > b.length) throw new Error("Truncated u16");
  return b[off] | (b[off + 1] << 8);
}

function readU32Le(b: Uint8Array, off: number): number {
  if (off + 4 > b.length) throw new Error("Truncated u32");
  return (
    (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0
  );
}

function readU64Le(b: Uint8Array, off: number): bigint {
  if (off + 8 > b.length) throw new Error("Truncated u64");
  let v = 0n;
  for (let i = 7; i >= 0; i--) {
    v = (v << 8n) | BigInt(b[off + i]);
  }
  return v;
}

function readU128Le(b: Uint8Array, off: number): bigint {
  if (off + 16 > b.length) throw new Error("Truncated u128");
  let v = 0n;
  for (let i = 15; i >= 0; i--) {
    v = (v << 8n) | BigInt(b[off + i]);
  }
  return v;
}

export function decodePoolInfoOutput(outputHex: string): LiquidityPoolInfo {
  const bytes = hexToBytes(outputHex);
  const res = decodeFip4Value(
    "(u64,bytes32,tag40,uint128,uint128,uint128,uint128,uint128,uint128,u64)",
    bytes,
    0
  );
  const vals = res.value as [
    bigint,
    string,
    string,
    bigint,
    bigint,
    bigint,
    bigint,
    bigint,
    bigint,
    bigint,
  ];
  return {
    chainId: vals[0],
    genesisHash: vals[1],
    issuer: vals[2],
    poolCap: vals[3],
    availableFort: vals[4],
    totalDisbursed: vals[5],
    totalReserved: vals[6],
    totalReturnedFort: vals[7],
    totalCancelled: vals[8],
    issuanceCount: vals[9],
  };
}

export function decodeIssuanceDisclosureOutput(outputHex: string): {
  venue: string;
  recipientName: string;
  reason: string;
  rationaleUrl: string;
  rationaleHash: string;
} {
  const bytes = hexToBytes(outputHex);
  const res = decodeFip4Value("(string,string,string,string,bytes32)", bytes, 0);
  const vals = res.value as [string, string, string, string, string];
  return {
    venue: vals[0],
    recipientName: vals[1],
    reason: vals[2],
    rationaleUrl: vals[3],
    rationaleHash: vals[4],
  };
}

export function decodeIssuanceLpHoldingOutput(outputHex: string): {
  registered: boolean;
  balance: bigint;
} {
  const bytes = hexToBytes(outputHex);
  const res = decodeFip4Value("(bool,uint256)", bytes, 0);
  const vals = res.value as [boolean, bigint];
  return { registered: vals[0], balance: vals[1] };
}

function formatDestDisplay(
  destKind: number,
  destIdBytes: Uint8Array,
  chainId?: number,
  poolAddr?: string
): string {
  if (destKind === 0) {
    try {
      return encodeFortAddress(destIdBytes);
    } catch {
      return bytesToHex(destIdBytes, true);
    }
  }
  if ((destKind === 1 || destKind === 2) && chainId && poolAddr && isValidFortAddress(poolAddr)) {
    try {
      return formatTag40(bytesToHex(destIdBytes, false), chainId, poolAddr);
    } catch {
      return bytesToHex(destIdBytes, true);
    }
  }
  return bytesToHex(destIdBytes, true);
}

export function decodeListIssuancesOutput(
  outputHex: string,
  chainId?: number,
  poolAddr?: string
): { totalCount: bigint; items: LiquidityIssuanceRecord[] } {
  const outer = hexToBytes(outputHex);
  if (outer.length < 2) return { totalCount: 0n, items: [] };
  const innerLen = readU16Le(outer, 0);
  const inner = outer.slice(2, 2 + innerLen);
  if (inner.length < 12) return { totalCount: 0n, items: [] };

  const totalCount = readU64Le(inner, 0);
  const returnedCount = readU32Le(inner, 8);
  let off = 12;
  const items: LiquidityIssuanceRecord[] = [];

  for (let i = 0; i < returnedCount; i++) {
    const id = readU64Le(inner, off);
    off += 8;
    const kind = inner[off++];
    const destKind = inner[off++];
    const destIdBytes = inner.slice(off, off + 32);
    off += 32;
    const amount = readU128Le(inner, off);
    off += 16;
    const claimed = readU128Le(inner, off);
    off += 16;
    const returnedFort = readU128Le(inner, off);
    off += 16;
    const cancelledAmt = readU128Le(inner, off);
    off += 16;
    const issuedAtMs = Number(readU64Le(inner, off));
    off += 8;
    const cancelled = inner[off++] !== 0;
    const rationaleHash = bytesToHex(inner.slice(off, off + 32), true);
    off += 32;

    const venueLen = inner[off++];
    const venue = td.decode(inner.slice(off, off + venueLen));
    off += venueLen;

    const nameLen = inner[off++];
    const recipientName = td.decode(inner.slice(off, off + nameLen));
    off += nameLen;

    const urlLen = readU16Le(inner, off);
    off += 2;
    const rationaleUrl = td.decode(inner.slice(off, off + urlLen));
    off += urlLen;

    items.push({
      id,
      kind,
      destKind,
      destIdHex: bytesToHex(destIdBytes, true),
      destDisplay: formatDestDisplay(destKind, destIdBytes, chainId, poolAddr),
      amount,
      claimed,
      returnedFort,
      cancelledAmt,
      issuedAtMs,
      cancelled,
      rationaleHash,
      venue,
      recipientName,
      reason: "",
      rationaleUrl,
    });
  }

  return { totalCount, items };
}

type RationaleCheckState =
  | { state: "loading" }
  | { state: "done"; data: GithubRationaleVerifyResponse }
  | { state: "error"; message: string };

export const LiquidityPoolPage: React.FC = () => {
  const { chainId, network } = useApp();
  const poolAddr = network.liquidityPoolAddress;

  const [poolInfo, setPoolInfo] = useState<LiquidityPoolInfo | null>(null);
  const [availableOverride, setAvailableOverride] = useState<bigint | null>(null);
  const [custody, setCustody] = useState<CustodyInfoRpc | null>(null);
  const [issuances, setIssuances] = useState<LiquidityIssuanceRecord[]>([]);
  const [lpHoldings, setLpHoldings] = useState<LpHoldingRecord[]>([]);
  const [rationaleChecks, setRationaleChecks] = useState<Record<string, RationaleCheckState>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notDeployed, setNotDeployed] = useState(false);

  const [lookupIssuanceId, setLookupIssuanceId] = useState("1");
  const [lookupLpToken, setLookupLpToken] = useState("");
  const [lookupBusy, setLookupBusy] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookupResult, setLookupResult] = useState<LpHoldingRecord | null>(null);

  const verifySingleRationale = useCallback(
    async (idStr: string, url: string, expectedHash: string) => {
      if (!isSafeGithubRationaleUrl(url)) {
        setRationaleChecks((prev) => ({
          ...prev,
          [idStr]: {
            state: "done",
            data: {
              status: "unavailable",
              expected_sha3_256: expectedHash,
              actual_sha3_256: null,
              bytes_len: 0,
              excerpt: null,
              reason: "URL does not match commit-pinned GitHub policy",
            },
          },
        }));
        return;
      }
      setRationaleChecks((prev) => ({ ...prev, [idStr]: { state: "loading" } }));
      try {
        const res = await fortscanApi.verifyGithubRationale(url, expectedHash);
        setRationaleChecks((prev) => ({ ...prev, [idStr]: { state: "done", data: res } }));
      } catch (err) {
        setRationaleChecks((prev) => ({
          ...prev,
          [idStr]: {
            state: "error",
            message: err instanceof Error ? err.message : "Verification request failed",
          },
        }));
      }
    },
    []
  );

  const loadPoolState = useCallback(async () => {
    setLoading(true);
    setError(null);
    setNotDeployed(false);
    try {
      const codeInfo = await fortscanApi.getCode(chainId, poolAddr).catch(() => null);
      if (codeInfo && !codeInfo.has_code) {
        setNotDeployed(true);
        setPoolInfo(null);
        setIssuances([]);
        setLpHoldings([]);
        setLoading(false);
        return;
      }

      const [infoRes, availRes, custodyRes, logsRes] = await Promise.allSettled([
        fortscanApi.callContract(chainId, {
          to: poolAddr,
          data_hex: bytesToHex(fip4Selector("poolInfo()"), false),
        }),
        fortscanApi.callContract(chainId, {
          to: poolAddr,
          data_hex: bytesToHex(fip4Selector("availableFort()"), false),
        }),
        fortscanApi.getCustody(chainId, poolAddr),
        fortscanApi.getLogs(chainId, { address: poolAddr, limit: 200 }),
      ]);

      if (custodyRes.status === "fulfilled") {
        setCustody(custodyRes.value);
      }

      let parsedInfo: LiquidityPoolInfo | null = null;
      if (infoRes.status === "fulfilled" && infoRes.value?.output_hex) {
        parsedInfo = decodePoolInfoOutput(infoRes.value.output_hex);
        setPoolInfo(parsedInfo);
      } else {
        setNotDeployed(true);
        setPoolInfo(null);
        setIssuances([]);
        setLpHoldings([]);
        setLoading(false);
        return;
      }

      if (availRes.status === "fulfilled" && availRes.value?.output_hex) {
        const av = decodeFip4Value("uint128", hexToBytes(availRes.value.output_hex), 0);
        setAvailableOverride(av.value as bigint);
      } else {
        setAvailableOverride(null);
      }

      const total = Number(parsedInfo.issuanceCount);
      const collected: LiquidityIssuanceRecord[] = [];
      const listSel = fip4Selector("listIssuances(u64,u64)");
      const discSel = fip4Selector("getIssuanceDisclosure(u64)");

      for (let offset = 0; offset < total; offset += 25) {
        const callBytes = concatBytes(
          listSel,
          encodeFip4Arg("u64", BigInt(offset)),
          encodeFip4Arg("u64", 25n)
        );
        const listResp = await fortscanApi.callContract(chainId, {
          to: poolAddr,
          data_hex: bytesToHex(callBytes, false),
        });
        const page = decodeListIssuancesOutput(listResp.output_hex, chainId, poolAddr);
        collected.push(...page.items);
        if (page.items.length === 0) break;
      }

      const enriched = await Promise.all(
        collected.map(async (item) => {
          try {
            const discCall = concatBytes(discSel, encodeFip4Arg("u64", item.id));
            const discResp = await fortscanApi.callContract(chainId, {
              to: poolAddr,
              data_hex: bytesToHex(discCall, false),
            });
            const d = decodeIssuanceDisclosureOutput(discResp.output_hex);
            return {
              ...item,
              venue: d.venue,
              recipientName: d.recipientName,
              reason: d.reason,
              rationaleUrl: d.rationaleUrl,
              rationaleHash: d.rationaleHash,
            };
          } catch {
            return item;
          }
        })
      );

      enriched.sort((a, b) => (b.id > a.id ? 1 : b.id < a.id ? -1 : 0));
      setIssuances(enriched);

      for (const item of enriched) {
        void verifySingleRationale(item.id.toString(), item.rationaleUrl, item.rationaleHash);
      }

      const discoveredPairs = new Map<string, { issuanceId: bigint; lpToken: string }>();
      if (logsRes.status === "fulfilled" && Array.isArray(logsRes.value?.logs)) {
        for (const l of logsRes.value.logs) {
          if (l.event_name !== "IssuanceLpTokenRegistered") continue;
          const decoded = decodeKnownEventArgs(l.event_name, l.args_hex, l.argc);
          if (!decoded) continue;
          const idField = decoded.fields.find((f) => f.name === "issuanceId");
          const tokField = decoded.fields.find((f) => f.name === "lpToken");
          if (idField && tokField && isValidFortAddress(tokField.rawValue)) {
            const key = `${idField.rawValue}:${tokField.rawValue.toLowerCase()}`;
            discoveredPairs.set(key, {
              issuanceId: BigInt(idField.rawValue),
              lpToken: tokField.rawValue.toLowerCase(),
            });
          }
        }
      }

      if (discoveredPairs.size > 0) {
        const lpSel = fip4Selector("getIssuanceLpHolding(u64,address)");
        const lpResults = await Promise.all(
          Array.from(discoveredPairs.values()).map(async ({ issuanceId, lpToken }) => {
            try {
              const q = concatBytes(
                lpSel,
                encodeFip4Arg("u64", issuanceId),
                encodeFip4Arg("address", lpToken)
              );
              const r = await fortscanApi.callContract(chainId, {
                to: poolAddr,
                data_hex: bytesToHex(q, false),
              });
              const h = decodeIssuanceLpHoldingOutput(r.output_hex);
              return { issuanceId, lpToken, registered: h.registered, balance: h.balance };
            } catch {
              return { issuanceId, lpToken, registered: true, balance: 0n };
            }
          })
        );
        setLpHoldings(lpResults);
      } else {
        setLpHoldings([]);
      }
    } catch (err) {
      console.error("[fortscan:liquidity-pool] load failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Failed to load Liquidity Pool state");
    } finally {
      setLoading(false);
    }
  }, [chainId, poolAddr, verifySingleRationale]);

  useEffect(() => {
    void loadPoolState();
  }, [loadPoolState]);

  const onLookupLpHolding = async (e: React.FormEvent) => {
    e.preventDefault();
    setLookupError(null);
    setLookupResult(null);
    if (!/^\d+$/.test(lookupIssuanceId.trim()) || BigInt(lookupIssuanceId.trim()) <= 0n) {
      setLookupError("Enter a positive disbursement ID.");
      return;
    }
    const cleanTok = lookupLpToken.trim().toLowerCase();
    if (!isValidFortAddress(cleanTok)) {
      setLookupError("Enter a valid fort1... LP token address.");
      return;
    }
    setLookupBusy(true);
    try {
      const id = BigInt(lookupIssuanceId.trim());
      const q = concatBytes(
        fip4Selector("getIssuanceLpHolding(u64,address)"),
        encodeFip4Arg("u64", id),
        encodeFip4Arg("address", cleanTok)
      );
      const r = await fortscanApi.callContract(chainId, {
        to: poolAddr,
        data_hex: bytesToHex(q, false),
      });
      const h = decodeIssuanceLpHoldingOutput(r.output_hex);
      setLookupResult({
        issuanceId: id,
        lpToken: cleanTok,
        registered: h.registered,
        balance: h.balance,
      });
    } catch (err) {
      setLookupError(err instanceof Error ? err.message : "LP holding lookup failed");
    } finally {
      setLookupBusy(false);
    }
  };

  const renderRationaleStatus = (idStr: string) => {
    const check = rationaleChecks[idStr];
    if (!check || check.state === "loading") {
      return (
        <span className="inline-flex items-center gap-1 text-[11px] text-[#71717A]">
          <Loader2 className="h-3 w-3 animate-spin" />
          Checking
        </span>
      );
    }
    if (check.state === "done" && check.data.status === "matched") {
      return (
        <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#157347] dark:text-[#6EE7B7]">
          <CheckCircle2 className="h-3.5 w-3.5" />
          Verified
        </span>
      );
    }
    if (check.state === "done" && check.data.status === "mismatch") {
      return (
        <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#991B1B] dark:text-[#FCA5A5]">
          <XCircle className="h-3.5 w-3.5" />
          Mismatch
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 text-[11px] text-[#92400E] dark:text-[#FCD34D]">
        <HelpCircle className="h-3.5 w-3.5" />
        Unavailable
      </span>
    );
  };

  const poolCap = poolInfo?.poolCap ?? LIQUIDITY_POOL_CAP;
  const availableFort = availableOverride ?? poolInfo?.availableFort ?? 0n;
  const totalDisbursed = poolInfo?.totalDisbursed ?? 0n;
  const totalReserved = poolInfo?.totalReserved ?? 0n;
  const totalReturnedFort = poolInfo?.totalReturnedFort ?? 0n;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-4 dark:border-[#262932]">
        <div className="min-w-0">
          <h1 className="text-[22px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
            Liquidity Pool
          </h1>
          <p className="mt-1 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            Genesis liquidity custody with mandatory public disclosure on every disbursement.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadPoolState()}
          disabled={loading}
          className="fs-btn-secondary shrink-0"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {/* Compact Contract Bar */}
      <div className="fs-card flex flex-wrap items-center justify-between gap-x-6 gap-y-2 px-4 py-3 text-[12.5px]">
        <div className="flex min-w-0 items-center gap-2">
          <span className="text-[#71717A]">Contract</span>
          <HashText value={poolAddr} to={`/contract/${poolAddr}`} start={12} end={8} />
        </div>
        {poolInfo?.issuer && (
          <div className="flex min-w-0 items-center gap-2">
            <span className="text-[#71717A]">Issuer</span>
            <HashText value={poolInfo.issuer} to={`/tag/${poolInfo.issuer}`} start={12} end={8} />
          </div>
        )}
        {custody && (
          <div className="flex min-w-0 items-center gap-2">
            <span className="text-[#71717A]">Custody</span>
            <span className="font-mono font-medium tabular-nums text-[#111113] dark:text-white">
              {formatUnits(custody.custody_balance, 18, 2)} FORT
            </span>
          </div>
        )}
      </div>

      {notDeployed && (
        <div className="rounded-xl border border-[#F5D0A9] bg-[#FFFBEB] px-4 py-3 text-[13px] text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]">
          Liquidity Pool contract is not active yet on {network.name} (Chain {chainId}).
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-[13px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
          {error}
        </div>
      )}

      {/* 3 Concise KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="fs-card min-w-0 p-4">
          <div className="fs-label">Balance</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#111113] dark:text-white">
            {poolInfo ? `${formatUnits(availableFort, 18, 2)} FORT` : loading ? "Loading..." : "-"}
          </div>
          <div className="mt-0.5 text-[12px] text-[#71717A]">
            {formatUnits(poolCap, 18, 0)} FORT cap
          </div>
        </div>

        <div className="fs-card min-w-0 p-4">
          <div className="fs-label">Disbursed</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#111113] dark:text-white">
            {poolInfo ? `${formatUnits(totalDisbursed, 18, 2)} FORT` : loading ? "Loading..." : "-"}
          </div>
          <div className="mt-0.5 text-[12px] text-[#71717A]">
            Returned: {poolInfo ? `${formatUnits(totalReturnedFort, 18, 2)} FORT` : "0 FORT"}
          </div>
        </div>

        <div className="fs-card min-w-0 p-4">
          <div className="fs-label">Pending</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#4E2A9E] dark:text-[#C4B5FD]">
            {poolInfo ? `${formatUnits(totalReserved, 18, 2)} FORT` : loading ? "Loading..." : "-"}
          </div>
          <div className="mt-0.5 text-[12px] text-[#71717A]">
            {poolInfo ? `${poolInfo.issuanceCount.toString()} total disbursements` : "0 disbursements"}
          </div>
        </div>
      </div>

      {/* Disbursements Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Disbursements ({issuances.length})
          </h2>
        </div>

        {loading && issuances.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">Loading disbursements...</div>
        ) : issuances.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">
            No disbursements recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Recipient</th>
                  <th>Type</th>
                  <th className="text-right">Amount</th>
                  <th>Status</th>
                  <th>Rationale</th>
                  <th className="text-right">Date</th>
                </tr>
              </thead>
              <tbody>
                {issuances.map((item) => {
                  const idStr = item.id.toString();
                  const safeUrl = isSafeGithubRationaleUrl(item.rationaleUrl);
                  const pendingClaim = item.cancelled
                    ? 0n
                    : item.amount > item.claimed
                      ? item.amount - item.claimed
                      : 0n;
                  const statusLabel = item.cancelled
                    ? "Cancelled"
                    : pendingClaim > 0n
                      ? "Pending"
                      : item.claimed > 0n && item.returnedFort >= item.claimed
                        ? "Returned"
                        : "Disbursed";

                  return (
                    <tr key={idStr}>
                      <td className="whitespace-nowrap font-mono font-semibold text-[#111113] dark:text-white">
                        #{idStr}
                      </td>
                      <td className="min-w-[180px] max-w-[260px]">
                        <div className="truncate font-medium text-[#111113] dark:text-[#F4F4F5]" title={item.recipientName}>
                          {item.recipientName || "-"}
                        </div>
                        {item.reason && (
                          <div className="mt-0.5 truncate text-[11.5px] text-[#71717A]" title={item.reason}>
                            {item.reason}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap text-[12.5px] text-[#52525B] dark:text-[#A1A1AA]">
                        {formatLiquidityKind(item.kind)}
                      </td>
                      <td className="whitespace-nowrap text-right font-mono font-medium tabular-nums">
                        {formatUnits(item.amount, 18, 2)} FORT
                      </td>
                      <td className="whitespace-nowrap">
                        <span className={statusLabel === "Disbursed" ? "fs-pill-shielded" : "fs-pill-muted"}>
                          {statusLabel}
                        </span>
                      </td>
                      <td className="whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          {safeUrl ? (
                            <a
                              href={item.rationaleUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="fs-link inline-flex items-center gap-1 text-[12px]"
                              title={item.rationaleUrl}
                            >
                              GitHub
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          ) : (
                            <span className="text-[12px] text-[#71717A]">Unpinned</span>
                          )}
                          {renderRationaleStatus(idStr)}
                        </div>
                      </td>
                      <td className="whitespace-nowrap text-right text-[12px] text-[#71717A]">
                        {item.issuedAtMs > 0 ? <RelativeTime timestampMs={item.issuedAtMs} /> : "-"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Held LP Positions & Lookup (collapsed unless LP holdings exist) */}
      {lpHoldings.length > 0 && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Held LP Positions ({lpHoldings.length})
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Disbursement</th>
                  <th>LP Token</th>
                  <th className="text-right">Balance</th>
                </tr>
              </thead>
              <tbody>
                {lpHoldings.map((h) => (
                  <tr key={`${h.issuanceId}:${h.lpToken}`}>
                    <td className="whitespace-nowrap font-mono">#{h.issuanceId.toString()}</td>
                    <td className="whitespace-nowrap">
                      <HashText value={h.lpToken} to={`/contract/${h.lpToken}`} start={12} end={8} />
                    </td>
                    <td className="whitespace-nowrap text-right font-mono tabular-nums">
                      {h.balance.toString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <details className="fs-card group overflow-hidden">
        <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-3 text-[13px] font-medium text-[#52525B] hover:bg-[#FAFAF8] dark:text-[#A1A1AA] dark:hover:bg-[#191C22]">
          <span>Check LP token custody by disbursement ID</span>
          <ChevronDown className="h-4 w-4 text-[#71717A] transition-transform group-open:rotate-180" />
        </summary>
        <form
          onSubmit={(e) => void onLookupLpHolding(e)}
          className="flex flex-wrap items-end gap-3 border-t border-[#E5E5E0] p-4 dark:border-[#262932]"
        >
          <div className="w-28">
            <label className="fs-label mb-1 block">ID</label>
            <input
              type="text"
              value={lookupIssuanceId}
              onChange={(e) => setLookupIssuanceId(e.target.value)}
              className="fs-input font-mono"
            />
          </div>
          <div className="min-w-[220px] flex-1">
            <label className="fs-label mb-1 block">LP Token Address</label>
            <input
              type="text"
              value={lookupLpToken}
              onChange={(e) => setLookupLpToken(e.target.value)}
              placeholder="fort1..."
              className="fs-input font-mono"
            />
          </div>
          <button type="submit" disabled={lookupBusy} className="fs-btn-secondary">
            <Search className="h-3.5 w-3.5" />
            {lookupBusy ? "Checking..." : "Check"}
          </button>
          {lookupError && (
            <div className="w-full text-[12px] text-[#991B1B] dark:text-[#FCA5A5]">{lookupError}</div>
          )}
          {lookupResult && (
            <div className="w-full font-mono text-[12px] text-[#111113] dark:text-[#F4F4F5]">
              Disbursement #{lookupResult.issuanceId.toString()}:{" "}
              {lookupResult.registered ? `Registered, balance ${lookupResult.balance.toString()}` : "Not registered"}
            </div>
          )}
        </form>
      </details>
    </div>
  );
};
