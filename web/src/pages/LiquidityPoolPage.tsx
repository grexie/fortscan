import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  HelpCircle,
  Loader2,
  RefreshCw,
  Search,
  ShieldCheck,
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
  formatLiquidityDestKind,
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

/**
 * Decodes `FortitudeLiquidityPool.poolInfo()` FIP-4 output:
 * `(u64, bytes32, tag40, uint128, uint128, uint128, uint128, uint128, uint128, u64)`.
 */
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

/**
 * Decodes `FortitudeLiquidityPool.getIssuanceDisclosure(u64)` FIP-4 output:
 * `(string venue, string recipientName, string reason, string rationaleUrl, bytes32 rationaleHash)`.
 */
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

/**
 * Decodes `FortitudeLiquidityPool.getIssuanceLpHolding(u64, address)` FIP-4 output:
 * `(bool registered, uint256 balance)`.
 */
export function decodeIssuanceLpHoldingOutput(outputHex: string): {
  registered: boolean;
  balance: bigint;
} {
  const bytes = hexToBytes(outputHex);
  const res = decodeFip4Value("(bool,uint256)", bytes, 0);
  const vals = res.value as [boolean, bigint];
  return { registered: vals[0], balance: vals[1] };
}

function formatDestDisplay(destKind: number, destIdBytes: Uint8Array, chainId?: number, poolAddr?: string): string {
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

/**
 * Decodes `FortitudeLiquidityPool.listIssuances(u64, u64)` FIP-4 `bytes` output.
 * Wire layout inside `bytes`:
 *   `totalCount(u64 LE, 8B) || returnedCount(u32 LE, 4B)`
 *   Per record: `id(8B) || kind(1B) || destKind(1B) || destId(32B) || amount(16B) ||
 *   claimed(16B) || returnedFort(16B) || cancelledAmt(16B) || issuedAtMs(8B) ||
 *   cancelled(1B) || rationaleHash(32B) || venueLen(1B) || venue || nameLen(1B) ||
 *   recipientName || urlLen(u16 LE, 2B) || rationaleUrl`.
 */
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
  const { chainId, network, netPath } = useApp();
  const poolAddr = network.liquidityPoolAddress;

  const [poolInfo, setPoolInfo] = useState<LiquidityPoolInfo | null>(null);
  const [availableOverride, setAvailableOverride] = useState<bigint | null>(null);
  const [custody, setCustody] = useState<CustodyInfoRpc | null>(null);
  const [issuances, setIssuances] = useState<LiquidityIssuanceRecord[]>([]);
  const [lpHoldings, setLpHoldings] = useState<LpHoldingRecord[]>([]);
  const [rationaleChecks, setRationaleChecks] = useState<Record<string, RationaleCheckState>>({});
  const [expandedExcerpt, setExpandedExcerpt] = useState<Record<string, boolean>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notDeployed, setNotDeployed] = useState(false);

  // Manual LP holding lookup form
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
              reason: "Rationale URL does not match commit-pinned GitHub blob policy",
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

      // Paginate `listIssuances(offset, 25)` up to `issuanceCount`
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

      // Enrich every issuance with full 4-field disclosure (including `reason`) via `getIssuanceDisclosure(id)`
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

      // Show newest issuances first
      enriched.sort((a, b) => (b.id > a.id ? 1 : b.id < a.id ? -1 : 0));
      setIssuances(enriched);

      // Trigger server-side GitHub SHA3-256 rationale verification for every issuance
      for (const item of enriched) {
        void verifySingleRationale(item.id.toString(), item.rationaleUrl, item.rationaleHash);
      }

      // Discover registered on-chain LP token positions from `IssuanceLpTokenRegistered` logs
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
      setError(err instanceof Error ? err.message : "Failed to load FortitudeLiquidityPool state");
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
      setLookupError("Enter a positive issuance ID (1, 2, …).");
      return;
    }
    const cleanTok = lookupLpToken.trim().toLowerCase();
    if (!isValidFortAddress(cleanTok)) {
      setLookupError("Enter a valid Bech32m fort1... FRC-20 LP token contract address.");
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
      setLookupResult({ issuanceId: id, lpToken: cleanTok, registered: h.registered, balance: h.balance });
    } catch (err) {
      setLookupError(err instanceof Error ? err.message : "LP holding lookup failed");
    } finally {
      setLookupBusy(false);
    }
  };

  const poolCap = poolInfo?.poolCap ?? LIQUIDITY_POOL_CAP;
  const availableFort = availableOverride ?? poolInfo?.availableFort ?? 0n;
  const totalDisbursed = poolInfo?.totalDisbursed ?? 0n;
  const totalReserved = poolInfo?.totalReserved ?? 0n;
  const totalReturnedFort = poolInfo?.totalReturnedFort ?? 0n;
  const totalCancelled = poolInfo?.totalCancelled ?? 0n;
  const outstandingAllocations =
    totalDisbursed > totalReturnedFort ? totalDisbursed - totalReturnedFort : 0n;
  const activeLpHoldings = lpHoldings.filter((h) => h.balance > 0n);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#E5E5E0] pb-4 dark:border-[#262932]">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-[22px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
              FIP-119 Genesis Liquidity Pool
            </h1>
            <span className="fs-pill-shielded">Immutable Block-0 Custody</span>
          </div>
          <p className="mt-1 max-w-3xl text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            Ring-fenced 500,000 FORT genesis liquidity reserve carved from Grexie&apos;s 10M allocation.
            Every outflow requires on-chain 4-field public disclosure (recipient name, reason,
            commit-pinned GitHub rationale URL, and NIST FIPS 202 SHA3-256 digest) with zero
            upgrade, mint, or undisclosed withdrawal paths.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link to={netPath(`/contract/${poolAddr}`)} className="fs-btn-secondary">
            Inspect Contract
          </Link>
          <button
            type="button"
            onClick={() => void loadPoolState()}
            disabled={loading}
            className="fs-btn-primary"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Contract Metadata Strip */}
      <div className="fs-card p-4 text-[12.5px]">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div>
            <div className="fs-label">Contract Address (FortitudeLiquidityPool)</div>
            <div className="mt-1">
              <HashText value={poolAddr} to={`/contract/${poolAddr}`} full />
            </div>
          </div>
          <div>
            <div className="fs-label">Pinned Block-0 Issuer (tag40)</div>
            <div className="mt-1">
              {poolInfo?.issuer ? (
                <HashText value={poolInfo.issuer} to={`/tag/${poolInfo.issuer}`} start={14} end={8} />
              ) : (
                <span className="font-mono text-[#71717A]">—</span>
              )}
            </div>
          </div>
          <div>
            <div className="fs-label">FIP-115 On-Chain Custody Balance</div>
            <div className="mt-1 font-mono font-semibold text-[#111113] dark:text-white">
              {custody ? `${formatUnits(custody.custody_balance, 18, 4)} FORT` : "500,000 FORT cap"}
            </div>
          </div>
        </div>
      </div>

      {notDeployed && (
        <div className="rounded-xl border border-[#F5D0A9] bg-[#FFFBEB] p-4 text-[13px] text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]">
          <div className="font-semibold">Awaiting Protocol V18 (v0.9.5) Genesis Activation</div>
          <p className="mt-1 text-[12.5px]">
            <code>FortitudeLiquidityPool</code> at <code className="font-mono">{poolAddr}</code>{" "}
            does not yet have live bytecode on {network.name} (Chain {chainId}). Once V18 activates
            at Block 0, live balances, issuances, LP custody holdings, and commit-pinned GitHub
            rationale verifications will populate automatically here.
          </p>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-[#FECACA] bg-[#FEF2F2] p-4 text-[13px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
          {error}
        </div>
      )}

      {/* Key Metrics Grid */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <div className="fs-card p-4">
          <div className="fs-label">Available Balance (Unreserved)</div>
          <div className="mt-1 font-mono text-[18px] font-bold tabular-nums text-[#111113] dark:text-white">
            {poolInfo ? `${formatUnits(availableFort, 18, 4)} FORT` : loading ? "Loading..." : "—"}
          </div>
          <div className="mt-0.5 font-mono text-[11.5px] text-[#71717A]">
            Pool cap: {formatUnits(poolCap, 18, 0)} FORT
          </div>
        </div>

        <div className="fs-card p-4">
          <div className="fs-label">Total Disbursed</div>
          <div className="mt-1 font-mono text-[18px] font-bold tabular-nums text-[#111113] dark:text-white">
            {poolInfo ? `${formatUnits(totalDisbursed, 18, 4)} FORT` : loading ? "Loading..." : "—"}
          </div>
          <div className="mt-0.5 font-mono text-[11.5px] text-[#71717A]">
            Across {poolInfo ? poolInfo.issuanceCount.toString() : "0"} disclosed issuance(s)
          </div>
        </div>

        <div className="fs-card p-4">
          <div className="fs-label">Reserved / Pending Claims</div>
          <div className="mt-1 font-mono text-[18px] font-bold tabular-nums text-[#4E2A9E] dark:text-[#C4B5FD]">
            {poolInfo ? `${formatUnits(totalReserved, 18, 4)} FORT` : loading ? "Loading..." : "—"}
          </div>
          <div className="mt-0.5 font-mono text-[11.5px] text-[#71717A]">
            Cancelled unclaimed: {poolInfo ? `${formatUnits(totalCancelled, 18, 4)} FORT` : "0 FORT"}
          </div>
        </div>

        <div className="fs-card p-4">
          <div className="fs-label">Total Returned FORT</div>
          <div className="mt-1 font-mono text-[18px] font-bold tabular-nums text-[#157347] dark:text-[#6EE7B7]">
            {poolInfo
              ? `${formatUnits(totalReturnedFort, 18, 4)} FORT`
              : loading
                ? "Loading..."
                : "—"}
          </div>
          <div className="mt-0.5 text-[11.5px] text-[#71717A]">
            Returned via <code>returnFort</code> or LP redemption (re-issuance requires new disclosure)
          </div>
        </div>

        <div className="fs-card p-4">
          <div className="fs-label">Outstanding Allocations</div>
          <div className="mt-1 font-mono text-[18px] font-bold tabular-nums text-[#111113] dark:text-white">
            {poolInfo
              ? `${formatUnits(outstandingAllocations, 18, 4)} FORT`
              : loading
                ? "Loading..."
                : "—"}
          </div>
          <div className="mt-0.5 text-[11.5px] text-[#71717A]">
            Net disbursed minus returned FORT
          </div>
        </div>

        <div className="fs-card p-4">
          <div className="fs-label">Held On-Chain LP Positions</div>
          <div className="mt-1 font-mono text-[18px] font-bold tabular-nums text-[#111113] dark:text-white">
            {activeLpHoldings.length} active
            <span className="ml-1.5 text-[12px] font-normal text-[#71717A]">
              ({lpHoldings.length} registered)
            </span>
          </div>
          <div className="mt-0.5 text-[11.5px] text-[#71717A]">
            Restricted FRC-20 custody (redeemable only into native FORT)
          </div>
        </div>
      </div>

      {/* Publicly Disclosed Issuances */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div>
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Disclosed Liquidity Issuances ({issuances.length})
            </h2>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
              Every issuance below is read directly from on-chain state and cross-checked against
              its commit-pinned GitHub rationale document via NIST FIPS 202 SHA3-256.
            </p>
          </div>
        </div>

        {loading && issuances.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">
            Loading on-chain liquidity pool issuances…
          </div>
        ) : issuances.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">
            No liquidity issuances have been recorded on-chain yet. Full 500,000 FORT remains
            unspent in immutable Block-0 custody.
          </div>
        ) : (
          <div className="divide-y divide-[#E5E5E0] dark:divide-[#262932]">
            {issuances.map((item) => {
              const idStr = item.id.toString();
              const check = rationaleChecks[idStr];
              const safeUrl = isSafeGithubRationaleUrl(item.rationaleUrl);
              const outstanding =
                item.claimed > item.returnedFort ? item.claimed - item.returnedFort : 0n;
              const pendingClaim = item.cancelled
                ? 0n
                : item.amount > item.claimed
                  ? item.amount - item.claimed
                  : 0n;
              const statusLabel = item.cancelled
                ? item.claimed > 0n
                  ? "Partially Cancelled"
                  : "Cancelled"
                : pendingClaim > 0n
                  ? item.claimed > 0n
                    ? "Partially Claimed"
                    : "Pending Claim"
                  : outstanding === 0n && item.claimed > 0n
                    ? "Fully Returned"
                    : "Disbursed";
              const itemLps = lpHoldings.filter((h) => h.issuanceId === item.id);

              return (
                <div key={idStr} className="space-y-3 p-4 text-[13px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-[#111113] px-2 py-0.5 font-mono text-[11.5px] font-semibold text-white dark:bg-[#F4F4F5] dark:text-[#111113]">
                        Issuance #{idStr}
                      </span>
                      <span className="fs-pill-scoped">{formatLiquidityKind(item.kind)}</span>
                      <span className="fs-pill-muted">{statusLabel}</span>
                      {item.venue && (
                        <span className="rounded border border-[#E5E5E0] bg-[#F7F7F5] px-2 py-0.5 text-[11.5px] text-[#52525B] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA]">
                          Venue: {item.venue}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-3 text-[12px] text-[#71717A]">
                      {item.issuedAtMs > 0 && <RelativeTime timestampMs={item.issuedAtMs} withUtc />}
                    </div>
                  </div>

                  {/* Amounts Row */}
                  <div className="grid grid-cols-2 gap-2.5 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3 font-mono text-[12px] sm:grid-cols-5 dark:border-[#262932] dark:bg-[#191C22]">
                    <div>
                      <div className="font-sans text-[11px] text-[#71717A]">Allocated</div>
                      <div className="mt-0.5 font-semibold text-[#111113] dark:text-white">
                        {formatUnits(item.amount, 18, 4)} FORT
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-[11px] text-[#71717A]">Claimed</div>
                      <div className="mt-0.5 font-semibold text-[#111113] dark:text-white">
                        {formatUnits(item.claimed, 18, 4)} FORT
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-[11px] text-[#71717A]">Pending Claim</div>
                      <div className="mt-0.5 text-[#4E2A9E] dark:text-[#C4B5FD]">
                        {formatUnits(pendingClaim, 18, 4)} FORT
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-[11px] text-[#71717A]">Returned</div>
                      <div className="mt-0.5 text-[#157347] dark:text-[#6EE7B7]">
                        {formatUnits(item.returnedFort, 18, 4)} FORT
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-[11px] text-[#71717A]">Outstanding</div>
                      <div className="mt-0.5 font-semibold text-[#111113] dark:text-white">
                        {formatUnits(outstanding, 18, 4)} FORT
                      </div>
                    </div>
                  </div>

                  {/* Mandatory 4-Field Public Disclosure (STRICTLY ESCAPED PLAIN TEXT) */}
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div>
                      <div className="fs-label">1. Recipient Name</div>
                      <div className="mt-0.5 break-words font-medium text-[#111113] dark:text-white">
                        {item.recipientName}
                      </div>
                      <div className="mt-1 text-[11.5px] text-[#71717A]">
                        Destination ({formatLiquidityDestKind(item.destKind)}):{" "}
                        {item.destKind === 0 && isValidFortAddress(item.destDisplay) ? (
                          <HashText value={item.destDisplay} to={`/contract/${item.destDisplay}`} />
                        ) : (item.destKind === 1 || item.destKind === 2) &&
                          item.destDisplay.startsWith("ft1") ? (
                          <HashText value={item.destDisplay} to={`/tag/${item.destDisplay}`} />
                        ) : (
                          <HashText value={item.destDisplay} />
                        )}
                      </div>
                    </div>

                    <div>
                      <div className="fs-label">2. Public Reason</div>
                      <div className="mt-0.5 whitespace-pre-wrap break-words text-[#374151] dark:text-[#D1D5DB]">
                        {item.reason || "—"}
                      </div>
                    </div>

                    <div>
                      <div className="fs-label">3. Commit-Pinned Rationale URL</div>
                      <div className="mt-0.5 break-all font-mono text-[12px]">
                        {safeUrl ? (
                          <a
                            href={item.rationaleUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="fs-link inline-flex items-center gap-1"
                          >
                            <span>{item.rationaleUrl}</span>
                            <ExternalLink className="h-3 w-3 shrink-0" />
                          </a>
                        ) : (
                          <span className="text-[#52525B] dark:text-[#A1A1AA]">
                            {item.rationaleUrl}
                          </span>
                        )}
                      </div>
                    </div>

                    <div>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="fs-label">4. Rationale SHA3-256 Digest</span>
                        <div className="flex items-center gap-1.5">
                          {check?.state === "loading" && (
                            <span className="inline-flex items-center gap-1 rounded border border-[#E5E5E0] bg-[#F7F7F5] px-2 py-0.5 text-[11px] font-medium text-[#52525B] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA]">
                              <Loader2 className="h-3 w-3 animate-spin" />
                              Verifying…
                            </span>
                          )}
                          {check?.state === "done" && check.data.status === "matched" && (
                            <span className="fs-pill-shielded inline-flex items-center gap-1">
                              <CheckCircle2 className="h-3 w-3" />
                              Verified Match ({check.data.bytes_len.toLocaleString()} B)
                            </span>
                          )}
                          {check?.state === "done" && check.data.status === "mismatch" && (
                            <span className="inline-flex items-center gap-1 rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-[11px] font-medium text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
                              <XCircle className="h-3 w-3" />
                              Hash Mismatch
                            </span>
                          )}
                          {((check?.state === "done" && check.data.status === "unavailable") ||
                            check?.state === "error") && (
                            <span className="inline-flex items-center gap-1 rounded border border-[#F5D0A9] bg-[#FFFBEB] px-2 py-0.5 text-[11px] font-medium text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]">
                              <HelpCircle className="h-3 w-3" />
                              Currently Unavailable
                            </span>
                          )}
                          <button
                            type="button"
                            onClick={() =>
                              void verifySingleRationale(
                                idStr,
                                item.rationaleUrl,
                                item.rationaleHash
                              )
                            }
                            className="rounded border border-[#E5E5E0] px-1.5 py-0.5 text-[11px] text-[#52525B] hover:bg-[#F7F7F5] dark:border-[#262932] dark:text-[#A1A1AA] dark:hover:bg-[#1E2129]"
                          >
                            Re-check
                          </button>
                        </div>
                      </div>
                      <div className="mt-1">
                        <HashText value={item.rationaleHash} full />
                      </div>
                      {check?.state === "done" && check.data.status === "mismatch" && check.data.actual_sha3_256 && (
                        <div className="mt-1 text-[11.5px] text-[#B91C1C] dark:text-[#FCA5A5]">
                          Fetched SHA3-256: <code className="font-mono">{check.data.actual_sha3_256}</code>
                        </div>
                      )}
                      {check?.state === "done" && check.data.excerpt && (
                        <div className="mt-1.5">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedExcerpt((prev) => ({ ...prev, [idStr]: !prev[idStr] }))
                            }
                            className="text-[11.5px] font-medium text-[#4E2A9E] hover:underline dark:text-[#C4B5FD]"
                          >
                            {expandedExcerpt[idStr] ? "Hide rationale excerpt" : "View plain-text rationale excerpt"}
                          </button>
                          {expandedExcerpt[idStr] && (
                            <pre className="mt-1.5 max-h-44 overflow-auto whitespace-pre-wrap break-words rounded border border-[#E5E5E0] bg-[#F7F7F5] p-2.5 font-mono text-[11.5px] text-[#111113] dark:border-[#262932] dark:bg-[#13151A] dark:text-[#E5E7EB]">
                              {check.data.excerpt}
                            </pre>
                          )}
                        </div>
                      )}
                    </div>
                  </div>

                  {itemLps.length > 0 && (
                    <div className="rounded-lg border border-[#E5E5E0] p-2.5 text-[12px] dark:border-[#262932]">
                      <div className="fs-label mb-1">Registered LP Token Custody</div>
                      <div className="flex flex-wrap gap-3">
                        {itemLps.map((lp) => (
                          <div key={lp.lpToken} className="flex items-center gap-2 font-mono">
                            <HashText value={lp.lpToken} to={`/contract/${lp.lpToken}`} />
                            <span className="text-[#52525B] dark:text-[#A1A1AA]">
                              Balance: {lp.balance.toString()}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Held On-Chain LP Positions & Live Verification Lookup */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div>
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Restricted On-Chain FRC-20 LP Token Custody
            </h2>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
              LP tokens returned to the pool can never be transferred to the issuer — they can only
              be redeemed directly back into native FORT held in pool custody.
            </p>
          </div>
        </div>

        <div className="space-y-4 p-4">
          {lpHoldings.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="fs-table">
                <thead>
                  <tr>
                    <th>Issuance ID</th>
                    <th>FRC-20 LP Token</th>
                    <th>Registered</th>
                    <th className="text-right">Tracked LP Balance</th>
                  </tr>
                </thead>
                <tbody>
                  {lpHoldings.map((lp) => (
                    <tr key={`${lp.issuanceId.toString()}:${lp.lpToken}`}>
                      <td className="font-mono font-medium">#{lp.issuanceId.toString()}</td>
                      <td>
                        <HashText value={lp.lpToken} to={`/contract/${lp.lpToken}`} full />
                      </td>
                      <td>
                        <span className={lp.registered ? "fs-pill-shielded" : "fs-pill-muted"}>
                          {lp.registered ? "Registered" : "No"}
                        </span>
                      </td>
                      <td className="text-right font-mono tabular-nums">
                        {lp.balance.toString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="text-[12.5px] text-[#71717A]">
              No registered FRC-20 LP token positions indexed in recent pool logs.
            </div>
          )}

          {/* Direct On-Chain `getIssuanceLpHolding(id, lpToken)` Query */}
          <form
            onSubmit={onLookupLpHolding}
            className="grid grid-cols-1 gap-2.5 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3 sm:grid-cols-12 dark:border-[#262932] dark:bg-[#191C22]"
          >
            <div className="sm:col-span-3">
              <label className="fs-label mb-1 block">Issuance ID</label>
              <input
                type="text"
                value={lookupIssuanceId}
                onChange={(e) => setLookupIssuanceId(e.target.value)}
                placeholder="1"
                className="fs-input font-mono text-[12px]"
              />
            </div>
            <div className="sm:col-span-7">
              <label className="fs-label mb-1 block">LP Token Address (fort1...)</label>
              <input
                type="text"
                value={lookupLpToken}
                onChange={(e) => setLookupLpToken(e.target.value)}
                placeholder="fort1..."
                className="fs-input font-mono text-[12px]"
              />
            </div>
            <div className="flex items-end sm:col-span-2">
              <button
                type="submit"
                disabled={lookupBusy || notDeployed}
                className="fs-btn-secondary w-full justify-center"
              >
                <Search className="h-3.5 w-3.5" />
                {lookupBusy ? "Checking..." : "Query"}
              </button>
            </div>
            {lookupError && (
              <div className="sm:col-span-12 text-[12px] text-[#B91C1C] dark:text-[#FCA5A5]">
                {lookupError}
              </div>
            )}
            {lookupResult && (
              <div className="sm:col-span-12 flex flex-wrap items-center gap-3 font-mono text-[12px] text-[#111113] dark:text-white">
                <ShieldCheck className="h-4 w-4 text-[#157347] dark:text-[#6EE7B7]" />
                <span>Issuance #{lookupResult.issuanceId.toString()}</span>
                <span>Registered: {lookupResult.registered ? "true" : "false"}</span>
                <span>Tracked Balance: {lookupResult.balance.toString()}</span>
              </div>
            )}
          </form>
        </div>
      </div>

      {/* Security Notice */}
      <div className="flex items-start gap-2.5 rounded-xl border border-[#E5E5E0] bg-[#F7F7F5] p-3.5 text-[12px] text-[#52525B] dark:border-[#262932] dark:bg-[#15171C] dark:text-[#9CA3AF]">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#71717A]" />
        <p>
          All on-chain disclosure fields are rendered strictly as escaped plain text. Only
          commit-pinned GitHub blob URLs matching{" "}
          <code>https://github.com/&lt;owner&gt;/&lt;repo&gt;/blob/&lt;40-hex&gt;/&lt;path&gt;</code>{" "}
          are linked and verified server-side against <code>raw.githubusercontent.com</code> (256
          KiB cap, zero redirects, NIST FIPS 202 SHA3-256).
        </p>
      </div>
    </div>
  );
};
