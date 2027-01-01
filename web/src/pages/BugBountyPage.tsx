import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  CheckCircle2,
  ChevronDown,
  ExternalLink,
  HelpCircle,
  Loader2,
  RefreshCw,
  ShieldAlert,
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
  fip4Selector,
  formatUnits,
  hexToBytes,
} from "../codec/fip4";
import {
  decodeKnownEventArgs,
  formatBountyBucket,
  formatBountyPayoutState,
  formatBountySeverity,
  isSafeGithubRationaleUrl,
} from "../codec/standards";
import {
  BUG_BOUNTY_POST_MAINNET_GENESIS_FORT,
  BUG_BOUNTY_PRE_MAINNET_GENESIS_FORT,
} from "../crypto/verify";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";

export interface BountyBucketBalances {
  preMainnetBalance: bigint;
  preMainnetReserved: bigint;
  preMainnetAvailable: bigint;
  postMainnetBalance: bigint;
  postMainnetReserved: bigint;
  postMainnetAvailable: bigint;
}

export interface BountyRewardBand {
  severity: number;
  preMin: bigint;
  preMax: bigint;
  postMin: bigint;
  postMax: bigint;
}

export interface BountyAnchorRecord {
  root: string;
  isPreMainnet: boolean;
  count: number;
  timestampMs: number;
  rewardTableVersion?: number;
  blocktsaSha3?: string;
  awardCommitment?: string;
  txHash?: string;
  blockHeight?: number;
}

export interface BountyPayoutRecord {
  id: bigint;
  state: number;
  isPreMainnet: boolean;
  severity: number;
  amount: bigint;
  anchorRoot: string;
  reportCommitment: string;
  payeeCommitment: string;
  expiresAtMs: number;
  executeAfterMs: number;
  published: boolean;
  recipientName?: string;
  reason?: string;
  rationaleUrl?: string;
  rationaleHash?: string;
  fixReference?: string;
}

export interface BountyTipRecord {
  id: bigint;
  state: number;
  bucket: number;
  amount: bigint;
  reportCommitment: string;
  recipientCommitment: string;
  expiresAtMs: number;
  executeAfterMs: number;
  recipientName: string;
  reason: string;
  rationaleUrl: string;
  rationaleHash: string;
}

interface BountyOverviewState {
  buckets: BountyBucketBalances;
  totalPaid: bigint;
  totalVestingCredited: bigint;
  totalTopUps: bigint;
  rewardTableVersion: bigint;
  preMainnetImportFinalized: boolean;
  preMainnetRolledOver: boolean;
  preMainnetTotalReports: number;
  preMainnetAnchoredReports: number;
  resolvedPreMainnetReports: number;
  preMainnetManifestUrl: string;
  postMainnetAnchoredReports: number;
  payoutCount: bigint;
  tipCount: bigint;
  authorityRegistry: string;
  pendingUpgradeActive: boolean;
  pendingUpgradeImpl: string;
  pendingUpgradeEtaMs: number;
  pendingUpgradeLayoutVersion: number;
  pendingRewardTableActive: boolean;
  pendingRewardTableEtaMs: number;
  pendingBackendKeyActive: boolean;
  pendingBackendKeyEtaMs: number;
}

type RationaleCheckState =
  | { state: "loading" }
  | { state: "done"; data: GithubRationaleVerifyResponse }
  | { state: "error"; message: string };

export function decodeBucketBalancesOutput(outputHex: string): BountyBucketBalances {
  const res = decodeFip4Value(
    "(uint128,uint128,uint128,uint128,uint128,uint128)",
    hexToBytes(outputHex),
    0
  );
  const v = res.value as [bigint, bigint, bigint, bigint, bigint, bigint];
  return {
    preMainnetBalance: v[0],
    preMainnetReserved: v[1],
    preMainnetAvailable: v[2],
    postMainnetBalance: v[3],
    postMainnetReserved: v[4],
    postMainnetAvailable: v[5],
  };
}

export function decodeRewardBandOutput(outputHex: string): { min: bigint; max: bigint } {
  const res = decodeFip4Value("(uint128,uint128)", hexToBytes(outputHex), 0);
  const v = res.value as [bigint, bigint];
  return { min: v[0], max: v[1] };
}

export function decodePayoutOutput(id: bigint, outputHex: string): BountyPayoutRecord {
  const res = decodeFip4Value(
    "(u8,bool,u8,uint128,bytes32,bytes32,bytes32,u64,u64,bool)",
    hexToBytes(outputHex),
    0
  );
  const v = res.value as [
    bigint,
    boolean,
    bigint,
    bigint,
    string,
    string,
    string,
    bigint,
    bigint,
    boolean,
  ];
  return {
    id,
    state: Number(v[0]),
    isPreMainnet: v[1],
    severity: Number(v[2]),
    amount: v[3],
    anchorRoot: v[4],
    reportCommitment: v[5],
    payeeCommitment: v[6],
    expiresAtMs: Number(v[7]),
    executeAfterMs: Number(v[8]),
    published: v[9],
  };
}

export function decodePayoutDisclosureOutput(outputHex: string): {
  recipientName: string;
  reason: string;
  rationaleUrl: string;
  rationaleHash: string;
  fixReference: string;
} {
  const res = decodeFip4Value("(string,string,string,bytes32,string)", hexToBytes(outputHex), 0);
  const v = res.value as [string, string, string, string, string];
  return {
    recipientName: v[0],
    reason: v[1],
    rationaleUrl: v[2],
    rationaleHash: v[3],
    fixReference: v[4],
  };
}

export function decodeTipOutput(
  id: bigint,
  outputHex: string
): Omit<BountyTipRecord, "recipientName" | "reason" | "rationaleUrl" | "rationaleHash"> {
  const res = decodeFip4Value("(u8,u8,uint128,bytes32,bytes32,u64,u64)", hexToBytes(outputHex), 0);
  const v = res.value as [bigint, bigint, bigint, string, string, bigint, bigint];
  return {
    id,
    state: Number(v[0]),
    bucket: Number(v[1]),
    amount: v[2],
    reportCommitment: v[3],
    recipientCommitment: v[4],
    expiresAtMs: Number(v[5]),
    executeAfterMs: Number(v[6]),
  };
}

export function decodeTipDisclosureOutput(outputHex: string): {
  recipientName: string;
  reason: string;
  rationaleUrl: string;
  rationaleHash: string;
} {
  const res = decodeFip4Value("(string,string,string,bytes32)", hexToBytes(outputHex), 0);
  const v = res.value as [string, string, string, string];
  return {
    recipientName: v[0],
    reason: v[1],
    rationaleUrl: v[2],
    rationaleHash: v[3],
  };
}

function payoutStatePillClass(state: number): string {
  switch (state) {
    case 3:
      return "fs-pill-shielded";
    case 2:
      return "fs-pill-scoped";
    case 1:
      return "fs-pill-certified";
    default:
      return "fs-pill-muted";
  }
}

function severityPillClass(sev: number): string {
  if (sev === 5) {
    return "rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-[11px] font-semibold text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]";
  }
  if (sev === 4) {
    return "rounded border border-[#F5D0A9] bg-[#FFFBEB] px-2 py-0.5 text-[11px] font-semibold text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]";
  }
  return "fs-pill-muted";
}

export const BugBountyPage: React.FC = () => {
  const { chainId, network, netPath } = useApp();
  const bountyAddr = network.bugBountyAddress;

  const [overview, setOverview] = useState<BountyOverviewState | null>(null);
  const [custody, setCustody] = useState<CustodyInfoRpc | null>(null);
  const [rewardBands, setRewardBands] = useState<BountyRewardBand[]>([]);
  const [anchors, setAnchors] = useState<BountyAnchorRecord[]>([]);
  const [payouts, setPayouts] = useState<BountyPayoutRecord[]>([]);
  const [tips, setTips] = useState<BountyTipRecord[]>([]);
  const [rationaleChecks, setRationaleChecks] = useState<Record<string, RationaleCheckState>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notDeployed, setNotDeployed] = useState(false);

  const verifySingleRationale = useCallback(
    async (key: string, url: string, expectedHash: string) => {
      if (!isSafeGithubRationaleUrl(url)) {
        setRationaleChecks((prev) => ({
          ...prev,
          [key]: {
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
      setRationaleChecks((prev) => ({ ...prev, [key]: { state: "loading" } }));
      try {
        const res = await fortscanApi.verifyGithubRationale(url, expectedHash);
        setRationaleChecks((prev) => ({ ...prev, [key]: { state: "done", data: res } }));
      } catch (err) {
        setRationaleChecks((prev) => ({
          ...prev,
          [key]: {
            state: "error",
            message: err instanceof Error ? err.message : "Verification request failed",
          },
        }));
      }
    },
    []
  );

  const loadBountyState = useCallback(async () => {
    setLoading(true);
    setError(null);
    setNotDeployed(false);
    try {
      const codeInfo = await fortscanApi.getCode(chainId, bountyAddr).catch(() => null);
      if (codeInfo && !codeInfo.has_code) {
        setNotDeployed(true);
        setOverview(null);
        setPayouts([]);
        setTips([]);
        setAnchors([]);
        setRewardBands([]);
        setLoading(false);
        return;
      }

      const callView = async (sig: string, extraArgs?: Uint8Array) => {
        const data = extraArgs ? concatBytes(fip4Selector(sig), extraArgs) : fip4Selector(sig);
        const r = await fortscanApi.callContract(chainId, {
          to: bountyAddr,
          data_hex: bytesToHex(data, false),
        });
        return r.output_hex;
      };
      const callScalar = async <T,>(sig: string, type: string, fallback: T): Promise<T> => {
        try {
          const hex = await callView(sig);
          if (!hex) return fallback;
          return decodeFip4Value(type, hexToBytes(hex), 0).value as T;
        } catch {
          return fallback;
        }
      };

      const [bucketsRes, custodyRes, logsRes] = await Promise.allSettled([
        callView("bucketBalances()"),
        fortscanApi.getCustody(chainId, bountyAddr),
        fortscanApi.getLogs(chainId, { address: bountyAddr, limit: 200 }),
      ]);

      if (custodyRes.status === "fulfilled") {
        setCustody(custodyRes.value);
      }

      if (bucketsRes.status !== "fulfilled" || !bucketsRes.value) {
        setNotDeployed(true);
        setOverview(null);
        setLoading(false);
        return;
      }
      const buckets = decodeBucketBalancesOutput(bucketsRes.value);

      const [
        totalPaid,
        totalVestingCredited,
        totalTopUps,
        rewardTableVersion,
        preMainnetImportFinalized,
        preMainnetRolledOver,
        preMainnetTotalReports,
        preMainnetAnchoredReports,
        resolvedPreMainnetReports,
        preMainnetManifestUrl,
        postMainnetAnchoredReports,
        payoutCount,
        tipCount,
        authorityRegistry,
        pendingUpgradeActive,
        pendingUpgradeImpl,
        pendingUpgradeEta,
        pendingUpgradeLayoutVersion,
        pendingRewardTableActive,
        pendingRewardTableEta,
        pendingBackendKeyActive,
        pendingBackendKeyEta,
      ] = await Promise.all([
        callScalar<bigint>("totalPaid()", "uint128", 0n),
        callScalar<bigint>("totalVestingCredited()", "uint128", 0n),
        callScalar<bigint>("totalTopUps()", "uint128", 0n),
        callScalar<bigint>("rewardTableVersion()", "u64", 0n),
        callScalar<boolean>("preMainnetImportFinalized()", "bool", false),
        callScalar<boolean>("preMainnetRolledOver()", "bool", false),
        callScalar<bigint>("preMainnetTotalReports()", "u32", 0n),
        callScalar<bigint>("preMainnetAnchoredReports()", "u64", 0n),
        callScalar<bigint>("resolvedPreMainnetReports()", "u64", 0n),
        callScalar<string>("preMainnetManifestUrl()", "string", ""),
        callScalar<bigint>("postMainnetAnchoredReports()", "u64", 0n),
        callScalar<bigint>("payoutCount()", "u64", 0n),
        callScalar<bigint>("tipCount()", "u64", 0n),
        callScalar<string>("authorityRegistry()", "address", network.authorityRegistryAddress),
        callScalar<boolean>("pendingUpgradeActive()", "bool", false),
        callScalar<string>("pendingUpgradeImpl()", "address", ""),
        callScalar<bigint>("pendingUpgradeEta()", "u64", 0n),
        callScalar<bigint>("pendingUpgradeLayoutVersion()", "u32", 0n),
        callScalar<boolean>("pendingRewardTableActive()", "bool", false),
        callScalar<bigint>("pendingRewardTableEta()", "u64", 0n),
        callScalar<boolean>("pendingBackendKeyActive()", "bool", false),
        callScalar<bigint>("pendingBackendKeyEta()", "u64", 0n),
      ]);

      setOverview({
        buckets,
        totalPaid,
        totalVestingCredited,
        totalTopUps,
        rewardTableVersion,
        preMainnetImportFinalized,
        preMainnetRolledOver,
        preMainnetTotalReports: Number(preMainnetTotalReports),
        preMainnetAnchoredReports: Number(preMainnetAnchoredReports),
        resolvedPreMainnetReports: Number(resolvedPreMainnetReports),
        preMainnetManifestUrl,
        postMainnetAnchoredReports: Number(postMainnetAnchoredReports),
        payoutCount,
        tipCount,
        authorityRegistry,
        pendingUpgradeActive,
        pendingUpgradeImpl,
        pendingUpgradeEtaMs: Number(pendingUpgradeEta),
        pendingUpgradeLayoutVersion: Number(pendingUpgradeLayoutVersion),
        pendingRewardTableActive,
        pendingRewardTableEtaMs: Number(pendingRewardTableEta),
        pendingBackendKeyActive,
        pendingBackendKeyEtaMs: Number(pendingBackendKeyEta),
      });

      const bandPromises = [1, 2, 3, 4, 5].map(async (sev) => {
        const [preHex, postHex] = await Promise.all([
          callView(
            "getRewardBand(u64,bool,u8)",
            concatBytes(
              encodeFip4Arg("u64", rewardTableVersion),
              encodeFip4Arg("bool", true),
              encodeFip4Arg("u8", BigInt(sev))
            )
          ).catch(() => ""),
          callView(
            "getRewardBand(u64,bool,u8)",
            concatBytes(
              encodeFip4Arg("u64", rewardTableVersion),
              encodeFip4Arg("bool", false),
              encodeFip4Arg("u8", BigInt(sev))
            )
          ).catch(() => ""),
        ]);
        const pre = preHex ? decodeRewardBandOutput(preHex) : { min: 0n, max: 0n };
        const post = postHex ? decodeRewardBandOutput(postHex) : { min: 0n, max: 0n };
        return { severity: sev, preMin: pre.min, preMax: pre.max, postMin: post.min, postMax: post.max };
      });
      setRewardBands(await Promise.all(bandPromises));

      const parsedAnchors: BountyAnchorRecord[] = [];
      if (logsRes.status === "fulfilled" && Array.isArray(logsRes.value?.logs)) {
        for (const l of logsRes.value.logs) {
          if (l.event_name === "PreMainnetAnchorImported") {
            const dec = decodeKnownEventArgs(l.event_name, l.args_hex, l.argc);
            if (!dec) continue;
            const get = (n: string) => dec.fields.find((f) => f.name === n)?.rawValue ?? "";
            parsedAnchors.push({
              root: get("root"),
              isPreMainnet: true,
              timestampMs: Number(get("timestampMs") || 0),
              count: Number(get("count") || 0),
              blocktsaSha3: get("blocktsaSha3"),
              awardCommitment: get("awardCommitment"),
              rewardTableVersion: 0,
              txHash: l.tx_hash,
              blockHeight: l.block_height,
            });
          } else if (l.event_name === "ReportsAnchored") {
            const dec = decodeKnownEventArgs(l.event_name, l.args_hex, l.argc);
            if (!dec) continue;
            const get = (n: string) => dec.fields.find((f) => f.name === n)?.rawValue ?? "";
            parsedAnchors.push({
              root: get("root"),
              isPreMainnet: false,
              count: Number(get("count") || 0),
              timestampMs: Number(get("timestampMs") || 0),
              rewardTableVersion: Number(get("rewardTableVersion") || 0),
              txHash: l.tx_hash,
              blockHeight: l.block_height,
            });
          }
        }
      }
      parsedAnchors.sort((a, b) => b.timestampMs - a.timestampMs);
      setAnchors(parsedAnchors);

      const totalPayouts = Number(payoutCount);
      const payoutIds: bigint[] = [];
      for (let i = totalPayouts; i >= Math.max(1, totalPayouts - 49); i--) {
        payoutIds.push(BigInt(i));
      }
      const loadedPayouts = (
        await Promise.all(
          payoutIds.map(async (id) => {
            try {
              const hex = await callView("getPayout(u64)", encodeFip4Arg("u64", id));
              if (!hex) return null;
              const rec = decodePayoutOutput(id, hex);
              if (rec.published) {
                try {
                  const dHex = await callView("getPayoutDisclosure(u64)", encodeFip4Arg("u64", id));
                  if (dHex) {
                    const d = decodePayoutDisclosureOutput(dHex);
                    rec.recipientName = d.recipientName;
                    rec.reason = d.reason;
                    rec.rationaleUrl = d.rationaleUrl;
                    rec.rationaleHash = d.rationaleHash;
                    rec.fixReference = d.fixReference;
                  }
                } catch {
                  // disclosure read optional fallback
                }
              }
              return rec;
            } catch {
              return null;
            }
          })
        )
      ).filter((x): x is BountyPayoutRecord => x !== null);
      setPayouts(loadedPayouts);

      const totalTips = Number(tipCount);
      const tipIds: bigint[] = [];
      for (let i = totalTips; i >= Math.max(1, totalTips - 49); i--) {
        tipIds.push(BigInt(i));
      }
      const loadedTips = (
        await Promise.all(
          tipIds.map(async (id) => {
            try {
              const [tHex, dHex] = await Promise.all([
                callView("getTip(u64)", encodeFip4Arg("u64", id)),
                callView("getTipDisclosure(u64)", encodeFip4Arg("u64", id)),
              ]);
              if (!tHex || !dHex) return null;
              const base = decodeTipOutput(id, tHex);
              const disc = decodeTipDisclosureOutput(dHex);
              return { ...base, ...disc } satisfies BountyTipRecord;
            } catch {
              return null;
            }
          })
        )
      ).filter((x): x is BountyTipRecord => x !== null);
      setTips(loadedTips);

      for (const p of loadedPayouts) {
        if (p.published && p.rationaleUrl && p.rationaleHash) {
          void verifySingleRationale(`payout:${p.id}`, p.rationaleUrl, p.rationaleHash);
        }
      }
      for (const t of loadedTips) {
        if (t.rationaleUrl && t.rationaleHash) {
          void verifySingleRationale(`tip:${t.id}`, t.rationaleUrl, t.rationaleHash);
        }
      }
    } catch (err) {
      console.error("[fortscan:bounty] load failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Failed to load Fortitude Bounty state");
    } finally {
      setLoading(false);
    }
  }, [chainId, bountyAddr, network.authorityRegistryAddress, verifySingleRationale]);

  useEffect(() => {
    void loadBountyState();
  }, [loadBountyState]);

  const renderRationaleStatus = (key: string) => {
    const check = rationaleChecks[key];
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

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-4 dark:border-[#262932]">
        <div className="min-w-0">
          <h1 className="text-[22px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
            Fortitude Bounty
          </h1>
          <p className="mt-1 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            On-chain security reward custody, anchored report roots, payouts, and tips.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <a
            href="https://bounty.fortitude.grexie.com"
            target="_blank"
            rel="noopener noreferrer"
            className="fs-btn-primary inline-flex items-center gap-1.5"
          >
            Submit Report
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
          <button
            type="button"
            onClick={() => void loadBountyState()}
            disabled={loading}
            className="fs-btn-secondary"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Pending Timelocked Changes Banner */}
      {overview &&
        (overview.pendingUpgradeActive ||
          overview.pendingRewardTableActive ||
          overview.pendingBackendKeyActive) && (
          <div className="space-y-1.5 rounded-xl border border-[#F5D0A9] bg-[#FFFBEB] px-4 py-3 text-[12.5px] text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]">
            <div className="flex items-center gap-2 font-semibold">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              Pending Timelocked Change
            </div>
            {overview.pendingUpgradeActive && (
              <div className="flex flex-wrap items-center gap-2">
                <span>Upgrade (layout v{overview.pendingUpgradeLayoutVersion}) to</span>
                <HashText
                  value={overview.pendingUpgradeImpl}
                  to={`/contract/${overview.pendingUpgradeImpl}`}
                  start={10}
                  end={6}
                />
                <span>
                  (<RelativeTime timestampMs={overview.pendingUpgradeEtaMs} />)
                </span>
              </div>
            )}
            {overview.pendingRewardTableActive && (
              <div>
                Reward Table v{(overview.rewardTableVersion + 1n).toString()} scheduled (
                <RelativeTime timestampMs={overview.pendingRewardTableEtaMs} />)
              </div>
            )}
            {overview.pendingBackendKeyActive && (
              <div>
                Backend key rotation scheduled (
                <RelativeTime timestampMs={overview.pendingBackendKeyEtaMs} />)
              </div>
            )}
          </div>
        )}

      {/* Compact Contract Bar */}
      <div className="fs-card flex flex-wrap items-center justify-between gap-x-6 gap-y-2 px-4 py-3 text-[12.5px]">
        <div className="flex min-w-0 items-center gap-2">
          <span className="text-[#71717A]">Contract</span>
          <HashText value={bountyAddr} to={`/contract/${bountyAddr}`} start={12} end={8} />
        </div>
        <div className="flex min-w-0 items-center gap-2">
          <span className="text-[#71717A]">Authority</span>
          <Link to={netPath("/authority-registry")} className="fs-link font-medium">
            Authority Registry
          </Link>
        </div>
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
          Fortitude Bounty contract is not active yet on {network.name} (Chain {chainId}).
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
          <div className="fs-label">Pre-Mainnet Balance</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#111113] dark:text-white">
            {overview
              ? `${formatUnits(overview.buckets.preMainnetBalance, 18, 2)} FORT`
              : loading
                ? "Loading..."
                : `${formatUnits(BUG_BOUNTY_PRE_MAINNET_GENESIS_FORT, 18, 0)} FORT`}
          </div>
          <div className="mt-0.5 text-[12px] text-[#71717A]">
            Available:{" "}
            {overview ? `${formatUnits(overview.buckets.preMainnetAvailable, 18, 2)} FORT` : "-"}
          </div>
        </div>

        <div className="fs-card min-w-0 p-4">
          <div className="fs-label">Post-Mainnet Balance</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#111113] dark:text-white">
            {overview
              ? `${formatUnits(overview.buckets.postMainnetBalance, 18, 2)} FORT`
              : loading
                ? "Loading..."
                : `${formatUnits(BUG_BOUNTY_POST_MAINNET_GENESIS_FORT, 18, 0)} FORT`}
          </div>
          <div className="mt-0.5 text-[12px] text-[#71717A]">
            Available:{" "}
            {overview ? `${formatUnits(overview.buckets.postMainnetAvailable, 18, 2)} FORT` : "-"}
          </div>
        </div>

        <div className="fs-card min-w-0 p-4">
          <div className="fs-label">Total Paid</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#157347] dark:text-[#6EE7B7]">
            {overview
              ? `${formatUnits(overview.totalPaid, 18, 2)} FORT`
              : loading
                ? "Loading..."
                : "0 FORT"}
          </div>
          <div className="mt-0.5 text-[12px] text-[#71717A]">
            {overview ? `${overview.payoutCount.toString()} payouts, ${overview.tipCount.toString()} tips` : "0 payouts, 0 tips"}
          </div>
        </div>
      </div>

      {/* Payouts Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Payouts ({payouts.length})
          </h2>
        </div>
        {loading && payouts.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">Loading payouts...</div>
        ) : payouts.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">
            No payouts scheduled yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Bucket</th>
                  <th>Severity</th>
                  <th className="text-right">Amount</th>
                  <th>Status</th>
                  <th>Disclosure</th>
                  <th className="text-right">Timelock</th>
                </tr>
              </thead>
              <tbody>
                {payouts.map((p) => {
                  const idStr = p.id.toString();
                  const safeUrl = p.rationaleUrl ? isSafeGithubRationaleUrl(p.rationaleUrl) : false;
                  return (
                    <tr key={idStr}>
                      <td className="whitespace-nowrap font-mono font-semibold text-[#111113] dark:text-white">
                        #{idStr}
                      </td>
                      <td className="whitespace-nowrap text-[12.5px] text-[#52525B] dark:text-[#A1A1AA]">
                        {p.isPreMainnet ? "Pre-Mainnet" : "Post-Mainnet"}
                      </td>
                      <td className="whitespace-nowrap">
                        <span className={severityPillClass(p.severity)}>
                          {formatBountySeverity(p.severity)}
                        </span>
                      </td>
                      <td className="whitespace-nowrap text-right font-mono font-medium tabular-nums">
                        {formatUnits(p.amount, 18, 2)} FORT
                      </td>
                      <td className="whitespace-nowrap">
                        <span className={payoutStatePillClass(p.state)}>
                          {formatBountyPayoutState(p.state)}
                        </span>
                      </td>
                      <td className="min-w-[160px] max-w-[260px]">
                        {p.published ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="truncate font-medium text-[#111113] dark:text-[#F4F4F5]" title={p.recipientName}>
                              {p.recipientName || "Published"}
                            </span>
                            {safeUrl && p.rationaleUrl && (
                              <a
                                href={p.rationaleUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="fs-link inline-flex items-center gap-1 text-[12px]"
                              >
                                GitHub
                                <ExternalLink className="h-3 w-3" />
                              </a>
                            )}
                            {p.rationaleUrl && p.rationaleHash && renderRationaleStatus(`payout:${idStr}`)}
                          </div>
                        ) : (
                          <HashText value={p.reportCommitment} start={10} end={6} />
                        )}
                      </td>
                      <td className="whitespace-nowrap text-right text-[12px] text-[#71717A]">
                        {p.executeAfterMs > 0 ? (
                          <RelativeTime timestampMs={p.executeAfterMs} />
                        ) : p.expiresAtMs > 0 ? (
                          <RelativeTime timestampMs={p.expiresAtMs} />
                        ) : (
                          "-"
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Tips Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Discretionary Tips ({tips.length})
          </h2>
        </div>
        {tips.length === 0 ? (
          <div className="p-6 text-center text-[13px] text-[#71717A]">No tips scheduled yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Recipient</th>
                  <th>Bucket</th>
                  <th className="text-right">Amount</th>
                  <th>Status</th>
                  <th>Rationale</th>
                </tr>
              </thead>
              <tbody>
                {tips.map((t) => {
                  const idStr = t.id.toString();
                  const safeUrl = isSafeGithubRationaleUrl(t.rationaleUrl);
                  return (
                    <tr key={idStr}>
                      <td className="whitespace-nowrap font-mono font-semibold text-[#111113] dark:text-white">
                        #{idStr}
                      </td>
                      <td className="min-w-[160px] max-w-[260px]">
                        <div className="truncate font-medium text-[#111113] dark:text-[#F4F4F5]" title={t.recipientName}>
                          {t.recipientName}
                        </div>
                        <div className="truncate text-[11.5px] text-[#71717A]" title={t.reason}>
                          {t.reason}
                        </div>
                      </td>
                      <td className="whitespace-nowrap text-[12.5px] text-[#52525B] dark:text-[#A1A1AA]">
                        {formatBountyBucket(t.bucket)}
                      </td>
                      <td className="whitespace-nowrap text-right font-mono font-medium tabular-nums">
                        {formatUnits(t.amount, 18, 2)} FORT
                      </td>
                      <td className="whitespace-nowrap">
                        <span className={payoutStatePillClass(t.state)}>
                          {formatBountyPayoutState(t.state)}
                        </span>
                      </td>
                      <td className="whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          {safeUrl ? (
                            <a
                              href={t.rationaleUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="fs-link inline-flex items-center gap-1 text-[12px]"
                            >
                              GitHub
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          ) : (
                            <span className="text-[12px] text-[#71717A]">Unpinned</span>
                          )}
                          {renderRationaleStatus(`tip:${idStr}`)}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Anchored Report Roots */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Anchored Report Roots ({anchors.length})
          </h2>
          {overview?.preMainnetImportFinalized &&
            overview.preMainnetManifestUrl &&
            isSafeGithubRationaleUrl(overview.preMainnetManifestUrl) && (
              <a
                href={overview.preMainnetManifestUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="fs-link inline-flex items-center gap-1 text-[12px] font-medium"
              >
                Pre-Mainnet Manifest
                <ExternalLink className="h-3 w-3" />
              </a>
            )}
        </div>
        {anchors.length === 0 ? (
          <div className="p-6 text-center text-[13px] text-[#71717A]">
            No anchored report roots yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Bucket</th>
                  <th>Merkle Root</th>
                  <th className="text-right">Reports</th>
                  <th>Anchored</th>
                  <th>Transaction</th>
                </tr>
              </thead>
              <tbody>
                {anchors.map((a, idx) => (
                  <tr key={`${a.root}-${idx}`}>
                    <td className="whitespace-nowrap">
                      <span className={a.isPreMainnet ? "fs-pill-scoped" : "fs-pill-shielded"}>
                        {a.isPreMainnet ? "Pre-Mainnet" : "Post-Mainnet"}
                      </span>
                    </td>
                    <td className="whitespace-nowrap">
                      <HashText value={a.root} start={10} end={6} />
                    </td>
                    <td className="whitespace-nowrap text-right font-mono tabular-nums">
                      {a.count}
                    </td>
                    <td className="whitespace-nowrap text-[12px] text-[#71717A]">
                      {a.timestampMs > 0 ? <RelativeTime timestampMs={a.timestampMs} /> : "-"}
                    </td>
                    <td className="whitespace-nowrap">
                      {a.txHash ? (
                        <HashText value={a.txHash} to={`/tx/${a.txHash}`} start={10} end={6} />
                      ) : (
                        "-"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Collapsed Reward Table Bands */}
      {rewardBands.length > 0 && (
        <details className="fs-card group overflow-hidden">
          <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-3 text-[13px] font-semibold text-[#111113] hover:bg-[#FAFAF8] dark:text-white dark:hover:bg-[#191C22]">
            <span>Reward Table (v{overview?.rewardTableVersion.toString() ?? "0"})</span>
            <ChevronDown className="h-4 w-4 text-[#71717A] transition-transform group-open:rotate-180" />
          </summary>
          <div className="overflow-x-auto border-t border-[#E5E5E0] dark:border-[#262932]">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th className="text-right">Pre-Mainnet</th>
                  <th className="text-right">Post-Mainnet</th>
                </tr>
              </thead>
              <tbody>
                {rewardBands.map((b) => (
                  <tr key={b.severity}>
                    <td className="whitespace-nowrap">
                      <span className={severityPillClass(b.severity)}>
                        {formatBountySeverity(b.severity)}
                      </span>
                    </td>
                    <td className="whitespace-nowrap text-right font-mono tabular-nums">
                      {b.preMax > 0n
                        ? `${formatUnits(b.preMin, 18, 0)} - ${formatUnits(b.preMax, 18, 0)} FORT`
                        : "Not eligible"}
                    </td>
                    <td className="whitespace-nowrap text-right font-mono tabular-nums">
                      {b.postMax > 0n
                        ? `${formatUnits(b.postMin, 18, 0)} - ${formatUnits(b.postMax, 18, 0)} FORT`
                        : "Not eligible"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
};
