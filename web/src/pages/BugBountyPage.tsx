import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  HelpCircle,
  Loader2,
  RefreshCw,
  ShieldAlert,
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
  BUG_BOUNTY_CAP,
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
  preMainnetAnchorCount: number;
  preMainnetAnchoredReports: number;
  resolvedPreMainnetReports: number;
  preMainnetManifestUrl: string;
  preMainnetManifestHash: string;
  postMainnetAnchorCount: number;
  postMainnetAnchoredReports: number;
  payoutCount: bigint;
  tipCount: bigint;
  authorityRegistry: string;
  daoProxy: string;
  pendingUpgradeActive: boolean;
  pendingUpgradeImpl: string;
  pendingUpgradeCodeHash: string;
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

/** Decodes `FortitudeBugBountyPayout.bucketBalances()` -> `(uint128 x 6)`. */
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

/** Decodes `FortitudeBugBountyPayout.getRewardBand(u64,bool,u8)` -> `(uint128,uint128)`. */
export function decodeRewardBandOutput(outputHex: string): { min: bigint; max: bigint } {
  const res = decodeFip4Value("(uint128,uint128)", hexToBytes(outputHex), 0);
  const v = res.value as [bigint, bigint];
  return { min: v[0], max: v[1] };
}

/** Decodes `FortitudeBugBountyPayout.getPayout(u64)` -> `(u8,bool,u8,uint128,bytes32,bytes32,bytes32,u64,u64,bool)`. */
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

/** Decodes `FortitudeBugBountyPayout.getPayoutDisclosure(u64)` -> `(string,string,string,bytes32,string)`. */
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

/** Decodes `FortitudeBugBountyPayout.getTip(u64)` -> `(u8,u8,uint128,bytes32,bytes32,u64,u64)`. */
export function decodeTipOutput(id: bigint, outputHex: string): Omit<
  BountyTipRecord,
  "recipientName" | "reason" | "rationaleUrl" | "rationaleHash"
> {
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

/** Decodes `FortitudeBugBountyPayout.getTipDisclosure(u64)` -> `(string,string,string,bytes32)`. */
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
      return "fs-pill-shielded"; // Claimed
    case 2:
      return "fs-pill-scoped"; // Queued
    case 1:
      return "fs-pill-certified"; // Pending
    default:
      return "fs-pill-muted"; // Cancelled / Expired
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
              reason: "Rationale URL does not match commit-pinned GitHub blob policy",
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
        preMainnetAnchorCount,
        preMainnetAnchoredReports,
        resolvedPreMainnetReports,
        preMainnetManifestUrl,
        preMainnetManifestHash,
        postMainnetAnchorCount,
        postMainnetAnchoredReports,
        payoutCount,
        tipCount,
        authorityRegistry,
        daoProxy,
        pendingUpgradeActive,
        pendingUpgradeImpl,
        pendingUpgradeCodeHash,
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
        callScalar<bigint>("preMainnetAnchorCount()", "u64", 0n),
        callScalar<bigint>("preMainnetAnchoredReports()", "u64", 0n),
        callScalar<bigint>("resolvedPreMainnetReports()", "u64", 0n),
        callScalar<string>("preMainnetManifestUrl()", "string", ""),
        callScalar<string>("preMainnetManifestHash()", "bytes32", "0x" + "00".repeat(32)),
        callScalar<bigint>("postMainnetAnchorCount()", "u64", 0n),
        callScalar<bigint>("postMainnetAnchoredReports()", "u64", 0n),
        callScalar<bigint>("payoutCount()", "u64", 0n),
        callScalar<bigint>("tipCount()", "u64", 0n),
        callScalar<string>("authorityRegistry()", "address", network.authorityRegistryAddress),
        callScalar<string>("daoProxy()", "address", ""),
        callScalar<boolean>("pendingUpgradeActive()", "bool", false),
        callScalar<string>("pendingUpgradeImpl()", "address", ""),
        callScalar<string>("pendingUpgradeCodeHash()", "bytes32", ""),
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
        preMainnetAnchorCount: Number(preMainnetAnchorCount),
        preMainnetAnchoredReports: Number(preMainnetAnchoredReports),
        resolvedPreMainnetReports: Number(resolvedPreMainnetReports),
        preMainnetManifestUrl,
        preMainnetManifestHash,
        postMainnetAnchorCount: Number(postMainnetAnchorCount),
        postMainnetAnchoredReports: Number(postMainnetAnchoredReports),
        payoutCount,
        tipCount,
        authorityRegistry,
        daoProxy,
        pendingUpgradeActive,
        pendingUpgradeImpl,
        pendingUpgradeCodeHash,
        pendingUpgradeEtaMs: Number(pendingUpgradeEta),
        pendingUpgradeLayoutVersion: Number(pendingUpgradeLayoutVersion),
        pendingRewardTableActive,
        pendingRewardTableEtaMs: Number(pendingRewardTableEta),
        pendingBackendKeyActive,
        pendingBackendKeyEtaMs: Number(pendingBackendKeyEta),
      });

      // Load active reward table bands (Severities 1..=5, Pre-Mainnet & Post-Mainnet)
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
        return {
          severity: sev,
          preMin: pre.min,
          preMax: pre.max,
          postMin: post.min,
          postMax: post.max,
        };
      });
      setRewardBands(await Promise.all(bandPromises));

      // Extract anchored report batches from contract logs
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

      // Load up to 50 most recent payouts (newest-first) + disclosures for published payouts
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
                  const dHex = await callView(
                    "getPayoutDisclosure(u64)",
                    encodeFip4Arg("u64", id)
                  );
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

      // Load up to 50 most recent discretionary tips (newest-first) + mandatory FIP-119 disclosures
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

      // Trigger server-side GitHub SHA3-256 rationale verification for published payouts & tips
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
      console.error("[fortscan:bug-bounty] load failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Failed to load FortitudeBugBountyProxy state");
    } finally {
      setLoading(false);
    }
  }, [chainId, bountyAddr, network.authorityRegistryAddress, verifySingleRationale]);

  useEffect(() => {
    void loadBountyState();
  }, [loadBountyState]);

  const renderRationaleBadge = (key: string) => {
    const check = rationaleChecks[key];
    if (!check || check.state === "loading") {
      return (
        <span className="inline-flex items-center gap-1 rounded border border-[#E5E5E0] bg-[#F7F7F5] px-2 py-0.5 text-[11px] font-medium text-[#52525B] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA]">
          <Loader2 className="h-3 w-3 animate-spin" />
          Verifying SHA3-256…
        </span>
      );
    }
    if (check.state === "error") {
      return (
        <span
          className="inline-flex items-center gap-1 rounded border border-[#F5D0A9] bg-[#FFFBEB] px-2 py-0.5 text-[11px] font-medium text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]"
          title={check.message}
        >
          <HelpCircle className="h-3 w-3" />
          Currently Unavailable
        </span>
      );
    }
    if (check.data.status === "matched") {
      return (
        <span className="inline-flex items-center gap-1 rounded border border-[#CFE7D9] bg-[#EEF7F2] px-2 py-0.5 text-[11px] font-semibold text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
          <CheckCircle2 className="h-3 w-3" />
          Verified Match ({check.data.bytes_len.toLocaleString()} B)
        </span>
      );
    }
    if (check.data.status === "mismatch") {
      return (
        <span className="inline-flex items-center gap-1 rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-[11px] font-semibold text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
          <XCircle className="h-3 w-3" />
          Hash Mismatch
        </span>
      );
    }
    return (
      <span
        className="inline-flex items-center gap-1 rounded border border-[#F5D0A9] bg-[#FFFBEB] px-2 py-0.5 text-[11px] font-medium text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]"
        title={check.data.reason || "Upstream rationale document unreachable"}
      >
        <HelpCircle className="h-3 w-3" />
        Currently Unavailable
      </span>
    );
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#E5E5E0] pb-4 dark:border-[#262932]">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-[22px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
              FIP-120 Bug Bounty Treasury
            </h1>
            <span className="fs-pill-shielded">Host-Enforced 30% Pool 3 Split</span>
          </div>
          <p className="mt-1 max-w-3xl text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            On-chain security reward custody receiving 30% of Pool 3 (2,100,000 FORT lifetime:
            210,000 FORT at genesis split 50/50 into 105,000 pre-mainnet + 105,000 post-mainnet,
            plus 94,500 FORT/yr post-mainnet linear vesting). Enforces Merkle-anchored reports,
            two-approval payouts, and FIP-119 commit-pinned GitHub disclosures.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <a
            href="https://bounty.fortitude.grexie.com"
            target="_blank"
            rel="noopener noreferrer"
            className="fs-btn-primary inline-flex items-center gap-1.5"
          >
            Submit Vulnerability Report
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
          <Link to={netPath(`/contract/${bountyAddr}`)} className="fs-btn-secondary">
            Inspect Contract
          </Link>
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
          <div className="space-y-2 rounded-xl border border-[#F5D0A9] bg-[#FFFBEB] p-4 text-[12.5px] text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]">
            <div className="flex items-center gap-2 font-semibold">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              Active Timelocked Bug Bounty Change(s)
            </div>
            {overview.pendingUpgradeActive && (
              <div>
                <strong>Pending Proxy Upgrade</strong> (layout v
                {overview.pendingUpgradeLayoutVersion}) →{" "}
                <HashText
                  value={overview.pendingUpgradeImpl}
                  to={`/contract/${overview.pendingUpgradeImpl}`}
                />{" "}
                · Executable{" "}
                <RelativeTime timestampMs={overview.pendingUpgradeEtaMs} withUtc />
              </div>
            )}
            {overview.pendingRewardTableActive && (
              <div>
                <strong>Pending Reward Table v{(overview.rewardTableVersion + 1n).toString()}</strong>{" "}
                · Executable{" "}
                <RelativeTime timestampMs={overview.pendingRewardTableEtaMs} withUtc />
              </div>
            )}
            {overview.pendingBackendKeyActive && (
              <div>
                <strong>Pending Backend ML-DSA-65 Key Rotation</strong> · Executable{" "}
                <RelativeTime timestampMs={overview.pendingBackendKeyEtaMs} withUtc />
              </div>
            )}
          </div>
        )}

      {/* Contract Metadata Strip */}
      <div className="fs-card p-4 text-[12.5px]">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div>
            <div className="fs-label">Contract Address (FortitudeBugBountyProxy)</div>
            <div className="mt-1">
              <HashText value={bountyAddr} to={`/contract/${bountyAddr}`} full />
            </div>
          </div>
          <div>
            <div className="fs-label">Live Authority Registry</div>
            <div className="mt-1">
              <Link to={netPath("/authority-registry")} className="fs-link font-mono text-[12px]">
                {overview?.authorityRegistry || network.authorityRegistryAddress}
              </Link>
            </div>
          </div>
          <div>
            <div className="fs-label">FIP-115 On-Chain Custody Balance</div>
            <div className="mt-1 font-mono font-semibold text-[#111113] dark:text-white">
              {custody
                ? `${formatUnits(custody.custody_balance, 18, 4)} FORT`
                : `${formatUnits(BUG_BOUNTY_CAP, 18, 0)} FORT lifetime cap`}
            </div>
          </div>
        </div>
      </div>

      {notDeployed && (
        <div className="rounded-xl border border-[#F5D0A9] bg-[#FFFBEB] p-4 text-[13px] text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]">
          <div className="font-semibold">Awaiting Protocol V18 (v0.9.5) Genesis Activation</div>
          <p className="mt-1 text-[12.5px]">
            <code>FortitudeBugBountyProxy</code> at <code className="font-mono">{bountyAddr}</code>{" "}
            does not yet have live bytecode on {network.name} (Chain {chainId}). Once V18 activates
            at Block 0, pre-mainnet and post-mainnet buckets, anchored reports, scheduled/paid
            payouts, and discretionary contributor tips will populate automatically here.
          </p>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-[#FECACA] bg-[#FEF2F2] p-4 text-[13px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
          {error}
        </div>
      )}

      {/* Bucket Balances & Lifetime Accounting */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <div className="fs-card p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="fs-label">Pre-Mainnet Bucket</div>
            <span className="fs-pill-muted text-[10.5px]">
              {overview?.preMainnetRolledOver
                ? "Rolled Over"
                : overview?.preMainnetImportFinalized
                  ? "Import Finalized"
                  : "Pre-Cutover"}
            </span>
          </div>
          <div className="mt-1 font-mono text-[18px] font-bold tabular-nums text-[#111113] dark:text-white">
            {overview
              ? `${formatUnits(overview.buckets.preMainnetBalance, 18, 4)} FORT`
              : loading
                ? "Loading..."
                : `${formatUnits(BUG_BOUNTY_PRE_MAINNET_GENESIS_FORT, 18, 0)} FORT`}
          </div>
          <div className="mt-1 font-mono text-[11.5px] text-[#71717A]">
            Available:{" "}
            {overview ? `${formatUnits(overview.buckets.preMainnetAvailable, 18, 4)} FORT` : "—"} ·
            Reserved:{" "}
            {overview ? `${formatUnits(overview.buckets.preMainnetReserved, 18, 4)} FORT` : "—"}
          </div>
          <div className="mt-0.5 text-[11.5px] text-[#71717A]">
            Genesis seed: 105,000 FORT · Resolved: {overview?.resolvedPreMainnetReports ?? 0} /{" "}
            {overview?.preMainnetTotalReports || overview?.preMainnetAnchoredReports || 0} reports
          </div>
        </div>

        <div className="fs-card p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="fs-label">Post-Mainnet Bucket</div>
            <span className="fs-pill-shielded text-[10.5px]">+94,500 FORT/yr</span>
          </div>
          <div className="mt-1 font-mono text-[18px] font-bold tabular-nums text-[#111113] dark:text-white">
            {overview
              ? `${formatUnits(overview.buckets.postMainnetBalance, 18, 4)} FORT`
              : loading
                ? "Loading..."
                : `${formatUnits(BUG_BOUNTY_POST_MAINNET_GENESIS_FORT, 18, 0)} FORT`}
          </div>
          <div className="mt-1 font-mono text-[11.5px] text-[#71717A]">
            Available:{" "}
            {overview ? `${formatUnits(overview.buckets.postMainnetAvailable, 18, 4)} FORT` : "—"} ·
            Reserved:{" "}
            {overview ? `${formatUnits(overview.buckets.postMainnetReserved, 18, 4)} FORT` : "—"}
          </div>
          <div className="mt-0.5 text-[11.5px] text-[#71717A]">
            Vesting credited:{" "}
            {overview ? `${formatUnits(overview.totalVestingCredited, 18, 4)} FORT` : "0 FORT"} ·
            Top-ups: {overview ? `${formatUnits(overview.totalTopUps, 18, 4)} FORT` : "0 FORT"}
          </div>
        </div>

        <div className="fs-card p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="fs-label">Total Bounties &amp; Tips Paid</div>
            <span className="fs-pill-scoped text-[10.5px]">
              Reward Table v{overview ? overview.rewardTableVersion.toString() : "0"}
            </span>
          </div>
          <div className="mt-1 font-mono text-[18px] font-bold tabular-nums text-[#157347] dark:text-[#6EE7B7]">
            {overview ? `${formatUnits(overview.totalPaid, 18, 4)} FORT` : loading ? "Loading..." : "0 FORT"}
          </div>
          <div className="mt-1 font-mono text-[11.5px] text-[#71717A]">
            Payouts: {overview ? overview.payoutCount.toString() : "0"} · Discretionary tips:{" "}
            {overview ? overview.tipCount.toString() : "0"}
          </div>
          <div className="mt-0.5 text-[11.5px] text-[#71717A]">
            Anchored reports: {overview?.preMainnetAnchoredReports ?? 0} pre-mainnet ·{" "}
            {overview?.postMainnetAnchoredReports ?? 0} post-mainnet
          </div>
        </div>
      </div>

      {/* Versioned Reward Table Bands */}
      {rewardBands.length > 0 && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <div>
              <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                Active Reward Table v{overview?.rewardTableVersion.toString() ?? "0"} Severity Bands
              </h2>
              <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
                Up to 5,000 FORT per Critical finding with zero rolling or per-claimant caps.
              </p>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th className="text-right">Pre-Mainnet Band</th>
                  <th className="text-right">Post-Mainnet Band</th>
                </tr>
              </thead>
              <tbody>
                {rewardBands.map((b) => (
                  <tr key={b.severity}>
                    <td>
                      <span className={severityPillClass(b.severity)}>
                        {formatBountySeverity(b.severity)}
                      </span>
                    </td>
                    <td className="text-right font-mono tabular-nums">
                      {b.preMax > 0n
                        ? `${formatUnits(b.preMin, 18, 0)} – ${formatUnits(b.preMax, 18, 0)} FORT`
                        : "Not eligible"}
                    </td>
                    <td className="text-right font-mono tabular-nums">
                      {b.postMax > 0n
                        ? `${formatUnits(b.postMin, 18, 0)} – ${formatUnits(b.postMax, 18, 0)} FORT`
                        : "Not eligible"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Anchored Report Batches */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div>
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Anchored Report Merkle Roots ({anchors.length})
            </h2>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
              Pre-mainnet BlockTSA SHA-512 timestamped imports and post-mainnet anchored SHA3-256
              report trees.
            </p>
          </div>
          {overview?.preMainnetImportFinalized && overview.preMainnetManifestUrl && (
            <div className="text-[12px]">
              {isSafeGithubRationaleUrl(overview.preMainnetManifestUrl) ? (
                <a
                  href={overview.preMainnetManifestUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="fs-link inline-flex items-center gap-1 font-medium"
                >
                  Pre-Mainnet Manifest <ExternalLink className="h-3 w-3" />
                </a>
              ) : (
                <span className="font-mono text-[#71717A]">{overview.preMainnetManifestUrl}</span>
              )}
            </div>
          )}
        </div>
        {anchors.length === 0 ? (
          <div className="p-6 text-center text-[13px] text-[#71717A]">
            No anchored report roots emitted on-chain yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Bucket</th>
                  <th>Merkle Root</th>
                  <th className="text-right">Reports</th>
                  <th>Table Ver</th>
                  <th>Anchored At</th>
                  <th>Tx</th>
                </tr>
              </thead>
              <tbody>
                {anchors.map((a, idx) => (
                  <tr key={`${a.root}-${idx}`}>
                    <td>
                      <span className={a.isPreMainnet ? "fs-pill-scoped" : "fs-pill-shielded"}>
                        {a.isPreMainnet ? "Pre-Mainnet" : "Post-Mainnet"}
                      </span>
                    </td>
                    <td>
                      <HashText value={a.root} start={12} end={8} />
                    </td>
                    <td className="text-right font-mono tabular-nums">{a.count}</td>
                    <td className="font-mono text-[12px]">v{a.rewardTableVersion ?? 0}</td>
                    <td className="text-[12px] text-[#71717A]">
                      {a.timestampMs > 0 ? <RelativeTime timestampMs={a.timestampMs} withUtc /> : "—"}
                    </td>
                    <td>
                      {a.txHash ? <HashText value={a.txHash} to={`/tx/${a.txHash}`} /> : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Scheduled, Queued & Paid Payouts */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div>
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Scheduled &amp; Paid Bounties ({payouts.length})
            </h2>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
              Two-approval payout lifecycle (Schedule → AuthorizeBatch → Publish with FIP-119
              disclosure → Shielded Claim).
            </p>
          </div>
        </div>
        {loading && payouts.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">Loading payouts…</div>
        ) : payouts.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">
            No bug bounty payouts have been scheduled on-chain yet.
          </div>
        ) : (
          <div className="divide-y divide-[#E5E5E0] dark:divide-[#262932]">
            {payouts.map((p) => {
              const idStr = p.id.toString();
              const safeUrl = p.rationaleUrl ? isSafeGithubRationaleUrl(p.rationaleUrl) : false;
              return (
                <div key={idStr} className="space-y-3 p-4 text-[13px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-[#111113] px-2 py-0.5 font-mono text-[11.5px] font-semibold text-white dark:bg-[#F4F4F5] dark:text-[#111113]">
                        Payout #{idStr}
                      </span>
                      <span className={payoutStatePillClass(p.state)}>
                        {formatBountyPayoutState(p.state)}
                      </span>
                      <span className={severityPillClass(p.severity)}>
                        {formatBountySeverity(p.severity)}
                      </span>
                      <span className="fs-pill-muted">
                        {p.isPreMainnet ? "Pre-Mainnet" : "Post-Mainnet"}
                      </span>
                      {p.published && <span className="fs-pill-shielded">Published</span>}
                    </div>
                    <div className="font-mono text-[14px] font-bold text-[#111113] dark:text-white">
                      {formatUnits(p.amount, 18, 4)} FORT
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-2 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3 font-mono text-[11.5px] sm:grid-cols-3 dark:border-[#262932] dark:bg-[#191C22]">
                    <div>
                      <div className="text-[10.5px] uppercase text-[#71717A]">Report Commitment</div>
                      <div className="mt-0.5">
                        <HashText value={p.reportCommitment} start={12} end={8} />
                      </div>
                    </div>
                    <div>
                      <div className="text-[10.5px] uppercase text-[#71717A]">Anchor Root</div>
                      <div className="mt-0.5">
                        <HashText value={p.anchorRoot} start={12} end={8} />
                      </div>
                    </div>
                    <div>
                      <div className="text-[10.5px] uppercase text-[#71717A]">
                        {p.executeAfterMs > 0 ? "Timelock Execute After" : "Pending Expiry"}
                      </div>
                      <div className="mt-0.5 text-[#111113] dark:text-[#F4F4F5]">
                        {p.executeAfterMs > 0 ? (
                          <RelativeTime timestampMs={p.executeAfterMs} withUtc />
                        ) : p.expiresAtMs > 0 ? (
                          <RelativeTime timestampMs={p.expiresAtMs} withUtc />
                        ) : (
                          "—"
                        )}
                      </div>
                    </div>
                  </div>

                  {p.published && (
                    <div className="space-y-2 rounded-lg border border-[#E5E5E0] p-3 text-[12.5px] dark:border-[#262932]">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 font-semibold text-[#111113] dark:text-white">
                          <ShieldCheck className="h-4 w-4 text-[#157347] dark:text-[#6EE7B7]" />
                          FIP-119 Public Disclosure
                        </div>
                        {p.rationaleUrl && p.rationaleHash && renderRationaleBadge(`payout:${idStr}`)}
                      </div>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <div>
                          <div className="fs-label">Recipient</div>
                          <div className="mt-0.5 break-words font-medium text-[#111113] dark:text-[#F4F4F5]">
                            {p.recipientName || "—"}
                          </div>
                        </div>
                        <div>
                          <div className="fs-label">Fix Reference</div>
                          <div className="mt-0.5 break-all font-mono text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
                            {p.fixReference || "—"}
                          </div>
                        </div>
                      </div>
                      <div>
                        <div className="fs-label">Reason / Summary</div>
                        <div className="mt-0.5 whitespace-pre-wrap break-words text-[#3F3F46] dark:text-[#D4D4D8]">
                          {p.reason || "—"}
                        </div>
                      </div>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <div>
                          <div className="fs-label">Commit-Pinned GitHub Rationale URL</div>
                          <div className="mt-0.5 break-all font-mono text-[11.5px]">
                            {safeUrl && p.rationaleUrl ? (
                              <a
                                href={p.rationaleUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="fs-link inline-flex items-center gap-1"
                              >
                                <span>{p.rationaleUrl}</span>
                                <ExternalLink className="h-3 w-3 shrink-0" />
                              </a>
                            ) : (
                              <span>{p.rationaleUrl || "—"}</span>
                            )}
                          </div>
                        </div>
                        <div>
                          <div className="fs-label">On-Chain SHA3-256 Digest</div>
                          <div className="mt-0.5">
                            {p.rationaleHash ? (
                              <HashText value={p.rationaleHash} start={14} end={10} />
                            ) : (
                              "—"
                            )}
                          </div>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Discretionary Contributor Tips */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div>
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Discretionary Contributor Tips ({tips.length})
            </h2>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
              Up to 5,000 FORT per tip with mandatory FIP-119 4-field disclosure and server-side
              commit-pinned GitHub SHA3-256 verification.
            </p>
          </div>
        </div>
        {tips.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">
            No discretionary contributor tips have been scheduled on-chain yet.
          </div>
        ) : (
          <div className="divide-y divide-[#E5E5E0] dark:divide-[#262932]">
            {tips.map((t) => {
              const idStr = t.id.toString();
              const safeUrl = isSafeGithubRationaleUrl(t.rationaleUrl);
              return (
                <div key={idStr} className="space-y-3 p-4 text-[13px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-[#111113] px-2 py-0.5 font-mono text-[11.5px] font-semibold text-white dark:bg-[#F4F4F5] dark:text-[#111113]">
                        Tip #{idStr}
                      </span>
                      <span className={payoutStatePillClass(t.state)}>
                        {formatBountyPayoutState(t.state)}
                      </span>
                      <span className="fs-pill-muted">{formatBountyBucket(t.bucket)}</span>
                      {renderRationaleBadge(`tip:${idStr}`)}
                    </div>
                    <div className="font-mono text-[14px] font-bold text-[#111113] dark:text-white">
                      {formatUnits(t.amount, 18, 4)} FORT
                    </div>
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div>
                      <div className="fs-label">Recipient</div>
                      <div className="mt-0.5 break-words font-medium text-[#111113] dark:text-[#F4F4F5]">
                        {t.recipientName}
                      </div>
                    </div>
                    <div>
                      <div className="fs-label">
                        {t.executeAfterMs > 0 ? "Timelock Execute After" : "Pending Expiry"}
                      </div>
                      <div className="mt-0.5 font-mono text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
                        {t.executeAfterMs > 0 ? (
                          <RelativeTime timestampMs={t.executeAfterMs} withUtc />
                        ) : t.expiresAtMs > 0 ? (
                          <RelativeTime timestampMs={t.expiresAtMs} withUtc />
                        ) : (
                          "—"
                        )}
                      </div>
                    </div>
                  </div>
                  <div>
                    <div className="fs-label">Reason</div>
                    <div className="mt-0.5 whitespace-pre-wrap break-words text-[#3F3F46] dark:text-[#D4D4D8]">
                      {t.reason}
                    </div>
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div>
                      <div className="fs-label">Commit-Pinned GitHub Rationale URL</div>
                      <div className="mt-0.5 break-all font-mono text-[11.5px]">
                        {safeUrl ? (
                          <a
                            href={t.rationaleUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="fs-link inline-flex items-center gap-1"
                          >
                            <span>{t.rationaleUrl}</span>
                            <ExternalLink className="h-3 w-3 shrink-0" />
                          </a>
                        ) : (
                          <span>{t.rationaleUrl}</span>
                        )}
                      </div>
                    </div>
                    <div>
                      <div className="fs-label">On-Chain SHA3-256 Digest</div>
                      <div className="mt-0.5">
                        <HashText value={t.rationaleHash} start={14} end={10} />
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Security Note */}
      <div className="flex items-start gap-2.5 rounded-xl border border-[#E5E5E0] bg-[#F7F7F5] p-4 text-[12px] text-[#52525B] dark:border-[#262932] dark:bg-[#15171C] dark:text-[#9CA3AF]">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#71717A]" />
        <div>
          All on-chain disclosure text is rendered strictly as escaped plain text. External links
          are enabled only for commit-pinned{" "}
          <code>https://github.com/&lt;owner&gt;/&lt;repo&gt;/blob/&lt;40-hex&gt;/&lt;path&gt;</code>{" "}
          documents and verified server-side against NIST FIPS 202 SHA3-256.
        </div>
      </div>
    </div>
  );
};
