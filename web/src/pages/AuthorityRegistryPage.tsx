import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { sha3_256 } from "@noble/hashes/sha3";
import { AlertOctagon, ChevronDown, RefreshCw, ShieldAlert } from "lucide-react";
import { fortscanApi } from "../api/client";
import { knownContractsForChain } from "../api/networks";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { RelativeTime } from "../components/RelativeTime";
import {
  bytesToHex,
  concatBytes,
  decodeFip4Value,
  decodeFortAddress,
  deriveTag40,
  encodeFip4Arg,
  encodeTag40Base36,
  fip4Selector,
  hexToBytes,
} from "../codec/fip4";
import {
  formatAuthorityProposalKind,
  formatAuthorityProposalState,
} from "../codec/standards";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";

export interface AuthorityRecoveryConfig {
  recoveryThreshold: number;
  recoveryKeyCount: number;
  recoverySetEpoch: bigint;
  globalEpoch: bigint;
}

export interface AuthorityRecoveryTagConfig {
  normalThreshold: number;
  emergencyThreshold: number;
  tagCount: number;
}

export interface AuthorityProposalRecord {
  id: bigint;
  kind: number;
  state: number;
  targetContract: string;
  newRawHex: string;
  newThreshold: number;
  codeHash: string;
  proposedAtMs: number;
  executeAfterMs: number;
  emergency: boolean;
  reason: string;
  approvalCount: number;
  requiredApprovals: number;
  approvalMask: bigint;
}

export interface AuthoritySurfaceRow {
  label: string;
  address: string;
  dashboardPath?: string;
  operationalTag40: string | null;
  epoch: bigint;
}

export interface DecodedDevTreasuryDest {
  valid: boolean;
  byteLen: number;
  kemAlg: number;
  spendPkHex: string;
  fingerprintSha3: string;
}

export function decodeRecoveryConfigOutput(outputHex: string): AuthorityRecoveryConfig {
  const res = decodeFip4Value("(u8,u8,u64,u64)", hexToBytes(outputHex), 0);
  const v = res.value as [bigint, bigint, bigint, bigint];
  return {
    recoveryThreshold: Number(v[0]),
    recoveryKeyCount: Number(v[1]),
    recoverySetEpoch: v[2],
    globalEpoch: v[3],
  };
}

export function decodeRecoveryTagConfigOutput(outputHex: string): AuthorityRecoveryTagConfig {
  const res = decodeFip4Value("(u8,u8,u8)", hexToBytes(outputHex), 0);
  const v = res.value as [bigint, bigint, bigint];
  return {
    normalThreshold: Number(v[0]),
    emergencyThreshold: Number(v[1]),
    tagCount: Number(v[2]),
  };
}

export function decodeAuthorityProposalOutput(
  id: bigint,
  outputHex: string
): Omit<AuthorityProposalRecord, "approvalCount" | "requiredApprovals" | "approvalMask"> {
  const res = decodeFip4Value(
    "(u8,u8,address,bytes32,u8,bytes32,u64,u64,bool,string)",
    hexToBytes(outputHex),
    0
  );
  const v = res.value as [
    bigint,
    bigint,
    string,
    string,
    bigint,
    string,
    bigint,
    bigint,
    boolean,
    string,
  ];
  return {
    id,
    kind: Number(v[0]),
    state: Number(v[1]),
    targetContract: v[2],
    newRawHex: v[3],
    newThreshold: Number(v[4]),
    codeHash: v[5],
    proposedAtMs: Number(v[6]),
    executeAfterMs: Number(v[7]),
    emergency: v[8],
    reason: v[9],
  };
}

export function decodeProposalApprovalStatusOutput(outputHex: string): {
  state: number;
  approvalCount: number;
  requiredApprovals: number;
  approvalMask: bigint;
} {
  const res = decodeFip4Value("(u8,u8,u8,uint256)", hexToBytes(outputHex), 0);
  const v = res.value as [bigint, bigint, bigint, bigint];
  return {
    state: Number(v[0]),
    approvalCount: Number(v[1]),
    requiredApprovals: Number(v[2]),
    approvalMask: v[3],
  };
}

export function decodeDevTreasuryDestOutput(outputHex: string): DecodedDevTreasuryDest {
  const res = decodeFip4Value("bytes", hexToBytes(outputHex), 0);
  const rawHex = String(res.value || "").replace(/^0x/i, "");
  const bytes = hexToBytes(rawHex);
  const valid = bytes.length === 1601 && bytes[32] === 2;
  const spendPkHex = bytes.length >= 32 ? bytesToHex(bytes.slice(0, 32), true) : "";
  const fingerprintSha3 = bytes.length > 0 ? bytesToHex(sha3_256(bytes), true) : "";
  return {
    valid,
    byteLen: bytes.length,
    kemAlg: bytes.length > 32 ? bytes[32] : 0,
    spendPkHex,
    fingerprintSha3,
  };
}

function decodeBytes40TagOrNull(outputHex: string): string | null {
  const bytes = hexToBytes(outputHex);
  if (bytes.length < 40) return null;
  const slice = bytes.slice(0, 40);
  if (slice.every((b) => b === 0)) return null;
  try {
    return encodeTag40Base36(slice);
  } catch {
    return bytesToHex(slice, true);
  }
}

function proposalStatePillClass(state: number, emergency: boolean): string {
  if (state === 2) return "fs-pill-shielded";
  if (state === 3) return "fs-pill-muted";
  if (emergency) {
    return "rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-[11px] font-semibold text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]";
  }
  return state === 4 ? "fs-pill-certified" : "fs-pill-scoped";
}

export const AuthorityRegistryPage: React.FC = () => {
  const { chainId, network, netPath } = useApp();
  const registryAddr = network.authorityRegistryAddress;

  const [implementationAddr, setImplementationAddr] = useState<string | null>(null);
  const [recoveryCfg, setRecoveryCfg] = useState<AuthorityRecoveryConfig | null>(null);
  const [recoveryTagCfg, setRecoveryTagCfg] = useState<AuthorityRecoveryTagConfig | null>(null);
  const [recoveryTags, setRecoveryTags] = useState<string[]>([]);
  const [devDest, setDevDest] = useState<DecodedDevTreasuryDest | null>(null);
  const [surfaces, setSurfaces] = useState<AuthoritySurfaceRow[]>([]);
  const [proposals, setProposals] = useState<AuthorityProposalRecord[]>([]);
  const [proposalCount, setProposalCount] = useState<bigint>(0n);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notDeployed, setNotDeployed] = useState(false);

  const loadRegistryState = useCallback(async () => {
    setLoading(true);
    setError(null);
    setNotDeployed(false);
    try {
      const codeInfo = await fortscanApi.getCode(chainId, registryAddr).catch(() => null);
      if (codeInfo && !codeInfo.has_code) {
        setNotDeployed(true);
        setRecoveryCfg(null);
        setRecoveryTagCfg(null);
        setRecoveryTags([]);
        setDevDest(null);
        setSurfaces([]);
        setProposals([]);
        setLoading(false);
        return;
      }

      const callView = async (sig: string, extraArgs?: Uint8Array) => {
        const data = extraArgs ? concatBytes(fip4Selector(sig), extraArgs) : fip4Selector(sig);
        const r = await fortscanApi.callContract(chainId, {
          to: registryAddr,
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

      const [recCfgHex, recTagCfgHex, devDestHex, implAddr, propCnt] = await Promise.all([
        callView("recoveryConfig()").catch(() => ""),
        callView("recoveryTagConfig()").catch(() => ""),
        callView("devTreasuryDestination()").catch(() => ""),
        callScalar<string>("implementation()", "address", ""),
        callScalar<bigint>("proposalCount()", "u64", 0n),
      ]);

      if (!recCfgHex && !recTagCfgHex) {
        setNotDeployed(true);
        setLoading(false);
        return;
      }

      if (recCfgHex) setRecoveryCfg(decodeRecoveryConfigOutput(recCfgHex));
      const parsedTagCfg = recTagCfgHex
        ? decodeRecoveryTagConfigOutput(recTagCfgHex)
        : { normalThreshold: 0, emergencyThreshold: 0, tagCount: 0 };
      setRecoveryTagCfg(parsedTagCfg);
      if (devDestHex) setDevDest(decodeDevTreasuryDestOutput(devDestHex));
      setImplementationAddr(implAddr || codeInfo?.proxy?.implementation?.address || null);
      setProposalCount(propCnt);

      const tagPromises: Array<Promise<string | null>> = [];
      for (let idx = 0; idx < parsedTagCfg.tagCount; idx++) {
        tagPromises.push(
          callView("recoveryTagAt(u8)", encodeFip4Arg("u8", BigInt(idx)))
            .then((h) => (h ? decodeBytes40TagOrNull(h) : null))
            .catch(() => null)
        );
      }
      const loadedTags = (await Promise.all(tagPromises)).filter((t): t is string => t !== null);
      setRecoveryTags(loadedTags);

      const daoProxyContract = knownContractsForChain(chainId).find((c) =>
        c.name.includes("FortitudeGrantsDAO (FIP-1967 Proxy)")
      );
      const surfaceDefs: Array<{
        label: string;
        address: string;
        dashboardPath?: string;
      }> = [
        {
          label: "Authority Registry",
          address: network.authorityRegistryAddress,
          dashboardPath: "/authority-registry",
        },
        {
          label: "Fortitude Bounty",
          address: network.bugBountyAddress,
          dashboardPath: "/bug-bounty",
        },
        {
          label: "Liquidity Pool",
          address: network.liquidityPoolAddress,
          dashboardPath: "/liquidity-pool",
        },
        {
          label: "Advisory Pool",
          address: network.advisoryPoolAddress,
        },
        {
          label: "Investor Pool",
          address: network.investorPoolAddress,
        },
        ...(daoProxyContract
          ? [
              {
                label: "Grants DAO",
                address: daoProxyContract.address,
              },
            ]
          : []),
      ];

      const surfaceRows = await Promise.all(
        surfaceDefs.map(async (s) => {
          try {
            const rawAddr = decodeFortAddress(s.address);
            const selfTag40 = deriveTag40(rawAddr, chainId, s.address);
            const [authHex, epHex] = await Promise.all([
              callView("authorityOf(bytes40)", selfTag40).catch(() => ""),
              callView("authorityEpochOf(bytes40)", selfTag40).catch(() => ""),
            ]);
            const opTag = authHex ? decodeBytes40TagOrNull(authHex) : null;
            const epoch = epHex
              ? (decodeFip4Value("u64", hexToBytes(epHex), 0).value as bigint)
              : 0n;
            return { ...s, operationalTag40: opTag, epoch } satisfies AuthoritySurfaceRow;
          } catch {
            return { ...s, operationalTag40: null, epoch: 0n } satisfies AuthoritySurfaceRow;
          }
        })
      );
      setSurfaces(surfaceRows);

      const totalProps = Number(propCnt);
      const ids: bigint[] = [];
      for (let i = totalProps; i >= Math.max(1, totalProps - 49); i--) {
        ids.push(BigInt(i));
      }
      const loadedProps = (
        await Promise.all(
          ids.map(async (id) => {
            try {
              const [pHex, stHex] = await Promise.all([
                callView("getProposal(u64)", encodeFip4Arg("u64", id)),
                callView("proposalApprovalStatus(u64)", encodeFip4Arg("u64", id)).catch(() => ""),
              ]);
              if (!pHex) return null;
              const base = decodeAuthorityProposalOutput(id, pHex);
              const status = stHex
                ? decodeProposalApprovalStatusOutput(stHex)
                : { state: base.state, approvalCount: 0, requiredApprovals: 0, approvalMask: 0n };
              return {
                ...base,
                approvalCount: status.approvalCount,
                requiredApprovals: status.requiredApprovals,
                approvalMask: status.approvalMask,
              } satisfies AuthorityProposalRecord;
            } catch {
              return null;
            }
          })
        )
      ).filter((x): x is AuthorityProposalRecord => x !== null);
      setProposals(loadedProps);
    } catch (err) {
      console.error("[fortscan:authority-registry] load failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Failed to load Authority Registry state");
    } finally {
      setLoading(false);
    }
  }, [chainId, network, registryAddr]);

  useEffect(() => {
    void loadRegistryState();
  }, [loadRegistryState]);

  const activeEmergencyProposals = proposals.filter(
    (p) => p.emergency && (p.state === 1 || p.state === 4)
  );
  const activePendingCount = proposals.filter((p) => p.state === 1 || p.state === 4).length;

  return (
    <div className="space-y-6">
      {/* Prominent Alert Banner for ANY Pending Emergency Rotation */}
      {activeEmergencyProposals.length > 0 && (
        <div
          role="alert"
          className="rounded-xl border-2 border-[#DC2626] bg-[#FEF2F2] p-4 text-[#991B1B] dark:border-[#EF4444] dark:bg-[#2C1216] dark:text-[#FCA5A5]"
        >
          <div className="flex items-start gap-3">
            <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-[#DC2626] dark:text-[#F87171]" />
            <div className="min-w-0 flex-1 space-y-2 text-[13px]">
              <div className="font-bold">
                Emergency Authority Rotation Active ({activeEmergencyProposals.length})
              </div>
              {activeEmergencyProposals.map((p) => (
                <div
                  key={p.id.toString()}
                  className="rounded-lg border border-[#FCA5A5] bg-white/70 px-3 py-2 text-[12px] text-[#7F1D1D] dark:border-[#7F1D1D] dark:bg-black/25 dark:text-[#FECACA]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                    <span>
                      Proposal #{p.id.toString()} ({formatAuthorityProposalKind(p.kind)},{" "}
                      {formatAuthorityProposalState(p.state)})
                    </span>
                    {p.executeAfterMs > 0 && (
                      <span>
                        Executable <RelativeTime timestampMs={p.executeAfterMs} />
                      </span>
                    )}
                  </div>
                  <div className="mt-1 whitespace-pre-wrap break-words font-sans">
                    Reason: {p.reason}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-4 dark:border-[#262932]">
        <div className="min-w-0">
          <h1 className="text-[22px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
            Authority Registry
          </h1>
          <p className="mt-1 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            Live operational keys, recovery multisig, and governance proposals.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadRegistryState()}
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
          <span className="text-[#71717A]">Proxy</span>
          <HashText value={registryAddr} to={`/contract/${registryAddr}`} start={12} end={8} />
        </div>
        {implementationAddr && (
          <div className="flex min-w-0 items-center gap-2">
            <span className="text-[#71717A]">Implementation</span>
            <HashText
              value={implementationAddr}
              to={`/contract/${implementationAddr}`}
              start={12}
              end={8}
            />
          </div>
        )}
        {devDest?.fingerprintSha3 && (
          <div className="flex min-w-0 items-center gap-2">
            <span className="text-[#71717A]">Dev Treasury Destination</span>
            <HashText value={devDest.fingerprintSha3} start={10} end={6} />
          </div>
        )}
      </div>

      {notDeployed && (
        <div className="rounded-xl border border-[#F5D0A9] bg-[#FFFBEB] px-4 py-3 text-[13px] text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]">
          Authority Registry contract is not active yet on {network.name} (Chain {chainId}).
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
          <div className="fs-label">Authority Epoch</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#111113] dark:text-white">
            {recoveryCfg ? `#${recoveryCfg.globalEpoch.toString()}` : loading ? "Loading..." : "-"}
          </div>
          <div className="mt-0.5 text-[12px] text-[#71717A]">
            Recovery epoch {recoveryCfg ? `#${recoveryCfg.recoverySetEpoch.toString()}` : "-"}
          </div>
        </div>

        <div className="fs-card min-w-0 p-4">
          <div className="fs-label">Recovery Multisig</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#111113] dark:text-white">
            {recoveryTagCfg && recoveryTagCfg.tagCount > 0
              ? `${recoveryTagCfg.normalThreshold}-of-${recoveryTagCfg.tagCount}`
              : loading
                ? "Loading..."
                : "-"}
          </div>
          <div className="mt-0.5 text-[12px] text-[#71717A]">
            {recoveryTagCfg && recoveryTagCfg.tagCount > 0
              ? `Emergency ${recoveryTagCfg.emergencyThreshold}-of-${recoveryTagCfg.tagCount}`
              : "Not configured"}
          </div>
        </div>

        <div className="fs-card min-w-0 p-4">
          <div className="fs-label">Proposals</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#111113] dark:text-white">
            {proposalCount.toString()}
          </div>
          <div className="mt-0.5 text-[12px] text-[#71717A]">
            {activePendingCount} pending
          </div>
        </div>
      </div>

      {/* Managed Surfaces Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Managed Surfaces ({surfaces.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Surface</th>
                <th>Contract</th>
                <th>Operational Key</th>
                <th className="text-right">Epoch</th>
              </tr>
            </thead>
            <tbody>
              {surfaces.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-6 text-center text-[13px] text-[#71717A]">
                    {loading ? "Loading..." : "No managed surfaces found."}
                  </td>
                </tr>
              ) : (
                surfaces.map((row) => (
                  <tr key={row.address}>
                    <td className="whitespace-nowrap font-medium text-[#111113] dark:text-[#F4F4F5]">
                      {row.dashboardPath ? (
                        <Link
                          to={netPath(row.dashboardPath)}
                          className="hover:text-[#4E2A9E] hover:underline dark:hover:text-[#C4B5FD]"
                        >
                          {row.label}
                        </Link>
                      ) : (
                        row.label
                      )}
                    </td>
                    <td className="whitespace-nowrap">
                      <HashText value={row.address} to={`/contract/${row.address}`} start={10} end={6} />
                    </td>
                    <td className="whitespace-nowrap">
                      {row.operationalTag40 ? (
                        <HashText
                          value={row.operationalTag40}
                          to={`/tag/${row.operationalTag40}`}
                          start={12}
                          end={8}
                        />
                      ) : (
                        <span className="fs-pill-muted">Unset</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap text-right font-mono tabular-nums">
                      #{row.epoch.toString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Proposals Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Proposals ({proposals.length})
          </h2>
        </div>
        {proposals.length === 0 ? (
          <div className="p-6 text-center text-[13px] text-[#71717A]">
            No authority change proposals yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Quorum</th>
                  <th>Reason</th>
                  <th className="text-right">Execute After</th>
                </tr>
              </thead>
              <tbody>
                {proposals.map((p) => (
                  <tr key={p.id.toString()}>
                    <td className="whitespace-nowrap font-mono font-semibold text-[#111113] dark:text-white">
                      #{p.id.toString()}
                    </td>
                    <td className="whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span className="text-[12.5px] font-medium text-[#111113] dark:text-[#F4F4F5]">
                          {formatAuthorityProposalKind(p.kind)}
                        </span>
                        {p.emergency && (
                          <span className="inline-flex items-center gap-1 rounded border border-[#FECACA] bg-[#FEF2F2] px-1.5 py-0.5 text-[10.5px] font-semibold text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
                            <ShieldAlert className="h-3 w-3" />
                            Emergency
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="whitespace-nowrap">
                      {p.targetContract && !/^0x0+$/.test(p.targetContract) ? (
                        <HashText
                          value={p.targetContract}
                          to={`/contract/${p.targetContract}`}
                          start={10}
                          end={6}
                        />
                      ) : (
                        <span className="text-[12px] text-[#71717A]">Global</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap">
                      <span className={proposalStatePillClass(p.state, p.emergency)}>
                        {formatAuthorityProposalState(p.state)}
                      </span>
                    </td>
                    <td className="whitespace-nowrap font-mono text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
                      {p.requiredApprovals > 0 ? `${p.approvalCount}/${p.requiredApprovals}` : "-"}
                    </td>
                    <td className="min-w-[160px] max-w-[260px]">
                      <div className="truncate text-[12.5px] text-[#3F3F46] dark:text-[#D4D4D8]" title={p.reason}>
                        {p.reason}
                      </div>
                    </td>
                    <td className="whitespace-nowrap text-right text-[12px] text-[#71717A]">
                      {p.executeAfterMs > 0 ? <RelativeTime timestampMs={p.executeAfterMs} /> : "Pending"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Collapsed Recovery Signers & Destination Details */}
      <details className="fs-card group overflow-hidden">
        <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-3 text-[13px] font-semibold text-[#111113] hover:bg-[#FAFAF8] dark:text-white dark:hover:bg-[#191C22]">
          <span>Recovery signers and Role 0 destination details</span>
          <ChevronDown className="h-4 w-4 text-[#71717A] transition-transform group-open:rotate-180" />
        </summary>
        <div className="space-y-4 border-t border-[#E5E5E0] p-4 text-[12.5px] dark:border-[#262932]">
          <div className="space-y-2">
            <div className="fs-label">Hardware Recovery Signers ({recoveryTags.length})</div>
            {recoveryTags.length === 0 ? (
              <div className="text-[#71717A]">None configured.</div>
            ) : (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                {recoveryTags.map((tag, idx) => (
                  <div
                    key={tag}
                    className="flex min-w-0 items-center justify-between gap-2 rounded-lg border border-[#E5E5E0] px-3 py-2 dark:border-[#262932]"
                  >
                    <span className="shrink-0 font-mono text-[11px] text-[#71717A]">#{idx}</span>
                    <HashText value={tag} to={`/tag/${tag}`} start={10} end={6} />
                  </div>
                ))}
              </div>
            )}
          </div>

          {devDest && (
            <div className="grid grid-cols-1 gap-3 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3 sm:grid-cols-3 dark:border-[#262932] dark:bg-[#191C22]">
              <div className="min-w-0">
                <div className="fs-label">Destination SHA3-256</div>
                <div className="mt-0.5">
                  <HashText value={devDest.fingerprintSha3} start={10} end={6} />
                </div>
              </div>
              <div className="min-w-0">
                <div className="fs-label">Spend Public Key</div>
                <div className="mt-0.5">
                  <HashText value={devDest.spendPkHex} start={10} end={6} />
                </div>
              </div>
              <div className="min-w-0">
                <div className="fs-label">Envelope</div>
                <div className="mt-0.5 font-mono text-[12px] text-[#111113] dark:text-[#F4F4F5]">
                  {devDest.valid ? "Valid ML-KEM-1024 (1,601 B)" : `${devDest.byteLen} B`}
                </div>
              </div>
            </div>
          )}
        </div>
      </details>
    </div>
  );
};
