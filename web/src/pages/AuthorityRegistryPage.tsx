import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { sha3_256 } from "@noble/hashes/sha3";
import {
  AlertOctagon,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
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
  roleDetail: string;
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

/** Decodes `GrexieAuthorityRegistry.recoveryConfig()` -> `(u8,u8,u64,u64)`. */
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

/** Decodes `GrexieAuthorityRegistry.recoveryTagConfig()` -> `(u8,u8,u8)`. */
export function decodeRecoveryTagConfigOutput(outputHex: string): AuthorityRecoveryTagConfig {
  const res = decodeFip4Value("(u8,u8,u8)", hexToBytes(outputHex), 0);
  const v = res.value as [bigint, bigint, bigint];
  return {
    normalThreshold: Number(v[0]),
    emergencyThreshold: Number(v[1]),
    tagCount: Number(v[2]),
  };
}

/** Decodes `GrexieAuthorityRegistry.getProposal(u64)` -> `(u8,u8,address,bytes32,u8,bytes32,u64,u64,bool,string)`. */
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

/** Decodes `GrexieAuthorityRegistry.proposalApprovalStatus(u64)` -> `(u8,u8,u8,uint256)`. */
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

/** Decodes `GrexieAuthorityRegistry.devTreasuryDestination()` -> 1,601-byte `forts3:` destination. */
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
  if (state === 2) return "fs-pill-shielded"; // Executed
  if (state === 3) return "fs-pill-muted"; // Cancelled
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
  const [activeUpgradeProposalId, setActiveUpgradeProposalId] = useState<bigint>(0n);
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

      const [recCfgHex, recTagCfgHex, devDestHex, implAddr, propCnt, activeUpgId] =
        await Promise.all([
          callView("recoveryConfig()").catch(() => ""),
          callView("recoveryTagConfig()").catch(() => ""),
          callView("devTreasuryDestination()").catch(() => ""),
          callScalar<string>("implementation()", "address", ""),
          callScalar<bigint>("proposalCount()", "u64", 0n),
          callScalar<bigint>("activeUpgradeProposalId()", "u64", 0n),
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
      setActiveUpgradeProposalId(activeUpgId);

      // Load every pinned hardware recovery tag40 via `recoveryTagAt(idx)`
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

      // Query live operational keys & epochs across all 6 canonical Grexie-privileged genesis surfaces
      const daoProxyContract = knownContractsForChain(chainId).find((c) =>
        c.name.includes("FortitudeGrantsDAO (FIP-1967 Proxy)")
      );
      const surfaceDefs: Array<{
        label: string;
        roleDetail: string;
        address: string;
        dashboardPath?: string;
      }> = [
        {
          label: "GrexieAuthorityRegistryProxy",
          roleDetail: "Registry genesis binding & self-authority surface",
          address: network.authorityRegistryAddress,
          dashboardPath: "/authority-registry",
        },
        {
          label: "FortitudeBugBountyProxy (FIP-120)",
          roleDetail: "Bug bounty batch authorization, disclosures & upgrades",
          address: network.bugBountyAddress,
          dashboardPath: "/bug-bounty",
        },
        {
          label: "FortitudeLiquidityPool (FIP-119)",
          roleDetail: "Disclosed liquidity issuance & LP redemption issuer",
          address: network.liquidityPoolAddress,
          dashboardPath: "/liquidity-pool",
        },
        {
          label: "GrexieAdvisoryPool",
          roleDetail: "Advisory vesting pool admin (500K FORT, 4y linear)",
          address: network.advisoryPoolAddress,
        },
        {
          label: "GrexieInvestorPool",
          roleDetail: "Investor vesting pool admin (1M FORT, 180d linear)",
          address: network.investorPoolAddress,
        },
        ...(daoProxyContract
          ? [
              {
                label: "FortitudeGrantsDAO Proxy (FIP-116)",
                roleDetail: "Bootstrap grant authority (time-bounded sunset)",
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

      // Load up to 50 most recent authority change proposals (newest-first) + quorum approval status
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
      setError(
        err instanceof Error ? err.message : "Failed to load GrexieAuthorityRegistryProxy state"
      );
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
  const activeNormalProposals = proposals.filter(
    (p) => !p.emergency && (p.state === 1 || p.state === 4)
  );
  const normalTimelockLabel = chainId === 4134 ? "30 days" : "1 hour";
  const emergencyTimelockLabel = chainId === 4134 ? "48 hours" : "10 minutes";

  return (
    <div className="space-y-5">
      {/* Prominent Alert Banner for ANY Pending Emergency Rotation */}
      {activeEmergencyProposals.length > 0 && (
        <div
          role="alert"
          className="rounded-xl border-2 border-[#DC2626] bg-[#FEF2F2] p-4 text-[#991B1B] dark:border-[#EF4444] dark:bg-[#2C1216] dark:text-[#FCA5A5]"
        >
          <div className="flex items-start gap-3">
            <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-[#DC2626] dark:text-[#F87171]" />
            <div className="space-y-1.5 text-[13px]">
              <div className="font-bold tracking-tight">
                EMERGENCY AUTHORITY ROTATION ACTIVE ({activeEmergencyProposals.length})
              </div>
              <p className="text-[12.5px]">
                An accelerated emergency rotation ({emergencyTimelockLabel} timelock) is currently
                active on <code>GrexieAuthorityRegistryProxy</code>. Emergency proposals can only
                rotate operational keys or Role 0 Dev Treasury destination — never recovery keys or
                registry upgrades.
              </p>
              <div className="space-y-1 pt-1">
                {activeEmergencyProposals.map((p) => (
                  <div
                    key={p.id.toString()}
                    className="rounded-lg border border-[#FCA5A5] bg-white/70 px-3 py-2 text-[12px] text-[#7F1D1D] dark:border-[#7F1D1D] dark:bg-black/25 dark:text-[#FECACA]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                      <span>
                        <strong>Proposal #{p.id.toString()}</strong> ·{" "}
                        {formatAuthorityProposalKind(p.kind)} ({formatAuthorityProposalState(p.state)}
                        {p.requiredApprovals > 0
                          ? ` · ${p.approvalCount}/${p.requiredApprovals} approvals`
                          : ""}
                        )
                      </span>
                      {p.executeAfterMs > 0 && (
                        <span>
                          Executable <RelativeTime timestampMs={p.executeAfterMs} withUtc />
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
        </div>
      )}

      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#E5E5E0] pb-4 dark:border-[#262932]">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-[22px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
              Grexie Authority Registry
            </h1>
            <span className="fs-pill-shielded">FIP-120 Live Key Registry</span>
          </div>
          <p className="mt-1 max-w-3xl text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            Canonical Block-0 authority registry behind <code>GrexieAuthorityRegistryProxy</code>,
            serving live operational <code>tag40</code> keys across all 6 Grexie-privileged genesis
            surfaces and host-resolved Role 0 Dev Treasury destination (slot 0). Governed strictly
            by the hardware-backed native <code>tag40</code> recovery multisig.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link to={netPath(`/contract/${registryAddr}`)} className="fs-btn-secondary">
            Inspect Contract
          </Link>
          <button
            type="button"
            onClick={() => void loadRegistryState()}
            disabled={loading}
            className="fs-btn-primary"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Proxy & Epoch Metadata Strip */}
      <div className="fs-card p-4 text-[12.5px]">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div>
            <div className="fs-label">Proxy Address (GrexieAuthorityRegistryProxy)</div>
            <div className="mt-1">
              <HashText value={registryAddr} to={`/contract/${registryAddr}`} full />
            </div>
          </div>
          <div>
            <div className="fs-label">Active Implementation (FIP-1967)</div>
            <div className="mt-1">
              {implementationAddr ? (
                <HashText value={implementationAddr} to={`/contract/${implementationAddr}`} full />
              ) : (
                <span className="font-mono text-[#71717A]">—</span>
              )}
            </div>
          </div>
          <div>
            <div className="fs-label">Epochs &amp; Active Proposals</div>
            <div className="mt-1 font-mono font-semibold text-[#111113] dark:text-white">
              Global Epoch #{recoveryCfg ? recoveryCfg.globalEpoch.toString() : "—"} · Recovery
              Epoch #{recoveryCfg ? recoveryCfg.recoverySetEpoch.toString() : "—"}
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-[#71717A]">
              {proposalCount.toString()} total · {activeNormalProposals.length} pending normal ·{" "}
              {activeEmergencyProposals.length} pending emergency
              {activeUpgradeProposalId > 0n
                ? ` · Active upgrade #${activeUpgradeProposalId.toString()}`
                : ""}
            </div>
          </div>
        </div>
      </div>

      {notDeployed && (
        <div className="rounded-xl border border-[#F5D0A9] bg-[#FFFBEB] p-4 text-[13px] text-[#92400E] dark:border-[#4A3519] dark:bg-[#1E1910] dark:text-[#FCD34D]">
          <div className="font-semibold">Awaiting Protocol V18 (v0.9.5) Genesis Activation</div>
          <p className="mt-1 text-[12.5px]">
            <code>GrexieAuthorityRegistryProxy</code> at{" "}
            <code className="font-mono">{registryAddr}</code> does not yet have live bytecode on{" "}
            {network.name} (Chain {chainId}). Once V18 activates at Block 0, live operational keys,
            Role 0 Dev Treasury destination, native <code>tag40</code> recovery multisig status, and
            authority proposals will populate automatically here.
          </p>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-[#FECACA] bg-[#FEF2F2] p-4 text-[13px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
          {error}
        </div>
      )}

      {/* Recovery Multisig Status & Role 0 Slot-0 Dev Treasury Destination */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Native tag40 Hardware Recovery Multisig */}
        <div className="fs-card space-y-3 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#157347] dark:text-[#6EE7B7]" />
              <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                Native Hardware <code>tag40</code> Recovery Multisig
              </h2>
            </div>
            {recoveryTagCfg && recoveryTagCfg.tagCount > 0 ? (
              <span className="fs-pill-shielded">Active</span>
            ) : (
              <span className="fs-pill-muted">Not Initialized</span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-2.5 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3 font-mono text-[12px] dark:border-[#262932] dark:bg-[#191C22]">
            <div>
              <div className="text-[10.5px] uppercase text-[#71717A]">
                Normal Proposals ({normalTimelockLabel})
              </div>
              <div className="mt-0.5 text-[14px] font-bold text-[#111113] dark:text-white">
                {recoveryTagCfg
                  ? `${recoveryTagCfg.normalThreshold}-of-${recoveryTagCfg.tagCount}`
                  : "—"}
              </div>
            </div>
            <div>
              <div className="text-[10.5px] uppercase text-[#71717A]">
                Emergency Rotations ({emergencyTimelockLabel})
              </div>
              <div className="mt-0.5 text-[14px] font-bold text-[#92400E] dark:text-[#FCD34D]">
                {recoveryTagCfg
                  ? `${recoveryTagCfg.emergencyThreshold}-of-${recoveryTagCfg.tagCount}`
                  : "—"}
              </div>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="fs-label">Pinned Hardware Recovery Signers ({recoveryTags.length})</div>
            {recoveryTags.length === 0 ? (
              <div className="text-[12px] text-[#71717A]">No native recovery tags configured.</div>
            ) : (
              <div className="space-y-1.5">
                {recoveryTags.map((tag, idx) => (
                  <div
                    key={tag}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#E5E5E0] px-2.5 py-1.5 text-[12px] dark:border-[#262932]"
                  >
                    <span className="font-mono text-[11px] text-[#71717A]">Signer #{idx}</span>
                    <HashText value={tag} to={`/tag/${tag}`} start={16} end={10} />
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="border-t border-[#ECECE7] pt-2.5 text-[11.5px] text-[#71717A] dark:border-[#20242C]">
            ML-DSA-65 recovery set:{" "}
            <strong className="font-mono text-[#111113] dark:text-[#F4F4F5]">
              {recoveryCfg
                ? recoveryCfg.recoveryKeyCount > 0
                  ? `${recoveryCfg.recoveryThreshold}-of-${recoveryCfg.recoveryKeyCount} active`
                  : "0-of-0 (immutable / disabled)"
                : "—"}
            </strong>
          </div>
        </div>

        {/* Role 0 Slot-0 Dev Treasury Destination */}
        <div className="fs-card space-y-3 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
              <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                Role 0 Dev Treasury Destination (Pinned Slot 0)
              </h2>
            </div>
            {devDest ? (
              devDest.valid ? (
                <span className="fs-pill-shielded">Valid ML-KEM-1024 forts3 (1,601 B)</span>
              ) : (
                <span className="fs-pill-muted">Invalid / Unset</span>
              )
            ) : (
              <span className="fs-pill-muted">—</span>
            )}
          </div>

          <p className="text-[12.5px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
            Protocol V18 reads slot 0 of <code>GrexieAuthorityRegistryProxy</code> directly at
            host-level Role 0 vesting release time to seal newly unlocked Grexie Development
            Treasury FORT (8.0M lifetime: 350K Block-0 + 7.65M 10y linear) into a post-quantum{" "}
            <code>forts3:</code> encrypted note.
          </p>

          <div className="space-y-2 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3 font-mono text-[11.5px] dark:border-[#262932] dark:bg-[#191C22]">
            <div>
              <div className="text-[10.5px] uppercase text-[#71717A]">
                Destination SHA3-256 Fingerprint
              </div>
              <div className="mt-0.5">
                {devDest?.fingerprintSha3 ? (
                  <HashText value={devDest.fingerprintSha3} full />
                ) : (
                  <span className="text-[#71717A]">—</span>
                )}
              </div>
            </div>
            <div>
              <div className="text-[10.5px] uppercase text-[#71717A]">
                Spend Public Key (32B KoalaBear)
              </div>
              <div className="mt-0.5">
                {devDest?.spendPkHex ? (
                  <HashText value={devDest.spendPkHex} full />
                ) : (
                  <span className="text-[#71717A]">—</span>
                )}
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 text-[#52525B] dark:text-[#A1A1AA]">
              <span>Envelope Size: {devDest ? `${devDest.byteLen.toLocaleString()} bytes` : "—"}</span>
              <span>
                KEM Algorithm:{" "}
                {devDest?.kemAlg === 2
                  ? "0x02 (ML-KEM-1024)"
                  : devDest
                    ? `0x${devDest.kemAlg.toString(16)}`
                    : "—"}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Live Operational Keys Across All 6 Genesis Surfaces */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div>
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Live Operational Keys Across All 6 Genesis Surfaces
            </h2>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
              Each consuming contract queries <code>isOperational</code> live via{" "}
              <code>staticCall</code> with <code>(chainId, targetContract)</code> checksum
              verification — operational keys can never alter recovery signers or cancel recovery
              proposals.
            </p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Genesis Surface</th>
                <th>Contract Address</th>
                <th>Live Operational Key (tag40)</th>
                <th className="text-right">Epoch</th>
              </tr>
            </thead>
            <tbody>
              {surfaces.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-6 text-center text-[13px] text-[#71717A]">
                    {loading ? "Loading operational keys…" : "No surface entries available."}
                  </td>
                </tr>
              ) : (
                surfaces.map((row) => (
                  <tr key={row.address}>
                    <td>
                      <div className="font-medium text-[#111113] dark:text-[#F4F4F5]">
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
                      </div>
                      <div className="mt-0.5 text-[11.5px] text-[#71717A]">{row.roleDetail}</div>
                    </td>
                    <td>
                      <HashText value={row.address} to={`/contract/${row.address}`} start={12} end={6} />
                    </td>
                    <td>
                      {row.operationalTag40 ? (
                        <HashText
                          value={row.operationalTag40}
                          to={`/tag/${row.operationalTag40}`}
                          start={14}
                          end={8}
                        />
                      ) : (
                        <span className="fs-pill-muted">Unset</span>
                      )}
                    </td>
                    <td className="text-right font-mono tabular-nums">
                      #{row.epoch.toString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Authority Change Proposals */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div>
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Authority Change Proposals ({proposals.length})
            </h2>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
              Normal proposals require {normalTimelockLabel} timelock; emergency operational key /
              Dev destination rotations require {emergencyTimelockLabel} timelock and higher
              recovery quorum.
            </p>
          </div>
        </div>
        {proposals.length === 0 ? (
          <div className="p-8 text-center text-[13px] text-[#71717A]">
            No authority change proposals have been submitted on-chain yet.
          </div>
        ) : (
          <div className="divide-y divide-[#E5E5E0] dark:divide-[#262932]">
            {proposals.map((p) => (
              <div key={p.id.toString()} className="space-y-2.5 p-4 text-[13px]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-[#111113] px-2 py-0.5 font-mono text-[11.5px] font-semibold text-white dark:bg-[#F4F4F5] dark:text-[#111113]">
                      Proposal #{p.id.toString()}
                    </span>
                    <span className={proposalStatePillClass(p.state, p.emergency)}>
                      {formatAuthorityProposalState(p.state)}
                    </span>
                    <span className="fs-pill-muted">{formatAuthorityProposalKind(p.kind)}</span>
                    {p.emergency && (
                      <span className="inline-flex items-center gap-1 rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-[11px] font-semibold text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
                        <ShieldAlert className="h-3 w-3" />
                        Emergency
                      </span>
                    )}
                    {p.requiredApprovals > 0 && (
                      <span className="font-mono text-[11.5px] text-[#52525B] dark:text-[#A1A1AA]">
                        Quorum: {p.approvalCount}/{p.requiredApprovals}
                      </span>
                    )}
                  </div>
                  <div className="text-[12px] text-[#71717A]">
                    Proposed <RelativeTime timestampMs={p.proposedAtMs} withUtc />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-2 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3 font-mono text-[11.5px] sm:grid-cols-3 dark:border-[#262932] dark:bg-[#191C22]">
                  <div>
                    <div className="text-[10.5px] uppercase text-[#71717A]">Target Contract</div>
                    <div className="mt-0.5">
                      {p.targetContract && !/^0x0+$/.test(p.targetContract) ? (
                        <HashText
                          value={p.targetContract}
                          to={`/contract/${p.targetContract}`}
                          start={12}
                          end={6}
                        />
                      ) : (
                        <span className="text-[#71717A]">Registry Global</span>
                      )}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10.5px] uppercase text-[#71717A]">
                      {p.kind === 6 ? "Pinned Code Hash" : "New Raw Key"}
                    </div>
                    <div className="mt-0.5">
                      <HashText value={p.kind === 6 ? p.codeHash : p.newRawHex} start={12} end={8} />
                    </div>
                  </div>
                  <div>
                    <div className="text-[10.5px] uppercase text-[#71717A]">Execute After</div>
                    <div className="mt-0.5 text-[#111113] dark:text-[#F4F4F5]">
                      {p.executeAfterMs > 0 ? (
                        <RelativeTime timestampMs={p.executeAfterMs} withUtc />
                      ) : (
                        "Awaiting Quorum"
                      )}
                    </div>
                  </div>
                </div>

                <div className="text-[12.5px]">
                  <span className="font-semibold text-[#52525B] dark:text-[#A1A1AA]">Reason: </span>
                  <span className="whitespace-pre-wrap break-words text-[#111113] dark:text-[#EAECEF]">
                    {p.reason}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
