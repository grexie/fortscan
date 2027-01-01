import React, { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2, ChevronDown, XCircle } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { BlockHeaderJson, CommitteeResponse, SupplyResponse } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { formatUnits } from "../codec/fip4";
import {
  computeBlockHeaderHash,
  computeVestedSupplyBreakdown,
  isSupplyBadgeFullyVerified,
  MAX_SUPPLY_CAP,
  selectCommitteeForFinality,
  verifyFinalityCertificateClientSide,
  verifySupplySnapshotClientSide,
  type FinalityVerificationResult,
  type SupplyVerificationResult,
} from "../crypto/verify";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";

export const SupplyPage: React.FC = () => {
  const {
    chainId,
    network,
    netPath,
    supply: ctxSupply,
    latestBlocks,
    vestingGenesisMs,
    latestBlockTimestampMs,
    wsState,
    loadingTip,
  } = useApp();
  const [supply, setSupply] = useState<SupplyResponse | null>(ctxSupply);
  const [committee, setCommittee] = useState<CommitteeResponse | null>(null);
  const [fetchedCertHeader, setFetchedCertHeader] = useState<BlockHeaderJson | null>(null);
  const [verifyResult, setVerifyResult] = useState<SupplyVerificationResult | null>(() => {
    if (!ctxSupply?.snapshot) return null;
    try {
      return verifySupplySnapshotClientSide(
        ctxSupply.snapshot,
        ctxSupply.chain_id,
        ctxSupply.supply_root,
        ctxSupply.header_supply_root,
        {
          unspent_sponsor_budgets: ctxSupply.unspent_sponsor_budgets,
          testnet_genesis_liquid: ctxSupply.testnet_genesis_liquid,
          deferred_escrow_total: ctxSupply.deferred_escrow_total,
        }
      );
    } catch {
      return null;
    }
  });
  const [certResult, setCertResult] = useState<FinalityVerificationResult | null>(null);
  const [loading, setLoading] = useState(!ctxSupply);

  const certHeight = supply?.finality_certificate?.height ?? 0;

  const wsCertHeader = useMemo(
    () =>
      certHeight > 0
        ? (latestBlocks.find((b) => Number(b.header.height) === Number(certHeight))?.header ?? null)
        : null,
    [latestBlocks, certHeight]
  );

  const certHeader = useMemo(() => {
    if (wsCertHeader) return wsCertHeader;
    if (fetchedCertHeader && Number(fetchedCertHeader.height) === Number(certHeight)) {
      return fetchedCertHeader;
    }
    return null;
  }, [wsCertHeader, fetchedCertHeader, certHeight]);

  const evaluateSupply = (
    res: SupplyResponse,
    comm: CommitteeResponse | null,
    header: BlockHeaderJson | null
  ) => {
    if (!res?.snapshot) {
      setVerifyResult(null);
      setCertResult(null);
      return;
    }
    let sv: SupplyVerificationResult;
    try {
      sv = verifySupplySnapshotClientSide(
        res.snapshot,
        res.chain_id,
        res.supply_root,
        res.header_supply_root,
        {
          unspent_sponsor_budgets: res.unspent_sponsor_budgets,
          testnet_genesis_liquid: res.testnet_genesis_liquid,
          deferred_escrow_total: res.deferred_escrow_total,
        }
      );
      setVerifyResult(sv);
    } catch {
      setVerifyResult(null);
      setCertResult(null);
      return;
    }
    if (res.finality_certificate) {
      try {
        const expectedHeight = res.finalized_height || res.height;
        const matchingHeader =
          header && Number(header.height) === Number(res.finality_certificate.height)
            ? header
            : null;
        const headerCommitteeRoot =
          matchingHeader?.committee_root ??
          (res as unknown as { header_committee_root?: string | null }).header_committee_root;
        const committeeOpts = selectCommitteeForFinality(
          comm,
          network.trustedValidators,
          headerCommitteeRoot,
          network.trustedCommitteeRoots
        );
        const hdrHash = matchingHeader
          ? (() => {
              try {
                return computeBlockHeaderHash(matchingHeader);
              } catch {
                return undefined;
              }
            })()
          : undefined;
        setCertResult(
          verifyFinalityCertificateClientSide(
            res.finality_certificate,
            res.chain_id,
            network.trustedValidators,
            {
              height: expectedHeight,
              genesisHash: network.genesisHash || undefined,
              blockHeader: matchingHeader,
              blockHash: hdrHash,
              supplyRoot: sv.computedSupplyRoot,
              ...committeeOpts,
            }
          )
        );
      } catch (err) {
        console.error("[fortscan:supply] verifyFinalityCertificate failed", formatErrorLogMeta(err));
        setCertResult({
          valid: false,
          quorumMode: "pinned-roster",
          verifiedSigners: [],
          failedSigners: [],
          quorumRequired: network.quorumThreshold,
          verifiedWeight: 0,
          quorumWeightRequired: network.quorumThreshold,
          stateRootRecomputed: "",
          stateRootMatches: false,
          genesisMatches: false,
          heightMatches: false,
          blockHashMatches: false,
          headerBound: false,
          supplyRootMatches: false,
          reason: err instanceof Error ? err.message : "FinalityCertificate verification failed",
        });
      }
    } else {
      setCertResult(null);
    }
  };

  useEffect(() => {
    let active = true;
    fortscanApi
      .getCommittee(chainId)
      .then((c) => {
        if (active) setCommittee(c);
      })
      .catch(() => {
        if (active) setCommittee(null);
      });
    return () => {
      active = false;
    };
  }, [chainId]);

  useEffect(() => {
    if (!certHeight || certHeight <= 0) {
      setFetchedCertHeader(null);
      return;
    }
    if (wsCertHeader) return;
    let active = true;
    fortscanApi
      .getBlock(chainId, certHeight, false)
      .then((blk) => {
        if (active && blk?.header) setFetchedCertHeader(blk.header);
      })
      .catch(() => {
        if (active) setFetchedCertHeader(null);
      });
    return () => {
      active = false;
    };
  }, [chainId, certHeight, wsCertHeader]);

  useEffect(() => {
    if (!ctxSupply) return;
    setSupply(ctxSupply);
    setLoading(false);
  }, [ctxSupply]);

  useEffect(() => {
    if (!network.live || ctxSupply || loadingTip) return;
    let active = true;
    const load = async () => {
      setLoading(true);
      try {
        const res = await fortscanApi.getSupply(chainId);
        if (active) setSupply(res);
      } catch {
        // retain prior supply if present
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId, network.live, ctxSupply, loadingTip]);

  useEffect(() => {
    if (!supply) return;
    evaluateSupply(supply, committee, certHeader);
  }, [supply, committee, certHeader, network.trustedValidators, network.trustedCommitteeRoots, network.genesisHash]);

  const snap = supply?.snapshot;
  const referenceTimestampMs =
    latestBlockTimestampMs ??
    certHeader?.timestamp_ms ??
    supply?.finality_certificate?.attestations?.[0]?.timestamp_ms ??
    null;
  const referenceHeight =
    latestBlocks[0]?.header.height ??
    supply?.finalized_height ??
    supply?.height ??
    0;

  const breakdown = computeVestedSupplyBreakdown(snap, {
    vestingGenesisMs,
    blockTimestampMs: referenceTimestampMs,
    liquidityPoolCustody: supply?.liquidity_pool_custody,
    advisoryPoolCustody: supply?.advisory_pool_custody,
    investorPoolCustody: supply?.investor_pool_custody,
    bugBountyCustody: supply?.bug_bounty_custody,
    preMainnetBountyCustody: supply?.pre_mainnet_bounty_custody,
    postMainnetBountyCustody: supply?.post_mainnet_bounty_custody,
  });
  const pending = BigInt(snap?.validator_pending_liabilities || "0");

  const circulatingPct = Math.min(
    100,
    Number((breakdown.circulatingVested * 10_000n) / MAX_SUPPLY_CAP) / 100
  );
  const claimedPct = Math.min(
    circulatingPct,
    Number((breakdown.claimedCirculating * 10_000n) / MAX_SUPPLY_CAP) / 100
  );
  const unclaimedVestedPct = Math.max(0, circulatingPct - claimedPct);
  const lockedPct = Math.min(
    100 - circulatingPct,
    Number((breakdown.lockedUnvested * 10_000n) / MAX_SUPPLY_CAP) / 100
  );
  const pendingPct = Math.min(
    100 - circulatingPct - lockedPct,
    Number((pending * 10_000n) / MAX_SUPPLY_CAP) / 100
  );
  const unmintedPct = Math.max(0, 100 - circulatingPct - lockedPct - pendingPct);

  const poolAddressByRole = useMemo(() => {
    const map = new Map<number, string>();
    for (const c of network.vestingContracts) {
      map.set(c.role, c.address);
    }
    return map;
  }, [network.vestingContracts]);

  const daoPools = useMemo(() => {
    const p1 = breakdown.pools.find((p) => p.role === 1)!;
    const p2 = breakdown.pools.find((p) => p.role === 2)!;
    const p4 = breakdown.pools.find((p) => p.role === 4)!;
    const d3 = breakdown.pool3Split.daoAudits;
    return {
      cap: p1.cap + p2.cap + d3.cap + p4.cap,
      vested: p1.vested + p2.vested + d3.vested + p4.vested,
      claimed: p1.claimed + p2.claimed + d3.claimed + p4.claimed,
      locked: p1.lockedUnvested + p2.lockedUnvested + d3.lockedUnvested + p4.lockedUnvested,
    };
  }, [breakdown]);

  const devPool = breakdown.pools.find((p) => p.role === 0)!;
  const bountySplit = breakdown.pool3Split.bugBounty;
  const liqPool = breakdown.grexiePools.find((g) => g.key === "grexie_liquidity_pool")!;
  const advPool = breakdown.grexiePools.find((g) => g.key === "grexie_advisory_pool")!;
  const invPool = breakdown.grexiePools.find((g) => g.key === "grexie_investor_pool")!;

  const fullyVerified = isSupplyBadgeFullyVerified(verifyResult, certResult);
  const rootAndHeaderOk = Boolean(
    verifyResult &&
      verifyResult.invariantsPassed &&
      verifyResult.matchesReportedRoot &&
      verifyResult.matchesHeaderRoot
  );

  const allocationRows: Array<{
    key: string;
    name: string;
    to?: string;
    address?: string;
    cap: bigint;
    vested: bigint;
    claimed: bigint;
    locked: bigint;
  }> = [
    {
      key: "grants_dao",
      name: "Grants DAO (4 Pools)",
      cap: daoPools.cap,
      vested: daoPools.vested,
      claimed: daoPools.claimed,
      locked: daoPools.locked,
    },
    {
      key: "fortitude_bounty",
      name: "Fortitude Bounty",
      to: "/bug-bounty",
      address: network.bugBountyAddress,
      cap: bountySplit.cap,
      vested: bountySplit.vested,
      claimed: bountySplit.claimed,
      locked: bountySplit.lockedUnvested,
    },
    {
      key: "grexie_dev",
      name: "Grexie Development Treasury",
      to: "/authority-registry",
      address: poolAddressByRole.get(0),
      cap: devPool.cap,
      vested: devPool.vested,
      claimed: devPool.claimed,
      locked: devPool.lockedUnvested,
    },
    {
      key: "liquidity_pool",
      name: "Liquidity Pool",
      to: "/liquidity-pool",
      address: network.liquidityPoolAddress,
      cap: liqPool.cap,
      vested: liqPool.vested,
      claimed: liqPool.claimed,
      locked: liqPool.lockedUnvested,
    },
    {
      key: "advisory_pool",
      name: "Advisory Pool",
      address: network.advisoryPoolAddress,
      cap: advPool.cap,
      vested: advPool.vested,
      claimed: advPool.claimed,
      locked: advPool.lockedUnvested,
    },
    {
      key: "investor_pool",
      name: "Investor Pool",
      address: network.investorPoolAddress,
      cap: invPool.cap,
      vested: invPool.vested,
      claimed: invPool.claimed,
      locked: invPool.lockedUnvested,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-4 dark:border-[#262932]">
        <div className="min-w-0">
          <h1 className="text-[22px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
            Supply
          </h1>
          <p className="mt-1 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            Fixed 100,000,000 FORT hard cap verified in your browser against the finalized supply root.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {fullyVerified && <span className="fs-pill-shielded">Verified Quorum</span>}
          {network.live && (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#E5E5E0] bg-[#F7F7F5] px-2.5 py-1 font-mono text-[11.5px] text-[#52525B] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA]">
              <span
                className={
                  wsState === "live"
                    ? "h-2 w-2 rounded-full bg-[#157347] dark:bg-[#6EE7B7]"
                    : "h-2 w-2 rounded-full bg-[#D97706]"
                }
              />
              {referenceHeight > 0 ? `Block #${referenceHeight.toLocaleString()}` : "Live"}
            </span>
          )}
        </div>
      </div>

      {/* Supply Progress Bar & 3 Core Stats */}
      <div className="fs-card space-y-5 p-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="min-w-0">
            <div className="fs-label">Vested Circulating</div>
            <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#111113] dark:text-white">
              {snap
                ? `${formatUnits(breakdown.circulatingVested, 18, 2)} FORT`
                : loading
                  ? "Loading..."
                  : "0 FORT"}
            </div>
            <div className="mt-0.5 text-[12px] text-[#71717A]">
              {circulatingPct.toFixed(2)}% of 100M max supply
            </div>
          </div>

          <div className="min-w-0">
            <div className="fs-label">Claimed On-Chain</div>
            <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#111113] dark:text-white">
              {snap ? `${formatUnits(breakdown.claimedCirculating, 18, 2)} FORT` : "-"}
            </div>
            <div className="mt-0.5 text-[12px] text-[#71717A]">
              Unclaimed vested: {snap ? `${formatUnits(breakdown.treasuryUnclaimedVested, 18, 2)} FORT` : "-"}
            </div>
          </div>

          <div className="min-w-0">
            <div className="fs-label">Time-Locked Unvested</div>
            <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
              {snap ? `${formatUnits(breakdown.lockedUnvested, 18, 2)} FORT` : "-"}
            </div>
            <div className="mt-0.5 text-[12px] text-[#71717A]">
              Unminted rewards: {unmintedPct.toFixed(2)}%
            </div>
          </div>
        </div>

        <div className="h-2.5 w-full overflow-hidden rounded-full bg-[#ECECE7] dark:bg-[#22252E]">
          <div className="flex h-full">
            <div
              className="bg-[#111113] transition-all dark:bg-[#F4F4F5]"
              style={{
                width: `${Math.max(claimedPct, snap && breakdown.claimedCirculating > 0n ? 0.5 : 0)}%`,
              }}
              title="Claimed on-chain"
            />
            <div
              className="bg-[#4E2A9E] transition-all dark:bg-[#A78BFA]"
              style={{ width: `${unclaimedVestedPct}%` }}
              title="Vested and unclaimed"
            />
            <div
              className="bg-[#A1A1AA] transition-all dark:bg-[#52525B]"
              style={{ width: `${lockedPct}%` }}
              title="Time-locked unvested"
            />
            <div
              className="bg-[#157347] transition-all dark:bg-[#6EE7B7]"
              style={{ width: `${pendingPct}%` }}
              title="Pending validator rewards"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-x-5 gap-y-2 text-[12px] text-[#52525B] dark:text-[#9CA3AF]">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#111113] dark:bg-[#F4F4F5]" />
            Claimed ({claimedPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#4E2A9E] dark:bg-[#A78BFA]" />
            Unclaimed Vested ({unclaimedVestedPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#A1A1AA] dark:bg-[#52525B]" />
            Time-Locked ({lockedPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#ECECE7] dark:bg-[#22252E]" />
            Unminted Rewards ({unmintedPct.toFixed(2)}%)
          </span>
        </div>
      </div>

      {/* Streamlined Genesis Allocation Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Genesis Allocations (40,000,000 FORT)
          </h2>
          <span className="font-mono text-[12px] text-[#71717A]">
            60,000,000 FORT reserved for network rewards
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Allocation</th>
                <th>Contract</th>
                <th className="text-right">Cap</th>
                <th className="text-right">Vested</th>
                <th className="text-right">Claimed</th>
                <th className="text-right">Time-Locked</th>
              </tr>
            </thead>
            <tbody>
              {allocationRows.map((row) => (
                <tr key={row.key}>
                  <td className="whitespace-nowrap font-medium text-[#111113] dark:text-[#F4F4F5]">
                    {row.to ? (
                      <Link
                        to={netPath(row.to)}
                        className="hover:text-[#4E2A9E] hover:underline dark:hover:text-[#C4B5FD]"
                      >
                        {row.name}
                      </Link>
                    ) : (
                      row.name
                    )}
                  </td>
                  <td className="whitespace-nowrap">
                    {row.address ? (
                      <HashText
                        value={row.address}
                        to={`/contract/${row.address}`}
                        start={10}
                        end={6}
                      />
                    ) : (
                      <span className="text-[12px] text-[#71717A]">4 vesting contracts</span>
                    )}
                  </td>
                  <td className="whitespace-nowrap text-right font-mono tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
                    {formatUnits(row.cap, 18, 0)} FORT
                  </td>
                  <td className="whitespace-nowrap text-right font-mono font-medium tabular-nums text-[#111113] dark:text-[#F4F4F5]">
                    {snap ? `${formatUnits(row.vested, 18, 2)} FORT` : "-"}
                  </td>
                  <td className="whitespace-nowrap text-right font-mono tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
                    {snap ? `${formatUnits(row.claimed, 18, 2)} FORT` : "-"}
                  </td>
                  <td className="whitespace-nowrap text-right font-mono tabular-nums text-[#71717A] dark:text-[#9CA3AF]">
                    {snap ? `${formatUnits(row.locked, 18, 2)} FORT` : "-"}
                  </td>
                </tr>
              ))}
              <tr className="bg-[#F7F7F5] font-semibold dark:bg-[#191C22]">
                <td colSpan={2} className="text-[#111113] dark:text-white">
                  Total Genesis Allocation
                </td>
                <td className="whitespace-nowrap text-right font-mono tabular-nums text-[#111113] dark:text-white">
                  40,000,000 FORT
                </td>
                <td className="whitespace-nowrap text-right font-mono tabular-nums text-[#111113] dark:text-white">
                  {snap ? `${formatUnits(breakdown.treasuryVested, 18, 2)} FORT` : "-"}
                </td>
                <td className="whitespace-nowrap text-right font-mono tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
                  {snap ? `${formatUnits(breakdown.treasuryClaimed, 18, 2)} FORT` : "-"}
                </td>
                <td className="whitespace-nowrap text-right font-mono tabular-nums text-[#71717A] dark:text-[#9CA3AF]">
                  {snap ? `${formatUnits(breakdown.lockedUnvested, 18, 2)} FORT` : "-"}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Collapsed Raw Certified Supply Snapshot & Verification */}
      <details className="fs-card group overflow-hidden">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3.5 text-[13.5px] font-semibold text-[#111113] hover:bg-[#FAFAF8] dark:text-white dark:hover:bg-[#191C22]">
          <div className="flex flex-wrap items-center gap-2.5">
            <span>Raw certified supply snapshot</span>
            {verifyResult && (
              <span
                className={
                  fullyVerified
                    ? "fs-pill-shielded"
                    : rootAndHeaderOk
                      ? "fs-pill-scoped"
                      : "rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-[11px] font-medium text-[#991B1B]"
                }
              >
                {fullyVerified
                  ? certResult!.quorumMode === "epoch-weighted"
                    ? `Verified (${certResult!.verifiedSigners.length} signers)`
                    : `Verified (${certResult!.verifiedSigners.length}/${certResult!.quorumRequired} signers)`
                  : rootAndHeaderOk
                    ? "Root matched"
                    : "Mismatch"}
              </span>
            )}
          </div>
          <ChevronDown className="h-4 w-4 shrink-0 text-[#71717A] transition-transform group-open:rotate-180" />
        </summary>

        <div className="space-y-4 border-t border-[#E5E5E0] p-4 dark:border-[#262932]">
          {verifyResult && (
            <div className="space-y-3 text-[12.5px]">
              <div className="grid grid-cols-1 gap-2 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3 sm:grid-cols-2 dark:border-[#262932] dark:bg-[#191C22]">
                <div className="min-w-0">
                  <div className="fs-label">Recomputed supply_root</div>
                  <div className="mt-0.5">
                    <HashText value={verifyResult.computedSupplyRoot} start={14} end={10} />
                  </div>
                </div>
                {supply?.header_supply_root && (
                  <div className="min-w-0">
                    <div className="fs-label">BlockHeader supply_root</div>
                    <div className="mt-0.5">
                      <HashText value={supply.header_supply_root} start={14} end={10} />
                    </div>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {verifyResult.checks.map((c) => (
                  <div
                    key={c.label}
                    className="flex items-start gap-2 rounded-lg border border-[#E5E5E0] p-2.5 dark:border-[#262932]"
                  >
                    {c.passed ? (
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#157347] dark:text-[#6EE7B7]" />
                    ) : (
                      <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]" />
                    )}
                    <div className="min-w-0">
                      <div className="font-medium text-[#111113] dark:text-white">{c.label}</div>
                      <div className="text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                        {c.detail}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Counter</th>
                  <th>FORT</th>
                  <th className="text-right">Base Units (u128)</th>
                </tr>
              </thead>
              <tbody>
                {[
                  { k: "circulating_vested_derived", v: breakdown.circulatingVested.toString() },
                  { k: "vested_unclaimed_derived", v: breakdown.treasuryUnclaimedVested.toString() },
                  { k: "issued_net_of_burns", v: snap?.issued_net_of_burns ?? breakdown.claimedCirculating.toString() },
                  { k: "locked_unvested_derived", v: breakdown.lockedUnvested.toString() },
                  { k: "ecosystem_grants_emitted", v: snap?.ecosystem_grants_emitted ?? "0" },
                  { k: "community_adoption_emitted", v: snap?.community_adoption_emitted ?? "0" },
                  { k: "security_research_emitted", v: snap?.security_research_emitted ?? "0" },
                  { k: "sponsored_transactions_emitted", v: snap?.sponsored_transactions_emitted ?? "0" },
                  { k: "grexie_treasury_emitted", v: snap?.grexie_treasury_emitted ?? "0" },
                  { k: "bug_bounty_custody", v: supply?.bug_bounty_custody ?? breakdown.bugBountyCustody.toString() },
                  { k: "pre_mainnet_bounty_custody", v: supply?.pre_mainnet_bounty_custody ?? breakdown.preMainnetBountyCustody.toString() },
                  { k: "post_mainnet_bounty_custody", v: supply?.post_mainnet_bounty_custody ?? breakdown.postMainnetBountyCustody.toString() },
                  { k: "liquidity_pool_custody", v: supply?.liquidity_pool_custody ?? breakdown.liquidityPoolCustody.toString() },
                  { k: "advisory_pool_custody", v: supply?.advisory_pool_custody ?? breakdown.advisoryPoolCustody.toString() },
                  { k: "investor_pool_custody", v: supply?.investor_pool_custody ?? breakdown.investorPoolCustody.toString() },
                  { k: "validator_rewards_emitted", v: snap?.validator_rewards_emitted ?? "0" },
                  { k: "validator_pending_liabilities", v: snap?.validator_pending_liabilities ?? "0" },
                  { k: "total_contract_custody", v: snap?.total_contract_custody ?? "0" },
                  { k: "unspent_sponsor_budgets", v: supply?.unspent_sponsor_budgets ?? "0" },
                  { k: "deferred_escrow_total", v: supply?.deferred_escrow_total ?? "0" },
                  { k: "total_base_fee_burned", v: snap?.total_base_fee_burned ?? "0" },
                  { k: "total_contract_burned", v: snap?.total_contract_burned ?? "0" },
                  { k: "total_priority_tips_paid", v: snap?.total_priority_tips_paid ?? "0" },
                  { k: "genesis_initial_minted", v: snap?.genesis_initial_minted ?? "0" },
                ].map((row) => (
                  <tr key={row.k}>
                    <td className="whitespace-nowrap font-mono text-[12px] text-[#111113] dark:text-[#F4F4F5]">
                      {row.k}
                    </td>
                    <td className="whitespace-nowrap font-mono font-medium tabular-nums">
                      {formatUnits(row.v, 18, 4)} FORT
                    </td>
                    <td className="whitespace-nowrap text-right font-mono text-[11.5px] tabular-nums text-[#71717A]">
                      {row.v}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </details>
    </div>
  );
};
