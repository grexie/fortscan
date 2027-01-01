import React, { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2, XCircle } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { BlockHeaderJson, CommitteeResponse, SupplyResponse } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { formatUnits, shortenHash } from "../codec/fip4";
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

  // Prefer the WebSocket-pushed BlockHeader from `latestBlocks` (zero extra REST polls on new blocks!)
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

  // Fetch the certified block header matching `supply.finality_certificate.height` ONLY when not already
  // pushed over WebSocket in `latestBlocks`, so we cryptographically bind
  // `computedSupplyRoot == header.supply_root` -> `computeBlockHeaderHash(header) == cert.block_hash`
  // with zero redundant REST polling on live blocks.
  useEffect(() => {
    if (!certHeight || certHeight <= 0) {
      setFetchedCertHeader(null);
      return;
    }
    if (wsCertHeader) {
      return;
    }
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

  // Sync live WebSocket / initial REST supply updates from AppContext
  useEffect(() => {
    if (!ctxSupply) return;
    setSupply(ctxSupply);
    setLoading(false);
  }, [ctxSupply]);

  // Initial REST hydration fallback if SupplyPage mounted without a cached supply snapshot
  useEffect(() => {
    if (!network.live || ctxSupply || loadingTip) return;
    let active = true;
    const load = async () => {
      setLoading(true);
      try {
        const res = await fortscanApi.getSupply(chainId);
        if (active) {
          setSupply(res);
        }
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

  // Re-verify supply_root & FinalityCertificate whenever live supply, committee, or bound block header updates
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

  const grexiePoolAddressByKey = useMemo(
    () => ({
      grexie_liquidity_pool: network.liquidityPoolAddress,
      grexie_advisory_pool: network.advisoryPoolAddress,
      grexie_investor_pool: network.investorPoolAddress,
    }),
    [network.liquidityPoolAddress, network.advisoryPoolAddress, network.investorPoolAddress]
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-baseline justify-between gap-3 border-b border-[#E5E5E0] pb-4 dark:border-[#262932]">
        <div>
          <h1 className="text-[22px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
            FIP-104 Certified Supply
          </h1>
          <p className="mt-1 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            Vested circulating supply (claimed on-chain plus unlocked, releasable genesis vesting) verified against the consensus header supply root. Strictly time-locked unvested balances are tracked separately.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          {network.live && (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#E5E5E0] bg-[#F7F7F5] px-2.5 py-1 font-mono text-[11.5px] text-[#52525B] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA]">
              <span
                className={
                  wsState === "live"
                    ? "h-2 w-2 rounded-full bg-[#157347] dark:bg-[#6EE7B7]"
                    : "h-2 w-2 rounded-full bg-[#D97706]"
                }
              />
              {wsState === "live"
                ? referenceHeight > 0
                  ? `Live WS · Block #${referenceHeight.toLocaleString()}`
                  : "Live WS"
                : wsState === "connecting"
                  ? "Connecting WS..."
                  : "Fallback sync"}
            </span>
          )}
          <span className="font-mono text-[12px] text-[#71717A]">
            {verifyResult?.schemaVersion ?? "fort:supply:v3:"} (100M hard cap)
          </span>
        </div>
      </div>

      {/* 3-Allocation Monetary Policy Strip */}
      <div className="fs-card overflow-hidden">
        <div className="grid grid-cols-1 divide-y divide-[#E5E5E0] md:grid-cols-3 md:divide-x md:divide-y-0 dark:divide-[#262932]">
          <div className="p-4">
            <div className="fs-label">60% Permissionless Rewards</div>
            <div className="mt-1 font-mono text-[15px] font-semibold">60,000,000 FORT</div>
            <div className="mt-0.5 text-[12px] text-[#71717A]">
              Unminted at genesis, earned via 5 useful-work pillars
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">30% Grants DAO &amp; FIP-120 Bug Bounty</div>
            <div className="mt-1 font-mono text-[15px] font-semibold">30,000,000 FORT</div>
            <div className="mt-0.5 text-[12px] text-[#71717A]">
              27.9M DAO (2.79M genesis: 1.5M / 600K / 490K / 200K) ·{" "}
              <Link
                to={netPath("/bug-bounty")}
                className="font-medium text-[#4E2A9E] hover:underline dark:text-[#C4B5FD]"
              >
                2.1M FIP-120 Bug Bounty
              </Link>{" "}
              (30% Pool 3: 210K genesis = 105K pre + 105K post, 94.5K/yr)
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">10% Grexie Allocation (4 Genesis Accounts)</div>
            <div className="mt-1 font-mono text-[15px] font-semibold">10,000,000 FORT</div>
            <div className="mt-0.5 text-[12px] text-[#71717A]">
              8M Dev (350K Block-0 + 7.65M 10y,{" "}
              <Link
                to={netPath("/authority-registry")}
                className="font-medium text-[#4E2A9E] hover:underline dark:text-[#C4B5FD]"
              >
                Authority Registry
              </Link>
              ) ·{" "}
              <Link
                to={netPath("/liquidity-pool")}
                className="font-medium text-[#4E2A9E] hover:underline dark:text-[#C4B5FD]"
              >
                500K FIP-119 Liquidity
              </Link>{" "}
              · 500K Advisory · 1M Investor
            </div>
          </div>
        </div>
      </div>

      {/* 100M Supply Bar (Separating Vested Circulating vs Time-Locked Vesting) */}
      <div className="fs-card space-y-4 p-5">
        <div className="flex flex-wrap items-baseline justify-between gap-4">
          <div>
            <div className="fs-label">Vested Circulating Supply (Net of Burns)</div>
            <div className="mt-1 font-mono text-[22px] font-bold tabular-nums text-[#111113] dark:text-white">
              {snap
                ? `${formatUnits(breakdown.circulatingVested, 18, 4)} FORT`
                : loading
                  ? "Loading..."
                  : "0 FORT"}
              <span className="ml-2 text-[13px] font-normal text-[#71717A]">
                / 100,000,000 FORT max
              </span>
            </div>
            {snap && breakdown.scheduleApplied && (
              <div className="mt-1 font-mono text-[12px] tabular-nums text-[#52525B] dark:text-[#9CA3AF]">
                Claimed on-chain: {formatUnits(breakdown.claimedCirculating, 18, 4)} FORT · Vested &amp; unclaimed (releasable):{" "}
                {formatUnits(breakdown.treasuryUnclaimedVested, 18, 4)} FORT
              </div>
            )}
          </div>
          <div className="text-right">
            <div className="fs-label">Time-Locked Vesting (Unvested)</div>
            <div className="mt-1 font-mono text-[15px] font-semibold tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
              {snap ? `${formatUnits(breakdown.lockedUnvested, 18, 4)} FORT` : "-"}
            </div>
            {snap && breakdown.scheduleApplied && referenceHeight > 0 && (
              <div className="mt-0.5 font-mono text-[11px] text-[#71717A]">
                FIP-101 / FIP-116 schedule @ #{referenceHeight.toLocaleString()}
              </div>
            )}
          </div>
        </div>

        <div className="h-3 w-full overflow-hidden rounded-full bg-[#ECECE7] dark:bg-[#22252E]">
          <div className="flex h-full">
            <div
              className="bg-[#111113] transition-all dark:bg-[#F4F4F5]"
              style={{ width: `${Math.max(claimedPct, snap && breakdown.claimedCirculating > 0n ? 0.5 : 0)}%` }}
              title="Vested & claimed on-chain (net of burns)"
            />
            <div
              className="bg-[#4E2A9E] transition-all dark:bg-[#A78BFA]"
              style={{ width: `${unclaimedVestedPct}%` }}
              title="Vested & unclaimed (unlocked, releasable at any time)"
            />
            <div
              className="bg-[#A1A1AA] transition-all dark:bg-[#52525B]"
              style={{ width: `${lockedPct}%` }}
              title="Strictly time-locked unvested vesting schedule"
            />
            <div
              className="bg-[#157347] transition-all dark:bg-[#6EE7B7]"
              style={{ width: `${pendingPct}%` }}
              title="Pending maturing validator rewards"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-5 text-[12px] text-[#52525B] dark:text-[#9CA3AF]">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#111113] dark:bg-[#F4F4F5]" />
            Vested &amp; claimed ({claimedPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#4E2A9E] dark:bg-[#A78BFA]" />
            Vested &amp; unclaimed ({unclaimedVestedPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#A1A1AA] dark:bg-[#52525B]" />
            Time-locked unvested ({lockedPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#157347] dark:bg-[#6EE7B7]" />
            Pending 168-epoch rewards ({pendingPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#ECECE7] dark:bg-[#22252E]" />
            Unminted rewards pool ({unmintedPct.toFixed(2)}%)
          </span>
        </div>
      </div>

      {/* In-Browser supply_root Check */}
      {verifyResult && (
        <div className="fs-card space-y-3.5 p-5 text-[12.5px]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-[#111113] dark:text-white">
              In-Browser <code>supply_root</code> &amp; Quorum Certificate Verification
            </div>
            {(() => {
              const rootAndHeaderOk =
                verifyResult.invariantsPassed &&
                verifyResult.matchesReportedRoot &&
                verifyResult.matchesHeaderRoot;
              const fullyVerified = isSupplyBadgeFullyVerified(verifyResult, certResult);
              return (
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
                      ? `Verified against ${certResult!.headerBound ? "bound block header" : "consensus header"} & ${certResult!.verifiedWeight}/${certResult!.quorumWeightRequired} weighted ML-DSA-65 quorum (${certResult!.verifiedSigners.length} signers)`
                      : `Verified against ${certResult!.headerBound ? "bound block header" : "consensus header"} & ${certResult!.verifiedSigners.length}/${certResult!.quorumRequired} ML-DSA-65 quorum`
                    : rootAndHeaderOk
                      ? certResult
                        ? `Header root matched, but certificate check failed: ${certResult.reason}`
                        : "Header root matched (no FinalityCertificate attached)"
                      : "Verification mismatch (root/header/invariants)"}
                </span>
              );
            })()}
          </div>

          <div className="space-y-1.5 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3 dark:border-[#262932] dark:bg-[#191C22]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[#71717A]">Recomputed supply_root:</span>
              <HashText value={verifyResult.computedSupplyRoot} full />
            </div>
            {supply?.header_supply_root && (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[#71717A]">BlockHeader supply_root:</span>
                <HashText value={supply.header_supply_root} full />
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
                <div>
                  <div className="font-medium text-[#111113] dark:text-white">{c.label}</div>
                  <div className="text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">{c.detail}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Genesis Vesting & Custody Breakdown (FIP-101 / FIP-116 / FIP-119 / FIP-120) */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div>
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Genesis Vesting &amp; Custody Allocation (40M FORT Cap · 3.85M Genesis Float)
            </h2>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
              Role 0 Grexie Dev (8M: 350K Block-0 + 7.65M 10y), Grants DAO (27.9M: 2.79M Block-0 across 15M / 6M / 4.9M [70% Pool 3] / 2M), FIP-120 Bug Bounty (2.1M [30% Pool 3]: 210K Block-0 = 105K pre + 105K post, 94.5K/yr), and 3 Block-0 Grexie custody pools (500K immediate FIP-119 Liquidity, 500K Advisory, 1M Investor).
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <Link to={netPath("/bug-bounty")} className="fs-btn-secondary text-[12px]">
              FIP-120 Bug Bounty →
            </Link>
            <Link to={netPath("/liquidity-pool")} className="fs-btn-secondary text-[12px]">
              FIP-119 Liquidity Pool →
            </Link>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Genesis Account / Pool</th>
                <th className="text-right">Vested / Unlocked</th>
                <th className="text-right">Claimed / Disbursed</th>
                <th className="text-right">Unclaimed / Available</th>
                <th className="text-right">Time-Locked (Unvested)</th>
              </tr>
            </thead>
            <tbody>
              {breakdown.pools.map((pool) => {
                const addr = poolAddressByRole.get(pool.role);
                if (pool.role === 3) {
                  const dao3 = breakdown.pool3Split.daoAudits;
                  const bty = breakdown.pool3Split.bugBounty;
                  return (
                    <React.Fragment key={pool.key}>
                      <tr>
                        <td>
                          <div className="flex flex-wrap items-center gap-1.5">
                            {addr ? (
                              <Link
                                to={netPath(`/contract/${addr}`)}
                                className="font-medium text-[#111113] hover:text-[#4E2A9E] dark:text-[#F4F4F5] dark:hover:text-[#C4B5FD]"
                              >
                                DAO Pool 3 (70%): Security &amp; Audits
                              </Link>
                            ) : (
                              <span className="font-medium text-[#111113] dark:text-[#F4F4F5]">
                                DAO Pool 3 (70%): Security &amp; Audits
                              </span>
                            )}
                            <span className="rounded border border-[#E5E5E0] bg-[#F7F7F5] px-1.5 py-0.5 font-mono text-[10.5px] text-[#52525B] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA]">
                              20y · 70% Host Split
                            </span>
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-[#71717A]">
                            4,900,000 FORT cap (490K genesis)
                            {addr ? ` · ${shortenHash(addr, 10, 6)}` : ""}
                          </div>
                        </td>
                        <td className="text-right font-mono font-medium tabular-nums text-[#111113] dark:text-[#F4F4F5]">
                          {snap ? `${formatUnits(dao3.vested, 18, 4)} FORT` : "-"}
                        </td>
                        <td className="text-right font-mono tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
                          {snap ? `${formatUnits(dao3.claimed, 18, 4)} FORT` : "-"}
                        </td>
                        <td className="text-right font-mono font-medium tabular-nums text-[#4E2A9E] dark:text-[#C4B5FD]">
                          {snap ? `${formatUnits(dao3.unclaimedVested, 18, 4)} FORT` : "-"}
                        </td>
                        <td className="text-right font-mono tabular-nums text-[#71717A] dark:text-[#9CA3AF]">
                          {snap ? `${formatUnits(dao3.lockedUnvested, 18, 4)} FORT` : "-"}
                        </td>
                      </tr>
                      <tr>
                        <td>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Link
                              to={netPath("/bug-bounty")}
                              className="font-medium text-[#111113] hover:text-[#4E2A9E] dark:text-[#F4F4F5] dark:hover:text-[#C4B5FD]"
                            >
                              FIP-120 Bug Bounty (30% of Pool 3)
                            </Link>
                            <span className="rounded border border-[#CFE7D9] bg-[#EEF7F2] px-1.5 py-0.5 font-mono text-[10.5px] text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
                              20y · 94.5K/yr Post-Mainnet
                            </span>
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-[#71717A]">
                            2,100,000 FORT cap (210K genesis: 105K pre + 105K post) · Live custody:{" "}
                            {snap ? `${formatUnits(bty.custody, 18, 4)} FORT` : "-"} ·{" "}
                            <Link
                              to={netPath(`/contract/${network.bugBountyAddress}`)}
                              className="hover:text-[#4E2A9E] hover:underline dark:hover:text-[#C4B5FD]"
                            >
                              {shortenHash(network.bugBountyAddress, 10, 6)}
                            </Link>
                          </div>
                        </td>
                        <td className="text-right font-mono font-medium tabular-nums text-[#111113] dark:text-[#F4F4F5]">
                          {snap ? `${formatUnits(bty.vested, 18, 4)} FORT` : "-"}
                        </td>
                        <td className="text-right font-mono tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
                          {snap ? `${formatUnits(bty.claimed, 18, 4)} FORT` : "-"}
                        </td>
                        <td className="text-right font-mono font-medium tabular-nums text-[#4E2A9E] dark:text-[#C4B5FD]">
                          {snap ? `${formatUnits(bty.unclaimedVested, 18, 4)} FORT` : "-"}
                        </td>
                        <td className="text-right font-mono tabular-nums text-[#71717A] dark:text-[#9CA3AF]">
                          {snap ? `${formatUnits(bty.lockedUnvested, 18, 4)} FORT` : "-"}
                        </td>
                      </tr>
                    </React.Fragment>
                  );
                }
                return (
                  <tr key={pool.key}>
                    <td>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {addr ? (
                          <Link
                            to={netPath(`/contract/${addr}`)}
                            className="font-medium text-[#111113] hover:text-[#4E2A9E] dark:text-[#F4F4F5] dark:hover:text-[#C4B5FD]"
                          >
                            {pool.label}
                          </Link>
                        ) : (
                          <span className="font-medium text-[#111113] dark:text-[#F4F4F5]">
                            {pool.label}
                          </span>
                        )}
                        <span className="rounded border border-[#E5E5E0] bg-[#F7F7F5] px-1.5 py-0.5 font-mono text-[10.5px] text-[#52525B] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA]">
                          {pool.role === 0 ? "350K + 10y" : `${pool.horizonYears}y`}
                        </span>
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-[#71717A]">
                        {formatUnits(pool.cap, 18, 0)} FORT cap
                        {addr ? ` · ${shortenHash(addr, 10, 6)}` : ""}
                      </div>
                    </td>
                    <td className="text-right font-mono font-medium tabular-nums text-[#111113] dark:text-[#F4F4F5]">
                      {snap ? `${formatUnits(pool.vested, 18, 4)} FORT` : "-"}
                    </td>
                    <td className="text-right font-mono tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
                      {snap ? `${formatUnits(pool.claimed, 18, 4)} FORT` : "-"}
                    </td>
                    <td className="text-right font-mono font-medium tabular-nums text-[#4E2A9E] dark:text-[#C4B5FD]">
                      {snap ? `${formatUnits(pool.unclaimedVested, 18, 4)} FORT` : "-"}
                    </td>
                    <td className="text-right font-mono tabular-nums text-[#71717A] dark:text-[#9CA3AF]">
                      {snap ? `${formatUnits(pool.lockedUnvested, 18, 4)} FORT` : "-"}
                    </td>
                  </tr>
                );
              })}
              {breakdown.grexiePools.map((gPool) => {
                const addr = grexiePoolAddressByKey[gPool.key];
                const isLiq = gPool.key === "grexie_liquidity_pool";
                return (
                  <tr key={gPool.key}>
                    <td>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Link
                          to={isLiq ? netPath("/liquidity-pool") : netPath(`/contract/${addr}`)}
                          className="font-medium text-[#111113] hover:text-[#4E2A9E] dark:text-[#F4F4F5] dark:hover:text-[#C4B5FD]"
                        >
                          {gPool.label}
                        </Link>
                        <span className="rounded border border-[#E5E5E0] bg-[#F7F7F5] px-1.5 py-0.5 font-mono text-[10.5px] text-[#52525B] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA]">
                          {isLiq ? "Immediate" : "Block-0 Custody"}
                        </span>
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-[#71717A]">
                        {formatUnits(gPool.cap, 18, 0)} FORT cap · Live custody:{" "}
                        {snap ? `${formatUnits(gPool.custody, 18, 4)} FORT` : "-"} ·{" "}
                        <Link
                          to={netPath(`/contract/${addr}`)}
                          className="hover:text-[#4E2A9E] hover:underline dark:hover:text-[#C4B5FD]"
                        >
                          {shortenHash(addr, 10, 6)}
                        </Link>
                      </div>
                    </td>
                    <td className="text-right font-mono font-medium tabular-nums text-[#111113] dark:text-[#F4F4F5]">
                      {snap ? `${formatUnits(gPool.vested, 18, 4)} FORT` : "-"}
                    </td>
                    <td className="text-right font-mono tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
                      {snap ? `${formatUnits(gPool.claimed, 18, 4)} FORT` : "-"}
                    </td>
                    <td className="text-right font-mono font-medium tabular-nums text-[#4E2A9E] dark:text-[#C4B5FD]">
                      {snap ? `${formatUnits(gPool.unclaimedVested, 18, 4)} FORT` : "-"}
                    </td>
                    <td className="text-right font-mono tabular-nums text-[#71717A] dark:text-[#9CA3AF]">
                      {snap ? `${formatUnits(gPool.lockedUnvested, 18, 4)} FORT` : "-"}
                    </td>
                  </tr>
                );
              })}
              <tr className="bg-[#F7F7F5] font-semibold dark:bg-[#191C22]">
                <td>
                  <div className="text-[#111113] dark:text-white">Total Genesis Allocation</div>
                  <div className="font-mono text-[11px] font-normal text-[#71717A]">
                    40,000,000 FORT cap · 3,850,000 FORT genesis float (2.79M DAO + 210K Bug Bounty + 350K Dev + 500K Liquidity)
                  </div>
                </td>
                <td className="text-right font-mono tabular-nums text-[#111113] dark:text-white">
                  {snap ? `${formatUnits(breakdown.treasuryVested, 18, 4)} FORT` : "-"}
                </td>
                <td className="text-right font-mono tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
                  {snap ? `${formatUnits(breakdown.treasuryClaimed, 18, 4)} FORT` : "-"}
                </td>
                <td className="text-right font-mono tabular-nums text-[#4E2A9E] dark:text-[#C4B5FD]">
                  {snap ? `${formatUnits(breakdown.treasuryUnclaimedVested, 18, 4)} FORT` : "-"}
                </td>
                <td className="text-right font-mono tabular-nums text-[#71717A] dark:text-[#9CA3AF]">
                  {snap ? `${formatUnits(breakdown.lockedUnvested, 18, 4)} FORT` : "-"}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Counter Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Canonical SupplySnapshot Counters
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Counter</th>
                <th>FORT (18 decimals)</th>
                <th className="text-right">Base Units (u128)</th>
              </tr>
            </thead>
            <tbody>
              {[
                { k: "circulating_vested_derived", label: "Vested Circulating Supply (Net of Burns)", v: breakdown.circulatingVested.toString() },
                { k: "vested_unclaimed_derived", label: "Vested & Unclaimed Genesis Allocation (Releasable Now)", v: breakdown.treasuryUnclaimedVested.toString() },
                { k: "issued_net_of_burns", label: "On-Chain Claimed Supply (Net of Burns)", v: snap?.issued_net_of_burns ?? breakdown.claimedCirculating.toString() },
                { k: "locked_unvested_derived", label: "Time-Locked Unvested Genesis Principal", v: breakdown.lockedUnvested.toString() },
                { k: "ecosystem_grants_emitted", label: "DAO Pool 1: Ecosystem Development Claimed On-Chain (15M cap, 20y)", v: snap?.ecosystem_grants_emitted ?? "0" },
                { k: "community_adoption_emitted", label: "DAO Pool 2: Community Adoption Claimed On-Chain (6M cap, 20y)", v: snap?.community_adoption_emitted ?? "0" },
                { k: "security_research_emitted", label: "Pool 3: Security & Audits (70% DAO / 4.9M) + FIP-120 Bug Bounty (30% / 2.1M) Claimed On-Chain", v: snap?.security_research_emitted ?? "0" },
                { k: "bug_bounty_custody", label: "FIP-120 Bug Bounty Total Custody (2.1M cap: 210K genesis + 94.5K/yr post-mainnet)", v: supply?.bug_bounty_custody ?? breakdown.bugBountyCustody.toString() },
                { k: "pre_mainnet_bounty_custody", label: "FIP-120 Pre-Mainnet Bug Bounty Bucket Custody (105K genesis)", v: supply?.pre_mainnet_bounty_custody ?? breakdown.preMainnetBountyCustody.toString() },
                { k: "post_mainnet_bounty_custody", label: "FIP-120 Post-Mainnet Bug Bounty Bucket Custody (105K genesis + 94.5K/yr)", v: supply?.post_mainnet_bounty_custody ?? breakdown.postMainnetBountyCustody.toString() },
                { k: "sponsored_transactions_emitted", label: "DAO Pool 4: Sponsored Transactions Claimed On-Chain (2M cap, 20y)", v: snap?.sponsored_transactions_emitted ?? "0" },
                { k: "grexie_treasury_emitted", label: "Grexie Total Emitted On-Chain (10M cap: 8M Dev 10y + 2M Block-0 Pools)", v: snap?.grexie_treasury_emitted ?? "0" },
                { k: "liquidity_pool_custody", label: "FIP-119 Genesis Liquidity Pool Custody (500K cap, immediate)", v: supply?.liquidity_pool_custody ?? breakdown.liquidityPoolCustody.toString() },
                { k: "advisory_pool_custody", label: "Grexie Advisory Pool Custody (500K cap, 4y linear)", v: supply?.advisory_pool_custody ?? breakdown.advisoryPoolCustody.toString() },
                { k: "investor_pool_custody", label: "Grexie Investor Pool Custody (1M cap, 180d linear)", v: supply?.investor_pool_custody ?? breakdown.investorPoolCustody.toString() },
                { k: "validator_rewards_emitted", label: "Validator and Useful-Work Rewards (60M cap)", v: snap?.validator_rewards_emitted ?? "0" },
                { k: "validator_pending_liabilities", label: "Pending 168-Epoch Maturing Liabilities", v: snap?.validator_pending_liabilities ?? "0" },
                { k: "total_contract_custody", label: "Aggregate Active FIP-115 Custody", v: snap?.total_contract_custody ?? "0" },
                { k: "unspent_sponsor_budgets", label: "FIP-103 Unspent Paymaster Sponsor Budgets", v: supply?.unspent_sponsor_budgets ?? "0" },
                { k: "deferred_escrow_total", label: "FIP-117 Pending Deferred Execution Escrow", v: supply?.deferred_escrow_total ?? "0" },
                { k: "total_base_fee_burned", label: "Total Base Fees Burned (FIP-1559)", v: snap?.total_base_fee_burned ?? "0" },
                { k: "total_contract_burned", label: "Total Contract Custody Burned (FIP-115)", v: snap?.total_contract_burned ?? "0" },
                { k: "total_priority_tips_paid", label: "Cumulative Priority Tips (Supply-Neutral)", v: snap?.total_priority_tips_paid ?? "0" },
                { k: "genesis_initial_minted", label: "Genesis Prefunded Vesting Schedule Cap (40M total)", v: snap?.genesis_initial_minted ?? "0" },
              ].map((row) => (
                <tr key={row.k}>
                  <td>
                    <div className="font-medium text-[#111113] dark:text-[#F4F4F5]">{row.label}</div>
                    <div className="font-mono text-[11px] text-[#71717A]">{row.k}</div>
                  </td>
                  <td className="font-mono font-medium tabular-nums">
                    {formatUnits(row.v, 18, 4)} FORT
                  </td>
                  <td className="text-right font-mono text-[11.5px] tabular-nums text-[#71717A]">
                    {row.v}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
