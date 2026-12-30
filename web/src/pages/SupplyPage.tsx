import React, { useEffect, useState } from "react";
import { CheckCircle2, XCircle } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { BlockHeaderJson, CommitteeResponse, SupplyResponse } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { formatUnits } from "../codec/fip4";
import {
  computeBlockHeaderHash,
  computeVestedSupplyBreakdown,
  MAX_SUPPLY_CAP,
  selectCommitteeForFinality,
  verifyFinalityCertificateClientSide,
  verifySupplySnapshotClientSide,
  type FinalityVerificationResult,
  type SupplyVerificationResult,
} from "../crypto/verify";

export const SupplyPage: React.FC = () => {
  const { chainId, network, supply: ctxSupply, wsState } = useApp();
  const [supply, setSupply] = useState<SupplyResponse | null>(ctxSupply);
  const [committee, setCommittee] = useState<CommitteeResponse | null>(null);
  const [certHeader, setCertHeader] = useState<BlockHeaderJson | null>(null);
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
              supplyRoot: matchingHeader ? sv.computedSupplyRoot : undefined,
              ...committeeOpts,
            }
          )
        );
      } catch (err) {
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

  // Fetch the certified block header matching `supply.finality_certificate.height` so we can
  // cryptographically bind `computedSupplyRoot == header.supply_root` -> `computeBlockHeaderHash(header) == cert.block_hash`!
  const certHeight = supply?.finality_certificate?.height ?? 0;
  useEffect(() => {
    if (!certHeight || certHeight <= 0) {
      setCertHeader(null);
      return;
    }
    let active = true;
    fortscanApi
      .getBlock(chainId, certHeight, false)
      .then((blk) => {
        if (active && blk?.header) setCertHeader(blk.header);
      })
      .catch(() => {
        if (active) setCertHeader(null);
      });
    return () => {
      active = false;
    };
  }, [chainId, certHeight]);

  useEffect(() => {
    if (!ctxSupply) return;
    setSupply(ctxSupply);
    setLoading(false);
    evaluateSupply(ctxSupply, committee, certHeader);
  }, [ctxSupply, committee, certHeader, network.trustedValidators, network.genesisHash]);

  useEffect(() => {
    if (ctxSupply || wsState === "live") return;
    let active = true;
    const load = async () => {
      setLoading(true);
      try {
        const res = await fortscanApi.getSupply(chainId);
        if (active) {
          setSupply(res);
          evaluateSupply(res, committee, certHeader);
        }
      } catch {
        // retain ctxSupply if present
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId, ctxSupply, wsState, committee, certHeader, network.trustedValidators, network.genesisHash]);

  const snap = supply?.snapshot;
  const breakdown = computeVestedSupplyBreakdown(snap);
  const pending = BigInt(snap?.validator_pending_liabilities || "0");

  const circulatingPct = Math.min(
    100,
    Number((breakdown.circulatingVested * 10_000n) / MAX_SUPPLY_CAP) / 100
  );
  const lockedPct = Math.min(
    100 - circulatingPct,
    Number((breakdown.lockedUnvested * 10_000n) / MAX_SUPPLY_CAP) / 100
  );
  const pendingPct = Math.min(
    100 - circulatingPct - lockedPct,
    Number((pending * 10_000n) / MAX_SUPPLY_CAP) / 100
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-baseline justify-between gap-3 border-b border-[#E5E5E0] pb-4 dark:border-[#262932]">
        <div>
          <h1 className="text-[22px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
            FIP-104 Certified Supply
          </h1>
          <p className="mt-1 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            Vested circulating supply verified against the consensus header supply root. Unvested genesis vesting balances are tracked separately.
          </p>
        </div>
        <span className="font-mono text-[12px] text-[#71717A]">
          {verifyResult?.schemaVersion ?? "fort:supply:v2:"} (100M hard cap)
        </span>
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
            <div className="fs-label">30% Fortitude Grants DAO (FIP-116)</div>
            <div className="mt-1 font-mono text-[15px] font-semibold">30,000,000 FORT</div>
            <div className="mt-0.5 text-[12px] text-[#71717A]">
              4 ring-fenced 20-year linear pools (15M / 6M / 7M / 2M)
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">10% Grexie Development Treasury</div>
            <div className="mt-1 font-mono text-[15px] font-semibold">10,000,000 FORT</div>
            <div className="mt-0.5 text-[12px] text-[#71717A]">
              1 immutable 10-year linear vesting contract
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
          </div>
          <div className="text-right">
            <div className="fs-label">Time-Locked Vesting (Unvested)</div>
            <div className="mt-1 font-mono text-[15px] font-semibold tabular-nums text-[#52525B] dark:text-[#A1A1AA]">
              {snap ? `${formatUnits(breakdown.lockedUnvested, 18, 2)} FORT` : "-"}
            </div>
          </div>
        </div>

        <div className="h-3 w-full overflow-hidden rounded-full bg-[#ECECE7] dark:bg-[#22252E]">
          <div className="flex h-full">
            <div
              className="bg-[#111113] transition-all dark:bg-[#F4F4F5]"
              style={{ width: `${Math.max(circulatingPct, snap ? 0.5 : 0)}%` }}
              title="Vested circulating supply"
            />
            <div
              className="bg-[#A1A1AA] transition-all dark:bg-[#52525B]"
              style={{ width: `${lockedPct}%` }}
              title="Unvested time-locked vesting schedule"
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
            Vested circulating ({circulatingPct.toFixed(2)}%)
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
            Unminted rewards pool ({Math.max(0, 100 - circulatingPct - lockedPct - pendingPct).toFixed(2)}%)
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
              const fullyVerified = rootAndHeaderOk && Boolean(certResult?.valid);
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
                { k: "locked_unvested_derived", label: "Time-Locked Unvested Genesis Principal", v: breakdown.lockedUnvested.toString() },
                { k: "ecosystem_grants_emitted", label: "DAO Pool 1: Ecosystem Development Vested (15M cap, 20y)", v: snap?.ecosystem_grants_emitted ?? "0" },
                { k: "community_adoption_emitted", label: "DAO Pool 2: Community Adoption Vested (6M cap, 20y)", v: snap?.community_adoption_emitted ?? "0" },
                { k: "security_research_emitted", label: "DAO Pool 3: Security and Research Vested (7M cap, 20y)", v: snap?.security_research_emitted ?? "0" },
                { k: "sponsored_transactions_emitted", label: "DAO Pool 4: Sponsored Transactions Vested (2M cap, 20y)", v: snap?.sponsored_transactions_emitted ?? "0" },
                { k: "grexie_treasury_emitted", label: "Grexie Development Treasury Vested (10M cap, 10y)", v: snap?.grexie_treasury_emitted ?? "0" },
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
