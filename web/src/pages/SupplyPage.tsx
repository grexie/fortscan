import React, { useEffect, useState } from "react";
import { CheckCircle2, XCircle } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { SupplyResponse } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge } from "../components/PrivacyBadge";
import { formatUnits } from "../codec/fip4";
import {
  MAX_SUPPLY_CAP,
  verifySupplySnapshotClientSide,
  type SupplyVerificationResult,
} from "../crypto/verify";

export const SupplyPage: React.FC = () => {
  const { chainId, supply: ctxSupply, wsState } = useApp();
  const [supply, setSupply] = useState<SupplyResponse | null>(ctxSupply);
  const [verifyResult, setVerifyResult] = useState<SupplyVerificationResult | null>(() =>
    ctxSupply
      ? verifySupplySnapshotClientSide(
          ctxSupply.snapshot,
          ctxSupply.chain_id,
          ctxSupply.supply_root,
          ctxSupply.header_supply_root
        )
      : null
  );
  const [loading, setLoading] = useState(!ctxSupply);

  // React immediately to live WebSocket supply updates from AppContext
  useEffect(() => {
    if (!ctxSupply) return;
    setSupply(ctxSupply);
    setLoading(false);
    setVerifyResult(
      verifySupplySnapshotClientSide(
        ctxSupply.snapshot,
        ctxSupply.chain_id,
        ctxSupply.supply_root,
        ctxSupply.header_supply_root
      )
    );
  }, [ctxSupply]);

  // Only perform a one-shot HTTP fallback if WebSocket isn't live and no supply snapshot exists yet
  useEffect(() => {
    if (ctxSupply || wsState === "live") return;
    let active = true;
    const load = async () => {
      setLoading(true);
      try {
        const res = await fortscanApi.getSupply(chainId);
        if (active) {
          setSupply(res);
          setVerifyResult(
            verifySupplySnapshotClientSide(
              res.snapshot,
              res.chain_id,
              res.supply_root,
              res.header_supply_root
            )
          );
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
  }, [chainId, ctxSupply, wsState]);

  const snap = supply?.snapshot;
  const totalEmitted = BigInt(snap?.total_emitted || "0");
  const pending = BigInt(snap?.validator_pending_liabilities || "0");
  const totalBurns =
    BigInt(snap?.total_base_fee_burned || "0") + BigInt(snap?.total_contract_burned || "0");
  const issuedPct = Math.min(100, Number((totalEmitted * 10_000n) / MAX_SUPPLY_CAP) / 100);
  const pendingPct = Math.min(100 - issuedPct, Number((pending * 10_000n) / MAX_SUPPLY_CAP) / 100);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E7EB] pb-3.5 dark:border-[#20242C]">
        <div className="flex items-center gap-2.5">
          <h1 className="text-[19px] font-semibold tracking-tight text-[#111827] dark:text-white">
            FIP-104 Certified Supply
          </h1>
          <PrivacyBadge kind="certified" label="100M Hard Cap" />
        </div>
        <span className="font-mono text-[12px] text-[#6C757D]">
          {verifyResult?.schemaVersion ?? "fort:supply:v1 / v2"} · FIP-100 / FIP-101 / FIP-116
        </span>
      </div>

      {/* 3-Allocation Monetary Policy Strip (FIP-100 / FIP-116) */}
      <div className="fs-card overflow-hidden">
        <div className="grid grid-cols-1 divide-y divide-[#ECEEF1] md:grid-cols-3 md:divide-x md:divide-y-0 dark:divide-[#20242C]">
          <div className="p-4">
            <div className="fs-label">60% Permissionless Rewards</div>
            <div className="mt-1 font-mono text-[15px] font-semibold">60,000,000 FORT</div>
            <div className="mt-0.5 text-[11.5px] text-[#6C757D]">
              Unminted at genesis · Earned via 5 useful-work pillars
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">30% Fortitude Grants DAO (FIP-116)</div>
            <div className="mt-1 font-mono text-[15px] font-semibold">30,000,000 FORT</div>
            <div className="mt-0.5 text-[11.5px] text-[#6C757D]">
              4 ring-fenced 20y linear pools (15M / 5M / 5M / 5M)
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">10% Grexie Development Treasury</div>
            <div className="mt-1 font-mono text-[15px] font-semibold">10,000,000 FORT</div>
            <div className="mt-0.5 text-[11.5px] text-[#6C757D]">
              1 immutable 10-year linear vesting contract
            </div>
          </div>
        </div>
      </div>

      {/* 100M Supply Bar */}
      <div className="fs-card p-5 space-y-3.5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <div className="fs-label">Issued Net of Burns</div>
            <div className="mt-1 font-mono text-[20px] font-semibold tabular-nums text-[#111827] dark:text-white">
              {snap ? `${formatUnits(snap.issued_net_of_burns, 18, 4)} FORT` : loading ? "Loading…" : "0 FORT"}
              <span className="ml-2 text-[13px] font-normal text-[#6C757D]">
                / 100,000,000 FORT
              </span>
            </div>
          </div>
          <span className="fs-pill-certified font-mono">
            {supply?.certified ? "Header Certified" : supply?.status || "FIP-104"}
          </span>
        </div>

        <div className="h-3 w-full overflow-hidden rounded-full bg-[#ECEEF1] dark:bg-[#20242C]">
          <div className="flex h-full">
            <div
              className="bg-[#0784C3] transition-all dark:bg-[#58A6FF]"
              style={{ width: `${Math.max(issuedPct, snap ? 0.5 : 0)}%` }}
            />
            <div
              className="bg-[#198754] transition-all dark:bg-[#56D39A]"
              style={{ width: `${pendingPct}%` }}
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-5 text-[12px] text-[#6C757D] dark:text-[#8B949E]">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#0784C3] dark:bg-[#58A6FF]" />
            Emitted ({issuedPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#198754] dark:bg-[#56D39A]" />
            Pending 168-Epoch Maturity ({pendingPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#D1D5DB] dark:bg-[#2F3541]" />
            Unminted Headroom ({Math.max(0, 100 - issuedPct - pendingPct).toFixed(2)}%)
          </span>
        </div>
      </div>

      {/* In-Browser supply_root Check */}
      {verifyResult && (
        <div className="fs-card p-5 space-y-3.5 text-[12.5px]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-[#111827] dark:text-white">
              In-Browser <code>supply_root</code> Verification
            </div>
            <span
              className={
                verifyResult.invariantsPassed && verifyResult.matchesReportedRoot
                  ? "fs-pill-shielded"
                  : "rounded border border-[#F5C2C7] bg-[#F8D7DA] px-2 py-0.5 text-[11px] font-medium text-[#842029]"
              }
            >
              {verifyResult.invariantsPassed && verifyResult.matchesReportedRoot
                ? "All 5 Invariants + Root Verified"
                : "Verification Mismatch"}
            </span>
          </div>

          <div className="space-y-1.5 rounded-lg border border-[#E5E7EB] bg-[#F8F9FA] p-3 dark:border-[#242830] dark:bg-[#171A21]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[#6C757D]">Recomputed supply_root:</span>
              <HashText value={verifyResult.computedSupplyRoot} full />
            </div>
            {supply?.header_supply_root && (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[#6C757D]">BlockHeader supply_root:</span>
                <HashText value={supply.header_supply_root} full />
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {verifyResult.checks.map((c) => (
              <div
                key={c.label}
                className="flex items-start gap-2 rounded-md border border-[#E5E7EB] p-2.5 dark:border-[#242830]"
              >
                {c.passed ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#198754] dark:text-[#56D39A]" />
                ) : (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#DC2626]" />
                )}
                <div>
                  <div className="font-medium text-[#111827] dark:text-white">{c.label}</div>
                  <div className="text-[11.5px] text-[#6C757D] dark:text-[#8B949E]">{c.detail}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Counter Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111827] dark:text-white">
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
                { k: "genesis_initial_minted", label: "Genesis Vesting Principal (40M Cap · 5 Contracts)", v: snap?.genesis_initial_minted ?? "0" },
                { k: "validator_rewards_emitted", label: "Validator & Useful-Work Rewards (60M Cap)", v: snap?.validator_rewards_emitted ?? "0" },
                { k: "validator_pending_liabilities", label: "Pending 168-Epoch Maturing Liabilities", v: snap?.validator_pending_liabilities ?? "0" },
                { k: "grexie_treasury_emitted", label: "FIP-101 Grexie Development Treasury (10M Cap · 10y)", v: snap?.grexie_treasury_emitted ?? "0" },
                { k: "ecosystem_grants_emitted", label: "FIP-116 DAO Pool 1: Ecosystem Development (15M Cap · 20y)", v: snap?.ecosystem_grants_emitted ?? "0" },
                { k: "community_adoption_emitted", label: "FIP-116 DAO Pool 2: Community Adoption (5M Cap · 20y)", v: snap?.community_adoption_emitted ?? "0" },
                { k: "security_research_emitted", label: "FIP-116 DAO Pool 3: Security & Research (5M Cap · 20y)", v: snap?.security_research_emitted ?? "0" },
                { k: "sponsored_transactions_emitted", label: "FIP-116 DAO Pool 4: FIP-103 Sponsored Transactions (5M Cap · 20y)", v: snap?.sponsored_transactions_emitted ?? "0" },
                { k: "total_base_fee_burned", label: "Total Base Fees Burned (FIP-1559)", v: snap?.total_base_fee_burned ?? "0" },
                { k: "total_contract_burned", label: "Total Contract Custody Burned (FIP-115)", v: snap?.total_contract_burned ?? "0" },
                { k: "total_contract_custody", label: "Aggregate Active FIP-115 Custody", v: snap?.total_contract_custody ?? "0" },
                { k: "total_priority_tips_paid", label: "Cumulative Priority Tips (Supply-Neutral)", v: snap?.total_priority_tips_paid ?? "0" },
                { k: "total_emitted", label: "Total Emitted", v: snap?.total_emitted ?? "0" },
                { k: "issued_net_of_burns", label: "Issued Net of Burns", v: snap?.issued_net_of_burns ?? "0" },
                { k: "total_burns_derived", label: "Combined Protocol + Contract Burns", v: totalBurns.toString() },
              ].map((row) => (
                <tr key={row.k}>
                  <td>
                    <div className="font-medium text-[#111827] dark:text-white">{row.label}</div>
                    <div className="font-mono text-[11px] text-[#6C757D]">{row.k}</div>
                  </td>
                  <td className="font-mono font-medium tabular-nums">
                    {formatUnits(row.v, 18, 6)} FORT
                  </td>
                  <td className="text-right font-mono text-[12px] tabular-nums text-[#6C757D] dark:text-[#8B949E]">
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
