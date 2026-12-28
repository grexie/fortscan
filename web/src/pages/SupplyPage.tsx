import React, { useEffect, useState } from "react";
import { CheckCircle2, Coins, ShieldCheck, XCircle } from "lucide-react";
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
  const { chainId, supply: ctxSupply } = useApp();
  const [supply, setSupply] = useState<SupplyResponse | null>(ctxSupply);
  const [verifyResult, setVerifyResult] = useState<SupplyVerificationResult | null>(null);
  const [loading, setLoading] = useState(!ctxSupply);

  useEffect(() => {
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
  }, [chainId]);

  const snap = supply?.snapshot;
  const totalEmitted = BigInt(snap?.total_emitted || "0");
  const pending = BigInt(snap?.validator_pending_liabilities || "0");
  const totalBurns =
    BigInt(snap?.total_base_fee_burned || "0") + BigInt(snap?.total_contract_burned || "0");
  const issuedPct = Math.min(100, Number((totalEmitted * 10_000n) / MAX_SUPPLY_CAP) / 100);
  const pendingPct = Math.min(
    100 - issuedPct,
    Number((pending * 10_000n) / MAX_SUPPLY_CAP) / 100
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="flex items-center gap-2 text-xl font-bold text-slate-900 dark:text-white">
              <Coins className="h-5 w-5 text-indigo-500" />
              FIP-104 Certified Supply Dashboard
            </h1>
            <PrivacyBadge kind="certified" label="100M HARD CAP" />
          </div>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Cryptographically verifiable aggregate monetary auditability without compromising
            shielded per-user privacy. Every block header commits to{" "}
            <code>supply_root = SHA3-256("fort:supply:v1:" || SupplySnapshot)</code>.
          </p>
        </div>
      </div>

      {/* 100M FORT Cap Visualization Bar */}
      <div className="fs-card p-5 space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <div className="fs-label">Lifetime Hard Supply Cap (FIP-100 / FIP-104)</div>
            <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
              {snap ? `${formatUnits(snap.issued_net_of_burns, 18, 4)} FORT` : loading ? "Loading…" : "0 FORT"}
              <span className="ml-2 text-sm font-normal text-slate-400">/ 100,000,000 FORT</span>
            </div>
          </div>
          <span className="fs-pill-certified font-mono">
            {supply?.certified ? "HEADER-CERTIFIED V11+" : supply?.status || "FIP-104 ACTIVE"}
          </span>
        </div>

        <div className="h-4 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
          <div className="flex h-full">
            <div
              className="bg-indigo-600 transition-all"
              style={{ width: `${Math.max(issuedPct, snap ? 0.5 : 0)}%` }}
              title={`Emitted: ${issuedPct.toFixed(2)}%`}
            />
            <div
              className="bg-emerald-500 transition-all"
              style={{ width: `${pendingPct}%` }}
              title={`Pending 168-epoch maturing liabilities: ${pendingPct.toFixed(2)}%`}
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-4 text-[11px] text-slate-500 dark:text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-indigo-600" />
            Emitted ({issuedPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" />
            Pending 168-Epoch Maturity ({pendingPct.toFixed(2)}%)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-slate-300 dark:bg-slate-700" />
            Unminted Headroom ({Math.max(0, 100 - issuedPct - pendingPct).toFixed(2)}%)
          </span>
        </div>
      </div>

      {/* In-Browser Cryptographic supply_root Verification Panel */}
      <div className="fs-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <ShieldCheck className="h-4 w-4 text-emerald-500" />
              In-Browser Cryptographic <code>supply_root</code> Verification
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Recomputes <code>SHA3-256("fort:supply:v1:" || 14 × u128_le)</code> locally in your
              browser and compares against <code>BlockHeader.supply_root</code>.
            </p>
          </div>
          {verifyResult && (
            <span
              className={
                verifyResult.invariantsPassed && verifyResult.matchesReportedRoot
                  ? "fs-pill-shielded"
                  : "rounded-md bg-rose-50 px-2.5 py-1 text-xs font-semibold text-rose-700"
              }
            >
              {verifyResult.invariantsPassed && verifyResult.matchesReportedRoot
                ? "ALL 5 INVARIANTS + ROOT VERIFIED"
                : "VERIFICATION MISMATCH"}
            </span>
          )}
        </div>

        {verifyResult && (
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-1 gap-2 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-900/50">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-slate-500">Client Recomputed supply_root:</span>
                <HashText value={verifyResult.computedSupplyRoot} full />
              </div>
              {supply?.header_supply_root && (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-slate-500">Finalized Header supply_root:</span>
                  <HashText value={supply.header_supply_root} full />
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {verifyResult.checks.map((c) => (
                <div
                  key={c.label}
                  className="flex items-start gap-2 rounded-lg border border-slate-200/80 p-3 dark:border-slate-800"
                >
                  {c.passed ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                  )}
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-white">{c.label}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">{c.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Exact u128 Counter Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-sm font-bold text-slate-900 dark:text-white">
            Canonical FIP-104 SupplySnapshot Counters (Exact 18-Decimal Base Units)
          </h2>
        </div>
        <div className="divide-y divide-slate-100 text-xs dark:divide-slate-800/80">
          {[
            { k: "genesis_initial_minted", label: "Genesis Vesting Principal (40M Cap)", v: snap?.genesis_initial_minted ?? "0" },
            { k: "validator_rewards_emitted", label: "Validator & Useful-Work Rewards Emitted (60M Cap)", v: snap?.validator_rewards_emitted ?? "0" },
            { k: "validator_pending_liabilities", label: "Pending 168-Epoch Maturing Liabilities", v: snap?.validator_pending_liabilities ?? "0" },
            { k: "ecosystem_grants_emitted", label: "FIP-101 Ecosystem Development Released (15M Cap)", v: snap?.ecosystem_grants_emitted ?? "0" },
            { k: "community_adoption_emitted", label: "FIP-101 Community Adoption Released (10M Cap)", v: snap?.community_adoption_emitted ?? "0" },
            { k: "grexie_treasury_emitted", label: "FIP-101 Grexie Development Released (10M Cap)", v: snap?.grexie_treasury_emitted ?? "0" },
            { k: "security_research_emitted", label: "FIP-101 Security & Research Released (5M Cap)", v: snap?.security_research_emitted ?? "0" },
            { k: "total_base_fee_burned", label: "Total Base Fees Permanently Burned (FIP-1559)", v: snap?.total_base_fee_burned ?? "0" },
            { k: "total_contract_burned", label: "Total Contract Custody Burned (FIP-115)", v: snap?.total_contract_burned ?? "0" },
            { k: "total_contract_custody", label: "Aggregate Active FIP-115 Contract Custody", v: snap?.total_contract_custody ?? "0" },
            { k: "total_priority_tips_paid", label: "Cumulative Priority Tips Paid (Supply-Neutral)", v: snap?.total_priority_tips_paid ?? "0" },
            { k: "total_emitted", label: "Total Emitted (Genesis + Validator Rewards)", v: snap?.total_emitted ?? "0" },
            { k: "issued_net_of_burns", label: "Issued Net of Burns", v: snap?.issued_net_of_burns ?? "0" },
            { k: "total_burns_derived", label: "Combined Protocol + Contract Burns", v: totalBurns.toString() },
          ].map((row) => (
            <div key={row.k} className="grid grid-cols-1 gap-1 px-5 py-3 sm:grid-cols-3">
              <div>
                <div className="font-semibold text-slate-800 dark:text-slate-100">{row.label}</div>
                <div className="font-mono text-[10px] text-slate-400">{row.k}</div>
              </div>
              <div className="font-mono font-bold tabular-nums text-slate-900 dark:text-white">
                {formatUnits(row.v, 18, 6)} FORT
              </div>
              <div className="font-mono text-[11px] tabular-nums text-slate-500 sm:text-right">
                {row.v} base
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
