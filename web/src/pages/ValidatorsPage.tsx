import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2, Cpu, Database, HardDrive, ShieldCheck } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { CommitteeResponse, ValidatorsResponse } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge } from "../components/PrivacyBadge";
import { formatUnits } from "../codec/fip4";

export const ValidatorsPage: React.FC = () => {
  const { chainId, network, status } = useApp();
  const [validators, setValidators] = useState<ValidatorsResponse | null>(null);
  const [committee, setCommittee] = useState<CommitteeResponse | null>(null);
  const [storageNet, setStorageNet] = useState<Record<string, any> | null>(null);
  const [proverNet, setProverNet] = useState<Record<string, any> | null>(null);
  const [archiveSegs, setArchiveSegs] = useState<Record<string, any> | null>(null);
  const [certCount, setCertCount] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      const [vRes, cRes, fRes, sRes, pRes, aRes] = await Promise.allSettled([
        fortscanApi.getValidators(chainId),
        fortscanApi.getCommittee(chainId),
        fortscanApi.getFinalityList(chainId, 0, 20),
        fortscanApi.getStorageNetworkStatus(chainId),
        fortscanApi.getProverStatus(chainId),
        fortscanApi.getArchiveSegments(chainId),
      ]);
      if (!active) return;
      if (vRes.status === "fulfilled") setValidators(vRes.value);
      if (cRes.status === "fulfilled") setCommittee(cRes.value);
      if (fRes.status === "fulfilled") setCertCount(fRes.value.count);
      if (sRes.status === "fulfilled") setStorageNet(sRes.value);
      if (pRes.status === "fulfilled") setProverNet(pRes.value);
      if (aRes.status === "fulfilled") setArchiveSegs(aRes.value);
      setLoading(false);
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId]);

  const activeSet = new Set(
    (validators?.active_validators || network.trustedValidators).map((v) => v.toLowerCase())
  );
  const excludedSet = new Set((validators?.excluded_validators || []).map((v) => v.toLowerCase()));
  const latestSignerSet = new Set(
    (validators?.latest_finality_signers || []).map((s) => s.validator.toLowerCase())
  );

  const roster =
    validators?.trusted_validators?.map((v) => v.address) || [...network.trustedValidators];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="flex items-center gap-2 text-xl font-bold text-slate-900 dark:text-white">
              <ShieldCheck className="h-5 w-5 text-indigo-500" />
              BFT Validators & Five-Pillar Telemetry
            </h1>
            <PrivacyBadge kind="certified" />
          </div>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Post-quantum ML-DSA-65 Chained HotStuff BFT consensus committee, weighted quorum,
            PoRep/PoSt storage, archive shards & Proof Network telemetry.
          </p>
        </div>
        <Link to="/supply" className="fs-btn-secondary">
          FIP-104 Supply Dashboard →
        </Link>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="fs-card p-4">
          <div className="fs-label">Consensus Mode</div>
          <div className="mt-1.5 font-mono text-lg font-bold text-slate-900 dark:text-white">
            {(validators?.consensus_mode || "bft").toUpperCase()} · V{status?.protocol_version ?? 14}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Quorum {validators?.quorum_threshold ?? network.quorumThreshold} of {roster.length}
          </div>
        </div>
        <div className="fs-card p-4">
          <div className="fs-label">Finality Certificates</div>
          <div className="mt-1.5 font-mono text-lg font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
            {(certCount ?? status?.certificates_count ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            certificates_complete:{" "}
            <strong>{status?.certificates_complete ? "true" : "checking"}</strong>
          </div>
        </div>
        <div className="fs-card p-4">
          <div className="fs-label">BFT Round & View Changes</div>
          <div className="mt-1.5 font-mono text-lg font-bold tabular-nums text-slate-900 dark:text-white">
            R{status?.bft_round ?? 0} · {status?.bft_view_changes ?? 0} VC
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Epoch #{committee?.epoch ?? 0} · Max {committee?.max_seats ?? 32} seats
          </div>
        </div>
        <div className="fs-card p-4">
          <div className="fs-label">Next Scheduled Proposer</div>
          <div className="mt-1.5 font-mono text-xs font-semibold text-brand-600 dark:text-brand-400">
            {committee?.next_proposer || status?.current_leader ? (
              <HashText
                value={committee?.next_proposer || status?.current_leader || ""}
                start={12}
                end={6}
              />
            ) : (
              "—"
            )}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">Deterministic round-robin / weighted</div>
        </div>
      </div>

      {/* Active Validator Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-sm font-bold text-slate-900 dark:text-white">
            Active BFT Committee ({roster.length} Validators)
          </h2>
          {committee?.committee_root && (
            <span className="text-[11px] text-slate-500">
              committee_root: <HashText value={`0x${committee.committee_root}`} start={8} end={6} />
            </span>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">#</th>
                <th className="px-4 py-3">Validator Address (ML-DSA-65)</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Weight Share</th>
                <th className="px-4 py-3">Latest Cert Attestation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {roster.map((addr, i) => {
                const lower = addr.toLowerCase();
                const isExcluded = excludedSet.has(lower);
                const isActive = activeSet.has(lower) && !isExcluded;
                const signedLatest = latestSignerSet.has(lower);
                const seat = committee?.seats?.find((s) => s.validator.toLowerCase() === lower);
                const pct = seat
                  ? (seat.weight_bps / 100).toFixed(2)
                  : (100 / Math.max(1, roster.length)).toFixed(2);
                return (
                  <tr key={addr} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono text-slate-400">{i + 1}</td>
                    <td className="px-4 py-3">
                      <HashText value={addr} full />
                    </td>
                    <td className="px-4 py-3">
                      {isExcluded ? (
                        <span className="rounded-md bg-rose-50 px-2 py-0.5 text-[11px] font-semibold text-rose-700 dark:bg-rose-500/15 dark:text-rose-300">
                          Excluded (Equivocation)
                        </span>
                      ) : isActive ? (
                        <span className="fs-pill-shielded">Active Committee</span>
                      ) : (
                        <span className="fs-pill-muted">Standby</span>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums">{pct}%</td>
                    <td className="px-4 py-3">
                      {signedLatest ? (
                        <span className="inline-flex items-center gap-1 font-semibold text-emerald-600 dark:text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" /> Signed #{validators?.latest_finality_height?.toLocaleString()}
                        </span>
                      ) : (
                        <span className="text-slate-400">{loading ? "Checking…" : "Pinned Roster"}</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Useful-Work Pillars: Proof Network, PoRep/PoSt Storage, Archive Manifest */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="fs-card p-5 text-xs">
          <div className="flex items-center gap-2 font-bold text-slate-900 dark:text-white">
            <Cpu className="h-4 w-4 text-brand-500" />
            Permissionless Proof Network (20%)
          </div>
          <dl className="mt-3 space-y-2">
            <div className="flex justify-between">
              <dt className="text-slate-500">Total Batch Seals Verified</dt>
              <dd className="font-mono font-semibold">{proverNet?.total_seals_verified ?? 0}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">Total Proof Weight</dt>
              <dd className="font-mono font-semibold">
                {proverNet?.total_proof_weight_verified ?? 0}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">Escrow Balance</dt>
              <dd className="font-mono font-semibold">
                {formatUnits(proverNet?.escrow_balance ?? 0, 18, 4)} FORT
              </dd>
            </div>
          </dl>
        </div>

        <div className="fs-card p-5 text-xs">
          <div className="flex items-center gap-2 font-bold text-slate-900 dark:text-white">
            <HardDrive className="h-4 w-4 text-emerald-500" />
            PoRep / PoSt Storage (30%)
          </div>
          <dl className="mt-3 space-y-2">
            <div className="flex justify-between">
              <dt className="text-slate-500">Active Sectors</dt>
              <dd className="font-mono font-semibold">{storageNet?.active_sectors ?? 0}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">Storage Providers</dt>
              <dd className="font-mono font-semibold">{storageNet?.providers ?? 0}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">Beacon Epoch</dt>
              <dd className="font-mono font-semibold">#{storageNet?.beacon_epoch ?? 0}</dd>
            </div>
          </dl>
        </div>

        <div className="fs-card p-5 text-xs">
          <div className="flex items-center gap-2 font-bold text-slate-900 dark:text-white">
            <Database className="h-4 w-4 text-indigo-500" />
            Archive 6-of-10 & PoR Audits (35%)
          </div>
          <dl className="mt-3 space-y-2">
            <div className="flex justify-between">
              <dt className="text-slate-500">Packaged Segments</dt>
              <dd className="font-mono font-semibold">{archiveSegs?.segment_count ?? 0}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">Highest Packaged Height</dt>
              <dd className="font-mono font-semibold">
                #{(archiveSegs?.highest_packaged_height ?? 0).toLocaleString()}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">PoR Passed / Failed</dt>
              <dd className="font-mono font-semibold">
                {archiveSegs?.por_passed_audits ?? 0} / {archiveSegs?.por_failed_audits ?? 0}
              </dd>
            </div>
          </dl>
        </div>
      </div>
    </div>
  );
};
