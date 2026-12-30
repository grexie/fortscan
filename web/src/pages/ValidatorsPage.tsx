import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2 } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { CommitteeResponse, ValidatorsResponse } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge } from "../components/PrivacyBadge";
import { formatUnits } from "../codec/fip4";

export const ValidatorsPage: React.FC = () => {
  const { chainId, network, netPath, status } = useApp();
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
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div className="flex items-center gap-2.5">
          <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
            Validators &amp; Consensus
          </h1>
          <PrivacyBadge kind="certified" />
        </div>
        <Link to={netPath("/supply")} className="fs-btn-secondary">
          FIP-104 Supply →
        </Link>
      </div>

      {/* Unified 4-cell Metrics Bar */}
      <div className="fs-card overflow-hidden">
        <div className="grid grid-cols-2 divide-y divide-[#E5E5E0] lg:grid-cols-4 lg:divide-x lg:divide-y-0 dark:divide-[#20242C]">
          <div className="p-4">
            <div className="fs-label">Consensus Mode</div>
            <div className="mt-1 font-mono text-[15px] font-semibold">
              {(validators?.consensus_mode || "bft").toUpperCase()}, V{status?.protocol_version ?? 16}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#71717A]">
              Quorum {validators?.quorum_threshold ?? network.quorumThreshold} of {roster.length}
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">Finality Certificates</div>
            <div className="mt-1 font-mono text-[15px] font-semibold tabular-nums">
              {(certCount ?? status?.certificates_count ?? 0).toLocaleString()}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#71717A]">
              Complete: {status?.certificates_complete ? "true" : "checking"}
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">BFT Round / View Changes</div>
            <div className="mt-1 font-mono text-[15px] font-semibold tabular-nums">
              R{status?.bft_round ?? 0}, {status?.bft_view_changes ?? 0} VC
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#71717A]">
              Epoch #{committee?.epoch ?? 0}, Max {committee?.max_seats ?? 32} seats
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">Next Proposer</div>
            <div className="mt-1 text-[12.5px]">
              {committee?.next_proposer || status?.current_leader ? (
                <HashText
                  value={committee?.next_proposer || status?.current_leader || ""}
                  start={10}
                  end={6}
                />
              ) : (
                <span className="text-[#9CA3AF]">—</span>
              )}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#71717A]">ML-DSA-65 weighted</div>
          </div>
        </div>
      </div>

      {/* Validator Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header flex-wrap gap-2">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Active BFT Committee ({roster.length})
          </h2>
          {committee?.committee_root && (
            <span className="text-[12px] text-[#71717A]">
              committee_root: <HashText value={`0x${committee.committee_root}`} start={8} end={6} />
            </span>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Validator Address (ML-DSA-65)</th>
                <th>Status</th>
                <th>Weight</th>
                <th>Latest Attestation</th>
              </tr>
            </thead>
            <tbody>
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
                  <tr key={addr}>
                    <td className="font-mono text-[#71717A]">{i + 1}</td>
                    <td>
                      <HashText value={addr} full />
                    </td>
                    <td>
                      {isExcluded ? (
                        <span className="rounded border border-[#F5C2C7] bg-[#F8D7DA] px-2 py-0.5 text-[11px] font-medium text-[#842029]">
                          Excluded
                        </span>
                      ) : isActive ? (
                        <span className="fs-pill-shielded">Active</span>
                      ) : (
                        <span className="fs-pill-muted">Standby</span>
                      )}
                    </td>
                    <td className="font-mono tabular-nums">{pct}%</td>
                    <td>
                      {signedLatest ? (
                        <span className="inline-flex items-center gap-1 text-[12px] font-medium text-[#198754] dark:text-[#56D39A]">
                          <CheckCircle2 className="h-3.5 w-3.5" /> #
                          {validators?.latest_finality_height?.toLocaleString()}
                        </span>
                      ) : (
                        <span className="text-[12px] text-[#71717A]">
                          {loading ? "Checking…" : "Pinned Roster"}
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Useful-Work Pillars */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="fs-card p-4 text-[12.5px]">
          <div className="font-semibold text-[#111113] dark:text-white">
            Proof Network (20% Weight)
          </div>
          <dl className="mt-3 space-y-2 border-t border-[#F0F1F3] pt-2.5 dark:border-[#1E222A]">
            <div className="flex justify-between">
              <dt className="text-[#71717A]">Batch Seals Verified</dt>
              <dd className="font-mono font-medium">{proverNet?.total_seals_verified ?? 0}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[#71717A]">Total Proof Weight</dt>
              <dd className="font-mono font-medium">
                {proverNet?.total_proof_weight_verified ?? 0}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[#71717A]">Escrow Balance</dt>
              <dd className="font-mono font-medium">
                {formatUnits(proverNet?.escrow_balance ?? 0, 18, 4)} FORT
              </dd>
            </div>
          </dl>
        </div>

        <div className="fs-card p-4 text-[12.5px]">
          <div className="font-semibold text-[#111113] dark:text-white">
            PoRep / PoSt Storage (30% Weight)
          </div>
          <dl className="mt-3 space-y-2 border-t border-[#F0F1F3] pt-2.5 dark:border-[#1E222A]">
            <div className="flex justify-between">
              <dt className="text-[#71717A]">Active Sectors</dt>
              <dd className="font-mono font-medium">{storageNet?.active_sectors ?? 0}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[#71717A]">Storage Providers</dt>
              <dd className="font-mono font-medium">{storageNet?.providers ?? 0}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[#71717A]">Beacon Epoch</dt>
              <dd className="font-mono font-medium">#{storageNet?.beacon_epoch ?? 0}</dd>
            </div>
          </dl>
        </div>

        <div className="fs-card p-4 text-[12.5px]">
          <div className="font-semibold text-[#111113] dark:text-white">
            Archive 6-of-10 &amp; PoR (35% Weight)
          </div>
          <dl className="mt-3 space-y-2 border-t border-[#F0F1F3] pt-2.5 dark:border-[#1E222A]">
            <div className="flex justify-between">
              <dt className="text-[#71717A]">Packaged Segments</dt>
              <dd className="font-mono font-medium">{archiveSegs?.segment_count ?? 0}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[#71717A]">Highest Packaged Height</dt>
              <dd className="font-mono font-medium">
                #{(archiveSegs?.highest_packaged_height ?? 0).toLocaleString()}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[#71717A]">PoR Passed / Failed</dt>
              <dd className="font-mono font-medium">
                {archiveSegs?.por_passed_audits ?? 0} / {archiveSegs?.por_failed_audits ?? 0}
              </dd>
            </div>
          </dl>
        </div>
      </div>
    </div>
  );
};
