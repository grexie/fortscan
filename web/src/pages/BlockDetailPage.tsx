import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { CheckCircle2, ChevronLeft, ChevronRight, ShieldCheck, XCircle } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { BlockRpc, CommitteeResponse } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge } from "../components/PrivacyBadge";
import { RelativeTime } from "../components/RelativeTime";
import { formatUnits, normalizeHex } from "../codec/fip4";
import {
  computeBlockHeaderHash,
  selectCommitteeForFinality,
  verifyFinalityCertificateClientSide,
  type FinalityCertificateJson,
  type FinalityVerificationResult,
} from "../crypto/verify";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";

type TabId = "overview" | "txs" | "finality" | "roots" | "json";

export const BlockDetailPage: React.FC = () => {
  const { heightOrHash = "" } = useParams();
  const { chainId, network, netPath } = useApp();
  const [tab, setTab] = useState<TabId>("overview");
  const [block, setBlock] = useState<BlockRpc | null>(null);
  const [cert, setCert] = useState<FinalityCertificateJson | null>(null);
  const [committee, setCommittee] = useState<CommitteeResponse | null>(null);
  const [verifyRes, setVerifyRes] = useState<FinalityVerificationResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      setError(null);
      setVerifyRes(null);
      try {
        const isHexHash = /^(0x)?[0-9a-fA-F]{64}$/.test(heightOrHash);
        const [blk, comm] = await Promise.all([
          isHexHash
            ? fortscanApi.getBlockByHash(chainId, heightOrHash)
            : fortscanApi.getBlock(chainId, heightOrHash, false),
          fortscanApi.getCommittee(chainId).catch(() => null),
        ]);
        if (!active) return;
        setBlock(blk);
        setCommittee(comm);
        try {
          const fc = await fortscanApi.getFinalityCertificate(chainId, blk.header.height);
          if (active) setCert(fc);
        } catch {
          if (active) setCert(null);
        }
      } catch (e) {
        console.error("[fortscan:block] getBlock failed", formatErrorLogMeta(e));
        if (active) setError(e instanceof Error ? e.message : "Block not found");
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId, heightOrHash]);

  const runClientVerify = () => {
    if (!cert || !block) return;
    setVerifying(true);
    try {
      const hdrHash = (() => {
        try {
          return computeBlockHeaderHash(block.header);
        } catch {
          return block.block_hash ? normalizeHex(block.block_hash, true) : undefined;
        }
      })();
      const committeeOpts = selectCommitteeForFinality(
        committee,
        network.trustedValidators,
        block.header.committee_root,
        network.trustedCommitteeRoots
      );
      const res = verifyFinalityCertificateClientSide(cert, chainId, network.trustedValidators, {
        height: block.header.height,
        blockHash: hdrHash,
        genesisHash: network.genesisHash || undefined,
        blockHeader: block.header,
        supplyRoot: block.header.supply_root
          ? normalizeHex(block.header.supply_root, true)
          : undefined,
        ...committeeOpts,
      });
      setVerifyRes(res);
    } finally {
      setVerifying(false);
    }
  };

  if (loading) {
    return (
      <div className="fs-card p-10 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
        Loading block {heightOrHash}…
      </div>
    );
  }

  if (error || !block) {
    return (
      <div className="fs-card p-8 text-center">
        <div className="text-[14px] font-semibold text-[#DC2626] dark:text-[#F87171]">
          Unable to load block {heightOrHash}
        </div>
        <p className="mt-1 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">{error}</p>
        <Link to={netPath("/blocks")} className="fs-btn-secondary mt-4 inline-flex">
          Back to Blocks
        </Link>
      </div>
    );
  }

  const h = block.header;
  const computedHash = (() => {
    try {
      return computeBlockHeaderHash(h);
    } catch {
      return block.block_hash ? normalizeHex(block.block_hash, true) : "";
    }
  })();

  const stateRoots: Array<{ label: string; key: string; value: string; since: string }> = [
    { label: "Unified State Root", key: "state_root", value: normalizeHex(h.state_root, true), since: "V1" },
    { label: "Accounts SMT Root", key: "accounts_root", value: normalizeHex(h.accounts_root, true), since: "V1" },
    { label: "Shielded Note Root", key: "note_root", value: normalizeHex(h.note_root, true), since: "V1" },
    { label: "Nullifier SMT Root", key: "nullifier_root", value: normalizeHex(h.nullifier_root, true), since: "V1" },
    { label: "Transactions Root", key: "txs_root", value: normalizeHex(h.txs_root, true), since: "V1" },
    { label: "Witness Separation Root", key: "witness_root", value: normalizeHex(h.witness_root, true), since: "V1" },
    { label: "Receipts Root", key: "receipts_root", value: normalizeHex(h.receipts_root, true), since: "V1" },
    { label: "Parent BFT QC Hash", key: "parent_qc_hash", value: normalizeHex(h.parent_qc_hash, true) || "—", since: "V10" },
    { label: "Equivocation Evidence Root", key: "evidence_root", value: normalizeHex(h.evidence_root, true) || "—", since: "V10" },
    { label: "Validator Committee Root", key: "committee_root", value: normalizeHex(h.committee_root, true) || "—", since: "V10" },
    { label: "FIP-104 Supply Root", key: "supply_root", value: normalizeHex(h.supply_root, true) || "—", since: "V11" },
    { label: "Proof Network Batch Seal Root", key: "batch_seal_root", value: normalizeHex(h.batch_seal_root, true) || "—", since: "V13" },
    { label: "PQ Randomness Beacon Root", key: "beacon_root", value: normalizeHex(h.beacon_root, true) || "—", since: "V13" },
    { label: "PoRep/PoSt Storage Root", key: "storage_root", value: normalizeHex(h.storage_root, true) || "—", since: "V13" },
    { label: "Archive Manifest Root (6-of-10)", key: "archive_manifest_root", value: normalizeHex(h.archive_manifest_root, true) || "—", since: "V13" },
  ];

  const tabs: Array<{ id: TabId; label: string; count?: number }> = [
    { id: "overview", label: "Overview" },
    { id: "txs", label: "Transactions", count: block.txs?.length ?? 0 },
    { id: "finality", label: "Finality Certificate", count: cert?.attestations?.length },
    { id: "roots", label: "State Roots", count: 15 },
    { id: "json", label: "Raw JSON" },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
            Block <span className="font-mono text-[#71717A] dark:text-[#8B949E]">#{h.height.toLocaleString()}</span>
          </h1>
          <PrivacyBadge
            kind={verifyRes?.valid ? "certified" : "scoped"}
            label={
              verifyRes?.valid
                ? verifyRes.quorumMode === "epoch-weighted"
                  ? "Verified Locally (Epoch-Weighted Quorum)"
                  : "Verified Locally (Pinned Roster)"
                : verifyRes && !verifyRes.valid
                  ? "Verification Failed"
                  : cert
                    ? "Certificate Retrieved (Unverified Locally)"
                    : `Protocol V${h.protocol_version}`
            }
          />
        </div>

        <div className="flex items-center gap-1.5">
          {h.height > 1 && (
            <Link to={netPath(`/block/${h.height - 1}`)} className="fs-btn-secondary">
              <ChevronLeft className="h-3.5 w-3.5" /> {(h.height - 1).toLocaleString()}
            </Link>
          )}
          <Link to={netPath(`/block/${h.height + 1}`)} className="fs-btn-secondary">
            {(h.height + 1).toLocaleString()} <ChevronRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      </div>

      {/* Pill Tabs */}
      <div className="flex flex-wrap items-center gap-1.5">
        {tabs.map((t) => {
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[12.5px] font-medium transition-colors ${
                active
                  ? "bg-[#4E2A9E] text-white dark:bg-[#4E2A9E]"
                  : "border border-[#E5E5E0] bg-white text-[#374151] hover:bg-[#F3F4F6] dark:border-[#242830] dark:bg-[#13151A] dark:text-[#C9D1D9] dark:hover:bg-[#1C2029]"
              }`}
            >
              {t.label}
              {t.count !== undefined && (
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] ${
                    active
                      ? "bg-white/20 text-white"
                      : "bg-[#F3F4F6] text-[#71717A] dark:bg-[#1F242E] dark:text-[#8B949E]"
                  }`}
                >
                  {t.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {tab === "overview" && (
        <div className="fs-card divide-y divide-[#F0F1F3] text-[13px] dark:divide-[#1E222A]">
          {[
            { label: "Block Height", val: <span className="font-mono font-semibold">{h.height.toLocaleString()}</span> },
            {
              label: "Status",
              val: (
                <PrivacyBadge
                  kind={verifyRes?.valid ? "certified" : "scoped"}
                  label={
                    verifyRes?.valid
                      ? "In-Browser Verified (ML-DSA-65 Quorum)"
                      : cert
                        ? "Node-Reported Finalized (Verify in Finality Tab)"
                        : "Included (No Certificate)"
                  }
                />
              ),
            },
            {
              label: "Timestamp",
              val: <RelativeTime timestampMs={h.timestamp_ms} withUtc className="tabular-nums" />,
            },
            {
              label: "Transactions",
              val: (
                <span>
                  <button type="button" onClick={() => setTab("txs")} className="fs-link font-medium">
                    {block.txs?.length ?? 0} transactions
                  </button>{" "}
                  in this block
                </span>
              ),
            },
            { label: "Block Hash", val: <HashText value={computedHash} full /> },
            {
              label: "Parent Hash",
              val: (
                <HashText
                  value={normalizeHex(h.parent_hash, true)}
                  to={h.height > 1 ? `/block/${h.height - 1}` : undefined}
                  full
                />
              ),
            },
            { label: "Proposer (ML-DSA-65)", val: <HashText value={h.proposer} full /> },
            {
              label: "BFT Round & Protocol",
              val: `Round ${h.round ?? 0}, Protocol V${h.protocol_version}, Chain ${h.chain_id}`,
            },
            {
              label: "Base Fee Burned",
              val: <span className="font-mono">{formatUnits(h.base_fee_burned ?? 0, 18, 9)} FORT</span>,
            },
            {
              label: "Priority Tips",
              val: <span className="font-mono">{formatUnits(h.priority_tips ?? 0, 18, 9)} FORT</span>,
            },
            {
              label: "Finality Attestations",
              val: cert ? (
                <span className="inline-flex items-center gap-1.5 text-[#198754] dark:text-[#56D39A]">
                  <CheckCircle2 className="h-4 w-4" />
                  {cert.attestations.length} ML-DSA-65 validator signatures
                </span>
              ) : (
                <span className="text-[#71717A]">Not available</span>
              ),
            },
          ].map((row) => (
            <div key={row.label} className="grid grid-cols-1 gap-1 px-4 py-3 md:grid-cols-12">
              <div className="text-[#71717A] md:col-span-3 dark:text-[#8B949E]">{row.label}:</div>
              <div className="md:col-span-9 text-[#111113] dark:text-[#EAECEF]">{row.val}</div>
            </div>
          ))}
        </div>
      )}

      {tab === "txs" && (
        <div className="fs-card overflow-hidden">
          {!block.txs?.length ? (
            <div className="px-4 py-10 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
              Empty consensus block (0 transactions).
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="fs-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Txn Hash</th>
                    <th>Kind</th>
                    <th>Target / Scope</th>
                    <th>Fuel</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {block.txs.map((tx, idx) => {
                    const rcpt = block.receipts?.[idx];
                    const txHash = rcpt ? normalizeHex(rcpt.tx_hash, false) : "";
                    const shieldedBody = "Shielded" in tx.kind ? tx.kind.Shielded : null;
                    const target = shieldedBody
                      ? shieldedBody.target_contract ?? rcpt?.deployed_contract
                      : undefined;
                    return (
                      <tr key={txHash || idx}>
                        <td className="font-mono text-[#71717A]">{idx}</td>
                        <td>
                          <HashText value={`0x${txHash}`} to={`/tx/${txHash}`} />
                        </td>
                        <td>
                          {shieldedBody ? (
                            <span className="fs-pill-shielded">
                              {target ? "Shielded Contract" : "Shielded Transfer"}
                            </span>
                          ) : (
                            <span className="fs-pill-muted">System / Public</span>
                          )}
                        </td>
                        <td>
                          {target ? (
                            <HashText value={target} to={`/contract/${target}`} />
                          ) : (
                            <span className="text-[#71717A]">Shielded Note Pool</span>
                          )}
                        </td>
                        <td className="font-mono tabular-nums">
                          {(rcpt?.fuel_consumed ?? 0).toLocaleString()}
                        </td>
                        <td>
                          {rcpt?.success ? (
                            <span className="text-[12px] font-medium text-[#198754] dark:text-[#56D39A]">
                              Success
                            </span>
                          ) : (
                            <span className="text-[12px] font-medium text-[#DC2626] dark:text-[#F87171]">
                              {rcpt?.status || "Failed"}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "finality" && (
        <div className="fs-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                BFT FinalityCertificate (ML-DSA-65 Quorum)
              </h2>
              <p className="mt-0.5 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
                Verify ML-DSA-65 validator signatures and unified <code>state_root</code> directly in
                your browser.
              </p>
            </div>
            <button
              type="button"
              disabled={!cert || verifying}
              onClick={runClientVerify}
              className="fs-btn-primary"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {verifying ? "Verifying..." : "Verify Signatures In-Browser"}
            </button>
          </div>

          {verifyRes && (
            <div
              className={`rounded-lg border p-3.5 text-[12.5px] ${
                verifyRes.valid
                  ? "border-[#D1E7DD] bg-[#F0F9F4] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#56D39A]"
                  : "border-[#F5D08A] bg-[#FFFBEB] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]"
              }`}
            >
              <div className="flex items-center gap-2 font-semibold">
                {verifyRes.valid ? (
                  <CheckCircle2 className="h-4 w-4" />
                ) : (
                  <XCircle className="h-4 w-4" />
                )}
                {verifyRes.valid
                  ? verifyRes.quorumMode === "epoch-weighted"
                    ? `Verified ${verifyRes.verifiedWeight}/${verifyRes.quorumWeightRequired} Quorum Weight (${verifyRes.verifiedSigners.length} ML-DSA-65 signers, ${verifyRes.quorumMode})`
                    : `Verified ${verifyRes.verifiedSigners.length}/${verifyRes.quorumRequired} ML-DSA-65 Quorum Signatures (${verifyRes.quorumMode})`
                  : `Verification Failed: ${verifyRes.reason}`}
              </div>
              <div className="mt-1 font-mono text-[11.5px] space-y-0.5">
                <div>
                  State Root ({verifyRes.stateRootMode ?? "verified"}):{" "}
                  {verifyRes.stateRootMatches ? "MATCH" : "MISMATCH"} (
                  {verifyRes.stateRootRecomputed})
                </div>
                <div>
                  Block Binding: genesis={verifyRes.genesisMatches ? "MATCH" : "MISMATCH"}, height=
                  {verifyRes.heightMatches ? "MATCH" : "MISMATCH"}, block_hash=
                  {verifyRes.blockHashMatches ? "MATCH" : "MISMATCH"}, header_bound=
                  {verifyRes.headerBound ? "YES" : "NO"}, supply_root=
                  {verifyRes.supplyRootMatches ? "MATCH" : "MISMATCH"}
                </div>
              </div>
            </div>
          )}

          {cert ? (
            <div className="divide-y divide-[#F0F1F3] rounded-lg border border-[#E5E5E0] dark:divide-[#1E222A] dark:border-[#242830]">
              {cert.attestations.map((att, idx) => (
                <div
                  key={att.validator + idx}
                  className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-[12.5px]"
                >
                  <HashText value={att.validator} full />
                  <span className="fs-pill-muted font-mono">{att.sig_alg}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-[13px] text-[#71717A]">
              No finality certificate available for this block height.
            </div>
          )}
        </div>
      )}

      {tab === "roots" && (
        <div className="fs-card divide-y divide-[#F0F1F3] text-[13px] dark:divide-[#1E222A]">
          {stateRoots.map((r) => (
            <div key={r.key} className="grid grid-cols-1 gap-1 px-4 py-3 md:grid-cols-12">
              <div className="flex items-center gap-2 text-[#71717A] md:col-span-4 dark:text-[#8B949E]">
                <span>{r.label}</span>
                <span className="rounded bg-[#F3F4F6] px-1.5 py-0.5 font-mono text-[10px] dark:bg-[#1F242E]">
                  {r.since}
                </span>
              </div>
              <div className="md:col-span-8">
                {r.value !== "—" ? <HashText value={r.value} full /> : <span className="text-[#9CA3AF]">—</span>}
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === "json" && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <span className="text-[13px] font-semibold">Raw Block JSON</span>
          </div>
          <pre className="max-h-[600px] overflow-auto bg-[#0F1117] p-4 font-mono text-[11.5px] leading-relaxed text-[#E6EDF3]">
            {JSON.stringify(block, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
