import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  Blocks,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Code,
  GitCommitHorizontal,
  Layers,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { fortscanApi } from "../api/client";
import type { BlockRpc } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge } from "../components/PrivacyBadge";
import { formatRelativeTime, formatUnits, normalizeHex } from "../codec/fip4";
import {
  computeBlockHeaderHash,
  verifyFinalityCertificateClientSide,
  type FinalityCertificateJson,
  type FinalityVerificationResult,
} from "../crypto/verify";

type TabId = "overview" | "txs" | "finality" | "roots" | "json";

export const BlockDetailPage: React.FC = () => {
  const { heightOrHash = "" } = useParams();
  const { chainId, network } = useApp();
  const [tab, setTab] = useState<TabId>("overview");
  const [block, setBlock] = useState<BlockRpc | null>(null);
  const [cert, setCert] = useState<FinalityCertificateJson | null>(null);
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
        const blk = isHexHash
          ? await fortscanApi.getBlockByHash(chainId, heightOrHash)
          : await fortscanApi.getBlock(chainId, heightOrHash, false);
        if (!active) return;
        setBlock(blk);
        try {
          const fc = await fortscanApi.getFinalityCertificate(chainId, blk.header.height);
          if (active) setCert(fc);
        } catch {
          if (active) setCert(null);
        }
      } catch (e) {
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
    if (!cert) return;
    setVerifying(true);
    try {
      const res = verifyFinalityCertificateClientSide(cert, chainId, network.trustedValidators);
      setVerifyRes(res);
    } finally {
      setVerifying(false);
    }
  };

  if (loading) {
    return (
      <div className="fs-card p-10 text-center text-xs text-slate-500 dark:text-slate-400">
        Loading block {heightOrHash}...
      </div>
    );
  }

  if (error || !block) {
    return (
      <div className="fs-card p-8 text-center">
        <div className="text-sm font-bold text-rose-600 dark:text-rose-400">
          Unable to load block {heightOrHash}
        </div>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{error}</p>
        <Link to="/blocks" className="fs-btn-secondary mt-4 inline-flex">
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
    { id: "roots", label: "V13/V14 State Roots", count: 15 },
    { id: "json", label: "Raw JSON" },
  ];

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-brand-600/10 text-brand-600 dark:bg-brand-500/20 dark:text-brand-400">
            <Blocks className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="font-mono text-xl font-bold tabular-nums text-slate-900 dark:text-white">
                Block #{h.height.toLocaleString()}
              </h1>
              <PrivacyBadge kind="certified" label={cert ? "BFT FINALIZED" : `PROTOCOL V${h.protocol_version}`} />
            </div>
            <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {new Date(h.timestamp_ms).toUTCString()} ({formatRelativeTime(h.timestamp_ms)})
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {h.height > 1 && (
            <Link to={`/block/${h.height - 1}`} className="fs-btn-secondary">
              <ChevronLeft className="h-3.5 w-3.5" /> #{(h.height - 1).toLocaleString()}
            </Link>
          )}
          <Link to={`/block/${h.height + 1}`} className="fs-btn-secondary">
            #{(h.height + 1).toLocaleString()} <ChevronRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-slate-200 dark:border-slate-800">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`inline-flex items-center gap-1.5 border-b-2 px-3.5 py-2.5 text-xs font-semibold transition ${
              tab === t.id
                ? "border-brand-600 text-brand-600 dark:border-brand-400 dark:text-brand-400"
                : "border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
            }`}
          >
            {t.label}
            {t.count !== undefined && (
              <span className="rounded-full bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                {t.count}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {tab === "overview" && (
        <div className="fs-card divide-y divide-slate-100 text-xs dark:divide-slate-800/80">
          {[
            { label: "Block Height", val: <span className="font-mono font-bold">#{h.height.toLocaleString()}</span> },
            {
              label: "Block Hash (fort:blk:hdr:v6:)",
              val: <HashText value={computedHash} full />,
            },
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
            {
              label: "Timestamp",
              val: `${new Date(h.timestamp_ms).toISOString()} (${formatRelativeTime(h.timestamp_ms)})`,
            },
            {
              label: "Proposer (ML-DSA-65)",
              val: <HashText value={h.proposer} full />,
            },
            {
              label: "BFT Round & Protocol Version",
              val: `Round ${h.round ?? 0} · Protocol V${h.protocol_version} · Chain ${h.chain_id}`,
            },
            {
              label: "Transactions",
              val: `${block.txs?.length ?? 0} transactions (${block.receipts?.length ?? 0} receipts)`,
            },
            {
              label: "Base Fee Burned (FIP-1559)",
              val: <span className="font-mono">{formatUnits(h.base_fee_burned ?? 0, 18, 9)} FORT</span>,
            },
            {
              label: "Shielded Priority Tips",
              val: <span className="font-mono">{formatUnits(h.priority_tips ?? 0, 18, 9)} FORT</span>,
            },
            {
              label: "Finality Attestations",
              val: cert ? (
                <span className="inline-flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
                  <CheckCircle2 className="h-4 w-4" />
                  {cert.attestations.length} ML-DSA-65 validator signatures
                </span>
              ) : (
                "No certificate fetched"
              ),
            },
          ].map((row) => (
            <div key={row.label} className="grid grid-cols-1 gap-1 px-5 py-3 sm:grid-cols-4">
              <div className="font-medium text-slate-500 dark:text-slate-400">{row.label}</div>
              <div className="sm:col-span-3 text-slate-900 dark:text-slate-100">{row.val}</div>
            </div>
          ))}
        </div>
      )}

      {tab === "txs" && (
        <div className="fs-card overflow-hidden">
          {!block.txs?.length ? (
            <div className="px-5 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              Empty BFT consensus block (0 transactions · 0 DynamoDB writes).
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Idx</th>
                    <th className="px-4 py-3">Tx Hash</th>
                    <th className="px-4 py-3">Kind</th>
                    <th className="px-4 py-3">Target / Scope</th>
                    <th className="px-4 py-3">Fuel</th>
                    <th className="px-4 py-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {block.txs.map((tx, idx) => {
                    const rcpt = block.receipts?.[idx];
                    const txHash = rcpt ? normalizeHex(rcpt.tx_hash, false) : "";
                    const shieldedBody = "Shielded" in tx.kind ? tx.kind.Shielded : null;
                    const isShielded = shieldedBody !== null;
                    const target = shieldedBody
                      ? shieldedBody.target_contract ?? rcpt?.deployed_contract
                      : undefined;
                    return (
                      <tr key={txHash || idx}>
                        <td className="px-4 py-3 font-mono text-slate-400">#{idx}</td>
                        <td className="px-4 py-3">
                          <HashText value={`0x${txHash}`} to={`/tx/${txHash}`} />
                        </td>
                        <td className="px-4 py-3">
                          {isShielded ? (
                            <span className="fs-pill-shielded">
                              {target ? "Shielded Contract" : "Shielded Transfer"}
                            </span>
                          ) : (
                            <span className="fs-pill-muted">System / Public</span>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          {target ? (
                            <HashText value={target} to={`/contract/${target}`} />
                          ) : (
                            <span className="text-slate-400">Shielded Note Pool</span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums">
                          {(rcpt?.fuel_consumed ?? 0).toLocaleString()}
                        </td>
                        <td className="px-4 py-3">
                          {rcpt?.success ? (
                            <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                              Success
                            </span>
                          ) : (
                            <span className="text-rose-600 dark:text-rose-400 font-semibold">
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
        <div className="space-y-4">
          <div className="fs-card p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                  <ShieldCheck className="h-4 w-4 text-indigo-500" />
                  BFT FinalityCertificate (ML-DSA-65 Quorum Proof)
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Independently verify post-quantum ML-DSA-65 validator signatures and unified{" "}
                  <code>state_root</code> right inside your browser.
                </p>
              </div>
              <button
                type="button"
                disabled={!cert || verifying}
                onClick={runClientVerify}
                className="fs-btn-primary"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {verifying ? "Verifying ML-DSA-65..." : "Verify Signatures In-Browser"}
              </button>
            </div>

            {verifyRes && (
              <div
                className={`mt-4 rounded-xl border p-4 text-xs ${
                  verifyRes.valid
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200"
                    : "border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200"
                }`}
              >
                <div className="flex items-center gap-2 font-bold">
                  {verifyRes.valid ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                  ) : (
                    <XCircle className="h-4 w-4 text-amber-500" />
                  )}
                  {verifyRes.valid
                    ? `Verified ${verifyRes.verifiedSigners.length}/${verifyRes.quorumRequired} ML-DSA-65 Quorum Signatures Locally`
                    : `Partial Verification: ${verifyRes.reason}`}
                </div>
                <div className="mt-2 font-mono text-[11px] opacity-90">
                  Unified state_root check: {verifyRes.stateRootMatches ? "MATCH" : "MISMATCH"} (
                  {verifyRes.stateRootRecomputed})
                </div>
              </div>
            )}

            {cert ? (
              <div className="mt-4 space-y-2">
                <div className="fs-label">Attesting Validators ({cert.attestations.length})</div>
                {cert.attestations.map((att, idx) => (
                  <div
                    key={att.validator + idx}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200/80 px-3.5 py-2.5 text-xs dark:border-slate-800"
                  >
                    <HashText value={att.validator} full />
                    <span className="fs-pill-certified font-mono">{att.sig_alg}</span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="mt-4 text-xs text-slate-500 dark:text-slate-400">
                No finality certificate available for this height.
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "roots" && (
        <div className="fs-card divide-y divide-slate-100 text-xs dark:divide-slate-800/80">
          {stateRoots.map((r) => (
            <div key={r.key} className="grid grid-cols-1 gap-1 px-5 py-3 sm:grid-cols-4">
              <div className="flex items-center gap-2 font-medium text-slate-600 dark:text-slate-300">
                <span>{r.label}</span>
                <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-500 dark:bg-slate-800 dark:text-slate-400">
                  {r.since}
                </span>
              </div>
              <div className="sm:col-span-3">
                {r.value !== "—" ? <HashText value={r.value} full /> : <span className="text-slate-400">—</span>}
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === "json" && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <span className="flex items-center gap-1.5 text-xs font-semibold">
              <Code className="h-4 w-4 text-brand-500" />
              Raw Block JSON
            </span>
          </div>
          <pre className="max-h-[600px] overflow-auto bg-slate-950 p-4 font-mono text-[11px] leading-relaxed text-slate-200">
            {JSON.stringify(block, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
