import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  CheckCircle2,
  Code,
  Download,
  Eye,
  FileCode2,
  Lock,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { fortscanApi } from "../api/client";
import type { TxLookupRpc } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge } from "../components/PrivacyBadge";
import { formatRelativeTime, formatUnits, normalizeHex } from "../codec/fip4";
import { lookupSelectorName } from "../codec/standards";
import { honeypotClient, type EncryptedNoteWire } from "../wallet/client";

type TabId = "overview" | "notes" | "call" | "logs" | "json";

export const TxDetailPage: React.FC = () => {
  const { hash = "" } = useParams();
  const { chainId, viewSession, decryptTxNotes, decryptedCache } = useApp();
  const [tab, setTab] = useState<TabId>("overview");
  const [tx, setTx] = useState<TxLookupRpc | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [decrypting, setDecrypting] = useState(false);
  const [decryptErr, setDecryptErr] = useState<string | null>(null);
  const [auditMsg, setAuditMsg] = useState<string | null>(null);
  const [nullifierStates, setNullifierStates] = useState<Record<string, boolean>>({});

  const cleanHash = hash.replace(/^0x/i, "").toLowerCase();

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await fortscanApi.getTx(chainId, cleanHash, true);
        if (!active) return;
        setTx(res);
        // Probe nullifier spent state in parallel if shielded
        if (res.body && "Shielded" in res.body.kind) {
          const nfs = res.body.kind.Shielded.nullifiers.map((n) => normalizeHex(n, false));
          const checks = await Promise.allSettled(
            nfs.map((nf) => fortscanApi.getNullifier(chainId, nf))
          );
          if (!active) return;
          const map: Record<string, boolean> = {};
          checks.forEach((c, idx) => {
            if (c.status === "fulfilled") map[nfs[idx]] = c.value.spent;
          });
          setNullifierStates(map);
        }
      } catch (e) {
        if (active) setError(e instanceof Error ? e.message : "Transaction not found");
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [chainId, cleanHash]);

  if (loading) {
    return (
      <div className="fs-card p-10 text-center text-xs text-slate-500 dark:text-slate-400">
        Fetching transaction 0x{cleanHash.slice(0, 16)}…
      </div>
    );
  }

  if (error || !tx) {
    return (
      <div className="fs-card p-8 text-center">
        <div className="text-sm font-bold text-rose-600 dark:text-rose-400">
          Transaction Not Found
        </div>
        <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
          {error || `0x${cleanHash}`}
        </p>
        <Link to="/txs" className="fs-btn-secondary mt-4 inline-flex">
          Back to Transactions
        </Link>
      </div>
    );
  }

  const shielded = tx.body && "Shielded" in tx.body.kind ? tx.body.kind.Shielded : null;
  const payloadHex = shielded ? normalizeHex(shielded.payload, false) : "";
  const selectorHex = payloadHex.length >= 8 ? `0x${payloadHex.slice(0, 8)}` : null;
  const methodSig = lookupSelectorName(selectorHex);
  const callerTagHex = shielded ? normalizeHex(shielded.caller_tag, false) : "";
  const targetContract = shielded?.target_contract ?? tx.receipt?.deployed_contract ?? null;

  const wireNotes: EncryptedNoteWire[] = (shielded?.encrypted_notes || [])
    .map((n, idx) => ({
      outputIndex: idx,
      kemCiphertextHex: normalizeHex(n.kem_ciphertext, false),
      ephemeralTagHex: normalizeHex(n.ephemeral_tag, false),
      ciphertextHex: normalizeHex(n.ciphertext, false),
      macHex: normalizeHex(n.mac, false),
      commitmentHex: shielded?.output_commitments?.[idx]
        ? normalizeHex(shielded.output_commitments[idx], false)
        : undefined,
    }))
    .filter(
      (n) =>
        n.kemCiphertextHex.length === 2176 &&
        n.ephemeralTagHex.length === 8 &&
        n.ciphertextHex.length === 288 &&
        n.macHex.length === 64
    );

  const decrypted = decryptedCache[cleanHash] || [];

  const proofBytes = (() => {
    const w = tx.witness as any;
    const raw = w?.Shielded?.stark_proof;
    if (!raw) return 0;
    if (typeof raw === "string") return raw.replace(/^0x/i, "").length / 2;
    if (Array.isArray(raw)) return raw.length;
    return 0;
  })();

  const onDecrypt = async () => {
    if (wireNotes.length === 0) return;
    setDecrypting(true);
    setDecryptErr(null);
    try {
      await decryptTxNotes(cleanHash, tx.block_height ?? 0, wireNotes);
    } catch (e) {
      setDecryptErr(e instanceof Error ? e.message : "Failed to decrypt with Honeypot");
    } finally {
      setDecrypting(false);
    }
  };

  const onExportAuditReceipt = async (note: EncryptedNoteWire, leafIndex?: number) => {
    if (!viewSession) return;
    setAuditMsg(null);
    try {
      let merklePath: { leafIndex: number; rootHex: string; siblingsHex: string[] } | undefined;
      if (leafIndex !== undefined) {
        try {
          const mp = await fortscanApi.getNotePath(chainId, leafIndex);
          if (mp?.path) {
            merklePath = {
              leafIndex,
              rootHex: normalizeHex(mp.note_root, false),
              siblingsHex: (mp.path.siblings || []).map((s: any) => normalizeHex(s, false)),
            };
          }
        } catch {
          // Optional merkle path enrichment
        }
      }
      const bundle = await honeypotClient.exportAuditReceipt({
        sessionId: viewSession.sessionId,
        txHash: cleanHash,
        blockHeight: tx.block_height ?? 0,
        outputIndex: note.outputIndex,
        note,
        merklePath,
      });
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `fort-audit-receipt-${cleanHash.slice(0, 12)}-out${note.outputIndex}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setAuditMsg("Exported single-transaction Auditor Viewing Receipt JSON (viewing_dk remained isolated in Honeypot).");
    } catch (e) {
      setAuditMsg(e instanceof Error ? e.message : "Audit receipt export cancelled");
    }
  };

  const txKindLabel = shielded
    ? shielded.deploy_salt || tx.receipt?.deployed_contract
      ? "Shielded Contract Deployment"
      : targetContract
        ? "Shielded Contract Call"
        : "Shielded Native Transfer"
    : tx.body && "System" in tx.body.kind
      ? "Protocol V13 System Consensus Tx"
      : "Legacy Public Tx";

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-xl font-bold text-slate-900 dark:text-white">
              Transaction Details
            </h1>
            <PrivacyBadge kind="shielded" label={txKindLabel.toUpperCase()} />
            {tx.finalized ? (
              <span className="fs-pill-certified">
                <CheckCircle2 className="h-3 w-3" /> Finalized
              </span>
            ) : (
              <span className="fs-pill-muted">{tx.status}</span>
            )}
          </div>
          <div className="mt-1.5 text-xs">
            <HashText value={`0x${cleanHash}`} full />
          </div>
        </div>

        {/* Honeypot Isolated Decrypt Action */}
        {wireNotes.length > 0 && (
          <button
            type="button"
            disabled={decrypting}
            onClick={() => void onDecrypt()}
            className="fs-btn-primary"
          >
            <Eye className="h-3.5 w-3.5" />
            {decrypting
              ? "Decrypting inside Honeypot..."
              : decrypted.length > 0
                ? "Re-Decrypt with Honeypot"
                : `Decrypt ${wireNotes.length} Note${wireNotes.length === 1 ? "" : "s"} with Honeypot`}
          </button>
        )}
      </div>

      {/* Zero Fake From/To Notice + Decrypted Results */}
      {decryptErr && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-xs text-rose-800 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
          {decryptErr}
        </div>
      )}
      {auditMsg && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-3.5 text-xs text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200">
          {auditMsg}
        </div>
      )}

      {decrypted.length > 0 && (
        <div className="fs-card border-emerald-200/90 p-4 dark:border-emerald-500/30">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-bold text-emerald-700 dark:text-emerald-300">
              <ShieldCheck className="h-4 w-4" />
              Honeypot Read-Only View Oracle Result (display-only; blinding & viewing_dk never left Honeypot)
            </div>
          </div>
          <div className="mt-3 space-y-2">
            {decrypted.map((d) => {
              const wire = wireNotes.find((w) => w.outputIndex === d.outputIndex);
              return (
                <div
                  key={d.outputIndex}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-900/50"
                >
                  <div className="flex items-center gap-3">
                    <span className="font-mono text-slate-400">Output #{d.outputIndex}</span>
                    {d.matched ? (
                      <>
                        <span className="fs-pill-shielded font-mono">
                          {d.valueBaseUnits ? `${formatUnits(d.valueBaseUnits, 18, 6)} FORT` : "Matched"}
                        </span>
                        {d.direction && <span className="fs-pill-muted uppercase">{d.direction}</span>}
                        {d.memoUtf8 && (
                          <span className="text-slate-600 dark:text-slate-300">
                            Memo: "{d.memoUtf8}"
                          </span>
                        )}
                      </>
                    ) : (
                      <span className="text-slate-400">Not addressed to connected Honeypot viewing key</span>
                    )}
                  </div>
                  {d.matched && wire && (
                    <button
                      type="button"
                      onClick={() => void onExportAuditReceipt(wire, d.leafIndex)}
                      className="fs-btn-secondary"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Export Audit Receipt
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-slate-200 dark:border-slate-800">
        {(
          [
            { id: "overview", label: "Overview" },
            { id: "notes", label: "Commitments & Nullifiers", count: (shielded?.output_commitments.length ?? 0) + (shielded?.nullifiers.length ?? 0) },
            { id: "call", label: "Contract Call & Calldata" },
            { id: "logs", label: "Decoded Logs", count: tx.decoded_logs?.length ?? 0 },
            { id: "json", label: "Raw JSON" },
          ] as Array<{ id: TabId; label: string; count?: number }>
        ).map((t) => (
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

      {tab === "overview" && (
        <div className="fs-card divide-y divide-slate-100 text-xs dark:divide-slate-800/80">
          {[
            {
              label: "Status",
              val: tx.receipt?.success ? (
                <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-600 dark:text-emerald-400">
                  <CheckCircle2 className="h-4 w-4" /> Success ({tx.status})
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 font-semibold text-rose-600 dark:text-rose-400">
                  <XCircle className="h-4 w-4" /> {tx.receipt?.status || tx.status}
                </span>
              ),
            },
            {
              label: "Block Height",
              val: tx.block_height ? (
                <Link
                  to={`/block/${tx.block_height}`}
                  className="font-mono font-bold text-brand-600 hover:underline dark:text-brand-400"
                >
                  #{tx.block_height.toLocaleString()}
                </Link>
              ) : (
                "Pending in Mempool"
              ),
            },
            {
              label: "Timestamp",
              val: tx.timestamp_ms
                ? `${new Date(tx.timestamp_ms).toISOString()} (${formatRelativeTime(tx.timestamp_ms)})`
                : "—",
            },
            {
              label: "Privacy Model",
              val: (
                <span className="text-slate-600 dark:text-slate-300">
                  <strong>Shielded-Only Transaction</strong> — Zero persistent From/To addresses,
                  zero account nonce, and zero plaintext native transfer value on-chain.
                </span>
              ),
            },
            ...(shielded
              ? [
                  {
                    label: "STARK Proof (FTKOAL01)",
                    val: (
                      <span className="font-mono">
                        {proofBytes > 0 ? `${(proofBytes / 1024).toFixed(1)} KiB` : "Witness-separated"} ·
                        Anchor Root <HashText value={normalizeHex(shielded.anchor_root, true)} />
                      </span>
                    ),
                  },
                  {
                    label: "Caller Tag (tag32)",
                    val:
                      callerTagHex && !/^0+$/.test(callerTagHex) ? (
                        <HashText value={`0x${callerTagHex}`} to={`/tag/${callerTagHex}`} full />
                      ) : (
                        <span className="text-slate-400">Zero (pure shielded transfer)</span>
                      ),
                  },
                ]
              : []),
            ...(targetContract
              ? [
                  {
                    label: tx.receipt?.deployed_contract ? "Deployed Contract" : "Target Contract",
                    val: <HashText value={targetContract} to={`/contract/${targetContract}`} full />,
                  },
                ]
              : []),
            {
              label: "Fee & Fuel",
              val: (
                <span className="font-mono">
                  Paid: {formatUnits(tx.receipt?.gas_paid ?? shielded?.fee ?? 0, 18, 9)} FORT ·
                  Burned: {formatUnits(tx.receipt?.base_fee_burned ?? 0, 18, 9)} FORT ·
                  Tip: {formatUnits(tx.receipt?.priority_tip ?? 0, 18, 9)} FORT ·
                  Fuel: {(tx.receipt?.fuel_consumed ?? 0).toLocaleString()}
                </span>
              ),
            },
            ...(shielded?.fee_sponsor
              ? [
                  {
                    label: "FIP-103 Fee Sponsor",
                    val: (
                      <span className="font-mono">
                        Sponsor ID <HashText value={normalizeHex(shielded.fee_sponsor.sponsor_id, true)} /> ·
                        Max {formatUnits(shielded.fee_sponsor.max_sponsored_fee, 18, 6)} FORT
                      </span>
                    ),
                  },
                ]
              : []),
          ].map((row) => (
            <div key={row.label} className="grid grid-cols-1 gap-1 px-5 py-3 sm:grid-cols-4">
              <div className="font-medium text-slate-500 dark:text-slate-400">{row.label}</div>
              <div className="sm:col-span-3 text-slate-900 dark:text-slate-100">{row.val}</div>
            </div>
          ))}
        </div>
      )}

      {tab === "notes" && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="fs-card p-5">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Spent Nullifiers ({shielded?.nullifiers.length ?? 0})
            </h3>
            <div className="mt-3 space-y-2">
              {!shielded?.nullifiers.length ? (
                <div className="text-xs text-slate-400">No spent nullifiers.</div>
              ) : (
                shielded.nullifiers.map((nf, i) => {
                  const hex = normalizeHex(nf, false);
                  return (
                    <div
                      key={hex + i}
                      className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 px-3 py-2 text-xs dark:border-slate-800"
                    >
                      <HashText value={`0x${hex}`} />
                      <span className={nullifierStates[hex] ? "fs-pill-certified" : "fs-pill-muted"}>
                        {nullifierStates[hex] ? "SPENT IN SMT" : "NULLIFIER"}
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          <div className="fs-card p-5">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Output Commitments & Uniform 1,268B EncryptedNotes ({shielded?.output_commitments.length ?? 0})
            </h3>
            <div className="mt-3 space-y-2.5">
              {!shielded?.output_commitments.length ? (
                <div className="text-xs text-slate-400">No output commitments.</div>
              ) : (
                shielded.output_commitments.map((cm, idx) => {
                  const cmHex = normalizeHex(cm, false);
                  const note = wireNotes.find((w) => w.outputIndex === idx);
                  return (
                    <div
                      key={cmHex + idx}
                      className="rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-800"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-slate-500">Output #{idx}</span>
                        {note && (
                          <span className="fs-pill-shielded font-mono text-[10px]">
                            Tag 0x{note.ephemeralTagHex} · 1,268B
                          </span>
                        )}
                      </div>
                      <div className="mt-1.5">
                        <HashText value={`0x${cmHex}`} full />
                      </div>
                      {note && (
                        <div className="mt-2 grid grid-cols-2 gap-1 text-[10px] text-slate-500 dark:text-slate-400">
                          <span>ML-KEM-768: 1,088 B</span>
                          <span>SHAKE256-CTR: 144 B</span>
                          <span>Ephemeral Tag: 4 B</span>
                          <span>SHA3-256 MAC: 32 B</span>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {tab === "call" && (
        <div className="fs-card p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <FileCode2 className="h-4 w-4 text-brand-500" />
            <span className="font-bold text-slate-900 dark:text-white">
              FIP-4 Calldata Inspector
            </span>
            {selectorHex && (
              <span className="fs-pill-scoped font-mono">
                Selector {selectorHex} {methodSig ? `→ ${methodSig}` : ""}
              </span>
            )}
          </div>
          {targetContract && (
            <div>
              <span className="fs-label block mb-1">Target Contract</span>
              <HashText value={targetContract} to={`/contract/${targetContract}`} full />
            </div>
          )}
          <div>
            <span className="fs-label block mb-1">
              Raw Payload ({payloadHex.length / 2} bytes)
            </span>
            <pre className="max-h-64 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-slate-200 break-all whitespace-pre-wrap">
              {payloadHex ? `0x${payloadHex}` : "(empty payload)"}
            </pre>
          </div>
          {tx.receipt?.output && (
            <div>
              <span className="fs-label block mb-1">Return Output</span>
              <pre className="max-h-48 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-emerald-300 break-all whitespace-pre-wrap">
                {normalizeHex(tx.receipt.output, true) || "(empty)"}
              </pre>
            </div>
          )}
        </div>
      )}

      {tab === "logs" && (
        <div className="fs-card p-5">
          {!tx.decoded_logs?.length ? (
            <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">
              No contract events emitted by this transaction.
            </div>
          ) : (
            <div className="space-y-3">
              {tx.decoded_logs.map((log) => (
                <div
                  key={log.log_index}
                  className="rounded-xl border border-slate-200 p-4 text-xs dark:border-slate-800"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-brand-50 px-2 py-0.5 font-mono text-[11px] font-bold text-brand-700 dark:bg-brand-500/15 dark:text-brand-300">
                        Log #{log.log_index}
                      </span>
                      <span className="font-mono font-bold text-slate-900 dark:text-white">
                        {log.event_name || "Anonymous Event"}
                      </span>
                    </div>
                    {log.address && <HashText value={log.address} to={`/contract/${log.address}`} />}
                  </div>
                  {log.topic0 && (
                    <div className="mt-2 text-[11px] text-slate-500">
                      topic0: <HashText value={`0x${log.topic0}`} />
                    </div>
                  )}
                  <pre className="mt-2 overflow-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200 break-all whitespace-pre-wrap">
                    0x{log.args_hex || log.data_hex}
                  </pre>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "json" && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <span className="flex items-center gap-1.5 text-xs font-semibold">
              <Code className="h-4 w-4 text-brand-500" />
              Raw Transaction & Receipt JSON
            </span>
          </div>
          <pre className="max-h-[600px] overflow-auto bg-slate-950 p-4 font-mono text-[11px] text-slate-200">
            {JSON.stringify(tx, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
