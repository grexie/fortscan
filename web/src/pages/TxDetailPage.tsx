import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { CheckCircle2, Download, ExternalLink, Eye, ShieldCheck, XCircle } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { TxLookupRpc } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { PrivacyBadge } from "../components/PrivacyBadge";
import { RelativeTime } from "../components/RelativeTime";
import {
  decodeFip4Value,
  formatTag40,
  formatUnits,
  hexToBytes,
  isValidFortAddress,
  normalizeHex,
  splitTupleTypes,
} from "../codec/fip4";
import {
  decodeKnownEventArgs,
  isSafeGithubRationaleUrl,
  lookupSelectorName,
} from "../codec/standards";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";
import { honeypotClient, type EncryptedNoteWire } from "../wallet/client";

type TabId = "overview" | "notes" | "call" | "logs" | "json";

export const TxDetailPage: React.FC = () => {
  const { hash = "" } = useParams();
  const { chainId, netPath, viewSession, decryptTxNotes, decryptedCache } = useApp();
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
        console.error("[fortscan:tx] getTx failed", formatErrorLogMeta(e));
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
      <div className="fs-card p-10 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
        Loading transaction 0x{cleanHash.slice(0, 16)}…
      </div>
    );
  }

  if (error || !tx) {
    return (
      <div className="fs-card p-8 text-center">
        <div className="text-[14px] font-semibold text-[#DC2626] dark:text-[#F87171]">
          Transaction Not Found
        </div>
        <p className="mt-1 font-mono text-[12px] text-[#71717A] dark:text-[#8B949E]">
          {error || `0x${cleanHash}`}
        </p>
        <Link to={netPath("/txs")} className="fs-btn-secondary mt-4 inline-flex">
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
      kemAlg: (n as { kem_alg?: number }).kem_alg,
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
        n.kemCiphertextHex.length === 3136 &&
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
      console.error("[fortscan:tx] decryptTxNotes failed", formatErrorLogMeta(e));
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
          // optional merkle proof
        }
      }
      await honeypotClient.exportAuditReceipt({
        sessionId: viewSession.sessionId,
        txHash: cleanHash,
        blockHeight: tx.block_height ?? 0,
        outputIndex: note.outputIndex,
        note,
        merklePath,
      });
      setAuditMsg(
        "Exported single-transaction Auditor Viewing Receipt directly inside Honeypot (plaintext values and blinding never entered fortscan.grexie.com)."
      );
    } catch (e) {
      console.error("[fortscan:tx] exportAuditReceipt failed", formatErrorLogMeta(e));
      setAuditMsg(e instanceof Error ? e.message : "Audit receipt export cancelled");
    }
  };

  const txKindLabel = shielded
    ? shielded.deploy_salt || tx.receipt?.deployed_contract
      ? "Shielded Contract Deployment"
      : targetContract
        ? "Shielded Contract Call"
        : "Shielded Transfer"
    : tx.body && "System" in tx.body.kind
      ? "System Consensus Tx"
      : "Legacy Public Tx";

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
            Transaction Details
          </h1>
          <PrivacyBadge kind="shielded" label={txKindLabel} />
          {tx.finalized && <PrivacyBadge kind="certified" label="Finalized" />}
        </div>

        {wireNotes.length > 0 && (
          <button
            type="button"
            disabled={decrypting}
            onClick={() => void onDecrypt()}
            data-pii="true"
            className="fs-btn-primary ph-no-capture"
          >
            <Eye className="h-3.5 w-3.5" />
            {decrypting
              ? "Decrypting..."
              : `Decrypt ${wireNotes.length} Note${wireNotes.length === 1 ? "" : "s"} with Honeypot`}
          </button>
        )}
      </div>

      {decryptErr && (
        <div
          data-pii="true"
          className="ph-no-capture rounded-lg border border-[#F5C2C7] bg-[#F8D7DA] px-4 py-2.5 text-[12.5px] text-[#842029] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#F5A3AB]"
        >
          {decryptErr}
        </div>
      )}
      {auditMsg && (
        <div
          data-pii="true"
          className="ph-no-capture rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] px-4 py-2.5 text-[12.5px] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#56D39A]"
        >
          {auditMsg}
        </div>
      )}

      {decrypted.length > 0 && (
        <div data-pii="true" className="fs-card ph-no-capture p-4 space-y-2.5">
          <div className="flex items-center gap-2 text-[12.5px] font-semibold text-[#0F5132] dark:text-[#56D39A]">
            <ShieldCheck className="h-4 w-4" />
            Honeypot Isolated Wallet View (plaintext values, directions, memos &amp; keys rendered strictly inside honeypot.grexie.com)
          </div>
          {decrypted.map((d) => {
            const wire = wireNotes.find((w) => w.outputIndex === d.outputIndex);
            return (
              <div
                key={d.outputIndex}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] px-3.5 py-2.5 text-[12.5px] dark:border-[#242830] dark:bg-[#171A21]"
              >
                <div className="flex items-center gap-2.5">
                  <span className="font-mono text-[#71717A]">Output #{d.outputIndex}</span>
                  {d.matched ? (
                    <>
                      <span className="fs-pill-shielded">
                        Matched — View plaintext amount &amp; direction in Honeypot window
                      </span>
                    </>
                  ) : (
                    <span className="text-[#71717A]">Not addressed to connected viewing key</span>
                  )}
                </div>
                {d.matched && wire && (
                  <button
                    type="button"
                    onClick={() => void onExportAuditReceipt(wire, d.leafIndex)}
                    className="fs-btn-secondary"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export Audit Receipt in Honeypot
                  </button>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Pill Tabs */}
      <div className="flex flex-wrap items-center gap-1.5">
        {(
          [
            { id: "overview", label: "Overview" },
            {
              id: "notes",
              label: "Commitments & Nullifiers",
              count: (shielded?.output_commitments.length ?? 0) + (shielded?.nullifiers.length ?? 0),
            },
            { id: "call", label: "Input Calldata" },
            { id: "logs", label: "Logs", count: tx.decoded_logs?.length ?? 0 },
            { id: "json", label: "Raw JSON" },
          ] as Array<{ id: TabId; label: string; count?: number }>
        ).map((t) => {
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
            { label: "Transaction Hash", val: <HashText value={`0x${cleanHash}`} full /> },
            {
              label: "Status",
              val: tx.receipt?.success ? (
                <span className="fs-pill-shielded">
                  <CheckCircle2 className="h-3 w-3" /> Success
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 rounded border border-[#F5C2C7] bg-[#F8D7DA] px-2 py-0.5 text-[11px] font-medium text-[#842029]">
                  <XCircle className="h-3 w-3" /> {tx.receipt?.status || tx.status}
                </span>
              ),
            },
            {
              label: "Block",
              val: tx.block_height ? (
                <Link to={netPath(`/block/${tx.block_height}`)} className="fs-link font-mono font-medium">
                  {tx.block_height.toLocaleString()}
                </Link>
              ) : (
                "Pending"
              ),
            },
            {
              label: "Timestamp",
              val: tx.timestamp_ms ? (
                <RelativeTime timestampMs={tx.timestamp_ms} withUtc className="tabular-nums" />
              ) : (
                "—"
              ),
            },
            {
              label: "Privacy Model",
              val: (
                <span className="text-[#4B5563] dark:text-[#9CA3AF]">
                  Shielded-only transaction: zero persistent From/To addresses, zero nonce, and zero
                  plaintext transfer amount on-chain.
                </span>
              ),
            },
            ...(shielded
              ? [
                  {
                    label: "ZK-STARK Proof",
                    val: (
                      <span className="font-mono text-[12.5px]">
                        {proofBytes > 0 ? `${(proofBytes / 1024).toFixed(1)} KiB (FTKOAL01)` : "Witness-separated"}, Anchor{" "}
                        <HashText value={normalizeHex(shielded.anchor_root, true)} />
                      </span>
                    ),
                  },
                  {
                    label: "Caller Tag (tag40)",
                    val:
                      callerTagHex && !/^0+$/.test(callerTagHex) ? (
                        <div className="space-y-1">
                          {targetContract && isValidFortAddress(targetContract) && /^[0-9a-f]{64}$/.test(callerTagHex) ? (
                            (() => {
                              const t40 = formatTag40(callerTagHex, chainId, targetContract);
                              return (
                                <>
                                  <div>
                                    <HashText value={t40} to={`/tag/${t40}`} full />
                                  </div>
                                  <div className="text-[11px] text-[#71717A] dark:text-[#8B949E]">
                                    Raw 32B tag: <HashText value={`0x${callerTagHex}`} to={`/tag/${callerTagHex}`} start={10} end={6} />
                                  </div>
                                </>
                              );
                            })()
                          ) : (
                            <HashText value={`0x${callerTagHex}`} to={`/tag/${callerTagHex}`} full />
                          )}
                        </div>
                      ) : targetContract ? (
                        <span className="text-[#71717A]">None (anonymous Mode A contract call)</span>
                      ) : (
                        <span className="text-[#71717A]">None (pure shielded transfer)</span>
                      ),
                  },
                ]
              : []),
            ...(targetContract
              ? [
                  {
                    label: tx.receipt?.deployed_contract ? "Deployed Contract" : "Interacted With (Contract)",
                    val: <HashText value={targetContract} to={`/contract/${targetContract}`} full />,
                  },
                ]
              : []),
            {
              label: "Transaction Fee & Fuel",
              val: (
                <span className="font-mono text-[12.5px]">
                  {formatUnits(tx.receipt?.gas_paid ?? shielded?.fee ?? 0, 18, 9)} FORT (Burned:{" "}
                  {formatUnits(tx.receipt?.base_fee_burned ?? 0, 18, 9)}, Tip:{" "}
                  {formatUnits(tx.receipt?.priority_tip ?? 0, 18, 9)}, Fuel:{" "}
                  {(tx.receipt?.fuel_consumed ?? 0).toLocaleString()})
                </span>
              ),
            },
            ...(shielded?.fee_sponsor
              ? [
                  {
                    label: "FIP-103 Fee Sponsor",
                    val: (
                      <span className="font-mono text-[12.5px]">
                        <HashText value={normalizeHex(shielded.fee_sponsor.sponsor_id, true)} />, Max{" "}
                        {formatUnits(shielded.fee_sponsor.max_sponsored_fee, 18, 6)} FORT
                      </span>
                    ),
                  },
                ]
              : []),
          ].map((row) => (
            <div key={row.label} className="grid grid-cols-1 gap-1 px-4 py-3 md:grid-cols-12">
              <div className="text-[#71717A] md:col-span-3 dark:text-[#8B949E]">{row.label}:</div>
              <div className="md:col-span-9 text-[#111113] dark:text-[#EAECEF]">{row.val}</div>
            </div>
          ))}
        </div>
      )}

      {tab === "notes" && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="fs-card p-4">
            <div className="mb-3 text-[13px] font-semibold text-[#111113] dark:text-white">
              Spent Nullifiers ({shielded?.nullifiers.length ?? 0})
            </div>
            <div className="space-y-2">
              {!shielded?.nullifiers.length ? (
                <div className="text-[12.5px] text-[#71717A]">No spent nullifiers.</div>
              ) : (
                shielded.nullifiers.map((nf, i) => {
                  const hex = normalizeHex(nf, false);
                  return (
                    <div
                      key={hex + i}
                      className="flex items-center justify-between gap-2 rounded-md border border-[#E5E5E0] px-3 py-2 text-[12px] dark:border-[#242830]"
                    >
                      <HashText value={`0x${hex}`} />
                      <span className={nullifierStates[hex] ? "fs-pill-certified" : "fs-pill-muted"}>
                        {nullifierStates[hex] ? "Spent" : "Nullifier"}
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          <div className="fs-card p-4">
            <div className="mb-3 text-[13px] font-semibold text-[#111113] dark:text-white">
              Output Commitments &amp; 1,813 B EncryptedNotes ({shielded?.output_commitments.length ?? 0})
            </div>
            <div className="space-y-2">
              {!shielded?.output_commitments.length ? (
                <div className="text-[12.5px] text-[#71717A]">No output commitments.</div>
              ) : (
                shielded.output_commitments.map((cm, idx) => {
                  const cmHex = normalizeHex(cm, false);
                  const note = wireNotes.find((w) => w.outputIndex === idx);
                  return (
                    <div
                      key={cmHex + idx}
                      className="rounded-md border border-[#E5E5E0] p-3 text-[12px] dark:border-[#242830]"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-medium text-[#71717A]">Output #{idx}</span>
                        {note && (
                          <span className="fs-pill-shielded font-mono">
                            Tag 0x{note.ephemeralTagHex}, {(note.kemCiphertextHex.length / 2 + 180).toLocaleString()}B
                          </span>
                        )}
                      </div>
                      <div className="mt-1.5">
                        <HashText value={`0x${cmHex}`} full />
                      </div>
                      {note && (
                        <div className="mt-1.5 font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                          {note.kemCiphertextHex.length / 2 === 1568 ? "ML-KEM-1024: 1,568B" : `ML-KEM-768: ${(note.kemCiphertextHex.length / 2).toLocaleString()}B`}, Tag: 4B, SHAKE256-CTR: 144B, MAC: 32B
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
        <div className="fs-card p-4 space-y-4 text-[13px]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-[#111113] dark:text-white">FIP-4 Calldata</span>
            {selectorHex && (
              <span className="fs-pill-scoped font-mono">
                {selectorHex} {methodSig ? `→ ${methodSig}` : ""}
              </span>
            )}
          </div>
          {targetContract && (
            <div>
              <div className="fs-label mb-1">Target Contract</div>
              <HashText value={targetContract} to={`/contract/${targetContract}`} full />
            </div>
          )}
          {methodSig && payloadHex.length > 8 && (() => {
            try {
              const open = methodSig.indexOf("(");
              const close = methodSig.lastIndexOf(")");
              if (open < 0 || close <= open + 1) return null;
              const argTypes = splitTupleTypes(methodSig.slice(open + 1, close));
              const argBytes = hexToBytes(payloadHex.slice(8));
              const decodedArgs: Array<{ idx: number; type: string; formatted: string }> = [];
              let offset = 0;
              for (let i = 0; i < argTypes.length; i++) {
                const res = decodeFip4Value(argTypes[i], argBytes, offset);
                decodedArgs.push({ idx: i, type: argTypes[i], formatted: res.formatted });
                offset = res.nextOffset;
              }
              if (offset !== argBytes.length || decodedArgs.length === 0) return null;
              return (
                <div>
                  <div className="fs-label mb-1.5">Decoded FIP-4 Arguments</div>
                  <div className="divide-y divide-[#ECECE7] rounded-md border border-[#E5E5E0] dark:divide-[#20242C] dark:border-[#242830]">
                    {decodedArgs.map((a) => (
                      <div key={a.idx} className="grid grid-cols-1 gap-1 px-3 py-2 text-[12px] sm:grid-cols-12">
                        <div className="font-mono text-[#71717A] sm:col-span-3">
                          arg{a.idx} ({a.type})
                        </div>
                        <div className="break-all font-mono text-[#111113] sm:col-span-9 dark:text-[#EAECEF]">
                          {a.type === "tag40" ? (
                            <HashText value={a.formatted} to={`/tag/${a.formatted}`} full />
                          ) : a.type === "address" && isValidFortAddress(a.formatted) ? (
                            <HashText value={a.formatted} to={`/contract/${a.formatted}`} full />
                          ) : (
                            a.formatted
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              );
            } catch {
              return null;
            }
          })()}
          <div>
            <div className="fs-label mb-1">Raw Payload ({payloadHex.length / 2} bytes)</div>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md bg-[#0F1117] p-3 font-mono text-[11.5px] text-[#E6EDF3]">
              {payloadHex ? `0x${payloadHex}` : "(empty payload)"}
            </pre>
          </div>
          {tx.receipt?.output && (
            <div>
              <div className="fs-label mb-1">Return Output</div>
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md bg-[#0F1117] p-3 font-mono text-[11.5px] text-[#56D39A]">
                {normalizeHex(tx.receipt.output, true) || "(empty)"}
              </pre>
            </div>
          )}
        </div>
      )}

      {tab === "logs" && (
        <div className="fs-card p-4">
          {!tx.decoded_logs?.length ? (
            <div className="py-6 text-center text-[13px] text-[#71717A]">
              No contract events emitted by this transaction.
            </div>
          ) : (
            <div className="space-y-3">
              {tx.decoded_logs.map((log) => {
                const decodedEvent = decodeKnownEventArgs(log.event_name, log.args_hex, log.argc);
                return (
                  <div
                    key={log.log_index}
                    className="rounded-lg border border-[#E5E5E0] p-3.5 text-[12.5px] dark:border-[#242830]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="fs-pill-muted font-mono">#{log.log_index}</span>
                        <span className="font-mono font-semibold text-[#111113] dark:text-white">
                          {log.event_name || "Anonymous Event"}
                        </span>
                        {decodedEvent && (
                          <span className="fs-pill-shielded text-[10.5px]">Typed Decoded</span>
                        )}
                      </div>
                      {log.address && <HashText value={log.address} to={`/contract/${log.address}`} />}
                    </div>
                    {log.topic0 && (
                      <div className="mt-1.5 text-[11.5px] text-[#71717A]">
                        topic0: <HashText value={`0x${log.topic0}`} />
                      </div>
                    )}
                    {decodedEvent && (
                      <div className="mt-2.5 divide-y divide-[#ECECE7] rounded-md border border-[#E5E5E0] bg-[#FAFAF8] dark:divide-[#20242C] dark:border-[#242830] dark:bg-[#15171C]">
                        {decodedEvent.fields.map((f) => (
                          <div
                            key={f.name}
                            className="grid grid-cols-1 gap-1 px-3 py-2 text-[12px] sm:grid-cols-12"
                          >
                            <div className="font-mono text-[#71717A] sm:col-span-3">
                              {f.name} ({f.type})
                            </div>
                            <div className="break-all font-mono text-[#111113] sm:col-span-9 dark:text-[#EAECEF]">
                              {f.semantic === "rationale_url" ? (
                                isSafeGithubRationaleUrl(f.rawValue) ? (
                                  <a
                                    href={f.rawValue}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="fs-link inline-flex items-center gap-1"
                                  >
                                    <span>{f.rawValue}</span>
                                    <ExternalLink className="h-3 w-3 shrink-0" />
                                  </a>
                                ) : (
                                  <span>{f.rawValue}</span>
                                )
                              ) : f.semantic === "tag40" && f.rawValue.startsWith("ft1") ? (
                                <HashText value={f.rawValue} to={`/tag/${f.rawValue}`} full />
                              ) : (f.semantic === "address" || f.semantic === "asset_or_fort") &&
                                !f.isZeroAddress &&
                                isValidFortAddress(f.rawValue) ? (
                                <HashText value={f.rawValue} to={`/contract/${f.rawValue}`} full />
                              ) : f.semantic === "bytes32" ? (
                                <HashText value={f.rawValue} full />
                              ) : (
                                <span className="whitespace-pre-wrap break-words font-sans">
                                  {f.displayValue}
                                </span>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                    <div className="mt-2">
                      <div className="mb-1 text-[10.5px] font-medium uppercase tracking-wider text-[#71717A]">
                        Raw Event Data (Hex)
                      </div>
                      <pre className="overflow-auto whitespace-pre-wrap break-all rounded bg-[#0F1117] p-2.5 font-mono text-[11px] text-[#E6EDF3]">
                        0x{log.args_hex || log.data_hex}
                      </pre>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {tab === "json" && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <span className="text-[13px] font-semibold">Raw Transaction JSON</span>
          </div>
          <pre className="max-h-[600px] overflow-auto bg-[#0F1117] p-4 font-mono text-[11.5px] text-[#E6EDF3]">
            {JSON.stringify(tx, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
