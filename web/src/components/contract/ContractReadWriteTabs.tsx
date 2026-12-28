import React, { useState } from "react";
import { Link } from "react-router-dom";
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  KeyRound,
  Play,
  Send,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { fortscanApi } from "../../api/client";
import { NETWORKS, type ChainId } from "../../api/networks";
import {
  bytesToHex,
  decodeMethodOutputs,
  encodeMethodCall,
  fip4SelectorHex,
  methodCanonicalSignature,
  parseUnits,
  type AbiMethod,
} from "../../codec/fip4";
import { useApp } from "../../context/AppContext";

const ReadMethodCard: React.FC<{
  chainId: ChainId;
  address: string;
  method: AbiMethod;
  index: number;
  decimals: number;
}> = ({ chainId, address, method, index, decimals }) => {
  const [open, setOpen] = useState(index < 3);
  const [inputs, setInputs] = useState<string[]>(() => method.inputs.map(() => ""));
  const [callerTag, setCallerTag] = useState("");
  const [height, setHeight] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rawHex, setRawHex] = useState<string | null>(null);
  const [decoded, setDecoded] = useState<
    Array<{ name: string; type: string; value: unknown; formatted: string }>
  >([]);
  const [copiedSnippet, setCopiedSnippet] = useState<string | null>(null);

  const sig = methodCanonicalSignature(method);
  const selHex = fip4SelectorHex(sig);

  const buildCalldataHex = () => {
    const encoded = encodeMethodCall(method, inputs);
    return bytesToHex(encoded, false);
  };

  const onQuery = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const dataHex = buildCalldataHex();
      const res = await fortscanApi.callContract(chainId, {
        to: address,
        data_hex: dataHex,
        caller_tag_hex: callerTag.trim() || undefined,
        height: height.trim() ? Number(height.trim()) : undefined,
      });
      setRawHex(res.output_hex);
      setDecoded(decodeMethodOutputs(method, res.output_hex));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Read call reverted");
    } finally {
      setLoading(false);
    }
  };

  const copySnippet = async (kind: "curl" | "jsonrpc") => {
    try {
      const dataHex = buildCalldataHex();
      const rpcUrl = NETWORKS[chainId].rpcUrl;
      const text =
        kind === "curl"
          ? `curl -sS -X POST ${rpcUrl}/call -H 'content-type: application/json' -d '${JSON.stringify({
              to: address,
              data_hex: dataHex,
            })}'`
          : JSON.stringify(
              {
                jsonrpc: "2.0",
                id: 1,
                method: "fort_call",
                params: [{ to: address, data_hex: dataHex }],
              },
              null,
              2
            );
      await navigator.clipboard.writeText(text);
      setCopiedSnippet(kind);
      setTimeout(() => setCopiedSnippet(null), 1500);
    } catch {
      // ignore invalid args before copy
    }
  };

  return (
    <div className="fs-card overflow-hidden text-xs">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center justify-between gap-2 px-4 py-3 text-left transition hover:bg-slate-50 dark:hover:bg-slate-800/40"
      >
        <div className="flex flex-wrap items-center gap-2">
          {open ? (
            <ChevronDown className="h-4 w-4 text-slate-400" />
          ) : (
            <ChevronRight className="h-4 w-4 text-slate-400" />
          )}
          <span className="font-mono text-slate-400">{index + 1}.</span>
          <span className="font-mono font-bold text-slate-900 dark:text-white">{method.name}</span>
          <span className="font-mono text-[11px] text-slate-500">
            ({method.inputs.map((i) => `${i.type} ${i.name}`).join(", ")})
          </span>
        </div>
        <span className="fs-pill-muted font-mono text-[10px]">{selHex}</span>
      </button>

      {open && (
        <form
          onSubmit={onQuery}
          className="space-y-3 border-t border-slate-100 px-5 py-4 dark:border-slate-800/80"
        >
          {method.description && (
            <p className="text-[11px] text-slate-500 dark:text-slate-400">{method.description}</p>
          )}
          {method.inputs.map((inp, i) => (
            <div key={inp.name + i}>
              <div className="mb-1 flex items-center justify-between">
                <label className="font-mono text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                  {inp.name} <span className="text-slate-400">({inp.type})</span>
                </label>
                {inp.type === "uint256" && (
                  <button
                    type="button"
                    onClick={() => {
                      try {
                        const scaled = parseUnits(inputs[i] || "1", decimals).toString();
                        setInputs((prev) => prev.map((v, idx) => (idx === i ? scaled : v)));
                      } catch {
                        // ignore
                      }
                    }}
                    className="text-[10px] font-semibold text-brand-600 hover:underline dark:text-brand-400"
                  >
                    × 10^{decimals}
                  </button>
                )}
              </div>
              <input
                type="text"
                required
                value={inputs[i]}
                onChange={(e) =>
                  setInputs((prev) => prev.map((v, idx) => (idx === i ? e.target.value : v)))
                }
                placeholder={
                  inp.type === "tag32" || inp.type === "address"
                    ? "fort1... or 64-hex tag32"
                    : inp.type === "bytes4"
                      ? "0xb03c3088"
                      : inp.type === "bytes32"
                        ? "0x..."
                        : inp.type
                }
                className="fs-input font-mono text-xs"
              />
            </div>
          ))}

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              type="text"
              value={callerTag}
              onChange={(e) => setCallerTag(e.target.value)}
              placeholder="Optional caller_tag_hex (default zero)"
              className="fs-input font-mono text-[11px]"
            />
            <input
              type="number"
              min={1}
              value={height}
              onChange={(e) => setHeight(e.target.value)}
              placeholder="Optional ?height=H (latest)"
              className="fs-input font-mono text-[11px]"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" disabled={loading} className="fs-btn-primary">
              <Play className="h-3.5 w-3.5" />
              {loading ? "Calling fort_call..." : "Query"}
            </button>
            <button
              type="button"
              onClick={() => void copySnippet("curl")}
              className="fs-btn-secondary"
            >
              <Terminal className="h-3.5 w-3.5" />
              {copiedSnippet === "curl" ? "Copied curl!" : "Copy curl"}
            </button>
            <button
              type="button"
              onClick={() => void copySnippet("jsonrpc")}
              className="fs-btn-secondary"
            >
              <Copy className="h-3.5 w-3.5" />
              {copiedSnippet === "jsonrpc" ? "Copied JSON-RPC!" : "Copy JSON-RPC"}
            </button>
          </div>

          {error && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
              {error}
            </div>
          )}

          {rawHex !== null && (
            <div className="rounded-lg border border-emerald-200/80 bg-emerald-50/60 p-3 space-y-1.5 dark:border-emerald-500/30 dark:bg-emerald-500/10">
              {decoded.length > 0 ? (
                decoded.map((d) => (
                  <div key={d.name} className="flex flex-wrap items-baseline gap-2">
                    <span className="font-mono text-[11px] text-slate-500">
                      {d.name} ({d.type}):
                    </span>
                    <span className="font-mono font-bold text-slate-900 dark:text-white break-all">
                      {d.formatted}
                    </span>
                  </div>
                ))
              ) : (
                <div className="font-mono text-slate-700 dark:text-slate-200">
                  Raw: 0x{rawHex || "(empty)"}
                </div>
              )}
              <div className="font-mono text-[10px] text-slate-400">
                output_hex: 0x{rawHex}
              </div>
            </div>
          )}
        </form>
      )}
    </div>
  );
};

export const ContractReadTab: React.FC<{
  chainId: ChainId;
  address: string;
  abi: AbiMethod[];
  decimals: number;
}> = ({ chainId, address, abi, decimals }) => {
  const viewMethods = abi.filter((m) => m.mutability === "view");
  return (
    <div className="space-y-3">
      {viewMethods.length === 0 ? (
        <div className="fs-card p-8 text-center text-xs text-slate-500">
          No read methods discovered in ABI. Verify Forlica source to unlock full custom ABI views.
        </div>
      ) : (
        viewMethods.map((m, idx) => (
          <ReadMethodCard
            key={methodCanonicalSignature(m)}
            chainId={chainId}
            address={address}
            method={m}
            index={idx}
            decimals={decimals}
          />
        ))
      )}
    </div>
  );
};

const WriteMethodCard: React.FC<{
  chainId: ChainId;
  address: string;
  method: AbiMethod;
  index: number;
  decimals: number;
}> = ({ chainId, address, method, index, decimals }) => {
  const { requestWriteCall } = useApp();
  const [open, setOpen] = useState(index === 0);
  const publicInputs = method.inputs.filter((i) => !i.private);
  const [inputs, setInputs] = useState<string[]>(() => publicInputs.map(() => ""));
  const [attachedFort, setAttachedFort] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<{ txHash: string; status: string } | null>(null);

  const sig = methodCanonicalSignature(method);
  const selHex = fip4SelectorHex(sig);

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setReceipt(null);
    try {
      const fullCalldata = encodeMethodCall(method, inputs);
      const argsOnlyHex = bytesToHex(fullCalldata.slice(4), true);
      const attachedBase = attachedFort.trim()
        ? parseUnits(attachedFort.trim(), 18).toString()
        : undefined;
      const hint: Record<string, string> = {};
      publicInputs.forEach((p, idx) => {
        if (inputs[idx]) hint[p.name] = inputs[idx];
      });
      const res = await requestWriteCall({
        contractAddress: address,
        methodSignature: sig,
        selectorHex: selHex,
        calldataHex: argsOnlyHex,
        attachedFortBaseUnits: attachedBase,
        l2CircuitId: method.l2CircuitId,
        privateWitnessHint: hint,
      });
      setReceipt({ txHash: res.txHash, status: res.status });
      // Poll live finality inline
      void (async () => {
        for (let attempt = 0; attempt < 20; attempt++) {
          await new Promise((r) => setTimeout(r, 2500));
          try {
            const st = await fortscanApi.getTxStatus(chainId, res.txHash);
            if (st.status === "finalized" || st.status === "failed") {
              setReceipt({ txHash: res.txHash, status: st.status });
              break;
            }
          } catch {
            // keep polling
          }
        }
      })();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Write request cancelled or rejected");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fs-card overflow-hidden text-xs">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center justify-between gap-2 px-4 py-3 text-left transition hover:bg-slate-50 dark:hover:bg-slate-800/40"
      >
        <div className="flex flex-wrap items-center gap-2">
          {open ? (
            <ChevronDown className="h-4 w-4 text-slate-400" />
          ) : (
            <ChevronRight className="h-4 w-4 text-slate-400" />
          )}
          <span className="font-mono text-slate-400">{index + 1}.</span>
          <span className="font-mono font-bold text-slate-900 dark:text-white">{method.name}</span>
          {method.mutability === "shielded" && (
            <span className="fs-pill-shielded">FIP-114 L2 Shielded</span>
          )}
        </div>
        <span className="fs-pill-muted font-mono text-[10px]">{selHex}</span>
      </button>

      {open && (
        <form
          onSubmit={onSubmit}
          className="space-y-3 border-t border-slate-100 px-5 py-4 dark:border-slate-800/80"
        >
          {method.description && (
            <p className="text-[11px] text-slate-500 dark:text-slate-400">{method.description}</p>
          )}
          {publicInputs.map((inp, i) => (
            <div key={inp.name + i}>
              <div className="mb-1 flex items-center justify-between">
                <label className="font-mono text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                  {inp.name} <span className="text-slate-400">({inp.type})</span>
                </label>
                {inp.type === "uint256" && (
                  <button
                    type="button"
                    onClick={() => {
                      try {
                        const scaled = parseUnits(inputs[i] || "1", decimals).toString();
                        setInputs((prev) => prev.map((v, idx) => (idx === i ? scaled : v)));
                      } catch {
                        // ignore
                      }
                    }}
                    className="text-[10px] font-semibold text-brand-600 hover:underline dark:text-brand-400"
                  >
                    Scale × 10^{decimals}
                  </button>
                )}
              </div>
              <input
                type="text"
                required
                value={inputs[i]}
                onChange={(e) =>
                  setInputs((prev) => prev.map((v, idx) => (idx === i ? e.target.value : v)))
                }
                placeholder={inp.type}
                className="fs-input font-mono text-xs"
              />
            </div>
          ))}

          <div>
            <label className="fs-label mb-1 block">
              Optional FIP-115 Shielded FORT Attachment (FORT)
            </label>
            <input
              type="text"
              value={attachedFort}
              onChange={(e) => setAttachedFort(e.target.value)}
              placeholder="0.0 (optional)"
              className="fs-input font-mono text-xs"
            />
          </div>

          <button type="submit" disabled={submitting} className="fs-btn-primary">
            <Send className="h-3.5 w-3.5" />
            {submitting ? "Awaiting Honeypot Signature & STARK Proof..." : "Write via Honeypot"}
          </button>

          {error && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
              {error}
            </div>
          )}

          {receipt && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200">
              <div className="flex items-center gap-2 font-semibold">
                <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                Tx {receipt.status.toUpperCase()}
              </div>
              <Link
                to={`/tx/${receipt.txHash.replace(/^0x/i, "")}`}
                className="font-mono underline"
              >
                {receipt.txHash}
              </Link>
            </div>
          )}
        </form>
      )}
    </div>
  );
};

export const ContractWriteTab: React.FC<{
  chainId: ChainId;
  address: string;
  abi: AbiMethod[];
  decimals: number;
}> = ({ chainId, address, abi, decimals }) => {
  const { writeSession, connectWriteSession, walletBusy } = useApp();
  const writeMethods = abi.filter((m) => m.mutability !== "view");

  return (
    <div className="space-y-4">
      <div className="fs-card flex flex-wrap items-center justify-between gap-3 p-4 text-xs">
        <div className="flex items-start gap-2.5">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
          <div>
            <div className="font-bold text-slate-900 dark:text-white">
              Origin-Isolated Honeypot Write Bridge
            </div>
            <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              <code>spend_sk</code> stays exclusively inside <strong>honeypot.grexie.com</strong>.
              Honeypot dry-run simulates, displays fees for your explicit approval, proves
              FTKOAL01/FTL2PF01 STARKs locally, and returns <code>txHash</code> for live BFT tracking.
            </p>
          </div>
        </div>
        {writeSession ? (
          <span className="fs-pill-shielded">Connected: {writeSession.walletLabel}</span>
        ) : (
          <button
            type="button"
            disabled={walletBusy}
            onClick={() => void connectWriteSession([address])}
            className="fs-btn-primary"
          >
            <KeyRound className="h-3.5 w-3.5" />
            Connect Honeypot Write Bridge
          </button>
        )}
      </div>

      {writeMethods.length === 0 ? (
        <div className="fs-card p-8 text-center text-xs text-slate-500">
          No state-mutating methods in ABI. Verify contract source to expose custom write entrypoints.
        </div>
      ) : (
        writeMethods.map((m, idx) => (
          <WriteMethodCard
            key={methodCanonicalSignature(m)}
            chainId={chainId}
            address={address}
            method={m}
            index={idx}
            decimals={decimals}
          />
        ))
      )}
    </div>
  );
};
