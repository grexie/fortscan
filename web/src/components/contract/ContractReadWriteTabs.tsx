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
  Terminal,
} from "lucide-react";
import { fortscanApi } from "../../api/client";
import { NETWORKS, type ChainId } from "../../api/networks";
import {
  bytesToHex,
  decodeMethodOutputs,
  encodeMethodCall,
  extractRawTag32FromTag40,
  fip4SelectorHex,
  isValidFortAddress,
  methodCanonicalSignature,
  parseUnits,
  shellSingleQuoteEscape,
  type AbiMethod,
} from "../../codec/fip4";
import { useApp } from "../../context/AppContext";
import { formatErrorLogMeta } from "../../analytics/consoleSanitizer";

export function buildSafeCurlCommand(rpcUrl: string, address: string, dataHex: string): string {
  const cleanAddr = address.trim().toLowerCase();
  if (!isValidFortAddress(cleanAddr)) {
    throw new Error("Refusing to build curl snippet for invalid fort1... address");
  }
  const cleanData = dataHex.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]*$/.test(cleanData) || cleanData.length % 2 !== 0) {
    throw new Error("Refusing to build curl snippet for non-hex calldata");
  }
  const safeUrl = shellSingleQuoteEscape(`${rpcUrl.replace(/\/$/, "")}/call`);
  const safeBody = shellSingleQuoteEscape(
    JSON.stringify({
      to: cleanAddr,
      data_hex: cleanData,
    })
  );
  return `curl -sS -X POST '${safeUrl}' -H 'content-type: application/json' -d '${safeBody}'`;
}

async function resolveTag32ContractAllowance(
  chainId: ChainId,
  inputsMeta: AbiMethod["inputs"],
  values: string[]
): Promise<boolean> {
  let hasFort1Tag = false;
  for (let i = 0; i < inputsMeta.length; i++) {
    const inp = inputsMeta[i];
    if (
      (inp.type === "tag32" || inp.type === "tag40") &&
      (values[i] || "").trim().toLowerCase().startsWith("fort1")
    ) {
      hasFort1Tag = true;
      const addr = values[i].trim().toLowerCase();
      if (!isValidFortAddress(addr)) {
        throw new Error(`Invalid fort1... address in ${inp.type} field "${inp.name}".`);
      }
      const code = await fortscanApi.getCode(chainId, addr);
      if (!code.has_code) {
        throw new Error(
          `Blocked: "${inp.name}" is a contract-scoped ${inp.type}, NOT a user wallet address. "${addr}" has no deployed contract code on-chain; sending tokens to a raw user fort1... address hash permanently burns them! Obtain the recipient's contract-bound ${inp.type === "tag40" ? "ft1... tag40" : "64-hex tag32"} from Honeypot.`
        );
      }
    }
  }
  return hasFort1Tag;
}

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
  const computedSelHex = fip4SelectorHex(sig);
  const selectorMismatch = Boolean(
    method.selector &&
      `0x${method.selector.trim().replace(/^0x/i, "").toLowerCase()}` !== computedSelHex
  );
  const selHex = computedSelHex;
  const returnSig = method.outputs.map((o) => o.type).join(", ");

  const buildCalldataHex = (allowContractTag32 = false) => {
    if (selectorMismatch) {
      throw new Error(`ABI selector mismatch for ${sig}: declared ${method.selector} != ${computedSelHex}`);
    }
    const encoded = encodeMethodCall(method, inputs, {
      allowContractAddressHashForTag32: allowContractTag32,
      chainId,
      contractAddress: address,
    });
    return bytesToHex(encoded, false);
  };

  const onQuery = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const allowContractTag32 = await resolveTag32ContractAllowance(chainId, method.inputs, inputs);
      const dataHex = buildCalldataHex(allowContractTag32);
      const trimmedCaller = callerTag.trim();
      const resolvedCallerHex = trimmedCaller
        ? /^ft1/i.test(trimmedCaller)
          ? (extractRawTag32FromTag40(trimmedCaller) ?? trimmedCaller)
          : trimmedCaller
        : undefined;
      const res = await fortscanApi.callContract(chainId, {
        to: address,
        data_hex: dataHex,
        caller_tag_hex: resolvedCallerHex,
        height: height.trim() ? Number(height.trim()) : undefined,
      });
      setRawHex(res.output_hex);
      setDecoded(decodeMethodOutputs(method, res.output_hex));
    } catch (err) {
      console.error("[fortscan:contract] readCall failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Read call reverted");
    } finally {
      setLoading(false);
    }
  };

  const copySnippet = async (kind: "curl" | "jsonrpc") => {
    try {
      const allowContractTag32 = await resolveTag32ContractAllowance(chainId, method.inputs, inputs);
      const dataHex = buildCalldataHex(allowContractTag32);
      const rpcUrl = NETWORKS[chainId].rpcUrl;
      const text =
        kind === "curl"
          ? buildSafeCurlCommand(rpcUrl, address, dataHex)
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
    } catch (err) {
      console.error("[fortscan:contract] buildSnippet failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Cannot build snippet for invalid arguments");
    }
  };

  return (
    <div className="fs-card overflow-hidden text-[13px]">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center justify-between gap-2 bg-[#FAFAF8] px-4 py-2.5 text-left transition-colors hover:bg-[#F3F4F6] dark:bg-[#171A21] dark:hover:bg-[#1C2029]"
      >
        <div className="flex flex-wrap items-center gap-2">
          {open ? (
            <ChevronDown className="h-4 w-4 text-[#71717A]" />
          ) : (
            <ChevronRight className="h-4 w-4 text-[#71717A]" />
          )}
          <span className="font-mono text-[#71717A]">{index + 1}.</span>
          <span className="font-mono font-semibold text-[#111113] dark:text-white">
            {method.name}
          </span>
          <span className="font-mono text-[12px] text-[#71717A]">
            ({method.inputs.map((i) => `${i.type} ${i.name}`).join(", ")})
            {returnSig ? ` → ${returnSig}` : ""}
          </span>
        </div>
        <span className="fs-pill-muted font-mono">{selHex}</span>
      </button>

      {open && (
        <form
          onSubmit={onQuery}
          className="space-y-3 border-t border-[#E5E5E0] px-4 py-4 dark:border-[#20242C]"
        >
          {method.description && (
            <p className="text-[12px] text-[#71717A] dark:text-[#8B949E]">{method.description}</p>
          )}
          {method.inputs.map((inp, i) => (
            <div key={inp.name + i}>
              <div className="mb-1 flex items-center justify-between">
                <label className="font-mono text-[12px] font-medium text-[#374151] dark:text-[#C9D1D9]">
                  {inp.name} <span className="text-[#71717A]">({inp.type})</span>
                </label>
                {(inp.type === "uint256" || inp.type === "uint128") && (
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
                    className="fs-link text-[11px] font-medium"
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
                  inp.type === "tag40"
                    ? "ft1... (65-char contract+chain-bound tag40 from Honeypot)"
                    : inp.type === "bytes40"
                      ? "ft1... tag40 or 0x<80-hex bytes40>"
                      : inp.type === "tag32"
                        ? "0x<64-hex contract-scoped tag32> (never a user fort1... address)"
                        : inp.type === "address"
                          ? "fort1... contract address or 64-hex"
                          : inp.type === "bytes4"
                            ? "0x4b0d7034"
                            : inp.type === "bytes32"
                              ? "0x..."
                              : inp.type
                }
                className="fs-input font-mono"
              />
            </div>
          ))}

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              type="text"
              value={callerTag}
              onChange={(e) => setCallerTag(e.target.value)}
              placeholder="Optional caller tag (ft1... or 64-hex)"
              data-pii="true"
              className="fs-input ph-no-capture font-mono text-[12px]"
            />
            <input
              type="number"
              min={1}
              value={height}
              onChange={(e) => setHeight(e.target.value)}
              placeholder="Optional ?height=H"
              className="fs-input font-mono text-[12px]"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" disabled={loading} className="fs-btn-primary">
              <Play className="h-3.5 w-3.5" />
              {loading ? "Querying..." : "Query"}
            </button>
            <button
              type="button"
              onClick={() => void copySnippet("curl")}
              className="fs-btn-secondary"
            >
              <Terminal className="h-3.5 w-3.5" />
              {copiedSnippet === "curl" ? "Copied" : "Copy curl"}
            </button>
            <button
              type="button"
              onClick={() => void copySnippet("jsonrpc")}
              className="fs-btn-secondary"
            >
              <Copy className="h-3.5 w-3.5" />
              {copiedSnippet === "jsonrpc" ? "Copied" : "Copy JSON-RPC"}
            </button>
          </div>

          {error && (
            <div className="rounded-md border border-[#F5C2C7] bg-[#F8D7DA] px-3 py-2 text-[12px] text-[#842029] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#F5A3AB]">
              {error}
            </div>
          )}

          {rawHex !== null && (
            <div className="space-y-1 rounded-md border border-[#D1E7DD] bg-[#F0F9F4] p-3 dark:border-[#1E3A2F] dark:bg-[#10241C]">
              {decoded.length > 0 ? (
                decoded.map((d) => (
                  <div key={d.name} className="flex flex-wrap items-baseline gap-2">
                    <span className="font-mono text-[12px] text-[#71717A]">
                      {d.name} ({d.type}):
                    </span>
                    <span className="break-all font-mono font-semibold text-[#111113] dark:text-white">
                      {d.formatted}
                    </span>
                  </div>
                ))
              ) : (
                <div className="font-mono">0x{rawHex || "(empty)"}</div>
              )}
              <div className="font-mono text-[11px] text-[#71717A]">output_hex: 0x{rawHex}</div>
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
  verifiedAbi?: boolean;
}> = ({ chainId, address, abi, decimals, verifiedAbi }) => {
  const viewMethods = abi.filter((m) => m.mutability === "view");
  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 px-0.5 text-[12px] text-[#71717A] dark:text-[#8B949E]">
        <span>
          {viewMethods.length} read {viewMethods.length === 1 ? "method" : "methods"}
        </span>
        <span className={verifiedAbi ? "fs-pill-certified" : "fs-pill-muted"}>
          {verifiedAbi ? "Verified Contract ABI" : "Inferred Standard ABI"}
        </span>
      </div>
      {viewMethods.length === 0 ? (
        <div className="fs-card p-8 text-center text-[13px] text-[#71717A]">
          No read methods discovered in ABI. Verify Forlica source to unlock custom views.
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
  const { requestWriteCall, netPath } = useApp();
  const [open, setOpen] = useState(index === 0);
  const publicInputs = method.inputs.filter((i) => !i.private);
  const [inputs, setInputs] = useState<string[]>(() => publicInputs.map(() => ""));
  const [attachedFort, setAttachedFort] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<{ txHash: string; status: string } | null>(null);

  const sig = methodCanonicalSignature(method);
  const computedSelHex = fip4SelectorHex(sig);
  const selectorMismatch = Boolean(
    method.selector &&
      `0x${method.selector.trim().replace(/^0x/i, "").toLowerCase()}` !== computedSelHex
  );
  const selHex = computedSelHex;
  const hasTag40Input = publicInputs.some((i) => i.type === "tag40" || i.type === "bytes40");
  const hasTag32Input = publicInputs.some((i) => i.type === "tag32");

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setReceipt(null);
    try {
      if (selectorMismatch) {
        throw new Error(
          `Blocked: ABI selector ${method.selector} does not match SHA3-256 selector ${computedSelHex} for ${sig}`
        );
      }
      const allowContractTag32 = await resolveTag32ContractAllowance(chainId, publicInputs, inputs);
      const fullCalldata = encodeMethodCall(method, inputs, {
        allowContractAddressHashForTag32: allowContractTag32,
        chainId,
        contractAddress: address,
      });
      const argsOnlyHex = bytesToHex(fullCalldata.slice(4), true);
      const attachedBase = attachedFort.trim()
        ? parseUnits(attachedFort.trim(), 18).toString()
        : undefined;
      const res = await requestWriteCall({
        chainId,
        contractAddress: address,
        methodSignature: sig,
        selectorHex: selHex,
        calldataHex: argsOnlyHex,
        attachedFortBaseUnits: attachedBase,
        l2CircuitId: method.l2CircuitId,
      });
      setReceipt({ txHash: res.txHash, status: res.status });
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
      console.error("[fortscan:contract] writeCall failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Write request cancelled or rejected");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fs-card overflow-hidden text-[13px]">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center justify-between gap-2 bg-[#FAFAF8] px-4 py-2.5 text-left transition-colors hover:bg-[#F3F4F6] dark:bg-[#171A21] dark:hover:bg-[#1C2029]"
      >
        <div className="flex flex-wrap items-center gap-2">
          {open ? (
            <ChevronDown className="h-4 w-4 text-[#71717A]" />
          ) : (
            <ChevronRight className="h-4 w-4 text-[#71717A]" />
          )}
          <span className="font-mono text-[#71717A]">{index + 1}.</span>
          <span className="font-mono font-semibold text-[#111113] dark:text-white">
            {method.name}
          </span>
          <span className="font-mono text-[12px] text-[#71717A]">
            ({publicInputs.map((i) => `${i.type} ${i.name}`).join(", ")})
          </span>
          {method.mutability === "shielded" && (
            <span className="fs-pill-shielded">FIP-114 L2 Shielded</span>
          )}
        </div>
        <span className="fs-pill-muted font-mono">{selHex}</span>
      </button>

      {open && (
        <form
          onSubmit={onSubmit}
          className="space-y-3 border-t border-[#E5E5E0] px-4 py-4 dark:border-[#20242C]"
        >
          {method.description && (
            <p className="text-[12px] text-[#71717A] dark:text-[#8B949E]">{method.description}</p>
          )}
          {hasTag40Input && (
            <div className="rounded-md border border-[#F5D08A] bg-[#FFFBEB] px-3 py-2 text-[11.5px] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
              <strong>Contract-and-Chain-Bound tag40 Checksum:</strong> Enter the recipient&apos;s
              65-char <code>ft1...</code> Base36 <code>tag40</code> derived in Honeypot for this
              exact contract and chain ({chainId}). Checksums reject wrong-contract or cross-chain
              tags before signing.
            </div>
          )}
          {hasTag32Input && !hasTag40Input && (
            <div className="rounded-md border border-[#F5D08A] bg-[#FFFBEB] px-3 py-2 text-[11.5px] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
              <strong>Contract-Scoped tag32 Warning:</strong> Enter the recipient&apos;s 64-hex
              contract-scoped <code>tag32</code> (derived in Honeypot for this exact contract).
              Never paste a raw user <code>fort1...</code> address, as doing so burns tokens permanently.
            </div>
          )}
          {publicInputs.map((inp, i) => (
            <div key={inp.name + i}>
              <div className="mb-1 flex items-center justify-between">
                <label className="font-mono text-[12px] font-medium text-[#374151] dark:text-[#C9D1D9]">
                  {inp.name} <span className="text-[#71717A]">({inp.type})</span>
                </label>
                {(inp.type === "uint256" || inp.type === "uint128") && (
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
                    className="fs-link text-[11px] font-medium"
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
                  inp.type === "tag40"
                    ? "ft1... (65-char contract+chain-bound tag40 from Honeypot)"
                    : inp.type === "bytes40"
                      ? "ft1... tag40 or 0x<80-hex bytes40>"
                      : inp.type === "tag32"
                        ? "0x<64-hex contract-scoped tag32> (never a user fort1... address)"
                        : inp.type
                }
                className="fs-input font-mono"
              />
            </div>
          ))}

          <div>
            <label className="fs-label mb-1 block">Optional FIP-115 FORT Attachment</label>
            <input
              type="text"
              value={attachedFort}
              onChange={(e) => setAttachedFort(e.target.value)}
              placeholder="0.0 (optional)"
              className="fs-input font-mono"
            />
          </div>

          <button type="submit" disabled={submitting} className="fs-btn-primary">
            <Send className="h-3.5 w-3.5" />
            {submitting ? "Awaiting Honeypot Signature..." : "Write"}
          </button>

          {error && (
            <div className="rounded-md border border-[#F5C2C7] bg-[#F8D7DA] px-3 py-2 text-[12px] text-[#842029] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#F5A3AB]">
              {error}
            </div>
          )}

          {receipt && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#D1E7DD] bg-[#F0F9F4] p-3 text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#56D39A]">
              <div className="flex items-center gap-1.5 font-semibold">
                <CheckCircle2 className="h-4 w-4" />
                Tx {receipt.status.toUpperCase()}
              </div>
              <Link to={netPath(`/tx/${receipt.txHash.replace(/^0x/i, "")}`)} className="font-mono underline">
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
  verifiedAbi?: boolean;
}> = ({ chainId, address, abi, decimals, verifiedAbi }) => {
  const { writeSession, connectWriteSession, walletBusy } = useApp();
  const writeMethods = abi.filter((m) => m.mutability !== "view");

  return (
    <div className="space-y-3">
      <div className="fs-card flex flex-wrap items-center justify-between gap-3 p-4 text-[12.5px]">
        <div>
          <div className="flex flex-wrap items-center gap-2 font-semibold text-[#111113] dark:text-white">
            <span>Honeypot Write Bridge (Origin-Isolated)</span>
            <span className={verifiedAbi ? "fs-pill-certified" : "fs-pill-muted"}>
              {verifiedAbi ? "Verified Contract ABI" : "Inferred Standard ABI"}
            </span>
          </div>
          <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#8B949E]">
            <code>spend_sk</code> stays inside <strong>honeypot.grexie.com</strong>. Every write
            simulates and prompts for explicit confirmation inside Honeypot before submitting.
          </p>
        </div>
        {writeSession ? (
          <span className="fs-pill-shielded">Connected: {writeSession.walletLabel}</span>
        ) : (
          <button
            type="button"
            disabled={walletBusy}
            onClick={() => void connectWriteSession([address])}
            className="fs-btn-secondary"
          >
            <KeyRound className="h-3.5 w-3.5" />
            Connect to Honeypot
          </button>
        )}
      </div>

      {writeMethods.length === 0 ? (
        <div className="fs-card p-8 text-center text-[13px] text-[#71717A]">
          No state-mutating methods in ABI. Verify contract source to expose custom write methods.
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
