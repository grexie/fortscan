import React, { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { CheckCircle2, FileCode2, Plus, ShieldCheck, Trash2, Upload, XCircle } from "lucide-react";
import { fortscanApi } from "../api/client";
import { useApp } from "../context/AppContext";
import { isValidFortAddress } from "../codec/fip4";

interface SourceFileEntry {
  path: string;
  content: string;
}

const SAMPLE_FORLICA = `pragma forlica ^0.1.0;

contract ExampleToken {
    string public name;
    string public symbol;
    u8 public decimals;
    uint256 public totalSupply;
    mapping(tag32 => uint256) public balanceOf;

    function init(string memory _name, string memory _symbol, u8 _decimals, uint256 _supply) external {
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        totalSupply = _supply;
        balanceOf[msg.callerTag] = _supply;
    }
}
`;

export const VerifyPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { chainId } = useApp();
  const [address, setAddress] = useState(searchParams.get("address") || "");
  const [forcVersion, setForcVersion] = useState("v0.8.3");
  const [storageTarget, setStorageTarget] = useState<"slots" | "legacy">("slots");
  const [entryFile, setEntryFile] = useState("src/Main.for");
  const [initArgsHex, setInitArgsHex] = useState("");
  const [files, setFiles] = useState<SourceFileEntry[]>([
    { path: "src/Main.for", content: SAMPLE_FORLICA },
  ]);
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<{
    verified: boolean;
    code_sha256?: string;
    onchain_code_hash?: string;
    message?: string;
    error?: string;
  } | null>(null);

  const addFile = () => {
    setFiles((prev) => [...prev, { path: `src/Import${prev.length}.for`, content: "" }]);
  };

  const removeFile = (idx: number) => {
    setFiles((prev) => prev.filter((_, i) => i !== idx));
  };

  const onUploadFiles = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;
    const loaded: SourceFileEntry[] = [];
    for (const f of Array.from(fileList)) {
      const content = await f.text();
      loaded.push({ path: f.name, content });
    }
    setFiles(loaded);
    setEntryFile(loaded[0].path);
  };

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setResult(null);
    if (!isValidFortAddress(address)) {
      setResult({ verified: false, error: "Please enter a valid Bech32m fort1... contract address." });
      return;
    }
    setSubmitting(true);
    try {
      const fileMap: Record<string, string> = {};
      for (const f of files) {
        if (f.path.trim()) fileMap[f.path.trim()] = f.content;
      }
      const res = await fortscanApi.verifyContractSource({
        chainId,
        address: address.trim().toLowerCase(),
        forcVersion,
        storageTarget,
        entryFile: entryFile.trim(),
        files: fileMap,
        initArgsHex: initArgsHex.trim() || undefined,
      });
      setResult(res);
    } catch (err) {
      setResult({
        verified: false,
        error: err instanceof Error ? err.message : "Verification request failed",
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-bold text-slate-900 dark:text-white">
          <ShieldCheck className="h-5 w-5 text-emerald-500" />
          Deterministic Forlica (<code>forc</code>) Source Verification
        </h1>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Compile multi-file <code>.for</code> sources deterministically in our sandboxed{" "}
          <code>forc</code> verifier, verify{" "}
          <code>SHA-256(out.solid) == on-chain code_hash</code>, and publish source + FIP-4 JSON
          ABI + <code>forlica-slots-v1</code> layout to <code>/sources</code> S3 VFS.
        </p>
      </div>

      <form onSubmit={onSubmit} className="fs-card space-y-5 p-6 text-xs">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="sm:col-span-2">
            <label className="fs-label mb-1.5 block">Contract Address (Bech32m fort1...)</label>
            <input
              type="text"
              required
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9"
              className="fs-input font-mono text-xs"
            />
          </div>

          <div>
            <label className="fs-label mb-1.5 block">Pinned forc Compiler Version</label>
            <select
              value={forcVersion}
              onChange={(e) => setForcVersion(e.target.value)}
              className="fs-input font-mono text-xs"
            >
              <option value="v0.8.3">forc v0.8.3 (Protocol V14 · Latest)</option>
              <option value="v0.8.2">forc v0.8.2 (Protocol V13)</option>
              <option value="v0.8.0">forc v0.8.0 (Protocol V13)</option>
              <option value="v0.7.3">forc v0.7.3 (Protocol V12)</option>
            </select>
          </div>

          <div>
            <label className="fs-label mb-1.5 block">Storage Target Flag (--storage)</label>
            <select
              value={storageTarget}
              onChange={(e) => setStorageTarget(e.target.value as "slots" | "legacy")}
              className="fs-input font-mono text-xs"
            >
              <option value="slots">--storage slots (forlica-slots-v1 · Default V7+)</option>
              <option value="legacy">--storage legacy (KV compatibility mode)</option>
            </select>
          </div>

          <div>
            <label className="fs-label mb-1.5 block">Entry Source File</label>
            <input
              type="text"
              required
              value={entryFile}
              onChange={(e) => setEntryFile(e.target.value)}
              className="fs-input font-mono text-xs"
            />
          </div>

          <div>
            <label className="fs-label mb-1.5 block">
              Optional Constructor init (0x00000000) Args Hex
            </label>
            <input
              type="text"
              value={initArgsHex}
              onChange={(e) => setInitArgsHex(e.target.value)}
              placeholder="0x..."
              className="fs-input font-mono text-xs"
            />
          </div>
        </div>

        {/* Multi-file Source Editor */}
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="fs-label">Forlica (.for) Source Files</span>
            <div className="flex items-center gap-2">
              <label className="fs-btn-secondary cursor-pointer">
                <Upload className="h-3.5 w-3.5" />
                Upload .for Files
                <input
                  type="file"
                  multiple
                  accept=".for,.txt,.json"
                  onChange={(e) => void onUploadFiles(e)}
                  className="hidden"
                />
              </label>
              <button type="button" onClick={addFile} className="fs-btn-secondary">
                <Plus className="h-3.5 w-3.5" />
                Add File
              </button>
            </div>
          </div>

          {files.map((f, idx) => (
            <div
              key={idx}
              className="overflow-hidden rounded-xl border border-slate-200 dark:border-slate-700"
            >
              <div className="flex items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-3 py-2 dark:border-slate-700 dark:bg-slate-900/60">
                <div className="flex items-center gap-2 flex-1">
                  <FileCode2 className="h-3.5 w-3.5 text-brand-500" />
                  <input
                    type="text"
                    value={f.path}
                    onChange={(e) =>
                      setFiles((prev) =>
                        prev.map((item, i) => (i === idx ? { ...item, path: e.target.value } : item))
                      )
                    }
                    className="w-full bg-transparent font-mono text-xs font-semibold text-slate-800 focus:outline-none dark:text-slate-100"
                  />
                </div>
                {files.length > 1 && (
                  <button
                    type="button"
                    onClick={() => removeFile(idx)}
                    className="rounded p-1 text-slate-400 hover:text-rose-500"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
              <textarea
                rows={10}
                value={f.content}
                onChange={(e) =>
                  setFiles((prev) =>
                    prev.map((item, i) => (i === idx ? { ...item, content: e.target.value } : item))
                  )
                }
                spellCheck={false}
                className="w-full bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-100 focus:outline-none"
              />
            </div>
          ))}
        </div>

        <div className="flex items-center justify-between gap-3 pt-2">
          <span className="text-[11px] text-slate-500 dark:text-slate-400">
            Target network: Chain {chainId} · Deterministic SHA-256 verification
          </span>
          <button type="submit" disabled={submitting} className="fs-btn-primary px-5 py-2.5">
            <ShieldCheck className="h-4 w-4" />
            {submitting ? "Compiling & Verifying..." : "Verify & Publish Source"}
          </button>
        </div>
      </form>

      {result && (
        <div
          className={`fs-card p-5 text-xs ${
            result.verified
              ? "border-emerald-300 bg-emerald-50/70 text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200"
              : "border-rose-300 bg-rose-50/70 text-rose-900 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200"
          }`}
        >
          <div className="flex items-center gap-2 font-bold">
            {result.verified ? (
              <CheckCircle2 className="h-4 w-4 text-emerald-500" />
            ) : (
              <XCircle className="h-4 w-4 text-rose-500" />
            )}
            {result.verified
              ? "Contract Source Deterministically Verified!"
              : "Verification Failed"}
          </div>
          <p className="mt-1.5">{result.message || result.error}</p>
          {result.code_sha256 && (
            <div className="mt-2 font-mono text-[11px]">
              Compiled SHA-256: {result.code_sha256}
              {result.onchain_code_hash ? ` · On-chain: ${result.onchain_code_hash}` : ""}
            </div>
          )}
          {result.verified && (
            <Link
              to={`/contract/${address.trim().toLowerCase()}#code`}
              className="fs-btn-primary mt-3 inline-flex"
            >
              View Verified Contract Code →
            </Link>
          )}
        </div>
      )}
    </div>
  );
};
