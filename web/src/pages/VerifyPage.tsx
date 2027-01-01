import React, { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { CheckCircle2, Plus, Trash2, Upload, XCircle } from "lucide-react";
import { fortscanApi } from "../api/client";
import { fetchDevMe, type DevMeResponse } from "../api/passkeyAuth";
import { useApp } from "../context/AppContext";
import { isValidFortAddress } from "../codec/fip4";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";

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
    mapping(tag40 => uint256) public balanceOf;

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
  const { chainId, netPath } = useApp();
  const [address, setAddress] = useState(searchParams.get("address") || "");
  const [forcVersion, setForcVersion] = useState("v0.9.5");
  const [storageTarget, setStorageTarget] = useState<"slots" | "legacy">("slots");
  const [entryFile, setEntryFile] = useState("src/Main.for");
  const [initArgsHex, setInitArgsHex] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [devSession, setDevSession] = useState<DevMeResponse | null>(null);
  const [files, setFiles] = useState<SourceFileEntry[]>([
    { path: "src/Main.for", content: SAMPLE_FORLICA },
  ]);

  useEffect(() => {
    fetchDevMe()
      .then((me) => setDevSession(me))
      .catch((err) => {
        console.error("[fortscan:verify] fetchDevMe failed", formatErrorLogMeta(err));
        setDevSession(null);
      });
  }, []);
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
      setResult({ verified: false, error: "Enter a valid Bech32m fort1... contract address." });
      return;
    }
    setSubmitting(true);
    try {
      const fileMap: Record<string, string> = {};
      for (const f of files) {
        if (f.path.trim()) fileMap[f.path.trim()] = f.content;
      }
      const res = await fortscanApi.verifyContractSource(
        {
          chainId,
          address: address.trim().toLowerCase(),
          forcVersion,
          storageTarget,
          entryFile: entryFile.trim(),
          files: fileMap,
          initArgsHex: initArgsHex.trim() || undefined,
        },
        apiKey
      );
      setResult(res);
    } catch (err) {
      console.error("[fortscan:verify] verifyContractSource failed", formatErrorLogMeta(err));
      setResult({
        verified: false,
        error: err instanceof Error ? err.message : "Verification request failed",
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
          Verify &amp; Publish Contract Source Code
        </h1>
        <p className="mt-1 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
          Deterministic <code>forc</code> compilation verifying{" "}
          <code>SHA3-256(component_bytes) == on-chain code_hash</code>.
        </p>
      </div>

      <form onSubmit={onSubmit} className="fs-card space-y-5 p-5 text-[13px]">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="sm:col-span-2">
            <label className="fs-label mb-1.5 block">Contract Address (fort1...)</label>
            <input
              type="text"
              required
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="fort1t3quaxxvfrmlk9rtvftddn7wv7khzfsdntv76tq7wnvpz77vhdpq2cy7kj"
              className="fs-input font-mono"
            />
          </div>

          <div>
            <label className="fs-label mb-1.5 block">Compiler Version (forc)</label>
            <select
              value={forcVersion}
              onChange={(e) => setForcVersion(e.target.value)}
              className="fs-input font-mono"
            >
              <option value="v0.9.5">forc v0.9.5 (Protocol V18 / 128 KiB Cap, FIP-119 Liquidity Pool &amp; Hardened DAO)</option>
              <option value="v0.9.4">forc v0.9.4 (Protocol V17 / tag40 Base36, FIP-1967 DAO Proxy &amp; Hardened FRI)</option>
              <option value="v0.9.0">forc v0.9.0 (Protocol V17 / Hardened FRI &amp; FIP-118)</option>
              <option value="v0.8.11">forc v0.8.11 (Protocol V16 / &gt;100b Proven FRI)</option>
              <option value="v0.8.10">forc v0.8.10 (Protocol V16 / &gt;100b Proven FRI)</option>
              <option value="v0.8.9">forc v0.8.9 (Protocol V16 / FIP-117)</option>
              <option value="v0.8.8">forc v0.8.8 (Protocol V15 / FIP-117)</option>
              <option value="v0.8.7">forc v0.8.7 (Protocol V14)</option>
              <option value="v0.8.4">forc v0.8.4 (Protocol V14)</option>
              <option value="v0.8.3">forc v0.8.3 (Protocol V14)</option>
            </select>
          </div>

          <div>
            <label className="fs-label mb-1.5 block">Storage Target (--storage)</label>
            <select
              value={storageTarget}
              onChange={(e) => setStorageTarget(e.target.value as "slots" | "legacy")}
              className="fs-input font-mono"
            >
              <option value="slots">--storage slots (forlica-slots-v1)</option>
              <option value="legacy">--storage legacy (KV compatibility)</option>
            </select>
          </div>

          <div>
            <label className="fs-label mb-1.5 block">Entry Source File</label>
            <input
              type="text"
              required
              value={entryFile}
              onChange={(e) => setEntryFile(e.target.value)}
              className="fs-input font-mono"
            />
          </div>

          <div>
            <label className="fs-label mb-1.5 block">Constructor init (0x00000000) Args Hex</label>
            <input
              type="text"
              value={initArgsHex}
              onChange={(e) => setInitArgsHex(e.target.value)}
              placeholder="0x... (optional)"
              className="fs-input font-mono"
            />
          </div>

          <div className="sm:col-span-2">
            <label className="fs-label mb-1.5 block">
              Fortscan Verify API Key (<code>X-API-Key</code>)
              {devSession && (
                <span
                  data-pii="true"
                  className="ph-no-capture ml-2 font-normal normal-case text-[#157347] dark:text-[#6EE7B7]"
                >
                  (Optional — signed in via Passkey as {devSession.account.handle}, 5 verifications/min)
                </span>
              )}
            </label>
            <input
              type="password"
              required={!devSession}
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder={
                devSession
                  ? "Optional override key (leave blank to use signed-in Passkey session)"
                  : "fs_live_... or fs_tmp_... (or sign in with a Passkey on /developers)"
              }
              data-pii="true"
              className="fs-input ph-no-capture font-mono"
            />
          </div>
        </div>

        <div data-pii="true" className="ph-no-capture space-y-3">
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
                  data-pii="true"
                  className="hidden ph-no-capture"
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
              className="overflow-hidden rounded-lg border border-[#D5DAE0] dark:border-[#2B303B]"
            >
              <div className="flex items-center justify-between gap-2 border-b border-[#E5E5E0] bg-[#F7F7F5] px-3 py-2 dark:border-[#242830] dark:bg-[#171A21]">
                <input
                  type="text"
                  value={f.path}
                  onChange={(e) =>
                    setFiles((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, path: e.target.value } : item))
                    )
                  }
                  className="w-full bg-transparent font-mono text-[12px] font-medium text-[#111113] focus:outline-none dark:text-[#EAECEF]"
                />
                {files.length > 1 && (
                  <button
                    type="button"
                    onClick={() => removeFile(idx)}
                    className="rounded p-1 text-[#9CA3AF] hover:text-[#DC2626]"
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
                className="w-full bg-[#0F1117] p-3 font-mono text-[12px] leading-relaxed text-[#E6EDF3] focus:outline-none"
              />
            </div>
          ))}
        </div>

        <div className="flex items-center justify-between gap-3 border-t border-[#E5E5E0] pt-4 dark:border-[#20242C]">
          <span className="font-mono text-[11.5px] text-[#71717A]">Chain {chainId}</span>
          <button type="submit" disabled={submitting} className="fs-btn-primary px-4 py-2">
            {submitting ? "Compiling & Verifying..." : "Verify & Publish"}
          </button>
        </div>
      </form>

      {result && (
        <div
          className={`fs-card p-4 text-[13px] ${
            result.verified
              ? "border-[#D1E7DD] bg-[#F0F9F4] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#56D39A]"
              : "border-[#F5C2C7] bg-[#F8D7DA] text-[#842029] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#F5A3AB]"
          }`}
        >
          <div className="flex items-center gap-2 font-semibold">
            {result.verified ? <CheckCircle2 className="h-4 w-4" /> : <XCircle className="h-4 w-4" />}
            {result.verified ? "Contract Source Verified" : "Verification Failed"}
          </div>
          <p className="mt-1">{result.message || result.error}</p>
          {(result.code_sha256) && (
            <div className="mt-1.5 font-mono text-[11.5px]">
              Compiled SHA3-256: {result.code_sha256}
              {result.onchain_code_hash ? `, On-chain: ${result.onchain_code_hash}` : ""}
            </div>
          )}
          {result.verified && (
            <Link
              to={netPath(`/contract/${address.trim().toLowerCase()}#code`)}
              className="fs-btn-primary mt-3 inline-flex"
            >
              View Verified Contract →
            </Link>
          )}
        </div>
      )}
    </div>
  );
};
