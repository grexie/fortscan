import React, { useState } from "react";
import { Database, KeyRound, Layers, Search, ShieldCheck } from "lucide-react";
import { fortscanApi } from "../../api/client";
import type { CustodyBucketRpc, CustodyInfoRpc, VerifiedSourceBundle } from "../../api/types";
import type { ChainId } from "../../api/networks";
import {
  computeLegacyBalanceKeyHex,
  computeMappingSlotKey,
  formatUnits,
} from "../../codec/fip4";
import { HashText } from "../CopyButton";

const FRC134_ASSURANCE_CLASSES = [
  { tag: 0, name: "Unreserved", backing: "Shared vault available balance", exclusive: "No", risk: "Bounded locally by provider policy" },
  { tag: 1, name: "Bonded", backing: "Shared vault + bond balance", exclusive: "No", risk: "Pro-rata insolvency + seq equivocation slashing" },
  { tag: 2, name: "TrustedRouter", backing: "Router unpartitioned collateral", exclusive: "No", risk: "Bond slashing + local reputation" },
  { tag: 3, name: "Reserved", backing: "Direct FIP-115 ReservedBucket", exclusive: "Yes", risk: "Strictly bounded: outstanding <= bucket.balance" },
  { tag: 4, name: "GuaranteedRouter", backing: "Provider-scoped FIP-115 alloc[R,P]", exclusive: "Yes", risk: "Strictly bounded by immutable FRC-134 + FIP-115" },
];

export const ContractStorageTab: React.FC<{
  chainId: ChainId;
  address: string;
  storageMode: string | null;
  custody: CustodyInfoRpc | null;
  sourceBundle: VerifiedSourceBundle | null;
  isFrc134: boolean;
}> = ({ chainId, address, storageMode, custody, sourceBundle, isFrc134 }) => {
  const [slotKeyHex, setSlotKeyHex] = useState(
    "0000000000000000000000000000000000000000000000000000000000000000"
  );
  const [histHeight, setHistHeight] = useState("");
  const [slotResult, setSlotResult] = useState<{
    value_hex: string | null;
    height: number;
    state_root: string;
    proof?: any;
  } | null>(null);
  const [slotLoading, setSlotLoading] = useState(false);
  const [slotErr, setSlotErr] = useState<string | null>(null);

  // Mapping key helper state
  const [mapSlotIndex, setMapSlotIndex] = useState("4");
  const [mapKeyInput, setMapKeyInput] = useState("");
  const [mapKeyType, setMapKeyType] = useState<"tag32" | "fort1" | "bytes32" | "uint256">("tag32");
  const [mapMode, setMapMode] = useState<"slots" | "legacy">("slots");
  const [derivedKey, setDerivedKey] = useState("");

  // FIP-115 Bucket lookup
  const [bucketIdInput, setBucketIdInput] = useState("");
  const [bucketRes, setBucketRes] = useState<CustodyBucketRpc | null>(null);
  const [bucketErr, setBucketErr] = useState<string | null>(null);
  const [bucketLoading, setBucketLoading] = useState(false);

  const readSlot = async (keyOverride?: string, includeProof = false) => {
    const key = (keyOverride ?? slotKeyHex).trim().replace(/^0x/i, "");
    if (!key) return;
    setSlotLoading(true);
    setSlotErr(null);
    try {
      const h = histHeight.trim() ? Number(histHeight.trim()) : undefined;
      const val = await fortscanApi.getStorageAt(chainId, address, key, h);
      let proof: any = undefined;
      if (includeProof && h === undefined) {
        try {
          proof = await fortscanApi.getStorageProof(chainId, address, key);
        } catch {
          // Proof optional if node lacks SMT snapshot
        }
      }
      setSlotResult({ ...val, proof });
    } catch (e) {
      setSlotErr(e instanceof Error ? e.message : "Failed to read storage slot");
    } finally {
      setSlotLoading(false);
    }
  };

  const deriveMappingKey = () => {
    try {
      setSlotErr(null);
      const key =
        mapMode === "legacy"
          ? computeLegacyBalanceKeyHex(mapKeyInput)
          : computeMappingSlotKey(mapSlotIndex, mapKeyInput, mapKeyType);
      setDerivedKey(key);
      setSlotKeyHex(key);
    } catch (e) {
      setSlotErr(e instanceof Error ? e.message : "Failed to derive mapping key");
    }
  };

  const inspectBucket = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = bucketIdInput.trim().replace(/^0x/i, "");
    if (!id) return;
    setBucketLoading(true);
    setBucketErr(null);
    try {
      const h = histHeight.trim() ? Number(histHeight.trim()) : undefined;
      const res = await fortscanApi.getCustodyBucket(chainId, address, id, h);
      setBucketRes(res);
    } catch (err) {
      setBucketErr(err instanceof Error ? err.message : "Bucket lookup failed");
    } finally {
      setBucketLoading(false);
    }
  };

  return (
    <div className="space-y-5 text-xs">
      {/* 1. Raw + Historical (?height=H) Slot Reader + Merkle Proof */}
      <div className="fs-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Database className="h-4 w-4 text-brand-500" />
              Live & Historical Storage Slot Inspector (<code>?height=H</code>)
            </h3>
            <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              Query raw 32-byte slots via <code>GET /storage/{`{addr}`}/{`{key}`}</code> (with
              optional historical height) and fetch atomic Sparse Merkle Proofs via{" "}
              <code>GET /proof/storage/...</code>.
            </p>
          </div>
          {storageMode && (
            <span className="fs-pill-certified font-mono">Storage Mode: {storageMode}</span>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="md:col-span-3">
            <label className="fs-label mb-1 block">Storage Key (Hex)</label>
            <input
              type="text"
              value={slotKeyHex}
              onChange={(e) => setSlotKeyHex(e.target.value)}
              placeholder="0x0000...0000"
              className="fs-input font-mono text-xs"
            />
          </div>
          <div>
            <label className="fs-label mb-1 block">Historical Height (Optional)</label>
            <input
              type="number"
              min={1}
              value={histHeight}
              onChange={(e) => setHistHeight(e.target.value)}
              placeholder="Latest"
              className="fs-input font-mono text-xs"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={slotLoading}
            onClick={() => void readSlot(undefined, false)}
            className="fs-btn-primary"
          >
            <Search className="h-3.5 w-3.5" />
            {slotLoading ? "Reading..." : "Read Slot"}
          </button>
          <button
            type="button"
            disabled={slotLoading || Boolean(histHeight.trim())}
            onClick={() => void readSlot(undefined, true)}
            className="fs-btn-secondary"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            Read + SMT Merkle Proof
          </button>
        </div>

        {slotErr && (
          <div className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-rose-800 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
            {slotErr}
          </div>
        )}

        {slotResult && (
          <div className="rounded-xl border border-slate-200 bg-slate-50/80 p-4 space-y-2 dark:border-slate-800 dark:bg-slate-900/50">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-slate-700 dark:text-slate-200">
                Value at Height #{slotResult.height.toLocaleString()}
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                state_root: {slotResult.state_root.slice(0, 14)}…
              </span>
            </div>
            <pre className="overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-emerald-300 break-all">
              {slotResult.value_hex ? `0x${slotResult.value_hex}` : "null (unwritten / zero slot)"}
            </pre>
            {slotResult.proof && (
              <details className="pt-1">
                <summary className="cursor-pointer font-semibold text-brand-600 dark:text-brand-400">
                  View Sparse Merkle Proof ({slotResult.proof.proof?.length ?? 0} sibling steps)
                </summary>
                <pre className="mt-2 max-h-60 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[10px] text-slate-300">
                  {JSON.stringify(slotResult.proof, null, 2)}
                </pre>
              </details>
            )}
          </div>
        )}
      </div>

      {/* 2. Verified `forlica-slots-v1` State Layout Auto-Decoder */}
      {sourceBundle?.layout?.fields && sourceBundle.layout.fields.length > 0 && (
        <div className="fs-card p-5 space-y-3">
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">
            Verified State Variables (<code>{sourceBundle.layout.version}</code>)
          </h3>
          <div className="divide-y divide-slate-100 rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
            {sourceBundle.layout.fields.map((f) => (
              <div
                key={f.name + f.slot}
                className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5"
              >
                <div>
                  <span className="font-mono font-bold text-slate-900 dark:text-white">
                    {f.name}
                  </span>
                  <span className="ml-2 font-mono text-[11px] text-slate-500">{f.type}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-slate-400">slot {f.slot}</span>
                  <button
                    type="button"
                    onClick={() => {
                      const padded = f.slot.startsWith("0x")
                        ? f.slot.slice(2).padStart(64, "0")
                        : BigInt(f.slot).toString(16).padStart(64, "0");
                      setSlotKeyHex(padded);
                      void readSlot(padded, false);
                    }}
                    className="fs-btn-secondary py-1 text-[11px]"
                  >
                    Inspect
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 3. tag32 / fort1 Mapping Key Helper */}
      <div className="fs-card p-5 space-y-4">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <KeyRound className="h-4 w-4 text-amber-500" />
            <code>tag32</code> / <code>fort1</code> Mapping Key Helper
          </h3>
          <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
            Compute deterministic <code>forlica-slots-v1</code> mapping slots (
            <code>keccak256(K || P)</code>) or legacy FRC-20 keys (<code>b:&lt;tag32&gt;</code>) and
            read directly.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <div>
            <label className="fs-label mb-1 block">Layout Mode</label>
            <select
              value={mapMode}
              onChange={(e) => setMapMode(e.target.value as "slots" | "legacy")}
              className="fs-input text-xs"
            >
              <option value="slots">forlica-slots-v1 (keccak256)</option>
              <option value="legacy">Legacy KV (b:&lt;tag32&gt;)</option>
            </select>
          </div>
          {mapMode === "slots" && (
            <>
              <div>
                <label className="fs-label mb-1 block">Parent Slot (P)</label>
                <input
                  type="text"
                  value={mapSlotIndex}
                  onChange={(e) => setMapSlotIndex(e.target.value)}
                  className="fs-input font-mono text-xs"
                />
              </div>
              <div>
                <label className="fs-label mb-1 block">Key Type</label>
                <select
                  value={mapKeyType}
                  onChange={(e) => setMapKeyType(e.target.value as any)}
                  className="fs-input text-xs"
                >
                  <option value="tag32">tag32 (64-hex)</option>
                  <option value="fort1">fort1... address</option>
                  <option value="bytes32">bytes32</option>
                  <option value="uint256">uint256</option>
                </select>
              </div>
            </>
          )}
          <div className={mapMode === "legacy" ? "sm:col-span-3" : ""}>
            <label className="fs-label mb-1 block">Mapping Key (K)</label>
            <input
              type="text"
              value={mapKeyInput}
              onChange={(e) => setMapKeyInput(e.target.value)}
              placeholder="fort1... or 0x..."
              className="fs-input font-mono text-xs"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={deriveMappingKey} className="fs-btn-secondary">
            Derive Slot Key
          </button>
          {derivedKey && (
            <button
              type="button"
              onClick={() => void readSlot(derivedKey, false)}
              className="fs-btn-primary"
            >
              Read Derived Slot
            </button>
          )}
        </div>
        {derivedKey && (
          <div className="text-[11px] text-slate-500">
            Derived Key: <HashText value={derivedKey} full />
          </div>
        )}
      </div>

      {/* 4. FIP-115 Shielded Custody & Reserved Bucket Inspector */}
      <div className="fs-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <Layers className="h-4 w-4 text-indigo-500" />
            FIP-115 Shielded Custody & Bucket Inspector
          </h3>
          {custody?.fip115_active && <span className="fs-pill-certified">FIP-115 Active</span>}
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-xl border border-slate-200/80 p-3 dark:border-slate-800">
            <div className="fs-label">Custody Balance</div>
            <div className="mt-1 font-mono text-sm font-bold">
              {formatUnits(custody?.custody_balance ?? "0", 18, 6)} FORT
            </div>
          </div>
          <div className="rounded-xl border border-slate-200/80 p-3 dark:border-slate-800">
            <div className="fs-label">Reserved Total</div>
            <div className="mt-1 font-mono text-sm font-bold">
              {formatUnits(custody?.reserved_total ?? "0", 18, 6)} FORT
            </div>
          </div>
          <div className="rounded-xl border border-slate-200/80 p-3 dark:border-slate-800">
            <div className="fs-label">Free Balance</div>
            <div className="mt-1 font-mono text-sm font-bold">
              {formatUnits(custody?.free_balance ?? "0", 18, 6)} FORT
            </div>
          </div>
          <div className="rounded-xl border border-slate-200/80 p-3 dark:border-slate-800">
            <div className="fs-label">Active Buckets</div>
            <div className="mt-1 font-mono text-sm font-bold">
              {custody?.active_bucket_count ?? 0}
            </div>
          </div>
        </div>

        <form onSubmit={inspectBucket} className="flex flex-wrap gap-2">
          <input
            type="text"
            value={bucketIdInput}
            onChange={(e) => setBucketIdInput(e.target.value)}
            placeholder="Inspect FIP-115 ReservedBucket ID (32-byte hex)"
            className="fs-input flex-1 font-mono text-xs"
          />
          <button type="submit" disabled={bucketLoading} className="fs-btn-secondary">
            {bucketLoading ? "Fetching..." : "Inspect Bucket"}
          </button>
        </form>

        {bucketErr && <div className="text-rose-600 dark:text-rose-400">{bucketErr}</div>}

        {bucketRes && (
          <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
            {!bucketRes.exists ? (
              <div className="text-slate-500">
                Bucket <code>0x{bucketRes.bucket_id}</code> does not exist at height #{bucketRes.height}.
              </div>
            ) : (
              <dl className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div>
                  <dt className="fs-label">Effective State</dt>
                  <dd className="font-mono font-bold text-emerald-600 dark:text-emerald-400">
                    {bucketRes.effective_state} (stored: {bucketRes.state})
                  </dd>
                </div>
                <div>
                  <dt className="fs-label">Epoch</dt>
                  <dd className="font-mono">{bucketRes.epoch}</dd>
                </div>
                <div>
                  <dt className="fs-label">Balance / Encumbered / Unencumbered</dt>
                  <dd className="font-mono">
                    {formatUnits(bucketRes.balance ?? "0", 18, 6)} /{" "}
                    {formatUnits(bucketRes.encumbered_balance ?? "0", 18, 6)} /{" "}
                    {formatUnits(bucketRes.unencumbered_balance ?? "0", 18, 6)} FORT
                  </dd>
                </div>
                <div>
                  <dt className="fs-label">Deadlines (Acceptance Expiry / Final Reclaim)</dt>
                  <dd className="font-mono">
                    #{bucketRes.acceptance_expiry} / #{bucketRes.final_reclaim_height}
                  </dd>
                </div>
                <div>
                  <dt className="fs-label">Owner ID Commitment</dt>
                  <dd>
                    <HashText value={`0x${bucketRes.owner_id}`} />
                  </dd>
                </div>
                <div>
                  <dt className="fs-label">Beneficiary ID Commitment</dt>
                  <dd>
                    <HashText value={`0x${bucketRes.beneficiary_id}`} />
                  </dd>
                </div>
              </dl>
            )}
          </div>
        )}
      </div>

      {/* 5. Specialized FRC-134 Settlement Inspector (Phase 1C Spec) */}
      {isFrc134 && (
        <div className="fs-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <ShieldCheck className="h-4 w-4 text-emerald-500" />
              FRC-134 Decentralised Service Settlement Reference
            </h3>
            <span className="fs-pill-certified">IFRC134Settlement · 0x235169ae</span>
          </div>
          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            <code>FRC-134</code> enforces beneficiary exclusivity, consumer veto windows (
            <code>T_veto_consumer = T_delivered + satisfaction_blocks</code>), and Tier 1 / Tier 2
            batch settlement strictly inside immutable contract bytecode over FIP-115 buckets.
          </p>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11px]">
              <thead className="border-b border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-900/50">
                <tr>
                  <th className="px-3 py-2">Tag</th>
                  <th className="px-3 py-2">Assurance Class</th>
                  <th className="px-3 py-2">Collateral Backing</th>
                  <th className="px-3 py-2">Exclusive</th>
                  <th className="px-3 py-2">Loss Guarantee</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {FRC134_ASSURANCE_CLASSES.map((c) => (
                  <tr key={c.tag}>
                    <td className="px-3 py-2 font-mono">{c.tag}</td>
                    <td className="px-3 py-2 font-mono font-bold">{c.name}</td>
                    <td className="px-3 py-2">{c.backing}</td>
                    <td className="px-3 py-2">
                      <span className={c.exclusive === "Yes" ? "fs-pill-shielded" : "fs-pill-muted"}>
                        {c.exclusive}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-slate-500 dark:text-slate-400">{c.risk}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
