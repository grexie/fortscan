import React, { useState } from "react";
import { Search, ShieldCheck } from "lucide-react";
import { fortscanApi } from "../../api/client";
import type { CustodyBucketRpc, CustodyInfoRpc, VerifiedSourceBundle } from "../../api/types";
import type { ChainId } from "../../api/networks";
import {
  computeLegacyBalanceKeyHex,
  computeMappingSlotKey,
  formatUnits,
} from "../../codec/fip4";
import { HashText } from "../CopyButton";
import { formatErrorLogMeta } from "../../analytics/consoleSanitizer";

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

  const [mapSlotIndex, setMapSlotIndex] = useState("4");
  const [mapKeyInput, setMapKeyInput] = useState("");
  const [mapKeyType, setMapKeyType] = useState<"tag40" | "tag32" | "fort1" | "bytes32" | "uint256">("tag40");
  const [mapMode, setMapMode] = useState<"slots" | "legacy">("slots");
  const [derivedKey, setDerivedKey] = useState("");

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
          // optional SMT proof
        }
      }
      setSlotResult({ ...val, proof });
    } catch (e) {
      console.error("[fortscan:storage] getStorageAt failed", formatErrorLogMeta(e));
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
      console.error("[fortscan:storage] deriveMappingKey failed", formatErrorLogMeta(e));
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
      console.error("[fortscan:storage] getCustodyBucket failed", formatErrorLogMeta(err));
      setBucketErr(err instanceof Error ? err.message : "Bucket lookup failed");
    } finally {
      setBucketLoading(false);
    }
  };

  return (
    <div className="space-y-4 text-[13px]">
      {/* 1. Raw & Historical Storage Slot Reader */}
      <div className="fs-card p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Storage Slot Reader (<code>?height=H</code>)
            </h3>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#8B949E]">
              Query raw 32-byte slots via <code>GET /storage/{`{addr}`}/{`{key}`}</code> and fetch
              Sparse Merkle Proofs.
            </p>
          </div>
          {storageMode && <span className="fs-pill-muted font-mono">mode: {storageMode}</span>}
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="md:col-span-3">
            <label className="fs-label mb-1 block">Storage Key (Hex)</label>
            <input
              type="text"
              value={slotKeyHex}
              onChange={(e) => setSlotKeyHex(e.target.value)}
              placeholder="0x0000...0000"
              className="fs-input font-mono"
            />
          </div>
          <div>
            <label className="fs-label mb-1 block">Historical Height</label>
            <input
              type="number"
              min={1}
              value={histHeight}
              onChange={(e) => setHistHeight(e.target.value)}
              placeholder="Latest"
              className="fs-input font-mono"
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
            Read + SMT Proof
          </button>
        </div>

        {slotErr && (
          <div className="rounded-md border border-[#F5C2C7] bg-[#F8D7DA] px-3 py-2 text-[12px] text-[#842029] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#F5A3AB]">
            {slotErr}
          </div>
        )}

        {slotResult && (
          <div className="rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-3.5 space-y-2 dark:border-[#242830] dark:bg-[#171A21]">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
              <span className="font-medium">Height #{slotResult.height.toLocaleString()}</span>
              <span className="font-mono text-[#71717A]">
                state_root: {slotResult.state_root.slice(0, 14)}…
              </span>
            </div>
            <pre className="overflow-auto break-all rounded bg-[#0F1117] p-3 font-mono text-[11.5px] text-[#56D39A]">
              {slotResult.value_hex ? `0x${slotResult.value_hex}` : "null (zero / unwritten slot)"}
            </pre>
            {slotResult.proof && (
              <details>
                <summary className="fs-link cursor-pointer text-[12px] font-medium">
                  View Sparse Merkle Proof ({slotResult.proof.proof?.length ?? 0} sibling steps)
                </summary>
                <pre className="mt-2 max-h-60 overflow-auto rounded bg-[#0F1117] p-3 font-mono text-[11px] text-[#E6EDF3]">
                  {JSON.stringify(slotResult.proof, null, 2)}
                </pre>
              </details>
            )}
          </div>
        )}
      </div>

      {/* 2. Verified State Variables */}
      {(() => {
        const layoutFields = sourceBundle?.layout?.fields ?? sourceBundle?.layout?.storage ?? [];
        const layoutVersion =
          sourceBundle?.layout?.version ?? sourceBundle?.layout?.format ?? "forlica-slots-v1";
        if (layoutFields.length === 0) return null;
        return (
          <div className="fs-card overflow-hidden">
            <div className="fs-card-header">
              <h3 className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
                Verified State Layout (<code>{layoutVersion}</code>)
              </h3>
            </div>
            <div className="divide-y divide-[#F0F1F3] dark:divide-[#1E222A]">
              {layoutFields.map((f) => {
                const slotStr = String(f.slot ?? "0");
                const typeStr = f.type || f.ty || "uint256";
                return (
                  <div
                    key={f.name + slotStr}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5"
                  >
                    <div>
                      <span className="font-mono font-semibold text-[#111113] dark:text-white">
                        {f.name}
                      </span>
                      <span className="ml-2 font-mono text-[12px] text-[#71717A]">{typeStr}</span>
                    </div>
                    <div className="flex items-center gap-2.5">
                      <span className="font-mono text-[12px] text-[#71717A]">slot {slotStr}</span>
                      <button
                        type="button"
                        onClick={() => {
                          const padded = slotStr.startsWith("0x")
                            ? slotStr.slice(2).padStart(64, "0")
                            : BigInt(slotStr).toString(16).padStart(64, "0");
                          setSlotKeyHex(padded);
                          void readSlot(padded, false);
                        }}
                        className="fs-btn-secondary py-1 text-[11.5px]"
                      >
                        Inspect
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        );
      })()}

      {/* 3. Mapping Key Helper */}
      <div className="fs-card p-4 space-y-3.5">
        <div>
          <h3 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            <code>tag40</code> / <code>tag32</code> / <code>fort1</code> Mapping Key Helper
          </h3>
          <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#8B949E]">
            Compute <code>keccak256(K || P)</code> slots or legacy <code>b:&lt;tag32&gt;</code> keys.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <div>
            <label className="fs-label mb-1 block">Layout Mode</label>
            <select
              value={mapMode}
              onChange={(e) => setMapMode(e.target.value as "slots" | "legacy")}
              className="fs-input"
            >
              <option value="slots">forlica-slots-v1</option>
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
                  className="fs-input font-mono"
                />
              </div>
              <div>
                <label className="fs-label mb-1 block">Key Type</label>
                <select
                  value={mapKeyType}
                  onChange={(e) => setMapKeyType(e.target.value as any)}
                  className="fs-input"
                >
                  <option value="tag40">tag40 (ft1... Base36)</option>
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
              placeholder="ft1..., fort1..., or 0x..."
              className="fs-input font-mono"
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
          <div className="text-[12px] text-[#71717A]">
            Derived Key: <HashText value={derivedKey} full />
          </div>
        )}
      </div>

      {/* 4. FIP-115 Custody & Reserved Bucket Inspector */}
      <div className="fs-card p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            FIP-115 Shielded Custody &amp; Reserved Buckets
          </h3>
          {custody?.fip115_active && <span className="fs-pill-certified">FIP-115 Active</span>}
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            { label: "Custody Balance", val: `${formatUnits(custody?.custody_balance ?? "0", 18, 6)} FORT` },
            { label: "Reserved Total", val: `${formatUnits(custody?.reserved_total ?? "0", 18, 6)} FORT` },
            { label: "Free Balance", val: `${formatUnits(custody?.free_balance ?? "0", 18, 6)} FORT` },
            { label: "Active Buckets", val: String(custody?.active_bucket_count ?? 0) },
          ].map((item) => (
            <div key={item.label} className="rounded-lg border border-[#E5E5E0] p-3 dark:border-[#242830]">
              <div className="fs-label">{item.label}</div>
              <div className="mt-1 font-mono text-[13.5px] font-semibold">{item.val}</div>
            </div>
          ))}
        </div>

        <form onSubmit={inspectBucket} className="flex flex-wrap gap-2">
          <input
            type="text"
            value={bucketIdInput}
            onChange={(e) => setBucketIdInput(e.target.value)}
            placeholder="FIP-115 ReservedBucket ID (32-byte hex)"
            className="fs-input flex-1 font-mono"
          />
          <button type="submit" disabled={bucketLoading} className="fs-btn-secondary">
            {bucketLoading ? "Fetching..." : "Inspect Bucket"}
          </button>
        </form>

        {bucketErr && <div className="text-[12px] text-[#DC2626]">{bucketErr}</div>}

        {bucketRes && (
          <div className="rounded-lg border border-[#E5E5E0] p-3.5 dark:border-[#242830]">
            {!bucketRes.exists ? (
              <div className="text-[#71717A]">
                Bucket <code>0x{bucketRes.bucket_id}</code> does not exist at height #{bucketRes.height}.
              </div>
            ) : (
              <dl className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div>
                  <dt className="fs-label">Effective State</dt>
                  <dd className="font-mono font-semibold text-[#198754] dark:text-[#56D39A]">
                    {bucketRes.effective_state} (stored: {bucketRes.state})
                  </dd>
                </div>
                <div>
                  <dt className="fs-label">Epoch</dt>
                  <dd className="font-mono">{bucketRes.epoch}</dd>
                </div>
                <div>
                  <dt className="fs-label">Balance / Encumbered / Free</dt>
                  <dd className="font-mono text-[12px]">
                    {formatUnits(bucketRes.balance ?? "0", 18, 6)} /{" "}
                    {formatUnits(bucketRes.encumbered_balance ?? "0", 18, 6)} /{" "}
                    {formatUnits(bucketRes.unencumbered_balance ?? "0", 18, 6)} FORT
                  </dd>
                </div>
                <div>
                  <dt className="fs-label">Deadlines</dt>
                  <dd className="font-mono text-[12px]">
                    #{bucketRes.acceptance_expiry} / #{bucketRes.final_reclaim_height}
                  </dd>
                </div>
                <div>
                  <dt className="fs-label">Owner ID</dt>
                  <dd>
                    <HashText value={`0x${bucketRes.owner_id}`} />
                  </dd>
                </div>
                <div>
                  <dt className="fs-label">Beneficiary ID</dt>
                  <dd>
                    <HashText value={`0x${bucketRes.beneficiary_id}`} />
                  </dd>
                </div>
              </dl>
            )}
          </div>
        )}
      </div>

      {/* 5. FRC-134 Settlement Reference */}
      {isFrc134 && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <h3 className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
              FRC-134 Service Settlement Assurance Classes
            </h3>
            <span className="fs-pill-certified font-mono">0x235169ae</span>
          </div>
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Tag</th>
                  <th>Assurance Class</th>
                  <th>Collateral Backing</th>
                  <th>Exclusive</th>
                  <th>Guarantee</th>
                </tr>
              </thead>
              <tbody>
                {FRC134_ASSURANCE_CLASSES.map((c) => (
                  <tr key={c.tag}>
                    <td className="font-mono">{c.tag}</td>
                    <td className="font-mono font-semibold">{c.name}</td>
                    <td>{c.backing}</td>
                    <td>
                      <span className={c.exclusive === "Yes" ? "fs-pill-shielded" : "fs-pill-muted"}>
                        {c.exclusive}
                      </span>
                    </td>
                    <td className="text-[#71717A] dark:text-[#8B949E]">{c.risk}</td>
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
