import React, { useState } from "react";
import { Link } from "react-router-dom";
import { RefreshCw } from "lucide-react";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { RelativeTime } from "../components/RelativeTime";
import { formatUnits } from "../codec/fip4";
import { lookupSelectorName } from "../codec/standards";

export const TxsPage: React.FC = () => {
  const { netPath, latestTxs, freshTxHashes, loadingTip, refreshTip, decryptedCache } = useApp();
  const [filter, setFilter] = useState<"all" | "transfer" | "contract" | "deploy">("all");

  const filtered = latestTxs.filter((tx) => {
    if (filter === "all") return true;
    if (filter === "transfer") return tx.kindLabel === "Shielded Transfer";
    if (filter === "deploy")
      return tx.kindLabel.includes("Deploy") || tx.kindLabel.includes("Clone");
    return tx.kindLabel.includes("Contract");
  });

  return (
    <div className="space-y-4">
      <div className="border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
          Transactions
        </h1>
      </div>

      <div className="fs-card overflow-hidden">
        <div className="fs-card-header flex-wrap gap-3">
          <div className="text-[13px] text-[#4B5563] dark:text-[#9CA3AF]">
            Recent shielded & contract transactions (zero persistent From/To addresses on-chain)
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {(["all", "transfer", "contract", "deploy"] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setFilter(f)}
                className={`rounded-md px-2.5 py-1 text-[12px] font-medium capitalize transition-colors ${
                  filter === f
                    ? "bg-[#111113] text-white dark:bg-[#EAECEF] dark:text-[#0C0D10]"
                    : "border border-[#E5E5E0] bg-white text-[#4B5563] hover:bg-[#F3F4F6] dark:border-[#282D37] dark:bg-[#171A21] dark:text-[#9CA3AF] dark:hover:bg-[#20242E]"
                }`}
              >
                {f}
              </button>
            ))}
            <button
              type="button"
              onClick={() => void refreshTip()}
              className="fs-btn-secondary"
              disabled={loadingTip}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingTip ? "animate-spin" : ""}`} />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Txn Hash</th>
                <th>Method / Kind</th>
                <th>Block</th>
                <th>Age</th>
                <th>Scope / Target</th>
                <th>Value</th>
                <th>Txn Fee</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[#71717A] dark:text-[#8B949E]">
                    {loadingTip
                      ? "Loading recent transactions..."
                      : "No transactions match this filter. Use search above to inspect any transaction hash, note commitment, or nullifier."}
                  </td>
                </tr>
              ) : (
                filtered.map((tx) => {
                  const selName = lookupSelectorName(tx.selectorHex);
                  const matched = decryptedCache[tx.tx_hash]?.find((n) => n.matched);
                  return (
                    <tr
                      key={tx.tx_hash}
                      className={freshTxHashes.has(tx.tx_hash) ? "fs-row-enter" : undefined}
                    >
                      <td>
                        <HashText value={`0x${tx.tx_hash}`} to={`/tx/${tx.tx_hash}`} />
                      </td>
                      <td>
                        <span className="fs-pill-scoped font-mono">
                          {selName ? selName.split("(")[0] : tx.kindLabel}
                        </span>
                      </td>
                      <td className="font-mono tabular-nums">
                        <Link to={netPath(`/block/${tx.block_height}`)} className="fs-link">
                          {tx.block_height.toLocaleString()}
                        </Link>
                      </td>
                      <td className="whitespace-nowrap tabular-nums text-[#71717A] dark:text-[#8B949E]">
                        <RelativeTime timestampMs={tx.timestamp_ms} />
                      </td>
                      <td>
                        {tx.targetContract ? (
                          <HashText value={tx.targetContract} to={`/contract/${tx.targetContract}`} />
                        ) : (
                          <span className="font-mono text-[12px] text-[#71717A] dark:text-[#8B949E]">
                            {tx.nullifierCount} nullifiers → {tx.outputCount} notes
                          </span>
                        )}
                      </td>
                      <td>
                        {matched ? (
                          <span
                            className="fs-pill-shielded"
                            title="Plaintext amount & direction are rendered strictly inside your isolated Honeypot wallet window"
                          >
                            Matched (In Honeypot)
                          </span>
                        ) : (
                          <span className="fs-badge-value">Shielded</span>
                        )}
                      </td>
                      <td className="font-mono text-[12px] tabular-nums text-[#4B5563] dark:text-[#9CA3AF]">
                        {formatUnits(tx.fee, 18, 6)} FORT
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
