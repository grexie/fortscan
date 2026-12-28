import React, { useState } from "react";
import { Link } from "react-router-dom";
import { Lock, RefreshCw } from "lucide-react";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { formatRelativeTime, formatUnits } from "../codec/fip4";
import { lookupSelectorName } from "../codec/standards";

export const TxsPage: React.FC = () => {
  const { latestTxs, loadingTip, refreshTip, decryptedCache } = useApp();
  const [filter, setFilter] = useState<"all" | "transfer" | "contract" | "deploy">("all");

  const filtered = latestTxs.filter((tx) => {
    if (filter === "all") return true;
    if (filter === "transfer") return tx.kindLabel === "Shielded Transfer";
    if (filter === "deploy") return tx.kindLabel.includes("Deploy") || tx.kindLabel.includes("Clone");
    return tx.kindLabel.includes("Contract");
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-bold text-slate-900 dark:text-white">
            <Lock className="h-5 w-5 text-emerald-500" />
            Shielded & Contract Transactions
          </h1>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Fortitude transactions contain zero persistent sender/recipient addresses, zero nonces,
            and zero plaintext native amounts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {(["all", "transfer", "contract", "deploy"] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold capitalize transition ${
                filter === f
                  ? "bg-brand-600 text-white"
                  : "border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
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
            Refresh
          </button>
        </div>
      </div>

      <div className="fs-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">Tx Hash</th>
                <th className="px-4 py-3">Block</th>
                <th className="px-4 py-3">Age</th>
                <th className="px-4 py-3">Kind / Method</th>
                <th className="px-4 py-3">Target / Notes</th>
                <th className="px-4 py-3">Value</th>
                <th className="px-4 py-3">Fee</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                    No matching transactions in the recent finalized block window. Use Universal Search
                    above to look up any historical transaction hash, note commitment, or nullifier.
                  </td>
                </tr>
              ) : (
                filtered.map((tx) => {
                  const selName = lookupSelectorName(tx.selectorHex);
                  const matched = decryptedCache[tx.tx_hash]?.find((n) => n.matched);
                  return (
                    <tr key={tx.tx_hash} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="px-4 py-3">
                        <HashText value={`0x${tx.tx_hash}`} to={`/tx/${tx.tx_hash}`} />
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums">
                        <Link
                          to={`/block/${tx.block_height}`}
                          className="text-brand-600 hover:underline dark:text-brand-400"
                        >
                          #{tx.block_height.toLocaleString()}
                        </Link>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap text-slate-500 dark:text-slate-400">
                        {formatRelativeTime(tx.timestamp_ms)}
                      </td>
                      <td className="px-4 py-3">
                        <span className="fs-pill-shielded">
                          {selName ? selName.split("(")[0] : tx.kindLabel}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        {tx.targetContract ? (
                          <HashText value={tx.targetContract} to={`/contract/${tx.targetContract}`} />
                        ) : (
                          <span className="font-mono text-slate-500 dark:text-slate-400">
                            {tx.nullifierCount} nullifiers → {tx.outputCount} notes
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {matched?.valueBaseUnits ? (
                          <span className="fs-pill-shielded font-mono">
                            {formatUnits(matched.valueBaseUnits, 18, 4)} FORT
                          </span>
                        ) : (
                          <span className="text-slate-400">Shielded</span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-600 dark:text-slate-300">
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
