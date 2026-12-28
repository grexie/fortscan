import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Blocks, CheckCircle2, ChevronLeft, ChevronRight, RefreshCw } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { BlockRpc } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { formatRelativeTime, formatUnits } from "../codec/fip4";

const PAGE_SIZE = 25;

export const BlocksPage: React.FC = () => {
  const { chainId, status, latestBlocks } = useApp();
  const [blocks, setBlocks] = useState<BlockRpc[]>(latestBlocks);
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const tip = status?.finalized_height ?? status?.height ?? 0;

  useEffect(() => {
    if (page === 0 && latestBlocks.length > 0 && blocks.length === 0) {
      setBlocks(latestBlocks);
    }
  }, [page, latestBlocks, blocks.length]);

  const loadPage = async (targetPage: number) => {
    if (tip <= 0) return;
    const to = Math.max(1, tip - targetPage * PAGE_SIZE);
    const from = Math.max(1, to - PAGE_SIZE + 1);
    setLoading(true);
    setErr(null);
    try {
      const resp = await fortscanApi.getBlocks(chainId, from, to);
      const sorted = [...(resp.blocks || [])].sort((a, b) => b.header.height - a.header.height);
      setBlocks(sorted);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load blocks");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (tip > 0) {
      void loadPage(page);
    }
  }, [chainId, tip > 0 ? Math.floor(tip / 10) : 0, page]);

  const totalPages = tip > 0 ? Math.ceil(tip / PAGE_SIZE) : 1;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-bold text-slate-900 dark:text-white">
            <Blocks className="h-5 w-5 text-brand-500" />
            Finalized Blocks
          </h1>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Single-slot Chained HotStuff BFT blocks with deterministic ML-DSA-65 finality certificates.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadPage(page)}
            className="fs-btn-secondary"
            disabled={loading}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
          <div className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-800">
            <button
              type="button"
              disabled={page === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="rounded p-1 disabled:opacity-30"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
            </button>
            <span className="px-2 font-mono text-[11px] tabular-nums">
              Page {page + 1} / {totalPages.toLocaleString()}
            </span>
            <button
              type="button"
              disabled={page + 1 >= totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="rounded p-1 disabled:opacity-30"
            >
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {err && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200">
          {err}
        </div>
      )}

      <div className="fs-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50/90 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3 font-semibold">Block</th>
                <th className="px-4 py-3 font-semibold">Age</th>
                <th className="px-4 py-3 font-semibold">Txs</th>
                <th className="px-4 py-3 font-semibold">Proposer</th>
                <th className="px-4 py-3 font-semibold">Round</th>
                <th className="px-4 py-3 font-semibold">Base Fee Burned</th>
                <th className="px-4 py-3 font-semibold">Finality</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {blocks.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                    {loading ? "Loading blocks..." : "No blocks loaded yet."}
                  </td>
                </tr>
              ) : (
                blocks.map((blk) => {
                  const h = blk.header.height;
                  const txCount = blk.tx_count ?? blk.txs?.length ?? 0;
                  return (
                    <tr
                      key={h}
                      className="transition hover:bg-slate-50/70 dark:hover:bg-slate-800/30"
                    >
                      <td className="px-4 py-3 font-mono font-bold tabular-nums">
                        <Link
                          to={`/block/${h}`}
                          className="text-brand-600 hover:underline dark:text-brand-400"
                        >
                          #{h.toLocaleString()}
                        </Link>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap text-slate-500 dark:text-slate-400">
                        {formatRelativeTime(blk.header.timestamp_ms)}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums font-semibold">
                        {txCount}
                      </td>
                      <td className="px-4 py-3">
                        <HashText value={blk.header.proposer} start={12} end={6} />
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-600 dark:text-slate-300">
                        R{blk.header.round ?? 0} · V{blk.header.protocol_version}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {formatUnits(blk.header.base_fee_burned ?? 0, 18, 6)} FORT
                      </td>
                      <td className="px-4 py-3">
                        <span className="fs-pill-certified">
                          <CheckCircle2 className="h-3 w-3" />
                          {blk.finalized ? "Finalized" : "Proposed"}
                        </span>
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
