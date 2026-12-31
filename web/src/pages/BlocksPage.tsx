import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ChevronLeft, ChevronRight, RefreshCw } from "lucide-react";
import { fortscanApi } from "../api/client";
import type { BlockRpc } from "../api/types";
import { useApp } from "../context/AppContext";
import { HashText } from "../components/CopyButton";
import { RelativeTime } from "../components/RelativeTime";
import { formatUnits } from "../codec/fip4";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";

const PAGE_SIZE = 15;

export const BlocksPage: React.FC = () => {
  const { chainId, netPath, status, latestBlocks, freshBlockHeights, wsState, refreshTip } = useApp();
  const [historicalBlocks, setHistoricalBlocks] = useState<BlockRpc[]>([]);
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const tip = status?.finalized_height ?? status?.height ?? 0;

  // Page 0 streams directly from WebSocket `latestBlocks` (zero HTTP polling).
  // Historical pages (`page > 0`) fetch their immutable height slice once on navigation.
  const loadPage = async (targetPage: number) => {
    if (targetPage === 0) {
      setErr(null);
      await refreshTip();
      return;
    }
    if (tip <= 0) return;
    const to = Math.max(1, tip - targetPage * PAGE_SIZE);
    const from = Math.max(1, to - PAGE_SIZE + 1);
    setLoading(true);
    setErr(null);
    try {
      const resp = await fortscanApi.getBlocks(chainId, from, to);
      const sorted = [...(resp.blocks || [])].sort((a, b) => b.header.height - a.header.height);
      setHistoricalBlocks(sorted);
    } catch (e) {
      console.error("[fortscan:blocks] loadBlocksPage failed", formatErrorLogMeta(e));
      setErr(e instanceof Error ? e.message : "Failed to load blocks");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (page > 0 && tip > 0) {
      void loadPage(page);
    }
  }, [chainId, page]);

  const blocks = page === 0 ? latestBlocks : historicalBlocks;
  const totalPages = tip > 0 ? Math.ceil(tip / PAGE_SIZE) : 1;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
          Blocks
        </h1>
        {page === 0 && wsState === "live" && (
          <span className="inline-flex items-center gap-1.5 font-mono text-[11.5px] text-[#198754] dark:text-[#56D39A]">
            <span className="h-2 w-2 rounded-full bg-[#198754] dark:bg-[#56D39A]" />
            Live, WebSocket
          </span>
        )}
      </div>

      {err && (
        <div className="rounded-lg border border-[#F5D08A] bg-[#FFFBEB] px-4 py-2.5 text-[12.5px] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
          {err}
        </div>
      )}

      <div className="fs-card overflow-hidden">
        <div className="fs-card-header flex-wrap gap-3">
          <div className="text-[13px] text-[#4B5563] dark:text-[#9CA3AF]">
            {tip > 0 ? (
              <>
                Total of <strong className="font-mono text-[#111113] dark:text-white">{tip.toLocaleString()}</strong> finalized blocks
              </>
            ) : (
              "Finalized Chained HotStuff BFT blocks"
            )}
          </div>

          <div className="flex items-center gap-1.5 text-[12px]">
            <button
              type="button"
              onClick={() => void loadPage(page)}
              className="fs-btn-secondary"
              disabled={loading}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
            <button
              type="button"
              disabled={page === 0}
              onClick={() => setPage(0)}
              className="fs-btn-secondary"
            >
              First
            </button>
            <button
              type="button"
              disabled={page === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="fs-btn-secondary px-2"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
            </button>
            <span className="rounded-md border border-[#E5E5E0] bg-[#F7F7F5] px-2.5 py-1.5 font-mono text-[12px] tabular-nums text-[#4B5563] dark:border-[#282D37] dark:bg-[#171A21] dark:text-[#9CA3AF]">
              Page {page + 1} of {totalPages.toLocaleString()}
            </span>
            <button
              type="button"
              disabled={page + 1 >= totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="fs-btn-secondary px-2"
            >
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Block</th>
                <th>Age</th>
                <th>Txn</th>
                <th>Proposer</th>
                <th>Round / Proto</th>
                <th>Base Fee Burned</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {blocks.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[#71717A] dark:text-[#8B949E]">
                    {loading ? "Loading blocks…" : "Awaiting finalized blocks from upstream RPC."}
                  </td>
                </tr>
              ) : (
                blocks.map((blk) => {
                  const h = blk.header.height;
                  const txCount = blk.tx_count ?? blk.txs?.length ?? 0;
                  return (
                    <tr
                      key={h}
                      className={page === 0 && freshBlockHeights.has(h) ? "fs-row-enter" : undefined}
                    >
                      <td className="font-mono font-medium tabular-nums">
                        <Link to={netPath(`/block/${h}`)} className="fs-link">
                          {h.toLocaleString()}
                        </Link>
                      </td>
                      <td className="whitespace-nowrap tabular-nums text-[#71717A] dark:text-[#8B949E]">
                        <RelativeTime timestampMs={blk.header.timestamp_ms} />
                      </td>
                      <td className="font-mono tabular-nums">
                        <Link to={netPath(`/block/${h}`)} className="fs-link">
                          {txCount}
                        </Link>
                      </td>
                      <td>
                        <HashText value={blk.header.proposer} start={12} end={6} />
                      </td>
                      <td className="font-mono tabular-nums text-[#4B5563] dark:text-[#9CA3AF]">
                        R{blk.header.round ?? 0}, V{blk.header.protocol_version}
                      </td>
                      <td className="font-mono tabular-nums">
                        {formatUnits(blk.header.base_fee_burned ?? 0, 18, 6)} FORT
                      </td>
                      <td>
                        <span className="fs-pill-certified">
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
