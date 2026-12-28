import React from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  Box,
  CheckCircle2,
  Coins,
  Eye,
  FileText,
  Lock,
  ShieldCheck,
} from "lucide-react";
import { useApp } from "../context/AppContext";
import { UniversalSearch } from "../components/UniversalSearch";
import { PrivacyBadge, StandardPill } from "../components/PrivacyBadge";
import { HashText } from "../components/CopyButton";
import { MARANAIA_KNOWN_CONTRACTS } from "../api/networks";
import {
  formatCompactFort,
  formatRelativeTime,
  formatUnits,
  shortenHash,
} from "../codec/fip4";
import { isShieldedContract, lookupSelectorName } from "../codec/standards";

const BlockActivityChart: React.FC<{
  counts: number[];
  heights: number[];
  slotSec: string;
}> = ({ counts, heights, slotSec }) => {
  const pts = counts.length >= 2 ? counts : [0, 0, 0, 0, 0, 0, 0, 0];
  const maxVal = Math.max(4, ...pts);
  const w = 320;
  const h = 76;
  const padX = 6;
  const padY = 8;

  const coords = pts.map((v, idx) => {
    const x = padX + (idx / Math.max(1, pts.length - 1)) * (w - padX * 2);
    const y = h - padY - (v / maxVal) * (h - padY * 2);
    return { x, y };
  });

  const polyline = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
  const startLabel = heights.length > 0 ? `#${heights[0].toLocaleString()}` : "Slot -14";
  const endLabel =
    heights.length > 1 ? `#${heights[heights.length - 1].toLocaleString()}` : "Latest";

  return (
    <div className="flex h-full flex-col justify-between p-4">
      <div className="flex items-center justify-between">
        <span className="fs-label">Recent Block Activity (Txns / Block)</span>
        <span className="font-mono text-[11px] text-[#6C757D] dark:text-[#8B949E]">
          {slotSec}s BFT slot
        </span>
      </div>
      <div className="my-1.5">
        <svg viewBox={`0 0 ${w} ${h}`} className="h-[74px] w-full overflow-visible">
          {[0.25, 0.5, 0.75, 1].map((frac) => {
            const y = padY + (1 - frac) * (h - padY * 2);
            return (
              <line
                key={frac}
                x1={padX}
                y1={y}
                x2={w - padX}
                y2={y}
                className="stroke-[#ECEEF1] dark:stroke-[#22262E]"
                strokeWidth="1"
                strokeDasharray="2 3"
              />
            );
          })}
          <polyline
            fill="none"
            className="stroke-[#0784C3] dark:stroke-[#58A6FF]"
            strokeWidth="1.6"
            strokeLinejoin="round"
            strokeLinecap="round"
            points={polyline}
          />
          {counts.length >= 2 &&
            coords.map((c, idx) => (
              <circle
                key={idx}
                cx={c.x}
                cy={c.y}
                r="2.2"
                className="fill-[#0784C3] dark:fill-[#58A6FF]"
              />
            ))}
        </svg>
      </div>
      <div className="flex items-center justify-between font-mono text-[10.5px] text-[#8B949E]">
        <span>{startLabel}</span>
        <span>Peak: {Math.max(0, ...counts)} tx/blk</span>
        <span>{endLabel}</span>
      </div>
    </div>
  );
};

export const HomePage: React.FC = () => {
  const {
    chainId,
    network,
    status,
    supply,
    mempool,
    latestBlocks,
    latestTxs,
    wsState,
    loadingTip,
    viewSession,
    decryptedCache,
    decryptTxNotes,
  } = useApp();

  const finalizedHeight = status?.finalized_height ?? status?.height ?? 0;
  const activeVals = status?.active_validators ?? network.trustedValidators.length;
  const totalVals = status?.trusted_validators?.length || network.trustedValidators.length || 4;
  const quorum = status?.quorum_threshold ?? network.quorumThreshold;
  const slotSec = status?.slot_ms ? (status.slot_ms / 1000).toFixed(1) : "2.0";

  const issuedNet = supply?.snapshot?.issued_net_of_burns;
  const baseBurned = supply?.snapshot?.total_base_fee_burned;
  const custodyTotal = supply?.snapshot?.total_contract_custody;

  const chronoBlocks = [...latestBlocks.slice(0, 15)].reverse();
  const chartCounts = chronoBlocks.map((b) => b.tx_count ?? b.txs?.length ?? 0);
  const chartHeights = chronoBlocks.map((b) => b.header.height);

  return (
    <div>
      {/* Full-Bleed Routescan / Etherscan Matte Charcoal Hero Band */}
      <section
        className="border-b border-[#22262F] bg-[#121418] pb-16 pt-7 dark:bg-[#08090C]"
        style={{
          backgroundImage:
            "radial-gradient(rgba(255, 255, 255, 0.055) 1px, transparent 1px)",
          backgroundSize: "20px 20px",
        }}
      >
        <div className="fs-container">
          <div className="max-w-[760px]">
            <h1 className="mb-3 text-[19px] font-semibold tracking-[-0.015em] text-white sm:text-[21px]">
              The Fortitude {network.name} Explorer
            </h1>
            <UniversalSearch variant="hero" />
          </div>
        </div>
      </section>

      {/* Main Content Container */}
      <div className="fs-container space-y-5 pb-4">
        {/* Overlapping Unified 3-Column Routescan / Etherscan Stats Panel */}
        <section className="relative z-10 -mt-10 overflow-hidden rounded-xl border border-[#E5E7EB] bg-white shadow-overview dark:border-[#23272F] dark:bg-[#13151A]">
          <div className="grid grid-cols-1 divide-y divide-[#ECEEF1] lg:grid-cols-3 lg:divide-x lg:divide-y-0 dark:divide-[#20242C]">
            {/* Column 1: Finalized Height + FIP-104 Supply */}
            <div className="divide-y divide-[#F0F1F3] dark:divide-[#1F232B]">
              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F3F4F6] text-[#4B5563] dark:bg-[#1C1F26] dark:text-[#9CA3AF]">
                    <Box className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">Finalized Block</div>
                    <div className="mt-0.5 flex items-baseline gap-1.5">
                      <Link
                        to={finalizedHeight > 0 ? `/block/${finalizedHeight}` : "/blocks"}
                        className="font-mono text-[15px] font-semibold tabular-nums text-[#111827] hover:text-[#0784C3] dark:text-white dark:hover:text-[#58A6FF]"
                      >
                        {finalizedHeight > 0
                          ? finalizedHeight.toLocaleString()
                          : loadingTip
                            ? "…"
                            : "—"}
                      </Link>
                      <span className="text-[12px] text-[#6C757D] dark:text-[#8B949E]">
                        ({slotSec}s)
                      </span>
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Protocol</div>
                  <div className="mt-0.5 font-mono text-[13px] font-medium text-[#111827] dark:text-[#EAECEF]">
                    V{status?.protocol_version ?? network.protocolVersion} BFT
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F3F4F6] text-[#4B5563] dark:bg-[#1C1F26] dark:text-[#9CA3AF]">
                    <Coins className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">FIP-104 Certified Supply</div>
                    <Link
                      to="/supply"
                      className="mt-0.5 block font-mono text-[15px] font-semibold tabular-nums text-[#111827] hover:text-[#0784C3] dark:text-white dark:hover:text-[#58A6FF]"
                    >
                      {issuedNet ? `${formatCompactFort(issuedNet)} / 100M` : "≤ 100M FORT"}
                    </Link>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Burned / Custody</div>
                  <div className="mt-0.5 font-mono text-[12px] text-[#4B5563] dark:text-[#9CA3AF]">
                    {baseBurned ? formatCompactFort(baseBurned) : "0"} /{" "}
                    {custodyTotal ? formatCompactFort(custodyTotal) : "0"}
                  </div>
                </div>
              </div>
            </div>

            {/* Column 2: Validator Quorum + Shielded Pool / Mempool */}
            <div className="divide-y divide-[#F0F1F3] dark:divide-[#1F232B]">
              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F3F4F6] text-[#4B5563] dark:bg-[#1C1F26] dark:text-[#9CA3AF]">
                    <ShieldCheck className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">BFT Validators</div>
                    <Link
                      to="/validators"
                      className="mt-0.5 block font-mono text-[15px] font-semibold tabular-nums text-[#111827] hover:text-[#0784C3] dark:text-white dark:hover:text-[#58A6FF]"
                    >
                      {activeVals} / {totalVals} Active
                    </Link>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Quorum</div>
                  <div className="mt-0.5 font-mono text-[13px] font-medium text-[#111827] dark:text-[#EAECEF]">
                    {quorum}/{totalVals} ML-DSA-65
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F3F4F6] text-[#4B5563] dark:bg-[#1C1F26] dark:text-[#9CA3AF]">
                    <Lock className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">Shielded Pool & Mempool</div>
                    <div className="mt-0.5 font-mono text-[15px] font-semibold tabular-nums text-[#111827] dark:text-white">
                      Epoch #{status?.note_tree_epoch ?? 0}
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Mempool</div>
                  <div className="mt-0.5 font-mono text-[13px] font-medium text-[#111827] dark:text-[#EAECEF]">
                    {mempool?.count ?? status?.mempool_len ?? 0} pending
                  </div>
                </div>
              </div>
            </div>

            {/* Column 3: Minimalist Activity Chart */}
            <BlockActivityChart counts={chartCounts} heights={chartHeights} slotSec={slotSec} />
          </div>
        </section>

        {/* Dual-Column Live Feed: Latest Blocks | Latest Transactions */}
        <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Latest Blocks */}
          <div className="fs-card flex flex-col overflow-hidden">
            <div className="fs-card-header">
              <h2 className="text-[14px] font-semibold text-[#111827] dark:text-white">
                Latest Blocks
              </h2>
              <span className="font-mono text-[11px] text-[#6C757D] dark:text-[#8B949E]">
                {wsState === "live" ? "Live · WS" : "Finalized BFT"}
              </span>
            </div>

            <div className="flex-1 divide-y divide-[#F0F1F3] dark:divide-[#1E222A]">
              {latestBlocks.length === 0 ? (
                <div className="px-4 py-12 text-center text-[13px] text-[#6C757D] dark:text-[#8B949E]">
                  {loadingTip
                    ? "Loading latest finalized blocks…"
                    : "Waiting for upstream Maranaia RPC quorum to serve latest blocks."}
                </div>
              ) : (
                latestBlocks.slice(0, 6).map((blk) => {
                  const h = blk.header.height;
                  const txCount = blk.tx_count ?? blk.txs?.length ?? 0;
                  return (
                    <div
                      key={h}
                      className="grid grid-cols-12 items-center gap-2 px-4 py-3 text-[13px] transition-colors hover:bg-[#F9FAFB] dark:hover:bg-[#171A21]"
                    >
                      <div className="col-span-5 flex items-center gap-3 sm:col-span-4">
                        <div className="hidden h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-[#F3F4F6] text-[#6C757D] sm:flex dark:bg-[#1C1F26] dark:text-[#8B949E]">
                          <Box className="h-4 w-4" />
                        </div>
                        <div className="min-w-0">
                          <Link
                            to={`/block/${h}`}
                            className="fs-link block font-mono font-medium tabular-nums"
                          >
                            {h.toLocaleString()}
                          </Link>
                          <span className="block text-[11.5px] text-[#6C757D] dark:text-[#8B949E]">
                            {formatRelativeTime(blk.header.timestamp_ms)}
                          </span>
                        </div>
                      </div>

                      <div className="col-span-4 min-w-0 sm:col-span-5">
                        <div className="truncate text-[12.5px] text-[#4B5563] dark:text-[#9CA3AF]">
                          Proposer{" "}
                          <span className="font-mono text-[#111827] dark:text-[#EAECEF]">
                            {shortenHash(blk.header.proposer, 9, 5)}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[12px] text-[#6C757D] dark:text-[#8B949E]">
                          <Link to={`/block/${h}`} className="fs-link font-medium">
                            {txCount} {txCount === 1 ? "txn" : "txns"}
                          </Link>{" "}
                          in {slotSec}s
                        </div>
                      </div>

                      <div className="col-span-3 text-right">
                        <span className="fs-badge-value">
                          {blk.finalized ? `QC ${quorum}/${totalVals}` : `R${blk.header.round ?? 0}`}
                        </span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            <Link
              to="/blocks"
              className="flex items-center justify-center gap-1.5 border-t border-[#ECEEF1] bg-[#F9FAFB] py-3 text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[#4B5563] transition-colors hover:bg-[#F3F4F6] hover:text-[#0784C3] dark:border-[#20242C] dark:bg-[#171A21] dark:text-[#9CA3AF] dark:hover:bg-[#1D212A] dark:hover:text-[#58A6FF]"
            >
              View all blocks <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {/* Latest Transactions */}
          <div className="fs-card flex flex-col overflow-hidden">
            <div className="fs-card-header">
              <h2 className="text-[14px] font-semibold text-[#111827] dark:text-white">
                Latest Transactions
              </h2>
              <span className="font-mono text-[11px] text-[#6C757D] dark:text-[#8B949E]">
                Shielded-Only · FTKOAL01
              </span>
            </div>

            <div className="flex-1 divide-y divide-[#F0F1F3] dark:divide-[#1E222A]">
              {latestTxs.length === 0 ? (
                <div className="px-4 py-12 text-center text-[13px] text-[#6C757D] dark:text-[#8B949E]">
                  {loadingTip
                    ? "Scanning recent blocks for transactions…"
                    : "No transactions in the current block window. Search any tx hash, commitment, or nullifier above."}
                </div>
              ) : (
                latestTxs.slice(0, 6).map((tx) => {
                  const decrypted = decryptedCache[tx.tx_hash];
                  const matched = decrypted?.find((n) => n.matched);
                  const selName = lookupSelectorName(tx.selectorHex);
                  return (
                    <div
                      key={tx.tx_hash}
                      className="grid grid-cols-12 items-center gap-2 px-4 py-3 text-[13px] transition-colors hover:bg-[#F9FAFB] dark:hover:bg-[#171A21]"
                    >
                      <div className="col-span-5 flex items-center gap-3 sm:col-span-4">
                        <div className="hidden h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-[#F3F4F6] text-[#6C757D] sm:flex dark:bg-[#1C1F26] dark:text-[#8B949E]">
                          <FileText className="h-4 w-4" />
                        </div>
                        <div className="min-w-0">
                          <Link
                            to={`/tx/${tx.tx_hash}`}
                            className="fs-link block truncate font-mono font-medium"
                          >
                            0x{shortenHash(tx.tx_hash, 8, 5)}
                          </Link>
                          <span className="block text-[11.5px] text-[#6C757D] dark:text-[#8B949E]">
                            {formatRelativeTime(tx.timestamp_ms)}
                          </span>
                        </div>
                      </div>

                      <div className="col-span-4 min-w-0 sm:col-span-5">
                        <div className="truncate text-[12.5px] text-[#111827] dark:text-[#EAECEF]">
                          {tx.kindLabel}
                          {selName ? ` · ${selName.split("(")[0]}()` : ""}
                        </div>
                        <div className="mt-0.5 truncate text-[12px] text-[#6C757D] dark:text-[#8B949E]">
                          {tx.targetContract ? (
                            <>
                              Contract{" "}
                              <Link
                                to={`/contract/${tx.targetContract}`}
                                className="fs-link font-mono"
                              >
                                {shortenHash(tx.targetContract, 9, 4)}
                              </Link>
                            </>
                          ) : (
                            <span className="font-mono">
                              {tx.nullifierCount} nf → {tx.outputCount} notes
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="col-span-3 text-right">
                        {matched && matched.valueBaseUnits ? (
                          <span className="fs-pill-shielded font-mono">
                            {matched.direction === "in" ? "+" : ""}
                            {formatUnits(matched.valueBaseUnits, 18, 4)} FORT
                          </span>
                        ) : viewSession && tx.encryptedNotes.length > 0 ? (
                          <button
                            type="button"
                            onClick={() =>
                              void decryptTxNotes(tx.tx_hash, tx.block_height, tx.encryptedNotes)
                            }
                            className="fs-badge-value hover:border-[#0784C3] hover:text-[#0784C3]"
                          >
                            <Eye className="mr-1 h-3 w-3" /> Decrypt
                          </button>
                        ) : (
                          <span className="fs-badge-value">Shielded</span>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            <Link
              to="/txs"
              className="flex items-center justify-center gap-1.5 border-t border-[#ECEEF1] bg-[#F9FAFB] py-3 text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[#4B5563] transition-colors hover:bg-[#F3F4F6] hover:text-[#0784C3] dark:border-[#20242C] dark:bg-[#171A21] dark:text-[#9CA3AF] dark:hover:bg-[#1D212A] dark:hover:text-[#58A6FF]"
            >
              View all transactions <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </section>

        {/* Compact Verified Contracts & Token Standards Table (Routescan density) */}
        {chainId === 4314 && (
          <section className="fs-card overflow-hidden">
            <div className="fs-card-header">
              <div className="flex items-center gap-2">
                <h2 className="text-[14px] font-semibold text-[#111827] dark:text-white">
                  Verified Contracts & Token Standards
                </h2>
                <span className="font-mono text-[11px] text-[#6C757D] dark:text-[#8B949E]">
                  ({MARANAIA_KNOWN_CONTRACTS.length})
                </span>
              </div>
              <Link
                to="/contracts"
                className="fs-link inline-flex items-center gap-1 text-[12.5px] font-medium"
              >
                View directory <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>

            <div className="overflow-x-auto">
              <table className="fs-table">
                <thead>
                  <tr>
                    <th>Contract</th>
                    <th>Address</th>
                    <th>FRC-165 Standard</th>
                    <th>Privacy Model</th>
                    <th>Deploy Block</th>
                    <th>Verified</th>
                  </tr>
                </thead>
                <tbody>
                  {MARANAIA_KNOWN_CONTRACTS.map((c) => {
                    const shielded = isShieldedContract(c.interfaces);
                    return (
                      <tr key={c.address}>
                        <td className="whitespace-nowrap">
                          <Link
                            to={`/contract/${c.address}`}
                            className="font-medium text-[#111827] hover:text-[#0784C3] dark:text-[#EAECEF] dark:hover:text-[#58A6FF]"
                          >
                            {c.name}
                          </Link>
                          {c.symbol && (
                            <span className="ml-1.5 font-mono text-[11.5px] text-[#6C757D] dark:text-[#8B949E]">
                              ({c.symbol})
                            </span>
                          )}
                        </td>
                        <td>
                          <HashText
                            value={c.address}
                            to={`/contract/${c.address}`}
                            start={12}
                            end={6}
                            className="text-[12.5px]"
                          />
                        </td>
                        <td>
                          <div className="flex flex-wrap gap-1">
                            {c.interfaces
                              .filter((i) => i !== "FRC165")
                              .map((i) => (
                                <StandardPill key={i} standard={i} />
                              ))}
                          </div>
                        </td>
                        <td>
                          <PrivacyBadge kind={shielded ? "shielded" : "scoped"} />
                        </td>
                        <td className="font-mono text-[12.5px] tabular-nums">
                          <Link to={`/block/${c.deploy_height}`} className="fs-link">
                            {c.deploy_height.toLocaleString()}
                          </Link>
                        </td>
                        <td>
                          <span className="inline-flex items-center gap-1 text-[12px] font-medium text-[#198754] dark:text-[#56D39A]">
                            <CheckCircle2 className="h-3.5 w-3.5" /> Verified
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </div>
    </div>
  );
};
