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
import { RelativeTime } from "../components/RelativeTime";
import { MARANAIA_KNOWN_CONTRACTS } from "../api/networks";
import { computeVestedSupplyBreakdown } from "../crypto/verify";
import {
  formatCompactFort,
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
        <span className="fs-label">Recent Block Activity</span>
        <span className="font-mono text-[11px] text-[#71717A] dark:text-[#9CA3AF]">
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
                className="stroke-[#E5E5E0] dark:stroke-[#262932]"
                strokeWidth="1"
                strokeDasharray="2 3"
              />
            );
          })}
          <polyline
            fill="none"
            className="stroke-[#4E2A9E] dark:stroke-[#C4B5FD]"
            strokeWidth="1.7"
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
                className="fill-[#111113] dark:fill-[#F4F4F5]"
              />
            ))}
        </svg>
      </div>
      <div className="flex items-center justify-between font-mono text-[10.5px] text-[#71717A]">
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
    netPath,
    status,
    supply,
    vestingGenesisMs,
    latestBlockTimestampMs,
    mempool,
    latestBlocks,
    latestTxs,
    freshBlockHeights,
    freshTxHashes,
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

  const breakdown = computeVestedSupplyBreakdown(supply?.snapshot, {
    vestingGenesisMs,
    blockTimestampMs: latestBlockTimestampMs,
    liquidityPoolCustody: supply?.liquidity_pool_custody,
    advisoryPoolCustody: supply?.advisory_pool_custody,
    investorPoolCustody: supply?.investor_pool_custody,
  });
  const hasSupply = Boolean(supply?.snapshot);
  const custodyTotal = supply?.snapshot?.total_contract_custody;

  const chronoBlocks = [...latestBlocks.slice(0, 15)].reverse();
  const chartCounts = chronoBlocks.map((b) => b.tx_count ?? b.txs?.length ?? 0);
  const chartHeights = chronoBlocks.map((b) => b.header.height);

  const explorerTitle = network.name.toLowerCase().startsWith("fortitude")
    ? `${network.name} Explorer`
    : `Fortitude ${network.name} Explorer`;

  return (
    <div>
      {/* Clean Warm-Stone Editorial Search Band */}
      <section className="border-b border-[#E5E5E0] bg-[#F7F7F5] py-10 dark:border-[#262932] dark:bg-[#13151A]">
        <div className="fs-container">
          <div className="max-w-[740px]">
            <div className="mb-1.5 text-[12.5px] font-semibold text-[#71717A] dark:text-[#9CA3AF]">
              Chain {network.chainId} (Protocol V{status?.protocol_version ?? network.protocolVersion})
            </div>
            <h1 className="mb-4 text-[26px] font-bold tracking-[-0.03em] text-[#111113] sm:text-[32px] dark:text-white">
              {explorerTitle}
            </h1>
            <UniversalSearch variant="hero" />
          </div>
        </div>
      </section>

      {/* Main Content Container */}
      <div className="fs-container space-y-6 py-6">
        {/* Unified 3-Column Network Overview Panel */}
        <section className="overflow-hidden rounded-xl border border-[#E5E5E0] bg-white dark:border-[#262932] dark:bg-[#15171C]">
          <div className="grid grid-cols-1 divide-y divide-[#E5E5E0] lg:grid-cols-3 lg:divide-x lg:divide-y-0 dark:divide-[#262932]">
            {/* Column 1: Finalized Height + Vested Supply */}
            <div className="divide-y divide-[#ECECE7] dark:divide-[#20232B]">
              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#52525B] dark:bg-[#1E2129] dark:text-[#A1A1AA]">
                    <Box className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">Finalized Block</div>
                    <div className="mt-0.5 flex items-baseline gap-1.5">
                      <Link
                        to={finalizedHeight > 0 ? netPath(`/block/${finalizedHeight}`) : netPath("/blocks")}
                        className="font-mono text-[15px] font-semibold tabular-nums text-[#111113] hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                      >
                        {finalizedHeight > 0
                          ? finalizedHeight.toLocaleString()
                          : loadingTip
                            ? "..."
                            : "-"}
                      </Link>
                      <span className="text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
                        ({slotSec}s)
                      </span>
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Protocol</div>
                  <div className="mt-0.5 font-mono text-[13px] font-medium text-[#111113] dark:text-[#F4F4F5]">
                    V{status?.protocol_version ?? network.protocolVersion} BFT
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#52525B] dark:bg-[#1E2129] dark:text-[#A1A1AA]">
                    <Coins className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">Vested Circulating Supply</div>
                    <Link
                      to={netPath("/supply")}
                      className="mt-0.5 block font-mono text-[15px] font-semibold tabular-nums text-[#111113] hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                    >
                      {hasSupply
                        ? `${formatCompactFort(breakdown.circulatingVested)} / 100M`
                        : "100M max"}
                    </Link>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Locked / Custody</div>
                  <div className="mt-0.5 font-mono text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
                    {hasSupply ? formatCompactFort(breakdown.lockedUnvested) : "0"} /{" "}
                    {custodyTotal ? formatCompactFort(custodyTotal) : "0"}
                  </div>
                </div>
              </div>
            </div>

            {/* Column 2: Validator Quorum + Shielded Pool */}
            <div className="divide-y divide-[#ECECE7] dark:divide-[#20232B]">
              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#52525B] dark:bg-[#1E2129] dark:text-[#A1A1AA]">
                    <ShieldCheck className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">BFT Validators</div>
                    <Link
                      to={netPath("/validators")}
                      className="mt-0.5 block font-mono text-[15px] font-semibold tabular-nums text-[#111113] hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                    >
                      {activeVals} / {totalVals} Active
                    </Link>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Quorum</div>
                  <div className="mt-0.5 font-mono text-[13px] font-medium text-[#111113] dark:text-[#F4F4F5]">
                    {quorum}/{totalVals} ML-DSA-65
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#52525B] dark:bg-[#1E2129] dark:text-[#A1A1AA]">
                    <Lock className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">Shielded Pool</div>
                    <div className="mt-0.5 font-mono text-[15px] font-semibold tabular-nums text-[#111113] dark:text-white">
                      Epoch #{status?.note_tree_epoch ?? 0}
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Mempool</div>
                  <div className="mt-0.5 font-mono text-[13px] font-medium text-[#111113] dark:text-[#F4F4F5]">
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
        <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {/* Latest Blocks */}
          <div className="fs-card flex flex-col overflow-hidden">
            <div className="fs-card-header">
              <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                Latest Blocks
              </h2>
              <span className="font-mono text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                {wsState === "live" ? "Live stream" : "Finalized BFT"}
              </span>
            </div>

            <div className="flex-1 divide-y divide-[#ECECE7] dark:divide-[#20232B]">
              {latestBlocks.length === 0 ? (
                <div className="px-4 py-12 text-center text-[13px] text-[#71717A]">
                  {loadingTip
                    ? "Loading latest finalized blocks..."
                    : "Waiting for upstream RPC quorum to serve latest blocks."}
                </div>
              ) : (
                latestBlocks.slice(0, 6).map((blk) => {
                  const h = blk.header.height;
                  const txCount = blk.tx_count ?? blk.txs?.length ?? 0;
                  return (
                    <div
                      key={h}
                      className={`grid grid-cols-12 items-center gap-2 px-4 py-3 text-[13px] transition-colors hover:bg-[#FAFAF8] dark:hover:bg-[#191C22]${
                        freshBlockHeights.has(h) ? " fs-row-enter" : ""
                      }`}
                    >
                      <div className="col-span-5 flex items-center gap-3 sm:col-span-4">
                        <div className="hidden h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#71717A] sm:flex dark:bg-[#1E2129] dark:text-[#9CA3AF]">
                          <Box className="h-4 w-4" />
                        </div>
                        <div className="min-w-0">
                          <Link
                            to={netPath(`/block/${h}`)}
                            className="fs-link block font-mono font-medium tabular-nums"
                          >
                            {h.toLocaleString()}
                          </Link>
                          <RelativeTime
                            timestampMs={blk.header.timestamp_ms}
                            className="block text-[11.5px] tabular-nums text-[#71717A] dark:text-[#9CA3AF]"
                          />
                        </div>
                      </div>

                      <div className="col-span-4 min-w-0 sm:col-span-5">
                        <div className="truncate text-[12.5px] text-[#52525B] dark:text-[#A1A1AA]">
                          Proposer{" "}
                          <span className="font-mono text-[#111113] dark:text-[#F4F4F5]">
                            {shortenHash(blk.header.proposer, 9, 5)}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
                          <Link to={netPath(`/block/${h}`)} className="fs-link font-medium">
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
              to={netPath("/blocks")}
              className="flex items-center justify-center gap-1.5 border-t border-[#E5E5E0] bg-[#F7F7F5] py-3 text-[12px] font-semibold text-[#52525B] transition-colors hover:text-[#111113] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA] dark:hover:text-white"
            >
              View all blocks <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {/* Latest Transactions */}
          <div className="fs-card flex flex-col overflow-hidden">
            <div className="fs-card-header">
              <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                Latest Transactions
              </h2>
              <span className="font-mono text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                Shielded (FTKOAL01)
              </span>
            </div>

            <div className="flex-1 divide-y divide-[#ECECE7] dark:divide-[#20232B]">
              {latestTxs.length === 0 ? (
                <div className="px-4 py-12 text-center text-[13px] text-[#71717A]">
                  {loadingTip
                    ? "Loading recent transactions..."
                    : "No transactions recorded yet. Search any transaction hash, commitment, or nullifier above."}
                </div>
              ) : (
                latestTxs.slice(0, 6).map((tx) => {
                  const decrypted = decryptedCache[tx.tx_hash];
                  const matched = decrypted?.find((n) => n.matched);
                  const selName = lookupSelectorName(tx.selectorHex);
                  return (
                    <div
                      key={tx.tx_hash}
                      className={`grid grid-cols-12 items-center gap-2 px-4 py-3 text-[13px] transition-colors hover:bg-[#FAFAF8] dark:hover:bg-[#191C22]${
                        freshTxHashes.has(tx.tx_hash) ? " fs-row-enter" : ""
                      }`}
                    >
                      <div className="col-span-5 flex items-center gap-3 sm:col-span-4">
                        <div className="hidden h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#71717A] sm:flex dark:bg-[#1E2129] dark:text-[#9CA3AF]">
                          <FileText className="h-4 w-4" />
                        </div>
                        <div className="min-w-0">
                          <Link
                            to={netPath(`/tx/${tx.tx_hash}`)}
                            className="fs-link block truncate font-mono font-medium"
                          >
                            0x{shortenHash(tx.tx_hash, 8, 5)}
                          </Link>
                          <RelativeTime
                            timestampMs={tx.timestamp_ms}
                            className="block text-[11.5px] tabular-nums text-[#71717A] dark:text-[#9CA3AF]"
                          />
                        </div>
                      </div>

                      <div className="col-span-4 min-w-0 sm:col-span-5">
                        <div className="truncate text-[12.5px] text-[#111113] dark:text-[#F4F4F5]">
                          {tx.kindLabel}
                          {selName ? ` (${selName.split("(")[0]})` : ""}
                        </div>
                        <div className="mt-0.5 truncate text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
                          {tx.targetContract ? (
                            <>
                              Contract{" "}
                              <Link
                                to={netPath(`/contract/${tx.targetContract}`)}
                                className="fs-link font-mono"
                              >
                                {shortenHash(tx.targetContract, 9, 4)}
                              </Link>
                            </>
                          ) : (
                            <span className="font-mono">
                              {tx.nullifierCount} nf to {tx.outputCount} notes
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="col-span-3 text-right">
                        {matched ? (
                          <span
                            className="fs-pill-shielded"
                            title="Plaintext amount & direction are rendered strictly inside your isolated Honeypot wallet window"
                          >
                            Matched (In Honeypot)
                          </span>
                        ) : viewSession && tx.encryptedNotes.length > 0 ? (
                          <button
                            type="button"
                            onClick={() =>
                              void decryptTxNotes(tx.tx_hash, tx.block_height, tx.encryptedNotes)
                            }
                            className="fs-badge-value hover:border-[#111113]"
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
              to={netPath("/txs")}
              className="flex items-center justify-center gap-1.5 border-t border-[#E5E5E0] bg-[#F7F7F5] py-3 text-[12px] font-semibold text-[#52525B] transition-colors hover:text-[#111113] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA] dark:hover:text-white"
            >
              View all transactions <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </section>

        {/* Verified Contracts Directory */}
        {chainId === 4314 && (
          <section className="fs-card overflow-hidden">
            <div className="fs-card-header">
              <div className="flex items-center gap-2">
                <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                  Genesis Policy &amp; Featured Live Contracts
                </h2>
                <span className="font-mono text-[11.5px] text-[#71717A]">
                  ({MARANAIA_KNOWN_CONTRACTS.length})
                </span>
              </div>
              <Link
                to={netPath("/contracts")}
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
                    <th>Standard</th>
                    <th>Privacy Model</th>
                    <th>Deploy Block</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {MARANAIA_KNOWN_CONTRACTS.map((c) => {
                    const shielded = isShieldedContract(c.interfaces);
                    return (
                      <tr key={c.address}>
                        <td className="max-w-[200px] sm:max-w-[240px]">
                          <div className="flex min-w-0 items-center gap-1.5">
                            <Link
                              to={netPath(`/contract/${c.address}`)}
                              title={c.name}
                              className="truncate font-medium text-[#111113] hover:text-[#4E2A9E] dark:text-[#F4F4F5] dark:hover:text-[#C4B5FD]"
                            >
                              {c.name}
                            </Link>
                            {c.symbol && (
                              <span className="shrink-0 font-mono text-[11.5px] text-[#71717A]">
                                ({c.symbol})
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="whitespace-nowrap">
                          <HashText
                            value={c.address}
                            to={netPath(`/contract/${c.address}`)}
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
                        <td className="whitespace-nowrap">
                          <PrivacyBadge kind={shielded ? "shielded" : "scoped"} />
                        </td>
                        <td className="whitespace-nowrap font-mono text-[12.5px] tabular-nums">
                          {c.deploy_height === 0 ? (
                            <span className="text-[#71717A]">Genesis (#0)</span>
                          ) : (
                            <Link to={netPath(`/block/${c.deploy_height}`)} className="fs-link">
                              {c.deploy_height.toLocaleString()}
                            </Link>
                          )}
                        </td>
                        <td className="whitespace-nowrap">
                          {c.verified ? (
                            <span className="inline-flex whitespace-nowrap items-center gap-1 text-[12px] font-medium text-[#157347] dark:text-[#6EE7B7]">
                              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" /> Verified
                            </span>
                          ) : (
                            <span className="inline-flex whitespace-nowrap items-center gap-1 text-[12px] font-medium text-[#52525B] dark:text-[#A1A1AA]">
                              On-Chain
                            </span>
                          )}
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
