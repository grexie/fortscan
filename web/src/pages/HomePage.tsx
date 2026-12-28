import React from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  Blocks,
  CheckCircle2,
  Coins,
  Eye,
  FileCode2,
  Layers,
  Lock,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useApp } from "../context/AppContext";
import { UniversalSearch } from "../components/UniversalSearch";
import { PrivacyBadge, StandardPill } from "../components/PrivacyBadge";
import { MARANAIA_KNOWN_CONTRACTS } from "../api/networks";
import {
  formatCompactFort,
  formatRelativeTime,
  formatUnits,
  shortenHash,
} from "../codec/fip4";
import { lookupSelectorName } from "../codec/standards";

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

  return (
    <div className="space-y-6">
      {/* Hero + Universal Search (Routescan-inspired, zero ads) */}
      <section className="relative overflow-hidden rounded-2xl border border-slate-200/80 bg-gradient-to-br from-[#0f172a] via-[#131d3a] to-[#1e1b4b] px-5 py-7 text-white shadow-sm sm:px-8 sm:py-9 dark:border-slate-800">
        <div className="relative z-10 max-w-3xl">
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-indigo-400/30 bg-indigo-500/20 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-200">
              <ShieldCheck className="h-3.5 w-3.5" />
              Fortitude {network.name} · Chain {chainId}
            </span>
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-200">
              Protocol V{status?.protocol_version ?? network.protocolVersion} · Chained HotStuff BFT
            </span>
          </div>
          <h1 className="text-2xl font-extrabold tracking-tight sm:text-3xl">
            The Fortitude Block Explorer
          </h1>
          <p className="mt-1.5 text-xs text-slate-300 sm:text-sm">
            Inspect finalized BFT blocks, shielded ZK-STARK transactions, FIP-104 certified supply,
            public & shielded Forlica contracts, holders, storage, and wallet-isolated reads/writes.
          </p>
        </div>

        <div className="relative z-20 mt-5 max-w-4xl">
          <UniversalSearch variant="hero" />
          <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-300/90">
            <span className="text-slate-400">Quick examples:</span>
            <Link
              to="/contract/fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9"
              className="font-mono text-indigo-300 hover:text-white hover:underline"
            >
              tFRC20
            </Link>
            <Link
              to="/contract/fort1hj0u036hp3r8m4q42djfxfa2uxd3y4rl50wvp7v6l475t28kv7tqgjetrx"
              className="font-mono text-emerald-300 hover:text-white hover:underline"
            >
              FRC-34 Shielded
            </Link>
            <Link
              to="/contract/fort1c029slclwp266qknuu8up0kgxvmw07phxucsxyx0vzvxvw6rrtpq9uq85h"
              className="font-mono text-indigo-300 hover:text-white hover:underline"
            >
              FRC-134 Settlement
            </Link>
            <Link to="/supply" className="text-indigo-300 hover:text-white hover:underline">
              FIP-104 Supply Proof
            </Link>
          </div>
        </div>
      </section>

      {/* 4 KPI Strip Cards */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="fs-card p-4">
          <div className="flex items-center justify-between">
            <span className="fs-label">Finalized Height (V{status?.protocol_version ?? 14})</span>
            <Blocks className="h-4 w-4 text-brand-500" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
            {finalizedHeight > 0 ? `#${finalizedHeight.toLocaleString()}` : loadingTip ? "…" : "—"}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            Slot {slotSec}s · Single-Slot BFT
          </div>
        </div>

        <Link to="/validators" className="fs-card block p-4 transition hover:border-brand-400/60">
          <div className="flex items-center justify-between">
            <span className="fs-label">BFT Validator Quorum</span>
            <ShieldCheck className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
            {activeVals} / {totalVals} Active
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {quorum}/{totalVals} Quorum ·{" "}
            {status?.certificates_complete ? "Certs Complete" : "ML-DSA-65 BFT"}
          </div>
        </Link>

        <Link to="/supply" className="fs-card block p-4 transition hover:border-brand-400/60">
          <div className="flex items-center justify-between">
            <span className="fs-label">FIP-104 Certified Supply</span>
            <Coins className="h-4 w-4 text-indigo-500" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
            {issuedNet ? `${formatCompactFort(issuedNet)} / 100M` : "≤ 100M FORT"}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            Burned: {baseBurned ? `${formatCompactFort(baseBurned)} FORT` : "0"} · Custody:{" "}
            {custodyTotal ? formatCompactFort(custodyTotal) : "0"}
          </div>
        </Link>

        <div className="fs-card p-4">
          <div className="flex items-center justify-between">
            <span className="fs-label">Shielded Pool & Mempool</span>
            <Lock className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
            Epoch #{status?.note_tree_epoch ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            Mempool: {mempool?.count ?? status?.mempool_len ?? 0} txs · Plonky3 KoalaBear STARK
          </div>
        </div>
      </section>

      {/* 3 Privacy & Consensus Legend Cards (Spec Page 7) */}
      <section className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="fs-card p-4">
          <PrivacyBadge kind="shielded" />
          <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            Native FORT transfers, uniform 1,268B <code>EncryptedNote</code> blobs, and FIP-114 L2
            standards (<code>FRC-34/734/3455/2634/4634</code>). Sender, recipient, and amount stay
            hidden.
          </p>
        </div>
        <div className="fs-card p-4">
          <PrivacyBadge kind="scoped" />
          <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            <code>tag32</code> caller tags, public <code>FRC-20/721/1155/4626</code> holders &
            calldata, <code>fort1...</code> contract addresses, and FIP-115 Mode A aggregate custody.
          </p>
        </div>
        <div className="fs-card p-4">
          <PrivacyBadge kind="certified" />
          <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            BFT <code>FinalityCertificate</code> ML-DSA-65 attestations, validator committee roots,
            and FIP-104 aggregate <code>SupplySnapshot</code> conservation verified in-browser.
          </p>
        </div>
      </section>

      {/* 2-Column Live Feed: Latest Finalized Blocks & Latest Shielded Transactions */}
      <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Latest Finalized Blocks */}
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <div className="flex items-center gap-2">
              <Blocks className="h-4 w-4 text-brand-500" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                Latest Finalized Blocks
              </h2>
              <span className="fs-pill-muted font-mono text-[10px]">
                {wsState === "live" ? "WS newHeads" : "Polling"}
              </span>
            </div>
            <Link
              to="/blocks"
              className="inline-flex items-center gap-1 text-xs font-semibold text-brand-600 hover:text-brand-500 dark:text-brand-400"
            >
              View all <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {latestBlocks.length === 0 ? (
            <div className="px-5 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              {loadingTip
                ? "Fetching latest finalized blocks from Fortitude Archive RPC..."
                : "Awaiting live blocks from upstream Maranaia RPC quorum."}
            </div>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {latestBlocks.slice(0, 8).map((blk) => {
                const h = blk.header.height;
                const txCount = blk.tx_count ?? blk.txs?.length ?? 0;
                return (
                  <li
                    key={h}
                    className="flex items-center justify-between gap-3 px-5 py-3 transition hover:bg-slate-50/80 dark:hover:bg-slate-800/40"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-brand-50 font-mono text-xs font-bold text-brand-700 dark:bg-brand-500/15 dark:text-brand-300">
                        BK
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <Link
                            to={`/block/${h}`}
                            className="font-mono text-sm font-bold tabular-nums text-brand-600 hover:underline dark:text-brand-400"
                          >
                            {h.toLocaleString()}
                          </Link>
                          <span className="text-[11px] text-slate-400">
                            {formatRelativeTime(blk.header.timestamp_ms)}
                          </span>
                        </div>
                        <div className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                          Proposer{" "}
                          <span className="font-mono text-slate-700 dark:text-slate-300">
                            {shortenHash(blk.header.proposer, 10, 5)}
                          </span>
                          {blk.header.round ? ` · R${blk.header.round}` : ""}
                        </div>
                      </div>
                    </div>

                    <div className="shrink-0 text-right">
                      <div className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                        {txCount} {txCount === 1 ? "tx" : "txs"}
                      </div>
                      <div className="mt-0.5 inline-flex items-center gap-1 text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="h-3 w-3" />
                        {blk.finalized ? `QC ${quorum}/${totalVals} Finalized` : "Included"}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}

          <div className="border-t border-slate-100 bg-slate-50/70 px-5 py-2.5 text-center dark:border-slate-800/80 dark:bg-slate-900/40">
            <Link
              to="/blocks"
              className="inline-flex items-center gap-1 text-xs font-semibold text-brand-600 hover:underline dark:text-brand-400"
            >
              View all finalized blocks <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>

        {/* Latest Shielded Transactions */}
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <div className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-emerald-500" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                Latest Shielded Transactions
              </h2>
            </div>
            <Link
              to="/txs"
              className="inline-flex items-center gap-1 text-xs font-semibold text-brand-600 hover:text-brand-500 dark:text-brand-400"
            >
              View all <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {latestTxs.length === 0 ? (
            <div className="px-5 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              {loadingTip
                ? "Scanning latest blocks for shielded transactions..."
                : "No transactions in the most recent block window. Explore indexed contracts below or search any tx hash above."}
            </div>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {latestTxs.slice(0, 8).map((tx) => {
                const decrypted = decryptedCache[tx.tx_hash];
                const matched = decrypted?.find((n) => n.matched);
                const selName = lookupSelectorName(tx.selectorHex);
                return (
                  <li
                    key={tx.tx_hash}
                    className="flex items-center justify-between gap-3 px-5 py-3 transition hover:bg-slate-50/80 dark:hover:bg-slate-800/40"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-emerald-50 font-mono text-xs font-bold text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300">
                        TX
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <Link
                            to={`/tx/${tx.tx_hash}`}
                            className="font-mono text-xs font-bold text-brand-600 hover:underline dark:text-brand-400"
                          >
                            0x{shortenHash(tx.tx_hash, 8, 6)}
                          </Link>
                          <span className="text-[11px] text-slate-400">
                            {formatRelativeTime(tx.timestamp_ms)}
                          </span>
                        </div>
                        <div className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                          {tx.kindLabel}
                          {selName ? ` · ${selName.split("(")[0]}()` : ""}
                          {tx.targetContract ? (
                            <>
                              {" → "}
                              <Link
                                to={`/contract/${tx.targetContract}`}
                                className="font-mono text-slate-700 hover:underline dark:text-slate-300"
                              >
                                {shortenHash(tx.targetContract, 9, 4)}
                              </Link>
                            </>
                          ) : (
                            ` · ${tx.nullifierCount} nullifiers → ${tx.outputCount} notes`
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="shrink-0 text-right">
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
                          className="fs-pill-muted hover:border-emerald-400 hover:text-emerald-600"
                        >
                          <Eye className="h-3 w-3" /> Decrypt
                        </button>
                      ) : (
                        <span className="fs-pill-shielded">Shielded</span>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}

          <div className="border-t border-slate-100 bg-slate-50/70 px-5 py-2.5 text-center dark:border-slate-800/80 dark:bg-slate-900/40">
            <Link
              to="/txs"
              className="inline-flex items-center gap-1 text-xs font-semibold text-brand-600 hover:underline dark:text-brand-400"
            >
              View all shielded transactions <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>
      </section>

      {/* Flagship Contracts & Token Standards Directory Preview */}
      {chainId === 4314 && (
        <section className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <div className="flex items-center gap-2">
              <FileCode2 className="h-4 w-4 text-brand-500" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                Maranaia Verified Contracts & Token Standards
              </h2>
            </div>
            <Link
              to="/contracts"
              className="inline-flex items-center gap-1 text-xs font-semibold text-brand-600 hover:underline dark:text-brand-400"
            >
              Browse full directory <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="grid grid-cols-1 divide-y divide-slate-100 sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-3 dark:divide-slate-800/80">
            {MARANAIA_KNOWN_CONTRACTS.slice(0, 6).map((c) => (
              <Link
                key={c.address}
                to={`/contract/${c.address}`}
                className="flex flex-col justify-between border-b border-r border-slate-100 p-4 transition hover:bg-slate-50/80 dark:border-slate-800/70 dark:hover:bg-slate-800/40"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900 dark:text-white">
                      {c.name}
                      {c.symbol ? (
                        <span className="ml-1.5 font-mono text-xs text-slate-500 dark:text-slate-400">
                          ({c.symbol})
                        </span>
                      ) : null}
                    </span>
                    {c.verified && (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                    )}
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-brand-600 dark:text-brand-400">
                    {shortenHash(c.address, 14, 8)}
                  </div>
                  <p className="mt-1.5 line-clamp-2 text-[11px] text-slate-500 dark:text-slate-400">
                    {c.description}
                  </p>
                </div>
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap gap-1">
                    {c.interfaces
                      .filter((i) => i !== "FRC165")
                      .map((i) => (
                        <StandardPill key={i} standard={i} />
                      ))}
                  </div>
                  <span className="font-mono text-[11px] text-slate-400">
                    Block #{c.deploy_height.toLocaleString()}
                  </span>
                </div>
              </Link>
            ))}
          </div>
        </section>
      )}
    </div>
  );
};
