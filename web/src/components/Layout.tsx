import React, { useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import {
  Activity,
  Blocks,
  ChevronDown,
  Code2,
  Coins,
  ExternalLink,
  Eye,
  FileCode2,
  KeyRound,
  LogOut,
  Menu,
  Moon,
  Radio,
  ShieldCheck,
  Sun,
  X,
} from "lucide-react";
import { useApp } from "../context/AppContext";
import { NETWORKS, type ChainId } from "../api/networks";
import { UniversalSearch } from "./UniversalSearch";
import { formatCompactFort } from "../codec/fip4";

const NAV_ITEMS = [
  { to: "/", label: "Home", end: true },
  { to: "/blocks", label: "Blocks" },
  { to: "/txs", label: "Txs" },
  { to: "/contracts", label: "Contracts & Tokens" },
  { to: "/validators", label: "Validators" },
  { to: "/supply", label: "Supply" },
  { to: "/verify", label: "Verify" },
];

export const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const {
    chainId,
    network,
    setChainId,
    theme,
    toggleTheme,
    status,
    supply,
    wsState,
    rpcError,
    viewSession,
    viewRemainingMin,
    writeSession,
    walletBusy,
    walletError,
    connectViewSession,
    revokeViewSession,
    connectWriteSession,
    revokeWriteSession,
  } = useApp();

  const location = useLocation();
  const isHome = location.pathname === "/";
  const [netOpen, setNetOpen] = useState(false);
  const [walletModalOpen, setWalletModalOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const finalizedH = status?.finalized_height ?? status?.height ?? 0;
  const activeVals = status?.active_validators ?? network.trustedValidators.length;
  const totalVals = status?.trusted_validators?.length || network.trustedValidators.length || 4;

  return (
    <div className="flex min-h-screen flex-col bg-slate-50 text-slate-900 dark:bg-[#0b1020] dark:text-slate-100">
      {/* Top Routescan-style telemetry strip */}
      <div className="border-b border-slate-200/80 bg-white text-[11px] dark:border-slate-800/90 dark:bg-[#0d1324]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-x-5 gap-y-1.5 px-4 py-1.5 sm:px-6">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5 font-medium">
              <span
                className={`h-2 w-2 rounded-full ${
                  wsState === "live"
                    ? "bg-emerald-500"
                    : status
                      ? "bg-amber-400"
                      : "bg-slate-400"
                }`}
              />
              <span className="text-slate-700 dark:text-slate-200">
                {wsState === "live" ? "WS Live" : status ? "RPC Synced" : "Connecting"}
              </span>
            </span>
            <span className="tabular-nums">
              Finalized:{" "}
              <strong className="font-mono text-slate-800 dark:text-slate-100">
                {finalizedH > 0 ? `#${finalizedH.toLocaleString()}` : "—"}
              </strong>
            </span>
            <span className="hidden tabular-nums sm:inline">
              Protocol:{" "}
              <strong className="font-mono text-slate-800 dark:text-slate-100">
                V{status?.protocol_version ?? network.protocolVersion}
              </strong>
            </span>
            <span className="hidden tabular-nums md:inline">
              BFT Quorum:{" "}
              <strong className="font-mono text-emerald-600 dark:text-emerald-400">
                {activeVals}/{totalVals}
              </strong>
            </span>
            {supply?.snapshot && (
              <span className="hidden tabular-nums lg:inline">
                FIP-104 Supply:{" "}
                <strong className="font-mono text-slate-800 dark:text-slate-100">
                  {formatCompactFort(supply.snapshot.issued_net_of_burns)} / 100M FORT
                </strong>
              </span>
            )}
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden text-slate-400 sm:inline">
              Zero Ads · Built on Solid Hosted
            </span>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-0.5 text-slate-600 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              {theme === "dark" ? (
                <>
                  <Sun className="h-3 w-3 text-amber-400" />
                  <span>Light</span>
                </>
              ) : (
                <>
                  <Moon className="h-3 w-3 text-indigo-500" />
                  <span>Dark</span>
                </>
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Main Header */}
      <header className="sticky top-0 z-40 border-b border-slate-200/80 bg-[#0f172a] text-white shadow-sm dark:border-slate-800">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <Link to="/" className="flex items-center gap-2.5 font-bold tracking-tight">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-brand-600 shadow-inner">
                <span className="font-mono text-sm font-black text-white">F</span>
              </div>
              <div className="flex items-baseline gap-1">
                <span className="text-base font-extrabold tracking-tight text-white">Fort</span>
                <span className="text-base font-semibold text-indigo-300">scan</span>
              </div>
            </Link>

            {/* Network Switcher */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNetOpen((o) => !o)}
                className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-800/90 px-3 py-1 text-xs font-medium text-slate-100 transition hover:border-slate-600 hover:bg-slate-800"
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    network.live ? "bg-indigo-400" : "bg-amber-400"
                  }`}
                />
                <span>
                  {network.name} ({network.chainId})
                </span>
                <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
              </button>
              {netOpen && (
                <div className="absolute left-0 top-full z-50 mt-2 w-64 rounded-xl border border-slate-700 bg-[#11172a] p-1.5 shadow-xl">
                  {([4314, 4134] as ChainId[]).map((id) => {
                    const n = NETWORKS[id];
                    const active = id === chainId;
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => {
                          setChainId(id);
                          setNetOpen(false);
                        }}
                        className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs transition ${
                          active
                            ? "bg-brand-600/25 text-white"
                            : "text-slate-300 hover:bg-slate-800"
                        }`}
                      >
                        <div>
                          <div className="font-semibold">{n.name}</div>
                          <div className="text-[11px] text-slate-400">
                            Chain {n.chainId} · {n.live ? "Live V14 BFT" : "Pre-Mainnet (v1.0.0)"}
                          </div>
                        </div>
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                            n.live
                              ? "bg-emerald-500/20 text-emerald-300"
                              : "bg-amber-500/20 text-amber-300"
                          }`}
                        >
                          {n.live ? "LIVE" : "SOON"}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Desktop Navigation */}
          <nav className="hidden items-center gap-1 lg:flex">
            {NAV_ITEMS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  `rounded-lg px-2.5 py-1.5 text-xs font-medium transition ${
                    isActive
                      ? "bg-white/10 text-white"
                      : "text-slate-300 hover:bg-white/5 hover:text-white"
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>

          {/* Header Compact Search + Honeypot Wallet Badge */}
          <div className="flex items-center gap-2">
            {!isHome && (
              <div className="hidden w-56 xl:block">
                <UniversalSearch variant="header" />
              </div>
            )}

            <button
              type="button"
              onClick={() => setWalletModalOpen(true)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                viewSession || writeSession
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25"
                  : "border-indigo-400/30 bg-indigo-500/15 text-indigo-200 hover:bg-indigo-500/25"
              }`}
            >
              {viewSession ? (
                <>
                  <Eye className="h-3.5 w-3.5 text-emerald-400" />
                  <span className="hidden sm:inline">
                    Honeypot: {writeSession ? "View + Write" : `View-Only (${viewRemainingMin}m)`}
                  </span>
                  <span className="sm:hidden">Honeypot</span>
                </>
              ) : writeSession ? (
                <>
                  <KeyRound className="h-3.5 w-3.5 text-emerald-400" />
                  <span>Honeypot: Write</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="h-3.5 w-3.5 text-indigo-300" />
                  <span className="hidden sm:inline">Connect Honeypot</span>
                  <span className="sm:hidden">Wallet</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Toggle navigation menu"
              className="rounded-lg p-1.5 text-slate-300 hover:bg-white/10 lg:hidden"
            >
              {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          </div>
        </div>

        {/* Mobile Nav Drawer */}
        {mobileMenuOpen && (
          <div className="border-t border-slate-800 bg-[#0f172a] px-4 py-3 lg:hidden">
            {!isHome && (
              <div className="mb-3">
                <UniversalSearch variant="header" />
              </div>
            )}
            <div className="grid grid-cols-2 gap-1.5">
              {NAV_ITEMS.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  onClick={() => setMobileMenuOpen(false)}
                  className={({ isActive }) =>
                    `rounded-lg px-3 py-2 text-xs font-medium ${
                      isActive ? "bg-brand-600 text-white" : "bg-slate-800/70 text-slate-200"
                    }`
                  }
                >
                  {item.label}
                </NavLink>
              ))}
            </div>
          </div>
        )}
      </header>

      {/* Transient Upstream RPC Sync Banner (honest, non-blocking) */}
      {rpcError && (
        <div className="border-b border-amber-200 bg-amber-50 px-4 py-2 text-xs text-amber-900 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200">
          <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 sm:px-2">
            <div className="flex items-center gap-2">
              <Radio className="h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
              <span>
                <strong>Network Notice:</strong> {rpcError} — Indexed contracts, FIP-4 tools & cached
                records remain available while RPC quorum finishes syncing.
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">{children}</main>

      {/* Ad-Free Routescan-Style Footer */}
      <footer className="mt-12 border-t border-slate-200/80 bg-white dark:border-slate-800/90 dark:bg-[#0d1324]">
        <div className="mx-auto flex max-w-7xl flex-col gap-6 px-4 py-8 sm:px-6 md:flex-row md:items-center md:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <span className="font-mono text-sm font-extrabold text-slate-900 dark:text-white">
                Fortscan
              </span>
              <span className="fs-pill-certified">Solid Hosted</span>
              <span className="fs-pill-shielded">Ad-Free</span>
            </div>
            <p className="mt-1.5 max-w-md text-xs text-slate-500 dark:text-slate-400">
              Open-source block explorer for Fortitude (FORT) — Post-Quantum Chained HotStuff BFT,
              Plonky3 KoalaBear ZK-STARKs, FIP-104 Certified Supply, and Forlica Smart Contracts.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs text-slate-600 dark:text-slate-400">
            <a
              href="https://fortitude.grexie.com"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-brand-600 dark:hover:text-brand-400"
            >
              Fortitude <ExternalLink className="h-3 w-3" />
            </a>
            <a
              href="https://honeypot.grexie.com"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-brand-600 dark:hover:text-brand-400"
            >
              Honeypot Wallet <ExternalLink className="h-3 w-3" />
            </a>
            <a
              href="https://solid.grexie.com"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-brand-600 dark:hover:text-brand-400"
            >
              Solid Hosted <ExternalLink className="h-3 w-3" />
            </a>
            <a
              href="https://github.com/grexie/fortscan"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-brand-600 dark:hover:text-brand-400"
            >
              GitHub <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        </div>
      </footer>

      {/* Origin-Isolated Honeypot Wallet Connection Modal */}
      {walletModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-sm"
          onClick={() => setWalletModalOpen(false)}
        >
          <div
            className="fs-card w-full max-w-lg overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="fs-card-header">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
                <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                  Honeypot Isolated Wallet Bridge
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setWalletModalOpen(false)}
                className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-5 text-xs">
              <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-3 text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200">
                <div className="font-semibold">Zero Key Exposure Invariant</div>
                <p className="mt-1 leading-relaxed opacity-90">
                  Neither your ML-KEM-768 viewing key (<code>viewing_dk</code>) nor your spend key (
                  <code>spend_sk</code>) ever enters Fortscan JS memory or servers. All note
                  decryption and transaction signing runs strictly inside{" "}
                  <strong>honeypot.grexie.com</strong> over an origin-isolated MessageChannel.
                </p>
              </div>

              {walletError && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-rose-800 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
                  {walletError}
                </div>
              )}

              {/* A. Read-Only View Oracle */}
              <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-white">
                      1. Read-Only View Oracle
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Bounded 30m TTL · 64-note cap · Zero spend access · Strips blinding factors
                    </div>
                  </div>
                  {viewSession ? (
                    <span className="fs-pill-shielded">Active ({viewRemainingMin}m)</span>
                  ) : (
                    <span className="fs-pill-muted">Disconnected</span>
                  )}
                </div>
                <div className="mt-3 flex items-center gap-2">
                  {viewSession ? (
                    <button
                      type="button"
                      onClick={() => void revokeViewSession()}
                      className="fs-btn-secondary text-rose-600 dark:text-rose-400"
                    >
                      <LogOut className="h-3.5 w-3.5" />
                      Revoke View Session
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={walletBusy}
                      onClick={() => void connectViewSession()}
                      className="fs-btn-primary"
                    >
                      <Eye className="h-3.5 w-3.5" />
                      {walletBusy ? "Connecting..." : "Connect Read-Only View Session"}
                    </button>
                  )}
                </div>
              </div>

              {/* B. Contract Write Bridge */}
              <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-white">
                      2. Contract Write Bridge
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Per-tx simulation & explicit user confirmation inside Honeypot (X-Frame: DENY)
                    </div>
                  </div>
                  {writeSession ? (
                    <span className="fs-pill-shielded">Ready</span>
                  ) : (
                    <span className="fs-pill-muted">Disconnected</span>
                  )}
                </div>
                <div className="mt-3 flex items-center gap-2">
                  {writeSession ? (
                    <button
                      type="button"
                      onClick={() => void revokeWriteSession()}
                      className="fs-btn-secondary text-rose-600 dark:text-rose-400"
                    >
                      <LogOut className="h-3.5 w-3.5" />
                      Revoke Write Session
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={walletBusy}
                      onClick={() => void connectWriteSession()}
                      className="fs-btn-secondary"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      {walletBusy ? "Connecting..." : "Connect Contract Write Bridge"}
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
