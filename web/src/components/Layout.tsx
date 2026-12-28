import React, { useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import {
  ChevronDown,
  ExternalLink,
  Eye,
  KeyRound,
  LogOut,
  Menu,
  Moon,
  ShieldCheck,
  Sun,
  X,
} from "lucide-react";
import { useApp } from "../context/AppContext";
import { NETWORKS, type ChainId } from "../api/networks";
import { UniversalSearch } from "./UniversalSearch";
import { formatCompactFort } from "../codec/fip4";

interface DropdownGroup {
  id: string;
  label: string;
  paths: string[];
  items: Array<{ to: string; label: string; external?: boolean }>;
}

const DROPDOWNS: DropdownGroup[] = [
  {
    id: "blockchain",
    label: "Blockchain",
    paths: ["/blocks", "/block", "/txs", "/tx", "/validators", "/supply"],
    items: [
      { to: "/txs", label: "Transactions" },
      { to: "/blocks", label: "Finalized Blocks" },
      { to: "/validators", label: "Validators & Quorum" },
      { to: "/supply", label: "FIP-104 Supply" },
    ],
  },
  {
    id: "tokens",
    label: "Tokens & Contracts",
    paths: ["/contracts", "/contract", "/tag"],
    items: [
      { to: "/contracts", label: "All Verified Contracts" },
      { to: "/contracts?cat=FRC20", label: "Public Tokens (FRC-20 / 721 / 1155)" },
      { to: "/contracts?cat=FRC34", label: "Shielded Tokens (FRC-34 / 734 / 4634)" },
      { to: "/contracts?cat=FRC134", label: "FRC-134 Settlement" },
    ],
  },
  {
    id: "developers",
    label: "Developers",
    paths: ["/verify"],
    items: [
      { to: "/verify", label: "Verify Contract Source" },
      { to: "https://github.com/grexie/fortscan", label: "Fortscan GitHub", external: true },
      { to: "https://fortitude.grexie.com", label: "Fortitude Protocol", external: true },
    ],
  },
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
  const [openMenu, setOpenMenu] = useState<string | null>(null);
  const [walletModalOpen, setWalletModalOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const navRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setOpenMenu(null);
    setNetOpen(false);
    setMobileMenuOpen(false);
  }, [location.pathname, location.search]);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (navRef.current && !navRef.current.contains(e.target as Node)) {
        setOpenMenu(null);
        setNetOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const finalizedH = status?.finalized_height ?? status?.height ?? 0;
  const activeVals = status?.active_validators ?? network.trustedValidators.length;
  const totalVals = status?.trusted_validators?.length || network.trustedValidators.length || 4;

  return (
    <div
      ref={navRef}
      className="flex min-h-screen flex-col bg-[#F8F9FA] text-[#111827] dark:bg-[#0C0D10] dark:text-[#EAECEF]"
    >
      {/* Tier 1: Routescan / Etherscan Utility Ticker Bar */}
      <div className="border-b border-[#E5E7EB] bg-white text-[12px] dark:border-[#20242C] dark:bg-[#101217]">
        <div className="fs-container flex h-[40px] items-center justify-between gap-4">
          {/* Left chain ticker metrics */}
          <div className="flex min-w-0 items-center gap-4 overflow-x-auto whitespace-nowrap text-[#6C757D] dark:text-[#8B949E]">
            <span className="inline-flex items-center gap-1.5">
              <span
                className={`h-2 w-2 rounded-full ${
                  wsState === "live"
                    ? "bg-[#198754]"
                    : status
                      ? "bg-[#0784C3]"
                      : rpcError
                        ? "bg-[#D97706]"
                        : "bg-[#9CA3AF]"
                }`}
              />
              <span className="tabular-nums">
                Finalized:{" "}
                <Link
                  to={finalizedH > 0 ? `/block/${finalizedH}` : "/blocks"}
                  className="font-mono font-medium text-[#0784C3] hover:underline dark:text-[#58A6FF]"
                >
                  {finalizedH > 0 ? `#${finalizedH.toLocaleString()}` : "Syncing"}
                </Link>
              </span>
            </span>

            <span className="hidden tabular-nums sm:inline">
              Supply:{" "}
              <Link
                to="/supply"
                className="font-mono font-medium text-[#111827] hover:text-[#0784C3] dark:text-[#EAECEF] dark:hover:text-[#58A6FF]"
              >
                {supply?.snapshot
                  ? `${formatCompactFort(supply.snapshot.issued_net_of_burns)} / 100M FORT`
                  : "≤ 100M FORT"}
              </Link>
            </span>

            <span className="hidden tabular-nums md:inline">
              Quorum:{" "}
              <Link
                to="/validators"
                className="font-mono font-medium text-[#111827] hover:text-[#0784C3] dark:text-[#EAECEF] dark:hover:text-[#58A6FF]"
              >
                {activeVals}/{totalVals} BFT
              </Link>
            </span>

            <span className="hidden tabular-nums lg:inline">
              Protocol:{" "}
              <span className="font-mono font-medium text-[#111827] dark:text-[#EAECEF]">
                V{status?.protocol_version ?? network.protocolVersion}
              </span>
            </span>

            {rpcError && (
              <span
                title={rpcError}
                className="hidden items-center gap-1 rounded border border-[#F5D08A] bg-[#FFFBEB] px-1.5 py-0.5 text-[11px] font-medium text-[#92400E] xl:inline-flex dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]"
              >
                RPC Quorum Syncing
              </span>
            )}
          </div>

          {/* Right: Compact subpage search + Theme toggle + Network switcher */}
          <div className="flex shrink-0 items-center gap-2">
            {!isHome && (
              <div className="hidden w-72 md:block lg:w-80">
                <UniversalSearch variant="header" />
              </div>
            )}

            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
              className="flex h-[28px] w-[28px] items-center justify-center rounded-md border border-[#E5E7EB] bg-white text-[#4B5563] transition-colors hover:bg-[#F3F4F6] dark:border-[#282D37] dark:bg-[#171A21] dark:text-[#C9D1D9] dark:hover:bg-[#20242E]"
            >
              {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </button>

            {/* Chain / Network Switcher */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setNetOpen((v) => !v);
                  setOpenMenu(null);
                }}
                className="inline-flex h-[28px] items-center gap-1.5 rounded-md border border-[#E5E7EB] bg-white px-2.5 text-[12px] font-medium text-[#1F2937] transition-colors hover:bg-[#F3F4F6] dark:border-[#282D37] dark:bg-[#171A21] dark:text-[#EAECEF] dark:hover:bg-[#20242E]"
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    network.live ? "bg-[#198754]" : "bg-[#D97706]"
                  }`}
                />
                <span className="hidden sm:inline">{network.name}</span>
                <span className="font-mono text-[11px] text-[#6C757D] dark:text-[#8B949E]">
                  ({network.chainId})
                </span>
                <ChevronDown className="h-3 w-3 text-[#9CA3AF]" />
              </button>

              {netOpen && (
                <div className="absolute right-0 top-full z-50 mt-1.5 w-60 rounded-lg border border-[#E5E7EB] bg-white p-1 shadow-lg dark:border-[#282D37] dark:bg-[#14171D]">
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
                        className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-[12px] transition-colors ${
                          active
                            ? "bg-[#F0F7FC] font-semibold text-[#0784C3] dark:bg-[#152538] dark:text-[#58A6FF]"
                            : "text-[#374151] hover:bg-[#F8F9FA] dark:text-[#C9D1D9] dark:hover:bg-[#1C2029]"
                        }`}
                      >
                        <div>
                          <div>{n.name}</div>
                          <div className="font-mono text-[11px] font-normal text-[#6C757D] dark:text-[#8B949E]">
                            Chain ID {n.chainId}
                          </div>
                        </div>
                        <span className="text-[10px] font-semibold uppercase tracking-wide text-[#6C757D] dark:text-[#8B949E]">
                          {n.live ? "Testnet" : "Soon"}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Tier 2: Crisp Routescan Main Navigation Header */}
      <header className="sticky top-0 z-40 border-b border-[#E5E7EB] bg-white/95 backdrop-blur dark:border-[#20242C] dark:bg-[#13151A]/95">
        <div className="fs-container flex h-[54px] items-center justify-between gap-4">
          {/* Brand Wordmark */}
          <Link to="/" className="flex items-center gap-2">
            <svg
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              xmlns="http://www.w3.org/2000/svg"
              aria-hidden="true"
              className="shrink-0"
            >
              <rect width="24" height="24" rx="5" className="fill-[#111827] dark:fill-[#EAECEF]" />
              <path
                d="M7 6.5H17V9.2H10.1V11.4H15.5V14H10.1V17.5H7V6.5Z"
                className="fill-white dark:fill-[#0C0D10]"
              />
            </svg>
            <span className="text-[17px] font-bold tracking-[-0.02em] text-[#111827] dark:text-white">
              Fortscan
            </span>
            {chainId === 4314 && (
              <span className="rounded border border-[#E5E7EB] bg-[#F3F4F6] px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-[#6C757D] dark:border-[#2B303B] dark:bg-[#1C1F26] dark:text-[#8B949E]">
                Testnet
              </span>
            )}
          </Link>

          {/* Desktop Navigation — Classic Routescan / Etherscan Dropdown Structure */}
          <nav className="hidden items-center gap-1 lg:flex">
            <NavLink
              to="/"
              end
              className={({ isActive }) =>
                `px-3 py-2 text-[13.5px] font-medium transition-colors ${
                  isActive
                    ? "text-[#0784C3] dark:text-[#58A6FF]"
                    : "text-[#374151] hover:text-[#0784C3] dark:text-[#C9D1D9] dark:hover:text-[#58A6FF]"
                }`
              }
            >
              Home
            </NavLink>

            {DROPDOWNS.map((group) => {
              const isGroupActive = group.paths.some(
                (p) => location.pathname === p || location.pathname.startsWith(`${p}/`)
              );
              const isOpen = openMenu === group.id;
              return (
                <div key={group.id} className="relative">
                  <button
                    type="button"
                    onClick={() => {
                      setOpenMenu((prev) => (prev === group.id ? null : group.id));
                      setNetOpen(false);
                    }}
                    className={`inline-flex items-center gap-1 px-3 py-2 text-[13.5px] font-medium transition-colors ${
                      isGroupActive || isOpen
                        ? "text-[#0784C3] dark:text-[#58A6FF]"
                        : "text-[#374151] hover:text-[#0784C3] dark:text-[#C9D1D9] dark:hover:text-[#58A6FF]"
                    }`}
                  >
                    {group.label}
                    <ChevronDown
                      className={`h-3.5 w-3.5 transition-transform ${isOpen ? "rotate-180" : ""}`}
                    />
                  </button>

                  {isOpen && (
                    <div className="absolute left-0 top-full z-50 mt-1 w-60 rounded-lg border border-[#E5E7EB] bg-white p-1.5 shadow-lg dark:border-[#282D37] dark:bg-[#14171D]">
                      {group.items.map((item) =>
                        item.external ? (
                          <a
                            key={item.to}
                            href={item.to}
                            target="_blank"
                            rel="noreferrer"
                            className="flex items-center justify-between rounded-md px-3 py-2 text-[13px] text-[#374151] transition-colors hover:bg-[#F3F4F6] hover:text-[#0784C3] dark:text-[#C9D1D9] dark:hover:bg-[#1C2029] dark:hover:text-[#58A6FF]"
                          >
                            <span>{item.label}</span>
                            <ExternalLink className="h-3 w-3 text-[#9CA3AF]" />
                          </a>
                        ) : (
                          <Link
                            key={item.to}
                            to={item.to}
                            className="block rounded-md px-3 py-2 text-[13px] text-[#374151] transition-colors hover:bg-[#F3F4F6] hover:text-[#0784C3] dark:text-[#C9D1D9] dark:hover:bg-[#1C2029] dark:hover:text-[#58A6FF]"
                          >
                            {item.label}
                          </Link>
                        )
                      )}
                    </div>
                  )}
                </div>
              );
            })}

            <div className="mx-2 h-4 w-px bg-[#E5E7EB] dark:bg-[#262B35]" />

            {/* Honeypot Isolated Wallet Button (restrained, non-flashy) */}
            <button
              type="button"
              onClick={() => setWalletModalOpen(true)}
              className="inline-flex items-center gap-2 rounded-md border border-[#D5DAE0] bg-[#F8F9FA] px-3 py-1.5 text-[12px] font-medium text-[#1F2937] transition-colors hover:border-[#B8C0CC] hover:bg-[#F0F2F5] dark:border-[#2B303B] dark:bg-[#181B22] dark:text-[#EAECEF] dark:hover:bg-[#20242E]"
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  viewSession || writeSession ? "bg-[#198754]" : "bg-[#9CA3AF]"
                }`}
              />
              {viewSession
                ? writeSession
                  ? "Honeypot: View + Write"
                  : `Honeypot: View (${viewRemainingMin}m)`
                : writeSession
                  ? "Honeypot: Write"
                  : "Honeypot Wallet"}
            </button>
          </nav>

          {/* Mobile Controls */}
          <div className="flex items-center gap-2 lg:hidden">
            <button
              type="button"
              onClick={() => setWalletModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#D5DAE0] bg-[#F8F9FA] px-2.5 py-1.5 text-[12px] font-medium text-[#1F2937] dark:border-[#2B303B] dark:bg-[#181B22] dark:text-[#EAECEF]"
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  viewSession || writeSession ? "bg-[#198754]" : "bg-[#9CA3AF]"
                }`}
              />
              Wallet
            </button>
            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Toggle navigation menu"
              className="rounded-md border border-[#E5E7EB] p-1.5 text-[#374151] dark:border-[#2B303B] dark:text-[#C9D1D9]"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="border-t border-[#E5E7EB] bg-white px-4 py-3 lg:hidden dark:border-[#20242C] dark:bg-[#13151A]">
            {!isHome && (
              <div className="mb-3">
                <UniversalSearch variant="header" />
              </div>
            )}
            <div className="grid grid-cols-2 gap-1.5 text-[13px]">
              {[
                { to: "/", label: "Home" },
                { to: "/blocks", label: "Blocks" },
                { to: "/txs", label: "Transactions" },
                { to: "/contracts", label: "Contracts & Tokens" },
                { to: "/validators", label: "Validators" },
                { to: "/supply", label: "FIP-104 Supply" },
                { to: "/verify", label: "Verify Source" },
              ].map((item) => (
                <Link
                  key={item.to}
                  to={item.to}
                  className="rounded-md border border-[#ECEEF1] px-3 py-2 font-medium text-[#374151] hover:bg-[#F8F9FA] dark:border-[#23272F] dark:text-[#D1D5DB] dark:hover:bg-[#1B1F27]"
                >
                  {item.label}
                </Link>
              ))}
            </div>
          </div>
        )}
      </header>

      {/* Main Content (Home handles full-bleed hero itself) */}
      <main className={isHome ? "flex-1" : "fs-container flex-1 py-5"}>{children}</main>

      {/* Minimalist Routescan / Etherscan Footer */}
      <footer className="mt-12 border-t border-[#E5E7EB] bg-white dark:border-[#20242C] dark:bg-[#111318]">
        <div className="fs-container py-8">
          <div className="grid grid-cols-1 gap-8 md:grid-cols-4">
            <div className="md:col-span-2">
              <div className="flex items-center gap-2">
                <span className="text-[15px] font-bold tracking-tight text-[#111827] dark:text-white">
                  Fortscan
                </span>
                <span className="text-[12px] text-[#6C757D] dark:text-[#8B949E]">
                  · Powered by Fortitude Protocol V14
                </span>
              </div>
              <p className="mt-2 max-w-md text-[12.5px] leading-relaxed text-[#6C757D] dark:text-[#8B949E]">
                Fortscan is an open-source, ad-free Block Explorer and Analytics Platform for
                Fortitude (FORT), running natively on Solid Hosted.
              </p>
            </div>

            <div>
              <div className="text-[12px] font-semibold uppercase tracking-wider text-[#111827] dark:text-[#EAECEF]">
                Explorer
              </div>
              <ul className="mt-2.5 space-y-1.5 text-[12.5px] text-[#6C757D] dark:text-[#8B949E]">
                <li>
                  <Link to="/blocks" className="hover:text-[#0784C3] dark:hover:text-[#58A6FF]">
                    Finalized Blocks
                  </Link>
                </li>
                <li>
                  <Link to="/txs" className="hover:text-[#0784C3] dark:hover:text-[#58A6FF]">
                    Transactions
                  </Link>
                </li>
                <li>
                  <Link to="/contracts" className="hover:text-[#0784C3] dark:hover:text-[#58A6FF]">
                    Verified Contracts
                  </Link>
                </li>
                <li>
                  <Link to="/validators" className="hover:text-[#0784C3] dark:hover:text-[#58A6FF]">
                    Validators & Supply
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <div className="text-[12px] font-semibold uppercase tracking-wider text-[#111827] dark:text-[#EAECEF]">
                Ecosystem
              </div>
              <ul className="mt-2.5 space-y-1.5 text-[12.5px] text-[#6C757D] dark:text-[#8B949E]">
                <li>
                  <Link to="/verify" className="hover:text-[#0784C3] dark:hover:text-[#58A6FF]">
                    Verify Forlica Contract
                  </Link>
                </li>
                <li>
                  <a
                    href="https://honeypot.grexie.com"
                    target="_blank"
                    rel="noreferrer"
                    className="hover:text-[#0784C3] dark:hover:text-[#58A6FF]"
                  >
                    Honeypot Wallet
                  </a>
                </li>
                <li>
                  <a
                    href="https://solid.grexie.com"
                    target="_blank"
                    rel="noreferrer"
                    className="hover:text-[#0784C3] dark:hover:text-[#58A6FF]"
                  >
                    Solid Hosted
                  </a>
                </li>
                <li>
                  <a
                    href="https://github.com/grexie/fortscan"
                    target="_blank"
                    rel="noreferrer"
                    className="hover:text-[#0784C3] dark:hover:text-[#58A6FF]"
                  >
                    GitHub Repository
                  </a>
                </li>
              </ul>
            </div>
          </div>

          <div className="mt-7 flex flex-wrap items-center justify-between gap-2 border-t border-[#ECEEF1] pt-4 text-[12px] text-[#6C757D] dark:border-[#20242C] dark:text-[#8B949E]">
            <span>Fortscan © 2026 Grexie · MIT License</span>
            <span className="font-mono text-[11px]">Chain {chainId} · {network.name}</span>
          </div>
        </div>
      </footer>

      {/* Origin-Isolated Honeypot Wallet Modal */}
      {walletModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
          onClick={() => setWalletModalOpen(false)}
        >
          <div
            className="fs-card w-full max-w-lg overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="fs-card-header">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[#0784C3] dark:text-[#58A6FF]" />
                <h2 className="text-[14px] font-semibold text-[#111827] dark:text-white">
                  Honeypot Isolated Wallet Bridge
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setWalletModalOpen(false)}
                className="rounded p-1 text-[#6C757D] hover:bg-[#F3F4F6] dark:hover:bg-[#1E222A]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-4 text-[12.5px]">
              <div className="rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] p-3 text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#7CE0B0]">
                <div className="font-semibold">Zero Key Exposure Invariant</div>
                <p className="mt-1 leading-relaxed">
                  Neither your ML-KEM-768 viewing key (<code>viewing_dk</code>) nor your spend key (
                  <code>spend_sk</code>) ever enters Fortscan JS memory or servers. Decryption and
                  signing execute strictly inside <strong>honeypot.grexie.com</strong> over an
                  origin-isolated MessageChannel.
                </p>
              </div>

              {walletError && (
                <div className="rounded-lg border border-[#F5C2C7] bg-[#F8D7DA] p-3 text-[#842029] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#F5A3AB]">
                  {walletError}
                </div>
              )}

              <div className="rounded-lg border border-[#E5E7EB] p-3.5 dark:border-[#242830]">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[#111827] dark:text-white">
                      1. Read-Only View Oracle
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-[#6C757D] dark:text-[#8B949E]">
                      30m TTL · 64-note cap · Zero spend access · Blinding factors stripped
                    </div>
                  </div>
                  {viewSession ? (
                    <span className="fs-pill-shielded">Active ({viewRemainingMin}m)</span>
                  ) : (
                    <span className="fs-pill-muted">Disconnected</span>
                  )}
                </div>
                <div className="mt-3">
                  {viewSession ? (
                    <button
                      type="button"
                      onClick={() => void revokeViewSession()}
                      className="fs-btn-secondary text-[#B91C1C] dark:text-[#F87171]"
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

              <div className="rounded-lg border border-[#E5E7EB] p-3.5 dark:border-[#242830]">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[#111827] dark:text-white">
                      2. Contract Write Bridge
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-[#6C757D] dark:text-[#8B949E]">
                      Per-tx simulation & explicit user confirmation inside Honeypot (X-Frame: DENY)
                    </div>
                  </div>
                  {writeSession ? (
                    <span className="fs-pill-shielded">Ready</span>
                  ) : (
                    <span className="fs-pill-muted">Disconnected</span>
                  )}
                </div>
                <div className="mt-3">
                  {writeSession ? (
                    <button
                      type="button"
                      onClick={() => void revokeWriteSession()}
                      className="fs-btn-secondary text-[#B91C1C] dark:text-[#F87171]"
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
