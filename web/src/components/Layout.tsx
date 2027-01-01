import React, { useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import {
  ChevronDown,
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
import { NETWORKS, stripNetworkPrefix, type ChainId } from "../api/networks";
import { isAuthOrSensitiveRoute } from "../analytics/posthog";
import { UniversalSearch } from "./UniversalSearch";

const NAV_LINKS = [
  { to: "/blocks", label: "Blocks" },
  { to: "/txs", label: "Transactions" },
  { to: "/contracts", label: "Contracts" },
  { to: "/validators", label: "Validators" },
  { to: "/supply", label: "Supply" },
  { to: "/liquidity-pool", label: "Liquidity" },
  { to: "/bug-bounty", label: "Bug Bounty" },
  { to: "/authority-registry", label: "Authority" },
  { to: "/developers", label: "Developers" },
];

export const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const {
    chainId,
    network,
    setChainId,
    netPath,
    theme,
    toggleTheme,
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
  const cleanPath = stripNetworkPrefix(location.pathname);
  const isHome = cleanPath === "/";
  const showMainnetComingSoon =
    !network.live &&
    !cleanPath.startsWith("/developers") &&
    !cleanPath.startsWith("/api") &&
    !cleanPath.startsWith("/oauth") &&
    !cleanPath.startsWith("/verify");
  const [netOpen, setNetOpen] = useState(false);
  const [walletModalOpen, setWalletModalOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const navRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setNetOpen(false);
    setMobileMenuOpen(false);
  }, [location.pathname, location.search]);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (navRef.current && !navRef.current.contains(e.target as Node)) {
        setNetOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  return (
    <div
      ref={navRef}
      className="flex min-h-screen flex-col bg-white text-[#111113] dark:bg-[#0E0F12] dark:text-[#F4F4F5]"
    >
      {/* Single-Row Unified Fortitude Header */}
      <header className="sticky top-0 z-40 border-b border-[#E5E5E0] bg-white/95 backdrop-blur dark:border-[#262932] dark:bg-[#0E0F12]/95">
        <div className="fs-container flex h-[64px] items-center justify-between gap-4">
          <div className="flex items-center gap-7">
            <Link to={netPath("/")} className="flex items-center gap-2.5">
              <img
                src="/logo.png"
                alt="Fortitude"
                width={28}
                height={28}
                className="h-7 w-7 shrink-0 rounded-full"
              />
              <span className="text-[17px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
                Fortscan
              </span>
            </Link>

            <nav className="hidden items-center gap-5 lg:flex" aria-label="Primary">
              {NAV_LINKS.map((item) => {
                const targetHref = netPath(item.to);
                if (isAuthOrSensitiveRoute(item.to)) {
                  const isActive =
                    cleanPath === item.to || cleanPath.startsWith(`${item.to}/`);
                  return (
                    <a
                      key={item.to}
                      href={targetHref}
                      className={`text-[14px] transition-colors ${
                        isActive
                          ? "font-semibold text-[#111113] dark:text-white"
                          : "font-medium text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
                      }`}
                    >
                      {item.label}
                    </a>
                  );
                }
                return (
                  <NavLink
                    key={item.to}
                    to={targetHref}
                    className={({ isActive }) =>
                      `text-[14px] transition-colors ${
                        isActive
                          ? "font-semibold text-[#111113] dark:text-white"
                          : "font-medium text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
                      }`
                    }
                  >
                    {item.label}
                  </NavLink>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-2">
            {!isHome && network.live && (
              <div className="hidden w-56 xl:block">
                <UniversalSearch variant="header" />
              </div>
            )}

            {/* Network Switcher */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNetOpen((v) => !v)}
                className="inline-flex h-[34px] items-center gap-1.5 rounded-lg border border-[#D4D4CE] bg-white px-2.5 text-[12.5px] font-medium text-[#111113] transition-colors hover:bg-[#F7F7F5] dark:border-[#2E323D] dark:bg-[#15171C] dark:text-[#F4F4F5] dark:hover:bg-[#1E2129]"
              >
                <span className="hidden sm:inline">{network.shortName}</span>
                <span className="font-mono text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                  {network.chainId}
                </span>
                <ChevronDown className="h-3.5 w-3.5 text-[#71717A]" />
              </button>

              {netOpen && (
                <div className="absolute right-0 top-full z-50 mt-1.5 w-60 rounded-lg border border-[#E5E5E0] bg-white p-1 shadow-sm dark:border-[#262932] dark:bg-[#15171C]">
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
                        className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-[12.5px] transition-colors ${
                          active
                            ? "bg-[#F7F7F5] font-semibold text-[#111113] dark:bg-[#1F232C] dark:text-white"
                            : "text-[#52525B] hover:bg-[#FAFAF8] dark:text-[#A1A1AA] dark:hover:bg-[#1C1F27]"
                        }`}
                      >
                        <div>
                          <div>{n.name}</div>
                          <div className="font-mono text-[11px] font-normal text-[#71717A]">
                            Chain {n.chainId}
                          </div>
                        </div>
                        <span className="text-[11px] font-medium text-[#71717A]">
                          {n.live ? "Live" : "Coming Soon"}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              title={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
              className="flex h-[34px] w-[34px] items-center justify-center rounded-lg border border-[#D4D4CE] bg-white text-[#52525B] transition-colors hover:bg-[#F7F7F5] hover:text-[#111113] dark:border-[#2E323D] dark:bg-[#15171C] dark:text-[#A1A1AA] dark:hover:bg-[#1E2129] dark:hover:text-white"
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            <button
              type="button"
              onClick={() => setWalletModalOpen(true)}
              data-pii="true"
              className="ph-no-capture inline-flex h-[34px] items-center gap-2 rounded-lg bg-[#111113] px-3 text-[12.5px] font-semibold text-white transition-colors hover:bg-[#27272A] dark:bg-[#F4F4F5] dark:text-[#111113] dark:hover:bg-[#E4E4E7]"
            >
              {viewSession
                ? writeSession
                  ? "Honeypot (View + Write)"
                  : `Honeypot (${viewRemainingMin}m)`
                : writeSession
                  ? "Honeypot (Write)"
                  : "Honeypot"}
            </button>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Toggle navigation menu"
              className="rounded-lg border border-[#D4D4CE] p-1.5 text-[#111113] lg:hidden dark:border-[#2E323D] dark:text-[#E4E4E7]"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="border-t border-[#E5E5E0] bg-white px-4 py-3 lg:hidden dark:border-[#262932] dark:bg-[#0E0F12]">
            {!isHome && (
              <div className="mb-3">
                <UniversalSearch variant="header" />
              </div>
            )}
            <div className="grid grid-cols-2 gap-1.5 text-[13px]">
              {[
                { to: "/", label: "Overview" },
                ...NAV_LINKS,
                { to: "/verify", label: "Verify Source" },
              ].map((item) =>
                isAuthOrSensitiveRoute(item.to) ? (
                  <a
                    key={item.to}
                    href={netPath(item.to)}
                    className="rounded-lg border border-[#E5E5E0] px-3 py-2 font-medium text-[#111113] hover:bg-[#F7F7F5] dark:border-[#262932] dark:text-[#E4E4E7] dark:hover:bg-[#191C22]"
                  >
                    {item.label}
                  </a>
                ) : (
                  <Link
                    key={item.to}
                    to={netPath(item.to)}
                    className="rounded-lg border border-[#E5E5E0] px-3 py-2 font-medium text-[#111113] hover:bg-[#F7F7F5] dark:border-[#262932] dark:text-[#E4E4E7] dark:hover:bg-[#191C22]"
                  >
                    {item.label}
                  </Link>
                )
              )}
            </div>
          </div>
        )}
      </header>

      {rpcError && network.live && (
        <div className="border-b border-[#E5E5E0] bg-[#F7F7F5] py-2 text-[12.5px] text-[#52525B] dark:border-[#262932] dark:bg-[#15171C] dark:text-[#A1A1AA]">
          <div className="fs-container">{rpcError}</div>
        </div>
      )}

      {/* Main Content */}
      <main className={isHome && !showMainnetComingSoon ? "flex-1" : "fs-container flex-1 py-6"}>
        {showMainnetComingSoon ? (
          <section className="mx-auto my-8 max-w-2xl">
            <div className="fs-card px-8 py-12 text-center sm:px-12">
              <div className="inline-flex items-center gap-2 rounded-full border border-[#E5E5E0] bg-[#F7F7F5] px-3 py-1 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#52525B] dark:border-[#2E323D] dark:bg-[#1B1E26] dark:text-[#A1A1AA]">
                Chain 4134 &middot; Fortitude Mainnet
              </div>
              <h1 className="mt-4 text-[26px] font-bold tracking-[-0.03em] text-[#111113] sm:text-[32px] dark:text-white">
                Coming Soon
              </h1>
              <p className="mt-3 text-[15px] font-semibold text-[#111113] dark:text-[#F4F4F5]">
                Expected March &ndash; April 2027
              </p>
              <p className="mx-auto mt-2.5 max-w-lg text-[14px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                Fortitude Mainnet (Chain 4134) is currently in pre-launch audit and hardening.
                Email{" "}
                <a
                  href="mailto:hello@grexie.com"
                  className="font-medium text-[#111113] underline underline-offset-4 hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                >
                  hello@grexie.com
                </a>{" "}
                for more information.
              </p>
              <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
                <button
                  type="button"
                  onClick={() => setChainId(4314)}
                  className="fs-btn-primary h-[38px] px-4 text-[13px]"
                >
                  Switch to Maranaia Testnet (Chain 4314)
                </button>
                <a
                  href="https://fortitude.grexie.com/specs/"
                  className="fs-btn-secondary h-[38px] px-4 text-[13px]"
                >
                  Protocol Specs
                </a>
              </div>
            </div>
          </section>
        ) : (
          children
        )}
      </main>

      {/* Unified Fortitude Ecosystem Footer */}
      <footer className="mt-16 border-t border-[#E5E5E0] bg-[#F7F7F5] dark:border-[#262932] dark:bg-[#111317]">
        <div className="fs-container py-10">
          <div className="grid grid-cols-1 gap-8 md:grid-cols-4">
            <div>
              <div className="flex items-center gap-2">
                <img
                  src="/logo.png"
                  alt="Fortitude"
                  width={24}
                  height={24}
                  className="h-6 w-6 shrink-0 rounded-full"
                />
                <span className="text-[15.5px] font-bold tracking-tight text-[#111113] dark:text-white">
                  Fortscan
                </span>
              </div>
              <p className="mt-2.5 text-[13px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                Open-source block explorer and supply verifier for the Fortitude post-quantum network.
              </p>
            </div>

            <div>
              <div className="text-[11.5px] font-semibold uppercase tracking-wider text-[#71717A]">
                Explorer
              </div>
              <ul className="mt-3 space-y-2 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
                <li><Link to={netPath("/blocks")} className="hover:text-[#111113] dark:hover:text-white">Finalized Blocks</Link></li>
                <li><Link to={netPath("/txs")} className="hover:text-[#111113] dark:hover:text-white">Transactions</Link></li>
                <li><Link to={netPath("/contracts")} className="hover:text-[#111113] dark:hover:text-white">Verified Contracts</Link></li>
                <li><Link to={netPath("/validators")} className="hover:text-[#111113] dark:hover:text-white">Validators</Link></li>
                <li><Link to={netPath("/supply")} className="hover:text-[#111113] dark:hover:text-white">Certified Supply</Link></li>
                <li><Link to={netPath("/liquidity-pool")} className="hover:text-[#111113] dark:hover:text-white">FIP-119 Liquidity Pool</Link></li>
                <li><Link to={netPath("/bug-bounty")} className="hover:text-[#111113] dark:hover:text-white">FIP-120 Bug Bounty</Link></li>
                <li><Link to={netPath("/authority-registry")} className="hover:text-[#111113] dark:hover:text-white">Authority Registry</Link></li>
              </ul>
            </div>

            <div>
              <div className="text-[11.5px] font-semibold uppercase tracking-wider text-[#71717A]">
                Fortitude Network
              </div>
              <ul className="mt-3 space-y-2 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
                <li><a href="https://fortitude.grexie.com" className="hover:text-[#111113] dark:hover:text-white">Fortitude Protocol</a></li>
                <li><a href="https://fortitude.grexie.com/specs/" className="hover:text-[#111113] dark:hover:text-white">Standards and Docs</a></li>
                <li><a href="https://grants.fortitude.grexie.com" className="hover:text-[#111113] dark:hover:text-white">Grants DAO</a></li>
                <li><a href="https://bounty.fortitude.grexie.com" className="hover:text-[#111113] dark:hover:text-white">Security Bounties</a></li>
                <li><a href="https://vesting.fortitude.grexie.com" className="hover:text-[#111113] dark:hover:text-white">Treasury Vesting</a></li>
                <li><a href="https://honeypot.grexie.com" className="hover:text-[#111113] dark:hover:text-white">Honeypot Wallet</a></li>
              </ul>
            </div>

            <div>
              <div className="text-[11.5px] font-semibold uppercase tracking-wider text-[#71717A]">
                Developers
              </div>
              <ul className="mt-3 space-y-2 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
                <li><Link to={netPath("/verify")} className="hover:text-[#111113] dark:hover:text-white">Verify Contract Source</Link></li>
                <li><a href={netPath("/developers")} className="hover:text-[#111113] dark:hover:text-white">API and MCP Docs</a></li>
                <li><a href="https://github.com/grexie/fortscan" target="_blank" rel="noreferrer" className="hover:text-[#111113] dark:hover:text-white">Fortscan GitHub</a></li>
                <li><a href="https://github.com/grexie/fortitude" target="_blank" rel="noreferrer" className="hover:text-[#111113] dark:hover:text-white">Fortitude GitHub</a></li>
                <li><a href="https://hello.grexie.com" target="_blank" rel="noopener noreferrer" className="hover:text-[#111113] dark:hover:text-white">Support</a></li>
              </ul>
            </div>
          </div>

          <div className="mt-8 flex flex-wrap items-center justify-between gap-2 border-t border-[#E5E5E0] pt-5 text-[12.5px] text-[#71717A] dark:border-[#262932]">
            <span>Fortscan by Grexie (MIT License)</span>
            <span className="font-mono text-[11.5px]">{network.name} (Chain {chainId})</span>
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
            data-pii="true"
            className="fs-card ph-no-capture w-full max-w-lg overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="fs-card-header">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[#111113] dark:text-white" />
                <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                  Honeypot Isolated Wallet Bridge
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setWalletModalOpen(false)}
                className="rounded p-1 text-[#71717A] hover:bg-[#F7F7F5] dark:hover:bg-[#1E2129]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-4 text-[12.5px]">
              <div className="rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] p-3 text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
                <div className="font-semibold">Zero Key Exposure</div>
                <p className="mt-1 leading-relaxed">
                  Neither your ML-KEM-1024 viewing key (<code>viewing_dk</code>) nor your spend key (
                  <code>spend_sk</code>) ever enters Fortscan memory or servers. Decryption and
                  signing execute strictly inside <strong>honeypot.grexie.com</strong> over an
                  origin-isolated MessageChannel.
                </p>
              </div>

              {walletError && (
                <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
                  {walletError}
                </div>
              )}

              <div className="rounded-lg border border-[#E5E5E0] p-3.5 dark:border-[#262932]">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[#111113] dark:text-white">
                      1. Read-Only View Oracle
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                      30m TTL, 64-note cap, zero spend access, blinding factors stripped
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

              <div className="rounded-lg border border-[#E5E5E0] p-3.5 dark:border-[#262932]">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[#111113] dark:text-white">
                      2. Contract Write Bridge
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                      Per-transaction simulation and explicit user confirmation inside Honeypot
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
