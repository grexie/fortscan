import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  BookOpen,
  CheckCircle2,
  Clock,
  Fingerprint,
  KeyRound,
  LogOut,
  Plus,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Trash2,
  XCircle,
} from "lucide-react";
import { CopyButton } from "../components/CopyButton";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";
import {
  createApiKey,
  fetchDevMe,
  loginPasskey,
  logoutPasskey,
  registerPasskey,
  revokeApiKey,
  revokeMcpSession,
  type CreatedApiKeyResponse,
  type DevMeResponse,
} from "../api/passkeyAuth";

const MCP_CONFIG = `{
  "mcpServers": {
    "fortscan": {
      "url": "https://fortscan.grexie.com/mcp"
    },
    "honeypot": {
      "url": "https://honeypot.grexie.com/mcp"
    },
    "fortitude-grants": {
      "url": "https://grants.fortitude.grexie.com/mcp"
    }
  }
}`;

const SKILL_INSTALL_SNIPPET = `# Fetch the Fortscan, Forlica (forc), Fortitude CLI (fort) & FIP/FRC Agent Skill:
curl -fsSL https://fortscan.grexie.com/skill/SKILL.md -o SKILL.md

# Companion skills:
# - Honeypot Wallet MCP & Deep Links: https://honeypot.grexie.com/skill/SKILL.md
# - Fortitude Grants DAO Skill & MCP: https://grants.fortitude.grexie.com/skill/SKILL.md
# - Fortitude FIP / FRC Standards:    https://fortitude.grexie.com/specs/README.md`;

const CLI_SNIPPETS = `# Mint a temporary <=30m key via MCP \`fortscan_create_temp_api_key\`
# or use one of your <=5 Passkey API keys from above:
export FORTSCAN_API_KEY="fs_tmp_OR_fs_live_KEY"

# 1. Compile Forlica (.for) -> WASI P2 .wasm + FIP-4 ABI + slots layout
forc build Token.for --storage slots \\
  --out Token.wasm --abi Token.abi.json --layout Token.layout.json

# 2. Deploy and auto-verify in one command (or use MCP \`fortscan_create_deploy_intent\` for Honeypot link!)
fort deploy --wallet wallet.json --contract Token.wasm --leaf-index 0 \\
  --verify --source Token.for --name "My Token" --symbol MTK

# 3. Verify an already-deployed contract directly with forc (max 5 verifications/min per account)
forc verify fort1... Token.for --chain 4314 --storage slots --name "My Token" --symbol MTK`;

const MCP_TOOLS = [
  { name: "fortscan_status", scope: "read", desc: "Finalized height, BFT quorum, FIP-104 supply & indexer watermark" },
  { name: "fortscan_get_block", scope: "read", desc: "Block by decimal height or hash + BFT FinalityCertificate" },
  { name: "fortscan_get_tx", scope: "read", desc: "Shielded transaction, receipt & decoded logs + Fortscan tx_url" },
  { name: "fortscan_list_contracts", scope: "read", desc: "Indexed contracts filtered by FRC-165 standard (FRC20, FRC34, FRC134...)" },
  { name: "fortscan_get_contract", scope: "read", desc: "Contract metadata, standards, code info & FIP-115 custody" },
  { name: "fortscan_get_verified_source", scope: "read", desc: "Full verified .for source files, FIP-4 ABI JSON & forlica-slots-v1 layout" },
  { name: "fortscan_get_contract_txs", scope: "read", desc: "Indexed calls & 4-byte FIP-4 selectors for a contract" },
  { name: "fortscan_get_token_holders", scope: "read", desc: "Ranked contract-scoped tag32 holders for public FRC standards" },
  { name: "fortscan_get_tag_activity", scope: "read", desc: "Cross-contract history for a 32-byte tag32" },
  { name: "fortscan_read_contract", scope: "read", desc: "Read-only fort_call or historical ?height=H storage slot inspection" },
  { name: "fortscan_search", scope: "read", desc: "Universal search across contracts, commitments, nullifiers & tag32" },
  { name: "fortscan_verify_contract", scope: "verify", desc: "Verify & publish Forlica source, ABI & layout (max 5/min per account)" },
  { name: "fortscan_create_temp_api_key", scope: "temp_keys", desc: "Mint up to 2 revocable temporary CLI API keys (<=30 min, shared account limits)" },
  { name: "fortscan_list_temp_api_keys", scope: "temp_keys", desc: "List active temporary MCP CLI API keys & remaining TTL" },
  { name: "fortscan_revoke_temp_api_key", scope: "temp_keys", desc: "Immediately revoke a temporary MCP CLI API key" },
  { name: "fortscan_create_deploy_intent", scope: "read", desc: "Stage compiled .wasm & return a Honeypot /deploy Passkey authorization deep link" },
  { name: "fortscan_get_deploy_intent", scope: "read", desc: "Poll staged Honeypot deploy status -> returns tx_hash, contract_address & Fortscan URLs" },
];

const REST_ENDPOINTS = [
  { method: "POST", path: "/mcp", scope: "Passkey OAuth", desc: "Streamable HTTP MCP JSON-RPC 2.0 server (17 tools + SKILL.md resource)" },
  { method: "GET", path: "/.well-known/oauth-protected-resource", scope: "public", desc: "RFC 9728 MCP OAuth 2.1 Passkey discovery metadata" },
  { method: "GET", path: "/skill/SKILL.md", scope: "public", desc: "Comprehensive agent skill (forc, fort, FIP/FRC specs, Honeypot deploy links)" },
  { method: "GET", path: "/api/v1/auth/me", scope: "any", desc: "Inspect API key / bearer identity, account scopes & rate-limit headers" },
  { method: "POST", path: "/api/v1/deploy-intents", scope: "account", desc: "Stage compiled .wasm bytecode for Honeypot /deploy Passkey authorization" },
  { method: "POST", path: "/api/v1/verify", scope: "verify (5/min)", desc: "Verify & publish contract source, ABI & layout (max 5/min per account)" },
  { method: "GET", path: "/api/v1/contracts?chain=4314&category=ALL", scope: "read", desc: "Paginated FRC-165 contracts directory" },
  { method: "GET", path: "/api/v1/contracts/:addr?chain=4314", scope: "read", desc: "Contract metadata, code hash & verification status" },
  { method: "GET", path: "/api/v1/sources/:addr?chain=4314", scope: "read", desc: "Verified Forlica (.for) source bundle, ABI & slot layout" },
  { method: "GET", path: "/api/v1/contracts/:addr/holders", scope: "read", desc: "Ranked public-holder balances (FRC-20/721/1155/4626)" },
  { method: "GET", path: "/api/v1/tags/:tag32/activity", scope: "read", desc: "Contract-scoped tag32 caller activity" },
  { method: "GET", path: "/api/v1/search?chain=4314&q=...", scope: "read", desc: "Universal search across indexed tables" },
  { method: "GET", path: "/api/v1/openapi.json", scope: "public", desc: "OpenAPI 3.1 schema" },
];

function formatDateTime(epochSec?: number): string {
  if (!epochSec) return "-";
  return new Date(epochSec * 1000).toLocaleString();
}

function formatRemaining(secs?: number): string {
  if (secs === undefined) return "";
  if (secs <= 0) return "Expired";
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return m > 0 ? `${m}m ${s}s left` : `${s}s left`;
}

export const DevelopersPage: React.FC = () => {
  const [devMe, setDevMe] = useState<DevMeResponse | null>(null);
  const [loadingMe, setLoadingMe] = useState(true);
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [newHandle, setNewHandle] = useState("");

  // Key creation state
  const [keyLabel, setKeyLabel] = useState("");
  const [keyScopeMode, setKeyScopeMode] = useState<"verify" | "read">("verify");
  const [creatingKey, setCreatingKey] = useState(false);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [createdKey, setCreatedKey] = useState<CreatedApiKeyResponse | null>(null);

  // Interactive `/api/v1/auth/me` tester
  const [testKey, setTestKey] = useState("");
  const [testing, setTesting] = useState(false);
  const [authResp, setAuthResp] = useState<{
    status: number;
    limit?: string | null;
    remaining?: string | null;
    body: any;
  } | null>(null);

  const reloadMe = useCallback(async () => {
    setLoadingMe(true);
    try {
      const data = await fetchDevMe();
      setDevMe(data);
    } catch (err) {
      console.error("[fortscan:passkey] fetchDevMe failed", formatErrorLogMeta(err));
      setAuthError(err instanceof Error ? err.message : "Failed to load Passkey session");
    } finally {
      setLoadingMe(false);
    }
  }, []);

  useEffect(() => {
    void reloadMe();
  }, [reloadMe]);

  const onSignIn = async () => {
    setAuthBusy(true);
    setAuthError(null);
    try {
      const me = await loginPasskey();
      setDevMe(me);
    } catch (err) {
      console.error("[fortscan:passkey] loginPasskey failed", formatErrorLogMeta(err));
      setAuthError(err instanceof Error ? err.message : "Passkey sign-in failed");
    } finally {
      setAuthBusy(false);
    }
  };

  const onRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthBusy(true);
    setAuthError(null);
    try {
      const me = await registerPasskey(newHandle);
      setDevMe(me);
      setNewHandle("");
    } catch (err) {
      console.error("[fortscan:passkey] registerPasskey failed", formatErrorLogMeta(err));
      setAuthError(err instanceof Error ? err.message : "Passkey registration failed");
    } finally {
      setAuthBusy(false);
    }
  };

  const onLogout = async () => {
    setAuthBusy(true);
    try {
      await logoutPasskey();
      setDevMe(null);
      setCreatedKey(null);
    } catch (err) {
      console.error("[fortscan:passkey] logoutPasskey failed", formatErrorLogMeta(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const onCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingKey(true);
    setKeyError(null);
    try {
      const scopes: Array<"read" | "verify"> =
        keyScopeMode === "verify" ? ["read", "verify"] : ["read"];
      const res = await createApiKey(keyLabel, scopes);
      setCreatedKey(res);
      setKeyLabel("");
      await reloadMe();
    } catch (err) {
      console.error("[fortscan:passkey] createApiKey failed", formatErrorLogMeta(err));
      setKeyError(err instanceof Error ? err.message : "Failed to create API key");
    } finally {
      setCreatingKey(false);
    }
  };

  const onRevokeKey = async (keyId: string) => {
    setKeyError(null);
    try {
      await revokeApiKey(keyId);
      if (createdKey?.key_id === keyId) setCreatedKey(null);
      await reloadMe();
    } catch (err) {
      console.error("[fortscan:passkey] revokeApiKey failed", formatErrorLogMeta(err));
      setKeyError(err instanceof Error ? err.message : "Failed to revoke API key");
    }
  };

  const onRevokeMcp = async (tokenId: string) => {
    setKeyError(null);
    try {
      await revokeMcpSession(tokenId);
      await reloadMe();
    } catch (err) {
      console.error("[fortscan:passkey] revokeMcpSession failed", formatErrorLogMeta(err));
      setKeyError(err instanceof Error ? err.message : "Failed to revoke MCP session");
    }
  };

  const checkApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setTesting(true);
    setAuthResp(null);
    try {
      const headers: Record<string, string> = { accept: "application/json" };
      if (testKey.trim()) headers["X-API-Key"] = testKey.trim();
      const resp = await fetch("/api/v1/auth/me", { headers });
      const body = await resp.json().catch(() => ({}));
      setAuthResp({
        status: resp.status,
        limit: resp.headers.get("x-ratelimit-limit"),
        remaining: resp.headers.get("x-ratelimit-remaining"),
        body,
      });
    } catch (err) {
      console.error("[fortscan:api] authMeCheck failed", formatErrorLogMeta(err));
    } finally {
      setTesting(false);
    }
  };

  const persistentCount = devMe?.api_keys.length ?? 0;
  const maxPersistent = devMe?.limits.max_api_keys ?? 5;
  const atKeyCap = persistentCount >= maxPersistent;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div>
          <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
            Fortscan Developers — Passkey Portal, API &amp; MCP
          </h1>
          <p className="mt-1 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
            Hardware Passkey developer accounts with per-account rate limits, up to 5 API keys,
            Passkey OAuth 2.1 MCP ceremony, and temporary CLI verification keys.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <a href="/skill/SKILL.md" target="_blank" rel="noreferrer" className="fs-btn-secondary">
            <BookOpen className="h-3.5 w-3.5" />
            SKILL.md
          </a>
          <a href="/api/v1/openapi.json" target="_blank" rel="noreferrer" className="fs-btn-secondary">
            OpenAPI JSON
          </a>
          <Link to="/verify" className="fs-btn-primary">
            Verify Contract
          </Link>
        </div>
      </div>

      {/* Passkey Sign-In / Developer Account Panel */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div data-pii="true" className="ph-no-capture flex items-center gap-2">
            <Fingerprint className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
            <span className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
              {devMe ? `Developer Account — ${devMe.account.handle}` : "Passkey Developer Sign-In"}
            </span>
            {devMe && (
              <span className="fs-pill-shielded font-mono">{devMe.account.account_id}</span>
            )}
          </div>
          {devMe && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void reloadMe()}
                disabled={loadingMe}
                className="fs-btn-secondary"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </button>
              <button
                type="button"
                onClick={() => void onLogout()}
                disabled={authBusy}
                className="fs-btn-secondary text-[#B91C1C] dark:text-[#F87171]"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign Out
              </button>
            </div>
          )}
        </div>

        <div className="p-4">
          {authError && (
            <div className="mb-3 rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
              {authError}
            </div>
          )}

          {loadingMe && !devMe ? (
            <div className="py-6 text-center text-[13px] text-[#71717A]">
              Checking Passkey session...
            </div>
          ) : !devMe ? (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-4 dark:border-[#262932] dark:bg-[#14171D]">
                <div className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
                  Sign in with an Existing Passkey
                </div>
                <p className="mt-1 text-[12.5px] text-[#52525B] dark:text-[#9CA3AF]">
                  Zero email, zero password. Authenticate with Touch ID, Face ID, or a FIDO2
                  security key to manage up to 5 API keys and connected MCP sessions.
                </p>
                <button
                  type="button"
                  onClick={() => void onSignIn()}
                  disabled={authBusy}
                  className="fs-btn-primary mt-4"
                >
                  <Fingerprint className="h-4 w-4" />
                  {authBusy ? "Waiting for Passkey..." : "Sign in with Passkey"}
                </button>
              </div>

              <form
                onSubmit={onRegister}
                className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-4 dark:border-[#262932] dark:bg-[#14171D]"
              >
                <div className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
                  Create a New Passkey Account
                </div>
                <p className="mt-1 text-[12.5px] text-[#52525B] dark:text-[#9CA3AF]">
                  Register a hardware Passkey for Fortscan. Each Passkey account gets up to{" "}
                  <strong>5 persistent API keys</strong>, <strong>2 temporary MCP CLI keys</strong>{" "}
                  (&le; 30 min), and shared per-account rate limits.
                </p>
                <div className="mt-3 flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={newHandle}
                    onChange={(e) => setNewHandle(e.target.value)}
                    placeholder="Display handle (optional, e.g. grexie-dev)"
                    maxLength={32}
                    data-pii="true"
                    className="fs-input ph-no-capture flex-1"
                  />
                  <button type="submit" disabled={authBusy} className="fs-btn-secondary">
                    <Plus className="h-3.5 w-3.5" />
                    {authBusy ? "Creating..." : "Create Passkey"}
                  </button>
                </div>
              </form>
            </div>
          ) : (
            <div className="space-y-5">
              {/* Per-account live usage strip */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#14171D]">
                  <div className="fs-label">API Keys Used</div>
                  <div className="mt-0.5 font-mono text-[15px] font-semibold">
                    {persistentCount} / {maxPersistent} persistent
                  </div>
                  <div className="text-[11.5px] text-[#71717A]">
                    + {devMe.temp_api_keys.length} / {devMe.limits.max_temp_api_keys} temp MCP keys
                  </div>
                </div>
                <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#14171D]">
                  <div className="fs-label">Account Requests (Current Min)</div>
                  <div className="mt-0.5 font-mono text-[15px] font-semibold">
                    {devMe.usage.api_used_this_minute} / {devMe.limits.verify_rpm} req/min
                  </div>
                  <div className="text-[11.5px] text-[#71717A]">
                    Shared across all keys &amp; MCP sessions ({devMe.limits.read_rpm}/min read-only)
                  </div>
                </div>
                <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#14171D]">
                  <div className="fs-label">Verifications (Current Min)</div>
                  <div className="mt-0.5 font-mono text-[15px] font-semibold">
                    {devMe.usage.verify_used_this_minute} / {devMe.limits.verify_per_min} / min
                  </div>
                  <div className="text-[11.5px] text-[#71717A]">
                    Shared across REST /api/v1/verify &amp; MCP
                  </div>
                </div>
              </div>

              {keyError && (
                <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
                  {keyError}
                </div>
              )}

              {/* One-time reveal banner for newly created key */}
              {createdKey && (
                <div
                  data-pii="true"
                  className="ph-no-capture rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] p-3.5 text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 text-[13px] font-semibold">
                      <ShieldCheck className="h-4 w-4" />
                      API Key Created — Copy Now (shown once)
                    </div>
                    <CopyButton value={createdKey.api_key} label="Copy API Key" />
                  </div>
                  <div className="mt-2 break-all rounded bg-white/80 px-2.5 py-2 font-mono text-[12px] text-[#111113] dark:bg-[#0E1512] dark:text-[#E6EDF3]">
                    {createdKey.api_key}
                  </div>
                </div>
              )}

              {/* Create Persistent API Key Form */}
              <form
                onSubmit={onCreateKey}
                data-pii="true"
                className="ph-no-capture flex flex-wrap items-center gap-2"
              >
                <input
                  type="text"
                  value={keyLabel}
                  onChange={(e) => setKeyLabel(e.target.value)}
                  placeholder="Key label (e.g. CI deploy verifier)"
                  maxLength={64}
                  disabled={atKeyCap || creatingKey}
                  className="fs-input min-w-[200px] flex-1"
                />
                <select
                  value={keyScopeMode}
                  onChange={(e) => setKeyScopeMode(e.target.value as "verify" | "read")}
                  disabled={atKeyCap || creatingKey}
                  className="fs-input w-auto text-[12.5px]"
                >
                  <option value="verify">read + verify (120/min, 5 verify/min)</option>
                  <option value="read">read only (60/min)</option>
                </select>
                <button
                  type="submit"
                  disabled={atKeyCap || creatingKey}
                  className="fs-btn-primary"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {atKeyCap
                    ? `Max ${maxPersistent}/${maxPersistent} Keys Reached`
                    : creatingKey
                      ? "Creating..."
                      : "Create API Key"}
                </button>
              </form>

              {/* Persistent API Keys Table */}
              <div data-pii="true" className="ph-no-capture">
                <div className="mb-2 text-[12.5px] font-semibold text-[#111113] dark:text-white">
                  Persistent API Keys ({persistentCount} / {maxPersistent})
                </div>
                {devMe.api_keys.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-[#D4D4CE] p-4 text-center text-[12.5px] text-[#71717A] dark:border-[#2B303B]">
                    No persistent API keys yet. Create up to {maxPersistent} keys above, or connect
                    an MCP client via Passkey OAuth.
                  </div>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-[#E5E5E0] dark:border-[#262932]">
                    <table className="fs-table">
                      <thead>
                        <tr>
                          <th>Label</th>
                          <th>Key Prefix</th>
                          <th>Scopes</th>
                          <th>Created</th>
                          <th className="text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {devMe.api_keys.map((k) => (
                          <tr key={k.key_id}>
                            <td className="font-medium text-[#111113] dark:text-white">{k.label}</td>
                            <td className="font-mono text-[12px] text-[#52525B] dark:text-[#9CA3AF]">
                              {k.prefix}
                            </td>
                            <td>
                              <div className="flex flex-wrap gap-1">
                                {k.scopes.map((s) => (
                                  <span
                                    key={s}
                                    className={
                                      s === "verify" ? "fs-pill-certified" : "fs-pill-muted"
                                    }
                                  >
                                    {s}
                                  </span>
                                ))}
                              </div>
                            </td>
                            <td className="text-[12px] text-[#71717A]">
                              {formatDateTime(k.created_at_epoch_s)}
                            </td>
                            <td className="text-right">
                              <button
                                type="button"
                                onClick={() => void onRevokeKey(k.key_id)}
                                className="inline-flex items-center gap-1 rounded px-2 py-1 text-[12px] font-medium text-[#B91C1C] hover:bg-[#FEF2F2] dark:text-[#F87171] dark:hover:bg-[#2C1216]"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                                Revoke
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Temporary MCP CLI Keys (<= 2 active, <= 30 min) */}
              <div data-pii="true" className="ph-no-capture">
                <div className="mb-2 flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 text-[12.5px] font-semibold text-[#111113] dark:text-white">
                    <Clock className="h-3.5 w-3.5 text-[#71717A]" />
                    Temporary MCP CLI Keys ({devMe.temp_api_keys.length} /{" "}
                    {devMe.limits.max_temp_api_keys}, max 30 min)
                  </span>
                </div>
                {devMe.temp_api_keys.length === 0 ? (
                  <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] px-3 py-2.5 text-[12px] text-[#71717A] dark:border-[#262932] dark:bg-[#14171D]">
                    No active temporary keys. Connected MCP agents can mint up to 2 revocable
                    temporary CLI keys (lasting &le; 30 minutes) via{" "}
                    <code>fortscan_create_temp_api_key</code> for <code>forc verify</code> /{" "}
                    <code>fort deploy --verify</code>, strictly bound by your account limits.
                  </div>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-[#E5E5E0] dark:border-[#262932]">
                    <table className="fs-table">
                      <thead>
                        <tr>
                          <th>Label</th>
                          <th>Prefix</th>
                          <th>Scopes</th>
                          <th>Expires</th>
                          <th className="text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {devMe.temp_api_keys.map((k) => (
                          <tr key={k.key_id}>
                            <td className="font-medium text-[#111113] dark:text-white">{k.label}</td>
                            <td className="font-mono text-[12px]">{k.prefix}</td>
                            <td>
                              <div className="flex flex-wrap gap-1">
                                {k.scopes.map((s) => (
                                  <span key={s} className="fs-pill-muted">
                                    {s}
                                  </span>
                                ))}
                              </div>
                            </td>
                            <td className="font-mono text-[12px] text-[#71717A]">
                              {formatRemaining(k.remaining_seconds)}
                            </td>
                            <td className="text-right">
                              <button
                                type="button"
                                onClick={() => void onRevokeKey(k.key_id)}
                                className="inline-flex items-center gap-1 rounded px-2 py-1 text-[12px] font-medium text-[#B91C1C] hover:bg-[#FEF2F2] dark:text-[#F87171] dark:hover:bg-[#2C1216]"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                                Revoke
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Connected MCP Passkey Sessions */}
              <div data-pii="true" className="ph-no-capture">
                <div className="mb-2 text-[12.5px] font-semibold text-[#111113] dark:text-white">
                  Authorized MCP Clients ({devMe.mcp_sessions.length})
                </div>
                {devMe.mcp_sessions.length === 0 ? (
                  <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] px-3 py-2.5 text-[12px] text-[#71717A] dark:border-[#262932] dark:bg-[#14171D]">
                    No MCP clients connected yet. Point Antigravity, Claude, Cursor, or Codex at{" "}
                    <code>https://fortscan.grexie.com/mcp</code> to trigger the Passkey OAuth
                    ceremony.
                  </div>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-[#E5E5E0] dark:border-[#262932]">
                    <table className="fs-table">
                      <thead>
                        <tr>
                          <th>Client</th>
                          <th>Token Prefix</th>
                          <th>Scopes</th>
                          <th>Authorized</th>
                          <th className="text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {devMe.mcp_sessions.map((s) => (
                          <tr key={s.token_id}>
                            <td className="font-medium text-[#111113] dark:text-white">
                              {s.client_name}
                            </td>
                            <td className="font-mono text-[12px]">{s.prefix}</td>
                            <td>
                              <div className="flex flex-wrap gap-1">
                                {s.scopes.map((sc) => (
                                  <span key={sc} className="fs-pill-muted">
                                    {sc}
                                  </span>
                                ))}
                              </div>
                            </td>
                            <td className="text-[12px] text-[#71717A]">
                              {formatDateTime(s.created_at_epoch_s)}
                            </td>
                            <td className="text-right">
                              <button
                                type="button"
                                onClick={() => void onRevokeMcp(s.token_id)}
                                className="inline-flex items-center gap-1 rounded px-2 py-1 text-[12px] font-medium text-[#B91C1C] hover:bg-[#FEF2F2] dark:text-[#F87171] dark:hover:bg-[#2C1216]"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                                Revoke
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Per-Account Rate-Limit & Verification Caps (10x reduced) */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="fs-card p-4">
          <div className="fs-label">Anonymous Tier</div>
          <div className="mt-1 font-mono text-[16px] font-semibold">6 req / min</div>
          <div className="mt-1 text-[12px] text-[#71717A] dark:text-[#8B949E]">
            Read-only REST &amp; Archive RPC (per client IP). MCP requires Passkey OAuth.
          </div>
        </div>
        <div className="fs-card p-4">
          <div className="fs-label">Account (read scope)</div>
          <div className="mt-1 font-mono text-[16px] font-semibold">60 req / min</div>
          <div className="mt-1 text-[12px] text-[#71717A] dark:text-[#8B949E]">
            Shared across all API keys &amp; MCP sessions for the same Passkey account.
          </div>
        </div>
        <div className="fs-card p-4">
          <div className="fs-label">Account (verify scope)</div>
          <div className="mt-1 font-mono text-[16px] font-semibold">120 req / min</div>
          <div className="mt-1 text-[12px] text-[#71717A] dark:text-[#8B949E]">
            Shared across all up to 5 persistent keys, 2 temp MCP keys &amp; MCP sessions.
          </div>
        </div>
        <div className="fs-card p-4">
          <div className="fs-label">Contract Verifications</div>
          <div className="mt-1 font-mono text-[16px] font-semibold">5 / min</div>
          <div className="mt-1 text-[12px] text-[#71717A] dark:text-[#8B949E]">
            Per Passkey account across <code>POST /api/v1/verify</code> &amp; MCP{" "}
            <code>fortscan_verify_contract</code>.
          </div>
        </div>
      </div>

      {/* MCP Config + Obvious Agent Skill Side-by-Side */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="fs-card flex flex-col overflow-hidden">
          <div className="fs-card-header gap-3">
            <span className="text-[13px] font-semibold text-[#111113] dark:text-white">
              MCP Config
            </span>
            <div className="shrink-0 whitespace-nowrap">
              <CopyButton value={MCP_CONFIG} label="Copy JSON" />
            </div>
          </div>
          <pre className="flex-1 overflow-auto bg-[#0F1117] p-4 font-mono text-[11.5px] leading-relaxed text-[#E6EDF3]">
            {MCP_CONFIG}
          </pre>
          <div className="border-t border-[#E5E5E0] bg-[#FAFAF8] px-4 py-2.5 text-[12px] text-[#52525B] dark:border-[#242830] dark:bg-[#14171D] dark:text-[#9CA3AF]">
            Unauthenticated requests to <code>POST /mcp</code> return <code>401</code> with{" "}
            <code>WWW-Authenticate</code> discovery, launching the browser Passkey sign-in ceremony
            at <code>/oauth/authorize</code>.
          </div>
        </div>

        <div className="fs-card flex flex-col overflow-hidden">
          <div className="fs-card-header gap-3">
            <span className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-[#111113] dark:text-white">
              <BookOpen className="h-3.5 w-3.5 shrink-0 text-[#4E2A9E] dark:text-[#C4B5FD]" />
              Agent Skill (<code>/skill/SKILL.md</code> &amp; MCP Resource)
            </span>
            <div className="flex shrink-0 items-center gap-2 whitespace-nowrap">
              <a
                href="/skill/SKILL.md"
                target="_blank"
                rel="noreferrer"
                className="fs-link text-[12px] font-medium"
              >
                Open SKILL.md
              </a>
              <CopyButton value={SKILL_INSTALL_SNIPPET} label="Copy" />
            </div>
          </div>
          <pre className="flex-1 overflow-auto bg-[#0F1117] p-4 font-mono text-[11.5px] leading-relaxed text-[#E6EDF3]">
            {SKILL_INSTALL_SNIPPET}
          </pre>
          <div className="border-t border-[#E5E5E0] bg-[#FAFAF8] px-4 py-2.5 text-[12px] text-[#52525B] dark:border-[#242830] dark:bg-[#14171D] dark:text-[#9CA3AF]">
            Teaches AI agents how to compile Forlica (<code>forc</code>), read Fortitude FIP/FRC
            specs (EIP/ERC equivalents), authorize deploys via{" "}
            <strong>Honeypot Passkey deep links</strong>, mint &le; 30m CLI keys, and link users to
            Fortscan tx &amp; contract pages.
          </div>
        </div>
      </div>

      {/* CLI Snippets */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <span className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-[#111113] dark:text-white">
            <Terminal className="h-3.5 w-3.5 text-[#71717A]" />
            <code>forc</code> &amp; <code>fort deploy --verify</code> CLI
          </span>
          <CopyButton value={CLI_SNIPPETS} label="Copy Commands" />
        </div>
        <pre className="overflow-auto bg-[#0F1117] p-4 font-mono text-[11.5px] leading-relaxed text-[#E6EDF3]">
          {CLI_SNIPPETS}
        </pre>
      </div>

      {/* Interactive API Key & Rate-Limit Tester */}
      <div data-pii="true" className="fs-card ph-no-capture space-y-3 p-4">
        <div className="flex items-center gap-2 text-[13.5px] font-semibold text-[#111113] dark:text-white">
          <KeyRound className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
          Test API Key &amp; Per-Account Rate-Limit Headers (<code>GET /api/v1/auth/me</code>)
        </div>
        <form onSubmit={checkApiKey} className="flex flex-wrap gap-2">
          <input
            type="password"
            value={testKey}
            onChange={(e) => setTestKey(e.target.value)}
            placeholder="Optional fs_live_... / fs_tmp_... / fs_mcp_... key (leave blank to test anonymous 6 req/min tier)"
            className="fs-input flex-1 font-mono"
          />
          <button type="submit" disabled={testing} className="fs-btn-primary">
            {testing ? "Checking..." : "Test Key"}
          </button>
        </form>
        {authResp && (
          <div className="rounded-md border border-[#E5E5E0] bg-[#F7F7F5] p-3 font-mono text-[12px] dark:border-[#242830] dark:bg-[#171A21]">
            <div className="flex flex-wrap items-center gap-3">
              <span className="inline-flex items-center gap-1 font-semibold">
                {authResp.status === 200 ? (
                  <CheckCircle2 className="h-3.5 w-3.5 text-[#198754]" />
                ) : (
                  <XCircle className="h-3.5 w-3.5 text-[#DC2626]" />
                )}
                HTTP {authResp.status}
              </span>
              {authResp.limit && <span>X-RateLimit-Limit: {authResp.limit}</span>}
              {authResp.remaining && <span>X-RateLimit-Remaining: {authResp.remaining}</span>}
            </div>
            <pre className="mt-2 overflow-auto text-[11.5px] text-[#374151] dark:text-[#C9D1D9]">
              {JSON.stringify(authResp.body, null, 2)}
            </pre>
          </div>
        )}
      </div>

      {/* MCP Tools Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            MCP Tools ({MCP_TOOLS.length})
          </h2>
          <span className="font-mono text-[11.5px] text-[#71717A]">
            POST https://fortscan.grexie.com/mcp
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Tool Name</th>
                <th>Scope</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {MCP_TOOLS.map((t) => (
                <tr key={t.name}>
                  <td className="font-mono font-medium text-[#111113] dark:text-white">{t.name}</td>
                  <td>
                    <span
                      className={
                        t.scope === "verify" || t.scope === "temp_keys"
                          ? "fs-pill-certified"
                          : "fs-pill-muted"
                      }
                    >
                      {t.scope}
                    </span>
                  </td>
                  <td className="text-[#4B5563] dark:text-[#9CA3AF]">{t.desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* REST API Endpoints Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            REST API &amp; OAuth Endpoints
          </h2>
          <span className="font-mono text-[11.5px] text-[#71717A]">
            Base URL: https://fortscan.grexie.com
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Method</th>
                <th>Endpoint</th>
                <th>Scope</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {REST_ENDPOINTS.map((ep) => (
                <tr key={ep.method + ep.path}>
                  <td>
                    <span
                      className={
                        ep.method === "POST"
                          ? "fs-pill-certified font-mono"
                          : "fs-pill-muted font-mono"
                      }
                    >
                      {ep.method}
                    </span>
                  </td>
                  <td className="font-mono text-[12.5px] text-[#111113] dark:text-white">
                    {ep.path}
                  </td>
                  <td className="font-mono text-[12px] text-[#71717A]">{ep.scope}</td>
                  <td className="text-[#4B5563] dark:text-[#9CA3AF]">{ep.desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
