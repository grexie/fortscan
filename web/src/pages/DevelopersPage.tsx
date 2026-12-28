import React, { useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2, KeyRound, Terminal, XCircle } from "lucide-react";
import { CopyButton } from "../components/CopyButton";

const MCP_CONFIG = `{
  "mcpServers": {
    "fortscan": {
      "url": "https://fortscan.grexie.com/mcp",
      "headers": {
        "X-API-Key": "fs_live_YOUR_API_KEY"
      }
    }
  }
}`;

const CLI_SNIPPETS = `export FORTSCAN_API_KEY="fs_live_YOUR_API_KEY"

# 1. Deploy and auto-verify Forlica source, ABI & layout in one command
fort deploy --wallet wallet.json --contract Token.wasm --leaf-index 0 \\
  --verify --source Token.for --name "My Token" --symbol MTK

# 2. Deterministically compile & verify an existing contract with forc
forc verify fort1... Token.for --chain 4314 --storage slots --name "My Token" --symbol MTK

# 3. Query verified Forlica source & ABI directly from Fortscan MCP
forc fortscan source fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9 --out-dir ./recovered
fort fortscan contracts --category FRC20`;

const MCP_TOOLS = [
  { name: "fortscan_status", scope: "read", desc: "Finalized height, BFT quorum, FIP-104 supply & indexer watermark" },
  { name: "fortscan_get_block", scope: "read", desc: "Block by decimal height or hash + BFT FinalityCertificate" },
  { name: "fortscan_get_tx", scope: "read", desc: "Shielded transaction, receipt & decoded logs" },
  { name: "fortscan_list_contracts", scope: "read", desc: "Indexed contracts filtered by FRC-165 standard (FRC20, FRC34, FRC134...)" },
  { name: "fortscan_get_contract", scope: "read", desc: "Contract metadata, standards, code info & FIP-115 custody" },
  { name: "fortscan_get_verified_source", scope: "read", desc: "Full verified .for source files, FIP-4 ABI JSON & forlica-slots-v1 layout" },
  { name: "fortscan_get_contract_txs", scope: "read", desc: "Indexed calls & 4-byte FIP-4 selectors for a contract" },
  { name: "fortscan_get_token_holders", scope: "read", desc: "Ranked contract-scoped tag32 holders for public FRC standards" },
  { name: "fortscan_get_tag_activity", scope: "read", desc: "Cross-contract history for a 32-byte tag32" },
  { name: "fortscan_read_contract", scope: "read", desc: "Read-only fort_call or historical ?height=H storage slot inspection" },
  { name: "fortscan_search", scope: "read", desc: "Universal search across contracts, commitments, nullifiers & tag32" },
  { name: "fortscan_verify_contract", scope: "verify", desc: "Verify & publish Forlica source, ABI & layout to /sources S3 VFS" },
];

const REST_ENDPOINTS = [
  { method: "POST", path: "/mcp", scope: "read / verify", desc: "Streamable HTTP MCP JSON-RPC 2.0 server (12 tools)" },
  { method: "GET", path: "/api/v1/auth/me", scope: "any", desc: "Inspect active API key identity, scopes & rate-limit tier" },
  { method: "GET", path: "/api/v1/contracts?chain=4314&category=ALL", scope: "read", desc: "Paginated FRC-165 contracts directory" },
  { method: "GET", path: "/api/v1/contracts/:addr?chain=4314", scope: "read", desc: "Contract metadata, code hash & verification status" },
  { method: "GET", path: "/api/v1/sources/:addr?chain=4314", scope: "read", desc: "Verified Forlica (.for) source bundle, ABI & slot layout" },
  { method: "POST", path: "/api/v1/verify", scope: "verify", desc: "Verify & publish contract source, ABI & layout (used by forc / fort deploy)" },
  { method: "GET", path: "/api/v1/contracts/:addr/holders", scope: "read", desc: "Ranked public-holder balances (FRC-20/721/1155/4626)" },
  { method: "GET", path: "/api/v1/tags/:tag32/activity", scope: "read", desc: "Contract-scoped tag32 caller activity" },
  { method: "GET", path: "/api/v1/search?chain=4314&q=...", scope: "read", desc: "Universal search across indexed tables" },
  { method: "GET", path: "/api/v1/openapi.json", scope: "read", desc: "OpenAPI 3.1 schema" },
  { method: "GET", path: "/skill/SKILL.md", scope: "read", desc: "Agent skill documentation" },
];

export const DevelopersPage: React.FC = () => {
  const [testKey, setTestKey] = useState("");
  const [testing, setTesting] = useState(false);
  const [authResp, setAuthResp] = useState<{
    status: number;
    limit?: string | null;
    remaining?: string | null;
    body: any;
  } | null>(null);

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
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div>
          <h1 className="text-[19px] font-semibold tracking-tight text-[#111113] dark:text-white">
            Fortscan API, MCP Server &amp; CLI Verification
          </h1>
          <p className="mt-1 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
            Rate-limited REST API and Streamable HTTP MCP endpoint wired directly into{" "}
            <code>forc</code> and <code>fort deploy --verify</code>.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a href="/api/v1/openapi.json" target="_blank" rel="noreferrer" className="fs-btn-secondary">
            OpenAPI JSON
          </a>
          <a href="/skill/SKILL.md" target="_blank" rel="noreferrer" className="fs-btn-secondary">
            SKILL.md
          </a>
          <Link to="/verify" className="fs-btn-primary">
            Verify Contract
          </Link>
        </div>
      </div>

      {/* Rate-Limit & Auth Tiers */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="fs-card p-4">
          <div className="fs-label">Anonymous Tier</div>
          <div className="mt-1 font-mono text-[16px] font-semibold">60 req / min</div>
          <div className="mt-1 text-[12px] text-[#71717A] dark:text-[#8B949E]">
            Read-only REST, Archive RPC proxy &amp; read-only MCP tools (per client IP).
          </div>
        </div>
        <div className="fs-card p-4">
          <div className="fs-label">API Key (read scope)</div>
          <div className="mt-1 font-mono text-[16px] font-semibold">600 req / min</div>
          <div className="mt-1 text-[12px] text-[#71717A] dark:text-[#8B949E]">
            Pass <code>X-API-Key: fs_live_...</code> or <code>Authorization: Bearer</code>.
          </div>
        </div>
        <div className="fs-card p-4">
          <div className="fs-label">API Key (verify scope)</div>
          <div className="mt-1 font-mono text-[16px] font-semibold">1,200 req / min</div>
          <div className="mt-1 text-[12px] text-[#71717A] dark:text-[#8B949E]">
            Unlocks <code>POST /api/v1/verify</code>, MCP <code>fortscan_verify_contract</code> &amp;{" "}
            <code>fort deploy --verify</code>.
          </div>
        </div>
      </div>

      {/* Interactive API Key & Rate-Limit Tester */}
      <div className="fs-card p-4 space-y-3">
        <div className="flex items-center gap-2 text-[13.5px] font-semibold text-[#111113] dark:text-white">
          <KeyRound className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
          Test API Key &amp; Rate-Limit Status (<code>GET /api/v1/auth/me</code>)
        </div>
        <form onSubmit={checkApiKey} className="flex flex-wrap gap-2">
          <input
            type="password"
            value={testKey}
            onChange={(e) => setTestKey(e.target.value)}
            placeholder="Optional fs_live_... API key (leave blank to test anonymous rate-limit headers)"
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

      {/* MCP Config + CLI Snippets Side-by-Side */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <span className="text-[13px] font-semibold text-[#111113] dark:text-white">
              Streamable HTTP MCP Config (<code>POST /mcp</code>)
            </span>
            <CopyButton value={MCP_CONFIG} label="Copy JSON" />
          </div>
          <pre className="overflow-auto bg-[#0F1117] p-4 font-mono text-[11.5px] leading-relaxed text-[#E6EDF3]">
            {MCP_CONFIG}
          </pre>
        </div>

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
      </div>

      {/* MCP Tools Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            MCP Tools ({MCP_TOOLS.length})
          </h2>
          <span className="font-mono text-[11.5px] text-[#71717A]">POST https://fortscan.grexie.com/mcp</span>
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
                    <span className={t.scope === "verify" ? "fs-pill-certified" : "fs-pill-muted"}>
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
            REST API Endpoints
          </h2>
          <span className="font-mono text-[11.5px] text-[#71717A]">Base URL: https://fortscan.grexie.com</span>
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
                    <span className={ep.method === "POST" ? "fs-pill-certified font-mono" : "fs-pill-muted font-mono"}>
                      {ep.method}
                    </span>
                  </td>
                  <td className="font-mono text-[12.5px] text-[#111113] dark:text-white">{ep.path}</td>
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
