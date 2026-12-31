import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CheckCircle2, Fingerprint, Plus, ShieldCheck } from "lucide-react";
import { formatErrorLogMeta } from "../analytics/consoleSanitizer";
import {
  approveOAuth,
  fetchDevMe,
  fetchOAuthClient,
  loginPasskey,
  registerPasskey,
  type DevMeResponse,
} from "../api/passkeyAuth";

export const OAuthAuthorizePage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const clientId = searchParams.get("client_id") || "";
  const redirectUri = searchParams.get("redirect_uri") || "";
  const state = searchParams.get("state") || "";
  const codeChallenge = searchParams.get("code_challenge") || "";
  const codeChallengeMethod = searchParams.get("code_challenge_method") || "S256";
  const rawScope = searchParams.get("scope") || "";
  const requestedScopes = Array.from(
    new Set(
      rawScope
        .split(/\s+/)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
    )
  );
  const effectiveScopes = requestedScopes.length > 0 ? requestedScopes : ["read"];

  const [clientName, setClientName] = useState("MCP Client");
  const [clientFound, setClientFound] = useState(false);
  const [registeredRedirects, setRegisteredRedirects] = useState<string[]>([]);
  const [devMe, setDevMe] = useState<DevMeResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showRegister, setShowRegister] = useState(false);
  const [newHandle, setNewHandle] = useState("");

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [cli, me] = await Promise.all([
          clientId ? fetchOAuthClient(clientId) : Promise.resolve(null),
          fetchDevMe().catch(() => null),
        ]);
        if (!active) return;
        if (cli?.found) {
          setClientFound(true);
          setClientName(cli.client_name || "MCP Client");
          setRegisteredRedirects(Array.isArray(cli.redirect_uris) ? cli.redirect_uris : []);
        } else {
          setClientFound(false);
          setRegisteredRedirects([]);
        }
        setDevMe(me);
      } catch (err) {
        console.error("[fortscan:oauth] loadClientAndSession failed", formatErrorLogMeta(err));
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [clientId]);

  const redirectRegistered =
    clientFound && registeredRedirects.some((u) => u === redirectUri);
  const missingParams = !clientId || !redirectUri || !codeChallenge;
  const invalidClientOrRedirect = !loading && (!clientFound || !redirectRegistered);

  const completeApprove = async () => {
    const res = await approveOAuth({
      client_id: clientId,
      redirect_uri: redirectUri,
      state,
      code_challenge: codeChallenge,
      code_challenge_method: codeChallengeMethod,
      scope: effectiveScopes.join(" "),
    });
    window.location.assign(res.redirect_to);
  };

  const onPasskeyAuthorize = async () => {
    setBusy(true);
    setError(null);
    try {
      // FORTSCAN-004: Always enforce a dedicated WebAuthn UV step-up ceremony on OAuth approval
      const me = await loginPasskey({ purpose: "oauth_approve" });
      setDevMe(me);
      await completeApprove();
    } catch (err) {
      console.error("[fortscan:oauth] passkeyApprove failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Passkey authorization failed");
      setBusy(false);
    }
  };

  const onSwitchPasskeyAuthorize = async () => {
    setBusy(true);
    setError(null);
    try {
      const me = await loginPasskey({ purpose: "oauth_approve" });
      setDevMe(me);
      await completeApprove();
    } catch (err) {
      console.error("[fortscan:oauth] switchPasskeyApprove failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Passkey sign-in failed");
      setBusy(false);
    }
  };

  const onCreatePasskeyAuthorize = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // FORTSCAN-004 / FORTSCAN-010: pass explicit `purpose: "oauth_approve"` so registration UV
      // authorizes the one-time OAuth approval step cleanly without failing 403.
      const me = await registerPasskey(newHandle, { purpose: "oauth_approve" });
      setDevMe(me);
      await completeApprove();
    } catch (err) {
      console.error("[fortscan:oauth] createPasskeyApprove failed", formatErrorLogMeta(err));
      setError(err instanceof Error ? err.message : "Passkey registration failed");
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-lg py-6">
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
            <h1 className="text-[15px] font-semibold text-[#111113] dark:text-white">
              Authorize MCP Access — {clientName}
            </h1>
          </div>
          <span className="fs-pill-shielded">Passkey OAuth 2.1</span>
        </div>

        <div className="space-y-4 p-5 text-[13px]">
          <p className="text-[#52525B] dark:text-[#9CA3AF]">
            <strong>{clientName}</strong> is requesting access to the{" "}
            <strong>Fortscan MCP Server</strong> using your hardware Passkey developer account.
          </p>

          <div className="space-y-2 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 text-[12.5px] dark:border-[#262932] dark:bg-[#14171D]">
            <div className="font-semibold text-[#111113] dark:text-white">
              Requested Scopes ({effectiveScopes.join(" ")})
            </div>
            <ul className="space-y-1 text-[#52525B] dark:text-[#9CA3AF]">
              {effectiveScopes.includes("read") && (
                <li className="flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#198754]" />
                  <code>read</code>: Read blocks, shielded txs, contracts, verified Forlica sources &amp; RPC
                </li>
              )}
              {effectiveScopes.includes("verify") && (
                <li className="flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#198754]" />
                  <code>verify</code>: Verify &amp; publish contract sources (max 5 verifications/min per account)
                </li>
              )}
              {effectiveScopes.includes("temp_keys") && (
                <li className="flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#198754]" />
                  <code>temp_keys</code>: Mint up to 2 revocable temporary CLI API keys (&le; 30 min)
                </li>
              )}
              {effectiveScopes.includes("deploy") && (
                <li className="flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#198754]" />
                  <code>deploy</code>: Generate Honeypot <code>/deploy</code> links (never accesses wallet private keys)
                </li>
              )}
            </ul>
            {redirectUri && (
              <div
                data-pii="true"
                className="ph-no-capture mt-2 border-t border-[#E5E5E0] pt-2 font-mono text-[11px] text-[#71717A] break-all dark:border-[#262932]"
              >
                Callback: {redirectUri}
              </div>
            )}
          </div>

          {missingParams ? (
            <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
              Invalid OAuth authorization request: missing <code>client_id</code>,{" "}
              <code>redirect_uri</code>, or PKCE <code>code_challenge</code> (S256). Launch
              authentication from your MCP client.
            </div>
          ) : loading ? (
            <div className="py-4 text-center text-[#71717A]">Checking Passkey session...</div>
          ) : invalidClientOrRedirect ? (
            <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
              Blocked: unregistered OAuth <code>client_id</code> or mismatched{" "}
              <code>redirect_uri</code>. Register the client via <code>/oauth/register</code> first.
            </div>
          ) : (
            <>
              {devMe && (
                <div
                  data-pii="true"
                  className="ph-no-capture rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] px-3 py-2 text-[12.5px] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]"
                >
                  Signed in as <strong>{devMe.account.handle}</strong> (
                  <code>{devMe.account.account_id}</code>) — dedicated Passkey UV confirmation is
                  required to approve MCP access.
                </div>
              )}

              {error && (
                <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
                  {error}
                </div>
              )}

              <div className="space-y-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void onPasskeyAuthorize()}
                  className="fs-btn-primary w-full justify-center py-2.5"
                >
                  <Fingerprint className="h-4 w-4" />
                  {busy ? "Authorizing..." : "Confirm with Passkey & Authorize MCP"}
                </button>

                {devMe && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onSwitchPasskeyAuthorize()}
                    className="fs-btn-secondary w-full justify-center"
                  >
                    Use a Different Passkey
                  </button>
                )}

                {!showRegister ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setShowRegister(true)}
                    className="fs-btn-secondary w-full justify-center"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    New to Fortscan? Create Passkey &amp; Authorize
                  </button>
                ) : (
                  <form
                    onSubmit={onCreatePasskeyAuthorize}
                    className="space-y-2 rounded-lg border border-[#E5E5E0] p-3 dark:border-[#262932]"
                  >
                    <input
                      type="text"
                      value={newHandle}
                      onChange={(e) => setNewHandle(e.target.value)}
                      placeholder="Handle (optional, e.g. grexie-dev)"
                      maxLength={32}
                      data-pii="true"
                      className="fs-input ph-no-capture"
                    />
                    <button
                      type="submit"
                      disabled={busy}
                      className="fs-btn-primary w-full justify-center"
                    >
                      <Fingerprint className="h-4 w-4" />
                      {busy ? "Creating Passkey..." : "Create Passkey & Authorize MCP"}
                    </button>
                  </form>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
