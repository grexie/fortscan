/**
 * Fortscan WebAuthn Passkey Authentication, Per-Account API Keys (<=5),
 * Temporary MCP CLI Keys (<=2, <=30m), and MCP OAuth 2.1 Ceremony Client.
 */

export interface DevAccountInfo {
  account_id: string;
  handle: string;
  created_at_s: number;
}

export interface ApiKeySummary {
  key_id: string;
  prefix: string;
  label: string;
  scopes: string[];
  kind: "persistent" | "temporary";
  created_at_epoch_s: number;
  expires_at_epoch_s?: number;
  remaining_seconds?: number;
}

export interface McpSessionSummary {
  token_id: string;
  prefix: string;
  client_name: string;
  scopes: string[];
  created_at_epoch_s: number;
  expires_at_epoch_s: number;
}

export interface DevMeResponse {
  authenticated: boolean;
  account: DevAccountInfo;
  fresh_passkey_ceremony: boolean;
  limits: {
    max_api_keys: number;
    max_temp_api_keys: number;
    max_temp_api_key_ttl_seconds: number;
    anon_rpm: number;
    read_rpm: number;
    verify_rpm: number;
    verify_per_min: number;
  };
  usage: {
    api_used_this_minute: number;
    verify_used_this_minute: number;
    reset_epoch_s: number;
  };
  api_keys: ApiKeySummary[];
  temp_api_keys: ApiKeySummary[];
  mcp_sessions: McpSessionSummary[];
}

export interface CreatedApiKeyResponse {
  key_id: string;
  api_key: string;
  prefix: string;
  label: string;
  scopes: string[];
  kind: "persistent";
  created_at_epoch_s: number;
  rate_limit_rpm: number;
  verify_limit_per_min: number;
}

export function b64uToBytes(b64u: string): Uint8Array<ArrayBuffer> {
  const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
  const bin = atob(b64u.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64u(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function parseError(res: Response, fallback: string): Promise<string> {
  const data = await res.json().catch(() => null);
  if (data && typeof data.error_description === "string" && data.error_description) {
    return data.error_description;
  }
  if (data && typeof data.error === "string" && data.error) {
    return data.error;
  }
  return `${fallback} (HTTP ${res.status})`;
}

// FORTSCAN-013: Passkey sessions rely strictly on the HttpOnly; SameSite=Strict
// `__Host-fortscan_session` cookie (session tokens are NEVER stored in sessionStorage)
// or exposed to JavaScript.
function authHeaders(extra?: Record<string, string>): Record<string, string> {
  return { accept: "application/json", ...extra };
}

export async function fetchDevMe(): Promise<DevMeResponse | null> {
  const res = await fetch("/api/v1/dev/me", {
    credentials: "same-origin",
    headers: authHeaders(),
  });
  if (res.status === 401) {
    return null;
  }
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to load Passkey session"));
  }
  const data = (await res.json()) as DevMeResponse;
  return data.authenticated ? data : null;
}

export async function registerPasskey(
  handle?: string,
  options?: { purpose?: "register" | "oauth_approve" }
): Promise<DevMeResponse> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("WebAuthn Passkeys are not supported in this browser.");
  }

  const optRes = await fetch("/api/v1/dev/passkey/register/options", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({
      handle: handle?.trim() || undefined,
      purpose: options?.purpose,
    }),
  });
  if (!optRes.ok) {
    throw new Error(await parseError(optRes, "Failed to begin Passkey registration"));
  }
  const opts = await optRes.json();

  const publicKey: PublicKeyCredentialCreationOptions = {
    challenge: b64uToBytes(opts.challenge),
    rp: opts.rp,
    user: {
      id: b64uToBytes(opts.user.id),
      name: opts.user.name,
      displayName: opts.user.displayName,
    },
    pubKeyCredParams: opts.pubKeyCredParams,
    timeout: opts.timeout,
    attestation: opts.attestation,
    authenticatorSelection: opts.authenticatorSelection,
  };

  const cred = (await navigator.credentials.create({
    publicKey,
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("Passkey creation was cancelled.");
  }
  const attResp = cred.response as AuthenticatorAttestationResponse;

  const verRes = await fetch("/api/v1/dev/passkey/register/verify", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({
      challenge: opts.challenge,
      id: cred.id,
      client_data_json: bytesToB64u(attResp.clientDataJSON),
      attestation_object: bytesToB64u(attResp.attestationObject),
      label: handle?.trim() ? `${handle.trim()} passkey` : undefined,
    }),
  });
  if (!verRes.ok) {
    throw new Error(await parseError(verRes, "Passkey registration verification failed"));
  }

  const me = await fetchDevMe();
  if (!me) throw new Error("Passkey created, but session could not be established.");
  return me;
}

export async function loginPasskey(options?: { purpose?: "login" | "oauth_approve" }): Promise<DevMeResponse> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("WebAuthn Passkeys are not supported in this browser.");
  }

  const optRes = await fetch("/api/v1/dev/passkey/login/options", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ purpose: options?.purpose ?? "login" }),
  });
  if (!optRes.ok) {
    throw new Error(await parseError(optRes, "Failed to begin Passkey sign-in"));
  }
  const opts = await optRes.json();

  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: b64uToBytes(opts.challenge),
      rpId: opts.rpId,
      timeout: opts.timeout,
      userVerification: opts.userVerification || "required",
      allowCredentials: [],
    },
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("Passkey sign-in was cancelled.");
  }
  const assertion = cred.response as AuthenticatorAssertionResponse;

  const verRes = await fetch("/api/v1/dev/passkey/login/verify", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({
      challenge: opts.challenge,
      id: cred.id,
      client_data_json: bytesToB64u(assertion.clientDataJSON),
      authenticator_data: bytesToB64u(assertion.authenticatorData),
      signature: bytesToB64u(assertion.signature),
    }),
  });
  if (!verRes.ok) {
    throw new Error(await parseError(verRes, "Passkey sign-in verification failed"));
  }

  const me = await fetchDevMe();
  if (!me) throw new Error("Passkey verified, but session could not be established.");
  return me;
}

export async function logoutPasskey(): Promise<void> {
  await fetch("/api/v1/dev/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: authHeaders({ "content-type": "application/json" }),
    body: "{}",
  });
}

export async function createApiKey(
  label: string,
  scopes: Array<"read" | "verify">
): Promise<CreatedApiKeyResponse> {
  const res = await fetch("/api/v1/dev/keys", {
    method: "POST",
    credentials: "same-origin",
    headers: authHeaders({ "content-type": "application/json" }),
    body: JSON.stringify({ label: label.trim() || undefined, scopes }),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to create API key"));
  }
  return (await res.json()) as CreatedApiKeyResponse;
}

export async function revokeApiKey(keyId: string): Promise<void> {
  const res = await fetch(`/api/v1/dev/keys/${encodeURIComponent(keyId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: authHeaders(),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to revoke API key"));
  }
}

export async function revokeMcpSession(tokenId: string): Promise<void> {
  const res = await fetch(`/api/v1/dev/mcp-tokens/${encodeURIComponent(tokenId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: authHeaders(),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "Failed to revoke MCP session"));
  }
}

export async function fetchOAuthClient(clientId: string): Promise<{
  found: boolean;
  client_id: string;
  client_name: string;
  redirect_uris: string[];
}> {
  const res = await fetch(`/api/v1/oauth/client/${encodeURIComponent(clientId)}`, {
    credentials: "same-origin",
    headers: authHeaders(),
  });
  if (!res.ok) {
    return { found: false, client_id: clientId, client_name: "MCP Client", redirect_uris: [] };
  }
  return await res.json();
}

export async function approveOAuth(params: {
  client_id: string;
  redirect_uri: string;
  state: string;
  code_challenge: string;
  code_challenge_method: string;
  scope?: string;
}): Promise<{ redirect_to: string }> {
  const res = await fetch("/oauth/approve", {
    method: "POST",
    credentials: "same-origin",
    headers: authHeaders({ "content-type": "application/json" }),
    body: JSON.stringify(params),
  });
  if (!res.ok) {
    throw new Error(await parseError(res, "OAuth approval failed"));
  }
  return (await res.json()) as { redirect_to: string };
}
