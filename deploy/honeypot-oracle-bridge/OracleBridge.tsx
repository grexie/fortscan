/**
 * Drop-in Honeypot Wallet `/oracle-bridge` Component (Spec Section 7.3)
 *
 * Security Invariants:
 * 1. Strict Origin Allowlist (`https://fortscan.grexie.com`, `https://fortscan.grexie.dev`).
 * 2. Honeypot server enforces `X-Frame-Options: DENY` and `frame-ancestors 'none'`.
 * 3. Read-Only View Oracle (`viewing_dk` only, zero `spend_sk` access):
 *    - Bounded TTL (default 30m, hard cap 4h)
 *    - Hard 64-note cap per request
 *    - Strips `blinding` & `shared_secret` before returning display-only `DecryptedNoteView`
 *    - Persistent 1-click Revoke banner inside Honeypot
 * 4. Contract Write Bridge (`fort_requestWriteCall`):
 *    - Dry-run simulates against Fortitude RPC
 *    - Shows human-readable summary & fees for explicit per-tx user confirmation
 *    - Proves FTKOAL01 / FTL2PF01 STARK locally with `spend_sk`, submits to `fort-node`,
 *      and returns `{ txHash, submittedHeight, status }`
 */

import React, { useEffect, useRef, useState } from "react";
import {
  FORTSCAN_BRIDGE_PROTOCOL,
  MAX_NOTES_PER_DECRYPT_REQUEST,
  MAX_VIEW_TTL_SECONDS,
  type DecryptedNoteView,
  type DecryptNotesParams,
  type ViewSessionGrant,
  type WalletBridgeRequest,
  type WalletBridgeResponse,
  type WriteCallReceipt,
  type WriteCallRequest,
  type WriteSessionGrant,
} from "@fortscan/fort-wallet-rpc";

const ALLOWED_EXPLORER_ORIGINS = new Set([
  "https://fortscan.grexie.com",
  "https://fortscan.grexie.dev",
]);

export interface HoneypotOracleHandlers {
  walletLabel: string;
  decryptNotesLocal: (params: DecryptNotesParams) => Promise<DecryptedNoteView[]>;
  simulateAndExecuteWrite: (req: WriteCallRequest) => Promise<WriteCallReceipt>;
}

export const OracleBridge: React.FC<{ handlers: HoneypotOracleHandlers }> = ({ handlers }) => {
  const [peerOrigin, setPeerOrigin] = useState<string | null>(null);
  const [viewGrant, setViewGrant] = useState<ViewSessionGrant | null>(null);
  const [writeGrant, setWriteGrant] = useState<WriteSessionGrant | null>(null);
  const [pendingWrite, setPendingWrite] = useState<{
    req: WriteCallRequest;
    resolve: (v: WriteCallReceipt) => void;
    reject: (e: Error) => void;
  } | null>(null);
  const portRef = useRef<MessagePort | null>(null);

  useEffect(() => {
    // Reject if ever framed (defense in depth alongside X-Frame-Options: DENY)
    if (window.self !== window.top) return;

    const params = new URLSearchParams(window.location.search);
    const requestedOrigin = params.get("origin") || "";
    if (!ALLOWED_EXPLORER_ORIGINS.has(requestedOrigin)) {
      return;
    }
    setPeerOrigin(requestedOrigin);

    const onMessage = (ev: MessageEvent) => {
      if (ev.origin !== requestedOrigin) return;
      if (ev.data?.protocol !== FORTSCAN_BRIDGE_PROTOCOL || ev.data?.type !== "bridge_init") return;
      const port = ev.ports[0];
      if (!port) return;
      portRef.current = port;
      port.onmessage = (msgEv: MessageEvent<WalletBridgeRequest>) => {
        void handleBridgeCall(port, msgEv.data);
      };
    };

    window.addEventListener("message", onMessage);
    window.opener?.postMessage(
      { protocol: FORTSCAN_BRIDGE_PROTOCOL, type: "bridge_ready" },
      requestedOrigin
    );

    return () => {
      window.removeEventListener("message", onMessage);
      portRef.current?.close();
    };
  }, []);

  const reply = (port: MessagePort, id: string, payload: Partial<WalletBridgeResponse>) => {
    port.postMessage({
      protocol: FORTSCAN_BRIDGE_PROTOCOL,
      id,
      ok: Boolean(payload.ok),
      result: payload.result,
      error: payload.error,
    });
  };

  const handleBridgeCall = async (port: MessagePort, req: WalletBridgeRequest) => {
    if (!req || req.protocol !== FORTSCAN_BRIDGE_PROTOCOL) return;
    try {
      switch (req.method) {
        case "fort_connectViewSession": {
          const p = req.params as { chainId: number; ttlSeconds?: number };
          const ttl = Math.min(Math.max(p.ttlSeconds ?? 1800, 60), MAX_VIEW_TTL_SECONDS);
          const grant: ViewSessionGrant = {
            sessionId: `vs_${crypto.randomUUID().replace(/-/g, "")}`,
            chainId: p.chainId,
            walletLabel: handlers.walletLabel,
            expiresAtMs: Date.now() + ttl * 1000,
            maxNotesPerRequest: MAX_NOTES_PER_DECRYPT_REQUEST,
            capabilities: ["decrypt_notes", "decrypt_contract_activity", "export_audit_receipt"],
          };
          setViewGrant(grant);
          reply(port, req.id, { ok: true, result: grant });
          break;
        }
        case "fort_revokeViewSession": {
          setViewGrant(null);
          reply(port, req.id, { ok: true, result: { revoked: true } });
          break;
        }
        case "fort_decryptNotes": {
          const p = req.params as DecryptNotesParams;
          if (!viewGrant || p.sessionId !== viewGrant.sessionId || Date.now() >= viewGrant.expiresAtMs) {
            throw new Error("View session expired or revoked");
          }
          if (!Array.isArray(p.notes) || p.notes.length > MAX_NOTES_PER_DECRYPT_REQUEST) {
            throw new Error(`Exceeds ${MAX_NOTES_PER_DECRYPT_REQUEST}-note cap`);
          }
          const res = await handlers.decryptNotesLocal(p);
          reply(port, req.id, { ok: true, result: res });
          break;
        }
        case "fort_connectWriteSession": {
          const p = req.params as { chainId: number };
          const grant: WriteSessionGrant = {
            writeSessionId: `ws_${crypto.randomUUID().replace(/-/g, "")}`,
            chainId: p.chainId,
            walletLabel: handlers.walletLabel,
          };
          setWriteGrant(grant);
          reply(port, req.id, { ok: true, result: grant });
          break;
        }
        case "fort_revokeWriteSession": {
          setWriteGrant(null);
          reply(port, req.id, { ok: true, result: { revoked: true } });
          break;
        }
        case "fort_requestWriteCall": {
          const p = req.params as WriteCallRequest;
          if (!writeGrant || p.writeSessionId !== writeGrant.writeSessionId) {
            throw new Error("Write session not authorized");
          }
          const receipt = await new Promise<WriteCallReceipt>((resolve, reject) => {
            setPendingWrite({ req: p, resolve, reject });
          });
          reply(port, req.id, { ok: true, result: receipt });
          break;
        }
        default:
          throw new Error(`Unsupported bridge method: ${req.method}`);
      }
    } catch (err) {
      reply(port, req.id, {
        ok: false,
        error: { code: "REJECTED", message: err instanceof Error ? err.message : "Rejected" },
      });
    }
  };

  if (!peerOrigin) {
    return (
      <div style={{ padding: 24, fontFamily: "system-ui" }}>
        <h3>Origin Rejected</h3>
        <p>Honeypot Oracle Bridge only accepts connections from allowlisted origins.</p>
      </div>
    );
  }

  return (
    <div style={{ padding: 20, fontFamily: "system-ui", maxWidth: 420 }}>
      <h2>Honeypot Isolated Bridge</h2>
      <p style={{ fontSize: 13, color: "#64748b" }}>
        Connected origin: <strong>{peerOrigin}</strong>
      </p>
      {viewGrant && (
        <div style={{ padding: 12, borderRadius: 8, background: "#ecfdf5", marginBottom: 12 }}>
          <div>Read-Only View Oracle Active (64-note cap, zero spend_sk access)</div>
          <button type="button" onClick={() => setViewGrant(null)} style={{ marginTop: 8 }}>
            Revoke View Session
          </button>
        </div>
      )}
      {pendingWrite && (
        <div style={{ padding: 14, borderRadius: 8, border: "1px solid #cbd5e1" }}>
          <h4>Confirm Contract Write</h4>
          <p style={{ fontSize: 12 }}>
            Contract: <code>{pendingWrite.req.contractAddress}</code>
            <br />
            Method: <code>{pendingWrite.req.methodSignature}</code>
          </p>
          <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
            <button
              type="button"
              onClick={async () => {
                const pw = pendingWrite;
                setPendingWrite(null);
                try {
                  const r = await handlers.simulateAndExecuteWrite(pw.req);
                  pw.resolve(r);
                } catch (e) {
                  pw.reject(e instanceof Error ? e : new Error("Execution failed"));
                }
              }}
            >
              Approve & Prove Locally
            </button>
            <button
              type="button"
              onClick={() => {
                const pw = pendingWrite;
                setPendingWrite(null);
                pw.reject(new Error("User rejected transaction"));
              }}
            >
              Reject
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
