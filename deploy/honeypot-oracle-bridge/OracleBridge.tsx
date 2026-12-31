/**
 * Reference Honeypot Wallet `/oracle-bridge` Component (Spec Section 7.3)
 *
 * DEPRECATION / CANONICAL LOCATION NOTICE:
 * Production Honeypot hosts the canonical bridge at `honeypot/web/src/components/OracleBridgePanel.tsx`.
 * This reference copy stays synchronized with all security invariants (FORTSCAN-002,
 * FORTSCAN-015, Astra FORTSCAN-003, INTERCHAIN-003):
 * 1. Unified strict Origin Allowlist (`https://fortscan.grexie.com`,
 *    `https://fortscan.solid.grexie.com`) + anti-framing check.
 * 2. Current-state React refs (`viewSessionRef`, `writeSessionRef`, `handlersRef`, `pendingWriteRef`)
 *    so MessagePort callbacks never suffer from stale closures and immediately observe revocations.
 * 3. Explicit interactive user consent prompts for `fort_connectViewSession` AND
 *    `fort_connectWriteSession` (NEVER auto-approved!), enforcing `scope` & `contractAllowlist`.
 * 4. Full bridge method parity (`fort_decryptNotes`, `fort_decryptContractActivity`,
 *    `fort_exportAuditReceipt`, `fort_requestWriteCall`) with per-request cap & scope enforcement.
 * 5. Clear-signing confirmation for `fort_requestWriteCall`: validates `WriteCallRequestSchema`
 *    (including `selectorHex === computeFip4SelectorHex(methodSignature)` and `chainId`),
 *    locally decodes `calldataHex` via `decodeFip4CalldataArgs` (NEVER trusting `privateWitnessHint`),
 *    enforces `ev.source === window.opener`, single `bridge_init`, and short write-session TTL (`INTERCHAIN-002`).
 */

import React, { useEffect, useRef, useState } from "react";
import {
  AuditReceiptExportAckSchema,
  ConnectViewSessionParamsSchema,
  ConnectWriteSessionParamsSchema,
  DecryptContractActivityParamsSchema,
  DecryptNotesParamsSchema,
  DEFAULT_WRITE_TTL_SECONDS,
  ExportAuditReceiptParamsSchema,
  FORTSCAN_BRIDGE_PROTOCOL,
  MAX_NOTES_PER_DECRYPT_REQUEST,
  MAX_VIEW_TTL_SECONDS,
  WriteCallRequestSchema,
  decodeFip4CalldataArgs,
  redactContractActivityForExplorer,
  redactNoteViewForExplorer,
  type AuditReceiptBundle,
  type AuditReceiptExportAck,
  type ConnectViewSessionParams,
  type ConnectWriteSessionParams,
  type DecodedFip4Arg,
  type DecryptContractActivityParams,
  type DecryptNotesParams,
  type ExportAuditReceiptParams,
  type ViewSessionGrant,
  type WalletBridgeRequest,
  type WalletBridgeResponse,
  type WalletInternalContractActivity,
  type WalletInternalDecryptedNote,
  type WriteCallReceipt,
  type WriteCallRequest,
  type WriteSessionGrant,
} from "@fortscan/fort-wallet-rpc";

export const ALLOWED_EXPLORER_ORIGINS = new Set<string>([
  "https://fortscan.grexie.com",
  "https://fortscan.solid.grexie.com",
]);

export interface HoneypotOracleHandlers {
  walletLabel: string;
  decryptNotesLocal: (params: DecryptNotesParams) => Promise<WalletInternalDecryptedNote[]>;
  decryptContractActivityLocal?: (
    params: DecryptContractActivityParams
  ) => Promise<WalletInternalContractActivity>;
  exportAuditReceiptLocal?: (params: ExportAuditReceiptParams) => Promise<AuditReceiptBundle>;
  simulateAndExecuteWrite: (req: WriteCallRequest) => Promise<WriteCallReceipt>;
}

interface ActiveViewSession {
  grant: ViewSessionGrant;
  scope?: ConnectViewSessionParams["scope"];
}

interface ActiveWriteSession {
  grant: WriteSessionGrant;
  contractAllowlist?: Set<string>;
}

type PendingConsent =
  | {
      kind: "view";
      params: ConnectViewSessionParams;
      resolve: (grant: ViewSessionGrant) => void;
      reject: (err: Error) => void;
    }
  | {
      kind: "write";
      params: ConnectWriteSessionParams;
      resolve: (grant: WriteSessionGrant) => void;
      reject: (err: Error) => void;
    };

interface PendingWrite {
  req: WriteCallRequest;
  decodedArgs: DecodedFip4Arg[];
  resolve: (v: WriteCallReceipt) => void;
  reject: (e: Error) => void;
}

export const OracleBridge: React.FC<{ handlers: HoneypotOracleHandlers }> = ({ handlers }) => {
  const [peerOrigin, setPeerOrigin] = useState<string | null>(null);
  const [viewSession, setViewSession] = useState<ActiveViewSession | null>(null);
  const [writeSession, setWriteSession] = useState<ActiveWriteSession | null>(null);
  const [pendingConsent, setPendingConsent] = useState<PendingConsent | null>(null);
  const [pendingWrite, setPendingWrite] = useState<PendingWrite | null>(null);
  // Plaintext decrypted notes & contract activity stay strictly in Honeypot origin memory & DOM (`EXPLORER-006`)
  const [localNotesView, setLocalNotesView] = useState<{
    txHash: string;
    notes: WalletInternalDecryptedNote[];
  } | null>(null);
  const [localActivityView, setLocalActivityView] = useState<WalletInternalContractActivity | null>(
    null
  );

  // Refs guarantee MessagePort callbacks ALWAYS read live session, revocation & handler state
  const handlersRef = useRef(handlers);
  handlersRef.current = handlers;
  const viewSessionRef = useRef<ActiveViewSession | null>(null);
  viewSessionRef.current = viewSession;
  const writeSessionRef = useRef<ActiveWriteSession | null>(null);
  writeSessionRef.current = writeSession;
  const pendingConsentRef = useRef<PendingConsent | null>(null);
  pendingConsentRef.current = pendingConsent;
  const pendingWriteRef = useRef<PendingWrite | null>(null);
  pendingWriteRef.current = pendingWrite;
  const portRef = useRef<MessagePort | null>(null);

  const reply = (port: MessagePort, id: string, payload: Partial<WalletBridgeResponse>) => {
    port.postMessage({
      protocol: FORTSCAN_BRIDGE_PROTOCOL,
      id,
      ok: Boolean(payload.ok),
      result: payload.result,
      error: payload.error,
    });
  };

  const revokeView = () => {
    viewSessionRef.current = null;
    setViewSession(null);
  };

  const revokeWrite = () => {
    writeSessionRef.current = null;
    setWriteSession(null);
    if (pendingWriteRef.current) {
      pendingWriteRef.current.reject(new Error("Write session revoked"));
      pendingWriteRef.current = null;
      setPendingWrite(null);
    }
  };

  useEffect(() => {
    // Reject if ever framed (defense in depth alongside X-Frame-Options: DENY)
    if (window.self !== window.top || !window.opener) return;

    const params = new URLSearchParams(window.location.search);
    const requestedOrigin = params.get("origin") || "";
    if (!ALLOWED_EXPLORER_ORIGINS.has(requestedOrigin)) {
      return;
    }
    setPeerOrigin(requestedOrigin);

    const handleBridgeCall = async (port: MessagePort, req: WalletBridgeRequest) => {
      if (!req || req.protocol !== FORTSCAN_BRIDGE_PROTOCOL) return;
      try {
        switch (req.method) {
          case "fort_connectViewSession": {
            const p = ConnectViewSessionParamsSchema.parse(req.params);
            if (pendingConsentRef.current) {
              throw new Error("Another session consent request is already pending");
            }
            const grant = await new Promise<ViewSessionGrant>((resolve, reject) => {
              const entry: PendingConsent = { kind: "view", params: p, resolve, reject };
              pendingConsentRef.current = entry;
              setPendingConsent(entry);
            });
            reply(port, req.id, { ok: true, result: grant });
            break;
          }
          case "fort_revokeViewSession": {
            revokeView();
            reply(port, req.id, { ok: true, result: { revoked: true } });
            break;
          }
          case "fort_decryptNotes": {
            const p = DecryptNotesParamsSchema.parse(req.params);
            const active = viewSessionRef.current;
            if (!active || p.sessionId !== active.grant.sessionId || Date.now() >= active.grant.expiresAtMs) {
              revokeView();
              throw new Error("View session expired or revoked");
            }
            if (active.scope?.minBlockHeight !== undefined && p.blockHeight < active.scope.minBlockHeight) {
              throw new Error("Block height below view session scope");
            }
            if (active.scope?.maxBlockHeight !== undefined && p.blockHeight > active.scope.maxBlockHeight) {
              throw new Error("Block height above view session scope");
            }
            if (p.notes.length > MAX_NOTES_PER_DECRYPT_REQUEST) {
              throw new Error(`Exceeds ${MAX_NOTES_PER_DECRYPT_REQUEST}-note cap`);
            }
            const rawNotes = await handlersRef.current.decryptNotesLocal(p);
            setLocalNotesView({ txHash: p.txHash, notes: rawNotes });
            // Send ONLY redacted match flags over MessagePort — NEVER plaintext values/directions (`EXPLORER-006`)
            const redacted = rawNotes.map((n) => redactNoteViewForExplorer(n));
            reply(port, req.id, { ok: true, result: redacted });
            break;
          }
          case "fort_decryptContractActivity": {
            const p = DecryptContractActivityParamsSchema.parse(req.params);
            const active = viewSessionRef.current;
            if (!active || p.sessionId !== active.grant.sessionId || Date.now() >= active.grant.expiresAtMs) {
              revokeView();
              throw new Error("View session expired or revoked");
            }
            if (
              active.scope?.contractAddresses?.length &&
              !active.scope.contractAddresses
                .map((a) => a.toLowerCase())
                .includes(p.contractAddress.toLowerCase())
            ) {
              throw new Error("Contract address outside authorized view session scope");
            }
            for (const lg of p.logs) {
              if (active.scope?.minBlockHeight !== undefined && lg.blockHeight < active.scope.minBlockHeight) {
                throw new Error("Log block height below view session scope");
              }
              if (active.scope?.maxBlockHeight !== undefined && lg.blockHeight > active.scope.maxBlockHeight) {
                throw new Error("Log block height above view session scope");
              }
            }
            if (!handlersRef.current.decryptContractActivityLocal) {
              throw new Error("decryptContractActivityLocal handler not configured");
            }
            const rawActivity = await handlersRef.current.decryptContractActivityLocal(p);
            setLocalActivityView(rawActivity);
            // Send ONLY redacted summary flags over MessagePort — NEVER balances or per-tx items (`EXPLORER-006`)
            const redacted = redactContractActivityForExplorer(rawActivity);
            reply(port, req.id, { ok: true, result: redacted });
            break;
          }
          case "fort_exportAuditReceipt": {
            const p = ExportAuditReceiptParamsSchema.parse(req.params);
            const active = viewSessionRef.current;
            if (!active || p.sessionId !== active.grant.sessionId || Date.now() >= active.grant.expiresAtMs) {
              revokeView();
              throw new Error("View session expired or revoked");
            }
            if (active.scope?.minBlockHeight !== undefined && p.blockHeight < active.scope.minBlockHeight) {
              throw new Error("Block height below view session scope");
            }
            if (active.scope?.maxBlockHeight !== undefined && p.blockHeight > active.scope.maxBlockHeight) {
              throw new Error("Block height above view session scope");
            }
            if (!handlersRef.current.exportAuditReceiptLocal) {
              throw new Error("exportAuditReceiptLocal handler not configured");
            }
            const bundle = await handlersRef.current.exportAuditReceiptLocal(p);
            // Trigger file download strictly inside Honeypot origin so blinding/value never cross to explorer (`EXPLORER-006`)
            const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `fort-audit-receipt-${p.txHash.replace(/^0x/i, "").slice(0, 12)}-out${p.outputIndex}.json`;
            a.click();
            URL.revokeObjectURL(url);
            const ack: AuditReceiptExportAck = AuditReceiptExportAckSchema.parse({
              exportedInWalletOrigin: true,
              txHash: p.txHash,
              outputIndex: p.outputIndex,
              commitmentHex: bundle.commitmentHex,
            });
            reply(port, req.id, { ok: true, result: ack });
            break;
          }
          case "fort_connectWriteSession": {
            const p = ConnectWriteSessionParamsSchema.parse(req.params);
            if (pendingConsentRef.current) {
              throw new Error("Another session consent request is already pending");
            }
            const grant = await new Promise<WriteSessionGrant>((resolve, reject) => {
              const entry: PendingConsent = { kind: "write", params: p, resolve, reject };
              pendingConsentRef.current = entry;
              setPendingConsent(entry);
            });
            reply(port, req.id, { ok: true, result: grant });
            break;
          }
          case "fort_revokeWriteSession": {
            revokeWrite();
            reply(port, req.id, { ok: true, result: { revoked: true } });
            break;
          }
          case "fort_requestWriteCall": {
            // Enforces selectorHex === SHA3-256(methodSignature)[0..4], chainId, and exact FIP-4 calldata decode!
            const p = WriteCallRequestSchema.parse(req.params);
            const active = writeSessionRef.current;
            if (
              !active ||
              p.writeSessionId !== active.grant.writeSessionId ||
              (active.grant.expiresAtMs !== undefined && Date.now() >= active.grant.expiresAtMs)
            ) {
              revokeWrite();
              throw new Error("Write session expired or not authorized");
            }
            if (p.chainId !== active.grant.chainId) {
              throw new Error("Write call chainId does not match authorized write session chainId");
            }
            if (
              active.contractAllowlist &&
              !active.contractAllowlist.has(p.contractAddress.toLowerCase())
            ) {
              throw new Error("Contract address not in authorized write session allowlist");
            }
            const decodedArgs = decodeFip4CalldataArgs(p.methodSignature, p.calldataHex);
            if (pendingWriteRef.current) {
              throw new Error("Another write confirmation is already pending");
            }
            const receipt = await new Promise<WriteCallReceipt>((resolve, reject) => {
              const entry: PendingWrite = { req: p, decodedArgs, resolve, reject };
              pendingWriteRef.current = entry;
              setPendingWrite(entry);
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

    let initialized = false;
    const onMessage = (ev: MessageEvent) => {
      if (ev.source !== window.opener) return;
      if (ev.origin !== requestedOrigin) return;
      if (ev.data?.protocol !== FORTSCAN_BRIDGE_PROTOCOL || ev.data?.type !== "bridge_init") return;
      if (initialized) return;
      const port = ev.ports[0];
      if (!port) return;
      initialized = true;
      portRef.current?.close();
      portRef.current = port;
      port.onmessage = (msgEv: MessageEvent<WalletBridgeRequest>) => {
        void handleBridgeCall(port, msgEv.data);
      };
    };

    window.addEventListener("message", onMessage);
    window.opener.postMessage(
      { protocol: FORTSCAN_BRIDGE_PROTOCOL, type: "bridge_ready" },
      requestedOrigin
    );

    return () => {
      window.removeEventListener("message", onMessage);
      portRef.current?.close();
      portRef.current = null;
      pendingConsentRef.current?.reject(new Error("Bridge closed"));
      pendingWriteRef.current?.reject(new Error("Bridge closed"));
    };
  }, []);

  if (!peerOrigin) {
    return (
      <div style={{ padding: 24, fontFamily: "system-ui" }}>
        <h3>Origin Rejected</h3>
        <p>Honeypot Oracle Bridge only accepts connections from allowlisted Fortscan origins.</p>
      </div>
    );
  }

  return (
    <div style={{ padding: 20, fontFamily: "system-ui", maxWidth: 460 }}>
      <h2>Honeypot Isolated Bridge</h2>
      <p style={{ fontSize: 13, color: "#64748b" }}>
        Connected origin: <strong>{peerOrigin}</strong>
      </p>

      {viewSession && (
        <div style={{ padding: 12, borderRadius: 8, background: "#ecfdf5", marginBottom: 12 }}>
          <div>Read-Only View Oracle Active (64-note cap, zero spend_sk access)</div>
          <button type="button" onClick={revokeView} style={{ marginTop: 8 }}>
            Revoke View Session
          </button>
        </div>
      )}

      {writeSession && (
        <div style={{ padding: 12, borderRadius: 8, background: "#eff6ff", marginBottom: 12 }}>
          <div>Contract Write Session Active (per-tx explicit approval required)</div>
          <button type="button" onClick={revokeWrite} style={{ marginTop: 8 }}>
            Revoke Write Session
          </button>
        </div>
      )}

      {pendingConsent && (
        <div style={{ padding: 14, borderRadius: 8, border: "1px solid #cbd5e1", marginBottom: 12 }}>
          <h4>
            {pendingConsent.kind === "view"
              ? "Authorize Read-Only View Session?"
              : "Authorize Contract Write Session?"}
          </h4>
          <p style={{ fontSize: 12 }}>
            Origin: <strong>{peerOrigin}</strong>
            <br />
            Chain ID: <code>{pendingConsent.params.chainId}</code>
            {pendingConsent.kind === "view" && (
              <>
                <br />
                TTL:{" "}
                <code>
                  {Math.min(Math.max(pendingConsent.params.ttlSeconds ?? 1800, 60), MAX_VIEW_TTL_SECONDS)}s
                </code>
              </>
            )}
            {pendingConsent.kind === "write" && pendingConsent.params.contractAllowlist?.length && (
              <>
                <br />
                Allowed contracts:{" "}
                <code>{pendingConsent.params.contractAllowlist.join(", ")}</code>
              </>
            )}
          </p>
          <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
            <button
              type="button"
              onClick={() => {
                const pc = pendingConsent;
                pendingConsentRef.current = null;
                setPendingConsent(null);
                if (pc.kind === "view") {
                  const ttl = Math.min(Math.max(pc.params.ttlSeconds ?? 1800, 60), MAX_VIEW_TTL_SECONDS);
                  const grant: ViewSessionGrant = {
                    sessionId: `vs_${crypto.randomUUID().replace(/-/g, "")}`,
                    chainId: pc.params.chainId,
                    walletLabel: handlersRef.current.walletLabel,
                    expiresAtMs: Date.now() + ttl * 1000,
                    maxNotesPerRequest: MAX_NOTES_PER_DECRYPT_REQUEST,
                    capabilities: [
                      "decrypt_notes",
                      "decrypt_contract_activity",
                      "export_audit_receipt",
                    ],
                  };
                  const active: ActiveViewSession = { grant, scope: pc.params.scope };
                  viewSessionRef.current = active;
                  setViewSession(active);
                  pc.resolve(grant);
                } else {
                  const grant: WriteSessionGrant = {
                    writeSessionId: `ws_${crypto.randomUUID().replace(/-/g, "")}`,
                    chainId: pc.params.chainId,
                    walletLabel: handlersRef.current.walletLabel,
                    expiresAtMs: Date.now() + DEFAULT_WRITE_TTL_SECONDS * 1000,
                  };
                  const allow = pc.params.contractAllowlist?.length
                    ? new Set(pc.params.contractAllowlist.map((a) => a.toLowerCase()))
                    : undefined;
                  const active: ActiveWriteSession = { grant, contractAllowlist: allow };
                  writeSessionRef.current = active;
                  setWriteSession(active);
                  pc.resolve(grant);
                }
              }}
            >
              Approve Session
            </button>
            <button
              type="button"
              onClick={() => {
                const pc = pendingConsent;
                pendingConsentRef.current = null;
                setPendingConsent(null);
                pc.reject(new Error("User rejected session authorization"));
              }}
            >
              Deny
            </button>
          </div>
        </div>
      )}

      {localNotesView && (
        <div style={{ padding: 12, borderRadius: 8, border: "1px solid #86efac", background: "#f0fdf4", marginBottom: 12 }}>
          <h4 style={{ margin: "0 0 6px" }}>Decrypted Notes (Wallet-Origin Only)</h4>
          <div style={{ fontSize: 11, color: "#475569", marginBottom: 6 }}>
            Tx: <code>{localNotesView.txHash.slice(0, 16)}…</code>
          </div>
          {localNotesView.notes.map((n) => (
            <div key={n.outputIndex} style={{ fontSize: 12, padding: "4px 0" }}>
              <strong>Output #{n.outputIndex}:</strong>{" "}
              {n.matched
                ? `${n.valueBaseUnits ?? "0"} base units (${n.direction ?? "in"})${n.memoUtf8 ? ` — "${n.memoUtf8}"` : ""}`
                : "Not addressed to this wallet"}
            </div>
          ))}
        </div>
      )}

      {localActivityView && (
        <div style={{ padding: 12, borderRadius: 8, border: "1px solid #86efac", background: "#f0fdf4", marginBottom: 12 }}>
          <h4 style={{ margin: "0 0 6px" }}>Shielded Contract Holdings (Wallet-Origin Only)</h4>
          <div style={{ fontSize: 12 }}>
            <div>
              <strong>Contract:</strong> <code>{localActivityView.contractAddress}</code>
            </div>
            {localActivityView.totalBalanceBaseUnits && (
              <div>
                <strong>Balance:</strong> <code>{localActivityView.totalBalanceBaseUnits}</code> base units
              </div>
            )}
            <div>
              <strong>Matched Notes:</strong> {localActivityView.matchedNotesCount} ({localActivityView.items.length} events)
            </div>
          </div>
        </div>
      )}

      {pendingWrite && (
        <div style={{ padding: 14, borderRadius: 8, border: "1px solid #cbd5e1" }}>
          <h4>Confirm Contract Write (Clear Signing)</h4>
          <div style={{ fontSize: 12, wordBreak: "break-all" }}>
            <div>
              <strong>Chain ID:</strong> <code>{pendingWrite.req.chainId}</code>
            </div>
            <div>
              <strong>Contract:</strong> <code>{pendingWrite.req.contractAddress}</code>
            </div>
            <div>
              <strong>Method:</strong> <code>{pendingWrite.req.methodSignature}</code>
            </div>
            <div>
              <strong>Verified FIP-4 Selector:</strong> <code>{pendingWrite.req.selectorHex}</code>
            </div>
            <div>
              <strong>Attached FORT (base units):</strong>{" "}
              <code>{pendingWrite.req.attachedFortBaseUnits ?? "0"}</code>
            </div>
            <div>
              <strong>Calldata Args Hex:</strong> <code>{pendingWrite.req.calldataHex}</code>
            </div>
            {pendingWrite.decodedArgs.length > 0 && (
              <div style={{ marginTop: 6 }}>
                <strong>Locally Decoded Arguments (from calldataHex):</strong>
                <pre style={{ fontSize: 11, overflow: "auto" }}>
                  {JSON.stringify(
                    pendingWrite.decodedArgs.map((a) => ({
                      index: a.index,
                      type: a.type,
                      value: a.formatted,
                    })),
                    null,
                    2
                  )}
                </pre>
              </div>
            )}
          </div>
          <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
            <button
              type="button"
              onClick={async () => {
                const pw = pendingWrite;
                pendingWriteRef.current = null;
                setPendingWrite(null);
                try {
                  const r = await handlersRef.current.simulateAndExecuteWrite(pw.req);
                  pw.resolve(r);
                } catch (e) {
                  pw.reject(e instanceof Error ? e : new Error("Execution failed"));
                }
              }}
            >
              Approve &amp; Prove Locally
            </button>
            <button
              type="button"
              onClick={() => {
                const pw = pendingWrite;
                pendingWriteRef.current = null;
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
