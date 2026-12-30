/**
 * Origin-Isolated Wallet View Oracle & Contract Write Bridge Client.
 *
 * CRITICAL SECURITY INVARIANT:
 * Fortscan NEVER handles, asks for, stores, or parses `viewing_dk` or `spend_sk`.
 * All read-only note decryptions and per-tx write approvals execute strictly inside
 * Honeypot (`https://honeypot.grexie.com/oracle-bridge`) or an injected
 * `window.fortitude` wallet provider over an origin-checked MessageChannel.
 */

import {
  ALLOWED_WALLET_ORIGINS,
  AuditReceiptExportAckSchema,
  ConnectViewSessionParamsSchema,
  ConnectWriteSessionParamsSchema,
  DecryptContractActivityParamsSchema,
  DecryptedContractActivityViewSchema,
  DecryptedNoteViewSchema,
  DecryptNotesParamsSchema,
  DEFAULT_VIEW_TTL_SECONDS,
  FORTSCAN_BRIDGE_PROTOCOL,
  MAX_NOTES_PER_DECRYPT_REQUEST,
  ViewSessionGrantSchema,
  WriteCallReceiptSchema,
  WriteCallRequestSchema,
  WriteSessionGrantSchema,
  type AuditReceiptBundle,
  type AuditReceiptExportAck,
  type ConnectViewSessionParams,
  type ConnectWriteSessionParams,
  type DecryptContractActivityParams,
  type DecryptedContractActivityView,
  type DecryptedNoteView,
  type DecryptNotesParams,
  type EncryptedNoteWire,
  type ExportAuditReceiptParams,
  type ViewSessionGrant,
  type WalletBridgeMethod,
  type WalletBridgeRequest,
  type WalletBridgeResponse,
  type WriteCallReceipt,
  type WriteCallRequest,
  type WriteSessionGrant,
} from "@fortscan/fort-wallet-rpc";

export const HONEYPOT_ORIGIN = "https://honeypot.grexie.com";
export const HONEYPOT_BRIDGE_URL = `${HONEYPOT_ORIGIN}/oracle-bridge`;

interface InjectedFortitudeProvider {
  request<T = unknown>(args: { method: WalletBridgeMethod; params?: unknown }): Promise<T>;
}

declare global {
  interface Window {
    fortitude?: InjectedFortitudeProvider;
  }
}

export class HoneypotBridgeClient {
  private popup: Window | null = null;
  private port: MessagePort | null = null;
  private pending = new Map<
    string,
    { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: number }
  >();
  private handshakePromise: Promise<MessagePort> | null = null;

  private get injected(): InjectedFortitudeProvider | null {
    return typeof window !== "undefined" && window.fortitude?.request ? window.fortitude : null;
  }

  private async ensurePort(): Promise<MessagePort> {
    if (this.port && this.popup && !this.popup.closed) {
      return this.port;
    }
    if (this.handshakePromise) return this.handshakePromise;

    this.handshakePromise = new Promise<MessagePort>((resolve, reject) => {
      const w = 440;
      const h = 680;
      const left = Math.max(0, Math.round(window.screenX + (window.outerWidth - w) / 2));
      const top = Math.max(0, Math.round(window.screenY + (window.outerHeight - h) / 2));
      const url = `${HONEYPOT_BRIDGE_URL}?origin=${encodeURIComponent(window.location.origin)}`;
      const popup = window.open(
        url,
        "honeypot_oracle_bridge",
        `width=${w},height=${h},left=${left},top=${top}`
      );
      if (!popup) {
        this.handshakePromise = null;
        reject(new Error("Popup blocked. Allow popups for honeypot.grexie.com to connect Honeypot."));
        return;
      }
      this.popup = popup;

      const channel = new MessageChannel();
      let settled = false;

      const cleanup = () => {
        window.removeEventListener("message", onReady);
        clearInterval(closedPoll);
        clearTimeout(timeout);
        this.handshakePromise = null;
      };

      const timeout = window.setTimeout(() => {
        if (!settled) {
          settled = true;
          cleanup();
          reject(new Error("Timed out waiting for Honeypot bridge handshake."));
        }
      }, 60_000);

      const closedPoll = window.setInterval(() => {
        if (popup.closed && !settled) {
          settled = true;
          cleanup();
          reject(new Error("Honeypot window was closed before completing connection."));
        }
      }, 500);

      const onReady = (ev: MessageEvent) => {
        if (!(ALLOWED_WALLET_ORIGINS as readonly string[]).includes(ev.origin)) return;
        if (ev.data?.protocol !== FORTSCAN_BRIDGE_PROTOCOL || ev.data?.type !== "bridge_ready") {
          return;
        }
        settled = true;
        cleanup();
        channel.port1.onmessage = (msgEv: MessageEvent<WalletBridgeResponse>) => {
          this.handlePortMessage(msgEv.data);
        };
        popup.postMessage(
          { protocol: FORTSCAN_BRIDGE_PROTOCOL, type: "bridge_init" },
          ev.origin,
          [channel.port2]
        );
        this.port = channel.port1;
        resolve(channel.port1);
      };

      window.addEventListener("message", onReady);
    });

    return this.handshakePromise;
  }

  private handlePortMessage(msg: WalletBridgeResponse) {
    if (!msg || msg.protocol !== FORTSCAN_BRIDGE_PROTOCOL) return;
    const entry = this.pending.get(msg.id);
    if (!entry) return;
    clearTimeout(entry.timer);
    this.pending.delete(msg.id);
    if (msg.ok) {
      entry.resolve(msg.result);
    } else {
      entry.reject(new Error(msg.error?.message || "Honeypot wallet rejected request"));
    }
  }

  private async rpc<T>(method: WalletBridgeMethod, params: unknown, timeoutMs = 120_000): Promise<T> {
    if (this.injected) {
      return this.injected.request<T>({ method, params });
    }
    if (this.popup && this.popup.closed) {
      this.port?.close();
      this.port = null;
      this.popup = null;
    }
    const port = await this.ensurePort();
    // Bring isolated Honeypot wallet window to front for consent, signing, and wallet-origin decrypted rendering (EXPLORER-006)
    if (
      this.popup &&
      !this.popup.closed &&
      (method === "fort_connectViewSession" ||
        method === "fort_connectWriteSession" ||
        method === "fort_requestWriteCall" ||
        method === "fort_decryptNotes" ||
        method === "fort_decryptContractActivity" ||
        method === "fort_exportAuditReceipt")
    ) {
      try {
        this.popup.focus();
      } catch {
        // ignore focus restriction
      }
    }
    const id = `req_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
    const req: WalletBridgeRequest = {
      protocol: FORTSCAN_BRIDGE_PROTOCOL,
      id,
      method,
      params,
    };
    return new Promise<T>((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Honeypot request ${method} timed out`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        timer,
      });
      port.postMessage(req);
    });
  }

  async connectViewSession(params: ConnectViewSessionParams): Promise<ViewSessionGrant> {
    const validated = ConnectViewSessionParamsSchema.parse({
      ttlSeconds: DEFAULT_VIEW_TTL_SECONDS,
      ...params,
    });
    const raw = await this.rpc<unknown>("fort_connectViewSession", validated);
    return ViewSessionGrantSchema.parse(raw);
  }

  async revokeViewSession(sessionId: string): Promise<void> {
    try {
      await this.rpc("fort_revokeViewSession", { sessionId }, 10_000);
    } catch {
      // Best-effort revoke if popup already closed
    }
  }

  async decryptNotes(params: DecryptNotesParams): Promise<DecryptedNoteView[]> {
    // Enforce 64-note wallet cap by chunking automatically if caller passes <= 64
    const results: DecryptedNoteView[] = [];
    for (let i = 0; i < params.notes.length; i += MAX_NOTES_PER_DECRYPT_REQUEST) {
      const chunk = params.notes.slice(i, i + MAX_NOTES_PER_DECRYPT_REQUEST);
      const validated = DecryptNotesParamsSchema.parse({
        sessionId: params.sessionId,
        txHash: params.txHash,
        blockHeight: params.blockHeight,
        notes: chunk,
      });
      const raw = await this.rpc<unknown[]>("fort_decryptNotes", validated, 30_000);
      if (!Array.isArray(raw)) throw new Error("Invalid decryptNotes response");
      for (const item of raw) {
        // Strict schema guarantees blinding & viewing_dk are NEVER present
        results.push(DecryptedNoteViewSchema.parse(item));
      }
    }
    return results;
  }

  async decryptContractActivity(
    params: DecryptContractActivityParams
  ): Promise<DecryptedContractActivityView> {
    const validated = DecryptContractActivityParamsSchema.parse({
      ...params,
      logs: params.logs.slice(0, MAX_NOTES_PER_DECRYPT_REQUEST),
    });
    const raw = await this.rpc<unknown>("fort_decryptContractActivity", validated, 45_000);
    return DecryptedContractActivityViewSchema.parse(raw);
  }

  async exportAuditReceipt(params: ExportAuditReceiptParams): Promise<AuditReceiptExportAck> {
    const raw = await this.rpc<unknown>("fort_exportAuditReceipt", params, 60_000);
    return AuditReceiptExportAckSchema.parse(raw);
  }

  async connectWriteSession(params: ConnectWriteSessionParams): Promise<WriteSessionGrant> {
    const validated = ConnectWriteSessionParamsSchema.parse(params);
    const raw = await this.rpc<unknown>("fort_connectWriteSession", validated);
    return WriteSessionGrantSchema.parse(raw);
  }

  async revokeWriteSession(writeSessionId: string): Promise<void> {
    try {
      await this.rpc("fort_revokeWriteSession", { writeSessionId }, 10_000);
    } catch {
      // Best-effort revoke
    }
  }

  async requestWriteCall(req: WriteCallRequest): Promise<WriteCallReceipt> {
    const validated = WriteCallRequestSchema.parse(req);
    const raw = await this.rpc<unknown>("fort_requestWriteCall", validated, 180_000);
    return WriteCallReceiptSchema.parse(raw);
  }

  disconnect(): void {
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error("Wallet disconnected"));
    }
    this.pending.clear();
    if (this.port) {
      this.port.close();
      this.port = null;
    }
    if (this.popup && !this.popup.closed) {
      this.popup.close();
    }
    this.popup = null;
  }
}

export const honeypotClient = new HoneypotBridgeClient();
export type {
  AuditReceiptBundle,
  AuditReceiptExportAck,
  DecryptedContractActivityView,
  DecryptedNoteView,
  EncryptedNoteWire,
  ViewSessionGrant,
  WriteCallReceipt,
  WriteCallRequest,
  WriteSessionGrant,
};
