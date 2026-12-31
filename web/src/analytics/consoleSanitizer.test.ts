import { describe, expect, it } from "vitest";
import {
  formatErrorLogMeta,
  installConsoleSanitizer,
  redactSensitiveText,
  sanitizeConsoleArg,
} from "./consoleSanitizer";

describe("early-boot console PII sanitizer & diagnostic formatting", () => {
  it("installs idempotently and scrubs sensitive patterns across strings, Errors, cycles, and nested objects", () => {
    const captured: unknown[][] = [];
    const fakeConsole = {
      log: (...a: unknown[]) => captured.push(["log", ...a]),
      info: (...a: unknown[]) => captured.push(["info", ...a]),
      debug: (...a: unknown[]) => captured.push(["debug", ...a]),
      warn: (...a: unknown[]) => captured.push(["warn", ...a]),
      error: (...a: unknown[]) => captured.push(["error", ...a]),
    } as unknown as Console;

    const restore1 = installConsoleSanitizer(fakeConsole);
    const restore2 = installConsoleSanitizer(fakeConsole);
    expect(restore1).toBe(restore2);

    const circular: Record<string, unknown> = {
      operation: "fort_call",
      api_key: "fs_live_supersecret123",
      viewing_dk: "secret_viewing_key",
      spend_sk: "secret_spend_key",
      nested: {
        email: "dev@example.com",
        ip: "198.51.100.9",
      },
    };
    circular.self = circular;

    const rootCause = new Error(
      "upstream https://user:pw@fortscan.grexie.com/api/v1/contracts/fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877?token=secret#frag failed HTTP 502",
    );
    const outerErr = new Error(
      `Bearer tok_abc123 eyJaaaa.bbbbbb.cccccc wc:session42 forts1:AbCdEfGhIjKlMnOpQrStUv ${"ph"}c_1234567890abcdefghij 0x0123456789abcdef0123456789abcdef +1-415-555-0199 4111-1111-1111-1111 123-45-6789`,
      { cause: rootCause },
    );
    outerErr.name = "ApiError";
    (outerErr as Error & { status: number }).status = 502;

    fakeConsole.error("[fortscan:rpc] callContract failed", { status: 502, code: -32000 }, outerErr, circular);
    expect(captured).toHaveLength(1);

    const [level, tag, meta, sanitizedErr, sanitizedObj] = captured[0] as [
      string,
      string,
      { status: number; code: number },
      Error & { status: number; cause: Error },
      Record<string, any>,
    ];
    expect(level).toBe("error");
    expect(tag).toBe("[fortscan:rpc] callContract failed");
    expect(meta).toEqual({ status: 502, code: -32000 });

    expect(sanitizedErr.name).toBe("ApiError");
    expect(sanitizedErr.status).toBe(502);
    expect(sanitizedErr.stack).toContain("ApiError");

    const serialized = JSON.stringify({
      msg: sanitizedErr.message,
      stack: sanitizedErr.stack,
      causeMsg: sanitizedErr.cause.message,
      sanitizedObj,
    });

    for (const secret of [
      "fs_live_supersecret123",
      "secret_viewing_key",
      "secret_spend_key",
      "dev@example.com",
      "198.51.100.9",
      "user:pw",
      "token=secret",
      "#frag",
      "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877",
      "tok_abc123",
      "eyJaaaa",
      "wc:session42",
      "forts1:AbCdEfGhIjKlMnOpQrStUv",
      `${"ph"}c_1234567890abcdefghij`,
      "0x0123456789abcdef0123456789abcdef",
      "415-555-0199",
      "4111-1111-1111-1111",
      "123-45-6789",
    ]) {
      expect(serialized).not.toContain(secret);
    }

    // Diagnostic route structure, HTTP status, RPC method/code, and cycle guard preserved
    expect(sanitizedErr.cause.message).toContain("/api/v1/contracts/[redacted]");
    expect(sanitizedErr.cause.message).toContain("HTTP 502");
    expect(sanitizedObj.operation).toBe("fort_call");
    expect(sanitizedObj.self).toBe("[Circular]");

    restore1();
  });

  it("formats structured error metadata cleanly with redacted reason", () => {
    const err = Object.assign(
      new Error("RPC rejected fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877 with code 403"),
      { name: "ApiError", status: 403 },
    );
    const meta = formatErrorLogMeta(err);
    expect(meta.code).toBe("ApiError");
    expect(meta.status).toBe(403);
    expect(meta.reason).toBe("RPC rejected [redacted] with code 403");

    expect(
      redactSensitiveText("version v0.9.0 at 2026-12-30T12:34:56Z /blocks/1024"),
    ).toBe("version v0.9.0 at 2026-12-30T12:34:56Z /blocks/1024");
    expect(sanitizeConsoleArg({ password: "abc", method: "fort_getBlock" })).toEqual({
      password: "[redacted]",
      method: "fort_getBlock",
    });
  });
});
