const REDACTED = "[redacted]";
const MAX_SANITIZE_DEPTH = 6;
const CONSOLE_WRAPPED = Symbol.for("grexie.fortscan.consoleSanitized");

const ALLOWED_QUERY_PARAMS = new Set([
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "ref",
  "network",
  "tab",
  "page",
]);

const SENSITIVE_PATH_SEGMENT_PATTERNS: RegExp[] = [
  /^0x[0-9a-fA-F]{16,}$/,
  /^fort1[a-z0-9]{20,}$/,
  /^ft1[0-9a-zA-Z]{62}$/,
  /^forts(?:k|[123]):[A-Za-z0-9_-]+$/,
  /^[0-9a-fA-F]{64}$/,
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/,
  /^(?:dep_|bun_|fcid_|fac_|fs_(?:live|tmp|mcp|sess)_|gc_|gma_|sh_(?:live|test|tmp)_|cb_|ph[a-z]_)[A-Za-z0-9_-]+$/,
];

const SENSITIVE_OBJECT_KEY_RE =
  /^(?:password|passwd|pwd|secret|api_?key|x[-_]api[-_]key|token|access_?token|refresh_?token|id_?token|auth|authorization|sig|signature|private_?key|priv_?key|privkey|secret_?key|signing_?key|viewing_?key|viewing_?dk|spend_?key|spend_?sk|seed(?:_?phrase)?|recovery_?phrase|mnemonic|bip39|passkey|credential|credentials|client_?secret|callback_?secret|cookie|set[-_]cookie|jwt|bearer|caller_?tag(?:_?hex)?|callerTag|rawHex|compiledWasmBase64|compiled_wasm_base64)$/i;

// Words guaranteed NOT to appear in the official BIP-39 English 2048-word list, used to avoid
// false positives on normal lowercase diagnostic sentences while scrubbing bare 12..24-word seeds.
const NON_BIP39_STOPWORDS = new Set([
  "the",
  "and",
  "for",
  "with",
  "that",
  "this",
  "from",
  "not",
  "are",
  "was",
  "were",
  "been",
  "has",
  "had",
  "have",
  "does",
  "did",
  "will",
  "would",
  "could",
  "should",
  "into",
  "your",
  "their",
  "failed",
  "invalid",
  "missing",
  "request",
  "response",
  "status",
  "timeout",
  "server",
  "client",
  "contract",
  "http",
  "json",
  "null",
  "false",
  "undefined",
  "cannot",
]);

const BIP39_CANDIDATE_RE =
  /(?:^|(?<=[\s"'`(\[{:=,]))([a-z]{3,8}(?:\s+[a-z]{3,8}){11,})(?=$|[\s"'`)\]}.,;!?])/g;

function scrubBip39Phrases(input: string): string {
  return input.replace(BIP39_CANDIDATE_RE, (match) => {
    const words = match.trim().split(/\s+/);
    if (words.length < 12) return match;
    if (words.some((w) => NON_BIP39_STOPWORDS.has(w))) return match;
    return REDACTED;
  });
}

function scrubRawStringsBeforeUrl(input: string): string {
  return scrubBip39Phrases(
    input
      .replace(
        /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi,
        REDACTED,
      )
      .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*/gi, REDACTED)
      .replace(/\bAGE-SECRET-KEY-[A-Z0-9]{20,}\b/g, REDACTED)
      .replace(/\bnsec1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{20,}\b/g, REDACTED)
      .replace(/forts(?:k|[123]):[A-Za-z0-9_-]{8,}/g, REDACTED)
      .replace(/fort1[a-z0-9]{20,}/g, REDACTED)
      .replace(/\bft1[0-9a-zA-Z]{62}\b/g, REDACTED)
      .replace(/0x[0-9a-fA-F]{16,}/g, REDACTED)
      .replace(/(?<![0-9a-fA-F])[0-9a-fA-F]{64,}(?![0-9a-fA-F])/g, REDACTED)
      .replace(/\bwc:[^\s"']+/g, REDACTED)
      .replace(/\bph[a-z]_[A-Za-z0-9_-]{12,}/g, REDACTED)
      .replace(/\b(?:fs_(?:live|tmp|mcp|sess)|sh_(?:live|test|tmp)|gc|gma|cb)_[A-Za-z0-9_-]{4,}/g, REDACTED)
      .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, REDACTED)
      .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi, `$1 ${REDACTED}`)
      .replace(/\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g, REDACTED)
      .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, REDACTED)
      .replace(/\b\d{3}-\d{2}-\d{4}\b/g, REDACTED)
      .replace(
        /\b(?:\d{4}[-\s]?){3}\d{1,7}\b|\b\d{13,19}\b/g,
        (m) => {
          const digits = m.replace(/\D/g, "");
          return digits.length >= 13 && digits.length <= 19 ? REDACTED : m;
        },
      )
      .replace(
        /(?<![0-9.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![0-9.])/g,
        REDACTED,
      )
      .replace(/\[[0-9a-fA-F:.]*:[0-9a-fA-F:.]*\]/g, `[${REDACTED}]`)
      .replace(
        /(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{0,4}(?![A-Za-z0-9:])/g,
        REDACTED,
      )
      .replace(
        /(?<![A-Za-z0-9:])::(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{0,4}(?![A-Za-z0-9:])/g,
        REDACTED,
      )
      .replace(
        /(?:^|(?<=[\s:=("']))(?:\+\d[\d\s().-]{7,}\d|(?:\(\d{3}\)|\d{3})[-.]\d{3}[-.]\d{4})(?=$|[\s,;)"'])/g,
        (m) => {
          const digits = m.replace(/\D/g, "");
          return digits.length >= 8 && digits.length <= 15 ? REDACTED : m;
        },
      ),
  );
}

export function sanitizePathname(pathname: string): string {
  const withoutHash = pathname.split("#")[0] ?? "";
  const pathOnly = withoutHash.split("?")[0] ?? "";
  if (!pathOnly) return pathOnly;

  const segments = pathOnly.split("/").map((seg) => {
    if (!seg) return seg;
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      decoded = seg;
    }
    if (SENSITIVE_PATH_SEGMENT_PATTERNS.some((re) => re.test(decoded))) {
      return REDACTED;
    }
    return scrubRawStringsBeforeUrl(decoded);
  });

  return segments.join("/");
}

function sanitizeQueryString(rawQuery: string): string {
  if (!rawQuery) return "";
  const params = new URLSearchParams(rawQuery);
  const kept = new URLSearchParams();
  for (const [k, v] of params.entries()) {
    if (ALLOWED_QUERY_PARAMS.has(k)) {
      kept.append(k, scrubRawStringsBeforeUrl(v));
    }
  }
  const s = kept.toString();
  return s ? `?${s}` : "";
}

export function sanitizeUrlString(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed === "$direct") return trimmed;

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      u.username = "";
      u.password = "";
      u.hash = "";
      const cleanPath = sanitizePathname(u.pathname);
      const cleanQuery = sanitizeQueryString(u.search.replace(/^\?/, ""));
      return `${scrubRawStringsBeforeUrl(u.origin)}${cleanPath}${cleanQuery}`;
    } catch {
      // Fall through
    }
  }

  const noHash = trimmed.split("#")[0] ?? "";
  const qIdx = noHash.indexOf("?");
  if (qIdx >= 0) {
    const path = sanitizePathname(noHash.slice(0, qIdx));
    const query = sanitizeQueryString(noHash.slice(qIdx + 1));
    return `${path}${query}`;
  }
  if (noHash.startsWith("/")) {
    return sanitizePathname(noHash);
  }
  return scrubRawStringsBeforeUrl(noHash);
}

const KV_SECRET_RE =
  /((?:^|[\s,{;(]))(["']?)(password|passwd|pwd|secret|api_?key|x[-_]api[-_]key|token|access_?token|refresh_?token|id_?token|auth|authorization|sig|signature|private_?key|priv_?key|privkey|secret_?key|signing_?key|viewing_?key|viewing_?dk|spend_?key|spend_?sk|seed(?:_?phrase)?|recovery_?phrase|mnemonic|bip39|passkey|credential|credentials|client_?secret|callback_?secret|cookie|set[-_]cookie|jwt|bearer)\2(\s*[:=]\s*)(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|[^\s,;)}\]&]+)/gi;

export function redactSensitiveText(input: string): string {
  if (!input) return input;
  const withSanitizedUrls = input.replace(/https?:\/\/[^\s"'<>)]+/gi, (match) =>
    sanitizeUrlString(match),
  );
  const withRedactedKv = withSanitizedUrls.replace(
    KV_SECRET_RE,
    (_full, prefix: string, q: string, key: string, sep: string, val?: string) => {
      // `val` is undefined when quoted branch didn't capture; wrap in quotes if quoted originally
      const trimmedRight = sep;
      const tail = _full.slice(prefix.length + q.length * 2 + key.length + trimmedRight.length);
      if (tail.startsWith('"')) return `${prefix}${q}${key}${q}${sep}"${REDACTED}"`;
      if (tail.startsWith("'")) return `${prefix}${q}${key}${q}${sep}'${REDACTED}'`;
      void val;
      return `${prefix}${q}${key}${q}${sep}${REDACTED}`;
    },
  );
  return scrubRawStringsBeforeUrl(withRedactedKv);
}

function isDomLikeNode(val: unknown): boolean {
  return (
    typeof val === "object" &&
    val !== null &&
    typeof (val as { nodeType?: unknown }).nodeType === "number" &&
    typeof (val as { nodeName?: unknown }).nodeName === "string"
  );
}

export function sanitizeConsoleArg(
  value: unknown,
  seen: WeakSet<object> = new WeakSet(),
  depth = 0,
): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return redactSensitiveText(value);
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return value;
  }
  if (typeof value === "function" || typeof value === "symbol") {
    return value;
  }
  if (typeof value !== "object") return value;

  if (value instanceof URL) {
    return sanitizeUrlString(value.toString());
  }
  if (value instanceof Date) {
    return value;
  }
  if (isDomLikeNode(value)) {
    return `[DOM:${String((value as { nodeName: string }).nodeName)}]`;
  }
  if (typeof Window !== "undefined" && value instanceof Window) {
    return "[Window]";
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  if (depth >= MAX_SANITIZE_DEPTH) {
    return "[Truncated]";
  }
  seen.add(value);

  if (value instanceof Error) {
    const cloned = new Error(redactSensitiveText(value.message || ""));
    cloned.name = value.name || "Error";
    if (typeof value.stack === "string") {
      cloned.stack = value.stack
        .split("\n")
        .map((line) => redactSensitiveText(line))
        .join("\n");
    }
    const errAny = value as Error & { cause?: unknown; status?: unknown; code?: unknown };
    if (errAny.cause !== undefined) {
      (cloned as Error & { cause?: unknown }).cause = sanitizeConsoleArg(
        errAny.cause,
        seen,
        depth + 1,
      );
    }
    for (const key of Object.keys(errAny)) {
      if (key === "name" || key === "message" || key === "stack" || key === "cause") continue;
      const propVal = (errAny as unknown as Record<string, unknown>)[key];
      (cloned as unknown as Record<string, unknown>)[key] = SENSITIVE_OBJECT_KEY_RE.test(key)
        ? REDACTED
        : sanitizeConsoleArg(propVal, seen, depth + 1);
    }
    return cloned;
  }

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeConsoleArg(item, seen, depth + 1));
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (SENSITIVE_OBJECT_KEY_RE.test(k)) {
      out[k] = REDACTED;
    } else {
      out[k] = sanitizeConsoleArg(v, seen, depth + 1);
    }
  }
  return out;
}

type ConsoleMethodName =
  | "log"
  | "info"
  | "debug"
  | "warn"
  | "error"
  | "trace"
  | "dir"
  | "dirxml"
  | "table"
  | "group"
  | "groupCollapsed"
  | "assert"
  | "count"
  | "countReset"
  | "time"
  | "timeLog"
  | "timeEnd";

export const WRAPPED_CONSOLE_METHODS: readonly ConsoleMethodName[] = [
  "log",
  "info",
  "debug",
  "warn",
  "error",
  "trace",
  "dir",
  "dirxml",
  "table",
  "group",
  "groupCollapsed",
  "assert",
  "count",
  "countReset",
  "time",
  "timeLog",
  "timeEnd",
];

interface WrappedConsoleRecord {
  [CONSOLE_WRAPPED]?: {
    restore: () => void;
  };
}

export function installConsoleSanitizer(
  targetConsole: Console = globalThis.console,
): () => void {
  const rec = targetConsole as Console & WrappedConsoleRecord;
  if (rec[CONSOLE_WRAPPED]) {
    return rec[CONSOLE_WRAPPED].restore;
  }

  const originals: Partial<Record<ConsoleMethodName, (...args: unknown[]) => void>> = {};
  for (const method of WRAPPED_CONSOLE_METHODS) {
    const orig = targetConsole[method];
    if (typeof orig !== "function") continue;
    originals[method] = (orig as (...args: unknown[]) => void).bind(targetConsole);
    if (method === "assert") {
      (targetConsole as unknown as Record<string, (...args: unknown[]) => void>)[method] = (
        condition?: unknown,
        ...rest: unknown[]
      ) => {
        const sanitizedRest = rest.map((arg) => sanitizeConsoleArg(arg));
        originals[method]!(Boolean(condition), ...sanitizedRest);
      };
    } else {
      (targetConsole as unknown as Record<string, (...args: unknown[]) => void>)[method] = (
        ...args: unknown[]
      ) => {
        const sanitizedArgs = args.map((arg) => sanitizeConsoleArg(arg));
        originals[method]!(...sanitizedArgs);
      };
    }
  }

  const restore = () => {
    for (const method of WRAPPED_CONSOLE_METHODS) {
      const orig = originals[method];
      if (orig) {
        (targetConsole as unknown as Record<string, (...args: unknown[]) => void>)[method] = orig;
      }
    }
    delete rec[CONSOLE_WRAPPED];
  };

  Object.defineProperty(rec, CONSOLE_WRAPPED, {
    value: { restore },
    configurable: true,
    enumerable: false,
  });

  return restore;
}

export function formatErrorLogMeta(err: unknown): {
  code: string;
  status?: number;
  reason: string;
} {
  const status =
    typeof err === "object" &&
    err !== null &&
    "status" in err &&
    typeof (err as { status?: unknown }).status === "number"
      ? (err as { status: number }).status
      : undefined;
  const codeProp =
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (typeof (err as { code?: unknown }).code === "string" ||
      typeof (err as { code?: unknown }).code === "number")
      ? String((err as { code: string | number }).code)
      : undefined;
  const code =
    codeProp ||
    (err instanceof Error && err.name ? err.name : status !== undefined ? `HTTP_${status}` : "ERR");
  const rawReason = err instanceof Error ? err.message : String(err ?? "unknown error");
  return {
    code,
    ...(status !== undefined ? { status } : {}),
    reason: redactSensitiveText(rawReason),
  };
}
