import posthog from "posthog-js";
import type { CapturedNetworkRequest, CaptureResult, PostHogConfig } from "posthog-js";
import {
  redactSensitiveText,
  sanitizePathname,
  sanitizeUrlString,
} from "./consoleSanitizer";

export { redactSensitiveText, sanitizePathname, sanitizeUrlString };

export const POSTHOG_DEFAULTS_DATE = "2026-08-30" as const;
export const REPLAY_BLOCK_SELECTOR =
  '.ph-no-capture, [data-ph-no-capture], [data-pii], input[type="file"], canvas[data-qr], [data-qr]';
export const REPLAY_MASK_TEXT_SELECTOR = "*";

export const SUPPORT_WIDGET_SCRIPT_SRC = "https://hello.grexie.com/support.js" as const;

const AUTH_SENSITIVE_ROUTE_RE =
  /^\/(?:(?:mainnet|testnet-maranaia)\/)?(?:oauth|developers|api)(?:\/|$)/i;

export function isAuthOrSensitiveRoute(pathname?: string): boolean {
  const raw =
    pathname !== undefined
      ? pathname
      : typeof window !== "undefined" && window.location
        ? window.location.pathname
        : "";
  const clean = raw.split("?")[0]?.split("#")[0] ?? "";
  return AUTH_SENSITIVE_ROUTE_RE.test(clean);
}

/**
 * Snapshot taken once at initial document boot recording whether this JS realm was loaded
 * directly on an `AUTH_CSP` route (`/developers`, `/api`, `/oauth/*`). Exposed on `window`
 * for runtime diagnostics (`[M-1]` PUBLIC_CSP vs AUTH_CSP isolation).
 */
export const INITIAL_LOAD_WAS_AUTH_ROUTE: boolean = (() => {
  const isAuth = isAuthOrSensitiveRoute();
  if (typeof window !== "undefined") {
    window.__FORTSCAN_INITIAL_AUTH_ROUTE = isAuth;
  }
  return isAuth;
})();

export function hasSupportWidgetScriptLoaded(
  doc: SupportWidgetDocument | null | undefined =
    typeof document !== "undefined" ? (document as unknown as SupportWidgetDocument) : null,
): boolean {
  if (!doc || typeof doc.querySelector !== "function") {
    return false;
  }
  return Boolean(
    doc.querySelector('script[src*="hello.grexie.com"]') ||
      doc.querySelector(`script[src="${SUPPORT_WIDGET_SCRIPT_SRC}"]`),
  );
}

/**
 * Returns `true` whenever navigating to an auth/developer route (`/developers`, `/api`,
 * `/oauth/*`) inside a document that was NOT initially loaded on an auth route OR has any
 * `hello.grexie.com` script tag present in the DOM — requiring an immediate full-document
 * reload so the browser enters a clean `AUTH_CSP` (`script-src 'self'`) realm (`[M-1]`).
 */
export function shouldForceAuthRouteReload(
  pathname: string,
  opts?: {
    initialLoadWasAuthRoute?: boolean;
    doc?: SupportWidgetDocument | null;
  },
): boolean {
  if (!isAuthOrSensitiveRoute(pathname)) {
    return false;
  }
  const bootedOnAuth =
    opts?.initialLoadWasAuthRoute !== undefined
      ? opts.initialLoadWasAuthRoute
      : INITIAL_LOAD_WAS_AUTH_ROUTE;
  if (!bootedOnAuth) {
    return true;
  }
  return hasSupportWidgetScriptLoaded(opts?.doc);
}

export interface AuthIsolationLocation {
  href: string;
  replace(url: string): void;
}

/**
 * Enforces full-document `AUTH_CSP` isolation on SPA transitions into auth/developer routes.
 * Returns `true` if a hard reload was triggered (callers MUST render `null` while reloading).
 */
export function enforceAuthRouteIsolation(
  pathname: string,
  opts?: {
    initialLoadWasAuthRoute?: boolean;
    doc?: SupportWidgetDocument | null;
    location?: AuthIsolationLocation | null;
    client?: PostHogClientLike | null;
  },
): boolean {
  enforceRouteReplayPolicy(pathname, opts?.client);
  if (!shouldForceAuthRouteReload(pathname, opts)) {
    return false;
  }
  const loc =
    opts && opts.location !== undefined
      ? opts.location
      : typeof window !== "undefined" && window.location
        ? (window.location as unknown as AuthIsolationLocation)
        : null;
  if (loc && typeof loc.replace === "function" && loc.href) {
    loc.replace(loc.href);
  }
  return true;
}

export interface SupportWidgetDocument {
  querySelector(selector: string): unknown;
  createElement(tag: "script"): {
    src: string;
    async: boolean;
    defer?: boolean;
  };
  head?: {
    appendChild(node: unknown): unknown;
  } | null;
}

/**
 * Loads `https://hello.grexie.com/support.js` ONLY on public explorer routes.
 * Strictly refuses to load on auth/developer routes (`/oauth/*`, `/developers/*`, `/api/*`),
 * matching the server-enforced `AUTH_CSP` (`script-src 'self'`).
 */
export function maybeLoadSupportWidget(
  pathname?: string,
  doc: SupportWidgetDocument | null | undefined =
    typeof document !== "undefined" ? (document as unknown as SupportWidgetDocument) : null,
): boolean {
  if (isAuthOrSensitiveRoute(pathname)) {
    return false;
  }
  if (!doc || typeof doc.querySelector !== "function") {
    return false;
  }
  if (doc.querySelector(`script[src="${SUPPORT_WIDGET_SCRIPT_SRC}"]`)) {
    return true;
  }
  if (typeof doc.createElement !== "function" || !doc.head || typeof doc.head.appendChild !== "function") {
    return false;
  }
  const script = doc.createElement("script");
  script.src = SUPPORT_WIDGET_SCRIPT_SRC;
  script.async = true;
  doc.head.appendChild(script);
  return true;
}

const REDACTED = "[redacted]";

const SENSITIVE_REPLAY_ATTR_RE =
  /^(?:value|data-value|data-pii|data-key|data-token|data-secret|data-address|data-account|data-session|data-handle)$/i;
const URL_REPLAY_ATTR_RE = /^(?:href|src|action|formaction|cite|poster)$/i;

export interface PostHogMetaDocument {
  querySelector(selector: string): { getAttribute(name: string): string | null } | null;
}

export interface PostHogEnvSource {
  VITE_POSTHOG_PROJECT_TOKEN?: string;
  VITE_POSTHOG_HOST?: string;
  VITE_POSTHOG_UI_HOST?: string;
  DEV?: boolean;
}

export interface PostHogClientLike {
  init(token: string, config?: Partial<PostHogConfig>): unknown;
  startSessionRecording?(
    override?:
      | {
          sampling?: boolean;
          linked_flag?: boolean;
          url_trigger?: true;
          event_trigger?: true;
        }
      | true,
  ): void;
  set_config?(config: Record<string, unknown>): void;
  stopSessionRecording?(): void;
  sessionRecordingStarted?(): boolean;
  get_session_id?(): string;
  get_session_replay_url?(options?: { withTimestamp?: boolean; timestampLookBack?: number }): string;
}

export interface ResolvedPostHogConfig {
  token: string;
  host: string;
  uiHost?: string;
}

export interface SupportReplayStatus {
  supported: boolean;
  active: boolean;
  sessionId: string | null;
  replayUrl: string | null;
}

export interface GrexieSupportReplayBridge {
  optInSessionReplay(): SupportReplayStatus;
  optOutSessionReplay(): void;
  isSessionReplayActive(): boolean;
  getSessionId(): string | null;
  getReplayUrl(): string | null;
}

declare global {
  interface Window {
    __grexieSupportReplay?: GrexieSupportReplayBridge;
    __FORTSCAN_INITIAL_AUTH_ROUTE?: boolean;
  }
}

function readMetaContent(doc: PostHogMetaDocument | null | undefined, name: string): string {
  if (!doc || typeof doc.querySelector !== "function") return "";
  const el = doc.querySelector(`meta[name="${name}"]`);
  const val = el?.getAttribute("content");
  return typeof val === "string" ? val.trim() : "";
}

function isAllowedHostUrl(raw: string): boolean {
  if (!raw) return false;
  if (raw.startsWith("/")) return !raw.startsWith("//");
  return raw.startsWith("https://") || raw.startsWith("http://");
}

function isAllowedUiHostUrl(raw: string): boolean {
  return raw.startsWith("https://") || raw.startsWith("http://");
}

export function resolvePostHogConfig(options?: {
  doc?: PostHogMetaDocument | null;
  env?: PostHogEnvSource;
}): ResolvedPostHogConfig | null {
  const doc =
    options && options.doc !== undefined
      ? options.doc
      : typeof document !== "undefined"
        ? document
        : null;
  const env = options?.env ?? ((import.meta as unknown as { env?: PostHogEnvSource }).env ?? {});

  const token =
    readMetaContent(doc, "posthog-token") || (env.VITE_POSTHOG_PROJECT_TOKEN?.trim() ?? "");
  const host = readMetaContent(doc, "posthog-host") || (env.VITE_POSTHOG_HOST?.trim() ?? "");
  const rawUiHost =
    readMetaContent(doc, "posthog-ui-host") || (env.VITE_POSTHOG_UI_HOST?.trim() ?? "");

  if (!token || !isAllowedHostUrl(host)) {
    return null;
  }

  return {
    token,
    host,
    ...(rawUiHost && isAllowedUiHostUrl(rawUiHost) ? { uiHost: rawUiHost } : {}),
  };
}

export function sanitizeCapturedNetworkRequest(
  data: CapturedNetworkRequest,
): CapturedNetworkRequest | null | undefined {
  if (!data || typeof data !== "object") return null;
  const cleanName = typeof data.name === "string" ? sanitizeUrlString(data.name) : data.name;
  const cloned: CapturedNetworkRequest = {
    ...data,
    name: cleanName,
  };
  delete cloned.requestHeaders;
  delete cloned.requestBody;
  delete cloned.responseHeaders;
  delete cloned.responseBody;
  return cloned;
}

export function sanitizeReplayAttribute(name: string, value: string): string {
  if (!value) return value;
  const trimmedName = (name || "").trim();
  if (SENSITIVE_REPLAY_ATTR_RE.test(trimmedName)) {
    return REDACTED;
  }
  if (URL_REPLAY_ATTR_RE.test(trimmedName) || /^https?:\/\//i.test(value.trim())) {
    return sanitizeUrlString(value);
  }
  return redactSensitiveText(value);
}

const URL_PROPERTY_KEYS = new Set([
  "$current_url",
  "$referrer",
  "$initial_referrer",
  "$raw_url",
  "href",
  "attr__href",
  "url",
  "src",
  "action",
]);

const PATHNAME_PROPERTY_KEYS = new Set([
  "$pathname",
  "$session_entry_pathname",
  "$prev_pageview_pathname",
  "pathname",
]);

const PRESERVED_SYSTEM_KEYS = new Set([
  "$lib",
  "$lib_version",
  "$browser",
  "$browser_version",
  "$os",
  "$os_version",
  "$raw_user_agent",
  "$session_id",
  "$window_id",
  "$device_id",
  "distinct_id",
  "$insert_id",
  "$host",
  "$session_entry_host",
]);

function sanitizeUnknown(value: unknown, keyHint?: string, depth = 0): unknown {
  if (depth > 8 || value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    if (keyHint && PATHNAME_PROPERTY_KEYS.has(keyHint)) {
      return sanitizePathname(value);
    }
    if (
      (keyHint && URL_PROPERTY_KEYS.has(keyHint)) ||
      /^https?:\/\//i.test(value.trim())
    ) {
      return sanitizeUrlString(value);
    }
    return redactSensitiveText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeUnknown(item, keyHint, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = sanitizeUnknown(v, k, depth + 1);
    }
    return out;
  }
  return value;
}

let activeProjectToken: string | null = null;

export function sanitizePostHogEvent(
  event: CaptureResult,
  configuredToken?: string,
): CaptureResult | null {
  if (!event) return null;
  if (event.event === "$identify") {
    return null;
  }

  const expectedToken = configuredToken ?? activeProjectToken;
  const rawProps = event.properties ?? {};
  const sanitizedProperties = (sanitizeUnknown(rawProps) ??
    {}) as CaptureResult["properties"];

  if (
    typeof rawProps.token === "string" &&
    (expectedToken
      ? rawProps.token === expectedToken
      : /^phc_[A-Za-z0-9_-]{12,}$/.test(rawProps.token))
  ) {
    sanitizedProperties.token = rawProps.token;
  }
  for (const sysKey of PRESERVED_SYSTEM_KEYS) {
    if (typeof rawProps[sysKey] === "string") {
      sanitizedProperties[sysKey] = rawProps[sysKey];
    }
  }

  if (typeof sanitizedProperties.$current_url === "string") {
    sanitizedProperties.$current_url = sanitizeUrlString(sanitizedProperties.$current_url);
  }
  if (typeof sanitizedProperties.$pathname === "string") {
    sanitizedProperties.$pathname = sanitizePathname(sanitizedProperties.$pathname);
  }
  if (typeof sanitizedProperties.$prev_pageview_pathname === "string") {
    sanitizedProperties.$prev_pageview_pathname = sanitizePathname(
      sanitizedProperties.$prev_pageview_pathname,
    );
  }
  if (typeof sanitizedProperties.$referrer === "string") {
    sanitizedProperties.$referrer = sanitizeUrlString(sanitizedProperties.$referrer);
  }
  if (typeof sanitizedProperties.$initial_referrer === "string") {
    sanitizedProperties.$initial_referrer = sanitizeUrlString(
      sanitizedProperties.$initial_referrer,
    );
  }

  const result: CaptureResult = {
    ...event,
    properties: sanitizedProperties,
  };
  if (event.$set) {
    result.$set = sanitizeUnknown(event.$set) as CaptureResult["$set"];
  }
  if (event.$set_once) {
    result.$set_once = sanitizeUnknown(event.$set_once) as CaptureResult["$set_once"];
  }
  return result;
}

export function buildPostHogInitOptions(
  host: string,
  uiHost?: string,
): Partial<PostHogConfig> {
  return {
    api_host: host,
    ...(uiHost ? { ui_host: uiHost } : {}),
    defaults: POSTHOG_DEFAULTS_DATE,
    disable_external_dependency_loading: true,
    disable_session_recording: true,
    enable_recording_console_log: false,
    disable_surveys: true,
    capture_performance: { web_vitals: true },
    person_profiles: "identified_only",
    mask_all_text: true,
    mask_all_element_attributes: true,
    mask_personal_data_properties: true,
    session_recording: {
      maskAllInputs: true,
      blockSelector: REPLAY_BLOCK_SELECTOR,
      maskTextSelector: REPLAY_MASK_TEXT_SELECTOR,
      recordHeaders: false,
      recordBody: false,
      recordCrossOriginIframes: false,
      recordConsoleLogs: false,
      maskCapturedNetworkRequestFn: sanitizeCapturedNetworkRequest,
      maskTextFn: (text: string) => redactSensitiveText(text),
      maskAttributeFn: (name: string, value: string) => sanitizeReplayAttribute(name, value),
    } as PostHogConfig["session_recording"] & { recordConsoleLogs: false },
    before_send: sanitizePostHogEvent,
  };
}

let initialized = false;
let activeClient: PostHogClientLike | null = null;

export function resetPostHogForTests(): void {
  initialized = false;
  activeClient = null;
  activeProjectToken = null;
}

/**
 * Enforces route-level replay suppression on SPA navigations (`PRIVACY-001`, `FORTSCAN-005`).
 * Entering `/oauth/authorize`, `/developers`, or `/api` immediately stops any active recording
 * and keeps `enable_recording_console_log` and `disable_session_recording` locked down.
 */
export function enforceRouteReplayPolicy(
  pathname?: string,
  client: PostHogClientLike | null = initialized ? activeClient : null,
): void {
  if (!client) return;
  if (isAuthOrSensitiveRoute(pathname)) {
    client.set_config?.({
      disable_session_recording: true,
      enable_recording_console_log: false,
    });
    client.stopSessionRecording?.();
  }
}

export function createSupportReplayBridge(
  getClient: () => PostHogClientLike | null = () => (initialized ? activeClient : null),
  getPathname: () => string = () =>
    typeof window !== "undefined" && window.location ? window.location.pathname : "",
): GrexieSupportReplayBridge {
  const bridge: GrexieSupportReplayBridge = {
    optInSessionReplay(): SupportReplayStatus {
      const client = getClient();
      // PRIVACY-001 / FORTSCAN-005: Session replay is strictly forbidden on auth/developer routes
      if (isAuthOrSensitiveRoute(getPathname())) {
        client?.set_config?.({
          disable_session_recording: true,
          enable_recording_console_log: false,
        });
        client?.stopSessionRecording?.();
        return {
          supported: false,
          active: false,
          sessionId: null,
          replayUrl: null,
        };
      }
      if (!client) {
        return {
          supported: false,
          active: false,
          sessionId: null,
          replayUrl: null,
        };
      }
      // PRIVACY-001: NEVER enable PostHog console log recording (`rrweb/console@1` bypass)
      client.set_config?.({ enable_recording_console_log: false });
      client.startSessionRecording?.({
        sampling: true,
        linked_flag: true,
        url_trigger: true,
        event_trigger: true,
      });
      const active = Boolean(client.sessionRecordingStarted?.());
      const rawSessionId = client.get_session_id?.() ?? "";
      const sessionId = rawSessionId.trim() ? rawSessionId.trim() : null;
      let replayUrl: string | null = null;
      if (sessionId && typeof client.get_session_replay_url === "function") {
        try {
          const url = client.get_session_replay_url();
          replayUrl = typeof url === "string" && url.trim() ? url.trim() : null;
        } catch {
          replayUrl = null;
        }
      }
      return {
        supported: true,
        active,
        sessionId,
        replayUrl,
      };
    },
    optOutSessionReplay(): void {
      const client = getClient();
      client?.set_config?.({
        disable_session_recording: true,
        enable_recording_console_log: false,
      });
      client?.stopSessionRecording?.();
    },
    isSessionReplayActive(): boolean {
      if (isAuthOrSensitiveRoute(getPathname())) return false;
      const client = getClient();
      return Boolean(client?.sessionRecordingStarted?.());
    },
    getSessionId(): string | null {
      if (isAuthOrSensitiveRoute(getPathname())) return null;
      const client = getClient();
      if (!client) return null;
      const sid = client.get_session_id?.() ?? "";
      return sid.trim() ? sid.trim() : null;
    },
    getReplayUrl(): string | null {
      if (isAuthOrSensitiveRoute(getPathname())) return null;
      const client = getClient();
      if (!client) return null;
      if (typeof client.get_session_replay_url === "function") {
        try {
          const url = client.get_session_replay_url({ withTimestamp: true });
          if (typeof url === "string" && /^https:\/\//i.test(url.trim())) {
            return url.trim();
          }
        } catch {
          // ignore
        }
      }
      const sid = client.get_session_id?.() ?? "";
      return sid.trim() ? `posthog-session:${sid.trim()}` : null;
    },
  };
  return Object.freeze(bridge);
}

export function installSupportReplayBridge(
  targetWindow: Record<string, unknown> | undefined =
    typeof window !== "undefined" ? (window as unknown as Record<string, unknown>) : undefined,
  bridge?: GrexieSupportReplayBridge,
  pathname?: string,
): GrexieSupportReplayBridge | null {
  // PRIVACY-001 / FORTSCAN-005: Never expose silent support replay activation bridge on auth routes
  if (isAuthOrSensitiveRoute(pathname)) {
    return null;
  }
  const resolvedBridge =
    bridge ??
    createSupportReplayBridge(
      () => (initialized ? activeClient : null),
      pathname !== undefined
        ? () => pathname
        : () => (typeof window !== "undefined" && window.location ? window.location.pathname : ""),
    );
  if (targetWindow && !("__grexieSupportReplay" in targetWindow)) {
    Object.defineProperty(targetWindow, "__grexieSupportReplay", {
      value: Object.freeze(resolvedBridge),
      writable: false,
      configurable: false,
      enumerable: true,
    });
  }
  return resolvedBridge;
}

export function initPostHog(options?: {
  client?: PostHogClientLike;
  doc?: PostHogMetaDocument | null;
  env?: PostHogEnvSource;
  targetWindow?: Record<string, unknown>;
  pathname?: string;
  warn?: (message: string) => void;
}): boolean {
  const currentPathname =
    options?.pathname !== undefined
      ? options.pathname
      : typeof window !== "undefined" && window.location
        ? window.location.pathname
        : "";

  installSupportReplayBridge(options?.targetWindow, undefined, currentPathname);

  if (initialized) {
    return false;
  }

  const env = options?.env ?? ((import.meta as unknown as { env?: PostHogEnvSource }).env ?? {});
  const resolved = resolvePostHogConfig({
    ...(options && options.doc !== undefined ? { doc: options.doc } : {}),
    env,
  });

  if (!resolved) {
    if (env.DEV) {
      const warn = options?.warn ?? ((msg: string) => console.warn(msg));
      warn("[posthog] POSTHOG_PROJECT_TOKEN / POSTHOG_HOST unset; analytics disabled.");
    }
    return false;
  }

  const client = options?.client ?? posthog;
  activeProjectToken = resolved.token;
  client.init(resolved.token, buildPostHogInitOptions(resolved.host, resolved.uiHost));
  activeClient = client;
  initialized = true;
  if (isAuthOrSensitiveRoute(currentPathname)) {
    enforceRouteReplayPolicy(currentPathname, client);
  }
  return true;
}
