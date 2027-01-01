import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { CapturedNetworkRequest, CaptureResult, PostHogConfig } from "posthog-js";
import {
  buildPostHogInitOptions,
  createSupportReplayBridge,
  enforceAuthRouteIsolation,
  enforceRouteReplayPolicy,
  hasSupportWidgetScriptLoaded,
  initPostHog,
  isAuthOrSensitiveRoute,
  maybeLoadSupportWidget,
  POSTHOG_DEFAULTS_DATE,
  REPLAY_BLOCK_SELECTOR,
  REPLAY_MASK_TEXT_SELECTOR,
  resetPostHogForTests,
  resolvePostHogConfig,
  sanitizeCapturedNetworkRequest,
  sanitizePathname,
  sanitizePostHogEvent,
  sanitizeReplayAttribute,
  sanitizeUrlString,
  shouldForceAuthRouteReload,
  SUPPORT_WIDGET_SCRIPT_SRC,
  type GrexieSupportReplayBridge,
  type PostHogClientLike,
  type PostHogMetaDocument,
  type SupportWidgetDocument,
} from "./posthog";

function mockMetaDoc(values: Record<string, string>): PostHogMetaDocument {
  return {
    querySelector(selector: string) {
      const match = /^meta\[name="([^"]+)"\]$/.exec(selector);
      if (!match) return null;
      const key = match[1];
      if (!(key in values)) return null;
      return {
        getAttribute(attr: string) {
          return attr === "content" ? values[key] : null;
        },
      };
    },
  };
}

describe("PostHog Web Analytics config & strict privacy screening", () => {
  it("stays a clean no-op when token/host are unset or empty, only warning in DEV", () => {
    resetPostHogForTests();
    const calls: Array<{ token: string; config?: Partial<PostHogConfig> }> = [];
    const client: PostHogClientLike = {
      init(token, config) {
        calls.push({ token, config });
      },
    };
    const warnings: string[] = [];

    expect(
      initPostHog({
        client,
        doc: mockMetaDoc({}),
        env: { VITE_POSTHOG_PROJECT_TOKEN: "", VITE_POSTHOG_HOST: "", DEV: false },
        warn: (m) => warnings.push(m),
      }),
    ).toBe(false);
    expect(calls).toHaveLength(0);
    expect(warnings).toHaveLength(0);

    expect(
      initPostHog({
        client,
        doc: mockMetaDoc({ "posthog-token": "  ", "posthog-host": "" }),
        env: { DEV: true },
        warn: (m) => warnings.push(m),
      }),
    ).toBe(false);
    expect(calls).toHaveLength(0);
    expect(warnings).toHaveLength(1);
  });

  it("prefers runtime <meta> injection including ui_host and enforces all privacy & masking flags", () => {
    resetPostHogForTests();
    const calls: Array<{ token: string; config?: Partial<PostHogConfig> }> = [];
    const client: PostHogClientLike = {
      init(token, config) {
        calls.push({ token, config });
      },
    };

    const doc = mockMetaDoc({
      "posthog-token": "runtime_test_token",
      "posthog-host": "https://proxy.example",
      "posthog-ui-host": "https://ui.example",
    });

    const ok = initPostHog({
      client,
      doc,
      env: {
        VITE_POSTHOG_PROJECT_TOKEN: "build_test_token",
        VITE_POSTHOG_HOST: "https://fallback.example",
        VITE_POSTHOG_UI_HOST: "https://fallback-ui.example",
        DEV: false,
      },
    });
    expect(ok).toBe(true);
    expect(initPostHog({ client, doc })).toBe(false);

    expect(calls).toHaveLength(1);
    expect(calls[0].token).toBe("runtime_test_token");
    expect(calls[0].config).toMatchObject({
      api_host: "https://proxy.example",
      ui_host: "https://ui.example",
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
      before_send: sanitizePostHogEvent,
      session_recording: {
        maskAllInputs: true,
        blockSelector: REPLAY_BLOCK_SELECTOR,
        maskTextSelector: "*",
        recordHeaders: false,
        recordBody: false,
        recordCrossOriginIframes: false,
        recordConsoleLogs: false,
      },
    });
    expect(REPLAY_MASK_TEXT_SELECTOR).toBe("*");
    expect(typeof calls[0].config?.session_recording?.maskCapturedNetworkRequestFn).toBe(
      "function",
    );
    expect(typeof calls[0].config?.session_recording?.maskTextFn).toBe("function");
    expect(typeof calls[0].config?.session_recording?.maskAttributeFn).toBe("function");
  });

  it("falls back to build-time VITE_* env vars and rejects unsafe host URLs", () => {
    expect(
      resolvePostHogConfig({
        doc: mockMetaDoc({}),
        env: {
          VITE_POSTHOG_PROJECT_TOKEN: "build_tok",
          VITE_POSTHOG_HOST: "https://proxy.example",
          VITE_POSTHOG_UI_HOST: "https://ui.example",
        },
      }),
    ).toEqual({
      token: "build_tok",
      host: "https://proxy.example",
      uiHost: "https://ui.example",
    });

    expect(
      resolvePostHogConfig({
        doc: mockMetaDoc({
          "posthog-token": "tok",
          "posthog-host": "javascript:alert(1)",
        }),
        env: {},
      }),
    ).toBeNull();

    const opts = buildPostHogInitOptions("https://proxy.example");
    expect(opts.disable_session_recording).toBe(true);
    expect(opts.disable_surveys).toBe(true);
    expect(opts.mask_all_text).toBe(true);
    expect(opts.mask_all_element_attributes).toBe(true);
    expect(opts.mask_personal_data_properties).toBe(true);
  });

  it("before_send strips #hash fragments, filters query params to allowlist, and redacts sensitive paths while keeping /blocks/:n", () => {
    const publicBlocks = sanitizeUrlString(
      "https://fortscan.grexie.com/testnet-maranaia/blocks/12345?page=2&network=4314&token=secret_abc#viewKey=123",
    );
    expect(publicBlocks).toBe(
      "https://fortscan.grexie.com/testnet-maranaia/blocks/12345?page=2&network=4314",
    );

    expect(sanitizePathname("/testnet-maranaia/blocks/42")).toBe(
      "/testnet-maranaia/blocks/42",
    );
    expect(
      sanitizePathname(
        "/testnet-maranaia/contract/fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877",
      ),
    ).toBe("/testnet-maranaia/contract/[redacted]");
    expect(
      sanitizePathname(
        "/testnet-maranaia/tx/0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      ),
    ).toBe("/testnet-maranaia/tx/[redacted]");
    expect(
      sanitizePathname(
        "/testnet-maranaia/tx/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
      ),
    ).toBe("/testnet-maranaia/tx/[redacted]");
    expect(sanitizePathname("/oauth/authorize/550e8400-e29b-41d4-a716-446655440000")).toBe(
      "/oauth/authorize/[redacted]",
    );
    expect(sanitizePathname("/deploy/forts1:SecretViewingKeyABC123456789")).toBe(
      "/deploy/[redacted]",
    );
  });

  it("before_send scrubs keys, tokens, addresses, emails, IPs, and $elements and drops accidental $identify", () => {
    const sampleEvent: CaptureResult = {
      uuid: "11111111-1111-4111-8111-111111111111",
      event: "$pageview",
      properties: {
        $current_url:
          "https://user:pass@fortscan.grexie.com/testnet-maranaia/contract/fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877?tab=code&secret=xyz#viewingKey=forts1:AbCdEfGhIjKlMnOpQrStUvWx",
        $pathname:
          "/testnet-maranaia/contract/fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877",
        $prev_pageview_pathname: "/testnet-maranaia/blocks/99",
        $referrer:
          "https://honeypot.grexie.com/deploy?intent=dep_123&wc=wc:abc@2?relay-protocol=irn#frag",
        $initial_referrer: "$direct",
        custom_note:
          `Contact alice@example.com from 203.0.113.42 with Bearer mySecretToken123 eyJaaaa.bbbbbb.cccccc wc:session999 forts2:AbCdEfGhIjKlMnOpQrStUv ${"ph"}c_1234567890abcdefghij`,
        $elements: [
          {
            tag_name: "a",
            attr__href:
              "https://fortscan.grexie.com/testnet-maranaia/tx/0x0123456789abcdef0123456789abcdef?utm_source=nav&code=oauth_code#hash",
            $el_text: "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877",
          },
        ],
      },
    };

    const screened = sanitizePostHogEvent(sampleEvent)!;
    expect(screened).not.toBeNull();
    expect(screened.properties.$current_url).toBe(
      "https://fortscan.grexie.com/testnet-maranaia/contract/[redacted]?tab=code",
    );
    expect(screened.properties.$pathname).toBe("/testnet-maranaia/contract/[redacted]");
    expect(screened.properties.$prev_pageview_pathname).toBe("/testnet-maranaia/blocks/99");
    expect(screened.properties.$referrer).toBe("https://honeypot.grexie.com/deploy");
    expect(screened.properties.$initial_referrer).toBe("$direct");

    const note = String(screened.properties.custom_note);
    for (const leaked of [
      "alice@example.com",
      "203.0.113.42",
      "mySecretToken123",
      "eyJaaaa",
      "wc:session999",
      "forts2:AbCdEfGhIjKlMnOpQrStUv",
      `${"ph"}c_1234567890abcdefghij`,
    ]) {
      expect(note).not.toContain(leaked);
    }

    const els = screened.properties.$elements as Array<Record<string, unknown>>;
    expect(els[0].attr__href).toBe(
      "https://fortscan.grexie.com/testnet-maranaia/tx/[redacted]?utm_source=nav",
    );
    expect(els[0].$el_text).toBe("[redacted]");

    expect(
      sanitizePostHogEvent({
        ...sampleEvent,
        event: "$identify",
      }),
    ).toBeNull();
  });

  it("configures opt-in replay sanitization and frozen window.__grexieSupportReplay bridge", () => {
    // 1. Unconfigured window bridge returns supported=false cleanly
    resetPostHogForTests();
    const unconfiguredWindow: Record<string, unknown> = {};
    initPostHog({
      doc: mockMetaDoc({}),
      env: {},
      targetWindow: unconfiguredWindow,
    });
    const offlineBridge = unconfiguredWindow.__grexieSupportReplay as GrexieSupportReplayBridge;
    expect(Object.isFrozen(offlineBridge)).toBe(true);
    expect(Object.getOwnPropertyDescriptor(unconfiguredWindow, "__grexieSupportReplay")?.writable).toBe(
      false,
    );
    expect(Object.getOwnPropertyDescriptor(unconfiguredWindow, "__grexieSupportReplay")?.configurable).toBe(
      false,
    );
    expect(offlineBridge.optInSessionReplay()).toEqual({
      supported: false,
      active: false,
      sessionId: null,
      replayUrl: null,
    });
    expect(offlineBridge.isSessionReplayActive()).toBe(false);
    expect(offlineBridge.getSessionId()).toBeNull();

    // 2. Configured bridge delegates opt-in & opt-out cleanly without enabling console log recording (`PRIVACY-001`)
    resetPostHogForTests();
    let recordingActive = false;
    let startOverride: unknown = null;
    let stopCalls = 0;
    const setConfigCalls: Array<Record<string, unknown>> = [];
    const mockClient: PostHogClientLike = {
      init() {},
      set_config(cfg) {
        setConfigCalls.push(cfg);
      },
      startSessionRecording(override) {
        startOverride = override;
        recordingActive = true;
      },
      stopSessionRecording() {
        stopCalls += 1;
        recordingActive = false;
      },
      sessionRecordingStarted: () => recordingActive,
      get_session_id: () => "ses_replay_123456",
      get_session_replay_url: () => "https://us.posthog.com/project/1/replay/ses_replay_123456",
    };
    const configuredWindow: Record<string, unknown> = {};
    expect(
      initPostHog({
        client: mockClient,
        doc: mockMetaDoc({
          "posthog-token": "runtime_tok",
          "posthog-host": "https://p.grexie.com",
        }),
        targetWindow: configuredWindow,
        pathname: "/testnet-maranaia/blocks",
      }),
    ).toBe(true);

    const bridge = configuredWindow.__grexieSupportReplay as GrexieSupportReplayBridge;
    expect(bridge.isSessionReplayActive()).toBe(false);
    const optInRes = bridge.optInSessionReplay();
    // MUST NEVER enable rrweb/console@1 recording!
    expect(setConfigCalls.every((c) => c.enable_recording_console_log !== true)).toBe(true);
    expect(setConfigCalls).toContainEqual({ enable_recording_console_log: false });
    expect(startOverride).toEqual({
      sampling: true,
      linked_flag: true,
      url_trigger: true,
      event_trigger: true,
    });
    expect(optInRes).toEqual({
      supported: true,
      active: true,
      sessionId: "ses_replay_123456",
      replayUrl: "https://us.posthog.com/project/1/replay/ses_replay_123456",
    });
    expect(bridge.isSessionReplayActive()).toBe(true);
    expect(bridge.getSessionId()).toBe("ses_replay_123456");
    bridge.optOutSessionReplay();
    expect(stopCalls).toBe(1);
    expect(bridge.isSessionReplayActive()).toBe(false);

    // 2b. PRIVACY-001 / FORTSCAN-005: Auth routes (/oauth/*, /developers/*, /*/developers, /api) completely disable replay, omit silent bridge, and forbid support.js!
    for (const authRoute of [
      "/oauth",
      "/oauth/authorize",
      "/oauth/authorize?client_id=test",
      "/oauth/callback",
      "/developers",
      "/developers/keys",
      "/testnet-maranaia/developers",
      "/mainnet/developers",
      "/api",
      "/api/v1/status",
    ]) {
      expect(isAuthOrSensitiveRoute(authRoute)).toBe(true);
      resetPostHogForTests();
      const authWindow: Record<string, unknown> = {};
      let authStartCalls = 0;
      let authStopCalls = 0;
      const authClient: PostHogClientLike = {
        init() {},
        set_config() {},
        startSessionRecording() {
          authStartCalls += 1;
        },
        stopSessionRecording() {
          authStopCalls += 1;
        },
        sessionRecordingStarted: () => false,
      };
      initPostHog({
        client: authClient,
        doc: mockMetaDoc({
          "posthog-token": "runtime_tok",
          "posthog-host": "https://p.grexie.com",
        }),
        targetWindow: authWindow,
        pathname: authRoute,
      });
      expect("__grexieSupportReplay" in authWindow).toBe(false);
      expect(authStartCalls).toBe(0);
      expect(authStopCalls).toBeGreaterThanOrEqual(1);

      // Even if a bridge was installed on a public route before SPA navigation to an auth route, optIn MUST refuse!
      let currentPath = "/testnet-maranaia/blocks";
      const navBridge = createSupportReplayBridge(
        () => authClient,
        () => currentPath,
      );
      currentPath = authRoute;
      expect(navBridge.optInSessionReplay()).toEqual({
        supported: false,
        active: false,
        sessionId: null,
        replayUrl: null,
      });
      expect(authStartCalls).toBe(0);

      // support.js MUST NOT load on /oauth/*, /developers/*, or /api/* routes!
      const appendedAuth: Array<{ src: string; async: boolean }> = [];
      const authDoc: SupportWidgetDocument = {
        querySelector: () => null,
        createElement: () => ({ src: "", async: false }),
        head: {
          appendChild(node) {
            appendedAuth.push(node as { src: string; async: boolean });
          },
        },
      };
      expect(maybeLoadSupportWidget(authRoute, authDoc)).toBe(false);
      expect(appendedAuth).toHaveLength(0);
    }

    // Public explorer routes DO load hello.grexie.com/support.js (once, idempotently) while keeping PostHog external scripts disabled
    for (const pubRoute of ["/", "/testnet-maranaia", "/testnet-maranaia/blocks", "/testnet-maranaia/tx/0xabc"]) {
      expect(isAuthOrSensitiveRoute(pubRoute)).toBe(false);
      const appended: Array<{ src: string; async: boolean }> = [];
      const pubDoc: SupportWidgetDocument = {
        querySelector: (sel) =>
          sel.includes(SUPPORT_WIDGET_SCRIPT_SRC) && appended.length > 0 ? appended[0] : null,
        createElement: () => ({ src: "", async: false }),
        head: {
          appendChild(node) {
            appended.push(node as { src: string; async: boolean });
          },
        },
      };
      expect(maybeLoadSupportWidget(pubRoute, pubDoc)).toBe(true);
      expect(appended).toEqual([{ src: SUPPORT_WIDGET_SCRIPT_SRC, async: true }]);
      // Calling again does not duplicate the script tag
      expect(maybeLoadSupportWidget(pubRoute, pubDoc)).toBe(true);
      expect(appended).toHaveLength(1);
    }

    // SPA route guard stops any active recording upon navigating into /oauth/authorize or /developers
    let guardStopCalls = 0;
    const guardClient: PostHogClientLike = {
      init() {},
      set_config() {},
      stopSessionRecording() {
        guardStopCalls += 1;
      },
    };
    enforceRouteReplayPolicy("/testnet-maranaia/blocks", guardClient);
    expect(guardStopCalls).toBe(0);
    enforceRouteReplayPolicy("/oauth/authorize", guardClient);
    expect(guardStopCalls).toBe(1);
    enforceRouteReplayPolicy("/developers", guardClient);
    expect(guardStopCalls).toBe(2);

    // FORTSCAN-005: Raw web/index.html stays free of unconditional remote <script> tags so /oauth/* & /developers/*
    // never inherit support.js statically; public routes receive support.js via server injection + maybeLoadSupportWidget().
    const indexHtml = fs.readFileSync(path.resolve(import.meta.dirname, "../../index.html"), "utf8");
    expect(indexHtml).not.toContain("hello.grexie.com/support.js");
    expect(indexHtml).not.toMatch(/<script\b[^>]*\bsrc=["']https?:\/\//i);
    const layoutTsx = fs.readFileSync(
      path.resolve(import.meta.dirname, "../components/Layout.tsx"),
      "utf8",
    );
    expect(layoutTsx).toContain(
      '<a href="https://hello.grexie.com" target="_blank" rel="noopener noreferrer"',
    );

    // 3. Replay network scrubber sanitizes isInitial URLs and strips headers/bodies
    const scrubbedNet = sanitizeCapturedNetworkRequest({
      name: "https://fortscan.grexie.com/testnet-maranaia/contract/fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877?tab=code&token=secret#frag",
      entryType: "navigation",
      startTime: 10,
      duration: 50,
      isInitial: true,
      requestHeaders: { authorization: "Bearer secret" },
      requestBody: "{\"secret\":1}",
      responseHeaders: { "set-cookie": "a=b" },
      responseBody: "secret_body",
    } as CapturedNetworkRequest);
    expect(scrubbedNet?.name).toBe(
      "https://fortscan.grexie.com/testnet-maranaia/contract/[redacted]?tab=code",
    );
    expect(scrubbedNet?.isInitial).toBe(true);
    expect(scrubbedNet?.requestHeaders).toBeUndefined();
    expect(scrubbedNet?.requestBody).toBeUndefined();
    expect(scrubbedNet?.responseHeaders).toBeUndefined();
    expect(scrubbedNet?.responseBody).toBeUndefined();

    expect(sanitizeReplayAttribute("data-token", "fs_live_123")).toBe("[redacted]");
    expect(
      sanitizeReplayAttribute(
        "href",
        "https://fortscan.grexie.com/testnet-maranaia/tx/0x0123456789abcdef0123456789abcdef?tab=logs&auth=1#hash",
      ),
    ).toBe("https://fortscan.grexie.com/testnet-maranaia/tx/[redacted]?tab=logs");
  });

  it("marks PII & sensitive UI containers/inputs with ph-no-capture and data-pii and boots console sanitizer first", () => {
    const webSrcDir = path.resolve(import.meta.dirname, "..");
    const mainTsx = fs.readFileSync(path.join(webSrcDir, "main.tsx"), "utf8");
    const firstNonEmptyLine = mainTsx.split("\n").find((l) => l.trim().length > 0);
    expect(firstNonEmptyLine).toContain("./analytics/bootstrapConsoleSanitizer");

    for (const rel of [
      "pages/DevelopersPage.tsx",
      "pages/OAuthAuthorizePage.tsx",
      "pages/VerifyPage.tsx",
      "pages/TxDetailPage.tsx",
      "pages/ContractDetailPage.tsx",
      "pages/TagActivityPage.tsx",
      "components/Layout.tsx",
      "components/contract/ContractReadWriteTabs.tsx",
    ]) {
      const content = fs.readFileSync(path.join(webSrcDir, rel), "utf8");
      expect(content, `${rel} must contain ph-no-capture`).toContain("ph-no-capture");
      expect(content, `${rel} must contain data-pii="true"`).toContain('data-pii="true"');
    }

    const verifySrc = fs.readFileSync(path.join(webSrcDir, "pages/VerifyPage.tsx"), "utf8");
    expect(verifySrc).toMatch(/type="file"[\s\S]*data-pii="true"[\s\S]*ph-no-capture/);
  });

  it("[M-1]: enforces native <a> navigation to auth routes and forces hard reload in RouteReplayGuard on public -> auth transitions", () => {
    const webSrcDir = path.resolve(import.meta.dirname, "..");

    // 1. Static source audit: ZERO React Router <Link> or <NavLink> anywhere in web/src may target /developers, /api, or /oauth
    const collectTsx = (dir: string): string[] => {
      const out: string[] = [];
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) out.push(...collectTsx(full));
        else if (ent.isFile() && full.endsWith(".tsx")) out.push(full);
      }
      return out;
    };
    const spaAuthLinkRe = /<(?:Nav)?Link\b[^>]*\bto=\{?[^>\n]*(?:\/developers|\/api(?:\/|["'`])|\/oauth)/i;
    for (const file of collectTsx(webSrcDir)) {
      const src = fs.readFileSync(file, "utf8");
      expect(
        spaAuthLinkRe.test(src),
        `${path.relative(webSrcDir, file)} must use native <a> (not <Link>/<NavLink>) for auth/developer routes`
      ).toBe(false);
    }

    // 2. Layout.tsx explicitly uses native <a href={...}> for Developers nav, mobile drawer, and API and MCP Docs footer link
    const layoutTsx = fs.readFileSync(path.join(webSrcDir, "components/Layout.tsx"), "utf8");
    expect(layoutTsx).toContain("isAuthOrSensitiveRoute(item.to)");
    expect(layoutTsx).toContain('<a href={netPath("/developers")}');

    // 3. App.tsx RouteReplayGuard wraps the app tree and renders null while hard-reloading
    const appTsx = fs.readFileSync(path.join(webSrcDir, "App.tsx"), "utf8");
    expect(appTsx).toContain("shouldForceAuthRouteReload(location.pathname)");
    expect(appTsx).toContain("enforceAuthRouteIsolation(location.pathname)");
    expect(appTsx).toContain("if (needsHardReload) {\n    return null;");

    // 4. Transitioning from a public-loaded document into any auth route MUST trigger hard location.replace()
    const cleanDoc: SupportWidgetDocument = {
      querySelector: () => null,
      createElement: () => ({ src: "", async: true }),
      head: { appendChild: () => null },
    };
    const taintedDoc: SupportWidgetDocument = {
      querySelector: (sel: string) =>
        sel.includes("hello.grexie.com") ? { src: SUPPORT_WIDGET_SCRIPT_SRC } : null,
      createElement: () => ({ src: "", async: true }),
      head: { appendChild: () => null },
    };

    expect(hasSupportWidgetScriptLoaded(cleanDoc)).toBe(false);
    expect(hasSupportWidgetScriptLoaded(taintedDoc)).toBe(true);

    for (const authPath of [
      "/developers",
      "/testnet-maranaia/developers",
      "/mainnet/developers",
      "/api",
      "/testnet-maranaia/api",
      "/oauth/authorize",
    ]) {
      // Public initial load -> auth route MUST force hard reload even on clean DOM
      expect(
        shouldForceAuthRouteReload(authPath, { initialLoadWasAuthRoute: false, doc: cleanDoc })
      ).toBe(true);

      const replaced: string[] = [];
      let stoppedReplay = 0;
      const didReload = enforceAuthRouteIsolation(authPath, {
        initialLoadWasAuthRoute: false,
        doc: cleanDoc,
        location: {
          href: `https://fortscan.grexie.com${authPath}`,
          replace(url: string) {
            replaced.push(url);
          },
        },
        client: {
          init() {},
          set_config() {},
          stopSessionRecording() {
            stoppedReplay += 1;
          },
        },
      });
      expect(didReload).toBe(true);
      expect(stoppedReplay).toBe(1);
      expect(replaced).toEqual([`https://fortscan.grexie.com${authPath}`]);

      // Auth initial load WITH hello.grexie.com script still present MUST also force hard reload
      expect(
        shouldForceAuthRouteReload(authPath, { initialLoadWasAuthRoute: true, doc: taintedDoc })
      ).toBe(true);

      // Clean AUTH_CSP initial load WITHOUT support.js MUST NOT reload-loop
      expect(
        shouldForceAuthRouteReload(authPath, { initialLoadWasAuthRoute: true, doc: cleanDoc })
      ).toBe(false);
      const noReloadReplaced: string[] = [];
      expect(
        enforceAuthRouteIsolation(authPath, {
          initialLoadWasAuthRoute: true,
          doc: cleanDoc,
          location: {
            href: `https://fortscan.grexie.com${authPath}`,
            replace(url: string) {
              noReloadReplaced.push(url);
            },
          },
        })
      ).toBe(false);
      expect(noReloadReplaced).toEqual([]);
    }

    // Public routes never trigger auth reload
    expect(
      shouldForceAuthRouteReload("/testnet-maranaia/blocks", {
        initialLoadWasAuthRoute: false,
        doc: taintedDoc,
      })
    ).toBe(false);
  });
});
