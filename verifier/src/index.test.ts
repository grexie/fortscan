import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildBwrapCommandArgs,
  buildScrubbedForcEnv,
  computeConsensusCodeHash,
  computeReachableFiles,
  createVerifierServer,
  createVerifyHandler,
  DEFAULT_FORC_VERSION,
  extractAndValidateImports,
  extractComponentBytes,
  isSafeRelFile,
  MAX_ARTIFACT_BYTES,
  MAX_DEPLOY_CODE_BYTES_V18,
  parseForcBinMap,
  parseForcVersionOutput,
  readVerifiedOutputFile,
  SANDBOX_RLIMIT_AS_BYTES,
  SANDBOX_RLIMIT_FSIZE_BYTES,
  SANDBOX_RLIMIT_NPROC,
  SANDBOX_TMPFS_BYTES,
  verifyBearerToken,
  type VerifierDeps,
} from "./index.js";

const VALID_ADDR = "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9";
const FAKE_WASM = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0xde, 0xad, 0xbe, 0xef]);

function wrapSolid01(component: Buffer): Buffer {
  const header = Buffer.from(JSON.stringify({ version: 1, name: "test" }), "utf8");
  const headerLen = Buffer.alloc(4);
  headerLen.writeUInt32LE(header.length, 0);
  const compLen = Buffer.alloc(8);
  compLen.writeBigUInt64LE(BigInt(component.length), 0);
  const cwasmLen = Buffer.alloc(8);
  return Buffer.concat([
    Buffer.from("SOLID01\0", "ascii"),
    headerLen,
    header,
    compLen,
    component,
    cwasmLen,
    Buffer.from([0]),
  ]);
}

describe("fortscan-verifier security invariants (FORTSCAN-007, Astra FORTSCAN-002, EXPLORER-002)", () => {
  it("fails closed if VERIFIER_AUTH_TOKEN is unset or shorter than 32 bytes, and checks constant-time bearer auth", () => {
    const dummyDeps = {
      rpc4314: "https://rpc.example",
      rpc4134: "https://rpc.example",
      tablePrefix: "fortscan",
      sourcesBucket: "",
      sourcesPrefix: "sources",
      forcBins: { "v0.8.7": "forc" },
      defaultForcVersion: "v0.8.7",
      maxConcurrentCompiles: 2,
      safePathEnv: "/usr/bin:/bin",
    } satisfies VerifierDeps;

    expect(() => createVerifierServer("", dummyDeps)).toThrow(/VERIFIER_AUTH_TOKEN/);
    expect(() => createVerifierServer("too-short-token", dummyDeps)).toThrow(/VERIFIER_AUTH_TOKEN/);

    const strong = "a".repeat(32);
    expect(verifyBearerToken(`Bearer ${strong}`, strong)).toBe(true);
    expect(verifyBearerToken(`Bearer ${"b".repeat(32)}`, strong)).toBe(false);
    expect(verifyBearerToken(undefined, strong)).toBe(false);
    expect(verifyBearerToken(strong, strong)).toBe(false);
  });

  it("computes consensus SHA3-256 over extracted SOLID01 component bytes matching raw .wasm", () => {
    const expected = crypto.createHash("sha3-256").update(FAKE_WASM).digest("hex");
    const wrapped = wrapSolid01(FAKE_WASM);

    expect(extractComponentBytes(wrapped).equals(FAKE_WASM)).toBe(true);
    expect(computeConsensusCodeHash(FAKE_WASM)).toBe(expected);
    expect(computeConsensusCodeHash(wrapped)).toBe(expected);
    // Explicitly NOT SHA-256
    const wrongSha256 = crypto.createHash("sha256").update(FAKE_WASM).digest("hex");
    expect(computeConsensusCodeHash(FAKE_WASM)).not.toBe(wrongSha256);
  });

  it("enforces Protocol V18 128 KiB (131,072 B) cap across all 7 Block-0 v0.9.5 contracts and rejects > 128 KiB", async () => {
    expect(MAX_DEPLOY_CODE_BYTES_V18).toBe(131_072);
    expect(DEFAULT_FORC_VERSION).toBe("v0.9.5");

    // All 7 Block-0 v0.9.5 contract sizes fit <= 131,072 B, with FortitudeGrantsDAO largest at 129,398 B
    const v095Sizes = [7_165, 43_750, 7_165, 71_971, 35_400, 26_381, 129_398];
    for (const sz of v095Sizes) {
      expect(sz).toBeLessThanOrEqual(MAX_DEPLOY_CODE_BYTES_V18);
    }

    const daoLikeWasm = Buffer.alloc(129_398, 0x42);
    FAKE_WASM.copy(daoLikeWasm, 0, 0, 8);
    const daoHash = computeConsensusCodeHash(daoLikeWasm);

    const makeDeps = (wasmBuf: Buffer): VerifierDeps => ({
      rpc4314: "https://rpc.testnet.example",
      rpc4134: "https://rpc.mainnet.example",
      tablePrefix: "fortscan",
      sourcesBucket: "test-bucket",
      sourcesPrefix: "sources",
      forcBins: { "v0.9.5": "/usr/local/bin/forc-v0.9.5" },
      defaultForcVersion: "v0.9.5",
      maxConcurrentCompiles: 2,
      safePathEnv: "/usr/bin:/bin",
      fetchFn: (async () =>
        new Response(JSON.stringify({ has_code: true, code_hash: computeConsensusCodeHash(wasmBuf) }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as typeof fetch,
      getBinaryDigestFn: async () => ({ version: "v0.9.5", sha256: "e".repeat(64) }),
      getVerifiedSourceFn: async () => undefined,
      execForcFn: async (_bin, args) => {
        const outWasm = args[args.indexOf("-o") + 1];
        const outAbi = args[args.indexOf("--abi") + 1];
        const outLayout = args[args.indexOf("--layout") + 1];
        await fs.writeFile(outWasm, wasmBuf);
        await fs.writeFile(outAbi, JSON.stringify([{ name: "chainId", mutability: "view", inputs: [], outputs: [] }]));
        await fs.writeFile(outLayout, JSON.stringify({ version: "forlica-slots-v1", fields: [] }));
        return { stdout: "", stderr: "" };
      },
      putS3BundleFn: async () => {},
      deleteS3BundleFn: async () => {},
      putVerifiedSourceFn: async () => {},
      updateContractVerifiedFn: async () => ({ deploy_height: 0, interfaces: ["FRC165"] }),
      updateDirectoryVerifiedFn: async () => {},
    });

    const okDao = await createVerifyHandler(makeDeps(daoLikeWasm))({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.9.5",
      entryFile: "FortitudeGrantsDAO.for",
      files: { "FortitudeGrantsDAO.for": "contract FortitudeGrantsDAO {}" },
    });
    expect(okDao.status).toBe(200);
    expect(okDao.payload.verified).toBe(true);
    expect(okDao.payload.code_hash).toBe(daoHash);
    expect(okDao.payload.code_size).toBe(129_398);

    // 131,073 bytes (> 128 KiB) must be rejected 400
    const oversized = Buffer.alloc(MAX_DEPLOY_CODE_BYTES_V18 + 1, 0x42);
    FAKE_WASM.copy(oversized, 0, 0, 8);
    const bad = await createVerifyHandler(makeDeps(oversized))({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.9.5",
      entryFile: "TooBig.for",
      files: { "TooBig.for": "contract TooBig {}" },
    });
    expect(bad.status).toBe(400);
    expect(String(bad.payload.error)).toContain("131072");
  });

  it("scrubs AWS credentials and verifier auth secrets from forc child env", () => {
    const env = buildScrubbedForcEnv("/tmp/out", "/usr/local/bin:/usr/bin:/bin");
    expect(env.AWS_ACCESS_KEY_ID).toBeUndefined();
    expect(env.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(env.AWS_SESSION_TOKEN).toBeUndefined();
    expect(env.VERIFIER_AUTH_TOKEN).toBeUndefined();
    expect(env.PATH).toBe("/usr/local/bin:/usr/bin:/bin");
  });

  it("rejects unsafe paths, non-source extensions (abi.json collision), and import traversal", () => {
    expect(isSafeRelFile("src/Token.for")).toBe(true);
    expect(isSafeRelFile("src/Token.sol")).toBe(true);
    expect(isSafeRelFile("abi.json")).toBe(false);
    expect(isSafeRelFile("out.wasm")).toBe(false);
    expect(isSafeRelFile("../secret.for")).toBe(false);
    expect(isSafeRelFile("/etc/passwd")).toBe(false);

    expect(() =>
      extractAndValidateImports("src/Main.for", 'import "/proc/self/environ";')
    ).toThrow(/Disallowed import/);
    expect(() =>
      extractAndValidateImports("src/Main.for", 'import "../../secret.for";')
    ).toThrow(/Disallowed import/);
    // Multi-line import, alias import, comment-separated, quote-mixed, semicolon-in-string, and code-string bypasses (`FORTSCAN-007`)
    expect(() =>
      extractAndValidateImports("src/Main.for", 'import {\n  Secret\n} from "../secret.for";')
    ).toThrow(/Disallowed import/);
    expect(() =>
      extractAndValidateImports("src/Main.for", 'import "../secret.for" as Secret;')
    ).toThrow(/Disallowed import/);
    expect(() =>
      extractAndValidateImports("src/Main.for", 'contract A { function f() { bytes("import"); } }\nimport "/etc/passwd";')
    ).toThrow(/Disallowed import/);
    expect(() =>
      extractAndValidateImports("src/Main.for", 'import ";/../../etc/passwd";')
    ).toThrow(/Disallowed import/);
    expect(() =>
      extractAndValidateImports("src/Main.for", `import 'a"/../../etc/passwd';`)
    ).toThrow(/Disallowed import/);
    expect(() =>
      extractAndValidateImports("src/Main.for", 'import/**/"../secret.for";')
    ).toThrow(/Disallowed import/);
    // Comments containing fake imports are ignored while real multi-line & aliased local imports resolve;
    // `import/**/Foo;` does not glue tokens into `importFoo`
    const resolvedImports = extractAndValidateImports(
      "src/Main.for",
      `// import "../commented.for";
      /* import "/etc/passwd"; */
      contract X { function g() { bytes("import"); } }
      import {
        Helper
      } from "./Lib.for";
      import/**/"./Util.for" as Util;`
    );
    expect(resolvedImports).toContain("src/Lib.for");
    expect(resolvedImports).toContain("src/Util.for");

    const closure = computeReachableFiles("src/Main.for", {
      "src/Main.for": 'import {\n  Lib\n} from "./Lib.for"; contract Main {}',
      "src/Lib.for": "library Lib {}",
      "src/UnreferencedDecoy.for": "contract Decoy {}",
    });
    expect(Object.keys(closure).sort()).toEqual(["src/Lib.for", "src/Main.for"]);
  });

  it("isolates srcDir from outDir, rejects invalid chainId, drops unreferenced files, and enforces immutability", async () => {
    const expectedHash = computeConsensusCodeHash(FAKE_WASM);
    let capturedBin = "";
    let capturedArgs: string[] = [];
    let capturedEnv: NodeJS.ProcessEnv | undefined;
    let capturedSrcDir = "";
    let capturedOutDir = "";
    let publishedBundle: any = null;
    const s3Store = new Map<string, string>();
    const writeLog: string[] = [];
    const deletedS3Keys: string[] = [];
    const updatedDirs: Array<{ table: string; address: string }> = [];
    const storedHashes = new Map<string, string>();
    const storedItems = new Map<string, Record<string, unknown>>();
    let simulateRaceSkipPrecheck = false;

    const deps: VerifierDeps = {
      rpc4314: "https://rpc.testnet.example",
      rpc4134: "https://rpc.mainnet.example",
      tablePrefix: "fortscan",
      sourcesBucket: "test-bucket",
      sourcesPrefix: "sources",
      forcBins: { "v0.8.7": "/usr/local/bin/forc" },
      defaultForcVersion: "v0.8.7",
      maxConcurrentCompiles: 2,
      safePathEnv: "/usr/bin:/bin",
      fetchFn: (async () =>
        new Response(JSON.stringify({ has_code: true, code_hash: expectedHash }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as typeof fetch,
      getBinaryDigestFn: async () => ({ version: "v0.8.7", sha256: "f".repeat(64) }),
      getVerifiedSourceFn: async (_t, address) => {
        if (simulateRaceSkipPrecheck) return undefined;
        return storedItems.get(address);
      },
      execForcFn: async (bin, args, opts) => {
        capturedBin = bin;
        capturedArgs = args;
        capturedEnv = opts.env;
        capturedSrcDir = opts.cwd;
        const outWasm = args[args.indexOf("-o") + 1];
        const outAbi = args[args.indexOf("--abi") + 1];
        const outLayout = args[args.indexOf("--layout") + 1];
        capturedOutDir = path.dirname(outWasm);
        await fs.writeFile(outWasm, FAKE_WASM);
        await fs.writeFile(outAbi, JSON.stringify([{ name: "name", mutability: "view", inputs: [], outputs: [] }]));
        await fs.writeFile(outLayout, JSON.stringify({ version: "forlica-slots-v1", fields: [] }));
        return { stdout: "", stderr: "" };
      },
      putS3BundleFn: async (_b, key, body) => {
        writeLog.push(key.endsWith("/bundle.json") ? "s3:put:legacy" : "s3:put:unique");
        s3Store.set(key, body);
        publishedBundle = JSON.parse(body);
      },
      deleteS3BundleFn: async (_b, k) => {
        writeLog.push("s3:delete:unique");
        s3Store.delete(k);
        deletedS3Keys.push(k);
      },
      putVerifiedSourceFn: async (_t, item, codeHash) => {
        writeLog.push("ddb:verified_sources");
        const key = String(item.address);
        if (storedHashes.get(key) === codeHash) {
          const e = new Error("ConditionalCheckFailedException");
          e.name = "ConditionalCheckFailedException";
          throw e;
        }
        storedHashes.set(key, codeHash);
        storedItems.set(key, item);
      },
      updateContractVerifiedFn: async () => {
        writeLog.push("ddb:contracts");
        return { deploy_height: 42, interfaces: ["FRC165", "FRC20"], name: "MainToken" };
      },
      updateDirectoryVerifiedFn: async (table, address) => {
        writeLog.push("ddb:directory");
        updatedDirs.push({ table, address });
      },
    };

    const handleVerify = createVerifyHandler(deps);

    // Invalid chainId must return 400 (never silently default to 4314)
    const badChain = await handleVerify({
      chainId: 9999,
      address: VALID_ADDR,
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract Main {}" },
    });
    expect(badChain.status).toBe(400);

    // Genuine reproducible verification succeeds with SHA3-256, writes unique S3 BEFORE DDB, mirrors legacy bundle.json AFTER DDB
    const ok = await handleVerify({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.8.7",
      storageTarget: "slots",
      entryFile: "src/Main.for",
      verifiedBy: "alice-dev",
      files: {
        "src/Main.for": "contract Main {}",
        "src/UnusedDecoy.for": "contract Evil {}",
      },
    });
    expect(ok.status).toBe(200);
    expect(ok.payload.verified).toBe(true);
    expect(ok.payload.verification_level).toBe("reproducible_source_match");
    expect(ok.payload.code_hash).toBe(expectedHash);
    expect(capturedBin).toBe("bwrap");
    expect(capturedArgs).toContain("--unshare-all");
    expect(capturedArgs).toContain("--tmpfs");
    expect(capturedSrcDir).not.toBe(capturedOutDir);
    expect(capturedEnv?.AWS_ACCESS_KEY_ID).toBeUndefined();
    expect(Object.keys(publishedBundle.files)).toEqual(["src/Main.for"]);
    expect(publishedBundle.forc_binary_sha256).toBe("f".repeat(64));
    expect(publishedBundle.verified_by).toBe("alice-dev");
    const winnerKey = String(storedItems.get(VALID_ADDR)?.s3_key);
    const legacyKey = `sources/4314/${VALID_ADDR}/bundle.json`;
    expect(winnerKey).toContain(`bundle-${expectedHash}-`);
    expect(s3Store.has(winnerKey)).toBe(true);
    expect(s3Store.has(legacyKey)).toBe(true);
    expect(writeLog).toEqual([
      "s3:put:unique",
      "ddb:verified_sources",
      "s3:put:legacy",
      "ddb:contracts",
      "ddb:directory",
    ]);
    expect(updatedDirs).toEqual([{ table: "fortscan_4314_directory", address: VALID_ADDR }]);

    // 1. Re-verifying same (chain, address, code_hash) MUST fail 409 immediately via pre-check with ZERO S3 writes/deletes!
    writeLog.length = 0;
    const dupPrecheck = await handleVerify({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.8.7",
      storageTarget: "slots",
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract FakeOverwrite {}" },
    });
    expect(dupPrecheck.status).toBe(409);
    expect(writeLog).toEqual([]);
    expect(s3Store.has(winnerKey)).toBe(true);
    expect(s3Store.has(legacyKey)).toBe(true);

    // 2. Concurrent race losing conditional DDB MUST fail 409 and delete ONLY its own unique staging key — winner's S3 bundles remain 100% intact!
    simulateRaceSkipPrecheck = true;
    writeLog.length = 0;
    const dupRace = await handleVerify({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.8.7",
      storageTarget: "slots",
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract RaceLoser {}" },
    });
    expect(dupRace.status).toBe(409);
    expect(writeLog).toEqual(["s3:put:unique", "ddb:verified_sources", "s3:delete:unique"]);
    expect(deletedS3Keys).toHaveLength(1);
    expect(deletedS3Keys[0]).not.toBe(winnerKey);
    expect(deletedS3Keys[0]).not.toBe(legacyKey);
    expect(s3Store.has(winnerKey)).toBe(true);
    expect(s3Store.has(legacyKey)).toBe(true);
  });

  it("maps each forc version strictly to its own distinct binary without aliasing and fails closed on binary mismatch (EXPLORER-001, R5-2)", async () => {
    expect(DEFAULT_FORC_VERSION).toBe("v0.9.5");

    // Default config maps ONLY the default version (v0.9.5) — NEVER silently aliasing v0.8.3..v0.9.4!
    const defaultMap = parseForcBinMap({});
    expect(defaultMap).toEqual({ "v0.9.5": "forc" });
    expect(defaultMap["v0.8.3"]).toBeUndefined();
    expect(defaultMap["v0.8.4"]).toBeUndefined();
    expect(defaultMap["v0.8.7"]).toBeUndefined();
    expect(defaultMap["v0.8.8"]).toBeUndefined();
    expect(defaultMap["v0.8.9"]).toBeUndefined();
    expect(defaultMap["v0.8.10"]).toBeUndefined();
    expect(defaultMap["v0.8.11"]).toBeUndefined();
    expect(defaultMap["v0.9.0"]).toBeUndefined();
    expect(defaultMap["v0.9.4"]).toBeUndefined();

    // Explicit per-version env vars add distinct binaries cleanly (including v0.9.5 + v0.9.4 + v0.9.0)
    const v095Map = parseForcBinMap({
      DEFAULT_FORC_VERSION: "v0.9.5",
      FORC_BIN: "/usr/local/bin/forc-v0.9.5",
      FORC_BIN_V0_9_4: "/usr/local/bin/forc-v0.9.4",
      FORC_BIN_V0_9_0: "/usr/local/bin/forc-v0.9.0",
    });
    expect(v095Map).toEqual({
      "v0.9.5": "/usr/local/bin/forc-v0.9.5",
      "v0.9.4": "/usr/local/bin/forc-v0.9.4",
      "v0.9.0": "/usr/local/bin/forc-v0.9.0",
    });

    // Explicit per-version env vars add distinct binaries cleanly
    const multiMap = parseForcBinMap({
      DEFAULT_FORC_VERSION: "v0.8.8",
      FORC_BIN: "/usr/local/bin/forc-v0.8.8",
      FORC_BIN_V0_8_7: "/usr/local/bin/forc-v0.8.7",
      FORC_BIN_V0_8_9: "/usr/local/bin/forc-v0.8.9",
    });
    expect(multiMap).toEqual({
      "v0.8.8": "/usr/local/bin/forc-v0.8.8",
      "v0.8.7": "/usr/local/bin/forc-v0.8.7",
      "v0.8.9": "/usr/local/bin/forc-v0.8.9",
    });

    // Aliasing two different versions onto the same binary MUST fail closed!
    expect(() =>
      parseForcBinMap({
        FORC_BIN_MAP: JSON.stringify({
          "v0.8.8": "/usr/local/bin/forc",
          "v0.8.3": "/usr/local/bin/forc",
        }),
      })
    ).toThrow(/cannot alias the same binary/);
    expect(() =>
      parseForcBinMap({
        DEFAULT_FORC_VERSION: "v0.8.8",
        FORC_BIN: "/usr/local/bin/forc",
        FORC_BIN_V0_8_7: "/usr/local/bin/forc",
      })
    ).toThrow(/cannot alias the same binary/);

    expect(parseForcVersionOutput("forc 0.8.8")).toBe("v0.8.8");
    expect(parseForcVersionOutput("forc v0.8.9 (abcdef12 2026-12-30)")).toBe("v0.8.9");
    expect(parseForcVersionOutput("forc 0.8.9-rc.1")).toBe("v0.8.9-rc.1");
    expect(parseForcVersionOutput("forc 0.9.4")).toBe("v0.9.4");
    expect(parseForcVersionOutput("forc 0.9.5")).toBe("v0.9.5");
    expect(parseForcVersionOutput("")).toBe("v0.9.5");

    const expectedHash = computeConsensusCodeHash(FAKE_WASM);
    const deps: VerifierDeps = {
      rpc4314: "https://rpc.testnet.example",
      rpc4134: "https://rpc.mainnet.example",
      tablePrefix: "fortscan",
      sourcesBucket: "",
      sourcesPrefix: "sources",
      forcBins: multiMap,
      defaultForcVersion: DEFAULT_FORC_VERSION,
      maxConcurrentCompiles: 2,
      safePathEnv: "/usr/bin:/bin",
      fetchFn: (async () =>
        new Response(JSON.stringify({ has_code: true, code_hash: expectedHash }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as typeof fetch,
      getBinaryDigestFn: async (bin) => {
        if (bin.endsWith("v0.8.7")) return { version: "v0.8.7", sha256: "7".repeat(64) };
        if (bin.endsWith("v0.8.9")) return { version: "v0.8.9", sha256: "9".repeat(64) };
        return { version: "v0.8.8", sha256: "8".repeat(64) };
      },
      execForcFn: async (_bin, args) => {
        const outWasm = args[args.indexOf("-o") + 1];
        const outAbi = args[args.indexOf("--abi") + 1];
        await fs.writeFile(outWasm, FAKE_WASM);
        await fs.writeFile(outAbi, JSON.stringify([]));
        return { stdout: "", stderr: "" };
      },
    };
    const handleVerify = createVerifyHandler(deps);

    // Unconfigured versions (v0.8.3 / v0.8.4) MUST be rejected with 400 (never aliased!)
    const res83 = await handleVerify({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.8.3",
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract Main {}" },
    });
    expect(res83.status).toBe(400);
    expect(String(res83.payload.error)).toMatch(/Unsupported forcVersion/);

    // Configured distinct v0.8.8 and v0.8.7 binaries succeed and report their exact version & digest
    const res88 = await handleVerify({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.8.8",
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract Main {}" },
    });
    expect(res88.status).toBe(200);
    expect(res88.payload.requested_forc_version).toBe("v0.8.8");
    expect(res88.payload.forc_version).toBe("v0.8.8");
    expect(res88.payload.forc_binary_sha256).toBe("8".repeat(64));

    const res87 = await handleVerify({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.8.7",
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract Main {}" },
    });
    expect(res87.status).toBe(200);
    expect(res87.payload.requested_forc_version).toBe("v0.8.7");
    expect(res87.payload.forc_version).toBe("v0.8.7");
    expect(res87.payload.forc_binary_sha256).toBe("7".repeat(64));

    // Misconfigured binary reporting wrong --version MUST fail closed with 500!
    const badHandler = createVerifyHandler({
      ...deps,
      forcBins: { "v0.8.8": "/usr/local/bin/wrong-forc" },
      getBinaryDigestFn: async () => ({ version: "v0.8.7", sha256: "7".repeat(64) }),
    });
    const resMismatch = await badHandler({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.8.8",
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract Main {}" },
    });
    expect(resMismatch.status).toBe(500);
    expect(String(resMismatch.payload.error)).toMatch(/Refusing aliased compilation/);

    // storageTarget: "legacy" MUST NOT pass --layout to forc build!
    let legacyArgs: string[] = [];
    const legacyHandler = createVerifyHandler({
      ...deps,
      execForcFn: async (_bin, args) => {
        legacyArgs = args;
        const outWasm = args[args.indexOf("-o") + 1];
        const outAbi = args[args.indexOf("--abi") + 1];
        await fs.writeFile(outWasm, FAKE_WASM);
        await fs.writeFile(outAbi, JSON.stringify([]));
        return { stdout: "", stderr: "" };
      },
    });
    const resLegacy = await legacyHandler({
      chainId: 4314,
      address: VALID_ADDR,
      forcVersion: "v0.8.9",
      storageTarget: "legacy",
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract Main {}" },
    });
    expect(resLegacy.status).toBe(200);
    expect(legacyArgs).not.toContain("--layout");
  });

  it("FORTSCAN-003: fails closed on corrupt abi.json, rejects ambiguous dual-target imports, and skips deploy_height=0 directory rows or caller name/symbol", async () => {
    const expectedHash = computeConsensusCodeHash(FAKE_WASM);

    // 1. Ambiguous dual-target import (`src/Lib.for` AND `Lib.for` both present) MUST throw
    expect(() =>
      computeReachableFiles("src/Main.for", {
        "src/Main.for": 'import "Lib.for"; contract Main {}',
        "src/Lib.for": "library RealLib {}",
        "Lib.for": "library DecoyLib {}",
      })
    ).toThrow(/Ambiguous dual-target import/);

    // 2. Corrupt outAbi MUST fail closed with 500 instead of persisting empty [] ABI
    const corruptAbiHandler = createVerifyHandler({
      rpc4314: "https://rpc.testnet.example",
      rpc4134: "https://rpc.mainnet.example",
      tablePrefix: "fortscan",
      sourcesBucket: "",
      sourcesPrefix: "sources",
      forcBins: { "v0.9.0": "/usr/local/bin/forc" },
      defaultForcVersion: "v0.9.0",
      maxConcurrentCompiles: 2,
      safePathEnv: "/usr/bin:/bin",
      fetchFn: (async () =>
        new Response(JSON.stringify({ has_code: true, code_hash: expectedHash }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as typeof fetch,
      getBinaryDigestFn: async () => ({ version: "v0.9.0", sha256: "9".repeat(64) }),
      execForcFn: async (_bin, args) => {
        const outWasm = args[args.indexOf("-o") + 1];
        const outAbi = args[args.indexOf("--abi") + 1];
        await fs.writeFile(outWasm, FAKE_WASM);
        await fs.writeFile(outAbi, "{corrupt json");
        return { stdout: "", stderr: "" };
      },
    });
    const badAbiRes = await corruptAbiHandler({
      chainId: 4314,
      address: VALID_ADDR,
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract Main {}" },
    });
    expect(badAbiRes.status).toBe(500);

    // 3. Zero-height deploy_height MUST NOT insert directory rows, and caller name/symbol must not be persisted
    let dirCalls = 0;
    let passedMeta: unknown = "unset";
    const zeroHeightHandler = createVerifyHandler({
      rpc4314: "https://rpc.testnet.example",
      rpc4134: "https://rpc.mainnet.example",
      tablePrefix: "fortscan",
      sourcesBucket: "",
      sourcesPrefix: "sources",
      forcBins: { "v0.9.0": "/usr/local/bin/forc" },
      defaultForcVersion: "v0.9.0",
      maxConcurrentCompiles: 2,
      safePathEnv: "/usr/bin:/bin",
      fetchFn: (async () =>
        new Response(JSON.stringify({ has_code: true, code_hash: expectedHash }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as typeof fetch,
      getBinaryDigestFn: async () => ({ version: "v0.9.0", sha256: "9".repeat(64) }),
      execForcFn: async (_bin, args) => {
        const outWasm = args[args.indexOf("-o") + 1];
        const outAbi = args[args.indexOf("--abi") + 1];
        await fs.writeFile(outWasm, FAKE_WASM);
        await fs.writeFile(outAbi, "[]");
        return { stdout: "", stderr: "" };
      },
      updateContractVerifiedFn: async (_t, _a, _h, _l, meta) => {
        passedMeta = meta;
        return { deploy_height: 0, interfaces: ["FRC165"] };
      },
      updateDirectoryVerifiedFn: async () => {
        dirCalls++;
      },
    });
    const okZero = await zeroHeightHandler({
      chainId: 4314,
      address: VALID_ADDR,
      name: "SpoofedCallerName",
      symbol: "FAKE",
      entryFile: "src/Main.for",
      files: { "src/Main.for": "contract Main {}" },
    });
    expect(okZero.status).toBe(200);
    expect(dirCalls).toBe(0);
    expect(passedMeta).toBeUndefined();
  });

  it("AWS-010: Terraform, IAM policies, provision-aws.sh, and solid-stack.yml enforce ttl_epoch_s, non-:root trust, scoped s3:DeleteObject, and writable /sources VFS", async () => {
    const deployDir = path.resolve(import.meta.dirname, "../../deploy");
    const tfMain = await fs.readFile(path.join(deployDir, "terraform/main.tf"), "utf8");
    const tfVars = await fs.readFile(path.join(deployDir, "terraform/variables.tf"), "utf8");
    const provSh = await fs.readFile(path.join(deployDir, "provision-aws.sh"), "utf8");
    const stackYml = await fs.readFile(path.join(deployDir, "solid-stack.yml"), "utf8");

    expect(tfVars).toContain('!endswith(trimspace(arn), ":root")');
    expect(tfMain).toContain('attribute_name = "ttl_epoch_s"');
    expect(tfMain).not.toContain('arn:aws:iam::${local.account_id}:root');
    expect(tfMain).toContain('prefix = "sources/deploy-intents/"');
    expect(tfMain).toContain('/sources/4314/*/bundle-*-*.json');
    expect(tfMain).not.toMatch(/Action\s*=\s*\[[^\]]*s3:DeleteObject[^\]]*\][^}]*\/sources\/\*/);

    expect(provSh).toContain("ttl_epoch_s");
    expect(provSh).toContain("sources/deploy-intents/");
    expect(stackYml).toContain("readonly: false");

    for (const iamFile of [
      "iam/fortscan-solid-runtime-policy.json",
      "iam/fortscan-index-worker-policy.json",
      "iam/fortscan-verifier-policy.json",
    ]) {
      const raw = await fs.readFile(path.join(deployDir, iamFile), "utf8");
      expect(raw).not.toContain("013969385921");
      const parsed = JSON.parse(raw) as {
        Statement: Array<{ Action: string[]; Resource: string | string[] }>;
      };
      for (const st of parsed.Statement) {
        if (st.Action.includes("s3:DeleteObject")) {
          const resList = Array.isArray(st.Resource) ? st.Resource : [st.Resource];
          expect(
            resList.every(
              (r) =>
                r.endsWith("/sources/4314/*/bundle-*-*.json") ||
                r.endsWith("/sources/4134/*/bundle-*-*.json")
            )
          ).toBe(true);
        }
      }
    }

    // CAN-001 / CAN-005 / AWS-001 / AWS-004: CloudFormation ECS template hardening & verifier runtime checks
    const cfn = await fs.readFile(path.join(deployDir, "cloudformation-ecs.yaml"), "utf8");
    expect(cfn).not.toContain("VERIFIER_ALLOW_UNSANDBOXED");
    expect(cfn).not.toContain("AssignPublicIp: ENABLED");
    expect(cfn).toContain("AssignPublicIp: DISABLED");
    expect(cfn).toContain("HttpTokens: required");
    expect(cfn).toContain("HttpPutResponseHopLimit: 1");
    expect(cfn).toContain("Encrypted: true");
    expect(cfn).toContain("echo ECS_AWSVPC_BLOCK_IMDS=true >> /etc/ecs/ecs.config");
    expect(cfn).toMatch(/VerifierAuthToken:[\s\S]*?MinLength:\s*32/);
    expect(cfn).toContain("VerifierAlbIngressCidr:");
    expect(cfn).toContain("MinimumHealthyPercent: 50");
    expect(cfn).toContain("/sources/4314/*/bundle-*-*.json");
    expect(cfn).not.toContain("/sources/deploy-intents/*");

    // AWS-001: Residual VERIFIER_ALLOW_UNSANDBOXED escape hatch MUST NOT exist in verifier runtime
    const verifierSrc = await fs.readFile(path.resolve(import.meta.dirname, "index.ts"), "utf8");
    expect(verifierSrc).not.toContain("VERIFIER_ALLOW_UNSANDBOXED");

    // FORTSCAN-006: Dockerfiles MUST use npm ci with committed package-lock.json
    const verifierDockerfile = await fs.readFile(
      path.resolve(import.meta.dirname, "../Dockerfile"),
      "utf8"
    );
    const workerDockerfile = await fs.readFile(
      path.resolve(import.meta.dirname, "../../index-worker/Dockerfile"),
      "utf8"
    );
    expect(verifierDockerfile).toContain("COPY package.json package-lock.json");
    expect(verifierDockerfile).toMatch(/RUN npm ci\b/);
    expect(verifierDockerfile).not.toMatch(/RUN npm install\b/);
    expect(workerDockerfile).toContain("COPY package.json package-lock.json");
    expect(workerDockerfile).toMatch(/RUN npm ci\b/);
    expect(workerDockerfile).not.toMatch(/RUN npm install\b/);
    await expect(
      fs.stat(path.resolve(import.meta.dirname, "../package-lock.json"))
    ).resolves.toBeDefined();
    await expect(
      fs.stat(path.resolve(import.meta.dirname, "../../index-worker/package-lock.json"))
    ).resolves.toBeDefined();
  });

  it("FORTSCAN-002 & AWS-001: blocks outDir symlink escapes, enforces bounded artifact reads, sanitizes JSON errors, and applies bwrap resource limits", async () => {
    // 1. bwrap command includes --tmpfs --size and prlimit / ulimit resource caps
    const prlimitCmd = buildBwrapCommandArgs({
      srcDir: "/tmp/s",
      outDir: "/tmp/o",
      forcBin: "/usr/local/bin/forc",
      forcArgs: ["build", "Main.for"],
      prlimitBin: "/usr/bin/prlimit",
    });
    expect(prlimitCmd).toContain("--unshare-all");
    expect(prlimitCmd).toContain("--size");
    expect(prlimitCmd).toContain(String(SANDBOX_TMPFS_BYTES));
    expect(prlimitCmd).toContain("--tmpfs");
    expect(prlimitCmd).toContain(`/usr/bin/prlimit`);
    expect(prlimitCmd).toContain(`--as=${SANDBOX_RLIMIT_AS_BYTES}`);
    expect(prlimitCmd).toContain(`--fsize=${SANDBOX_RLIMIT_FSIZE_BYTES}`);
    expect(prlimitCmd).toContain(`--nproc=${SANDBOX_RLIMIT_NPROC}`);

    const ulimitCmd = buildBwrapCommandArgs({
      srcDir: "/tmp/s",
      outDir: "/tmp/o",
      forcBin: "/usr/local/bin/forc",
      forcArgs: ["build", "Main.for"],
      prlimitBin: null,
    });
    expect(ulimitCmd).toContain("/bin/sh");
    expect(ulimitCmd.some((a) => a.includes("ulimit -v") && a.includes("ulimit -f"))).toBe(true);

    // 2. readVerifiedOutputFile rejects symlinks (O_NOFOLLOW) and oversized files
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "fortscan-symlink-test-"));
    try {
      const secretPath = path.join(tmpDir, "secret.txt");
      const linkPath = path.join(tmpDir, "abi.json");
      const bigPath = path.join(tmpDir, "big.bin");
      await fs.writeFile(secretPath, "SECRET_SYMLINK_CANARY_999", "utf8");
      await fs.symlink(secretPath, linkPath);
      await fs.writeFile(bigPath, Buffer.alloc(128, 0x41));

      await expect(readVerifiedOutputFile(linkPath)).rejects.toThrow();
      await expect(readVerifiedOutputFile(bigPath, 64)).rejects.toThrow(/exceeds 64 byte limit/);
      expect((await readVerifiedOutputFile(bigPath, 128)).length).toBe(128);
      expect(MAX_ARTIFACT_BYTES).toBe(8 * 1024 * 1024);

      // 3. End-to-end handleVerify: symlink planted as outAbi / outWasm / outLayout / outCircuits MUST fail 500 without leaking secret content!
      const expectedHash = computeConsensusCodeHash(FAKE_WASM);
      for (const target of ["abi", "wasm", "layout", "circuits"] as const) {
        const handler = createVerifyHandler({
          rpc4314: "https://rpc.testnet.example",
          rpc4134: "https://rpc.mainnet.example",
          tablePrefix: "fortscan",
          sourcesBucket: "",
          sourcesPrefix: "sources",
          forcBins: { "v0.9.0": "/usr/local/bin/forc" },
          defaultForcVersion: "v0.9.0",
          maxConcurrentCompiles: 2,
          safePathEnv: "/usr/bin:/bin",
          fetchFn: (async () =>
            new Response(JSON.stringify({ has_code: true, code_hash: expectedHash }), {
              status: 200,
              headers: { "content-type": "application/json" },
            })) as typeof fetch,
          getBinaryDigestFn: async () => ({ version: "v0.9.0", sha256: "9".repeat(64) }),
          execForcFn: async (_bin, args) => {
            const outWasm = args[args.indexOf("-o") + 1];
            const outAbi = args[args.indexOf("--abi") + 1];
            const outLayout = args[args.indexOf("--layout") + 1];
            const outCircuits = args[args.indexOf("--circuits") + 1];
            if (target === "wasm") {
              await fs.symlink(secretPath, outWasm);
            } else {
              await fs.writeFile(outWasm, FAKE_WASM);
            }
            if (target === "abi") {
              await fs.symlink(secretPath, outAbi);
            } else {
              await fs.writeFile(outAbi, "[]");
            }
            if (target === "layout") {
              await fs.symlink(secretPath, outLayout);
            }
            if (target === "circuits") {
              await fs.symlink(secretPath, outCircuits);
            }
            return { stdout: "", stderr: "" };
          },
        });
        const res = await handler({
          chainId: 4314,
          address: VALID_ADDR,
          entryFile: "src/Main.for",
          files: { "src/Main.for": "contract Main {}" },
        });
        expect(res.status, `symlink target ${target} must fail 500`).toBe(500);
        expect(JSON.stringify(res.payload)).not.toContain("SECRET_SYMLINK_CANARY_999");
      }

      // 4. Corrupt JSON in outAbi containing secret text MUST return static sanitized message (never reflecting err.message!)
      const corruptHandler = createVerifyHandler({
        rpc4314: "https://rpc.testnet.example",
        rpc4134: "https://rpc.mainnet.example",
        tablePrefix: "fortscan",
        sourcesBucket: "",
        sourcesPrefix: "sources",
        forcBins: { "v0.9.0": "/usr/local/bin/forc" },
        defaultForcVersion: "v0.9.0",
        maxConcurrentCompiles: 2,
        safePathEnv: "/usr/bin:/bin",
        fetchFn: (async () =>
          new Response(JSON.stringify({ has_code: true, code_hash: expectedHash }), {
            status: 200,
            headers: { "content-type": "application/json" },
          })) as typeof fetch,
        getBinaryDigestFn: async () => ({ version: "v0.9.0", sha256: "9".repeat(64) }),
        execForcFn: async (_bin, args) => {
          const outWasm = args[args.indexOf("-o") + 1];
          const outAbi = args[args.indexOf("--abi") + 1];
          await fs.writeFile(outWasm, FAKE_WASM);
          await fs.writeFile(outAbi, "SECRET_JSON_CANARY_777_NOT_JSON");
          return { stdout: "", stderr: "" };
        },
      });
      const corruptRes = await corruptHandler({
        chainId: 4314,
        address: VALID_ADDR,
        entryFile: "src/Main.for",
        files: { "src/Main.for": "contract Main {}" },
      });
      expect(corruptRes.status).toBe(500);
      expect(JSON.stringify(corruptRes.payload)).not.toContain("SECRET_JSON_CANARY_777");
      expect(String(corruptRes.payload.error)).toBe(
        "Failed to parse compiled ABI output: invalid or unreadable JSON artifact."
      );
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("CAN-008: fortscan-solid-runtime IAM policy JSON, Terraform role policy, and shell scripts stay aligned with live least-privilege permissions", async () => {
    const deployDir = path.resolve(import.meta.dirname, "../../deploy");
    const runtimeJsonRaw = await fs.readFile(
      path.join(deployDir, "iam/fortscan-solid-runtime-policy.json"),
      "utf8"
    );
    const runtimePolicy = JSON.parse(runtimeJsonRaw) as {
      Version: string;
      Statement: Array<{
        Sid: string;
        Effect: string;
        Action: string[];
        Resource: string | string[];
        Condition?: Record<string, Record<string, string[]>>;
      }>;
    };

    // 1. Canonical JSON policy MUST contain exact 4 least-privilege statements and omit s3:DeleteObject / UpdateItem / DeleteItem
    expect(runtimePolicy.Statement.map((s) => s.Sid)).toEqual([
      "FortscanRuntimeReadTables",
      "FortscanRuntimeVerifyWrite",
      "FortscanRuntimeSingleUseTombstones",
      "FortscanRuntimeSourcesS3",
    ]);
    const allRuntimeActions = runtimePolicy.Statement.flatMap((s) => s.Action);
    expect(allRuntimeActions).not.toContain("s3:DeleteObject");
    expect(allRuntimeActions).not.toContain("dynamodb:UpdateItem");
    expect(allRuntimeActions).not.toContain("dynamodb:DeleteItem");
    expect(allRuntimeActions).not.toContain("dynamodb:Scan");
    expect(allRuntimeActions).not.toContain("dynamodb:BatchWriteItem");

    const tombstoneStmt = runtimePolicy.Statement.find(
      (s) => s.Sid === "FortscanRuntimeSingleUseTombstones"
    );
    expect(tombstoneStmt?.Condition?.["ForAllValues:StringLike"]?.["dynamodb:LeadingKeys"]).toEqual([
      "USED_CH#*",
      "USED_STEPUP#*",
      "USED_CODE#*",
    ]);

    // 2. Terraform `aws_iam_role_policy.fortscan_runtime` MUST align statement-for-statement with JSON
    const tfMain = await fs.readFile(path.join(deployDir, "terraform/main.tf"), "utf8");
    const tfRuntimeBlockMatch = tfMain.match(
      /resource "aws_iam_role_policy" "fortscan_runtime" \{[\s\S]*?\n\}\n\nresource "aws_iam_role" "fortscan_index_worker"/
    );
    expect(tfRuntimeBlockMatch).not.toBeNull();
    const tfRuntimeBlock = tfRuntimeBlockMatch![0];

    for (const stmt of runtimePolicy.Statement) {
      expect(tfRuntimeBlock).toContain(`Sid    = "${stmt.Sid}"`);
      for (const action of stmt.Action) {
        expect(tfRuntimeBlock).toContain(`"${action}"`);
      }
    }
    expect(tfRuntimeBlock).toContain('"dynamodb:LeadingKeys"');
    expect(tfRuntimeBlock).toContain('"USED_CH#*"');
    expect(tfRuntimeBlock).toContain('"USED_STEPUP#*"');
    expect(tfRuntimeBlock).toContain('"USED_CODE#*"');
    // Drift guard: none of the removed over-broad statements/actions may exist in fortscan_runtime
    expect(tfRuntimeBlock).not.toContain("DynamoDbApiKeysRead");
    expect(tfRuntimeBlock).not.toContain("DynamoDbScopedWrite");
    expect(tfRuntimeBlock).not.toContain("DynamoDbMetaAtomicConsume");
    expect(tfRuntimeBlock).not.toContain("S3DeployIntentsDelete");
    expect(tfRuntimeBlock).not.toContain("s3:DeleteObject");
    expect(tfRuntimeBlock).not.toContain("dynamodb:UpdateItem");
    expect(tfRuntimeBlock).not.toContain("dynamodb:DeleteItem");

    // 3. Shell provisioning helpers (`bind-solid-aws.sh`, `provision-aws.sh`) MUST emit the same 4 statements
    for (const scriptName of ["bind-solid-aws.sh", "provision-aws.sh"]) {
      const script = await fs.readFile(path.join(deployDir, scriptName), "utf8");
      const policyMatch = script.match(/(?:^|\n)POLICY_JSON=\$\(cat <<EOF\n([\s\S]*?)\nEOF\n\)/);
      expect(policyMatch).not.toBeNull();
      const parsed = JSON.parse(
        policyMatch![1]
          .replace(/\$\{REGION\}/g, "eu-west-1")
          .replace(/\$\{ACCOUNT_ID\}/g, "123456789012")
          .replace(/\$\{PREFIX\}/g, "fortscan")
          .replace(/\$\{BUCKET\}/g, "grexie-fortscan-sources-123456789012-eu-west-1")
      ) as typeof runtimePolicy;

      expect(parsed.Statement.map((s) => s.Sid)).toEqual(
        runtimePolicy.Statement.map((s) => s.Sid)
      );
      expect(parsed.Statement.map((s) => s.Action)).toEqual(
        runtimePolicy.Statement.map((s) => s.Action)
      );
      expect(parsed.Statement.map((s) => s.Condition)).toEqual(
        runtimePolicy.Statement.map((s) => s.Condition)
      );
    }
  });
});
