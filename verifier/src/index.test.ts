import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildScrubbedForcEnv,
  computeConsensusCodeHash,
  computeReachableFiles,
  createVerifierServer,
  createVerifyHandler,
  extractAndValidateImports,
  extractComponentBytes,
  isSafeRelFile,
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
      useBwrap: false,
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
      useBwrap: false,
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
      execForcFn: async (_bin, args, opts) => {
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
});
