/**
 * Fortscan Sandboxed Deterministic Forlica (`forc`) Source Verifier
 *
 * Security Invariants (FORTSCAN-001, FORTSCAN-007, Astra FORTSCAN-002, EXPLORER-002):
 * 1. Fail-closed Bearer authentication (`VERIFIER_AUTH_TOKEN` >= 32 bytes required at startup,
 *    constant-time comparison via SHA-256 + `crypto.timingSafeEqual`).
 * 2. Strict `chainId` validation (4314 or 4134 only), safe relative `.for`/`.sol` paths,
 *    import-directive traversal rejection (`..`, absolute paths, backslashes), and reachable
 *    source-closure filtering (unreferenced decoy files are dropped before publishing).
 * 3. Separate `srcDir` and `outDir` so uploaded files can never collide with compiler outputs
 *    (`out.wasm`, `abi.json`, `layout.json`, `circuits.json`).
 * 4. Scrubbed child environment (zero `AWS_*` / `VERIFIER_AUTH_TOKEN` leakage), optional
 *    Bubblewrap (`bwrap --unshare-all`) isolation, and bounded concurrency semaphore.
 * 5. Consensus `SHA3-256` computed over extracted `.solid` component bytes (matching `fort-vm`
 *    `sha3_256(&component_bytes)` 1-for-1), pinned `forc` version & binary SHA-256 digest,
 *    compiler-derived ABI/layout/L2 circuits, and immutable conditional DynamoDB writes per
 *    `(chain_id, address, code_hash)`.
 */

import http from "node:http";
import fs from "node:fs/promises";
import { constants as fsConstants, createReadStream, existsSync, readFileSync } from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, GetCommand, PutCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { DeleteObjectCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";

const execFileAsync = promisify(execFile);

const SOLID_MAGIC = Buffer.from("SOLID01\0", "ascii");
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);
const MIN_AUTH_TOKEN_BYTES = 32;
const MAX_SOURCE_FILES = 64;
const MAX_TOTAL_SOURCE_BYTES = 1_500_000;
export const MAX_ARTIFACT_BYTES = 8 * 1024 * 1024; // 8 MiB per compiled output file (FORTSCAN-002)
export const MAX_OUTDIR_BYTES = 16 * 1024 * 1024; // 16 MiB total cap across outDir (AWS-001)
const MAX_OUTDIR_ENTRIES = 32;
export const SANDBOX_TMPFS_BYTES = 32 * 1024 * 1024; // 32 MiB bounded /tmp inside bwrap
export const SANDBOX_RLIMIT_AS_BYTES = 1024 * 1024 * 1024; // 1 GiB virtual memory limit
export const SANDBOX_RLIMIT_FSIZE_BYTES = 16 * 1024 * 1024; // 16 MiB max single file write
export const SANDBOX_RLIMIT_NPROC = 32;
export const SANDBOX_RLIMIT_CPU_SECS = 30;
const ALLOWED_SOURCE_EXTS = new Set([".for", ".sol"]);
/** Protocol V18 (`v0.9.5`) consensus contract component deployment ceiling (`128 KiB`). */
export const MAX_DEPLOY_CODE_BYTES_V18 = 131_072;
export const DEFAULT_FORC_VERSION = "v0.9.5";

/**
 * Extracts normalized `vX.Y.Z` compiler version from `forc --version` stdout
 * (e.g. `"forc 0.8.8 (abc1234 2026-12-30)"` -> `"v0.8.8"`, `"forc v0.8.9"` -> `"v0.8.9"`).
 */
export function parseForcVersionOutput(stdout: string, fallback = DEFAULT_FORC_VERSION): string {
  const m = String(stdout || "").trim().match(/v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
  return m ? `v${m[1]}` : fallback;
}

export interface VerifyRequest {
  chainId?: number;
  chain_id?: number;
  address?: string;
  forcVersion?: string;
  forc_version?: string;
  storageTarget?: "slots" | "legacy";
  storage_target?: "slots" | "legacy";
  entryFile?: string;
  entry_file?: string;
  verifiedBy?: string;
  verified_by?: string;
  name?: string;
  symbol?: string;
  files?: Record<string, string>;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
}

export interface VerifierDeps {
  rpc4314: string;
  rpc4134: string;
  rpcApiKey?: string;
  tablePrefix: string;
  sourcesBucket: string;
  sourcesPrefix: string;
  forcBins: Record<string, string>;
  defaultForcVersion: string;
  maxConcurrentCompiles: number;
  safePathEnv: string;
  /** Optional override for prlimit binary path (defaults to `/usr/bin/prlimit` when present, else `ulimit` shell wrapper). */
  prlimitBin?: string | null;
  fetchFn?: typeof fetch;
  execForcFn?: (
    bin: string,
    args: string[],
    opts: { cwd: string; env: NodeJS.ProcessEnv; timeout: number; maxBuffer: number }
  ) => Promise<ExecResult>;
  getBinaryDigestFn?: (bin: string) => Promise<{ version: string; sha256: string }>;
  getVerifiedSourceFn?: (tableName: string, address: string) => Promise<Record<string, unknown> | undefined>;
  putS3BundleFn?: (bucket: string, key: string, body: string) => Promise<void>;
  deleteS3BundleFn?: (bucket: string, key: string) => Promise<void>;
  putVerifiedSourceFn?: (tableName: string, item: Record<string, unknown>, codeHash: string) => Promise<void>;
  updateContractVerifiedFn?: (
    tableName: string,
    address: string,
    codeHash: string,
    level: string,
    meta?: { name?: string; symbol?: string }
  ) => Promise<{ deploy_height?: number; interfaces?: string[]; name?: string; symbol?: string } | void>;
  updateDirectoryVerifiedFn?: (
    tableName: string,
    address: string,
    meta: { deploy_height: number; interfaces: string[]; code_hash?: string; name?: string; symbol?: string }
  ) => Promise<void>;
}

export function isValidAuthTokenConfig(token: string): boolean {
  return typeof token === "string" && Buffer.byteLength(token, "utf8") >= MIN_AUTH_TOKEN_BYTES;
}

export function verifyBearerToken(authHeader: string | undefined, expectedToken: string): boolean {
  if (!isValidAuthTokenConfig(expectedToken)) return false;
  if (!authHeader || !authHeader.startsWith("Bearer ")) return false;
  const presented = authHeader.slice("Bearer ".length);
  if (!presented) return false;
  const hPresented = crypto.createHash("sha256").update(presented, "utf8").digest();
  const hExpected = crypto.createHash("sha256").update(expectedToken, "utf8").digest();
  return crypto.timingSafeEqual(hPresented, hExpected);
}

export function isSafeRelFile(p: string): boolean {
  if (!p || p.startsWith("/") || p.startsWith(".") || p.includes("..") || p.includes("\\") || p.includes("\0")) {
    return false;
  }
  if (!/^[a-zA-Z0-9._/-]{1,128}$/.test(p)) return false;
  const segs = p.split("/");
  if (segs.some((s) => s === "" || s === "." || s === "..")) return false;
  const ext = path.extname(p).toLowerCase();
  return ALLOWED_SOURCE_EXTS.has(ext);
}

type LexToken =
  | { kind: "ident"; value: string }
  | { kind: "string"; value: string }
  | { kind: "punct"; value: string };

/**
 * Stateful character-by-character lexer for Forlica/Solidity source files (`FORTSCAN-007`):
 * - Emits whitespace token boundaries for `//` line comments and `/* ... *\/` block comments
 *   (so `import/**\/Foo` is NEVER glued into `importFoo`).
 * - Properly lexes escape-aware single- and double-quoted string literals so `"import"` inside
 *   code, `";/../../etc/passwd"`, and `'a"/../../etc/passwd'` NEVER desync parsing.
 */
function lexSourceTokens(filePath: string, source: string): LexToken[] {
  const tokens: LexToken[] = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n" || ch === "\f" || ch === "\v") {
      i++;
      continue;
    }
    // Line comment `// ...`
    if (ch === "/" && i + 1 < n && source[i + 1] === "/") {
      i += 2;
      while (i < n && source[i] !== "\n") i++;
      continue;
    }
    // Block comment `/* ... */` -> acts as whitespace token separator
    if (ch === "/" && i + 1 < n && source[i + 1] === "*") {
      i += 2;
      let closed = false;
      while (i < n) {
        if (source[i] === "*" && i + 1 < n && source[i + 1] === "/") {
          i += 2;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        throw new Error(`Unterminated block comment in ${filePath}`);
      }
      continue;
    }
    // Escape-aware quote-matched string literal (`"..."` or `'...'`)
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      let val = "";
      let closed = false;
      while (i < n) {
        const c = source[i];
        if (c === "\\") {
          if (i + 1 >= n) {
            throw new Error(`Unterminated escape in string literal in ${filePath}`);
          }
          // Preserve raw escaped char so `\\` / `\/` / `\0` are still caught by path validation
          val += "\\" + source[i + 1];
          i += 2;
          continue;
        }
        if (c === quote) {
          i++;
          closed = true;
          break;
        }
        val += c;
        i++;
      }
      if (!closed) {
        throw new Error(`Unterminated string literal in ${filePath}`);
      }
      tokens.push({ kind: "string", value: val });
      continue;
    }
    // Identifier `[A-Za-z_$][A-Za-z0-9_$]*`
    if (/[A-Za-z_$]/.test(ch)) {
      let start = i;
      i++;
      while (i < n && /[A-Za-z0-9_$]/.test(source[i])) i++;
      tokens.push({ kind: "ident", value: source.slice(start, i) });
      continue;
    }
    // Punctuation / operator byte
    tokens.push({ kind: "punct", value: ch });
    i++;
  }
  return tokens;
}

interface ParsedImportTarget {
  rawTarget: string;
  primary: string;
  fallback?: string;
}

function extractImportTargets(filePath: string, source: string): ParsedImportTarget[] {
  const imports: ParsedImportTarget[] = [];
  const tokens = lexSourceTokens(filePath, source);

  for (let idx = 0; idx < tokens.length; idx++) {
    const tok = tokens[idx];
    if (tok.kind !== "ident" || tok.value !== "import") continue;
    // Skip member access like `obj.import(...)`
    if (idx > 0 && tokens[idx - 1].kind === "punct" && tokens[idx - 1].value === ".") {
      continue;
    }

    // Collect every string literal token inside this `import ... ;` statement
    let foundSemicolon = false;
    let foundString = false;
    let j = idx + 1;
    for (; j < tokens.length; j++) {
      const t = tokens[j];
      if (t.kind === "punct" && t.value === ";") {
        foundSemicolon = true;
        break;
      }
      if (t.kind === "string") {
        foundString = true;
        const rawTarget = t.value.trim();
        if (
          !rawTarget ||
          rawTarget.includes("\n") ||
          rawTarget.includes("\r") ||
          rawTarget.startsWith("/") ||
          rawTarget.includes("..") ||
          rawTarget.includes("\\") ||
          rawTarget.includes("\0") ||
          rawTarget.includes("://") ||
          rawTarget.includes(";") ||
          /^[a-zA-Z]:/.test(rawTarget)
        ) {
          throw new Error(`Disallowed import path "${rawTarget}" in ${filePath}`);
        }
        const baseDir = path.posix.dirname(filePath);
        const primary = path.posix.normalize(
          baseDir === "." ? rawTarget : path.posix.join(baseDir, rawTarget)
        );
        if (primary.startsWith("..") || path.posix.isAbsolute(primary)) {
          throw new Error(`Import path "${rawTarget}" escapes project root in ${filePath}`);
        }
        const fallback =
          !rawTarget.startsWith("./") && baseDir !== "."
            ? path.posix.normalize(rawTarget)
            : undefined;
        imports.push({ rawTarget, primary, fallback });
      }
    }
    if (!foundSemicolon && foundString) {
      throw new Error(`Unterminated import statement in ${filePath}`);
    }
    idx = j;
  }
  return imports;
}

/**
 * Extracts and validates ALL local `import` targets using a stateful lexer (`FORTSCAN-007`),
 * returning `forc`'s canonical single-target resolved path per import (`FORTSCAN-003`).
 */
export function extractAndValidateImports(filePath: string, source: string): string[] {
  return extractImportTargets(filePath, source).map((t) => t.primary);
}

/**
 * Walks reachable imports from `entryFile` using `forc`'s exact single-target resolution
 * (relative to importing file's directory first, else root fallback; rejects ambiguous
 * dual-target imports where both exist) so uncompiled decoy files are never published (`FORTSCAN-003`).
 */
export function computeReachableFiles(
  entryFile: string,
  files: Record<string, string>
): Record<string, string> {
  const reachable: Record<string, string> = {};
  const queue: string[] = [entryFile];
  const visited = new Set<string>();

  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (visited.has(cur)) continue;
    const src = files[cur];
    if (src === undefined) continue;
    visited.add(cur);
    reachable[cur] = src;

    const specs = extractImportTargets(cur, src);
    for (const spec of specs) {
      const hasPrimary = files[spec.primary] !== undefined;
      const hasFallback =
        spec.fallback !== undefined &&
        spec.fallback !== spec.primary &&
        files[spec.fallback] !== undefined;
      if (hasPrimary && hasFallback) {
        throw new Error(
          `Ambiguous dual-target import "${spec.rawTarget}" in ${cur}: both "${spec.primary}" and "${spec.fallback}" exist`
        );
      }
      const resolved = hasPrimary ? spec.primary : hasFallback ? spec.fallback! : spec.primary;
      if (files[resolved] !== undefined && !visited.has(resolved)) {
        queue.push(resolved);
      }
    }
  }
  return reachable;
}

/**
 * Unwraps a `SOLID01\0` envelope (`magic(8) + header_len(u32le) + header_json + comp_len(u64le) + comp_bytes`)
 * matching `fort-vm::prepare_contract` so consensus `code_hash` is ALWAYS computed over
 * the exact WASI Preview 2 component bytes.
 */
export function extractComponentBytes(raw: Buffer): Buffer {
  if (raw.length >= 20 && raw.subarray(0, 8).equals(SOLID_MAGIC)) {
    const headerLen = raw.readUInt32LE(8);
    const compLenOff = 12 + headerLen;
    if (compLenOff + 8 > raw.length) {
      throw new Error("Truncated SOLID01 envelope header");
    }
    const compLenBig = raw.readBigUInt64LE(compLenOff);
    const compStart = compLenOff + 8;
    const compEndBig = BigInt(compStart) + compLenBig;
    if (compLenBig === 0n || compEndBig > BigInt(raw.length)) {
      throw new Error("Truncated SOLID01 component payload");
    }
    const comp = raw.subarray(compStart, Number(compEndBig));
    if (comp.length < 8 || !comp.subarray(0, 4).equals(WASM_MAGIC)) {
      throw new Error("SOLID01 payload is not valid WebAssembly bytecode");
    }
    return comp;
  }
  if (raw.length < 8 || !raw.subarray(0, 4).equals(WASM_MAGIC)) {
    throw new Error("Compiled artifact is neither a .solid envelope nor valid WebAssembly (.wasm)");
  }
  return raw;
}

/**
 * Computes consensus `SHA3-256(component_bytes)` matching `crates/fort-vm/src/lib.rs::prepare_contract`.
 */
export function computeConsensusCodeHash(raw: Buffer): string {
  const component = extractComponentBytes(raw);
  return crypto.createHash("sha3-256").update(component).digest("hex");
}

/**
 * Builds a minimal scrubbed environment for `forc` subprocesses with zero AWS / auth secrets.
 */
export function buildScrubbedForcEnv(outDir: string, safePathEnv: string): NodeJS.ProcessEnv {
  return {
    PATH: safePathEnv,
    HOME: outDir,
    TMPDIR: "/tmp",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    RAYON_NUM_THREADS: "1",
    TOKIO_WORKER_THREADS: "1",
  };
}

/**
 * Builds Bubblewrap (`bwrap --unshare-all`) arguments with bounded `/tmp` tmpfs and resource
 * limits (`prlimit --as --fsize --nproc=32 --cpu` when available, falling back to POSIX `ulimit`
 * inside `/bin/sh`) so compiler execution is unconditionally sandboxed (`AWS-001`).
 */
export function buildBwrapCommandArgs(opts: {
  srcDir?: string;
  outDir?: string;
  forcBin: string;
  forcArgs: string[];
  prlimitBin?: string | null;
}): string[] {
  const bwrapArgs: string[] = [
    "--unshare-all",
    "--die-with-parent",
    "--new-session",
    "--ro-bind",
    "/usr",
    "/usr",
    "--ro-bind",
    "/lib",
    "/lib",
    "--ro-bind-try",
    "/lib64",
    "/lib64",
    "--ro-bind-try",
    "/bin",
    "/bin",
    "--size",
    String(SANDBOX_TMPFS_BYTES),
    "--tmpfs",
    "/tmp",
  ];
  if (opts.srcDir) {
    bwrapArgs.push("--ro-bind", opts.srcDir, opts.srcDir);
  }
  if (opts.outDir) {
    bwrapArgs.push("--bind", opts.outDir, opts.outDir);
  }
  bwrapArgs.push("--");

  const resolvedPrlimit =
    opts.prlimitBin !== undefined
      ? opts.prlimitBin
      : existsSync("/usr/bin/prlimit")
        ? "/usr/bin/prlimit"
        : null;

  if (resolvedPrlimit) {
    bwrapArgs.push(
      resolvedPrlimit,
      `--as=${SANDBOX_RLIMIT_AS_BYTES}`,
      `--fsize=${SANDBOX_RLIMIT_FSIZE_BYTES}`,
      `--nproc=${SANDBOX_RLIMIT_NPROC}`,
      `--cpu=${SANDBOX_RLIMIT_CPU_SECS}`,
      "--",
      opts.forcBin,
      ...opts.forcArgs
    );
  } else {
    const asKb = Math.floor(SANDBOX_RLIMIT_AS_BYTES / 1024);
    const fsizeBlocks = Math.floor(SANDBOX_RLIMIT_FSIZE_BYTES / 512);
    const ulimitScript =
      `ulimit -v ${asKb} 2>/dev/null || true; ` +
      `ulimit -f ${fsizeBlocks} 2>/dev/null || true; ` +
      `ulimit -u ${SANDBOX_RLIMIT_NPROC} 2>/dev/null || ulimit -p ${SANDBOX_RLIMIT_NPROC} 2>/dev/null || true; ` +
      `ulimit -t ${SANDBOX_RLIMIT_CPU_SECS} 2>/dev/null || true; ` +
      `exec "$@"`;
    bwrapArgs.push("/bin/sh", "-c", ulimitScript, "_", opts.forcBin, ...opts.forcArgs);
  }

  return bwrapArgs;
}

/**
 * Opens an artifact in `outDir` atomically with `O_RDONLY | O_NOFOLLOW` (blocking symlink escapes),
 * verifies `fh.stat()` is a regular file within `maxBytes`, and reads bounded bytes directly from
 * the verified file descriptor (`FORTSCAN-002`).
 */
export async function readVerifiedOutputFile(
  filePath: string,
  maxBytes = MAX_ARTIFACT_BYTES
): Promise<Buffer> {
  const fh = await fs.open(filePath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const st = await fh.stat();
    if (!st.isFile()) {
      throw new Error("Compiled output artifact is not a regular file");
    }
    if (st.size > maxBytes) {
      throw new Error(`Compiled output artifact exceeds ${maxBytes} byte limit`);
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const chunkSize = Math.min(64 * 1024, maxBytes + 1);
    while (true) {
      const remaining = maxBytes + 1 - total;
      const buf = Buffer.allocUnsafe(Math.min(chunkSize, remaining));
      const { bytesRead } = await fh.read(buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(`Compiled output artifact exceeds ${maxBytes} byte limit`);
      }
      chunks.push(buf.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, total);
  } finally {
    await fh.close();
  }
}

/**
 * Audits `outDir` after compilation using `lstat` (never following symlinks) to enforce bounded
 * entry count, total disk footprint, and reject any symlink planted in `outDir` (`FORTSCAN-002`, `AWS-001`).
 */
export async function validateOutDirBounds(
  outDir: string,
  maxTotalBytes = MAX_OUTDIR_BYTES,
  maxEntries = MAX_OUTDIR_ENTRIES
): Promise<void> {
  const entries = await fs.readdir(outDir);
  if (entries.length > maxEntries) {
    throw new Error("Compiler output directory exceeded entry limit");
  }
  let totalBytes = 0;
  for (const name of entries) {
    const full = path.join(outDir, name);
    const st = await fs.lstat(full);
    if (st.isSymbolicLink()) {
      throw new Error("Symlink detected in compiler output directory");
    }
    if (st.isFile()) {
      totalBytes += st.size;
      if (totalBytes > maxTotalBytes) {
        throw new Error("Compiler output directory exceeded total size limit");
      }
    }
  }
}

class Semaphore {
  private active = 0;
  constructor(private readonly max: number) {}

  tryAcquire(): boolean {
    if (this.active >= this.max) return false;
    this.active++;
    return true;
  }

  release(): void {
    this.active = Math.max(0, this.active - 1);
  }
}

async function defaultGetBinaryDigest(bin: string): Promise<{ version: string; sha256: string }> {
  let resolvedPath = bin;
  if (!path.isAbsolute(bin)) {
    const { stdout } = await execFileAsync("which", [bin], { timeout: 5_000 });
    resolvedPath = stdout.trim();
  }
  const sha256 = await new Promise<string>((resolve, reject) => {
    const h = crypto.createHash("sha256");
    const rs = createReadStream(resolvedPath);
    rs.on("data", (d) => h.update(d));
    rs.on("end", () => resolve(h.digest("hex")));
    rs.on("error", reject);
  });
  const { stdout } = await execFileAsync(resolvedPath, ["--version"], {
    timeout: 5_000,
    env: { PATH: "/usr/local/bin:/usr/bin:/bin", LANG: "C.UTF-8" },
  });
  const version = parseForcVersionOutput(stdout, DEFAULT_FORC_VERSION);
  return { version, sha256 };
}

export function createVerifyHandler(deps: VerifierDeps) {
  const sem = new Semaphore(Math.max(1, deps.maxConcurrentCompiles));
  const binaryCache = new Map<string, { version: string; sha256: string }>();
  const fetchFn = deps.fetchFn || fetch;

  async function resolveCompilerIdentity(bin: string): Promise<{ version: string; sha256: string }> {
    const cached = binaryCache.get(bin);
    if (cached) return cached;
    const fn = deps.getBinaryDigestFn || defaultGetBinaryDigest;
    const id = await fn(bin);
    binaryCache.set(bin, id);
    return id;
  }

  return async function handleVerify(
    body: VerifyRequest
  ): Promise<{ status: number; payload: Record<string, unknown> }> {
    const rawChainId = body.chainId ?? body.chain_id;
    if (rawChainId !== 4314 && rawChainId !== 4134) {
      return {
        status: 400,
        payload: { verified: false, error: "Invalid or unsupported chainId (must be 4314 or 4134)" },
      };
    }
    const chainId = rawChainId;

    const addr = String(body.address || "").trim().toLowerCase();
    if (!/^fort1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{50,80}$/.test(addr)) {
      return { status: 400, payload: { verified: false, error: "Invalid fort1... address" } };
    }

    const storageTargetRaw = body.storageTarget ?? body.storage_target ?? "slots";
    if (storageTargetRaw !== "slots" && storageTargetRaw !== "legacy") {
      return { status: 400, payload: { verified: false, error: "storageTarget must be 'slots' or 'legacy'" } };
    }
    const storageTarget = storageTargetRaw;

    const requestedVersion = String(
      body.forcVersion ?? body.forc_version ?? deps.defaultForcVersion
    ).trim();
    const forcBin = deps.forcBins[requestedVersion];
    if (!forcBin) {
      return {
        status: 400,
        payload: {
          verified: false,
          error: `Unsupported forcVersion "${requestedVersion}". Supported: ${Object.keys(deps.forcBins).join(", ")}`,
        },
      };
    }

    const entryFile = String(body.entryFile ?? body.entry_file ?? "")
      .trim()
      .replace(/^\.\//, "");
    if (!isSafeRelFile(entryFile) || !body.files || typeof body.files !== "object" || Array.isArray(body.files)) {
      return { status: 400, payload: { verified: false, error: "Invalid entryFile or source map" } };
    }

    const rawEntries = Object.entries(body.files);
    if (rawEntries.length === 0 || rawEntries.length > MAX_SOURCE_FILES) {
      return {
        status: 400,
        payload: { verified: false, error: `Expected 1..${MAX_SOURCE_FILES} source files` },
      };
    }

    const cleanFiles: Record<string, string> = {};
    let totalBytes = 0;
    for (const [rawRel, content] of rawEntries) {
      if (typeof content !== "string") {
        return { status: 400, payload: { verified: false, error: `File ${rawRel} content must be a UTF-8 string` } };
      }
      const rel = rawRel.trim().replace(/^\.\//, "");
      if (!isSafeRelFile(rel)) {
        return { status: 400, payload: { verified: false, error: `Unsafe or disallowed file path: ${rawRel}` } };
      }
      totalBytes += Buffer.byteLength(content, "utf8");
      if (totalBytes > MAX_TOTAL_SOURCE_BYTES) {
        return { status: 413, payload: { verified: false, error: "Combined source files exceed 1.5 MiB limit" } };
      }
      cleanFiles[rel] = content;
    }

    if (cleanFiles[entryFile] === undefined) {
      return {
        status: 400,
        payload: { verified: false, error: `entryFile "${entryFile}" not present in files` },
      };
    }

    let reachableFiles: Record<string, string>;
    try {
      // Validate ALL files for import traversal, then restrict published/compiled set to reachable closure
      for (const [rel, src] of Object.entries(cleanFiles)) {
        extractAndValidateImports(rel, src);
      }
      reachableFiles = computeReachableFiles(entryFile, cleanFiles);
    } catch (err: any) {
      return {
        status: 400,
        payload: { verified: false, error: err?.message || "Invalid import directive" },
      };
    }

    // 1. Fetch on-chain code_hash
    const rpcBase = chainId === 4134 ? deps.rpc4134 : deps.rpc4314;
    const rpcHeaders: Record<string, string> = { accept: "application/json" };
    if (deps.rpcApiKey) rpcHeaders["x-api-key"] = deps.rpcApiKey;
    const codeResp = await fetchFn(`${rpcBase}/code/${encodeURIComponent(addr)}`, {
      headers: rpcHeaders,
    });
    if (!codeResp.ok) {
      return {
        status: 502,
        payload: { verified: false, error: `Failed to fetch on-chain code_hash (HTTP ${codeResp.status})` },
      };
    }
    const codeJson = (await codeResp.json()) as { has_code?: boolean; code_hash?: string; code_size?: number };
    if (!codeJson.has_code || !codeJson.code_hash) {
      return { status: 404, payload: { verified: false, error: "No contract bytecode found at address" } };
    }
    const onchainHash = codeJson.code_hash.replace(/^0x/i, "").toLowerCase();
    const vsTable = `${deps.tablePrefix}_${chainId}_verified_sources`;

    // Pre-check DynamoDB `verified_sources` BEFORE compiling or writing S3 so duplicate requests
    // return 409 immediately and NEVER touch an already-verified contract's S3 object (`FORTSCAN-001`)!
    if (deps.getVerifiedSourceFn) {
      const existingVs = await deps.getVerifiedSourceFn(vsTable, addr).catch(() => undefined);
      const existingHash = String(existingVs?.code_hash || existingVs?.code_sha256 || "")
        .replace(/^0x/i, "")
        .toLowerCase();
      if (existingHash && existingHash === onchainHash) {
        return {
          status: 409,
          payload: {
            verified: false,
            address: addr,
            code_hash: onchainHash,
            error: "Contract is already verified for this on-chain code_hash (verified source bundles are immutable).",
          },
        };
      }
    }

    if (!sem.tryAcquire()) {
      return {
        status: 429,
        payload: {
          verified: false,
          error: "Verifier concurrency limit reached; retry shortly.",
        },
      };
    }

    // 2. Compile deterministically in isolated workspace with SEPARATE srcDir & outDir
    const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "fortscan-verify-"));
    const srcDir = path.join(tmpRoot, "src");
    const outDir = path.join(tmpRoot, "out");
    try {
      await fs.mkdir(srcDir, { recursive: true, mode: 0o700 });
      await fs.mkdir(outDir, { recursive: true, mode: 0o700 });

      const resolvedSrcRoot = path.resolve(srcDir);
      for (const [rel, content] of Object.entries(reachableFiles)) {
        const abs = path.resolve(srcDir, rel);
        if (!abs.startsWith(resolvedSrcRoot + path.sep)) {
          return { status: 400, payload: { verified: false, error: `Path escape rejected: ${rel}` } };
        }
        await fs.mkdir(path.dirname(abs), { recursive: true });
        await fs.writeFile(abs, content, "utf8");
      }

      const outWasm = path.join(outDir, "out.wasm");
      const outLayout = path.join(outDir, "layout.json");
      const outAbi = path.join(outDir, "abi.json");
      const outCircuits = path.join(outDir, "circuits.json");

      const forcArgs = [
        "build",
        path.join(srcDir, entryFile),
        "--storage",
        storageTarget,
        ...(storageTarget === "slots" ? ["--layout", outLayout] : []),
        "--abi",
        outAbi,
        "--circuits",
        outCircuits,
        "-o",
        outWasm,
      ];

      const scrubbedEnv = buildScrubbedForcEnv(outDir, deps.safePathEnv);
      const execFn =
        deps.execForcFn ||
        (async (bin, args, opts) => {
          const res = await execFileAsync(bin, args, opts);
          return { stdout: String(res.stdout ?? ""), stderr: String(res.stderr ?? "") };
        });

      const compilerId = await resolveCompilerIdentity(forcBin);
      if (compilerId.version !== requestedVersion) {
        return {
          status: 500,
          payload: {
            verified: false,
            requested_forc_version: requestedVersion,
            forc_version: compilerId.version,
            forc_binary_sha256: compilerId.sha256,
            error: `Verifier compiler mismatch: configured binary for "${requestedVersion}" reports "${compilerId.version}". Refusing aliased compilation.`,
          },
        };
      }

      try {
        const bwrapArgs = buildBwrapCommandArgs({
          srcDir,
          outDir,
          forcBin,
          forcArgs,
          prlimitBin: deps.prlimitBin,
        });
        await execFn("bwrap", bwrapArgs, {
          cwd: srcDir,
          env: scrubbedEnv,
          timeout: 30_000,
          maxBuffer: 4 * 1024 * 1024,
        });
      } catch (err: any) {
        return {
          status: 400,
          payload: {
            verified: false,
            error: `forc compilation failed: ${String(err?.stderr || err?.message || "unknown error").slice(0, 600)}`,
          },
        };
      }

      try {
        await validateOutDirBounds(outDir);
      } catch {
        return {
          status: 500,
          payload: {
            verified: false,
            error: "Compiler output directory failed safety validation (unexpected symlink or size limit exceeded).",
          },
        };
      }

      let compiledBytes: Buffer;
      try {
        compiledBytes = await readVerifiedOutputFile(outWasm);
      } catch {
        return {
          status: 500,
          payload: {
            verified: false,
            error: "Failed to read compiled bytecode artifact (must be a regular file within size limit).",
          },
        };
      }
      const componentBytes = extractComponentBytes(compiledBytes);
      if (componentBytes.length > MAX_DEPLOY_CODE_BYTES_V18) {
        return {
          status: 400,
          payload: {
            verified: false,
            code_size: componentBytes.length,
            error: `Compiled component bytecode (${componentBytes.length} bytes) exceeds Protocol V18 128 KiB (${MAX_DEPLOY_CODE_BYTES_V18} bytes) cap.`,
          },
        };
      }
      const compiledHash = crypto.createHash("sha3-256").update(componentBytes).digest("hex");

      if (compiledHash !== onchainHash) {
        return {
          status: 409,
          payload: {
            verified: false,
            address: addr,
            code_hash: compiledHash,
            code_sha256: compiledHash,
            onchain_code_hash: onchainHash,
            forc_version: compilerId.version,
            forc_binary_sha256: compilerId.sha256,
            error: "Bytecode SHA3-256 mismatch against on-chain code_hash. Check forc version and --storage flag.",
          },
        };
      }

      let abi: unknown;
      try {
        const rawAbi = (await readVerifiedOutputFile(outAbi)).toString("utf8");
        abi = JSON.parse(rawAbi);
        if (!abi || typeof abi !== "object") {
          throw new Error("invalid");
        }
      } catch {
        // FORTSCAN-002: NEVER reflect raw JSON.parse error messages (prevents file-content info-leak oracle)
        return {
          status: 500,
          payload: {
            verified: false,
            error: "Failed to parse compiled ABI output: invalid or unreadable JSON artifact.",
          },
        };
      }

      let layout: unknown = undefined;
      if (storageTarget === "slots") {
        try {
          const rawLayout = (await readVerifiedOutputFile(outLayout)).toString("utf8");
          layout = JSON.parse(rawLayout);
        } catch (err: any) {
          if (err?.code !== "ENOENT") {
            return {
              status: 500,
              payload: {
                verified: false,
                error: "Failed to read compiled layout output: invalid or unreadable JSON artifact.",
              },
            };
          }
        }
      }

      let l2Circuits: unknown = undefined;
      try {
        const rawCircuits = (await readVerifiedOutputFile(outCircuits)).toString("utf8");
        l2Circuits = JSON.parse(rawCircuits);
      } catch (err: any) {
        if (err?.code !== "ENOENT") {
          return {
            status: 500,
            payload: {
              verified: false,
              error: "Failed to read compiled circuits output: invalid or unreadable JSON artifact.",
            },
          };
        }
      }
      const verifiedAt = new Date().toISOString();
      const rawVerifiedBy = String(body.verifiedBy ?? body.verified_by ?? "").trim().slice(0, 64);
      const verifiedBy = rawVerifiedBy || undefined;

      // Write to a per-attempt unique content-addressed S3 key BEFORE conditional DynamoDB PutItem
      // so: (a) transient S3 errors never permanently lock 409, AND (b) a 409 loser ONLY cleans up
      // its own unreferenced unique staging key — NEVER overwriting or wiping an existing verified
      // bundle (`FORTSCAN-001`)! After winning conditional DDB, also mirror to legacy `bundle.json`.
      const attemptId = crypto.randomBytes(8).toString("hex");
      const uniqueKey = `${deps.sourcesPrefix}/${chainId}/${addr}/bundle-${compiledHash}-${attemptId}.json`;
      const legacyAliasKey = `${deps.sourcesPrefix}/${chainId}/${addr}/bundle.json`;

      const bundle: Record<string, unknown> = {
        address: addr,
        chain_id: chainId,
        verified: true,
        verification_level: "reproducible_source_match",
        onchain_matched: true,
        code_hash: compiledHash,
        code_sha256: compiledHash,
        code_size: componentBytes.length,
        forc_version: compilerId.version,
        forc_binary_sha256: compilerId.sha256,
        storage_target: storageTarget,
        entry_file: entryFile,
        verified_at: verifiedAt,
        ...(verifiedBy ? { verified_by: verifiedBy } : {}),
        s3_key: uniqueKey,
        vfs_path: `/${uniqueKey}`,
        files: reachableFiles,
        abi,
        layout,
      };
      if (Array.isArray(l2Circuits) && l2Circuits.length > 0) {
        bundle.l2_circuits = l2Circuits;
      }

      const bundleJsonStr = JSON.stringify(bundle, null, 2);
      const vsItem: Record<string, unknown> = {
        address: addr,
        code_hash: compiledHash,
        code_sha256: compiledHash,
        verification_level: "reproducible_source_match",
        forc_version: compilerId.version,
        forc_binary_sha256: compilerId.sha256,
        storage_target: storageTarget,
        entry_file: entryFile,
        verified_at: verifiedAt,
        ...(verifiedBy ? { verified_by: verifiedBy } : {}),
        s3_key: uniqueKey,
        vfs_path: `/${uniqueKey}`,
      };

      let wroteUniqueS3 = false;
      if (deps.sourcesBucket && deps.putS3BundleFn) {
        await deps.putS3BundleFn(deps.sourcesBucket, uniqueKey, bundleJsonStr);
        wroteUniqueS3 = true;
      }

      if (deps.putVerifiedSourceFn) {
        try {
          await deps.putVerifiedSourceFn(vsTable, vsItem, compiledHash);
        } catch (err: any) {
          // Delete ONLY our own unreferenced unique staging object — NEVER touch existing winner!
          if (wroteUniqueS3 && deps.sourcesBucket && deps.deleteS3BundleFn) {
            await deps.deleteS3BundleFn(deps.sourcesBucket, uniqueKey).catch(() => {});
          }
          if (err?.name === "ConditionalCheckFailedException") {
            return {
              status: 409,
              payload: {
                verified: false,
                address: addr,
                code_hash: compiledHash,
                error: "Contract is already verified for this on-chain code_hash (verified source bundles are immutable).",
              },
            };
          }
          throw err;
        }
      }

      // Winner only: best-effort mirror to legacy canonical `bundle.json` path
      if (deps.sourcesBucket && deps.putS3BundleFn) {
        await deps.putS3BundleFn(deps.sourcesBucket, legacyAliasKey, bundleJsonStr).catch(() => {});
      }

      let contractMeta:
        | { deploy_height?: number; interfaces?: string[]; name?: string; symbol?: string }
        | void = undefined;
      if (deps.updateContractVerifiedFn) {
        contractMeta = await deps
          .updateContractVerifiedFn(
            `${deps.tablePrefix}_${chainId}_contracts`,
            addr,
            compiledHash,
            "reproducible_source_match"
          )
          .catch(() => undefined);
      }

      // Never synthesize `deploy_height = 0` directory rows; only update directory when indexed at height > 0 (`FORTSCAN-003`)
      const deployHeight = Number(contractMeta?.deploy_height ?? 0);
      if (deps.updateDirectoryVerifiedFn && Number.isFinite(deployHeight) && deployHeight > 0) {
        const interfaces =
          Array.isArray(contractMeta?.interfaces) && contractMeta!.interfaces.length > 0
            ? contractMeta!.interfaces
            : ["FRC165"];
        await deps
          .updateDirectoryVerifiedFn(`${deps.tablePrefix}_${chainId}_directory`, addr, {
            deploy_height: deployHeight,
            interfaces,
            code_hash: compiledHash,
            name: contractMeta?.name,
            symbol: contractMeta?.symbol,
          })
          .catch(() => {});
      }

      return {
        status: 200,
        payload: {
          verified: true,
          verification_level: "reproducible_source_match",
          onchain_matched: true,
          chain_id: chainId,
          address: addr,
          code_hash: compiledHash,
          code_sha256: compiledHash,
          code_size: componentBytes.length,
          onchain_code_hash: onchainHash,
          forc_version: compilerId.version,
          requested_forc_version: requestedVersion,
          forc_binary_sha256: compilerId.sha256,
          entry_file: entryFile,
          files_published: Object.keys(reachableFiles),
          vfs_path: bundle.vfs_path,
          verified_at: verifiedAt,
          message: "Deterministic SHA3-256 component bytecode match verified and published to /sources S3 VFS.",
        },
      };
    } finally {
      sem.release();
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  };
}

async function readJsonBody(req: http.IncomingMessage, maxBytes = 2 * 1024 * 1024): Promise<any> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const c of req) {
    const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
    total += buf.length;
    if (total > maxBytes) throw new Error("Request body exceeds 2 MiB limit");
    chunks.push(buf);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function sendJson(res: http.ServerResponse, status: number, body: unknown) {
  const raw = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  res.end(raw);
}

export function createVerifierServer(authToken: string, deps: VerifierDeps): http.Server {
  if (!isValidAuthTokenConfig(authToken)) {
    throw new Error(
      `VERIFIER_AUTH_TOKEN must be configured and at least ${MIN_AUTH_TOKEN_BYTES} bytes (fail-closed startup)`
    );
  }
  const handleVerify = createVerifyHandler(deps);

  return http.createServer(async (req, res) => {
    if (req.method === "GET" && req.url === "/healthz") {
      return sendJson(res, 200, {
        ok: true,
        service: "fortscan-verifier",
        version: deps.defaultForcVersion,
        default_forc_version: deps.defaultForcVersion,
        supported_forc_versions: Object.keys(deps.forcBins),
        sandbox: "bwrap",
      });
    }
    if (req.method === "POST" && req.url === "/verify") {
      if (!verifyBearerToken(req.headers.authorization, authToken)) {
        return sendJson(res, 401, { verified: false, error: "unauthorized" });
      }
      try {
        const body = await readJsonBody(req);
        const { status, payload } = await handleVerify(body);
        return sendJson(res, status, payload);
      } catch (err: any) {
        return sendJson(res, 400, { verified: false, error: err?.message || "invalid request" });
      }
    }
    sendJson(res, 404, { error: "not found" });
  });
}

const PER_VERSION_BIN_ENV: ReadonlyArray<readonly [string, string]> = [
  ["v0.9.5", "FORC_BIN_V0_9_5"],
  ["v0.9.4", "FORC_BIN_V0_9_4"],
  ["v0.9.0", "FORC_BIN_V0_9_0"],
  ["v0.8.11", "FORC_BIN_V0_8_11"],
  ["v0.8.10", "FORC_BIN_V0_8_10"],
  ["v0.8.9", "FORC_BIN_V0_8_9"],
  ["v0.8.8", "FORC_BIN_V0_8_8"],
  ["v0.8.7", "FORC_BIN_V0_8_7"],
  ["v0.8.4", "FORC_BIN_V0_8_4"],
  ["v0.8.3", "FORC_BIN_V0_8_3"],
];

function validateDistinctBinMap(raw: Record<string, unknown>, source: string): Record<string, string> {
  const result: Record<string, string> = {};
  const seenBins = new Map<string, string>();
  for (const [verRaw, binRaw] of Object.entries(raw)) {
    const ver = verRaw.trim();
    const bin = typeof binRaw === "string" ? binRaw.trim() : "";
    if (!ver || !bin) {
      throw new Error(`Invalid ${source} entry for "${verRaw}": binary path must be a non-empty string`);
    }
    const existingVer = seenBins.get(bin);
    if (existingVer && existingVer !== ver) {
      throw new Error(
        `Invalid ${source}: "${ver}" and "${existingVer}" cannot alias the same binary "${bin}"`
      );
    }
    seenBins.set(bin, ver);
    result[ver] = bin;
  }
  if (Object.keys(result).length === 0) {
    throw new Error(`${source} must map at least one forc version to a binary`);
  }
  return result;
}

/**
 * Builds the `forcVersion -> binaryPath` map WITHOUT ever silently aliasing distinct versions
 * onto a single binary (`R5-2`).
 *
 * Resolution priority:
 * 1. `FORC_BIN_MAP` JSON env var (strictly validated for distinct per-version binaries)
 * 2. `FORC_BIN_MAP_FILE` JSON file generated at image build time (if present and non-empty)
 * 3. Default `[defaultForcVersion]: FORC_BIN` PLUS any explicitly configured distinct
 *    `FORC_BIN_V0_8_9` / `FORC_BIN_V0_8_8` / `FORC_BIN_V0_8_7` / `FORC_BIN_V0_8_4` / `FORC_BIN_V0_8_3`.
 */
export function parseForcBinMap(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const rawMap = env.FORC_BIN_MAP?.trim();
  if (rawMap) {
    const parsed = JSON.parse(rawMap) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("FORC_BIN_MAP must be a JSON object mapping forc versions to binary paths");
    }
    return validateDistinctBinMap(parsed, "FORC_BIN_MAP");
  }

  const mapFile = env.FORC_BIN_MAP_FILE?.trim();
  if (mapFile) {
    const parsed = JSON.parse(readFileSync(mapFile, "utf8")) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("FORC_BIN_MAP_FILE must contain a JSON object mapping forc versions to binary paths");
    }
    return validateDistinctBinMap(parsed, "FORC_BIN_MAP_FILE");
  }

  const defaultVersion = (env.DEFAULT_FORC_VERSION || DEFAULT_FORC_VERSION).trim() || DEFAULT_FORC_VERSION;
  const defaultBin = (env.FORC_BIN || "forc").trim() || "forc";
  const result: Record<string, string> = {
    [defaultVersion]: defaultBin,
  };

  for (const [ver, envKey] of PER_VERSION_BIN_ENV) {
    const bin = env[envKey]?.trim();
    if (!bin) continue;
    result[ver] = bin;
  }

  return validateDistinctBinMap(result, "FORC_BIN_* environment");
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const AUTH_TOKEN = process.env.VERIFIER_AUTH_TOKEN || "";
  if (!isValidAuthTokenConfig(AUTH_TOKEN)) {
    console.error(
      `[fortscan-verifier] FATAL: VERIFIER_AUTH_TOKEN is unset or shorter than ${MIN_AUTH_TOKEN_BYTES} bytes. Refusing to start fail-open.`
    );
    process.exit(1);
  }

  const PORT = Number(process.env.PORT || "8787");
  const HOST = process.env.HOST || "127.0.0.1";
  const AWS_REGION = process.env.AWS_REGION || "eu-west-1";
  const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region: AWS_REGION }), {
    marshallOptions: { removeUndefinedValues: true },
  });
  const s3 = new S3Client({ region: AWS_REGION });

  const deps: VerifierDeps = {
    rpc4314: (
      process.env.FORT_RPC_4314_URL || "https://rpc.testnet-maranaia.fortitude.grexie.com"
    ).replace(/\/$/, ""),
    rpc4134: (
      process.env.FORT_RPC_4134_URL || "https://rpc.mainnet.fortitude.grexie.com"
    ).replace(/\/$/, ""),
    rpcApiKey: process.env.FORT_RPC_API_KEY || undefined,
    tablePrefix: process.env.DYNAMODB_TABLE_PREFIX || "fortscan",
    sourcesBucket: process.env.SOURCES_S3_BUCKET || "",
    sourcesPrefix: (process.env.SOURCES_S3_PREFIX || "sources").replace(/^\/|\/$/g, ""),
    forcBins: parseForcBinMap(),
    defaultForcVersion: process.env.DEFAULT_FORC_VERSION || DEFAULT_FORC_VERSION,
    maxConcurrentCompiles: Number(process.env.MAX_CONCURRENT_COMPILES || "2"),
    safePathEnv: process.env.FORC_SAFE_PATH || "/usr/local/bin:/usr/bin:/bin",
    getVerifiedSourceFn: async (TableName, address) => {
      const res = await ddb.send(new GetCommand({ TableName, Key: { address } }));
      return res.Item as Record<string, unknown> | undefined;
    },
    putS3BundleFn: async (Bucket, Key, Body) => {
      await s3.send(new PutObjectCommand({ Bucket, Key, Body, ContentType: "application/json" }));
    },
    deleteS3BundleFn: async (Bucket, Key) => {
      await s3.send(new DeleteObjectCommand({ Bucket, Key }));
    },
    putVerifiedSourceFn: async (TableName, Item, codeHash) => {
      await ddb.send(
        new PutCommand({
          TableName,
          Item,
          ConditionExpression: "attribute_not_exists(address) OR code_hash <> :ch",
          ExpressionAttributeValues: { ":ch": codeHash },
        })
      );
    },
    updateContractVerifiedFn: async (TableName, address, codeHash, level) => {
      const existing = await ddb
        .send(new GetCommand({ TableName, Key: { address } }))
        .then((r) => r.Item)
        .catch(() => undefined);
      const exprVals: Record<string, unknown> = { ":v": true, ":ch": codeHash, ":vl": level };
      const clauses = ["verified = :v", "code_hash = :ch", "verification_level = :vl"];
      await ddb.send(
        new UpdateCommand({
          TableName,
          Key: { address },
          UpdateExpression: `SET ${clauses.join(", ")}`,
          ExpressionAttributeValues: exprVals,
        })
      );
      return {
        deploy_height: Number(existing?.deploy_height ?? 0),
        interfaces: Array.isArray(existing?.interfaces) ? (existing!.interfaces as string[]) : ["FRC165"],
        name: existing?.name as string | undefined,
        symbol: existing?.symbol as string | undefined,
      };
    },
    updateDirectoryVerifiedFn: async (TableName, address, meta) => {
      if (!Number.isFinite(meta.deploy_height) || meta.deploy_height <= 0) {
        return;
      }
      const inv = (999_999_999_999n - BigInt(Math.min(meta.deploy_height, 999_999_999_999)))
        .toString()
        .padStart(12, "0");
      const deployRank = `${inv}#${address.toLowerCase()}`;
      const categories = ["ALL", ...meta.interfaces.filter((i) => i !== "FRC165")];
      for (const category of categories) {
        const exprNames: Record<string, string> = {};
        const exprVals: Record<string, unknown> = {
          ":a": address.toLowerCase(),
          ":v": true,
          ":if": meta.interfaces,
          ":dh": meta.deploy_height,
        };
        const clauses = [
          "address = :a",
          "verified = :v",
          "interfaces = if_not_exists(interfaces, :if)",
          "deploy_height = :dh",
        ];
        if (meta.code_hash) {
          exprVals[":ch"] = meta.code_hash;
          clauses.push("code_hash = :ch");
        }
        if (meta.name) {
          exprNames["#n"] = "name";
          exprVals[":n"] = meta.name;
          clauses.push("#n = if_not_exists(#n, :n)");
        }
        if (meta.symbol) {
          exprVals[":sym"] = meta.symbol;
          clauses.push("symbol = if_not_exists(symbol, :sym)");
        }
        await ddb.send(
          new UpdateCommand({
            TableName,
            Key: { category, deploy_rank: deployRank },
            UpdateExpression: `SET ${clauses.join(", ")}`,
            ...(Object.keys(exprNames).length > 0 ? { ExpressionAttributeNames: exprNames } : {}),
            ExpressionAttributeValues: exprVals,
          })
        );
      }
    },
  };

  const server = createVerifierServer(AUTH_TOKEN, deps);
  (async () => {
    // AWS-001: Bubblewrap sandboxing is unconditionally required; fail closed if self-test fails.
    const defaultBin = deps.forcBins[deps.defaultForcVersion] || Object.values(deps.forcBins)[0];
    try {
      const res = await execFileAsync(
        "bwrap",
        buildBwrapCommandArgs({
          forcBin: defaultBin,
          forcArgs: ["--version"],
          prlimitBin: deps.prlimitBin,
        }),
        {
          env: { PATH: deps.safePathEnv, LANG: "C.UTF-8" },
          timeout: 10_000,
        }
      );
      console.log(
        `[fortscan-verifier] Bubblewrap sandbox self-test OK (${String(res.stdout || "").trim()})`
      );
    } catch (err: any) {
      console.error(
        `[fortscan-verifier] FATAL: Bubblewrap sandbox self-test failed; refusing to start unsandboxed:`,
        err?.stderr || err?.message || err
      );
      process.exit(1);
    }
    server.listen(PORT, HOST, () => {
      console.log(`[fortscan-verifier] Listening on ${HOST}:${PORT} (sandbox=bwrap)`);
    });
  })();
}
