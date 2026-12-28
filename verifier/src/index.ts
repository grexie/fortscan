/**
 * Fortscan Sandboxed Deterministic Forlica (`forc`) Source Verifier
 *
 * Compiles uploaded `.for` source trees deterministically with a pinned `forc` binary,
 * checks `SHA-256(out.solid) == on-chain code_hash` from `GET /code/{addr}`,
 * publishes `bundle.json` (source files + FIP-4 ABI + `forlica-slots-v1` layout) to the
 * `solid-storage` S3 `/sources` bucket, and updates `fortscan_<id>_verified_sources`
 * and `fortscan_<id>_contracts`.
 */

import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, PutCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";

const execFileAsync = promisify(execFile);

const PORT = Number(process.env.PORT || "8787");
const AWS_REGION = process.env.AWS_REGION || "eu-west-1";
const TABLE_PREFIX = process.env.DYNAMODB_TABLE_PREFIX || "fortscan";
const SOURCES_BUCKET = process.env.SOURCES_S3_BUCKET || "";
const SOURCES_PREFIX = (process.env.SOURCES_S3_PREFIX || "sources").replace(/^\/|\/$/g, "");
const FORC_BIN = process.env.FORC_BIN || "forc";
const AUTH_TOKEN = process.env.VERIFIER_AUTH_TOKEN || "";
const RPC_4314 = (
  process.env.FORT_RPC_4314_URL || "https://rpc.testnet-maranaia.fortitude.grexie.com"
).replace(/\/$/, "");
const RPC_4134 = (
  process.env.FORT_RPC_4134_URL || "https://rpc.mainnet.fortitude.grexie.com"
).replace(/\/$/, "");

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region: AWS_REGION }), {
  marshallOptions: { removeUndefinedValues: true },
});
const s3 = new S3Client({ region: AWS_REGION });

interface VerifyRequest {
  chainId: number;
  address: string;
  forcVersion: string;
  storageTarget: "slots" | "legacy";
  entryFile: string;
  files: Record<string, string>;
  initArgsHex?: string;
}

function isSafeRelFile(p: string): boolean {
  if (!p || p.startsWith("/") || p.includes("..") || p.includes("\\") || p.includes("\0")) {
    return false;
  }
  return /^[a-zA-Z0-9._/-]{1,128}$/.test(p);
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

async function handleVerify(body: VerifyRequest): Promise<{ status: number; payload: unknown }> {
  const chainId = body.chainId === 4134 ? 4134 : 4314;
  const addr = String(body.address || "").trim().toLowerCase();
  if (!/^fort1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{50,80}$/.test(addr)) {
    return { status: 400, payload: { verified: false, error: "Invalid fort1... address" } };
  }
  const storageTarget = body.storageTarget === "legacy" ? "legacy" : "slots";
  const entryFile = String(body.entryFile || "").trim();
  if (!isSafeRelFile(entryFile) || !body.files || typeof body.files !== "object") {
    return { status: 400, payload: { verified: false, error: "Invalid entryFile or source map" } };
  }
  const fileEntries = Object.entries(body.files);
  if (fileEntries.length === 0 || fileEntries.length > 64) {
    return { status: 400, payload: { verified: false, error: "Expected 1..64 source files" } };
  }

  // 1. Fetch on-chain code_hash
  const rpcBase = chainId === 4134 ? RPC_4134 : RPC_4314;
  const codeResp = await fetch(`${rpcBase}/code/${encodeURIComponent(addr)}`);
  if (!codeResp.ok) {
    return {
      status: 502,
      payload: { verified: false, error: `Failed to fetch on-chain code_hash (HTTP ${codeResp.status})` },
    };
  }
  const codeJson = (await codeResp.json()) as { has_code?: boolean; code_hash?: string };
  if (!codeJson.has_code || !codeJson.code_hash) {
    return { status: 404, payload: { verified: false, error: "No contract bytecode found at address" } };
  }
  const onchainHash = codeJson.code_hash.replace(/^0x/i, "").toLowerCase();

  // 2. Compile deterministically in isolated temp workspace
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "fortscan-verify-"));
  try {
    for (const [rel, content] of fileEntries) {
      if (!isSafeRelFile(rel)) {
        return { status: 400, payload: { verified: false, error: `Unsafe file path: ${rel}` } };
      }
      const abs = path.join(tmpDir, rel);
      await fs.mkdir(path.dirname(abs), { recursive: true });
      await fs.writeFile(abs, String(content), "utf8");
    }

    const outWasm = path.join(tmpDir, "out.wasm");
    const outLayout = path.join(tmpDir, "layout.json");
    const outAbi = path.join(tmpDir, "abi.json");

    const args = [
      "build",
      path.join(tmpDir, entryFile),
      "--storage",
      storageTarget,
      "--layout",
      outLayout,
      "--abi",
      outAbi,
      "-o",
      outWasm,
    ];

    try {
      await execFileAsync(FORC_BIN, args, {
        cwd: tmpDir,
        timeout: 30_000,
        maxBuffer: 4 * 1024 * 1024,
      });
    } catch (err: any) {
      return {
        status: 400,
        payload: {
          verified: false,
          error: `forc compilation failed: ${err?.stderr || err?.message || "unknown error"}`,
        },
      };
    }

    const compiledBytes = await fs.readFile(outWasm);
    const compiledHash = crypto.createHash("sha256").update(compiledBytes).digest("hex");

    if (compiledHash !== onchainHash) {
      return {
        status: 409,
        payload: {
          verified: false,
          address: addr,
          code_sha256: compiledHash,
          onchain_code_hash: onchainHash,
          error: "Bytecode SHA-256 mismatch against on-chain code_hash. Check forc version and --storage flag.",
        },
      };
    }

    const abi = await fs
      .readFile(outAbi, "utf8")
      .then((s) => JSON.parse(s))
      .catch(() => undefined);
    const layout = await fs
      .readFile(outLayout, "utf8")
      .then((s) => JSON.parse(s))
      .catch(() => undefined);
    const verifiedAt = new Date().toISOString();

    const bundle = {
      address: addr,
      verified: true,
      code_sha256: compiledHash,
      forc_version: body.forcVersion || "v0.8.3",
      storage_target: storageTarget,
      init_args_hex: body.initArgsHex,
      verified_at: verifiedAt,
      vfs_path: `/sources/${chainId}/${addr}/bundle.json`,
      files: body.files,
      abi,
      layout,
    };

    if (SOURCES_BUCKET) {
      await s3.send(
        new PutObjectCommand({
          Bucket: SOURCES_BUCKET,
          Key: `${SOURCES_PREFIX}/${chainId}/${addr}/bundle.json`,
          Body: JSON.stringify(bundle, null, 2),
          ContentType: "application/json",
        })
      );
    }

    await ddb.send(
      new PutCommand({
        TableName: `${TABLE_PREFIX}_${chainId}_verified_sources`,
        Item: {
          address: addr,
          code_sha256: compiledHash,
          forc_version: bundle.forc_version,
          storage_target: storageTarget,
          init_args_hex: body.initArgsHex,
          verified_at: verifiedAt,
          vfs_path: bundle.vfs_path,
        },
      })
    );

    await ddb
      .send(
        new UpdateCommand({
          TableName: `${TABLE_PREFIX}_${chainId}_contracts`,
          Key: { address: addr },
          UpdateExpression: "SET verified = :v, code_hash = :ch",
          ExpressionAttributeValues: { ":v": true, ":ch": compiledHash },
        })
      )
      .catch(() => {});

    return {
      status: 200,
      payload: {
        verified: true,
        address: addr,
        code_sha256: compiledHash,
        onchain_code_hash: onchainHash,
        message: "Deterministic SHA-256 bytecode match verified and published to /sources S3 VFS.",
      },
    };
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

const server = http.createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/healthz") {
    return sendJson(res, 200, { ok: true, service: "fortscan-verifier", forc_bin: FORC_BIN });
  }
  if (req.method === "POST" && req.url === "/verify") {
    if (AUTH_TOKEN) {
      const auth = req.headers.authorization || "";
      if (auth !== `Bearer ${AUTH_TOKEN}`) {
        return sendJson(res, 401, { verified: false, error: "unauthorized" });
      }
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

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[fortscan-verifier] Listening on 0.0.0.0:${PORT}`);
});
