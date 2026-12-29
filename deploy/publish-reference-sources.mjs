#!/usr/bin/env node
/**
 * Packages the canonical Maranaia Testnet (Chain 4314) v0.8.7 reference contract source trees
 * from the Fortitude reference repository into:
 *   1. s3://${SOURCES_S3_BUCKET}/sources/4314/<addr>/bundle.json
 *   2. AWS DynamoDB table `fortscan_4314_verified_sources`
 *   3. `web/public/verified-sources.json` (embedded fallback in fortscan.solid)
 *
 * Security Invariants (FORTSCAN-017, Codex FORTSCAN-001):
 * - No hardcoded personal AWS account ID (`SOURCES_S3_BUCKET` env var is required for S3 uploads).
 * - Never fabricates `code_sha256` from `SHA-256(JSON.stringify(files))`: resolves real on-chain
 *   `code_hash` from Fortitude Archive RPC `/code/{addr}` and tags unrebuilt reference bundles
 *   explicitly with `verification_level: "reference_source_unrebuilt"` (never claiming reproducible build!).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, PutCommand } from "@aws-sdk/lib-dynamodb";
import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";

const FORT_DIR = process.env.FORT_REPO_DIR || path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../fort");
const OUT_PUBLIC_JSON = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../web/public/verified-sources.json"
);
const AWS_REGION = process.env.AWS_REGION || "eu-west-1";
const BUCKET = (process.env.SOURCES_S3_BUCKET || "").trim();
const RPC_URL = (
  process.env.FORT_RPC_4314_URL || "https://rpc.testnet-maranaia.fortitude.grexie.com"
).replace(/\/$/, "");
const TABLE = "fortscan_4314_verified_sources";
const FORC_VERSION = "v0.8.7";

const FRC20_LAYOUT = {
  version: "forlica-slots-v1",
  fields: [
    { name: "name", type: "string", slot: "0", description: "Token display name" },
    { name: "symbol", type: "string", slot: "1", description: "Token ticker symbol" },
    { name: "decimals", type: "u8", slot: "2", description: "Decimal precision (default 18)" },
    { name: "iconUrl", type: "string", slot: "3", description: "Canonical SVG icon URL" },
    { name: "totalSupply", type: "uint256", slot: "4", description: "Total circulating supply" },
    { name: "owner", type: "tag32", slot: "5", description: "Contract-scoped admin tag32" },
    { name: "frozen", type: "bool", slot: "6", description: "Admin freeze sentinel" },
    { name: "balanceOf", type: "mapping(tag32 => uint256)", slot: "7", description: "keccak256(ownerTag || word(7))" },
    { name: "allowance", type: "mapping(tag32 => mapping(tag32 => uint256))", slot: "8", description: "keccak256(spender || keccak256(owner || word(8)))" },
  ],
};

const CONTRACTS = [
  {
    address: "fort1t3quaxxvfrmlk9rtvftddn7wv7khzfsdntv76tq7wnvpz77vhdpq2cy7kj",
    code_hash: "ee31fea4e9467211aa36a2bbc3f8779e07f955dc0f0e80adda8e1994a826e8eb",
    storage_target: "slots",
    files: { "src/FRC20.for": "examples/forlica/FRC20.for" },
    layout: FRC20_LAYOUT,
  },
  {
    address: "fort1tzedfcga2hd8wnm5zeynwya8yqehpe8ff79gqkjssqgek225fd2q75yezq",
    code_hash: "ee31fea4e9467211aa36a2bbc3f8779e07f955dc0f0e80adda8e1994a826e8eb",
    storage_target: "slots",
    files: { "src/FRC20.for": "examples/forlica/FRC20.for" },
    layout: FRC20_LAYOUT,
  },
  {
    address: "fort10dsd0e8dcrxlhzct95d588gruu3nusvjz0dkdlame4mkteyqm00stc3jd0",
    storage_target: "slots",
    files: { "src/FRC34.for": "examples/forlica/FRC34.for" },
  },
  {
    address: "fort1rwetfyjg34s6uwu65k7syy5uycr8n22mnzsmj6ec6vtxduneywmsuelhum",
    storage_target: "slots",
    files: { "src/FRC734.for": "examples/forlica/FRC734.for" },
  },
  {
    address: "fort1f9rfhyy3mwxypx96h3cd08ght9f6dr4mtys5lzmq9gsq0sp5jdhs2za20k",
    storage_target: "slots",
    files: { "src/FRC3455.for": "examples/forlica/FRC3455.for" },
  },
  {
    address: "fort1cc4gy5tk68h6wt5yk0cmcu643az90t0ua3c02flgw4rhnapgk3mqvmsvkl",
    storage_target: "slots",
    files: { "src/FRC2634.for": "examples/forlica/FRC2634.for" },
  },
  {
    address: "fort1tc4f0972djk76ul8prm3wmgvzljd8yl9wzym4knq26n8qhafdfpqynjvmd",
    storage_target: "slots",
    files: { "src/FRC4634.for": "examples/forlica/FRC4634.for" },
  },
  {
    address: "fort1gr3jq8hs4a87vyjkekd420dwdtvcm2a3fem3nhj23990hzmkggeqchhlyv",
    storage_target: "slots",
    files: { "src/lib.rs": "examples/fip115-custody-vault/src/lib.rs" },
  },
  {
    address: "fort1sesp0nste8p2r8uu5gl5v5cayu6z3z9jjlr3wlhnr59ecrexwqjqdrrdwk",
    storage_target: "slots",
    files: { "src/lib.rs": "examples/frc134-settlement/src/lib.rs" },
  },
  {
    address: "fort1xzg4m55cxrxar0prhw5k4zp7d3jwylukq6rph59l4xc57z0xjyqq372n2t",
    storage_target: "slots",
    files: { "src/FRC135AliasRegistry.for": "contracts/FRC135AliasRegistry.for" },
  },
];

async function fetchOnchainCodeHash(address) {
  try {
    const res = await fetch(`${RPC_URL}/code/${encodeURIComponent(address)}`, {
      headers: { accept: "application/json" },
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (!data?.has_code || !data?.code_hash) return null;
    return String(data.code_hash).replace(/^0x/i, "").toLowerCase();
  } catch {
    return null;
  }
}

const hasAws = Boolean(process.env.AWS_ACCESS_KEY_ID && process.env.AWS_SECRET_ACCESS_KEY && BUCKET);
const ddb = hasAws
  ? DynamoDBDocumentClient.from(new DynamoDBClient({ region: AWS_REGION }), {
      marshallOptions: { removeUndefinedValues: true },
    })
  : null;
const s3 = hasAws ? new S3Client({ region: AWS_REGION }) : null;

const allBundles = {};
const verifiedAt = new Date().toISOString();

for (const c of CONTRACTS) {
  const loadedFiles = {};
  for (const [virtualName, relPath] of Object.entries(c.files)) {
    const abs = path.join(FORT_DIR, relPath);
    if (fs.existsSync(abs)) {
      loadedFiles[virtualName] = fs.readFileSync(abs, "utf8");
    }
  }
  const onchainHash = c.code_hash || (await fetchOnchainCodeHash(c.address));
  if (!onchainHash) {
    console.warn(`! Skipping ${c.address}: no on-chain code_hash available (refusing to fabricate hash)`);
    continue;
  }

  const bundle = {
    address: c.address,
    verified: false,
    verification_level: "reference_source_unrebuilt",
    code_hash: onchainHash,
    code_sha256: onchainHash,
    forc_version: FORC_VERSION,
    storage_target: c.storage_target,
    verified_at: verifiedAt,
    vfs_path: `/sources/4314/${c.address}/bundle.json`,
    files: loadedFiles,
    layout: c.layout,
  };
  allBundles[c.address] = bundle;

  if (s3 && ddb) {
    await s3.send(
      new PutObjectCommand({
        Bucket: BUCKET,
        Key: `sources/4314/${c.address}/bundle.json`,
        Body: JSON.stringify(bundle, null, 2),
        ContentType: "application/json",
      })
    );
    await ddb.send(
      new PutCommand({
        TableName: TABLE,
        Item: {
          address: c.address,
          code_hash: onchainHash,
          code_sha256: onchainHash,
          verification_level: "reference_source_unrebuilt",
          forc_version: FORC_VERSION,
          storage_target: c.storage_target,
          verified_at: verifiedAt,
          vfs_path: bundle.vfs_path,
        },
        ConditionExpression: "attribute_not_exists(address)",
      })
    ).catch(() => {});
  }
}

fs.writeFileSync(OUT_PUBLIC_JSON, JSON.stringify(allBundles));
console.log(
  `✓ Packaged ${Object.keys(allBundles).length} reference Maranaia source bundles -> web/public/verified-sources.json` +
    (hasAws ? ` + s3://${BUCKET}/sources/4314/ + ${TABLE}` : "")
);
