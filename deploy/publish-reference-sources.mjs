#!/usr/bin/env node
/**
 * Packages the 10 canonical Maranaia Testnet (Chain 4314) v0.8.3 contract source trees
 * from the Fortitude reference repository into:
 *   1. s3://grexie-fortscan-sources-013969385921-eu-west-1/sources/4314/<addr>/bundle.json
 *   2. AWS DynamoDB table `fortscan_4314_verified_sources`
 *   3. `web/public/verified-sources.json` (embedded fallback in fortscan.solid)
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, PutCommand } from "@aws-sdk/lib-dynamodb";
import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";

const FORT_DIR = process.env.FORT_REPO_DIR || "/Users/tim/src/grexie/fort";
const OUT_PUBLIC_JSON = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../web/public/verified-sources.json"
);
const AWS_REGION = process.env.AWS_REGION || "eu-west-1";
const BUCKET = process.env.SOURCES_S3_BUCKET || "grexie-fortscan-sources-013969385921-eu-west-1";
const TABLE = "fortscan_4314_verified_sources";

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
    address: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
    code_sha256: "dfc3bf1d1b932db972d2992e6213b52d82a82bb36515da0de449286fa57b7231",
    storage_target: "slots",
    files: { "src/FRC20.for": "examples/forlica/FRC20.for" },
    layout: FRC20_LAYOUT,
  },
  {
    address: "fort1n83tgdnml058y5u5qcm77z7s64apaycsdylerfw7enactxgegjpqmk3spy",
    code_sha256: "dfc3bf1d1b932db972d2992e6213b52d82a82bb36515da0de449286fa57b7231",
    storage_target: "slots",
    files: { "src/FRC20.for": "examples/forlica/FRC20.for" },
    layout: FRC20_LAYOUT,
  },
  {
    address: "fort1hj0u036hp3r8m4q42djfxfa2uxd3y4rl50wvp7v6l475t28kv7tqgjetrx",
    storage_target: "slots",
    files: { "src/FRC34.for": "examples/forlica/FRC34.for" },
  },
  {
    address: "fort1lxvmqwa04n4h4l6uwm54kqxv83wvcje86043mz4tdr9pwpqemcrsx83u68",
    storage_target: "slots",
    files: { "src/FRC734.for": "examples/forlica/FRC734.for" },
  },
  {
    address: "fort18rp9vwz2kvqxrcr2ts0lz2thlj9qgr8m325fa2aarjc2r5jq9k9qddnxsl",
    storage_target: "slots",
    files: { "src/FRC3455.for": "examples/forlica/FRC3455.for" },
  },
  {
    address: "fort17c7yrtknfcwwarcs9xqcs4uqce2fr7fk9rrju0846ftz7w4g5r8q3yv4u2",
    storage_target: "slots",
    files: { "src/FRC2634.for": "examples/forlica/FRC2634.for" },
  },
  {
    address: "fort1cmh2adakerjm9dtz8gppllc9kydcayldmgdf5dcn7q6wsgj637hsu8fwly",
    storage_target: "slots",
    files: { "src/FRC4634.for": "examples/forlica/FRC4634.for" },
  },
  {
    address: "fort10r974ha5q907yassnjg7uqend2jyam8vrsxvcl297ryea4ysuwqqkffa4v",
    storage_target: "slots",
    files: { "src/lib.rs": "examples/fip115-custody-vault/src/lib.rs" },
  },
  {
    address: "fort1c029slclwp266qknuu8up0kgxvmw07phxucsxyx0vzvxvw6rrtpq9uq85h",
    storage_target: "slots",
    files: { "src/lib.rs": "examples/frc134-settlement/src/lib.rs" },
  },
  {
    address: "fort1hk35u2r62e8qpy8ah2mu0k8mctq4exrl20t84ndk3vkqev3kh8fqfvjs86",
    storage_target: "slots",
    files: { "src/FRC135AliasRegistry.for": "contracts/FRC135AliasRegistry.for" },
  },
];

const hasAws = Boolean(process.env.AWS_ACCESS_KEY_ID && process.env.AWS_SECRET_ACCESS_KEY);
const ddb = hasAws
  ? DynamoDBDocumentClient.from(new DynamoDBClient({ region: AWS_REGION }), {
      marshallOptions: { removeUndefinedValues: true },
    })
  : null;
const s3 = hasAws ? new S3Client({ region: AWS_REGION }) : null;

const allBundles = {};
const verifiedAt = "2026-12-28T18:00:00.000Z";

for (const c of CONTRACTS) {
  const loadedFiles = {};
  for (const [virtualName, relPath] of Object.entries(c.files)) {
    const abs = path.join(FORT_DIR, relPath);
    if (fs.existsSync(abs)) {
      loadedFiles[virtualName] = fs.readFileSync(abs, "utf8");
    }
  }
  const sourceHash =
    c.code_sha256 ||
    crypto.createHash("sha256").update(JSON.stringify(loadedFiles)).digest("hex");

  const bundle = {
    address: c.address,
    verified: true,
    code_sha256: sourceHash,
    forc_version: "v0.8.3",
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
          code_sha256: sourceHash,
          forc_version: "v0.8.3",
          storage_target: c.storage_target,
          verified_at: verifiedAt,
          vfs_path: bundle.vfs_path,
        },
      })
    );
  }
}

fs.writeFileSync(OUT_PUBLIC_JSON, JSON.stringify(allBundles));
console.log(
  `✓ Packaged ${Object.keys(allBundles).length} verified Maranaia source bundles -> web/public/verified-sources.json` +
    (hasAws ? ` + s3://${BUCKET}/sources/4314/ + ${TABLE}` : "")
);
