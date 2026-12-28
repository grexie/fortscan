/**
 * Seed script for Maranaia Testnet (Chain 4314):
 * Populates `fortscan_4314_contracts` and `fortscan_4314_directory` with the
 * 10 canonical Maranaia v0.8.3 contracts verified in Fortitude `specs/FIXTURES.json`.
 */

import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, PutCommand } from "@aws-sdk/lib-dynamodb";
import { batchPut, deployRankKey } from "./index.js";

const CHAIN_ID = Number(process.env.FORT_CHAIN_ID || "4314");
const AWS_REGION = process.env.AWS_REGION || "eu-west-1";
const TABLE_PREFIX = process.env.DYNAMODB_TABLE_PREFIX || "fortscan";

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region: AWS_REGION }), {
  marshallOptions: { removeUndefinedValues: true },
});

const SEED_CONTRACTS = [
  {
    address: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
    name: "Testnet FRC-20 Token",
    symbol: "tFRC20",
    decimals: 18,
    interfaces: ["FRC165", "FRC20"],
    deploy_height: 302,
    deploy_tx: "44b9b36b9de52b15",
    code_hash: "dfc3bf1d1b932db972d2992e6213b52d82a82bb36515da0de449286fa57b7231",
    code_size: 18960,
    verified: true,
    description: "Reference contract-scoped public-holder FRC-20 token & testnet faucet token.",
  },
  {
    address: "fort1hj0u036hp3r8m4q42djfxfa2uxd3y4rl50wvp7v6l475t28kv7tqgjetrx",
    name: "Shielded Fungible Token (FRC-34)",
    symbol: "sFRC34",
    decimals: 18,
    interfaces: ["FRC165", "FRC34"],
    deploy_height: 406,
    code_size: 30256,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded-map fungible token (zero public balances).",
  },
  {
    address: "fort1lxvmqwa04n4h4l6uwm54kqxv83wvcje86043mz4tdr9pwpqemcrsx83u68",
    name: "Shielded Private NFT (FRC-734)",
    symbol: "sNFT",
    interfaces: ["FRC165", "FRC734"],
    deploy_height: 473,
    code_size: 24083,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded non-fungible token collection.",
  },
  {
    address: "fort18rp9vwz2kvqxrcr2ts0lz2thlj9qgr8m325fa2aarjc2r5jq9k9qddnxsl",
    name: "Shielded Multi-Token (FRC-3455)",
    symbol: "sMULTI",
    interfaces: ["FRC165", "FRC3455"],
    deploy_height: 534,
    code_size: 29114,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded multi-token standard.",
  },
  {
    address: "fort17c7yrtknfcwwarcs9xqcs4uqce2fr7fk9rrju0846ftz7w4g5r8q3yv4u2",
    name: "Shielded Permit Token (FRC-2634)",
    symbol: "sPERM",
    decimals: 18,
    interfaces: ["FRC165", "FRC2634"],
    deploy_height: 593,
    code_size: 20884,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded permit authorization contract.",
  },
  {
    address: "fort1cmh2adakerjm9dtz8gppllc9kydcayldmgdf5dcn7q6wsgj637hsu8fwly",
    name: "Shielded Tokenized Vault (FRC-4634)",
    symbol: "svFORT",
    decimals: 18,
    interfaces: ["FRC165", "FRC4634"],
    deploy_height: 669,
    code_size: 31942,
    verified: true,
    description: "Reference FIP-114 Level 2 shielded deposit/redeem share vault.",
  },
  {
    address: "fort10r974ha5q907yassnjg7uqend2jyam8vrsxvcl297ryea4ysuwqqkffa4v",
    name: "FIP-115 Shielded Custody Vault",
    interfaces: ["FRC165"],
    deploy_height: 884,
    verified: true,
    description: "FIP-115 Mode A shielded custody vault with reserved buckets.",
  },
  {
    address: "fort1c029slclwp266qknuu8up0kgxvmw07phxucsxyx0vzvxvw6rrtpq9uq85h",
    name: "FRC-134 Service Settlement",
    interfaces: ["FRC165", "FRC134"],
    deploy_height: 957,
    code_size: 38148,
    verified: true,
    description: "Decentralised service settlement, held tickets, consumer veto windows & Tier 1/2 batching.",
  },
  {
    address: "fort1hk35u2r62e8qpy8ah2mu0k8mctq4exrl20t84ndk3vkqev3kh8fqfvjs86",
    name: "FRC-135 Alias Registry",
    interfaces: ["FRC165", "FRC135"],
    deploy_height: 1021,
    code_size: 32989,
    verified: true,
    description: "Human-readable Fortitude alias registry and stealth address directory.",
  },
  {
    address: "fort1n83tgdnml058y5u5qcm77z7s64apaycsdylerfw7enactxgegjpqmk3spy",
    name: "V12 FORTCLN1 Cloned Token",
    symbol: "cFRC20",
    decimals: 18,
    interfaces: ["FRC165", "FRC20"],
    deploy_height: 1079,
    verified: true,
    description: "Protocol V12 deterministic FORTCLN1 bytecode clone of reference tFRC20.",
  },
];

async function main() {
  const contractsTable = `${TABLE_PREFIX}_${CHAIN_ID}_contracts`;
  const directoryTable = `${TABLE_PREFIX}_${CHAIN_ID}_directory`;
  const metaTable = `${TABLE_PREFIX}_${CHAIN_ID}_meta`;

  await batchPut(contractsTable, SEED_CONTRACTS);

  const dirItems: Record<string, unknown>[] = [];
  for (const c of SEED_CONTRACTS) {
    const cats = ["ALL", ...c.interfaces.filter((i) => i !== "FRC165")];
    for (const category of cats) {
      dirItems.push({
        category,
        deploy_rank: deployRankKey(c.deploy_height, c.address),
        address: c.address,
        name: c.name,
        symbol: c.symbol,
        decimals: c.decimals,
        interfaces: c.interfaces,
        verified: c.verified,
        deploy_height: c.deploy_height,
        description: c.description,
      });
    }
  }
  await batchPut(directoryTable, dirItems);

  await ddb.send(
    new PutCommand({
      TableName: metaTable,
      Item: {
        key: "indexer_cursor",
        height: 1099,
        block_hash: "",
        updated_at: new Date().toISOString(),
      },
    })
  );

  console.log(
    `✓ Seeded ${SEED_CONTRACTS.length} contracts (${dirItems.length} directory entries) into ${TABLE_PREFIX}_${CHAIN_ID}_*`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
