/**
 * Seed script for Maranaia Testnet (Chain 4314):
 * Populates baseline contract metadata in `fortscan_4314_contracts` and `fortscan_4314_directory`
 * without clobbering existing `verified` flags or setting synthetic `verified: true` claims
 * (`FORTSCAN-016`), and without writing a hardcoded stale cursor missing `genesis_hash`.
 */

import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { deployRankKey } from "./index.js";

const CHAIN_ID = Number(process.env.FORT_CHAIN_ID || "4314");
const AWS_REGION = process.env.AWS_REGION || "eu-west-1";
const TABLE_PREFIX = process.env.DYNAMODB_TABLE_PREFIX || "fortscan";

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region: AWS_REGION }), {
  marshallOptions: { removeUndefinedValues: true },
});

const SEED_CONTRACTS = [
  {
    address: "fort1t3quaxxvfrmlk9rtvftddn7wv7khzfsdntv76tq7wnvpz77vhdpq2cy7kj",
    name: "Testnet FRC-20 Token",
    symbol: "tFRC20",
    decimals: 18,
    interfaces: ["FRC165", "FRC20"],
    deploy_height: 32,
    deploy_tx: "83b0a3db0d627e512af6385e8276f9d0f49da7c6f0670f3c7e4b198e7e2e23aa",
    code_size: 23243,
    description: "Reference contract-scoped public-holder FRC-20 token & testnet faucet token.",
  },
  {
    address: "fort10dsd0e8dcrxlhzct95d588gruu3nusvjz0dkdlame4mkteyqm00stc3jd0",
    name: "Shielded Fungible Token (FRC-34)",
    symbol: "sPRV",
    decimals: 18,
    interfaces: ["FRC165", "FRC34"],
    deploy_height: 40,
    code_size: 30654,
    description: "Reference FIP-114 Level 2 shielded-map fungible token (zero public balances).",
  },
  {
    address: "fort1rwetfyjg34s6uwu65k7syy5uycr8n22mnzsmj6ec6vtxduneywmsuelhum",
    name: "Shielded Private NFT (FRC-734)",
    symbol: "sNFT",
    interfaces: ["FRC165", "FRC734"],
    deploy_height: 45,
    code_size: 24509,
    description: "Reference FIP-114 Level 2 shielded non-fungible token collection.",
  },
  {
    address: "fort1f9rfhyy3mwxypx96h3cd08ght9f6dr4mtys5lzmq9gsq0sp5jdhs2za20k",
    name: "Shielded Multi-Token (FRC-3455)",
    symbol: "sMT",
    interfaces: ["FRC165", "FRC3455"],
    deploy_height: 51,
    code_size: 29563,
    description: "Reference FIP-114 Level 2 shielded multi-token standard.",
  },
  {
    address: "fort1cc4gy5tk68h6wt5yk0cmcu643az90t0ua3c02flgw4rhnapgk3mqvmsvkl",
    name: "Shielded Permit Token (FRC-2634)",
    symbol: "sPERM",
    decimals: 18,
    interfaces: ["FRC165", "FRC2634"],
    deploy_height: 56,
    code_size: 22953,
    description: "Reference FIP-114 Level 2 shielded permit authorization contract.",
  },
  {
    address: "fort1tc4f0972djk76ul8prm3wmgvzljd8yl9wzym4knq26n8qhafdfpqynjvmd",
    name: "Shielded Tokenized Vault (FRC-4634)",
    symbol: "svPRV",
    decimals: 18,
    interfaces: ["FRC165", "FRC4634"],
    deploy_height: 62,
    code_size: 32442,
    description: "Reference FIP-114 Level 2 shielded deposit/redeem share vault.",
  },
  {
    address: "fort1gr3jq8hs4a87vyjkekd420dwdtvcm2a3fem3nhj23990hzmkggeqchhlyv",
    name: "FIP-115 Shielded Custody Vault",
    interfaces: ["FRC165"],
    deploy_height: 68,
    description: "FIP-115 Mode A shielded custody vault with reserved buckets.",
  },
  {
    address: "fort1sesp0nste8p2r8uu5gl5v5cayu6z3z9jjlr3wlhnr59ecrexwqjqdrrdwk",
    name: "FRC-134 Service Settlement",
    interfaces: ["FRC165", "FRC134"],
    deploy_height: 73,
    code_size: 56413,
    description: "Decentralised service settlement, held tickets, consumer veto windows & Tier 1/2 batching.",
  },
  {
    address: "fort1xzg4m55cxrxar0prhw5k4zp7d3jwylukq6rph59l4xc57z0xjyqq372n2t",
    name: "FRC-135 Alias Registry",
    interfaces: ["FRC165", "FRC135"],
    deploy_height: 79,
    code_size: 36790,
    description: "Human-readable Fortitude alias registry and stealth address directory.",
  },
  {
    address: "fort1tzedfcga2hd8wnm5zeynwya8yqehpe8ff79gqkjssqgek225fd2q75yezq",
    name: "V12 FORTCLN1 Cloned Token",
    symbol: "cFRC20",
    decimals: 18,
    interfaces: ["FRC165", "FRC20"],
    deploy_height: 84,
    description: "Protocol V12 deterministic FORTCLN1 bytecode clone of reference tFRC20.",
  },
];

async function main() {
  const contractsTable = `${TABLE_PREFIX}_${CHAIN_ID}_contracts`;
  const directoryTable = `${TABLE_PREFIX}_${CHAIN_ID}_directory`;
  let dirCount = 0;

  for (const c of SEED_CONTRACTS) {
    const addr = c.address.toLowerCase();
    const exprNames: Record<string, string> = { "#n": "name" };
    const exprVals: Record<string, unknown> = {
      ":n": c.name,
      ":if": c.interfaces,
      ":dh": c.deploy_height,
      ":desc": c.description,
      ":vf": false,
    };
    const clauses = [
      "#n = if_not_exists(#n, :n)",
      "interfaces = if_not_exists(interfaces, :if)",
      "deploy_height = if_not_exists(deploy_height, :dh)",
      "description = if_not_exists(description, :desc)",
      "verified = if_not_exists(verified, :vf)",
    ];
    if (c.symbol) {
      exprVals[":sym"] = c.symbol;
      clauses.push("symbol = if_not_exists(symbol, :sym)");
    }
    if (c.decimals !== undefined) {
      exprVals[":dec"] = c.decimals;
      clauses.push("decimals = if_not_exists(decimals, :dec)");
    }
    if (c.deploy_tx) {
      exprVals[":dt"] = c.deploy_tx;
      clauses.push("deploy_tx = if_not_exists(deploy_tx, :dt)");
    }
    if (c.code_size !== undefined) {
      exprVals[":cs"] = c.code_size;
      clauses.push("code_size = if_not_exists(code_size, :cs)");
    }

    await ddb.send(
      new UpdateCommand({
        TableName: contractsTable,
        Key: { address: addr },
        UpdateExpression: `SET ${clauses.join(", ")}`,
        ExpressionAttributeNames: exprNames,
        ExpressionAttributeValues: exprVals,
      })
    );

    const cats = ["ALL", ...c.interfaces.filter((i) => i !== "FRC165")];
    const deployRank = deployRankKey(c.deploy_height, addr);
    for (const category of cats) {
      const dNames: Record<string, string> = { "#n": "name" };
      const dVals: Record<string, unknown> = {
        ":a": addr,
        ":n": c.name,
        ":if": c.interfaces,
        ":dh": c.deploy_height,
        ":desc": c.description,
        ":vf": false,
      };
      const dClauses = [
        "address = :a",
        "#n = if_not_exists(#n, :n)",
        "interfaces = if_not_exists(interfaces, :if)",
        "deploy_height = if_not_exists(deploy_height, :dh)",
        "description = if_not_exists(description, :desc)",
        "verified = if_not_exists(verified, :vf)",
      ];
      if (c.symbol) {
        dVals[":sym"] = c.symbol;
        dClauses.push("symbol = if_not_exists(symbol, :sym)");
      }
      if (c.decimals !== undefined) {
        dVals[":dec"] = c.decimals;
        dClauses.push("decimals = if_not_exists(decimals, :dec)");
      }

      await ddb.send(
        new UpdateCommand({
          TableName: directoryTable,
          Key: { category, deploy_rank: deployRank },
          UpdateExpression: `SET ${dClauses.join(", ")}`,
          ExpressionAttributeNames: dNames,
          ExpressionAttributeValues: dVals,
        })
      );
      dirCount++;
    }
  }

  console.log(
    `✓ Conditionally seeded ${SEED_CONTRACTS.length} contracts (${dirCount} directory entries) into ${TABLE_PREFIX}_${CHAIN_ID}_* (preserving verified flags; indexer_cursor left to live genesis-verified catchUp)`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
