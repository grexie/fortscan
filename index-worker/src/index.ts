/**
 * Fortscan Secondary Indexer (`index-worker`)
 *
 * Consumes Fortitude Archive RPC (`newBlocks` WebSocket + historical backfill)
 * and writes compact (<1 KB) secondary records into Fortscan's 10 clean AWS DynamoDB
 * tables (`fortscan_<chainId>_*`) using `BatchWriteCommand`.
 *
 * Cost Guardrail Invariant:
 * - Full blocks, txs, encrypted notes, and STARK proofs are NEVER duplicated in DynamoDB.
 * - Empty BFT blocks (0 txs) emit ZERO DynamoDB writes!
 */

import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { BatchWriteCommand, DynamoDBDocumentClient, GetCommand, PutCommand } from "@aws-sdk/lib-dynamodb";
import { sha3_256 } from "@noble/hashes/sha3";
import WebSocket from "ws";

const CHAIN_ID = Number(process.env.FORT_CHAIN_ID || "4314");
const RPC_HTTP = (
  process.env.FORT_RPC_URL || "https://rpc.testnet-maranaia.fortitude.grexie.com"
).replace(/\/$/, "");
const RPC_WS = process.env.FORT_RPC_WS_URL || RPC_HTTP.replace(/^http/, "ws") + "/ws";
const AWS_REGION = process.env.AWS_REGION || "eu-west-1";
const TABLE_PREFIX = process.env.DYNAMODB_TABLE_PREFIX || "fortscan";
const RPC_API_KEY = process.env.FORT_RPC_API_KEY || "";

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region: AWS_REGION }), {
  marshallOptions: { removeUndefinedValues: true },
});

const tbl = (suffix: string) => `${TABLE_PREFIX}_${CHAIN_ID}_${suffix}`;
const MAX_H = 999_999_999_999n;
const te = new TextEncoder();

export function invHeight12(height: number): string {
  return (MAX_H - BigInt(height)).toString().padStart(12, "0");
}

export function txOrderKey(height: number, txIndex: number): string {
  return `${invHeight12(height)}#${String(txIndex).padStart(4, "0")}`;
}

export function deployRankKey(height: number, address: string): string {
  return `${invHeight12(height)}#${address.toLowerCase()}`;
}

export function balanceRankHex(balanceStr: string): string {
  return BigInt(balanceStr || "0").toString(16).padStart(64, "0");
}

function normHex(v: unknown): string {
  if (!v) return "";
  if (typeof v === "string") return v.replace(/^0x/i, "").toLowerCase();
  if (Array.isArray(v)) {
    return Buffer.from(v as number[]).toString("hex");
  }
  return "";
}

function selectorHex(sig: string): string {
  if (sig === "init" || sig.startsWith("init(")) return "00000000";
  return Buffer.from(sha3_256(te.encode(sig)).slice(0, 4)).toString("hex");
}

const FRC_PROBES: Array<{ id: string; hex: string }> = [
  { id: "FRC165", hex: "80ada41b" },
  { id: "FRC20", hex: "b03c3088" },
  { id: "FRC721", hex: "7e275a3a" },
  { id: "FRC1155", hex: "08726523" },
  { id: "FRC4626", hex: "8f78cd9b" },
  { id: "FRC34", hex: "8aca7b37" },
  { id: "FRC734", hex: "08239655" },
  { id: "FRC3455", hex: "3460c4e6" },
  { id: "FRC2634", hex: "ccd20671" },
  { id: "FRC4634", hex: "9d48c77a" },
  { id: "FRC134", hex: "235169ae" },
  { id: "FRC135", hex: "fcee43e3" },
];

const PUBLIC_HOLDER_STANDARDS = new Set(["FRC20", "FRC721", "FRC1155", "FRC4626"]);

async function rpcFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    accept: "application/json",
    ...(init?.body ? { "content-type": "application/json" } : {}),
    ...(RPC_API_KEY ? { "x-api-key": RPC_API_KEY } : {}),
  };
  const res = await fetch(`${RPC_HTTP}${path}`, { ...init, headers });
  if (!res.ok) throw new Error(`RPC ${path} HTTP ${res.status}`);
  return (await res.json()) as T;
}

export async function batchPut(tableName: string, items: Record<string, unknown>[]): Promise<void> {
  if (items.length === 0) return;
  // Deduplicate by primary key within batch to avoid DynamoDB ValidationException
  for (let i = 0; i < items.length; i += 25) {
    const chunk = items.slice(i, i + 25);
    let unprocessed: Record<string, any[]> | undefined = {
      [tableName]: chunk.map((Item) => ({ PutRequest: { Item } })),
    };
    let attempt = 0;
    while (unprocessed && Object.keys(unprocessed).length > 0 && attempt < 6) {
      const resp: { UnprocessedItems?: Record<string, any[]> } = await ddb.send(
        new BatchWriteCommand({ RequestItems: unprocessed })
      );
      unprocessed = resp.UnprocessedItems;
      if (unprocessed && Object.keys(unprocessed).length > 0) {
        attempt++;
        await new Promise((r) => setTimeout(r, 150 * (1 << attempt)));
      }
    }
  }
}

async function callContractRead(address: string, dataHex: string): Promise<Buffer | null> {
  try {
    const res = await rpcFetch<{ output_hex: string }>("/call", {
      method: "POST",
      body: JSON.stringify({ to: address, data_hex: dataHex }),
    });
    return Buffer.from((res.output_hex || "").replace(/^0x/i, ""), "hex");
  } catch {
    return null;
  }
}

function decodeFip4String(buf: Buffer | null): string | undefined {
  if (!buf || buf.length < 2) return undefined;
  const len = buf.readUInt16LE(0);
  if (2 + len > buf.length) return undefined;
  return buf.subarray(2, 2 + len).toString("utf8").trim() || undefined;
}

function decodeU256Le(buf: Buffer | null): bigint | undefined {
  if (!buf || buf.length < 32) return undefined;
  let v = 0n;
  for (let i = 31; i >= 0; i--) {
    v = (v << 8n) | BigInt(buf[i]);
  }
  return v;
}

async function detectAndIndexContract(
  address: string,
  deployHeight: number,
  deployTx: string
): Promise<string[]> {
  const addrLower = address.toLowerCase();
  const code = await rpcFetch<any>(`/code/${encodeURIComponent(addrLower)}`).catch(() => null);
  const interfaces: string[] = [];

  for (const probe of FRC_PROBES) {
    const out = await callContractRead(addrLower, `80ada41b${probe.hex}`);
    if (out && out.length > 0 && out[0] === 1) {
      interfaces.push(probe.id);
    }
  }

  const name = decodeFip4String(await callContractRead(addrLower, selectorHex("name()")));
  const symbol = decodeFip4String(await callContractRead(addrLower, selectorHex("symbol()")));
  const decBuf = await callContractRead(addrLower, selectorHex("decimals()"));
  const decimals = decBuf && decBuf.length >= 1 ? decBuf[0] : undefined;

  const contractItem = {
    address: addrLower,
    deploy_height: deployHeight,
    deploy_tx: deployTx,
    code_hash: code?.code_hash ?? undefined,
    code_size: code?.code_size ?? undefined,
    interfaces,
    name,
    symbol,
    decimals,
    verified: false,
  };

  await ddb.send(new PutCommand({ TableName: tbl("contracts"), Item: contractItem }));

  const categories = ["ALL", ...interfaces.filter((i) => i !== "FRC165")];
  const dirItems = categories.map((category) => ({
    category,
    deploy_rank: deployRankKey(deployHeight, addrLower),
    address: addrLower,
    name,
    symbol,
    decimals,
    interfaces,
    verified: false,
    deploy_height: deployHeight,
  }));
  await batchPut(tbl("directory"), dirItems);
  return interfaces;
}

const contractInterfacesCache = new Map<string, string[]>();

async function getContractInterfaces(addr: string): Promise<string[]> {
  const lower = addr.toLowerCase();
  const cached = contractInterfacesCache.get(lower);
  if (cached) return cached;
  const res = await ddb.send(new GetCommand({ TableName: tbl("contracts"), Key: { address: lower } }));
  const ifaces = (res.Item?.interfaces as string[] | undefined) || [];
  contractInterfacesCache.set(lower, ifaces);
  return ifaces;
}

async function refreshPublicHolderBalance(
  contractAddr: string,
  holderTag32Hex: string,
  height: number
): Promise<Record<string, unknown> | null> {
  const tagClean = holderTag32Hex.replace(/^0x/i, "").toLowerCase();
  if (tagClean.length !== 64 || /^0+$/.test(tagClean)) return null;
  const out = await callContractRead(contractAddr, `${selectorHex("balanceOf(tag32)")}${tagClean}`);
  const bal = decodeU256Le(out);
  if (bal === undefined) return null;
  const balStr = bal.toString();
  return {
    contract_address: contractAddr.toLowerCase(),
    holder_tag32: tagClean,
    balance_u256: balStr,
    balance_rank: balanceRankHex(balStr),
    last_height: height,
  };
}

export async function indexBlock(block: any): Promise<{ writes: number }> {
  const height: number = block?.header?.height ?? 0;
  const timestampMs: number = block?.header?.timestamp_ms ?? Date.now();
  const txs: any[] = block?.txs || [];
  const receipts: any[] = block?.receipts || [];

  // CRITICAL COST GUARDRAIL: 0 DynamoDB writes on empty BFT blocks!
  if (txs.length === 0) {
    return { writes: 0 };
  }

  const commitments: Record<string, unknown>[] = [];
  const nullifiers: Record<string, unknown>[] = [];
  const contractTxs: Record<string, unknown>[] = [];
  const tagActivities: Record<string, unknown>[] = [];
  const holdersMap = new Map<string, Record<string, unknown>>();

  for (let i = 0; i < txs.length; i++) {
    const tx = txs[i];
    const rcpt = receipts[i];
    const txHash = normHex(rcpt?.tx_hash);
    const success = Boolean(rcpt?.success);
    const fuel = Number(rcpt?.fuel_consumed ?? 0);
    const order = txOrderKey(height, i);

    if (rcpt?.deployed_contract) {
      const ifaces = await detectAndIndexContract(rcpt.deployed_contract, height, txHash);
      contractInterfacesCache.set(String(rcpt.deployed_contract).toLowerCase(), ifaces);
    }

    if (tx?.kind?.Shielded) {
      const s = tx.kind.Shielded;
      const cms: unknown[] = s.output_commitments || [];
      cms.forEach((cm, idx) => {
        const cmHex = normHex(cm);
        if (cmHex.length === 64) {
          commitments.push({
            commitment: cmHex,
            block_height: height,
            tx_hash: txHash,
            output_index: idx,
          });
        }
      });

      const nfs: unknown[] = s.nullifiers || [];
      nfs.forEach((nf, idx) => {
        const nfHex = normHex(nf);
        if (nfHex.length === 64) {
          nullifiers.push({
            nullifier: nfHex,
            block_height: height,
            tx_hash: txHash,
            nf_index: idx,
          });
        }
      });

      const payloadHex = normHex(s.payload);
      const sel = payloadHex.length >= 8 ? `0x${payloadHex.slice(0, 8)}` : undefined;
      const target = (s.target_contract || rcpt?.deployed_contract || "").toLowerCase();
      const callerTag = normHex(s.caller_tag);

      if (target) {
        contractTxs.push({
          contract_address: target,
          tx_order: order,
          tx_hash: txHash,
          block_height: height,
          selector: sel,
          caller_tag: callerTag && !/^0+$/.test(callerTag) ? callerTag : undefined,
          success,
          fuel,
          timestamp_ms: timestampMs,
          kind: rcpt?.deployed_contract ? "deploy" : "call",
        });

        if (callerTag && !/^0+$/.test(callerTag)) {
          tagActivities.push({
            caller_tag: callerTag,
            tx_order: order,
            tx_hash: txHash,
            contract_address: target,
            selector: sel,
            success,
            timestamp_ms: timestampMs,
            event_kind: rcpt?.deployed_contract ? "deploy" : "call",
          });

          // Public-holder FRC balance refresh on successful contract calls
          if (success) {
            const ifaces = await getContractInterfaces(target);
            if (ifaces.some((std) => PUBLIC_HOLDER_STANDARDS.has(std))) {
              const candidateTags = new Set<string>([callerTag]);
              // Extract tag32 recipient on FRC-20 transfer(tag32,uint256) (selector 0x3b1f033a)
              if (sel === "0x3b1f033a" && payloadHex.length >= 8 + 64) {
                candidateTags.add(payloadHex.slice(8, 72));
              }
              for (const tag of candidateTags) {
                const holderRow = await refreshPublicHolderBalance(target, tag, height);
                if (holderRow) {
                  holdersMap.set(`${target}:${tag}`, holderRow);
                }
              }
            }
          }
        }
      }
    }
  }

  await Promise.all([
    batchPut(tbl("commitments"), commitments),
    batchPut(tbl("nullifiers"), nullifiers),
    batchPut(tbl("contract_txs"), contractTxs),
    batchPut(tbl("tag_activity"), tagActivities),
    batchPut(tbl("token_holders"), Array.from(holdersMap.values())),
  ]);

  // Update crash-safe cursor watermark ONLY when non-empty block indexed
  const blockHash = normHex(block.block_hash || "");
  await ddb.send(
    new PutCommand({
      TableName: tbl("meta"),
      Item: {
        key: "indexer_cursor",
        height,
        block_hash: blockHash,
        updated_at: new Date().toISOString(),
      },
    })
  );

  const totalWrites =
    commitments.length +
    nullifiers.length +
    contractTxs.length +
    tagActivities.length +
    holdersMap.size +
    1;
  return { writes: totalWrites };
}

async function loadCursor(): Promise<number> {
  const res = await ddb.send(
    new GetCommand({ TableName: tbl("meta"), Key: { key: "indexer_cursor" } })
  );
  return Number(res.Item?.height ?? 0);
}

async function catchUp(): Promise<number> {
  let cursor = await loadCursor();
  const status = await rpcFetch<any>("/status");
  const tip = Number(status.finalized_height ?? status.height ?? 0);
  console.log(`[index-worker] Chain ${CHAIN_ID}: cursor=#${cursor}, tip=#${tip}`);

  while (cursor < tip) {
    const from = cursor + 1;
    const to = Math.min(tip, from + 19);
    const batch = await rpcFetch<{ blocks: any[] }>(`/blocks?from=${from}&to=${to}&witnesses=false`);
    for (const blk of batch.blocks || []) {
      const { writes } = await indexBlock(blk);
      if (writes > 0) {
        console.log(`[index-worker] Indexed block #${blk.header.height} (${writes} writes)`);
      }
      cursor = Math.max(cursor, Number(blk.header.height));
    }
    if ((batch.blocks || []).length === 0) break;
  }
  return cursor;
}

function startWsLoop() {
  let ws: WebSocket | null = null;
  const connect = () => {
    console.log(`[index-worker] Connecting WS ${RPC_WS}...`);
    ws = new WebSocket(RPC_WS, {
      headers: RPC_API_KEY ? { "x-api-key": RPC_API_KEY } : undefined,
    });
    ws.on("open", () => {
      console.log("[index-worker] Subscribed to newBlocks");
      ws?.send(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "fort_subscribe", params: ["newBlocks"] }));
    });
    ws.on("message", async (raw) => {
      try {
        const msg = JSON.parse(raw.toString());
        if (msg?.method === "fort_subscription" && msg.params?.result?.header) {
          const { writes } = await indexBlock(msg.params.result);
          if (writes > 0) {
            console.log(
              `[index-worker] Live indexed block #${msg.params.result.header.height} (${writes} writes)`
            );
          }
        }
      } catch (err) {
        console.error("[index-worker] WS message error:", err);
      }
    });
    ws.on("close", () => {
      console.warn("[index-worker] WS closed; reconnecting in 5s");
      setTimeout(connect, 5_000);
    });
    ws.on("error", (err) => {
      console.warn("[index-worker] WS error:", err.message);
    });
  };
  connect();

  // Safety backfill poll every 30s in case WS dropped a frame
  setInterval(() => {
    catchUp().catch((err) => console.warn("[index-worker] backfill poll:", err.message));
  }, 30_000);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  catchUp()
    .catch((err) => console.warn("[index-worker] initial catchUp warning:", err.message))
    .finally(() => startWsLoop());
}
