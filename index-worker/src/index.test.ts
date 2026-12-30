import { BatchWriteCommand, GetCommand, PutCommand, ScanCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { describe, expect, it } from "vitest";
import {
  batchPutWithClient,
  createIndexer,
  dedupeByKeys,
  sanitizeMetadataString,
  type DdbLike,
} from "./index.js";

class MockDdb implements DdbLike {
  tables = new Map<string, Map<string, Record<string, unknown>>>();
  failUnprocessedForTable: string | null = null;
  updateCommands: Array<{ table: string; expr: string; key: any; vals: any }> = [];

  private tblMap(name: string) {
    let m = this.tables.get(name);
    if (!m) {
      m = new Map();
      this.tables.set(name, m);
    }
    return m;
  }

  async send(cmd: any): Promise<any> {
    if (cmd instanceof GetCommand) {
      const { TableName, Key } = cmd.input;
      const k = JSON.stringify(Key);
      return { Item: this.tblMap(TableName!).get(k) };
    }
    if (cmd instanceof PutCommand) {
      const { TableName, Item } = cmd.input;
      const pk =
        Item?.key !== undefined
          ? JSON.stringify({ key: Item.key })
          : Item?.address !== undefined
            ? JSON.stringify({ address: Item.address })
            : JSON.stringify(Item);
      this.tblMap(TableName!).set(pk, { ...Item });
      return {};
    }
    if (cmd instanceof UpdateCommand) {
      const { TableName, Key, UpdateExpression, ExpressionAttributeValues } = cmd.input;
      this.updateCommands.push({
        table: TableName!,
        expr: UpdateExpression || "",
        key: Key,
        vals: ExpressionAttributeValues,
      });
      const m = this.tblMap(TableName!);
      const k = JSON.stringify(Key);
      const existing = m.get(k) || { ...Key };
      // Simulate `verified = if_not_exists(verified, :vfalse)`
      if (existing.verified === undefined) {
        existing.verified = ExpressionAttributeValues?.[":vfalse"] ?? false;
      }
      if (ExpressionAttributeValues?.[":ifaces"]) {
        existing.interfaces = ExpressionAttributeValues[":ifaces"];
      }
      if (existing.name === undefined && ExpressionAttributeValues?.[":n"]) {
        existing.name = ExpressionAttributeValues[":n"];
      }
      m.set(k, existing);
      return {};
    }
    if (cmd instanceof ScanCommand) {
      const { TableName } = cmd.input;
      const items = Array.from(this.tblMap(TableName!).values());
      return { Items: items };
    }
    if (cmd instanceof BatchWriteCommand) {
      const reqItems = cmd.input.RequestItems || {};
      const unprocessed: Record<string, any[]> = {};
      for (const [tableName, ops] of Object.entries(reqItems)) {
        if (this.failUnprocessedForTable === tableName) {
          unprocessed[tableName] = ops as any[];
          continue;
        }
        for (const op of ops as any[]) {
          if (op.PutRequest?.Item) {
            const it = op.PutRequest.Item;
            const k = JSON.stringify(it);
            this.tblMap(tableName).set(k, it);
          } else if (op.DeleteRequest?.Key) {
            const delKey = op.DeleteRequest.Key;
            const tbl = this.tblMap(tableName);
            for (const [k, row] of tbl.entries()) {
              const matches = Object.entries(delKey).every(([f, v]) => row[f] === v);
              if (matches) tbl.delete(k);
            }
          }
        }
      }
      return Object.keys(unprocessed).length > 0 ? { UnprocessedItems: unprocessed } : {};
    }
    return {};
  }
}

function makeBlock(
  height: number,
  opts?: { hash?: string; parentHash?: string; withTx?: boolean; txSuccess?: boolean }
) {
  const hash = opts?.hash || height.toString(16).padStart(64, "0");
  const parentHash =
    opts?.parentHash ?? (height > 0 ? (height - 1).toString(16).padStart(64, "0") : "0".repeat(64));
  const txSuccess = opts?.txSuccess ?? true;
  if (!opts?.withTx) {
    return {
      header: { height, parent_hash: parentHash, timestamp_ms: 1700000000000 + height * 1000 },
      block_hash: hash,
      txs: [],
      receipts: [],
    };
  }
  const txHash = `aa${height.toString(16).padStart(62, "0")}`;
  return {
    header: { height, parent_hash: parentHash, timestamp_ms: 1700000000000 + height * 1000 },
    block_hash: hash,
    txs: [
      {
        kind: {
          Shielded: {
            output_commitments: ["11".repeat(32)],
            nullifiers: ["22".repeat(32)],
            payload: "3b1f033a" + "33".repeat(32) + "01".padEnd(64, "0"),
            caller_tag: "44".repeat(32),
            target_contract: "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9",
          },
        },
      },
    ],
    receipts: [
      {
        tx_hash: txHash,
        success: txSuccess,
        fuel_consumed: 1000,
      },
    ],
  };
}

describe("index-worker reliability & security invariants (FORTSCAN-016, FORTSCAN-018, Astra FORTSCAN-004, EXPLORER-003)", () => {
  it("deduplicates batchPut items by primary key and throws on persistent UnprocessedItems", async () => {
    const deduped = dedupeByKeys(
      [
        { commitment: "aa", v: 1 },
        { commitment: "aa", v: 2 },
        { commitment: "bb", v: 3 },
      ],
      ["commitment"]
    );
    expect(deduped).toEqual([
      { commitment: "aa", v: 2 },
      { commitment: "bb", v: 3 },
    ]);

    const ddb = new MockDdb();
    ddb.failUnprocessedForTable = "fortscan_4314_commitments";
    await expect(
      batchPutWithClient(
        ddb,
        "fortscan_4314_commitments",
        [{ commitment: "11".repeat(32), block_height: 1 }],
        ["commitment"],
        0
      )
    ).rejects.toThrow(/unprocessed item/);
  });

  it("never advances cursor past residual UnprocessedItems or out-of-order live WS gaps (10 -> 12)", async () => {
    const ddb = new MockDdb();
    const genesis = "79".repeat(32);
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_meta",
        Item: { key: "indexer_cursor", height: 10, block_hash: "0a".padStart(64, "0"), genesis_hash: genesis },
      })
    );

    const blocks: Record<number, any> = {
      11: makeBlock(11, { withTx: true }),
      12: makeBlock(12, { withTx: true }),
    };

    const indexer = createIndexer({
      chainId: 4314,
      tablePrefix: "fortscan",
      ddb,
      retryBaseDelayMs: 0,
      rpcFetch: async <T>(p: string): Promise<T> => {
        if (p === "/status") return { finalized_height: 12, genesis_hash: genesis } as T;
        if (p === "/block-header/10") return { block_hash: "0a".padStart(64, "0") } as T;
        if (p.startsWith("/blocks?")) return { blocks: [blocks[11], blocks[12]] } as T;
        throw new Error(`unexpected ${p}`);
      },
    });

    // Inject UnprocessedItems on block 11 -> catchUp MUST fail and keep cursor at 10!
    ddb.failUnprocessedForTable = "fortscan_4314_commitments";
    await expect(indexer.catchUp()).rejects.toThrow(/unprocessed/);
    expect((await indexer.loadCursor()).height).toBe(10);

    // Clear fault; send live WS block 12 while cursor is 10 -> must detect gap & backfill 11 THEN 12!
    ddb.failUnprocessedForTable = null;
    await indexer.handleLiveBlock(blocks[12]);
    expect((await indexer.loadCursor()).height).toBe(12);
    // Both blocks 11 and 12 must have been written to contract_txs
    const cTxs = ddb.tables.get("fortscan_4314_contract_txs");
    expect(cTxs?.size).toBe(2);
  });

  it("preserves verified=true on contracts and caps oversized name/symbol strings", async () => {
    const ddb = new MockDdb();
    const addr = "fort1dqcqq93c6x6ur2eyl4g7kmj5vzmh9exnwtx8wevajg2v9mjy576q4zrwv9";
    // Pre-seed a verified contract
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_contracts",
        Item: { address: addr, name: "VerifiedToken", verified: true },
      })
    );

    const longStr = "A".repeat(500);
    const encFip4Str = (s: string) => {
      const b = Buffer.from(s, "utf8");
      const out = Buffer.alloc(2 + b.length);
      out.writeUInt16LE(b.length, 0);
      b.copy(out, 2);
      return out.toString("hex");
    };

    const indexer = createIndexer({
      chainId: 4314,
      tablePrefix: "fortscan",
      ddb,
      retryBaseDelayMs: 0,
      rpcFetch: async <T>(p: string, init?: RequestInit): Promise<T> => {
        if (p.startsWith("/code/")) return { has_code: true, code_hash: "cc".repeat(32), code_size: 1234 } as T;
        if (p === "/call") {
          const body = JSON.parse(String(init?.body || "{}"));
          if (body.data_hex.startsWith("80ada41b")) return { output_hex: "00" } as T;
          return { output_hex: encFip4Str(longStr) } as T;
        }
        return {} as T;
      },
    });

    await indexer.detectAndIndexContract(addr, 100, "ff".repeat(32));
    const stored = ddb.tables.get("fortscan_4314_contracts")?.get(JSON.stringify({ address: addr }));
    expect(stored?.verified).toBe(true);
    expect(stored?.name).toBe("VerifiedToken");

    const contractUpdate = ddb.updateCommands.find((u) => u.table === "fortscan_4314_contracts");
    expect(contractUpdate?.expr).toContain("if_not_exists(verified");
    expect(String(contractUpdate?.vals[":n"]).length).toBeLessThanOrEqual(64);
    expect(String(contractUpdate?.vals[":sym"]).length).toBeLessThanOrEqual(16);
    expect(sanitizeMetadataString("  hello\x00world  ", 8)).toBe("hellowor");
  });

  it("skips commitments and nullifiers for failed transactions, purges stale rows on genesis reset, and verifies parent_hash in handleLiveBlock", async () => {
    const ddb = new MockDdb();
    const oldGenesis = "11".repeat(32);
    const newGenesis = "99".repeat(32);
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_meta",
        Item: { key: "indexer_cursor", height: 500, block_hash: "aa".repeat(32), genesis_hash: oldGenesis },
      })
    );
    // Pre-populate stale rows from old genesis
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_commitments",
        Item: { commitment: "de".repeat(32), block_height: 499, tx_hash: "ab".repeat(32), output_index: 0 },
      })
    );

    const indexer = createIndexer({
      chainId: 4314,
      tablePrefix: "fortscan",
      ddb,
      retryBaseDelayMs: 0,
      allowChainResetPurge: true,
      resetConfirmPolls: 1,
      rpcFetch: async <T>(p: string): Promise<T> => {
        if (p === "/status") return { finalized_height: 2, genesis_hash: newGenesis } as T;
        if (p === "/finality/latest") {
          return {
            chain_id: 4314,
            height: 2,
            genesis_hash: newGenesis,
            block_hash: "02".padStart(64, "0"),
            attestations: [{ validator: "fort1v1" }],
          } as T;
        }
        if (p.startsWith("/block/1")) return { block_hash: "01".padStart(64, "0") } as T;
        if (p.startsWith("/blocks?")) {
          return {
            blocks: [
              makeBlock(1, { withTx: true, txSuccess: false }),
              makeBlock(2, { withTx: false }),
            ],
          } as T;
        }
        throw new Error(`unexpected ${p}`);
      },
    });

    const newHeight = await indexer.catchUp();
    expect(newHeight).toBe(2);
    expect((await indexer.loadCursor()).genesis_hash).toBe(newGenesis);
    // Stale commitment from old genesis MUST have been purged; failed tx at height 1 must NOT write commitments/nullifiers
    expect(ddb.tables.get("fortscan_4314_commitments")?.size ?? 0).toBe(0);
    expect(ddb.tables.get("fortscan_4314_nullifiers")?.size ?? 0).toBe(0);
    expect(ddb.tables.get("fortscan_4314_contract_txs")?.size).toBe(1);

    // Live block #3 with mismatched parent_hash MUST trigger parentMismatch (NOT blindly index!)
    const forkedBlock3 = makeBlock(3, {
      withTx: true,
      parentHash: "ff".repeat(32),
    });
    const liveRes = await indexer.handleLiveBlock(forkedBlock3);
    expect(liveRes.parentMismatch).toBe(true);
    expect(liveRes.indexed).toBe(false);
    expect((await indexer.loadCursor()).height).toBe(2);
    // tag_activity MUST NOT be populated by default (`EXPLORER-006`)
    expect(ddb.tables.get("fortscan_4314_tag_activity")?.size ?? 0).toBe(0);
  });

  it("auto-purges and re-indexes from height 1 when cursor is ahead of tip (3522 > 3) with reused genesis_hash (EXPLORER-003)", async () => {
    const ddb = new MockDdb();
    const reusedGenesis = "79".repeat(32);
    const newBlk1Hash = "b1".repeat(32);
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_meta",
        Item: {
          key: "indexer_cursor",
          height: 3522,
          block_hash: "aa".repeat(32),
          genesis_hash: reusedGenesis,
          indexed_block1_hash: "00".repeat(32),
        },
      })
    );
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_directory",
        Item: { category: "ALL", deploy_rank: "999999996566#fort1stale", address: "fort1stale", verified: true },
      })
    );

    const indexer = createIndexer({
      chainId: 4314,
      tablePrefix: "fortscan",
      ddb,
      retryBaseDelayMs: 0,
      allowChainResetPurge: true,
      resetConfirmPolls: 1,
      rpcFetch: async <T>(p: string): Promise<T> => {
        if (p === "/status") return { finalized_height: 3, genesis_hash: reusedGenesis } as T;
        if (p === "/finality/latest") {
          return {
            chain_id: 4314,
            height: 3,
            genesis_hash: reusedGenesis,
            block_hash: "03".padStart(64, "0"),
            attestations: [{ validator: "fort1v1" }],
          } as T;
        }
        if (p.startsWith("/block/1")) return { block_hash: newBlk1Hash } as T;
        if (p.startsWith("/blocks?from=1&to=3")) {
          return {
            blocks: [
              makeBlock(1, { hash: newBlk1Hash, withTx: true }),
              makeBlock(2, { parentHash: newBlk1Hash, withTx: false }),
              makeBlock(3, { withTx: false }),
            ],
          } as T;
        }
        throw new Error(`unexpected ${p}`);
      },
    });

    const newH = await indexer.catchUp();
    expect(newH).toBe(3);
    const cur = await indexer.loadCursor();
    expect(cur.height).toBe(3);
    expect(cur.indexed_block1_hash).toBe(newBlk1Hash);
    // Stale directory entry from pre-reset height 3522 MUST be purged
    expect(ddb.tables.get("fortscan_4314_directory")?.size ?? 0).toBe(0);
    // Block #1 tx MUST be indexed on the new chain
    expect(ddb.tables.get("fortscan_4314_commitments")?.size).toBe(1);
  });

  it("auto-purges and re-indexes from height 1 when genesis_hash is reused AND tip >= cursor but block #1 hash changed (EXPLORER-003)", async () => {
    const ddb = new MockDdb();
    const reusedGenesis = "79".repeat(32);
    const oldBlk1Hash = "11".repeat(32);
    const newBlk1Hash = "99".repeat(32);
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_meta",
        Item: {
          key: "indexer_cursor",
          height: 2,
          block_hash: "22".repeat(32),
          genesis_hash: reusedGenesis,
          indexed_block1_hash: oldBlk1Hash,
        },
      })
    );
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_commitments",
        Item: { commitment: "de".repeat(32), block_height: 2, tx_hash: "ab".repeat(32), output_index: 0 },
      })
    );

    const indexer = createIndexer({
      chainId: 4314,
      tablePrefix: "fortscan",
      ddb,
      retryBaseDelayMs: 0,
      enableTagActivityIndex: true,
      allowChainResetPurge: true,
      resetConfirmPolls: 1,
      rpcFetch: async <T>(p: string): Promise<T> => {
        if (p === "/status") return { finalized_height: 3, genesis_hash: reusedGenesis } as T;
        if (p === "/finality/latest") {
          return {
            chain_id: 4314,
            height: 3,
            genesis_hash: reusedGenesis,
            block_hash: "03".padStart(64, "0"),
            attestations: [{ validator: "fort1v1" }],
          } as T;
        }
        if (p.startsWith("/block/1")) return { block_hash: newBlk1Hash } as T;
        if (p.startsWith("/blocks?from=1&to=3")) {
          return {
            blocks: [
              makeBlock(1, { hash: newBlk1Hash, withTx: true }),
              makeBlock(2, { parentHash: newBlk1Hash, withTx: false }),
              makeBlock(3, { withTx: false }),
            ],
          } as T;
        }
        throw new Error(`unexpected ${p}`);
      },
    });

    const newH = await indexer.catchUp();
    expect(newH).toBe(3);
    const cur = await indexer.loadCursor();
    expect(cur.indexed_block1_hash).toBe(newBlk1Hash);
    // Stale commitment ("de"...) purged and replaced ONLY with new block #1 commitment ("11"...)
    const cms = Array.from(ddb.tables.get("fortscan_4314_commitments")?.values() ?? []);
    expect(cms).toHaveLength(1);
    expect(cms[0].block_height).toBe(1);
    // With explicit enableTagActivityIndex: true, tag_activity IS recorded
    expect(ddb.tables.get("fortscan_4314_tag_activity")?.size).toBe(1);
  });

  it("EXPLORER-008: unconditionally refuses destructive purge on Mainnet 4134 even if allowChainResetPurge=true", async () => {
    const ddb = new MockDdb();
    const oldGenesis = "11".repeat(32);
    const newGenesis = "22".repeat(32);
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4134_meta",
        Item: { key: "indexer_cursor", height: 500, block_hash: "aa".repeat(32), genesis_hash: oldGenesis },
      })
    );
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4134_commitments",
        Item: { commitment: "de".repeat(32), block_height: 499, tx_hash: "ab".repeat(32), output_index: 0 },
      })
    );

    const indexer = createIndexer({
      chainId: 4134,
      tablePrefix: "fortscan",
      ddb,
      retryBaseDelayMs: 0,
      allowChainResetPurge: true,
      resetConfirmPolls: 1,
      rpcFetch: async <T>(p: string): Promise<T> => {
        if (p === "/status") return { finalized_height: 10, genesis_hash: newGenesis } as T;
        if (p.startsWith("/block/1")) return { block_hash: "01".padStart(64, "0") } as T;
        throw new Error(`unexpected ${p}`);
      },
    });

    await expect(indexer.catchUp()).rejects.toThrow(/EXPLORER-008.*Mainnet chain 4134/);
    expect(ddb.tables.get("fortscan_4134_commitments")?.size).toBe(1);
    expect((await indexer.loadCursor()).height).toBe(500);
  });

  it("EXPLORER-008: refuses purge on missing opt-in, malformed/tip=0 status, missing finality cert, and requires 3 consecutive confirming polls", async () => {
    const ddb = new MockDdb();
    const oldGenesis = "11".repeat(32);
    const newGenesis = "99".repeat(32);
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_meta",
        Item: { key: "indexer_cursor", height: 100, block_hash: "aa".repeat(32), genesis_hash: oldGenesis },
      })
    );
    await ddb.send(
      new PutCommand({
        TableName: "fortscan_4314_commitments",
        Item: { commitment: "de".repeat(32), block_height: 99, tx_hash: "ab".repeat(32), output_index: 0 },
      })
    );

    // 1. Default allowChainResetPurge=false MUST refuse purge on testnet
    const disabledIndexer = createIndexer({
      chainId: 4314,
      tablePrefix: "fortscan",
      ddb,
      retryBaseDelayMs: 0,
      rpcFetch: async <T>(p: string): Promise<T> => {
        if (p === "/status") return { finalized_height: 5, genesis_hash: newGenesis } as T;
        if (p.startsWith("/block/1")) return { block_hash: "01".padStart(64, "0") } as T;
        throw new Error(`unexpected ${p}`);
      },
    });
    await expect(disabledIndexer.catchUp()).rejects.toThrow(/ALLOW_CHAIN_RESET_PURGE is disabled/);
    expect(ddb.tables.get("fortscan_4314_commitments")?.size).toBe(1);

    // 2. Restarting/lagging replica returning tip=0 or missing /finality/latest MUST NOT purge
    let mode: "tip0" | "badCert" | "confirm" = "tip0";
    const guardedIndexer = createIndexer({
      chainId: 4314,
      tablePrefix: "fortscan",
      ddb,
      retryBaseDelayMs: 0,
      allowChainResetPurge: true,
      resetConfirmPolls: 3,
      rpcFetch: async <T>(p: string): Promise<T> => {
        if (p === "/status") {
          if (mode === "tip0") return { finalized_height: 0, genesis_hash: newGenesis } as T;
          return { finalized_height: 2, genesis_hash: newGenesis } as T;
        }
        if (p === "/finality/latest") {
          if (mode === "badCert") return { height: 2, genesis_hash: oldGenesis, attestations: [] } as T;
          return {
            chain_id: 4314,
            height: 2,
            genesis_hash: newGenesis,
            block_hash: "02".padStart(64, "0"),
            attestations: [{ validator: "fort1v1" }],
          } as T;
        }
        if (p.startsWith("/block/1")) return { block_hash: "01".padStart(64, "0") } as T;
        if (p.startsWith("/blocks?")) {
          return { blocks: [makeBlock(1, { withTx: false }), makeBlock(2, { withTx: false })] } as T;
        }
        throw new Error(`unexpected ${p}`);
      },
    });

    await expect(guardedIndexer.catchUp()).rejects.toThrow(/tip=0/);
    expect(ddb.tables.get("fortscan_4314_commitments")?.size).toBe(1);

    mode = "badCert";
    await expect(guardedIndexer.catchUp()).rejects.toThrow(/finality\/latest/);
    expect(ddb.tables.get("fortscan_4314_commitments")?.size).toBe(1);

    // 3. Requires 3 consecutive matching polls before actually purging!
    mode = "confirm";
    await expect(guardedIndexer.catchUp()).rejects.toThrow(/confirmation pending \(1\/3\)/);
    expect(ddb.tables.get("fortscan_4314_commitments")?.size).toBe(1);
    await expect(guardedIndexer.catchUp()).rejects.toThrow(/confirmation pending \(2\/3\)/);
    expect(ddb.tables.get("fortscan_4314_commitments")?.size).toBe(1);

    // 3rd consecutive confirming poll executes the purge and indexes cleanly
    expect(await guardedIndexer.catchUp()).toBe(2);
    expect(ddb.tables.get("fortscan_4314_commitments")?.size ?? 0).toBe(0);
    expect((await guardedIndexer.loadCursor()).genesis_hash).toBe(newGenesis);
  });
});
