# Fortscan (`fortscan.grexie.com`)

**Open-source, ad-free, Routescan-grade block explorer for Fortitude (`FORT`)** — built natively on [Solid Hosted](https://solid.grexie.com), backed by a clean **10-table AWS DynamoDB** secondary index, and architected around strict **wallet-isolated zero-key-exposure** security with [Honeypot](https://honeypot.grexie.com).

## Architecture

| Component | Path | Role |
|---|---|---|
| **Web SPA** | `web/` | Vite + React 19 + TypeScript + Tailwind Routescan-style UI (light/dark, 1px hairline cards, `tabular-nums`, zero ads). Includes `@fortscan/codec` (FIP-4 binary ABI, SHA3-256 selectors, Bech32m `fort1...`, `forlica-slots-v1` mapping helper) and in-browser FIP-104 `supply_root` & ML-DSA-65 `FinalityCertificate` verifiers. |
| **Solid Hosted App** | `solid-app/` | Single portable multi-VFS `.solid` WASI Preview 2 server (`fortscan.solid`, ~990 KB) serving pre-gzipped `/public` SPA assets, allowlisted Archive RPC proxy with in-process LRU + Cloudflare-for-SaaS immutable/SWR headers, AWS SigV4 DynamoDB reader across all 10 tables, and `solid-storage` `/sources` VFS reader. |
| **Wallet RPC Contract** | `packages/fort-wallet-rpc/` | Shared TypeScript interfaces & Zod schemas for Honeypot's origin-isolated **Read-Only View Oracle** (`viewing_dk` only, 30m TTL, 64-note cap, blinding stripped) and **Contract Write Bridge** (per-tx simulation & user confirmation). |
| **Index Worker** | `index-worker/` | Consumes Archive RPC `newBlocks` WebSocket + historical backfill and writes compact (<1 KB) records into the 10 `fortscan_<chainId>_*` DynamoDB tables via `BatchWriteItem` (**0 writes on empty BFT blocks**). |
| **Forlica Verifier** | `verifier/` | Sandboxed `forc build` deterministic compiler verifying `SHA-256(out.solid) == on-chain code_hash`, publishing source + ABI + slot layout bundles to S3 `/sources`, and updating DynamoDB. |
| **Infrastructure** | `deploy/` | Terraform (`deploy/terraform/`), idempotent AWS CLI provisioner (`deploy/provision-aws.sh`), and Phase 2 `solid-stack.yml`. |

## Clean 10-Table AWS DynamoDB Schema (`fortscan_<chainId>_*`)

1. `fortscan_<id>_contracts` (`address`)
2. `fortscan_<id>_directory` (`category`, `deploy_rank`)
3. `fortscan_<id>_token_holders` (`contract_address`, `holder_tag32` + sparse GSI `by_balance`)
4. `fortscan_<id>_nft_items` (`contract_address`, `token_id_hex`)
5. `fortscan_<id>_commitments` (`commitment`)
6. `fortscan_<id>_nullifiers` (`nullifier`)
7. `fortscan_<id>_contract_txs` (`contract_address`, `tx_order`)
8. `fortscan_<id>_tag_activity` (`caller_tag`, `tx_order`)
9. `fortscan_<id>_verified_sources` (`address`)
10. `fortscan_<id>_meta` (`key`)

## Security Invariant — Zero Key Exposure

Neither `viewing_dk` nor `spend_sk` ever touches Fortscan servers or Fortscan browser JS memory:
- Read-only note decryption runs inside `https://honeypot.grexie.com/oracle-bridge` via origin-isolated `MessageChannel` (`fort_connectViewSession`, `fort_decryptNotes`, `fort_decryptContractActivity`, `fort_exportAuditReceipt`).
- Contract writes (`fort_requestWriteCall`) simulate, prompt explicit user approval (`X-Frame-Options: DENY`), prove FTKOAL01 / FTL2PF01 STARKs locally inside Honeypot, submit to `fort-node`, and return `txHash` for inline finality tracking.

## Quick Build & Test

```bash
npm install
chmod +x build.sh
./build.sh
```

## License

Dual-licensed under MIT or Apache-2.0.
