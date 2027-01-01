import type { SupplySnapshotJson, FinalityCertificateJson } from "../crypto/verify";
import type { AbiMethod } from "../codec/fip4";

export interface NodeStatus {
  version: string;
  chain_id: number;
  genesis_hash: string;
  protocol_version: number;
  consensus_mode: string;
  quorum_threshold: number;
  active_validators: number;
  excluded_validators?: string[];
  shielded_only: boolean;
  shielded_proposer_tips: boolean;
  height: number;
  finalized_height: number;
  history_complete: boolean;
  history_synced_floor: number;
  certificates_count: number;
  certificates_complete: boolean;
  earliest_historical_state_height?: number | null;
  note_tree_epoch: number;
  slot_ms: number;
  mempool_len: number;
  validator: string;
  trusted_validators: string[];
  shielded_verifier: string;
  state_root: string;
  accounts_root: string;
  note_root: string;
  nullifier_root: string;
  bft_round: number;
  bft_view_changes: number;
  current_leader?: string | null;
  committee_max_seats?: number;
  committee_total_weight?: number;
  committee_quorum_weight?: number;
}

export interface MempoolInfo {
  count: number;
  bytes: number;
  tx_hashes: string[];
}

export interface SupplyResponse {
  active: boolean;
  certified: boolean;
  status: string;
  chain_id: number;
  protocol_version: number;
  height: number;
  finalized_height: number;
  supply_root: string;
  header_supply_root: string | null;
  invariants_ok: boolean;
  snapshot: SupplySnapshotJson;
  liquidity_pool_custody?: string;
  advisory_pool_custody?: string;
  investor_pool_custody?: string;
  bug_bounty_custody?: string;
  pre_mainnet_bounty_custody?: string;
  post_mainnet_bounty_custody?: string;
  unspent_sponsor_budgets?: string;
  testnet_genesis_liquid?: string;
  deferred_escrow_total?: string;
  finality_certificate: FinalityCertificateJson | null;
}

export interface GithubRationaleVerifyResponse {
  status: "matched" | "mismatch" | "unavailable";
  expected_sha3_256: string;
  actual_sha3_256: string | null;
  bytes_len: number;
  excerpt: string | null;
  raw_url?: string;
  reason?: string;
}

export interface ValidatorsResponse {
  chain_id: number;
  height: number;
  finalized_height: number;
  consensus_mode: string;
  local_validator: string;
  validator_count: number;
  active_validator_count: number;
  quorum_threshold: number;
  trusted_validators: Array<{ address: string; address_hex: string }>;
  active_validators: string[];
  excluded_validators: string[];
  latest_finality_height?: number | null;
  latest_finality_block_hash?: string | null;
  latest_finality_signers?: Array<{ validator: string; sig_alg: string }>;
}

export interface CommitteeResponse {
  chain_id: number;
  height: number;
  protocol_version: number;
  allow_weighted_bft_committee: boolean;
  frozen_fallback: boolean;
  epoch: number;
  max_seats: number;
  seat_count: number;
  total_weight: string;
  quorum_weight: string;
  quorum_rule: string;
  max_validator_weight_bps: number;
  next_proposer: string | null;
  committee_root: string;
  seats: Array<{
    validator: string;
    operator_id: string;
    weight: number;
    weight_bps: number;
  }>;
}

export interface BlockHeaderJson {
  chain_id: number;
  genesis_hash?: string | number[] | null;
  protocol_version: number;
  upgrade_signal?: number | null;
  height: number;
  timestamp_ms: number;
  parent_hash: string | number[];
  state_root: string | number[];
  accounts_root: string | number[];
  note_root: string | number[];
  nullifier_root: string | number[];
  txs_root: string | number[];
  witness_root: string | number[];
  receipts_root: string | number[];
  base_fee_burned: string | number;
  priority_tips: string | number;
  proposer: string;
  proposer_sig_alg: string;
  proposer_pubkey: string | number[];
  proposer_sig: string | number[];
  round?: number;
  parent_qc_hash?: string | number[] | null;
  evidence_root?: string | number[] | null;
  committee_root?: string | number[] | null;
  supply_root?: string | number[] | null;
  batch_seal_root?: string | number[] | null;
  beacon_root?: string | number[] | null;
  storage_root?: string | number[] | null;
  archive_manifest_root?: string | number[] | null;
}

export interface EncryptedNoteRpc {
  kem_ciphertext: string | number[];
  ephemeral_tag: string | number[];
  ciphertext: string | number[];
  mac: string | number[];
}

export interface ShieldedTxBodyRpc {
  anchor_root: string | number[];
  nullifiers: Array<string | number[]>;
  output_commitments: Array<string | number[]>;
  encrypted_notes: EncryptedNoteRpc[];
  attached_value_commitment: string | number[];
  disclosed_value?: string | number | null;
  has_mode_b_deposit?: boolean;
  fee: string | number;
  caller_tag: string | number[];
  target_contract?: string | null;
  deploy_salt?: string | number[] | null;
  payload: string | number[];
  fee_sponsor?: {
    sponsor_id: string | number[];
    sponsor_nonce: number;
    max_sponsored_fee: string | number;
    expiry_height: number;
    target_scope?: string | null;
  } | null;
}

export interface TxBodyRpc {
  chain_id: number;
  gas_limit: number;
  gas_price: string | number;
  read_set?: unknown[];
  write_set?: unknown[];
  kind:
    | { Shielded: ShieldedTxBodyRpc }
    | { Public: Record<string, any> }
    | { System: Record<string, any> };
}

export interface TxReceiptRpc {
  tx_hash: string | number[];
  block_height: number;
  tx_index: number;
  success: boolean;
  status: string;
  fuel_consumed: number;
  gas_paid: string | number;
  base_fee_burned: string | number;
  priority_tip: string | number;
  deployed_contract?: string | null;
  output: string | number[];
  events?: Array<string | number[]>;
}

export interface DecodedLogRpc {
  block_height: number;
  block_hash: string;
  timestamp_ms: number;
  tx_hash: string;
  tx_index: number;
  log_index: number;
  address?: string | null;
  address_hex?: string | null;
  event_name?: string | null;
  topic0?: string | null;
  argc?: number | null;
  args_hex?: string | null;
  data_hex: string;
  removed: boolean;
}

export interface BlockRpc {
  header: BlockHeaderJson;
  block_hash?: string;
  tx_count?: number;
  finalized?: boolean;
  tx_hashes?: string[];
  txs: TxBodyRpc[];
  witnesses?: unknown[];
  receipts: TxReceiptRpc[];
  batch_seal?: unknown;
  batch_seals?: unknown[];
  bft_qc?: unknown;
}

export interface TxLookupRpc {
  tx_hash: string;
  block_height?: number;
  block_hash?: string;
  timestamp_ms?: number;
  tx_index?: number;
  status: string;
  finalized: boolean;
  body?: TxBodyRpc;
  witness?: Record<string, any> | null;
  receipt?: TxReceiptRpc;
  decoded_logs?: DecodedLogRpc[];
}

export interface CodeInfoRpc {
  address: string;
  address_hex: string;
  height: number;
  has_code: boolean;
  code_hash: string | null;
  code_size: number;
  bytecode_hex: string | null;
  storage_mode: string | null;
  storage_root: string;
  immutable_vesting: boolean;
  pending_creator_init: string | null;
  proxy: {
    is_fip1967_proxy: boolean;
    implementation: { address: string; address_hex: string } | null;
    admin_hex: string | null;
    timelock_hex: string | null;
    frozen: boolean;
  };
}

export interface CustodyInfoRpc {
  contract: string;
  custody_balance: string;
  reserved_total: string;
  free_balance: string;
  active_bucket_count: number;
  immutable_vesting: boolean;
  fip115_active: boolean;
  height: number;
}

export interface CustodyBucketRpc {
  contract: string;
  bucket_id: string;
  exists: boolean;
  epoch?: number;
  owner_id?: string;
  beneficiary_id?: string;
  balance?: string;
  encumbered_balance?: string;
  unencumbered_balance?: string;
  acceptance_expiry?: number;
  final_reclaim_height?: number;
  state?: string;
  effective_state?: string;
  height: number;
}

// --- DynamoDB Secondary Index Models ---

export interface ContractRecord {
  address: string;
  deploy_height: number;
  deploy_tx?: string;
  code_hash?: string;
  interfaces: string[];
  name?: string;
  symbol?: string;
  decimals?: number;
  verified: boolean;
  verification_level?: "reproducible_source_match" | "bytecode_artifact_match" | "reference_source_unrebuilt";
  description?: string;
  code_size?: number;
}

export interface TokenHolderRecord {
  contract_address: string;
  holder_tag32: string;
  balance_u256: string;
  balance_rank?: string;
  last_height: number;
}

export interface NftItemRecord {
  contract_address: string;
  token_id_hex: string;
  owner_tag32: string;
  supply: string;
  token_uri?: string;
  last_height: number;
}

export interface ContractTxRecord {
  contract_address: string;
  tx_order: string;
  tx_hash: string;
  block_height?: number;
  selector?: string;
  caller_tag?: string;
  success: boolean;
  fuel: number;
  timestamp_ms: number;
  kind: string;
}

export interface TagActivityRecord {
  caller_tag: string;
  tx_order: string;
  tx_hash: string;
  contract_address: string;
  selector?: string;
  success: boolean;
  timestamp_ms: number;
  event_kind: string;
}

export interface RawForcAbiEntry {
  kind?: string;
  type?: string;
  name?: string;
  signature?: string;
  selector?: string;
  inputs?: Array<{ name?: string; type: string; private?: boolean }>;
  outputs?: Array<{ name?: string; type: string }>;
  mutability?: string;
  stateMutability?: string;
  l2CircuitId?: string;
  description?: string;
}

export interface RawForcAbiDocument {
  compiler?: string;
  contract?: string;
  interface_ids?: Array<[string, string]>;
  entries?: RawForcAbiEntry[];
  circuits?: Array<{
    function_name?: string;
    name?: string;
    verifier_id: string;
  }>;
}

export interface VerifiedLayoutField {
  name: string;
  type?: string;
  ty?: string;
  slot: string | number;
  offset?: number;
  description?: string;
}

export interface VerifiedSourceBundle {
  address: string;
  verified: boolean;
  verification_level?: "reproducible_source_match" | "bytecode_artifact_match" | "reference_source_unrebuilt";
  onchain_matched?: boolean;
  stale_verification?: boolean;
  code_hash?: string;
  code_sha256: string;
  forc_version: string;
  forc_binary_sha256?: string;
  storage_target: "slots" | "legacy";
  init_args_hex?: string;
  verified_at: string;
  vfs_path?: string;
  files?: Record<string, string>;
  abi?: AbiMethod[] | RawForcAbiEntry[] | RawForcAbiDocument;
  layout?: {
    version?: string;
    format?: string;
    contract?: string;
    fields?: VerifiedLayoutField[];
    storage?: VerifiedLayoutField[];
  };
  l2_circuits?: Array<{ name?: string; function_name?: string; verifier_id: string }>;
}

export interface UniversalSearchHit {
  kind: "block" | "tx" | "contract" | "commitment" | "nullifier" | "tag32";
  id: string;
  title: string;
  subtitle?: string;
  route: string;
  badge?: string;
}
