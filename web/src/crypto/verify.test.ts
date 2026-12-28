import { describe, expect, it } from "vitest";
import {
  computeFip104SupplyRoot,
  verifySupplySnapshotClientSide,
  type SupplySnapshotJson,
} from "./verify";

describe("client-side FIP-104 supply_root verification", () => {
  const genesisMainnet: SupplySnapshotJson = {
    genesis_initial_minted: "40000000000000000000000000",
    validator_rewards_emitted: "0",
    validator_pending_liabilities: "0",
    ecosystem_grants_emitted: "1500000000000000000000000",
    community_adoption_emitted: "1000000000000000000000000",
    grexie_treasury_emitted: "1000000000000000000000000",
    security_research_emitted: "500000000000000000000000",
    total_base_fee_burned: "1482000000000000000000",
    total_contract_burned: "0",
    total_contract_custody: "84000000000000000000000",
    total_priority_tips_paid: "0",
    legacy_v5_frozen_public_tips: "0",
    total_emitted: "40000000000000000000000000",
    issued_net_of_burns: "39998518000000000000000000",
  };

  it("recomputes deterministic supply_root and validates all 5 monetary conservation invariants", () => {
    const root = computeFip104SupplyRoot(genesisMainnet);
    expect(root).toMatch(/^0x[0-9a-f]{64}$/);

    const result = verifySupplySnapshotClientSide(genesisMainnet, 4134, root, root);
    expect(result.invariantsPassed).toBe(true);
    expect(result.matchesReportedRoot).toBe(true);
    expect(result.matchesHeaderRoot).toBe(true);
  });

  it("detects inflation above the 100M FORT hard cap", () => {
    const inflated: SupplySnapshotJson = {
      ...genesisMainnet,
      validator_rewards_emitted: "70000000000000000000000000",
      total_emitted: "110000000000000000000000000",
      issued_net_of_burns: "109998518000000000000000000",
    };
    const result = verifySupplySnapshotClientSide(inflated, 4134);
    expect(result.invariantsPassed).toBe(false);
    expect(result.checks[0].passed).toBe(false);
  });
});
