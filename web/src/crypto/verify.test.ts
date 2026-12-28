import { describe, expect, it } from "vitest";
import {
  computeFip104SupplyRoot,
  computeFip104SupplyRootV2,
  verifySupplySnapshotClientSide,
  type SupplySnapshotJson,
} from "./verify";

describe("client-side FIP-104 v1/v2 supply_root verification", () => {
  const genesisPolicy: SupplySnapshotJson = {
    genesis_initial_minted: "40000000000000000000000000",
    validator_rewards_emitted: "0",
    validator_pending_liabilities: "0",
    ecosystem_grants_emitted: "1500000000000000000000000",
    community_adoption_emitted: "500000000000000000000000",
    grexie_treasury_emitted: "1000000000000000000000000",
    security_research_emitted: "500000000000000000000000",
    sponsored_transactions_emitted: "0",
    total_base_fee_burned: "1482000000000000000000",
    total_contract_burned: "0",
    total_contract_custody: "84000000000000000000000",
    total_priority_tips_paid: "0",
    legacy_v5_frozen_public_tips: "0",
    total_emitted: "40000000000000000000000000",
    issued_net_of_burns: "39998518000000000000000000",
  };

  it("recomputes deterministic v1 supply_root when sponsored_transactions_emitted == 0", () => {
    const root = computeFip104SupplyRoot(genesisPolicy);
    expect(root).toMatch(/^0x[0-9a-f]{64}$/);

    const result = verifySupplySnapshotClientSide(genesisPolicy, 4314, root, root);
    expect(result.schemaVersion).toBe("fort:supply:v1:");
    expect(result.invariantsPassed).toBe(true);
    expect(result.matchesReportedRoot).toBe(true);
    expect(result.matchesHeaderRoot).toBe(true);
  });

  it("switches to FIP-104 v2 (fort:supply:v2:) when sponsored_transactions_emitted > 0", () => {
    const withSponsor: SupplySnapshotJson = {
      ...genesisPolicy,
      sponsored_transactions_emitted: "500000000000000000000000",
    };
    const rootAuto = computeFip104SupplyRoot(withSponsor);
    const rootV2 = computeFip104SupplyRootV2(withSponsor);
    expect(rootAuto).toBe(rootV2);

    const result = verifySupplySnapshotClientSide(withSponsor, 4314, rootV2, rootV2);
    expect(result.schemaVersion).toBe("fort:supply:v2:");
    expect(result.invariantsPassed).toBe(true);
    expect(result.matchesReportedRoot).toBe(true);
    expect(result.matchesHeaderRoot).toBe(true);
  });

  it("detects inflation above the 100M FORT hard cap or 5M FIP-116 pool cap", () => {
    const inflated: SupplySnapshotJson = {
      ...genesisPolicy,
      validator_rewards_emitted: "70000000000000000000000000",
      total_emitted: "110000000000000000000000000",
      issued_net_of_burns: "109998518000000000000000000",
    };
    const result = verifySupplySnapshotClientSide(inflated, 4134);
    expect(result.invariantsPassed).toBe(false);
    expect(result.checks[0].passed).toBe(false);

    const overCapSponsor: SupplySnapshotJson = {
      ...genesisPolicy,
      sponsored_transactions_emitted: "6000000000000000000000000",
    };
    const resSponsor = verifySupplySnapshotClientSide(overCapSponsor, 4314);
    expect(resSponsor.invariantsPassed).toBe(false);
    expect(resSponsor.checks[1].passed).toBe(false);
  });
});
