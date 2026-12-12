import { describe, expect, it } from "vitest";
import { pretty, stateFor, visibleScenarios } from "./logic";

describe("scenario presentation", () => {
  it("does not treat network finality without a matched ledger as reconciliation", () => {
    expect(
      stateFor({
        assurance_outcome: "ABSTAIN",
        reconciliation_status: "MISMATCHED",
      } as never),
    ).toBe("Exception");
  });
  it("distinguishes a matched institutional consequence", () => {
    expect(
      stateFor({
        assurance_outcome: "GO",
        reconciliation_status: "MATCHED",
      } as never),
    ).toBe("Reconciled");
  });
  it("formats scenario identifiers for evidence lists", () => {
    expect(pretty("settlement-divergence")).toBe("Settlement Divergence");
    expect(pretty("STALE_OBSERVATION")).toBe("STALE OBSERVATION");
  });
  it("keeps search and state filters inside the Operations view", () => {
    const data = [
      { scenario: "institutional-asset-transfer" },
      { scenario: "beneficiary-substitution" },
    ] as never[];
    expect(visibleScenarios(data, "Overview", "beneficiary", "Exception")).toBe(
      data,
    );
    expect(
      visibleScenarios(data, "Operations", "beneficiary", "All states"),
    ).toHaveLength(1);
  });
});
