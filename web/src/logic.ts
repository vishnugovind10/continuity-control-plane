export type Scenario = {
  scenario: string;
  intent_id: string;
  decision: string;
  assurance_outcome: string;
  execution_status: string;
  network_finality: boolean;
  reconciliation_status: string;
  institutional_settlement: boolean;
  evidence_integrity: string;
  assurance_reason_codes: string[];
  adversarial_checks?: {
    multi_agent_aggregate_exposure?: {
      institutional_limit: string;
      agent_payments: Array<{
        agent: string;
        amount: string;
        exposure_before: string;
        decision: string;
        reason_codes: string[];
      }>;
      rejected_agent: string;
      reason_codes: string[];
    };
    proven_non_acceptance?: {
      alternative_receipt_status: string;
      idempotency_key_reused: boolean;
    };
    ambiguous_timeout?: {
      stopped_without_retry: boolean;
    };
  };
  evidence_bundle: Record<string, any>;
};

export type View = "Overview" | "Operations" | "Evidence" | "Policies" | "Live API";

export const names = [
  "institutional-asset-transfer",
  "agentic-payment",
  "settlement-divergence",
  "beneficiary-substitution",
  "pqc-downgrade",
  "infrastructure-failure",
  "resource-action-authority",
  "partial-settlement",
];

export const displayNames: Record<string, string> = {
  "institutional-asset-transfer": "Treasury settlement",
  "agentic-payment": "Agentic payment",
  "settlement-divergence": "Tokenized bond delivery",
  "beneficiary-substitution": "Liquidity transfer",
  "pqc-downgrade": "Cryptographic downgrade",
  "infrastructure-failure": "Infrastructure recovery",
  "resource-action-authority": "Resource access check",
  "partial-settlement": "Partial settlement",
};

export const counterparties = [
  "Northstar Bank",
  "Meridian Custody",
  "Atlas Markets",
  "Cedar Trust",
  "Orion Infrastructure",
  "Harbor Ledger",
  "Aster Protocol",
  "Cedar Trust",
];

export const amounts = [
  "EUR 2.4m",
  "EUR 850k",
  "EUR 1.1m",
  "EUR 620k",
  "EUR 3.0m",
  "EUR 410k",
  "EUR 75k",
  "EUR 125k",
];

export const pretty = (value: string) =>
  value
    .replaceAll("-", " ")
    .replaceAll("_", " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());

export function stateFor(scenario: Scenario) {
  if (
    scenario.assurance_outcome === "GO" &&
    scenario.reconciliation_status === "MATCHED"
  )
    return "Reconciled";
  if (scenario.assurance_outcome === "NO_GO") return "Blocked";
  if (scenario.assurance_outcome === "ABSTAIN") return "Exception";
  return "Evidence pending";
}

export function visibleScenarios(
  data: Scenario[],
  view: View,
  query: string,
  filter: string,
) {
  if (view !== "Operations") return data;
  return data
    .filter((scenario) =>
      (
        displayNames[scenario.scenario] +
        " " +
        scenario.scenario +
        " " +
        counterparties[names.indexOf(scenario.scenario)]
      )
        .toLowerCase()
        .includes(query.toLowerCase()),
    )
    .filter(
      (scenario) => filter === "All states" || stateFor(scenario) === filter,
    );
}
