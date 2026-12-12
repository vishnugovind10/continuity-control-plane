# Scenario catalog

Run any case with `continuity run-scenario <name>` or generate all signed evidence files with `continuity run-all --output-dir artifacts`.

Every value is synthetic and the fixed signing key is public test material. These demonstrations exercise local rules only.

| Name | Cases demonstrated |
|---|---|
| `institutional-asset-transfer` | Authorized baseline, fixture confirmation, fresh observation and matched reconciliation |
| `agentic-payment` | Three agents each request a payment within their own mandate; the first two fit within aggregate exposure, while the third breaches the institution-wide limit; also checks transaction limit, counterparty, revocation and delegation escalation |
| `settlement-divergence` | Finalized network result with different institutional ledger beneficiary |
| `partial-settlement` | Partial adapter receipt and matching partial ledger amount; outcome remains `PARTIALLY_MATCHED` and unsettled |
| `beneficiary-substitution` | Receipt changes the beneficiary relative to signed intent |
| `pqc-downgrade` | Policy requiring modeled hybrid capability sees classical fallback |
| `infrastructure-failure` | Degraded/stale provider state; safe reroute after proven non-acceptance reuses the same idempotency key, while an ambiguous timeout stops without dispatching to the alternative |
| `resource-action-authority` | Resource access exists while transfer action permission does not |

Each output has the same JSON shape and includes a standalone-verifiable evidence bundle. These fixtures do not model real protocol finality, custody, institutional signing or production-source independence.
