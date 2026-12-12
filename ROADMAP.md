# Roadmap

## v0.1 — local reference

Implemented: canonical core contracts; deterministic rule evaluation; local atomic reservations; fixture receipts; reconciliation; signed evidence; durable single-database lifecycle event log; seven synthetic scenarios; CLI; tests; JSON Schemas; public Vercel reference workspace.

## Next

Implemented: operator-recorded resolution of unknown outcomes without redispatch; transactional reservation release only on `SETTLEMENT_PENDING -> SETTLED`; canonical-byte mandate approval verification; signed root-to-leaf delegation checks with ancestor revocation and scope intersection; configurable observation freshness, source quorum, conflict and clock-skew checks; binding execution receipts to the authorized intent, key, beneficiary, asset and amount; fixture conformance coverage for provider idempotency and partial outcomes; and a versioned ledger reader contract with rule-snapshotted reconciliation and independently recomputed evidence.

## Next

1. Add API only with authentication and authorization boundaries suitable for the intended deployment.
2. Add cryptographic inventory/migration records without claiming real PQC negotiation support.

## Out of scope for the first release

Live custody, chain, payment or Canton integrations; production key custody; distributed consensus; cross-institution settlement; regulatory certification; and customer-specific policy packs.
