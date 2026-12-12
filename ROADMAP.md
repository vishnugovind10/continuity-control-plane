# Roadmap

## v0.1 — local reference

Implemented: canonical core contracts; deterministic rule evaluation; local atomic reservations; fixture receipts; reconciliation; signed evidence; durable single-database lifecycle event log; seven synthetic scenarios; CLI; tests; JSON Schemas; public Vercel reference workspace.

## Next

1. Add institutional settlement release and recovery/reconciliation for stale claims after lifecycle events exist.
2. Add exact-byte mandate approval verification and explicit delegation-chain intersection semantics.
3. Define freshness thresholds, multi-source conflict handling and clock-skew policy.
4. Add adapter conformance fixtures for partial completion and provider idempotency.
5. Add a versioned institutional ledger interface and configurable reconciliation rules.
6. Add API only with authentication and authorization boundaries suitable for the intended deployment.
7. Add cryptographic inventory/migration records without claiming real PQC negotiation support.

## Out of scope for the first release

Live custody, chain, payment or Canton integrations; production key custody; distributed consensus; cross-institution settlement; regulatory certification; and customer-specific policy packs.
