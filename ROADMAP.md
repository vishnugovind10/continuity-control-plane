# Roadmap

## v0.1 — local reference

Implemented: canonical core contracts; deterministic rule evaluation; local atomic reservations; fixture receipts; reconciliation; signed evidence; durable single-database lifecycle event log; seven synthetic scenarios; CLI; tests; JSON Schemas; public Vercel reference workspace.

## Next

1. Persist execution receipts and decision snapshots for safe result retrieval and crash recovery.
2. Model reservation expiry/release with atomic lifecycle coordination and restart recovery.
3. Add exact-byte mandate approval verification and explicit delegation-chain intersection semantics.
4. Define freshness thresholds, multi-source conflict handling and clock-skew policy.
5. Add adapter conformance fixtures for partial completion and provider idempotency.
6. Add a versioned institutional ledger interface and configurable reconciliation rules.
7. Add API only with authentication and authorization boundaries suitable for the intended deployment.
8. Add cryptographic inventory/migration records without claiming real PQC negotiation support.

## Out of scope for the first release

Live custody, chain, payment or Canton integrations; production key custody; distributed consensus; cross-institution settlement; regulatory certification; and customer-specific policy packs.
