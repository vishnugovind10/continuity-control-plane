# Roadmap

## v0.1 — local reference

Implemented: canonical core contracts; deterministic rule evaluation; local atomic reservations; fixture receipts; reconciliation; signed evidence; six synthetic scenarios; CLI; tests; JSON Schemas.

## Next

1. Persist lifecycle events and enforce ordered state transitions.
2. Add exact-byte mandate approval verification and explicit delegation-chain intersection semantics.
3. Model reservation expiry/release and concurrent connections, with crash recovery tests.
4. Define freshness thresholds, multi-source conflict handling and clock-skew policy.
5. Add adapter conformance fixtures for unknown outcomes, partial completion and provider idempotency.
6. Add a versioned institutional ledger interface and configurable reconciliation rules.
7. Add API only with authentication and authorization boundaries suitable for the intended deployment.
8. Add cryptographic inventory/migration records without claiming real PQC negotiation support.

## Out of scope for the first release

Live custody, chain, payment or Canton integrations; production key custody; distributed consensus; cross-institution settlement; regulatory certification; and customer-specific policy packs.
