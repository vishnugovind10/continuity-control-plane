# Continuity reference specification (v0.1)

## Scope and non-goals

This version is a local, deterministic reference engine. It demonstrates the contracts and checks needed to relate institutional intent, authority, decision, fixture execution, observation, reconciliation and evidence. It is not a payment service, wallet, custody product, ledger, blockchain node, consensus service, compliance product or production authorization service.

## Terminology

- **Intent**: immutable, versioned request created before execution.
- **Mandate**: authority snapshot bounding actor, resources, actions, assets, counterparties, amount, exposure and validity.
- **Decision**: structured outcome plus reason codes and evaluation time.
- **Execution receipt**: adapter statement about a submitted operation. It is not settlement evidence by itself.
- **Observation**: source-identified report about an external state, with freshness and provenance.
- **Reconciliation**: comparison of intent and receipt to observations and institutional state.
- **Evidence bundle**: deterministic serialization of linked records, content hash and Ed25519 signature.

All models reject unknown fields and carry `schema_version`. Amounts use decimal strings/decimal values, never binary floating point. Timestamps must carry timezone information at integration boundaries.

## Decisions and failure semantics

`GO` means the modeled checks passed for the stated snapshot and validity window. `CONDITIONAL` is reserved for future approval-gated policies; this version does not create approval tokens. `NO_GO` means an explicit rule failed. `ABSTAIN` means required evidence is unavailable, stale or unresolved. No outcome is a guarantee of real-world execution.

Revoked, expired, mismatched or out-of-limit authority is `NO_GO`. Critical stale observations and unknown outcomes are unresolved and must remain distinguishable from failure or success. Callers must explicitly provide a fresh-evidence assertion for a `GO`; the default is `ABSTAIN`.

## Lifecycle state semantics

The contract split is deliberate: `AUTHORIZED` is a policy result; `SUBMITTED` is an adapter action; `CONFIRMED` describes an adapter receipt; `FINALIZED` is network-specific evidence; `SETTLED` requires institutional reconciliation. The SQLite lifecycle store validates each transition, preserves accepted append order across restarts, records event provenance, and treats exact duplicate submissions as idempotent. It is scoped to one database; it does not provide tamper-proof storage or distributed ordering. See [Lifecycle event store](docs/implementation/LIFECYCLE_STORE.md).

## Signature boundary

Ed25519 from `cryptography` signs canonical JSON. Algorithm identifiers are explicit. Public key trust is external; the sample code does not implement a certificate authority, key custody, revocation distribution or key rotation service. The deterministic demo key is public fixture material only. A valid signature says the signed bytes were signed by the corresponding private key, not that its signer was entitled to make a truthful claim.

## Exposure and persistence

The exposure check is deterministic for the supplied snapshot. SQLite reservation is atomic within one local database connection and uses a primary key for idempotency. It is not a distributed lock, multi-region ledger, accounting record or cross-institutional consistency guarantee. Production use requires an institutionally governed source of balances and a concurrency model with explicit failure recovery.

## Adapters and observations

Adapters map provider-specific finality and execution semantics into the common contracts. They must preserve provider identity, idempotency scope, unknown outcome, timestamps, error categories and raw evidence references. A provider cannot independently establish its own correctness merely by returning a healthy response. Corroboration thresholds are policy inputs; this version's fixtures do not constitute real independent sources.

## Reconciliation statuses

`MATCHED`, `MISMATCHED`, `PARTIALLY_MATCHED`, `PENDING`, `INSUFFICIENT_EVIDENCE` and `MANUAL_REVIEW_REQUIRED` are contract values. The current engine exercises matched, mismatched, pending and insufficient-evidence paths. Status never overwrites known network finality when institutional state differs.

## Evidence compatibility

JSON schemas under `schemas/` define the public integration subset. `schema_version` changes are additive only when old consumers can safely ignore new optional fields. Removing/renaming fields or changing meanings requires a new major schema version. A verifier must reject unsupported versions and unknown signature algorithms rather than silently interpreting them.
