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

Execution receipt schema 2.0 adds a closed status vocabulary and optional `provider_status` for the adapter's source value. `ExecutionRecord` and `EvidenceBundle` are also schema 2.0 because they contain receipts. Adapters normalize provider outcomes to `SUBMITTED`, `PENDING`, `PARTIAL`, `UNKNOWN`, `CONFIRMED`, `FAILED` or `REJECTED`. Only `CONFIRMED` produces a confirmed gateway record, and only `FAILED` produces a failed record; every other value remains unresolved. `SETTLED` is deliberately not an execution-receipt status because settlement is a separate institutional state. The generic HTTP adapter and SQLite migration preserve unrecognized string statuses in `provider_status` and normalize them to `UNKNOWN`. Evidence schema 1.0 bundles are rejected rather than reinterpreted; persisted SQLite execution records are migrated on open.

Intent party, resource, action, asset, unit, domain, type and correlation fields must contain non-whitespace text and are capped at 256 characters. Evidence references must be unique, non-whitespace values of at most 512 characters, with no more than 128 references per intent. The JSON Schema publishes the structural length and count bounds; runtime validation also rejects whitespace-only values and duplicate references.

## Decisions and failure semantics

`GO` means the modeled checks passed for the stated snapshot and validity window. A trusted `OperationalSnapshot.approval_requirement` can make an otherwise passing decision `CONDITIONAL`; the decision carries that condition and `INDEPENDENT_APPROVAL` action. The API records a maker request against the exact intent digest, decision ID, condition and expiry. A distinct configured principal must approve it. Execution re-evaluates policy and consumes the approval in the same SQLite transaction that reserves capacity; no approval, a rejected/stale approval, or a changed condition cannot dispatch. This is credential-ID separation, not proof of distinct humans, and the policy source must be institution-controlled. `NO_GO` means an explicit rule failed. `ABSTAIN` means required evidence is unavailable, stale or unresolved. No outcome is a guarantee of real-world execution.

Revoked, expired, mismatched or out-of-limit authority is `NO_GO`. Critical stale observations and unknown outcomes are unresolved and must remain distinguishable from failure or success. The gateway can check timestamp age, source count, status conflicts and clock skew for supplied observations. Source authenticity remains the caller's responsibility.

## Lifecycle state semantics

The contract split is deliberate: `AUTHORIZED` is a policy result; `SUBMITTED` is an adapter action; `CONFIRMED` describes an adapter receipt; `FINALIZED` is network-specific evidence; `SETTLED` requires institutional reconciliation. The SQLite lifecycle store validates each transition, preserves accepted append order across restarts, records event provenance, treats exact duplicate submissions as idempotent, and chains event hashes for offline integrity checks. It is scoped to one database; it does not provide tamper-proof storage or distributed ordering. See [Lifecycle event store](docs/implementation/LIFECYCLE_STORE.md).

## Recovery approval and source verification

Unknown execution and settlement recovery requests are bound to the current intent lifecycle state and idempotency key. A different authenticated principal must review each request. Approval requires an injected evidence verifier to validate Ed25519-signed source statements bound to every supplied reference, intent and outcome, meet a configured distinct-source quorum, and fall within the configured freshness window. The signed statements, verification record, maker, reviewer and reason are persisted in the hash-chained lifecycle event in the same transaction as the transition and any reservation release; the verification can be independently recomputed offline against trusted source keys. Policy approvals for conditional decisions are persisted separately in a hash-chained tenant audit history and consumed atomically with reservation. A missing or unavailable verifier fails closed; stale requests cannot change state; no recovery path redispatches execution. This contract does not prove that an embedding reader authenticates its sources correctly or that configured principals identify distinct humans. Single-operator break-glass routes are separately scoped and intentionally bypass maker-checker review.

## Signature boundary

Ed25519 from `cryptography` signs canonical JSON. Algorithm identifiers are explicit. Public key trust is external; the sample code does not implement a certificate authority, key custody, revocation distribution or key rotation service. The deterministic demo key is public fixture material only. A valid signature says the signed bytes were signed by the corresponding private key, not that its signer was entitled to make a truthful claim.

## Exposure and persistence

The exposure check is deterministic for the supplied snapshot. During gateway execution, the SQLite reservation transaction also sums held reservations for the same economic unit and checks `current_exposure + held_reservations + requested_amount <= institutional_limit` before dispatch. This closes the local concurrent-agent race even when both requests read the same baseline snapshot. The snapshot must exclude the held reservations already stored locally and express exposure and limits in the intent's economic unit; external source reads are not made atomic with SQLite. Reservations remain held until failure or a verified settlement release. This is not a distributed lock, multi-region ledger, accounting record or cross-institutional consistency guarantee. Production use requires an institutionally governed source of balances and a concurrency model with explicit failure recovery.

## Adapters and observations

Adapters map provider-specific finality and execution semantics into the common contracts. They must preserve provider identity, idempotency scope, unknown outcome, timestamps, error categories and raw evidence references. A provider cannot independently establish its own correctness merely by returning a healthy response. Corroboration thresholds are policy inputs; this version's fixtures do not constitute real independent sources.

## Cryptographic inventory boundary

`CryptoInventoryRecord` is operator-supplied, versioned metadata for a cryptographic component, its owner, environment, purpose, algorithm identifier, provider, dependencies and migration state. It may include an opaque key reference but must never contain private key material. The deterministic assessment checks record freshness, duplicate IDs, missing evidence references, unresolved dependency IDs, dependency cycles and overdue or incomplete migration targets. `COMPLETE` means those metadata checks found no gaps; it does not mean an algorithm is safe, a system was independently discovered, or PQC is deployed. Inventory transitions follow a finite state model; `MIGRATED`, `ACCEPTED_RISK` and `RETIRED` require a second configured credential's approval bound to the current revision. This is credential-label separation, not verified human separation of duties. See [crypto inventory example](examples/crypto-inventory.json) and [API workflow](docs/implementation/API.md).

Allowed migration transitions are:

| Current state | Allowed next states |
| --- | --- |
| `DISCOVERED` | `PLANNED`, `ACCEPTED_RISK`, `RETIRED` |
| `PLANNED` | `IN_PROGRESS`, `ACCEPTED_RISK`, `RETIRED` |
| `IN_PROGRESS` | `MIGRATED`, `ACCEPTED_RISK`, `RETIRED` |
| `MIGRATED` | `RETIRED` |
| `ACCEPTED_RISK` | `PLANNED`, `IN_PROGRESS`, `MIGRATED`, `RETIRED` |
| `RETIRED` | none |

## Reconciliation statuses

`MATCHED`, `MISMATCHED`, `PARTIALLY_MATCHED`, `PENDING`, `INSUFFICIENT_EVIDENCE` and `MANUAL_REVIEW_REQUIRED` are contract values. The current engine exercises matched, mismatched, partial, pending and insufficient-evidence paths. Status never overwrites known network finality when institutional state differs.

A `MATCHED` result requires a source-attributed, versioned institutional ledger entry with an accepted settlement status, an execution receipt bound to the authorized intent, required network finality and fresh observations meeting the configured distinct-source count. `Reconciliation` schema version 2.0 records the exact rules and evaluation time. The evidence verifier recomputes the result from these signed inputs. See [Ledger interface and reconciliation](docs/implementation/RECONCILIATION.md). This verifies internal consistency only; it does not authenticate a ledger provider or establish source truth.

## Evidence compatibility

JSON schemas under `schemas/` define the public integration subset. `schema_version` changes are additive only when old consumers can safely ignore new optional fields. Removing/renaming fields or changing meanings requires a new major schema version. A verifier must reject unsupported versions and unknown signature algorithms rather than silently interpreting them.
