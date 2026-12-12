# Fixture execution gateway

`continuity.gateway.ExecutionGateway` demonstrates the control sequence around a fixture adapter:

When a delegated mandate is supplied, the snapshot must include the complete
root-to-leaf chain and a valid approval signature for every mandate. The gateway
rejects broken links, widened child scope, invalid ancestor signatures, and
revoked or out-of-window ancestors. Each ancestor is evaluated against the
intent (with the leaf actor substituted only for the subject comparison), so
limits and scopes intersect across the chain. `verify_mandate_payload()` also
accepts serialized canonical JSON bytes and rejects any non-canonical byte
representation before checking its signature. The typed gateway path constructs
those canonical bytes from the validated snapshot.

When snapshots include typed observations, the gateway checks their age against
`observation_max_age` (one minute by default), rejects future timestamps beyond
`observation_clock_skew` (30 seconds by default), requires the configured count
of distinct source identifiers per subject, and abstains when fresh sources
disagree on status. These checks do not authenticate source identities or prove
that reports are truthful. The older `observation_fresh` flag remains available
for local fixtures that do not provide observation records.

1. Record intent validation.
2. Load a signed mandate and trusted public key; reject invalid signatures or non-`GO` decisions.
3. Record authorization and reserve against the local SQLite reservation ledger.
4. Load the authority/economic snapshot again immediately before dispatch and repeat signature and policy evaluation.
5. If the second check fails, record `REJECTED` and release the local reservation.
6. Record `SUBMITTED` before dispatch. A timeout, unresolved adapter response, or receipt whose intent, idempotency key, beneficiary, asset, or amount differs from the authorized request records `EXECUTION_UNKNOWN`; a later gateway call for that intent returns `ABSTAIN` and does not dispatch again. A binding-mismatched receipt with the expected intent and key is retained in the execution record, including a provider status of `CONFIRMED`, so the mismatch remains inspectable without being treated as institutional success.
7. Persist the structured decision, receipt, and final gateway state before completing the final lifecycle events. A retry returns that immutable record without dispatching again; if a process stops after the result commit, the next call completes the missing lifecycle transitions from the stored result.
8. Record `EXECUTED` and `CONFIRMED` only when the adapter returns a confirmed receipt. This does not claim finality or institutional settlement.

The gateway first claims each intent and idempotency key atomically in the lifecycle database, preventing concurrent calls from dispatching the same intent twice. A claim with no lifecycle events can be reclaimed after two minutes; its generation fences the previous worker from all later gateway writes. Claims with any recorded events are retained for review and never trigger a blind retry. Reservation creation and the `RESERVED` event share one transaction. When an institutional limit is configured, that transaction also adds all held reservations with the same intent unit to the current exposure before accepting the request, so simultaneous agents cannot each consume the same stale headroom. The supplied current exposure must exclude reservations held in this database and use the intent's economic unit; source state and SQLite cannot be read in one atomic transaction. Reservations expire after five minutes by default, capped by the intent expiry; expiry is applied only while the latest lifecycle state is `RESERVED`. Once the operation reaches `SUBMITTED`, its reservation is retained even when the reservation timestamp passes. The persisted result, terminal lifecycle events and any required reservation release also share one transaction. After an independent source verifies an unknown outcome, an operator can append `EXECUTION_UNKNOWN -> EXECUTED` or `EXECUTION_UNKNOWN -> FAILED`; this path never retries dispatch. A verified failure releases its reservation, while a verified execution keeps it held until a verified `SETTLEMENT_PENDING -> SETTLED` event commits with reservation release. These store methods record caller assertions and do not authenticate the external source. The snapshot callback is responsible for reading current, trusted authority, exposure, limit, balance, and observation inputs; the gateway cannot make several external reads atomic. The included `FixtureAdapter` is in-memory and does not transfer value. Adapter idempotency, automated settlement observation, durable provider credentials, and real institution-specific authorization remain deployment work. Use a file-backed `LifecycleStore` for restart persistence; its default in-memory database is for tests and local demonstrations.

Replays return the stored decision and receipt when a result exists. If a claim has no result yet, the caller receives `ABSTAIN` and the last known state; it must inspect or reconcile the operation instead of dispatching again. Execution records are stored in the lifecycle SQLite database and are integrity-checked as typed contracts, but are not separately signed or tamper-proof.

If the snapshot callback fails or returns the wrong type at either authorization checkpoint, the gateway records `ABSTAIN` with `OPERATIONAL_SNAPSHOT_UNAVAILABLE`, rejects the operation before dispatch, and releases any reservation already made. Evaluation requests also abstain when the source is unavailable. The callback should be read-only and may be called twice for one execution.

## Safe provider failover

`continuity.adapters.SafeFailoverExecutionAdapter` tries providers in order only
when the previous adapter raises `ExecutionNotAccepted`. That exception is a
strong adapter contract: use it only when provider-specific evidence proves the
request was rejected before creating an execution. A timeout, lost connection,
invalid response, or ordinary exception is ambiguous and stops the chain, so the
gateway records `EXECUTION_UNKNOWN` without sending the request elsewhere.

This prevents the duplicate-risk path where a provider accepts a request but its
response is lost. The wrapper does not establish cross-provider idempotency or
make an unsupported provider's rejection trustworthy. Hosts must implement and
test the proof condition for each provider. The reference tests cover explicit
rejection failover and verify that ambiguous failures never call the secondary.
