# Fixture execution gateway

`continuity.gateway.ExecutionGateway` demonstrates the control sequence around a fixture adapter:

1. Record intent validation.
2. Load a signed mandate and trusted public key; reject invalid signatures or non-`GO` decisions.
3. Record authorization and reserve against the local SQLite reservation ledger.
4. Load the authority/economic snapshot again immediately before dispatch and repeat signature and policy evaluation.
5. If the second check fails, record `REJECTED` and release the local reservation.
6. Record `SUBMITTED` before dispatch. A timeout, unresolved adapter response, or receipt bound to a different intent/idempotency key records `EXECUTION_UNKNOWN`; a later gateway call for that intent returns `ABSTAIN` and does not dispatch again.
7. Persist the structured decision, receipt, and final gateway state before completing the final lifecycle events. A retry returns that immutable record without dispatching again; if a process stops after the result commit, the next call completes the missing lifecycle transitions from the stored result.
8. Record `EXECUTED` and `CONFIRMED` only when the adapter returns a confirmed receipt. This does not claim finality or institutional settlement.

The gateway first claims each intent and idempotency key atomically in the lifecycle database, preventing concurrent calls from dispatching the same intent twice. A claim with no lifecycle events can be reclaimed after two minutes; its generation fences the previous worker from all later gateway writes. Claims with any recorded events are retained for review and never trigger a blind retry. Reservation creation and the `RESERVED` event share one transaction. Reservations expire after five minutes by default, capped by the intent expiry; expiry is applied only while the latest lifecycle state is `RESERVED`. Once the operation reaches `SUBMITTED`, its reservation is retained even when the reservation timestamp passes. The persisted result, terminal lifecycle events and any required reservation release also share one transaction. The snapshot callback is responsible for reading current, trusted authority, exposure, limit, balance, and observation inputs; the gateway cannot make several external reads atomic. The included `FixtureAdapter` is in-memory and does not transfer value. Adapter idempotency, timeout recovery across the provider boundary, durable provider credentials, settlement release policy, and real institution-specific authorization remain deployment work. Use a file-backed `LifecycleStore` for restart persistence; its default in-memory database is for tests and local demonstrations.

Replays return the stored decision and receipt when a result exists. If a claim has no result yet, the caller receives `ABSTAIN` and the last known state; it must inspect or reconcile the operation instead of dispatching again. Execution records are stored in the lifecycle SQLite database and are integrity-checked as typed contracts, but are not separately signed or tamper-proof.
