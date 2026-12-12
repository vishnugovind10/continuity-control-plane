# Fixture execution gateway

`continuity.gateway.ExecutionGateway` demonstrates the control sequence around a fixture adapter:

1. Record intent validation.
2. Load a signed mandate and trusted public key; reject invalid signatures or non-`GO` decisions.
3. Record authorization and reserve against the local SQLite reservation ledger.
4. Load the authority/economic snapshot again immediately before dispatch and repeat signature and policy evaluation.
5. If the second check fails, record `REJECTED` and release the local reservation.
6. Record `SUBMITTED` before dispatch. A timeout, unresolved adapter response, or receipt bound to a different intent/idempotency key records `EXECUTION_UNKNOWN`; a later gateway call for that intent returns `ABSTAIN` and does not dispatch again.
7. Record `EXECUTED` and `CONFIRMED` only when the adapter returns a confirmed receipt. This does not claim finality or institutional settlement.

The gateway first claims each intent and idempotency key atomically in the lifecycle database, preventing concurrent calls from dispatching the same intent twice. The snapshot callback is responsible for reading current, trusted authority, exposure, limit, balance, and observation inputs. This reference cannot make several external reads atomic. Reservation and lifecycle writes use separate SQLite components and are not a distributed transaction. The included `FixtureAdapter` is in-memory and does not transfer value. Adapter idempotency, timeout recovery, event/receipt atomicity, durable provider credentials, and real institution-specific authorization remain deployment work. Use file-backed SQLite paths for restart persistence; the default in-memory stores are for tests and local demonstrations.

Replays of an intent with recorded lifecycle events are not dispatched again. The caller receives the last state and an `ABSTAIN` reason indicating that it must inspect the recorded operation; the current reference does not persist a queryable receipt API.
