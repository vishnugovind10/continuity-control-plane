# Lifecycle event store

`continuity.state.LifecycleStore` records validated `StateEvent` objects in SQLite. Each accepted append receives a monotonically increasing database sequence; `events(intent_id)` returns that accepted order. Event timestamps remain provenance metadata because source clocks can drift.

The store serializes writes with SQLite's `BEGIN IMMEDIATE` transaction. It enforces the lifecycle transition table, per-intent predecessor state, stable correlation ID, and globally unique event IDs. Replaying the identical event ID and payload returns the original sequence. Reusing an event ID for different content or racing incompatible transitions returns a conflict. The fixture gateway also keeps execution claims, reservations and immutable result records in this same database; reservation plus `RESERVED` event, and terminal result plus final events/release, commit atomically. A claim generation is checked on every gateway write to fence out a worker after a safe reclaim. Claims with no lifecycle event may be reclaimed after the configured stale interval; claims with events are retained for review. Reservations expire only if their latest state is still `RESERVED`; submitted work retains its reservation until a settlement release policy is applied.

```python
from continuity.models import StateEvent
from continuity.state import LifecycleStore

store = LifecycleStore("continuity.sqlite3")
sequence = store.append(StateEvent(
    event_id="evt-001",
    intent_id="intent-001",
    correlation_id="corr-001",
    previous_state="CREATED",
    next_state="VALIDATED",
    occurred_at=created_at,
    source="validation-service",
))
```

An operation left at `EXECUTION_UNKNOWN` can be resolved with
`resolve_unknown_execution()` after an independent source establishes `EXECUTED`
or `FAILED`. This appends a lifecycle event against the existing idempotency
claim and never invokes the execution adapter. A verified failure releases its
reservation; a verified execution keeps it held. Settlement release uses
`settle_and_release_reservation()` and accepts only
`SETTLEMENT_PENDING -> SETTLED`; the settlement event and reservation deletion
are one transaction. Callers must verify source authority and provenance before
submitting either event. The store records that assertion; it does not verify an
external observer or ledger itself.

This is an append-only interface over one SQLite database. It does not provide tamper-proof storage, multi-region replication, cross-institution reservations, institution-wide consistency, event signatures, or source-truth verification. Back up and protect the database according to the deployment's security controls; use independently signed evidence bundles for the existing integrity-verification path.
