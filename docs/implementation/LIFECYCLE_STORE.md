# Lifecycle event store

`continuity.state.LifecycleStore` records validated `StateEvent` objects in SQLite. Each accepted append receives a monotonically increasing database sequence; `events(intent_id)` returns that accepted order. Event timestamps remain provenance metadata because source clocks can drift.

The store serializes writes with SQLite's `BEGIN IMMEDIATE` transaction. It enforces the lifecycle transition table, per-intent predecessor state, stable correlation ID, and globally unique event IDs. Replaying the identical event ID and payload returns the original sequence. Reusing an event ID for different content or racing incompatible transitions returns a conflict. Each event also stores a SHA-256 digest over its database sequence, prior digest, and serialized event. The chain is checked when a database is opened; a mismatch fails closed. Existing databases receive a one-time chain migration when opened by this version, which protects subsequent changes but cannot establish the integrity of history before migration. The fixture gateway also keeps execution claims, reservations and immutable result records in this same database; reservation plus `RESERVED` event, and terminal result plus final events/release, commit atomically. When the snapshot provides an institutional exposure limit, the reservation transaction adds held reservations with the same economic unit to current exposure before accepting a new request. The snapshot must exclude locally held reservations and use the intent's economic unit; settlement release must coincide with the external source including the settled position. Conditional policy approval submissions, reviews, staleness and consumption are recorded in a separate per-tenant append-only SHA-256 chain. The API checkpoint, backup, restore, and read-only state verifier include its head and integrity result. A claim generation is checked on every gateway write to fence out a worker after a safe reclaim. Claims with no lifecycle event may be reclaimed after the configured stale interval; claims with events are retained for review. Reservations expire only if their latest state is still `RESERVED`; submitted work retains its reservation until a settlement release policy is applied.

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

Create an online, transactionally consistent snapshot with `continuity backup-state --database continuity.sqlite3 --output backups/continuity.sqlite3`. The command refuses to overwrite an existing file, runs SQLite integrity checks, recomputes the lifecycle, reconciliation, and policy approval chains, and prints the backup digest and all three chain heads. For a non-default API tenant, pass its ID with `--tenant-id`; the command resolves the same tenant database path as the API. Store the reported heads outside the database. Verify a snapshot read-only with `continuity verify-state --database backups/continuity.sqlite3 --expected-lifecycle-head-hash <anchored-hash> --expected-reconciliation-head-hash <anchored-hash> --expected-policy-approval-head-hash <anchored-hash>`. To rehearse restoration, pass the same three expected hashes to `continuity restore-state`. Restore refuses to overwrite an existing database and does not change the active database path; promotion remains an operator-controlled deployment action. These commands do not provide replication or disaster-recovery operations.

Run `continuity verify-lifecycle-log --database continuity.sqlite3` to recompute the chain; the result includes its current `head_hash`. Store that hash outside the database, then pass it back with `--expected-head-hash` during later checks. The chain detects content changes, reordering and interior deletion that break subsequent links. Detecting tail truncation requires the separately anchored head hash. The chain does not prevent a privileged database administrator from rewriting the entire log and recomputing all digests; protect the external anchor independently. This remains a single SQLite database without multi-region replication, cross-institution reservations, institution-wide consistency, event signatures, or source-truth verification. Use independently signed evidence bundles for the existing signature-verification path.
