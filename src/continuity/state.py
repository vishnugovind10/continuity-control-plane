"""Durable, single-database lifecycle event log."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from threading import RLock

from continuity.lifecycle import validate_transition
from continuity.models import (
    CryptoInventoryRecord,
    CryptoInventorySnapshot,
    Decision,
    ExecutionRecord,
    Intent,
    Observation,
    StateEvent,
)


class LifecycleConflict(ValueError):
    """Raised when a lifecycle event conflicts with recorded history."""


def _serialized(method):
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


class LifecycleStore:
    """Append-only SQLite lifecycle log with per-intent serialized transitions.

    Sequence numbers are the authoritative event order. Timestamps remain source
    metadata and are not used to reorder events because source clocks may drift.
    """

    def __init__(self, path: str | Path = ":memory:") -> None:
        self._lock = RLock()
        self._uri = str(path) == ":memory:"
        self.path = (
            f"file:continuity-{id(self)}?mode=memory&cache=shared" if self._uri else str(path)
        )
        self._anchor = self._connect() if self._uri else None
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None, uri=self._uri)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS lifecycle_events ("
                "sequence INTEGER PRIMARY KEY AUTOINCREMENT, "
                "event_id TEXT NOT NULL UNIQUE, intent_id TEXT NOT NULL, "
                "event_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS lifecycle_intent_order "
                "ON lifecycle_events(intent_id, sequence)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS execution_claims ("
                "intent_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, "
                "intent_sha256 TEXT NOT NULL, claimed_at TEXT, "
                "claim_generation INTEGER NOT NULL DEFAULT 1)"
            )
            claim_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(execution_claims)")
            }
            if "claimed_at" not in claim_columns:
                connection.execute("ALTER TABLE execution_claims ADD COLUMN claimed_at TEXT")
            if "claim_generation" not in claim_columns:
                connection.execute(
                    "ALTER TABLE execution_claims ADD COLUMN "
                    "claim_generation INTEGER NOT NULL DEFAULT 1"
                )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS execution_records ("
                "intent_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, "
                "record_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS reservations ("
                "key TEXT PRIMARY KEY, intent_id TEXT NOT NULL UNIQUE, amount TEXT NOT NULL, "
                "intent_json TEXT NOT NULL, reserved_at TEXT, expires_at TEXT)"
            )
            reservation_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(reservations)")
            }
            if "reserved_at" not in reservation_columns:
                connection.execute("ALTER TABLE reservations ADD COLUMN reserved_at TEXT")
            if "expires_at" not in reservation_columns:
                connection.execute("ALTER TABLE reservations ADD COLUMN expires_at TEXT")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS decision_snapshots ("
                "intent_id TEXT PRIMARY KEY, decision_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS observations ("
                "observation_id TEXT PRIMARY KEY, subject TEXT NOT NULL, "
                "source TEXT NOT NULL, observed_at TEXT NOT NULL, observation_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS observation_subject_time "
                "ON observations(subject, observed_at)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS crypto_inventory_current ("
                "asset_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, snapshot_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS crypto_inventory_history ("
                "sequence INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT NOT NULL, "
                "revision INTEGER NOT NULL, snapshot_json TEXT NOT NULL, "
                "UNIQUE(asset_id, revision))"
            )

    @_serialized
    def write_crypto_inventory(
        self,
        record: CryptoInventoryRecord,
        *,
        expected_revision: int | None,
        recorded_at: datetime,
        recorded_by: str,
    ) -> tuple[CryptoInventorySnapshot, bool]:
        """Append a versioned inventory snapshot using optimistic concurrency."""
        if recorded_at.utcoffset() is None or not recorded_by.strip():
            raise ValueError("inventory timestamp must be aware and actor is required")
        encoded_record = record.model_dump_json()
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT revision,snapshot_json FROM crypto_inventory_current WHERE asset_id=?",
                (record.asset_id,),
            ).fetchone()
            if current:
                existing = CryptoInventorySnapshot.model_validate_json(current["snapshot_json"])
                if existing.record.model_dump_json() == encoded_record:
                    connection.execute("COMMIT")
                    return existing, False
                if expected_revision != int(current["revision"]):
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CRYPTO_INVENTORY_REVISION_CONFLICT")
                revision = int(current["revision"]) + 1
            else:
                if expected_revision is not None:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CRYPTO_INVENTORY_REVISION_CONFLICT")
                revision = 1
            snapshot = CryptoInventorySnapshot(
                record=record,
                revision=revision,
                recorded_at=recorded_at,
                recorded_by=recorded_by,
            )
            snapshot_json = snapshot.model_dump_json()
            connection.execute(
                "INSERT INTO crypto_inventory_history(asset_id,revision,snapshot_json) "
                "VALUES(?,?,?)",
                (record.asset_id, revision, snapshot_json),
            )
            connection.execute(
                "INSERT INTO crypto_inventory_current(asset_id,revision,snapshot_json) "
                "VALUES(?,?,?) ON CONFLICT(asset_id) DO UPDATE SET "
                "revision=excluded.revision,snapshot_json=excluded.snapshot_json",
                (record.asset_id, revision, snapshot_json),
            )
            connection.execute("COMMIT")
        return snapshot, True

    @_serialized
    def crypto_inventory_records(self) -> tuple[CryptoInventorySnapshot, ...]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT snapshot_json FROM crypto_inventory_current ORDER BY asset_id"
            ).fetchall()
        return tuple(
            CryptoInventorySnapshot.model_validate_json(row["snapshot_json"]) for row in rows
        )

    @_serialized
    def crypto_inventory_history(self, asset_id: str) -> tuple[CryptoInventorySnapshot, ...]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT snapshot_json FROM crypto_inventory_history "
                "WHERE asset_id=? ORDER BY revision",
                (asset_id,),
            ).fetchall()
        return tuple(
            CryptoInventorySnapshot.model_validate_json(row["snapshot_json"]) for row in rows
        )

    def _append_in_transaction(self, connection: sqlite3.Connection, event: StateEvent) -> int:
        if not event.event_id.strip() or not event.intent_id.strip() or not event.source.strip():
            raise ValueError("event_id, intent_id, and source are required")
        encoded = event.model_dump_json()
        existing = connection.execute(
            "SELECT sequence, event_json FROM lifecycle_events WHERE event_id=?",
            (event.event_id,),
        ).fetchone()
        if existing:
            if existing["event_json"] != encoded:
                raise LifecycleConflict("EVENT_ID_CONFLICT")
            return int(existing["sequence"])

        latest = connection.execute(
            "SELECT sequence, event_json FROM lifecycle_events "
            "WHERE intent_id=? ORDER BY sequence DESC LIMIT 1",
            (event.intent_id,),
        ).fetchone()
        if latest:
            prior = StateEvent.model_validate_json(latest["event_json"])
            if event.previous_state != prior.next_state:
                raise LifecycleConflict("LIFECYCLE_STATE_CONFLICT")
            if event.correlation_id != prior.correlation_id:
                raise LifecycleConflict("CORRELATION_ID_CONFLICT")
        elif event.previous_state != "CREATED":
            raise LifecycleConflict("LIFECYCLE_MUST_START_AT_CREATED")

        try:
            validate_transition(event.previous_state, event.next_state)
        except ValueError as error:
            raise LifecycleConflict(str(error)) from error
        cursor = connection.execute(
            "INSERT INTO lifecycle_events(event_id, intent_id, event_json) VALUES(?,?,?)",
            (event.event_id, event.intent_id, encoded),
        )
        return int(cursor.lastrowid)

    @_serialized
    def reserve_and_append(
        self,
        idempotency_key: str,
        intent: Intent,
        available: Decimal,
        event: StateEvent,
        *,
        now: datetime,
        expires_at: datetime,
        claim_generation: int,
    ) -> bool:
        """Reserve local capacity and append its lifecycle transition atomically."""
        if not idempotency_key.strip():
            raise ValueError("idempotency key is required")
        if event.intent_id != intent.intent_id or event.next_state != "RESERVED":
            raise ValueError("reservation event must target this intent's RESERVED state")
        if now.utcoffset() is None or expires_at.utcoffset() is None or expires_at <= now:
            raise ValueError("reservation expiry must follow a timezone-aware reservation time")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._assert_claim_generation(connection, intent.intent_id, claim_generation)
            self._expire_reservations_in_transaction(connection, now)
            existing = connection.execute(
                "SELECT key, intent_id, amount, intent_json FROM reservations "
                "WHERE key=? OR intent_id=?",
                (idempotency_key, intent.intent_id),
            ).fetchone()
            intent_json = intent.model_dump_json()
            if existing:
                if (
                    existing["key"],
                    existing["intent_id"],
                    existing["amount"],
                    existing["intent_json"],
                ) != (idempotency_key, intent.intent_id, str(intent.amount), intent_json):
                    connection.execute("ROLLBACK")
                    return False
            else:
                reserved = sum(
                    (
                        Decimal(row[0])
                        for row in connection.execute("SELECT amount FROM reservations")
                    ),
                    Decimal("0"),
                )
                if reserved + intent.amount > available:
                    connection.execute("ROLLBACK")
                    return False
                connection.execute(
                    "INSERT INTO reservations "
                    "(key,intent_id,amount,intent_json,reserved_at,expires_at) "
                    "VALUES(?,?,?,?,?,?)",
                    (
                        idempotency_key,
                        intent.intent_id,
                        str(intent.amount),
                        intent_json,
                        now.isoformat(),
                        expires_at.isoformat(),
                    ),
                )
            self._append_in_transaction(connection, event)
            connection.execute("COMMIT")
            return True

    def _expire_reservations_in_transaction(
        self, connection: sqlite3.Connection, now: datetime
    ) -> tuple[str, ...]:
        expired: list[str] = []
        candidates = connection.execute(
            "SELECT key,intent_id,expires_at FROM reservations WHERE expires_at IS NOT NULL"
        ).fetchall()
        for reservation in candidates:
            expiry = datetime.fromisoformat(reservation["expires_at"])
            if expiry > now:
                continue
            latest_row = connection.execute(
                "SELECT event_json FROM lifecycle_events WHERE intent_id=? "
                "ORDER BY sequence DESC LIMIT 1",
                (reservation["intent_id"],),
            ).fetchone()
            if not latest_row:
                continue
            latest = StateEvent.model_validate_json(latest_row["event_json"])
            if latest.next_state != "RESERVED":
                continue
            self._append_in_transaction(
                connection,
                StateEvent(
                    event_id=f"{reservation['intent_id']}:EXPIRED",
                    intent_id=reservation["intent_id"],
                    correlation_id=latest.correlation_id,
                    previous_state="RESERVED",
                    next_state="EXPIRED",
                    occurred_at=now,
                    source="lifecycle-store:reservation-expiry",
                ),
            )
            connection.execute("DELETE FROM reservations WHERE key=?", (reservation["key"],))
            expired.append(reservation["intent_id"])
        return tuple(expired)

    @_serialized
    def expire_reservations(self, now: datetime) -> tuple[str, ...]:
        """Expire only reservations whose intent has not advanced past RESERVED."""
        if now.utcoffset() is None:
            raise ValueError("expiry evaluation time must be timezone-aware")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            expired = self._expire_reservations_in_transaction(connection, now)
            connection.execute("COMMIT")
            return expired

    @_serialized
    def release_reservation(self, idempotency_key: str, intent_id: str) -> bool:
        """Release a local reservation owned by the given intent."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "DELETE FROM reservations WHERE key=? AND intent_id=?", (idempotency_key, intent_id)
            )
            connection.execute("COMMIT")
            return cursor.rowcount == 1

    @_serialized
    def resolve_unknown_execution(self, event: StateEvent, idempotency_key: str) -> int:
        """Record an independently established outcome without retrying dispatch."""
        if event.previous_state != "EXECUTION_UNKNOWN" or event.next_state not in {
            "EXECUTED",
            "FAILED",
        }:
            raise ValueError("unknown execution must resolve to EXECUTED or FAILED")
        if not event.source.strip() or not idempotency_key.strip():
            raise ValueError("resolution source and idempotency key are required")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                claim = connection.execute(
                    "SELECT idempotency_key FROM execution_claims WHERE intent_id=?",
                    (event.intent_id,),
                ).fetchone()
                record = connection.execute(
                    "SELECT record_json FROM execution_records WHERE intent_id=?",
                    (event.intent_id,),
                ).fetchone()
                if not claim or claim["idempotency_key"] != idempotency_key:
                    raise LifecycleConflict("EXECUTION_CLAIM_MISSING")
                if (
                    not record
                    or ExecutionRecord.model_validate_json(record["record_json"]).state.value
                    != "EXECUTION_UNKNOWN"
                ):
                    raise LifecycleConflict("EXECUTION_NOT_UNKNOWN")
                sequence = self._append_in_transaction(connection, event)
                if event.next_state == "FAILED":
                    connection.execute(
                        "DELETE FROM reservations WHERE key=? AND intent_id=?",
                        (idempotency_key, event.intent_id),
                    )
            except Exception:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
            return sequence

    @_serialized
    def settle_and_release_reservation(self, event: StateEvent, idempotency_key: str) -> bool:
        """Atomically record authoritative settlement and release its reservation."""
        if (event.previous_state, event.next_state) != ("SETTLEMENT_PENDING", "SETTLED"):
            raise ValueError("reservation release requires SETTLEMENT_PENDING -> SETTLED")
        if not event.source.strip() or not idempotency_key.strip():
            raise ValueError("settlement source and idempotency key are required")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                claim = connection.execute(
                    "SELECT idempotency_key FROM execution_claims WHERE intent_id=?",
                    (event.intent_id,),
                ).fetchone()
                if not claim or claim["idempotency_key"] != idempotency_key:
                    raise LifecycleConflict("EXECUTION_CLAIM_MISSING")
                self._append_in_transaction(connection, event)
                cursor = connection.execute(
                    "DELETE FROM reservations WHERE key=? AND intent_id=?",
                    (idempotency_key, event.intent_id),
                )
            except Exception:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
            return cursor.rowcount == 1

    @_serialized
    def reservation_exists(self, intent_id: str) -> bool:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT 1 FROM reservations WHERE intent_id=?", (intent_id,)
            ).fetchone()
        return row is not None

    @_serialized
    def _assert_claim_generation(
        self, connection: sqlite3.Connection, intent_id: str, claim_generation: int
    ) -> None:
        row = connection.execute(
            "SELECT claim_generation FROM execution_claims WHERE intent_id=?", (intent_id,)
        ).fetchone()
        if not row or int(row["claim_generation"]) != claim_generation:
            raise LifecycleConflict("STALE_EXECUTION_CLAIM")

    @_serialized
    def append_claimed_event(self, event: StateEvent, claim_generation: int) -> int:
        """Append an execution event only for the current fenced claim owner."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                self._assert_claim_generation(connection, event.intent_id, claim_generation)
                sequence = self._append_in_transaction(connection, event)
            except Exception:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
            return sequence

    @_serialized
    def claim_execution(
        self,
        intent_id: str,
        idempotency_key: str,
        intent_sha256: str,
        *,
        now: datetime,
        stale_after: timedelta,
    ) -> int | None:
        """Atomically claim one intent and idempotency key before any gateway work."""
        if not intent_id.strip() or not idempotency_key.strip() or not intent_sha256.strip():
            raise ValueError("intent_id, idempotency_key, and intent_sha256 are required")
        if now.utcoffset() is None or stale_after <= timedelta(0):
            raise ValueError("claim time must be aware and stale_after must be positive")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "INSERT OR IGNORE INTO execution_claims "
                "(intent_id,idempotency_key,intent_sha256,claimed_at) VALUES(?,?,?,?)",
                (intent_id, idempotency_key, intent_sha256, now.isoformat()),
            )
            if cursor.rowcount == 1:
                connection.execute("COMMIT")
                return 1
            existing = connection.execute(
                "SELECT intent_id,idempotency_key,intent_sha256,claimed_at,claim_generation "
                "FROM execution_claims "
                "WHERE intent_id=? OR idempotency_key=?",
                (intent_id, idempotency_key),
            ).fetchone()
            connection.execute("ROLLBACK")
            if existing and (
                existing["intent_id"],
                existing["idempotency_key"],
                existing["intent_sha256"],
            ) == (intent_id, idempotency_key, intent_sha256):
                claim_time = (
                    datetime.fromisoformat(existing["claimed_at"])
                    if existing["claimed_at"]
                    else None
                )
                event_exists = connection.execute(
                    "SELECT 1 FROM lifecycle_events WHERE intent_id=? LIMIT 1", (intent_id,)
                ).fetchone()
                result_exists = connection.execute(
                    "SELECT 1 FROM execution_records WHERE intent_id=?", (intent_id,)
                ).fetchone()
                if (
                    claim_time is not None
                    and now - claim_time > stale_after
                    and not event_exists
                    and not result_exists
                ):
                    connection.execute("BEGIN IMMEDIATE")
                    connection.execute(
                        "UPDATE execution_claims SET claimed_at=?,claim_generation="
                        "claim_generation+1 WHERE intent_id=?",
                        (now.isoformat(), intent_id),
                    )
                    generation = int(existing["claim_generation"]) + 1
                    connection.execute("COMMIT")
                    return generation
                return None
            raise LifecycleConflict("EXECUTION_CLAIM_CONFLICT")

    @_serialized
    def save_execution_record(
        self,
        record: ExecutionRecord,
        *,
        claim_generation: int,
        completion_events: tuple[StateEvent, ...] = (),
        release_reservation: bool = False,
    ) -> bool:
        """Commit an immutable outcome, terminal events, and reservation release together."""
        encoded = record.model_dump_json()
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._assert_claim_generation(connection, record.intent_id, claim_generation)
            claim = connection.execute(
                "SELECT idempotency_key FROM execution_claims WHERE intent_id=?",
                (record.intent_id,),
            ).fetchone()
            if not claim or claim["idempotency_key"] != record.idempotency_key:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("EXECUTION_CLAIM_MISSING")
            existing_record = connection.execute(
                "SELECT record_json FROM execution_records WHERE intent_id=? OR idempotency_key=?",
                (record.intent_id, record.idempotency_key),
            ).fetchone()
            if existing_record and existing_record["record_json"] != encoded:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("EXECUTION_RECORD_CONFLICT")
            if not existing_record:
                connection.execute(
                    "INSERT INTO execution_records(intent_id,idempotency_key,record_json) "
                    "VALUES(?,?,?)",
                    (record.intent_id, record.idempotency_key, encoded),
                )
            for event in completion_events:
                if event.intent_id != record.intent_id:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("EXECUTION_EVENT_INTENT_MISMATCH")
                self._append_in_transaction(connection, event)
            if release_reservation:
                connection.execute(
                    "DELETE FROM reservations WHERE key=? AND intent_id=?",
                    (record.idempotency_key, record.intent_id),
                )
            connection.execute("COMMIT")
            return existing_record is None

    @_serialized
    def save_decision(self, decision: Decision) -> None:
        """Persist the latest API evaluation snapshot for an intent."""
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO decision_snapshots(intent_id,decision_json) VALUES(?,?) "
                "ON CONFLICT(intent_id) DO UPDATE SET decision_json=excluded.decision_json",
                (decision.intent_id, decision.model_dump_json()),
            )

    @_serialized
    def decision(self, intent_id: str) -> Decision | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT decision_json FROM decision_snapshots WHERE intent_id=?", (intent_id,)
            ).fetchone()
        return Decision.model_validate_json(row["decision_json"]) if row else None

    @_serialized
    def submit_observation(self, observation: Observation) -> bool:
        """Store an immutable source observation; return false for an exact replay."""
        encoded = observation.model_dump_json()
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT observation_json FROM observations WHERE observation_id=?",
                (observation.observation_id,),
            ).fetchone()
            if existing:
                if existing["observation_json"] != encoded:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("OBSERVATION_ID_CONFLICT")
                connection.execute("COMMIT")
                return False
            connection.execute(
                "INSERT INTO observations "
                "(observation_id,subject,source,observed_at,observation_json) "
                "VALUES(?,?,?,?,?)",
                (
                    observation.observation_id,
                    observation.subject,
                    observation.source,
                    observation.observed_at.astimezone(UTC).isoformat(),
                    encoded,
                ),
            )
            connection.execute("COMMIT")
            return True

    @_serialized
    def observations(self, subjects: tuple[str, ...] | None = None) -> tuple[Observation, ...]:
        """Return accepted observations in stable timestamp and ID order."""
        with closing(self._connect()) as connection:
            if subjects is None:
                rows = connection.execute(
                    "SELECT observation_json FROM observations ORDER BY observed_at, observation_id"
                ).fetchall()
            elif not subjects:
                return ()
            else:
                placeholders = ",".join("?" for _ in subjects)
                rows = connection.execute(
                    "SELECT observation_json FROM observations WHERE subject IN ("
                    + placeholders
                    + ") ORDER BY observed_at, observation_id",
                    subjects,
                ).fetchall()
        return tuple(Observation.model_validate_json(row["observation_json"]) for row in rows)

    @_serialized
    def execution_record(self, intent_id: str) -> ExecutionRecord | None:
        """Load the durable outcome for an intent, if it has been recorded."""
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT record_json FROM execution_records WHERE intent_id=?", (intent_id,)
            ).fetchone()
        return ExecutionRecord.model_validate_json(row["record_json"]) if row else None

    @_serialized
    def append(self, event: StateEvent) -> int:
        """Append the next valid event, or return its sequence on exact replay."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                sequence = self._append_in_transaction(connection, event)
            except Exception:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
            return sequence

    @_serialized
    def events(self, intent_id: str) -> tuple[StateEvent, ...]:
        """Return a stable snapshot of one intent's events in accepted order."""
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT event_json FROM lifecycle_events WHERE intent_id=? ORDER BY sequence",
                (intent_id,),
            ).fetchall()
        return tuple(StateEvent.model_validate_json(row["event_json"]) for row in rows)

    @_serialized
    def close(self) -> None:
        """Close the shared in-memory database anchor, if this store has one."""
        if self._anchor is not None:
            self._anchor.close()
            self._anchor = None
