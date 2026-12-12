"""Durable, single-database lifecycle event log."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from decimal import Decimal
from pathlib import Path
from threading import RLock

from continuity.lifecycle import validate_transition
from continuity.models import ExecutionRecord, Intent, StateEvent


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
                "intent_sha256 TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS execution_records ("
                "intent_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, "
                "record_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS reservations ("
                "key TEXT PRIMARY KEY, intent_id TEXT NOT NULL UNIQUE, amount TEXT NOT NULL, "
                "intent_json TEXT NOT NULL)"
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
    ) -> bool:
        """Reserve local capacity and append its lifecycle transition atomically."""
        if not idempotency_key.strip():
            raise ValueError("idempotency key is required")
        if event.intent_id != intent.intent_id or event.next_state != "RESERVED":
            raise ValueError("reservation event must target this intent's RESERVED state")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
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
                    "INSERT INTO reservations(key,intent_id,amount,intent_json) VALUES(?,?,?,?)",
                    (idempotency_key, intent.intent_id, str(intent.amount), intent_json),
                )
            self._append_in_transaction(connection, event)
            connection.execute("COMMIT")
            return True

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
    def reservation_exists(self, intent_id: str) -> bool:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT 1 FROM reservations WHERE intent_id=?", (intent_id,)
            ).fetchone()
        return row is not None

    @_serialized
    def claim_execution(self, intent_id: str, idempotency_key: str, intent_sha256: str) -> bool:
        """Atomically claim one intent and idempotency key before any gateway work."""
        if not intent_id.strip() or not idempotency_key.strip() or not intent_sha256.strip():
            raise ValueError("intent_id, idempotency_key, and intent_sha256 are required")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "INSERT OR IGNORE INTO execution_claims(intent_id,idempotency_key,intent_sha256) "
                "VALUES(?,?,?)",
                (intent_id, idempotency_key, intent_sha256),
            )
            if cursor.rowcount == 1:
                connection.execute("COMMIT")
                return True
            existing = connection.execute(
                "SELECT intent_id,idempotency_key,intent_sha256 FROM execution_claims "
                "WHERE intent_id=? OR idempotency_key=?",
                (intent_id, idempotency_key),
            ).fetchone()
            connection.execute("ROLLBACK")
            if existing and (
                existing["intent_id"],
                existing["idempotency_key"],
                existing["intent_sha256"],
            ) == (intent_id, idempotency_key, intent_sha256):
                return False
            raise LifecycleConflict("EXECUTION_CLAIM_CONFLICT")

    @_serialized
    def save_execution_record(
        self,
        record: ExecutionRecord,
        *,
        completion_events: tuple[StateEvent, ...] = (),
        release_reservation: bool = False,
    ) -> bool:
        """Commit an immutable outcome, terminal events, and reservation release together."""
        encoded = record.model_dump_json()
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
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
