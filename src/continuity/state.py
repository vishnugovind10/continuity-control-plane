"""Durable, single-database lifecycle event log."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from threading import RLock

from continuity.lifecycle import validate_transition
from continuity.models import ExecutionRecord, StateEvent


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
    def save_execution_record(self, record: ExecutionRecord) -> bool:
        """Save an immutable operation outcome; return false for an exact replay."""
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
            existing = connection.execute(
                "SELECT record_json FROM execution_records WHERE intent_id=? OR idempotency_key=?",
                (record.intent_id, record.idempotency_key),
            ).fetchone()
            if existing:
                connection.execute("ROLLBACK")
                if existing["record_json"] != encoded:
                    raise LifecycleConflict("EXECUTION_RECORD_CONFLICT")
                return False
            connection.execute(
                "INSERT INTO execution_records(intent_id,idempotency_key,record_json) "
                "VALUES(?,?,?)",
                (record.intent_id, record.idempotency_key, encoded),
            )
            connection.execute("COMMIT")
            return True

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
        if not event.event_id.strip() or not event.intent_id.strip() or not event.source.strip():
            raise ValueError("event_id, intent_id, and source are required")
        encoded = event.model_dump_json()
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT sequence, event_json FROM lifecycle_events WHERE event_id=?",
                (event.event_id,),
            ).fetchone()
            if existing:
                connection.execute("ROLLBACK")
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
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("LIFECYCLE_STATE_CONFLICT")
                if event.correlation_id != prior.correlation_id:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CORRELATION_ID_CONFLICT")
            elif event.previous_state != "CREATED":
                connection.execute("ROLLBACK")
                raise LifecycleConflict("LIFECYCLE_MUST_START_AT_CREATED")

            try:
                validate_transition(event.previous_state, event.next_state)
            except ValueError as error:
                connection.execute("ROLLBACK")
                raise LifecycleConflict(str(error)) from error

            cursor = connection.execute(
                "INSERT INTO lifecycle_events(event_id, intent_id, event_json) VALUES(?,?,?)",
                (event.event_id, event.intent_id, encoded),
            )
            connection.execute("COMMIT")
            return int(cursor.lastrowid)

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
