"""Durable, single-database lifecycle event log."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from continuity.lifecycle import validate_transition
from continuity.models import StateEvent


class LifecycleConflict(ValueError):
    """Raised when a lifecycle event conflicts with recorded history."""


class LifecycleStore:
    """Append-only SQLite lifecycle log with per-intent serialized transitions.

    Sequence numbers are the authoritative event order. Timestamps remain source
    metadata and are not used to reorder events because source clocks may drift.
    """

    def __init__(self, path: str | Path = ":memory:") -> None:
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

    def events(self, intent_id: str) -> tuple[StateEvent, ...]:
        """Return a stable snapshot of one intent's events in accepted order."""
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT event_json FROM lifecycle_events WHERE intent_id=? ORDER BY sequence",
                (intent_id,),
            ).fetchall()
        return tuple(StateEvent.model_validate_json(row["event_json"]) for row in rows)

    def close(self) -> None:
        """Close the shared in-memory database anchor, if this store has one."""
        if self._anchor is not None:
            self._anchor.close()
            self._anchor = None
