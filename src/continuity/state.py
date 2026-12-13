"""Durable, single-database lifecycle event log."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from threading import RLock

from continuity.engine import intent_digest
from continuity.lifecycle import validate_crypto_migration_transition, validate_transition
from continuity.models import (
    CryptoInventoryRecord,
    CryptoInventorySnapshot,
    CryptoMigrationRequestRecord,
    CryptoMigrationRequestStatus,
    CryptoMigrationState,
    CryptoOwnershipRequestRecord,
    CryptoOwnershipRequestStatus,
    Decision,
    ExecutionRecord,
    ExecutionStatus,
    Intent,
    Observation,
    PolicyApproval,
    PolicyApprovalStatus,
    ReconciliationRecord,
    RecoveryEvidenceVerification,
    RecoveryKind,
    RecoveryRequest,
    RecoveryRequestStatus,
    StateEvent,
)


class LifecycleConflict(ValueError):
    """Raised when a lifecycle event conflicts with recorded history."""


class LifecycleIntegrityError(RuntimeError):
    """Raised when persisted lifecycle events fail their hash-chain check."""


def tenant_database_path(base_path: str | Path, tenant_id: str) -> str:
    """Resolve the reference host's per-tenant SQLite file path."""
    base = str(base_path)
    if tenant_id == "default" or base == ":memory:":
        return base
    path = Path(base_path)
    tenant_hash = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()
    return str(path.with_name(f"{path.stem}.tenant-{tenant_hash}{path.suffix}"))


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
        if not self._uri and os.name == "posix":
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(self.path, flags, 0o600)
            try:
                os.fchmod(descriptor, 0o600)
            finally:
                os.close(descriptor)
        self._anchor = self._connect() if self._uri else None
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None, uri=self._uri)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    @staticmethod
    def _event_digest(sequence: int, previous_hash: str, event_json: str) -> str:
        payload = json.dumps(
            {"sequence": sequence, "previous_hash": previous_hash, "event_json": event_json},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _reconciliation_digest(sequence: int, previous_hash: str, record_json: str) -> str:
        payload = json.dumps(
            {"sequence": sequence, "previous_hash": previous_hash, "record_json": record_json},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _policy_approval_digest(sequence: int, previous_hash: str, record_json: str) -> str:
        payload = json.dumps(
            {"sequence": sequence, "previous_hash": previous_hash, "record_json": record_json},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    @classmethod
    def _verify_policy_approval_hashes(cls, connection: sqlite3.Connection) -> bool:
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='policy_approval_history'"
        ).fetchone()
        if table is None:
            legacy = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='policy_approvals'"
            ).fetchone()
            return legacy is None
        previous_hash = "0" * 64
        rows = connection.execute(
            "SELECT sequence,record_json,previous_hash,record_hash "
            "FROM policy_approval_history ORDER BY sequence"
        )
        for expected_sequence, row in enumerate(rows, start=1):
            sequence = int(row["sequence"])
            if sequence != expected_sequence or row["previous_hash"] != previous_hash:
                return False
            expected_hash = cls._policy_approval_digest(
                sequence, previous_hash, row["record_json"]
            )
            if row["record_hash"] != expected_hash:
                return False
            previous_hash = expected_hash
        return True

    @staticmethod
    def _policy_approval_head(connection: sqlite3.Connection) -> tuple[int, str]:
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='policy_approval_history'"
        ).fetchone()
        if table is None:
            return 0, "0" * 64
        row = connection.execute(
            "SELECT sequence,record_hash FROM policy_approval_history "
            "ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        return (int(row["sequence"]), row["record_hash"]) if row else (0, "0" * 64)

    @classmethod
    def _append_policy_approval_history(
        cls, connection: sqlite3.Connection, approval: PolicyApproval
    ) -> None:
        head = connection.execute(
            "SELECT record_hash FROM policy_approval_history ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = head["record_hash"] if head else "0" * 64
        encoded = approval.model_dump_json()
        cursor = connection.execute(
            "INSERT INTO policy_approval_history(request_id,record_json,previous_hash) "
            "VALUES(?,?,?)",
            (approval.request_id, encoded, previous_hash),
        )
        sequence = int(cursor.lastrowid)
        record_hash = cls._policy_approval_digest(sequence, previous_hash, encoded)
        connection.execute(
            "UPDATE policy_approval_history SET record_hash=? WHERE sequence=?",
            (record_hash, sequence),
        )

    @classmethod
    def _save_policy_approval(
        cls, connection: sqlite3.Connection, approval: PolicyApproval
    ) -> None:
        connection.execute(
            "INSERT INTO policy_approvals(request_id,intent_id,status,record_json) "
            "VALUES(?,?,?,?) ON CONFLICT(request_id) DO UPDATE SET "
            "status=excluded.status,record_json=excluded.record_json",
            (
                approval.request_id,
                approval.intent_id,
                approval.status.value,
                approval.model_dump_json(),
            ),
        )
        cls._append_policy_approval_history(connection, approval)

    @classmethod
    def _migrate_reconciliation_hashes(cls, connection: sqlite3.Connection) -> None:
        previous_hash = "0" * 64
        connection.execute("BEGIN IMMEDIATE")
        try:
            rows = connection.execute(
                "SELECT sequence,record_json FROM reconciliation_history ORDER BY sequence"
            ).fetchall()
            for expected_sequence, row in enumerate(rows, start=1):
                sequence = int(row["sequence"])
                if sequence != expected_sequence:
                    raise LifecycleIntegrityError(
                        "legacy reconciliation history sequence is incomplete"
                    )
                record_hash = cls._reconciliation_digest(
                    sequence, previous_hash, row["record_json"]
                )
                connection.execute(
                    "UPDATE reconciliation_history SET previous_hash=?,record_hash=? "
                    "WHERE sequence=?",
                    (previous_hash, record_hash, sequence),
                )
                previous_hash = record_hash
            connection.execute("COMMIT")
        except Exception:
            connection.execute("ROLLBACK")
            raise

    @classmethod
    def _verify_reconciliation_hashes(cls, connection: sqlite3.Connection) -> bool:
        previous_hash = "0" * 64
        rows = connection.execute(
            "SELECT sequence,record_json,previous_hash,record_hash "
            "FROM reconciliation_history ORDER BY sequence"
        )
        for expected_sequence, row in enumerate(rows, start=1):
            sequence = int(row["sequence"])
            if sequence != expected_sequence or row["previous_hash"] != previous_hash:
                return False
            expected_hash = cls._reconciliation_digest(sequence, previous_hash, row["record_json"])
            if row["record_hash"] != expected_hash:
                return False
            previous_hash = expected_hash
        return True

    @classmethod
    def _migrate_event_hashes(cls, connection: sqlite3.Connection) -> None:
        previous_hash = "0" * 64
        connection.execute("BEGIN IMMEDIATE")
        try:
            rows = connection.execute(
                "SELECT sequence,event_json FROM lifecycle_events ORDER BY sequence"
            ).fetchall()
            for expected_sequence, row in enumerate(rows, start=1):
                sequence = int(row["sequence"])
                if sequence != expected_sequence:
                    raise LifecycleIntegrityError("legacy lifecycle event sequence is incomplete")
                event_hash = cls._event_digest(sequence, previous_hash, row["event_json"])
                connection.execute(
                    "UPDATE lifecycle_events SET previous_hash=?,event_hash=? WHERE sequence=?",
                    (previous_hash, event_hash, sequence),
                )
                previous_hash = event_hash
            connection.execute("COMMIT")
        except Exception:
            connection.execute("ROLLBACK")
            raise

    @classmethod
    def _verify_event_hashes(cls, connection: sqlite3.Connection) -> bool:
        previous_hash = "0" * 64
        rows = connection.execute(
            "SELECT sequence,event_json,previous_hash,event_hash "
            "FROM lifecycle_events ORDER BY sequence"
        )
        for expected_sequence, row in enumerate(rows, start=1):
            sequence = int(row["sequence"])
            if sequence != expected_sequence or row["previous_hash"] != previous_hash:
                return False
            expected_hash = cls._event_digest(sequence, previous_hash, row["event_json"])
            if row["event_hash"] != expected_hash:
                return False
            previous_hash = expected_hash
        return True

    @staticmethod
    def _migrate_execution_record_versions(connection: sqlite3.Connection) -> None:
        """Upgrade persisted v1 receipts without mistaking vendor statuses for outcomes."""
        connection.execute("BEGIN IMMEDIATE")
        try:
            rows = connection.execute(
                "SELECT intent_id,record_json FROM execution_records"
            ).fetchall()
            known_statuses = {status.value for status in ExecutionStatus}
            for row in rows:
                document = json.loads(row["record_json"])
                version = document.get("schema_version", "1.0")
                if version == "2.0":
                    continue
                if version != "1.0":
                    raise LifecycleIntegrityError("unsupported persisted execution record version")
                receipt = document.get("receipt")
                if receipt is not None:
                    raw_status = receipt.get("status")
                    if not isinstance(raw_status, str) or not raw_status.strip():
                        raise LifecycleIntegrityError("persisted execution receipt has no status")
                    if raw_status not in known_statuses:
                        if len(raw_status) > 128:
                            raise LifecycleIntegrityError(
                                "persisted provider status exceeds migration limit"
                            )
                        receipt["provider_status"] = raw_status
                        receipt["status"] = ExecutionStatus.UNKNOWN.value
                    receipt["schema_version"] = "2.0"
                document["schema_version"] = "2.0"
                encoded = json.dumps(
                    document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                )
                connection.execute(
                    "UPDATE execution_records SET record_json=? WHERE intent_id=?",
                    (encoded, row["intent_id"]),
                )
            connection.execute("COMMIT")
        except Exception:
            connection.execute("ROLLBACK")
            raise

    @_serialized
    def chain_head(self) -> str:
        """Return the current chain head; store it outside this database as an anchor."""
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT event_hash FROM lifecycle_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        return row["event_hash"] if row else "0" * 64

    @_serialized
    def verify_integrity(self, expected_head_hash: str | None = None) -> bool:
        """Verify the chain and, when supplied, match an independently stored head hash."""
        with closing(self._connect()) as connection:
            if not self._verify_event_hashes(connection):
                return False
            row = connection.execute(
                "SELECT event_hash FROM lifecycle_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        actual_head = row["event_hash"] if row else "0" * 64
        return expected_head_hash is None or actual_head == expected_head_hash

    @_serialized
    def audit_checkpoint(self) -> dict[str, object]:
        """Return a consistent, verified snapshot of externally anchorable chain heads."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            lifecycle_valid = self._verify_event_hashes(connection)
            reconciliation_valid = self._verify_reconciliation_hashes(connection)
            approvals_valid = self._verify_policy_approval_hashes(connection)
            lifecycle = connection.execute(
                "SELECT sequence,event_hash FROM lifecycle_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            reconciliation = connection.execute(
                "SELECT sequence,record_hash FROM reconciliation_history "
                "ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            approval_sequence, approval_hash = self._policy_approval_head(connection)
            connection.execute("COMMIT")
        return {
            "lifecycle": {
                "sequence": int(lifecycle["sequence"]) if lifecycle else 0,
                "head_hash": lifecycle["event_hash"] if lifecycle else "0" * 64,
                "valid": lifecycle_valid,
            },
            "reconciliation": {
                "sequence": int(reconciliation["sequence"]) if reconciliation else 0,
                "head_hash": reconciliation["record_hash"] if reconciliation else "0" * 64,
                "valid": reconciliation_valid,
            },
            "policy_approvals": {
                "sequence": approval_sequence,
                "head_hash": approval_hash,
                "valid": approvals_valid,
            },
        }

    @_serialized
    def backup_to(self, destination: str | Path) -> dict[str, str]:
        """Write a consistent, new SQLite snapshot and verify its integrity chains."""
        if self._uri:
            raise ValueError("cannot back up an in-memory lifecycle database")
        return copy_state_database(self.path, destination)

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS lifecycle_events ("
                "sequence INTEGER PRIMARY KEY AUTOINCREMENT, "
                "event_id TEXT NOT NULL UNIQUE, intent_id TEXT NOT NULL, "
                "event_json TEXT NOT NULL)"
            )
            event_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(lifecycle_events)")
            }
            needs_hash_migration = (
                "previous_hash" not in event_columns or "event_hash" not in event_columns
            )
            if "previous_hash" not in event_columns:
                connection.execute("ALTER TABLE lifecycle_events ADD COLUMN previous_hash TEXT")
            if "event_hash" not in event_columns:
                connection.execute("ALTER TABLE lifecycle_events ADD COLUMN event_hash TEXT")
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
            self._migrate_execution_record_versions(connection)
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
                "CREATE TABLE IF NOT EXISTS recovery_requests ("
                "request_id TEXT PRIMARY KEY, intent_id TEXT NOT NULL, kind TEXT NOT NULL, "
                "status TEXT NOT NULL, record_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS one_pending_recovery_per_kind "
                "ON recovery_requests(intent_id,kind) WHERE status='PENDING'"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS policy_approvals ("
                "request_id TEXT PRIMARY KEY, intent_id TEXT NOT NULL, status TEXT NOT NULL, "
                "record_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS one_open_policy_approval_per_intent "
                "ON policy_approvals(intent_id) WHERE status IN ('PENDING','APPROVED')"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS policy_approval_history ("
                "sequence INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL, "
                "record_json TEXT NOT NULL, previous_hash TEXT NOT NULL, record_hash TEXT)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS decision_snapshots ("
                "intent_id TEXT PRIMARY KEY, decision_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS api_intent_bindings ("
                "intent_id TEXT PRIMARY KEY, intent_digest TEXT NOT NULL, "
                "intent_json TEXT NOT NULL, "
                "bound_by TEXT NOT NULL, bound_at TEXT NOT NULL)"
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
                "CREATE TABLE IF NOT EXISTS reconciliation_history ("
                "sequence INTEGER PRIMARY KEY AUTOINCREMENT, intent_id TEXT NOT NULL, "
                "record_json TEXT NOT NULL)"
            )
            reconciliation_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(reconciliation_history)")
            }
            needs_reconciliation_hash_migration = (
                "previous_hash" not in reconciliation_columns
                or "record_hash" not in reconciliation_columns
            )
            if "previous_hash" not in reconciliation_columns:
                connection.execute(
                    "ALTER TABLE reconciliation_history ADD COLUMN previous_hash TEXT"
                )
            if "record_hash" not in reconciliation_columns:
                connection.execute("ALTER TABLE reconciliation_history ADD COLUMN record_hash TEXT")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS reconciliation_intent_order "
                "ON reconciliation_history(intent_id, sequence)"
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
            connection.execute(
                "CREATE TABLE IF NOT EXISTS crypto_discovery_attestations ("
                "report_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, source_id TEXT NOT NULL, "
                "revision INTEGER NOT NULL, report_json TEXT NOT NULL, signature TEXT NOT NULL, "
                "recorded_at TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS crypto_migration_requests ("
                "request_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, status TEXT NOT NULL, "
                "record_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS crypto_one_pending_request_per_asset "
                "ON crypto_migration_requests(asset_id) WHERE status='PENDING'"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS crypto_migration_request_history ("
                "sequence INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL, "
                "record_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS crypto_migration_request_order "
                "ON crypto_migration_request_history(request_id, sequence)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS crypto_ownership_requests ("
                "request_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, status TEXT NOT NULL, "
                "record_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS crypto_one_pending_ownership_per_asset "
                "ON crypto_ownership_requests(asset_id) WHERE status='PENDING'"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS crypto_ownership_request_history ("
                "sequence INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL, "
                "record_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS crypto_ownership_request_order "
                "ON crypto_ownership_request_history(request_id, sequence)"
            )
            if needs_hash_migration:
                self._migrate_event_hashes(connection)
            elif not self._verify_event_hashes(connection):
                raise LifecycleIntegrityError("lifecycle event hash chain is invalid")
            if needs_reconciliation_hash_migration:
                self._migrate_reconciliation_hashes(connection)
            elif not self._verify_reconciliation_hashes(connection):
                raise LifecycleIntegrityError("reconciliation history hash chain is invalid")
            if not self._verify_policy_approval_hashes(connection):
                raise LifecycleIntegrityError("policy approval history hash chain is invalid")

    @staticmethod
    def _save_crypto_migration_request(
        connection: sqlite3.Connection, request: CryptoMigrationRequestRecord
    ) -> None:
        encoded = request.model_dump_json()
        connection.execute(
            "INSERT INTO crypto_migration_requests(request_id,asset_id,status,record_json) "
            "VALUES(?,?,?,?) ON CONFLICT(request_id) DO UPDATE SET "
            "status=excluded.status,record_json=excluded.record_json",
            (request.request_id, request.asset_id, request.status.value, encoded),
        )
        connection.execute(
            "INSERT INTO crypto_migration_request_history(request_id,record_json) VALUES(?,?)",
            (request.request_id, encoded),
        )

    @classmethod
    def _stale_crypto_migration_requests(
        cls,
        connection: sqlite3.Connection,
        *,
        asset_id: str,
        source_revision: int,
        stale_at: datetime,
        except_request_id: str | None = None,
    ) -> None:
        rows = connection.execute(
            "SELECT record_json FROM crypto_migration_requests WHERE asset_id=? "
            "AND status IN (?,?)",
            (
                asset_id,
                CryptoMigrationRequestStatus.PENDING.value,
                CryptoMigrationRequestStatus.APPROVED.value,
            ),
        ).fetchall()
        for row in rows:
            request = CryptoMigrationRequestRecord.model_validate_json(row["record_json"])
            if (
                request.source_revision == source_revision
                and request.request_id != except_request_id
            ):
                stale = request.model_copy(
                    update={
                        "status": CryptoMigrationRequestStatus.STALE,
                        "reviewed_at": stale_at,
                        "review_reason": "Inventory revision changed before approval was applied",
                    }
                )
                cls._save_crypto_migration_request(connection, stale)

    @_serialized
    def submit_crypto_migration_request(
        self,
        request: CryptoMigrationRequestRecord,
    ) -> CryptoMigrationRequestRecord:
        if request.status != CryptoMigrationRequestStatus.PENDING:
            raise ValueError("new migration requests must be pending")
        if request.target_state not in {
            CryptoMigrationState.MIGRATED,
            CryptoMigrationState.ACCEPTED_RISK,
            CryptoMigrationState.RETIRED,
        }:
            raise ValueError("approval is reserved for consequential migration states")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing_request = connection.execute(
                "SELECT record_json FROM crypto_migration_requests WHERE request_id=?",
                (request.request_id,),
            ).fetchone()
            if existing_request:
                saved = CryptoMigrationRequestRecord.model_validate_json(
                    existing_request["record_json"]
                )
                if (
                    saved.asset_id,
                    saved.source_revision,
                    saved.target_state,
                    saved.rationale,
                    saved.evidence_refs,
                    saved.requested_by,
                ) == (
                    request.asset_id,
                    request.source_revision,
                    request.target_state,
                    request.rationale,
                    request.evidence_refs,
                    request.requested_by,
                ):
                    connection.execute("COMMIT")
                    return saved
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_MIGRATION_REQUEST_ID_CONFLICT")
            current = connection.execute(
                "SELECT revision,snapshot_json FROM crypto_inventory_current WHERE asset_id=?",
                (request.asset_id,),
            ).fetchone()
            if not current or int(current["revision"]) != request.source_revision:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_INVENTORY_REVISION_CONFLICT")
            current_record = CryptoInventorySnapshot.model_validate_json(
                current["snapshot_json"]
            ).record
            try:
                validate_crypto_migration_transition(
                    current_record.migration_state.value, request.target_state.value
                )
            except ValueError as error:
                connection.execute("ROLLBACK")
                raise LifecycleConflict(str(error)) from error
            try:
                self._save_crypto_migration_request(connection, request)
            except sqlite3.IntegrityError as error:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_MIGRATION_REQUEST_ALREADY_PENDING") from error
            connection.execute("COMMIT")
        return request

    @_serialized
    def review_crypto_migration_request(
        self,
        request_id: str,
        *,
        reviewer: str,
        approved: bool,
        reason: str,
        reviewed_at: datetime,
    ) -> CryptoMigrationRequestRecord:
        if not reviewer.strip() or not reason.strip() or reviewed_at.utcoffset() is None:
            raise ValueError("reviewer, reason, and aware review time are required")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT record_json FROM crypto_migration_requests WHERE request_id=?",
                (request_id,),
            ).fetchone()
            if not row:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_MIGRATION_REQUEST_NOT_FOUND")
            request = CryptoMigrationRequestRecord.model_validate_json(row["record_json"])
            if request.status != CryptoMigrationRequestStatus.PENDING:
                if request.status == CryptoMigrationRequestStatus.STALE:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CRYPTO_MIGRATION_REQUEST_STALE")
                expected_status = (
                    CryptoMigrationRequestStatus.APPROVED
                    if approved
                    else CryptoMigrationRequestStatus.REJECTED
                )
                if (
                    request.status
                    in {
                        CryptoMigrationRequestStatus.APPROVED,
                        CryptoMigrationRequestStatus.REJECTED,
                        CryptoMigrationRequestStatus.APPLIED,
                    }
                    and request.reviewed_by == reviewer
                    and request.review_reason == reason
                    and (
                        request.status == expected_status
                        or (request.status == CryptoMigrationRequestStatus.APPLIED and approved)
                    )
                ):
                    connection.execute("COMMIT")
                    return request
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_MIGRATION_REQUEST_NOT_PENDING")
            if reviewer == request.requested_by:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_MIGRATION_SEPARATION_OF_DUTIES")
            current = connection.execute(
                "SELECT revision FROM crypto_inventory_current WHERE asset_id=?",
                (request.asset_id,),
            ).fetchone()
            if not current or int(current["revision"]) != request.source_revision:
                updated = request.model_copy(
                    update={
                        "status": CryptoMigrationRequestStatus.STALE,
                        "reviewed_by": reviewer,
                        "reviewed_at": reviewed_at,
                        "review_reason": "Inventory revision changed before review",
                    }
                )
                self._save_crypto_migration_request(connection, updated)
                connection.execute("COMMIT")
                raise LifecycleConflict("CRYPTO_MIGRATION_REQUEST_STALE")
            updated = request.model_copy(
                update={
                    "status": (
                        CryptoMigrationRequestStatus.APPROVED
                        if approved
                        else CryptoMigrationRequestStatus.REJECTED
                    ),
                    "reviewed_by": reviewer,
                    "reviewed_at": reviewed_at,
                    "review_reason": reason,
                }
            )
            self._save_crypto_migration_request(connection, updated)
            connection.execute("COMMIT")
        return updated

    @_serialized
    def crypto_migration_request(self, request_id: str) -> CryptoMigrationRequestRecord | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT record_json FROM crypto_migration_requests WHERE request_id=?",
                (request_id,),
            ).fetchone()
        return CryptoMigrationRequestRecord.model_validate_json(row["record_json"]) if row else None

    @_serialized
    def crypto_migration_requests(self, asset_id: str) -> tuple[CryptoMigrationRequestRecord, ...]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT history.record_json FROM crypto_migration_request_history AS history "
                "JOIN crypto_migration_requests AS request USING(request_id) "
                "WHERE request.asset_id=? ORDER BY history.sequence",
                (asset_id,),
            ).fetchall()
        return tuple(
            CryptoMigrationRequestRecord.model_validate_json(row["record_json"]) for row in rows
        )

    @staticmethod
    def _save_crypto_ownership_request(
        connection: sqlite3.Connection, request: CryptoOwnershipRequestRecord
    ) -> None:
        encoded = request.model_dump_json()
        connection.execute(
            "INSERT INTO crypto_ownership_requests(request_id,asset_id,status,record_json) "
            "VALUES(?,?,?,?) ON CONFLICT(request_id) DO UPDATE SET "
            "status=excluded.status,record_json=excluded.record_json",
            (request.request_id, request.asset_id, request.status.value, encoded),
        )
        connection.execute(
            "INSERT INTO crypto_ownership_request_history(request_id,record_json) VALUES(?,?)",
            (request.request_id, encoded),
        )

    @classmethod
    def _stale_crypto_ownership_requests(
        cls,
        connection: sqlite3.Connection,
        *,
        asset_id: str,
        source_revision: int,
        stale_at: datetime,
        except_request_id: str | None = None,
    ) -> None:
        rows = connection.execute(
            "SELECT record_json FROM crypto_ownership_requests WHERE asset_id=? AND status=?",
            (asset_id, CryptoOwnershipRequestStatus.PENDING.value),
        ).fetchall()
        for row in rows:
            request = CryptoOwnershipRequestRecord.model_validate_json(row["record_json"])
            if (
                request.source_revision == source_revision
                and request.request_id != except_request_id
            ):
                stale = request.model_copy(
                    update={
                        "status": CryptoOwnershipRequestStatus.STALE,
                        "responded_at": stale_at,
                        "response_reason": "Inventory revision changed before ownership acceptance",
                    }
                )
                cls._save_crypto_ownership_request(connection, stale)

    @_serialized
    def submit_crypto_ownership_request(
        self, request: CryptoOwnershipRequestRecord
    ) -> CryptoOwnershipRequestRecord:
        if request.status != CryptoOwnershipRequestStatus.PENDING:
            raise ValueError("new ownership requests must be pending")
        if request.requested_by != request.previous_owner_principal_id:
            raise LifecycleConflict("CRYPTO_OWNERSHIP_REQUESTER_NOT_CURRENT_OWNER")
        if request.proposed_owner_principal_id == request.previous_owner_principal_id:
            raise LifecycleConflict("CRYPTO_OWNERSHIP_TARGET_MUST_DIFFER")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing_request = connection.execute(
                "SELECT record_json FROM crypto_ownership_requests WHERE request_id=?",
                (request.request_id,),
            ).fetchone()
            if existing_request:
                saved = CryptoOwnershipRequestRecord.model_validate_json(
                    existing_request["record_json"]
                )
                if (
                    saved.asset_id,
                    saved.source_revision,
                    saved.previous_owner,
                    saved.previous_owner_principal_id,
                    saved.proposed_owner,
                    saved.proposed_owner_principal_id,
                    saved.rationale,
                    saved.evidence_refs,
                    saved.requested_by,
                ) == (
                    request.asset_id,
                    request.source_revision,
                    request.previous_owner,
                    request.previous_owner_principal_id,
                    request.proposed_owner,
                    request.proposed_owner_principal_id,
                    request.rationale,
                    request.evidence_refs,
                    request.requested_by,
                ):
                    connection.execute("COMMIT")
                    return saved
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_OWNERSHIP_REQUEST_ID_CONFLICT")
            current = connection.execute(
                "SELECT revision,snapshot_json FROM crypto_inventory_current WHERE asset_id=?",
                (request.asset_id,),
            ).fetchone()
            if not current or int(current["revision"]) != request.source_revision:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_INVENTORY_REVISION_CONFLICT")
            record = CryptoInventorySnapshot.model_validate_json(current["snapshot_json"]).record
            if (
                record.owner != request.previous_owner
                or record.owner_principal_id != request.previous_owner_principal_id
            ):
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_OWNERSHIP_SOURCE_MISMATCH")
            try:
                self._save_crypto_ownership_request(connection, request)
            except sqlite3.IntegrityError as error:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_OWNERSHIP_REQUEST_ALREADY_PENDING") from error
            connection.execute("COMMIT")
        return request

    @_serialized
    def respond_crypto_ownership_request(
        self,
        request_id: str,
        *,
        responder: str,
        accept: bool,
        reason: str,
        responded_at: datetime,
    ) -> tuple[CryptoOwnershipRequestRecord, CryptoInventorySnapshot | None]:
        if not responder.strip() or not reason.strip() or responded_at.utcoffset() is None:
            raise ValueError("responder, reason, and aware response time are required")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT record_json FROM crypto_ownership_requests WHERE request_id=?",
                (request_id,),
            ).fetchone()
            if not row:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_OWNERSHIP_REQUEST_NOT_FOUND")
            request = CryptoOwnershipRequestRecord.model_validate_json(row["record_json"])
            expected_status = (
                CryptoOwnershipRequestStatus.APPLIED
                if accept
                else CryptoOwnershipRequestStatus.DECLINED
            )
            if request.status != CryptoOwnershipRequestStatus.PENDING:
                if (
                    request.status == expected_status
                    and request.responded_by == responder
                    and request.response_reason == reason
                ):
                    snapshot = None
                    if request.applied_revision is not None:
                        saved = connection.execute(
                            "SELECT snapshot_json FROM crypto_inventory_history "
                            "WHERE asset_id=? AND revision=?",
                            (request.asset_id, request.applied_revision),
                        ).fetchone()
                        snapshot = (
                            CryptoInventorySnapshot.model_validate_json(saved["snapshot_json"])
                            if saved
                            else None
                        )
                    connection.execute("COMMIT")
                    return request, snapshot
                connection.execute("ROLLBACK")
                raise LifecycleConflict(
                    "CRYPTO_OWNERSHIP_REQUEST_STALE"
                    if request.status == CryptoOwnershipRequestStatus.STALE
                    else "CRYPTO_OWNERSHIP_REQUEST_NOT_PENDING"
                )
            if responder != request.proposed_owner_principal_id:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_OWNERSHIP_RESPONDER_NOT_TARGET")
            current = connection.execute(
                "SELECT revision,snapshot_json FROM crypto_inventory_current WHERE asset_id=?",
                (request.asset_id,),
            ).fetchone()
            if not current or int(current["revision"]) != request.source_revision:
                stale = request.model_copy(
                    update={
                        "status": CryptoOwnershipRequestStatus.STALE,
                        "responded_by": responder,
                        "responded_at": responded_at,
                        "response_reason": "Inventory revision changed before ownership response",
                    }
                )
                self._save_crypto_ownership_request(connection, stale)
                connection.execute("COMMIT")
                raise LifecycleConflict("CRYPTO_OWNERSHIP_REQUEST_STALE")
            if not accept:
                declined = request.model_copy(
                    update={
                        "status": CryptoOwnershipRequestStatus.DECLINED,
                        "responded_by": responder,
                        "responded_at": responded_at,
                        "response_reason": reason,
                    }
                )
                self._save_crypto_ownership_request(connection, declined)
                connection.execute("COMMIT")
                return declined, None

            current_snapshot = CryptoInventorySnapshot.model_validate_json(current["snapshot_json"])
            updated_record = current_snapshot.record.model_copy(
                update={
                    "owner": request.proposed_owner,
                    "owner_principal_id": request.proposed_owner_principal_id,
                }
            )
            revision = int(current["revision"]) + 1
            snapshot = CryptoInventorySnapshot(
                record=updated_record,
                revision=revision,
                recorded_at=responded_at,
                recorded_by=responder,
            )
            connection.execute(
                "INSERT INTO crypto_inventory_history(asset_id,revision,snapshot_json) "
                "VALUES(?,?,?)",
                (request.asset_id, revision, snapshot.model_dump_json()),
            )
            connection.execute(
                "UPDATE crypto_inventory_current SET revision=?,snapshot_json=? WHERE asset_id=?",
                (revision, snapshot.model_dump_json(), request.asset_id),
            )
            applied = request.model_copy(
                update={
                    "status": CryptoOwnershipRequestStatus.APPLIED,
                    "responded_by": responder,
                    "responded_at": responded_at,
                    "response_reason": reason,
                    "applied_revision": revision,
                }
            )
            self._save_crypto_ownership_request(connection, applied)
            self._stale_crypto_ownership_requests(
                connection,
                asset_id=request.asset_id,
                source_revision=request.source_revision,
                stale_at=responded_at,
                except_request_id=request.request_id,
            )
            self._stale_crypto_migration_requests(
                connection,
                asset_id=request.asset_id,
                source_revision=request.source_revision,
                stale_at=responded_at,
            )
            connection.execute("COMMIT")
        return applied, snapshot

    @_serialized
    def crypto_ownership_requests(self, asset_id: str) -> tuple[CryptoOwnershipRequestRecord, ...]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT history.record_json FROM crypto_ownership_request_history AS history "
                "JOIN crypto_ownership_requests AS request USING(request_id) "
                "WHERE request.asset_id=? ORDER BY history.sequence",
                (asset_id,),
            ).fetchall()
        return tuple(
            CryptoOwnershipRequestRecord.model_validate_json(row["record_json"]) for row in rows
        )

    @_serialized
    def write_crypto_inventory(
        self,
        record: CryptoInventoryRecord,
        *,
        expected_revision: int | None,
        recorded_at: datetime,
        recorded_by: str,
        approval_request_id: str | None = None,
    ) -> tuple[CryptoInventorySnapshot, bool]:
        """Append a versioned inventory snapshot using optimistic concurrency."""
        if recorded_at.utcoffset() is None or not recorded_by.strip():
            raise ValueError("inventory timestamp must be aware and actor is required")
        encoded_record = record.model_dump_json()
        approval_to_apply: CryptoMigrationRequestRecord | None = None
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
                ownership_changed = (
                    existing.record.owner != record.owner
                    or existing.record.owner_principal_id != record.owner_principal_id
                )
                if ownership_changed and not (
                    existing.record.owner == record.owner
                    and existing.record.owner_principal_id is None
                    and record.owner_principal_id == recorded_by
                ):
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CRYPTO_OWNERSHIP_TRANSFER_REQUIRED")
                if existing.record.migration_state != record.migration_state:
                    try:
                        validate_crypto_migration_transition(
                            existing.record.migration_state.value,
                            record.migration_state.value,
                        )
                    except ValueError as error:
                        connection.execute("ROLLBACK")
                        raise LifecycleConflict(str(error)) from error
                    needs_approval = record.migration_state in {
                        CryptoMigrationState.MIGRATED,
                        CryptoMigrationState.ACCEPTED_RISK,
                        CryptoMigrationState.RETIRED,
                    }
                    if needs_approval:
                        if not approval_request_id:
                            connection.execute("ROLLBACK")
                            raise LifecycleConflict("CRYPTO_MIGRATION_APPROVAL_REQUIRED")
                        row = connection.execute(
                            "SELECT record_json FROM crypto_migration_requests WHERE request_id=?",
                            (approval_request_id,),
                        ).fetchone()
                        approval = (
                            CryptoMigrationRequestRecord.model_validate_json(row["record_json"])
                            if row
                            else None
                        )
                        if (
                            approval is None
                            or approval.status != CryptoMigrationRequestStatus.APPROVED
                            or approval.asset_id != record.asset_id
                            or approval.source_revision != int(current["revision"])
                            or approval.target_state != record.migration_state
                        ):
                            connection.execute("ROLLBACK")
                            raise LifecycleConflict("CRYPTO_MIGRATION_APPROVAL_INVALID")
                        approval_to_apply = approval
                    elif approval_request_id:
                        connection.execute("ROLLBACK")
                        raise LifecycleConflict("CRYPTO_MIGRATION_APPROVAL_NOT_REQUIRED")
                elif approval_request_id:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CRYPTO_MIGRATION_APPROVAL_NOT_REQUIRED")
                revision = int(current["revision"]) + 1
            else:
                if expected_revision is not None:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CRYPTO_INVENTORY_REVISION_CONFLICT")
                if record.migration_state != CryptoMigrationState.DISCOVERED:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CRYPTO_INVENTORY_MUST_START_DISCOVERED")
                if record.owner_principal_id and record.owner_principal_id != recorded_by:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CRYPTO_INITIAL_OWNER_MUST_BE_WRITER")
                if approval_request_id:
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("CRYPTO_MIGRATION_APPROVAL_INVALID")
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
            if approval_to_apply:
                applied = approval_to_apply.model_copy(
                    update={
                        "status": CryptoMigrationRequestStatus.APPLIED,
                        "applied_revision": revision,
                    }
                )
                self._save_crypto_migration_request(connection, applied)
            if current:
                self._stale_crypto_ownership_requests(
                    connection,
                    asset_id=record.asset_id,
                    source_revision=int(current["revision"]),
                    stale_at=recorded_at,
                )
                self._stale_crypto_migration_requests(
                    connection,
                    asset_id=record.asset_id,
                    source_revision=int(current["revision"]),
                    stale_at=recorded_at,
                    except_request_id=approval_request_id,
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

    @_serialized
    def record_crypto_discovery_attestation(
        self,
        *,
        report_id: str,
        asset_id: str,
        source_id: str,
        revision: int,
        report_json: str,
        signature: str,
        recorded_at: datetime,
    ) -> bool:
        """Persist the verified source envelope after its inventory revision is written."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT asset_id,source_id,revision,report_json,signature "
                "FROM crypto_discovery_attestations WHERE report_id=?",
                (report_id,),
            ).fetchone()
            expected = (asset_id, source_id, revision, report_json, signature)
            if existing:
                actual = (
                    existing["asset_id"],
                    existing["source_id"],
                    int(existing["revision"]),
                    existing["report_json"],
                    existing["signature"],
                )
                connection.execute("COMMIT")
                if actual != expected:
                    raise LifecycleConflict("CRYPTO_DISCOVERY_REPORT_ID_CONFLICT")
                return False
            current = connection.execute(
                "SELECT revision FROM crypto_inventory_current WHERE asset_id=?", (asset_id,)
            ).fetchone()
            if current is None or int(current["revision"]) != revision:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("CRYPTO_DISCOVERY_REVISION_NOT_CURRENT")
            connection.execute(
                "INSERT INTO crypto_discovery_attestations"
                "(report_id,asset_id,source_id,revision,report_json,signature,recorded_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    report_id,
                    asset_id,
                    source_id,
                    revision,
                    report_json,
                    signature,
                    recorded_at.isoformat(),
                ),
            )
            connection.execute("COMMIT")
            return True

    @_serialized
    def write_crypto_inventory_from_discovery(
        self,
        record: CryptoInventoryRecord,
        *,
        expected_revision: int | None,
        recorded_at: datetime,
        recorded_by: str,
        report_id: str,
        source_id: str,
        report_json: str,
        signature: str,
    ) -> tuple[CryptoInventorySnapshot, bool]:
        """Serialize the inventory write and source envelope within this process."""
        with closing(self._connect()) as connection:
            existing = connection.execute(
                "SELECT asset_id,source_id,revision,report_json,signature "
                "FROM crypto_discovery_attestations WHERE report_id=?",
                (report_id,),
            ).fetchone()
            if existing:
                expected = (record.asset_id, source_id, report_json, signature)
                actual = (
                    existing["asset_id"],
                    existing["source_id"],
                    existing["report_json"],
                    existing["signature"],
                )
                current_rows = connection.execute(
                    "SELECT snapshot_json FROM crypto_inventory_current WHERE asset_id=?",
                    (record.asset_id,),
                ).fetchone()
                if actual != expected or current_rows is None:
                    raise LifecycleConflict("CRYPTO_DISCOVERY_REPORT_ID_CONFLICT")
                snapshot = CryptoInventorySnapshot.model_validate_json(
                    current_rows["snapshot_json"]
                )
                if snapshot.record.model_dump_json() != record.model_dump_json():
                    raise LifecycleConflict("CRYPTO_DISCOVERY_REPORT_ALREADY_SUPERSEDED")
                return snapshot, False
        snapshot, accepted = self.write_crypto_inventory(
            record,
            expected_revision=expected_revision,
            recorded_at=recorded_at,
            recorded_by=recorded_by,
        )
        self.record_crypto_discovery_attestation(
            report_id=report_id,
            asset_id=record.asset_id,
            source_id=source_id,
            revision=snapshot.revision,
            report_json=report_json,
            signature=signature,
            recorded_at=recorded_at,
        )
        return snapshot, accepted

    @_serialized
    def crypto_discovery_attestations(self, asset_id: str) -> tuple[dict[str, object], ...]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT report_id,source_id,revision,report_json,signature,recorded_at "
                "FROM crypto_discovery_attestations WHERE asset_id=? "
                "ORDER BY recorded_at,report_id",
                (asset_id,),
            ).fetchall()
        return tuple(dict(row) for row in rows)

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
        head = connection.execute(
            "SELECT event_hash FROM lifecycle_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = head["event_hash"] if head else "0" * 64
        cursor = connection.execute(
            "INSERT INTO lifecycle_events(event_id, intent_id, event_json,previous_hash) "
            "VALUES(?,?,?,?)",
            (event.event_id, event.intent_id, encoded, previous_hash),
        )
        sequence = int(cursor.lastrowid)
        event_hash = self._event_digest(sequence, previous_hash, encoded)
        connection.execute(
            "UPDATE lifecycle_events SET event_hash=? WHERE sequence=?", (event_hash, sequence)
        )
        return sequence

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
        current_exposure: Decimal = Decimal("0"),
        institutional_limit: Decimal | None = None,
        approval_request_id: str | None = None,
        approved_condition: str | None = None,
        approval_decision_id: str | None = None,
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
                if institutional_limit is not None:
                    if current_exposure < 0 or institutional_limit < 0:
                        connection.execute("ROLLBACK")
                        raise ValueError("exposure values must be non-negative")
                    same_unit_reservations = connection.execute(
                        "SELECT intent_json, amount FROM reservations WHERE intent_id<>?",
                        (intent.intent_id,),
                    ).fetchall()
                    reserved_exposure = sum(
                        (
                            Decimal(row["amount"])
                            for row in same_unit_reservations
                            if Intent.model_validate_json(row["intent_json"]).unit == intent.unit
                        ),
                        Decimal("0"),
                    )
                    if current_exposure + reserved_exposure + intent.amount > institutional_limit:
                        connection.execute("ROLLBACK")
                        raise ValueError("INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED")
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
            if approval_request_id is not None:
                approval_row = connection.execute(
                    "SELECT record_json FROM policy_approvals WHERE request_id=?",
                    (approval_request_id,),
                ).fetchone()
                approval = (
                    PolicyApproval.model_validate_json(approval_row["record_json"])
                    if approval_row
                    else None
                )
                if (
                    approval is None
                    or approval.status != PolicyApprovalStatus.APPROVED
                    or approval.intent_id != intent.intent_id
                    or approval.intent_sha256 != intent_digest(intent)
                    or approval.condition != approved_condition
                    or approval.decision_id != approval_decision_id
                    or approval.expires_at <= now
                ):
                    connection.execute("ROLLBACK")
                    raise LifecycleConflict("POLICY_APPROVAL_INVALID_OR_EXPIRED")
                consumed = approval.model_copy(
                    update={
                        "status": PolicyApprovalStatus.CONSUMED,
                        "consumed_at": now,
                    }
                )
                self._save_policy_approval(connection, consumed)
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
    def submit_recovery_request(self, request: RecoveryRequest) -> tuple[RecoveryRequest, bool]:
        """Persist a maker's recovery proposal against the current lifecycle state."""
        encoded = request.model_dump_json()
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT record_json FROM recovery_requests WHERE request_id=?",
                    (request.request_id,),
                ).fetchone()
                if existing:
                    saved = RecoveryRequest.model_validate_json(existing["record_json"])
                    comparable = request.model_copy(update={"requested_at": saved.requested_at})
                    if saved.model_dump_json() != comparable.model_dump_json():
                        raise LifecycleConflict("RECOVERY_REQUEST_ID_CONFLICT")
                    connection.execute("COMMIT")
                    return saved, False
                latest = connection.execute(
                    "SELECT event_json FROM lifecycle_events WHERE intent_id=? "
                    "ORDER BY sequence DESC LIMIT 1",
                    (request.intent_id,),
                ).fetchone()
                if not latest:
                    raise LifecycleConflict("INTENT_STATE_NOT_FOUND")
                prior = StateEvent.model_validate_json(latest["event_json"])
                if (
                    prior.next_state != request.expected_previous_state
                    or prior.correlation_id != request.correlation_id
                ):
                    raise LifecycleConflict("RECOVERY_STATE_STALE")
                claim = connection.execute(
                    "SELECT idempotency_key FROM execution_claims WHERE intent_id=?",
                    (request.intent_id,),
                ).fetchone()
                if not claim or claim["idempotency_key"] != request.idempotency_key:
                    raise LifecycleConflict("EXECUTION_CLAIM_MISSING")
                if request.kind == RecoveryKind.EXECUTION_RESOLUTION:
                    record = connection.execute(
                        "SELECT record_json FROM execution_records WHERE intent_id=?",
                        (request.intent_id,),
                    ).fetchone()
                    if (
                        not record
                        or ExecutionRecord.model_validate_json(record["record_json"]).state.value
                        != "EXECUTION_UNKNOWN"
                    ):
                        raise LifecycleConflict("EXECUTION_NOT_UNKNOWN")
                try:
                    connection.execute(
                        "INSERT INTO recovery_requests("
                        "request_id,intent_id,kind,status,record_json) "
                        "VALUES(?,?,?,?,?)",
                        (
                            request.request_id,
                            request.intent_id,
                            request.kind.value,
                            request.status.value,
                            encoded,
                        ),
                    )
                except sqlite3.IntegrityError as error:
                    raise LifecycleConflict("RECOVERY_ALREADY_PENDING") from error
            except Exception:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        return request, True

    @_serialized
    def recovery_requests(self, *, intent_id: str | None = None) -> tuple[RecoveryRequest, ...]:
        with closing(self._connect()) as connection:
            if intent_id is None:
                rows = connection.execute(
                    "SELECT record_json FROM recovery_requests ORDER BY rowid"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT record_json FROM recovery_requests WHERE intent_id=? ORDER BY rowid",
                    (intent_id,),
                ).fetchall()
        return tuple(RecoveryRequest.model_validate_json(row["record_json"]) for row in rows)

    @_serialized
    def recovery_request(self, request_id: str) -> RecoveryRequest | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT record_json FROM recovery_requests WHERE request_id=?", (request_id,)
            ).fetchone()
        return RecoveryRequest.model_validate_json(row["record_json"]) if row else None

    @_serialized
    def review_recovery_request(
        self,
        request_id: str,
        *,
        reviewer: str,
        approved: bool,
        reason: str,
        reviewed_at: datetime,
        evidence_verification: RecoveryEvidenceVerification | None = None,
    ) -> RecoveryRequest:
        """Apply or reject a recovery proposal; approval and lifecycle change are atomic."""
        if not reviewer.strip() or not reason.strip():
            raise ValueError("reviewer and reason are required")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT record_json FROM recovery_requests WHERE request_id=?", (request_id,)
                ).fetchone()
                if not row:
                    raise LifecycleConflict("RECOVERY_REQUEST_NOT_FOUND")
                request = RecoveryRequest.model_validate_json(row["record_json"])
                expected_status = (
                    RecoveryRequestStatus.APPLIED if approved else RecoveryRequestStatus.REJECTED
                )
                if request.status != RecoveryRequestStatus.PENDING:
                    if (
                        request.status == expected_status
                        and request.reviewed_by == reviewer
                        and request.review_reason == reason
                    ):
                        connection.execute("COMMIT")
                        return request
                    raise LifecycleConflict("RECOVERY_REQUEST_ALREADY_REVIEWED")
                if reviewer == request.requested_by:
                    raise LifecycleConflict("RECOVERY_SELF_APPROVAL_FORBIDDEN")
                if approved and (
                    evidence_verification is None
                    or not evidence_verification.verified
                    or evidence_verification.intent_id != request.intent_id
                    or evidence_verification.outcome != request.outcome
                    or evidence_verification.evidence_refs != request.evidence_refs
                ):
                    raise LifecycleConflict("RECOVERY_EVIDENCE_NOT_VERIFIED")
                reviewed = request.model_copy(
                    update={
                        "reviewed_by": reviewer,
                        "reviewed_at": reviewed_at,
                        "review_reason": reason,
                    }
                )
                if not approved:
                    reviewed = reviewed.model_copy(
                        update={"status": RecoveryRequestStatus.REJECTED}
                    )
                    self._save_recovery_request(connection, reviewed)
                    connection.execute("COMMIT")
                    return reviewed

                latest = connection.execute(
                    "SELECT event_json FROM lifecycle_events WHERE intent_id=? "
                    "ORDER BY sequence DESC LIMIT 1",
                    (request.intent_id,),
                ).fetchone()
                prior = StateEvent.model_validate_json(latest["event_json"]) if latest else None
                if (
                    prior is None
                    or prior.next_state != request.expected_previous_state
                    or prior.correlation_id != request.correlation_id
                ):
                    reviewed = reviewed.model_copy(update={"status": RecoveryRequestStatus.STALE})
                    self._save_recovery_request(connection, reviewed)
                    connection.execute("COMMIT")
                    return reviewed

                claim = connection.execute(
                    "SELECT idempotency_key FROM execution_claims WHERE intent_id=?",
                    (request.intent_id,),
                ).fetchone()
                if not claim or claim["idempotency_key"] != request.idempotency_key:
                    raise LifecycleConflict("EXECUTION_CLAIM_MISSING")
                if request.kind == RecoveryKind.EXECUTION_RESOLUTION:
                    record = connection.execute(
                        "SELECT record_json FROM execution_records WHERE intent_id=?",
                        (request.intent_id,),
                    ).fetchone()
                    if (
                        not record
                        or ExecutionRecord.model_validate_json(record["record_json"]).state.value
                        != "EXECUTION_UNKNOWN"
                    ):
                        reviewed = reviewed.model_copy(
                            update={"status": RecoveryRequestStatus.STALE}
                        )
                        self._save_recovery_request(connection, reviewed)
                        connection.execute("COMMIT")
                        return reviewed

                event = StateEvent(
                    event_id=request.event_id,
                    intent_id=request.intent_id,
                    correlation_id=request.correlation_id,
                    previous_state=request.expected_previous_state,
                    next_state=request.outcome,
                    occurred_at=request.occurred_at,
                    source="maker-checker-recovery",
                    evidence_refs=request.evidence_refs,
                    recovery_request_id=request.request_id,
                    requested_by=request.requested_by,
                    reviewed_by=reviewer,
                    review_reason=reason,
                    evidence_verification=evidence_verification,
                )
                sequence = self._append_in_transaction(connection, event)
                if request.outcome in {"FAILED", "SETTLED"}:
                    connection.execute(
                        "DELETE FROM reservations WHERE key=? AND intent_id=?",
                        (request.idempotency_key, request.intent_id),
                    )
                reviewed = reviewed.model_copy(
                    update={
                        "status": RecoveryRequestStatus.APPLIED,
                        "applied_sequence": sequence,
                    }
                )
                self._save_recovery_request(connection, reviewed)
            except Exception:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        return reviewed

    @staticmethod
    def _save_recovery_request(
        connection: sqlite3.Connection, request: RecoveryRequest
    ) -> None:
        connection.execute(
            "UPDATE recovery_requests SET status=?,record_json=? WHERE request_id=?",
            (request.status.value, request.model_dump_json(), request.request_id),
        )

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
    def bind_api_intent(self, intent: Intent, *, bound_by: str, bound_at: datetime) -> bool:
        """Bind an API intent ID to its first content; exact retries are idempotent."""
        if not bound_by.strip():
            raise ValueError("bound_by must be non-empty")
        if bound_at.tzinfo is None or bound_at.utcoffset() is None:
            raise ValueError("bound_at must be timezone-aware")
        encoded = intent.model_dump_json()
        digest = intent_digest(intent)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT intent_digest FROM api_intent_bindings WHERE intent_id=?",
                (intent.intent_id,),
            ).fetchone()
            if row:
                connection.execute("COMMIT")
                if row["intent_digest"] != digest:
                    raise LifecycleConflict("INTENT_ID_REUSED_WITH_DIFFERENT_CONTENT")
                return False
            connection.execute(
                "INSERT INTO api_intent_bindings"
                "(intent_id,intent_digest,intent_json,bound_by,bound_at) VALUES(?,?,?,?,?)",
                (intent.intent_id, digest, encoded, bound_by, bound_at.isoformat()),
            )
            connection.execute("COMMIT")
            return True

    @_serialized
    def api_intent_digest(self, intent_id: str) -> str | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT intent_digest FROM api_intent_bindings WHERE intent_id=?",
                (intent_id,),
            ).fetchone()
        return row["intent_digest"] if row else None

    @_serialized
    def save_decision(self, decision: Decision) -> None:
        """Persist the latest API evaluation snapshot for an intent."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO decision_snapshots(intent_id,decision_json) VALUES(?,?) "
                "ON CONFLICT(intent_id) DO UPDATE SET decision_json=excluded.decision_json",
                (decision.intent_id, decision.model_dump_json()),
            )
            approvals = connection.execute(
                "SELECT record_json FROM policy_approvals WHERE intent_id=? "
                "AND status IN ('PENDING','APPROVED')",
                (decision.intent_id,),
            ).fetchall()
            for row in approvals:
                approval = PolicyApproval.model_validate_json(row["record_json"])
                if (
                    decision.outcome.value == "CONDITIONAL"
                    and decision.decision_id == approval.decision_id
                    and decision.approval_condition == approval.condition
                    and decision.expires_at == approval.expires_at
                ):
                    continue
                stale = approval.model_copy(
                    update={
                        "status": PolicyApprovalStatus.STALE,
                        "review_reason": "Policy decision changed before approval was consumed",
                    }
                )
                self._save_policy_approval(connection, stale)
            connection.execute("COMMIT")

    @_serialized
    def decision(self, intent_id: str) -> Decision | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT decision_json FROM decision_snapshots WHERE intent_id=?", (intent_id,)
            ).fetchone()
        return Decision.model_validate_json(row["decision_json"]) if row else None

    @_serialized
    def submit_policy_approval(self, request: PolicyApproval) -> tuple[PolicyApproval, bool]:
        """Create a maker request bound to the current conditional decision and intent."""
        if request.status != PolicyApprovalStatus.PENDING:
            raise ValueError("new policy approvals must be pending")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT record_json FROM policy_approvals WHERE request_id=?",
                    (request.request_id,),
                ).fetchone()
                if existing:
                    saved = PolicyApproval.model_validate_json(existing["record_json"])
                    if saved.model_copy(
                        update={
                            "status": PolicyApprovalStatus.PENDING,
                            "requested_at": request.requested_at,
                        }
                    ) == request:
                        connection.execute("COMMIT")
                        return saved, False
                    raise LifecycleConflict("POLICY_APPROVAL_ID_CONFLICT")
                decision_row = connection.execute(
                    "SELECT decision_json FROM decision_snapshots WHERE intent_id=?",
                    (request.intent_id,),
                ).fetchone()
                binding = connection.execute(
                    "SELECT intent_digest FROM api_intent_bindings WHERE intent_id=?",
                    (request.intent_id,),
                ).fetchone()
                decision = (
                    Decision.model_validate_json(decision_row["decision_json"])
                    if decision_row
                    else None
                )
                if (
                    decision is None
                    or decision.outcome.value != "CONDITIONAL"
                    or decision.decision_id != request.decision_id
                    or request.condition != decision.approval_condition
                    or decision.expires_at != request.expires_at
                    or request.expires_at <= request.requested_at
                    or binding is None
                    or binding["intent_digest"] != request.intent_sha256
                ):
                    raise LifecycleConflict("POLICY_APPROVAL_DECISION_STALE")
                self._save_policy_approval(connection, request)
            except sqlite3.IntegrityError as error:
                connection.execute("ROLLBACK")
                raise LifecycleConflict("POLICY_APPROVAL_ALREADY_OPEN") from error
            except Exception:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        return request, True

    @_serialized
    def policy_approval(self, request_id: str) -> PolicyApproval | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT record_json FROM policy_approvals WHERE request_id=?", (request_id,)
            ).fetchone()
        return PolicyApproval.model_validate_json(row["record_json"]) if row else None

    @_serialized
    def policy_approval_chain_head(self) -> str:
        with closing(self._connect()) as connection:
            return self._policy_approval_head(connection)[1]

    @_serialized
    def policy_approval_history(
        self, request_id: str, *, after_sequence: int = 0, limit: int = 50
    ) -> tuple[tuple[int, PolicyApproval, str, str], ...]:
        """Return a bounded, verifiable history page for one approval request."""
        if after_sequence < 0 or not 1 <= limit <= 100:
            raise ValueError("policy approval history cursor or limit is invalid")
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT sequence,record_json,previous_hash,record_hash "
                "FROM policy_approval_history WHERE request_id=? AND sequence>? "
                "ORDER BY sequence LIMIT ?",
                (request_id, after_sequence, limit + 1),
            ).fetchall()
        return tuple(
            (
                int(row["sequence"]),
                PolicyApproval.model_validate_json(row["record_json"]),
                row["previous_hash"],
                row["record_hash"],
            )
            for row in rows
        )

    @_serialized
    def verify_policy_approval_integrity(self, expected_head_hash: str | None = None) -> bool:
        with closing(self._connect()) as connection:
            if not self._verify_policy_approval_hashes(connection):
                return False
            actual_head = self._policy_approval_head(connection)[1]
        return expected_head_hash is None or actual_head == expected_head_hash

    @_serialized
    def review_policy_approval(
        self,
        request_id: str,
        *,
        reviewer: str,
        approved: bool,
        reason: str,
        reviewed_at: datetime,
    ) -> PolicyApproval:
        """Review a policy gate request; maker and checker must be distinct actors."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT record_json FROM policy_approvals WHERE request_id=?", (request_id,)
                ).fetchone()
                if not row:
                    raise LifecycleConflict("POLICY_APPROVAL_NOT_FOUND")
                request = PolicyApproval.model_validate_json(row["record_json"])
                if request.status != PolicyApprovalStatus.PENDING:
                    raise LifecycleConflict("POLICY_APPROVAL_ALREADY_REVIEWED")
                if reviewer == request.requested_by:
                    raise LifecycleConflict("POLICY_APPROVAL_SELF_REVIEW_FORBIDDEN")
                decision_row = connection.execute(
                    "SELECT decision_json FROM decision_snapshots WHERE intent_id=?",
                    (request.intent_id,),
                ).fetchone()
                decision = (
                    Decision.model_validate_json(decision_row["decision_json"])
                    if decision_row
                    else None
                )
                if (
                    request.expires_at <= reviewed_at
                    or decision is None
                    or decision.decision_id != request.decision_id
                    or decision.outcome.value != "CONDITIONAL"
                    or request.condition != decision.approval_condition
                ):
                    reviewed = request.model_copy(
                        update={
                            "status": PolicyApprovalStatus.STALE,
                            "reviewed_by": reviewer,
                            "reviewed_at": reviewed_at,
                            "review_reason": "Decision changed or expired before review",
                        }
                    )
                else:
                    reviewed = request.model_copy(
                        update={
                            "status": (
                                PolicyApprovalStatus.APPROVED
                                if approved
                                else PolicyApprovalStatus.REJECTED
                            ),
                            "reviewed_by": reviewer,
                            "reviewed_at": reviewed_at,
                            "review_reason": reason,
                        }
                    )
                self._save_policy_approval(connection, reviewed)
            except Exception:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        return reviewed

    @_serialized
    def append_reconciliation(
        self, record: ReconciliationRecord
    ) -> int:
        """Append the complete input snapshot and result of a reconciliation run."""
        encoded = record.model_dump_json()
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            head = connection.execute(
                "SELECT record_hash FROM reconciliation_history ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous_hash = head["record_hash"] if head else "0" * 64
            cursor = connection.execute(
                "INSERT INTO reconciliation_history(intent_id,record_json,previous_hash) "
                "VALUES(?,?,?)",
                (record.intent.intent_id, encoded, previous_hash),
            )
            sequence = int(cursor.lastrowid)
            record_hash = self._reconciliation_digest(sequence, previous_hash, encoded)
            connection.execute(
                "UPDATE reconciliation_history SET record_hash=? WHERE sequence=?",
                (record_hash, sequence),
            )
            connection.execute("COMMIT")
        return sequence

    @_serialized
    def reconciliation_chain_head(self) -> str:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT record_hash FROM reconciliation_history ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        return row["record_hash"] if row else "0" * 64

    @_serialized
    def verify_reconciliation_integrity(self, expected_head_hash: str | None = None) -> bool:
        with closing(self._connect()) as connection:
            if not self._verify_reconciliation_hashes(connection):
                return False
            row = connection.execute(
                "SELECT record_hash FROM reconciliation_history ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        actual_head = row["record_hash"] if row else "0" * 64
        return expected_head_hash is None or actual_head == expected_head_hash

    @_serialized
    def reconciliation_history(
        self, intent_id: str, *, after_sequence: int = 0, limit: int = 50
    ) -> tuple[tuple[int, ReconciliationRecord], ...]:
        """Return a bounded page of durable reconciliation attempts."""
        if after_sequence < 0 or not 1 <= limit <= 101:
            raise ValueError("reconciliation history cursor or limit is invalid")
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT sequence,record_json FROM reconciliation_history "
                "WHERE intent_id=? AND sequence>? ORDER BY sequence LIMIT ?",
                (intent_id, after_sequence, limit),
            ).fetchall()
        return tuple(
            (int(row["sequence"]), ReconciliationRecord.model_validate_json(row["record_json"]))
            for row in rows
        )

    @_serialized
    def latest_reconciliation_record(
        self, intent_id: str
    ) -> tuple[int, ReconciliationRecord] | None:
        """Read the latest durable reconciliation attempt without scanning history."""
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT sequence,record_json FROM reconciliation_history "
                "WHERE intent_id=? ORDER BY sequence DESC LIMIT 1",
                (intent_id,),
            ).fetchone()
        if row is None:
            return None
        return int(row["sequence"]), ReconciliationRecord.model_validate_json(row["record_json"])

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
    def execution_intent_digest(self, intent_id: str) -> str | None:
        """Return the canonical intent digest bound to the durable execution claim."""
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT intent_sha256 FROM execution_claims WHERE intent_id=?", (intent_id,)
            ).fetchone()
        return row["intent_sha256"] if row else None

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


def _inspect_state_connection(
    connection: sqlite3.Connection,
    *,
    expected_lifecycle_head_hash: str | None = None,
    expected_reconciliation_head_hash: str | None = None,
    expected_policy_approval_head_hash: str | None = None,
) -> dict[str, object]:
    integrity = [row[0] for row in connection.execute("PRAGMA integrity_check")]
    lifecycle_valid = LifecycleStore._verify_event_hashes(connection)
    reconciliation_valid = LifecycleStore._verify_reconciliation_hashes(connection)
    policy_approvals_valid = LifecycleStore._verify_policy_approval_hashes(connection)
    lifecycle_row = connection.execute(
        "SELECT event_hash FROM lifecycle_events ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    reconciliation_row = connection.execute(
        "SELECT record_hash FROM reconciliation_history ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    lifecycle_head = lifecycle_row[0] if lifecycle_row else "0" * 64
    reconciliation_head = reconciliation_row[0] if reconciliation_row else "0" * 64
    policy_approvals_head = LifecycleStore._policy_approval_head(connection)[1]
    valid = (
        integrity == ["ok"]
        and lifecycle_valid
        and reconciliation_valid
        and policy_approvals_valid
        and (expected_lifecycle_head_hash is None or lifecycle_head == expected_lifecycle_head_hash)
        and (
            expected_reconciliation_head_hash is None
            or reconciliation_head == expected_reconciliation_head_hash
        )
        and (
            expected_policy_approval_head_hash is None
            or policy_approvals_head == expected_policy_approval_head_hash
        )
    )
    return {
        "valid": valid,
        "integrity_check": integrity,
        "lifecycle_chain_valid": lifecycle_valid,
        "reconciliation_chain_valid": reconciliation_valid,
        "policy_approval_chain_valid": policy_approvals_valid,
        "lifecycle_head_hash": lifecycle_head,
        "reconciliation_head_hash": reconciliation_head,
        "policy_approval_head_hash": policy_approvals_head,
    }


def inspect_state_database(
    database: str | Path,
    *,
    expected_lifecycle_head_hash: str | None = None,
    expected_reconciliation_head_hash: str | None = None,
    expected_policy_approval_head_hash: str | None = None,
) -> dict[str, object]:
    """Inspect a database read-only without applying migrations."""
    path = Path(database).resolve(strict=True)
    uri = f"{path.as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        return _inspect_state_connection(
            connection,
            expected_lifecycle_head_hash=expected_lifecycle_head_hash,
            expected_reconciliation_head_hash=expected_reconciliation_head_hash,
            expected_policy_approval_head_hash=expected_policy_approval_head_hash,
        )


def copy_state_database(
    source: str | Path,
    destination: str | Path,
    *,
    expected_lifecycle_head_hash: str | None = None,
    expected_reconciliation_head_hash: str | None = None,
    expected_policy_approval_head_hash: str | None = None,
) -> dict[str, str]:
    """Copy a database through SQLite backup, checking integrity and optional anchors."""
    source_path = Path(source).resolve(strict=True)
    target_path = Path(destination).resolve()
    if source_path == target_path:
        raise ValueError("destination must differ from the source database")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(target_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(descriptor)
    try:
        source_uri = f"{source_path.as_uri()}?mode=ro"
        with closing(sqlite3.connect(source_uri, uri=True)) as source_connection, closing(
            sqlite3.connect(target_path, isolation_level=None)
        ) as target_connection:
            source_connection.row_factory = sqlite3.Row
            target_connection.row_factory = sqlite3.Row
            source_connection.backup(target_connection)
            integrity = _inspect_state_connection(
                target_connection,
                expected_lifecycle_head_hash=expected_lifecycle_head_hash,
                expected_reconciliation_head_hash=expected_reconciliation_head_hash,
                expected_policy_approval_head_hash=expected_policy_approval_head_hash,
            )
            if not integrity["valid"]:
                if integrity["integrity_check"] != ["ok"]:
                    raise LifecycleIntegrityError("SQLite integrity check failed")
                if not integrity["lifecycle_chain_valid"]:
                    raise LifecycleIntegrityError("lifecycle event hash chain is invalid")
                if not integrity["reconciliation_chain_valid"]:
                    raise LifecycleIntegrityError("reconciliation hash chain is invalid")
                if not integrity["policy_approval_chain_valid"]:
                    raise LifecycleIntegrityError("policy approval history hash chain is invalid")
                raise LifecycleIntegrityError("database does not match the expected anchored heads")
            lifecycle_head = str(integrity["lifecycle_head_hash"])
            reconciliation_head = str(integrity["reconciliation_head_hash"])
            policy_approval_head = str(integrity["policy_approval_head_hash"])
        digest = hashlib.sha256()
        with target_path.open("rb") as copied_file:
            for chunk in iter(lambda: copied_file.read(1024 * 1024), b""):
                digest.update(chunk)
        return {
            "backup_path": str(target_path),
            "sha256": digest.hexdigest(),
            "lifecycle_head_hash": lifecycle_head,
            "reconciliation_head_hash": reconciliation_head,
            "policy_approval_head_hash": policy_approval_head,
        }
    except Exception:
        target_path.unlink(missing_ok=True)
        raise
