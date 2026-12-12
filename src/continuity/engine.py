"""Deterministic authority, exposure, reservation and reconciliation rules."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from threading import RLock
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from continuity.lifecycle import validate_transition as validate_transition
from continuity.models import (
    CryptoDiscoveryReport,
    CryptoInventoryAssessment,
    CryptoInventoryAssessmentRequest,
    CryptoInventoryFinding,
    CryptoInventoryRecord,
    CryptoMigrationState,
    Decision,
    DecisionKind,
    EvidenceBundle,
    ExecutionReceipt,
    ExecutionStatus,
    InstitutionalLedgerEntry,
    Intent,
    Mandate,
    Observation,
    Reconciliation,
    ReconciliationRules,
    SignatureEnvelope,
)


def canonical_json(value: object) -> bytes:
    """Stable JSON bytes used for hashes and signatures."""
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def verify_crypto_discovery_signature(
    report: CryptoDiscoveryReport, signature_hex: str, trusted_public_key: bytes
) -> tuple[bool, str]:
    """Verify a source's signed report bytes without asserting the report's truth."""
    try:
        Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(
            bytes.fromhex(signature_hex), canonical_json(report)
        )
    except (InvalidSignature, ValueError):
        return False, "CRYPTO_DISCOVERY_SIGNATURE_INVALID"
    return True, "CRYPTO_DISCOVERY_SIGNATURE_VALID"


def intent_digest(intent: Intent) -> str:
    return hashlib.sha256(canonical_json(intent)).hexdigest()


def retry_allowed(execution_status: str) -> bool:
    """Unknown and completed outcomes require reconciliation before any retry."""
    return execution_status in {"NOT_SUBMITTED", "FAILED"}


def _crypto_dependency_cycles(
    records: tuple[CryptoInventoryRecord, ...], known: set[str]
) -> set[str]:
    graph: dict[str, set[str]] = {}
    for record in records:
        graph.setdefault(record.asset_id, set()).update(
            dependency for dependency in record.dependencies if dependency in known
        )

    states: dict[str, int] = {}
    cycle_nodes: set[str] = set()
    for root in sorted(graph):
        if states.get(root, 0) != 0:
            continue
        path = [root]
        positions = {root: 0}
        states[root] = 1
        iterators = [iter(sorted(graph[root]))]
        while iterators:
            try:
                neighbor = next(iterators[-1])
            except StopIteration:
                finished = path.pop()
                positions.pop(finished)
                states[finished] = 2
                iterators.pop()
                continue
            neighbor_state = states.get(neighbor, 0)
            if neighbor_state == 0:
                states[neighbor] = 1
                positions[neighbor] = len(path)
                path.append(neighbor)
                iterators.append(iter(sorted(graph[neighbor])))
            elif neighbor_state == 1:
                cycle_nodes.update(path[positions[neighbor] :])
    return cycle_nodes


def assess_crypto_inventory(
    request: CryptoInventoryAssessmentRequest, *, now: datetime
) -> CryptoInventoryAssessment:
    """Check operator-supplied inventory freshness and dependency references only."""
    if now.utcoffset() is None:
        raise ValueError("now must be timezone aware")
    records = request.records
    identifiers = [record.asset_id for record in records]
    counts = Counter(identifiers)
    known = set(identifiers)
    cycle_nodes = _crypto_dependency_cycles(records, known)
    findings: list[CryptoInventoryFinding] = []
    reasons: set[str] = set()
    cutoff = now - timedelta(days=request.max_verification_age_days)
    for record in records:
        current: set[str] = set()
        if counts[record.asset_id] > 1:
            current.add("DUPLICATE_ASSET_ID")
        if not record.evidence_refs:
            current.add("INVENTORY_EVIDENCE_MISSING")
        if record.discovered_at > now or record.last_verified_at < record.discovered_at:
            current.add("INVENTORY_TIMESTAMP_INVALID")
        if record.last_verified_at < cutoff or record.last_verified_at > now:
            current.add("INVENTORY_VERIFICATION_STALE")
        if (
            record.target_date
            and record.target_date < now
            and record.migration_state
            not in {
                CryptoMigrationState.MIGRATED,
                CryptoMigrationState.ACCEPTED_RISK,
                CryptoMigrationState.RETIRED,
            }
        ):
            current.add("MIGRATION_TARGET_OVERDUE")
        if (
            record.migration_state
            in {
                CryptoMigrationState.PLANNED,
                CryptoMigrationState.IN_PROGRESS,
            }
            and record.target_date is None
        ):
            current.add("MIGRATION_TARGET_DATE_MISSING")
        if record.migration_state == CryptoMigrationState.MIGRATED and not record.target_algorithm:
            current.add("MIGRATED_ALGORITHM_UNRECORDED")
        if any(dependency not in known for dependency in record.dependencies):
            current.add("DEPENDENCY_NOT_IN_INVENTORY")
        if record.asset_id in cycle_nodes:
            current.add("DEPENDENCY_CYCLE")
        reasons.update(current)
        findings.append(
            CryptoInventoryFinding(
                asset_id=record.asset_id,
                status="GAPS_FOUND" if current else "RECORDED",
                reason_codes=tuple(sorted(current)),
            )
        )
    if not records:
        reasons.add("INVENTORY_EMPTY")
    return CryptoInventoryAssessment(
        assessment_id=f"crypto-inventory-{int(now.timestamp())}",
        assessed_at=now,
        status="INCOMPLETE" if reasons else "COMPLETE",
        findings=tuple(findings),
        reason_codes=tuple(sorted(reasons)),
    )


def sign_mandate(mandate: Mandate, private_key: Ed25519PrivateKey) -> SignatureEnvelope:
    """Create an Ed25519 signature envelope; private keys are never serialized."""
    message = canonical_json(mandate)
    public = (
        private_key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    return SignatureEnvelope(
        algorithm="ed25519",
        public_key=public,
        signature=private_key.sign(message).hex(),
    )


def verify_mandate_signature(
    mandate: Mandate, signature: SignatureEnvelope | dict[str, str], trusted_public_key: bytes
) -> bool:
    return verify_mandate_payload(canonical_json(mandate), signature, trusted_public_key)


def verify_mandate_payload(
    payload: bytes, signature: SignatureEnvelope | dict[str, str], trusted_public_key: bytes
) -> bool:
    """Verify a canonical mandate approval against the exact supplied payload bytes."""
    if isinstance(signature, dict):
        try:
            signature = SignatureEnvelope.model_validate(signature)
        except Exception:
            return False
    if signature.algorithm != "ed25519":
        return False
    if signature.public_key != trusted_public_key.hex():
        return False
    try:
        mandate = Mandate.model_validate_json(payload)
        if canonical_json(mandate) != payload:
            return False
        Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(
            bytes.fromhex(signature.signature), payload
        )
        return True
    except (ValueError, KeyError):
        return False
    except Exception:
        return False


def validate_mandate_chain(chain: tuple[Mandate, ...]) -> bool:
    """Check root-to-leaf linkage and that every delegation narrows parent authority."""
    if not chain or chain[0].parent_mandate_id is not None:
        return False
    for parent, child in zip(chain, chain[1:]):
        if (
            child.parent_mandate_id != parent.mandate_id
            or parent.delegation_depth < 1
            or child.delegation_depth != parent.delegation_depth - 1
            or not child.resources <= parent.resources
            or not child.actions <= parent.actions
            or not child.assets <= parent.assets
            or not child.counterparties <= parent.counterparties
            or child.max_transaction > parent.max_transaction
            or child.max_exposure > parent.max_exposure
            or child.valid_from < parent.valid_from
            or child.valid_until > parent.valid_until
            or child.valid_from >= child.valid_until
        ):
            return False
    return True


def assess_observations(
    observations: tuple[Observation, ...],
    *,
    now: datetime,
    max_age: timedelta,
    max_clock_skew: timedelta = timedelta(seconds=30),
    minimum_sources: int = 1,
    required_subjects: tuple[str, ...] = (),
) -> tuple[bool, tuple[str, ...]]:
    """Assess observation freshness, source independence, status agreement and clock skew."""
    if now.utcoffset() is None or max_age <= timedelta(0) or max_clock_skew < timedelta(0):
        raise ValueError("now must be aware, max_age positive, and max_clock_skew non-negative")
    if minimum_sources < 1:
        raise ValueError("minimum_sources must be at least one")

    reasons: set[str] = set()
    by_subject: dict[str, list[Observation]] = {}
    for observation in observations:
        by_subject.setdefault(observation.subject, [])
        age = now - observation.observed_at
        if age < -max_clock_skew:
            reasons.add("OBSERVATION_CLOCK_SKEW")
            continue
        if not observation.fresh or age > max_age:
            continue
        by_subject[observation.subject].append(observation)

    if not observations and not required_subjects:
        reasons.add("CRITICAL_OBSERVATION_STALE")
    subjects = set(by_subject) | set(required_subjects)
    for subject in subjects:
        sources = by_subject.get(subject, [])
        if not sources:
            reasons.add("CRITICAL_OBSERVATION_STALE")
            continue
        if len({observation.source for observation in sources}) < minimum_sources:
            reasons.add("INSUFFICIENT_INDEPENDENT_OBSERVATIONS")
        if len({observation.status for observation in sources}) > 1:
            reasons.add("OBSERVATION_CONFLICT")
    return not reasons, tuple(sorted(reasons))


def delegate_mandate(
    parent: Mandate,
    *,
    mandate_id: str,
    subject: str,
    resources: frozenset[str],
    actions: frozenset[str],
    assets: frozenset[str],
    counterparties: frozenset[str],
    max_transaction: Decimal,
    max_exposure: Decimal,
    valid_from: datetime,
    valid_until: datetime,
) -> Mandate:
    """Create a child mandate only when every grant is within its parent's bounds."""
    bounded_sets = (
        resources <= parent.resources,
        actions <= parent.actions,
        assets <= parent.assets,
        counterparties <= parent.counterparties,
    )
    if (
        parent.revoked
        or parent.delegation_depth < 1
        or not all(bounded_sets)
        or max_transaction > parent.max_transaction
        or max_exposure > parent.max_exposure
        or valid_from < parent.valid_from
        or valid_until > parent.valid_until
        or valid_from >= valid_until
    ):
        raise ValueError("DELEGATION_PRIVILEGE_ESCALATION")
    return Mandate(
        mandate_id=mandate_id,
        subject=subject,
        resources=resources,
        actions=actions,
        assets=assets,
        counterparties=counterparties,
        max_transaction=max_transaction,
        max_exposure=max_exposure,
        valid_from=valid_from,
        valid_until=valid_until,
        delegation_depth=parent.delegation_depth - 1,
        parent_mandate_id=parent.mandate_id,
    )


def evaluate(
    intent: Intent,
    mandate: Mandate,
    *,
    now: datetime,
    current_exposure: Decimal = Decimal("0"),
    institutional_limit: Decimal | None = None,
    required_resource_access: bool = True,
    observation_fresh: bool = False,
    crypto_negotiated: str = "HYBRID",
    require_hybrid: bool = False,
) -> Decision:
    failures: list[str] = []
    abstentions: list[str] = []
    if mandate.revoked:
        failures.append("MANDATE_REVOKED")
    if not mandate.valid_from <= now < mandate.valid_until:
        failures.append("MANDATE_OUTSIDE_VALIDITY")
    if mandate.subject != intent.initiator:
        failures.append("SUBJECT_MISMATCH")
    if intent.resource_id not in mandate.resources or not required_resource_access:
        failures.append("RESOURCE_NOT_AUTHORIZED")
    if intent.action not in mandate.actions:
        failures.append("ACTION_NOT_AUTHORIZED")
    if intent.asset not in mandate.assets:
        failures.append("ASSET_NOT_AUTHORIZED")
    if intent.beneficiary not in mandate.counterparties:
        failures.append("COUNTERPARTY_NOT_AUTHORIZED")
    if intent.amount > mandate.max_transaction:
        failures.append("TRANSACTION_LIMIT_EXCEEDED")
    if current_exposure + intent.amount > mandate.max_exposure:
        failures.append("MANDATE_EXPOSURE_LIMIT_EXCEEDED")
    if institutional_limit is not None and current_exposure + intent.amount > institutional_limit:
        failures.append("INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED")
    if now >= intent.expires_at:
        failures.append("INTENT_EXPIRED")
    if not observation_fresh:
        abstentions.append("CRITICAL_OBSERVATION_STALE")
    if require_hybrid and crypto_negotiated != "HYBRID":
        failures.append("CRYPTOGRAPHIC_DOWNGRADE")
    outcome = (
        DecisionKind.NO_GO if failures else DecisionKind.ABSTAIN if abstentions else DecisionKind.GO
    )
    reasons = tuple(failures + abstentions)
    return Decision(
        decision_id=f"decision-{intent.intent_id}",
        intent_id=intent.intent_id,
        outcome=outcome,
        reason_codes=reasons,
        evaluated_at=now,
        expires_at=min(intent.expires_at, mandate.valid_until),
    )


class ReservationLedger:
    """Local SQLite reservation ledger. It does not coordinate institutions."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self._lock = RLock()
        self._uri = str(path) == ":memory:"
        self.path = (
            f"file:continuity-reservations-{id(self)}?mode=memory&cache=shared"
            if self._uri
            else str(path)
        )
        self._anchor = self._connect() if self._uri else None
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None, uri=self._uri)
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS reservations ("
                "key TEXT PRIMARY KEY, intent_id TEXT UNIQUE, amount TEXT NOT NULL, "
                "intent_sha256 TEXT)"
            )
            columns = {row[1] for row in connection.execute("PRAGMA table_info(reservations)")}
            if "intent_sha256" not in columns:
                connection.execute("ALTER TABLE reservations ADD COLUMN intent_sha256 TEXT")

    def reserve(self, idempotency_key: str, intent: Intent, available: Decimal) -> bool:
        if not idempotency_key:
            raise ValueError("idempotency key is required")
        with self._lock:
            return self._reserve(idempotency_key, intent, available)

    def _reserve(self, idempotency_key: str, intent: Intent, available: Decimal) -> bool:
        digest = intent_digest(intent)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT intent_id, amount, intent_sha256 FROM reservations WHERE key=?",
                (idempotency_key,),
            ).fetchone()
            if existing:
                connection.execute("ROLLBACK")
                return existing == (intent.intent_id, str(intent.amount), digest)
            reserved = sum(
                (Decimal(row[0]) for row in connection.execute("SELECT amount FROM reservations")),
                Decimal("0"),
            )
            if reserved + intent.amount > available:
                connection.execute("ROLLBACK")
                return False
            try:
                connection.execute(
                    "INSERT INTO reservations(key,intent_id,amount,intent_sha256) VALUES(?,?,?,?)",
                    (idempotency_key, intent.intent_id, str(intent.amount), digest),
                )
            except sqlite3.IntegrityError:
                connection.execute("ROLLBACK")
                return False
            connection.execute("COMMIT")
            return True

    def release(self, idempotency_key: str, intent_id: str) -> bool:
        """Release only the reservation owned by the specified intent."""
        with self._lock:
            return self._release(idempotency_key, intent_id)

    def _release(self, idempotency_key: str, intent_id: str) -> bool:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "DELETE FROM reservations WHERE key=? AND intent_id=?", (idempotency_key, intent_id)
            )
            connection.execute("COMMIT")
            return cursor.rowcount == 1

    def close(self) -> None:
        """Close the shared in-memory database anchor, if present."""
        with self._lock:
            if self._anchor is not None:
                self._anchor.close()
                self._anchor = None


def fixture_execute(
    intent: Intent, idempotency_key: str, *, beneficiary: str | None = None
) -> ExecutionReceipt:
    """Deterministic fixture adapter; one call represents one receipt."""
    if not idempotency_key:
        raise ValueError("idempotency key is required")
    return ExecutionReceipt(
        execution_id=f"exec-{idempotency_key}",
        intent_id=intent.intent_id,
        idempotency_key=idempotency_key,
        status="CONFIRMED",
        beneficiary=beneficiary or intent.beneficiary,
        asset=intent.asset,
        amount=intent.amount,
        network_finality=True,
        observed_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


class FixtureAdapter:
    """Idempotent in-memory adapter; useful for tests, never real transfers."""

    def __init__(self) -> None:
        self._receipts: dict[str, tuple[str, ExecutionReceipt]] = {}

    def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
        digest = intent_digest(intent)
        prior = self._receipts.get(idempotency_key)
        if prior:
            if prior[0] != digest:
                raise ValueError("IDEMPOTENCY_KEY_CONFLICT")
            return prior[1]
        receipt = fixture_execute(intent, idempotency_key)
        self._receipts[idempotency_key] = (digest, receipt)
        return receipt


class InstitutionalLedgerReader(Protocol):
    """Read-only, versioned integration boundary for institutional ledger adapters."""

    def get_entry(self, intent_id: str) -> InstitutionalLedgerEntry | None: ...


def reconcile_from_ledger(
    intent: Intent,
    receipt: ExecutionReceipt | None,
    ledger: InstitutionalLedgerReader,
    *,
    observations: tuple[Observation, ...],
    now: datetime,
    rules: ReconciliationRules | None = None,
) -> Reconciliation:
    """Fetch a versioned ledger entry through its adapter and reconcile it."""
    return reconcile_ledger(
        intent,
        receipt,
        ledger.get_entry(intent.intent_id),
        observations=observations,
        now=now,
        rules=rules,
    )


def reconcile_ledger(
    intent: Intent,
    receipt: ExecutionReceipt | None,
    ledger_entry: InstitutionalLedgerEntry | None,
    *,
    observations: tuple[Observation, ...] = (),
    now: datetime,
    rules: ReconciliationRules | None = None,
) -> Reconciliation:
    """Apply an immutable rule snapshot to execution, ledger and independent observations."""
    selected_rules = rules or ReconciliationRules()
    if now.utcoffset() is None:
        raise ValueError("reconciliation time must be timezone-aware")
    reasons: set[str] = set()
    insufficient = False
    pending = False
    partial = False

    if receipt is None:
        reasons.add("EXECUTION_RECEIPT_MISSING")
        insufficient = True
    elif receipt.status == ExecutionStatus.PARTIAL:
        if receipt.amount + selected_rules.amount_tolerance < intent.amount:
            reasons.add("EXECUTION_PARTIAL")
            partial = True
        else:
            reasons.add("EXECUTION_PARTIAL_STATUS_AMOUNT_CONFLICT")
    elif receipt.status != ExecutionStatus.CONFIRMED:
        reasons.add("EXECUTION_NOT_CONFIRMED")
        insufficient = True
    if receipt is not None and receipt.intent_id != intent.intent_id:
        reasons.add("EXECUTION_INTENT_MISMATCH")
    if receipt is not None and receipt.beneficiary != intent.beneficiary:
        reasons.add("BENEFICIARY_SUBSTITUTION")
    if receipt is not None and receipt.asset != intent.asset:
        reasons.add("EXECUTION_ASSET_MISMATCH")
    if (
        receipt is not None
        and abs(receipt.amount - intent.amount) > selected_rules.amount_tolerance
    ):
        is_reported_partial = (
            receipt.status == ExecutionStatus.PARTIAL
            and receipt.amount + selected_rules.amount_tolerance < intent.amount
        )
        if not is_reported_partial:
            reasons.add("EXECUTION_AMOUNT_MISMATCH")
    if receipt is not None and selected_rules.require_finality and not receipt.network_finality:
        reasons.add("NETWORK_FINALITY_MISSING")

    if ledger_entry is None:
        reasons.add("INSTITUTIONAL_LEDGER_ENTRY_MISSING")
        insufficient = True
    else:
        if ledger_entry.intent_id != intent.intent_id:
            reasons.add("INSTITUTIONAL_LEDGER_ENTRY_BINDING_MISMATCH")
        is_partial_status = ledger_entry.status in {"PARTIAL", "PARTIALLY_SETTLED"}
        if is_partial_status:
            if ledger_entry.amount + selected_rules.amount_tolerance < intent.amount:
                reasons.add("INSTITUTIONAL_SETTLEMENT_PARTIAL")
                partial = True
            else:
                reasons.add("INSTITUTIONAL_PARTIAL_STATUS_AMOUNT_CONFLICT")
        elif ledger_entry.status not in selected_rules.accepted_ledger_statuses:
            if ledger_entry.status in {"PENDING", "BOOKED", "POSTED"}:
                reasons.add("INSTITUTIONAL_SETTLEMENT_PENDING")
                pending = True
            else:
                reasons.add("INSTITUTIONAL_LEDGER_STATUS_UNACCEPTED")
        ledger_age = now - ledger_entry.observed_at
        if ledger_age > timedelta(seconds=selected_rules.max_ledger_age_seconds):
            reasons.add("INSTITUTIONAL_LEDGER_OBSERVATION_STALE")
            insufficient = True
        elif ledger_age < -timedelta(seconds=selected_rules.max_clock_skew_seconds):
            reasons.add("INSTITUTIONAL_LEDGER_CLOCK_SKEW")
            insufficient = True
        if ledger_entry.beneficiary != intent.beneficiary:
            reasons.add("INSTITUTIONAL_LEDGER_BENEFICIARY_MISMATCH")
        if ledger_entry.asset != intent.asset:
            reasons.add("INSTITUTIONAL_LEDGER_ASSET_MISMATCH")
        is_reported_partial = (
            is_partial_status
            and ledger_entry.amount + selected_rules.amount_tolerance < intent.amount
        )
        if (
            abs(ledger_entry.amount - intent.amount) > selected_rules.amount_tolerance
            and not is_reported_partial
        ):
            reasons.add("INSTITUTIONAL_LEDGER_AMOUNT_MISMATCH")

    if (
        receipt is not None
        and receipt.status == ExecutionStatus.PARTIAL
        and ledger_entry is not None
        and ledger_entry.status not in {"PENDING", "BOOKED", "POSTED"}
        and abs(receipt.amount - ledger_entry.amount) > selected_rules.amount_tolerance
    ):
        reasons.add("EXECUTION_LEDGER_AMOUNT_MISMATCH")

    if not observations:
        reasons.add("INDEPENDENT_OBSERVATION_MISSING")
        insufficient = True
    else:
        fresh, observation_reasons = assess_observations(
            observations,
            now=now,
            max_age=timedelta(seconds=selected_rules.max_observation_age_seconds),
            max_clock_skew=timedelta(seconds=selected_rules.max_clock_skew_seconds),
            minimum_sources=selected_rules.minimum_observation_sources,
        )
        if not fresh:
            reasons.update(observation_reasons)
            insufficient = True

    substantive_reasons = reasons - {
        "INSTITUTIONAL_SETTLEMENT_PENDING",
        "EXECUTION_PARTIAL",
        "INSTITUTIONAL_SETTLEMENT_PARTIAL",
    }
    status = (
        "INSUFFICIENT_EVIDENCE"
        if insufficient
        else "MISMATCHED"
        if substantive_reasons
        else "PENDING"
        if pending
        else "PARTIALLY_MATCHED"
        if partial
        else "MATCHED"
    )
    return Reconciliation(
        reconciliation_id=(
            f"recon-{intent.intent_id}-{selected_rules.rules_id}-"
            f"{ledger_entry.ledger_entry_id if ledger_entry else 'missing'}"
        ),
        intent_id=intent.intent_id,
        status=status,
        reason_codes=tuple(sorted(reasons)),
        network_finality=receipt.network_finality if receipt else False,
        institutional_settlement=status == "MATCHED",
        evaluated_at=now,
        rules=selected_rules,
        ledger_entry_id=ledger_entry.ledger_entry_id if ledger_entry else None,
        ledger_source=ledger_entry.source if ledger_entry else None,
    )


def reconcile(
    intent: Intent,
    receipt: ExecutionReceipt | None,
    *,
    ledger_beneficiary: str | None = None,
    ledger_amount: Decimal | None = None,
    observation: Observation | None = None,
    ledger_entry: InstitutionalLedgerEntry | None = None,
    ledger_status: str | None = None,
    ledger_source: str | None = None,
    ledger_observed_at: datetime | None = None,
    rules: ReconciliationRules | None = None,
) -> Reconciliation:
    """Compatibility wrapper; ledger matches require an explicit typed settlement entry."""
    legacy_fields = (
        ledger_beneficiary,
        ledger_amount,
        ledger_status,
        ledger_source,
        ledger_observed_at,
    )
    if ledger_entry is None and all(value is not None for value in legacy_fields):
        ledger_entry = InstitutionalLedgerEntry(
            ledger_entry_id=f"legacy-{intent.intent_id}",
            source=ledger_source or "",
            intent_id=intent.intent_id,
            status=ledger_status or "",
            beneficiary=ledger_beneficiary or "",
            asset=intent.asset,
            amount=ledger_amount or Decimal("0"),
            observed_at=ledger_observed_at,
        )
    observations = (observation,) if observation is not None else ()
    evaluated_at = max(
        item
        for item in (
            ledger_entry.observed_at if ledger_entry else None,
            observation.observed_at if observation else None,
            receipt.observed_at if receipt else None,
            intent.created_at,
        )
        if item is not None
    )
    return reconcile_ledger(
        intent,
        receipt,
        ledger_entry,
        observations=observations,
        now=evaluated_at,
        rules=rules,
    )


def create_evidence(
    intent: Intent,
    mandate: Mandate,
    decision: Decision,
    private_key: Ed25519PrivateKey,
    *,
    execution: ExecutionReceipt | None = None,
    observations: tuple[Observation, ...] = (),
    reconciliation: Reconciliation | None = None,
    ledger_entry: InstitutionalLedgerEntry | None = None,
    ledger_beneficiary: str | None = None,
    ledger_amount: Decimal | None = None,
) -> EvidenceBundle:
    body = {
        "bundle_id": f"bundle-{intent.intent_id}",
        "intent": intent.model_dump(mode="json"),
        "mandate_id": mandate.mandate_id,
        "mandate_snapshot": mandate.model_dump(mode="json"),
        "mandate_signature": sign_mandate(mandate, private_key).model_dump(mode="json"),
        "decision": decision.model_dump(mode="json"),
        "execution": execution.model_dump(mode="json") if execution else None,
        "observations": [x.model_dump(mode="json") for x in observations],
        "reconciliation": reconciliation.model_dump(mode="json") if reconciliation else None,
        "claims": {
            "authorised_intent_sha256": intent_digest(intent),
            "institutional_ledger_entry": (
                ledger_entry.model_dump(mode="json") if ledger_entry else None
            ),
            "institutional_ledger_beneficiary": ledger_beneficiary,
            "institutional_ledger_amount": str(ledger_amount)
            if ledger_amount is not None
            else None,
        },
    }
    encoded = canonical_json(body)
    public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return EvidenceBundle(
        **body,
        content_sha256=hashlib.sha256(encoded).hexdigest(),
        signer_public_key=public.hex(),
        signature=private_key.sign(encoded).hex(),
    )


def verify_evidence(bundle: EvidenceBundle) -> tuple[bool, str]:
    body = {
        "bundle_id": bundle.bundle_id,
        "intent": bundle.intent.model_dump(mode="json"),
        "mandate_id": bundle.mandate_id,
        "mandate_snapshot": bundle.mandate_snapshot.model_dump(mode="json"),
        "mandate_signature": bundle.mandate_signature.model_dump(mode="json"),
        "decision": bundle.decision.model_dump(mode="json"),
        "execution": bundle.execution.model_dump(mode="json") if bundle.execution else None,
        "observations": [x.model_dump(mode="json") for x in bundle.observations],
        "reconciliation": bundle.reconciliation.model_dump(mode="json")
        if bundle.reconciliation
        else None,
        "claims": bundle.claims,
    }
    encoded = canonical_json(body)
    digest = hashlib.sha256(encoded).hexdigest()
    if digest != bundle.content_sha256:
        return False, "EVIDENCE_HASH_MISMATCH"
    if bundle.claims.get("authorised_intent_sha256") != intent_digest(bundle.intent):
        return False, "INTENT_BINDING_MISMATCH"
    if bundle.mandate_id != bundle.mandate_snapshot.mandate_id:
        return False, "MANDATE_SNAPSHOT_MISMATCH"
    try:
        if bundle.signature_algorithm != "ed25519":
            return False, "UNSUPPORTED_SIGNATURE_ALGORITHM"
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(bundle.signer_public_key)).verify(
            bytes.fromhex(bundle.signature), encoded
        )
    except Exception:
        return False, "SIGNATURE_INVALID"
    if bundle.execution and bundle.execution.intent_id != bundle.intent.intent_id:
        return False, "EXECUTION_INTENT_MISMATCH"
    if bundle.decision.intent_id != bundle.intent.intent_id:
        return False, "DECISION_INTENT_MISMATCH"
    if not verify_mandate_signature(
        bundle.mandate_snapshot,
        bundle.mandate_signature,
        bytes.fromhex(bundle.signer_public_key),
    ):
        return False, "MANDATE_SIGNATURE_INVALID"
    if bundle.reconciliation:
        reconciliation = bundle.reconciliation
        if reconciliation.schema_version != "2.0":
            return False, "UNSUPPORTED_RECONCILIATION_SCHEMA"
        if reconciliation.rules.schema_version != "1.0":
            return False, "UNSUPPORTED_RECONCILIATION_RULES_SCHEMA"
        if reconciliation.intent_id != bundle.intent.intent_id:
            return False, "RECONCILIATION_INTENT_MISMATCH"
        if reconciliation.institutional_settlement != (reconciliation.status == "MATCHED"):
            return False, "SETTLEMENT_STATUS_CONTRADICTION"
        ledger_payload = bundle.claims.get("institutional_ledger_entry")
        try:
            ledger_entry = (
                InstitutionalLedgerEntry.model_validate(ledger_payload)
                if ledger_payload is not None
                else None
            )
            if ledger_entry and ledger_entry.schema_version != "1.0":
                return False, "UNSUPPORTED_LEDGER_ENTRY_SCHEMA"
            recomputed = reconcile_ledger(
                bundle.intent,
                bundle.execution,
                ledger_entry,
                observations=bundle.observations,
                now=reconciliation.evaluated_at,
                rules=reconciliation.rules,
            )
        except Exception:
            return False, "RECONCILIATION_CLAIM_INVALID"
        if recomputed != reconciliation:
            return False, "RECONCILIATION_CLAIM_INVALID"
    return True, "VERIFIED_INTEGRITY"
