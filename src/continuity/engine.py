"""Deterministic authority, exposure, reservation and reconciliation rules."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from decimal import Decimal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from continuity.models import (
    Decision,
    DecisionKind,
    EvidenceBundle,
    ExecutionReceipt,
    Intent,
    Mandate,
    Observation,
    Reconciliation,
    SignatureEnvelope,
)


def canonical_json(value: object) -> bytes:
    """Stable JSON bytes used for hashes and signatures."""
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def intent_digest(intent: Intent) -> str:
    return hashlib.sha256(canonical_json(intent)).hexdigest()


VALID_TRANSITIONS: dict[str, frozenset[str]] = {
    "CREATED": frozenset({"VALIDATED", "REJECTED", "EXPIRED"}),
    "VALIDATED": frozenset({"AUTHORIZED", "REJECTED", "EXPIRED"}),
    "AUTHORIZED": frozenset({"RESERVED", "REJECTED", "EXPIRED"}),
    "RESERVED": frozenset({"SUBMITTED", "FAILED", "EXPIRED"}),
    "SUBMITTED": frozenset({"EXECUTION_UNKNOWN", "EXECUTED", "FAILED"}),
    "EXECUTION_UNKNOWN": frozenset({"EXECUTED", "FAILED", "COMPENSATION_REQUIRED"}),
    "EXECUTED": frozenset({"CONFIRMED", "SETTLEMENT_PENDING", "FAILED"}),
    "CONFIRMED": frozenset({"FINALIZED", "SETTLEMENT_PENDING"}),
    "FINALIZED": frozenset({"SETTLEMENT_PENDING", "RECONCILIATION_PENDING"}),
    "SETTLEMENT_PENDING": frozenset({"SETTLED", "COMPENSATION_REQUIRED"}),
    "SETTLED": frozenset({"RECONCILIATION_PENDING"}),
    "RECONCILIATION_PENDING": frozenset({"RECONCILED", "COMPENSATION_REQUIRED"}),
    "RECONCILED": frozenset(),
    "REJECTED": frozenset(),
    "EXPIRED": frozenset(),
    "FAILED": frozenset({"COMPENSATION_REQUIRED"}),
    "COMPENSATION_REQUIRED": frozenset(),
}


def validate_transition(previous_state: str, next_state: str) -> None:
    """Raise ValueError for unknown or invalid lifecycle transitions."""
    if next_state not in VALID_TRANSITIONS.get(previous_state, frozenset()):
        raise ValueError(f"invalid lifecycle transition: {previous_state} -> {next_state}")


def retry_allowed(execution_status: str) -> bool:
    """Unknown and completed outcomes require reconciliation before any retry."""
    return execution_status in {"NOT_SUBMITTED", "FAILED"}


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
        Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(
            bytes.fromhex(signature.signature), canonical_json(mandate)
        )
        return True
    except (ValueError, KeyError):
        return False
    except Exception:
        return False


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

    def __init__(self, path: str = ":memory:") -> None:
        self.connection = sqlite3.connect(path, isolation_level=None)
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS reservations ("
            "key TEXT PRIMARY KEY, intent_id TEXT UNIQUE, amount TEXT NOT NULL)"
        )

    def reserve(self, idempotency_key: str, intent: Intent, available: Decimal) -> bool:
        if not idempotency_key:
            raise ValueError("idempotency key is required")
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            existing = self.connection.execute(
                "SELECT intent_id FROM reservations WHERE key=?", (idempotency_key,)
            ).fetchone()
            if existing:
                self.connection.execute("ROLLBACK")
                return existing[0] == intent.intent_id
            reserved = sum(
                (
                    Decimal(row[0])
                    for row in self.connection.execute("SELECT amount FROM reservations")
                ),
                Decimal("0"),
            )
            if reserved + intent.amount > available:
                self.connection.execute("ROLLBACK")
                return False
            self.connection.execute(
                "INSERT INTO reservations(key,intent_id,amount) VALUES(?,?,?)",
                (idempotency_key, intent.intent_id, str(intent.amount)),
            )
            self.connection.execute("COMMIT")
            return True
        except sqlite3.IntegrityError:
            self.connection.execute("ROLLBACK")
            return False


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


def reconcile(
    intent: Intent,
    receipt: ExecutionReceipt | None,
    *,
    ledger_beneficiary: str | None = None,
    ledger_amount: Decimal | None = None,
    observation: Observation | None = None,
) -> Reconciliation:
    reasons: list[str] = []
    if receipt is None:
        return Reconciliation(
            reconciliation_id=f"recon-{intent.intent_id}",
            intent_id=intent.intent_id,
            status="PENDING",
            reason_codes=("EXECUTION_RECEIPT_MISSING",),
            network_finality=False,
            institutional_settlement=False,
        )
    if receipt.beneficiary != intent.beneficiary:
        reasons.append("BENEFICIARY_SUBSTITUTION")
    if receipt.asset != intent.asset or receipt.amount != intent.amount:
        reasons.append("EXECUTION_DIFFERS_FROM_INTENT")
    if ledger_beneficiary is not None and ledger_beneficiary != intent.beneficiary:
        reasons.append("INSTITUTIONAL_LEDGER_DIVERGENCE")
    if ledger_amount is not None and ledger_amount != intent.amount:
        reasons.append("INSTITUTIONAL_LEDGER_DIVERGENCE")
    if observation is None:
        reasons.append("INDEPENDENT_OBSERVATION_MISSING")
    elif not observation.fresh:
        reasons.append("OBSERVATION_STALE")
    if reasons:
        status = (
            "INSUFFICIENT_EVIDENCE"
            if "INDEPENDENT_OBSERVATION_MISSING" in reasons
            else "MISMATCHED"
        )
    else:
        status = "MATCHED"
    return Reconciliation(
        reconciliation_id=f"recon-{intent.intent_id}",
        intent_id=intent.intent_id,
        status=status,
        reason_codes=tuple(sorted(set(reasons))),
        network_finality=receipt.network_finality,
        institutional_settlement=status == "MATCHED",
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
        if reconciliation.intent_id != bundle.intent.intent_id:
            return False, "RECONCILIATION_INTENT_MISMATCH"
        if reconciliation.institutional_settlement != (reconciliation.status == "MATCHED"):
            return False, "SETTLEMENT_STATUS_CONTRADICTION"
        if reconciliation.status == "MATCHED":
            receipt = bundle.execution
            observations = [observation for observation in bundle.observations if observation.fresh]
            ledger_amount = bundle.claims.get("institutional_ledger_amount")
            ledger_beneficiary = bundle.claims.get("institutional_ledger_beneficiary")
            if (
                receipt is None
                or not receipt.network_finality
                or not observations
                or receipt.beneficiary != bundle.intent.beneficiary
                or receipt.asset != bundle.intent.asset
                or receipt.amount != bundle.intent.amount
                or ledger_beneficiary != bundle.intent.beneficiary
                or ledger_amount != str(bundle.intent.amount)
            ):
                return False, "RECONCILIATION_CLAIM_INVALID"
        elif reconciliation.status == "MISMATCHED" and not reconciliation.reason_codes:
            return False, "MISMATCH_REASON_MISSING"
    return True, "VERIFIED_INTEGRITY"
