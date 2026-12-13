"""Canonical, versioned contracts for the executable reference model."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: str = "1.0"

    @model_validator(mode="after")
    def require_timezone_aware_datetimes(self) -> StrictModel:
        for field_name, field in type(self).model_fields.items():
            value = getattr(self, field_name, None)
            if field.annotation is datetime and value is not None and value.tzinfo is None:
                raise ValueError(f"{field_name} must include a timezone")
        return self


class Intent(StrictModel):
    intent_id: str = Field(min_length=1, max_length=256)
    intent_type: str = Field(min_length=1, max_length=256)
    initiator: str = Field(min_length=1, max_length=256)
    beneficiary: str = Field(min_length=1, max_length=256)
    resource_id: str = Field(min_length=1, max_length=256)
    action: str = Field(min_length=1, max_length=256)
    asset: str = Field(min_length=1, max_length=256)
    amount: Decimal = Field(gt=0)
    unit: str = Field(min_length=1, max_length=256)
    domain: str = Field(min_length=1, max_length=256)
    created_at: datetime
    expires_at: datetime
    correlation_id: str = Field(min_length=1, max_length=256)
    evidence_refs: tuple[Annotated[str, Field(min_length=1, max_length=512)], ...] = Field(
        default=(), max_length=128
    )

    @model_validator(mode="after")
    def expiry_after_creation(self) -> Intent:
        required_text = (
            "intent_id",
            "intent_type",
            "initiator",
            "beneficiary",
            "resource_id",
            "action",
            "asset",
            "unit",
            "domain",
            "correlation_id",
        )
        for field_name in required_text:
            value = getattr(self, field_name)
            if not value.strip():
                raise ValueError(f"{field_name} must not be empty or whitespace")
        if any(not reference.strip() for reference in self.evidence_refs):
            raise ValueError("evidence references must contain 1 to 512 non-whitespace characters")
        if len(self.evidence_refs) != len(set(self.evidence_refs)):
            raise ValueError("evidence references must be unique")
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be later than created_at")
        return self


class Mandate(StrictModel):
    mandate_id: str
    subject: str
    resources: frozenset[str]
    actions: frozenset[str]
    assets: frozenset[str]
    counterparties: frozenset[str]
    max_transaction: Decimal = Field(gt=0)
    max_exposure: Decimal = Field(gt=0)
    valid_from: datetime
    valid_until: datetime
    revoked: bool = False
    delegation_depth: int = Field(default=0, ge=0, le=8)
    parent_mandate_id: str | None = None

    @model_validator(mode="after")
    def validity_window_is_positive(self) -> Mandate:
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be later than valid_from")
        return self


class DecisionKind(StrEnum):
    GO = "GO"
    CONDITIONAL = "CONDITIONAL"
    NO_GO = "NO_GO"
    ABSTAIN = "ABSTAIN"


class Decision(StrictModel):
    decision_id: str
    intent_id: str
    outcome: DecisionKind
    reason_codes: tuple[str, ...]
    evaluated_at: datetime
    expires_at: datetime
    policy_version: str = "local-reference-v1"
    required_human_actions: tuple[str, ...] = ()
    approval_condition: str | None = Field(default=None, min_length=1, max_length=128)


class PolicyApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    CONSUMED = "CONSUMED"
    STALE = "STALE"


class PolicyApproval(StrictModel):
    request_id: str = Field(min_length=1, max_length=256)
    intent_id: str = Field(min_length=1, max_length=256)
    intent_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    decision_id: str = Field(min_length=1, max_length=256)
    condition: str = Field(min_length=1, max_length=128)
    request_reason: str = Field(min_length=10, max_length=2000)
    requested_by: str = Field(min_length=1, max_length=256)
    requested_at: datetime
    expires_at: datetime
    status: PolicyApprovalStatus = PolicyApprovalStatus.PENDING
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    review_reason: str | None = None
    consumed_at: datetime | None = None


class PolicyApprovalSubmission(StrictModel):
    request_id: str = Field(min_length=1, max_length=256)
    decision_id: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=10, max_length=2000)


class PolicyApprovalReviewRequest(StrictModel):
    decision: Literal["APPROVE", "REJECT"]
    reason: str = Field(min_length=10, max_length=2000)


class SignatureEnvelope(StrictModel):
    algorithm: Literal["ed25519"]
    public_key: str
    signature: str


class ExecutionStatus(StrEnum):
    SUBMITTED = "SUBMITTED"
    PENDING = "PENDING"
    PARTIAL = "PARTIAL"
    UNKNOWN = "UNKNOWN"
    CONFIRMED = "CONFIRMED"
    FAILED = "FAILED"
    REJECTED = "REJECTED"


class ExecutionReceipt(StrictModel):
    schema_version: str = "2.0"
    execution_id: str
    intent_id: str
    idempotency_key: str
    status: ExecutionStatus
    provider_status: str | None = Field(default=None, max_length=128)
    beneficiary: str
    asset: str
    amount: Decimal
    network_finality: bool
    observed_at: datetime

    @model_validator(mode="after")
    def require_supported_schema_version(self) -> ExecutionReceipt:
        if self.schema_version != "2.0":
            raise ValueError("unsupported execution receipt schema_version")
        return self


class ExecutionRecordState(StrEnum):
    REJECTED = "REJECTED"
    CONFIRMED = "CONFIRMED"
    FAILED = "FAILED"
    EXECUTION_UNKNOWN = "EXECUTION_UNKNOWN"


class ExecutionRecord(StrictModel):
    schema_version: str = "2.0"
    intent_id: str
    idempotency_key: str
    state: ExecutionRecordState
    decision: Decision
    receipt: ExecutionReceipt | None = None
    recorded_at: datetime

    @model_validator(mode="after")
    def require_supported_schema_version(self) -> ExecutionRecord:
        if self.schema_version != "2.0":
            raise ValueError("unsupported execution record schema_version")
        return self

    @model_validator(mode="after")
    def validate_record_bindings(self) -> ExecutionRecord:
        if self.decision.intent_id != self.intent_id:
            raise ValueError("decision must reference the recorded intent")
        if self.receipt and (
            self.receipt.intent_id != self.intent_id
            or self.receipt.idempotency_key != self.idempotency_key
        ):
            raise ValueError("receipt must match the recorded intent and idempotency key")
        if self.state == ExecutionRecordState.REJECTED and self.receipt is not None:
            raise ValueError("rejected operation cannot include an execution receipt")
        if self.state == ExecutionRecordState.CONFIRMED and (
            self.receipt is None or self.receipt.status != "CONFIRMED"
        ):
            raise ValueError("confirmed operation requires a confirmed receipt")
        if self.state == ExecutionRecordState.FAILED and (
            self.receipt is None or self.receipt.status != "FAILED"
        ):
            raise ValueError("failed operation requires a failed receipt")
        return self


class Observation(StrictModel):
    observation_id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    status: str = Field(min_length=1)
    observed_at: datetime
    fresh: bool = True
    provenance: str = Field(min_length=1)


class CryptoMigrationState(StrEnum):
    DISCOVERED = "DISCOVERED"
    PLANNED = "PLANNED"
    IN_PROGRESS = "IN_PROGRESS"
    MIGRATED = "MIGRATED"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    RETIRED = "RETIRED"


class CryptoInventoryRecord(StrictModel):
    """Operator supplied metadata; never store private key material here."""

    schema_version: str = "1.0"
    asset_id: str = Field(min_length=1)
    component: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    owner_principal_id: str | None = Field(default=None, min_length=1)
    environment: str = Field(min_length=1)
    purpose: str = Field(min_length=1)
    algorithm_identifier: str = Field(min_length=1)
    primitive: str = Field(min_length=1)
    key_reference: str | None = Field(
        default=None,
        max_length=256,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9:._/-]*$",
    )
    provider: str = Field(min_length=1)
    dependencies: tuple[str, ...] = ()
    migration_state: CryptoMigrationState = CryptoMigrationState.DISCOVERED
    discovered_at: datetime
    last_verified_at: datetime
    target_algorithm: str | None = None
    target_date: datetime | None = None
    evidence_refs: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_migration_fields(self) -> CryptoInventoryRecord:
        if self.asset_id in self.dependencies:
            raise ValueError("crypto asset cannot depend on itself")
        if (
            self.migration_state
            in {
                CryptoMigrationState.PLANNED,
                CryptoMigrationState.IN_PROGRESS,
            }
            and not self.target_algorithm
        ):
            raise ValueError("planned migrations require a target algorithm identifier")
        return self


class CryptoInventorySnapshot(StrictModel):
    record: CryptoInventoryRecord
    revision: int = Field(ge=1)
    recorded_at: datetime
    recorded_by: str = Field(min_length=1)


class CryptoInventoryWriteRequest(StrictModel):
    record: CryptoInventoryRecord
    expected_revision: int | None = Field(default=None, ge=1)
    approval_request_id: str | None = None


class CryptoDiscoveryReport(StrictModel):
    report_id: str = Field(min_length=1, max_length=200)
    source_id: str = Field(min_length=1, max_length=200)
    generated_at: datetime
    expected_revision: int | None = Field(default=None, ge=1)
    record: CryptoInventoryRecord


class CryptoDiscoverySubmission(StrictModel):
    report: CryptoDiscoveryReport
    signature: str = Field(pattern=r"^[0-9a-fA-F]{128}$")


class CryptoMigrationRequestStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    APPLIED = "APPLIED"
    STALE = "STALE"


class CryptoMigrationRequestSubmission(StrictModel):
    request_id: str = Field(min_length=1, max_length=200)
    expected_revision: int = Field(ge=1)
    target_state: CryptoMigrationState
    rationale: str = Field(min_length=10, max_length=2000)
    evidence_refs: tuple[str, ...] = Field(min_length=1)


class CryptoMigrationRequestRecord(StrictModel):
    request_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    source_revision: int = Field(ge=1)
    target_state: CryptoMigrationState
    rationale: str = Field(min_length=10, max_length=2000)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    requested_by: str = Field(min_length=1)
    requested_at: datetime
    status: CryptoMigrationRequestStatus = CryptoMigrationRequestStatus.PENDING
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    review_reason: str | None = None
    applied_revision: int | None = Field(default=None, ge=1)


class CryptoMigrationReviewRequest(StrictModel):
    decision: Literal["APPROVE", "REJECT"]
    reason: str = Field(min_length=10, max_length=2000)


class CryptoOwnershipRequestStatus(StrEnum):
    PENDING = "PENDING"
    APPLIED = "APPLIED"
    DECLINED = "DECLINED"
    STALE = "STALE"


class CryptoOwnershipRequestSubmission(StrictModel):
    request_id: str = Field(min_length=1, max_length=200)
    expected_revision: int = Field(ge=1)
    proposed_owner: str = Field(min_length=1)
    proposed_owner_principal_id: str = Field(min_length=1)
    rationale: str = Field(min_length=10, max_length=2000)
    evidence_refs: tuple[str, ...] = Field(min_length=1)


class CryptoOwnershipRequestRecord(StrictModel):
    request_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    source_revision: int = Field(ge=1)
    previous_owner: str = Field(min_length=1)
    previous_owner_principal_id: str = Field(min_length=1)
    proposed_owner: str = Field(min_length=1)
    proposed_owner_principal_id: str = Field(min_length=1)
    rationale: str = Field(min_length=10, max_length=2000)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    requested_by: str = Field(min_length=1)
    requested_at: datetime
    status: CryptoOwnershipRequestStatus = CryptoOwnershipRequestStatus.PENDING
    responded_by: str | None = None
    responded_at: datetime | None = None
    response_reason: str | None = None
    applied_revision: int | None = Field(default=None, ge=1)


class CryptoOwnershipResponseRequest(StrictModel):
    decision: Literal["ACCEPT", "DECLINE"]
    reason: str = Field(min_length=10, max_length=2000)


class CryptoInventoryAssessmentRequest(StrictModel):
    records: tuple[CryptoInventoryRecord, ...] = ()
    max_verification_age_days: int = Field(default=90, ge=1, le=3650)


class CryptoInventoryFinding(StrictModel):
    asset_id: str
    status: str
    reason_codes: tuple[str, ...]


class CryptoInventoryAssessment(StrictModel):
    schema_version: str = "1.0"
    assessment_id: str
    assessed_at: datetime
    status: str
    findings: tuple[CryptoInventoryFinding, ...]
    reason_codes: tuple[str, ...]
    note: str = (
        "Inventory completeness only; this does not validate algorithms, cryptographic strength, "
        "deployment state, or PQC compliance."
    )


class RecoveryEvidenceStatement(StrictModel):
    schema_version: str = "1.0"
    statement_id: str = Field(min_length=1, max_length=256)
    source_id: str = Field(min_length=1, max_length=256)
    intent_id: str = Field(min_length=1, max_length=256)
    outcome: Literal["EXECUTED", "FAILED", "SETTLED"]
    evidence_ref: str = Field(min_length=1, max_length=512)
    observed_at: datetime


class SignedRecoveryEvidenceStatement(StrictModel):
    statement: RecoveryEvidenceStatement
    signature: str = Field(pattern=r"^[0-9a-fA-F]{128}$")


class RecoveryEvidenceVerification(StrictModel):
    verification_id: str = Field(min_length=1, max_length=256)
    verified: bool
    intent_id: str = Field(min_length=1, max_length=256)
    outcome: str = Field(min_length=1, max_length=64)
    evidence_refs: tuple[Annotated[str, Field(min_length=1, max_length=512)], ...] = Field(
        min_length=1, max_length=32
    )
    source_ids: tuple[Annotated[str, Field(min_length=1, max_length=256)], ...] = Field(
        default=(), max_length=16
    )
    attestations: tuple[SignedRecoveryEvidenceStatement, ...] = Field(default=(), max_length=64)
    verified_at: datetime
    reason_codes: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_verification(self) -> RecoveryEvidenceVerification:
        if any(not value.strip() for value in (*self.evidence_refs, *self.source_ids)):
            raise ValueError("verification evidence and source IDs must not be blank")
        if len(self.evidence_refs) != len(set(self.evidence_refs)):
            raise ValueError("verification evidence references must be unique")
        if len(self.source_ids) != len(set(self.source_ids)):
            raise ValueError("verification source IDs must be unique")
        if self.verified and self.reason_codes:
            raise ValueError("verified results cannot include failure reason codes")
        if not self.verified and not self.reason_codes:
            raise ValueError("unverified results require a reason code")
        if self.verified and (not self.source_ids or not self.attestations):
            raise ValueError("verified results require signed source attestations")
        if len(self.source_ids) != len(set(self.source_ids)):
            raise ValueError("verification source IDs must be unique")
        return self


class StateEvent(StrictModel):
    schema_version: str = "1.4"
    event_id: str
    intent_id: str
    correlation_id: str | None = None
    previous_state: str
    next_state: str
    occurred_at: datetime
    source: str
    evidence_refs: tuple[Annotated[str, Field(min_length=1, max_length=512)], ...] = Field(
        default=(), max_length=32
    )
    recovery_request_id: str | None = None
    requested_by: str | None = None
    reviewed_by: str | None = None
    review_reason: str | None = Field(default=None, max_length=2000)
    evidence_verification: RecoveryEvidenceVerification | None = None

    @model_validator(mode="after")
    def unique_evidence_refs(self) -> StateEvent:
        if any(not reference.strip() for reference in self.evidence_refs):
            raise ValueError("event evidence references must not be blank")
        if len(self.evidence_refs) != len(set(self.evidence_refs)):
            raise ValueError("event evidence references must be unique")
        recovery_fields = (
            self.recovery_request_id,
            self.requested_by,
            self.reviewed_by,
            self.review_reason,
        )
        if self.recovery_request_id and any(not value for value in recovery_fields):
            raise ValueError(
                "reviewed recovery events require request, maker, reviewer, and reason"
            )
        if any(value is not None and not value.strip() for value in recovery_fields):
            raise ValueError("recovery event metadata must not be blank")
        if self.recovery_request_id and (
            self.evidence_verification is None or not self.evidence_verification.verified
        ):
            raise ValueError("reviewed recovery events require verified source evidence")
        return self


class RecoveryKind(StrEnum):
    EXECUTION_RESOLUTION = "EXECUTION_RESOLUTION"
    SETTLEMENT = "SETTLEMENT"


class RecoveryRequestStatus(StrEnum):
    PENDING = "PENDING"
    APPLIED = "APPLIED"
    REJECTED = "REJECTED"
    STALE = "STALE"


class RecoveryRequest(StrictModel):
    request_id: str = Field(min_length=1, max_length=256)
    intent_id: str = Field(min_length=1, max_length=256)
    kind: RecoveryKind
    event_id: str = Field(min_length=1, max_length=256)
    expected_previous_state: str = Field(min_length=1, max_length=64)
    outcome: str = Field(min_length=1, max_length=64)
    occurred_at: datetime
    evidence_refs: tuple[Annotated[str, Field(min_length=1, max_length=512)], ...] = Field(
        min_length=1, max_length=32
    )
    idempotency_key: str = Field(min_length=1, max_length=256)
    correlation_id: str | None = None
    requested_by: str = Field(min_length=1, max_length=256)
    requested_at: datetime
    status: RecoveryRequestStatus = RecoveryRequestStatus.PENDING
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    review_reason: str | None = None
    applied_sequence: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def validate_recovery_transition(self) -> RecoveryRequest:
        expected = {
            RecoveryKind.EXECUTION_RESOLUTION: {
                "EXECUTION_UNKNOWN": {"EXECUTED", "FAILED"}
            },
            RecoveryKind.SETTLEMENT: {"SETTLEMENT_PENDING": {"SETTLED"}},
        }
        if self.outcome not in expected[self.kind].get(self.expected_previous_state, set()):
            raise ValueError("recovery outcome is not valid for the expected lifecycle state")
        if len(self.evidence_refs) != len(set(self.evidence_refs)):
            raise ValueError("recovery evidence references must be unique")
        if any(not reference.strip() for reference in self.evidence_refs):
            raise ValueError("recovery evidence references must not be blank")
        if any(
            not value.strip()
            for value in (
                self.request_id,
                self.intent_id,
                self.event_id,
                self.expected_previous_state,
                self.outcome,
                self.idempotency_key,
                self.requested_by,
            )
        ):
            raise ValueError("recovery request identifiers and actors must not be blank")
        return self


class RecoveryRequestSubmission(StrictModel):
    request_id: str = Field(min_length=1, max_length=256)
    event_id: str = Field(min_length=1, max_length=256)
    kind: RecoveryKind
    outcome: str = Field(min_length=1, max_length=64)
    occurred_at: datetime
    evidence_refs: tuple[Annotated[str, Field(min_length=1, max_length=512)], ...] = Field(
        min_length=1, max_length=32
    )
    idempotency_key: str = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def reject_blank_values(self) -> RecoveryRequestSubmission:
        if any(
            not value.strip()
            for value in (
                self.request_id,
                self.event_id,
                self.outcome,
                self.idempotency_key,
                *self.evidence_refs,
            )
        ):
            raise ValueError("recovery request identifiers and evidence must not be blank")
        if len(self.evidence_refs) != len(set(self.evidence_refs)):
            raise ValueError("recovery evidence references must be unique")
        return self


class RecoveryReviewRequest(StrictModel):
    decision: Literal["APPROVE", "REJECT"]
    reason: str = Field(min_length=10, max_length=2000)


class CustomerProfile(StrictModel):
    profile_id: str
    customer_type: str
    focus_areas: tuple[str, ...]
    resource_id: str
    actions: frozenset[str]
    assets: frozenset[str]
    counterparties: frozenset[str] = frozenset()
    max_transaction: Decimal = Field(gt=0)
    max_exposure: Decimal = Field(gt=0)


class InstitutionalLedgerEntry(StrictModel):
    """Versioned, source-attributed institutional ledger observation."""

    ledger_entry_id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    intent_id: str = Field(min_length=1)
    status: str = Field(min_length=1)
    beneficiary: str = Field(min_length=1)
    asset: str = Field(min_length=1)
    amount: Decimal = Field(ge=0)
    observed_at: datetime


class ReconciliationRules(StrictModel):
    """Versioned decision policy for matching external execution and ledger facts."""

    rules_id: str = Field(default="strict-ledger-settlement", min_length=1)
    accepted_ledger_statuses: frozenset[str] = frozenset({"SETTLED"})
    amount_tolerance: Decimal = Field(default=Decimal("0"), ge=0)
    require_finality: bool = True
    max_ledger_age_seconds: int = Field(default=300, gt=0)
    max_observation_age_seconds: int = Field(default=60, gt=0)
    max_clock_skew_seconds: int = Field(default=30, ge=0)
    minimum_observation_sources: int = Field(default=1, ge=1)

    @model_validator(mode="after")
    def require_accepted_settlement_status(self) -> ReconciliationRules:
        if not self.accepted_ledger_statuses or any(
            not status.strip() for status in self.accepted_ledger_statuses
        ):
            raise ValueError("accepted_ledger_statuses must contain non-empty values")
        return self


class Reconciliation(StrictModel):
    schema_version: str = "2.0"
    reconciliation_id: str
    intent_id: str
    status: str
    reason_codes: tuple[str, ...]
    network_finality: bool
    institutional_settlement: bool
    evaluated_at: datetime
    rules: ReconciliationRules = Field(default_factory=ReconciliationRules)
    ledger_entry_id: str | None = None
    ledger_source: str | None = None


class ReconciliationRecord(StrictModel):
    """Durable input snapshot and result for one reconciliation evaluation."""

    schema_version: str = "1.0"
    source_mode: Literal["CALLER_SUPPLIED", "SOURCE_BACKED"]
    reconciled_by: str = Field(min_length=1, max_length=256)
    intent: Intent
    execution: ExecutionReceipt | None
    ledger_entry: InstitutionalLedgerEntry | None
    observations: tuple[Observation, ...]
    result: Reconciliation

    @model_validator(mode="after")
    def validate_reconciliation_bindings(self) -> ReconciliationRecord:
        if self.schema_version != "1.0":
            raise ValueError("unsupported reconciliation record schema_version")
        if self.result.intent_id != self.intent.intent_id:
            raise ValueError("reconciliation result must reference the recorded intent")
        if self.execution is not None and self.execution.intent_id != self.intent.intent_id:
            raise ValueError("execution receipt must reference the recorded intent")
        if self.ledger_entry is not None and self.ledger_entry.intent_id != self.intent.intent_id:
            raise ValueError("ledger entry must reference the recorded intent")
        return self


class EvidenceBundle(StrictModel):
    schema_version: str = "2.0"
    bundle_id: str
    intent: Intent
    mandate_id: str
    mandate_snapshot: Mandate
    mandate_signature: SignatureEnvelope
    decision: Decision
    execution: ExecutionReceipt | None = None
    observations: tuple[Observation, ...] = ()
    reconciliation: Reconciliation | None = None
    claims: dict[str, Any]
    content_sha256: str
    signature_algorithm: str = "ed25519"
    signer_public_key: str
    signature: str

    @model_validator(mode="after")
    def require_supported_schema_version(self) -> EvidenceBundle:
        if self.schema_version != "2.0":
            raise ValueError("unsupported evidence bundle schema_version")
        return self
