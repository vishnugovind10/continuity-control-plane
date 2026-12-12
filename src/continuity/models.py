"""Canonical, versioned contracts for the executable reference model."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any, Literal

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
    intent_id: str
    intent_type: str
    initiator: str
    beneficiary: str
    resource_id: str
    action: str
    asset: str
    amount: Decimal = Field(gt=0)
    unit: str
    domain: str
    created_at: datetime
    expires_at: datetime
    correlation_id: str
    evidence_refs: tuple[str, ...] = ()

    @model_validator(mode="after")
    def expiry_after_creation(self) -> Intent:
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


class SignatureEnvelope(StrictModel):
    algorithm: Literal["ed25519"]
    public_key: str
    signature: str


class ExecutionReceipt(StrictModel):
    execution_id: str
    intent_id: str
    idempotency_key: str
    status: str
    beneficiary: str
    asset: str
    amount: Decimal
    network_finality: bool
    observed_at: datetime


class Observation(StrictModel):
    observation_id: str
    source: str
    subject: str
    status: str
    observed_at: datetime
    fresh: bool = True
    provenance: str


class StateEvent(StrictModel):
    event_id: str
    intent_id: str
    correlation_id: str | None = None
    previous_state: str
    next_state: str
    occurred_at: datetime
    source: str


class CustomerProfile(StrictModel):
    profile_id: str
    customer_type: str
    focus_areas: tuple[str, ...]
    resource_id: str
    actions: frozenset[str]
    assets: frozenset[str]
    max_transaction: Decimal = Field(gt=0)
    max_exposure: Decimal = Field(gt=0)


class Reconciliation(StrictModel):
    reconciliation_id: str
    intent_id: str
    status: str
    reason_codes: tuple[str, ...]
    network_finality: bool
    institutional_settlement: bool


class EvidenceBundle(StrictModel):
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
