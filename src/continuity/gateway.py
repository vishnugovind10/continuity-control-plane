"""Controlled gateway that revalidates authority before fixture dispatch."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Protocol

from continuity.engine import (
    FixtureAdapter,
    evaluate,
    intent_digest,
    verify_mandate_signature,
)
from continuity.models import (
    Decision,
    DecisionKind,
    ExecutionReceipt,
    ExecutionRecord,
    ExecutionRecordState,
    Intent,
    Mandate,
    SignatureEnvelope,
    StateEvent,
)
from continuity.state import LifecycleStore


@dataclass(frozen=True)
class OperationalSnapshot:
    """Authority and economic inputs read at each authorization checkpoint."""

    mandate: Mandate
    mandate_signature: SignatureEnvelope
    trusted_public_key: bytes
    current_exposure: Decimal = Decimal("0")
    institutional_limit: Decimal | None = None
    available_balance: Decimal = Decimal("0")
    required_resource_access: bool = True
    observation_fresh: bool = False
    crypto_negotiated: str = "UNKNOWN"
    require_hybrid: bool = False


@dataclass(frozen=True)
class GatewayResult:
    decision: Decision
    state: str
    receipt: ExecutionReceipt | None = None


class ExecutionAdapter(Protocol):
    def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt: ...


class ExecutionGateway:
    """Fixture-only execution coordinator; uncertain submissions are never retried here."""

    def __init__(
        self,
        *,
        snapshots: Callable[[], OperationalSnapshot],
        clock: Callable[[], datetime],
        lifecycle: LifecycleStore,
        adapter: ExecutionAdapter | None = None,
    ) -> None:
        self.snapshots = snapshots
        self.clock = clock
        self.lifecycle = lifecycle
        self.adapter = adapter or FixtureAdapter()

    def _event_record(
        self, intent: Intent, previous: str, next_state: str, source: str
    ) -> StateEvent:
        return StateEvent(
            event_id=f"{intent.intent_id}:{next_state}",
            intent_id=intent.intent_id,
            correlation_id=intent.correlation_id,
            previous_state=previous,
            next_state=next_state,
            occurred_at=self.clock(),
            source=source,
        )

    def _event(self, intent: Intent, previous: str, next_state: str, source: str) -> int:
        event = self._event_record(intent, previous, next_state, source)
        return self.lifecycle.append(event)

    def _decision(self, intent: Intent, snapshot: OperationalSnapshot) -> Decision:
        if not verify_mandate_signature(
            snapshot.mandate, snapshot.mandate_signature, snapshot.trusted_public_key
        ):
            return Decision(
                decision_id=f"decision-{intent.intent_id}",
                intent_id=intent.intent_id,
                outcome=DecisionKind.NO_GO,
                reason_codes=("MANDATE_SIGNATURE_INVALID",),
                evaluated_at=self.clock(),
                expires_at=intent.expires_at,
            )
        return evaluate(
            intent,
            snapshot.mandate,
            now=self.clock(),
            current_exposure=snapshot.current_exposure,
            institutional_limit=snapshot.institutional_limit,
            required_resource_access=snapshot.required_resource_access,
            observation_fresh=snapshot.observation_fresh,
            crypto_negotiated=snapshot.crypto_negotiated,
            require_hybrid=snapshot.require_hybrid,
        )

    def _reject(
        self, intent: Intent, idempotency_key: str, decision: Decision
    ) -> GatewayResult:
        record = ExecutionRecord(
            intent_id=intent.intent_id,
            idempotency_key=idempotency_key,
            state=ExecutionRecordState.REJECTED,
            decision=decision,
            recorded_at=self.clock(),
        )
        self.lifecycle.save_execution_record(record)
        self._restore(record)
        return GatewayResult(
            decision=record.decision, state=record.state.value, receipt=record.receipt
        )

    def _completion_events(
        self, record: ExecutionRecord
    ) -> tuple[tuple[StateEvent, ...], bool]:
        history = self.lifecycle.events(record.intent_id)
        current = history[-1].next_state if history else "CREATED"
        intent = Intent.model_construct(
            intent_id=record.intent_id,
            correlation_id=history[0].correlation_id if history else None,
        )
        events: list[StateEvent] = []
        release_reservation = False
        if record.state == ExecutionRecordState.REJECTED and current in {
            "VALIDATED",
            "AUTHORIZED",
            "RESERVED",
        }:
            events.append(
                self._event_record(
                    intent,
                    current,
                    "REJECTED",
                    "execution-gateway:authorization-denied",
                )
            )
        if record.state == ExecutionRecordState.REJECTED:
            release_reservation = any(event.next_state == "RESERVED" for event in history)
        elif record.state == ExecutionRecordState.CONFIRMED:
            if current == "SUBMITTED":
                events.append(
                    self._event_record(
                        intent, "SUBMITTED", "EXECUTED", "execution-gateway:adapter-receipt"
                    )
                )
                current = "EXECUTED"
            if current == "EXECUTED":
                events.append(
                    self._event_record(
                        intent, "EXECUTED", "CONFIRMED", "execution-gateway:adapter-receipt"
                    )
                )
        elif record.state == ExecutionRecordState.FAILED:
            if current == "SUBMITTED":
                events.append(
                    self._event_record(
                        intent, "SUBMITTED", "FAILED", "execution-gateway:adapter-failure"
                    )
                )
            release_reservation = True
        elif record.state == ExecutionRecordState.EXECUTION_UNKNOWN and current == "SUBMITTED":
            events.append(
                self._event_record(
                    intent,
                    "SUBMITTED",
                    "EXECUTION_UNKNOWN",
                    "execution-gateway:adapter-outcome-unknown",
                )
            )
        return tuple(events), release_reservation

    def _restore(self, record: ExecutionRecord) -> GatewayResult:
        """Atomically persist/recover the result, lifecycle transitions, and release."""
        events, release = self._completion_events(record)
        self.lifecycle.save_execution_record(
            record, completion_events=events, release_reservation=release
        )
        return GatewayResult(
            decision=record.decision,
            state=record.state.value,
            receipt=record.receipt,
        )

    def _save_result(
        self,
        intent: Intent,
        idempotency_key: str,
        decision: Decision,
        state: ExecutionRecordState,
        receipt: ExecutionReceipt | None = None,
    ) -> GatewayResult:
        record = ExecutionRecord(
            intent_id=intent.intent_id,
            idempotency_key=idempotency_key,
            state=state,
            decision=decision,
            receipt=receipt,
            recorded_at=self.clock(),
        )
        self.lifecycle.save_execution_record(record)
        return self._restore(record)

    def execute(self, intent: Intent, idempotency_key: str) -> GatewayResult:
        """Authorize, reserve, revalidate, then submit once through the fixture adapter."""
        if not idempotency_key.strip():
            raise ValueError("idempotency key is required")
        claimed = self.lifecycle.claim_execution(
            intent.intent_id, idempotency_key, intent_digest(intent)
        )
        record = self.lifecycle.execution_record(intent.intent_id)
        if record:
            return self._restore(record)
        history = self.lifecycle.events(intent.intent_id)
        if history or not claimed:
            if history:
                prior_state = history[-1].next_state
                code = (
                    "EXECUTION_OUTCOME_UNKNOWN"
                    if prior_state in {"SUBMITTED", "EXECUTION_UNKNOWN"}
                    else "INTENT_ALREADY_PROCESSED"
                )
            else:
                code = "EXECUTION_IN_PROGRESS"
                prior_state = "CREATED"
            decision = Decision(
                decision_id=f"decision-{intent.intent_id}",
                intent_id=intent.intent_id,
                outcome=DecisionKind.ABSTAIN,
                reason_codes=(code,),
                evaluated_at=self.clock(),
                expires_at=intent.expires_at,
            )
            return GatewayResult(decision=decision, state=prior_state)

        self._event(intent, "CREATED", "VALIDATED", "execution-gateway:intent-validation")
        snapshot = self.snapshots()
        decision = self._decision(intent, snapshot)
        if decision.outcome != DecisionKind.GO:
            return self._reject(intent, idempotency_key, decision)

        self._event(intent, "VALIDATED", "AUTHORIZED", "execution-gateway:mandate-check")
        reserved_event = self._event_record(
            intent, "AUTHORIZED", "RESERVED", "execution-gateway:reservation"
        )
        if not self.lifecycle.reserve_and_append(
            idempotency_key, intent, snapshot.available_balance, reserved_event
        ):
            denied = decision.model_copy(
                update={
                    "outcome": DecisionKind.NO_GO,
                    "reason_codes": ("RESERVATION_UNAVAILABLE",),
                    "evaluated_at": self.clock(),
                }
            )
            return self._reject(intent, idempotency_key, denied)
        latest = self.snapshots()
        decision = self._decision(intent, latest)
        if decision.outcome != DecisionKind.GO:
            return self._reject(intent, idempotency_key, decision)

        self._event(intent, "RESERVED", "SUBMITTED", "execution-gateway:fixture-dispatch")
        try:
            receipt = self.adapter.execute(intent, idempotency_key)
        except Exception:
            unknown = decision.model_copy(
                update={
                    "outcome": DecisionKind.ABSTAIN,
                    "reason_codes": ("EXECUTION_OUTCOME_UNKNOWN",),
                    "evaluated_at": self.clock(),
                }
            )
            return self._save_result(
                intent,
                idempotency_key,
                unknown,
                ExecutionRecordState.EXECUTION_UNKNOWN,
            )

        if receipt.intent_id != intent.intent_id or receipt.idempotency_key != idempotency_key:
            unknown = decision.model_copy(
                update={
                    "outcome": DecisionKind.ABSTAIN,
                    "reason_codes": ("EXECUTION_RECEIPT_BINDING_MISMATCH",),
                    "evaluated_at": self.clock(),
                }
            )
            return self._save_result(
                intent,
                idempotency_key,
                unknown,
                ExecutionRecordState.EXECUTION_UNKNOWN,
            )

        if receipt.status == "CONFIRMED":
            return self._save_result(
                intent,
                idempotency_key,
                decision,
                ExecutionRecordState.CONFIRMED,
                receipt,
            )
        if receipt.status == "FAILED":
            failed = decision.model_copy(
                update={
                    "outcome": DecisionKind.NO_GO,
                    "reason_codes": ("EXECUTION_FAILED",),
                    "evaluated_at": self.clock(),
                }
            )
            return self._save_result(
                intent,
                idempotency_key,
                failed,
                ExecutionRecordState.FAILED,
                receipt,
            )

        unknown = decision.model_copy(
            update={
                "outcome": DecisionKind.ABSTAIN,
                "reason_codes": ("EXECUTION_OUTCOME_UNKNOWN",),
                "evaluated_at": self.clock(),
            }
        )
        return self._save_result(
            intent,
            idempotency_key,
            unknown,
            ExecutionRecordState.EXECUTION_UNKNOWN,
            receipt,
        )
