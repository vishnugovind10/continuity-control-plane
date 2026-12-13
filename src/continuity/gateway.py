"""Controlled gateway that revalidates authority before fixture dispatch."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Protocol

from continuity.engine import (
    FixtureAdapter,
    assess_observations,
    evaluate,
    intent_digest,
    validate_mandate_chain,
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
    Observation,
    SignatureEnvelope,
    StateEvent,
)
from continuity.state import LifecycleStore

_INITIAL_SNAPSHOT_UNSET = object()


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
    mandate_chain: tuple[Mandate, ...] = ()
    mandate_chain_signatures: tuple[SignatureEnvelope, ...] = ()
    observations: tuple[Observation, ...] = ()
    observation_max_age: timedelta = timedelta(minutes=1)
    observation_clock_skew: timedelta = timedelta(seconds=30)
    minimum_observation_sources: int = 1
    approval_requirement: str | None = None


@dataclass(frozen=True)
class GatewayResult:
    decision: Decision
    state: str
    receipt: ExecutionReceipt | None = None


class ExecutionAdapter(Protocol):
    """Adapter contract: idempotency keys bind one immutable intent across retries.

    Implementations must return the same receipt for an exact key/payload replay,
    reject key reuse for changed intent data, and report unresolved or partial
    provider outcomes without implying institutional settlement. The gateway
    itself never retries a dispatch whose result is unknown.
    """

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
        approved_condition: str | None = None,
        approval_request_id: str | None = None,
        approval_decision_id: str | None = None,
        reservation_ttl: timedelta = timedelta(minutes=5),
        claim_stale_after: timedelta = timedelta(minutes=2),
    ) -> None:
        if reservation_ttl <= timedelta(0) or claim_stale_after <= timedelta(0):
            raise ValueError("reservation_ttl and claim_stale_after must be positive")
        self.snapshots = snapshots
        self.clock = clock
        self.lifecycle = lifecycle
        self.adapter = adapter or FixtureAdapter()
        self.approved_condition = approved_condition
        self.approval_request_id = approval_request_id
        self.approval_decision_id = approval_decision_id
        self.reservation_ttl = reservation_ttl
        self.claim_stale_after = claim_stale_after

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

    def _event(
        self,
        intent: Intent,
        previous: str,
        next_state: str,
        source: str,
        claim_generation: int,
    ) -> int:
        event = self._event_record(intent, previous, next_state, source)
        return self.lifecycle.append_claimed_event(event, claim_generation)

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
        observation_fresh = snapshot.observation_fresh
        observation_reasons: tuple[str, ...] = ()
        if snapshot.observations:
            observation_fresh, observation_reasons = assess_observations(
                snapshot.observations,
                now=self.clock(),
                max_age=snapshot.observation_max_age,
                max_clock_skew=snapshot.observation_clock_skew,
                minimum_sources=snapshot.minimum_observation_sources,
                required_subjects=(intent.resource_id, intent.domain),
            )
        chain = snapshot.mandate_chain or (snapshot.mandate,)
        if chain[-1] != snapshot.mandate or not validate_mandate_chain(chain):
            return Decision(
                decision_id=f"decision-{intent.intent_id}",
                intent_id=intent.intent_id,
                outcome=DecisionKind.NO_GO,
                reason_codes=("DELEGATION_CHAIN_INVALID",),
                evaluated_at=self.clock(),
                expires_at=intent.expires_at,
            )
        approvals = snapshot.mandate_chain_signatures
        if snapshot.mandate_chain and (
            len(approvals) != len(chain)
            or any(
                not verify_mandate_signature(authority, approval, snapshot.trusted_public_key)
                for authority, approval in zip(chain, approvals)
            )
        ):
            return Decision(
                decision_id=f"decision-{intent.intent_id}",
                intent_id=intent.intent_id,
                outcome=DecisionKind.NO_GO,
                reason_codes=("MANDATE_CHAIN_SIGNATURE_INVALID",),
                evaluated_at=self.clock(),
                expires_at=intent.expires_at,
            )
        decisions = [
            evaluate(
                intent,
                authority
                if index == len(chain) - 1
                else authority.model_copy(update={"subject": intent.initiator}),
                now=self.clock(),
                current_exposure=snapshot.current_exposure,
                institutional_limit=snapshot.institutional_limit,
                required_resource_access=snapshot.required_resource_access,
                observation_fresh=observation_fresh,
                crypto_negotiated=snapshot.crypto_negotiated,
                require_hybrid=snapshot.require_hybrid,
            )
            for index, authority in enumerate(chain)
        ]
        reasons = tuple(dict.fromkeys(reason for item in decisions for reason in item.reason_codes))
        reasons = tuple(dict.fromkeys((*reasons, *observation_reasons)))
        outcome = (
            DecisionKind.NO_GO
            if any(item.outcome == DecisionKind.NO_GO for item in decisions)
            else DecisionKind.ABSTAIN
            if any(item.outcome == DecisionKind.ABSTAIN for item in decisions)
            or observation_reasons
            else DecisionKind.GO
        )
        decision = decisions[-1].model_copy(update={"outcome": outcome, "reason_codes": reasons})
        condition = snapshot.approval_requirement
        if condition and outcome == DecisionKind.GO and self.approved_condition != condition:
            return decision.model_copy(
                update={
                    "outcome": DecisionKind.CONDITIONAL,
                    "reason_codes": (condition,),
                    "required_human_actions": ("INDEPENDENT_APPROVAL",),
                    "approval_condition": condition,
                }
            )
        return decision

    def _snapshot_unavailable(self, intent: Intent) -> Decision:
        return Decision(
            decision_id=f"decision-{intent.intent_id}",
            intent_id=intent.intent_id,
            outcome=DecisionKind.ABSTAIN,
            reason_codes=("OPERATIONAL_SNAPSHOT_UNAVAILABLE",),
            evaluated_at=self.clock(),
            expires_at=intent.expires_at,
        )

    def _load_snapshot(self) -> OperationalSnapshot | None:
        try:
            snapshot = self.snapshots()
        except Exception:
            return None
        return snapshot if isinstance(snapshot, OperationalSnapshot) else None

    def evaluate_request(self, intent: Intent) -> Decision:
        """Evaluate one intent against the gateway's current configured snapshot."""
        snapshot = self._load_snapshot()
        if snapshot is None:
            return self._snapshot_unavailable(intent)
        return self._decision(intent, snapshot)

    def _reject(
        self,
        intent: Intent,
        idempotency_key: str,
        decision: Decision,
        claim_generation: int,
    ) -> GatewayResult:
        return self._save_result(
            intent,
            idempotency_key,
            decision,
            ExecutionRecordState.REJECTED,
            claim_generation=claim_generation,
        )

    def _completion_events(self, record: ExecutionRecord) -> tuple[tuple[StateEvent, ...], bool]:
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
        """Return a persisted immutable result; its state changes committed with it."""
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
        claim_generation: int,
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
        events, release = self._completion_events(record)
        self.lifecycle.save_execution_record(
            record,
            claim_generation=claim_generation,
            completion_events=events,
            release_reservation=release,
        )
        return self._restore(record)

    def execute(
        self,
        intent: Intent,
        idempotency_key: str,
        *,
        initial_snapshot: OperationalSnapshot | None | object = _INITIAL_SNAPSHOT_UNSET,
    ) -> GatewayResult:
        """Authorize, reserve, revalidate, then submit once through the fixture adapter."""
        if not idempotency_key.strip():
            raise ValueError("idempotency key is required")
        if initial_snapshot is _INITIAL_SNAPSHOT_UNSET:
            initial_snapshot = self._load_snapshot()
        assert initial_snapshot is None or isinstance(initial_snapshot, OperationalSnapshot)
        if initial_snapshot is None:
            initial_decision = self._snapshot_unavailable(intent)
        else:
            initial_decision = self._decision(intent, initial_snapshot)
            if initial_decision.outcome == DecisionKind.CONDITIONAL:
                return GatewayResult(initial_decision, "AWAITING_APPROVAL")
            if self.approval_request_id and (
                initial_decision.outcome != DecisionKind.GO
                or self.approval_decision_id != initial_decision.decision_id
                or not self.approved_condition
            ):
                denied = initial_decision.model_copy(
                    update={
                        "outcome": DecisionKind.ABSTAIN,
                        "reason_codes": ("POLICY_APPROVAL_NO_LONGER_REQUIRED",),
                    }
                )
                return GatewayResult(denied, "CREATED")
        claim_generation = self.lifecycle.claim_execution(
            intent.intent_id,
            idempotency_key,
            intent_digest(intent),
            now=self.clock(),
            stale_after=self.claim_stale_after,
        )
        record = self.lifecycle.execution_record(intent.intent_id)
        if record:
            return self._restore(record)
        history = self.lifecycle.events(intent.intent_id)
        if history or claim_generation is None:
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

        self._event(
            intent,
            "CREATED",
            "VALIDATED",
            "execution-gateway:intent-validation",
            claim_generation,
        )
        if initial_snapshot is None:
            return self._reject(
                intent,
                idempotency_key,
                self._snapshot_unavailable(intent),
                claim_generation,
            )
        snapshot = initial_snapshot
        decision = initial_decision
        if decision.outcome != DecisionKind.GO:
            return self._reject(intent, idempotency_key, decision, claim_generation)

        self._event(
            intent,
            "VALIDATED",
            "AUTHORIZED",
            "execution-gateway:mandate-check",
            claim_generation,
        )
        reservation_time = self.clock()
        reservation_expiry = min(intent.expires_at, reservation_time + self.reservation_ttl)
        if reservation_expiry <= reservation_time:
            denied = decision.model_copy(
                update={
                    "outcome": DecisionKind.NO_GO,
                    "reason_codes": ("INTENT_EXPIRED",),
                    "evaluated_at": reservation_time,
                }
            )
            return self._reject(intent, idempotency_key, denied, claim_generation)
        reserved_event = self._event_record(
            intent, "AUTHORIZED", "RESERVED", "execution-gateway:reservation"
        )
        try:
            reserved = self.lifecycle.reserve_and_append(
                idempotency_key,
                intent,
                snapshot.available_balance,
                reserved_event,
                now=reservation_time,
                expires_at=reservation_expiry,
                claim_generation=claim_generation,
                current_exposure=snapshot.current_exposure,
                institutional_limit=snapshot.institutional_limit,
                approval_request_id=(
                    self.approval_request_id
                    if snapshot.approval_requirement == self.approved_condition
                    else None
                ),
                approved_condition=self.approved_condition,
                approval_decision_id=self.approval_decision_id,
            )
        except ValueError as error:
            if str(error) != "INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED":
                raise
            denied = decision.model_copy(
                update={
                    "outcome": DecisionKind.NO_GO,
                    "reason_codes": ("INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED",),
                    "evaluated_at": self.clock(),
                }
            )
            return self._reject(intent, idempotency_key, denied, claim_generation)
        if not reserved:
            denied = decision.model_copy(
                update={
                    "outcome": DecisionKind.NO_GO,
                    "reason_codes": ("RESERVATION_UNAVAILABLE",),
                    "evaluated_at": self.clock(),
                }
            )
            return self._reject(intent, idempotency_key, denied, claim_generation)
        latest = self._load_snapshot()
        if latest is None:
            return self._reject(
                intent,
                idempotency_key,
                self._snapshot_unavailable(intent),
                claim_generation,
            )
        decision = self._decision(intent, latest)
        if decision.outcome != DecisionKind.GO:
            return self._reject(intent, idempotency_key, decision, claim_generation)

        self._event(
            intent,
            "RESERVED",
            "SUBMITTED",
            "execution-gateway:fixture-dispatch",
            claim_generation,
        )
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
                claim_generation,
            )

        if (
            receipt.intent_id != intent.intent_id
            or receipt.idempotency_key != idempotency_key
            or receipt.beneficiary != intent.beneficiary
            or receipt.asset != intent.asset
            or receipt.amount != intent.amount
        ):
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
                claim_generation,
                receipt
                if receipt.intent_id == intent.intent_id
                and receipt.idempotency_key == idempotency_key
                else None,
            )

        if receipt.status == "CONFIRMED":
            return self._save_result(
                intent,
                idempotency_key,
                decision,
                ExecutionRecordState.CONFIRMED,
                claim_generation,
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
                claim_generation,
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
            claim_generation,
            receipt,
        )
