import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from continuity.engine import (
    FixtureAdapter,
    ReservationLedger,
    create_evidence,
    delegate_mandate,
    evaluate,
    fixture_execute,
    reconcile,
    retry_allowed,
    sign_mandate,
    validate_transition,
    verify_evidence,
    verify_mandate_signature,
)
from continuity.models import (
    CustomerProfile,
    Decision,
    DecisionKind,
    EvidenceBundle,
    ExecutionReceipt,
    Intent,
    Mandate,
    Observation,
    Reconciliation,
    SignatureEnvelope,
    StateEvent,
)
from continuity.scenarios import NOW, SCENARIOS, _base, run_scenario
from continuity.state import LifecycleConflict, LifecycleStore


def test_all_scenarios_are_reproducible_and_evidence_verifies() -> None:
    for name in SCENARIOS:
        first, _ = run_scenario(name)
        second, _ = run_scenario(name)
        assert first == second
        assert first["evidence_integrity"] == "VERIFIED_INTEGRITY"
    agent = run_scenario("agentic-payment")[0]["adversarial_checks"]
    assert agent["permitted_payment"] == "GO"
    assert agent["delegation_escalation"] == "DELEGATION_PRIVILEGE_ESCALATION"


def test_revoked_and_expired_mandates_are_rejected() -> None:
    intent, mandate = _base()
    assert (
        evaluate(intent, mandate.model_copy(update={"revoked": True}), now=NOW).outcome
        == DecisionKind.NO_GO
    )
    expired = mandate.model_copy(update={"valid_until": NOW - timedelta(seconds=1)})
    assert "MANDATE_OUTSIDE_VALIDITY" in evaluate(intent, expired, now=NOW).reason_codes


def test_missing_critical_observation_abstains_by_default() -> None:
    intent, mandate = _base()
    result = evaluate(intent, mandate, now=NOW)
    assert result.outcome == DecisionKind.ABSTAIN
    assert "CRITICAL_OBSERVATION_STALE" in result.reason_codes


def test_delegation_scope_does_not_create_action_authority() -> None:
    intent, mandate = _base()
    read_only = mandate.model_copy(update={"actions": frozenset({"read"})})
    assert "ACTION_NOT_AUTHORIZED" in evaluate(intent, read_only, now=NOW).reason_codes


def test_delegation_is_a_subset_and_rejects_escalation() -> None:
    _, mandate = _base()
    child = delegate_mandate(
        mandate,
        mandate_id="child",
        subject="agent-child",
        resources=mandate.resources,
        actions=frozenset({"transfer"}),
        assets=mandate.assets,
        counterparties=mandate.counterparties,
        max_transaction=Decimal("20"),
        max_exposure=Decimal("40"),
        valid_from=NOW,
        valid_until=mandate.valid_until,
    )
    assert child.delegation_depth == 1
    assert child.parent_mandate_id == mandate.mandate_id
    try:
        delegate_mandate(
            mandate,
            mandate_id="bad-child",
            subject="bad-agent",
            resources=mandate.resources,
            actions=frozenset({"mint"}),
            assets=mandate.assets,
            counterparties=mandate.counterparties,
            max_transaction=Decimal("20"),
            max_exposure=Decimal("40"),
            valid_from=NOW,
            valid_until=mandate.valid_until,
        )
    except ValueError as error:
        assert str(error) == "DELEGATION_PRIVILEGE_ESCALATION"
    else:
        raise AssertionError("escalating delegation was accepted")


def test_aggregate_limit_applies_even_when_local_mandate_allows() -> None:
    intent, mandate = _base()
    decision = evaluate(
        intent, mandate, now=NOW, current_exposure=Decimal("80"), institutional_limit=Decimal("100")
    )
    assert "INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED" in decision.reason_codes


def test_reservation_is_idempotent_and_respects_available_balance() -> None:
    intent, _ = _base()
    ledger = ReservationLedger()
    assert ledger.reserve("key-1", intent, Decimal("30"))
    assert ledger.reserve("key-1", intent, Decimal("30"))
    assert not ledger.reserve(
        "key-2", intent.model_copy(update={"intent_id": "second"}), Decimal("30")
    )


def test_fixture_adapter_is_idempotent_and_blocks_key_reuse() -> None:
    intent, _ = _base()
    adapter = FixtureAdapter()
    first = adapter.execute(intent, "stable-key")
    second = adapter.execute(intent, "stable-key")
    assert first == second
    changed = intent.model_copy(update={"beneficiary": "other"})
    try:
        adapter.execute(changed, "stable-key")
    except ValueError as error:
        assert str(error) == "IDEMPOTENCY_KEY_CONFLICT"
    else:
        raise AssertionError("idempotency-key reuse for changed intent was accepted")


def test_unknown_execution_outcome_cannot_be_retried_blindly() -> None:
    assert not retry_allowed("EXECUTION_UNKNOWN")
    assert not retry_allowed("CONFIRMED")
    assert retry_allowed("NOT_SUBMITTED")


def test_signature_detects_mandate_tampering() -> None:
    _, mandate = _base()
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("2a" * 32))
    signature = sign_mandate(mandate, key)
    public = key.public_key().public_bytes_raw()
    assert verify_mandate_signature(mandate, signature, public)
    altered = mandate.model_copy(update={"max_transaction": Decimal("1000")})
    assert not verify_mandate_signature(altered, signature, public)


def test_network_finality_does_not_imply_settlement() -> None:
    intent, _ = _base()
    receipt = fixture_execute(intent, "x")
    observation = Observation(
        observation_id="obs-1",
        source="fixture",
        subject="fixture-network",
        status="FINALIZED",
        observed_at=NOW,
        provenance="independent-source",
    )
    result = reconcile(intent, receipt, ledger_amount=Decimal("24"), observation=observation)
    assert result.network_finality
    assert not result.institutional_settlement
    assert result.status == "MISMATCHED"


def test_evidence_tampering_is_detected() -> None:
    intent, mandate = _base()
    decision = evaluate(intent, mandate, now=NOW)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("3b" * 32))
    bundle = create_evidence(intent, mandate, decision, key)
    assert verify_evidence(bundle)[0]
    tampered = bundle.model_copy(update={"claims": {"authorised_intent_sha256": "0" * 64}})
    assert not verify_evidence(tampered)[0]


def test_evidence_verifier_rejects_false_matched_claim() -> None:
    intent, mandate = _base()
    decision = evaluate(intent, mandate, now=NOW)
    receipt = fixture_execute(intent, "false-match", beneficiary="other-beneficiary")
    observation = Observation(
        observation_id="obs-final",
        source="fixture",
        subject="fixture-network",
        status="FINALIZED",
        observed_at=NOW,
        provenance="fixture-source",
    )
    false_match = reconcile(intent, receipt, observation=observation).model_copy(
        update={"status": "MATCHED", "reason_codes": (), "institutional_settlement": True}
    )
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4c" * 32))
    bundle = create_evidence(
        intent,
        mandate,
        decision,
        key,
        execution=receipt,
        observations=(observation,),
        reconciliation=false_match,
        ledger_beneficiary=intent.beneficiary,
        ledger_amount=intent.amount,
    )
    assert verify_evidence(bundle) == (False, "RECONCILIATION_CLAIM_INVALID")


def test_contracts_reject_naive_timestamps() -> None:
    intent, _ = _base()
    try:
        Intent.model_validate({**intent.model_dump(), "created_at": datetime(2026, 1, 1)})
    except ValueError as error:
        assert "timezone" in str(error)
    else:
        raise AssertionError("naive timestamp was accepted")


def test_checked_in_json_schemas_match_domain_contracts() -> None:
    schemas = {
        "intent.schema.json": Intent,
        "mandate.schema.json": Mandate,
        "decision.schema.json": Decision,
        "execution.schema.json": ExecutionReceipt,
        "observation.schema.json": Observation,
        "state-event.schema.json": StateEvent,
        "reconciliation.schema.json": Reconciliation,
        "evidence-bundle.schema.json": EvidenceBundle,
        "mandate-signature.schema.json": SignatureEnvelope,
        "customer-profile.schema.json": CustomerProfile,
    }
    root = Path(__file__).parents[1] / "schemas"
    for filename, model in schemas.items():
        assert (
            json.loads((root / filename).read_text(encoding="utf-8")) == model.model_json_schema()
        )


def test_all_customer_profiles_validate() -> None:
    profiles = Path(__file__).parents[1] / "examples" / "profiles"
    for path in profiles.glob("*.json"):
        CustomerProfile.model_validate_json(path.read_text(encoding="utf-8"))


def test_lifecycle_rejects_skipping_authorization() -> None:
    validate_transition("CREATED", "VALIDATED")
    try:
        validate_transition("CREATED", "SUBMITTED")
    except ValueError:
        pass
    else:
        raise AssertionError("invalid transition accepted")


def test_lifecycle_store_is_durable_ordered_and_replay_safe(tmp_path: Path) -> None:
    path = tmp_path / "lifecycle.sqlite3"
    store = LifecycleStore(path)
    validated = StateEvent(
        event_id="event-1",
        intent_id="intent-1",
        correlation_id="corr-1",
        previous_state="CREATED",
        next_state="VALIDATED",
        occurred_at=NOW,
        source="test-engine",
    )
    authorized = StateEvent(
        event_id="event-2",
        intent_id="intent-1",
        correlation_id="corr-1",
        previous_state="VALIDATED",
        next_state="AUTHORIZED",
        occurred_at=NOW - timedelta(seconds=10),
        source="test-engine",
    )
    assert store.append(validated) == 1
    assert store.append(validated) == 1
    assert store.append(authorized) == 2
    store.close()

    reopened = LifecycleStore(path)
    assert reopened.events("intent-1") == (validated, authorized)


def test_lifecycle_store_rejects_conflicting_duplicates_and_transitions() -> None:
    store = LifecycleStore()
    first = StateEvent(
        event_id="event-1",
        intent_id="intent-1",
        previous_state="CREATED",
        next_state="VALIDATED",
        occurred_at=NOW,
        source="test-engine",
    )
    store.append(first)
    altered = first.model_copy(update={"next_state": "REJECTED"})
    try:
        store.append(altered)
    except LifecycleConflict as error:
        assert str(error) == "EVENT_ID_CONFLICT"
    else:
        raise AssertionError("conflicting duplicate event was accepted")

    skipped = StateEvent(
        event_id="event-2",
        intent_id="intent-1",
        previous_state="VALIDATED",
        next_state="SUBMITTED",
        occurred_at=NOW,
        source="test-engine",
    )
    try:
        store.append(skipped)
    except LifecycleConflict as error:
        assert "invalid lifecycle transition" in str(error)
    else:
        raise AssertionError("invalid lifecycle transition was accepted")


def test_lifecycle_store_serializes_competing_transitions(tmp_path: Path) -> None:
    store = LifecycleStore(tmp_path / "concurrent.sqlite3")
    store.append(
        StateEvent(
            event_id="event-1",
            intent_id="intent-1",
            previous_state="CREATED",
            next_state="VALIDATED",
            occurred_at=NOW,
            source="test-engine",
        )
    )
    options = (
        StateEvent(
            event_id="event-reserved",
            intent_id="intent-1",
            previous_state="VALIDATED",
            next_state="AUTHORIZED",
            occurred_at=NOW,
            source="authorization-service",
        ),
        StateEvent(
            event_id="event-rejected",
            intent_id="intent-1",
            previous_state="VALIDATED",
            next_state="REJECTED",
            occurred_at=NOW,
            source="risk-service",
        ),
    )

    def append(event: StateEvent) -> str:
        try:
            store.append(event)
            return "accepted"
        except LifecycleConflict:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(append, options))
    assert sorted(results) == ["accepted", "conflict"]
    assert len(store.events("intent-1")) == 2


def test_hypothesis_transaction_limit_invariant() -> None:
    from hypothesis import given
    from hypothesis import strategies as st

    @given(
        amount=st.decimals(
            min_value="50.01", max_value="100000", places=2, allow_nan=False, allow_infinity=False
        )
    )
    def check(amount: Decimal) -> None:
        intent, mandate = _base()
        changed = intent.model_copy(update={"amount": amount})
        assert "TRANSACTION_LIMIT_EXCEEDED" in evaluate(changed, mandate, now=NOW).reason_codes

    check()
