import json
import os
import sqlite3
import stat
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from typer.testing import CliRunner

from continuity.engine import (
    FixtureAdapter,
    ReservationLedger,
    assess_crypto_inventory,
    assess_observations,
    canonical_json,
    create_evidence,
    delegate_mandate,
    evaluate,
    fixture_execute,
    reconcile_from_ledger,
    reconcile_ledger,
    retry_allowed,
    sign_mandate,
    validate_transition,
    verify_crypto_discovery_signature,
    verify_evidence,
    verify_mandate_payload,
    verify_mandate_signature,
)
from continuity.gateway import ExecutionGateway, OperationalSnapshot
from continuity.models import (
    CryptoDiscoveryReport,
    CryptoDiscoverySubmission,
    CryptoInventoryAssessment,
    CryptoInventoryAssessmentRequest,
    CryptoInventoryRecord,
    CryptoInventorySnapshot,
    CryptoInventoryWriteRequest,
    CryptoMigrationRequestRecord,
    CryptoMigrationRequestSubmission,
    CryptoMigrationReviewRequest,
    CryptoOwnershipRequestRecord,
    CryptoOwnershipRequestSubmission,
    CryptoOwnershipResponseRequest,
    CustomerProfile,
    Decision,
    DecisionKind,
    EvidenceBundle,
    ExecutionReceipt,
    ExecutionRecord,
    ExecutionStatus,
    InstitutionalLedgerEntry,
    Intent,
    Mandate,
    Observation,
    PolicyApproval,
    PolicyApprovalReviewRequest,
    PolicyApprovalSubmission,
    Reconciliation,
    ReconciliationRecord,
    ReconciliationRules,
    RecoveryEvidenceStatement,
    RecoveryEvidenceVerification,
    RecoveryRequest,
    RecoveryRequestSubmission,
    RecoveryReviewRequest,
    SignatureEnvelope,
    SignedRecoveryEvidenceStatement,
    StateEvent,
)
from continuity.scenarios import NOW, SCENARIOS, _base, run_scenario
from continuity.state import LifecycleConflict, LifecycleIntegrityError, LifecycleStore


def test_crypto_inventory_assessment_checks_record_completeness_not_algorithm_safety() -> None:
    record = CryptoInventoryRecord(
        asset_id="signing-service",
        component="treasury signer",
        owner="operations",
        environment="production",
        purpose="sign transaction requests",
        algorithm_identifier="example-classical-signature",
        primitive="signature",
        provider="institution-managed",
        dependencies=("key-service",),
        migration_state="PLANNED",
        discovered_at=NOW - timedelta(days=10),
        last_verified_at=NOW - timedelta(days=1),
        target_algorithm="institution-defined-target-profile",
        target_date=NOW + timedelta(days=90),
        evidence_refs=("change-record-123",),
    )
    request = CryptoInventoryAssessmentRequest(records=(record,))
    assessment = assess_crypto_inventory(request, now=NOW)
    assert assessment.status == "INCOMPLETE"
    assert assessment.findings[0].reason_codes == ("DEPENDENCY_NOT_IN_INVENTORY",)
    assert "does not validate algorithms" in assessment.note

    complete_record = record.model_copy(update={"dependencies": ()})
    assert (
        assess_crypto_inventory(
            CryptoInventoryAssessmentRequest(records=(complete_record,)), now=NOW
        ).status
        == "COMPLETE"
    )
    with pytest.raises(ValueError):
        CryptoInventoryRecord.model_validate(
            record.model_dump() | {"key_reference": "-----BEGIN PRIVATE KEY-----"}
        )


def test_crypto_inventory_marks_cycle_members_without_flagging_dependents() -> None:
    def record(asset_id: str, dependencies: tuple[str, ...]) -> CryptoInventoryRecord:
        return CryptoInventoryRecord(
            asset_id=asset_id,
            component=f"component-{asset_id}",
            owner="security",
            environment="production",
            purpose="test inventory graph",
            algorithm_identifier="example-algorithm",
            primitive="signature",
            provider="institution-managed",
            dependencies=dependencies,
            discovered_at=NOW - timedelta(days=1),
            last_verified_at=NOW,
            evidence_refs=("inventory-review",),
        )

    records = (
        record("a", ("b",)),
        record("b", ("a",)),
        record("dependent", ("a",)),
        record("independent", ()),
    )
    result = assess_crypto_inventory(CryptoInventoryAssessmentRequest(records=records), now=NOW)
    findings = {finding.asset_id: finding.reason_codes for finding in result.findings}
    assert "DEPENDENCY_CYCLE" in findings["a"]
    assert "DEPENDENCY_CYCLE" in findings["b"]
    assert "DEPENDENCY_CYCLE" not in findings["dependent"]
    assert findings["independent"] == ()


def test_all_scenarios_are_reproducible_and_evidence_verifies() -> None:
    for name in SCENARIOS:
        first, _ = run_scenario(name)
        second, _ = run_scenario(name)
        assert first == second
        assert first["evidence_integrity"] == "VERIFIED_INTEGRITY"
    agent = run_scenario("agentic-payment")[0]["adversarial_checks"]
    assert agent["permitted_payment"] == "GO"
    assert agent["delegation_escalation"] == "DELEGATION_PRIVILEGE_ESCALATION"
    aggregate = agent["multi_agent_aggregate_exposure"]
    assert [payment["decision"] for payment in aggregate["agent_payments"]] == [
        "GO",
        "GO",
        "NO_GO",
    ]
    assert aggregate["agent_payments"][2]["reason_codes"] == [
        "INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED"
    ]


def test_partial_settlement_scenario_preserves_execution_and_settlement_uncertainty() -> None:
    result, bundle = run_scenario("partial-settlement")
    assert result["decision"] == "ABSTAIN"
    assert result["execution_status"] == "PARTIAL"
    assert result["reconciliation_status"] == "PARTIALLY_MATCHED"
    assert not result["institutional_settlement"]
    assert result["evidence_integrity"] == "VERIFIED_INTEGRITY"
    assert bundle.execution is not None
    assert bundle.execution.amount * 2 == bundle.intent.amount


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


def test_observation_assessment_checks_freshness_independence_conflicts_and_clock_skew() -> None:
    first = Observation(
        observation_id="health-a",
        source="provider-a",
        subject="network-x",
        status="HEALTHY",
        observed_at=NOW,
        provenance="fixture-a",
    )
    second = first.model_copy(
        update={"observation_id": "health-b", "source": "provider-b", "provenance": "fixture-b"}
    )
    fresh, reasons = assess_observations(
        (first, second), now=NOW, max_age=timedelta(minutes=1), minimum_sources=2
    )
    assert fresh and not reasons
    duplicate = second.model_copy(update={"source": first.source})
    fresh, reasons = assess_observations(
        (first, duplicate), now=NOW, max_age=timedelta(minutes=1), minimum_sources=2
    )
    assert not fresh and "INSUFFICIENT_INDEPENDENT_OBSERVATIONS" in reasons

    conflict = second.model_copy(update={"status": "DEGRADED"})
    fresh, reasons = assess_observations(
        (first, conflict), now=NOW, max_age=timedelta(minutes=1), minimum_sources=2
    )
    assert not fresh and "OBSERVATION_CONFLICT" in reasons

    stale = first.model_copy(update={"observed_at": NOW - timedelta(minutes=2)})
    fresh, reasons = assess_observations((stale,), now=NOW, max_age=timedelta(minutes=1))
    assert not fresh and "CRITICAL_OBSERVATION_STALE" in reasons

    skewed = first.model_copy(update={"observed_at": NOW + timedelta(minutes=2)})
    fresh, reasons = assess_observations((skewed,), now=NOW, max_age=timedelta(minutes=1))
    assert not fresh and "OBSERVATION_CLOCK_SKEW" in reasons


def test_observation_assessment_rejects_missing_required_subject() -> None:
    observation = Observation(
        observation_id="resource-health",
        source="provider-a",
        subject="wallet-1",
        status="HEALTHY",
        observed_at=NOW,
        provenance="fixture-a",
    )
    fresh, reasons = assess_observations(
        (observation,),
        now=NOW,
        max_age=timedelta(minutes=1),
        required_subjects=("wallet-1", "network-1"),
    )
    assert not fresh
    assert "CRITICAL_OBSERVATION_STALE" in reasons


def test_gateway_abstains_on_conflicting_fresh_observations() -> None:
    intent, mandate = _base("conflicting-observers")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("2d" * 32))
    first = Observation(
        observation_id="observer-a",
        source="provider-a",
        subject=intent.resource_id,
        status="HEALTHY",
        observed_at=NOW,
        provenance="fixture-a",
    )
    second = first.model_copy(
        update={
            "observation_id": "observer-b",
            "source": "provider-b",
            "status": "DEGRADED",
            "provenance": "fixture-b",
        }
    )
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        available_balance=Decimal("100"),
        observations=(first, second),
        minimum_observation_sources=2,
    )

    class MustNotDispatch:
        calls = 0

        def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
            self.calls += 1
            return fixture_execute(intent, idempotency_key)

    adapter = MustNotDispatch()
    gateway = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=LifecycleStore(),
        adapter=adapter,
    )
    result = gateway.execute(intent, "conflicting-observers-key")
    assert result.decision.outcome == DecisionKind.ABSTAIN
    assert "OBSERVATION_CONFLICT" in result.decision.reason_codes
    assert adapter.calls == 0


def test_gateway_abstains_when_required_domain_observation_is_missing() -> None:
    intent, mandate = _base("missing-domain-observation")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("2e" * 32))
    resource_observation = Observation(
        observation_id="resource-health",
        source="provider-a",
        subject=intent.resource_id,
        status="HEALTHY",
        observed_at=NOW,
        provenance="fixture-a",
    )
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        available_balance=Decimal("100"),
        observations=(resource_observation,),
    )
    gateway = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=LifecycleStore(),
        adapter=FixtureAdapter(),
    )

    result = gateway.evaluate_request(intent)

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
    changed_amount = intent.model_copy(update={"amount": Decimal("24")})
    assert not ledger.reserve("key-1", changed_amount, Decimal("30"))
    assert not ledger.reserve(
        "key-2", intent.model_copy(update={"intent_id": "second"}), Decimal("30")
    )


def test_reservation_ledger_serializes_competing_balance_claims(tmp_path: Path) -> None:
    ledger = ReservationLedger(tmp_path / "reservations.sqlite3")
    first, _ = _base("reserve-a")
    second, _ = _base("reserve-b")

    def reserve(item: tuple[str, Intent]) -> bool:
        key, intent = item
        item_with_reservation = intent.model_copy(update={"amount": Decimal("60")})
        return ledger.reserve(key, item_with_reservation, Decimal("100"))

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(reserve, (("key-a", first), ("key-b", second))))
    assert sorted(results) == [False, True]
    third, _ = _base("reserve-c")
    oversized = third.model_copy(update={"amount": Decimal("50")})
    assert not ledger.reserve("key-c", oversized, Decimal("100"))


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


def test_mandate_approval_requires_the_exact_canonical_payload_bytes() -> None:
    _, mandate = _base()
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("2b" * 32))
    signature = sign_mandate(mandate, key)
    public = key.public_key().public_bytes_raw()
    payload = canonical_json(mandate)

    assert verify_mandate_payload(payload, signature, public)
    assert not verify_mandate_payload(b" " + payload, signature, public)
    assert not verify_mandate_payload(payload + b" ", signature, public)


def test_gateway_evaluates_all_signed_mandate_ancestors() -> None:
    intent, mandate = _base("delegated-gateway")
    root = mandate.model_copy(
        update={"mandate_id": "root-authority", "subject": "treasury", "delegation_depth": 2}
    )
    child = delegate_mandate(
        root,
        mandate_id="delegated-agent",
        subject=intent.initiator,
        resources=root.resources,
        actions=root.actions,
        assets=root.assets,
        counterparties=root.counterparties,
        max_transaction=Decimal("30"),
        max_exposure=Decimal("60"),
        valid_from=root.valid_from,
        valid_until=root.valid_until,
    )
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("2c" * 32))

    def snapshot(parent: Mandate) -> OperationalSnapshot:
        return OperationalSnapshot(
            mandate=child,
            mandate_signature=sign_mandate(child, key),
            trusted_public_key=key.public_key().public_bytes_raw(),
            available_balance=Decimal("100"),
            observation_fresh=True,
            mandate_chain=(parent, child),
            mandate_chain_signatures=(sign_mandate(parent, key), sign_mandate(child, key)),
        )

    gateway = ExecutionGateway(
        snapshots=lambda: snapshot(root),
        clock=lambda: NOW,
        lifecycle=LifecycleStore(),
    )
    assert gateway.execute(intent, "delegated-gateway-key").state == "CONFIRMED"

    revoked_root = root.model_copy(update={"revoked": True})
    revoked_gateway = ExecutionGateway(
        snapshots=lambda: snapshot(revoked_root),
        clock=lambda: NOW,
        lifecycle=LifecycleStore(),
    )
    revoked = revoked_gateway.execute(intent, "revoked-parent-key")
    assert revoked.state == "REJECTED"
    assert "MANDATE_REVOKED" in revoked.decision.reason_codes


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
    ledger_entry = InstitutionalLedgerEntry(
        ledger_entry_id="ledger-diverged",
        source="fixture-ledger",
        intent_id=intent.intent_id,
        status="SETTLED",
        beneficiary=intent.beneficiary,
        asset=intent.asset,
        amount=Decimal("24"),
        observed_at=NOW,
    )
    result = reconcile_ledger(intent, receipt, ledger_entry, observations=(observation,), now=NOW)
    assert result.network_finality
    assert not result.institutional_settlement
    assert result.status == "MISMATCHED"


def test_reconciliation_requires_a_source_attributed_settled_ledger_entry() -> None:
    intent, _ = _base("ledger-contract")
    receipt = fixture_execute(intent, "ledger-contract-key")
    observation = Observation(
        observation_id="ledger-network-observation",
        source="network-observer",
        subject="fixture-network",
        status="FINALIZED",
        observed_at=NOW,
        provenance="independent fixture",
    )
    absent = reconcile_ledger(intent, receipt, None, observations=(observation,), now=NOW)
    assert absent.status == "INSUFFICIENT_EVIDENCE"
    assert "INSTITUTIONAL_LEDGER_ENTRY_MISSING" in absent.reason_codes
    assert not absent.institutional_settlement

    pending_entry = InstitutionalLedgerEntry(
        ledger_entry_id="ledger-pending",
        source="core-ledger-fixture",
        intent_id=intent.intent_id,
        status="PENDING",
        beneficiary=intent.beneficiary,
        asset=intent.asset,
        amount=intent.amount,
        observed_at=NOW,
    )
    pending = reconcile_ledger(intent, receipt, pending_entry, observations=(observation,), now=NOW)
    assert pending.status == "PENDING"
    assert not pending.institutional_settlement

    settled_entry = pending_entry.model_copy(
        update={
            "ledger_entry_id": "ledger-settled",
            "status": "BOOKED",
            "amount": intent.amount + Decimal("0.005"),
        }
    )
    configured = ReconciliationRules(
        rules_id="booked-ledger-demo",
        accepted_ledger_statuses=frozenset({"BOOKED"}),
        amount_tolerance=Decimal("0.01"),
    )
    settled = reconcile_ledger(
        intent,
        receipt,
        settled_entry,
        observations=(observation,),
        now=NOW,
        rules=configured,
    )
    assert settled.status == "MATCHED"
    assert settled.institutional_settlement
    assert settled.rules == configured

    try:
        ReconciliationRules(accepted_ledger_statuses=frozenset())
    except ValueError as error:
        assert "accepted_ledger_statuses" in str(error)
    else:
        raise AssertionError("empty settlement status policy was accepted")

    stale_entry = settled_entry.model_copy(update={"observed_at": NOW - timedelta(minutes=10)})
    stale = reconcile_ledger(
        intent,
        receipt,
        stale_entry,
        observations=(observation,),
        now=NOW,
        rules=configured,
    )
    assert stale.status == "INSUFFICIENT_EVIDENCE"
    assert "INSTITUTIONAL_LEDGER_OBSERVATION_STALE" in stale.reason_codes


def test_reconciliation_distinguishes_partial_execution_and_settlement() -> None:
    intent, mandate = _base("partial-reconciliation")
    full_receipt = fixture_execute(intent, "partial-reconciliation-full")
    partial_receipt = full_receipt.model_copy(
        update={"status": ExecutionStatus.PARTIAL, "amount": intent.amount / 2}
    )
    observation = Observation(
        observation_id="partial-reconciliation-network",
        source="network-observer",
        subject=intent.domain,
        status="FINALIZED",
        observed_at=NOW,
        provenance="independent fixture observation",
    )

    def ledger_entry(*, status: str, amount: Decimal, suffix: str):
        return InstitutionalLedgerEntry(
            ledger_entry_id=f"partial-ledger-{suffix}",
            source="institutional-ledger-fixture",
            intent_id=intent.intent_id,
            status=status,
            beneficiary=intent.beneficiary,
            asset=intent.asset,
            amount=amount,
            observed_at=NOW,
        )

    partial_execution_entry = ledger_entry(
        status="PARTIAL", amount=intent.amount / 2, suffix="execution"
    )
    partial_execution_match = reconcile_ledger(
        intent,
        partial_receipt,
        partial_execution_entry,
        observations=(observation,),
        now=NOW,
    )
    assert partial_execution_match.status == "PARTIALLY_MATCHED"
    assert "EXECUTION_PARTIAL" in partial_execution_match.reason_codes
    assert not partial_execution_match.institutional_settlement
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5a" * 32))
    decision = evaluate(intent, mandate, now=NOW, observation_fresh=True)
    bundle = create_evidence(
        intent,
        mandate,
        decision,
        signing_key,
        execution=partial_receipt,
        observations=(observation,),
        reconciliation=partial_execution_match,
        ledger_entry=partial_execution_entry,
    )
    assert verify_evidence(bundle) == (True, "VERIFIED_INTEGRITY")

    partial_settlement = reconcile_ledger(
        intent,
        full_receipt,
        ledger_entry(status="PARTIAL", amount=intent.amount / 2, suffix="settlement"),
        observations=(observation,),
        now=NOW,
    )
    assert partial_settlement.status == "PARTIALLY_MATCHED"
    assert "INSTITUTIONAL_SETTLEMENT_PARTIAL" in partial_settlement.reason_codes
    assert not partial_settlement.institutional_settlement

    divergent_amounts = reconcile_ledger(
        intent,
        partial_receipt,
        ledger_entry(status="PARTIAL", amount=intent.amount / 3, suffix="divergent"),
        observations=(observation,),
        now=NOW,
    )
    assert divergent_amounts.status == "MISMATCHED"
    assert "EXECUTION_LEDGER_AMOUNT_MISMATCH" in divergent_amounts.reason_codes

    missing_observation = reconcile_ledger(
        intent,
        partial_receipt,
        ledger_entry(status="PARTIAL", amount=intent.amount / 2, suffix="no-observation"),
        now=NOW,
    )
    assert missing_observation.status == "INSUFFICIENT_EVIDENCE"


def test_reconcile_from_ledger_uses_reader_interface() -> None:
    intent, _ = _base("ledger-reader")
    receipt = fixture_execute(intent, "ledger-reader-key")
    entry = InstitutionalLedgerEntry(
        ledger_entry_id="reader-entry",
        source="ledger-reader-fixture",
        intent_id=intent.intent_id,
        status="SETTLED",
        beneficiary=intent.beneficiary,
        asset=intent.asset,
        amount=intent.amount,
        observed_at=NOW,
    )

    class FixtureReader:
        def get_entry(self, intent_id: str) -> InstitutionalLedgerEntry | None:
            return entry if intent_id == intent.intent_id else None

    observation = Observation(
        observation_id="reader-network-observation",
        source="network-observer",
        subject="fixture-network",
        status="FINALIZED",
        observed_at=NOW,
        provenance="independent fixture",
    )
    result = reconcile_from_ledger(
        intent, receipt, FixtureReader(), observations=(observation,), now=NOW
    )
    assert result.status == "MATCHED"
    assert result.ledger_entry_id == entry.ledger_entry_id
    assert result.ledger_source == entry.source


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
    ledger_entry = InstitutionalLedgerEntry(
        ledger_entry_id="ledger-false-match",
        source="fixture-ledger",
        intent_id=intent.intent_id,
        status="SETTLED",
        beneficiary=intent.beneficiary,
        asset=intent.asset,
        amount=intent.amount,
        observed_at=NOW,
    )
    false_match = reconcile_ledger(
        intent, receipt, ledger_entry, observations=(observation,), now=NOW
    ).model_copy(update={"status": "MATCHED", "reason_codes": (), "institutional_settlement": True})
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4c" * 32))
    bundle = create_evidence(
        intent,
        mandate,
        decision,
        key,
        execution=receipt,
        observations=(observation,),
        reconciliation=false_match,
        ledger_entry=ledger_entry,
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


@pytest.mark.parametrize(
    "field_name",
    [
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
    ],
)
def test_intent_rejects_empty_required_identifiers(field_name: str) -> None:
    intent, _ = _base("intent-required-text")
    payload = intent.model_dump()
    payload[field_name] = "   "
    with pytest.raises(ValueError, match=field_name):
        Intent.model_validate(payload)


def test_intent_evidence_references_must_be_nonempty_and_unique() -> None:
    intent, _ = _base("intent-evidence-refs")
    with pytest.raises(ValueError, match="evidence references"):
        Intent.model_validate({**intent.model_dump(), "evidence_refs": ["review", "review"]})
    with pytest.raises(ValueError, match="evidence references"):
        Intent.model_validate({**intent.model_dump(), "evidence_refs": [" "]})


def test_execution_receipts_use_only_canonical_statuses() -> None:
    intent, _ = _base("receipt-status-contract")
    receipt = fixture_execute(intent, "receipt-status-contract-key")
    assert receipt.status == ExecutionStatus.CONFIRMED
    for status in ("SUBMITTED", "PENDING", "PARTIAL", "UNKNOWN", "FAILED", "REJECTED"):
        assert ExecutionReceipt.model_validate(
            {**receipt.model_dump(), "status": status}
        ).status == ExecutionStatus(status)
    with pytest.raises(ValueError, match="status"):
        ExecutionReceipt.model_validate({**receipt.model_dump(), "status": "SETTLED"})
    with pytest.raises(ValueError, match="schema_version"):
        ExecutionReceipt.model_validate({**receipt.model_dump(), "schema_version": "1.0"})


def test_checked_in_json_schemas_match_domain_contracts() -> None:
    schemas = {
        "intent.schema.json": Intent,
        "mandate.schema.json": Mandate,
        "decision.schema.json": Decision,
        "policy-approval.schema.json": PolicyApproval,
        "policy-approval-submission.schema.json": PolicyApprovalSubmission,
        "policy-approval-review.schema.json": PolicyApprovalReviewRequest,
        "execution.schema.json": ExecutionReceipt,
        "observation.schema.json": Observation,
        "state-event.schema.json": StateEvent,
        "recovery-evidence-verification.schema.json": RecoveryEvidenceVerification,
        "recovery-evidence-statement.schema.json": RecoveryEvidenceStatement,
        "signed-recovery-evidence-statement.schema.json": SignedRecoveryEvidenceStatement,
        "recovery-request.schema.json": RecoveryRequest,
        "recovery-request-submission.schema.json": RecoveryRequestSubmission,
        "recovery-review.schema.json": RecoveryReviewRequest,
        "execution-record.schema.json": ExecutionRecord,
        "reconciliation.schema.json": Reconciliation,
        "reconciliation-record.schema.json": ReconciliationRecord,
        "institutional-ledger-entry.schema.json": InstitutionalLedgerEntry,
        "reconciliation-rules.schema.json": ReconciliationRules,
        "evidence-bundle.schema.json": EvidenceBundle,
        "mandate-signature.schema.json": SignatureEnvelope,
        "customer-profile.schema.json": CustomerProfile,
        "crypto-inventory-record.schema.json": CryptoInventoryRecord,
        "crypto-inventory-snapshot.schema.json": CryptoInventorySnapshot,
        "crypto-inventory-write.schema.json": CryptoInventoryWriteRequest,
        "crypto-inventory-assessment-request.schema.json": CryptoInventoryAssessmentRequest,
        "crypto-inventory-assessment.schema.json": CryptoInventoryAssessment,
        "crypto-discovery-report.schema.json": CryptoDiscoveryReport,
        "crypto-discovery-submission.schema.json": CryptoDiscoverySubmission,
        "crypto-migration-request-record.schema.json": CryptoMigrationRequestRecord,
        "crypto-migration-request-submission.schema.json": CryptoMigrationRequestSubmission,
        "crypto-migration-review-request.schema.json": CryptoMigrationReviewRequest,
        "crypto-ownership-request-record.schema.json": CryptoOwnershipRequestRecord,
        "crypto-ownership-request-submission.schema.json": CryptoOwnershipRequestSubmission,
        "crypto-ownership-response-request.schema.json": CryptoOwnershipResponseRequest,
    }
    root = Path(__file__).parents[1] / "schemas"
    for filename, model in schemas.items():
        assert (
            json.loads((root / filename).read_text(encoding="utf-8")) == model.model_json_schema()
        )


def test_crypto_discovery_report_signature_and_cli_verification(tmp_path) -> None:
    from continuity.cli import app

    private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("31" * 32))
    record = CryptoInventoryRecord(
        asset_id="service-a",
        component="signing service",
        owner="security",
        environment="production",
        purpose="sign operations",
        algorithm_identifier="example-signature",
        primitive="digital-signature",
        provider="scanner",
        discovered_at=NOW,
        last_verified_at=NOW,
    )
    report = CryptoDiscoveryReport(
        report_id="report-a",
        source_id="scanner-a",
        generated_at=NOW,
        record=record,
    )
    signature = private_key.sign(canonical_json(report)).hex()
    public_key = private_key.public_key().public_bytes_raw()
    valid, reason = verify_crypto_discovery_signature(report, signature, public_key)
    assert valid is True
    assert reason == "CRYPTO_DISCOVERY_SIGNATURE_VALID"

    report_file = tmp_path / "signed-report.json"
    report_file.write_text(
        CryptoDiscoverySubmission(report=report, signature=signature).model_dump_json(),
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        app,
        ["verify-crypto-discovery", str(report_file), "--public-key-hex", public_key.hex()],
    )
    assert result.exit_code == 0
    assert '"valid": true' in result.stdout


def test_all_customer_profiles_validate_and_run_through_shared_policy_engine(
    tmp_path: Path,
) -> None:
    from continuity.cli import app

    profiles = Path(__file__).parents[1] / "examples" / "profiles"
    for path in profiles.glob("*.json"):
        profile = CustomerProfile.model_validate_json(path.read_text(encoding="utf-8"))
        intent = Intent(
            intent_id=f"intent-{profile.profile_id}",
            intent_type="profile_demo",
            initiator="synthetic-profile-actor",
            beneficiary=next(iter(profile.counterparties)),
            resource_id=profile.resource_id,
            action=next(iter(profile.actions)),
            asset=next(iter(profile.assets)),
            amount=min(Decimal("1"), profile.max_transaction),
            unit=next(iter(profile.assets)),
            domain="synthetic-domain",
            created_at=NOW - timedelta(minutes=1),
            expires_at=NOW + timedelta(minutes=10),
            correlation_id=f"correlation-{profile.profile_id}",
        )
        intent_path = tmp_path / f"{profile.profile_id}-intent.json"
        intent_path.write_text(intent.model_dump_json(), encoding="utf-8")
        result = CliRunner().invoke(
            app,
            [
                "evaluate-profile",
                str(path),
                str(intent_path),
                "--evaluated-at",
                NOW.isoformat(),
                "--fixture-observation-fresh",
            ],
        )
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["decision"]["outcome"] == "GO"


def test_profile_evaluation_fails_closed_for_counterparty_or_missing_evidence(
    tmp_path: Path,
) -> None:
    from continuity.cli import app

    profile_path = Path(__file__).parents[1] / "examples" / "profiles" / "bank.json"
    intent, _ = _base("profile-boundary")
    intent = intent.model_copy(update={"beneficiary": "unlisted-counterparty"})
    intent_path = tmp_path / "intent.json"
    intent_path.write_text(intent.model_dump_json(), encoding="utf-8")
    base_args = [
        "evaluate-profile",
        str(profile_path),
        str(intent_path),
        "--evaluated-at",
        NOW.isoformat(),
    ]
    counterparty_result = CliRunner().invoke(app, [*base_args, "--fixture-observation-fresh"])
    assert counterparty_result.exit_code == 1
    assert "COUNTERPARTY_NOT_AUTHORIZED" in counterparty_result.stdout

    stale_result = CliRunner().invoke(app, base_args)
    assert stale_result.exit_code == 1
    assert "CRITICAL_OBSERVATION_STALE" in stale_result.stdout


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
    assert store.verify_integrity()
    recorded_head = store.chain_head()
    assert store.verify_integrity(recorded_head)
    assert not store.verify_integrity("f" * 64)
    store.close()

    reopened = LifecycleStore(path)
    assert reopened.events("intent-1") == (validated, authorized)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission semantics")
def test_lifecycle_database_is_owner_read_write_only(tmp_path: Path) -> None:
    path = tmp_path / "private-lifecycle.sqlite3"
    store = LifecycleStore(path)
    try:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        store.close()


def test_lifecycle_store_migrates_legacy_provider_receipt_status(tmp_path: Path) -> None:
    path = tmp_path / "legacy-execution-record.sqlite3"
    intent, _ = _base("legacy-receipt-migration")
    idempotency_key = "legacy-receipt-migration-key"
    receipt = fixture_execute(intent, idempotency_key).model_copy(
        update={"status": ExecutionStatus.PARTIAL}
    )
    decision = Decision(
        decision_id=f"decision-{intent.intent_id}",
        intent_id=intent.intent_id,
        outcome=DecisionKind.ABSTAIN,
        reason_codes=("EXECUTION_OUTCOME_UNKNOWN",),
        evaluated_at=NOW,
        expires_at=intent.expires_at,
    )
    record = ExecutionRecord(
        intent_id=intent.intent_id,
        idempotency_key=idempotency_key,
        state="EXECUTION_UNKNOWN",
        decision=decision,
        receipt=receipt,
        recorded_at=NOW,
    )
    legacy = record.model_dump(mode="json")
    legacy["schema_version"] = "1.0"
    legacy["receipt"]["schema_version"] = "1.0"
    legacy["receipt"]["status"] = "provider-queued"
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE execution_records (intent_id TEXT PRIMARY KEY, "
            "idempotency_key TEXT NOT NULL UNIQUE, record_json TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO execution_records VALUES (?, ?, ?)",
            (intent.intent_id, idempotency_key, json.dumps(legacy)),
        )

    upgraded = LifecycleStore(path)
    migrated = upgraded.execution_record(intent.intent_id)
    upgraded.close()
    assert migrated is not None
    assert migrated.schema_version == "2.0"
    assert migrated.receipt is not None
    assert migrated.receipt.schema_version == "2.0"
    assert migrated.receipt.status == ExecutionStatus.UNKNOWN
    assert migrated.receipt.provider_status == "provider-queued"


def test_lifecycle_hash_chain_detects_event_tampering(tmp_path: Path) -> None:
    path = tmp_path / "tampered-lifecycle.sqlite3"
    store = LifecycleStore(path)
    event = StateEvent(
        event_id="event-integrity-1",
        intent_id="intent-integrity",
        previous_state="CREATED",
        next_state="VALIDATED",
        occurred_at=NOW,
        source="test-engine",
    )
    store.append(event)
    assert store.verify_integrity()

    altered = event.model_copy(update={"source": "database-tampering"}).model_dump_json()
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE lifecycle_events SET event_json=? WHERE event_id=?",
            (altered, event.event_id),
        )

    assert not store.verify_integrity()
    with pytest.raises(LifecycleIntegrityError, match="hash chain is invalid"):
        LifecycleStore(path)


def test_sqlite_backup_is_consistent_and_preserves_lifecycle_chain(tmp_path: Path) -> None:
    from continuity.cli import app

    source_path = tmp_path / "source.sqlite3"
    backup_path = tmp_path / "backup" / "snapshot.sqlite3"
    store = LifecycleStore(source_path)
    event = StateEvent(
        event_id="event-backup-1",
        intent_id="intent-backup",
        previous_state="CREATED",
        next_state="VALIDATED",
        occurred_at=NOW,
        source="test-engine",
    )
    store.append(event)
    report = store.backup_to(backup_path)
    assert report["lifecycle_head_hash"] == store.chain_head()
    assert len(report["sha256"]) == 64
    cli_backup = tmp_path / "cli-backup.sqlite3"
    cli_result = CliRunner().invoke(
        app,
        ["backup-state", "--database", str(source_path), "--output", str(cli_backup)],
    )
    assert cli_result.exit_code == 0, cli_result.output
    assert '"valid": true' in cli_result.stdout
    restored_path = tmp_path / "restore-drill" / "restored.sqlite3"
    restore_result = CliRunner().invoke(
        app,
        [
            "restore-state",
            "--backup",
            str(backup_path),
            "--database",
            str(restored_path),
            "--expected-lifecycle-head-hash",
            str(report["lifecycle_head_hash"]),
            "--expected-reconciliation-head-hash",
            str(report["reconciliation_head_hash"]),
        ],
    )
    assert restore_result.exit_code == 0, restore_result.output
    assert restored_path.is_file()
    assert '"valid": true' in restore_result.stdout
    rejected_path = tmp_path / "restore-drill" / "rejected.sqlite3"
    rejected_restore = CliRunner().invoke(
        app,
        [
            "restore-state",
            "--backup",
            str(backup_path),
            "--database",
            str(rejected_path),
            "--expected-lifecycle-head-hash",
            "f" * 64,
            "--expected-reconciliation-head-hash",
            str(report["reconciliation_head_hash"]),
        ],
    )
    assert rejected_restore.exit_code == 1
    assert not rejected_path.exists()
    with pytest.raises(FileExistsError):
        store.backup_to(backup_path)
    with pytest.raises(ValueError, match="must differ"):
        store.backup_to(source_path)
    with sqlite3.connect(source_path) as connection:
        connection.execute(
            "UPDATE lifecycle_events SET event_json=? WHERE event_id=?",
            (event.model_copy(update={"source": "tampered"}).model_dump_json(), event.event_id),
        )
    failed_backup = tmp_path / "failed-backup.sqlite3"
    with pytest.raises(LifecycleIntegrityError, match="event hash chain is invalid"):
        store.backup_to(failed_backup)
    assert not failed_backup.exists()
    store.close()

    backup = LifecycleStore(backup_path)
    assert backup.verify_integrity(report["lifecycle_head_hash"])
    assert backup.verify_reconciliation_integrity(report["reconciliation_head_hash"])
    assert backup.events("intent-backup") == (event,)
    backup.close()
    verified = CliRunner().invoke(
        app,
        [
            "verify-state",
            "--database",
            str(backup_path),
            "--expected-lifecycle-head-hash",
            str(report["lifecycle_head_hash"]),
            "--expected-reconciliation-head-hash",
            str(report["reconciliation_head_hash"]),
        ],
    )
    assert verified.exit_code == 0, verified.output
    assert '"valid": true' in verified.stdout
    wrong_anchor = CliRunner().invoke(
        app,
        [
            "verify-state",
            "--database",
            str(backup_path),
            "--expected-lifecycle-head-hash",
            "f" * 64,
        ],
    )
    assert wrong_anchor.exit_code == 1
    with sqlite3.connect(backup_path) as connection:
        connection.execute(
            "UPDATE lifecycle_events SET event_json=? WHERE event_id=?",
            (event.model_copy(update={"source": "tampered"}).model_dump_json(), event.event_id),
        )
    tampered = CliRunner().invoke(app, ["verify-state", "--database", str(backup_path)])
    assert tampered.exit_code == 1
    assert '"lifecycle_chain_valid": false' in tampered.stdout


def test_lifecycle_hash_chain_migrates_existing_event_table(tmp_path: Path) -> None:
    path = tmp_path / "legacy-lifecycle.sqlite3"
    event = StateEvent(
        event_id="legacy-event-1",
        intent_id="legacy-intent",
        previous_state="CREATED",
        next_state="VALIDATED",
        occurred_at=NOW,
        source="legacy-store",
    )
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE lifecycle_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, "
            "event_id TEXT NOT NULL UNIQUE, intent_id TEXT NOT NULL, event_json TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO lifecycle_events(event_id,intent_id,event_json) VALUES(?,?,?)",
            (event.event_id, event.intent_id, event.model_dump_json()),
        )

    store = LifecycleStore(path)
    assert store.events(event.intent_id) == (event,)
    assert store.verify_integrity()


def test_lifecycle_verifier_checks_an_external_head_anchor(tmp_path: Path) -> None:
    from continuity.cli import app

    path = tmp_path / "anchored-lifecycle.sqlite3"
    store = LifecycleStore(path)
    first = StateEvent(
        event_id="anchor-event-1",
        intent_id="anchor-intent",
        previous_state="CREATED",
        next_state="VALIDATED",
        occurred_at=NOW,
        source="test-engine",
    )
    second = StateEvent(
        event_id="anchor-event-2",
        intent_id="anchor-intent",
        previous_state="VALIDATED",
        next_state="AUTHORIZED",
        occurred_at=NOW,
        source="test-engine",
    )
    store.append(first)
    store.append(second)
    expected_head = store.chain_head()
    store.close()

    runner = CliRunner()
    valid = runner.invoke(
        app,
        ["verify-lifecycle-log", "--database", str(path), "--expected-head-hash", expected_head],
    )
    assert valid.exit_code == 0
    assert '"valid": true' in valid.stdout

    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM lifecycle_events WHERE event_id=?", (second.event_id,))
    truncated = runner.invoke(
        app,
        ["verify-lifecycle-log", "--database", str(path), "--expected-head-hash", expected_head],
    )
    assert truncated.exit_code == 1
    assert '"valid": false' in truncated.stdout


def test_reconciliation_hash_chain_detects_tampering_and_supports_anchor(tmp_path: Path) -> None:
    path = tmp_path / "reconciliation-integrity.sqlite3"
    store = LifecycleStore(path)
    intent, _ = _base("reconciliation-integrity")
    record = ReconciliationRecord(
        source_mode="CALLER_SUPPLIED",
        reconciled_by="operator-1",
        intent=intent,
        execution=None,
        ledger_entry=None,
        observations=(),
        result=Reconciliation(
            reconciliation_id="reconciliation-1",
            intent_id=intent.intent_id,
            status="PENDING",
            reason_codes=(),
            network_finality=False,
            institutional_settlement=False,
            evaluated_at=NOW,
        ),
    )
    store.append_reconciliation(record)
    expected_head = store.reconciliation_chain_head()
    assert store.verify_reconciliation_integrity(expected_head)
    store.close()

    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE reconciliation_history SET record_json=? WHERE sequence=1",
            (record.model_copy(update={"reconciled_by": "tampered"}).model_dump_json(),),
        )
    with pytest.raises(
        LifecycleIntegrityError, match="reconciliation history hash chain is invalid"
    ):
        LifecycleStore(path)


def test_reconciliation_history_migrates_existing_unhashed_rows(tmp_path: Path) -> None:
    path = tmp_path / "legacy-reconciliation.sqlite3"
    intent, _ = _base("legacy-reconciliation")
    record = ReconciliationRecord(
        source_mode="CALLER_SUPPLIED",
        reconciled_by="operator-1",
        intent=intent,
        execution=None,
        ledger_entry=None,
        observations=(),
        result=Reconciliation(
            reconciliation_id="legacy-reconciliation-1",
            intent_id=intent.intent_id,
            status="PENDING",
            reason_codes=(),
            network_finality=False,
            institutional_settlement=False,
            evaluated_at=NOW,
        ),
    )
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE reconciliation_history (sequence INTEGER PRIMARY KEY AUTOINCREMENT, "
            "intent_id TEXT NOT NULL, record_json TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO reconciliation_history(intent_id,record_json) VALUES(?,?)",
            (intent.intent_id, record.model_dump_json()),
        )
    migrated = LifecycleStore(path)
    assert migrated.verify_reconciliation_integrity()
    assert migrated.reconciliation_chain_head() != "0" * 64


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


def test_lifecycle_store_reservation_and_state_transition_are_atomic() -> None:
    intent, _ = _base("atomic-reservation")
    store = LifecycleStore()
    claim_generation = store.claim_execution(
        intent.intent_id,
        "atomic-key",
        "atomic-hash",
        now=NOW,
        stale_after=timedelta(minutes=2),
    )
    assert claim_generation == 1
    invalid = StateEvent(
        event_id="intent-atomic-reservation:RESERVED",
        intent_id=intent.intent_id,
        correlation_id=intent.correlation_id,
        previous_state="CREATED",
        next_state="RESERVED",
        occurred_at=NOW,
        source="test-gateway",
    )
    try:
        store.reserve_and_append(
            "atomic-key",
            intent,
            Decimal("100"),
            invalid,
            now=NOW,
            expires_at=NOW + timedelta(minutes=1),
            claim_generation=claim_generation,
        )
    except LifecycleConflict:
        pass
    else:
        raise AssertionError("invalid reservation transition was accepted")
    assert not store.reservation_exists(intent.intent_id)
    assert store.events(intent.intent_id) == ()


def test_lifecycle_store_serializes_competing_execution_reservations(tmp_path: Path) -> None:
    store = LifecycleStore(tmp_path / "execution-store.sqlite3")
    intents = (_base("store-reserve-a")[0], _base("store-reserve-b")[0])
    generations = {}
    for intent in intents:
        generations[intent.intent_id] = store.claim_execution(
            intent.intent_id,
            f"key-{intent.intent_id}",
            f"hash-{intent.intent_id}",
            now=NOW,
            stale_after=timedelta(minutes=2),
        )
        store.append(
            StateEvent(
                event_id=f"{intent.intent_id}:VALIDATED",
                intent_id=intent.intent_id,
                correlation_id=intent.correlation_id,
                previous_state="CREATED",
                next_state="VALIDATED",
                occurred_at=NOW,
                source="test-engine",
            )
        )
        store.append(
            StateEvent(
                event_id=f"{intent.intent_id}:AUTHORIZED",
                intent_id=intent.intent_id,
                correlation_id=intent.correlation_id,
                previous_state="VALIDATED",
                next_state="AUTHORIZED",
                occurred_at=NOW,
                source="test-engine",
            )
        )

    def reserve(intent: Intent) -> bool:
        event = StateEvent(
            event_id=f"{intent.intent_id}:RESERVED",
            intent_id=intent.intent_id,
            correlation_id=intent.correlation_id,
            previous_state="AUTHORIZED",
            next_state="RESERVED",
            occurred_at=NOW,
            source="test-engine",
        )
        return store.reserve_and_append(
            f"key-{intent.intent_id}",
            intent,
            Decimal("100"),
            event,
            now=NOW,
            expires_at=NOW + timedelta(minutes=1),
            claim_generation=generations[intent.intent_id],
        )

    first, second = (item.model_copy(update={"amount": Decimal("60")}) for item in intents)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(reserve, (first, second)))
    assert sorted(results) == [False, True]


def test_lifecycle_store_serializes_institutional_exposure_reservations(tmp_path: Path) -> None:
    store = LifecycleStore(tmp_path / "exposure-store.sqlite3")
    intents = tuple(_base(f"exposure-reserve-{name}")[0] for name in ("a", "b"))
    intents = tuple(intent.model_copy(update={"amount": Decimal("60")}) for intent in intents)
    generations = {}
    for intent in intents:
        generations[intent.intent_id] = store.claim_execution(
            intent.intent_id,
            f"key-{intent.intent_id}",
            f"hash-{intent.intent_id}",
            now=NOW,
            stale_after=timedelta(minutes=2),
        )
        store.append(
            StateEvent(
                event_id=f"{intent.intent_id}:VALIDATED",
                intent_id=intent.intent_id,
                correlation_id=intent.correlation_id,
                previous_state="CREATED",
                next_state="VALIDATED",
                occurred_at=NOW,
                source="test-engine",
            )
        )
        store.append(
            StateEvent(
                event_id=f"{intent.intent_id}:AUTHORIZED",
                intent_id=intent.intent_id,
                correlation_id=intent.correlation_id,
                previous_state="VALIDATED",
                next_state="AUTHORIZED",
                occurred_at=NOW,
                source="test-engine",
            )
        )

    def reserve(intent: Intent) -> str:
        event = StateEvent(
            event_id=f"{intent.intent_id}:RESERVED",
            intent_id=intent.intent_id,
            correlation_id=intent.correlation_id,
            previous_state="AUTHORIZED",
            next_state="RESERVED",
            occurred_at=NOW,
            source="test-engine",
        )
        try:
            return "reserved" if store.reserve_and_append(
                f"key-{intent.intent_id}",
                intent,
                Decimal("1000"),
                event,
                now=NOW,
                expires_at=NOW + timedelta(minutes=1),
                claim_generation=generations[intent.intent_id],
                current_exposure=Decimal("0"),
                institutional_limit=Decimal("100"),
            ) else "balance-rejected"
        except ValueError as error:
            assert str(error) == "INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED"
            return "exposure-rejected"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(reserve, intents))
    assert sorted(results) == ["exposure-rejected", "reserved"]


def test_gateway_rejects_a_second_agent_after_exposure_is_reserved() -> None:
    first_intent, mandate = _base("agent-exposure-first")
    second_intent, _ = _base("agent-exposure-second")
    first_intent = first_intent.model_copy(update={"amount": Decimal("30")})
    second_intent = second_intent.model_copy(update={"amount": Decimal("30")})
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("61" * 32))
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        current_exposure=Decimal("0"),
        institutional_limit=Decimal("50"),
        available_balance=Decimal("100"),
        observation_fresh=True,
    )
    gateway = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=LifecycleStore(),
    )

    first = gateway.execute(first_intent, "agent-exposure-first-key")
    second = gateway.execute(second_intent, "agent-exposure-second-key")

    assert first.state == "CONFIRMED"
    assert second.state == "REJECTED"
    assert second.decision.reason_codes == ("INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED",)


def test_lifecycle_store_expires_only_unsubmitted_reservations() -> None:
    store = LifecycleStore()
    intent, _ = _base("expire-reservation")
    claim_generation = store.claim_execution(
        intent.intent_id,
        "expiry-key",
        "expiry-intent-hash",
        now=NOW,
        stale_after=timedelta(minutes=2),
    )
    store.append(
        StateEvent(
            event_id=f"{intent.intent_id}:VALIDATED",
            intent_id=intent.intent_id,
            correlation_id=intent.correlation_id,
            previous_state="CREATED",
            next_state="VALIDATED",
            occurred_at=NOW,
            source="test-engine",
        )
    )
    store.append(
        StateEvent(
            event_id=f"{intent.intent_id}:AUTHORIZED",
            intent_id=intent.intent_id,
            correlation_id=intent.correlation_id,
            previous_state="VALIDATED",
            next_state="AUTHORIZED",
            occurred_at=NOW,
            source="test-engine",
        )
    )
    store.reserve_and_append(
        "expiry-key",
        intent,
        Decimal("100"),
        StateEvent(
            event_id=f"{intent.intent_id}:RESERVED",
            intent_id=intent.intent_id,
            correlation_id=intent.correlation_id,
            previous_state="AUTHORIZED",
            next_state="RESERVED",
            occurred_at=NOW,
            source="test-gateway",
        ),
        now=NOW,
        expires_at=NOW + timedelta(seconds=5),
        claim_generation=claim_generation,
    )

    assert store.expire_reservations(NOW + timedelta(seconds=6)) == (intent.intent_id,)
    assert not store.reservation_exists(intent.intent_id)
    assert store.events(intent.intent_id)[-1].next_state == "EXPIRED"


def test_lifecycle_store_reclaims_only_stale_claims_without_events() -> None:
    store = LifecycleStore()
    stale_after = timedelta(minutes=2)
    first_generation = store.claim_execution(
        "orphan-intent", "orphan-key", "intent-hash", now=NOW, stale_after=stale_after
    )
    assert first_generation == 1
    assert not store.claim_execution(
        "orphan-intent",
        "orphan-key",
        "intent-hash",
        now=NOW + timedelta(minutes=1),
        stale_after=stale_after,
    )
    second_generation = store.claim_execution(
        "orphan-intent",
        "orphan-key",
        "intent-hash",
        now=NOW + timedelta(minutes=3),
        stale_after=stale_after,
    )
    assert second_generation == 2
    stale_event = StateEvent(
        event_id="orphan-intent:VALIDATED",
        intent_id="orphan-intent",
        previous_state="CREATED",
        next_state="VALIDATED",
        occurred_at=NOW + timedelta(minutes=3),
        source="test-engine",
    )
    try:
        store.append_claimed_event(stale_event, first_generation)
    except LifecycleConflict as error:
        assert str(error) == "STALE_EXECUTION_CLAIM"
    else:
        raise AssertionError("stale gateway claim was allowed to write")
    store.append_claimed_event(stale_event, second_generation)
    store.append(
        StateEvent(
            event_id="dispatched-intent:VALIDATED",
            intent_id="dispatched-intent",
            previous_state="CREATED",
            next_state="VALIDATED",
            occurred_at=NOW,
            source="test-engine",
        )
    )
    dispatched_generation = store.claim_execution(
        "dispatched-intent", "dispatch-key", "another-hash", now=NOW, stale_after=stale_after
    )
    assert dispatched_generation == 1
    assert store.append_claimed_event(
        StateEvent(
            event_id="dispatched-intent:VALIDATED",
            intent_id="dispatched-intent",
            previous_state="CREATED",
            next_state="VALIDATED",
            occurred_at=NOW,
            source="test-engine",
        ),
        dispatched_generation,
    )
    assert (
        store.claim_execution(
            "dispatched-intent",
            "dispatch-key",
            "another-hash",
            now=NOW + timedelta(minutes=5),
            stale_after=stale_after,
        )
        is None
    )


def test_execution_gateway_revalidates_signed_mandate_before_dispatch() -> None:
    intent, mandate = _base("gateway")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5d" * 32))
    revoked = mandate.model_copy(update={"revoked": True})
    snapshots = iter(
        (
            OperationalSnapshot(
                mandate=mandate,
                mandate_signature=sign_mandate(mandate, key),
                trusted_public_key=key.public_key().public_bytes_raw(),
                available_balance=Decimal("100"),
                observation_fresh=True,
            ),
            OperationalSnapshot(
                mandate=revoked,
                mandate_signature=sign_mandate(revoked, key),
                trusted_public_key=key.public_key().public_bytes_raw(),
                available_balance=Decimal("100"),
                observation_fresh=True,
            ),
        )
    )
    lifecycle = LifecycleStore()
    gateway = ExecutionGateway(
        snapshots=lambda: next(snapshots),
        clock=lambda: NOW,
        lifecycle=lifecycle,
    )

    result = gateway.execute(intent, "gateway-key")

    assert result.state == "REJECTED"
    assert result.decision.reason_codes == ("MANDATE_REVOKED",)
    assert result.receipt is None
    assert [event.next_state for event in lifecycle.events(intent.intent_id)] == [
        "VALIDATED",
        "AUTHORIZED",
        "RESERVED",
        "REJECTED",
    ]
    assert not lifecycle.reservation_exists(intent.intent_id)


def test_execution_gateway_records_confirmation_and_prevents_replay(tmp_path: Path) -> None:
    intent, mandate = _base("gateway-confirmed")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("6e" * 32))
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        available_balance=Decimal("100"),
        observation_fresh=True,
    )
    lifecycle_path = tmp_path / "lifecycle.sqlite3"
    lifecycle = LifecycleStore(lifecycle_path)
    gateway = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=lifecycle,
    )

    first = gateway.execute(intent, "gateway-confirmed-key")
    lifecycle.close()
    recovered_store = LifecycleStore(lifecycle_path)
    replay = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=recovered_store,
    ).execute(intent, "gateway-confirmed-key")

    assert first.state == "CONFIRMED"
    assert first.receipt is not None and first.receipt.status == "CONFIRMED"
    assert replay == first
    assert recovered_store.reservation_exists(intent.intent_id)
    assert [event.next_state for event in recovered_store.events(intent.intent_id)] == [
        "VALIDATED",
        "AUTHORIZED",
        "RESERVED",
        "SUBMITTED",
        "EXECUTED",
        "CONFIRMED",
    ]


def test_execution_gateway_recovers_state_after_result_commit(tmp_path: Path) -> None:
    intent, mandate = _base("gateway-recover-result")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4a" * 32))
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        available_balance=Decimal("100"),
        observation_fresh=True,
    )

    class CountingAdapter:
        calls = 0

        def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
            self.calls += 1
            return fixture_execute(intent, idempotency_key)

    lifecycle_path = tmp_path / "recovery-lifecycle.sqlite3"
    first_adapter = CountingAdapter()
    first_store = LifecycleStore(lifecycle_path)
    first_gateway = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=first_store,
        adapter=first_adapter,
    )

    save_execution_record = first_store.save_execution_record

    def interrupt_after_result(record: ExecutionRecord, **kwargs):
        save_execution_record(record, **kwargs)
        raise RuntimeError("simulated process stop after result commit")

    first_store.save_execution_record = interrupt_after_result
    try:
        first_gateway.execute(intent, "gateway-recover-key")
    except RuntimeError as error:
        assert "simulated process stop" in str(error)
    else:
        raise AssertionError("simulated interruption did not occur")
    assert first_adapter.calls == 1

    second_adapter = CountingAdapter()
    recovered_store = LifecycleStore(lifecycle_path)
    recovered = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=recovered_store,
        adapter=second_adapter,
    ).execute(intent, "gateway-recover-key")

    assert recovered.state == "CONFIRMED"
    assert recovered.receipt is not None
    assert second_adapter.calls == 0
    assert [event.next_state for event in recovered_store.events(intent.intent_id)][-3:] == [
        "SUBMITTED",
        "EXECUTED",
        "CONFIRMED",
    ]


def test_execution_gateway_keeps_timeout_unknown_and_never_retries() -> None:
    intent, mandate = _base("gateway-timeout")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("7f" * 32))
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        available_balance=Decimal("25"),
        observation_fresh=True,
    )

    class TimedOutAdapter:
        calls = 0

        def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
            self.calls += 1
            raise TimeoutError("fixture timeout after submit")

    adapter = TimedOutAdapter()
    lifecycle = LifecycleStore()
    gateway = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=lifecycle,
        adapter=adapter,
    )

    first = gateway.execute(intent, "gateway-timeout-key")
    retry = gateway.execute(intent, "gateway-timeout-key")

    assert first.state == retry.state == "EXECUTION_UNKNOWN"
    assert first.decision.outcome == DecisionKind.ABSTAIN
    assert retry.decision.reason_codes == ("EXECUTION_OUTCOME_UNKNOWN",)
    assert adapter.calls == 1
    assert [event.next_state for event in lifecycle.events(intent.intent_id)][-2:] == [
        "SUBMITTED",
        "EXECUTION_UNKNOWN",
    ]
    assert lifecycle.reservation_exists(intent.intent_id)
    assert lifecycle.expire_reservations(NOW + timedelta(days=1)) == ()
    assert lifecycle.reservation_exists(intent.intent_id)
    lifecycle.resolve_unknown_execution(
        StateEvent(
            event_id=f"{intent.intent_id}:RECOVERED_EXECUTED",
            intent_id=intent.intent_id,
            correlation_id=intent.correlation_id,
            previous_state="EXECUTION_UNKNOWN",
            next_state="EXECUTED",
            occurred_at=NOW + timedelta(minutes=3),
            source="independent-settlement-observer:verified",
        ),
        "gateway-timeout-key",
    )
    assert lifecycle.events(intent.intent_id)[-1].next_state == "EXECUTED"
    assert lifecycle.reservation_exists(intent.intent_id)
    assert gateway.execute(intent, "gateway-timeout-key").state == "EXECUTION_UNKNOWN"
    assert adapter.calls == 1


def test_settlement_releases_reservation_only_with_settled_transition() -> None:
    intent, mandate = _base("gateway-settlement-release")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("6e" * 32))
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        available_balance=Decimal("100"),
        observation_fresh=True,
    )
    lifecycle = LifecycleStore()
    gateway = ExecutionGateway(snapshots=lambda: snapshot, clock=lambda: NOW, lifecycle=lifecycle)
    assert gateway.execute(intent, "settlement-release-key").state == "CONFIRMED"
    assert lifecycle.reservation_exists(intent.intent_id)

    pending = StateEvent(
        event_id=f"{intent.intent_id}:SETTLEMENT_PENDING",
        intent_id=intent.intent_id,
        correlation_id=intent.correlation_id,
        previous_state="CONFIRMED",
        next_state="SETTLEMENT_PENDING",
        occurred_at=NOW + timedelta(minutes=1),
        source="institutional-ledger-observer:verified",
    )
    lifecycle.append(pending)
    settled = StateEvent(
        event_id=f"{intent.intent_id}:SETTLED",
        intent_id=intent.intent_id,
        correlation_id=intent.correlation_id,
        previous_state="SETTLEMENT_PENDING",
        next_state="SETTLED",
        occurred_at=NOW + timedelta(minutes=2),
        source="institutional-ledger-observer:verified",
    )
    assert lifecycle.settle_and_release_reservation(settled, "settlement-release-key")
    assert not lifecycle.reservation_exists(intent.intent_id)
    assert lifecycle.events(intent.intent_id)[-1].next_state == "SETTLED"


def test_settlement_release_rejects_unverified_state_jump() -> None:
    store = LifecycleStore()
    invalid = StateEvent(
        event_id="premature-settlement",
        intent_id="premature-settlement-intent",
        previous_state="CONFIRMED",
        next_state="SETTLED",
        occurred_at=NOW,
        source="test-observer",
    )
    try:
        store.settle_and_release_reservation(invalid, "missing-key")
    except ValueError as error:
        assert "SETTLEMENT_PENDING -> SETTLED" in str(error)
    else:
        raise AssertionError("settlement release allowed a state jump")


def test_execution_gateway_atomically_claims_concurrent_submissions() -> None:
    intent, mandate = _base("gateway-race")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("8a" * 32))
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        available_balance=Decimal("100"),
        observation_fresh=True,
    )

    class CountingAdapter:
        calls = 0

        def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
            self.calls += 1
            return fixture_execute(intent, idempotency_key)

    adapter = CountingAdapter()
    gateway = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=LifecycleStore(),
        adapter=adapter,
    )
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(
                lambda _: gateway.execute(intent, "gateway-race-key"),
                range(2),
            )
        )

    assert adapter.calls == 1
    assert sum(result.state == "CONFIRMED" for result in results) == 1
    assert all(
        result.state == "CONFIRMED" or result.decision.outcome == DecisionKind.ABSTAIN
        for result in results
    )


def test_execution_gateway_abstains_on_receipt_bound_to_another_intent() -> None:
    intent, mandate = _base("gateway-bad-receipt")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("9b" * 32))
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        available_balance=Decimal("100"),
        observation_fresh=True,
    )

    class MisboundAdapter:
        def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
            return fixture_execute(intent, idempotency_key).model_copy(
                update={"intent_id": "unrelated-intent"}
            )

    gateway = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=LifecycleStore(),
        adapter=MisboundAdapter(),
    )
    result = gateway.execute(intent, "gateway-bad-receipt-key")

    assert result.state == "EXECUTION_UNKNOWN"
    assert result.decision.outcome == DecisionKind.ABSTAIN
    assert result.decision.reason_codes == ("EXECUTION_RECEIPT_BINDING_MISMATCH",)
    assert [event.next_state for event in gateway.lifecycle.events(intent.intent_id)][-1] == (
        "EXECUTION_UNKNOWN"
    )


def test_execution_gateway_rejects_confirmed_receipts_with_economic_substitution() -> None:
    for field, value in (
        ("beneficiary", "substituted-beneficiary"),
        ("asset", "SUBSTITUTED-ASSET"),
        ("amount", Decimal("24")),
    ):
        intent, mandate = _base(f"receipt-substitution-{field}")
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("3d" * 32))
        snapshot = OperationalSnapshot(
            mandate=mandate,
            mandate_signature=sign_mandate(mandate, key),
            trusted_public_key=key.public_key().public_bytes_raw(),
            available_balance=Decimal("100"),
            observation_fresh=True,
        )

        class SubstitutingAdapter:
            def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
                return fixture_execute(intent, idempotency_key).model_copy(update={field: value})

        gateway = ExecutionGateway(
            snapshots=lambda: snapshot,
            clock=lambda: NOW,
            lifecycle=LifecycleStore(),
            adapter=SubstitutingAdapter(),
        )
        result = gateway.execute(intent, f"receipt-substitution-key-{field}")
        assert result.state == "EXECUTION_UNKNOWN"
        assert result.decision.outcome == DecisionKind.ABSTAIN
        assert result.decision.reason_codes == ("EXECUTION_RECEIPT_BINDING_MISMATCH",)
        assert result.receipt is not None
        assert getattr(result.receipt, field) == value


def test_execution_gateway_retains_partial_receipt_as_unknown_without_retry() -> None:
    intent, mandate = _base("partial-adapter")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("3e" * 32))
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, key),
        trusted_public_key=key.public_key().public_bytes_raw(),
        available_balance=Decimal("100"),
        observation_fresh=True,
    )

    class PartialAdapter:
        calls = 0

        def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
            self.calls += 1
            receipt = fixture_execute(intent, idempotency_key)
            return ExecutionReceipt.model_validate(
                {
                    **receipt.model_dump(mode="json"),
                    "status": "PARTIAL",
                    "amount": str(intent.amount / 2),
                }
            )

    adapter = PartialAdapter()
    lifecycle = LifecycleStore()
    gateway = ExecutionGateway(
        snapshots=lambda: snapshot,
        clock=lambda: NOW,
        lifecycle=lifecycle,
        adapter=adapter,
    )
    result = gateway.execute(intent, "partial-adapter-key")
    retry = gateway.execute(intent, "partial-adapter-key")
    assert result.state == retry.state == "EXECUTION_UNKNOWN"
    assert result.receipt is not None
    assert result.receipt.status == "PARTIAL"
    assert result.receipt.amount == intent.amount / 2
    assert adapter.calls == 1
    assert lifecycle.reservation_exists(intent.intent_id)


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
