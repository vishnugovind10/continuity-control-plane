"""Reproducible synthetic scenarios and signed evidence output."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from continuity.adapters import ExecutionNotAccepted, SafeFailoverExecutionAdapter
from continuity.engine import (
    create_evidence,
    delegate_mandate,
    evaluate,
    fixture_execute,
    reconcile_ledger,
    verify_evidence,
)
from continuity.models import (
    DecisionKind,
    ExecutionStatus,
    InstitutionalLedgerEntry,
    Intent,
    Mandate,
    Observation,
)

NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
SCENARIOS = (
    "institutional-asset-transfer",
    "agentic-payment",
    "settlement-divergence",
    "beneficiary-substitution",
    "pqc-downgrade",
    "infrastructure-failure",
    "resource-action-authority",
    "partial-settlement",
)


def _base(name: str = "demo") -> tuple[Intent, Mandate]:
    intent = Intent(
        intent_id=f"intent-{name}",
        intent_type="asset_transfer",
        initiator="agent-1",
        beneficiary="beneficiary-1",
        resource_id="wallet-1",
        action="transfer",
        asset="TOK",
        amount=Decimal("25"),
        unit="TOK",
        domain="fixture-network",
        created_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        correlation_id=f"corr-{name}",
    )
    mandate = Mandate(
        mandate_id="mandate-demo",
        subject="agent-1",
        resources=frozenset({"wallet-1"}),
        actions=frozenset({"transfer"}),
        assets=frozenset({"TOK"}),
        counterparties=frozenset({"beneficiary-1"}),
        max_transaction=Decimal("50"),
        max_exposure=Decimal("100"),
        valid_from=NOW - timedelta(days=1),
        valid_until=NOW + timedelta(days=1),
        delegation_depth=2,
    )
    return intent, mandate


def run_scenario(name: str) -> tuple[dict[str, object], object]:
    if name not in SCENARIOS:
        raise ValueError(f"unknown scenario: {name}")
    intent, mandate = _base(name)
    options: dict[str, object] = {}
    if name == "agentic-payment":
        permitted = evaluate(intent, mandate, now=NOW, observation_fresh=True)
        intent = intent.model_copy(
            update={
                "intent_type": "payment",
                "amount": Decimal("25"),
                "initiator": "agent-c",
            }
        )
        mandate = mandate.model_copy(update={"subject": "agent-c"})
        options.update(current_exposure=Decimal("50"), institutional_limit=Decimal("60"))
    elif name == "pqc-downgrade":
        options.update(require_hybrid=True, crypto_negotiated="CLASSICAL")
    elif name == "resource-action-authority":
        mandate = mandate.model_copy(update={"actions": frozenset({"read"})})
    decision = evaluate(
        intent,
        mandate,
        now=NOW,
        observation_fresh=name != "infrastructure-failure",
        **options,
    )
    receipt = None
    observation = Observation(
        observation_id=f"obs-{name}",
        source="fixture-observer",
        subject="fixture-network",
        status="FINALIZED",
        observed_at=NOW,
        fresh=name != "infrastructure-failure",
        provenance="independent-fixture-source",
    )
    ledger_beneficiary = intent.beneficiary
    if name in {"settlement-divergence", "beneficiary-substitution"}:
        receipt = fixture_execute(intent, name)
        if name == "settlement-divergence":
            ledger_beneficiary = "unexpected-beneficiary"
        else:
            receipt = fixture_execute(intent, name, beneficiary="substituted-beneficiary")
    elif name == "institutional-asset-transfer":
        receipt = fixture_execute(intent, name)
    elif name == "partial-settlement":
        receipt = fixture_execute(intent, name).model_copy(
            update={"status": ExecutionStatus.PARTIAL, "amount": intent.amount / 2}
        )
        decision = decision.model_copy(
            update={
                "outcome": DecisionKind.ABSTAIN,
                "reason_codes": ("EXECUTION_OUTCOME_UNKNOWN",),
            }
        )
    elif name == "infrastructure-failure":
        decision = decision.model_copy(
            update={
                "outcome": DecisionKind.ABSTAIN,
                "reason_codes": ("EXECUTION_STATUS_UNKNOWN", "PROVIDER_DEGRADED"),
            }
        )
        observation = observation.model_copy(update={"status": "DEGRADED", "fresh": False})
    ledger_entry = (
        InstitutionalLedgerEntry(
            ledger_entry_id=f"ledger-{name}",
            source="independent-institutional-ledger",
            intent_id=intent.intent_id,
            status="PARTIAL" if name == "partial-settlement" else "SETTLED",
            beneficiary=ledger_beneficiary,
            asset=intent.asset,
            amount=(
                Decimal("24")
                if name == "settlement-divergence"
                else intent.amount / 2
                if name == "partial-settlement"
                else intent.amount
            ),
            observed_at=NOW,
        )
        if receipt
        else None
    )
    reconciliation = (
        reconcile_ledger(
            intent,
            receipt,
            ledger_entry,
            observations=(observation,),
            now=NOW,
        )
        if receipt
        else None
    )
    # Fixed test key: public scenarios are reproducible; never use this key for real assets.
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("1f" * 32))
    bundle = create_evidence(
        intent,
        mandate,
        decision,
        key,
        execution=receipt,
        observations=(observation,),
        reconciliation=reconciliation,
        ledger_entry=ledger_entry,
        ledger_beneficiary=ledger_beneficiary if receipt else None,
        ledger_amount=(
            Decimal("24")
            if name == "settlement-divergence"
            else intent.amount / 2
            if name == "partial-settlement"
            else intent.amount
        )
        if receipt
        else None,
    )
    valid, verifier_result = verify_evidence(bundle)
    result = {
        "scenario": name,
        "intent_id": intent.intent_id,
        "decision": decision.outcome.value,
        "reason_codes": list(decision.reason_codes),
        "execution_status": receipt.status if receipt else "NOT_SUBMITTED",
        "network_finality": receipt.network_finality if receipt else False,
        "reconciliation_status": reconciliation.status if reconciliation else "NOT_STARTED",
        "institutional_settlement": reconciliation.institutional_settlement
        if reconciliation
        else False,
        "assurance_outcome": (
            "GO"
            if reconciliation and reconciliation.status == "MATCHED"
            else "ABSTAIN"
            if reconciliation and reconciliation.status != "MATCHED"
            else decision.outcome.value
        ),
        "assurance_reason_codes": list(
            reconciliation.reason_codes
            if reconciliation and reconciliation.status != "MATCHED"
            else decision.reason_codes
        ),
        "evidence_integrity": verifier_result if valid else "INVALID",
        "evidence_bundle": bundle.model_dump(mode="json"),
    }
    if name == "agentic-payment":
        agent_exposures = (Decimal("0"), Decimal("25"), Decimal("50"))
        agent_payments = []
        for agent, exposure in zip(("agent-a", "agent-b", "agent-c"), agent_exposures, strict=True):
            agent_intent = intent.model_copy(update={"initiator": agent})
            agent_mandate = mandate.model_copy(update={"subject": agent})
            agent_decision = evaluate(
                agent_intent,
                agent_mandate,
                now=NOW,
                current_exposure=exposure,
                institutional_limit=Decimal("60"),
                observation_fresh=True,
            )
            agent_payments.append(
                {
                    "agent": agent,
                    "amount": str(agent_intent.amount),
                    "exposure_before": str(exposure),
                    "decision": agent_decision.outcome.value,
                    "reason_codes": list(agent_decision.reason_codes),
                }
            )
        above_limit = evaluate(
            intent.model_copy(update={"amount": Decimal("60")}),
            mandate,
            now=NOW,
            observation_fresh=True,
        )
        wrong_payee = evaluate(
            intent.model_copy(update={"beneficiary": "unlisted-payee"}),
            mandate,
            now=NOW,
            observation_fresh=True,
        )
        revoked = evaluate(
            intent,
            mandate.model_copy(update={"revoked": True}),
            now=NOW,
            observation_fresh=True,
        )
        try:
            delegate_mandate(
                mandate,
                mandate_id="mandate-escalation",
                subject="agent-child",
                resources=mandate.resources,
                actions=frozenset({"mint"}),
                assets=mandate.assets,
                counterparties=mandate.counterparties,
                max_transaction=Decimal("1"),
                max_exposure=Decimal("1"),
                valid_from=mandate.valid_from,
                valid_until=mandate.valid_until,
            )
            escalation = "UNEXPECTEDLY_ALLOWED"
        except ValueError as error:
            escalation = str(error)
        result["adversarial_checks"] = {
            "permitted_payment": permitted.outcome.value,
            "multi_agent_aggregate_exposure": {
                "institutional_limit": "60",
                "agent_payments": agent_payments,
                "rejected_agent": "agent-c",
                "reason_codes": list(decision.reason_codes),
            },
            "above_mandate_limit": list(above_limit.reason_codes),
            "unapproved_counterparty": list(wrong_payee.reason_codes),
            "revoked_before_execution": list(revoked.reason_codes),
            "delegation_escalation": escalation,
        }
    elif name == "infrastructure-failure":
        idempotency_key = f"{intent.intent_id}:provider-failover"

        class ScenarioAdapter:
            def __init__(self, outcome: str) -> None:
                self.outcome = outcome
                self.calls = 0

            def execute(self, candidate: Intent, key: str):
                self.calls += 1
                if self.outcome == "not_accepted":
                    raise ExecutionNotAccepted("fixture proves request was not accepted")
                if self.outcome == "unknown":
                    raise TimeoutError("fixture outcome is ambiguous after dispatch")
                return fixture_execute(candidate, key)

        rejected_primary = ScenarioAdapter("not_accepted")
        healthy_alternative = ScenarioAdapter("success")
        alternative_receipt = SafeFailoverExecutionAdapter(
            (rejected_primary, healthy_alternative)
        ).execute(intent, idempotency_key)

        ambiguous_primary = ScenarioAdapter("unknown")
        untouched_alternative = ScenarioAdapter("success")
        try:
            SafeFailoverExecutionAdapter(
                (ambiguous_primary, untouched_alternative)
            ).execute(intent, idempotency_key)
        except TimeoutError:
            ambiguous_stopped = True
        else:
            ambiguous_stopped = False

        result["adversarial_checks"] = {
            "proven_non_acceptance": {
                "primary_calls": rejected_primary.calls,
                "alternative_calls": healthy_alternative.calls,
                "alternative_receipt_status": alternative_receipt.status,
                "idempotency_key_reused": alternative_receipt.idempotency_key
                == idempotency_key,
            },
            "ambiguous_timeout": {
                "primary_calls": ambiguous_primary.calls,
                "alternative_calls": untouched_alternative.calls,
                "stopped_without_retry": ambiguous_stopped
                and untouched_alternative.calls == 0,
            },
        }
    return result, bundle


def run_all(output_dir: Path) -> list[dict[str, object]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for name in SCENARIOS:
        result, _ = run_scenario(name)
        path = output_dir / f"{name}.json"
        import json

        path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        results.append({key: value for key, value in result.items() if key != "evidence_bundle"})
    return results
