from __future__ import annotations

import pytest

from continuity.adapters import ExecutionNotAccepted, SafeFailoverExecutionAdapter
from continuity.engine import fixture_execute
from continuity.models import ExecutionReceipt, Intent
from continuity.scenarios import _base, run_scenario


class FakeAdapter:
    def __init__(self, result: ExecutionReceipt | Exception) -> None:
        self.result = result
        self.calls: list[tuple[str, str]] = []

    def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
        self.calls.append((intent.intent_id, idempotency_key))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_failover_uses_same_key_after_proven_non_acceptance() -> None:
    intent, _ = _base("safe-failover")
    key = "safe-failover-key"
    primary = FakeAdapter(ExecutionNotAccepted("provider rejected before creating execution"))
    secondary = FakeAdapter(fixture_execute(intent, key))

    receipt = SafeFailoverExecutionAdapter((primary, secondary)).execute(intent, key)

    assert receipt.idempotency_key == key
    assert len(primary.calls) == len(secondary.calls) == 1
    assert primary.calls[0] == secondary.calls[0] == (intent.intent_id, key)


def test_failover_stops_after_ambiguous_primary_error() -> None:
    intent, _ = _base("ambiguous-failover")
    primary = FakeAdapter(TimeoutError("response timed out after dispatch"))
    secondary = FakeAdapter(fixture_execute(intent, "ambiguous-failover-key"))

    with pytest.raises(TimeoutError):
        SafeFailoverExecutionAdapter((primary, secondary)).execute(
            intent, "ambiguous-failover-key"
        )

    assert len(primary.calls) == 1
    assert secondary.calls == []


def test_failover_reports_last_proven_rejection_when_all_providers_reject() -> None:
    intent, _ = _base("all-failover-rejected")
    primary_error = ExecutionNotAccepted("primary did not accept")
    secondary_error = ExecutionNotAccepted("secondary did not accept")
    primary = FakeAdapter(primary_error)
    secondary = FakeAdapter(secondary_error)

    with pytest.raises(ExecutionNotAccepted, match="secondary did not accept"):
        SafeFailoverExecutionAdapter((primary, secondary)).execute(
            intent, "all-failover-rejected-key"
        )


def test_failover_requires_multiple_adapters() -> None:
    with pytest.raises(ValueError, match="at least two"):
        SafeFailoverExecutionAdapter((FakeAdapter(ExecutionNotAccepted("rejected")),))


def test_infrastructure_failure_scenario_covers_safe_and_ambiguous_failover() -> None:
    result, _ = run_scenario("infrastructure-failure")

    checks = result["adversarial_checks"]
    assert checks["proven_non_acceptance"] == {
        "primary_calls": 1,
        "alternative_calls": 1,
        "alternative_receipt_status": "CONFIRMED",
        "idempotency_key_reused": True,
    }
    assert checks["ambiguous_timeout"] == {
        "primary_calls": 1,
        "alternative_calls": 0,
        "stopped_without_retry": True,
    }
