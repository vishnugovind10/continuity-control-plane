from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from continuity.adapters import (
    SignedRecoveryEvidenceVerifier,
    sign_recovery_evidence_statement,
    verify_recovery_evidence_verification,
)
from continuity.models import (
    RecoveryEvidenceStatement,
    RecoveryKind,
    RecoveryRequest,
    SignedRecoveryEvidenceStatement,
)
from continuity.scenarios import NOW

PRIVATE_KEYS = {
    "source-a": bytes.fromhex("a1" * 32),
    "source-b": bytes.fromhex("b2" * 32),
}


def _public_keys():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return {
        source_id: Ed25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()
        for source_id, private in PRIVATE_KEYS.items()
    }


def _request() -> RecoveryRequest:
    return RecoveryRequest(
        request_id="recovery-request",
        intent_id="intent-1",
        kind=RecoveryKind.EXECUTION_RESOLUTION,
        event_id="recovery-event",
        expected_previous_state="EXECUTION_UNKNOWN",
        outcome="EXECUTED",
        occurred_at=NOW,
        evidence_refs=("provider-record-1", "ledger-record-1"),
        idempotency_key="idempotency-1",
        correlation_id="correlation-1",
        requested_by="maker-1",
        requested_at=NOW,
    )


def _signed_statements(*, observed_at=NOW, intent_id="intent-1"):
    return tuple(
        sign_recovery_evidence_statement(
            RecoveryEvidenceStatement(
                statement_id=f"statement-{source_id}-{index}",
                source_id=source_id,
                intent_id=intent_id,
                outcome="EXECUTED",
                evidence_ref=reference,
                observed_at=observed_at,
            ),
            PRIVATE_KEYS[source_id],
        )
        for index, reference in enumerate(("provider-record-1", "ledger-record-1"))
        for source_id in PRIVATE_KEYS
    )


class StaticReader:
    def __init__(self, statements):
        self.statements = tuple(statements)
        self.calls = []

    def read(self, tenant_id, evidence_refs):
        self.calls.append((tenant_id, evidence_refs))
        return self.statements


def test_signed_verifier_checks_all_references_and_distinct_source_quorum() -> None:
    reader = StaticReader(_signed_statements())
    verifier = SignedRecoveryEvidenceVerifier(
        reader, _public_keys(), clock=lambda: NOW, minimum_sources=2
    )
    request = _request()

    result = verifier(SimpleNamespace(tenant_id="tenant-a"), request)

    assert result.verified is True
    assert result.evidence_refs == request.evidence_refs
    assert result.source_ids == ("source-a", "source-b")
    assert len(result.attestations) == 4
    assert reader.calls == [("tenant-a", request.evidence_refs)]
    assert verify_recovery_evidence_verification(
        result, request, _public_keys(), now=NOW, minimum_sources=2
    ) == (True, ())


def test_tenant_scoped_trust_keys_are_not_shared_between_tenants() -> None:
    verifier = SignedRecoveryEvidenceVerifier(
        StaticReader(_signed_statements()),
        {"tenant-b": _public_keys()},
        clock=lambda: NOW,
        minimum_sources=2,
    )

    result = verifier(SimpleNamespace(tenant_id="tenant-a"), _request())

    assert result.verified is False
    assert "RECOVERY_EVIDENCE_UNTRUSTED_SOURCE" in result.reason_codes


@pytest.mark.parametrize(
    ("statements", "trusted_keys", "expected_reason"),
    [
        (
            _signed_statements(observed_at=NOW - timedelta(minutes=2)),
            _public_keys(),
            "RECOVERY_EVIDENCE_STALE_OR_FUTURE",
        ),
        (
            _signed_statements(intent_id="different-intent"),
            _public_keys(),
            "RECOVERY_EVIDENCE_BINDING_MISMATCH",
        ),
        (
            tuple(_signed_statements()[:2]),
            _public_keys(),
            "RECOVERY_EVIDENCE_REFERENCE_QUORUM_NOT_MET",
        ),
        (
            _signed_statements(),
            {"source-a": _public_keys()["source-a"]},
            "RECOVERY_EVIDENCE_UNTRUSTED_SOURCE",
        ),
    ],
)
def test_signed_verifier_abstains_on_untrusted_stale_mismatched_or_insufficient_evidence(
    statements: tuple[SignedRecoveryEvidenceStatement, ...],
    trusted_keys: dict[str, bytes],
    expected_reason: str,
) -> None:
    verifier = SignedRecoveryEvidenceVerifier(
        StaticReader(statements), trusted_keys, clock=lambda: NOW, minimum_sources=2
    )

    result = verifier(SimpleNamespace(tenant_id="tenant-a"), _request())

    assert result.verified is False
    assert expected_reason in result.reason_codes
    assert verify_recovery_evidence_verification(
        result, _request(), trusted_keys, now=NOW, minimum_sources=2
    )[0] is False


def test_offline_verification_rejects_a_tampered_source_signature() -> None:
    request = _request()
    signed = list(_signed_statements())
    signed[0] = signed[0].model_copy(update={"signature": "0" * 128})
    reader = StaticReader(signed)
    result = SignedRecoveryEvidenceVerifier(
        reader, _public_keys(), clock=lambda: NOW, minimum_sources=2
    )(SimpleNamespace(tenant_id="tenant-a"), request)

    valid, reasons = verify_recovery_evidence_verification(
        result, request, _public_keys(), now=NOW, minimum_sources=2
    )

    assert result.verified is False
    assert valid is False
    assert "RECOVERY_EVIDENCE_SIGNATURE_INVALID" in reasons


def test_cli_independently_verifies_saved_recovery_evidence(tmp_path) -> None:
    import json

    from continuity.cli import app

    now = datetime.now(UTC)
    request = _request().model_copy(update={"occurred_at": now, "requested_at": now})
    verification = SignedRecoveryEvidenceVerifier(
        StaticReader(_signed_statements(observed_at=now)),
        _public_keys(),
        clock=lambda: now,
        minimum_sources=2,
    )(SimpleNamespace(tenant_id="tenant-a"), request)
    verification_path = tmp_path / "verification.json"
    request_path = tmp_path / "request.json"
    keys_path = tmp_path / "trusted-source-keys.json"
    verification_path.write_text(verification.model_dump_json(), encoding="utf-8")
    request_path.write_text(request.model_dump_json(), encoding="utf-8")
    keys_path.write_text(
        json.dumps({key: value.hex() for key, value in _public_keys().items()}),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        [
            "verify-recovery-evidence",
            str(verification_path),
            str(request_path),
            "--trusted-source-keys",
            str(keys_path),
        ],
    )

    assert result.exit_code == 0
    assert json.loads(result.stdout) == {"valid": True, "reason_codes": []}
