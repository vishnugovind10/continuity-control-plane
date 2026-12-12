from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from continuity.adapters import (
    HttpJsonRecoveryEvidenceReader,
    SignedRecoveryEvidenceVerifier,
    sign_recovery_evidence_statement,
)
from continuity.models import (
    RecoveryEvidenceStatement,
    RecoveryKind,
    RecoveryRequest,
)
from continuity.scenarios import NOW

PRIVATE_KEYS = {
    "source-a": bytes.fromhex("a1" * 32),
    "source-b": bytes.fromhex("b2" * 32),
}
TENANT_ID = "institution-a"
EVIDENCE_REFS = ("provider-record-1", "ledger-record-1")


class FakeResponse:
    def __init__(self, payload: bytes, content_type: str = "application/json") -> None:
        self.headers = {"Content-Type": content_type}
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, limit: int) -> bytes:
        return self.payload[:limit]


class FakeOpener:
    def __init__(self, payload: bytes, content_type: str = "application/json") -> None:
        self.response = FakeResponse(payload, content_type)
        self.request = None
        self.timeout = None

    def open(self, request, timeout: float):
        self.request = request
        self.timeout = timeout
        return self.response


def _statements():
    return tuple(
        sign_recovery_evidence_statement(
            RecoveryEvidenceStatement(
                statement_id=f"statement-{source_id}-{index}",
                source_id=source_id,
                intent_id="intent-1",
                outcome="EXECUTED",
                evidence_ref=reference,
                observed_at=NOW,
            ),
            PRIVATE_KEYS[source_id],
        )
        for index, reference in enumerate(EVIDENCE_REFS)
        for source_id in PRIVATE_KEYS
    )


def _reader(payload: dict, *, max_response_bytes: int = 262_144):
    reader = HttpJsonRecoveryEvidenceReader(
        "https://evidence.example/v1/recovery-statements",
        "synthetic-evidence-token",
        max_response_bytes=max_response_bytes,
    )
    opener = FakeOpener(json.dumps(payload).encode())
    reader._opener = opener
    return reader, opener


def _payload(*, tenant_id=TENANT_ID, evidence_refs=EVIDENCE_REFS):
    return {
        "tenant_id": tenant_id,
        "evidence_refs": list(evidence_refs),
        "statements": [item.model_dump(mode="json") for item in _statements()],
    }


def test_http_recovery_reader_sends_authenticated_tenant_bound_request() -> None:
    reader, opener = _reader(_payload())

    statements = reader.read(TENANT_ID, EVIDENCE_REFS)

    assert statements == _statements()
    assert opener.request.get_header("Authorization") == "Bearer synthetic-evidence-token"
    assert opener.request.get_method() == "POST"
    assert opener.timeout == 5.0
    assert json.loads(opener.request.data) == {
        "tenant_id": TENANT_ID,
        "evidence_refs": list(EVIDENCE_REFS),
    }


def test_http_reader_statements_pass_the_signed_verifier() -> None:
    reader, _ = _reader(_payload())
    source_keys = {
        source_id: Ed25519PrivateKey.from_private_bytes(private_key)
        .public_key()
        .public_bytes_raw()
        for source_id, private_key in PRIVATE_KEYS.items()
    }
    verifier = SignedRecoveryEvidenceVerifier(
        reader,
        {TENANT_ID: source_keys},
        clock=lambda: NOW,
        minimum_sources=2,
    )
    request = RecoveryRequest(
        request_id="request-1",
        intent_id="intent-1",
        kind=RecoveryKind.EXECUTION_RESOLUTION,
        event_id="event-1",
        expected_previous_state="EXECUTION_UNKNOWN",
        outcome="EXECUTED",
        occurred_at=NOW,
        evidence_refs=EVIDENCE_REFS,
        idempotency_key="idempotency-1",
        correlation_id="correlation-1",
        requested_by="maker-1",
        requested_at=NOW,
    )

    result = verifier(SimpleNamespace(tenant_id=TENANT_ID), request)

    assert result.verified
    assert result.evidence_refs == EVIDENCE_REFS
    assert set(result.source_ids) == set(PRIVATE_KEYS)


@pytest.mark.parametrize(
    "payload",
    (
        _payload(tenant_id="another-institution"),
        _payload(evidence_refs=("different-reference",)),
    ),
)
def test_http_recovery_reader_rejects_tenant_or_reference_mismatch(payload) -> None:
    reader, _ = _reader(payload)

    with pytest.raises(ValueError, match="binding"):
        reader.read(TENANT_ID, EVIDENCE_REFS)


def test_http_recovery_reader_rejects_oversized_or_non_json_response() -> None:
    oversized, _ = _reader(_payload(), max_response_bytes=12)
    with pytest.raises(ValueError, match="size limit"):
        oversized.read(TENANT_ID, EVIDENCE_REFS)

    non_json, opener = _reader(_payload())
    opener.response.headers["Content-Type"] = "text/plain"
    with pytest.raises(ValueError, match="must be JSON"):
        non_json.read(TENANT_ID, EVIDENCE_REFS)


@pytest.mark.parametrize(
    "endpoint",
    (
        "http://evidence.example/statements",
        "https://user:pass@evidence.example/statements",
        "https://evidence.example/statements?token=secret",
    ),
)
def test_http_recovery_reader_restricts_endpoint(endpoint) -> None:
    with pytest.raises(ValueError):
        HttpJsonRecoveryEvidenceReader(endpoint, "synthetic-token")


def test_http_recovery_reader_allows_loopback_http_for_local_development() -> None:
    reader = HttpJsonRecoveryEvidenceReader("http://127.0.0.1:8080/statements", "token")
    assert reader.endpoint == "http://127.0.0.1:8080/statements"


def test_recovery_verifier_rejects_aliased_source_public_keys() -> None:
    from continuity.adapters import SignedRecoveryEvidenceVerifier

    public_key = Ed25519PrivateKey.from_private_bytes(PRIVATE_KEYS["source-a"])
    key_bytes = public_key.public_key().public_bytes_raw()
    with pytest.raises(ValueError, match="distinct public key"):
        SignedRecoveryEvidenceVerifier(
            reader=object(),
            trusted_source_keys={"source-a": key_bytes, "source-b": key_bytes},
        )
