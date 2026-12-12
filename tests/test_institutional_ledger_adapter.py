from __future__ import annotations

import json
from dataclasses import dataclass

import pytest

from continuity.adapters import HttpJsonInstitutionalLedgerReader
from continuity.engine import intent_digest
from continuity.models import InstitutionalLedgerEntry, Intent
from continuity.scenarios import _base


@dataclass(frozen=True)
class Identity:
    principal_id: str = "ledger-operator"
    tenant_id: str = "ledger-tenant"


class FakeResponse:
    headers = {"Content-Type": "application/json"}

    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, limit: int) -> bytes:
        return self.payload[:limit]


class FakeOpener:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.request = None

    def open(self, request, timeout: float):
        self.request = request
        return FakeResponse(self.payload)


def _entry(intent: Intent) -> InstitutionalLedgerEntry:
    return InstitutionalLedgerEntry(
        ledger_entry_id="ledger-entry-001",
        source="institutional-ledger",
        intent_id=intent.intent_id,
        status="SETTLED",
        beneficiary=intent.beneficiary,
        asset=intent.asset,
        amount=intent.amount,
        observed_at=intent.created_at,
    )


def _payload(intent: Intent, entry: InstitutionalLedgerEntry | None) -> dict:
    return {
        "tenant_id": "ledger-tenant",
        "principal_id": "ledger-operator",
        "intent_id": intent.intent_id,
        "intent_digest": intent_digest(intent),
        "entry": entry.model_dump(mode="json") if entry else None,
    }


def _reader(payload: dict) -> tuple[HttpJsonInstitutionalLedgerReader, FakeOpener]:
    reader = HttpJsonInstitutionalLedgerReader(
        "https://ledger.example/v1/continuity/entry", "synthetic-ledger-token"
    )
    opener = FakeOpener(json.dumps(payload).encode())
    reader._opener = opener
    return reader, opener


def test_http_ledger_reader_sends_tenant_bound_request_and_parses_entry() -> None:
    intent, _ = _base("ledger-reader")
    entry = _entry(intent)
    reader, opener = _reader(_payload(intent, entry))

    result = reader.get_entry(Identity(), intent)

    assert result == entry
    assert opener.request.get_header("Authorization") == "Bearer synthetic-ledger-token"
    assert opener.request.get_method() == "POST"
    body = json.loads(opener.request.data)
    assert body == {
        "tenant_id": "ledger-tenant",
        "principal_id": "ledger-operator",
        "intent_id": intent.intent_id,
        "intent_digest": intent_digest(intent),
    }


@pytest.mark.parametrize(
    ("field", "value"),
    (("tenant_id", "other-tenant"), ("principal_id", "other-principal")),
)
def test_http_ledger_reader_rejects_identity_binding_mismatch(field, value) -> None:
    intent, _ = _base("ledger-binding")
    payload = _payload(intent, _entry(intent))
    payload[field] = value
    reader, _ = _reader(payload)

    with pytest.raises(ValueError, match="binding"):
        reader.get_entry(Identity(), intent)


def test_http_ledger_reader_rejects_mismatched_intent_digest() -> None:
    intent, _ = _base("ledger-digest")
    payload = _payload(intent, _entry(intent))
    payload["intent_digest"] = "0" * 64
    reader, _ = _reader(payload)

    with pytest.raises(ValueError, match="binding"):
        reader.get_entry(Identity(), intent)


def test_http_ledger_reader_rejects_entry_for_another_intent() -> None:
    intent, _ = _base("ledger-entry-binding")
    entry = _entry(intent).model_copy(update={"intent_id": "other-intent"})
    reader, _ = _reader(_payload(intent, entry))

    with pytest.raises(ValueError, match="different intent"):
        reader.get_entry(Identity(), intent)


def test_http_ledger_reader_supports_missing_entries() -> None:
    intent, _ = _base("ledger-missing")
    reader, _ = _reader(_payload(intent, None))

    assert reader.get_entry(Identity(), intent) is None


@pytest.mark.parametrize(
    "endpoint",
    ("http://ledger.example/entry", "https://user:pass@ledger.example/entry"),
)
def test_http_ledger_reader_restricts_transport(endpoint) -> None:
    with pytest.raises(ValueError):
        HttpJsonInstitutionalLedgerReader(endpoint, "synthetic-ledger-token")
