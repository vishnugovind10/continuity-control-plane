from __future__ import annotations

import json
from dataclasses import dataclass

import pytest

from continuity.adapters import HttpJsonOperationalSnapshotProvider
from continuity.engine import intent_digest, sign_mandate
from continuity.scenarios import _base


@dataclass(frozen=True)
class Identity:
    principal_id: str = "operator-7"
    tenant_id: str = "institution-4"


class FakeResponse:
    headers = {"Content-Type": "application/json; charset=utf-8"}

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
        self.timeout = None

    def open(self, request, timeout: float):
        self.request = request
        self.timeout = timeout
        return FakeResponse(self.payload)


def _response(intent, mandate, signing_key, *, tenant_id="institution-4") -> dict:
    return {
        "tenant_id": tenant_id,
        "principal_id": "operator-7",
        "intent_id": intent.intent_id,
        "intent_digest": intent_digest(intent),
        "snapshot": {
            "mandate": mandate.model_dump(mode="json"),
            "mandate_signature": sign_mandate(mandate, signing_key).model_dump(mode="json"),
            "trusted_public_key": signing_key.public_key().public_bytes_raw().hex(),
            "available_balance": "500",
            "observation_fresh": True,
        },
    }


def _provider(payload: dict) -> tuple[HttpJsonOperationalSnapshotProvider, FakeOpener]:
    trusted_key = bytes.fromhex(payload["snapshot"]["trusted_public_key"])
    provider = HttpJsonOperationalSnapshotProvider(
        "https://authority.example/snapshots", "synthetic-server-token", trusted_key
    )
    opener = FakeOpener(json.dumps(payload).encode())
    provider._opener = opener
    return provider, opener


def test_http_snapshot_provider_sends_authenticated_tenant_bound_request() -> None:
    intent, mandate = _base("snapshot-adapter")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4a" * 32))
    provider, opener = _provider(_response(intent, mandate, signing_key))

    snapshot = provider(Identity(), intent)

    assert snapshot.mandate == mandate
    assert snapshot.trusted_public_key == signing_key.public_key().public_bytes_raw()
    assert snapshot.available_balance == 500
    assert opener.request.get_header("Authorization") == "Bearer synthetic-server-token"
    assert opener.request.get_method() == "POST"
    sent = json.loads(opener.request.data)
    assert sent["tenant_id"] == "institution-4"
    assert sent["principal_id"] == "operator-7"
    assert sent["intent_digest"] == intent_digest(intent)


@pytest.mark.parametrize(
    ("field", "value"),
    (("tenant_id", "another-institution"), ("principal_id", "another-operator")),
)
def test_http_snapshot_provider_rejects_identity_binding_mismatch(field, value) -> None:
    intent, mandate = _base("snapshot-mismatch")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4b" * 32))
    response = _response(intent, mandate, signing_key)
    response[field] = value
    provider, _ = _provider(response)

    with pytest.raises(ValueError, match="binding"):
        provider(Identity(), intent)


def test_http_snapshot_provider_rejects_modified_intent_binding() -> None:
    intent, mandate = _base("snapshot-digest-mismatch")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4c" * 32))
    response = _response(intent, mandate, signing_key)
    response["intent_digest"] = "0" * 64
    provider, _ = _provider(response)

    with pytest.raises(ValueError, match="binding"):
        provider(Identity(), intent)


def test_http_snapshot_provider_rejects_unpinned_mandate_key() -> None:
    intent, mandate = _base("snapshot-key-mismatch")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    trusted_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4e" * 32))
    returned_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4f" * 32))
    response = _response(intent, mandate, returned_key)
    provider = HttpJsonOperationalSnapshotProvider(
        "https://authority.example/snapshots",
        "synthetic-server-token",
        trusted_key.public_key().public_bytes_raw(),
    )
    provider._opener = FakeOpener(json.dumps(response).encode())

    with pytest.raises(ValueError, match="pinned trust"):
        provider(Identity(), intent)


def test_http_snapshot_provider_does_not_trust_freshness_boolean_without_evidence() -> None:
    intent, mandate = _base("snapshot-boolean-freshness")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4f" * 32))
    response = _response(intent, mandate, signing_key)
    response["snapshot"]["observation_fresh"] = True
    response["snapshot"]["observations"] = []
    provider, _ = _provider(response)

    snapshot = provider(Identity(), intent)

    assert snapshot.observation_fresh is False
    assert snapshot.observations == ()


@pytest.mark.parametrize(
    "endpoint",
    ("http://authority.example/snapshot", "https://user:pass@authority.example/snapshot"),
)
def test_http_snapshot_provider_restricts_transport(endpoint) -> None:
    with pytest.raises(ValueError):
        HttpJsonOperationalSnapshotProvider(
            endpoint, "synthetic-server-token", bytes.fromhex("4d" * 32)
        )


def test_http_snapshot_provider_requires_pinned_mandate_key() -> None:
    with pytest.raises(ValueError, match="public key"):
        HttpJsonOperationalSnapshotProvider(
            "https://authority.example/snapshots", "synthetic-server-token", b"short"
        )
