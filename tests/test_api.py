import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from continuity.api import ApiCredential, _create_service, create_app
from continuity.engine import sign_mandate
from continuity.models import InstitutionalLedgerEntry, Observation
from continuity.scenarios import NOW, _base

FULL_SCOPES = frozenset(
    {
        "evaluate",
        "execute",
        "observe",
        "inspect",
        "reconcile",
        "evidence:read",
        "evidence:verify",
        "crypto:assess",
        "crypto:read",
        "crypto:write",
    }
)
FULL_TOKEN = "local-reference-token-with-more-than-32-characters"


def _app(tmp_path, *, credentials=None):
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    configured = credentials or {"local-operator": ApiCredential(FULL_TOKEN, FULL_SCOPES)}
    app = create_app(
        credentials=configured,
        trusted_public_key=key.public_key().public_bytes_raw(),
        database_path=tmp_path / "api.sqlite3",
        clock=lambda: NOW,
    )
    return app, key


def _authorization(token: str = FULL_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_unconfigured_api_fails_closed(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("CONTINUITY_API_TOKENS", raising=False)
    monkeypatch.delenv("CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY", raising=False)
    app = create_app()
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        response = client.get("/v1/scenarios", headers=_authorization())
        assert response.status_code == 503


def test_api_rejects_ambiguous_or_empty_credentials(tmp_path) -> None:
    key = bytes.fromhex("5c" * 32)
    with pytest.raises(ValueError, match="unique"):
        _create_service(
            {
                "one": ApiCredential(FULL_TOKEN, frozenset({"inspect"})),
                "two": ApiCredential(FULL_TOKEN, frozenset({"evaluate"})),
            },
            key,
            tmp_path / "api.sqlite3",
            clock=lambda: NOW,
        )
    with pytest.raises(ValueError, match="at least one scope"):
        _create_service(
            {"empty": ApiCredential(FULL_TOKEN, frozenset())},
            key,
            tmp_path / "api.sqlite3",
            clock=lambda: NOW,
        )


def test_api_requires_a_valid_bearer_token_and_endpoint_scope(tmp_path) -> None:
    credentials = {
        "read-only": ApiCredential(
            "read-only-token-with-more-than-32-characters", frozenset({"inspect"})
        )
    }
    app, _ = _app(tmp_path, credentials=credentials)
    with TestClient(app) as client:
        assert client.get("/v1/decisions/missing").status_code == 401
        assert client.get("/v1/scenarios", headers=_authorization("x" * 40)).status_code == 401
        read_token = credentials["read-only"].token
        assert (
            client.get("/v1/decisions/missing", headers=_authorization(read_token)).status_code
            == 404
        )
        intent, mandate = _base("api-scope")
        response = client.post(
            "/v1/intents/evaluate",
            json={
                "intent": intent.model_dump(mode="json"),
                "mandate": mandate.model_dump(mode="json"),
            },
            headers=_authorization(credentials["read-only"].token),
        )
        assert response.status_code == 403


def test_authenticated_api_evaluates_executes_observes_reconciles_and_verifies(tmp_path) -> None:
    app, key = _app(tmp_path)
    intent, mandate = _base("api-flow")
    mandate_signature = sign_mandate(mandate, key)
    request = {
        "intent": intent.model_dump(mode="json"),
        "mandate": mandate.model_dump(mode="json"),
        "mandate_signature": mandate_signature.model_dump(mode="json"),
        "available_balance": "100",
    }
    headers = _authorization()
    with TestClient(app) as client:
        stale = client.post("/v1/intents/evaluate", json=request, headers=headers)
        assert stale.status_code == 200
        assert stale.json()["outcome"] == "ABSTAIN"

        observation = Observation(
            observation_id="api-observation",
            source="fixture-observer",
            subject=intent.resource_id,
            status="HEALTHY",
            observed_at=NOW,
            provenance="authenticated local operator submission",
        )
        submitted = client.post(
            "/v1/observations", json=observation.model_dump(mode="json"), headers=headers
        )
        assert submitted.status_code == 200 and submitted.json()["accepted"] is True
        replay = client.post(
            "/v1/observations", json=observation.model_dump(mode="json"), headers=headers
        )
        assert replay.status_code == 200 and replay.json()["accepted"] is False
        conflict = client.post(
            "/v1/observations",
            json=observation.model_copy(update={"status": "DEGRADED"}).model_dump(mode="json"),
            headers=headers,
        )
        assert conflict.status_code == 409

        evaluated = client.post("/v1/intents/evaluate", json=request, headers=headers)
        assert evaluated.status_code == 200
        assert evaluated.json()["outcome"] == "GO"
        inspected_decision = client.get(
            f"/v1/decisions/{intent.intent_id}", headers=headers
        )
        assert inspected_decision.json()["decision_id"] == evaluated.json()["decision_id"]

        execution_request = {**request, "idempotency_key": "api-flow-key"}
        executed = client.post(
            "/v1/intents/execute", json=execution_request, headers=headers
        )
        assert executed.status_code == 200
        assert executed.json()["state"] == "CONFIRMED"
        duplicate = client.post(
            "/v1/intents/execute", json=execution_request, headers=headers
        )
        assert duplicate.json() == executed.json()
        state = client.get(f"/v1/intents/{intent.intent_id}/state", headers=headers)
        assert state.status_code == 200
        assert [event["next_state"] for event in state.json()["events"]] == [
            "VALIDATED",
            "AUTHORIZED",
            "RESERVED",
            "SUBMITTED",
            "EXECUTED",
            "CONFIRMED",
        ]

        ledger_entry = InstitutionalLedgerEntry(
            ledger_entry_id="api-ledger-entry",
            source="fixture-ledger",
            intent_id=intent.intent_id,
            status="SETTLED",
            beneficiary=intent.beneficiary,
            asset=intent.asset,
            amount=intent.amount,
            observed_at=NOW,
        )
        reconciled = client.post(
            "/v1/reconciliations",
            json={
                "intent": intent.model_dump(mode="json"),
                "execution": executed.json()["receipt"],
                "ledger_entry": ledger_entry.model_dump(mode="json"),
            },
            headers=headers,
        )
        assert reconciled.status_code == 200
        assert reconciled.json()["status"] == "MATCHED"

        evidence = client.get(
            "/v1/evidence/bundle-intent-institutional-asset-transfer", headers=headers
        )
        assert evidence.status_code == 200
        verified = client.post(
            "/v1/evidence/verify",
            json={"evidence_bundle": evidence.json()},
            headers=headers,
        )
        assert verified.json() == {"valid": True, "reason": "VERIFIED_INTEGRITY"}

    reopened, _ = _app(tmp_path)
    with TestClient(reopened) as client:
        restored = client.get(f"/v1/intents/{intent.intent_id}/state", headers=headers)
        assert restored.status_code == 200
        assert restored.json()["reservation_held"] is True


def test_crypto_inventory_assessment_is_scoped_and_reports_completeness_only(tmp_path) -> None:
    credentials = {
        "inventory-reader": ApiCredential(
            "inventory-reader-token-with-more-than-32-characters", frozenset({"crypto:assess"})
        )
    }
    app, _ = _app(tmp_path, credentials=credentials)
    payload = {
        "records": [
            {
                "asset_id": "signing-gateway",
                "component": "treasury signer",
                "owner": "operations",
                "environment": "production",
                "purpose": "transaction signatures",
                "algorithm_identifier": "ed25519",
                "primitive": "signature",
                "key_reference": "sha256:synthetic-fingerprint",
                "provider": "internal",
                "dependencies": ["key-service"],
                "migration_state": "PLANNED",
                "discovered_at": NOW.isoformat(),
                "last_verified_at": NOW.isoformat(),
                "target_algorithm": "institution-defined-target",
                "target_date": "2025-12-01T00:00:00Z",
                "evidence_refs": ["inventory-ticket-1"],
            }
        ]
    }
    token = credentials["inventory-reader"].token
    with TestClient(app) as client:
        response = client.post(
            "/v1/crypto/inventory/assess", json=payload, headers=_authorization(token)
        )
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "INCOMPLETE"
        assert "DEPENDENCY_NOT_IN_INVENTORY" in body["reason_codes"]
        assert "MIGRATION_TARGET_OVERDUE" in body["reason_codes"]
        assert "does not validate algorithms" in body["note"]


def test_crypto_inventory_is_versioned_attributed_and_persistent(tmp_path) -> None:
    app, _ = _app(tmp_path)
    record = {
        "asset_id": "persistent-key-service",
        "component": "key service",
        "owner": "platform-security",
        "environment": "production",
        "purpose": "manage signing key references",
        "algorithm_identifier": "example-signature-algorithm",
        "primitive": "digital-signature",
        "key_reference": "sha256:opaque-test-reference",
        "provider": "institution-managed",
        "dependencies": [],
        "migration_state": "PLANNED",
        "discovered_at": NOW.isoformat(),
        "last_verified_at": NOW.isoformat(),
        "target_algorithm": "institution-defined-target-profile",
        "target_date": "2027-06-30T00:00:00Z",
        "evidence_refs": ["inventory-review-1"],
    }
    with TestClient(app) as client:
        created = client.put(
            "/v1/crypto/inventory/persistent-key-service",
            json={"record": record},
            headers=_authorization(),
        )
        assert created.status_code == 200
        assert created.json()["snapshot"]["revision"] == 1
        assert created.json()["snapshot"]["recorded_by"] == "local-operator"
        replay = client.put(
            "/v1/crypto/inventory/persistent-key-service",
            json={"record": record},
            headers=_authorization(),
        )
        assert replay.json()["accepted"] is False

        updated_record = {**record, "migration_state": "IN_PROGRESS"}
        updated = client.put(
            "/v1/crypto/inventory/persistent-key-service",
            json={"record": updated_record, "expected_revision": 1},
            headers=_authorization(),
        )
        assert updated.json()["snapshot"]["revision"] == 2
        conflict = client.put(
            "/v1/crypto/inventory/persistent-key-service",
            json={"record": {**updated_record, "owner": "other"}, "expected_revision": 1},
            headers=_authorization(),
        )
        assert conflict.status_code == 409

        current = client.get("/v1/crypto/inventory", headers=_authorization())
        assert current.json()["records"][0]["revision"] == 2
        history = client.get(
            "/v1/crypto/inventory/persistent-key-service/history", headers=_authorization()
        )
        assert [entry["revision"] for entry in history.json()["history"]] == [1, 2]
        assessed = client.post(
            "/v1/crypto/inventory/assess",
            json={"max_verification_age_days": 90},
            headers=_authorization(),
        )
        assert assessed.status_code == 200
        assert assessed.json()["status"] == "COMPLETE"

    reopened, _ = _app(tmp_path)
    with TestClient(reopened) as client:
        saved = client.get("/v1/crypto/inventory", headers=_authorization())
        assert saved.json()["records"][0]["revision"] == 2


def test_crypto_inventory_read_and_write_scopes_are_separate(tmp_path) -> None:
    read_credential = {
        "reader": ApiCredential(
            "inventory-read-token-with-more-than-32-characters", frozenset({"crypto:read"})
        )
    }
    app, _ = _app(tmp_path, credentials=read_credential)
    with TestClient(app) as client:
        assert client.get(
            "/v1/crypto/inventory", headers=_authorization(read_credential["reader"].token)
        ).status_code == 200
        response = client.put(
            "/v1/crypto/inventory/asset",
            json={
                "record": {
                    "asset_id": "asset",
                    "component": "test component",
                    "owner": "test owner",
                    "environment": "test",
                    "purpose": "test record",
                    "algorithm_identifier": "test-algorithm",
                    "primitive": "signature",
                    "provider": "test provider",
                    "discovered_at": NOW.isoformat(),
                    "last_verified_at": NOW.isoformat(),
                    "evidence_refs": ["test-ref"],
                }
            },
            headers=_authorization(read_credential["reader"].token),
        )
        assert response.status_code == 403

