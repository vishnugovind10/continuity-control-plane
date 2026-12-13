import asyncio
import base64
import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from time import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from jwt import PyJWKClient

from continuity.adapters import (
    HttpJsonExecutionAdapter,
    HttpJsonInstitutionalLedgerReader,
    HttpJsonOperationalSnapshotProvider,
    HttpJsonRecoveryEvidenceReader,
    SignedRecoveryEvidenceVerifier,
    sign_recovery_evidence_statement,
    verify_recovery_evidence_verification,
)
from continuity.api import (
    ApiCredential,
    ApiIdentity,
    IntentRequest,
    JwtAccessTokenAuthenticator,
    RequestConcurrencyMiddleware,
    _create_service,
    _read_secret_setting,
    create_app,
)
from continuity.engine import FixtureAdapter, canonical_json, sign_mandate
from continuity.gateway import ExecutionAdapter, OperationalSnapshot
from continuity.models import (
    CryptoDiscoveryReport,
    CryptoInventoryRecord,
    ExecutionReceipt,
    InstitutionalLedgerEntry,
    Observation,
    RecoveryEvidenceStatement,
    RecoveryEvidenceVerification,
    RecoveryRequest,
    StateEvent,
)
from continuity.reference_host import build_demo_app
from continuity.scenarios import NOW, _base
from continuity.state import LifecycleIntegrityError, LifecycleStore

FULL_SCOPES = frozenset(
    {
        "evaluate",
        "execute",
        "observe",
        "inspect",
        "execution:resolve:breakglass",
        "settlement:record:breakglass",
        "execution:resolve:request",
        "settlement:record:request",
        "recovery:read",
        "recovery:review",
        "approval:request",
        "approval:read",
        "approval:review",
        "reconcile",
        "evidence:read",
        "evidence:verify",
        "audit:anchor",
        "operations:read",
        "crypto:assess",
        "crypto:read",
        "crypto:write",
        "crypto:approve",
        "crypto:discover",
    }
)
FULL_TOKEN = "local-reference-token-with-more-than-32-characters"


def _app(
    tmp_path,
    *,
    credentials=None,
    trusted_discovery_keys=None,
    jwt_authenticator=None,
    allowed_tenants=None,
    operational_snapshot_provider=None,
    recovery_evidence_verifier=None,
    institutional_ledger_entry_provider=None,
    execution_adapter=None,
):
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    configured = (
        credentials
        if credentials is not None
        else {"local-operator": ApiCredential(FULL_TOKEN, FULL_SCOPES)}
    )
    app = create_app(
        credentials=configured,
        trusted_public_key=key.public_key().public_bytes_raw(),
        database_path=tmp_path / "api.sqlite3",
        clock=lambda: NOW,
        trusted_discovery_keys=trusted_discovery_keys,
        jwt_authenticator=jwt_authenticator,
        allowed_tenants=allowed_tenants,
        operational_snapshot_provider=operational_snapshot_provider,
        recovery_evidence_verifier=recovery_evidence_verifier,
        institutional_ledger_entry_provider=institutional_ledger_entry_provider,
        execution_adapter=execution_adapter,
    )
    return app, key


def _authorization(token: str = FULL_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_unconfigured_api_fails_closed(tmp_path, monkeypatch) -> None:
    for name in (
        "CONTINUITY_API_TOKENS",
        "CONTINUITY_API_TOKENS_FILE",
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY",
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY_FILE",
    ):
        monkeypatch.delenv(name, raising=False)
    app = create_app()
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code == 503
        response = client.get("/v1/scenarios", headers=_authorization())
        assert response.status_code == 503


def test_secret_setting_reads_mounted_file_and_rejects_ambiguous_sources(
    tmp_path, monkeypatch
) -> None:
    secret_file = tmp_path / "service-token"
    secret_file.write_text("mounted-service-token\n", encoding="utf-8")
    monkeypatch.setenv("CONTINUITY_TEST_SECRET", "")
    monkeypatch.setenv("CONTINUITY_TEST_SECRET_FILE", str(secret_file))
    assert _read_secret_setting("CONTINUITY_TEST_SECRET") == "mounted-service-token"

    monkeypatch.setenv("CONTINUITY_TEST_SECRET", "inline-service-token")
    with pytest.raises(RuntimeError, match="configure only CONTINUITY_TEST_SECRET"):
        _read_secret_setting("CONTINUITY_TEST_SECRET")

    monkeypatch.setenv("CONTINUITY_TEST_SECRET", "")
    secret_file.write_bytes(b"\xff")
    with pytest.raises(RuntimeError, match="must contain UTF-8 text"):
        _read_secret_setting("CONTINUITY_TEST_SECRET")

    secret_file.write_bytes(b"x" * (1_048_577))
    with pytest.raises(RuntimeError, match="exceeds the 1 MiB configuration limit"):
        _read_secret_setting("CONTINUITY_TEST_SECRET")


def test_environment_api_loads_static_and_source_credentials_from_files(
    tmp_path, monkeypatch
) -> None:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    tokens_path = tmp_path / "api-tokens.json"
    tokens_path.write_text(
        json.dumps(
            {
                "local-operator": {
                    "token": FULL_TOKEN,
                    "tenant_id": "institution-a",
                    "scopes": ["evaluate", "reconcile"],
                }
            }
        ),
        encoding="utf-8",
    )
    snapshot_token_path = tmp_path / "snapshot-token"
    snapshot_token_path.write_text("snapshot-mounted-token\n", encoding="utf-8")
    for name in (
        "CONTINUITY_OIDC_ISSUER",
        "CONTINUITY_OIDC_AUDIENCE",
        "CONTINUITY_OIDC_JWKS_URI",
        "CONTINUITY_OIDC_ALLOWED_TENANTS",
        "CONTINUITY_OIDC_ALLOWED_CLIENT_IDS",
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY_FILE",
        "CONTINUITY_EXECUTION_ENDPOINT",
        "CONTINUITY_EXECUTION_SERVICE_TOKEN",
        "CONTINUITY_EXECUTION_SERVICE_TOKEN_FILE",
        "CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT",
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN",
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN_FILE",
        "CONTINUITY_RECOVERY_EVIDENCE_KEYS",
        "CONTINUITY_RECOVERY_EVIDENCE_KEYS_FILE",
        "CONTINUITY_CRYPTO_DISCOVERY_KEYS",
        "CONTINUITY_CRYPTO_DISCOVERY_KEYS_FILE",
        "CONTINUITY_LEDGER_ENDPOINT",
        "CONTINUITY_LEDGER_SERVICE_TOKEN",
        "CONTINUITY_LEDGER_SERVICE_TOKEN_FILE",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CONTINUITY_API_TOKENS", "")
    monkeypatch.setenv("CONTINUITY_API_TOKENS_FILE", str(tokens_path))
    monkeypatch.setenv(
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY",
        key.public_key().public_bytes_raw().hex(),
    )
    monkeypatch.setenv("CONTINUITY_API_DATABASE", str(tmp_path / "secret-file-api.sqlite3"))
    monkeypatch.setenv("CONTINUITY_SNAPSHOT_ENDPOINT", "https://authority.example/snapshot")
    monkeypatch.setenv("CONTINUITY_SNAPSHOT_SERVICE_TOKEN", "")
    monkeypatch.setenv("CONTINUITY_SNAPSHOT_SERVICE_TOKEN_FILE", str(snapshot_token_path))

    app = create_app()
    with TestClient(app) as client:
        assert client.get("/ready").status_code == 200
        assert app.state.api_service.authenticate(FULL_TOKEN).tenant_id == "institution-a"
        assert (
            app.state.api_service.operational_snapshot_provider.bearer_token
            == "snapshot-mounted-token"
        )


def test_environment_api_configures_tenant_bound_http_sources(tmp_path, monkeypatch) -> None:
    for name in (
        "CONTINUITY_OIDC_ISSUER",
        "CONTINUITY_OIDC_AUDIENCE",
        "CONTINUITY_OIDC_JWKS_URI",
        "CONTINUITY_OIDC_ALLOWED_TENANTS",
        "CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT",
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN",
        "CONTINUITY_RECOVERY_EVIDENCE_KEYS",
        "CONTINUITY_EXECUTION_ENDPOINT",
        "CONTINUITY_EXECUTION_SERVICE_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    public_key_hex = key.public_key().public_bytes_raw().hex()
    monkeypatch.setenv(
        "CONTINUITY_API_TOKENS",
        json.dumps(
            {
                "local-operator": {
                    "token": FULL_TOKEN,
                    "tenant_id": "institution-a",
                    "scopes": ["evaluate", "reconcile"],
                }
            }
        ),
    )
    monkeypatch.setenv("CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY", public_key_hex)
    monkeypatch.setenv("CONTINUITY_API_DATABASE", str(tmp_path / "environment-api.sqlite3"))
    monkeypatch.setenv("CONTINUITY_EXECUTION_ENDPOINT", "https://provider.example/execute")
    monkeypatch.setenv("CONTINUITY_EXECUTION_SERVICE_TOKEN", "execution-service-token")
    monkeypatch.setenv("CONTINUITY_SNAPSHOT_ENDPOINT", "https://authority.example/snapshot")
    monkeypatch.setenv("CONTINUITY_SNAPSHOT_SERVICE_TOKEN", "snapshot-service-token")
    monkeypatch.setenv("CONTINUITY_LEDGER_ENDPOINT", "https://ledger.example/entry")
    monkeypatch.setenv("CONTINUITY_LEDGER_SERVICE_TOKEN", "ledger-service-token")

    app = create_app()
    with TestClient(app) as client:
        response = client.get("/ready")
        assert response.status_code == 200
        assert response.json()["snapshot_provider"] == "injected"
        service = app.state.api_service
        assert isinstance(
            service.operational_snapshot_provider, HttpJsonOperationalSnapshotProvider
        )
        assert isinstance(service.adapter, HttpJsonExecutionAdapter)
        assert isinstance(
            service.institutional_ledger_entry_provider.__self__,
            HttpJsonInstitutionalLedgerReader,
        )


def test_environment_api_configures_tenant_scoped_recovery_verifier(
    tmp_path, monkeypatch
) -> None:
    for name in (
        "CONTINUITY_OIDC_ISSUER",
        "CONTINUITY_OIDC_AUDIENCE",
        "CONTINUITY_OIDC_JWKS_URI",
        "CONTINUITY_OIDC_ALLOWED_TENANTS",
        "CONTINUITY_SNAPSHOT_ENDPOINT",
        "CONTINUITY_SNAPSHOT_SERVICE_TOKEN",
        "CONTINUITY_LEDGER_ENDPOINT",
        "CONTINUITY_LEDGER_SERVICE_TOKEN",
        "CONTINUITY_EXECUTION_ENDPOINT",
        "CONTINUITY_EXECUTION_SERVICE_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    mandate_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    source_private_keys = {
        "provider-status-reader": bytes.fromhex("61" * 32),
        "independent-ledger-reader": bytes.fromhex("62" * 32),
    }
    source_public_keys = {
        source_id: Ed25519PrivateKey.from_private_bytes(private_key)
        .public_key()
        .public_bytes_raw()
        .hex()
        for source_id, private_key in source_private_keys.items()
    }
    monkeypatch.setenv(
        "CONTINUITY_API_TOKENS",
        json.dumps(
            {
                "local-operator": {
                    "token": FULL_TOKEN,
                    "tenant_id": "institution-a",
                    "scopes": ["recovery:read", "recovery:review"],
                }
            }
        ),
    )
    monkeypatch.setenv(
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY",
        mandate_key.public_key().public_bytes_raw().hex(),
    )
    monkeypatch.setenv("CONTINUITY_API_DATABASE", str(tmp_path / "recovery-api.sqlite3"))
    monkeypatch.setenv(
        "CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT",
        "https://evidence.example/recovery-statements",
    )
    monkeypatch.setenv(
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN", "recovery-evidence-service-token"
    )
    monkeypatch.setenv(
        "CONTINUITY_RECOVERY_EVIDENCE_KEYS",
        json.dumps({"institution-a": source_public_keys}),
    )

    app = create_app()
    with TestClient(app) as client:
        response = client.get("/ready")
        assert response.status_code == 200, response.text
        verifier = app.state.api_service.recovery_evidence_verifier
        assert isinstance(verifier, SignedRecoveryEvidenceVerifier)
        assert isinstance(verifier.reader, HttpJsonRecoveryEvidenceReader)
        assert verifier.minimum_sources == 2
        assert set(verifier.trusted_source_keys_by_tenant) == {"institution-a"}


def test_environment_api_rejects_recovery_reader_without_trusted_source_keys(
    tmp_path, monkeypatch
) -> None:
    for name in (
        "CONTINUITY_OIDC_ISSUER",
        "CONTINUITY_OIDC_AUDIENCE",
        "CONTINUITY_OIDC_JWKS_URI",
        "CONTINUITY_OIDC_ALLOWED_TENANTS",
    ):
        monkeypatch.delenv(name, raising=False)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    monkeypatch.setenv(
        "CONTINUITY_API_TOKENS",
        json.dumps({"local-operator": {"token": FULL_TOKEN, "scopes": ["evaluate"]}}),
    )
    monkeypatch.setenv(
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY", key.public_key().public_bytes_raw().hex()
    )
    monkeypatch.setenv("CONTINUITY_API_DATABASE", str(tmp_path / "incomplete-recovery.sqlite3"))
    monkeypatch.setenv(
        "CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT",
        "https://evidence.example/recovery-statements",
    )
    monkeypatch.setenv(
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN", "recovery-evidence-service-token"
    )
    monkeypatch.delenv("CONTINUITY_RECOVERY_EVIDENCE_KEYS", raising=False)

    with TestClient(create_app()) as client:
        assert client.get("/ready").status_code == 503


@pytest.mark.parametrize(
    ("endpoint_name", "token_name", "endpoint_value", "token_value"),
    (
        (
            "CONTINUITY_SNAPSHOT_ENDPOINT",
            "CONTINUITY_SNAPSHOT_SERVICE_TOKEN",
            "https://authority.example/snapshot",
            "",
        ),
        (
            "CONTINUITY_LEDGER_ENDPOINT",
            "CONTINUITY_LEDGER_SERVICE_TOKEN",
            "https://ledger.example/entry",
            "ledger-service-token",
        ),
        (
            "CONTINUITY_EXECUTION_ENDPOINT",
            "CONTINUITY_EXECUTION_SERVICE_TOKEN",
            "https://provider.example/execute",
            "",
        ),
    ),
)
def test_environment_api_rejects_incomplete_http_source_settings(
    tmp_path, monkeypatch, endpoint_name, token_name, endpoint_value, token_value
) -> None:
    for name in (
        "CONTINUITY_OIDC_ISSUER",
        "CONTINUITY_OIDC_AUDIENCE",
        "CONTINUITY_OIDC_JWKS_URI",
        "CONTINUITY_OIDC_ALLOWED_TENANTS",
        "CONTINUITY_SNAPSHOT_ENDPOINT",
        "CONTINUITY_SNAPSHOT_SERVICE_TOKEN",
        "CONTINUITY_LEDGER_ENDPOINT",
        "CONTINUITY_LEDGER_SERVICE_TOKEN",
        "CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT",
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN",
        "CONTINUITY_RECOVERY_EVIDENCE_KEYS",
        "CONTINUITY_EXECUTION_ENDPOINT",
        "CONTINUITY_EXECUTION_SERVICE_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    monkeypatch.setenv(
        "CONTINUITY_API_TOKENS",
        json.dumps({"local-operator": {"token": FULL_TOKEN, "scopes": ["evaluate"]}}),
    )
    monkeypatch.setenv(
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY",
        key.public_key().public_bytes_raw().hex(),
    )
    monkeypatch.setenv("CONTINUITY_API_DATABASE", str(tmp_path / "incomplete-api.sqlite3"))
    monkeypatch.setenv(endpoint_name, endpoint_value)
    monkeypatch.setenv(token_name, token_value)

    with TestClient(create_app()) as client:
        assert client.get("/ready").status_code == 503


def test_environment_api_requires_snapshot_source_for_provider_execution(
    tmp_path, monkeypatch
) -> None:
    for name in (
        "CONTINUITY_OIDC_ISSUER",
        "CONTINUITY_OIDC_AUDIENCE",
        "CONTINUITY_OIDC_JWKS_URI",
        "CONTINUITY_OIDC_ALLOWED_TENANTS",
        "CONTINUITY_SNAPSHOT_ENDPOINT",
        "CONTINUITY_SNAPSHOT_SERVICE_TOKEN",
        "CONTINUITY_LEDGER_ENDPOINT",
        "CONTINUITY_LEDGER_SERVICE_TOKEN",
        "CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT",
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN",
        "CONTINUITY_RECOVERY_EVIDENCE_KEYS",
    ):
        monkeypatch.delenv(name, raising=False)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    monkeypatch.setenv(
        "CONTINUITY_API_TOKENS",
        json.dumps({"local-operator": {"token": FULL_TOKEN, "scopes": ["execute"]}}),
    )
    monkeypatch.setenv(
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY", key.public_key().public_bytes_raw().hex()
    )
    monkeypatch.setenv(
        "CONTINUITY_API_DATABASE", str(tmp_path / "execution-without-snapshot.sqlite3")
    )
    monkeypatch.setenv("CONTINUITY_EXECUTION_ENDPOINT", "https://provider.example/execute")
    monkeypatch.setenv("CONTINUITY_EXECUTION_SERVICE_TOKEN", "execution-service-token")

    with TestClient(create_app()) as client:
        assert client.get("/ready").status_code == 503


def test_environment_api_routes_execution_to_tenant_scoped_adapters(
    tmp_path, monkeypatch
) -> None:
    for name in (
        "CONTINUITY_OIDC_ISSUER",
        "CONTINUITY_OIDC_AUDIENCE",
        "CONTINUITY_OIDC_JWKS_URI",
        "CONTINUITY_OIDC_ALLOWED_TENANTS",
        "CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT",
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN",
        "CONTINUITY_RECOVERY_EVIDENCE_KEYS",
    ):
        monkeypatch.delenv(name, raising=False)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    monkeypatch.setenv(
        "CONTINUITY_API_TOKENS",
        json.dumps(
            {
                "tenant-a-operator": {
                    "token": FULL_TOKEN,
                    "tenant_id": "tenant-a",
                    "scopes": ["execute"],
                },
                "tenant-b-operator": {
                    "token": "second-local-token-with-more-than-32-characters",
                    "tenant_id": "tenant-b",
                    "scopes": ["execute"],
                },
            }
        ),
    )
    monkeypatch.setenv(
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY", key.public_key().public_bytes_raw().hex()
    )
    monkeypatch.setenv("CONTINUITY_API_DATABASE", str(tmp_path / "shared-execution.sqlite3"))
    monkeypatch.setenv(
        "CONTINUITY_EXECUTION_TENANTS",
        json.dumps({
            "tenant-a": {"endpoint": "https://a.example/execute", "service_token": "token-a"},
            "tenant-b": {"endpoint": "https://b.example/execute", "service_token": "token-b"},
        }),
    )
    monkeypatch.setenv("CONTINUITY_SNAPSHOT_ENDPOINT", "https://authority.example/snapshot")
    monkeypatch.setenv("CONTINUITY_SNAPSHOT_SERVICE_TOKEN", "snapshot-service-token")

    with TestClient(create_app()) as client:
        assert client.get("/ready").status_code == 200
        service = client.app.state.api_service
        assert service.execution_adapters_by_tenant["tenant-a"].endpoint == "https://a.example/execute"
        assert service.execution_adapters_by_tenant["tenant-a"].tenant_id == "tenant-a"
        assert service.execution_adapters_by_tenant["tenant-b"].endpoint == "https://b.example/execute"
        assert service.execution_adapters_by_tenant["tenant-b"].tenant_id == "tenant-b"
        intent, _ = _base("tenant-route-check")
        tenant_a = service.for_tenant("tenant-a")
        tenant_a.identity = ApiIdentity("operator-a", "tenant-a", frozenset({"execute"}))
        tenant_b = service.for_tenant("tenant-b")
        tenant_b.identity = ApiIdentity("operator-b", "tenant-b", frozenset({"execute"}))
        adapters = service.execution_adapters_by_tenant
        assert tenant_a.gateway(IntentRequest(intent=intent)).adapter is adapters["tenant-a"]
        assert tenant_b.gateway(IntentRequest(intent=intent)).adapter is adapters["tenant-b"]


def test_api_cors_allows_only_configured_site_origins(monkeypatch) -> None:
    monkeypatch.setenv("CONTINUITY_CORS_ORIGINS", "https://workspace.example")
    with TestClient(create_app()) as client:
        allowed = client.options(
            "/v1/intents/evaluate",
            headers={
                "Origin": "https://workspace.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,content-type",
            },
        )
        denied = client.options(
            "/v1/intents/evaluate",
            headers={
                "Origin": "https://other.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,content-type",
            },
        )
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "https://workspace.example"
    assert "authorization" in allowed.headers["access-control-allow-headers"].lower()
    assert "access-control-allow-origin" not in denied.headers


def test_api_cors_rejects_wildcard_and_insecure_remote_origins(monkeypatch) -> None:
    for origin in ("*", "http://workspace.example", "https://workspace.example/path"):
        monkeypatch.setenv("CONTINUITY_CORS_ORIGINS", origin)
        with pytest.raises(ValueError, match="exact HTTPS origins"):
            create_app()


def test_api_rejects_oversized_bodies_before_authentication(tmp_path) -> None:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    app = create_app(
        credentials={"local-operator": ApiCredential(FULL_TOKEN, FULL_SCOPES)},
        trusted_public_key=key.public_key().public_bytes_raw(),
        database_path=tmp_path / "bounded-api.sqlite3",
        clock=lambda: NOW,
        max_request_bytes=64,
    )
    with TestClient(app) as client:
        oversized = client.post("/v1/evaluate", content=b"x" * 65)
        health = client.get("/health")
    assert oversized.status_code == 413
    assert oversized.json()["detail"] == "request body exceeds configured size limit"
    assert health.status_code == 200


def test_api_request_body_limit_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_request_bytes"):
        create_app(max_request_bytes=0)
    with pytest.raises(ValueError, match="max_concurrent_requests"):
        create_app(max_concurrent_requests=0)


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


def test_oidc_api_requires_explicit_tenant_provisioning(tmp_path) -> None:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    authenticator = JwtAccessTokenAuthenticator(
        issuer="https://identity.example.test/",
        audience="continuity-api",
        tenant_claim="tenant_id",
        jwks_client=PyJWKClient("https://identity.example.test/jwks"),
    )
    with pytest.raises(ValueError, match="allowed_tenants"):
        create_app(
            credentials={},
            trusted_public_key=key.public_key().public_bytes_raw(),
            jwt_authenticator=authenticator,
            database_path=tmp_path / "oidc-unprovisioned.sqlite3",
        )


def test_non_fixture_execution_adapter_requires_trusted_snapshot_provider(tmp_path) -> None:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    with pytest.raises(ValueError, match="operational_snapshot_provider"):
        create_app(
            credentials={"local-operator": ApiCredential(FULL_TOKEN, FULL_SCOPES)},
            trusted_public_key=key.public_key().public_bytes_raw(),
            database_path=tmp_path / "unsafe-live-adapter.sqlite3",
            clock=lambda: NOW,
            execution_adapter=HttpJsonExecutionAdapter(
                "https://provider.example/execute", "synthetic-token"
            ),
        )


def test_integrated_profile_rejects_reference_auth_and_adapters(tmp_path) -> None:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    with pytest.raises(ValueError, match="integrated profile requires OIDC"):
        create_app(
            credentials={"local": ApiCredential(FULL_TOKEN, FULL_SCOPES)},
            trusted_public_key=key.public_key().public_bytes_raw(),
            database_path=tmp_path / "integrated.sqlite3",
            deployment_profile="integrated",
        )
    with pytest.raises(ValueError, match="allowed client ID list"):
        create_app(
            credentials={},
            trusted_public_key=key.public_key().public_bytes_raw(),
            database_path=tmp_path / "integrated-no-client-list.sqlite3",
            jwt_authenticator=JwtAccessTokenAuthenticator.from_config(
                issuer="https://identity.example.test/",
                audience="continuity-api",
                jwks_uri="https://identity.example.test/jwks",
            ),
            allowed_tenants=frozenset({"institution-a"}),
            operational_snapshot_provider=lambda _identity, _intent: None,
            institutional_ledger_entry_provider=lambda _tenant, _principal, _intent_id: None,
            execution_adapter=HttpJsonExecutionAdapter(
                "https://provider.example/execute", "synthetic-token"
            ),
            recovery_evidence_verifier=lambda *_: None,
            deployment_profile="integrated",
        )
    with pytest.raises(ValueError, match="signed recovery evidence verifier"):
        create_app(
            credentials={},
            trusted_public_key=key.public_key().public_bytes_raw(),
            database_path=tmp_path / "integrated-no-recovery.sqlite3",
            jwt_authenticator=JwtAccessTokenAuthenticator.from_config(
                issuer="https://identity.example.test/",
                audience="continuity-api",
                jwks_uri="https://identity.example.test/jwks",
                allowed_client_ids=frozenset({"approved-operations-ui"}),
            ),
            allowed_tenants=frozenset({"institution-a"}),
            operational_snapshot_provider=lambda _identity, _intent: None,
            institutional_ledger_entry_provider=lambda _tenant, _principal, _intent_id: None,
            execution_adapter=HttpJsonExecutionAdapter(
                "https://provider.example/execute", "synthetic-token"
            ),
            deployment_profile="integrated",
        )


def test_integrated_profile_reports_connected_dependencies(tmp_path) -> None:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    app = create_app(
        credentials={},
        trusted_public_key=key.public_key().public_bytes_raw(),
        database_path=tmp_path / "integrated.sqlite3",
        jwt_authenticator=JwtAccessTokenAuthenticator.from_config(
            issuer="https://identity.example.test/",
            audience="continuity-api",
            jwks_uri="https://identity.example.test/jwks",
            allowed_client_ids=frozenset({"approved-operations-ui"}),
        ),
        allowed_tenants=frozenset({"institution-a"}),
        operational_snapshot_provider=lambda _identity, _intent: None,
        institutional_ledger_entry_provider=lambda _tenant, _principal, _intent_id: None,
        execution_adapter=HttpJsonExecutionAdapter(
            "https://provider.example/execute", "synthetic-token"
        ),
        recovery_evidence_verifier=lambda *_: None,
        deployment_profile="integrated",
    )
    with TestClient(app) as client:
        assert client.get("/ready").json() == {
            "status": "ready",
            "deployment_profile": "integrated",
            "snapshot_provider": "injected",
            "execution_adapter": "injected",
        }


def test_integrated_environment_requires_and_loads_oidc_client_allowlist(
    tmp_path, monkeypatch
) -> None:
    for name in (
        "CONTINUITY_API_TOKENS",
        "CONTINUITY_OIDC_ISSUER",
        "CONTINUITY_OIDC_AUDIENCE",
        "CONTINUITY_OIDC_JWKS_URI",
        "CONTINUITY_OIDC_ALLOWED_TENANTS",
        "CONTINUITY_OIDC_ALLOWED_CLIENT_IDS",
        "CONTINUITY_SNAPSHOT_ENDPOINT",
        "CONTINUITY_SNAPSHOT_SERVICE_TOKEN",
        "CONTINUITY_LEDGER_ENDPOINT",
        "CONTINUITY_LEDGER_SERVICE_TOKEN",
        "CONTINUITY_EXECUTION_ENDPOINT",
        "CONTINUITY_EXECUTION_SERVICE_TOKEN",
        "CONTINUITY_EXECUTION_TENANTS",
        "CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT",
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN",
        "CONTINUITY_RECOVERY_EVIDENCE_KEYS",
    ):
        monkeypatch.delenv(name, raising=False)
    mandate_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    monkeypatch.setenv("CONTINUITY_DEPLOYMENT_PROFILE", "integrated")
    monkeypatch.setenv(
        "CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY",
        mandate_key.public_key().public_bytes_raw().hex(),
    )
    monkeypatch.setenv("CONTINUITY_API_DATABASE", str(tmp_path / "integrated-env.sqlite3"))
    monkeypatch.setenv("CONTINUITY_OIDC_ISSUER", "https://identity.example.test/")
    monkeypatch.setenv("CONTINUITY_OIDC_AUDIENCE", "continuity-api")
    monkeypatch.setenv("CONTINUITY_OIDC_JWKS_URI", "https://identity.example.test/jwks")
    monkeypatch.setenv("CONTINUITY_OIDC_ALLOWED_TENANTS", "institution-a")
    monkeypatch.setenv("CONTINUITY_OIDC_ALLOWED_CLIENT_IDS", "approved-operations-ui")
    monkeypatch.setenv("CONTINUITY_SNAPSHOT_ENDPOINT", "https://authority.example/snapshot")
    monkeypatch.setenv("CONTINUITY_SNAPSHOT_SERVICE_TOKEN", "snapshot-service-token")
    monkeypatch.setenv("CONTINUITY_LEDGER_ENDPOINT", "https://ledger.example/entry")
    monkeypatch.setenv("CONTINUITY_LEDGER_SERVICE_TOKEN", "ledger-service-token")
    monkeypatch.setenv(
        "CONTINUITY_EXECUTION_TENANTS",
        json.dumps(
            {
                "institution-a": {
                    "endpoint": "https://provider.example/execute",
                    "service_token": "execution-service-token",
                }
            }
        ),
    )
    recovery_keys = {
        "institution-a": {
            "source-a": Ed25519PrivateKey.from_private_bytes(bytes.fromhex("11" * 32))
            .public_key()
            .public_bytes_raw()
            .hex(),
            "source-b": Ed25519PrivateKey.from_private_bytes(bytes.fromhex("22" * 32))
            .public_key()
            .public_bytes_raw()
            .hex(),
        }
    }
    monkeypatch.setenv(
        "CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT",
        "https://recovery.example/evidence",
    )
    monkeypatch.setenv(
        "CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN", "recovery-service-token"
    )
    monkeypatch.setenv("CONTINUITY_RECOVERY_EVIDENCE_KEYS", json.dumps(recovery_keys))
    app = create_app()
    with TestClient(app) as client:
        assert client.get("/ready").json()["deployment_profile"] == "integrated"
        assert app.state.api_service.jwt_authenticator.allowed_client_ids == frozenset(
            {"approved-operations-ui"}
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
        assert client.get("/metrics", headers=_authorization(read_token)).status_code == 403
        checkpoint_response = client.get(
            "/v1/audit/checkpoint", headers=_authorization(read_token)
        )
        assert checkpoint_response.status_code == 403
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


def test_metrics_require_scope_and_use_route_templates_without_request_identity(tmp_path) -> None:
    app, _ = _app(tmp_path)
    secret_intent_id = "do-not-export-this-intent-id"
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert (
            client.get(f"/v1/decisions/{secret_intent_id}", headers=_authorization()).status_code
            == 404
        )
        response = client.get("/metrics", headers=_authorization())
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
        assert 'route="/health"' in response.text
        assert 'route="/v1/decisions/{intent_id}"' in response.text
        assert secret_intent_id not in response.text
        assert FULL_TOKEN not in response.text
        assert "continuity_http_request_duration_seconds_bucket" in response.text
        assert "continuity_http_requests_in_flight" in response.text


def test_request_concurrency_limit_rejects_excess_work_and_keeps_probes_available() -> None:
    async def exercise() -> None:
        entered = asyncio.Event()
        release = asyncio.Event()

        async def downstream(scope, _receive, send):
            if scope["path"] == "/slow":
                entered.set()
                await release.wait()
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        middleware = RequestConcurrencyMiddleware(downstream, capacity=1, wait_seconds=0.01)

        async def invoke(path: str) -> list[dict[str, object]]:
            messages: list[dict[str, object]] = []

            async def send(message):
                messages.append(message)

            await middleware(
                {"type": "http", "path": path, "method": "GET"},
                lambda: None,
                send,
            )
            return messages

        slow_request = asyncio.create_task(invoke("/slow"))
        await entered.wait()
        overloaded = await invoke("/busy")
        assert overloaded[0]["status"] == 503
        assert (b"retry-after", b"1") in overloaded[0]["headers"]
        probe = await invoke("/health")
        assert probe[0]["status"] == 200
        release.set()
        assert (await slow_request)[0]["status"] == 200

    asyncio.run(exercise())


def test_runnable_reference_host_uses_trusted_snapshot_and_fixture_adapter(tmp_path) -> None:
    token = "local-demo-token-for-integration-test-only"
    app, returned_token = build_demo_app(
        token=token,
        database_path=tmp_path / "reference-host.sqlite3",
    )
    assert returned_token == token
    now = datetime.now(UTC)
    intent = {
        "intent_id": "host-demo-intent",
        "intent_type": "asset_transfer",
        "initiator": "demo-operator",
        "beneficiary": "demo-counterparty",
        "resource_id": "demo-wallet",
        "action": "transfer",
        "asset": "SYNTH",
        "amount": "10",
        "unit": "SYNTH",
        "domain": "local-demo-network",
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=5)).isoformat(),
        "correlation_id": "host-demo-correlation",
    }
    headers = _authorization(token)
    with TestClient(app) as client:
        denied = client.post(
            "/v1/intents/execute",
            json={"intent": intent, "idempotency_key": "host-demo-key"},
        )
        assert denied.status_code == 401
        result = client.post(
            "/v1/intents/execute",
            json={"intent": intent, "idempotency_key": "host-demo-key"},
            headers=headers,
        )
        replay = client.post(
            "/v1/intents/execute",
            json={"intent": intent, "idempotency_key": "host-demo-key"},
            headers=headers,
        )
        substituted = client.post(
            "/v1/intents/execute",
            json={
                "intent": {
                    **intent,
                    "intent_id": "host-demo-substitution",
                    "beneficiary": "attacker",
                },
                "idempotency_key": "host-demo-substitution-key",
            },
            headers=headers,
        )

    assert result.status_code == 200
    assert result.json()["state"] == "CONFIRMED"
    assert result.json()["receipt"]["beneficiary"] == "demo-counterparty"
    assert replay.json() == result.json()
    assert substituted.status_code == 200
    assert substituted.json()["state"] == "REJECTED"
    assert "COUNTERPARTY_NOT_AUTHORIZED" in substituted.json()["decision"]["reason_codes"]


def test_api_credentials_are_isolated_by_configured_tenant(tmp_path) -> None:
    tenant_a_token = "tenant-a-crypto-token-with-more-than-32-characters"
    tenant_b_token = "tenant-b-crypto-token-with-more-than-32-characters"
    scopes = frozenset({"crypto:read", "crypto:write"})
    credentials = {
        "tenant-a-writer": ApiCredential(tenant_a_token, scopes, tenant_id="institution-a"),
        "tenant-b-writer": ApiCredential(tenant_b_token, scopes, tenant_id="institution-b"),
    }
    app, _ = _app(tmp_path, credentials=credentials)
    record = {
        "asset_id": "shared-name-key-service",
        "component": "key service",
        "owner": "operations",
        "owner_principal_id": "tenant-a-writer",
        "environment": "production",
        "purpose": "sign treasury transfers",
        "algorithm_identifier": "example-signature",
        "primitive": "digital-signature",
        "provider": "institution-managed",
        "dependencies": [],
        "discovered_at": NOW.isoformat(),
        "last_verified_at": NOW.isoformat(),
        "evidence_refs": ["tenant-a-review"],
    }
    with TestClient(app) as client:
        saved_a = client.put(
            "/v1/crypto/inventory/shared-name-key-service",
            json={"record": record},
            headers=_authorization(tenant_a_token),
        )
        assert saved_a.status_code == 200
        read_b = client.get("/v1/crypto/inventory", headers=_authorization(tenant_b_token))
        assert read_b.status_code == 200
        assert read_b.json()["records"] == []
        history_b = client.get(
            "/v1/crypto/inventory/shared-name-key-service/history",
            headers=_authorization(tenant_b_token),
        )
        assert history_b.status_code == 404
        saved_b = client.put(
            "/v1/crypto/inventory/shared-name-key-service",
            json={
                "record": {
                    **record,
                    "owner_principal_id": "tenant-b-writer",
                    "evidence_refs": ["tenant-b-review"],
                }
            },
            headers=_authorization(tenant_b_token),
        )
        assert saved_b.status_code == 200
        assert saved_b.json()["snapshot"]["revision"] == 1
        read_a = client.get("/v1/crypto/inventory", headers=_authorization(tenant_a_token))
        assert read_a.json()["records"][0]["record"]["evidence_refs"] == ["tenant-a-review"]


def test_oidc_jwt_authentication_validates_signature_issuer_audience_scope_and_tenant(tmp_path):
    issuer = "https://identity.example.test/"
    audience = "continuity-api"
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = rsa_key.public_key().public_numbers()

    def b64url(value: int) -> str:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    jwks = json.dumps(
        {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "continuity-test-key",
                    "use": "sig",
                    "alg": "RS256",
                    "n": b64url(public_numbers.n),
                    "e": b64url(public_numbers.e),
                }
            ]
        }
    ).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(jwks)))
            self.end_headers()
            self.wfile.write(jwks)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    authenticator = JwtAccessTokenAuthenticator(
        issuer=issuer,
        audience=audience,
        tenant_claim="tenant_id",
        jwks_client=PyJWKClient(f"http://127.0.0.1:{server.server_port}/jwks", timeout=2),
        allowed_client_ids=frozenset({"continuity-operator-console"}),
    )

    def access_token(**overrides) -> str:
        claims = {
            "iss": issuer,
            "aud": audience,
            "sub": "operator-a",
            "client_id": "continuity-operator-console",
            "tenant_id": "institution-a",
            "scope": "crypto:read crypto:write",
            "iat": int(time()),
            "exp": int(time()) + 300,
            "jti": "synthetic-token-id",
            **overrides,
        }
        return jwt.encode(
            claims,
            rsa_key,
            algorithm="RS256",
            headers={"kid": "continuity-test-key", "typ": overrides.get("typ", "at+jwt")},
        )

    app, _ = _app(
        tmp_path,
        credentials={},
        jwt_authenticator=authenticator,
        allowed_tenants=frozenset({"institution-a", "institution-b"}),
    )
    try:
        with TestClient(app) as client:
            token_a = access_token()
            headers_a = _authorization(token_a)
            record = {
                "asset_id": "oidc-isolated-asset",
                "component": "key service",
                "owner": "operations",
                "owner_principal_id": "operator-a",
                "environment": "production",
                "purpose": "sign treasury transfers",
                "algorithm_identifier": "example-signature",
                "primitive": "digital-signature",
                "provider": "institution-managed",
                "dependencies": [],
                "discovered_at": NOW.isoformat(),
                "last_verified_at": NOW.isoformat(),
                "evidence_refs": ["oidc-inventory-review"],
            }
            written = client.put(
                "/v1/crypto/inventory/oidc-isolated-asset",
                json={"record": record},
                headers=headers_a,
            )
            assert written.status_code == 200

            token_b = access_token(sub="operator-b", tenant_id="institution-b")
            other_tenant = client.get("/v1/crypto/inventory", headers=_authorization(token_b))
            assert other_tenant.status_code == 200
            assert other_tenant.json()["records"] == []

            unprovisioned = client.get(
                "/v1/crypto/inventory",
                headers=_authorization(access_token(tenant_id="institution-c")),
            )
            assert unprovisioned.status_code == 403
            assert unprovisioned.json()["detail"] == "tenant is not provisioned for this API"
            assert "institution-c" not in app.state.api_service.tenant_stores

            no_scope = client.get(
                "/v1/crypto/inventory", headers=_authorization(access_token(scope="openid"))
            )
            assert no_scope.status_code == 403
            bad_issuer = client.get(
                "/v1/crypto/inventory",
                headers=_authorization(access_token(iss="https://attacker.example.test/")),
            )
            assert bad_issuer.status_code == 401
            bad_audience = client.get(
                "/v1/crypto/inventory",
                headers=_authorization(access_token(aud="another-api")),
            )
            assert bad_audience.status_code == 401
            unauthorized_client = client.get(
                "/v1/crypto/inventory",
                headers=_authorization(access_token(client_id="unregistered-application")),
            )
            assert unauthorized_client.status_code == 401
            wrong_token_type = client.get(
                "/v1/crypto/inventory",
                headers=_authorization(access_token(typ="JWT")),
            )
            assert wrong_token_type.status_code == 401
            missing_access_token_id = client.get(
                "/v1/crypto/inventory",
                headers=_authorization(access_token(jti=None)),
            )
            assert missing_access_token_id.status_code == 401
            missing_tenant = client.get(
                "/v1/crypto/inventory",
                headers=_authorization(access_token(tenant_id=None)),
            )
            assert missing_tenant.status_code == 401
            expired = client.get(
                "/v1/crypto/inventory",
                headers=_authorization(access_token(exp=int(time()) - 60)),
            )
            assert expired.status_code == 401
            bad_algorithm = jwt.encode(
                {
                    "iss": issuer,
                    "aud": audience,
                    "sub": "operator-a",
                    "tenant_id": "institution-a",
                    "scope": "crypto:read",
                    "exp": int(time()) + 300,
                },
                ("x" * 40),
                algorithm="HS256",
                headers={"kid": "continuity-test-key"},
            )
            algorithm_response = client.get(
                "/v1/crypto/inventory", headers=_authorization(bad_algorithm)
            )
            assert algorithm_response.status_code == 401
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    unavailable_authenticator = JwtAccessTokenAuthenticator(
        issuer=issuer,
        audience=audience,
        tenant_claim="tenant_id",
        jwks_client=PyJWKClient(
            f"http://127.0.0.1:{server.server_port}/jwks", timeout=0.1, cache_jwk_set=False
        ),
    )
    unavailable_app, _ = _app(
        tmp_path / "unavailable",
        credentials={},
        jwt_authenticator=unavailable_authenticator,
        allowed_tenants=frozenset({"institution-a"}),
    )
    with TestClient(unavailable_app) as client:
        unavailable = client.get("/v1/crypto/inventory", headers=_authorization(access_token()))
        assert unavailable.status_code == 503


def test_conditional_policy_requires_independent_approval_before_execution(tmp_path) -> None:
    intent, mandate = _base("conditional-policy-approval")
    signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("62" * 32))
    mandate_signature = sign_mandate(mandate, signer)
    condition = "TREASURY_APPROVAL_REQUIRED"

    def snapshot_provider(_identity, _intent):
        return OperationalSnapshot(
            mandate=mandate,
            mandate_signature=mandate_signature,
            trusted_public_key=signer.public_key().public_bytes_raw(),
            available_balance=Decimal("100"),
            observation_fresh=True,
            approval_requirement=condition,
        )

    maker_token = "maker-token-with-at-least-32-random-characters"
    checker_token = "checker-token-with-at-least-32-random-characters"
    app, _ = _app(
        tmp_path,
        credentials={
            "maker": ApiCredential(
                maker_token,
                frozenset(
                    {
                        "evaluate",
                        "execute",
                        "approval:request",
                        "approval:read",
                        "approval:review",
                        "inspect",
                    }
                ),
            ),
            "checker": ApiCredential(
                checker_token,
                frozenset({"approval:read", "approval:review", "audit:anchor"}),
            ),
        },
        operational_snapshot_provider=snapshot_provider,
    )
    maker_headers = _authorization(maker_token)
    checker_headers = _authorization(checker_token)
    intent_request = {"intent": intent.model_dump(mode="json")}

    with TestClient(app) as client:
        decision_response = client.post(
            "/v1/intents/evaluate", json=intent_request, headers=maker_headers
        )
        assert decision_response.status_code == 200
        decision = decision_response.json()
        assert decision["outcome"] == "CONDITIONAL"
        assert decision["approval_condition"] == condition
        assert decision["required_human_actions"] == ["INDEPENDENT_APPROVAL"]

        execute_request = {
            **intent_request,
            "idempotency_key": "conditional-policy-key",
        }
        held = client.post("/v1/intents/execute", json=execute_request, headers=maker_headers)
        assert held.status_code == 200
        assert held.json()["state"] == "AWAITING_APPROVAL"
        assert held.json()["receipt"] is None
        assert (
            client.get(
                f"/v1/intents/{intent.intent_id}/state", headers=maker_headers
            ).status_code
            == 404
        )

        submitted = client.post(
            f"/v1/intents/{intent.intent_id}/approvals",
            json={
                "request_id": "conditional-approval-1",
                "decision_id": decision["decision_id"],
                "reason": "Treasury policy requires a second person to review this payment.",
            },
            headers=maker_headers,
        )
        assert submitted.status_code == 200
        assert submitted.json()["request"]["status"] == "PENDING"

        self_review = client.post(
            "/v1/approvals/conditional-approval-1/review",
            json={"decision": "APPROVE", "reason": "I approve this request."},
            headers=maker_headers,
        )
        assert self_review.status_code == 409
        assert self_review.json()["detail"] == "POLICY_APPROVAL_SELF_REVIEW_FORBIDDEN"

        approved = client.post(
            "/v1/approvals/conditional-approval-1/review",
            json={
                "decision": "APPROVE",
                "reason": "Reviewed against treasury mandate and supporting records.",
            },
            headers=checker_headers,
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "APPROVED"

        execute_request["approval_request_id"] = "conditional-approval-1"
        executed = client.post(
            "/v1/intents/execute", json=execute_request, headers=maker_headers
        )
        assert executed.status_code == 200
        assert executed.json()["state"] == "CONFIRMED"
        assert executed.json()["decision"]["outcome"] == "GO"
        replay = client.post(
            "/v1/intents/execute", json=execute_request, headers=maker_headers
        )
        assert replay.status_code == 200
        assert replay.json() == executed.json()

        inspected = client.get(
            "/v1/approvals/conditional-approval-1", headers=checker_headers
        )
        assert inspected.status_code == 200
        assert inspected.json()["status"] == "CONSUMED"
        approval_history = client.get(
            "/v1/approvals/conditional-approval-1/history", headers=checker_headers
        )
        assert approval_history.status_code == 200
        assert [
            event["approval"]["status"] for event in approval_history.json()["events"]
        ] == ["PENDING", "APPROVED", "CONSUMED"]

        checkpoint = client.get("/v1/audit/checkpoint", headers=checker_headers)
        assert checkpoint.status_code == 200
        assert checkpoint.json()["policy_approvals"]["sequence"] == 3
        assert checkpoint.json()["policy_approvals"]["valid"] is True

    database = tmp_path / "api.sqlite3"
    with sqlite3.connect(database) as connection:
        row = connection.execute(
            "SELECT sequence,record_json FROM policy_approval_history "
            "WHERE request_id=? ORDER BY sequence DESC LIMIT 1",
            ("conditional-approval-1",),
        ).fetchone()
        corrupted = json.loads(row[1])
        corrupted["review_reason"] = "tampered after approval"
        connection.execute(
            "UPDATE policy_approval_history SET record_json=? WHERE sequence=?",
            (json.dumps(corrupted, sort_keys=True, separators=(",", ":")), row[0]),
        )
    with pytest.raises(LifecycleIntegrityError, match="policy approval history hash chain"):
        LifecycleStore(database)


def test_authenticated_api_evaluates_executes_observes_reconciles_and_verifies(tmp_path) -> None:
    class RecordingAdapter(ExecutionAdapter):
        def __init__(self):
            self.delegate = FixtureAdapter()
            self.calls = []

        def execute(self, intent, idempotency_key):
            self.calls.append((intent.intent_id, idempotency_key))
            return self.delegate.execute(intent, idempotency_key)

    adapter = RecordingAdapter()
    snapshot_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    trusted_observations = []

    def snapshot_provider(_identity, requested_intent):
        trusted_intent, trusted_mandate = _base("api-flow")
        assert requested_intent == trusted_intent
        return OperationalSnapshot(
            mandate=trusted_mandate,
            mandate_signature=sign_mandate(trusted_mandate, snapshot_key),
            trusted_public_key=snapshot_key.public_key().public_bytes_raw(),
            available_balance=Decimal("100"),
            observations=tuple(trusted_observations),
        )

    app, key = _app(
        tmp_path,
        execution_adapter=adapter,
        operational_snapshot_provider=snapshot_provider,
    )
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
        readiness = client.get("/ready")
        assert readiness.status_code == 200
        assert readiness.json() == {
            "status": "ready",
            "deployment_profile": "reference",
            "snapshot_provider": "injected",
            "execution_adapter": "injected",
        }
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
        trusted_observations.append(observation)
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
        domain_observation = observation.model_copy(
            update={
                "observation_id": "api-domain-observation",
                "subject": intent.domain,
                "provenance": "authenticated local network observer submission",
            }
        )
        domain_submitted = client.post(
            "/v1/observations",
            json=domain_observation.model_dump(mode="json"),
            headers=headers,
        )
        assert domain_submitted.status_code == 200
        trusted_observations.append(domain_observation)

        evaluated = client.post("/v1/intents/evaluate", json=request, headers=headers)
        assert evaluated.status_code == 200
        assert evaluated.json()["outcome"] == "GO"
        changed_request = {
            **request,
            "intent": intent.model_copy(update={"beneficiary": "replacement-beneficiary"})
            .model_dump(mode="json"),
        }
        changed_evaluation = client.post(
            "/v1/intents/evaluate", json=changed_request, headers=headers
        )
        assert changed_evaluation.status_code == 409
        assert changed_evaluation.json()["detail"] == "INTENT_ID_REUSED_WITH_DIFFERENT_CONTENT"
        changed_execution = client.post(
            "/v1/intents/execute",
            json={**changed_request, "idempotency_key": "api-flow-changed-key"},
            headers=headers,
        )
        assert changed_execution.status_code == 409
        inspected_decision = client.get(f"/v1/decisions/{intent.intent_id}", headers=headers)
        assert inspected_decision.json()["decision_id"] == evaluated.json()["decision_id"]

        execution_request = {**request, "idempotency_key": "api-flow-key"}
        executed = client.post("/v1/intents/execute", json=execution_request, headers=headers)
        assert executed.status_code == 200
        assert executed.json()["state"] == "CONFIRMED"
        assert adapter.calls == [(intent.intent_id, "api-flow-key")]
        duplicate = client.post("/v1/intents/execute", json=execution_request, headers=headers)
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
        checkpoint = client.get("/v1/audit/checkpoint", headers=headers)
        assert checkpoint.status_code == 200
        assert checkpoint.json()["version"] == "continuity.audit-checkpoint.v1"
        assert checkpoint.json()["tenant_id"] == "default"
        assert checkpoint.json()["lifecycle"] == {
            "sequence": 6,
            "head_hash": checkpoint.json()["lifecycle"]["head_hash"],
            "valid": True,
        }
        assert len(checkpoint.json()["lifecycle"]["head_hash"]) == 64
        assert checkpoint.json()["reconciliation"]["sequence"] == 1
        assert checkpoint.json()["reconciliation"]["valid"] is True
        assert len(checkpoint.json()["reconciliation"]["head_hash"]) == 64
        assert checkpoint.json()["policy_approvals"] == {
            "sequence": 0,
            "head_hash": "0" * 64,
            "valid": True,
        }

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


def test_operator_recovery_routes_require_scopes_and_retain_evidence_references(tmp_path) -> None:
    class UnknownAdapter(ExecutionAdapter):
        def execute(self, intent, idempotency_key):
            return ExecutionReceipt(
                execution_id=f"exec-{intent.intent_id}",
                intent_id=intent.intent_id,
                idempotency_key=idempotency_key,
                status="UNKNOWN",
                beneficiary=intent.beneficiary,
                asset=intent.asset,
                amount=intent.amount,
                network_finality=False,
                observed_at=NOW,
            )

    intent, mandate = _base("api-recovery")
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))

    def snapshot(_identity, _intent):
        return OperationalSnapshot(
            mandate=mandate,
            mandate_signature=sign_mandate(mandate, signing_key),
            trusted_public_key=signing_key.public_key().public_bytes_raw(),
            available_balance=Decimal("1000"),
            observation_fresh=True,
        )

    app, _ = _app(
        tmp_path,
        execution_adapter=UnknownAdapter(),
        operational_snapshot_provider=snapshot,
    )
    with TestClient(app) as client:
        executed = client.post(
            "/v1/intents/execute",
            json={"intent": intent.model_dump(mode="json"), "idempotency_key": "recover-key"},
            headers=_authorization(),
        )
        assert executed.status_code == 200
        assert executed.json()["state"] == "EXECUTION_UNKNOWN"

        no_scope_app, _ = _app(
            tmp_path / "read-only",
            credentials={
                "reader": ApiCredential(
                    "read-only-token-for-recovery-tests", frozenset({"inspect"})
                )
            },
        )
        with TestClient(no_scope_app) as read_client:
            denied = read_client.post(
                f"/v1/intents/{intent.intent_id}/resolve-execution",
                json={
                    "event_id": "operator-resolution-1",
                    "outcome": "EXECUTED",
                    "occurred_at": NOW.isoformat(),
                    "evidence_refs": ["provider-lookup-001"],
                    "idempotency_key": "recover-key",
                },
                headers=_authorization("read-only-token-for-recovery-tests"),
            )
        assert denied.status_code == 403

        resolved = client.post(
            f"/v1/intents/{intent.intent_id}/resolve-execution",
            json={
                "event_id": "operator-resolution-1",
                "outcome": "EXECUTED",
                "occurred_at": NOW.isoformat(),
                "evidence_refs": ["provider-lookup-001"],
                "idempotency_key": "recover-key",
            },
            headers=_authorization(),
        )
        assert resolved.status_code == 200
        prior_events = app.state.api_service.store.events(intent.intent_id)
        app.state.api_service.store.append(
            StateEvent(
                event_id="verified-settlement-pending",
                intent_id=intent.intent_id,
                correlation_id=prior_events[-1].correlation_id,
                previous_state="EXECUTED",
                next_state="SETTLEMENT_PENDING",
                occurred_at=NOW,
                source="verified-ledger-observer",
                evidence_refs=("ledger-observation-001",),
            )
        )
        settlement = client.post(
            f"/v1/intents/{intent.intent_id}/record-settlement",
            json={
                "event_id": "operator-settlement-1",
                "occurred_at": NOW.isoformat(),
                "evidence_refs": ["ledger-close-001"],
                "idempotency_key": "recover-key",
            },
            headers=_authorization(),
        )
        assert settlement.status_code == 200
        assert settlement.json()["reservation_released"] is True
        state = client.get(f"/v1/intents/{intent.intent_id}/state", headers=_authorization())

    assert state.json()["events"][-3]["source"] == "operator:local-operator"
    assert state.json()["events"][-3]["evidence_refs"] == ["provider-lookup-001"]
    assert state.json()["events"][-1]["source"] == "operator:local-operator"
    assert state.json()["events"][-1]["evidence_refs"] == ["ledger-close-001"]
    assert state.json()["reservation_held"] is False


def test_recovery_workflow_requires_distinct_maker_and_reviewer(tmp_path) -> None:
    class UnknownAdapter(ExecutionAdapter):
        def execute(self, intent, idempotency_key):
            return ExecutionReceipt(
                execution_id=f"exec-{intent.intent_id}",
                intent_id=intent.intent_id,
                idempotency_key=idempotency_key,
                status="UNKNOWN",
                beneficiary=intent.beneficiary,
                asset=intent.asset,
                amount=intent.amount,
                network_finality=False,
                observed_at=NOW,
            )

    maker_token = "recovery-maker-token-with-sufficient-length"
    reviewer_token = "recovery-reviewer-token-with-sufficient-length"
    credentials = {
        "maker": ApiCredential(
            maker_token,
            frozenset(
                {
                    "execute",
                    "inspect",
                    "execution:resolve:breakglass",
                    "execution:resolve:request",
                    "settlement:record:request",
                    "recovery:read",
                    "recovery:review",
                }
            ),
        ),
        "reviewer": ApiCredential(
            reviewer_token, frozenset({"recovery:read", "recovery:review"})
        ),
    }
    intent, mandate = _base("maker-checker-recovery")
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))

    def snapshot(_identity, _intent):
        return OperationalSnapshot(
            mandate=mandate,
            mandate_signature=sign_mandate(mandate, signing_key),
            trusted_public_key=signing_key.public_key().public_bytes_raw(),
            available_balance=Decimal("1000"),
            observation_fresh=True,
        )

    verifier_matches = False
    verification_time = NOW
    recovery_source_keys = {
        "provider-status-reader": bytes.fromhex("61" * 32),
        "independent-ledger-reader": bytes.fromhex("62" * 32),
    }

    def verify_recovery_evidence(_identity, request):
        references = request.evidence_refs if verifier_matches else ("different-evidence",)
        attestations = tuple(
            sign_recovery_evidence_statement(
                RecoveryEvidenceStatement(
                    statement_id=f"statement-{request.request_id}-{index}",
                    source_id=source_id,
                    intent_id=request.intent_id,
                    outcome=request.outcome,
                    evidence_ref=reference,
                    observed_at=NOW,
                ),
                private_key,
            )
            for index, (source_id, private_key) in enumerate(recovery_source_keys.items())
            for reference in references
        )
        return RecoveryEvidenceVerification(
                verification_id=hashlib.sha256(
                    canonical_json(
                        {
                            "request_id": request.request_id,
                            "statements": [item.model_dump(mode="json") for item in attestations],
                        }
                    )
                ).hexdigest(),
            verified=True,
            intent_id=request.intent_id,
            outcome=request.outcome,
            evidence_refs=request.evidence_refs,
            source_ids=("provider-status-reader", "independent-ledger-reader"),
            attestations=attestations,
            verified_at=verification_time,
        )

    app, _ = _app(
        tmp_path,
        credentials=credentials,
        execution_adapter=UnknownAdapter(),
        operational_snapshot_provider=snapshot,
        recovery_evidence_verifier=verify_recovery_evidence,
    )
    with TestClient(app) as client:
        executed = client.post(
            "/v1/intents/execute",
            json={"intent": intent.model_dump(mode="json"), "idempotency_key": "maker-key"},
            headers=_authorization(maker_token),
        )
        assert executed.json()["state"] == "EXECUTION_UNKNOWN"

        request_payload = {
            "request_id": "recovery-request-1",
            "event_id": "recovery-event-1",
            "kind": "EXECUTION_RESOLUTION",
            "outcome": "EXECUTED",
            "occurred_at": NOW.isoformat(),
            "evidence_refs": ["provider-query-77"],
            "idempotency_key": "maker-key",
        }
        request = client.post(
            f"/v1/intents/{intent.intent_id}/recovery-requests/execution",
            json=request_payload,
            headers=_authorization(maker_token),
        )
        assert request.status_code == 200
        assert request.json()["request"]["status"] == "PENDING"
        assert request.json()["created"] is True
        replayed_request = client.post(
            f"/v1/intents/{intent.intent_id}/recovery-requests/execution",
            json=request_payload,
            headers=_authorization(maker_token),
        )
        assert replayed_request.status_code == 200
        assert replayed_request.json()["created"] is False
        reopened_store = LifecycleStore(app.state.api_service.database_path)
        try:
            restored_request = reopened_store.recovery_request("recovery-request-1")
            assert restored_request is not None
            assert restored_request.status == "PENDING"
        finally:
            reopened_store.close()
        assert client.get(
            f"/v1/intents/{intent.intent_id}/state", headers=_authorization(maker_token)
        ).json()["events"][-1]["next_state"] == "EXECUTION_UNKNOWN"

        self_approval = client.post(
            "/v1/recovery-requests/recovery-request-1/review",
            json={"decision": "APPROVE", "reason": "The evidence has been independently reviewed."},
            headers=_authorization(maker_token),
        )
        assert self_approval.status_code == 409
        review_view = client.get(
            "/v1/recovery-requests/recovery-request-1",
            headers=_authorization(reviewer_token),
        )
        assert review_view.status_code == 200
        assert review_view.json()["evidence_refs"] == ["provider-query-77"]
        assert review_view.json()["requested_by"] == "maker"

        configured_verifier = app.state.api_service.recovery_evidence_verifier
        app.state.api_service.recovery_evidence_verifier = None
        no_verifier = client.post(
            "/v1/recovery-requests/recovery-request-1/review",
            json={"decision": "APPROVE", "reason": "The evidence has been independently reviewed."},
            headers=_authorization(reviewer_token),
        )
        assert no_verifier.status_code == 503
        assert no_verifier.json()["detail"] == (
            "institutional recovery evidence verifier is not configured"
        )
        app.state.api_service.recovery_evidence_verifier = configured_verifier

        mismatched = client.post(
            "/v1/recovery-requests/recovery-request-1/review",
            json={"decision": "APPROVE", "reason": "The evidence has been independently reviewed."},
            headers=_authorization(reviewer_token),
        )
        assert mismatched.status_code == 409
        assert mismatched.json()["detail"] == (
            "recovery evidence verification is invalid, stale, or mismatched"
        )
        verifier_matches = True
        verification_time = NOW - timedelta(minutes=2)
        stale_verification = client.post(
            "/v1/recovery-requests/recovery-request-1/review",
            json={"decision": "APPROVE", "reason": "The evidence has been independently reviewed."},
            headers=_authorization(reviewer_token),
        )
        assert stale_verification.status_code == 409
        verification_time = NOW

        applied = client.post(
            "/v1/recovery-requests/recovery-request-1/review",
            json={"decision": "APPROVE", "reason": "The evidence has been independently reviewed."},
            headers=_authorization(reviewer_token),
        )
        assert applied.status_code == 200
        assert applied.json()["status"] == "APPLIED"
        state = client.get(
            f"/v1/intents/{intent.intent_id}/state", headers=_authorization(maker_token)
        ).json()
        assert state["events"][-1]["source"] == "maker-checker-recovery"
        assert state["events"][-1]["evidence_refs"] == ["provider-query-77"]
        assert state["events"][-1]["recovery_request_id"] == "recovery-request-1"
        assert state["events"][-1]["requested_by"] == "maker"
        assert state["events"][-1]["reviewed_by"] == "reviewer"
        assert (
            state["events"][-1]["review_reason"]
            == "The evidence has been independently reviewed."
        )
        assert len(state["events"][-1]["evidence_verification"]["verification_id"]) == 64
        assert state["events"][-1]["evidence_verification"]["source_ids"] == [
            "provider-status-reader",
            "independent-ledger-reader",
        ]
        request_record = app.state.api_service.store.recovery_request("recovery-request-1")
        evidence_verification = RecoveryEvidenceVerification.model_validate(
            state["events"][-1]["evidence_verification"]
        )
        trusted_source_public_keys = {
            source_id: Ed25519PrivateKey.from_private_bytes(private_key)
            .public_key()
            .public_bytes_raw()
            for source_id, private_key in recovery_source_keys.items()
        }
        assert isinstance(request_record, RecoveryRequest)
        assert verify_recovery_evidence_verification(
            evidence_verification,
            request_record,
            trusted_source_public_keys,
            now=NOW,
            minimum_sources=2,
        ) == (True, ())
        assert state["reservation_held"] is True

        events = app.state.api_service.store.events(intent.intent_id)
        app.state.api_service.store.append(
            StateEvent(
                event_id="settlement-pending-maker-checker",
                intent_id=intent.intent_id,
                correlation_id=events[-1].correlation_id,
                previous_state="EXECUTED",
                next_state="SETTLEMENT_PENDING",
                occurred_at=NOW,
                source="independent-ledger-observer",
            )
        )
        settlement_request = client.post(
            f"/v1/intents/{intent.intent_id}/recovery-requests/settlement",
            json={
                "request_id": "settlement-request-1",
                "event_id": "settlement-event-1",
                "kind": "SETTLEMENT",
                "outcome": "SETTLED",
                "occurred_at": NOW.isoformat(),
                "evidence_refs": ["ledger-close-77"],
                "idempotency_key": "maker-key",
            },
            headers=_authorization(maker_token),
        )
        assert settlement_request.status_code == 200
        settlement_applied = client.post(
            "/v1/recovery-requests/settlement-request-1/review",
            json={"decision": "APPROVE", "reason": "Settlement record independently checked."},
            headers=_authorization(reviewer_token),
        )
        assert settlement_applied.status_code == 200
        assert settlement_applied.json()["status"] == "APPLIED"
        final_state = client.get(
            f"/v1/intents/{intent.intent_id}/state", headers=_authorization(maker_token)
        ).json()

        stale_intent, _ = _base("maker-checker-stale")
        stale_execution = client.post(
            "/v1/intents/execute",
            json={
                "intent": stale_intent.model_dump(mode="json"),
                "idempotency_key": "stale-maker-key",
            },
            headers=_authorization(maker_token),
        )
        assert stale_execution.json()["state"] == "EXECUTION_UNKNOWN"
        stale_request = client.post(
            f"/v1/intents/{stale_intent.intent_id}/recovery-requests/execution",
            json={
                "request_id": "stale-recovery-request",
                "event_id": "stale-recovery-event",
                "kind": "EXECUTION_RESOLUTION",
                "outcome": "EXECUTED",
                "occurred_at": NOW.isoformat(),
                "evidence_refs": ["stale-provider-query"],
                "idempotency_key": "stale-maker-key",
            },
            headers=_authorization(maker_token),
        )
        assert stale_request.status_code == 200
        changed = client.post(
            f"/v1/intents/{stale_intent.intent_id}/resolve-execution",
            json={
                "event_id": "breakglass-resolution-event",
                "outcome": "FAILED",
                "occurred_at": NOW.isoformat(),
                "evidence_refs": ["verified-failure-record"],
                "idempotency_key": "stale-maker-key",
            },
            headers=_authorization(maker_token),
        )
        assert changed.status_code == 200
        stale_review = client.post(
            "/v1/recovery-requests/stale-recovery-request/review",
            json={"decision": "APPROVE", "reason": "Reviewed after the state had advanced."},
            headers=_authorization(reviewer_token),
        )
        assert stale_review.status_code == 200
        assert stale_review.json()["status"] == "STALE"

    assert final_state["events"][-1]["next_state"] == "SETTLED"
    assert final_state["events"][-1]["evidence_refs"] == ["ledger-close-77"]
    assert final_state["events"][-1]["recovery_request_id"] == "settlement-request-1"
    assert final_state["events"][-1]["requested_by"] == "maker"
    assert final_state["events"][-1]["reviewed_by"] == "reviewer"
    assert final_state["reservation_held"] is False


def test_operational_snapshot_provider_overrides_caller_supplied_decision_state(tmp_path) -> None:
    token = "institutional-decision-token-with-more-than-32-characters"
    credentials = {
        "institutional-client": ApiCredential(
            token, frozenset({"evaluate", "execute"}), tenant_id="institution-a"
        )
    }
    intent, mandate = _base("institutional-snapshot")
    signing_key = Ed25519PrivateKey.generate()
    snapshot_calls = []
    execution_recheck = False

    def trusted_snapshot(identity, requested_intent):
        snapshot_calls.append((identity, requested_intent))
        exposure = (
            Decimal("0") if execution_recheck and len(snapshot_calls) % 2 == 1 else Decimal("95")
        )
        return OperationalSnapshot(
            mandate=mandate,
            mandate_signature=sign_mandate(mandate, signing_key),
            trusted_public_key=signing_key.public_key().public_bytes_raw(),
            current_exposure=exposure,
            institutional_limit=Decimal("100"),
            available_balance=Decimal("1000"),
            required_resource_access=True,
            observation_fresh=True,
        )

    app, _ = _app(
        tmp_path,
        credentials=credentials,
        operational_snapshot_provider=trusted_snapshot,
    )
    with TestClient(app) as client:
        readiness = client.get("/ready")
        assert readiness.status_code == 200
        assert readiness.json() == {
            "status": "ready",
            "deployment_profile": "reference",
            "snapshot_provider": "injected",
            "execution_adapter": "fixture",
        }
        response = client.post(
            "/v1/intents/evaluate",
            json={
                "intent": intent.model_dump(mode="json"),
                "current_exposure": "0",
                "institutional_limit": "1000000",
                "available_balance": "1000000",
                "required_resource_access": False,
            },
            headers=_authorization(token),
        )
        assert response.status_code == 200
        assert response.json()["outcome"] == "NO_GO"
        assert "INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED" in response.json()["reason_codes"]
        assert len(snapshot_calls) == 1
        identity, received_intent = snapshot_calls[0]
        assert identity.principal_id == "institutional-client"
        assert identity.tenant_id == "institution-a"
        assert received_intent.intent_id == intent.intent_id

        execution_recheck = True
        snapshot_calls.clear()
        response = client.post(
            "/v1/intents/execute",
            json={
                "intent": intent.model_dump(mode="json"),
                "idempotency_key": "snapshot-recheck-key",
                "current_exposure": "0",
                "institutional_limit": "1000000",
                "available_balance": "1000000",
                "required_resource_access": True,
            },
            headers=_authorization(token),
        )
        assert response.status_code == 200
        assert response.json()["state"] == "REJECTED"
        assert (
            "INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED" in response.json()["decision"]["reason_codes"]
        )
        assert len(snapshot_calls) == 2


@pytest.mark.parametrize("failure_call", [1, 2])
def test_snapshot_provider_failure_abstains_without_leaking_reservation(
    tmp_path, failure_call
) -> None:
    intent, mandate = _base(f"snapshot-outage-{failure_call}")
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    calls = 0

    def snapshot_provider(_identity, _intent):
        nonlocal calls
        calls += 1
        if calls == failure_call:
            raise TimeoutError("trusted ledger unavailable")
        return OperationalSnapshot(
            mandate=mandate,
            mandate_signature=sign_mandate(mandate, signing_key),
            trusted_public_key=signing_key.public_key().public_bytes_raw(),
            available_balance=Decimal("1000"),
            observation_fresh=True,
        )

    app, _ = _app(tmp_path / str(failure_call), operational_snapshot_provider=snapshot_provider)
    with TestClient(app) as client:
        result = client.post(
            "/v1/intents/execute",
            json={
                "intent": intent.model_dump(mode="json"),
                "idempotency_key": f"snapshot-outage-key-{failure_call}",
            },
            headers=_authorization(),
        )
        state = client.get(f"/v1/intents/{intent.intent_id}/state", headers=_authorization())

    assert result.status_code == 200
    assert result.json()["state"] == "REJECTED"
    assert result.json()["decision"]["outcome"] == "ABSTAIN"
    assert result.json()["decision"]["reason_codes"] == ["OPERATIONAL_SNAPSHOT_UNAVAILABLE"]
    assert state.status_code == 200
    assert state.json()["reservation_held"] is False
    assert state.json()["events"][-1]["next_state"] == "REJECTED"
    assert calls == failure_call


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
        "migration_state": "DISCOVERED",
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

        updated_record = {**record, "migration_state": "PLANNED"}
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
        assert (
            client.get(
                "/v1/crypto/inventory", headers=_authorization(read_credential["reader"].token)
            ).status_code
            == 200
        )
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


def test_sensitive_crypto_migration_requires_a_second_credential(tmp_path) -> None:
    writer_token = "migration-writer-token-with-more-than-32-characters"
    reviewer_token = "migration-reviewer-token-with-more-than-32-characters"
    credentials = {
        "migration-writer": ApiCredential(
            writer_token, frozenset({"crypto:read", "crypto:write", "crypto:approve"})
        ),
        "migration-reviewer": ApiCredential(
            reviewer_token, frozenset({"crypto:read", "crypto:approve"})
        ),
    }
    app, _ = _app(tmp_path, credentials=credentials)
    base_record = {
        "asset_id": "approval-gated-signer",
        "component": "transaction signer",
        "owner": "security",
        "environment": "production",
        "purpose": "sign institutional operations",
        "algorithm_identifier": "example-signature-algorithm",
        "primitive": "digital-signature",
        "provider": "institution-managed",
        "dependencies": [],
        "migration_state": "DISCOVERED",
        "discovered_at": NOW.isoformat(),
        "last_verified_at": NOW.isoformat(),
        "evidence_refs": ["inventory-review"],
    }
    writer_headers = _authorization(writer_token)
    reviewer_headers = _authorization(reviewer_token)
    asset_path = "/v1/crypto/inventory/approval-gated-signer"
    with TestClient(app) as client:
        created = client.put(asset_path, json={"record": base_record}, headers=writer_headers)
        assert created.status_code == 200
        planned = client.put(
            asset_path,
            json={
                "record": {
                    **base_record,
                    "migration_state": "PLANNED",
                    "target_algorithm": "institution-defined-target-profile",
                    "target_date": "2027-06-30T00:00:00Z",
                },
                "expected_revision": 1,
            },
            headers=writer_headers,
        )
        assert planned.status_code == 200
        in_progress_record = {
            **base_record,
            "migration_state": "IN_PROGRESS",
            "target_algorithm": "institution-defined-target-profile",
            "target_date": "2027-06-30T00:00:00Z",
        }
        in_progress = client.put(
            asset_path,
            json={"record": in_progress_record, "expected_revision": 2},
            headers=writer_headers,
        )
        assert in_progress.status_code == 200
        migrated_record = {**in_progress_record, "migration_state": "MIGRATED"}
        direct = client.put(
            asset_path,
            json={"record": migrated_record, "expected_revision": 3},
            headers=writer_headers,
        )
        assert direct.status_code == 409
        assert direct.json()["detail"] == "CRYPTO_MIGRATION_APPROVAL_REQUIRED"

        requested = client.post(
            f"{asset_path}/migration-requests",
            json={
                "request_id": "migration-change-17",
                "expected_revision": 3,
                "target_state": "MIGRATED",
                "rationale": "Completion evidence reviewed for the target profile.",
                "evidence_refs": ["change-record-2026-17"],
            },
            headers=writer_headers,
        )
        assert requested.status_code == 200
        request_id = requested.json()["request_id"]
        review_queue = client.get(f"{asset_path}/migration-requests", headers=reviewer_headers)
        assert review_queue.status_code == 200
        assert review_queue.json()["history"][-1]["rationale"] == (
            "Completion evidence reviewed for the target profile."
        )
        duplicate_request = client.post(
            f"{asset_path}/migration-requests",
            json={
                "request_id": request_id,
                "expected_revision": 3,
                "target_state": "MIGRATED",
                "rationale": "Completion evidence reviewed for the target profile.",
                "evidence_refs": ["change-record-2026-17"],
            },
            headers=writer_headers,
        )
        assert duplicate_request.status_code == 200
        assert duplicate_request.json()["status"] == "PENDING"
        conflicting_request_id = client.post(
            f"{asset_path}/migration-requests",
            json={
                "request_id": request_id,
                "expected_revision": 3,
                "target_state": "MIGRATED",
                "rationale": "This changed payload must not reuse the request ID.",
                "evidence_refs": ["change-record-2026-17"],
            },
            headers=writer_headers,
        )
        assert conflicting_request_id.status_code == 409
        changed_record = {
            **in_progress_record,
            "purpose": "sign treasury operations under the current profile",
        }
        changed = client.put(
            asset_path,
            json={"record": changed_record, "expected_revision": 3},
            headers=writer_headers,
        )
        assert changed.status_code == 200
        stale_review = client.post(
            f"/v1/crypto/migration-requests/{request_id}/review",
            json={"decision": "APPROVE", "reason": "Review the old revision now."},
            headers=reviewer_headers,
        )
        assert stale_review.status_code == 409
        assert stale_review.json()["detail"] == "CRYPTO_MIGRATION_REQUEST_STALE"

        request_id = "migration-change-18"
        requested = client.post(
            f"{asset_path}/migration-requests",
            json={
                "request_id": request_id,
                "expected_revision": 4,
                "target_state": "MIGRATED",
                "rationale": "Updated completion evidence covers the current revision.",
                "evidence_refs": ["change-record-2026-18"],
            },
            headers=writer_headers,
        )
        assert requested.status_code == 200
        self_review = client.post(
            f"/v1/crypto/migration-requests/{request_id}/review",
            json={"decision": "APPROVE", "reason": "I approve this change after review."},
            headers=writer_headers,
        )
        assert self_review.status_code == 409
        assert self_review.json()["detail"] == "CRYPTO_MIGRATION_SEPARATION_OF_DUTIES"

        approved = client.post(
            f"/v1/crypto/migration-requests/{request_id}/review",
            json={"decision": "APPROVE", "reason": "Independent evidence was reviewed."},
            headers=reviewer_headers,
        )
        assert approved.status_code == 200
        approval_replay = client.post(
            f"/v1/crypto/migration-requests/{request_id}/review",
            json={"decision": "APPROVE", "reason": "Independent evidence was reviewed."},
            headers=reviewer_headers,
        )
        assert approval_replay.status_code == 200
        assert approval_replay.json()["status"] == "APPROVED"
        updated_after_approval = {
            **changed_record,
            "purpose": "sign treasury operations after evidence refresh",
        }
        changed_again = client.put(
            asset_path,
            json={"record": updated_after_approval, "expected_revision": 4},
            headers=writer_headers,
        )
        assert changed_again.status_code == 200
        stale_approved = client.post(
            f"/v1/crypto/migration-requests/{request_id}/review",
            json={"decision": "APPROVE", "reason": "Independent evidence was reviewed."},
            headers=reviewer_headers,
        )
        assert stale_approved.status_code == 409
        assert stale_approved.json()["detail"] == "CRYPTO_MIGRATION_REQUEST_STALE"

        request_id = "migration-change-19"
        replacement = client.post(
            f"{asset_path}/migration-requests",
            json={
                "request_id": request_id,
                "expected_revision": 5,
                "target_state": "MIGRATED",
                "rationale": "Evidence revalidated against the latest inventory revision.",
                "evidence_refs": ["change-record-2026-19"],
            },
            headers=writer_headers,
        )
        assert replacement.status_code == 200
        replacement_approval = client.post(
            f"/v1/crypto/migration-requests/{request_id}/review",
            json={"decision": "APPROVE", "reason": "Latest revision was independently checked."},
            headers=reviewer_headers,
        )
        assert replacement_approval.status_code == 200
        migrated_record = {**updated_after_approval, "migration_state": "MIGRATED"}
        applied = client.put(
            asset_path,
            json={
                "record": migrated_record,
                "expected_revision": 5,
                "approval_request_id": request_id,
            },
            headers=writer_headers,
        )
        assert applied.status_code == 200
        assert applied.json()["snapshot"]["revision"] == 6
        applied_replay = client.put(
            asset_path,
            json={
                "record": migrated_record,
                "expected_revision": 5,
                "approval_request_id": request_id,
            },
            headers=writer_headers,
        )
        assert applied_replay.json()["accepted"] is False
        assert (
            client.put(
                asset_path,
                json={
                    "record": {**migrated_record, "owner": "changed"},
                    "expected_revision": 5,
                    "approval_request_id": request_id,
                },
                headers=writer_headers,
            ).status_code
            == 409
        )
        retirement = client.post(
            f"{asset_path}/migration-requests",
            json={
                "request_id": "migration-change-20",
                "expected_revision": 6,
                "target_state": "RETIRED",
                "rationale": "Retire this entry after system decommissioning.",
                "evidence_refs": ["decommission-record-1"],
            },
            headers=writer_headers,
        )
        assert retirement.status_code == 200
        rejected = client.post(
            "/v1/crypto/migration-requests/migration-change-20/review",
            json={"decision": "REJECT", "reason": "Retirement evidence is incomplete."},
            headers=reviewer_headers,
        )
        assert rejected.status_code == 200
        retirement_attempt = client.put(
            asset_path,
            json={
                "record": {**migrated_record, "migration_state": "RETIRED"},
                "expected_revision": 6,
                "approval_request_id": "migration-change-20",
            },
            headers=writer_headers,
        )
        assert retirement_attempt.status_code == 409

        history = client.get(f"{asset_path}/migration-requests", headers=writer_headers)
        assert [item["status"] for item in history.json()["history"]] == [
            "PENDING",
            "STALE",
            "PENDING",
            "APPROVED",
            "STALE",
            "PENDING",
            "APPROVED",
            "APPLIED",
            "PENDING",
            "REJECTED",
        ]

    reopened, _ = _app(tmp_path, credentials=credentials)
    with TestClient(reopened) as client:
        restored = client.get(f"{asset_path}/migration-requests", headers=writer_headers)
        assert restored.status_code == 200
        assert [item["status"] for item in restored.json()["history"]][-1] == "REJECTED"


def test_crypto_ownership_handoff_requires_current_owner_and_target_acceptance(tmp_path) -> None:
    current_token = "ownership-current-token-with-more-than-32-characters"
    target_token = "ownership-target-token-with-more-than-32-characters"
    other_token = "ownership-other-token-with-more-than-32-characters"
    credentials = {
        "owner-alpha": ApiCredential(
            current_token, frozenset({"crypto:read", "crypto:write", "crypto:ownership"})
        ),
        "owner-beta": ApiCredential(
            target_token,
            frozenset({"crypto:read", "crypto:write", "crypto:accept", "crypto:ownership"}),
        ),
        "owner-gamma": ApiCredential(other_token, frozenset({"crypto:accept", "crypto:ownership"})),
    }
    app, _ = _app(tmp_path, credentials=credentials)
    asset_path = "/v1/crypto/inventory/key-manager-1"
    record = {
        "asset_id": "key-manager-1",
        "component": "institutional key manager",
        "owner": "digital-assets-operations",
        "owner_principal_id": "owner-alpha",
        "environment": "production",
        "purpose": "manage signing keys",
        "algorithm_identifier": "example-signature-algorithm",
        "primitive": "digital-signature",
        "provider": "institution-managed",
        "dependencies": [],
        "discovered_at": NOW.isoformat(),
        "last_verified_at": NOW.isoformat(),
        "evidence_refs": ["inventory-review-1"],
    }
    current_headers = _authorization(current_token)
    target_headers = _authorization(target_token)
    other_headers = _authorization(other_token)
    with TestClient(app) as client:
        created = client.put(asset_path, json={"record": record}, headers=current_headers)
        assert created.status_code == 200
        bypass = client.put(
            asset_path,
            json={
                "record": {**record, "owner": "new-team", "owner_principal_id": "owner-beta"},
                "expected_revision": 1,
            },
            headers=current_headers,
        )
        assert bypass.status_code == 409
        assert bypass.json()["detail"] == "CRYPTO_OWNERSHIP_TRANSFER_REQUIRED"

        payload = {
            "request_id": "owner-handoff-1",
            "expected_revision": 1,
            "proposed_owner": "tokenization-operations",
            "proposed_owner_principal_id": "owner-beta",
            "rationale": "Accountability moves with the key-service support team.",
            "evidence_refs": ["ownership-review-2026-1"],
        }
        wrong_requester = client.post(
            f"{asset_path}/ownership-requests", json=payload, headers=other_headers
        )
        assert wrong_requester.status_code == 409
        assert wrong_requester.json()["detail"] == "CRYPTO_OWNERSHIP_REQUESTER_NOT_CURRENT_OWNER"

        requested = client.post(
            f"{asset_path}/ownership-requests", json=payload, headers=current_headers
        )
        assert requested.status_code == 200
        duplicate = client.post(
            f"{asset_path}/ownership-requests", json=payload, headers=current_headers
        )
        assert duplicate.json()["status"] == "PENDING"
        queue = client.get(f"{asset_path}/ownership-requests", headers=target_headers)
        assert queue.status_code == 200
        assert queue.json()["history"][-1]["previous_owner"] == "digital-assets-operations"

        wrong_target = client.post(
            "/v1/crypto/ownership-requests/owner-handoff-1/respond",
            json={"decision": "ACCEPT", "reason": "I accept this ownership transfer."},
            headers=other_headers,
        )
        assert wrong_target.status_code == 409
        accepted = client.post(
            "/v1/crypto/ownership-requests/owner-handoff-1/respond",
            json={"decision": "ACCEPT", "reason": "I accept this ownership transfer."},
            headers=target_headers,
        )
        assert accepted.status_code == 200
        assert accepted.json()["request"]["status"] == "APPLIED"
        assert accepted.json()["snapshot"]["revision"] == 2
        assert accepted.json()["snapshot"]["record"]["owner_principal_id"] == "owner-beta"

        replay = client.post(
            "/v1/crypto/ownership-requests/owner-handoff-1/respond",
            json={"decision": "ACCEPT", "reason": "I accept this ownership transfer."},
            headers=target_headers,
        )
        assert replay.json()["request"]["status"] == "APPLIED"
        assert replay.json()["snapshot"]["revision"] == 2

        stale = client.post(
            f"{asset_path}/ownership-requests",
            json={
                **payload,
                "request_id": "owner-handoff-2",
                "expected_revision": 2,
                "proposed_owner": "security-operations",
                "proposed_owner_principal_id": "owner-gamma",
            },
            headers=target_headers,
        )
        assert stale.status_code == 200
        changed = client.put(
            asset_path,
            json={
                "record": {**accepted.json()["snapshot"]["record"], "purpose": "updated scope"},
                "expected_revision": 2,
            },
            headers=target_headers,
        )
        assert changed.status_code == 200
        stale_acceptance = client.post(
            "/v1/crypto/ownership-requests/owner-handoff-2/respond",
            json={"decision": "ACCEPT", "reason": "I accept the new ownership transfer."},
            headers=other_headers,
        )
        assert stale_acceptance.status_code == 409
        assert stale_acceptance.json()["detail"] == "CRYPTO_OWNERSHIP_REQUEST_STALE"
        history = client.get(f"{asset_path}/ownership-requests", headers=target_headers)
        assert [item["status"] for item in history.json()["history"]] == [
            "PENDING",
            "APPLIED",
            "PENDING",
            "STALE",
        ]


def test_crypto_discovery_ingest_requires_fresh_trusted_signed_report(tmp_path) -> None:
    token = "discovery-ingest-token-with-more-than-32-characters"
    source_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("2a" * 32))
    credentials = {
        "inventory-writer": ApiCredential(token, frozenset({"crypto:discover", "crypto:read"}))
    }
    source_id = "inventory-scanner-prod"
    app, _ = _app(
        tmp_path,
        credentials=credentials,
        trusted_discovery_keys={source_id: source_key.public_key().public_bytes_raw()},
    )
    record = CryptoInventoryRecord.model_validate(
        {
            "asset_id": "tls-edge-1",
            "component": "edge tls endpoint",
            "owner": "platform-security",
            "owner_principal_id": "inventory-writer",
            "environment": "production",
            "purpose": "terminate inbound tls",
            "algorithm_identifier": "example-key-exchange",
            "primitive": "key-establishment",
            "provider": "scanner-fixture",
            "dependencies": [],
            "discovered_at": NOW.isoformat(),
            "last_verified_at": NOW.isoformat(),
            "evidence_refs": ["scan-run-42"],
        }
    )
    report = CryptoDiscoveryReport(
        report_id="scan-run-42-record-1",
        source_id=source_id,
        generated_at=NOW,
        record=record,
    )
    signed = {
        "report": report.model_dump(mode="json"),
        "signature": source_key.sign(canonical_json(report)).hex(),
    }
    with TestClient(app) as client:
        invalid = {**signed, "report": {**signed["report"], "source_id": "forged-source"}}
        response = client.post(
            "/v1/crypto/discovery-reports/ingest", json=invalid, headers=_authorization(token)
        )
        assert response.status_code == 403
        forged = {**signed, "signature": "00" * 64}
        response = client.post(
            "/v1/crypto/discovery-reports/ingest", json=forged, headers=_authorization(token)
        )
        assert response.status_code == 422
        expired_report = report.model_copy(update={"generated_at": NOW.replace(year=2025)})
        expired = {
            "report": expired_report.model_dump(mode="json"),
            "signature": source_key.sign(canonical_json(expired_report)).hex(),
        }
        response = client.post(
            "/v1/crypto/discovery-reports/ingest", json=expired, headers=_authorization(token)
        )
        assert response.status_code == 409
        imported = client.post(
            "/v1/crypto/discovery-reports/ingest", json=signed, headers=_authorization(token)
        )
        assert imported.status_code == 200
        assert imported.json()["signature_verified"] is True
        assert imported.json()["snapshot"]["revision"] == 1
        conflicting_report = report.model_copy(
            update={"record": record.model_copy(update={"purpose": "changed purpose"})}
        )
        conflict = {
            "report": conflicting_report.model_dump(mode="json"),
            "signature": source_key.sign(canonical_json(conflicting_report)).hex(),
        }
        conflict_response = client.post(
            "/v1/crypto/discovery-reports/ingest", json=conflict, headers=_authorization(token)
        )
        assert conflict_response.status_code == 409
        assert conflict_response.json()["detail"] == "CRYPTO_DISCOVERY_REPORT_ID_CONFLICT"
        replay = client.post(
            "/v1/crypto/discovery-reports/ingest", json=signed, headers=_authorization(token)
        )
        assert replay.status_code == 200
        assert replay.json()["snapshot"]["revision"] == 1
        attestations = client.get(
            "/v1/crypto/inventory/tls-edge-1/discovery-attestations",
            headers=_authorization(token),
        )
        assert attestations.status_code == 200
        assert len(attestations.json()["attestations"]) == 1
        assert attestations.json()["attestations"][0]["source_id"] == source_id


def test_crypto_discovery_trust_keys_are_scoped_to_tenant(tmp_path) -> None:
    token_a = "discovery-tenant-a-token-with-more-than-32-characters"
    token_b = "discovery-tenant-b-token-with-more-than-32-characters"
    source_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("6a" * 32))
    credentials = {
        "tenant-a-writer": ApiCredential(
            token_a, frozenset({"crypto:discover"}), tenant_id="institution-a"
        ),
        "tenant-b-writer": ApiCredential(
            token_b, frozenset({"crypto:discover"}), tenant_id="institution-b"
        ),
    }
    with pytest.raises(ValueError, match="configured per tenant"):
        _app(
            tmp_path / "global-keys",
            credentials=credentials,
            trusted_discovery_keys={
                "inventory-scanner-prod": source_key.public_key().public_bytes_raw()
            },
        )
    app, _ = _app(
        tmp_path,
        credentials=credentials,
        trusted_discovery_keys={
            "institution-a": {
                "inventory-scanner-prod": source_key.public_key().public_bytes_raw()
            }
        },
    )
    record = CryptoInventoryRecord.model_validate(
        {
            "asset_id": "tenant-a-edge-1",
            "component": "edge tls endpoint",
            "owner": "platform-security",
            "owner_principal_id": "tenant-a-writer",
            "environment": "production",
            "purpose": "terminate inbound tls",
            "algorithm_identifier": "example-key-exchange",
            "primitive": "key-establishment",
            "provider": "scanner-fixture",
            "dependencies": [],
            "discovered_at": NOW.isoformat(),
            "last_verified_at": NOW.isoformat(),
            "evidence_refs": ["tenant-a-scan"],
        }
    )
    report = CryptoDiscoveryReport(
        report_id="tenant-a-scan-report",
        source_id="inventory-scanner-prod",
        generated_at=NOW,
        record=record,
    )
    signed = {
        "report": report.model_dump(mode="json"),
        "signature": source_key.sign(canonical_json(report)).hex(),
    }
    with TestClient(app) as client:
        accepted = client.post(
            "/v1/crypto/discovery-reports/ingest",
            json=signed,
            headers=_authorization(token_a),
        )
        denied = client.post(
            "/v1/crypto/discovery-reports/ingest",
            json=signed,
            headers=_authorization(token_b),
        )

    assert accepted.status_code == 200
    assert denied.status_code == 403
    assert denied.json()["detail"] == "CRYPTO_DISCOVERY_SOURCE_UNTRUSTED"


def test_reconciliation_uses_configured_ledger_and_stored_execution(tmp_path) -> None:
    token = "tenant-ledger-reconcile-token-with-more-than-32-characters"
    credentials = {
        "ledger-operator": ApiCredential(
            token,
            frozenset({"execute", "reconcile"}),
            tenant_id="institution-ledger",
        )
    }
    provider_calls = []
    snapshot_calls = []
    intent, mandate = _base("institutional-ledger-api")
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5c" * 32))
    observation = Observation(
        observation_id="ledger-reconciliation-observation",
        source="independent-infrastructure-observer",
        subject=intent.resource_id,
        status="AVAILABLE",
        observed_at=NOW,
        provenance="institution-owned observation provider",
    )
    domain_observation = observation.model_copy(
        update={
            "observation_id": "ledger-reconciliation-domain-observation",
            "subject": intent.domain,
            "provenance": "institution-owned network observation provider",
        }
    )

    def snapshot_provider(identity, requested_intent):
        snapshot_calls.append(
            (identity.tenant_id, identity.principal_id, requested_intent.intent_id)
        )
        return OperationalSnapshot(
            mandate=mandate,
            mandate_signature=sign_mandate(mandate, signing_key),
            trusted_public_key=signing_key.public_key().public_bytes_raw(),
            available_balance=Decimal("1000"),
                observations=(observation, domain_observation),
        )

    def ledger_provider(identity, intent):
        provider_calls.append((identity.tenant_id, identity.principal_id, intent.intent_id))
        return InstitutionalLedgerEntry(
            ledger_entry_id="institutional-ledger-001",
            source="institution-ledger-adapter",
            intent_id=intent.intent_id,
            status="SETTLED",
            beneficiary=intent.beneficiary,
            asset=intent.asset,
            amount=intent.amount,
            observed_at=NOW,
        )

    app, signing_key = _app(
        tmp_path,
        credentials=credentials,
        operational_snapshot_provider=snapshot_provider,
        institutional_ledger_entry_provider=ledger_provider,
    )
    with TestClient(app) as client:
        executed = client.post(
            "/v1/intents/execute",
            json={
                "intent": intent.model_dump(mode="json"),
                "idempotency_key": "institutional-ledger-api-key",
            },
            headers=_authorization(token),
        )
        assert executed.status_code == 200
        receipt = executed.json()["receipt"]
        caller_assertions = client.post(
            "/v1/reconciliations",
            json={
                "intent": intent.model_dump(mode="json"),
                "execution": receipt,
                "ledger_entry": None,
            },
            headers=_authorization(token),
        )
        assert caller_assertions.status_code == 422
        reconciled = client.post(
            "/v1/reconciliations",
            json={
                "intent": intent.model_dump(mode="json"),
                "execution": None,
                "ledger_entry": None,
            },
            headers=_authorization(token),
        )
        latest_record = client.get(
            f"/v1/reconciliations/{intent.intent_id}", headers=_authorization(token)
        )
        reconciliation_history = client.get(
            f"/v1/reconciliations/{intent.intent_id}/history",
            headers=_authorization(token),
        )
        empty_reconciliation_page = client.get(
            f"/v1/reconciliations/{intent.intent_id}/history?after_sequence=999",
            headers=_authorization(token),
        )
        modified_intent = intent.model_copy(update={"action": "substituted-action"})
        mismatched_intent = client.post(
            "/v1/reconciliations",
            json={
                "intent": modified_intent.model_dump(mode="json"),
                "execution": None,
                "ledger_entry": None,
            },
            headers=_authorization(token),
        )

    assert reconciled.status_code == 200
    assert reconciled.json()["status"] == "MATCHED"
    assert reconciled.json()["ledger_source"] == "institution-ledger-adapter"
    assert latest_record.status_code == 200
    stored = latest_record.json()["record"]
    assert stored["source_mode"] == "SOURCE_BACKED"
    assert stored["reconciled_by"] == "ledger-operator"
    assert stored["execution"]["intent_id"] == intent.intent_id
    assert stored["ledger_entry"]["source"] == "institution-ledger-adapter"
    assert stored["observations"][0]["source"] == "independent-infrastructure-observer"
    assert reconciliation_history.status_code == 200
    assert len(reconciliation_history.json()["records"]) == 1
    assert reconciliation_history.json()["has_more"] is False
    assert reconciliation_history.json()["next_after_sequence"] == (
        reconciliation_history.json()["records"][0]["sequence"]
    )
    assert empty_reconciliation_page.status_code == 200
    assert empty_reconciliation_page.json()["records"] == []
    assert empty_reconciliation_page.json()["has_more"] is False
    assert mismatched_intent.status_code == 409
    assert provider_calls == [
        ("institution-ledger", "ledger-operator", intent.intent_id)
    ]
    assert snapshot_calls == [
        ("institution-ledger", "ledger-operator", intent.intent_id),
        ("institution-ledger", "ledger-operator", intent.intent_id),
        ("institution-ledger", "ledger-operator", intent.intent_id),
    ]
    tenant_database_path = app.state.api_service.tenant_stores["institution-ledger"].path
    reopened_store = LifecycleStore(tenant_database_path)
    try:
        persisted_history = reopened_store.reconciliation_history(intent.intent_id)
        assert len(persisted_history) == 1
        assert persisted_history[0][1].result.status == "MATCHED"
    finally:
        reopened_store.close()
