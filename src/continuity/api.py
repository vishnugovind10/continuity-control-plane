"""Authenticated local-reference HTTP API; provider writes remain fixture-only."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import os
import sqlite3
from collections import defaultdict
from collections.abc import Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from threading import Lock, RLock
from time import perf_counter
from typing import Literal
from urllib.parse import urlparse

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from jwt.exceptions import InvalidTokenError, PyJWKClientConnectionError, PyJWKClientError
from pydantic import Field
from starlette.middleware.cors import CORSMiddleware

from continuity.adapters import (
    HttpJsonExecutionAdapter,
    HttpJsonInstitutionalLedgerReader,
    HttpJsonOperationalSnapshotProvider,
    HttpJsonRecoveryEvidenceReader,
    SignedRecoveryEvidenceVerifier,
)
from continuity.engine import (
    assess_crypto_inventory,
    intent_digest,
    reconcile_ledger,
    verify_crypto_discovery_signature,
    verify_evidence,
)
from continuity.gateway import (
    ExecutionAdapter,
    ExecutionGateway,
    FixtureAdapter,
    OperationalSnapshot,
)
from continuity.models import (
    CryptoDiscoverySubmission,
    CryptoInventoryAssessmentRequest,
    CryptoInventoryWriteRequest,
    CryptoMigrationRequestRecord,
    CryptoMigrationRequestSubmission,
    CryptoMigrationReviewRequest,
    CryptoOwnershipRequestRecord,
    CryptoOwnershipRequestSubmission,
    CryptoOwnershipResponseRequest,
    Decision,
    EvidenceBundle,
    ExecutionReceipt,
    InstitutionalLedgerEntry,
    Intent,
    Mandate,
    Observation,
    PolicyApproval,
    PolicyApprovalReviewRequest,
    PolicyApprovalStatus,
    PolicyApprovalSubmission,
    Reconciliation,
    ReconciliationRecord,
    ReconciliationRules,
    RecoveryEvidenceVerification,
    RecoveryKind,
    RecoveryRequest,
    RecoveryRequestStatus,
    RecoveryRequestSubmission,
    RecoveryReviewRequest,
    SignatureEnvelope,
    StateEvent,
    StrictModel,
)
from continuity.scenarios import SCENARIOS, run_scenario
from continuity.state import LifecycleConflict, LifecycleStore, tenant_database_path


class RequestBodyLimitMiddleware:
    """Bound request bodies before the framework parses them."""

    def __init__(self, app, max_request_bytes: int) -> None:
        self.app = app
        self.max_request_bytes = max_request_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_length = next(
            (
                value
                for name, value in scope.get("headers", ())
                if name.lower() == b"content-length"
            ),
            None,
        )
        if raw_length is not None:
            try:
                declared_length = int(raw_length)
            except ValueError:
                await self._reject(send, 400, "invalid content length")
                return
            if declared_length < 0:
                await self._reject(send, 400, "invalid content length")
                return
            if declared_length > self.max_request_bytes:
                await self._reject(send, 413, "request body exceeds configured size limit")
                return

        body = bytearray()
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.max_request_bytes:
                await self._reject(send, 413, "request body exceeds configured size limit")
                return
            body.extend(chunk)
            more_body = message.get("more_body", False)

        delivered = False

        async def replay_body():
            nonlocal delivered
            if delivered:
                return {"type": "http.request", "body": b"", "more_body": False}
            delivered = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay_body, send)

    @staticmethod
    async def _reject(send, code: int, message: str) -> None:
        payload = json.dumps({"detail": message}, separators=(",", ":")).encode()
        await send(
            {
                "type": "http.response.start",
                "status": code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})


class ApiRequestMetrics:
    """Bounded-cardinality request counters and latency histogram."""

    buckets = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10)

    def __init__(self) -> None:
        self._lock = Lock()
        self._active = 0
        self._requests: dict[tuple[str, str, int], int] = defaultdict(int)
        self._histogram: dict[tuple[str, str], list[int]] = defaultdict(
            lambda: [0] * len(self.buckets)
        )
        self._duration_sum: dict[tuple[str, str], float] = defaultdict(float)
        self._duration_count: dict[tuple[str, str], int] = defaultdict(int)

    def begin(self) -> None:
        with self._lock:
            self._active += 1

    def finish(self, method: str, route: str, status_code: int, duration: float) -> None:
        with self._lock:
            self._active = max(0, self._active - 1)
            self._requests[(method, route, status_code)] += 1
            key = (method, route)
            for index, boundary in enumerate(self.buckets):
                if duration <= boundary:
                    self._histogram[key][index] += 1
            self._duration_sum[key] += duration
            self._duration_count[key] += 1

    @staticmethod
    def _label(value: str) -> str:
        return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')

    def render(self) -> str:
        with self._lock:
            requests = sorted(self._requests.items())
            histograms = sorted(self._histogram.items())
            duration_sums = dict(self._duration_sum)
            duration_counts = dict(self._duration_count)
            active = self._active
        output = [
            "# HELP continuity_http_requests_total Total HTTP requests.",
            "# TYPE continuity_http_requests_total counter",
        ]
        for (method, route, status_code), count in requests:
            labels = (
                f'method="{self._label(method)}",route="{self._label(route)}",'
                f'status="{status_code}"'
            )
            output.append(f"continuity_http_requests_total{{{labels}}} {count}")
        output.extend(
            [
                "# HELP continuity_http_request_duration_seconds HTTP request duration.",
                "# TYPE continuity_http_request_duration_seconds histogram",
            ]
        )
        for (method, route), counts in histograms:
            labels = f'method="{self._label(method)}",route="{self._label(route)}"'
            for index, boundary in enumerate(self.buckets):
                output.append(
                    f'continuity_http_request_duration_seconds_bucket{{{labels},le="{boundary}"}} '
                    f"{counts[index]}"
                )
            output.append(
                f'continuity_http_request_duration_seconds_bucket{{{labels},le="+Inf"}} '
                f"{duration_counts[(method, route)]}"
            )
            output.append(
                f"continuity_http_request_duration_seconds_sum{{{labels}}} "
                f"{duration_sums[(method, route)]:.9f}"
            )
            output.append(
                f"continuity_http_request_duration_seconds_count{{{labels}}} "
                f"{duration_counts[(method, route)]}"
            )
        output.extend(
            [
                "# HELP continuity_http_requests_in_flight Current active HTTP requests.",
                "# TYPE continuity_http_requests_in_flight gauge",
                f"continuity_http_requests_in_flight {active}",
                "",
            ]
        )
        return "\n".join(output)


class RequestMetricsMiddleware:
    """Measure route templates only; never record request or identity data."""

    def __init__(self, app, metrics: ApiRequestMetrics) -> None:
        self.app = app
        self.metrics = metrics

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = perf_counter()
        status_code = 500
        self.metrics.begin()

        async def observe_response(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, observe_response)
        finally:
            route = scope.get("route")
            route_template = getattr(route, "path", "unmatched")
            method = scope.get("method", "UNKNOWN").upper()
            self.metrics.finish(method, route_template, status_code, perf_counter() - started)


class RequestConcurrencyMiddleware:
    """Bound simultaneous work per process and reject excess load promptly."""

    def __init__(self, app, *, capacity: int, wait_seconds: float) -> None:
        self.app = app
        self.capacity = capacity
        self.wait_seconds = wait_seconds
        self._semaphore = asyncio.Semaphore(capacity)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or scope.get("path") in {"/health", "/ready"}:
            await self.app(scope, receive, send)
            return
        try:
            await asyncio.wait_for(self._semaphore.acquire(), timeout=self.wait_seconds)
        except TimeoutError:
            payload = json.dumps({"detail": "API request capacity reached"}).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": status.HTTP_503_SERVICE_UNAVAILABLE,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode()),
                        (b"retry-after", b"1"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": payload})
            return
        try:
            await self.app(scope, receive, send)
        finally:
            self._semaphore.release()


API_SCOPES = frozenset(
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
        "crypto:ownership",
        "crypto:accept",
        "crypto:discover",
    }
)


@dataclass(frozen=True)
class ApiCredential:
    token: str
    scopes: frozenset[str]
    tenant_id: str = "default"


@dataclass(frozen=True)
class ApiPrincipal:
    service: ApiService
    credential_id: str


@dataclass(frozen=True)
class ApiIdentity:
    principal_id: str
    tenant_id: str
    scopes: frozenset[str]


OperationalSnapshotProvider = Callable[[ApiIdentity, Intent], OperationalSnapshot]
RecoveryEvidenceVerifier = Callable[
    [ApiIdentity, RecoveryRequest], RecoveryEvidenceVerification
]
InstitutionalLedgerEntryProvider = Callable[
    [ApiIdentity, Intent], InstitutionalLedgerEntry | None
]


class JwtKeyUnavailable(RuntimeError):
    """The configured identity provider's JWKS endpoint cannot be reached."""


def _configured_browser_origins(raw_origins: str) -> list[str]:
    origins: list[str] = []
    for value in (origin.strip() for origin in raw_origins.split(",")):
        if not value:
            continue
        parsed = urlparse(value)
        local = parsed.hostname is not None and parsed.hostname.lower() == "localhost"
        if parsed.hostname is not None:
            try:
                local = local or ipaddress.ip_address(parsed.hostname).is_loopback
            except ValueError:
                pass
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if (
            parsed.scheme not in ({"https", "http"} if local else {"https"})
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or value.rstrip("/") != origin
        ):
            raise ValueError("browser origins must be exact HTTPS origins (localhost may use HTTP)")
        origins.append(origin)
    return list(dict.fromkeys(origins))


@dataclass(frozen=True)
class JwtAccessTokenAuthenticator:
    issuer: str
    audience: str
    tenant_claim: str
    jwks_client: PyJWKClient
    algorithms: tuple[str, ...] = ("RS256",)
    allowed_client_ids: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if self.allowed_client_ids is not None and (
            not self.allowed_client_ids
            or any(
                not client_id.strip() or client_id != client_id.strip()
                for client_id in self.allowed_client_ids
            )
        ):
            raise ValueError("OIDC allowed client IDs must be nonempty and trimmed")

    @classmethod
    def from_config(
        cls,
        *,
        issuer: str,
        audience: str,
        jwks_uri: str,
        tenant_claim: str = "tenant_id",
        allowed_client_ids: frozenset[str] | None = None,
    ) -> JwtAccessTokenAuthenticator:
        issuer_url = urlparse(issuer)
        jwks_url = urlparse(jwks_uri)
        if issuer_url.scheme != "https" or not issuer_url.netloc:
            raise ValueError("OIDC issuer must use HTTPS")
        if not audience.strip() or not tenant_claim.strip():
            raise ValueError("OIDC audience and tenant claim are required")
        if jwks_url.scheme != "https" or not jwks_url.netloc:
            raise ValueError("OIDC JWKS URI must use HTTPS")
        client = PyJWKClient(
            jwks_uri,
            cache_jwk_set=True,
            lifespan=300,
            timeout=5,
            cooldown_duration=30,
        )
        return cls(
            issuer,
            audience,
            tenant_claim,
            client,
            allowed_client_ids=allowed_client_ids,
        )

    def authenticate(self, token: str) -> ApiIdentity:
        try:
            header = jwt.get_unverified_header(token)
            if (
                header.get("typ") != "at+jwt"
                or header.get("alg") not in self.algorithms
                or not header.get("kid")
            ):
                raise InvalidTokenError("unsupported JWT type, algorithm, or missing key ID")
            signing_key = self.jwks_client.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=list(self.algorithms),
                audience=self.audience,
                issuer=self.issuer,
                leeway=30,
                options={"require": ["exp", "iss", "aud", "sub", "iat", "jti", "client_id"]},
            )
        except PyJWKClientConnectionError as error:
            raise JwtKeyUnavailable from error
        except (InvalidTokenError, PyJWKClientError, ValueError) as error:
            raise ValueError("invalid bearer token") from error

        principal_id = claims.get("sub")
        tenant_id = claims.get(self.tenant_claim)
        if (
            not isinstance(principal_id, str)
            or not principal_id.strip()
            or not isinstance(tenant_id, str)
            or not tenant_id.strip()
            or len(tenant_id) > 128
            or not isinstance(claims.get("client_id"), str)
            or not claims["client_id"].strip()
            or not isinstance(claims.get("jti"), str)
            or not claims["jti"].strip()
        ):
            raise ValueError("required subject, tenant, client, or token ID is missing")
        if (
            self.allowed_client_ids is not None
            and claims["client_id"] not in self.allowed_client_ids
        ):
            raise ValueError("client application is not allowed")
        scope_claim = claims.get("scope", claims.get("scp", ""))
        if isinstance(scope_claim, str):
            scopes = frozenset(scope_claim.split())
        elif isinstance(scope_claim, list) and all(isinstance(item, str) for item in scope_claim):
            scopes = frozenset(scope_claim)
        else:
            raise ValueError("scope claim must be a string or string array")
        return ApiIdentity(principal_id, tenant_id, scopes)


class IntentRequest(StrictModel):
    intent: Intent
    mandate: Mandate | None = None
    mandate_signature: SignatureEnvelope | None = None
    mandate_chain: tuple[Mandate, ...] = ()
    mandate_chain_signatures: tuple[SignatureEnvelope, ...] = ()
    current_exposure: Decimal = Field(default=Decimal("0"), ge=0)
    institutional_limit: Decimal | None = Field(default=None, ge=0)
    available_balance: Decimal = Field(default=Decimal("0"), ge=0)
    required_resource_access: bool = True
    crypto_negotiated: str = "UNKNOWN"
    require_hybrid: bool = False


class ExecuteRequest(IntentRequest):
    idempotency_key: str = Field(min_length=1, max_length=200)
    approval_request_id: str | None = Field(default=None, min_length=1, max_length=256)


class ReconciliationRequest(StrictModel):
    intent: Intent
    execution: ExecutionReceipt | None
    ledger_entry: InstitutionalLedgerEntry | None
    rules: ReconciliationRules = Field(default_factory=ReconciliationRules)


class VerifyEvidenceRequest(StrictModel):
    evidence_bundle: EvidenceBundle


class ExecutionResolutionRequest(StrictModel):
    event_id: str = Field(min_length=1, max_length=256)
    outcome: Literal["EXECUTED", "FAILED"]
    occurred_at: datetime
    evidence_refs: tuple[str, ...] = Field(min_length=1, max_length=32)
    idempotency_key: str = Field(min_length=1, max_length=256)


class SettlementRecordRequest(StrictModel):
    event_id: str = Field(min_length=1, max_length=256)
    occurred_at: datetime
    evidence_refs: tuple[str, ...] = Field(min_length=1, max_length=32)
    idempotency_key: str = Field(min_length=1, max_length=256)


@dataclass
class ApiService:
    credentials: Mapping[str, ApiCredential]
    trusted_public_key: bytes
    store: LifecycleStore
    adapter: ExecutionAdapter
    execution_adapters_by_tenant: Mapping[str, ExecutionAdapter] | None
    clock: Callable[[], datetime]
    trusted_discovery_keys: Mapping[str, Mapping[str, bytes]]
    database_path: str
    tenant_stores: dict[str, LifecycleStore]
    tenant_store_lock: RLock
    allowed_tenants: frozenset[str]
    deployment_profile: str = "reference"
    jwt_authenticator: JwtAccessTokenAuthenticator | None = None
    operational_snapshot_provider: OperationalSnapshotProvider | None = None
    recovery_evidence_verifier: RecoveryEvidenceVerifier | None = None
    institutional_ledger_entry_provider: InstitutionalLedgerEntryProvider | None = None
    recovery_evidence_max_age_seconds: int = 60
    recovery_evidence_future_skew_seconds: int = 30
    actor_id: str | None = None
    identity: ApiIdentity | None = None

    def authenticate(self, token: str) -> ApiIdentity | None:
        if self.jwt_authenticator is not None:
            try:
                return self.jwt_authenticator.authenticate(token)
            except JwtKeyUnavailable:
                raise
            except ValueError:
                return None
        for credential_id, configured in self.credentials.items():
            if hmac.compare_digest(token, configured.token):
                return ApiIdentity(credential_id, configured.tenant_id, configured.scopes)
        return None

    def for_tenant(self, tenant_id: str) -> ApiService:
        """Return a request-scoped service over the credential's isolated SQLite store."""
        if tenant_id == "default":
            return self
        with self.tenant_store_lock:
            store = self.tenant_stores.get(tenant_id)
            if store is None:
                tenant_database = tenant_database_path(self.database_path, tenant_id)
                store = LifecycleStore(tenant_database)
                self.tenant_stores[tenant_id] = store
            return replace(self, store=store)

    def close(self) -> None:
        with self.tenant_store_lock:
            stores = {id(store): store for store in self.tenant_stores.values()}
            stores[id(self.store)] = self.store
            for store in stores.values():
                store.close()

    def snapshot(self, request: IntentRequest) -> OperationalSnapshot:
        if self.operational_snapshot_provider is not None:
            if self.identity is None:
                raise RuntimeError("authenticated identity is required for an operational snapshot")
            return self.operational_snapshot_provider(self.identity, request.intent)
        if request.mandate is None or request.mandate_signature is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    "mandate and signature are required without an operational snapshot provider"
                ),
            )
        observations = self.store.observations(
            subjects=(request.intent.resource_id, request.intent.domain)
        )
        return OperationalSnapshot(
            mandate=request.mandate,
            mandate_signature=request.mandate_signature,
            trusted_public_key=self.trusted_public_key,
            current_exposure=request.current_exposure,
            institutional_limit=request.institutional_limit,
            available_balance=request.available_balance,
            required_resource_access=request.required_resource_access,
            observations=observations,
            crypto_negotiated=request.crypto_negotiated,
            require_hybrid=request.require_hybrid,
            mandate_chain=request.mandate_chain,
            mandate_chain_signatures=request.mandate_chain_signatures,
        )

    def gateway(
        self,
        request: IntentRequest,
        *,
        approval_request: PolicyApproval | None = None,
    ) -> ExecutionGateway:
        adapter = self.adapter
        if self.execution_adapters_by_tenant is not None:
            tenant_id = self.identity.tenant_id if self.identity is not None else None
            if tenant_id not in self.execution_adapters_by_tenant:
                raise RuntimeError(
                    "no execution adapter is configured for the authenticated tenant"
                )
            adapter = self.execution_adapters_by_tenant[tenant_id]
        return ExecutionGateway(
            snapshots=lambda: self.snapshot(request),
            clock=self.clock,
            lifecycle=self.store,
            adapter=adapter,
            approved_condition=approval_request.condition if approval_request else None,
            approval_request_id=approval_request.request_id if approval_request else None,
            approval_decision_id=approval_request.decision_id if approval_request else None,
        )

    def evaluate(self, request: IntentRequest) -> Decision:
        self.store.bind_api_intent(
            request.intent,
            bound_by=self.actor_id or "unknown",
            bound_at=self.clock(),
        )
        decision = self.gateway(request).evaluate_request(request.intent)
        self.store.save_decision(decision)
        return decision


def _read_secret_setting(name: str, default: str = "") -> str:
    """Read a sensitive config value inline or from a mounted secret file."""
    inline_value = os.environ.get(name, "")
    file_path = os.environ.get(f"{name}_FILE", "").strip()
    if inline_value.strip() and file_path:
        raise RuntimeError(f"configure only {name} or {name}_FILE")
    if not file_path:
        return inline_value or default
    try:
        content = Path(file_path).read_bytes()
    except OSError as error:
        raise RuntimeError(f"could not read {name}_FILE") from error
    if len(content) > 1_048_576:
        raise RuntimeError(f"{name}_FILE exceeds the 1 MiB configuration limit")
    try:
        return content.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"{name}_FILE must contain UTF-8 text") from error


def _service_from_environment() -> ApiService:
    deployment_profile = os.environ.get("CONTINUITY_DEPLOYMENT_PROFILE", "reference").strip()
    if deployment_profile not in {"reference", "integrated"}:
        raise RuntimeError("CONTINUITY_DEPLOYMENT_PROFILE must be reference or integrated")
    raw_credentials = _read_secret_setting("CONTINUITY_API_TOKENS")
    raw_public_key = _read_secret_setting("CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY")
    oidc_values = (
        os.environ.get("CONTINUITY_OIDC_ISSUER", ""),
        os.environ.get("CONTINUITY_OIDC_AUDIENCE", ""),
        os.environ.get("CONTINUITY_OIDC_JWKS_URI", ""),
    )
    oidc_configured = any(oidc_values)
    if not raw_public_key or (not raw_credentials and not oidc_configured):
        raise RuntimeError(
            "API authentication and CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY are required"
        )
    if oidc_configured and (not all(oidc_values) or raw_credentials):
        raise RuntimeError("configure either complete OIDC settings or static tokens, not both")
    snapshot_endpoint = os.environ.get("CONTINUITY_SNAPSHOT_ENDPOINT", "")
    snapshot_token = _read_secret_setting("CONTINUITY_SNAPSHOT_SERVICE_TOKEN")
    execution_endpoint = os.environ.get("CONTINUITY_EXECUTION_ENDPOINT", "")
    execution_token = _read_secret_setting("CONTINUITY_EXECUTION_SERVICE_TOKEN")
    execution_tenants_json = _read_secret_setting("CONTINUITY_EXECUTION_TENANTS")
    ledger_endpoint = os.environ.get("CONTINUITY_LEDGER_ENDPOINT", "")
    ledger_token = _read_secret_setting("CONTINUITY_LEDGER_SERVICE_TOKEN")
    recovery_endpoint = os.environ.get("CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT", "")
    recovery_token = _read_secret_setting("CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN")
    recovery_keys_json = _read_secret_setting("CONTINUITY_RECOVERY_EVIDENCE_KEYS")
    recovery_minimum_sources_raw = os.environ.get(
        "CONTINUITY_RECOVERY_EVIDENCE_MINIMUM_SOURCES", "2"
    )
    if bool(snapshot_endpoint) != bool(snapshot_token):
        raise RuntimeError(
            "CONTINUITY_SNAPSHOT_ENDPOINT and CONTINUITY_SNAPSHOT_SERVICE_TOKEN "
            "must be set together"
        )
    if bool(execution_endpoint) != bool(execution_token):
        raise RuntimeError(
            "CONTINUITY_EXECUTION_ENDPOINT and CONTINUITY_EXECUTION_SERVICE_TOKEN "
            "must be set together"
        )
    if execution_endpoint and execution_tenants_json:
        raise RuntimeError(
            "configure either shared single-tenant execution or per-tenant execution"
        )
    if (execution_endpoint or execution_tenants_json) and not snapshot_endpoint:
        raise RuntimeError("provider execution requires an operational snapshot source")
    if bool(ledger_endpoint) != bool(ledger_token):
        raise RuntimeError(
            "CONTINUITY_LEDGER_ENDPOINT and CONTINUITY_LEDGER_SERVICE_TOKEN must be set together"
        )
    if ledger_endpoint and not snapshot_endpoint:
        raise RuntimeError(
            "source-backed ledger reconciliation requires an operational snapshot source"
        )
    recovery_settings = (recovery_endpoint, recovery_token, recovery_keys_json)
    if any(recovery_settings) and not all(recovery_settings):
        raise RuntimeError(
            "recovery evidence endpoint, service token, and trusted source keys "
            "must be configured together"
        )
    try:
        configured = json.loads(raw_credentials) if raw_credentials else {}
        raw_discovery_keys = json.loads(
            _read_secret_setting("CONTINUITY_CRYPTO_DISCOVERY_KEYS", "{}")
        )
        raw_recovery_keys = json.loads(recovery_keys_json) if recovery_keys_json else {}
        raw_execution_tenants = (
            json.loads(execution_tenants_json) if execution_tenants_json else None
        )
        raw_allowed_tenants = os.environ.get("CONTINUITY_OIDC_ALLOWED_TENANTS", "")
        raw_allowed_client_ids = os.environ.get("CONTINUITY_OIDC_ALLOWED_CLIENT_IDS", "")
        allowed_tenants = (
            frozenset(value.strip() for value in raw_allowed_tenants.split(",") if value.strip())
            if raw_allowed_tenants
            else None
        )
        allowed_client_ids = (
            frozenset(value.strip() for value in raw_allowed_client_ids.split(",") if value.strip())
            if raw_allowed_client_ids
            else None
        )
        credentials = {
            token_id: ApiCredential(
                token=entry["token"],
                scopes=frozenset(entry["scopes"]),
                tenant_id=entry.get("tenant_id", "default"),
            )
            for token_id, entry in configured.items()
        }
        provisioned_tenants = allowed_tenants or frozenset(
            credential.tenant_id for credential in credentials.values()
        )
        if deployment_profile == "integrated":
            if not oidc_configured or not allowed_tenants:
                raise ValueError(
                    "integrated profile requires OIDC and an explicit provisioned tenant registry"
                )
            if not allowed_client_ids:
                raise ValueError("integrated profile requires an explicit OIDC client ID allowlist")
            if not snapshot_endpoint or not ledger_endpoint:
                raise ValueError(
                    "integrated profile requires trusted snapshot and institutional ledger sources"
                )
            if not execution_endpoint and not execution_tenants_json:
                raise ValueError("integrated profile requires a configured execution adapter")
            if not recovery_endpoint or not recovery_token or not recovery_keys_json:
                raise ValueError(
                    "integrated profile requires a signed recovery evidence service and trust keys"
                )
        if execution_endpoint and len(provisioned_tenants) != 1:
            raise ValueError(
                "environment-based provider execution requires a single provisioned tenant"
            )
        execution_adapters_by_tenant = None
        if raw_execution_tenants is not None:
            if not isinstance(raw_execution_tenants, dict) or not raw_execution_tenants:
                raise ValueError("per-tenant execution settings must be a nonempty tenant map")
            if set(raw_execution_tenants) != set(provisioned_tenants):
                raise ValueError(
                    "per-tenant execution settings must cover every provisioned tenant"
                )
            execution_adapters_by_tenant = {}
            for tenant_id, entry in raw_execution_tenants.items():
                if not isinstance(entry, dict) or set(entry) != {"endpoint", "service_token"}:
                    raise ValueError(
                        "each tenant execution setting needs endpoint and service_token"
                    )
                execution_adapters_by_tenant[tenant_id] = HttpJsonExecutionAdapter(
                    entry["endpoint"], entry["service_token"], tenant_id=tenant_id
                )
        public_key = bytes.fromhex(raw_public_key)
        recovery_minimum_sources = int(recovery_minimum_sources_raw)
        if not 1 <= recovery_minimum_sources <= 64:
            raise ValueError("recovery minimum source count must be between 1 and 64")
        if raw_recovery_keys:
            if not isinstance(raw_recovery_keys, dict):
                raise ValueError("recovery source keys must be a JSON object")
            if all(isinstance(value, str) for value in raw_recovery_keys.values()):
                if len(provisioned_tenants) != 1:
                    raise ValueError(
                        "multi-tenant recovery source keys must be configured per tenant"
                    )
                raw_recovery_keys = {next(iter(provisioned_tenants)): raw_recovery_keys}
            if not all(isinstance(value, dict) for value in raw_recovery_keys.values()):
                raise ValueError("recovery source keys must be flat or tenant-scoped maps")
            if not set(raw_recovery_keys).issubset(provisioned_tenants):
                raise ValueError("recovery source keys reference an unprovisioned tenant")
            recovery_keys_by_tenant = {
                tenant_id: {
                    source_id: bytes.fromhex(public_hex)
                    for source_id, public_hex in source_keys.items()
                }
                for tenant_id, source_keys in raw_recovery_keys.items()
            }
            if any(
                len(source_keys) < recovery_minimum_sources
                for source_keys in recovery_keys_by_tenant.values()
            ):
                raise ValueError(
                    "each recovery tenant needs at least the configured number of trusted sources"
                )
        else:
            recovery_keys_by_tenant = {}
        snapshot_provider = (
            HttpJsonOperationalSnapshotProvider(
                snapshot_endpoint, snapshot_token, public_key
            )
            if snapshot_endpoint
            else None
        )
        execution_adapter = (
            HttpJsonExecutionAdapter(execution_endpoint, execution_token)
            if execution_endpoint
            else None
        )
        ledger_reader = (
            HttpJsonInstitutionalLedgerReader(ledger_endpoint, ledger_token)
            if ledger_endpoint
            else None
        )
        recovery_reader = (
            HttpJsonRecoveryEvidenceReader(recovery_endpoint, recovery_token)
            if recovery_endpoint
            else None
        )
        recovery_verifier = (
            SignedRecoveryEvidenceVerifier(
                recovery_reader,
                recovery_keys_by_tenant,
                max_age_seconds=60,
                future_skew_seconds=30,
                minimum_sources=recovery_minimum_sources,
            )
            if recovery_reader is not None
            else None
        )
        discovery_keys = {
            tenant_id: (
                bytes.fromhex(value)
                if isinstance(value, str)
                else {source_id: bytes.fromhex(key_hex) for source_id, key_hex in value.items()}
            )
            for tenant_id, value in raw_discovery_keys.items()
        }
        jwt_authenticator = (
            JwtAccessTokenAuthenticator.from_config(
                issuer=oidc_values[0],
                audience=oidc_values[1],
                jwks_uri=oidc_values[2],
                tenant_claim=os.environ.get("CONTINUITY_OIDC_TENANT_CLAIM", "tenant_id"),
                allowed_client_ids=allowed_client_ids,
            )
            if oidc_configured
            else None
        )
    except (AttributeError, KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("invalid API token or trusted public key configuration") from error
    try:
        return _create_service(
            credentials,
            public_key,
            os.environ.get("CONTINUITY_API_DATABASE", "continuity-api.sqlite3"),
            clock=lambda: datetime.now(UTC),
            trusted_discovery_keys=discovery_keys,
            jwt_authenticator=jwt_authenticator,
            allowed_tenants=allowed_tenants,
            operational_snapshot_provider=snapshot_provider,
            execution_adapter=execution_adapter,
            execution_adapters_by_tenant=execution_adapters_by_tenant,
            deployment_profile=deployment_profile,
            institutional_ledger_entry_provider=(
                ledger_reader.get_entry if ledger_reader is not None else None
            ),
            recovery_evidence_verifier=recovery_verifier,
        )
    except ValueError as error:
        raise RuntimeError("invalid API token or trusted public key configuration") from error


def _create_service(
    credentials: Mapping[str, ApiCredential] | None,
    trusted_public_key: bytes,
    database_path: str | Path,
    *,
    clock: Callable[[], datetime],
    trusted_discovery_keys: Mapping[str, bytes] | Mapping[str, Mapping[str, bytes]] | None = None,
    jwt_authenticator: JwtAccessTokenAuthenticator | None = None,
    allowed_tenants: frozenset[str] | None = None,
    operational_snapshot_provider: OperationalSnapshotProvider | None = None,
    recovery_evidence_verifier: RecoveryEvidenceVerifier | None = None,
    institutional_ledger_entry_provider: InstitutionalLedgerEntryProvider | None = None,
    recovery_evidence_max_age_seconds: int = 60,
    recovery_evidence_future_skew_seconds: int = 30,
    execution_adapter: ExecutionAdapter | None = None,
    execution_adapters_by_tenant: Mapping[str, ExecutionAdapter] | None = None,
    deployment_profile: str = "reference",
) -> ApiService:
    credentials = dict(credentials or {})
    if deployment_profile not in {"reference", "integrated"}:
        raise ValueError("deployment_profile must be reference or integrated")
    if (not credentials and jwt_authenticator is None) or len(trusted_public_key) != 32:
        raise ValueError("API authentication and a 32-byte trusted mandate key are required")
    if recovery_evidence_max_age_seconds < 1:
        raise ValueError("recovery evidence maximum age must be positive")
    if recovery_evidence_future_skew_seconds < 0:
        raise ValueError("recovery evidence future skew cannot be negative")
    credential_tenants = frozenset(credential.tenant_id for credential in credentials.values())
    if jwt_authenticator is not None and not allowed_tenants:
        raise ValueError("an explicit allowed_tenants registry is required for OIDC authentication")
    if allowed_tenants is None:
        allowed_tenants = credential_tenants
    if (
        not allowed_tenants
        or any(
            not tenant_id.strip()
            or tenant_id != tenant_id.strip()
            or len(tenant_id) > 128
            for tenant_id in allowed_tenants
        )
        or not credential_tenants.issubset(allowed_tenants)
    ):
        raise ValueError("allowed_tenants must contain valid, provisioned tenant IDs")
    seen_tokens: set[str] = set()
    for token_id, credential in credentials.items():
        if not token_id.strip() or len(credential.token) < 32:
            raise ValueError("token IDs are required and bearer tokens must be at least 32 chars")
        if not credential.tenant_id.strip() or len(credential.tenant_id) > 128:
            raise ValueError("credential tenant IDs must contain 1 to 128 characters")
        if credential.token in seen_tokens:
            raise ValueError("bearer tokens must be unique")
        if not credential.scopes:
            raise ValueError("each bearer token must have at least one scope")
        seen_tokens.add(credential.token)
        unknown = credential.scopes - API_SCOPES
        if unknown:
            raise ValueError(f"unknown API scopes: {', '.join(sorted(unknown))}")
    if str(database_path) != ":memory:":
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    raw_discovery_keys = dict(trusted_discovery_keys or {})
    discovery_keys: dict[str, dict[str, bytes]] = {}
    if raw_discovery_keys:
        if all(isinstance(value, bytes) for value in raw_discovery_keys.values()):
            if len(allowed_tenants) != 1:
                raise ValueError(
                    "multi-tenant discovery trust keys must be configured per tenant"
                )
            discovery_keys[next(iter(allowed_tenants))] = raw_discovery_keys  # type: ignore[assignment]
        elif all(isinstance(value, Mapping) for value in raw_discovery_keys.values()):
            if not set(raw_discovery_keys).issubset(allowed_tenants):
                raise ValueError("discovery trust keys reference an unprovisioned tenant")
            discovery_keys = {
                tenant_id: dict(keys)  # type: ignore[arg-type]
                for tenant_id, keys in raw_discovery_keys.items()
            }
        else:
            raise ValueError("discovery trust keys must be flat or tenant-scoped maps")
    if any(
        not tenant_id.strip()
        or not keys
        or any(not source_id.strip() or not isinstance(key, bytes) or len(key) != 32
               for source_id, key in keys.items())
        for tenant_id, keys in discovery_keys.items()
    ):
        raise ValueError("discovery source IDs and 32-byte Ed25519 public keys are required")
    adapter = execution_adapter or FixtureAdapter()
    tenant_adapters = dict(execution_adapters_by_tenant or {})
    if tenant_adapters and set(tenant_adapters) != set(allowed_tenants):
        raise ValueError("per-tenant execution adapters must cover every provisioned tenant")
    if (
        not isinstance(adapter, FixtureAdapter) or tenant_adapters
    ) and operational_snapshot_provider is None:
        raise ValueError(
            "an operational_snapshot_provider is required when using a non-fixture adapter"
        )
    if institutional_ledger_entry_provider is not None and operational_snapshot_provider is None:
        raise ValueError(
            "an operational_snapshot_provider is required for source-backed reconciliation"
        )
    if deployment_profile == "integrated":
        if (
            credentials
            or jwt_authenticator is None
            or allowed_tenants is None
            or not jwt_authenticator.allowed_client_ids
        ):
            raise ValueError(
                "integrated profile requires OIDC without static tokens, an explicit "
                "provisioned tenant registry, and an allowed client ID list"
            )
        if operational_snapshot_provider is None or institutional_ledger_entry_provider is None:
            raise ValueError(
                "integrated profile requires trusted snapshot and institutional ledger sources"
            )
        if isinstance(adapter, FixtureAdapter) and not tenant_adapters:
            raise ValueError("integrated profile requires a configured execution adapter")
        if recovery_evidence_verifier is None:
            raise ValueError(
                "integrated profile requires a signed recovery evidence verifier"
            )
    store = LifecycleStore(database_path)
    return ApiService(
        credentials=credentials,
        trusted_public_key=trusted_public_key,
        store=store,
        adapter=adapter,
        execution_adapters_by_tenant=tenant_adapters or None,
        clock=clock,
        trusted_discovery_keys=discovery_keys,
        database_path=str(database_path),
        tenant_stores={"default": store},
        tenant_store_lock=RLock(),
        allowed_tenants=allowed_tenants,
        deployment_profile=deployment_profile,
        jwt_authenticator=jwt_authenticator,
        operational_snapshot_provider=operational_snapshot_provider,
        recovery_evidence_verifier=recovery_evidence_verifier,
        institutional_ledger_entry_provider=institutional_ledger_entry_provider,
        recovery_evidence_max_age_seconds=recovery_evidence_max_age_seconds,
        recovery_evidence_future_skew_seconds=recovery_evidence_future_skew_seconds,
    )


def create_app(
    *,
    credentials: Mapping[str, ApiCredential] | None = None,
    trusted_public_key: bytes | None = None,
    database_path: str | Path = "continuity-api.sqlite3",
    clock: Callable[[], datetime] | None = None,
    trusted_discovery_keys: Mapping[str, bytes] | Mapping[str, Mapping[str, bytes]] | None = None,
    jwt_authenticator: JwtAccessTokenAuthenticator | None = None,
    allowed_tenants: frozenset[str] | None = None,
    operational_snapshot_provider: OperationalSnapshotProvider | None = None,
    recovery_evidence_verifier: RecoveryEvidenceVerifier | None = None,
    institutional_ledger_entry_provider: InstitutionalLedgerEntryProvider | None = None,
    recovery_evidence_max_age_seconds: int = 60,
    recovery_evidence_future_skew_seconds: int = 30,
    execution_adapter: ExecutionAdapter | None = None,
    execution_adapters_by_tenant: Mapping[str, ExecutionAdapter] | None = None,
    deployment_profile: str = "reference",
    max_request_bytes: int = 1_048_576,
    max_concurrent_requests: int | None = None,
    concurrency_wait_seconds: float = 0.05,
) -> FastAPI:
    """Create an API app; omit credentials to load deployment configuration on first request."""
    if max_request_bytes < 1:
        raise ValueError("max_request_bytes must be positive")
    if max_concurrent_requests is None:
        try:
            max_concurrent_requests = int(
                os.environ.get("CONTINUITY_MAX_CONCURRENT_REQUESTS", "100")
            )
        except ValueError as error:
            raise ValueError("CONTINUITY_MAX_CONCURRENT_REQUESTS must be an integer") from error
    if not 1 <= max_concurrent_requests <= 10_000:
        raise ValueError("max_concurrent_requests must be between 1 and 10000")
    if concurrency_wait_seconds <= 0:
        raise ValueError("concurrency_wait_seconds must be positive")
    if recovery_evidence_max_age_seconds < 1:
        raise ValueError("recovery evidence maximum age must be positive")
    if recovery_evidence_future_skew_seconds < 0:
        raise ValueError("recovery evidence future skew cannot be negative")
    if (credentials is None) != (trusted_public_key is None):
        raise ValueError("credentials and trusted_public_key must be provided together")

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        yield
        service = application.state.api_service
        if service is not None:
            service.close()

    api = FastAPI(
        title="Continuity Control Plane API",
        version="0.3.1",
        description=(
            "Authenticated reference API with injectable execution and operational providers."
        ),
        lifespan=lifespan,
    )
    api.add_middleware(RequestBodyLimitMiddleware, max_request_bytes=max_request_bytes)
    browser_origins = _configured_browser_origins(
        os.environ.get("CONTINUITY_CORS_ORIGINS", "")
    )
    if browser_origins:
        api.add_middleware(
            CORSMiddleware,
            allow_origins=browser_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
            max_age=600,
        )
    api.state.request_metrics = ApiRequestMetrics()
    api.add_middleware(
        RequestConcurrencyMiddleware,
        capacity=max_concurrent_requests,
        wait_seconds=concurrency_wait_seconds,
    )
    api.add_middleware(RequestMetricsMiddleware, metrics=api.state.request_metrics)
    api.state.api_service = (
        _create_service(
            credentials,
            trusted_public_key,
            database_path,
            clock=clock or (lambda: datetime.now(UTC)),
            trusted_discovery_keys=trusted_discovery_keys,
            jwt_authenticator=jwt_authenticator,
            allowed_tenants=allowed_tenants,
            operational_snapshot_provider=operational_snapshot_provider,
            recovery_evidence_verifier=recovery_evidence_verifier,
            institutional_ledger_entry_provider=institutional_ledger_entry_provider,
            recovery_evidence_max_age_seconds=recovery_evidence_max_age_seconds,
            recovery_evidence_future_skew_seconds=recovery_evidence_future_skew_seconds,
            execution_adapter=execution_adapter,
            execution_adapters_by_tenant=execution_adapters_by_tenant,
            deployment_profile=deployment_profile,
        )
        if credentials is not None and trusted_public_key is not None
        else None
    )
    bearer = HTTPBearer(auto_error=False)

    def require_scope(scope: str):
        async def authorize(
            request: Request,
            authorization: HTTPAuthorizationCredentials | None = Depends(bearer),
        ) -> ApiService:
            service = request.app.state.api_service
            if service is None:
                try:
                    service = _service_from_environment()
                except RuntimeError as error:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="API credentials and trusted key are not configured",
                    ) from error
                request.app.state.api_service = service
            if authorization is None or authorization.scheme.lower() != "bearer":
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="bearer token required",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            try:
                identity = service.authenticate(authorization.credentials)
            except JwtKeyUnavailable as error:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="identity provider signing keys are unavailable",
                ) from error
            if identity is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="invalid bearer token",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            if scope not in identity.scopes:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="token lacks required scope",
                )
            if identity.tenant_id not in service.allowed_tenants:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="tenant is not provisioned for this API",
                )
            tenant_service = service.for_tenant(identity.tenant_id)
            return replace(
                tenant_service,
                actor_id=identity.principal_id,
                identity=identity,
            )

        return authorize

    def require_principal(scope: str):
        authorize = require_scope(scope)

        async def authorize_principal(
            request: Request,
            authorization: HTTPAuthorizationCredentials | None = Depends(bearer),
        ) -> ApiPrincipal:
            service = await authorize(request, authorization)
            if service.actor_id is None:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
            return ApiPrincipal(service=service, credential_id=service.actor_id)

        return authorize_principal

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @api.get("/ready")
    def readiness(request: Request) -> dict[str, str]:
        service = request.app.state.api_service
        if service is None:
            try:
                service = _service_from_environment()
            except (RuntimeError, OSError, sqlite3.Error) as error:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="API credentials, trusted keys, or storage are not ready",
                ) from error
            request.app.state.api_service = service
        return {
            "status": "ready",
            "deployment_profile": service.deployment_profile,
            "snapshot_provider": (
                "injected" if service.operational_snapshot_provider else "caller-supplied"
            ),
            "execution_adapter": "injected"
            if service.execution_adapters_by_tenant is not None
            else "injected"
            if not isinstance(service.adapter, FixtureAdapter)
            else "fixture",
        }

    @api.get("/metrics", include_in_schema=False)
    def prometheus_metrics(
        _service: ApiService = Depends(require_scope("operations:read")),
    ) -> PlainTextResponse:
        return PlainTextResponse(
            api.state.request_metrics.render(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @api.get("/v1/scenarios")
    def list_scenarios(
        _: ApiService = Depends(require_scope("evidence:read")),
    ) -> dict[str, list[str]]:
        return {"scenarios": list(SCENARIOS)}

    @api.get("/v1/audit/checkpoint")
    def audit_checkpoint(
        service: ApiService = Depends(require_scope("audit:anchor")),
    ) -> dict[str, object]:
        checkpoint = service.store.audit_checkpoint()
        if (
            not checkpoint["lifecycle"]["valid"]
            or not checkpoint["reconciliation"]["valid"]
            or not checkpoint["policy_approvals"]["valid"]
        ):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="audit chains failed integrity verification",
            )
        return {
            "version": "continuity.audit-checkpoint.v1",
            "tenant_id": service.identity.tenant_id if service.identity else "default",
            "requested_by": service.actor_id or "unknown",
            "captured_at": service.clock().isoformat(),
            **checkpoint,
        }

    @api.post("/v1/intents/evaluate")
    def evaluate_intent(
        payload: IntentRequest,
        service: ApiService = Depends(require_scope("evaluate")),
    ) -> Decision:
        try:
            return service.evaluate(payload)
        except LifecycleConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error

    @api.post("/v1/intents/execute")
    def execute_intent(
        payload: ExecuteRequest,
        service: ApiService = Depends(require_scope("execute")),
    ) -> dict[str, object]:
        try:
            existing_record = service.store.execution_record(payload.intent.intent_id)
            if existing_record is not None:
                if (
                    existing_record.idempotency_key != payload.idempotency_key
                    or service.store.execution_intent_digest(payload.intent.intent_id)
                    != intent_digest(payload.intent)
                ):
                    raise LifecycleConflict("IDEMPOTENCY_KEY_CONFLICT")
                return {
                    "decision": existing_record.decision.model_dump(mode="json"),
                    "state": existing_record.state.value,
                    "receipt": (
                        existing_record.receipt.model_dump(mode="json")
                        if existing_record.receipt
                        else None
                    ),
                }
            service.store.bind_api_intent(
                payload.intent,
                bound_by=service.actor_id or "unknown",
                bound_at=service.clock(),
            )
            gateway = service.gateway(payload)
            initial_snapshot = gateway._load_snapshot()
            decision = (
                gateway._snapshot_unavailable(payload.intent)
                if initial_snapshot is None
                else gateway._decision(payload.intent, initial_snapshot)
            )
            service.store.save_decision(decision)
            approval_request = None
            if decision.outcome.value == "CONDITIONAL":
                if payload.approval_request_id is None:
                    return {
                        "decision": decision.model_dump(mode="json"),
                        "state": "AWAITING_APPROVAL",
                        "receipt": None,
                    }
                approval_request = service.store.policy_approval(payload.approval_request_id)
                if (
                    approval_request is None
                    or approval_request.status != PolicyApprovalStatus.APPROVED
                    or approval_request.intent_id != payload.intent.intent_id
                    or approval_request.intent_sha256 != intent_digest(payload.intent)
                    or approval_request.decision_id != decision.decision_id
                    or approval_request.condition != decision.approval_condition
                    or approval_request.expires_at <= service.clock()
                    or approval_request.reviewed_by == approval_request.requested_by
                ):
                    raise LifecycleConflict("POLICY_APPROVAL_INVALID_OR_EXPIRED")
            elif payload.approval_request_id is not None:
                raise LifecycleConflict("POLICY_APPROVAL_NO_LONGER_REQUIRED")
            if decision.outcome.value == "CONDITIONAL" and approval_request is not None:
                gateway = service.gateway(payload, approval_request=approval_request)
            result = gateway.execute(
                payload.intent,
                payload.idempotency_key,
                initial_snapshot=initial_snapshot,
            )
        except LifecycleConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        service.store.save_decision(result.decision)
        return {
            "decision": result.decision.model_dump(mode="json"),
            "state": result.state,
            "receipt": result.receipt.model_dump(mode="json") if result.receipt else None,
        }

    @api.post("/v1/intents/{intent_id}/approvals")
    def request_policy_approval(
        intent_id: str,
        payload: PolicyApprovalSubmission,
        principal: ApiPrincipal = Depends(require_principal("approval:request")),
    ) -> dict[str, object]:
        service = principal.service
        decision = service.store.decision(intent_id)
        intent_sha256 = service.store.api_intent_digest(intent_id)
        if decision is None or intent_sha256 is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="intent decision not found"
            )
        if decision.outcome.value != "CONDITIONAL" or decision.decision_id != payload.decision_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="POLICY_APPROVAL_DECISION_STALE",
            )
        condition = decision.approval_condition
        if not condition:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="POLICY_APPROVAL_CONDITION_MISSING",
            )
        now = service.clock()
        try:
            request, created = service.store.submit_policy_approval(
                PolicyApproval(
                    request_id=payload.request_id,
                    intent_id=intent_id,
                    intent_sha256=intent_sha256,
                    decision_id=decision.decision_id,
                    condition=condition,
                    request_reason=payload.reason,
                    requested_by=principal.credential_id,
                    requested_at=now,
                    expires_at=decision.expires_at,
                )
            )
        except (LifecycleConflict, ValueError) as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        return {"request": request.model_dump(mode="json"), "created": created}

    @api.get("/v1/approvals/{request_id}")
    def inspect_policy_approval(
        request_id: str,
        principal: ApiPrincipal = Depends(require_principal("approval:read")),
    ) -> PolicyApproval:
        request = principal.service.store.policy_approval(request_id)
        if request is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="approval not found")
        return request

    @api.get("/v1/approvals/{request_id}/history")
    def policy_approval_history(
        request_id: str,
        after_sequence: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=100),
        principal: ApiPrincipal = Depends(require_principal("approval:read")),
    ) -> dict[str, object]:
        rows = principal.service.store.policy_approval_history(
            request_id, after_sequence=after_sequence, limit=limit
        )
        if not rows and principal.service.store.policy_approval(request_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="approval not found")
        page = rows[:limit]
        return {
            "request_id": request_id,
            "events": [
                {
                    "sequence": sequence,
                    "approval": record.model_dump(mode="json"),
                    "previous_hash": previous_hash,
                    "record_hash": record_hash,
                }
                for sequence, record, previous_hash, record_hash in page
            ],
            "has_more": len(rows) > limit,
            "next_after_sequence": page[-1][0] if len(rows) > limit else None,
        }

    @api.post("/v1/approvals/{request_id}/review")
    def review_policy_approval(
        request_id: str,
        payload: PolicyApprovalReviewRequest,
        principal: ApiPrincipal = Depends(require_principal("approval:review")),
    ) -> PolicyApproval:
        try:
            return principal.service.store.review_policy_approval(
                request_id,
                reviewer=principal.credential_id,
                approved=payload.decision == "APPROVE",
                reason=payload.reason,
                reviewed_at=principal.service.clock(),
            )
        except (LifecycleConflict, ValueError) as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error

    @api.post("/v1/observations")
    def submit_observation(
        payload: Observation,
        service: ApiService = Depends(require_scope("observe")),
    ) -> dict[str, object]:
        try:
            accepted = service.store.submit_observation(payload)
        except LifecycleConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        return {"observation_id": payload.observation_id, "accepted": accepted}

    @api.get("/v1/intents/{intent_id}/state")
    def inspect_state(
        intent_id: str,
        service: ApiService = Depends(require_scope("inspect")),
    ) -> dict[str, object]:
        record = service.store.execution_record(intent_id)
        events = service.store.events(intent_id)
        if not record and not events:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="intent state not found"
            )
        return {
            "intent_id": intent_id,
            "decision": (
                record.decision.model_dump(mode="json")
                if record
                else service.store.decision(intent_id).model_dump(mode="json")
                if service.store.decision(intent_id)
                else None
            ),
            "execution_record": record.model_dump(mode="json") if record else None,
            "events": [event.model_dump(mode="json") for event in events],
            "reservation_held": service.store.reservation_exists(intent_id),
        }

    @api.post("/v1/intents/{intent_id}/resolve-execution")
    def resolve_execution(
        intent_id: str,
        payload: ExecutionResolutionRequest,
        principal: ApiPrincipal = Depends(require_principal("execution:resolve:breakglass")),
    ) -> dict[str, object]:
        events = principal.service.store.events(intent_id)
        if not events:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="intent state not found"
            )
        event = StateEvent(
            event_id=payload.event_id,
            intent_id=intent_id,
            correlation_id=events[-1].correlation_id,
            previous_state="EXECUTION_UNKNOWN",
            next_state=payload.outcome,
            occurred_at=payload.occurred_at,
            source=f"operator:{principal.credential_id}",
            evidence_refs=payload.evidence_refs,
        )
        try:
            sequence = principal.service.store.resolve_unknown_execution(
                event, payload.idempotency_key
            )
        except (LifecycleConflict, ValueError) as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        return {"intent_id": intent_id, "sequence": sequence, "state": payload.outcome}

    @api.post("/v1/intents/{intent_id}/record-settlement")
    def record_settlement(
        intent_id: str,
        payload: SettlementRecordRequest,
        principal: ApiPrincipal = Depends(require_principal("settlement:record:breakglass")),
    ) -> dict[str, object]:
        events = principal.service.store.events(intent_id)
        if not events:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="intent state not found"
            )
        event = StateEvent(
            event_id=payload.event_id,
            intent_id=intent_id,
            correlation_id=events[-1].correlation_id,
            previous_state="SETTLEMENT_PENDING",
            next_state="SETTLED",
            occurred_at=payload.occurred_at,
            source=f"operator:{principal.credential_id}",
            evidence_refs=payload.evidence_refs,
        )
        try:
            released = principal.service.store.settle_and_release_reservation(
                event, payload.idempotency_key
            )
        except (LifecycleConflict, ValueError) as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        return {
            "intent_id": intent_id,
            "state": "SETTLED",
            "reservation_released": released,
        }

    @api.post("/v1/intents/{intent_id}/recovery-requests/execution")
    def request_execution_recovery(
        intent_id: str,
        payload: RecoveryRequestSubmission,
        principal: ApiPrincipal = Depends(require_principal("execution:resolve:request")),
    ) -> dict[str, object]:
        if payload.kind != RecoveryKind.EXECUTION_RESOLUTION:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="execution recovery request requires EXECUTION_RESOLUTION kind",
            )
        events = principal.service.store.events(intent_id)
        if not events:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="intent state not found"
            )
        try:
            request_record, created = principal.service.store.submit_recovery_request(
                RecoveryRequest(
                    request_id=payload.request_id,
                    intent_id=intent_id,
                    kind=RecoveryKind.EXECUTION_RESOLUTION,
                    event_id=payload.event_id,
                    expected_previous_state="EXECUTION_UNKNOWN",
                    outcome=payload.outcome,
                    occurred_at=payload.occurred_at,
                    evidence_refs=payload.evidence_refs,
                    idempotency_key=payload.idempotency_key,
                    correlation_id=events[-1].correlation_id,
                    requested_by=principal.credential_id,
                    requested_at=principal.service.clock(),
                )
            )
        except (LifecycleConflict, ValueError) as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        return {"request": request_record.model_dump(mode="json"), "created": created}

    @api.post("/v1/intents/{intent_id}/recovery-requests/settlement")
    def request_settlement_recovery(
        intent_id: str,
        payload: RecoveryRequestSubmission,
        principal: ApiPrincipal = Depends(require_principal("settlement:record:request")),
    ) -> dict[str, object]:
        if payload.kind != RecoveryKind.SETTLEMENT:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="settlement recovery request requires SETTLEMENT kind",
            )
        events = principal.service.store.events(intent_id)
        if not events:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="intent state not found"
            )
        try:
            request_record, created = principal.service.store.submit_recovery_request(
                RecoveryRequest(
                    request_id=payload.request_id,
                    intent_id=intent_id,
                    kind=RecoveryKind.SETTLEMENT,
                    event_id=payload.event_id,
                    expected_previous_state="SETTLEMENT_PENDING",
                    outcome=payload.outcome,
                    occurred_at=payload.occurred_at,
                    evidence_refs=payload.evidence_refs,
                    idempotency_key=payload.idempotency_key,
                    correlation_id=events[-1].correlation_id,
                    requested_by=principal.credential_id,
                    requested_at=principal.service.clock(),
                )
            )
        except (LifecycleConflict, ValueError) as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        return {"request": request_record.model_dump(mode="json"), "created": created}

    @api.get("/v1/recovery-requests/{request_id}")
    def inspect_recovery_request(
        request_id: str,
        principal: ApiPrincipal = Depends(require_principal("recovery:read")),
    ) -> RecoveryRequest:
        record = principal.service.store.recovery_request(request_id)
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="request not found")
        return record

    @api.post("/v1/recovery-requests/{request_id}/review")
    def review_recovery_request(
        request_id: str,
        payload: RecoveryReviewRequest,
        principal: ApiPrincipal = Depends(require_principal("recovery:review")),
    ) -> RecoveryRequest:
        request_record = principal.service.store.recovery_request(request_id)
        if request_record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="request not found")
        evidence_verification = None
        if (
            payload.decision == "APPROVE"
            and request_record.status == RecoveryRequestStatus.PENDING
        ):
            verifier = principal.service.recovery_evidence_verifier
            if verifier is None or principal.service.identity is None:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="institutional recovery evidence verifier is not configured",
                )
            try:
                evidence_verification = verifier(principal.service.identity, request_record)
            except Exception as error:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="recovery source verification is unavailable",
                ) from error
            if not isinstance(evidence_verification, RecoveryEvidenceVerification):
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="recovery verifier returned an invalid result",
                )
            now = principal.service.clock()
            verification_age = (now - evidence_verification.verified_at).total_seconds()
            signed_statements = tuple(
                item.statement for item in evidence_verification.attestations
            )
            signed_refs = {statement.evidence_ref for statement in signed_statements}
            signed_sources = {statement.source_id for statement in signed_statements}
            statement_binding_matches = all(
                statement.intent_id == request_record.intent_id
                and statement.outcome == request_record.outcome
                and statement.evidence_ref in request_record.evidence_refs
                and -principal.service.recovery_evidence_future_skew_seconds
                <= (now - statement.observed_at).total_seconds()
                <= principal.service.recovery_evidence_max_age_seconds
                for statement in signed_statements
            )
            if (
                not evidence_verification.verified
                or evidence_verification.intent_id != request_record.intent_id
                or evidence_verification.outcome != request_record.outcome
                or evidence_verification.evidence_refs != request_record.evidence_refs
                or signed_refs != set(request_record.evidence_refs)
                or signed_sources != set(evidence_verification.source_ids)
                or not statement_binding_matches
                or verification_age < 0
                or verification_age > principal.service.recovery_evidence_max_age_seconds
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="recovery evidence verification is invalid, stale, or mismatched",
                )
        try:
            return principal.service.store.review_recovery_request(
                request_id,
                reviewer=principal.credential_id,
                approved=payload.decision == "APPROVE",
                reason=payload.reason,
                reviewed_at=principal.service.clock(),
                evidence_verification=evidence_verification,
            )
        except (LifecycleConflict, ValueError) as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error

    @api.get("/v1/decisions/{intent_id}")
    def inspect_decision(
        intent_id: str,
        service: ApiService = Depends(require_scope("inspect")),
    ) -> Decision:
        decision = service.store.decision(intent_id)
        if decision is None:
            record = service.store.execution_record(intent_id)
            decision = record.decision if record else None
        if decision is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="decision not found")
        return decision

    @api.post("/v1/reconciliations")
    def request_reconciliation(
        payload: ReconciliationRequest,
        service: ApiService = Depends(require_scope("reconcile")),
    ) -> Reconciliation:
        if service.institutional_ledger_entry_provider is not None:
            if payload.execution is not None or payload.ledger_entry is not None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="execution and ledger facts must come from configured sources",
                )
            if service.identity is None:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="authenticated identity is unavailable for reconciliation",
                )
            stored_digest = service.store.execution_intent_digest(payload.intent.intent_id)
            if stored_digest is not None and stored_digest != intent_digest(payload.intent):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="reconciliation intent differs from the recorded execution intent",
                )
            execution_record = service.store.execution_record(payload.intent.intent_id)
            execution = execution_record.receipt if execution_record is not None else None
            try:
                ledger_entry = service.institutional_ledger_entry_provider(
                    service.identity, payload.intent
                )
                operational_snapshot = service.snapshot(IntentRequest(intent=payload.intent))
                if not isinstance(operational_snapshot, OperationalSnapshot):
                    raise ValueError("operational snapshot provider returned an invalid result")
            except Exception as error:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="institutional reconciliation source is unavailable",
                ) from error
            if ledger_entry is not None and not isinstance(
                ledger_entry, InstitutionalLedgerEntry
            ):
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="institutional ledger source returned an invalid entry",
                )
            if ledger_entry is not None and ledger_entry.intent_id != payload.intent.intent_id:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="institutional ledger source returned an entry for another intent",
                )
        else:
            execution = payload.execution
            ledger_entry = payload.ledger_entry
        if service.institutional_ledger_entry_provider is not None:
            observations = operational_snapshot.observations
        else:
            observations = service.store.observations(
                subjects=(payload.intent.resource_id, payload.intent.domain)
            )
        result = reconcile_ledger(
            payload.intent,
            execution,
            ledger_entry,
            observations=observations,
            now=service.clock(),
            rules=payload.rules,
        )
        record = ReconciliationRecord(
            source_mode=(
                "SOURCE_BACKED"
                if service.institutional_ledger_entry_provider is not None
                else "CALLER_SUPPLIED"
            ),
            reconciled_by=service.actor_id or "unknown",
            intent=payload.intent,
            execution=execution,
            ledger_entry=ledger_entry,
            observations=observations,
            result=result,
        )
        service.store.append_reconciliation(record)
        return result

    @api.get("/v1/reconciliations/{intent_id}")
    def retrieve_latest_reconciliation(
        intent_id: str,
        service: ApiService = Depends(require_scope("reconcile")),
    ) -> dict[str, object]:
        latest = service.store.latest_reconciliation_record(intent_id)
        if latest is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="reconciliation record not found",
            )
        sequence, record = latest
        return {"sequence": sequence, "record": record.model_dump(mode="json")}

    @api.get("/v1/reconciliations/{intent_id}/history")
    def retrieve_reconciliation_history(
        intent_id: str,
        after_sequence: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=100),
        service: ApiService = Depends(require_scope("reconcile")),
    ) -> dict[str, object]:
        if service.store.latest_reconciliation_record(intent_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="reconciliation record not found",
            )
        history = service.store.reconciliation_history(
            intent_id, after_sequence=after_sequence, limit=limit + 1
        )
        has_more = len(history) > limit
        history = history[:limit]
        return {
            "records": [
                {"sequence": sequence, "record": record.model_dump(mode="json")}
                for sequence, record in history
            ],
            "next_after_sequence": history[-1][0] if history else after_sequence,
            "has_more": has_more,
        }

    @api.get("/v1/evidence/{bundle_id}")
    def retrieve_evidence(
        bundle_id: str,
        _: ApiService = Depends(require_scope("evidence:read")),
    ) -> EvidenceBundle:
        for scenario in SCENARIOS:
            _, bundle = run_scenario(scenario)
            if bundle.bundle_id == bundle_id:
                return bundle
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="evidence bundle not found"
        )

    @api.post("/v1/evidence/verify")
    def check_evidence(
        payload: VerifyEvidenceRequest,
        _: ApiService = Depends(require_scope("evidence:verify")),
    ) -> dict[str, object]:
        valid, reason = verify_evidence(payload.evidence_bundle)
        return {"valid": valid, "reason": reason}

    @api.post("/v1/crypto/inventory/assess")
    def assess_crypto_records(
        payload: CryptoInventoryAssessmentRequest,
        service: ApiService = Depends(require_scope("crypto:assess")),
    ):
        records = payload.records or tuple(
            snapshot.record for snapshot in service.store.crypto_inventory_records()
        )
        return assess_crypto_inventory(
            payload.model_copy(update={"records": records}), now=service.clock()
        )

    @api.get("/v1/crypto/inventory")
    def list_crypto_inventory(
        principal: ApiPrincipal = Depends(require_principal("crypto:read")),
    ) -> dict[str, object]:
        snapshots = principal.service.store.crypto_inventory_records()
        return {"records": [snapshot.model_dump(mode="json") for snapshot in snapshots]}

    @api.put("/v1/crypto/inventory/{asset_id}")
    def write_crypto_inventory(
        asset_id: str,
        payload: CryptoInventoryWriteRequest,
        principal: ApiPrincipal = Depends(require_principal("crypto:write")),
    ) -> dict[str, object]:
        if asset_id != payload.record.asset_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="path asset_id must match record asset_id",
            )
        try:
            snapshot, accepted = principal.service.store.write_crypto_inventory(
                payload.record,
                expected_revision=payload.expected_revision,
                recorded_at=principal.service.clock(),
                recorded_by=principal.credential_id,
                approval_request_id=payload.approval_request_id,
            )
        except LifecycleConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        return {"snapshot": snapshot.model_dump(mode="json"), "accepted": accepted}

    @api.post("/v1/crypto/discovery-reports/ingest")
    def ingest_crypto_discovery_report(
        payload: CryptoDiscoverySubmission,
        principal: ApiPrincipal = Depends(require_principal("crypto:discover")),
    ) -> dict[str, object]:
        report = payload.report
        identity = principal.service.identity
        trusted_key = (
            principal.service.trusted_discovery_keys.get(identity.tenant_id, {}).get(
                report.source_id
            )
            if identity is not None
            else None
        )
        if trusted_key is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="CRYPTO_DISCOVERY_SOURCE_UNTRUSTED"
            )
        now = principal.service.clock()
        age = now - report.generated_at
        if age.total_seconds() < -30 or age.total_seconds() > 24 * 60 * 60:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="CRYPTO_DISCOVERY_REPORT_STALE"
            )
        signature_valid, _ = verify_crypto_discovery_signature(
            report, payload.signature, trusted_key
        )
        if not signature_valid:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="CRYPTO_DISCOVERY_SIGNATURE_INVALID",
            )
        try:
            snapshot, accepted = principal.service.store.write_crypto_inventory_from_discovery(
                report.record,
                expected_revision=report.expected_revision,
                recorded_at=now,
                recorded_by=principal.credential_id,
                report_id=report.report_id,
                source_id=report.source_id,
                report_json=report.model_dump_json(),
                signature=payload.signature.lower(),
            )
        except LifecycleConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        return {
            "snapshot": snapshot.model_dump(mode="json"),
            "accepted": accepted,
            "source_id": report.source_id,
            "report_id": report.report_id,
            "signature_verified": True,
        }

    @api.get("/v1/crypto/inventory/{asset_id}/discovery-attestations")
    def list_crypto_discovery_attestations(
        asset_id: str,
        principal: ApiPrincipal = Depends(require_principal("crypto:read")),
    ) -> dict[str, object]:
        attestations = principal.service.store.crypto_discovery_attestations(asset_id)
        return {"attestations": attestations}

    @api.post("/v1/crypto/inventory/{asset_id}/migration-requests")
    def request_crypto_migration(
        asset_id: str,
        payload: CryptoMigrationRequestSubmission,
        principal: ApiPrincipal = Depends(require_principal("crypto:write")),
    ) -> CryptoMigrationRequestRecord:
        try:
            request_record = CryptoMigrationRequestRecord(
                request_id=payload.request_id,
                asset_id=asset_id,
                source_revision=payload.expected_revision,
                target_state=payload.target_state,
                rationale=payload.rationale,
                evidence_refs=payload.evidence_refs,
                requested_by=principal.credential_id,
                requested_at=principal.service.clock(),
            )
            return principal.service.store.submit_crypto_migration_request(request_record)
        except LifecycleConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error

    @api.post("/v1/crypto/migration-requests/{request_id}/review")
    def review_crypto_migration(
        request_id: str,
        payload: CryptoMigrationReviewRequest,
        principal: ApiPrincipal = Depends(require_principal("crypto:approve")),
    ) -> CryptoMigrationRequestRecord:
        try:
            return principal.service.store.review_crypto_migration_request(
                request_id,
                reviewer=principal.credential_id,
                approved=payload.decision == "APPROVE",
                reason=payload.reason,
                reviewed_at=principal.service.clock(),
            )
        except LifecycleConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error

    @api.get("/v1/crypto/inventory/{asset_id}/migration-requests")
    def inspect_crypto_migration_requests(
        asset_id: str,
        principal: ApiPrincipal = Depends(require_principal("crypto:read")),
    ) -> dict[str, object]:
        history = principal.service.store.crypto_migration_requests(asset_id)
        if not history:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="asset requests not found"
            )
        return {
            "asset_id": asset_id,
            "history": [item.model_dump(mode="json") for item in history],
        }

    @api.post("/v1/crypto/inventory/{asset_id}/ownership-requests")
    def request_crypto_ownership_transfer(
        asset_id: str,
        payload: CryptoOwnershipRequestSubmission,
        principal: ApiPrincipal = Depends(require_principal("crypto:ownership")),
    ) -> CryptoOwnershipRequestRecord:
        snapshot = next(
            (
                item
                for item in principal.service.store.crypto_inventory_records()
                if item.record.asset_id == asset_id
            ),
            None,
        )
        if snapshot is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="asset not found")
        if snapshot.revision != payload.expected_revision:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="CRYPTO_INVENTORY_REVISION_CONFLICT",
            )
        if snapshot.record.owner_principal_id is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="CRYPTO_CURRENT_OWNER_PRINCIPAL_UNASSIGNED",
            )
        try:
            request_record = CryptoOwnershipRequestRecord(
                request_id=payload.request_id,
                asset_id=asset_id,
                source_revision=payload.expected_revision,
                previous_owner=snapshot.record.owner,
                previous_owner_principal_id=snapshot.record.owner_principal_id,
                proposed_owner=payload.proposed_owner,
                proposed_owner_principal_id=payload.proposed_owner_principal_id,
                rationale=payload.rationale,
                evidence_refs=payload.evidence_refs,
                requested_by=principal.credential_id,
                requested_at=principal.service.clock(),
            )
            return principal.service.store.submit_crypto_ownership_request(request_record)
        except LifecycleConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error

    @api.post("/v1/crypto/ownership-requests/{request_id}/respond")
    def respond_crypto_ownership_transfer(
        request_id: str,
        payload: CryptoOwnershipResponseRequest,
        principal: ApiPrincipal = Depends(require_principal("crypto:accept")),
    ) -> dict[str, object]:
        try:
            request_record, snapshot = principal.service.store.respond_crypto_ownership_request(
                request_id,
                responder=principal.credential_id,
                accept=payload.decision == "ACCEPT",
                reason=payload.reason,
                responded_at=principal.service.clock(),
            )
        except LifecycleConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        return {
            "request": request_record.model_dump(mode="json"),
            "snapshot": snapshot.model_dump(mode="json") if snapshot else None,
        }

    @api.get("/v1/crypto/inventory/{asset_id}/ownership-requests")
    def inspect_crypto_ownership_requests(
        asset_id: str,
        principal: ApiPrincipal = Depends(require_principal("crypto:read")),
    ) -> dict[str, object]:
        history = principal.service.store.crypto_ownership_requests(asset_id)
        if not history:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="asset ownership requests not found"
            )
        return {
            "asset_id": asset_id,
            "history": [item.model_dump(mode="json") for item in history],
        }

    @api.get("/v1/crypto/inventory/{asset_id}/history")
    def inspect_crypto_inventory_history(
        asset_id: str,
        principal: ApiPrincipal = Depends(require_principal("crypto:read")),
    ) -> dict[str, object]:
        snapshots = principal.service.store.crypto_inventory_history(asset_id)
        if not snapshots:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="asset not found")
        return {"asset_id": asset_id, "history": [s.model_dump(mode="json") for s in snapshots]}

    return api


app = create_app()
