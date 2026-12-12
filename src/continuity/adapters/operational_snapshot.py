"""Authenticated HTTPS adapter for institution-owned operational snapshots."""

from __future__ import annotations

import ipaddress
import json
from datetime import timedelta
from decimal import Decimal
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from pydantic import Field

from continuity.engine import intent_digest
from continuity.gateway import OperationalSnapshot
from continuity.models import Intent, Mandate, Observation, SignatureEnvelope, StrictModel


class _OperationalSnapshotWire(StrictModel):
    mandate: Mandate
    mandate_signature: SignatureEnvelope
    trusted_public_key: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    current_exposure: Decimal = Decimal("0")
    institutional_limit: Decimal | None = None
    available_balance: Decimal = Decimal("0")
    required_resource_access: bool = True
    observation_fresh: bool = False
    crypto_negotiated: str = "UNKNOWN"
    require_hybrid: bool = False
    mandate_chain: tuple[Mandate, ...] = ()
    mandate_chain_signatures: tuple[SignatureEnvelope, ...] = ()
    observations: tuple[Observation, ...] = ()
    observation_max_age_seconds: int = Field(default=60, ge=1, le=86_400)
    observation_clock_skew_seconds: int = Field(default=30, ge=0, le=3600)
    minimum_observation_sources: int = Field(default=1, ge=1, le=64)


class _SnapshotResponse(StrictModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    principal_id: str = Field(min_length=1, max_length=256)
    intent_id: str = Field(min_length=1, max_length=256)
    intent_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    snapshot: _OperationalSnapshotWire


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpJsonOperationalSnapshotProvider:
    """Fetch a tenant-bound authority and economic snapshot over HTTPS.

    The endpoint must return ``tenant_id``, ``principal_id``, ``intent_id``,
    ``intent_digest`` and a typed ``snapshot`` object. Identity and intent
    bindings are checked before the snapshot is passed to the execution gateway.
    """

    def __init__(
        self,
        endpoint: str,
        bearer_token: str,
        trusted_mandate_public_key: bytes,
        *,
        timeout_seconds: float = 5.0,
        max_response_bytes: int = 131_072,
    ) -> None:
        parsed = urlparse(endpoint)
        if (
            parsed.scheme not in {"https", "http"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "snapshot endpoint must be an absolute HTTP(S) URL without userinfo or query"
            )
        if parsed.scheme == "http" and not self._is_loopback(parsed.hostname):
            raise ValueError("plain HTTP is allowed only for loopback development endpoints")
        if not bearer_token or any(
            character.isspace() or ord(character) < 33 for character in bearer_token
        ):
            raise ValueError("bearer token must be a nonempty header-safe value")
        if len(trusted_mandate_public_key) != 32:
            raise ValueError("trusted mandate public key must be 32-byte Ed25519 public key")
        if timeout_seconds <= 0 or max_response_bytes < 1:
            raise ValueError("timeout and response limit must be positive")
        self.endpoint = endpoint
        self.bearer_token = bearer_token
        self.trusted_mandate_public_key = trusted_mandate_public_key
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self._opener = build_opener(_NoRedirect)

    @staticmethod
    def _is_loopback(host: str) -> bool:
        if host.lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    def __call__(self, identity, intent: Intent) -> OperationalSnapshot:
        principal_id = identity.principal_id
        tenant_id = identity.tenant_id
        request_body = json.dumps(
            {
                "tenant_id": tenant_id,
                "principal_id": principal_id,
                "intent_id": intent.intent_id,
                "intent_digest": intent_digest(intent),
                "intent": intent.model_dump(mode="json"),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        request = Request(
            self.endpoint,
            data=request_body,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.bearer_token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with self._opener.open(request, timeout=self.timeout_seconds) as response:
            media_type = response.headers.get("Content-Type", "").split(";", 1)[0].lower()
            if media_type != "application/json" and not media_type.endswith("+json"):
                raise ValueError("snapshot provider response must be JSON")
            payload = response.read(self.max_response_bytes + 1)
        if len(payload) > self.max_response_bytes:
            raise ValueError("snapshot provider response exceeded the configured size limit")
        envelope = _SnapshotResponse.model_validate_json(payload)
        if (
            envelope.tenant_id != tenant_id
            or envelope.principal_id != principal_id
            or envelope.intent_id != intent.intent_id
            or envelope.intent_digest != intent_digest(intent)
        ):
            raise ValueError("snapshot provider response binding does not match the request")
        snapshot = envelope.snapshot
        if bytes.fromhex(snapshot.trusted_public_key) != self.trusted_mandate_public_key:
            raise ValueError("snapshot provider returned a mandate key outside the pinned trust")
        return OperationalSnapshot(
            mandate=snapshot.mandate,
            mandate_signature=snapshot.mandate_signature,
            trusted_public_key=bytes.fromhex(snapshot.trusted_public_key),
            current_exposure=snapshot.current_exposure,
            institutional_limit=snapshot.institutional_limit,
            available_balance=snapshot.available_balance,
            required_resource_access=snapshot.required_resource_access,
            # A provider-supplied boolean is not freshness evidence. The gateway
            # derives freshness from the timestamped, source-attributed records.
            observation_fresh=False,
            crypto_negotiated=snapshot.crypto_negotiated,
            require_hybrid=snapshot.require_hybrid,
            mandate_chain=snapshot.mandate_chain,
            mandate_chain_signatures=snapshot.mandate_chain_signatures,
            observations=snapshot.observations,
            observation_max_age=timedelta(seconds=snapshot.observation_max_age_seconds),
            observation_clock_skew=timedelta(
                seconds=snapshot.observation_clock_skew_seconds
            ),
            minimum_observation_sources=snapshot.minimum_observation_sources,
        )
