"""Tenant-bound HTTPS reader for signed institutional recovery attestations."""

from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from pydantic import Field

from continuity.models import SignedRecoveryEvidenceStatement, StrictModel


class _RecoveryEvidenceResponse(StrictModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    evidence_refs: tuple[str, ...] = Field(min_length=1, max_length=64)
    statements: tuple[SignedRecoveryEvidenceStatement, ...] = Field(max_length=64)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpJsonRecoveryEvidenceReader:
    """Fetch signed recovery statements over a fixed, authenticated HTTPS endpoint.

    The outer response binds the statement batch to the requested tenant and
    evidence references. Individual signatures and request bindings remain
    the responsibility of ``SignedRecoveryEvidenceVerifier``.
    """

    def __init__(
        self,
        endpoint: str,
        bearer_token: str,
        *,
        timeout_seconds: float = 5.0,
        max_response_bytes: int = 262_144,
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
                "recovery evidence endpoint must be an absolute HTTP(S) URL "
                "without userinfo or query"
            )
        if parsed.scheme == "http" and not self._is_loopback(parsed.hostname):
            raise ValueError("plain HTTP is allowed only for loopback development endpoints")
        if not bearer_token or any(
            character.isspace() or ord(character) < 33 for character in bearer_token
        ):
            raise ValueError("bearer token must be a nonempty header-safe value")
        if timeout_seconds <= 0 or max_response_bytes < 1:
            raise ValueError("timeout and response limit must be positive")
        self.endpoint = endpoint
        self.bearer_token = bearer_token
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

    def read(self, tenant_id: str, evidence_refs: tuple[str, ...]):
        if not tenant_id or not evidence_refs or len(evidence_refs) > 64:
            raise ValueError("tenant and one to 64 evidence references are required")
        request = Request(
            self.endpoint,
            data=json.dumps(
                {"tenant_id": tenant_id, "evidence_refs": list(evidence_refs)},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8"),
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
                raise ValueError("recovery evidence response must be JSON")
            payload = response.read(self.max_response_bytes + 1)
        if len(payload) > self.max_response_bytes:
            raise ValueError("recovery evidence response exceeded the configured size limit")
        envelope = _RecoveryEvidenceResponse.model_validate_json(payload)
        if envelope.tenant_id != tenant_id or envelope.evidence_refs != evidence_refs:
            raise ValueError("recovery evidence response binding does not match the request")
        return envelope.statements
