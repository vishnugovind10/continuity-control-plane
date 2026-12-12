"""Authenticated HTTP reader for tenant-owned institutional ledger entries."""

from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from pydantic import Field

from continuity.engine import intent_digest
from continuity.models import InstitutionalLedgerEntry, Intent, StrictModel


class _LedgerResponse(StrictModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    principal_id: str = Field(min_length=1, max_length=256)
    intent_id: str = Field(min_length=1, max_length=256)
    intent_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    entry: InstitutionalLedgerEntry | None


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpJsonInstitutionalLedgerReader:
    """Resolve one tenant-bound ledger entry over a fixed HTTPS endpoint.

    The response must echo the authenticated identity and canonical intent
    digest. The optional ``entry`` must bind to the requested intent; the
    reconciliation engine validates its status, economics, timestamp and
    source attribution.
    """

    def __init__(
        self,
        endpoint: str,
        bearer_token: str,
        *,
        timeout_seconds: float = 5.0,
        max_response_bytes: int = 65_536,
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
                "ledger endpoint must be an absolute HTTP(S) URL without userinfo or query"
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

    def get_entry(self, identity, intent: Intent) -> InstitutionalLedgerEntry | None:
        request = Request(
            self.endpoint,
            data=json.dumps(
                {
                    "tenant_id": identity.tenant_id,
                    "principal_id": identity.principal_id,
                    "intent_id": intent.intent_id,
                    "intent_digest": intent_digest(intent),
                },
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
                raise ValueError("ledger provider response must be JSON")
            payload = response.read(self.max_response_bytes + 1)
        if len(payload) > self.max_response_bytes:
            raise ValueError("ledger provider response exceeded the configured size limit")
        envelope = _LedgerResponse.model_validate_json(payload)
        if (
            envelope.tenant_id != identity.tenant_id
            or envelope.principal_id != identity.principal_id
            or envelope.intent_id != intent.intent_id
            or envelope.intent_digest != intent_digest(intent)
        ):
            raise ValueError("ledger provider response binding does not match the request")
        if envelope.entry is not None and envelope.entry.intent_id != intent.intent_id:
            raise ValueError("ledger entry is bound to a different intent")
        return envelope.entry
