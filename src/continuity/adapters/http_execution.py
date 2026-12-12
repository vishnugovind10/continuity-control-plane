"""Vendor-neutral HTTPS JSON execution adapter."""

from __future__ import annotations

import ipaddress
import json
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from continuity.gateway import ExecutionAdapter
from continuity.models import ExecutionReceipt, ExecutionStatus, Intent


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpJsonExecutionAdapter(ExecutionAdapter):
    """POST a typed intent once and validate the provider's JSON receipt.

    Redirects and automatic retries are disabled. Any transport, HTTP, or
    response error propagates so the gateway records an unknown outcome.
    Plain HTTP is accepted only for loopback development endpoints.
    """

    def __init__(
        self,
        endpoint: str,
        bearer_token: str,
        *,
        timeout_seconds: float = 5.0,
        max_response_bytes: int = 65_536,
        tenant_id: str | None = None,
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
                "execution endpoint must be an absolute HTTP(S) URL without userinfo or query"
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
        if tenant_id is not None and (not tenant_id.strip() or len(tenant_id) > 128):
            raise ValueError("tenant ID must contain 1 to 128 characters")
        self.tenant_id = tenant_id
        self._opener = build_opener(_NoRedirect)

    @staticmethod
    def _is_loopback(host: str) -> bool:
        if host.lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
        if not idempotency_key or any(
            character.isspace() or ord(character) < 33 for character in idempotency_key
        ):
            raise ValueError("idempotency key must be a nonempty header-safe value")
        document = {
            "intent": intent.model_dump(mode="json"),
            "idempotency_key": idempotency_key,
        }
        if self.tenant_id is not None:
            document["tenant_id"] = self.tenant_id
        body = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        request = Request(
            self.endpoint,
            data=body,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.bearer_token}",
                "Content-Type": "application/json",
                "Idempotency-Key": idempotency_key,
            },
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self.timeout_seconds) as response:
                media_type = response.headers.get("Content-Type", "").split(";", 1)[0].lower()
                if media_type != "application/json" and not media_type.endswith("+json"):
                    raise ValueError("execution provider response must be JSON")
                payload = response.read(self.max_response_bytes + 1)
        except HTTPError:
            raise
        if len(payload) > self.max_response_bytes:
            raise ValueError("execution provider response exceeded the configured size limit")
        response_document = json.loads(payload)
        if not isinstance(response_document, dict):
            raise ValueError("execution provider response must be a JSON object")
        provider_status = response_document.get("status")
        if isinstance(provider_status, str) and provider_status not in {
            status.value for status in ExecutionStatus
        }:
            response_document["provider_status"] = provider_status
            response_document["status"] = ExecutionStatus.UNKNOWN.value
        return ExecutionReceipt.model_validate(response_document)
