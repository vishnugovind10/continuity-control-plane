import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from continuity.adapters import HttpJsonExecutionAdapter
from continuity.engine import sign_mandate
from continuity.gateway import ExecutionGateway, OperationalSnapshot
from continuity.scenarios import NOW, _base
from continuity.state import LifecycleStore


def _server(*, status=200, body=b"", content_type="application/json", location=None):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body_length = int(self.headers.get("Content-Length", "0"))
            self.server.request_body = self.rfile.read(body_length)
            self.server.authorization = self.headers.get("Authorization")
            self.server.idempotency_key = self.headers.get("Idempotency-Key")
            self.server.calls += 1
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.calls = 0
    server.request_body = b""
    server.authorization = None
    server.idempotency_key = None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def test_http_execution_adapter_sends_bound_intent_and_parses_receipt() -> None:
    intent, _ = _base("http-adapter-intent")
    receipt = {
        "execution_id": "provider-receipt-1",
        "intent_id": intent.intent_id,
        "idempotency_key": "http-idem-1",
        "status": "CONFIRMED",
        "beneficiary": intent.beneficiary,
        "asset": intent.asset,
        "amount": str(intent.amount),
        "network_finality": False,
        "observed_at": NOW.isoformat(),
    }
    body = json.dumps(receipt).encode()
    server, thread = _server(body=body)
    try:
        adapter = HttpJsonExecutionAdapter(
            f"http://127.0.0.1:{server.server_port}/execute",
            "synthetic-local-adapter-token",
            tenant_id="institution-a",
        )
        parsed = adapter.execute(intent, "http-idem-1")
        request_body = json.loads(server.request_body)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert server.calls == 1
    assert server.authorization == "Bearer synthetic-local-adapter-token"
    assert server.idempotency_key == "http-idem-1"
    assert request_body["idempotency_key"] == "http-idem-1"
    assert request_body["intent"]["intent_id"] == intent.intent_id
    assert request_body["tenant_id"] == "institution-a"
    assert parsed.model_dump(mode="json")["execution_id"] == "provider-receipt-1"


def test_http_execution_adapter_rejects_insecure_remote_configuration() -> None:
    with pytest.raises(ValueError, match="loopback"):
        HttpJsonExecutionAdapter("http://provider.example/execute", "token")
    with pytest.raises(ValueError, match="query"):
        HttpJsonExecutionAdapter("https://provider.example/execute?token=secret", "token")
    with pytest.raises(ValueError, match="header-safe"):
        HttpJsonExecutionAdapter("https://provider.example/execute", "token\nInjected: yes")


def test_http_execution_adapter_preserves_unrecognized_status_as_unknown() -> None:
    intent, _ = _base("http-adapter-status")
    response = {
        "execution_id": "provider-receipt-status",
        "intent_id": intent.intent_id,
        "idempotency_key": "http-status-key",
        "status": "SETTLED",
        "beneficiary": intent.beneficiary,
        "asset": intent.asset,
        "amount": str(intent.amount),
        "network_finality": True,
        "observed_at": NOW.isoformat(),
    }
    server, thread = _server(body=json.dumps(response).encode())
    try:
        adapter = HttpJsonExecutionAdapter(
            f"http://127.0.0.1:{server.server_port}/execute", "local-token"
        )
        receipt = adapter.execute(intent, "http-status-key")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert receipt.status == "UNKNOWN"
    assert receipt.provider_status == "SETTLED"


def test_http_execution_adapter_does_not_follow_redirects_or_accept_oversized_body() -> None:
    intent, _ = _base("http-adapter-errors")
    redirect, redirect_thread = _server(status=307, location="/other")
    try:
        adapter = HttpJsonExecutionAdapter(
            f"http://127.0.0.1:{redirect.server_port}/execute", "local-token"
        )
        with pytest.raises(HTTPError):
            adapter.execute(intent, "redirect-key")
        assert redirect.calls == 1
    finally:
        redirect.shutdown()
        redirect.server_close()
        redirect_thread.join(timeout=2)

    oversized, oversized_thread = _server(body=b" " * 128)
    try:
        adapter = HttpJsonExecutionAdapter(
            f"http://127.0.0.1:{oversized.server_port}/execute",
            "local-token",
            max_response_bytes=64,
        )
        with pytest.raises(ValueError, match="size limit"):
            adapter.execute(intent, "oversized-key")
    finally:
        oversized.shutdown()
        oversized.server_close()
        oversized_thread.join(timeout=2)


def test_http_provider_error_becomes_unknown_without_redispatch() -> None:
    intent, mandate = _base("http-adapter-unknown")
    private_key = Ed25519PrivateKey.generate()
    trusted_key = private_key.public_key().public_bytes_raw()
    snapshot = OperationalSnapshot(
        mandate=mandate,
        mandate_signature=sign_mandate(mandate, private_key),
        trusted_public_key=trusted_key,
        available_balance=1000,
        observation_fresh=True,
    )
    server, thread = _server(status=500, body=b'{"error":"provider failure"}')
    lifecycle = LifecycleStore()
    try:
        adapter = HttpJsonExecutionAdapter(
            f"http://127.0.0.1:{server.server_port}/execute", "local-token"
        )
        gateway = ExecutionGateway(
            snapshots=lambda: snapshot,
            clock=lambda: NOW,
            lifecycle=lifecycle,
            adapter=adapter,
        )
        first = gateway.execute(intent, "http-provider-uncertain-key")
        second = gateway.execute(intent, "http-provider-uncertain-key")
    finally:
        lifecycle.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert first.state == "EXECUTION_UNKNOWN"
    assert first.decision.outcome == "ABSTAIN"
    assert second == first
    assert server.calls == 1
