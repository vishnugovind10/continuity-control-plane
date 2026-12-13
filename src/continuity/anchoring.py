"""Fetch and retain verified audit checkpoints outside the API database."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote_plus, urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

ZERO_HASH = "0" * 64
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_MAX_RESPONSE_BYTES = 64 * 1024


class CheckpointError(ValueError):
    """Raised when a checkpoint cannot safely be fetched or archived."""


def fetch_oidc_client_credentials_token(
    token_url: str,
    client_id: str,
    client_secret: str,
    *,
    scope: str = "audit:anchor",
    resource: str | None = None,
    timeout_seconds: float = 10,
) -> str:
    """Fetch a short-lived bearer token using OAuth client credentials."""
    parsed = urlparse(token_url)
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    if (
        (
            parsed.scheme != "https"
            and not (parsed.scheme == "http" and parsed.hostname in local_hosts)
        )
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise CheckpointError(
            "OIDC token URL must be HTTPS (HTTP is allowed for loopback development)"
        )
    if not client_id.strip() or not client_secret.strip():
        raise CheckpointError("OIDC client credentials are required")
    if "audit:anchor" not in scope.split():
        raise CheckpointError("OIDC scope must include audit:anchor")
    encoded_id, encoded_secret = quote_plus(client_id), quote_plus(client_secret)
    basic = base64.b64encode(f"{encoded_id}:{encoded_secret}".encode()).decode("ascii")
    fields = {"grant_type": "client_credentials", "scope": scope}
    if resource:
        fields["resource"] = resource
    request = Request(
        token_url,
        data=urlencode(fields).encode(),
        headers={
            "Authorization": f"Basic {basic}",
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    opener = build_opener(_NoRedirectHandler)
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            payload = response.read(_MAX_RESPONSE_BYTES + 1)
    except (HTTPError, URLError, TimeoutError, OSError) as error:
        raise CheckpointError("OIDC token request failed") from error
    if len(payload) > _MAX_RESPONSE_BYTES:
        raise CheckpointError("OIDC token response exceeds size limit")
    try:
        body = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CheckpointError("OIDC token response is not valid JSON") from error
    token = body.get("access_token") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token or any(
        ord(char) < 33 or ord(char) == 127 for char in token
    ):
        raise CheckpointError("OIDC response did not contain a valid access token")
    token_type = body.get("token_type", "Bearer")
    if not isinstance(token_type, str) or token_type.lower() != "bearer":
        raise CheckpointError("OIDC response token type must be Bearer")
    granted_scope = body.get("scope")
    if granted_scope is not None:
        if not isinstance(granted_scope, str) or "audit:anchor" not in granted_scope.split():
            raise CheckpointError("OIDC token lacks the audit:anchor scope")
    return token


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def validate_checkpoint(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("version") != "continuity.audit-checkpoint.v1":
        raise CheckpointError("unsupported checkpoint version")
    for field in ("tenant_id", "requested_by", "captured_at"):
        if not isinstance(value.get(field), str) or not value[field].strip():
            raise CheckpointError(f"checkpoint {field} is missing")
    try:
        captured_at = datetime.fromisoformat(value["captured_at"].replace("Z", "+00:00"))
    except ValueError as error:
        raise CheckpointError("checkpoint capture time is invalid") from error
    if captured_at.tzinfo is None or captured_at.utcoffset() is None:
        raise CheckpointError("checkpoint capture time must include a timezone")
    for chain_name in ("lifecycle", "reconciliation", "policy_approvals"):
        chain = value.get(chain_name)
        if chain is None and chain_name == "policy_approvals":
            continue
        if not isinstance(chain, dict):
            raise CheckpointError(f"checkpoint {chain_name} head is missing")
        sequence = chain.get("sequence")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
            raise CheckpointError(f"checkpoint {chain_name} sequence is invalid")
        if not isinstance(chain.get("head_hash"), str) or not _HASH.fullmatch(chain["head_hash"]):
            raise CheckpointError(f"checkpoint {chain_name} hash is invalid")
        if chain.get("valid") is not True:
            raise CheckpointError(f"checkpoint {chain_name} chain is not verified")
    return value


def fetch_checkpoint(api_url: str, token: str, *, timeout_seconds: float = 10) -> dict[str, Any]:
    parsed = urlparse(api_url)
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    loopback_http = parsed.scheme == "http" and parsed.hostname in local_hosts
    if (
        (parsed.scheme != "https" and not loopback_http)
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise CheckpointError("API URL must be HTTPS (HTTP is allowed for loopback development)")
    if not token.strip():
        raise CheckpointError("audit API token is required")
    endpoint = api_url.rstrip("/") + "/v1/audit/checkpoint"
    request = Request(
        endpoint,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    opener = build_opener(_NoRedirectHandler)
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            payload = response.read(_MAX_RESPONSE_BYTES + 1)
    except (HTTPError, URLError, TimeoutError, OSError) as error:
        raise CheckpointError("audit checkpoint request failed") from error
    if len(payload) > _MAX_RESPONSE_BYTES:
        raise CheckpointError("audit checkpoint response exceeds size limit")
    try:
        checkpoint = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CheckpointError("audit checkpoint response is not valid JSON") from error
    return validate_checkpoint(checkpoint)


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def _entry_hash(
    *,
    previous_hash: str,
    tenant_id: str,
    checkpoint_digest: str,
    checkpoint_json: str,
) -> str:
    entry = {
        "previous_hash": previous_hash,
        "tenant_id": tenant_id,
        "checkpoint_digest": checkpoint_digest,
        "checkpoint_json": checkpoint_json,
    }
    return hashlib.sha256(canonical_json(entry).encode("utf-8")).hexdigest()


def _validate_progress(previous: dict[str, Any], current: dict[str, Any]) -> bool:
    changed = False
    empty = {"sequence": 0, "head_hash": ZERO_HASH}
    for name in ("lifecycle", "reconciliation", "policy_approvals"):
        old_chain = previous.get(name, empty)
        new_chain = current.get(name, empty)
        if new_chain["sequence"] < old_chain["sequence"]:
            raise CheckpointError(f"{name} checkpoint sequence regressed")
        if (
            new_chain["sequence"] == old_chain["sequence"]
            and new_chain["head_hash"] != old_chain["head_hash"]
        ):
            raise CheckpointError(f"{name} head changed without sequence advance")
        if (
            new_chain["sequence"] > old_chain["sequence"]
            and new_chain["head_hash"] == old_chain["head_hash"]
        ):
            raise CheckpointError(f"{name} sequence advanced without head change")
        changed |= new_chain["sequence"] > old_chain["sequence"]
    return changed


def verify_checkpoint_archive(path: str | Path) -> bool:
    archive = Path(path)
    if not archive.is_file():
        return False
    uri = archive.resolve().as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT tenant_id,checkpoint_digest,checkpoint_json,previous_hash,archive_hash "
                "FROM audit_checkpoints ORDER BY sequence"
            )
            tenant_heads: dict[str, str] = {}
            tenant_checkpoints: dict[str, dict[str, Any]] = {}
            for row in rows:
                tenant_id = row["tenant_id"]
                previous_hash = tenant_heads.get(tenant_id, ZERO_HASH)
                checkpoint_json = row["checkpoint_json"]
                checkpoint = validate_checkpoint(json.loads(checkpoint_json))
                digest = hashlib.sha256(checkpoint_json.encode("utf-8")).hexdigest()
                if (
                    row["previous_hash"] != previous_hash
                    or row["checkpoint_digest"] != digest
                    or row["archive_hash"]
                    != _entry_hash(
                        previous_hash=previous_hash,
                        tenant_id=tenant_id,
                        checkpoint_digest=digest,
                        checkpoint_json=checkpoint_json,
                    )
                    or checkpoint["tenant_id"] != tenant_id
                ):
                    return False
                previous_checkpoint = tenant_checkpoints.get(tenant_id)
                if previous_checkpoint is not None and not _validate_progress(
                    previous_checkpoint, checkpoint
                ):
                    return False
                tenant_heads[tenant_id] = row["archive_hash"]
                tenant_checkpoints[tenant_id] = checkpoint
            return True
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError):
        return False


def archive_checkpoint(path: str | Path, checkpoint: dict[str, Any]) -> bool:
    """Append a new checkpoint; return False when the current heads are unchanged."""
    checkpoint = validate_checkpoint(checkpoint)
    archive = Path(path)
    archive.parent.mkdir(parents=True, exist_ok=True)
    encoded = canonical_json(checkpoint)
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    tenant_id = checkpoint["tenant_id"]
    with closing(sqlite3.connect(archive, timeout=10)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS audit_checkpoints("
            "sequence INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, "
            "checkpoint_digest TEXT NOT NULL, checkpoint_json TEXT NOT NULL, "
            "previous_hash TEXT NOT NULL, archive_hash TEXT NOT NULL, "
            "UNIQUE(tenant_id, checkpoint_digest))"
        )
        connection.execute("BEGIN IMMEDIATE")
        try:
            if not verify_checkpoint_archive(archive):
                raise CheckpointError("existing checkpoint archive failed integrity verification")
            row = connection.execute(
                "SELECT checkpoint_json,archive_hash FROM audit_checkpoints "
                "WHERE tenant_id=? ORDER BY sequence DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            if row:
                previous = validate_checkpoint(json.loads(row["checkpoint_json"]))
                if not _validate_progress(previous, checkpoint):
                    connection.execute("COMMIT")
                    return False
                previous_hash = row["archive_hash"]
            else:
                previous_hash = ZERO_HASH
            archive_hash = _entry_hash(
                previous_hash=previous_hash,
                tenant_id=tenant_id,
                checkpoint_digest=digest,
                checkpoint_json=encoded,
            )
            connection.execute(
                "INSERT INTO audit_checkpoints"
                "(tenant_id,checkpoint_digest,checkpoint_json,previous_hash,archive_hash) "
                "VALUES(?,?,?,?,?)",
                (tenant_id, digest, encoded, previous_hash, archive_hash),
            )
            connection.execute("COMMIT")
            return True
        except Exception:
            connection.execute("ROLLBACK")
            raise
