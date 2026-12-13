import hashlib
import json
import sqlite3
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from continuity.anchoring import (
    CheckpointError,
    _entry_hash,
    archive_checkpoint,
    canonical_json,
    fetch_checkpoint,
    fetch_oidc_client_credentials_token,
    verify_checkpoint_archive,
)
from continuity.cli import app


def _checkpoint(
    *, lifecycle_sequence: int = 0, lifecycle_hash: str = "0" * 64,
    reconciliation_sequence: int = 0, reconciliation_hash: str = "0" * 64,
    policy_approval_sequence: int = 0, policy_approval_hash: str = "0" * 64,
) -> dict[str, object]:
    return {
        "version": "continuity.audit-checkpoint.v1",
        "tenant_id": "institution-a",
        "requested_by": "anchor-service",
        "captured_at": "2026-12-12T12:00:00+00:00",
        "lifecycle": {
            "sequence": lifecycle_sequence,
            "head_hash": lifecycle_hash,
            "valid": True,
        },
        "reconciliation": {
            "sequence": reconciliation_sequence,
            "head_hash": reconciliation_hash,
            "valid": True,
        },
        "policy_approvals": {
            "sequence": policy_approval_sequence,
            "head_hash": policy_approval_hash,
            "valid": True,
        },
    }


def test_archive_is_idempotent_and_accepts_chain_advances(tmp_path) -> None:
    archive = tmp_path / "external" / "checkpoints.sqlite3"
    first = _checkpoint()
    assert archive_checkpoint(archive, first) is True
    assert archive_checkpoint(archive, first) is False
    next_checkpoint = _checkpoint(
        lifecycle_sequence=2,
        lifecycle_hash="a" * 64,
        reconciliation_sequence=1,
        reconciliation_hash="b" * 64,
        policy_approval_sequence=1,
        policy_approval_hash="c" * 64,
    )
    assert archive_checkpoint(archive, next_checkpoint) is True
    assert verify_checkpoint_archive(archive) is True


def test_archive_tracks_tenants_independently(tmp_path) -> None:
    archive = tmp_path / "checkpoints.sqlite3"
    first = _checkpoint(lifecycle_sequence=3, lifecycle_hash="a" * 64)
    second_tenant = {**_checkpoint(), "tenant_id": "institution-b"}
    assert archive_checkpoint(archive, first)
    assert archive_checkpoint(archive, second_tenant)
    assert archive_checkpoint(
        archive,
        _checkpoint(lifecycle_sequence=4, lifecycle_hash="b" * 64),
    )
    assert verify_checkpoint_archive(archive)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"lifecycle_sequence": 1}, "sequence regressed"),
        ({"lifecycle_sequence": 2, "lifecycle_hash": "b" * 64}, "without sequence advance"),
        ({"lifecycle_sequence": 3, "lifecycle_hash": "a" * 64}, "without head change"),
    ],
)
def test_archive_rejects_regressing_or_inconsistent_heads(tmp_path, changes, message) -> None:
    archive = tmp_path / "checkpoints.sqlite3"
    assert archive_checkpoint(
        archive, _checkpoint(lifecycle_sequence=2, lifecycle_hash="a" * 64)
    )
    with pytest.raises(CheckpointError, match=message):
        archive_checkpoint(archive, _checkpoint(**changes))
    assert verify_checkpoint_archive(archive)


def test_archive_rejects_policy_approval_checkpoint_regression(tmp_path) -> None:
    archive = tmp_path / "checkpoints.sqlite3"
    assert archive_checkpoint(
        archive,
        _checkpoint(policy_approval_sequence=2, policy_approval_hash="c" * 64),
    )
    with pytest.raises(CheckpointError, match="policy_approvals checkpoint sequence regressed"):
        archive_checkpoint(archive, _checkpoint())


def test_archive_verifier_detects_checkpoint_tampering(tmp_path) -> None:
    archive = tmp_path / "checkpoints.sqlite3"
    assert archive_checkpoint(archive, _checkpoint())
    with sqlite3.connect(archive) as connection:
        connection.execute(
            "UPDATE audit_checkpoints SET checkpoint_json=?",
            (json.dumps({**_checkpoint(), "requested_by": "tampered"}),),
        )
    assert verify_checkpoint_archive(archive) is False


def test_archive_verifier_rejects_regression_even_when_hash_chain_is_rebuilt(tmp_path) -> None:
    archive = tmp_path / "checkpoints.sqlite3"
    assert archive_checkpoint(
        archive, _checkpoint(lifecycle_sequence=2, lifecycle_hash="a" * 64)
    )
    assert archive_checkpoint(
        archive, _checkpoint(lifecycle_sequence=3, lifecycle_hash="b" * 64)
    )
    with sqlite3.connect(archive) as connection:
        prior_hash = connection.execute(
            "SELECT archive_hash FROM audit_checkpoints WHERE sequence=1"
        ).fetchone()[0]
        checkpoint_json = canonical_json(
            _checkpoint(lifecycle_sequence=1, lifecycle_hash="c" * 64)
        )
        digest = hashlib.sha256(checkpoint_json.encode()).hexdigest()
        archive_hash = _entry_hash(
            previous_hash=prior_hash,
            tenant_id="institution-a",
            checkpoint_digest=digest,
            checkpoint_json=checkpoint_json,
        )
        connection.execute(
            "UPDATE audit_checkpoints SET checkpoint_digest=?,checkpoint_json=?,archive_hash=? "
            "WHERE sequence=2",
            (digest, checkpoint_json, archive_hash),
        )
    assert verify_checkpoint_archive(archive) is False


def test_fetch_checkpoint_sends_bearer_and_validates_response() -> None:
    checkpoint = _checkpoint()

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, limit):
            assert limit > 0
            return json.dumps(checkpoint).encode()

    with patch("continuity.anchoring.build_opener") as build_opener:
        build_opener.return_value.open.return_value = Response()
        result = fetch_checkpoint("https://api.example.test", "test-token")
    request = build_opener.return_value.open.call_args.args[0]
    assert request.full_url == "https://api.example.test/v1/audit/checkpoint"
    assert request.get_header("Authorization") == "Bearer test-token"
    assert result == checkpoint


def test_fetch_checkpoint_rejects_non_loopback_http() -> None:
    with pytest.raises(CheckpointError, match="HTTPS"):
        fetch_checkpoint("http://api.example.test", "test-token")


def test_oidc_client_credentials_posts_scoped_request_and_returns_bearer() -> None:
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return b'{"access_token":"short-lived","token_type":"Bearer","scope":"audit:anchor"}'

    with patch("continuity.anchoring.build_opener") as build_opener:
        build_opener.return_value.open.return_value = Response()
        token = fetch_oidc_client_credentials_token(
            "https://identity.example.test/token", "archiver", "client secret",
            resource="https://api.example.test",
        )
    request = build_opener.return_value.open.call_args.args[0]
    assert request.get_method() == "POST"
    assert request.get_header("Content-type") == "application/x-www-form-urlencoded"
    assert request.get_header("Authorization").startswith("Basic ")
    assert b"grant_type=client_credentials" in request.data
    assert b"scope=audit%3Aanchor" in request.data
    assert b"resource=https%3A%2F%2Fapi.example.test" in request.data
    assert token == "short-lived"


def test_oidc_rejects_insecure_endpoint_and_missing_scope() -> None:
    with pytest.raises(CheckpointError, match="HTTPS"):
        fetch_oidc_client_credentials_token("http://identity.example.test/token", "id", "secret")
    with pytest.raises(CheckpointError, match="scope"):
        fetch_oidc_client_credentials_token(
            "https://identity.example.test/token", "id", "secret", scope="openid"
        )


@pytest.mark.parametrize(
    "payload",
    [
        b'{"access_token":"x","token_type":7}',
        b'{"access_token":"x","scope":7}',
    ],
)
def test_oidc_rejects_malformed_optional_response_fields(payload: bytes) -> None:
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return payload

    with patch("continuity.anchoring.build_opener") as build_opener:
        build_opener.return_value.open.return_value = Response()
        with pytest.raises(CheckpointError):
            fetch_oidc_client_credentials_token(
                "https://identity.example.test/token", "id", "secret"
            )


def test_fetch_checkpoint_rejects_invalid_chain_response() -> None:
    invalid = _checkpoint()
    invalid["lifecycle"]["valid"] = False

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return json.dumps(invalid).encode()

    with patch("continuity.anchoring.build_opener") as build_opener:
        build_opener.return_value.open.return_value = Response()
        with pytest.raises(CheckpointError, match="not verified"):
            fetch_checkpoint("http://localhost:8000", "test-token")


def test_anchor_cli_archives_once_and_reports_duplicate(tmp_path) -> None:
    archive = tmp_path / "checkpoints.sqlite3"
    with patch("continuity.cli.fetch_checkpoint", return_value=_checkpoint()):
        args = [
            "anchor-checkpoint",
            "--api-url",
            "https://api.example.test",
            "--archive",
            str(archive),
        ]
        first = CliRunner().invoke(app, args, env={"CONTINUITY_AUDIT_API_TOKEN": "x"})
        second = CliRunner().invoke(app, args, env={"CONTINUITY_AUDIT_API_TOKEN": "x"})
    assert first.exit_code == 0, first.output
    assert json.loads(first.output)["archived"] is True
    assert second.exit_code == 0, second.output
    assert json.loads(second.output)["archived"] is False
    help_result = CliRunner().invoke(app, ["anchor-checkpoint", "--help"])
    assert "--token" not in help_result.output
    verified = CliRunner().invoke(app, ["verify-checkpoint-archive", "--archive", str(archive)])
    assert verified.exit_code == 0
    assert json.loads(verified.output) == {"valid": True}


def test_anchor_cli_uses_oidc_credentials_when_configured(tmp_path) -> None:
    archive = tmp_path / "oidc-checkpoints.sqlite3"
    args = [
        "anchor-checkpoint",
        "--api-url",
        "https://api.example.test",
        "--archive",
        str(archive),
    ]
    env = {
        "CONTINUITY_AUDIT_OIDC_TOKEN_URL": "https://identity.example.test/token",
        "CONTINUITY_AUDIT_OIDC_CLIENT_ID": "archiver",
        "CONTINUITY_AUDIT_OIDC_CLIENT_SECRET": "secret",
    }
    with (
        patch(
            "continuity.cli.fetch_oidc_client_credentials_token",
            return_value="short-token",
        ) as oidc,
        patch("continuity.cli.fetch_checkpoint", return_value=_checkpoint()) as fetch,
    ):
        result = CliRunner().invoke(app, args, env=env)
    assert result.exit_code == 0, result.output
    oidc.assert_called_once_with(
        "https://identity.example.test/token", "archiver", "secret",
        scope="audit:anchor", resource=None,
    )
    fetch.assert_called_once_with("https://api.example.test", "short-token")


def test_anchor_cli_rejects_static_and_oidc_credentials_together(tmp_path) -> None:
    result = CliRunner().invoke(
        app,
        [
            "anchor-checkpoint",
            "--api-url",
            "https://api.example.test",
            "--archive",
            str(tmp_path / "x.db"),
        ],
        env={
            "CONTINUITY_AUDIT_API_TOKEN": "static-token",
            "CONTINUITY_AUDIT_OIDC_TOKEN_URL": "https://identity.example.test/token",
            "CONTINUITY_AUDIT_OIDC_CLIENT_ID": "archiver",
            "CONTINUITY_AUDIT_OIDC_CLIENT_SECRET": "secret",
        },
    )
    assert result.exit_code != 0
    assert "exactly one" in result.output
