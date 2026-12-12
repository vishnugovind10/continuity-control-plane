import json
import sqlite3
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from continuity.anchoring import (
    CheckpointError,
    archive_checkpoint,
    fetch_checkpoint,
    verify_checkpoint_archive,
)
from continuity.cli import app


def _checkpoint(
    *, lifecycle_sequence: int = 0, lifecycle_hash: str = "0" * 64,
    reconciliation_sequence: int = 0, reconciliation_hash: str = "0" * 64,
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


def test_archive_verifier_detects_checkpoint_tampering(tmp_path) -> None:
    archive = tmp_path / "checkpoints.sqlite3"
    assert archive_checkpoint(archive, _checkpoint())
    with sqlite3.connect(archive) as connection:
        connection.execute(
            "UPDATE audit_checkpoints SET checkpoint_json=?",
            (json.dumps({**_checkpoint(), "requested_by": "tampered"}),),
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
            "--token",
            "x",
            "--archive",
            str(archive),
        ]
        first = CliRunner().invoke(
            app, args,
        )
        second = CliRunner().invoke(app, args)
    assert first.exit_code == 0, first.output
    assert json.loads(first.output)["archived"] is True
    assert second.exit_code == 0, second.output
    assert json.loads(second.output)["archived"] is False
    verified = CliRunner().invoke(app, ["verify-checkpoint-archive", "--archive", str(archive)])
    assert verified.exit_code == 0
    assert json.loads(verified.output) == {"valid": True}
