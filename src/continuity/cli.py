"""Command line interface."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import typer

from continuity.adapters import verify_recovery_evidence_verification
from continuity.anchoring import (
    CheckpointError,
    archive_checkpoint,
    fetch_checkpoint,
    fetch_oidc_client_credentials_token,
    verify_checkpoint_archive,
)
from continuity.config import read_secret_setting
from continuity.engine import (
    assess_crypto_inventory,
    evaluate,
    verify_crypto_discovery_signature,
    verify_evidence,
)
from continuity.models import (
    CryptoDiscoverySubmission,
    CryptoInventoryAssessmentRequest,
    CustomerProfile,
    DecisionKind,
    EvidenceBundle,
    Intent,
    Mandate,
    RecoveryEvidenceVerification,
    RecoveryRequest,
    StateEvent,
)
from continuity.scenarios import SCENARIOS, run_all, run_scenario
from continuity.state import (
    LifecycleIntegrityError,
    LifecycleStore,
    copy_state_database,
    inspect_state_database,
    tenant_database_path,
)

app = typer.Typer(no_args_is_help=True, help="Continuity local reference engine")


@app.command("anchor-checkpoint")
def anchor_checkpoint(
    api_url: str | None = typer.Option(None, "--api-url", envvar="CONTINUITY_AUDIT_API_URL"),
    archive: Path = typer.Option(
        Path("audit-checkpoints.sqlite3"), "--archive", envvar="CONTINUITY_AUDIT_ARCHIVE"
    ),
) -> None:
    """Fetch one verified API checkpoint into a separate append-only archive."""
    try:
        token = read_secret_setting("CONTINUITY_AUDIT_API_TOKEN")
        token_url = os.environ.get("CONTINUITY_AUDIT_OIDC_TOKEN_URL", "").strip()
        client_id = os.environ.get("CONTINUITY_AUDIT_OIDC_CLIENT_ID", "").strip()
        client_secret = read_secret_setting("CONTINUITY_AUDIT_OIDC_CLIENT_SECRET")
        scope = os.environ.get("CONTINUITY_AUDIT_OIDC_SCOPE", "audit:anchor")
        resource = os.environ.get("CONTINUITY_AUDIT_OIDC_RESOURCE")
        oidc_configured = any((token_url, client_id, client_secret, resource))
        if not api_url or (bool(token) == oidc_configured):
            raise typer.BadParameter(
                "set API URL and exactly one of API token or complete OIDC client credentials"
            )
        if oidc_configured:
            if not token_url or not client_id or not client_secret:
                raise CheckpointError("OIDC token URL, client ID and client secret are required")
            token = fetch_oidc_client_credentials_token(
                token_url, client_id, client_secret, scope=scope, resource=resource
            )
        checkpoint = fetch_checkpoint(api_url, token)
        archived = archive_checkpoint(archive, checkpoint)
    except typer.BadParameter:
        raise
    except (CheckpointError, OSError, sqlite3.Error, RuntimeError) as error:
        typer.echo(json.dumps({"archived": False, "reason": str(error)}))
        raise typer.Exit(1) from error
    typer.echo(
        json.dumps(
            {
                "archived": archived,
                "tenant_id": checkpoint["tenant_id"],
                "lifecycle_sequence": checkpoint["lifecycle"]["sequence"],
                "lifecycle_head_hash": checkpoint["lifecycle"]["head_hash"],
                "reconciliation_sequence": checkpoint["reconciliation"]["sequence"],
                "reconciliation_head_hash": checkpoint["reconciliation"]["head_hash"],
                "policy_approval_sequence": checkpoint["policy_approvals"]["sequence"],
                "policy_approval_head_hash": checkpoint["policy_approvals"]["head_hash"],
            },
            sort_keys=True,
        )
    )


@app.command("verify-checkpoint-archive")
def verify_checkpoint_archive_command(
    archive: Path = typer.Option(Path("audit-checkpoints.sqlite3"), "--archive"),
) -> None:
    """Verify the append-only hash chain in an external checkpoint archive."""
    valid = verify_checkpoint_archive(archive)
    typer.echo(json.dumps({"valid": valid}))
    if not valid:
        raise typer.Exit(1)


@app.command("list-scenarios")
def list_scenarios() -> None:
    for name in SCENARIOS:
        typer.echo(name)


@app.command("run-scenario")
def run_one(name: str, output: Path | None = typer.Option(None, "--output", "-o")) -> None:
    try:
        result, _ = run_scenario(name)
    except ValueError as error:
        raise typer.BadParameter(str(error)) from error
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
    typer.echo(rendered)


@app.command("run-all")
def run_everything(output_dir: Path = typer.Option(Path("artifacts"), "--output-dir")) -> None:
    typer.echo(json.dumps(run_all(output_dir), indent=2, sort_keys=True))


@app.command("validate-intent")
def validate_intent(path: Path) -> None:
    try:
        intent = Intent.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception as error:
        typer.echo(f"invalid intent: {error}", err=True)
        raise typer.Exit(2) from error
    typer.echo(
        json.dumps(
            {"valid": True, "intent_id": intent.intent_id, "schema_version": intent.schema_version}
        )
    )


@app.command("validate-profile")
def validate_profile(path: Path) -> None:
    try:
        profile = CustomerProfile.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception as error:
        typer.echo(f"invalid profile: {error}", err=True)
        raise typer.Exit(2) from error
    typer.echo(
        json.dumps(
            {
                "valid": True,
                "profile_id": profile.profile_id,
                "customer_type": profile.customer_type,
            }
        )
    )


@app.command("evaluate-profile")
def evaluate_profile(
    profile_path: Path,
    intent_path: Path,
    evaluated_at: str | None = typer.Option(None, "--evaluated-at"),
    current_exposure: Decimal = typer.Option(Decimal("0"), "--current-exposure"),
    fixture_observation_fresh: bool = typer.Option(
        False,
        "--fixture-observation-fresh",
        help="Use a synthetic fresh observation for this local profile demonstration.",
    ),
) -> None:
    """Evaluate a synthetic intent against one customer profile; never dispatches."""
    try:
        profile = CustomerProfile.model_validate_json(profile_path.read_text(encoding="utf-8"))
        intent = Intent.model_validate_json(intent_path.read_text(encoding="utf-8"))
        now = (
            datetime.fromisoformat(evaluated_at.replace("Z", "+00:00"))
            if evaluated_at
            else datetime.now(UTC)
        )
        if now.utcoffset() is None or current_exposure < 0:
            raise ValueError("evaluation time must be timezone-aware and exposure non-negative")
        mandate = Mandate(
            mandate_id=f"profile-{profile.profile_id}",
            subject=intent.initiator,
            resources=frozenset({profile.resource_id}),
            actions=profile.actions,
            assets=profile.assets,
            counterparties=profile.counterparties,
            max_transaction=profile.max_transaction,
            max_exposure=profile.max_exposure,
            valid_from=now - timedelta(seconds=1),
            valid_until=max(intent.expires_at, now + timedelta(seconds=1)),
        )
        decision = evaluate(
            intent,
            mandate,
            now=now,
            current_exposure=current_exposure,
            institutional_limit=profile.max_exposure,
            observation_fresh=fixture_observation_fresh,
        )
    except Exception as error:
        typer.echo(f"profile evaluation failed: {error}", err=True)
        raise typer.Exit(2) from error

    typer.echo(
        json.dumps(
            {
                "profile_id": profile.profile_id,
                "intent_id": intent.intent_id,
                "mode": "synthetic-profile-only",
                "decision": decision.model_dump(mode="json"),
            },
            indent=2,
            sort_keys=True,
        )
    )
    if decision.outcome != DecisionKind.GO:
        raise typer.Exit(1)


@app.command("assess-crypto-inventory")
def assess_crypto(path: Path) -> None:
    """Assess supplied inventory freshness and migration record completeness."""
    from datetime import UTC, datetime

    try:
        request = CryptoInventoryAssessmentRequest.model_validate_json(
            path.read_text(encoding="utf-8")
        )
        assessment = assess_crypto_inventory(request, now=datetime.now(UTC))
    except Exception as error:
        typer.echo(f"invalid crypto inventory: {error}", err=True)
        raise typer.Exit(2) from error
    typer.echo(json.dumps(assessment.model_dump(mode="json"), indent=2, sort_keys=True))
    if assessment.status != "COMPLETE":
        raise typer.Exit(1)


@app.command("verify-crypto-discovery")
def verify_crypto_discovery(
    path: Path,
    public_key_hex: str = typer.Option(..., "--public-key-hex"),
) -> None:
    """Independently verify the signature on a source-signed inventory report."""
    try:
        submission = CryptoDiscoverySubmission.model_validate_json(path.read_text(encoding="utf-8"))
        public_key = bytes.fromhex(public_key_hex)
        if len(public_key) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        valid, reason = verify_crypto_discovery_signature(
            submission.report, submission.signature, public_key
        )
    except Exception as error:
        typer.echo(json.dumps({"valid": False, "reason": "INVALID_INPUT", "detail": str(error)}))
        raise typer.Exit(1) from error
    typer.echo(
        json.dumps(
            {
                "valid": valid,
                "reason": reason,
                "report_id": submission.report.report_id,
                "source_id": submission.report.source_id,
                "asset_id": submission.report.record.asset_id,
            }
        )
    )
    if not valid:
        raise typer.Exit(1)


@app.command("verify-evidence")
def verify(path: Path) -> None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, dict) and "evidence_bundle" in payload:
            payload = payload["evidence_bundle"]
        bundle = EvidenceBundle.model_validate(payload)
        valid, reason = verify_evidence(bundle)
    except Exception as error:
        typer.echo(json.dumps({"valid": False, "reason": "INVALID_SCHEMA", "detail": str(error)}))
        raise typer.Exit(1) from error
    typer.echo(json.dumps({"valid": valid, "reason": reason}))
    if not valid:
        raise typer.Exit(1)


@app.command("verify-recovery-evidence")
def verify_recovery_evidence(
    verification_path: Path,
    request_path: Path,
    trusted_source_keys: Path = typer.Option(..., "--trusted-source-keys"),
    max_age_seconds: int = typer.Option(60, "--max-age-seconds", min=1),
    future_skew_seconds: int = typer.Option(30, "--future-skew-seconds", min=0),
    minimum_sources: int = typer.Option(2, "--minimum-sources", min=1),
) -> None:
    """Independently verify signed recovery evidence from saved API outputs."""
    try:
        verification_payload = json.loads(verification_path.read_text(encoding="utf-8"))
        if isinstance(verification_payload, dict):
            if "evidence_verification" in verification_payload:
                verification_payload = verification_payload["evidence_verification"]
            elif "events" in verification_payload:
                candidates = [
                    event.get("evidence_verification")
                    for event in verification_payload["events"]
                    if isinstance(event, dict) and event.get("evidence_verification")
                ]
                if not candidates:
                    raise ValueError("lifecycle output contains no recovery verification")
                verification_payload = candidates[-1]
        request_payload = json.loads(request_path.read_text(encoding="utf-8"))
        if isinstance(request_payload, dict) and "request" in request_payload:
            request_payload = request_payload["request"]
        key_payload = json.loads(trusted_source_keys.read_text(encoding="utf-8"))
        keys = {source_id: bytes.fromhex(value) for source_id, value in key_payload.items()}
        verification = RecoveryEvidenceVerification.model_validate(verification_payload)
        request = RecoveryRequest.model_validate(request_payload)
        valid, reasons = verify_recovery_evidence_verification(
            verification,
            request,
            keys,
            now=datetime.now(UTC),
            max_age_seconds=max_age_seconds,
            future_skew_seconds=future_skew_seconds,
            minimum_sources=minimum_sources,
        )
    except Exception as error:
        typer.echo(json.dumps({"valid": False, "reason_codes": ["INVALID_INPUT"]}))
        raise typer.Exit(1) from error
    typer.echo(json.dumps({"valid": valid, "reason_codes": list(reasons)}))
    if not valid:
        raise typer.Exit(1)


@app.command("inspect-state")
def inspect_state(
    intent_id: str,
    database: Path = typer.Option(Path("continuity.sqlite3"), "--database"),
) -> None:
    """Inspect persisted lifecycle events and execution result for an intent."""
    store = LifecycleStore(database)
    try:
        record = store.execution_record(intent_id)
        typer.echo(
            json.dumps(
                {
                    "intent_id": intent_id,
                    "events": [event.model_dump(mode="json") for event in store.events(intent_id)],
                    "execution_record": record.model_dump(mode="json") if record else None,
                    "reservation_held": store.reservation_exists(intent_id),
                },
                indent=2,
                sort_keys=True,
            )
        )
    finally:
        store.close()


@app.command("verify-lifecycle-log")
def verify_lifecycle_log(
    database: Path = typer.Option(Path("continuity.sqlite3"), "--database"),
    expected_head_hash: str | None = typer.Option(None, "--expected-head-hash"),
) -> None:
    """Verify the persisted lifecycle event hash chain."""
    if not database.is_file():
        typer.echo(json.dumps({"valid": False, "reason": "DATABASE_NOT_FOUND"}))
        raise typer.Exit(1)
    if expected_head_hash is not None and not re.fullmatch(r"[0-9a-f]{64}", expected_head_hash):
        raise typer.BadParameter("expected head hash must be 64 lowercase hexadecimal characters")
    try:
        store = LifecycleStore(database)
    except LifecycleIntegrityError as error:
        typer.echo(json.dumps({"valid": False, "reason": "EVENT_HASH_CHAIN_INVALID"}))
        raise typer.Exit(1) from error
    try:
        valid = store.verify_integrity(expected_head_hash)
        typer.echo(json.dumps({"valid": valid, "head_hash": store.chain_head()}))
        if not valid:
            raise typer.Exit(1)
    finally:
        store.close()


@app.command("verify-reconciliation-log")
def verify_reconciliation_log(
    database: Path = typer.Option(Path("continuity.sqlite3"), "--database"),
    expected_head_hash: str | None = typer.Option(None, "--expected-head-hash"),
) -> None:
    """Verify the persisted reconciliation history hash chain."""
    if not database.is_file():
        typer.echo(json.dumps({"valid": False, "reason": "DATABASE_NOT_FOUND"}))
        raise typer.Exit(1)
    if expected_head_hash is not None and not re.fullmatch(r"[0-9a-f]{64}", expected_head_hash):
        raise typer.BadParameter("expected head hash must be 64 lowercase hexadecimal characters")
    try:
        store = LifecycleStore(database)
    except LifecycleIntegrityError as error:
        typer.echo(json.dumps({"valid": False, "reason": "HASH_CHAIN_INVALID"}))
        raise typer.Exit(1) from error
    try:
        valid = store.verify_reconciliation_integrity(expected_head_hash)
        typer.echo(json.dumps({"valid": valid, "head_hash": store.reconciliation_chain_head()}))
        if not valid:
            raise typer.Exit(1)
    finally:
        store.close()


@app.command("verify-policy-approval-log")
def verify_policy_approval_log(
    database: Path = typer.Option(Path("continuity.sqlite3"), "--database"),
    expected_head_hash: str | None = typer.Option(None, "--expected-head-hash"),
) -> None:
    """Verify the maker-checker policy approval history hash chain."""
    if not database.is_file():
        typer.echo(json.dumps({"valid": False, "reason": "DATABASE_NOT_FOUND"}))
        raise typer.Exit(1)
    if expected_head_hash is not None and not re.fullmatch(r"[0-9a-f]{64}", expected_head_hash):
        raise typer.BadParameter("expected head hash must be 64 lowercase hexadecimal characters")
    try:
        store = LifecycleStore(database)
    except LifecycleIntegrityError as error:
        typer.echo(json.dumps({"valid": False, "reason": "HASH_CHAIN_INVALID"}))
        raise typer.Exit(1) from error
    try:
        head = store.policy_approval_chain_head()
        valid = store.verify_policy_approval_integrity(expected_head_hash)
        typer.echo(json.dumps({"valid": valid, "head_hash": head}))
        if not valid:
            raise typer.Exit(1)
    finally:
        store.close()


@app.command("backup-state")
def backup_state(
    output: Path = typer.Option(..., "--output", "-o"),
    database: Path = typer.Option(Path("continuity.sqlite3"), "--database"),
    tenant_id: str | None = typer.Option(None, "--tenant-id"),
) -> None:
    """Create a consistent SQLite backup and verify its evidence chains."""
    source = Path(tenant_database_path(database, tenant_id)) if tenant_id else database
    if not source.is_file():
        typer.echo(json.dumps({"valid": False, "reason": "DATABASE_NOT_FOUND"}))
        raise typer.Exit(1)
    try:
        result = copy_state_database(source, output)
    except (OSError, ValueError, LifecycleIntegrityError, sqlite3.Error) as error:
        typer.echo(json.dumps({"valid": False, "reason": "BACKUP_FAILED", "detail": str(error)}))
        raise typer.Exit(1) from error
    typer.echo(json.dumps({"valid": True, **result}, sort_keys=True))


@app.command("restore-state")
def restore_state(
    backup: Path = typer.Option(..., "--backup"),
    database: Path = typer.Option(Path("continuity.sqlite3"), "--database"),
    tenant_id: str | None = typer.Option(None, "--tenant-id"),
    expected_lifecycle_head_hash: str = typer.Option(..., "--expected-lifecycle-head-hash"),
    expected_reconciliation_head_hash: str = typer.Option(
        ..., "--expected-reconciliation-head-hash"
    ),
    expected_policy_approval_head_hash: str | None = typer.Option(
        None, "--expected-policy-approval-head-hash"
    ),
) -> None:
    """Restore an anchored backup to a new SQLite database path."""
    if not backup.is_file():
        typer.echo(json.dumps({"valid": False, "reason": "BACKUP_NOT_FOUND"}))
        raise typer.Exit(1)
    target = Path(tenant_database_path(database, tenant_id)) if tenant_id else database
    try:
        result = copy_state_database(
            backup,
            target,
            expected_lifecycle_head_hash=expected_lifecycle_head_hash,
            expected_reconciliation_head_hash=expected_reconciliation_head_hash,
            expected_policy_approval_head_hash=expected_policy_approval_head_hash,
        )
    except (OSError, ValueError, LifecycleIntegrityError, sqlite3.Error) as error:
        typer.echo(json.dumps({"valid": False, "reason": "RESTORE_FAILED", "detail": str(error)}))
        raise typer.Exit(1) from error
    restored_path = result.pop("backup_path")
    typer.echo(json.dumps({"valid": True, "restored_to": restored_path, **result}, sort_keys=True))


@app.command("verify-state")
def verify_state(
    database: Path = typer.Option(Path("continuity.sqlite3"), "--database"),
    tenant_id: str | None = typer.Option(None, "--tenant-id"),
    expected_lifecycle_head_hash: str | None = typer.Option(
        None, "--expected-lifecycle-head-hash"
    ),
    expected_reconciliation_head_hash: str | None = typer.Option(
        None, "--expected-reconciliation-head-hash"
    ),
    expected_policy_approval_head_hash: str | None = typer.Option(
        None, "--expected-policy-approval-head-hash"
    ),
) -> None:
    """Verify a SQLite snapshot read-only without migrating or modifying it."""
    source = Path(tenant_database_path(database, tenant_id)) if tenant_id else database
    if not source.is_file():
        typer.echo(json.dumps({"valid": False, "reason": "DATABASE_NOT_FOUND"}))
        raise typer.Exit(1)
    expected_hashes = (
        expected_lifecycle_head_hash,
        expected_reconciliation_head_hash,
        expected_policy_approval_head_hash,
    )
    if any(
        value is not None and not re.fullmatch(r"[0-9a-f]{64}", value)
        for value in expected_hashes
    ):
        raise typer.BadParameter("expected head hashes must be 64 lowercase hexadecimal characters")
    try:
        report = inspect_state_database(
            source,
            expected_lifecycle_head_hash=expected_lifecycle_head_hash,
            expected_reconciliation_head_hash=expected_reconciliation_head_hash,
            expected_policy_approval_head_hash=expected_policy_approval_head_hash,
        )
    except (OSError, ValueError, sqlite3.Error) as error:
        typer.echo(json.dumps({"valid": False, "reason": "DATABASE_READ_FAILED"}))
        raise typer.Exit(1) from error
    typer.echo(json.dumps(report, sort_keys=True))
    if not report["valid"]:
        raise typer.Exit(1)


@app.command("resolve-unknown")
def resolve_unknown(
    path: Path,
    idempotency_key: str = typer.Option(..., "--idempotency-key"),
    database: Path = typer.Option(Path("continuity.sqlite3"), "--database"),
) -> None:
    """Append an independently verified EXECUTED or FAILED resolution event."""
    try:
        event = StateEvent.model_validate_json(path.read_text(encoding="utf-8"))
        store = LifecycleStore(database)
        try:
            sequence = store.resolve_unknown_execution(event, idempotency_key)
        finally:
            store.close()
    except Exception as error:
        typer.echo(f"execution resolution failed: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(json.dumps({"intent_id": event.intent_id, "sequence": sequence}))


@app.command("settle")
def settle(
    path: Path,
    idempotency_key: str = typer.Option(..., "--idempotency-key"),
    database: Path = typer.Option(Path("continuity.sqlite3"), "--database"),
) -> None:
    """Record verified SETTLEMENT_PENDING -> SETTLED and release its reservation."""
    try:
        event = StateEvent.model_validate_json(path.read_text(encoding="utf-8"))
        store = LifecycleStore(database)
        try:
            released = store.settle_and_release_reservation(event, idempotency_key)
        finally:
            store.close()
    except Exception as error:
        typer.echo(f"settlement failed: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(json.dumps({"intent_id": event.intent_id, "reservation_released": released}))
