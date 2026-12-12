"""Command line interface."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from continuity.engine import verify_evidence
from continuity.models import CustomerProfile, EvidenceBundle, Intent
from continuity.scenarios import SCENARIOS, run_all, run_scenario

app = typer.Typer(no_args_is_help=True, help="Continuity local reference engine")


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
