"""Synthetic example host for the Continuity API integration boundaries."""

from __future__ import annotations

import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI

from continuity.api import ApiCredential, ApiIdentity, create_app
from continuity.engine import sign_mandate
from continuity.gateway import FixtureAdapter, OperationalSnapshot
from continuity.models import Intent, Mandate

DEMO_SCOPES = frozenset({"evaluate", "execute", "inspect"})


def build_demo_app(
    *,
    token: str | None = None,
    database_path: str | Path = "continuity-demo.sqlite3",
) -> tuple[FastAPI, str]:
    """Build a local-only app with synthetic authority, state and execution."""
    access_token = token or os.environ.get("CONTINUITY_DEMO_TOKEN") or secrets.token_urlsafe(32)
    signing_key = Ed25519PrivateKey.generate()
    now = datetime.now(UTC)
    mandate = Mandate(
        mandate_id="local-demo-mandate",
        subject="demo-operator",
        resources=frozenset({"demo-wallet"}),
        actions=frozenset({"transfer"}),
        assets=frozenset({"SYNTH"}),
        counterparties=frozenset({"demo-counterparty"}),
        max_transaction=25,
        max_exposure=100,
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(hours=1),
    )

    def load_snapshot(identity: ApiIdentity, intent: Intent) -> OperationalSnapshot:
        if identity.tenant_id != "local-demo" or identity.principal_id != "demo-operator":
            raise PermissionError("this synthetic host only serves its local demo identity")
        return OperationalSnapshot(
            mandate=mandate,
            mandate_signature=sign_mandate(mandate, signing_key),
            trusted_public_key=signing_key.public_key().public_bytes_raw(),
            current_exposure=0,
            institutional_limit=100,
            available_balance=1000,
            required_resource_access=intent.resource_id == "demo-wallet",
            observation_fresh=True,
        )

    app = create_app(
        credentials={
            "demo-operator": ApiCredential(
                token=access_token,
                scopes=DEMO_SCOPES,
                tenant_id="local-demo",
            )
        },
        trusted_public_key=signing_key.public_key().public_bytes_raw(),
        database_path=database_path,
        operational_snapshot_provider=load_snapshot,
        execution_adapter=FixtureAdapter(),
    )
    return app, access_token
