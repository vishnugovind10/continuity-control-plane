"""Ed25519 verifier for institution-signed recovery evidence statements."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from continuity.engine import canonical_json
from continuity.models import (
    RecoveryEvidenceStatement,
    RecoveryEvidenceVerification,
    RecoveryRequest,
    SignedRecoveryEvidenceStatement,
)


class RecoveryEvidenceReader(Protocol):
    """Read signed source statements from the authenticated tenant's evidence store."""

    def read(
        self, tenant_id: str, evidence_refs: tuple[str, ...]
    ) -> tuple[SignedRecoveryEvidenceStatement, ...]: ...


class RecoveryEvidenceUnavailable(RuntimeError):
    """The institution's evidence source could not be queried reliably."""


class SignedRecoveryEvidenceVerifier:
    """Verify source signatures, request binding, freshness and source quorum."""

    def __init__(
        self,
        reader: RecoveryEvidenceReader,
        trusted_source_keys: Mapping[str, bytes] | Mapping[str, Mapping[str, bytes]],
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        max_age_seconds: int = 60,
        future_skew_seconds: int = 30,
        minimum_sources: int = 2,
    ) -> None:
        if not trusted_source_keys:
            raise ValueError("trusted source IDs and public keys are required")
        values = tuple(trusted_source_keys.values())
        self._tenant_scoped_keys = all(isinstance(value, Mapping) for value in values)
        if self._tenant_scoped_keys:
            nested = trusted_source_keys  # type: ignore[assignment]
            if any(not tenant_id.strip() or not keys for tenant_id, keys in nested.items()):
                raise ValueError("tenant-scoped source key maps must not be empty")
            if any(
                not source_id.strip() or not isinstance(key, bytes) or len(key) != 32
                for keys in nested.values()
                for source_id, key in keys.items()
            ):
                raise ValueError("trusted source IDs and 32-byte Ed25519 public keys are required")
            if any(
                len(set(keys.values())) != len(keys)
                for keys in nested.values()
            ):
                raise ValueError("each recovery source must have a distinct public key")
            self.trusted_source_keys_by_tenant = {
                tenant_id: dict(keys) for tenant_id, keys in nested.items()
            }
            self.trusted_source_keys = {}
        else:
            flat = trusted_source_keys  # type: ignore[assignment]
            if any(
                not source_id.strip() or not isinstance(key, bytes) or len(key) != 32
                for source_id, key in flat.items()
            ):
                raise ValueError("trusted source IDs and 32-byte Ed25519 public keys are required")
            if len(set(flat.values())) != len(flat):
                raise ValueError("each recovery source must have a distinct public key")
            self.trusted_source_keys = dict(flat)
            self.trusted_source_keys_by_tenant = {}
        if max_age_seconds < 1 or future_skew_seconds < 0 or minimum_sources < 1:
            raise ValueError("recovery verifier age, clock skew, and source quorum are invalid")
        self.reader = reader
        self.trusted_source_keys = dict(trusted_source_keys)
        self.clock = clock
        self.max_age = timedelta(seconds=max_age_seconds)
        self.future_skew = timedelta(seconds=future_skew_seconds)
        self.minimum_sources = minimum_sources

    def __call__(self, identity, request: RecoveryRequest) -> RecoveryEvidenceVerification:
        now = self.clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("recovery verifier clock must be timezone-aware")
        try:
            statements = self.reader.read(identity.tenant_id, request.evidence_refs)
        except Exception as error:
            raise RecoveryEvidenceUnavailable("recovery evidence source is unavailable") from error

        reason_codes: set[str] = set()
        trusted_keys = (
            self.trusted_source_keys_by_tenant.get(identity.tenant_id, {})
            if self._tenant_scoped_keys
            else self.trusted_source_keys
        )
        accepted: list[SignedRecoveryEvidenceStatement] = []
        seen_statement_ids: set[str] = set()
        expected_refs = set(request.evidence_refs)
        covered_refs: set[str] = set()
        sources_by_ref: dict[str, set[str]] = {reference: set() for reference in expected_refs}

        if len(statements) > 64:
            reason_codes.add("RECOVERY_EVIDENCE_LIMIT_EXCEEDED")
        statements = tuple(
            sorted(
                statements,
                key=lambda item: (
                    item.statement.statement_id,
                    item.statement.source_id,
                    item.statement.evidence_ref,
                    item.signature,
                ),
            )
        )[:64]

        for signed in statements:
            statement = signed.statement
            if statement.statement_id in seen_statement_ids:
                reason_codes.add("RECOVERY_EVIDENCE_DUPLICATE_STATEMENT")
                continue
            seen_statement_ids.add(statement.statement_id)
            public_key = trusted_keys.get(statement.source_id)
            if public_key is None:
                reason_codes.add("RECOVERY_EVIDENCE_UNTRUSTED_SOURCE")
                continue
            try:
                Ed25519PublicKey.from_public_bytes(public_key).verify(
                    bytes.fromhex(signed.signature), canonical_json(statement)
                )
            except (InvalidSignature, ValueError):
                reason_codes.add("RECOVERY_EVIDENCE_SIGNATURE_INVALID")
                continue
            if (
                statement.intent_id != request.intent_id
                or statement.outcome != request.outcome
                or statement.evidence_ref not in expected_refs
            ):
                reason_codes.add("RECOVERY_EVIDENCE_BINDING_MISMATCH")
                continue
            age = now - statement.observed_at
            if age < -self.future_skew or age > self.max_age:
                reason_codes.add("RECOVERY_EVIDENCE_STALE_OR_FUTURE")
                continue
            accepted.append(signed)
            covered_refs.add(statement.evidence_ref)
            sources_by_ref[statement.evidence_ref].add(statement.source_id)

        if expected_refs - covered_refs:
            reason_codes.add("RECOVERY_EVIDENCE_REFERENCE_UNVERIFIED")
        source_ids = tuple(sorted({item.statement.source_id for item in accepted}))
        if len(source_ids) < self.minimum_sources:
            reason_codes.add("RECOVERY_EVIDENCE_SOURCE_QUORUM_NOT_MET")
        if any(len(source_set) < self.minimum_sources for source_set in sources_by_ref.values()):
            reason_codes.add("RECOVERY_EVIDENCE_REFERENCE_QUORUM_NOT_MET")
        valid = not reason_codes
        verification_id = hashlib.sha256(
            canonical_json(
                {
                    "request_id": request.request_id,
                    "statements": [item.model_dump(mode="json") for item in statements],
                }
            )
        ).hexdigest()
        return RecoveryEvidenceVerification(
            verification_id=verification_id,
            verified=valid,
            intent_id=request.intent_id,
            outcome=request.outcome,
            evidence_refs=request.evidence_refs,
            source_ids=source_ids,
            attestations=tuple(statements),
            verified_at=now,
            reason_codes=tuple(sorted(reason_codes)),
        )


def sign_recovery_evidence_statement(
    statement: RecoveryEvidenceStatement, private_key_bytes: bytes
) -> SignedRecoveryEvidenceStatement:
    """Sign canonical statement JSON with an Ed25519 source key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signature = Ed25519PrivateKey.from_private_bytes(private_key_bytes).sign(
        canonical_json(statement)
    )
    return SignedRecoveryEvidenceStatement(statement=statement, signature=signature.hex())


def verify_recovery_evidence_statements(
    signed_statements: tuple[SignedRecoveryEvidenceStatement, ...],
    trusted_source_keys: Mapping[str, bytes],
) -> bool:
    """Independently verify source signatures without trusting the online reader."""
    if not signed_statements:
        return False
    for signed in signed_statements:
        public_key = trusted_source_keys.get(signed.statement.source_id)
        if public_key is None or len(public_key) != 32:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                bytes.fromhex(signed.signature), canonical_json(signed.statement)
            )
        except (InvalidSignature, ValueError):
            return False
    return True


def verify_recovery_evidence_verification(
    verification: RecoveryEvidenceVerification,
    request: RecoveryRequest,
    trusted_source_keys: Mapping[str, bytes],
    *,
    now: datetime,
    max_age_seconds: int = 60,
    future_skew_seconds: int = 30,
    minimum_sources: int = 2,
) -> tuple[bool, tuple[str, ...]]:
    """Recompute bindings, source signatures, freshness and quorum offline."""
    reasons: set[str] = set()
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("verification time must be timezone-aware")
    if max_age_seconds < 1 or future_skew_seconds < 0 or minimum_sources < 1:
        raise ValueError("recovery verification policy is invalid")
    if not verification.verified:
        reasons.add("RECOVERY_VERIFICATION_REPORTED_INVALID")
    if (
        verification.intent_id != request.intent_id
        or verification.outcome != request.outcome
        or verification.evidence_refs != request.evidence_refs
    ):
        reasons.add("RECOVERY_EVIDENCE_BINDING_MISMATCH")
    expected_verification_id = hashlib.sha256(
        canonical_json(
            {
                "request_id": request.request_id,
                "statements": [
                    item.model_dump(mode="json") for item in verification.attestations
                ],
            }
        )
    ).hexdigest()
    if verification.verification_id != expected_verification_id:
        reasons.add("RECOVERY_VERIFICATION_ID_MISMATCH")
    verification_age = (now - verification.verified_at).total_seconds()
    if verification_age < 0 or verification_age > max_age_seconds:
        reasons.add("RECOVERY_EVIDENCE_VERIFICATION_STALE_OR_FUTURE")

    accepted: list[SignedRecoveryEvidenceStatement] = []
    seen_ids: set[str] = set()
    for signed in verification.attestations:
        statement = signed.statement
        if statement.statement_id in seen_ids:
            reasons.add("RECOVERY_EVIDENCE_DUPLICATE_STATEMENT")
            continue
        seen_ids.add(statement.statement_id)
        public_key = trusted_source_keys.get(statement.source_id)
        if public_key is None or len(public_key) != 32:
            reasons.add("RECOVERY_EVIDENCE_UNTRUSTED_SOURCE")
            continue
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                bytes.fromhex(signed.signature), canonical_json(statement)
            )
        except (InvalidSignature, ValueError):
            reasons.add("RECOVERY_EVIDENCE_SIGNATURE_INVALID")
            continue
        age = (now - statement.observed_at).total_seconds()
        if age < -future_skew_seconds or age > max_age_seconds:
            reasons.add("RECOVERY_EVIDENCE_STALE_OR_FUTURE")
            continue
        if (
            statement.intent_id != request.intent_id
            or statement.outcome != request.outcome
            or statement.evidence_ref not in request.evidence_refs
        ):
            reasons.add("RECOVERY_EVIDENCE_BINDING_MISMATCH")
            continue
        accepted.append(signed)

    source_ids = {item.statement.source_id for item in accepted}
    if source_ids != set(verification.source_ids):
        reasons.add("RECOVERY_EVIDENCE_SOURCE_SET_MISMATCH")
    if len(source_ids) < minimum_sources:
        reasons.add("RECOVERY_EVIDENCE_SOURCE_QUORUM_NOT_MET")
    for reference in request.evidence_refs:
        reference_sources = {
            item.statement.source_id
            for item in accepted
            if item.statement.evidence_ref == reference
        }
        if len(reference_sources) < minimum_sources:
            reasons.add("RECOVERY_EVIDENCE_REFERENCE_QUORUM_NOT_MET")
    return not reasons, tuple(sorted(reasons))
