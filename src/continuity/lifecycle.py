"""Canonical lifecycle transition rules."""

VALID_TRANSITIONS: dict[str, frozenset[str]] = {
    "CREATED": frozenset({"VALIDATED", "REJECTED", "EXPIRED"}),
    "VALIDATED": frozenset({"AUTHORIZED", "REJECTED", "EXPIRED"}),
    "AUTHORIZED": frozenset({"RESERVED", "REJECTED", "EXPIRED"}),
    "RESERVED": frozenset({"SUBMITTED", "REJECTED", "FAILED", "EXPIRED"}),
    "SUBMITTED": frozenset({"EXECUTION_UNKNOWN", "EXECUTED", "FAILED"}),
    "EXECUTION_UNKNOWN": frozenset({"EXECUTED", "FAILED", "COMPENSATION_REQUIRED"}),
    "EXECUTED": frozenset({"CONFIRMED", "SETTLEMENT_PENDING", "FAILED"}),
    "CONFIRMED": frozenset({"FINALIZED", "SETTLEMENT_PENDING"}),
    "FINALIZED": frozenset({"SETTLEMENT_PENDING", "RECONCILIATION_PENDING"}),
    "SETTLEMENT_PENDING": frozenset({"SETTLED", "COMPENSATION_REQUIRED"}),
    "SETTLED": frozenset({"RECONCILIATION_PENDING"}),
    "RECONCILIATION_PENDING": frozenset({"RECONCILED", "COMPENSATION_REQUIRED"}),
    "RECONCILED": frozenset(),
    "REJECTED": frozenset(),
    "EXPIRED": frozenset(),
    "FAILED": frozenset({"COMPENSATION_REQUIRED"}),
    "COMPENSATION_REQUIRED": frozenset(),
}

CRYPTO_MIGRATION_TRANSITIONS: dict[str, frozenset[str]] = {
    "DISCOVERED": frozenset({"PLANNED", "ACCEPTED_RISK", "RETIRED"}),
    "PLANNED": frozenset({"IN_PROGRESS", "ACCEPTED_RISK", "RETIRED"}),
    "IN_PROGRESS": frozenset({"MIGRATED", "ACCEPTED_RISK", "RETIRED"}),
    "MIGRATED": frozenset({"RETIRED"}),
    "ACCEPTED_RISK": frozenset({"PLANNED", "IN_PROGRESS", "MIGRATED", "RETIRED"}),
    "RETIRED": frozenset(),
}


def validate_transition(previous_state: str, next_state: str) -> None:
    """Raise ValueError for unknown or invalid lifecycle transitions."""
    if next_state not in VALID_TRANSITIONS.get(previous_state, frozenset()):
        raise ValueError(f"invalid lifecycle transition: {previous_state} -> {next_state}")


def validate_crypto_migration_transition(previous_state: str, next_state: str) -> None:
    """Raise ValueError when a cryptographic inventory state transition is invalid."""
    if next_state not in CRYPTO_MIGRATION_TRANSITIONS.get(previous_state, frozenset()):
        raise ValueError("INVALID_CRYPTO_MIGRATION_TRANSITION")
