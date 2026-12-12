"""Execution and observation adapter implementations."""

from continuity.adapters.failover import ExecutionNotAccepted, SafeFailoverExecutionAdapter
from continuity.adapters.http_execution import HttpJsonExecutionAdapter
from continuity.adapters.institutional_ledger import HttpJsonInstitutionalLedgerReader
from continuity.adapters.operational_snapshot import HttpJsonOperationalSnapshotProvider
from continuity.adapters.recovery_evidence import (
    RecoveryEvidenceReader,
    RecoveryEvidenceUnavailable,
    SignedRecoveryEvidenceVerifier,
    sign_recovery_evidence_statement,
    verify_recovery_evidence_statements,
    verify_recovery_evidence_verification,
)
from continuity.adapters.recovery_evidence_http import HttpJsonRecoveryEvidenceReader

__all__ = [
    "HttpJsonExecutionAdapter",
    "HttpJsonOperationalSnapshotProvider",
    "HttpJsonInstitutionalLedgerReader",
    "HttpJsonRecoveryEvidenceReader",
    "ExecutionNotAccepted",
    "SafeFailoverExecutionAdapter",
    "RecoveryEvidenceReader",
    "RecoveryEvidenceUnavailable",
    "SignedRecoveryEvidenceVerifier",
    "sign_recovery_evidence_statement",
    "verify_recovery_evidence_verification",
    "verify_recovery_evidence_statements",
]
