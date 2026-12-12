"""Failover wrapper that never retries an ambiguous execution outcome."""

from __future__ import annotations

from collections.abc import Sequence

from continuity.gateway import ExecutionAdapter
from continuity.models import ExecutionReceipt, Intent


class ExecutionNotAccepted(RuntimeError):
    """Provider-specific proof that a request was rejected before execution."""


class SafeFailoverExecutionAdapter(ExecutionAdapter):
    """Try the next adapter only after explicit proof that dispatch was not accepted.

    Adapters must raise :class:`ExecutionNotAccepted` only when provider evidence
    proves that no execution was created. Timeouts, connection loss after send,
    invalid responses, and ordinary exceptions are ambiguous and stop failover.
    """

    def __init__(self, adapters: Sequence[ExecutionAdapter]) -> None:
        if len(adapters) < 2:
            raise ValueError("safe failover requires at least two execution adapters")
        self.adapters = tuple(adapters)

    def execute(self, intent: Intent, idempotency_key: str) -> ExecutionReceipt:
        last_rejection: ExecutionNotAccepted | None = None
        for adapter in self.adapters:
            try:
                return adapter.execute(intent, idempotency_key)
            except ExecutionNotAccepted as error:
                last_rejection = error
        assert last_rejection is not None
        raise last_rejection
