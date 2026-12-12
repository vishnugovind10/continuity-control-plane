# Contributing

## Setup

```bash
python -m venv .venv
python -m pip install -e ".[dev]"
pytest
ruff check .
```

Keep domain contracts explicit and strict. Extend current modules before adding new boundaries. Changes to external JSON must update the matching schema, compatibility notes, fixtures and conformance tests. Adapter contributions must document idempotency scope, finality meaning, unknown outcomes, timestamps, provenance and failure modes. Never include real credentials, customer data or copied code without a compatible license and attribution.

Security-sensitive changes should include adversarial tests and a threat-model update. Do not add a production execution endpoint without a reviewed authentication, authorization, key management and operational design.
