# Changelog

## Unreleased

- Execution receipt, execution record, and evidence bundle schemas moved to 2.0 with normalized adapter outcomes. Legacy SQLite execution records migrate unknown provider statuses to `UNKNOWN` while retaining the raw value; regenerated signed scenarios and Vercel fixtures.

## 0.1.0 — 2026-12-12

- Initial public reference engine, six deterministic scenarios, signed evidence verifier, documentation, schemas, profiles and CI.
