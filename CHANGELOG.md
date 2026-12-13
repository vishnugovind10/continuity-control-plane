# Changelog

## 0.3.1 — 2026-12-13

- Replaced the abbreviated Apache 2.0 notice with the complete license text so the public repository's license is machine-detectable.

## 0.3.0 — 2026-12-13

- Added trusted-snapshot conditional decisions with independent maker-checker request and review scopes, intent/decision/condition binding, expiry, and one-time approval consumption with execution reservation.
- Added an append-only hash-chained policy approval history, per-request history API, audit checkpoint coverage, and backup/restore/read-only verification support.
- Regenerated signed scenario evidence for the extended decision contract and synchronized the static workspace fixtures.
- Preserved the reference boundary: configured principal IDs are not verified human identities, and no live provider integration or production deployment is implied.

## 0.2.1 — 2026-12-12

- Require fresh, source-attributed observations for both the intent resource and execution domain before the gateway can return `GO` when provider observations are configured. Missing either subject now causes `ABSTAIN`.
- Added core and API regression coverage for omitted critical observation subjects.

## 0.2.0 — 2026-12-12

- The environment-based API host can now opt into the idempotent HTTPS execution adapter; configuration requires a trusted operational snapshot source and one provisioned tenant, and ambiguous outcomes remain unknown without redispatch.
- Added a tenant-bound HTTPS recovery evidence reader and environment configuration for maker-checker approvals; signed statements are checked against distinct tenant-scoped source keys and existing freshness/quorum rules.
- Environment-based API and Compose configuration can now enable the existing tenant-bound HTTPS operational snapshot and ledger readers without custom Python host code; incomplete source settings fail readiness.
- Added a hardened local Docker Compose reference host for the authenticated API, with persistent SQLite storage, OIDC configuration support, loopback-only binding and container build validation in CI.
- Execution receipt, execution record, and evidence bundle schemas moved to 2.0 with normalized adapter outcomes. Legacy SQLite execution records migrate unknown provider statuses to `UNKNOWN` while retaining the raw value; regenerated signed scenarios and Vercel fixtures.
- Added durable maker-checker requests for execution recovery and settlement, with self-approval and stale-state rejection. Approvals now require a fresh, request-bound result from an injected institutional evidence verifier; the verification provenance is retained in the hash-chained lifecycle event. The static workspace identifies the verifier/API integration boundary.
- Recovery approval now fails closed when the verifier is missing or returns mismatched or stale evidence; updated the state-event schema, threat model and integration boundaries.
- Added a reusable Ed25519 recovery evidence adapter with per-reference source quorum checks, tenant-scoped reader contract, signed statement schemas and offline verification.
- Added tenant-scoped reconciliation persistence, input/result records, and paginated latest/history API reads.
- Added a SHA-256 hash chain for reconciliation history and an offline verifier with optional externally anchored head checking; legacy history migrates on first open.
- Added an integrated deployment profile that requires OIDC, an explicit tenant and client allowlist, trusted operational and ledger sources, provider execution, and signed recovery verification with tenant-scoped keys.
- Added SQLite backup, offline verification, restore-to-new-file and external audit checkpoint archiving commands. Audit jobs support OIDC client credentials with mounted secret files.
- Added tenant onboarding, environment templates, Compose secret mounts, deployment configuration checks and Vercel client setup guidance.
- Added institution-specific public Vercel build defaults for API and OIDC settings, with build-time validation and browser session-scoped connection settings.
- Added scoped Prometheus metrics, bounded per-process API concurrency and owner-only local database file permissions.
- Hardened the institutional snapshot adapter so a provider's freshness boolean cannot replace timestamped, source-attributed observations.
- Added tests for OIDC audit-token requests, CLI authentication-mode selection and malformed token responses.

## 0.1.0 — 2026-12-12

- Initial public reference engine, synthetic scenarios, signed evidence verifier, documentation, schemas, profiles and CI.
