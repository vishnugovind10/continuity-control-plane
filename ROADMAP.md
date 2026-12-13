# Roadmap

## v0.1 — local reference

Implemented: canonical core contracts; deterministic rule evaluation; local atomic reservations; fixture receipts; reconciliation; signed evidence; durable single-database lifecycle event log; eight synthetic scenarios; CLI; tests; JSON Schemas; public Vercel reference workspace.

## Implemented reference capabilities

Implemented: operator-recorded resolution of unknown outcomes without redispatch; transactional reservation release only on `SETTLEMENT_PENDING -> SETTLED`; canonical-byte mandate approval verification; signed root-to-leaf delegation checks with ancestor revocation and scope intersection; configurable observation freshness, source quorum, conflict and clock-skew checks; binding execution receipts to the authorized intent, key, beneficiary, asset and amount; fixture conformance coverage for provider idempotency and partial outcomes; and a versioned ledger reader contract with rule-snapshotted reconciliation and independently recomputed evidence.

Implemented: gateway reservations atomically check institutional exposure headroom against other held reservations sharing the intent's economic unit. This prevents locally concurrent requests from exceeding the configured limit when both read the same exposure snapshot. The source snapshot must exclude these held reservations; the mechanism remains single-database and does not establish multi-region or cross-institution consistency.

Implemented: trusted operational snapshots can impose a conditional policy gate. Separate scoped API routes create and review maker-checker requests bound to the intent digest, conditional decision, condition code, and expiry. Self-review is rejected; execution re-evaluates the condition and consumes approval atomically with reservation. Approval changes have a separate SHA-256 history chain included in API checkpoints, backup verification, and restore checks. Principal IDs are not verified human identities, and the local SQLite store remains a reference boundary.

Implemented: authenticated FastAPI reference boundary with per-token scopes, fail-closed deployment configuration, durable local evaluations/observations, fixture-default execution with opt-in HTTP provider dispatch, inspection, reconciliation and synthetic evidence routes. Provider dispatch supports distinct endpoint credentials per provisioned tenant and includes the bound tenant ID in each provider request; legacy shared endpoint settings remain single-tenant only. See `docs/implementation/API.md`; production identity, tenant isolation and provider-specific live adapters remain deployment work.

Implemented: operator-supplied cryptographic inventory and migration records with freshness, dependency-reference and cycle, evidence, and overdue-target checks; the API persists versioned snapshots with revision conflicts and application-level history attributed to local token IDs. Consequential state transitions use revision-bound, second-credential approval and stale approvals are invalidated when inventory changes. This does not scan systems or validate algorithm strength. See `examples/crypto-inventory.json` and `continuity assess-crypto-inventory`.

Implemented: revision-bound inventory ownership handoffs. The recorded current owner proposes a transfer; the proposed owner credential must accept or decline. Changes to inventory stale pending handoffs. This is attributed to configured token IDs, not verified identities.

Implemented: signed cryptographic inventory discovery report ingestion. Ed25519 signatures are checked against explicitly configured source keys; stale, untrusted, or modified reports are rejected, and accepted signed envelopes are retained with their inventory revision. An offline CLI independently checks a retrieved report's schema and signature. No discovery scanner or provider connector is included, and source signatures do not prove source truth. See `docs/implementation/API.md`. Next: institution-grade identity, deployment integration and externally operated scanner adapters.

Implemented: optional OIDC JWKS authentication using the RFC 9068 `at+jwt` access-token profile. The API pins issuer, audience and RS256, requires the profile's `iat`, `jti` and `client_id` claims plus a configured tenant claim, and rejects ID tokens and generic JWTs. Static tokens remain for local development only. Added injectable operational snapshot and execution adapter interfaces. A host can source mandates, exposure, liquidity and observations from institution-controlled systems and provide its idempotent execution adapter; tests verify the trusted snapshot overrides client values and is rechecked before dispatch. No institutional connector is included; the API still defaults to caller assertions and fixture execution. Production identity lifecycle, tenant isolation and API deployment remain open; the Vercel site remains a static synthetic workspace.

Implemented: lifecycle events now carry a database-sequence-bound SHA-256 chain. Existing SQLite logs are migrated on first open; later opens reject invalid chains. `continuity verify-lifecycle-log` recomputes the chain and can compare it with an independently stored head hash, which detects tail truncation. This is tamper-evident integrity checking, not tamper-proof storage; a privileged actor can rewrite the database and hashes unless the head is anchored outside it.

Implemented: durable maker-checker API recovery for unknown execution and settlement. Request and review scopes are separate, self-approval is rejected, requests are bound to the expected lifecycle state, and a second principal's approval, the hash-chained lifecycle event, and reservation release commit atomically. The Ed25519 verifier checks signed source statements against trusted key IDs, request binding, freshness, reference coverage, and a per-reference distinct-source quorum; approvals fail closed without this verifier. Signed statements are retained for offline verification. The standard API host can now configure a bounded tenant-bound HTTPS reader and tenant-scoped distinct source keys. Explicitly scoped break-glass routes remain available. The embedding institution must administer trusted source keys and operate the reader's authenticated source service and real-person identity binding.

Implemented: ordered provider failover is allowed only after an adapter explicitly proves that its request was not accepted. Ambiguous outcomes such as timeouts stop failover and remain `EXECUTION_UNKNOWN`; see `docs/implementation/EXECUTION_GATEWAY.md`.

Implemented: `HttpJsonOperationalSnapshotProvider` fetches bounded, tenant/principal/intent-bound snapshots over HTTPS, validates the returned contract, and requires the mandate key to match a host-configured Ed25519 pin. This is a transport integration; institution-owned source authentication, source consistency, and deployment operations remain the host's responsibility.

Implemented: OIDC tenant claims must belong to an explicit provisioned-tenant registry before API storage is opened or allocated. Static-token tenant access continues to derive from configured credentials. This is an application-level tenant partition; storage ACLs and hardened infrastructure isolation remain deployment work.

Implemented: cryptographic discovery trust keys are scoped to a provisioned tenant. Global source-key maps are accepted only for single-tenant deployments; a key configured for one tenant cannot authorize another tenant's discovery report ingestion.

Implemented: authenticated API reconciliation can use `HttpJsonInstitutionalLedgerReader`, the tenant's stored execution receipt, and observations from the institution-owned operational snapshot provider. The route rejects caller-submitted execution/ledger facts in this mode, binds the submitted intent to the stored execution digest, and binds ledger responses to tenant, principal and intent. The environment-based host and local container can configure these readers with paired service endpoint/token settings. They can also opt into the existing idempotent HTTP execution adapter, which requires a trusted snapshot source and preserves unknown outcomes without redispatch. These generic transports still require institution-operated provider services and deployment controls.

Implemented: every API reconciliation appends its complete input snapshot, source mode, actor label and result to the tenant's SQLite reconciliation history. Latest and historical records can be retrieved through scoped API routes. The history has its own hash chain and offline verifier; external head anchoring remains a deployment responsibility.

Implemented: the Vercel workspace can connect to an institution-operated API for readiness checks and intent evaluation. It supports OIDC authorization code with PKCE, validates ID-token signature and claims, and keeps API access tokens in page memory. The API supports an exact-origin CORS allowlist; the browser client exposes no execution route. It does not host the API or refresh tokens.

Implemented: the API has an opt-in `integrated` deployment profile. It fails readiness unless OIDC, an explicit tenant registry and OIDC client-ID allowlist, trusted operational snapshots, a source-backed ledger, provider execution, and signed recovery evidence with tenant-scoped trust keys are configured. The default `reference` profile continues to support synthetic local fixtures. The integrated profile is a configuration guard, not a production certification or hardened storage boundary.

Implemented: `continuity backup-state` creates a consistent SQLite snapshot, verifies database integrity and all three evidence hash chains, and reports the backup digest and chain heads. Tenant database path resolution is shared with the API. Managed replication and externally managed backup retention remain future work.

Implemented: `continuity verify-state` checks a backup or restored SQLite file read-only, recomputes lifecycle, reconciliation and policy approval chains, and optionally compares their heads with independently anchored hashes. It does not migrate the file or execute restore/promotion steps.

Implemented: authenticated `GET /v1/audit/checkpoint` returns a consistent, verified lifecycle, reconciliation and policy approval chain checkpoint for the caller's tenant. It requires the dedicated `audit:anchor` scope and exposes only the sequences and hashes needed by an institution-operated external anchoring job. It does not store the anchor or provide an external anchor service.

Implemented: `continuity anchor-checkpoint` polls that endpoint and appends changed heads to a separate SQLite archive with per-tenant hash chaining, idempotent duplicate handling, regression checks, and an offline verifier. The institution still supplies and protects independently controlled archive storage and schedules the job.

Implemented: institution tenant onboarding guidance now walks through OIDC and scope provisioning, required source adapters, Vercel SPA connection, audit-job setup, and operational verification. A sanitized integrated environment template is validated in CI with Compose; its secret placeholders must be replaced from institution-managed configuration.

Implemented: institution-owned Vercel deployments can prefill the Live API workspace using public `VITE_CONTINUITY_*` API and OIDC settings. The browser exposes no secret configuration path, and the shared public deployment remains unconfigured for any institution. See `web/.env.example` and `docs/implementation/TENANT_ONBOARDING.md`.

Implemented: `/metrics` exports process-local Prometheus request counters, status codes, route-template latency histograms and in-flight requests behind the dedicated `operations:read` scope. Labels exclude tenant, principal, intent and request data; an external monitoring system must persist and aggregate samples across workers and restarts.

Implemented: request bodies remain size-bounded, and a configurable per-process concurrency gate now rejects excess work with `503` and `Retry-After` rather than building an unbounded in-process queue. Liveness/readiness probes bypass the gate; ingress rate limiting and cross-worker capacity management remain deployment controls.

Implemented: `continuity restore-state` checks all supplied externally anchored chain heads and copies a backup into a new SQLite path with the online backup API. It refuses to overwrite a file and leaves activation/cutover under operator control. Managed replication and full recovery orchestration remain future work.

## Next implementation priorities

- Replace local token identity and tenant database partitioning with institution-operated identity, authorization, and hardened tenant isolation.
- Add institution-controlled snapshot and ledger readers plus provider-specific execution and observation adapters; preserve explicit idempotency and unknown-outcome handling.
- Supply institution-operated recovery evidence verifier and source readers with authenticated provenance and identity lifecycle controls.
- Add deployment operations for the API, managed key lifecycle, externally anchored audit heads, restore drills, replication, monitoring, and recovery.
- Add tenant onboarding and institution-specific deployment guidance for the Vercel client and API.

## Out of scope for the first release

Live custody, chain, payment or Canton integrations; production key custody; distributed consensus; cross-institution settlement; regulatory certification; and customer-specific policy packs.
