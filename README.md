# Continuity Control Plane

Continuity is a small, vendor-neutral reference implementation for checking that an operation authorized by an institution is the operation later executed, observed, reconciled and evidenced across separate systems.

An identity provider, signer, payment rail, custody platform, ledger or blockchain can each report local success. That local response alone does not establish that the institutional intent was authorized, completed as intended, or reconciled with the institution's books.

The core invariant is explicit:

```text
AUTHORISED_INTENT → OBSERVED_EXECUTION → VERIFIED_CONSEQUENCE
```

Each stage has its own data and decision. Network finality is not institutional settlement. A hash or signature protects evidence integrity; it does not prove the truth of the source observation.

## Current implementation

This v0.3.0 reference is executable, deterministic and uses synthetic fixtures. It implements:

- Strict Pydantic contracts for intents, mandates, decisions, execution receipts, observations, reconciliation and evidence.
- Ed25519 signatures for mandate snapshots and evidence bundles.
- Canonical-byte mandate approval verification and root-to-leaf delegated authority intersection, including ancestor signatures and revocation.
- Configurable observation age, independent-source quorum, conflicting-status detection and clock-skew rejection in the fixture gateway.
- Deterministic authority and policy checks, including revocation, time windows, resource/action separation, transaction limits, aggregate limits, staleness and a modeled cryptographic downgrade.
- A local SQLite reservation ledger with atomic balance and institution-wide exposure checks per economic unit, plus an idempotency key.
- Conditional policy decisions with separate request/review scopes, maker-checker enforcement, decision and intent binding, expiry, and one-time approval consumption at reservation.
- A durable SQLite lifecycle event log with serialized transitions, provenance, replay-safe event IDs, a SHA-256 chain, and an offline verifier.
- An online SQLite backup command that verifies the database and lifecycle, reconciliation, and policy approval evidence chains before returning a snapshot digest.
- A tenant-scoped audit checkpoint API and CLI archiver for independently retaining all three verified evidence chain heads.
- Scope-protected Prometheus request metrics with bounded route labels, status counters, latency histograms and in-flight request counts.
- Per-process concurrency backpressure with configurable capacity, fast overload responses and health probes that remain available under saturation.
- A fixture execution gateway that rechecks signed authority before dispatch and preserves uncertain outcomes.
- Adapter conformance behavior for stable idempotent replay, key reuse conflict and partial or mismatched receipts retained as unresolved evidence.
- Durable execution decisions and receipts for safe replay and lifecycle recovery.
- A fixture execution receipt, explicit reconciliation and a standalone evidence verifier.
- Reconciliation distinguishes `MATCHED`, `PARTIALLY_MATCHED`, `MISMATCHED`, `PENDING` and `INSUFFICIENT_EVIDENCE`; partial amounts are cross-checked and never count as institutional settlement.
- A versioned institutional ledger reader contract and configurable reconciliation rules whose full snapshots are included in signed evidence and independently re-evaluated.
- A scope-checked FastAPI reference service with credential-bound tenant stores for evaluation, execution, observations, state inspection, source-backed reconciliation and governed recovery. Its environment host supports tenant-bound HTTPS snapshot, ledger and signed evidence readers; provider execution is opt-in and uses tenant-specific endpoint credentials for multi-tenant deployments.
- A durable maker-checker recovery workflow for unknown execution and settlement. A different authenticated principal reviews each request, and approval requires fresh Ed25519-signed source statements from a configured or injected evidence reader, bound to the intent, outcome and references with a configurable per-reference source quorum. The hash-chained lifecycle event preserves those signed statements plus the request, actors, review reason and verification result; transition and reservation release commit atomically. The stored attestations can be rechecked offline. One-operator recovery is available only through explicitly scoped break-glass routes. Institutions must administer trusted source keys and authenticate their evidence readers.
- An OIDC JWT access-token verification option using issuer-pinned JWKS, audience and expiry checks, scope enforcement, provisioned tenants and an optional approved client-ID allowlist (required in the integrated deployment profile).
- A versioned cryptographic inventory with revision-bound migration approvals and ownership handoffs, plus Ed25519-verified discovery report ingestion against configured source keys.
- Eight machine-readable scenarios and five example profiles.
- A shared-engine profile evaluator for bank, custodian, token issuer, infrastructure provider and autonomous-agent configurations. It exercises profile resource, action, asset, counterparty and exposure limits without dispatching an operation.
- JSON Schemas for the external contract subset, CI, adversarial tests and property-based tests.

The fixture gateway stores its claims, expiring pre-dispatch reservations, lifecycle events and execution records in one local SQLite database; reservation transitions and terminal result writes are atomic within that database. A reservation checks available balance and institution-wide exposure atomically against other held reservations with the same economic unit, preventing concurrent agents from using the same stale exposure snapshot to exceed its limit. The trusted snapshot must report current exposure excluding those held reservations; the institution must supply exposure in the intent's economic unit. A claim with no lifecycle events can be reclaimed after two minutes, and a generation check fences the prior worker out. Claims with events require review. A reservation expires after five minutes by default only while its operation remains `RESERVED`; once submitted, it stays held until settlement policy releases it. Lifecycle, reconciliation, and policy approval records have SHA-256 chains that detect edits and broken links; anchor exported head hashes outside the database to detect truncation. The stores remain single-database, tamper-evident rather than tamper-proof, and unreplicated. Use a file-backed `LifecycleStore` for restart persistence; the default in-memory store is for tests and local demonstrations. The fixture adapter is not connected to an external system. The included fixed scenario signing key is public test material and is never suitable for real assets.

## Web workspace

The Vercel-hosted React workspace provides an interactive view of the same synthetic scenario artifacts, lifecycle evidence, reference controls and downloadable evidence bundles. Its **Live API** page can check readiness and submit an intent for evaluation against an institution-operated API configured with `CONTINUITY_CORS_ORIGINS`. It does not expose execution or other financial write actions. API origin and OIDC connection settings are remembered in the current browser tab's session storage, while changes to identity settings clear the current access token. Institution deployments can prefill the form with public Vite build settings; see [`web/.env.example`](web/.env.example) and the [API deployment guide](docs/implementation/API.md). Sign-in uses the institution's OIDC provider with authorization code and PKCE, validates the returned ID token's RS256 signature, issuer, audience, nonce and time claims, then keeps the API access token in page memory only. A manual scoped token is available as a fallback; neither path persists access tokens or refresh tokens. The public site has no hosted production API or live provider adapters. The static files in `web/public/scenarios/` mirror `artifacts/` so the Vercel project can build from `web/` alone.

An authenticated FastAPI reference host is also available as a local Docker
Compose service. It binds to loopback, persists SQLite data in a named volume,
and defaults to the fixture execution adapter. See
[`docs/implementation/CONTAINER.md`](docs/implementation/CONTAINER.md) for
setup and the deployment boundary; it is not a production asset-execution API.
Institutions can follow the [tenant onboarding guide](docs/implementation/TENANT_ONBOARDING.md)
and start from the sanitized [integrated environment template](examples/deployments/integrated.env.example).

Run it locally with Node.js 20 or newer:

```bash
cd web
npm ci
npm run check:fixtures
npm run dev
npm test
npm run build
```

### Evaluate a customer profile

The sample intent is bounded by the autonomous-agent profile. Profile evaluation
uses the same mandate and policy checks as the core engine and never executes an
operation. Without a fresh observation it returns `ABSTAIN`; the explicit flag
below supplies synthetic evidence for this demo only:

```bash
continuity validate-profile examples/profiles/autonomous-agent-provider.json
continuity evaluate-profile \
  examples/profiles/autonomous-agent-provider.json examples/intent.json \
  --fixture-observation-fresh
continuity evaluate-profile \
  examples/profiles/autonomous-agent-provider.json examples/intent.json \
  --fixture-observation-fresh --current-exposure 995
```

The first evaluation returns `GO`; the second returns `NO_GO` because the
aggregate exposure would exceed the profile limit. Non-`GO` evaluations exit
with status 1. Profile evaluations are synthetic policy demonstrations, not
signed authority, trusted production observations, or dispatch permission.

After changing scenario generation, regenerate root artifacts and refresh the web copies before committing:

```bash
continuity run-all --output-dir artifacts
cd web
npm run sync:fixtures
```

## Lifecycle

```mermaid
flowchart LR
  I[Intent] --> A[Authority]
  A --> D[Economic and policy decision]
  D --> R[Reservation]
  R --> X[Execution adapter]
  X --> O[Independent observations]
  O --> C[Cross-system reconciliation]
  C --> E[Signed evidence bundle]
  E --> V[Standalone verification]
```

`GO`, `CONDITIONAL`, `NO_GO` and `ABSTAIN` are distinct decision outcomes. Unavailable or stale critical information produces `ABSTAIN`; explicit policy violations produce `NO_GO`.

## Quick start

Requires Python 3.11 or newer.

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
continuity list-scenarios
continuity run-scenario settlement-divergence
continuity run-scenario partial-settlement
continuity run-all --output-dir artifacts
continuity verify-evidence artifacts/institutional-asset-transfer.json
continuity verify-policy-approval-log --database continuity.sqlite3
continuity backup-state --database continuity.sqlite3 --output backups/continuity.sqlite3
continuity verify-state --database backups/continuity.sqlite3
continuity assess-crypto-inventory examples/crypto-inventory.json
continuity verify-crypto-discovery signed-report.json --public-key-hex TRUSTED_PUBLIC_KEY_HEX
continuity inspect-state <intent-id> --database continuity.sqlite3
pytest
ruff check .
pip-audit
```

To run the bounded synthetic API integration host, use the
[local API example](docs/implementation/API.md#runnable-local-host). It wires
authenticated identity to a server-side signed mandate and snapshot, then
dispatches only to the fixture adapter. It does not connect to a financial
provider or move assets.

For an execution left at `EXECUTION_UNKNOWN`, verify the outcome from an
independent source before preparing a `StateEvent` JSON file and running
`continuity resolve-unknown event.json --idempotency-key <key> --database continuity.sqlite3`.
To release a held reservation after confirmed institutional settlement, first
record `SETTLEMENT_PENDING`, then submit a `SETTLEMENT_PENDING -> SETTLED` event
with `continuity settle settlement-event.json --idempotency-key <key> --database continuity.sqlite3`.
These local commands record the operator's source assertion; they do not
authenticate the source or connect to a provider.

Example: `settlement-divergence` reports pre-execution `decision: GO`, but final `assurance_outcome: ABSTAIN`, `network_finality: true`, `reconciliation_status: MISMATCHED` and `institutional_settlement: false`. Every `run-all` JSON document includes the complete signed bundle and can be verified without rerunning the scenario.

## Local API

The repository includes an authenticated, scope-checked FastAPI reference API.
The default reference profile uses fixture execution. An opt-in integrated
profile requires OIDC, institution-owned snapshot and ledger sources, and
provider execution before it reports ready. Configure it using [API setup and
boundaries](docs/implementation/API.md). The API stores state in SQLite and is
not deployed by the static Vercel workspace.

## Scenarios

| Scenario | Expected behavior |
| --- | --- |
| `institutional-asset-transfer` | Authorized fixture transfer, finality observation and matched institutional outcome |
| `agentic-payment` | Shows a permitted action and rejects an aggregate institutional limit breach; includes counterparty, revocation and delegation escalation checks |
| `settlement-divergence` | Network finality is retained while a different institutional beneficiary produces mismatch |
| `partial-settlement` | Partial adapter receipt and matching ledger amount remain `PARTIALLY_MATCHED`; evidence does not claim settlement |
| `beneficiary-substitution` | Execution receipt beneficiary differs from the authorized intent |
| `pqc-downgrade` | Classical fallback violates a policy requiring modeled hybrid capability |
| `infrastructure-failure` | Stale degraded observation leaves execution unresolved and abstains |
| `resource-action-authority` | Wallet access does not confer transfer authority |

## Integrating an adapter

An adapter should accept an immutable, validated intent and idempotency key, return a typed receipt, preserve unknown outcomes, and report its own finality semantics. A separate observation source should report external state with source identity, timestamp, freshness and provenance. Map external data into the versioned contracts in `schemas/`; do not make the fixture adapter appear to be a vendor integration.

The optional `continuity.adapters.HttpJsonExecutionAdapter` is a generic HTTPS JSON transport for embedding hosts. It sends one `POST` containing the validated intent and idempotency key, with the same key in the `Idempotency-Key` header, and validates the response as an `ExecutionReceipt`. Adapters must normalize provider outcomes to `SUBMITTED`, `PENDING`, `PARTIAL`, `UNKNOWN`, `CONFIRMED`, `FAILED` or `REJECTED`; only `CONFIRMED` and `FAILED` are terminal execution records. The HTTP adapter maps unrecognized string statuses to `UNKNOWN` and retains the source value in `provider_status`, so a provider status such as `SETTLED` cannot imply institutional settlement. Use the transport only with a provider endpoint that guarantees idempotent handling for that key and rejects reuse with changed intent data. The adapter does not retry or follow redirects; HTTP errors, timeouts and invalid responses remain unresolved and the gateway records `EXECUTION_UNKNOWN`. Plain HTTP is limited to loopback development. This is a transport contract, not a vendor integration or a production-ready provider connection.

```python
from continuity.adapters import HttpJsonExecutionAdapter
from continuity.api import create_app

app = create_app(execution_adapter=HttpJsonExecutionAdapter(
    "https://provider.example/execute",
    bearer_token="load-this-from-your-secret-manager",
))
```

The endpoint and token above are placeholders; configure them from trusted server-side settings, never from a browser or public environment variable.

For multiple execution providers, `SafeFailoverExecutionAdapter` advances only
when an adapter raises `ExecutionNotAccepted`, which must mean provider evidence
proves no execution was created. Timeouts, lost responses, malformed receipts,
and other ambiguous failures stop at the first provider and remain
`EXECUTION_UNKNOWN`; Continuity never sends those requests to a second provider.
Provider-specific adapters must implement this proof carefully. A generic HTTP
failure is not proof of non-acceptance.

Embedding hosts can use `HttpJsonOperationalSnapshotProvider` to fetch a
tenant-bound snapshot from an operator-owned HTTPS service. It checks the
principal, tenant and intent digest echoed by the service and pins the mandate
verification key from host configuration. See the [API integration guide](docs/implementation/API.md)
for the endpoint contract and setup example.

Authenticated hosts can also inject `HttpJsonInstitutionalLedgerReader` into
the reconciliation route. In that mode, execution receipts come from the
tenant's stored execution record and ledger entries come from the configured
institutional source; observations come from the configured operational
snapshot provider. Caller-supplied reconciliation facts are rejected.
Every API reconciliation attempt persists its full input snapshot, result, source
mode and actor label; the `reconcile` scope can retrieve the latest record and
history by intent ID. See the [API guide](docs/implementation/API.md) for the
storage boundary and endpoints.

This repository does not provide production identity lifecycle management, provider-specific integration validation, a distributed reservation service, tamper-proof event storage, managed human identity, or institution-specific policy packs. The API supports local static bearer tokens or configured JWT access-token verification and credential-bound SQLite tenant files. The default reference mode accepts caller-supplied economic snapshots and uses a fixture adapter; the environment host can opt into generic HTTPS authority, ledger, recovery evidence and tenant-routed execution transports. Tenant files are an application partition, not a hardened boundary; do not expose the API as a production financial service.

When observations are supplied to the gateway, their timestamps are checked against a one-minute default age threshold and a 30-second future-clock tolerance. Operators can require multiple distinct source identifiers; conflicting fresh statuses for the same subject produce `ABSTAIN`. Without supplied observations, the compatibility boolean remains caller-provided and defaults to stale. Source identity and truth still require verification by the production integration.

The lifecycle log's ordering, duplicate-event, and transition semantics are documented in [Lifecycle event store](docs/implementation/LIFECYCLE_STORE.md).
The fixture gateway sequence and its persistence boundaries are documented in [Execution gateway](docs/implementation/EXECUTION_GATEWAY.md).
The ledger adapter boundary and reconciliation semantics are documented in [Ledger reconciliation](docs/implementation/RECONCILIATION.md).
API endpoints, token scopes and development security boundaries are documented in [Authenticated reference API](docs/implementation/API.md).
The [cryptographic inventory example](examples/crypto-inventory.json) is checked for metadata completeness only; it does not inspect deployed cryptography or determine algorithm safety.

## Independently verifying evidence

The CLI verifier checks schema, deterministic bundle digest, binding to the exact intent, Ed25519 signature, and the intent identifiers in the decision and receipt:

```bash
continuity verify-evidence artifacts/settlement-divergence.json
```

Verification means the serialized bundle has not changed since signing and its internal identifiers agree. It does not validate whether a source told the truth, whether the public key is institutionally trusted, whether signatures were created under an approved key ceremony, or whether an adapter's observation is independent in production.

## Research lineage

The design was informed by the public source projects documented in [the repository audit](docs/research/EXISTING_REPOSITORY_AUDIT.md), including agent authority and warrants, payment economics, settlement state, cross-system assurance, scoped evidence and cryptographic trust continuity. No upstream source files are copied into this repository. Specialist projects remain independent; implementation status and license observations are recorded in the audit.

## Further reading

- [Specification](SPECIFICATION.md)
- [Threat model](THREAT_MODEL.md)
- [Industry problem map](docs/research/INDUSTRY_PROBLEM_MAP.md)
- [Roadmap](ROADMAP.md)
- [Security policy](SECURITY.md)
- [Contribution guide](CONTRIBUTING.md)
- [Scenario definitions](docs/scenarios/)

## License

Original code and documentation in this repository are released under Apache-2.0. External projects are cited and linked; their code, data, logos and licenses are not relicensed here.
