# Authenticated reference API

The FastAPI app exposes the local engine for integration work. Run it on a
trusted development machine after configuring bearer credentials and the
trusted mandate signer key:

```powershell
$env:CONTINUITY_API_TOKENS = '{"local-operator":{"token":"REPLACE_WITH_A_RANDOM_TOKEN_OF_AT_LEAST_32_CHARACTERS","tenant_id":"continuity-demo","scopes":["evaluate","execute","observe","inspect","execution:resolve:request","settlement:record:request","recovery:read","reconcile","evidence:read","evidence:verify","crypto:assess","crypto:read","crypto:write","crypto:discover"]},"local-recovery-reviewer":{"token":"USE_A_DIFFERENT_RANDOM_TOKEN_OF_AT_LEAST_32_CHARACTERS","tenant_id":"continuity-demo","scopes":["recovery:read","recovery:review"]},"local-approver":{"token":"USE_ANOTHER_RANDOM_TOKEN_OF_AT_LEAST_32_CHARACTERS","tenant_id":"continuity-demo","scopes":["crypto:read","crypto:approve"]}}'
$env:CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY = "REPLACE_WITH_32_BYTE_ED25519_PUBLIC_KEY_HEX"
$env:CONTINUITY_CRYPTO_DISCOVERY_KEYS = '{"scanner-prod":"REPLACE_WITH_32_BYTE_ED25519_PUBLIC_KEY_HEX"}'
$env:CONTINUITY_API_DATABASE = "continuity-api.sqlite3"
uvicorn continuity.api:app --host 127.0.0.1 --port 8000
```

Generate a random development token with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
The configured private signing key must remain with the approval signer; only
the public key is configured on the API. The app has no default credential: if
environment settings are missing or invalid, operational requests return
`503`. Health and readiness probes are unauthenticated; operational routes
require bearer authorization.

`CONTINUITY_DEPLOYMENT_PROFILE` defaults to `reference`. The opt-in
`integrated` profile fails readiness unless OIDC is configured without static
tokens, the provisioned tenant registry and allowed client-ID list are explicit,
trusted snapshot and institutional ledger sources are configured, execution
is mapped through a provider adapter, and signed recovery evidence is enabled
with tenant-scoped trusted source keys. This prevents a deployment from presenting
caller-supplied facts or fixture execution as an institution-connected setup. It does not
upgrade SQLite to a distributed database, harden the host, certify adapters,
or make the deployment production-ready; those controls remain the
institution operator's responsibility.

`GET /health` is a liveness probe and reports only that the process is serving.
`GET /ready` resolves the configured API service and returns `503` if auth,
trusted signing key, or local SQLite setup is unavailable. On success it reports
the deployment profile, whether decision inputs come from the caller or an
injected provider, and whether execution uses the fixture or an injected
adapter. Readiness does not certify production safety or external provider
health.

## OIDC JWT access-token authentication

For an identity-provider deployment, configure JWT access-token verification
instead of static tokens:

```powershell
Remove-Item Env:CONTINUITY_API_TOKENS -ErrorAction SilentlyContinue
$env:CONTINUITY_OIDC_ISSUER = "https://identity.example.org/tenant/v2.0"
$env:CONTINUITY_OIDC_AUDIENCE = "continuity-api"
$env:CONTINUITY_OIDC_JWKS_URI = "https://identity.example.org/tenant/discovery/v2.0/keys"
$env:CONTINUITY_OIDC_TENANT_CLAIM = "tenant_id"
$env:CONTINUITY_OIDC_ALLOWED_TENANTS = "institution-a,institution-b"
$env:CONTINUITY_OIDC_ALLOWED_CLIENT_IDS = "continuity-operator-console,continuity-service-client"
```

The issuer and JWKS URL must use HTTPS. Continuity verifies signatures using
the provider's JWKS and accepts the RFC 9068 `at+jwt` type with `RS256` only.
It requires `iss`, `aud`, `exp`, `iat`, `sub`, `client_id`, and `jti`; the
configured tenant claim must be a nonempty string up to 128 characters.
Permissions must be in a space-delimited `scope` claim or
a string-array `scp` claim. The `sub` identifies the local actor and the tenant
claim selects that tenant's SQLite partition. Invalid tokens return `401`,
missing scopes return `403`, and an unavailable JWKS endpoint returns `503`.
The deployment must also provision an explicit comma-separated
`CONTINUITY_OIDC_ALLOWED_TENANTS` registry. A valid token for an unprovisioned
tenant receives `403` before a tenant store is created. This prevents arbitrary
signed tenant claims from allocating storage. With static tokens, the allowed
tenant set is derived from the configured credentials.
Optionally set `CONTINUITY_OIDC_ALLOWED_CLIENT_IDS` to a comma-separated list
of approved OIDC `client_id` claims. When set, valid tokens from other client
applications are rejected with `401`, even if their issuer, audience and
scopes match. Client IDs are identifiers, not secrets. The integrated profile
requires this allowlist to be explicit.
JWKS responses are cached for five minutes. Configure the identity provider to
issue access tokens for this API audience and map its tenant and scope claims
explicitly. Static-token and OIDC settings cannot be enabled together.
The identity provider must issue tokens conforming to the
[RFC 9068 JWT access-token profile](https://www.rfc-editor.org/rfc/rfc9068.html);
ID tokens and generic signed JWTs are rejected.

This verifies signed access tokens and enforces issuer, audience, expiry,
scope, and tenant claims. Tenant database files remain a local application
partition, and this is not a hardened multi-tenant production boundary. See the
[PyJWT API reference](https://pyjwt.readthedocs.io/en/stable/api.html) for the
JWKS client and JWT validation behavior.

## Browser client access

The Vercel workspace can connect to an institution-operated API for readiness
and intent evaluation. Configure `CONTINUITY_CORS_ORIGINS` as a comma-separated
list of exact HTTPS origins, for example
`https://continuity-control-plane.vercel.app`. Plain HTTP is accepted only for
localhost development. Do not use `*`; the API allows only `GET`, `POST`, and
the corresponding preflight, with `Authorization` and `Content-Type` headers.
Cookie credentials are disabled. The workspace checks `/ready` and calls
`POST /v1/intents/evaluate`; it does not expose the execution endpoint.

To prefill the workspace for an institution's Vercel deployment, set the
optional public build variables shown in [`web/.env.example`](../../web/.env.example):
`VITE_CONTINUITY_API_URL`, `VITE_CONTINUITY_OIDC_ISSUER`,
`VITE_CONTINUITY_OIDC_CLIENT_ID`, `VITE_CONTINUITY_OIDC_RESOURCE`, and
`VITE_CONTINUITY_OIDC_SCOPES`. Vite embeds these values in browser JavaScript;
they are public configuration, not secrets. Never set API tokens, client
secrets, private keys, or other credentials as `VITE_*` values. Configure the
variables in the Vercel project's environment settings and redeploy to apply
them. Previously saved tab-session settings take precedence over new build
defaults until that tab's session storage is cleared. Vite validates configured
API origins, OIDC issuers, client-ID length, and the required `openid` and
`evaluate` scopes before building; insecure non-loopback HTTP endpoints fail
the build.

The Live API page uses the institution's OIDC discovery metadata and
authorization-code flow with PKCE S256. Register the exact callback displayed
in the page (the production site uses
`https://continuity-control-plane.vercel.app/oauth-callback.html`) as a public
SPA client redirect URI. Set the provider up to:

1. Allow authorization code with PKCE S256 for this public client; no client
   secret is used.
2. Allow this site's origin for discovery, token exchange, and JWKS requests.
3. Issue an RS256 signed ID token and an RFC 9068 `at+jwt` access token for the
   Continuity API, with the `evaluate` scope and tenant claim.

The optional `resource` field sends the RFC 8707 resource parameter. The API's
`CONTINUITY_OIDC_ISSUER`, audience, JWKS URI and tenant registry must match the
issued access token. The browser verifies the ID token signature, issuer, client
audience, nonce and time claims; the API performs its own access-token
verification on every request. The access token must contain the API's accepted
scope claim format (`scope` or `scp`).

API origin and OIDC connection settings are held in `sessionStorage` for the
current browser tab, so they survive reloads without carrying over to a new
session. Changing issuer, client, resource, or scope clears the in-memory access
token. PKCE verifier and state are held in `sessionStorage` only for the
authorization round trip. Access tokens stay in component memory, refresh tokens
are ignored, and refresh clears the access token. A scoped bearer token can also
be entered manually for local integration work. Do not use a confidential client
secret in the public workspace.

This enables browser access but does not create an API deployment. The API must
still be deployed and reachable by the user's browser, with its own identity,
snapshot, storage, and network controls.

On POSIX, the API creates SQLite database files with owner-only `0600` mode.
The supplied container also starts with `umask 077`, protecting transient SQLite
journals and other files created by the process. Hosts launching Uvicorn directly
must set an equivalent restrictive umask before startup. These filesystem
controls protect against other unprivileged local users; they do not isolate
tenants from the API process, its operating-system identity, or storage
administrators.

All operational routes require `Authorization: Bearer <token>`. Credentials
receive explicit scopes, checked on every route:

| Scope | Routes |
| --- | --- |
| `evaluate` | `POST /v1/intents/evaluate` |
| `execute` | `POST /v1/intents/execute` |
| `observe` | `POST /v1/observations` |
| `inspect` | `GET /v1/intents/{intent_id}/state`, `GET /v1/decisions/{intent_id}` |
| `execution:resolve:request` | `POST /v1/intents/{intent_id}/recovery-requests/execution` |
| `settlement:record:request` | `POST /v1/intents/{intent_id}/recovery-requests/settlement` |
| `recovery:read` | `GET /v1/recovery-requests/{request_id}` |
| `recovery:review` | `POST /v1/recovery-requests/{request_id}/review` |
| `approval:request` | `POST /v1/intents/{intent_id}/approvals` |
| `approval:read` | `GET /v1/approvals/{request_id}`, `GET /v1/approvals/{request_id}/history` |
| `approval:review` | `POST /v1/approvals/{request_id}/review` |
| `execution:resolve:breakglass` | `POST /v1/intents/{intent_id}/resolve-execution` |
| `settlement:record:breakglass` | `POST /v1/intents/{intent_id}/record-settlement` |
| `reconcile` | `POST /v1/reconciliations` |
| `evidence:read` | `GET /v1/scenarios`, `GET /v1/evidence/{bundle_id}` |
| `evidence:verify` | `POST /v1/evidence/verify` |
| `audit:anchor` | `GET /v1/audit/checkpoint` |
| `operations:read` | `GET /metrics` |
| `crypto:assess` | `POST /v1/crypto/inventory/assess` |
| `crypto:read` | `GET /v1/crypto/inventory`, `GET /v1/crypto/inventory/{asset_id}/history`, `GET /v1/crypto/inventory/{asset_id}/ownership-requests`, `GET /v1/crypto/inventory/{asset_id}/discovery-attestations` |
| `crypto:write` | `PUT /v1/crypto/inventory/{asset_id}`, `POST /v1/crypto/inventory/{asset_id}/migration-requests` |
| `crypto:approve` | `POST /v1/crypto/migration-requests/{request_id}/review` |
| `crypto:ownership` | `POST /v1/crypto/inventory/{asset_id}/ownership-requests` |
| `crypto:accept` | `POST /v1/crypto/ownership-requests/{request_id}/respond` |
| `crypto:discover` | `POST /v1/crypto/discovery-reports/ingest` |

Missing or invalid credentials return `401`; a credential without the route's
scope returns `403`; an idempotency or observation ID conflict returns `409`.
Each configured credential has a fixed `tenant_id` (default `default`). The API
selects a separate SQLite database for each tenant before routing any request;
clients cannot choose or override the tenant in a request. OpenAPI documentation
is available at `/docs` and `/openapi.json`.

`GET /v1/audit/checkpoint` requires the dedicated `audit:anchor` scope. It
returns the authenticated tenant, requesting principal, capture time, sequence
and current head hash for the lifecycle, reconciliation, and conditional policy
approval chains. All chains are verified against a consistent SQLite read
snapshot before a checkpoint is returned; integrity failure returns `503`. An
independent institutional job should retain each checkpoint outside the API
host and database, then supply those head hashes to `verify-state` during backup
checks and restore drills. The endpoint exposes no underlying records and does
not itself store or sign an external anchor.

## Conditional policy approvals

An institution-owned `operational_snapshot_provider` may set
`OperationalSnapshot.approval_requirement` to a stable condition code. When
all ordinary policy checks pass, evaluation returns `CONDITIONAL` with that
condition and the `INDEPENDENT_APPROVAL` human action. Caller request fields
cannot set or remove this requirement. The reference request-supplied snapshot
does not create conditional decisions.

After evaluation, a maker holding `approval:request` posts a request ID, the
conditional decision ID, and a reason to `/v1/intents/{intent_id}/approvals`.
A separate configured principal holding `approval:review` approves or rejects
it at `/v1/approvals/{request_id}/review`; review by the maker is rejected.
Approvals bind to the canonical intent digest, decision, condition, and decision
expiry. Evaluation changes stale open approvals. Execution re-evaluates policy
against the current trusted snapshot; only an approved matching condition is
accepted, and the approval is marked consumed in the same SQLite transaction
that creates the execution reservation. A request without an approved record
remains at `AWAITING_APPROVAL` and is not submitted to the adapter.

Approval requests and state changes are retained in a separate SHA-256 chain
inside the tenant database. `GET /v1/approvals/{request_id}/history` returns a
bounded page of approval states with sequence and hash links. The audit
checkpoint, backup and read-only state verifier include the chain. This detects record edits and broken links; an
external checkpoint is still required to detect tail truncation. Credential IDs
provide maker-checker separation only if the institution provisions them for
distinct people; they are not proof of human identity or an approval policy
engine. This workflow does not replace institutional governance or production
identity controls.

`GET /metrics` requires `operations:read` and emits Prometheus text-format
request counters, route-template latency histograms, status codes and the
current in-flight request count. It labels requests only by HTTP method, route
template and status; bearer tokens, tenant IDs, principal IDs, request bodies
and resource identifiers are not recorded. Metrics are process-local and reset
on restart, so scrape every API worker and use infrastructure monitoring for
durable aggregation and alerting.

Before evaluation or execution, the API binds each `intent_id` to the first
canonical intent payload received. Retrying the same payload is allowed; reuse
of that ID with changed content returns `409 INTENT_ID_REUSED_WITH_DIFFERENT_CONTENT`.
Use a new ID for a genuinely different operation. This binding is stored in the
tenant SQLite database and protects API retries from silently replacing the
decision associated with an ID.

`POST /v1/intents/evaluate` stores the latest decision for the intent.
`POST /v1/intents/execute` records lifecycle and receipt data in the configured
SQLite store. The environment-based factory uses the built-in fixture adapter;
an embedding host may inject an `ExecutionAdapter`. The API accepts
economic snapshot fields in the request and observations through
`POST /v1/observations`; those values are caller-supplied assertions in this
reference mode. An embedding service can inject an
`operational_snapshot_provider` into `create_app`; it receives the verified
`ApiIdentity` and validated `Intent`, and must return the mandate, signature,
trusted key and economic/observation inputs from institution-controlled
sources. When configured, this provider replaces every decision-state field in
the request body; `mandate` and `mandate_signature` may then be omitted. Without
the provider, those signed mandate fields are required. The provider is called
at both authorization checkpoints during execution, so the provider must apply
its own consistency and freshness rules.

The stock environment-based host can configure the HTTP snapshot reader with
`CONTINUITY_SNAPSHOT_ENDPOINT` and `CONTINUITY_SNAPSHOT_SERVICE_TOKEN`. The
existing `CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY` is also used as the pinned
response key. Configure `CONTINUITY_LEDGER_ENDPOINT` together with
`CONTINUITY_LEDGER_SERVICE_TOKEN` to enable source-backed reconciliation; both
ledger settings must be paired, and a snapshot source is required. The
containerized reference host passes these settings through from `.env`. These
Snapshot and ledger settings do not configure provider execution; recovery
evidence uses the separate settings below.

Provider execution is an explicit opt-in. For a single-tenant host, set
`CONTINUITY_EXECUTION_ENDPOINT` and `CONTINUITY_EXECUTION_SERVICE_TOKEN`
together, and configure the operational snapshot source as well. The host then
uses `HttpJsonExecutionAdapter` instead of `FixtureAdapter`. It sends the typed
intent and idempotency key in the request body and `Idempotency-Key` header.
The provider must return an `ExecutionReceipt`, honor identical replays with
the same receipt, and reject key reuse for changed intent data. Redirects and
automatic retries are disabled. A timeout, HTTP error, or malformed receipt is
recorded as `EXECUTION_UNKNOWN`; Continuity will not redispatch the request.
For a multi-tenant host, leave those shared settings empty and instead set
`CONTINUITY_EXECUTION_TENANTS` to a JSON object keyed by every provisioned tenant,
with an `endpoint` and `service_token` for each tenant. For example:

```json
{"institution-a":{"endpoint":"https://a.example/execute","service_token":"load-a-from-secret-manager"},"institution-b":{"endpoint":"https://b.example/execute","service_token":"load-b-from-secret-manager"}}
```

The API selects an adapter from the authenticated tenant identity. Each request
includes that `tenant_id`, and each adapter has its tenant's endpoint and bearer
credential. The mapping must cover the full provisioned tenant registry. The
provider service must still enforce tenant authorization. This generic adapter
is a transport contract, not a verified integration with any specific custody,
payment or network provider. Leave all execution settings unset to keep
fixture-only execution.

Recovery approvals can also be enabled in the stock host by setting
`CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT`,
`CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN`, and
`CONTINUITY_RECOVERY_EVIDENCE_KEYS` together. The key setting must be a JSON
object mapping tenant IDs to source-ID/public-key maps when multiple tenants
are provisioned. A flat source map is accepted only for a single-tenant host.
At least the configured quorum of distinct 32-byte Ed25519 public keys is
required for each configured tenant; the default quorum is two and can be
changed with `CONTINUITY_RECOVERY_EVIDENCE_MINIMUM_SOURCES`.

The reader POSTs `{"tenant_id":"...","evidence_refs":[...]}` to the fixed
HTTPS endpoint using its service bearer token. The source must return
`tenant_id`, the same ordered `evidence_refs`, and up to 64 signed statements.
The envelope binds the response batch; each statement is then independently
checked for its Ed25519 signature, intent/outcome/reference binding, freshness,
and per-reference source quorum. Source keys must be distinct within a tenant.
Incomplete settings, unprovisioned tenant keys, duplicate public keys, unsafe
endpoints, or malformed configuration keep `/ready` unavailable. The source
system must still authenticate its users, authorize tenant access, and verify
the provider/ledger records it attests to.

For an HTTP-backed source, `continuity.adapters.HttpJsonOperationalSnapshotProvider`
posts the authenticated principal, tenant, intent and canonical intent digest to
an operator-owned HTTPS endpoint. The response must echo those identity and
intent bindings and provide a typed snapshot. The adapter checks those bindings,
limits response size, disables redirects, rejects public plain HTTP, and pins
the mandate verification key supplied by server-side configuration. Keep its
bearer token and pinned key in the host's secret/configuration system. The source
service must enforce tenant authorization and return fresh, internally
consistent authority and economic state. This generic transport does not
authenticate the source's underlying systems or make external reads atomic.

```python
from continuity.adapters import HttpJsonOperationalSnapshotProvider

snapshot_provider = HttpJsonOperationalSnapshotProvider(
    endpoint="https://authority.internal/v1/continuity/snapshot",
    bearer_token=load_secret("CONTINUITY_SNAPSHOT_SERVICE_TOKEN"),
    trusted_mandate_public_key=bytes.fromhex(load_config("CONTINUITY_MANDATE_PUBLIC_KEY")),
)
app = create_app(
    credentials=credentials,
    trusted_public_key=snapshot_provider.trusted_mandate_public_key,
    operational_snapshot_provider=snapshot_provider,
    execution_adapter=execution_adapter,
)
```

The snapshot endpoint contract is an object with `tenant_id`, `principal_id`,
`intent_id`, `intent_digest`, and `snapshot`. The snapshot includes `mandate`,
`mandate_signature`, `trusted_public_key` (64 hex characters), and the economic
and observation fields documented by `OperationalSnapshot`. The returned key
must equal the configured pin. Timeouts and invalid responses fail closed at the
gateway before dispatch. For the HTTPS provider, a supplied `observation_fresh`
boolean is ignored: freshness is computed from the included timestamped,
source-attributed observation records and configured age, clock-skew and source
quorum limits. Both the intent resource and execution domain must have fresh,
source-backed records; omitting either subject causes an abstention. An empty
observation list cannot satisfy a fresh-evidence check.

For authenticated reconciliation, inject a tenant-aware
`HttpJsonInstitutionalLedgerReader.get_entry` as
`institutional_ledger_entry_provider`. When this provider is configured, the
reconciliation route rejects caller-supplied execution and ledger facts, loads
the execution receipt from the authenticated tenant's durable execution store,
checks the submitted intent against its recorded digest, and fetches the ledger
entry and independent observations from configured institution-owned providers
for the verified principal and tenant. The request must set both
`execution` and `ledger_entry` to `null`; the route returns `503` if the source
cannot be reached. Without a configured provider, the local reference route
continues to accept caller-supplied facts and is not suitable for assurance of
institutional outcomes.

```python
from continuity.adapters import HttpJsonInstitutionalLedgerReader

ledger_reader = HttpJsonInstitutionalLedgerReader(
    endpoint="https://ledger.internal/v1/continuity/entry",
    bearer_token=load_secret("CONTINUITY_LEDGER_SERVICE_TOKEN"),
)
app = create_app(
    credentials=credentials,
    trusted_public_key=trusted_mandate_public_key,
    institutional_ledger_entry_provider=ledger_reader.get_entry,
)
```

The ledger response envelope echoes `tenant_id`, `principal_id`, `intent_id`
and `intent_digest`, with an `entry` object or `null`. Its identity and intent
bindings are checked before reconciliation. HTTPS, a fixed server-side
endpoint, bounded response size and disabled redirects apply; the embedding
institution must still authenticate and authorize the underlying ledger source.

Every reconciliation response is also appended to the tenant's SQLite
`reconciliation_history` with its complete intent, execution receipt, ledger
entry, observations, rules snapshot, source mode and authenticated actor label.
Retrieve the latest record at `GET /v1/reconciliations/{intent_id}` or all
attempts at `GET /v1/reconciliations/{intent_id}/history`; both require the
`reconcile` scope. History supports `after_sequence` and `limit` query
parameters; the response includes a continuation cursor and `has_more` flag.
The append sequence records evaluation order and each row carries a SHA-256
link to the prior reconciliation record. Run
`continuity verify-reconciliation-log --database continuity-api.sqlite3` to
verify the chain; pass `--expected-head-hash` with a separately retained head
to detect tail truncation. This is a separate chain from lifecycle events and
does not prevent a privileged database administrator from rewriting the
history and recomputing its hashes. Keep the head anchor outside the tenant
database.

The standard recovery workflow separates request and review permissions.
Execution requests accept only `EXECUTED` or `FAILED`; settlement requests
propose `SETTLED`. Both require evidence references and the original idempotency
key. A different authenticated principal must approve with a reason. The
request is bound to the current lifecycle state; stale requests cannot apply.
Approval, event append, and any reservation release commit atomically. A
verified failure releases the reservation, a verified execution keeps it held,
and settlement releases it only at `SETTLEMENT_PENDING -> SETTLED`. Events
retain maker and reviewer attribution, review reason, evidence references, and
the verifier's result. Approval fails with `503` if no verifier is configured;
it fails with `409` if the result is negative, stale, or bound to different
references, intent, or outcome. Configure `recovery_evidence_verifier` when
creating the app. It receives the authenticated reviewer identity and pending
request and must authenticate and inspect authoritative source records. The API
checks result binding and freshness (60 seconds by default, configurable with
`recovery_evidence_max_age_seconds`, with 30 seconds of future clock skew by
default, configurable with `recovery_evidence_future_skew_seconds`) before
allowing the state change. This
callback boundary does not make a verifier implementation trustworthy by
itself. The institution must configure separate maker and reviewer identities
and validate its source adapters. The direct `*:breakglass` routes apply the
transition with one operator and should be granted only under a local emergency
policy. Neither workflow retries execution.

The `continuity.api:app` environment factory supports authentication, local
SQLite settings, optional source-backed snapshot, ledger and signed recovery
evidence readers, and explicit opt-in HTTP provider execution for a single
provisioned tenant. Provider execution otherwise remains fixture-only. Do not
replace the verifier with a request-body boolean or a self-reported source
status.

### Signed recovery evidence adapter

`continuity.adapters.SignedRecoveryEvidenceVerifier` provides the concrete
Ed25519 verification layer. Supply a `RecoveryEvidenceReader` that retrieves
signed `SignedRecoveryEvidenceStatement` records for the authenticated tenant
and requested references, plus an explicit map of trusted `source_id` values
to 32-byte Ed25519 public keys. Keys can be configured per tenant; do not share
a source key across tenant boundaries unless the institution explicitly trusts
that source across them. Each signed statement binds one evidence
reference to an intent, outcome, source, unique statement ID, and observation
time. The verifier rejects untrusted keys, invalid signatures, duplicate
statement IDs, mismatched intent/outcome/reference, stale or excessively future statements,
missing reference coverage, and a failure to meet the configured minimum
distinct-source quorum for every reference. The default quorum is two, maximum
observation age is 60 seconds, and future clock skew is 30 seconds.

The returned verification record retains the signed statements. Use
`verify_recovery_evidence_verification` with the stored request and trusted
public keys to recheck signatures, binding, freshness, and quorum offline. The
adapter authenticates signed bytes against the configured key map; the embedding
reader and key-administration process must establish that sources and keys are
institutionally trusted. Signatures do not prove that the source report is
truthful or that its signing system was uncompromised.

To independently check a retrieved lifecycle response, save the JSON object
returned by `GET /v1/intents/{intent_id}/state`, the request object returned by
`GET /v1/recovery-requests/{request_id}`, and a JSON object mapping trusted
source IDs to their public-key hex values. Then run:

```powershell
continuity verify-recovery-evidence lifecycle-state.json recovery-request.json `
  --trusted-source-keys trusted-source-public-keys.json
```

The command selects the most recent recovery verification in the lifecycle
response and checks source signatures, intent/outcome/reference binding,
freshness, and the default two-source-per-reference quorum using the local
clock. It accepts public keys only.

Example execution-recovery submission:

```json
{
  "request_id": "recovery-request-001",
  "event_id": "recovery-event-001",
  "kind": "EXECUTION_RESOLUTION",
  "outcome": "EXECUTED",
  "occurred_at": "2026-12-12T10:30:00Z",
  "evidence_refs": ["provider-query-001", "chain-observation-001"],
  "idempotency_key": "intent-idempotency-001"
}
```

The reviewer reads `GET /v1/recovery-requests/recovery-request-001`, verifies
the cited records in institution-approved source systems, and submits
`{"decision":"APPROVE","reason":"Provider and independent chain records agree."}`
to the review route. A rejection uses `decision: "REJECT"` and records the
reason without changing lifecycle state. Request IDs are idempotent; retrying
the same request returns the persisted request, while a changed payload or a
second pending request for the same intent and recovery kind conflicts.

The app refuses construction with a non-fixture `ExecutionAdapter` unless an
`operational_snapshot_provider` is also configured. This prevents an injected
provider adapter from being paired with caller-asserted balances, exposure,
mandates, or observations by mistake. The provider is still an embedding
boundary: its implementation must authenticate its data sources, enforce
tenant ownership, and apply consistency/freshness rules. This guard does not
make a custom adapter or snapshot provider production-ready by itself.

### Runnable local host

The runnable example at
`examples/reference_api_host.py` wires this provider to a signed synthetic
mandate, fixed local exposure and liquidity values, and an explicit
`FixtureAdapter`:

```powershell
python examples/reference_api_host.py
```

Copy the generated local bearer token from the console, then submit a bounded
synthetic operation. The only allowed target is `demo-counterparty` and the
only allowed asset, resource and action are `SYNTH`, `demo-wallet`, and
`transfer`. The fixture adapter does not contact a provider or move value.

```powershell
$token = "PASTE_LOCAL_DEMO_TOKEN"
$now = [DateTime]::UtcNow
$intent = @{
  intent_id = "demo-operation-001"
  intent_type = "asset_transfer"
  initiator = "demo-operator"
  beneficiary = "demo-counterparty"
  resource_id = "demo-wallet"
  action = "transfer"
  asset = "SYNTH"
  amount = "10"
  unit = "SYNTH"
  domain = "local-demo-network"
  created_at = $now.ToString("o")
  expires_at = $now.AddMinutes(5).ToString("o")
  correlation_id = "demo-correlation-001"
}
$body = @{
  intent = $intent
  idempotency_key = "demo-idempotency-001"
} | ConvertTo-Json -Depth 8
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/v1/intents/execute" `
  -Headers @{ Authorization = "Bearer $token" } `
  -ContentType "application/json" `
  -Body $body
```

The provider is an in-process integration boundary, not a bundled institutional
connector. A host can inject an `execution_adapter` into `create_app` as well.
It must implement `ExecutionAdapter.execute(intent, idempotency_key)` and return
a typed `ExecutionReceipt`; the gateway checks its intent, key, beneficiary,
asset and amount bindings, and never retries an unknown dispatch. The default
adapter remains `FixtureAdapter`. Neither injection point is configured by the
environment-based deployment factory, and no live institutional connector is
included.
Reconciliation accepts a typed ledger entry and uses stored observations for
the intent resource and domain. Evidence retrieval is limited to the checked-in
synthetic scenarios; the API does not persist arbitrary evidence bundles
created by reconciliation requests.

The crypto inventory endpoints persist versioned snapshots and expose their
application-level history. Updates require the current `expected_revision`;
exact retries are idempotent and stale revisions return `409`. Each write records
the configured API credential ID as its local actor. This is attribution to a
static token label, not verified human or service identity. The assessment route
uses persisted records when `records` is omitted or empty. It checks record
freshness, evidence references, migration target dates and dependency
references. It does not discover deployed cryptography, validate algorithm
strength, find actual deployed dependencies, or prove that a migration is active.
It flags cycles in the supplied dependency graph. SQLite history is not tamper-proof
against an administrator with direct database access.

Discovery ingestion accepts one signed `CryptoDiscoveryReport` at a time. The
report signature is Ed25519 over the UTF-8 canonical JSON representation of
the report object, using sorted keys, compact separators, and no ASCII escaping.
Configure trusted source public keys by source ID in
`CONTINUITY_CRYPTO_DISCOVERY_KEYS`, a JSON object mapping IDs to 32-byte public
key hex strings for a single-tenant deployment. In a multi-tenant deployment,
scope keys by provisioned tenant, for example
`{"institution-a":{"scanner-prod":"<32-byte-public-key-hex>"}}`; flat
global key maps are rejected when more than one tenant is provisioned. A
signature trusted for one tenant therefore cannot authorize an ingestion in
another tenant. Reports older than 24 hours or more than 30 seconds in the
future are rejected. A successful report writes a versioned inventory snapshot
and stores its signed envelope for retrieval at
`GET /v1/crypto/inventory/{asset_id}/discovery-attestations`. The source signature
proves the configured key signed the report bytes; it does not prove the scanner
was uncompromised or that its observations reflect deployment truth. The API
credential still controls who may submit reports, and writes are attributed to
that credential ID. No scanner or provider connector is included.

Inventory records must start at `DISCOVERED` and follow the documented migration
state transitions. Changes to `MIGRATED`, `ACCEPTED_RISK` or `RETIRED` require a
request bound to the current inventory revision. The request includes a client
chosen idempotent request ID, rationale and evidence references. A different
configured credential ID must approve or reject it; the approval is consumed
atomically when the corresponding record update is committed. Any intervening
record revision marks pending or approved requests stale. The write is protected
from self-approval by configured credential ID, not by verified person identity:
two tokens may still belong to one operator. This flow is a development control,
not a substitute for a production identity provider or an institutional maker
checker policy.

Reviewers use both `crypto:read` to inspect the asset request history and
`crypto:approve` to record the decision. Configure these as separate credential
IDs and tokens as shown above.

Static-token authentication is for local development. OIDC JWT verification
can restrict accepted client applications, but the API still does not provide
identity lifecycle management, token issuance or managed key rotation. There is
no rate limiting, production audit sink, network policy or provider-specific
adapter. The API applies a request-body size limit and a per-worker concurrent
request cap, but these are not a general abuse-control policy. Tenant files are local application partitions, not a
hardened security boundary between hostile workloads or administrators with
access to the process and database directory. The API is not a production
financial execution service. A production deployment must supply
institution-controlled authorization, managed secrets, transport security,
verified audit identity, hardened tenant isolation and approved operational
controls. Browser origins are denied unless explicitly configured with
`CONTINUITY_CORS_ORIGINS`.

The API rejects request bodies larger than 1 MiB by default before JSON parsing.
Embedding hosts can set `max_request_bytes` in `create_app` to a positive byte
limit appropriate for their deployment. It also limits simultaneous requests
per API worker to 100 by default; set `CONTINUITY_MAX_CONCURRENT_REQUESTS` or
pass `max_concurrent_requests` to `create_app` to change that cap (valid range:
1–10000). Requests that cannot acquire capacity within 50 ms receive `503`
with `Retry-After: 1`. Liveness and readiness probes bypass the cap. This is
per-process backpressure only: it does not cap connections or coordinate workers,
and it does not replace ingress rate limits, timeouts, or aggregate memory limits.


## Accountable inventory ownership

`owner` is the organization or team label; `owner_principal_id` is the configured credential ID accountable for the record. The current owner credential proposes a new owner label and target credential. Only that target can accept or decline. The request stores rationale and evidence references, binds to the current inventory revision, and becomes stale after any intervening update. Acceptance atomically changes the owner fields and creates a new revision. An unassigned record can be self-claimed by its existing owner label when the writer sets its own credential ID. These IDs identify configured tokens, not verified people; institutional identity and separation of duties require an identity provider.


A source signer can produce the signature using the same canonical encoding as the API:

```python
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

report_bytes = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
signature_hex = Ed25519PrivateKey.from_private_bytes(source_private_key_bytes).sign(report_bytes).hex()
```

Keep `source_private_key_bytes` in the scanner's managed secret store. The API accepts the public key only.
After retrieval, an operator can independently check a saved report with `continuity verify-crypto-discovery report.json --public-key-hex TRUSTED_PUBLIC_KEY_HEX`. This offline command validates the signature and report schema; it does not evaluate report age or source truth.
