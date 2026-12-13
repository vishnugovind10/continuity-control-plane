# Containerized API reference host

The repository includes a Docker image and Compose setup for running the
authenticated FastAPI reference service in a local integration environment.
The Vercel workspace remains a separate static synthetic demonstration; this
container does not host or connect the website to the API.

## Start locally

Prerequisites are Docker Engine and the Docker Compose plugin. Copy the
environment template and replace the token and mandate public-key placeholders
with development credentials and the public key for the signer used by your
local integration:

```powershell
Copy-Item .env.example .env
```

Generate a random development bearer token with
`python -c "import secrets; print(secrets.token_urlsafe(32))"`. The trusted
mandate key must be the 32-byte Ed25519 public key corresponding to the
signer's private key. Keep that private key outside this repository and outside
the container. For OIDC, empty `CONTINUITY_API_TOKENS` and configure all three
OIDC values plus the explicit `CONTINUITY_OIDC_ALLOWED_TENANTS` registry.

Then start the service and check readiness:

```powershell
docker compose up --build -d
docker compose ps
Invoke-RestMethod http://127.0.0.1:8000/ready
```

The API binds only to loopback at `127.0.0.1:8000`. Compose stores SQLite data
in the named `api-data` volume. `docker compose down` retains this volume;
`docker compose down --volumes` removes it and permanently deletes its data.
Back up the volume and separately retain the reconciliation and lifecycle head
hashes outside the database if you need to detect tail truncation.
For a running API, give the institution's anchoring job a credential with the
dedicated `audit:anchor` scope and poll `GET /v1/audit/checkpoint` for each
provisioned tenant. Retain the returned sequences, hashes and capture time in
the institution's independently controlled audit store; do not write the
anchor back into the API database.

The repository CLI can poll the API and keep an independently mounted
SQLite archive. Run it from the institution's anchoring host, with the archive
path on storage outside the API host and its volume:

```powershell
$env:CONTINUITY_AUDIT_API_URL = "https://continuity-api.institution.example"
$env:CONTINUITY_AUDIT_OIDC_TOKEN_URL = "https://identity.institution.example/oauth2/token"
$env:CONTINUITY_AUDIT_OIDC_CLIENT_ID = "continuity-audit-archiver"
$env:CONTINUITY_AUDIT_OIDC_CLIENT_SECRET_FILE = "C:\secrets\audit-client-secret"
$env:CONTINUITY_AUDIT_ARCHIVE = "X:\InstitutionAudit\continuity-checkpoints.sqlite3"
continuity anchor-checkpoint
continuity verify-checkpoint-archive --archive $env:CONTINUITY_AUDIT_ARCHIVE
```

Schedule `continuity anchor-checkpoint` with the institution's task scheduler
or job runner. Unchanged heads are skipped; decreasing sequences, changed heads
without sequence advances, invalid chains and modified existing archive records
fail closed. The archive is hash-chained and tamper-evident, not immutable
against its storage administrator. Apply the institution's retention controls
and back up the archive independently. Configure either `CONTINUITY_AUDIT_API_TOKEN`
(or its `_FILE` form), or the OIDC token URL, client ID, and client secret (or
its `_FILE` form). OIDC requests a short-lived token on each run. Allowlist the
client ID in the API and issue an RFC 9068 JWT with `audit:anchor` and the API
audience. The token is never stored in the archive.

Use the SQLite online-backup command to create a checked snapshot inside the
mounted volume:

```powershell
docker compose exec api continuity backup-state --database /data/continuity-api.sqlite3 --output /data/backups/continuity-api-2026-12-12.sqlite3
```

For a non-default tenant, add `--tenant-id <provisioned-tenant-id>`; repeat for
each tenant database. Copy verified backups and reported chain heads to the
institution's independently managed backup and anchoring systems. Restores
can be rehearsed into a new file without replacing the active database:

```powershell
docker compose exec api continuity restore-state --backup /data/backups/continuity-api-2026-12-12.sqlite3 --database /data/restore-drill/restored.sqlite3 --expected-lifecycle-head-hash <anchored-hash> --expected-reconciliation-head-hash <anchored-hash> --expected-policy-approval-head-hash <anchored-hash>
```

Restore checks all three external anchors and refuses to overwrite an existing
database. Promotion or recovery cutover remains an operator-controlled action.

## Container controls

The image runs as UID 10001. Compose enables a read-only root filesystem,
drops Linux capabilities, blocks privilege escalation, limits writable
temporary storage, and publishes no network port beyond local loopback. The
container process uses `umask 077`, and SQLite database files are created with
owner-only `0600` permissions on POSIX. For hosts that launch Uvicorn directly,
set an equivalent restrictive umask so transient journal files receive the same
protection. This protects against other unprivileged local users; all tenants
still share the API process and its operating-system identity. The
health check uses `/ready`, which verifies authentication/key configuration
and SQLite initialization. The container can configure the existing
tenant-bound operational snapshot and ledger HTTP readers with these paired
environment variables:

Sensitive configuration can be supplied through a mounted UTF-8 file using a
matching `_FILE` variable instead of an inline environment value. Supported
settings are `CONTINUITY_API_TOKENS`,
`CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY`, `CONTINUITY_SNAPSHOT_SERVICE_TOKEN`,
`CONTINUITY_EXECUTION_SERVICE_TOKEN`, `CONTINUITY_EXECUTION_TENANTS`,
`CONTINUITY_LEDGER_SERVICE_TOKEN`, `CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN`,
`CONTINUITY_RECOVERY_EVIDENCE_KEYS`, and `CONTINUITY_CRYPTO_DISCOVERY_KEYS`.
For example, mount the API credentials at `/run/secrets/continuity_api_tokens`,
leave `CONTINUITY_API_TOKENS` empty, and set
`CONTINUITY_API_TOKENS_FILE=/run/secrets/continuity_api_tokens`. The file path
must exist inside the container, be readable by UID 10001, and contain no more
than 1 MiB of UTF-8 text. A trailing line break is removed; other content is
preserved. Setting both the inline value and its file path fails closed. Values
are loaded when the API service initializes; restart the API after rotating a
mounted file. The integrated profile has a Compose override at
[`examples/deployments/compose.secret-files.override.yaml`](../../examples/deployments/compose.secret-files.override.yaml).
Set `CONTINUITY_SECRETS_DIR` to a protected host directory containing the six
files named in that override:

| File | Contents |
| --- | --- |
| `trusted_mandate_public_key` | 64-character hex Ed25519 public key |
| `snapshot_service_token` | Snapshot source bearer credential |
| `execution_tenants.json` | Tenant-to-endpoint and provider credential JSON map |
| `ledger_service_token` | Ledger source bearer credential |
| `recovery_evidence_service_token` | Recovery evidence source bearer credential |
| `recovery_evidence_keys.json` | Tenant-scoped trusted Ed25519 source key map |

Then run from the repository root:

```powershell
$env:CONTINUITY_SECRETS_DIR = "C:/institution-secrets/continuity"
docker compose --env-file examples/deployments/integrated.env.example `
  -f compose.yaml `
  -f examples/deployments/compose.secret-files.override.yaml config --quiet
docker compose --env-file examples/deployments/integrated.env.example `
  -f compose.yaml `
  -f examples/deployments/compose.secret-files.override.yaml up --build -d
```

The host directory must remain outside source control, and each mounted file
must be readable by UID 10001. Compose file-backed secrets are read-only mounts;
protect the host files and directory with the institution's filesystem ACLs.
For production, connect the mounts to an institution-managed secret system.

Prometheus-compatible request metrics are available at `GET /metrics` only to
principals with the `operations:read` scope. Scrape it over the institution's
private monitoring network using a dedicated least-privilege credential; do
not expose it anonymously. Metrics are process-local and contain bounded route
labels only, so the monitoring platform must aggregate samples across workers
and persist them across restarts.

Compose sets `CONTINUITY_MAX_CONCURRENT_REQUESTS` to 100 by default. Each API
process admits at most that many simultaneous requests; callers waiting more
than 50 ms receive `503` with `Retry-After: 1`. `/health` and `/ready` stay
available while operational slots are full. Tune the cap to the worker's tested
capacity and enforce network-level rate limits at the ingress; the limit is not
shared across workers or API instances.

| Source | Endpoint | Service token |
| --- | --- | --- |
| Execution provider (single tenant) | `CONTINUITY_EXECUTION_ENDPOINT` | `CONTINUITY_EXECUTION_SERVICE_TOKEN` |
| Operational snapshot | `CONTINUITY_SNAPSHOT_ENDPOINT` | `CONTINUITY_SNAPSHOT_SERVICE_TOKEN` |
| Institutional ledger | `CONTINUITY_LEDGER_ENDPOINT` | `CONTINUITY_LEDGER_SERVICE_TOKEN` |
| Recovery evidence | `CONTINUITY_RECOVERY_EVIDENCE_ENDPOINT` | `CONTINUITY_RECOVERY_EVIDENCE_SERVICE_TOKEN` |

All configured endpoints must use HTTPS outside loopback development. Snapshot responses
are checked against `CONTINUITY_TRUSTED_MANDATE_PUBLIC_KEY`; both adapters bind
responses to the authenticated tenant, principal and intent. Ledger access
requires a configured snapshot source so reconciliation also loads operational
observations. Provider execution remains fixture-only unless both execution
settings are configured; opt-in execution also requires an operational
snapshot source and applies the unknown-outcome/no-redispatch behavior described
in the API guide. For multiple tenants, use `CONTINUITY_EXECUTION_TENANTS` with
dedicated endpoint credentials for every provisioned tenant; the adapter binds
each request to the authenticated tenant ID. Recovery evidence also requires
trusted Ed25519 public keys in `CONTINUITY_RECOVERY_EVIDENCE_KEYS`, scoped by tenant;
the default minimum quorum is two distinct source keys per evidence reference.
The source service must return signed statements in the documented response
envelope; a TLS response alone does not satisfy recovery evidence verification.

This is an integration and deployment reference, not an approved production
execution service. A production host still needs institutional identity and
authorization, managed secrets and keys, hardened tenant storage isolation,
network-level rate limits and cross-worker capacity controls, a durable managed datastore,
backup/recovery operations, external audit anchoring, monitoring and tested
provider adapters. Do not expose the local Compose endpoint to a public network
or use it to move real assets.
