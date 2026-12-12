# Institution tenant onboarding

This guide connects one institution's identity provider and source services to
the Vercel evaluation workspace. Continuity does not host the institution API.
The public Vercel site is a static client; deploy the API in the institution's
own environment. The included Compose host is a local integration reference
with SQLite, not a hardened production service.

## 1. Provision the tenant and API

Copy [`integrated.env.example`](../../examples/deployments/integrated.env.example)
to an institution-controlled configuration store. Replace every placeholder;
never commit the populated file. Start with one exact tenant ID and use it
consistently in the identity-provider claim, `CONTINUITY_OIDC_ALLOWED_TENANTS`,
execution mapping, recovery keys and audit archive.
For Compose deployments, sensitive settings can instead use the documented
`*_FILE` alternatives with read-only secret mounts; the file paths must exist
inside the container and be readable by its UID 10001. See the [container
guide](CONTAINER.md) for supported names and rotation behavior. The example
integrated-profile mounts are in
[`compose.secret-files.override.yaml`](../../examples/deployments/compose.secret-files.override.yaml).
Set `CONTINUITY_MAX_CONCURRENT_REQUESTS` to a value measured under expected
load; its default of 100 applies per API process and does not coordinate
capacity across workers.

The `integrated` profile refuses to start unless it has OIDC, a provisioned
tenant registry, an OIDC client allowlist, trusted snapshot and ledger sources,
provider execution, and signed recovery evidence with tenant-scoped trust keys.
Use separate identities and least-privilege scopes for each operator group:

| Client | Required scopes |
| --- | --- |
| Vercel operator SPA | `evaluate` |
| Audit checkpoint job | `audit:anchor` |
| Prometheus scraper | `operations:read` |
| Reconciliation service | `reconcile`, plus any required read scopes |
| Recovery requester | `execution:resolve:request`, `settlement:record:request`, `recovery:read` |
| Recovery reviewer | `recovery:review`, `recovery:read` |

The SPA, audit-job and monitoring client IDs must all be present in
`CONTINUITY_OIDC_ALLOWED_CLIENT_IDS`. The identity provider must issue RFC 9068
RS256 `at+jwt` access tokens with `iss`, `aud`, `exp`, `iat`, `sub`, `client_id`,
`jti`, the configured tenant claim and the scopes granted to that principal.
The browser also needs an RS256 ID token for its PKCE login; the API validates
the access token independently on each request.

The generic providers are contracts, not certified vendor integrations. Before
enabling them, verify that each source service authenticates Continuity,
authorizes the requested tenant and principal, binds responses to the intent,
and returns the schemas in the [API integration guide](API.md). Execution
providers must honor the idempotency key and expose an independent way to
resolve ambiguous outcomes. Recovery source keys must come from independent,
trusted sources and be rotated through institution change control.

For an institution-hosted Compose integration, validate the template and start
the local reference service with institution-managed values:

```powershell
docker compose --env-file examples/deployments/integrated.env.example config --quiet
docker compose --env-file C:\institution-secrets\continuity.env up --build -d
Invoke-RestMethod https://continuity-api.institution.example/ready
```

Do not expose the Compose loopback port directly. Put a controlled ingress or
reverse proxy in front of the API, terminate TLS there, restrict network access
to approved callers, and use durable storage with institution-managed backup,
restore and audit retention. The sample's SQLite volume does not provide
storage-level tenant isolation, replication or high availability. The
`integrated` label means required connectors are configured; it is not a
production certification.

## 2. Configure identity and browser access

In the identity provider, register the Vercel app as a public SPA client:

1. Allow authorization code with PKCE S256; do not create a browser client
   secret.
2. Register `https://continuity-control-plane.vercel.app/oauth-callback.html`
   as the redirect URI and allow the site's origin for discovery, token exchange
   and JWKS requests.
3. Issue an ID token to the SPA and an API-audience RFC 9068 access token with
   `evaluate`, the institution's tenant claim and an allowed `client_id`.
4. Set the API's CORS allowlist to the exact Vercel origin. Do not use `*`.

To prefill the Live API form on the institution's Vercel deployment, add these
values under **Project Settings → Environment Variables** and redeploy the
workspace:

| Variable | Example value |
| --- | --- |
| `VITE_CONTINUITY_API_URL` | `https://continuity-api.institution.example` |
| `VITE_CONTINUITY_OIDC_ISSUER` | `https://identity.institution.example/tenant` |
| `VITE_CONTINUITY_OIDC_CLIENT_ID` | The public SPA client ID registered above |
| `VITE_CONTINUITY_OIDC_RESOURCE` | `https://continuity-api.institution.example` |
| `VITE_CONTINUITY_OIDC_SCOPES` | `openid evaluate` |

These values are compiled into public browser JavaScript. Do not put API tokens,
client secrets, private keys, or any credential in a `VITE_*` variable. The
public shared demo intentionally has no institution endpoint configured. The
Live API form remains editable when defaults are supplied; values saved in an
existing browser tab's session take precedence until that tab's session storage
is cleared. The Vercel build rejects non-HTTPS non-loopback endpoints, invalid
API origins, OIDC issuers with query or fragment components, and configured
scopes that omit `openid` or `evaluate`.

For each newly provisioned tenant, update the explicit tenant allowlist, execution
endpoint map, recovery trust-key map and identity-provider tenant mapping in one
controlled change. Reject tokens for an unprovisioned tenant before creating a
tenant store. If the institution deploys a distinct API instance per tenant,
configure only that tenant in the instance's registry.

## 3. Verify the connection from Vercel

Open the production site's **Live API** page:

1. Confirm the institution API origin is prefilled (or enter it), select
   **Check API**, and confirm the response reports `integrated`, snapshot
   `injected`, and execution `injected`.
2. Confirm the OIDC issuer and public SPA client ID are prefilled (or enter
   them). Request `openid evaluate`; set the resource to the API audience if
   the provider requires RFC 8707 resource targeting.
3. Confirm the displayed callback URI matches the identity-provider registration
   and select **Sign in**.
4. Submit a synthetic intent. Confirm the response is a policy decision and
   inspect the API's audit trail for the authenticated subject and tenant.
5. Confirm the browser exposes no execution action. Execution and recovery
   operations remain separate, scope-gated API workflows.

If the browser cannot connect, check the exact CORS origin, TLS certificate,
API reachability and preflight. `401` usually indicates token issuer, audience,
type, client ID or expiry mismatch; `403` indicates an unprovisioned tenant or
missing scope. `/ready` checks configuration and local storage, not the health
or correctness of the external providers.

## 4. Start external audit anchoring

Provision a separate OIDC client for the audit job with only `audit:anchor`,
and include its client ID in the API allowlist. Configure the job with
`CONTINUITY_AUDIT_OIDC_TOKEN_URL`, `CONTINUITY_AUDIT_OIDC_CLIENT_ID`, and
`CONTINUITY_AUDIT_OIDC_CLIENT_SECRET_FILE`. The scope defaults to `audit:anchor`;
each run fetches a short-lived client-credentials token. Run
`continuity anchor-checkpoint` from a separate host on an institution-controlled
schedule. As a manual alternative, keep `CONTINUITY_AUDIT_API_TOKEN` in the
job's secret store and place
`CONTINUITY_AUDIT_ARCHIVE` on independently managed storage. Verify the archive
regularly and include it in the institution's retention and restore drills; see
the [container and backup guide](CONTAINER.md).

The API and client are a deployable integration reference. Institution-managed
identity lifecycle, authorization governance, hardened storage isolation,
managed keys, provider certification, monitoring, incident response and tested
recovery remain institution responsibilities.
