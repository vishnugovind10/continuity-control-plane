const pendingKey = "continuity.oidc.pending";

type PendingAuthorization = {
  issuer: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  resource: string;
  state: string;
  nonce: string;
  verifier: string;
};

export type OidcSettings = {
  issuer: string;
  clientId: string;
  scope: string;
  resource?: string;
};

export type OidcCallbackMessage = {
  type: "continuity-oidc-callback";
  code?: string;
  state?: string;
  error?: string;
};

function randomBase64Url(byteCount = 32): string {
  const bytes = crypto.getRandomValues(new Uint8Array(byteCount));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function safeHttpsUrl(value: string, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${label} must be a complete HTTPS URL.`);
  }
  if (
    parsed.protocol !== "https:" ||
    !parsed.hostname ||
    parsed.username ||
    parsed.password
  ) {
    throw new Error(`${label} must use HTTPS and must not contain embedded credentials.`);
  }
  return parsed;
}

function discoveryUrl(issuer: string): string {
  const parsed = safeHttpsUrl(issuer, "Identity provider issuer");
  if (parsed.search || parsed.hash) {
    throw new Error("Identity provider issuer must not include a query or fragment.");
  }
  return `${issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`;
}

async function loadProviderMetadata(issuer: string) {
  const url = discoveryUrl(issuer);
  let response: Response;
  try {
    response = await fetch(url, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(8000),
      redirect: "error",
      credentials: "omit",
    });
  } catch {
    throw new Error("Could not reach the identity provider discovery endpoint.");
  }
  const contentType = response.headers.get("content-type") ?? "";
  if (!response.ok || !contentType.toLowerCase().includes("application/json")) {
    throw new Error(`Identity provider discovery failed (${response.status}).`);
  }
  const metadata: unknown = await readJsonBody(response, 65_536, "discovery metadata");
  if (
    typeof metadata !== "object" ||
    metadata === null ||
    !("issuer" in metadata) ||
    metadata.issuer !== issuer ||
    !("authorization_endpoint" in metadata) ||
    typeof metadata.authorization_endpoint !== "string" ||
    !("token_endpoint" in metadata) ||
    typeof metadata.token_endpoint !== "string" ||
    !("jwks_uri" in metadata) ||
    typeof metadata.jwks_uri !== "string"
  ) {
    throw new Error("Identity provider metadata does not match the configured issuer.");
  }
  safeHttpsUrl(metadata.authorization_endpoint, "Authorization endpoint");
  safeHttpsUrl(metadata.token_endpoint, "Token endpoint");
  safeHttpsUrl(metadata.jwks_uri, "JWKS endpoint");
  return metadata as {
    issuer: string;
    authorization_endpoint: string;
    token_endpoint: string;
    jwks_uri: string;
  };
}

export async function prepareOidcAuthorization(
  settings: OidcSettings,
  redirectUri: string,
): Promise<string> {
  const issuer = settings.issuer.trim();
  const metadata = await loadProviderMetadata(issuer);
  const clientId = settings.clientId.trim();
  const scope = settings.scope.trim().replace(/\s+/g, " ");
  if (!clientId || clientId.length > 256) {
    throw new Error("Enter the identity provider's public client ID.");
  }
  const scopes = new Set(scope.split(" ").filter(Boolean));
  if (!scopes.has("openid") || !scopes.has("evaluate")) {
    throw new Error("Scopes must include openid and evaluate.");
  }
  if (scope.length > 2048) throw new Error("Requested scopes are too long.");
  const callback = new URL(redirectUri);
  if (
    callback.origin !== window.location.origin ||
    !callback.pathname.endsWith("/oauth-callback.html") ||
    callback.search ||
    callback.hash
  ) {
    throw new Error("The registered redirect URI must be this site's /oauth-callback.html.");
  }
  const resource = settings.resource?.trim() ?? "";
  if (resource) {
    let resourceUrl: URL;
    try {
      resourceUrl = new URL(resource);
    } catch {
      throw new Error("API resource identifier must be an absolute URI.");
    }
    if (["javascript:", "data:", "file:"].includes(resourceUrl.protocol)) {
      throw new Error("API resource identifier uses an unsupported URI scheme.");
    }
    if (
      resourceUrl.username ||
      resourceUrl.password ||
      resourceUrl.hash ||
      resource.length > 2048
    ) {
      throw new Error("API resource identifier contains unsupported URI data.");
    }
  }

  const verifier = randomBase64Url(32);
  const challengeBytes = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  const challenge = btoa(String.fromCharCode(...new Uint8Array(challengeBytes)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
  const state = randomBase64Url();
  const nonce = randomBase64Url();
  const pending: PendingAuthorization = {
    issuer,
    clientId,
    redirectUri: callback.href,
    scope,
    resource,
    state,
    nonce,
    verifier,
  };
  sessionStorage.setItem(pendingKey, JSON.stringify(pending));

  const authorizationUrl = new URL(metadata.authorization_endpoint);
  authorizationUrl.searchParams.set("client_id", clientId);
  authorizationUrl.searchParams.set("response_type", "code");
  authorizationUrl.searchParams.set("redirect_uri", callback.href);
  authorizationUrl.searchParams.set("scope", scope);
  authorizationUrl.searchParams.set("state", state);
  authorizationUrl.searchParams.set("nonce", nonce);
  authorizationUrl.searchParams.set("code_challenge", challenge);
  authorizationUrl.searchParams.set("code_challenge_method", "S256");
  if (resource) authorizationUrl.searchParams.set("resource", resource);
  return authorizationUrl.href;
}

export function clearPendingOidcAuthorization(): void {
  try {
    sessionStorage.removeItem(pendingKey);
  } catch {
    // Clearing best-effort state must not interrupt the sign-in UI.
  }
}

function readPending(): PendingAuthorization {
  let raw: string | null;
  try {
    raw = sessionStorage.getItem(pendingKey);
    sessionStorage.removeItem(pendingKey);
  } catch {
    throw new Error("Browser session storage is unavailable. Start sign-in in a regular browser tab.");
  }
  if (!raw) throw new Error("No pending sign-in was found. Start the sign-in again.");
  let pending: PendingAuthorization;
  try {
    pending = JSON.parse(raw) as PendingAuthorization;
  } catch {
    throw new Error("The pending sign-in state is invalid. Start the sign-in again.");
  }
  if (
    !pending.issuer ||
    !pending.clientId ||
    !pending.redirectUri ||
    !pending.state ||
    !pending.nonce ||
    !pending.verifier
  ) {
    throw new Error("The pending sign-in state is incomplete. Start the sign-in again.");
  }
  return pending;
}

export async function exchangeOidcAuthorizationCode(
  message: OidcCallbackMessage,
  redirectUri: string,
): Promise<string> {
  const pending = readPending();
  if (!message.state || message.state !== pending.state) {
    throw new Error("Identity provider state did not match. Start the sign-in again.");
  }
  if (message.error) {
    const errorCode = /^[A-Za-z0-9_.-]{1,128}$/.test(message.error)
      ? message.error
      : "provider_error";
    throw new Error(`Identity provider sign-in failed (${errorCode}).`);
  }
  if (!message.code || message.code.length > 4096) {
    throw new Error("Identity provider did not return an authorization code.");
  }
  if (new URL(redirectUri).href !== pending.redirectUri) {
    throw new Error("The sign-in redirect URI changed. Start the sign-in again.");
  }

  const metadata = await loadProviderMetadata(pending.issuer);
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code: message.code,
    client_id: pending.clientId,
    redirect_uri: pending.redirectUri,
    code_verifier: pending.verifier,
  });
  if (pending.resource) form.set("resource", pending.resource);
  let response: Response;
  try {
    response = await fetch(metadata.token_endpoint, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
      signal: AbortSignal.timeout(12000),
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
    });
  } catch {
    throw new Error(
      "Could not exchange the authorization code. Check identity provider token endpoint browser access.",
    );
  }
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new Error(`Identity provider token exchange failed (${response.status}).`);
  }
  const tokenResponse: unknown = await readJsonBody(
    response,
    65_536,
    "token response",
  );
  if (!response.ok) {
    const providerError =
      typeof tokenResponse === "object" &&
      tokenResponse !== null &&
      "error" in tokenResponse
        ? String(tokenResponse.error)
        : String(response.status);
    throw new Error(`Identity provider token exchange failed (${providerError}).`);
  }
  if (
    typeof tokenResponse !== "object" ||
    tokenResponse === null ||
    !("access_token" in tokenResponse) ||
    typeof tokenResponse.access_token !== "string" ||
    tokenResponse.access_token.length < 16 ||
    tokenResponse.access_token.length > 16384 ||
    !("token_type" in tokenResponse) ||
    typeof tokenResponse.token_type !== "string" ||
    tokenResponse.token_type.toLowerCase() !== "bearer"
  ) {
    throw new Error("Identity provider did not return a valid bearer access token.");
  }
  if (
    !("id_token" in tokenResponse) ||
    typeof tokenResponse.id_token !== "string"
  ) {
    throw new Error("Identity provider did not return the required OpenID token.");
  }
  await verifyIdToken(tokenResponse.id_token, pending, metadata.jwks_uri);
  return tokenResponse.access_token;
}

function decodeBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Identity token encoding is invalid.");
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

function decodeJsonSegment(value: string): Record<string, unknown> {
  const decoded = new TextDecoder().decode(decodeBase64Url(value));
  const document: unknown = JSON.parse(decoded);
  if (typeof document !== "object" || document === null || Array.isArray(document)) {
    throw new Error("Identity token claims are invalid.");
  }
  return document as Record<string, unknown>;
}

async function verifyIdToken(
  idToken: string,
  pending: PendingAuthorization,
  jwksUri: string,
): Promise<void> {
  if (idToken.length > 32768) throw new Error("Identity token is too large.");
  const segments = idToken.split(".");
  if (segments.length !== 3) throw new Error("Identity token must be a signed JWT.");
  const header = decodeJsonSegment(segments[0]);
  const claims = decodeJsonSegment(segments[1]);
  if (
    header.alg !== "RS256" ||
    typeof header.kid !== "string" ||
    !header.kid ||
    header.crit !== undefined ||
    (header.typ !== undefined && header.typ !== "JWT")
  ) {
    throw new Error("Identity token uses an unsupported signing algorithm or header.");
  }
  const audiences =
    typeof claims.aud === "string"
      ? [claims.aud]
      : Array.isArray(claims.aud) && claims.aud.every((item) => typeof item === "string")
        ? claims.aud
        : [];
  const now = Math.floor(Date.now() / 1000);
  if (
    claims.iss !== pending.issuer ||
    !audiences.includes(pending.clientId) ||
    (audiences.length > 1 && claims.azp !== pending.clientId) ||
    (claims.azp !== undefined && claims.azp !== pending.clientId) ||
    claims.nonce !== pending.nonce ||
    typeof claims.sub !== "string" ||
    !claims.sub ||
    typeof claims.exp !== "number" ||
    claims.exp < now - 60 ||
    typeof claims.iat !== "number" ||
    claims.exp <= claims.iat ||
    claims.iat > now + 60 ||
    (claims.nbf !== undefined &&
      (typeof claims.nbf !== "number" || claims.nbf > now + 60))
  ) {
    throw new Error("Identity token issuer, audience, nonce, subject, or time is invalid.");
  }

  let jwksResponse: Response;
  try {
    jwksResponse = await fetch(jwksUri, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(8000),
      redirect: "error",
      credentials: "omit",
    });
  } catch {
    throw new Error("Could not reach the identity provider's signing keys.");
  }
  const contentType = jwksResponse.headers.get("content-type") ?? "";
  if (!jwksResponse.ok || !contentType.toLowerCase().includes("application/json")) {
    throw new Error(`Identity provider signing key lookup failed (${jwksResponse.status}).`);
  }
  const jwks: unknown = await readJsonBody(jwksResponse, 262_144, "signing keys");
  if (
    typeof jwks !== "object" ||
    jwks === null ||
    !("keys" in jwks) ||
    !Array.isArray(jwks.keys) ||
    jwks.keys.length > 100
  ) {
    throw new Error("Identity provider signing keys are malformed.");
  }
  const matchingKeys = jwks.keys.filter(
    (candidate) =>
      typeof candidate === "object" &&
      candidate !== null &&
      "kid" in candidate &&
      candidate.kid === header.kid &&
      "kty" in candidate &&
      candidate.kty === "RSA" &&
      (!("use" in candidate) || candidate.use === "sig") &&
      (!("alg" in candidate) || candidate.alg === "RS256"),
  );
  if (matchingKeys.length !== 1 || typeof matchingKeys[0] !== "object") {
    throw new Error("Identity provider has no trusted RS256 signing key for this token.");
  }
  const [jwk] = matchingKeys;
  let publicKey: CryptoKey;
  try {
    publicKey = await crypto.subtle.importKey(
      "jwk",
      jwk as JsonWebKey,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
  } catch {
    throw new Error("Identity provider signing key could not be imported.");
  }
  const signature = new Uint8Array(decodeBase64Url(segments[2]));
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    signature,
    new TextEncoder().encode(`${segments[0]}.${segments[1]}`),
  );
  if (!valid) throw new Error("Identity token signature verification failed.");
}

async function readJsonBody(
  response: Response,
  maxBytes: number,
  label: string,
): Promise<unknown> {
  const contentLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    throw new Error(`Identity provider ${label} exceeded the response size limit.`);
  }
  if (response.body?.getReader) {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel();
        throw new Error(`Identity provider ${label} exceeded the response size limit.`);
      }
      chunks.push(value);
    }
    const body = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return JSON.parse(new TextDecoder().decode(body));
  }
  const document: unknown = await response.json();
  if (new TextEncoder().encode(JSON.stringify(document)).byteLength > maxBytes) {
    throw new Error(`Identity provider ${label} exceeded the response size limit.`);
  }
  return document;
}
