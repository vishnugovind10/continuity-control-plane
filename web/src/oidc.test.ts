// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  exchangeOidcAuthorizationCode,
  prepareOidcAuthorization,
} from "./oidc";

const issuer = "https://identity.example.org/tenant";
const redirectUri = "http://localhost:3000/oauth-callback.html";
const metadata = {
  issuer,
  authorization_endpoint: "https://identity.example.org/authorize",
  token_endpoint: "https://identity.example.org/token",
  jwks_uri: "https://identity.example.org/keys",
};

function jsonResponse(body: unknown, ok = true, status = 200) {
  return {
    ok,
    status,
    headers: { get: () => "application/json" },
    json: async () => body,
  };
}

function base64Url(value: string | Uint8Array) {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

async function createSignedIdToken(nonce: string) {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const publicJwk = {
    ...(await crypto.subtle.exportKey("jwk", pair.publicKey)),
    kid: "test-key",
    use: "sig",
    alg: "RS256",
  };
  const now = Math.floor(Date.now() / 1000);
  const signingInput = [
    base64Url(JSON.stringify({ alg: "RS256", kid: "test-key", typ: "JWT" })),
    base64Url(
      JSON.stringify({
        iss: issuer,
        aud: "continuity-spa",
        sub: "operator-1",
        exp: now + 300,
        iat: now,
        nonce,
      }),
    ),
  ].join(".");
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    pair.privateKey,
    new TextEncoder().encode(signingInput),
  );
  return {
    token: `${signingInput}.${base64Url(new Uint8Array(signature))}`,
    jwks: { keys: [publicJwk] },
  };
}

beforeEach(() => sessionStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe("OIDC authorization code with PKCE", () => {
  it("builds a state-bound S256 authorization request without a client secret", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(metadata)));

    const authorizationUrl = await prepareOidcAuthorization(
      {
        issuer,
        clientId: "continuity-spa",
        scope: "openid evaluate",
        resource: "https://api.example.org",
      },
      redirectUri,
    );

    const url = new URL(authorizationUrl);
    expect(url.origin).toBe("https://identity.example.org");
    expect(url.searchParams.get("client_id")).toBe("continuity-spa");
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("redirect_uri")).toBe(redirectUri);
    expect(url.searchParams.get("scope")).toBe("openid evaluate");
    expect(url.searchParams.get("resource")).toBe("https://api.example.org");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("nonce")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.get("state")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(authorizationUrl).not.toContain("client_secret");
    expect(sessionStorage.getItem("continuity.oidc.pending")).toContain(
      '"verifier":',
    );
  });

  it("exchanges a matching state and PKCE code then discards pending secrets", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(metadata));
    vi.stubGlobal("fetch", fetchMock);
    const authorizationUrl = await prepareOidcAuthorization(
      { issuer, clientId: "continuity-spa", scope: "openid evaluate" },
      redirectUri,
    );
    const state = new URL(authorizationUrl).searchParams.get("state") ?? "";
    const pending = JSON.parse(sessionStorage.getItem("continuity.oidc.pending") ?? "null");
    const signedIdToken = await createSignedIdToken(pending.nonce);
    fetchMock.mockResolvedValueOnce(jsonResponse(metadata));
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        access_token: "opaque-or-jwt-access-token",
        token_type: "Bearer",
        id_token: signedIdToken.token,
      }),
    );
    fetchMock.mockResolvedValueOnce(jsonResponse(signedIdToken.jwks));

    const token = await exchangeOidcAuthorizationCode(
      { type: "continuity-oidc-callback", code: "auth-code", state },
      redirectUri,
    );

    expect(token).toBe("opaque-or-jwt-access-token");
    expect(sessionStorage.getItem("continuity.oidc.pending")).toBeNull();
    const [, tokenRequest] = fetchMock.mock.calls.at(-2) as [string, RequestInit];
    expect(tokenRequest.method).toBe("POST");
    expect(tokenRequest.headers).toEqual({
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    });
    expect(tokenRequest.redirect).toBe("error");
    expect(tokenRequest.credentials).toBe("omit");
    expect(tokenRequest.cache).toBe("no-store");
    expect(String(tokenRequest.body)).toContain("code_verifier=");
    expect(String(tokenRequest.body)).not.toContain("client_secret");
  });

  it("rejects a tampered OpenID token signature", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(metadata));
    vi.stubGlobal("fetch", fetchMock);
    const authorizationUrl = await prepareOidcAuthorization(
      { issuer, clientId: "continuity-spa", scope: "openid evaluate" },
      redirectUri,
    );
    const state = new URL(authorizationUrl).searchParams.get("state") ?? "";
    const pending = JSON.parse(sessionStorage.getItem("continuity.oidc.pending") ?? "null");
    const signedIdToken = await createSignedIdToken(pending.nonce);
    fetchMock.mockResolvedValueOnce(jsonResponse(metadata));
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        access_token: "opaque-or-jwt-access-token",
        token_type: "Bearer",
        id_token: `${signedIdToken.token.slice(0, -4)}AAAA`,
      }),
    );
    fetchMock.mockResolvedValueOnce(jsonResponse(signedIdToken.jwks));

    await expect(
      exchangeOidcAuthorizationCode(
        { type: "continuity-oidc-callback", code: "auth-code", state },
        redirectUri,
      ),
    ).rejects.toThrow("signature verification failed");
  });

  it("rejects an OpenID token with the wrong nonce", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(metadata));
    vi.stubGlobal("fetch", fetchMock);
    const authorizationUrl = await prepareOidcAuthorization(
      { issuer, clientId: "continuity-spa", scope: "openid evaluate" },
      redirectUri,
    );
    const state = new URL(authorizationUrl).searchParams.get("state") ?? "";
    const pending = JSON.parse(sessionStorage.getItem("continuity.oidc.pending") ?? "null");
    const signedIdToken = await createSignedIdToken(`${pending.nonce}-mismatch`);
    fetchMock.mockResolvedValueOnce(jsonResponse(metadata));
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        access_token: "opaque-or-jwt-access-token",
        token_type: "Bearer",
        id_token: signedIdToken.token,
      }),
    );

    await expect(
      exchangeOidcAuthorizationCode(
        { type: "continuity-oidc-callback", code: "auth-code", state },
        redirectUri,
      ),
    ).rejects.toThrow("nonce");
    expect(sessionStorage.getItem("continuity.oidc.pending")).toBeNull();
  });

  it("rejects state mismatch before exchanging a code", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(metadata)));
    await prepareOidcAuthorization(
      { issuer, clientId: "continuity-spa", scope: "openid evaluate" },
      redirectUri,
    );

    await expect(
      exchangeOidcAuthorizationCode(
        { type: "continuity-oidc-callback", code: "auth-code", state: "wrong-state" },
        redirectUri,
      ),
    ).rejects.toThrow("state did not match");
    expect(sessionStorage.getItem("continuity.oidc.pending")).toBeNull();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("rejects an issuer mismatch and scopes without evaluate", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse({ ...metadata, issuer: "https://evil.example" })),
    );
    await expect(
      prepareOidcAuthorization(
        { issuer, clientId: "continuity-spa", scope: "openid evaluate" },
        redirectUri,
      ),
    ).rejects.toThrow("does not match");

    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(metadata)));
    await expect(
      prepareOidcAuthorization(
        { issuer, clientId: "continuity-spa", scope: "openid profile" },
        redirectUri,
      ),
    ).rejects.toThrow("include openid and evaluate");
  });
});
