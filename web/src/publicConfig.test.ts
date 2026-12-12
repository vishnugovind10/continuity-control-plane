import { describe, expect, it } from "vitest";
import { validatePublicConnectionSettings } from "./publicConfig";

describe("public Vercel connection settings", () => {
  it("accepts secure institution defaults", () => {
    expect(() =>
      validatePublicConnectionSettings({
        VITE_CONTINUITY_API_URL: "https://api.institution.example",
        VITE_CONTINUITY_OIDC_ISSUER: "https://identity.institution.example/tenant",
        VITE_CONTINUITY_OIDC_CLIENT_ID: "continuity-operator-console",
        VITE_CONTINUITY_OIDC_RESOURCE: "https://api.institution.example",
        VITE_CONTINUITY_OIDC_SCOPES: "openid evaluate inspect",
      }),
    ).not.toThrow();
  });

  it("accepts loopback HTTP for local development", () => {
    expect(() =>
      validatePublicConnectionSettings({
        VITE_CONTINUITY_API_URL: "http://127.0.0.1:8000",
      }),
    ).not.toThrow();
  });

  it("rejects non-HTTPS API and issuer URLs", () => {
    expect(() =>
      validatePublicConnectionSettings({
        VITE_CONTINUITY_API_URL: "http://api.institution.example",
      }),
    ).toThrow("VITE_CONTINUITY_API_URL must be an HTTPS origin");
    expect(() =>
      validatePublicConnectionSettings({
        VITE_CONTINUITY_OIDC_ISSUER: "http://identity.institution.example",
      }),
    ).toThrow("VITE_CONTINUITY_OIDC_ISSUER must use HTTPS");
  });

  it("rejects API paths, query strings, and embedded credentials", () => {
    for (const apiUrl of [
      "https://api.institution.example/v1",
      "https://api.institution.example?tenant=one",
      "https://user:password@api.institution.example",
    ]) {
      expect(() =>
        validatePublicConnectionSettings({ VITE_CONTINUITY_API_URL: apiUrl }),
      ).toThrow("VITE_CONTINUITY_API_URL must be an HTTPS origin");
    }
  });

  it("requires the OIDC scopes needed by the workspace", () => {
    expect(() =>
      validatePublicConnectionSettings({
        VITE_CONTINUITY_OIDC_SCOPES: "openid profile",
      }),
    ).toThrow("must include both openid and evaluate");
  });
});
