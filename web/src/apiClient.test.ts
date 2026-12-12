import { afterEach, describe, expect, it, vi } from "vitest";
import {
  checkApiReadiness,
  evaluateIntent,
  normalizeApiBaseUrl,
} from "./apiClient";

afterEach(() => vi.unstubAllGlobals());

describe("institution API client", () => {
  it("accepts HTTPS origins and local development URLs only", () => {
    expect(normalizeApiBaseUrl("https://api.example.org/"))
      .toBe("https://api.example.org");
    expect(normalizeApiBaseUrl("http://localhost:8000")).toBe(
      "http://localhost:8000",
    );
    expect(() => normalizeApiBaseUrl("http://api.example.org")).toThrow(
      "HTTPS",
    );
    expect(() => normalizeApiBaseUrl("https://user:pass@api.example.org")).toThrow(
      "HTTPS",
    );
    expect(() => normalizeApiBaseUrl("https://api.example.org/path")).toThrow(
      "HTTPS",
    );
  });

  it("checks readiness without persisting or transmitting a credential", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      headers: { get: () => "application/json" },
      json: async () => ({
        status: "ready",
        deployment_profile: "reference",
        snapshot_provider: "injected",
        execution_adapter: "fixture",
      }),
    });
    vi.stubGlobal("fetch", fetchMock);

    const result = await checkApiReadiness("https://api.example.org");

    expect(result.status).toBe("ready");
    expect(fetchMock.mock.calls[0][0]).toBe("https://api.example.org/ready");
    expect(fetchMock.mock.calls[0][1]?.headers).toEqual({ Accept: "application/json" });
  });

  it("sends only the requested evaluation with a bearer token", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      headers: { get: () => "application/json" },
      json: async () => ({ outcome: "ABSTAIN" }),
    });
    vi.stubGlobal("fetch", fetchMock);

    const result = await evaluateIntent(
      "https://api.example.org",
      "scoped-token",
      { intent: { intent_id: "example" } },
    );

    expect(result).toEqual({ outcome: "ABSTAIN" });
    const [, request] = fetchMock.mock.calls[0];
    expect(request.method).toBe("POST");
    expect(request.headers.Authorization).toBe("Bearer scoped-token");
    expect(JSON.parse(request.body)).toEqual({ intent: { intent_id: "example" } });
    expect(request.body).not.toContain("idempotency_key");
    expect(request.redirect).toBe("error");
    expect(request.credentials).toBe("omit");
    expect(request.cache).toBe("no-store");
  });

  it("surfaces structured API errors", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 403,
        headers: { get: () => "application/json" },
        json: async () => ({ detail: "token lacks required scope" }),
      }),
    );
    await expect(
      evaluateIntent("https://api.example.org", "token", { intent: {} }),
    ).rejects.toThrow("token lacks required scope");
  });
});
