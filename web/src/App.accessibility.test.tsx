// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import ApiWorkspace from "./ApiWorkspace";

describe("workspace keyboard interaction", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    sessionStorage.clear();
    container = document.createElement("div");
    document.body.append(container);
    root = createRoot(container);
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL) => {
        const scenario = String(input).split("/").at(-1)?.replace(".json", "");
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              scenario,
              intent_id: `intent-${scenario}`,
              decision: "NO_GO",
              assurance_outcome: "NO_GO",
              execution_status: "NOT_SUBMITTED",
              network_finality: false,
              reconciliation_status: "MISMATCHED",
              institutional_settlement: false,
              evidence_integrity: "VERIFIED_INTEGRITY",
              assurance_reason_codes: ["TEST_REASON"],
              ...(scenario === "infrastructure-failure"
                ? {
                    adversarial_checks: {
                      proven_non_acceptance: {
                        alternative_receipt_status: "CONFIRMED",
                        idempotency_key_reused: true,
                      },
                      ambiguous_timeout: { stopped_without_retry: true },
                    },
                  }
                : {}),
              ...(scenario === "agentic-payment"
                ? {
                    adversarial_checks: {
                      multi_agent_aggregate_exposure: {
                        institutional_limit: "60",
                        agent_payments: [
                          {
                            agent: "agent-a",
                            amount: "25",
                            exposure_before: "0",
                            decision: "GO",
                            reason_codes: [],
                          },
                          {
                            agent: "agent-b",
                            amount: "25",
                            exposure_before: "25",
                            decision: "GO",
                            reason_codes: [],
                          },
                          {
                            agent: "agent-c",
                            amount: "25",
                            exposure_before: "50",
                            decision: "NO_GO",
                            reason_codes: ["INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED"],
                          },
                        ],
                        rejected_agent: "agent-c",
                        reason_codes: ["INSTITUTIONAL_EXPOSURE_LIMIT_EXCEEDED"],
                      },
                    },
                  }
                : {}),
              evidence_bundle: {
                bundle_id: `bundle-${scenario}`,
                execution: null,
                observations: [],
              },
            }),
        });
      }),
    );
  });

  afterEach(() => {
    act(() => root.unmount());
    container.remove();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  it("labels scenario rows and contains, escapes, and restores dialog focus", async () => {
    await act(async () => {
      root.render(<App />);
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    const selectedRow = container.querySelector<HTMLTableRowElement>(
      'tr[aria-selected="true"]',
    );
    expect(selectedRow?.tabIndex).toBe(0);
    expect(selectedRow?.getAttribute("aria-label")).toBe(
      "Select Tokenized bond delivery scenario",
    );
    const keyboardRow = container.querySelector<HTMLTableRowElement>(
      'tr[aria-label="Select Treasury settlement scenario"]',
    );
    await act(() => {
      keyboardRow?.dispatchEvent(
        new KeyboardEvent("keydown", { key: " ", bubbles: true }),
      );
    });
    expect(keyboardRow?.getAttribute("aria-selected")).toBe("true");

    const trigger = Array.from(container.querySelectorAll("button")).find(
      (button) => button.textContent?.includes("Explore a scenario"),
    );
    expect(trigger).toBeDefined();
    await act(() => trigger?.click());

    const dialog = container.querySelector<HTMLFormElement>(
      '[role="dialog"][aria-modal="true"]',
    );
    expect(dialog?.getAttribute("aria-labelledby")).toBe(
      "scenario-dialog-title",
    );
    expect(document.activeElement).toBe(
      dialog?.querySelector('select[name="scenario"]'),
    );

    const focusable = Array.from(
      dialog!.querySelectorAll<HTMLElement>(
        'button:not([disabled]), select:not([disabled])',
      ),
    );
    await act(() => {
      focusable.at(-1)?.focus();
      focusable.at(-1)?.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Tab", bubbles: true }),
      );
    });
    expect(document.activeElement).toBe(focusable[0]);
    await act(() => {
      focusable[0]?.focus();
      focusable[0]?.dispatchEvent(
        new KeyboardEvent("keydown", {
          key: "Tab",
          shiftKey: true,
          bubbles: true,
        }),
      );
    });
    expect(document.activeElement).toBe(focusable.at(-1));

    await act(() => {
      document.dispatchEvent(
        new KeyboardEvent("keydown", {
          key: "Escape",
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    expect(container.querySelector('[role="dialog"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it("shows safe reroute and no-retry evidence for infrastructure failures", async () => {
    await act(async () => {
      root.render(<App />);
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    const operationsButton = Array.from(
      container.querySelectorAll<HTMLButtonElement>("button"),
    ).find((button) => button.textContent?.trim() === "Operations");
    await act(() => {
      operationsButton?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    const infrastructureRow = container.querySelector<HTMLTableRowElement>(
      'tr[aria-label="Select Infrastructure recovery scenario"]',
    );
    await act(() => {
      infrastructureRow?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    const failoverChecks = container.querySelector(".failover-checks");
    expect(failoverChecks?.textContent).toContain("Proven non-acceptance");
    expect(failoverChecks?.textContent).toContain("same idempotency key");
    expect(failoverChecks?.textContent).toContain("stopped without a second dispatch");
  });

  it("shows individually compliant agents rejected by the aggregate limit", async () => {
    await act(async () => {
      root.render(<App />);
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    const operationsButton = Array.from(
      container.querySelectorAll<HTMLButtonElement>("button"),
    ).find((button) => button.textContent?.trim() === "Operations");
    await act(() => {
      operationsButton?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });
    const agentRow = container.querySelector<HTMLTableRowElement>(
      'tr[aria-label="Select Agentic payment scenario"]',
    );
    await act(() => {
      agentRow?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    const aggregateChecks = container.querySelector(
      '[aria-label="Aggregate exposure checks"]',
    );
    expect(aggregateChecks?.textContent).toContain("Institution limit: 60");
    expect(aggregateChecks?.textContent).toContain("agent-a: 25 payment after 0 exposure · GO");
    expect(aggregateChecks?.textContent).toContain("agent-b: 25 payment after 25 exposure · GO");
    expect(aggregateChecks?.textContent).toContain(
      "agent-c: 25 payment after 50 exposure · NO_GO",
    );
    expect(aggregateChecks?.textContent).toContain(
      "INSTITUTIONAL EXPOSURE LIMIT EXCEEDED",
    );
  });

  it("describes the maker-checker API boundary in the hosted workspace", async () => {
    await act(async () => {
      root.render(<App />);
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    const policies = Array.from(container.querySelectorAll("button")).find(
      (button) => button.textContent?.trim() === "Policies",
    );
    await act(() => policies?.click());

    expect(container.textContent).toContain("Maker-checker recovery");
    expect(container.textContent).toContain("API REFERENCE ONLY");
    expect(container.textContent).toContain(
      "is not connected to this static workspace",
    );
  });

  it("exposes readiness and evaluation without an execution action", async () => {
    await act(async () => {
      root.render(<App />);
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    const liveApi = Array.from(container.querySelectorAll("button")).find(
      (button) => button.textContent?.trim() === "Live API",
    );
    await act(() => liveApi?.click());

    expect(container.querySelector('input[type="password"]')).not.toBeNull();
    expect(container.querySelector("#api-request-json")).not.toBeNull();
    expect(container.textContent).toContain("Sign in through your identity provider");
    expect(container.textContent).toContain("Authorization code with PKCE");
    expect(container.textContent).toContain("/oauth-callback.html");
    expect(container.textContent).toContain("not saved in browser storage");
    expect(
      Array.from(container.querySelectorAll("button")).some((button) =>
        button.textContent?.toLowerCase().includes("execute"),
      ),
    ).toBe(false);
  });

  it("remembers connection settings for the session without storing access tokens", async () => {
    await act(async () => {
      root.render(<ApiWorkspace />);
    });
    const setInput = (input: HTMLInputElement, value: string) => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(
        input,
        value,
      );
      input.dispatchEvent(new Event("input", { bubbles: true }));
    };
    const inputs = container.querySelectorAll<HTMLInputElement>("input");
    setInput(inputs[0], "https://api.institution.example");
    setInput(inputs[1], "https://identity.institution.example/tenant");
    setInput(inputs[2], "operator-spa");
    setInput(inputs[3], "https://api.institution.example");
    setInput(inputs[4], "openid evaluate");
    setInput(inputs[5], "temporary-access-token");

    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    const saved = sessionStorage.getItem("continuity.api-connection.v1");
    expect(saved).toContain("https://api.institution.example");
    expect(saved).toContain("operator-spa");
    expect(saved).not.toContain("temporary-access-token");

    await act(() => root.unmount());
    root = createRoot(container);
    await act(async () => {
      root.render(<ApiWorkspace />);
    });
    expect(container.querySelector<HTMLInputElement>("input[type='url']")?.value).toBe(
      "https://api.institution.example",
    );
    expect(container.querySelector<HTMLInputElement>("input[type='password']")?.value).toBe("");
  });

  it("uses optional public Vite settings as first-visit defaults", async () => {
    vi.stubEnv("VITE_CONTINUITY_API_URL", "https://api.build.example");
    vi.stubEnv("VITE_CONTINUITY_OIDC_ISSUER", "https://identity.build.example/tenant");
    vi.stubEnv("VITE_CONTINUITY_OIDC_CLIENT_ID", "build-operator-spa");
    vi.stubEnv("VITE_CONTINUITY_OIDC_RESOURCE", "https://api.build.example/resource");
    vi.stubEnv("VITE_CONTINUITY_OIDC_SCOPES", "openid evaluate inspect");
    await act(async () => {
      root.render(<ApiWorkspace />);
    });
    const inputs = container.querySelectorAll<HTMLInputElement>("input");
    expect(inputs[0].value).toBe("https://api.build.example");
    expect(inputs[1].value).toBe("https://identity.build.example/tenant");
    expect(inputs[2].value).toBe("build-operator-spa");
    expect(inputs[3].value).toBe("https://api.build.example/resource");
    expect(inputs[4].value).toBe("openid evaluate inspect");
  });

  it("discards an OIDC response if the configured API origin changes", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      headers: { get: () => "application/json" },
      json: async () => ({
        issuer: "https://identity.example.org/tenant",
        authorization_endpoint: "https://identity.example.org/authorize",
        token_endpoint: "https://identity.example.org/token",
        jwks_uri: "https://identity.example.org/keys",
      }),
    });
    vi.stubGlobal("fetch", fetchMock);
    const replacePopupLocation = vi.fn();
    const popup = {
      closed: false,
      location: { replace: replacePopupLocation },
      close: vi.fn(),
    } as unknown as Window;
    vi.spyOn(window, "open").mockReturnValue(popup);
    const setInput = (input: HTMLInputElement, value: string) => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(
        input,
        value,
      );
      input.dispatchEvent(new Event("input", { bubbles: true }));
    };

    await act(async () => {
      root.render(<ApiWorkspace />);
    });
    const inputs = container.querySelectorAll<HTMLInputElement>("input");
    setInput(inputs[0], "https://api-a.example.org");
    setInput(inputs[1], "https://identity.example.org/tenant");
    setInput(inputs[2], "continuity-spa");
    const signIn = Array.from(container.querySelectorAll("button")).find(
      (button) => button.textContent?.trim() === "Sign in",
    );
    await act(async () => {
      signIn?.click();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    const authorizationUrl = new URL(
      replacePopupLocation.mock.calls[0][0],
    );
    expect(authorizationUrl.searchParams.get("code_challenge_method")).toBe("S256");

    await act(async () => {
      setInput(inputs[0], "https://api-b.example.org");
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: window.location.origin,
          source: popup,
          data: {
            type: "continuity-oidc-callback",
            code: "auth-code",
            state: authorizationUrl.searchParams.get("state"),
          },
        }),
      );
    });

    expect(container.textContent).toContain("API origin changed during sign-in");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(popup.close).toHaveBeenCalled();
  });
});
