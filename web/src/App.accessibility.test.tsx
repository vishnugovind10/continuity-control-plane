// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";

describe("workspace keyboard interaction", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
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
    expect(container.textContent).toContain("not saved in browser storage");
    expect(
      Array.from(container.querySelectorAll("button")).some((button) =>
        button.textContent?.toLowerCase().includes("execute"),
      ),
    ).toBe(false);
  });
});
