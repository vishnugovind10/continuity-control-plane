import { useState } from "react";
import type { FormEvent } from "react";
import { checkApiReadiness, evaluateIntent } from "./apiClient";
import type { ApiReadiness } from "./apiClient";

const exampleRequest = {
  intent: {
    intent_id: "intent-browser-evaluation-example",
    intent_type: "asset_transfer",
    initiator: "operations-service",
    beneficiary: "beneficiary-example",
    resource_id: "treasury-wallet-example",
    action: "transfer",
    asset: "SYNTH-CASH",
    amount: "10.00",
    unit: "SYNTH",
    domain: "institutional-ledger-example",
    created_at: "2026-01-01T10:00:00Z",
    expires_at: "2099-01-01T10:00:00Z",
    correlation_id: "correlation-browser-example",
    evidence_refs: [],
  },
};

export default function ApiWorkspace() {
  const [apiUrl, setApiUrl] = useState("");
  const [token, setToken] = useState("");
  const [requestJson, setRequestJson] = useState(
    JSON.stringify(exampleRequest, null, 2),
  );
  const [readiness, setReadiness] = useState<ApiReadiness | null>(null);
  const [result, setResult] = useState<unknown>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const connect = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const status = await checkApiReadiness(apiUrl);
      setReadiness(status);
    } catch (reason) {
      setReadiness(null);
      setError(reason instanceof Error ? reason.message : "API connection failed.");
    } finally {
      setBusy(false);
    }
  };

  const runEvaluation = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const requestBody: unknown = JSON.parse(requestJson);
      if (
        typeof requestBody !== "object" ||
        requestBody === null ||
        !("intent" in requestBody)
      ) {
        throw new Error('Request JSON must be an object containing an "intent".');
      }
      setResult(await evaluateIntent(apiUrl, token, requestBody));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Intent evaluation failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="api-workspace" aria-labelledby="api-workspace-title">
      <div className="api-intro">
        <span className="eyebrow">Institution managed endpoint</span>
        <h2 id="api-workspace-title">Evaluate an intent</h2>
        <p>
          Connect to an institution operated Continuity API to request a live
          policy decision. This page only evaluates intent; it does not dispatch
          a transaction.
        </p>
      </div>

      <form className="api-connect" onSubmit={connect}>
        <label>
          API origin
          <input
            type="url"
            inputMode="url"
            autoComplete="url"
            placeholder="https://continuity-api.institution.example"
            value={apiUrl}
            onChange={(event) => {
              setApiUrl(event.target.value);
              setReadiness(null);
              setResult(null);
            }}
            required
          />
        </label>
        <label>
          Bearer token
          <input
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder="Token with evaluate scope"
            value={token}
            onChange={(event) => setToken(event.target.value)}
          />
        </label>
        <button className="primary" type="submit" disabled={busy}>
          {busy ? "Checking…" : "Check API"}
        </button>
        {readiness && (
          <div className="api-connected" role="status">
            <span className="live-dot" /> API ready · snapshot{" "}
            {readiness.snapshot_provider} · execution {readiness.execution_adapter}
          </div>
        )}
      </form>

      <div className="api-security-note">
        <strong>Credential handling</strong>
        <span>
          The token stays in this page's memory and is sent only to the API
          origin above. It is not saved in browser storage. Refreshing clears it.
          Configure the API to allow this site's origin before connecting.
        </span>
      </div>

      <form className="api-evaluate" onSubmit={runEvaluation}>
        <div className="section-head">
          <div>
            <h3>Evaluation request</h3>
            <p>
              Provide an intent. If the API does not use an operational snapshot
              provider, include its signed mandate fields too.
            </p>
          </div>
          <button
            className="secondary"
            type="submit"
            disabled={busy || !readiness || !token.trim()}
          >
            {busy ? "Working…" : "Evaluate intent"}
          </button>
        </div>
        <label className="request-label" htmlFor="api-request-json">
          Request JSON
        </label>
        <textarea
          id="api-request-json"
          spellCheck={false}
          value={requestJson}
          onChange={(event) => setRequestJson(event.target.value)}
          rows={18}
        />
      </form>

      {error && (
        <p className="api-error" role="alert">
          {error}
        </p>
      )}
      {result !== null && (
        <section className="api-result" aria-label="Evaluation result">
          <h3>API decision</h3>
          <pre>{JSON.stringify(result, null, 2)}</pre>
        </section>
      )}
      <p className="api-boundary">
        A <code>GO</code> evaluation is a time-bound policy result, not an execution
        authorization by itself. The authenticated API applies its own scopes,
        trusted snapshot configuration and policy checks.
      </p>
    </section>
  );
}
