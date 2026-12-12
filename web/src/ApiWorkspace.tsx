import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  checkApiReadiness,
  evaluateIntent,
  normalizeApiBaseUrl,
} from "./apiClient";
import type { ApiReadiness } from "./apiClient";
import {
  clearPendingOidcAuthorization,
  exchangeOidcAuthorizationCode,
  prepareOidcAuthorization,
} from "./oidc";
import type { OidcCallbackMessage } from "./oidc";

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

const CONNECTION_SETTINGS_KEY = "continuity.api-connection.v1";

type ConnectionSettings = {
  apiUrl: string;
  issuer: string;
  clientId: string;
  resource: string;
  scopes: string;
};

const defaultConnectionSettings: ConnectionSettings = {
  apiUrl: "",
  issuer: "",
  clientId: "",
  resource: "",
  scopes: "openid evaluate",
};

function buildConnectionSettings(): ConnectionSettings {
  return {
    apiUrl: import.meta.env.VITE_CONTINUITY_API_URL?.trim() ?? "",
    issuer: import.meta.env.VITE_CONTINUITY_OIDC_ISSUER?.trim() ?? "",
    clientId: import.meta.env.VITE_CONTINUITY_OIDC_CLIENT_ID?.trim() ?? "",
    resource: import.meta.env.VITE_CONTINUITY_OIDC_RESOURCE?.trim() ?? "",
    scopes:
      import.meta.env.VITE_CONTINUITY_OIDC_SCOPES?.trim() ||
      defaultConnectionSettings.scopes,
  };
}

function loadConnectionSettings(): ConnectionSettings {
  const defaults = buildConnectionSettings();
  try {
    const raw = sessionStorage.getItem(CONNECTION_SETTINGS_KEY);
    if (!raw) return defaults;
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null) return defaults;
    const settings = parsed as Partial<ConnectionSettings>;
    return {
      apiUrl: typeof settings.apiUrl === "string" ? settings.apiUrl : defaults.apiUrl,
      issuer: typeof settings.issuer === "string" ? settings.issuer : defaults.issuer,
      clientId:
        typeof settings.clientId === "string" ? settings.clientId : defaults.clientId,
      resource:
        typeof settings.resource === "string" ? settings.resource : defaults.resource,
      scopes:
        typeof settings.scopes === "string"
          ? settings.scopes
          : defaults.scopes,
    };
  } catch {
    return defaults;
  }
}

export default function ApiWorkspace() {
  const [savedSettings] = useState(loadConnectionSettings);
  const [apiUrl, setApiUrl] = useState(savedSettings.apiUrl);
  const [issuer, setIssuer] = useState(savedSettings.issuer);
  const [clientId, setClientId] = useState(savedSettings.clientId);
  const [resource, setResource] = useState(savedSettings.resource);
  const [scopes, setScopes] = useState(savedSettings.scopes);
  const [token, setToken] = useState("");
  const [identityStatus, setIdentityStatus] = useState("");
  const [requestJson, setRequestJson] = useState(
    JSON.stringify(exampleRequest, null, 2),
  );
  const [readiness, setReadiness] = useState<ApiReadiness | null>(null);
  const [result, setResult] = useState<unknown>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const popupRef = useRef<Window | null>(null);
  const popupMonitorRef = useRef<number | null>(null);
  const apiUrlRef = useRef(apiUrl);
  const signInApiOriginRef = useRef("");

  useEffect(() => {
    try {
      sessionStorage.setItem(
        CONNECTION_SETTINGS_KEY,
        JSON.stringify({ apiUrl, issuer, clientId, resource, scopes }),
      );
    } catch {
      // Session storage is optional; keep the connection form usable when unavailable.
    }
  }, [apiUrl, issuer, clientId, resource, scopes]);

  const stopPopupMonitor = () => {
    if (popupMonitorRef.current !== null) {
      window.clearInterval(popupMonitorRef.current);
      popupMonitorRef.current = null;
    }
  };

  useEffect(() => {
    const onMessage = (event: MessageEvent<unknown>) => {
      if (event.origin !== window.location.origin || event.source !== popupRef.current) {
        return;
      }
      const message = event.data as Partial<OidcCallbackMessage> | null;
      if (
        !message ||
        message.type !== "continuity-oidc-callback" ||
        (message.code !== undefined && typeof message.code !== "string") ||
        (message.state !== undefined && typeof message.state !== "string") ||
        (message.error !== undefined && typeof message.error !== "string")
      ) {
        return;
      }
      stopPopupMonitor();
      popupRef.current?.close();
      popupRef.current = null;
      let currentApiOrigin = "";
      try {
        currentApiOrigin = apiUrlRef.current.trim()
          ? normalizeApiBaseUrl(apiUrlRef.current)
          : "";
      } catch {
        currentApiOrigin = "invalid";
      }
      if (currentApiOrigin !== signInApiOriginRef.current) {
        clearPendingOidcAuthorization();
        setToken("");
        setIdentityStatus("");
        setError("API origin changed during sign-in. Start sign-in again for the selected API.");
        return;
      }
      setBusy(true);
      setError("");
      const redirectUri = new URL("oauth-callback.html", `${window.location.origin}/`).href;
      void exchangeOidcAuthorizationCode(message as OidcCallbackMessage, redirectUri)
        .then((accessToken) => {
          setToken(accessToken);
          setIdentityStatus(
            "Access token received in memory. The Continuity API validates issuer, audience, tenant, expiry, and scopes.",
          );
        })
        .catch((reason: unknown) => {
          setToken("");
          setIdentityStatus("");
          setError(reason instanceof Error ? reason.message : "Sign-in failed.");
        })
        .finally(() => setBusy(false));
    };
    window.addEventListener("message", onMessage);
    return () => {
      window.removeEventListener("message", onMessage);
      stopPopupMonitor();
      if (popupRef.current && !popupRef.current.closed) popupRef.current.close();
      popupRef.current = null;
      clearPendingOidcAuthorization();
    };
  }, []);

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

  const signIn = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    setIdentityStatus("");
    setToken("");
    clearPendingOidcAuthorization();
    try {
      signInApiOriginRef.current = apiUrl.trim() ? normalizeApiBaseUrl(apiUrl) : "";
    } catch (reason) {
      setBusy(false);
      setError(reason instanceof Error ? reason.message : "API origin is invalid.");
      return;
    }
    let popup: Window | null;
    try {
      popup = window.open(
        "about:blank",
        "continuity-identity",
        "popup,width=520,height=720",
      );
    } catch {
      setBusy(false);
      setError("The browser blocked the sign-in window. Allow pop-ups from this site and retry.");
      return;
    }
    if (!popup) {
      setBusy(false);
      setError("Allow a sign-in window from this site, then try again.");
      return;
    }
    popupRef.current = popup;
    popupMonitorRef.current = window.setInterval(() => {
      if (popup.closed && popupRef.current === popup) {
        stopPopupMonitor();
        popupRef.current = null;
        clearPendingOidcAuthorization();
        setBusy(false);
        setError("Sign-in window was closed before authentication completed.");
      }
    }, 500);
    try {
      const redirectUri = new URL("oauth-callback.html", `${window.location.origin}/`).href;
      const authorizationUrl = await prepareOidcAuthorization(
        { issuer, clientId, resource, scope: scopes },
        redirectUri,
      );
      if (popup.closed) {
        stopPopupMonitor();
        popupRef.current = null;
        clearPendingOidcAuthorization();
        return;
      }
      popup.location.replace(authorizationUrl);
    } catch (reason) {
      stopPopupMonitor();
      clearPendingOidcAuthorization();
      popup.close();
      popupRef.current = null;
      setError(reason instanceof Error ? reason.message : "Could not start sign-in.");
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
              apiUrlRef.current = event.target.value;
              setApiUrl(event.target.value);
              setReadiness(null);
              setResult(null);
              setToken("");
              setIdentityStatus("");
            }}
            required
          />
        </label>
        <button className="primary" type="submit" disabled={busy}>
          {busy ? "Checking…" : "Check API"}
        </button>
        {readiness && (
          <div className="api-connected" role="status">
            <span className="live-dot" /> API ready · {readiness.deployment_profile} profile ·
            {" "}snapshot {readiness.snapshot_provider} · execution {readiness.execution_adapter}
          </div>
        )}
      </form>

      <form className="oidc-connect" onSubmit={signIn}>
        <div className="section-head">
          <div>
            <h3>Sign in through your identity provider</h3>
            <p>
              Authorization code with PKCE. The provider issues an API access
              token; Continuity verifies it on the next API request.
            </p>
          </div>
          <button className="secondary" type="submit" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </div>
        <div className="oidc-fields">
          <label>
            Identity provider issuer
            <input
              type="url"
              autoComplete="url"
              placeholder="https://identity.institution.example/tenant"
              value={issuer}
              onChange={(event) => {
                setIssuer(event.target.value);
                setToken("");
                setIdentityStatus("");
              }}
              required
            />
          </label>
          <label>
            Public client ID
            <input
              autoComplete="off"
              value={clientId}
              onChange={(event) => {
                setClientId(event.target.value);
                setToken("");
                setIdentityStatus("");
              }}
              required
            />
          </label>
          <label>
            API resource (optional)
            <input
              value={resource}
              onChange={(event) => {
                setResource(event.target.value);
                setToken("");
                setIdentityStatus("");
              }}
              placeholder="https://continuity-api.institution.example"
            />
          </label>
          <label>
            Requested scopes
            <input
              value={scopes}
              onChange={(event) => {
                setScopes(event.target.value);
                setToken("");
                setIdentityStatus("");
              }}
              required
            />
          </label>
        </div>
        <p className="oidc-redirect">
          Register this redirect URI in the public client:{" "}
          <code>
            {new URL("oauth-callback.html", `${window.location.origin}/`).href}
          </code>
        </p>
      </form>

      <details className="manual-token">
        <summary>Use a scoped bearer token manually</summary>
        <label>
          Bearer token
          <input
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder="Token with evaluate scope"
            value={token}
            onChange={(event) => {
              setToken(event.target.value);
              setIdentityStatus("");
            }}
          />
        </label>
      </details>

      {identityStatus && (
        <p className="api-connected" role="status">
          <span className="live-dot" /> {identityStatus}{" "}
          <button
            className="clear-token"
            type="button"
            onClick={() => {
              setToken("");
              setIdentityStatus("");
            }}
          >
            Clear access token
          </button>
        </p>
      )}

      <div className="api-security-note">
        <strong>Credential handling</strong>
        <span>
          The access token stays in page memory and is sent only to the API
          origin above. It is not saved in browser storage. API and identity
          connection settings are saved in session storage for this tab; changing
          identity settings clears the current token. A short-lived PKCE verifier
          also stays in session storage for the sign-in round trip. Configure the
          API and identity provider to allow this site's origin.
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
