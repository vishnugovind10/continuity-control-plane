export type ApiReadiness = {
  status: "ready";
  deployment_profile: "reference" | "integrated";
  snapshot_provider: string;
  execution_adapter: string;
};

export function normalizeApiBaseUrl(value: string): string {
  const trimmed = value.trim().replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Enter a complete API URL, such as https://api.example.org.");
  }
  const local = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(
    parsed.hostname.toLowerCase(),
  );
  if (
    !["https:", ...(local ? ["http:"] : [])].includes(parsed.protocol) ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    (parsed.pathname !== "/" && parsed.pathname !== "")
  ) {
    throw new Error(
      "Use an HTTPS API origin without a path, query, or embedded credentials. HTTP is allowed only for localhost.",
    );
  }
  return parsed.origin;
}

async function responseJson(response: Response): Promise<unknown> {
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new Error(`API returned a non-JSON response (${response.status}).`);
  }
  const body: unknown = await response.json();
  if (!response.ok) {
    const detail =
      typeof body === "object" && body !== null && "detail" in body
        ? String(body.detail)
        : `Request failed (${response.status}).`;
    throw new Error(detail);
  }
  return body;
}

export async function checkApiReadiness(
  baseUrl: string,
): Promise<ApiReadiness> {
  const origin = normalizeApiBaseUrl(baseUrl);
  let response: Response;
  try {
    response = await fetch(`${origin}/ready`, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(8000),
      redirect: "error",
      credentials: "omit",
    });
  } catch {
    throw new Error(
      "Could not reach the API. Check the URL, network access, and the API's allowed browser origins.",
    );
  }
  const body = await responseJson(response);
  if (
    typeof body !== "object" ||
    body === null ||
    !("status" in body) ||
    body.status !== "ready" ||
    !("deployment_profile" in body) ||
    !(body.deployment_profile === "reference" || body.deployment_profile === "integrated") ||
    !("snapshot_provider" in body) ||
    !("execution_adapter" in body)
  ) {
    throw new Error("The endpoint did not return a valid Continuity readiness response.");
  }
  return body as ApiReadiness;
}

export async function evaluateIntent(
  baseUrl: string,
  token: string,
  requestBody: unknown,
): Promise<unknown> {
  const origin = normalizeApiBaseUrl(baseUrl);
  if (!token.trim()) throw new Error("Enter a bearer token with the evaluate scope.");
  let response: Response;
  try {
    response = await fetch(`${origin}/v1/intents/evaluate`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token.trim()}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(requestBody),
      signal: AbortSignal.timeout(15000),
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
    });
  } catch {
    throw new Error(
      "The evaluation request could not reach the API. Check network access and allowed browser origins.",
    );
  }
  return responseJson(response);
}
