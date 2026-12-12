type PublicConfig = Record<string, string | undefined>;

function parseUrl(value: string, name: string, errors: string[]): URL | null {
  try {
    return new URL(value);
  } catch {
    errors.push(`${name} must be a complete URL.`);
    return null;
  }
}

function isLoopback(hostname: string): boolean {
  return ["localhost", "127.0.0.1", "::1", "[::1]"].includes(
    hostname.toLowerCase(),
  );
}

export function validatePublicConnectionSettings(config: PublicConfig): void {
  const errors: string[] = [];
  const apiUrl = config.VITE_CONTINUITY_API_URL?.trim();
  if (apiUrl) {
    const parsed = parseUrl(apiUrl, "VITE_CONTINUITY_API_URL", errors);
    if (
      parsed &&
      (!(["https:", ...(isLoopback(parsed.hostname) ? ["http:"] : [])].includes(
        parsed.protocol,
      )) ||
        parsed.username ||
        parsed.password ||
        parsed.search ||
        parsed.hash ||
        !["", "/"].includes(parsed.pathname))
    ) {
      errors.push(
        "VITE_CONTINUITY_API_URL must be an HTTPS origin without a path, query, fragment, or credentials (HTTP is allowed only for loopback).",
      );
    }
  }

  const issuer = config.VITE_CONTINUITY_OIDC_ISSUER?.trim();
  if (issuer) {
    const parsed = parseUrl(issuer, "VITE_CONTINUITY_OIDC_ISSUER", errors);
    if (
      parsed &&
      (parsed.protocol !== "https:" ||
        parsed.username ||
        parsed.password ||
        parsed.search ||
        parsed.hash)
    ) {
      errors.push(
        "VITE_CONTINUITY_OIDC_ISSUER must use HTTPS and contain no query, fragment, or embedded credentials.",
      );
    }
  }

  const clientId = config.VITE_CONTINUITY_OIDC_CLIENT_ID?.trim();
  if (clientId && clientId.length > 256) {
    errors.push("VITE_CONTINUITY_OIDC_CLIENT_ID must be 256 characters or fewer.");
  }

  const scopes = config.VITE_CONTINUITY_OIDC_SCOPES?.trim();
  if (scopes) {
    const scopeSet = new Set(scopes.split(/\s+/));
    if (!scopeSet.has("openid") || !scopeSet.has("evaluate")) {
      errors.push(
        "VITE_CONTINUITY_OIDC_SCOPES must include both openid and evaluate.",
      );
    }
  }

  if (errors.length > 0) {
    throw new Error(`Invalid public workspace configuration:\n- ${errors.join("\n- ")}`);
  }
}
