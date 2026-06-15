/**
 * XAA discovery (RFC 9728 Protected Resource Metadata + RFC 8414 Authorization
 * Server Metadata).
 *
 * Two things the Cross-App Access chain needs that the MCP SDK does not expose:
 *  1. the system authorization server's issuer URL — used as the `audience` of
 *     the ID-JAG minted at the IdP (RFC 8693 token exchange);
 *  2. the IdP's token endpoint — where that ID-JAG is minted.
 *
 * PRM is fetched path-aware: for an MCP endpoint at `<origin>/mcp` the metadata
 * lives at `<origin>/.well-known/oauth-protected-resource/mcp` and its
 * `resource` equals the exact MCP URL. A bare-origin probe fails for a
 * path-containing endpoint, so we always include the path.
 *
 * AS-metadata validation is deliberately liberal: a `jwt-bearer`-only server may
 * omit `authorization_endpoint`, so we never require it.
 */

const JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";

export interface ProtectedResourceMetadata {
  resource: string;
  authorizationServers: string[];
  scopesSupported: string[];
}

export interface AuthorizationServerMetadata {
  issuer: string;
  tokenEndpoint: string;
  authorizationEndpoint?: string;
  grantTypesSupported: string[];
  codeChallengeMethodsSupported: string[];
  tokenEndpointAuthMethodsSupported: string[];
}

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

const DEFAULT_TTL_MS = 5 * 60 * 1000;
const prmCache = new Map<string, CacheEntry<ProtectedResourceMetadata>>();
const asCache = new Map<string, CacheEntry<AuthorizationServerMetadata>>();

/** Clear discovery caches (test hook). */
export function clearXaaDiscoveryCache(): void {
  prmCache.clear();
  asCache.clear();
}

function now(): number {
  return Date.now();
}

async function fetchJson(url: string): Promise<Record<string, unknown>> {
  const response = await fetch(url, { headers: { Accept: "application/json" } });
  if (!response.ok) {
    throw new Error(`XAA discovery failed: GET ${url} returned ${response.status}`);
  }
  return (await response.json()) as Record<string, unknown>;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

/**
 * Build the path-aware PRM URL for an MCP endpoint URL.
 * `https://host/mcp` -> `https://host/.well-known/oauth-protected-resource/mcp`
 * `https://host/`    -> `https://host/.well-known/oauth-protected-resource`
 */
export function buildProtectedResourceMetadataUrl(mcpUrl: string): string {
  const url = new URL(mcpUrl);
  let pathname = url.pathname;
  if (pathname.endsWith("/")) pathname = pathname.slice(0, -1);
  return `${url.origin}/.well-known/oauth-protected-resource${pathname}`;
}

export async function discoverProtectedResource(mcpUrl: string): Promise<ProtectedResourceMetadata> {
  const prmUrl = buildProtectedResourceMetadataUrl(mcpUrl);
  const cached = prmCache.get(prmUrl);
  if (cached && cached.expiresAt > now()) return cached.value;

  const raw = await fetchJson(prmUrl);
  const authorizationServers = asStringArray(raw.authorization_servers);
  if (authorizationServers.length === 0) {
    throw new Error(`Protected resource metadata at ${prmUrl} has no authorization_servers`);
  }
  const metadata: ProtectedResourceMetadata = {
    resource: typeof raw.resource === "string" ? raw.resource : mcpUrl,
    authorizationServers,
    scopesSupported: asStringArray(raw.scopes_supported),
  };
  prmCache.set(prmUrl, { value: metadata, expiresAt: now() + DEFAULT_TTL_MS });
  return metadata;
}

function buildAuthorizationServerMetadataUrls(issuer: string): string[] {
  const url = new URL(issuer);
  let pathname = url.pathname;
  if (pathname.endsWith("/")) pathname = pathname.slice(0, -1);
  if (pathname === "") {
    return [
      `${url.origin}/.well-known/oauth-authorization-server`,
      `${url.origin}/.well-known/openid-configuration`,
    ];
  }
  // RFC 8414 inserts the well-known segment before the issuer path; OIDC
  // Discovery 1.0 appends it. Try both so we interoperate with either.
  return [
    `${url.origin}/.well-known/oauth-authorization-server${pathname}`,
    `${url.origin}/.well-known/openid-configuration${pathname}`,
    `${url.origin}${pathname}/.well-known/openid-configuration`,
  ];
}

/**
 * Fetch and normalize authorization-server metadata for an issuer.
 * `requireJwtBearer` enforces that the server advertises the jwt-bearer grant
 * (used when validating the *system* AS that redeems the ID-JAG).
 */
export async function discoverAuthorizationServer(
  issuer: string,
  options: { requireJwtBearer?: boolean } = {},
): Promise<AuthorizationServerMetadata> {
  const cacheKey = `${issuer}|${options.requireJwtBearer ? "jb" : ""}`;
  const cached = asCache.get(cacheKey);
  if (cached && cached.expiresAt > now()) return cached.value;

  const candidates = buildAuthorizationServerMetadataUrls(issuer);
  let raw: Record<string, unknown> | undefined;
  let lastError: unknown;
  for (const candidate of candidates) {
    try {
      raw = await fetchJson(candidate);
      break;
    } catch (error) {
      lastError = error;
    }
  }
  if (!raw) {
    throw new Error(
      `Could not fetch authorization-server metadata for ${issuer}: ${
        lastError instanceof Error ? lastError.message : String(lastError)
      }`,
    );
  }

  const tokenEndpoint = typeof raw.token_endpoint === "string" ? raw.token_endpoint : undefined;
  if (!tokenEndpoint) {
    throw new Error(`Authorization-server metadata for ${issuer} has no token_endpoint`);
  }
  const grantTypesSupported = asStringArray(raw.grant_types_supported);
  if (options.requireJwtBearer && grantTypesSupported.length > 0 && !grantTypesSupported.includes(JWT_BEARER_GRANT)) {
    throw new Error(
      `System authorization server ${issuer} does not advertise the jwt-bearer grant (grant_types_supported=${grantTypesSupported.join(",")})`,
    );
  }

  const metadata: AuthorizationServerMetadata = {
    issuer: typeof raw.issuer === "string" ? raw.issuer : issuer,
    tokenEndpoint,
    // authorization_endpoint is intentionally optional — jwt-bearer never uses it.
    authorizationEndpoint: typeof raw.authorization_endpoint === "string" ? raw.authorization_endpoint : undefined,
    grantTypesSupported,
    codeChallengeMethodsSupported: asStringArray(raw.code_challenge_methods_supported),
    tokenEndpointAuthMethodsSupported: asStringArray(raw.token_endpoint_auth_methods_supported),
  };
  asCache.set(cacheKey, { value: metadata, expiresAt: now() + DEFAULT_TTL_MS });
  return metadata;
}

export interface XaaTarget {
  /** The system authorization server issuer — the ID-JAG `audience`. */
  audience: string;
  /** The exact resource URL the PRM advertises (RFC 8693 `resource`). */
  resource: string;
  /** Scopes the resource server advertises (informational). */
  scopesSupported: string[];
}

/**
 * Resolve the ID-JAG `audience` for an MCP server: the system authorization
 * server protecting it. Honors an explicit per-server override when discovery
 * is unavailable.
 */
export async function resolveXaaTarget(
  mcpUrl: string,
  override?: { authorizationServer?: string; resource?: string },
): Promise<XaaTarget> {
  if (override?.authorizationServer) {
    return {
      audience: override.authorizationServer,
      resource: override.resource ?? mcpUrl,
      scopesSupported: [],
    };
  }
  const prm = await discoverProtectedResource(mcpUrl);
  return {
    audience: prm.authorizationServers[0],
    resource: override?.resource ?? prm.resource,
    scopesSupported: prm.scopesSupported,
  };
}
