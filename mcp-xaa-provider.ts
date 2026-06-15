/**
 * MCP XAA (Cross-App Access) provider.
 *
 * An OAuthClientProvider whose token is obtained via the ID-JAG chain rather
 * than a plain OAuth grant. Wired into the HTTP transport exactly where the
 * OAuth provider is, so it inherits the SDK's discovery and 401-refresh wiring:
 *
 *  - the SDK discovers the system authorization server (RFC 9728 PRM,
 *    path-aware) and its token endpoint (RFC 8414);
 *  - {@link McpXaaProvider.prepareTokenRequest} mints the ID-JAG at the IdP
 *    (leg 1) and returns the jwt-bearer body;
 *  - the SDK POSTs that to the system AS token endpoint with our client auth
 *    (leg 2), yielding the system access token, which {@link McpXaaProvider.tokens}
 *    then attaches to the MCP transport as the Bearer.
 *
 * The token attached to the transport is the *system* access token (leg-2
 * output), never the ID-JAG (an intermediate assertion, token_type N_A).
 */

import type { AddClientAuthentication, OAuthClientProvider } from "@modelcontextprotocol/sdk/client/auth.js";
import type {
  OAuthClientInformation,
  OAuthClientMetadata,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import type { XaaIdpConnection, XaaServerConfig } from "./types.ts";
import { resolveSecret } from "./utils.ts";
import { acquireIdentity, invalidateIdentity } from "./xaa-identity.ts";
import { discoverAuthorizationServer, resolveXaaTarget } from "./xaa-discovery.ts";
import {
  mintIdJag,
  redeemJwtBearer,
  buildJwtBearerBody,
  type ClientCredentials,
  type SystemToken,
} from "./xaa-token-exchange.ts";
import {
  getAuthForUrl,
  updateTokens,
  clearTokens,
  clearAllCredentials,
  type StoredTokens,
} from "./mcp-auth.ts";
import { logger } from "./logger.ts";

export interface McpXaaConfig {
  /** Per-server system-AS client credentials (the agent's client at the system). */
  client: ClientCredentials;
  /** Optional requested scope for the ID-JAG. Omit to inherit the full held grant. */
  scope?: string;
  /** Per-server discovery overrides. */
  overrides?: XaaServerConfig;
}

export class McpXaaProvider implements OAuthClientProvider {
  private readonly idpClient: ClientCredentials;

  constructor(
    private serverName: string,
    private serverUrl: string,
    private idp: XaaIdpConnection,
    private config: McpXaaConfig,
  ) {
    this.idpClient = {
      clientId: idp.clientId,
      clientSecret: resolveSecret(idp.clientSecret, idp.clientSecretEnv),
    };
  }

  /** XAA is non-interactive — there is no browser redirect at the system AS. */
  get redirectUrl(): string | undefined {
    return undefined;
  }

  get clientMetadata(): OAuthClientMetadata {
    return {
      client_name: "Pi Coding Agent (XAA)",
      client_uri: "https://github.com/nicobailon/pi-mcp-adapter",
      redirect_uris: [],
      grant_types: ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
      token_endpoint_auth_method: this.config.client.clientSecret ? "client_secret_basic" : "none",
      // Carried through to prepareTokenRequest(scope); undefined means "omit scope".
      ...(this.config.scope !== undefined ? { scope: this.config.scope } : {}),
    } as OAuthClientMetadata;
  }

  /** The system-AS client credentials (so the SDK never attempts registration). */
  async clientInformation(): Promise<OAuthClientInformation | undefined> {
    return {
      client_id: this.config.client.clientId,
      client_secret: this.config.client.clientSecret,
    };
  }

  /** No-op: XAA never performs dynamic client registration. */
  async saveClientInformation(): Promise<void> {}

  /** Return the cached system access token, or undefined when missing/expired. */
  async tokens(): Promise<OAuthTokens | undefined> {
    const entry = await getAuthForUrl(this.serverName, this.serverUrl);
    if (!entry?.tokens) return undefined;
    const { accessToken, expiresAt, scope } = entry.tokens;
    if (expiresAt !== undefined && expiresAt <= Date.now() / 1000) {
      return undefined;
    }
    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: expiresAt ? Math.max(0, Math.floor(expiresAt - Date.now() / 1000)) : undefined,
      scope,
    };
  }

  async saveTokens(tokens: OAuthTokens): Promise<void> {
    const stored: StoredTokens = {
      accessToken: tokens.access_token,
      expiresAt: tokens.expires_in ? Date.now() / 1000 + tokens.expires_in : undefined,
      scope: tokens.scope,
    };
    updateTokens(this.serverName, stored, this.serverUrl);
  }

  async invalidateCredentials(type: "all" | "client" | "tokens"): Promise<void> {
    if (type === "all") {
      clearAllCredentials(this.serverName);
      invalidateIdentity(this.idp);
    } else if (type === "tokens") {
      clearTokens(this.serverName);
    }
    // "client" is a no-op: the system-AS client is config-provided, not stored.
  }

  /**
   * Leg 1: acquire identity, resolve the system AS issuer (audience), discover
   * the IdP token endpoint, and mint the ID-JAG. Returns the jwt-bearer body the
   * SDK POSTs to the system AS (leg 2).
   */
  prepareTokenRequest: NonNullable<OAuthClientProvider["prepareTokenRequest"]> = async () => {
    if (!this.idpClient.clientSecret) {
      throw new Error(
        `XAA: no client secret configured for the IdP client "${this.idp.clientId}". ` +
          "Set settings.xaa.clientSecretEnv (or clientSecret).",
      );
    }

    const idToken = await acquireIdentity(this.idp);
    const target = await resolveXaaTarget(this.serverUrl, this.config.overrides);
    const idpMetadata = await discoverAuthorizationServer(this.idp.issuer);

    logger.debug(
      `XAA[${this.serverName}]: minting ID-JAG audience=${target.audience} ` +
        `scope=${this.config.scope ?? "(default held grant)"}`,
    );

    const idJag = await mintIdJag({
      tokenEndpoint: idpMetadata.tokenEndpoint,
      idToken,
      audience: target.audience,
      client: this.idpClient,
      scope: this.config.scope,
      resource: this.config.overrides?.resource,
    });

    return buildJwtBearerBody(idJag);
  };

  /**
   * Run the full XAA chain end-to-end (both legs, ours) and cache the resulting
   * system access token. Used by the on-demand auth path and as a non-SDK entry
   * point; the SDK-driven path uses {@link prepareTokenRequest} instead.
   */
  async ensureSystemToken(): Promise<SystemToken> {
    if (!this.idpClient.clientSecret) {
      throw new Error(
        `XAA: no client secret configured for the IdP client "${this.idp.clientId}". ` +
          "Set settings.xaa.clientSecretEnv (or clientSecret).",
      );
    }

    const idToken = await acquireIdentity(this.idp);
    const target = await resolveXaaTarget(this.serverUrl, this.config.overrides);
    const idpMetadata = await discoverAuthorizationServer(this.idp.issuer);
    const asMetadata = await discoverAuthorizationServer(target.audience, { requireJwtBearer: true });

    logger.debug(
      `XAA[${this.serverName}]: chain audience=${target.audience} ` +
        `idpToken=${idpMetadata.tokenEndpoint} asToken=${asMetadata.tokenEndpoint}`,
    );

    const idJag = await mintIdJag({
      tokenEndpoint: idpMetadata.tokenEndpoint,
      idToken,
      audience: target.audience,
      client: this.idpClient,
      scope: this.config.scope,
      resource: this.config.overrides?.resource,
    });

    const systemToken = await redeemJwtBearer({
      tokenEndpoint: asMetadata.tokenEndpoint,
      idJag,
      client: this.config.client,
      resource: this.config.overrides?.resource ?? target.resource,
    });

    await this.saveTokens({
      access_token: systemToken.accessToken,
      token_type: systemToken.tokenType,
      expires_in: systemToken.expiresIn,
      scope: systemToken.scope,
    });
    return systemToken;
  }

  /** Attach the per-server system-AS client credentials to the jwt-bearer POST. */
  addClientAuthentication: AddClientAuthentication = async (headers, params, _url, metadata) => {
    const client = this.config.client;
    const supportedMethods = metadata?.token_endpoint_auth_methods_supported ?? [];
    const hasSecret = client.clientSecret !== undefined;

    let method: "client_secret_basic" | "client_secret_post" | "none";
    if (supportedMethods.length === 0) {
      method = hasSecret ? "client_secret_basic" : "none";
    } else if (hasSecret && supportedMethods.includes("client_secret_basic")) {
      method = "client_secret_basic";
    } else if (hasSecret && supportedMethods.includes("client_secret_post")) {
      method = "client_secret_post";
    } else if (supportedMethods.includes("none")) {
      method = "none";
    } else {
      method = hasSecret ? "client_secret_basic" : "none";
    }

    if (method === "client_secret_basic") {
      if (!client.clientSecret) {
        throw new Error("XAA: client_secret_basic requires a system-AS client secret");
      }
      headers.set(
        "Authorization",
        `Basic ${Buffer.from(`${client.clientId}:${client.clientSecret}`).toString("base64")}`,
      );
      return;
    }

    if (!params.has("client_id")) {
      params.set("client_id", client.clientId);
    }
    if (method === "client_secret_post" && client.clientSecret && !params.has("client_secret")) {
      params.set("client_secret", client.clientSecret);
    }
  };

  // --- Interactive-flow surface: unused for XAA (non-interactive). ---

  async saveCodeVerifier(): Promise<void> {
    throw new Error("codeVerifier is not used for the XAA flow");
  }

  async codeVerifier(): Promise<string> {
    throw new Error("codeVerifier is not used for the XAA flow");
  }

  async redirectToAuthorization(): Promise<void> {
    throw new Error("redirectToAuthorization is not used for the XAA flow");
  }
}
