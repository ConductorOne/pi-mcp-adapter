/**
 * XAA token exchange (the two on-the-wire legs of Cross-App Access).
 *
 * Leg 1 — mint the ID-JAG at the IdP (RFC 8693 token exchange):
 *   grant_type=urn:ietf:params:oauth:grant-type:token-exchange
 *   requested_token_type=urn:ietf:params:oauth:token-type:id-jag
 *   subject_token=<id_token>, subject_token_type=...:id_token
 *   audience=<system AS issuer>, optional scope/resource
 *   authenticated as the confidential IdP client (Basic or POST; no private_key_jwt).
 *
 * Leg 2 — redeem the ID-JAG at the system AS (RFC 7523 jwt-bearer):
 *   grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
 *   assertion=<ID-JAG>
 *   authenticated with the per-server system-AS client credentials.
 *
 * The transport (MCP SDK) performs leg 2 itself once {@link buildJwtBearerBody}
 * supplies the assertion; {@link redeemJwtBearer} is the standalone equivalent
 * used by the on-demand auth path.
 */

export const TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
export const ID_JAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
export const ID_TOKEN_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token";
export const JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";

export interface ClientCredentials {
  clientId: string;
  clientSecret?: string;
}

export interface MintIdJagParams {
  /** The IdP token endpoint (discovered from the issuer). */
  tokenEndpoint: string;
  /** The subject id_token. */
  idToken: string;
  /** The system authorization server issuer (ID-JAG `aud`). */
  audience: string;
  /** Confidential IdP client used to authenticate the exchange. */
  client: ClientCredentials;
  /** Optional requested scope. Omit to inherit the subject's full held grant. */
  scope?: string;
  /** Optional RFC 8693 `resource` (must be allow-listed by the resource server). */
  resource?: string;
  fetchFn?: typeof fetch;
}

function applyClientAuth(headers: Headers, body: URLSearchParams, client: ClientCredentials): void {
  if (client.clientSecret) {
    headers.set(
      "Authorization",
      `Basic ${Buffer.from(`${client.clientId}:${client.clientSecret}`).toString("base64")}`,
    );
  } else {
    body.set("client_id", client.clientId);
  }
}

async function parseTokenError(response: Response): Promise<string> {
  const text = await response.text().catch(() => "");
  try {
    const json = JSON.parse(text) as { error?: string; error_description?: string };
    if (json.error) {
      return json.error_description ? `${json.error}: ${json.error_description}` : json.error;
    }
  } catch {
    // not JSON
  }
  return text || `HTTP ${response.status}`;
}

/**
 * Mint an ID-JAG via RFC 8693 token exchange at the IdP.
 * @returns the ID-JAG (the response `access_token`, with `token_type` N_A).
 */
export async function mintIdJag(params: MintIdJagParams): Promise<string> {
  const body = new URLSearchParams({
    grant_type: TOKEN_EXCHANGE_GRANT,
    requested_token_type: ID_JAG_TOKEN_TYPE,
    subject_token: params.idToken,
    subject_token_type: ID_TOKEN_TOKEN_TYPE,
    audience: params.audience,
  });
  if (params.scope) body.set("scope", params.scope);
  if (params.resource) body.set("resource", params.resource);

  const headers = new Headers({
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  });
  applyClientAuth(headers, body, params.client);

  const response = await (params.fetchFn ?? fetch)(params.tokenEndpoint, {
    method: "POST",
    headers,
    body,
  });
  if (!response.ok) {
    throw new Error(`ID-JAG token exchange failed: ${await parseTokenError(response)}`);
  }
  const json = (await response.json()) as { access_token?: string };
  if (!json.access_token) {
    throw new Error("ID-JAG token exchange returned no access_token");
  }
  return json.access_token;
}

/** Build the jwt-bearer token request body for the system AS (leg 2). */
export function buildJwtBearerBody(idJag: string): URLSearchParams {
  return new URLSearchParams({
    grant_type: JWT_BEARER_GRANT,
    assertion: idJag,
  });
}

export interface RedeemJwtBearerParams {
  /** The system AS token endpoint. */
  tokenEndpoint: string;
  /** The ID-JAG assertion to redeem. */
  idJag: string;
  /** The per-server system-AS client credentials. */
  client: ClientCredentials;
  /** Optional RFC 8693 `resource` echoed to the AS. */
  resource?: string;
  fetchFn?: typeof fetch;
}

export interface SystemToken {
  accessToken: string;
  tokenType: string;
  expiresIn?: number;
  scope?: string;
}

/**
 * Redeem an ID-JAG at the system AS via the jwt-bearer grant (leg 2).
 * @returns the system access token attached to the MCP transport.
 */
export async function redeemJwtBearer(params: RedeemJwtBearerParams): Promise<SystemToken> {
  const body = buildJwtBearerBody(params.idJag);
  if (params.resource) body.set("resource", params.resource);

  const headers = new Headers({
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  });
  applyClientAuth(headers, body, params.client);

  const response = await (params.fetchFn ?? fetch)(params.tokenEndpoint, {
    method: "POST",
    headers,
    body,
  });
  if (!response.ok) {
    throw new Error(`jwt-bearer redemption failed: ${await parseTokenError(response)}`);
  }
  const json = (await response.json()) as {
    access_token?: string;
    token_type?: string;
    expires_in?: number;
    scope?: string;
  };
  if (!json.access_token) {
    throw new Error("jwt-bearer redemption returned no access_token");
  }
  return {
    accessToken: json.access_token,
    tokenType: json.token_type ?? "Bearer",
    expiresIn: json.expires_in,
    scope: json.scope,
  };
}
