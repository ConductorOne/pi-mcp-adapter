/**
 * XAA identity acquisition.
 *
 * The subject id_token presented to the IdP's token exchange. Two modes:
 *  - "id-token": a pre-obtained id_token supplied via env/inline config. The
 *    headless / CI path, and the only fully non-interactive one.
 *  - "browser": an interactive OIDC authorization_code + PKCE sign-in against
 *    the IdP issuer, reusing the loopback callback server. For attended TUI use.
 *
 * Per the ID-JAG contract the subject id_token's `aud` must equal the client id
 * that authenticates the token exchange; we surface a clear warning when the
 * supplied token does not satisfy that.
 */

import { createHash, randomBytes } from "node:crypto";
import open from "open";
import type { XaaIdpConnection } from "./types.ts";
import { resolveSecret } from "./utils.ts";
import { discoverAuthorizationServer } from "./xaa-discovery.ts";
import {
  ensureCallbackServer,
  waitForCallback,
  cancelPendingCallback,
  releaseCallbackServer,
} from "./mcp-callback-server.ts";
import { logger } from "./logger.ts";

const DEFAULT_BROWSER_CALLBACK_PORT = 19877;

interface CachedIdentity {
  idToken: string;
  expiresAt?: number; // epoch seconds
}

// Browser-acquired id_tokens are cached in-process, keyed by issuer|clientId.
const identityCache = new Map<string, CachedIdentity>();

export function clearXaaIdentityCache(): void {
  identityCache.clear();
}

function base64UrlDecode(segment: string): string {
  return Buffer.from(segment.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
}

/** Decode a JWT's claims without verifying the signature (clients never verify). */
export function decodeJwtClaims(token: string): Record<string, unknown> | undefined {
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  try {
    return JSON.parse(base64UrlDecode(parts[1])) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function audienceMatches(aud: unknown, clientId: string): boolean {
  if (typeof aud === "string") return aud === clientId;
  if (Array.isArray(aud)) return aud.some((value) => value === clientId);
  return false;
}

function expiryOf(token: string): number | undefined {
  const claims = decodeJwtClaims(token);
  const exp = claims?.exp;
  return typeof exp === "number" ? exp : undefined;
}

function isExpired(expiresAt: number | undefined, skewSeconds = 30): boolean {
  if (expiresAt === undefined) return false;
  return expiresAt <= Date.now() / 1000 + skewSeconds;
}

function validateAudience(idToken: string, clientId: string): void {
  const claims = decodeJwtClaims(idToken);
  if (claims && !audienceMatches(claims.aud, clientId)) {
    logger.warn(
      `XAA: subject id_token aud (${JSON.stringify(claims.aud)}) does not include the configured ` +
        `IdP clientId (${clientId}); the token exchange will likely be rejected. ` +
        `Obtain the id_token for that client.`,
    );
  }
}

function resolveIdTokenFromConfig(idp: XaaIdpConnection): string | undefined {
  const identity = idp.identity;
  if (!identity) return undefined;
  if (identity.idToken !== undefined && identity.idToken !== "") return identity.idToken;
  if (identity.idTokenEnv) {
    const value = process.env[identity.idTokenEnv];
    return value !== undefined && value !== "" ? value : undefined;
  }
  return undefined;
}

function effectiveMode(idp: XaaIdpConnection): "browser" | "id-token" {
  const explicit = idp.identity?.mode;
  if (explicit) return explicit;
  return resolveIdTokenFromConfig(idp) !== undefined ? "id-token" : "browser";
}

/**
 * Acquire the subject id_token for the IdP connection, per the configured mode.
 * @throws Error with actionable guidance when identity cannot be obtained.
 */
export async function acquireIdentity(idp: XaaIdpConnection): Promise<string> {
  const mode = effectiveMode(idp);

  if (mode === "id-token") {
    const idToken = resolveIdTokenFromConfig(idp);
    if (!idToken) {
      throw new Error(
        "XAA identity.mode is \"id-token\" but no id_token was found. Set settings.xaa.identity.idTokenEnv " +
          "(or identity.idToken) to a valid subject id_token.",
      );
    }
    if (idToken.split(".").length !== 3) {
      throw new Error("XAA subject id_token is not a well-formed JWT.");
    }
    validateAudience(idToken, idp.clientId);
    return idToken;
  }

  return acquireIdentityViaBrowser(idp);
}

async function acquireIdentityViaBrowser(idp: XaaIdpConnection): Promise<string> {
  const cacheKey = `${idp.issuer}|${idp.clientId}`;
  const cached = identityCache.get(cacheKey);
  if (cached && !isExpired(cached.expiresAt)) {
    return cached.idToken;
  }

  const as = await discoverAuthorizationServer(idp.issuer);
  if (!as.authorizationEndpoint) {
    throw new Error(
      `XAA browser sign-in requires an authorization_endpoint, but the IdP metadata for ${idp.issuer} has none. ` +
        "Use identity.mode \"id-token\" instead.",
    );
  }

  const port = idp.identity?.callbackPort ?? DEFAULT_BROWSER_CALLBACK_PORT;
  const redirectUri = `http://localhost:${port}/callback`;
  const state = randomBytes(16).toString("hex");
  const codeVerifier = randomBytes(32).toString("base64url");
  const codeChallenge = createHash("sha256").update(codeVerifier).digest("base64url");

  await ensureCallbackServer({
    strictPort: true,
    oauthState: state,
    reserveState: true,
    port,
    callbackHost: "localhost",
    callbackPath: "/callback",
  });

  const authUrl = new URL(as.authorizationEndpoint);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", idp.clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("scope", "openid");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  authUrl.searchParams.set("audience", idp.clientId);

  const callbackPromise = waitForCallback(state);
  console.log(`XAA: open this URL to sign in to the identity provider:\n${authUrl.toString()}`);
  try {
    await open(authUrl.toString());
  } catch {
    // Headless: the URL was printed; the user can complete it manually.
  }

  let code: string;
  try {
    code = await callbackPromise;
  } catch (error) {
    cancelPendingCallback(state);
    throw error;
  } finally {
    releaseCallbackServer(state);
  }

  const idToken = await exchangeCodeForIdToken(idp, as.tokenEndpoint, code, codeVerifier, redirectUri);
  validateAudience(idToken, idp.clientId);
  identityCache.set(cacheKey, { idToken, expiresAt: expiryOf(idToken) });
  return idToken;
}

async function exchangeCodeForIdToken(
  idp: XaaIdpConnection,
  tokenEndpoint: string,
  code: string,
  codeVerifier: string,
  redirectUri: string,
): Promise<string> {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    client_id: idp.clientId,
    code_verifier: codeVerifier,
  });
  const secret = resolveSecret(idp.clientSecret, idp.clientSecretEnv);
  if (secret) {
    body.set("client_secret", secret);
  }
  const response = await fetch(tokenEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body,
  });
  if (!response.ok) {
    const text = await response.text().catch(() => "");
    throw new Error(`XAA OIDC code exchange failed (${response.status}): ${text}`);
  }
  const json = (await response.json()) as { id_token?: string };
  if (!json.id_token) {
    throw new Error("XAA OIDC code exchange did not return an id_token.");
  }
  return json.id_token;
}

/** Forget any cached identity for this IdP connection (e.g. after expiry). */
export function invalidateIdentity(idp: XaaIdpConnection): void {
  identityCache.delete(`${idp.issuer}|${idp.clientId}`);
}
