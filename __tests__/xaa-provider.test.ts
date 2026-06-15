import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { McpXaaProvider } from "../mcp-xaa-provider.ts";
import { clearXaaDiscoveryCache } from "../xaa-discovery.ts";
import { clearXaaIdentityCache } from "../xaa-identity.ts";
import type { XaaIdpConnection } from "../types.ts";

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function makeJwt(claims: Record<string, unknown>): string {
  const b64 = (obj: unknown) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  return `${b64({ alg: "none" })}.${b64(claims)}.sig`;
}

const SERVER_URL = "https://api.example.com/mcp";
const ID_TOKEN = makeJwt({ aud: "agent-idp-client", sub: "user:abc" });

function idp(): XaaIdpConnection {
  return {
    issuer: "https://idp.example.com",
    clientId: "agent-idp-client",
    clientSecret: "idp-secret",
    identity: { mode: "id-token", idToken: ID_TOKEN },
  };
}

function providerConfig() {
  return { client: { clientId: "agent-at-mocksys", clientSecret: "as-secret" }, scope: undefined };
}

/** Route discovery + token requests by URL so each leg can be asserted. */
function routedFetch(overrides: { mint?: () => Response; redeem?: () => Response } = {}) {
  const calls: { url: string; body?: URLSearchParams; headers?: Headers }[] = [];
  const fn = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    const body = init?.body ? new URLSearchParams(init.body as string) : undefined;
    calls.push({ url, body, headers: init?.headers as Headers });

    if (url.includes("/.well-known/oauth-protected-resource")) {
      return json({
        resource: SERVER_URL,
        authorization_servers: ["https://as.example.com"],
        scopes_supported: ["read:widgets"],
      });
    }
    if (url.startsWith("https://idp.example.com/.well-known/")) {
      return json({ issuer: "https://idp.example.com", token_endpoint: "https://idp.example.com/token" });
    }
    if (url.startsWith("https://as.example.com/.well-known/")) {
      return json({
        issuer: "https://as.example.com",
        token_endpoint: "https://as.example.com/token",
        grant_types_supported: ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
      });
    }
    if (url === "https://idp.example.com/token") {
      return overrides.mint ? overrides.mint() : json({ access_token: "the-id-jag", token_type: "N_A" });
    }
    if (url === "https://as.example.com/token") {
      return overrides.redeem
        ? overrides.redeem()
        : json({ access_token: "sys-token", token_type: "Bearer", expires_in: 600, scope: "read:widgets" });
    }
    throw new Error(`unexpected fetch ${url}`);
  });
  return { fn, calls };
}

describe("McpXaaProvider", () => {
  const originalOAuthDir = process.env.MCP_OAUTH_DIR;
  let authDir: string;

  beforeEach(() => {
    authDir = mkdtempSync(join(tmpdir(), "pi-mcp-xaa-"));
    process.env.MCP_OAUTH_DIR = authDir;
    clearXaaDiscoveryCache();
    clearXaaIdentityCache();
  });

  afterEach(() => {
    rmSync(authDir, { recursive: true, force: true });
    if (originalOAuthDir === undefined) delete process.env.MCP_OAUTH_DIR;
    else process.env.MCP_OAUTH_DIR = originalOAuthDir;
    vi.restoreAllMocks();
  });

  it("is non-interactive (no redirectUrl) and advertises jwt-bearer", () => {
    const p = new McpXaaProvider("s", SERVER_URL, idp(), providerConfig());
    expect(p.redirectUrl).toBeUndefined();
    expect(p.clientMetadata.grant_types).toContain("urn:ietf:params:oauth:grant-type:jwt-bearer");
  });

  it("returns the system-AS client credentials from clientInformation()", async () => {
    const p = new McpXaaProvider("s", SERVER_URL, idp(), providerConfig());
    const info = await p.clientInformation();
    expect(info).toEqual({ client_id: "agent-at-mocksys", client_secret: "as-secret" });
  });

  it("prepareTokenRequest mints the ID-JAG (leg 1) and returns the jwt-bearer body", async () => {
    const { fn, calls } = routedFetch();
    vi.stubGlobal("fetch", fn);
    const p = new McpXaaProvider("s", SERVER_URL, idp(), providerConfig());

    const body = await p.prepareTokenRequest("read:widgets");

    expect(body?.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");
    expect(body?.get("assertion")).toBe("the-id-jag");
    // PRM discovery was path-aware.
    expect(calls.some((c) => c.url.endsWith("/.well-known/oauth-protected-resource/mcp"))).toBe(true);
    // The mint targeted the IdP with the system AS as audience.
    const mint = calls.find((c) => c.url === "https://idp.example.com/token");
    expect(mint?.body?.get("audience")).toBe("https://as.example.com");
    // Default omit scope (GAP-7).
    expect(mint?.body?.has("scope")).toBe(false);
  });

  it("sends a configured scope on the ID-JAG mint", async () => {
    const { fn, calls } = routedFetch();
    vi.stubGlobal("fetch", fn);
    const p = new McpXaaProvider("s", SERVER_URL, idp(), {
      client: { clientId: "agent-at-mocksys", clientSecret: "as-secret" },
      scope: "read:widgets",
    });
    await p.prepareTokenRequest("ignored-sdk-scope");
    const mint = calls.find((c) => c.url === "https://idp.example.com/token");
    expect(mint?.body?.get("scope")).toBe("read:widgets");
  });

  it("ensureSystemToken runs the full chain and caches the system token", async () => {
    const { fn } = routedFetch();
    vi.stubGlobal("fetch", fn);
    const p = new McpXaaProvider("s", SERVER_URL, idp(), providerConfig());

    const result = await p.ensureSystemToken();
    expect(result.accessToken).toBe("sys-token");

    const tokens = await p.tokens();
    expect(tokens?.access_token).toBe("sys-token");
    expect(tokens?.token_type).toBe("Bearer");
  });

  it("tokens() returns undefined after the cached token expires", async () => {
    const p = new McpXaaProvider("s", SERVER_URL, idp(), providerConfig());
    await p.saveTokens({ access_token: "old", token_type: "Bearer", expires_in: -10 });
    expect(await p.tokens()).toBeUndefined();
  });

  it("invalidateCredentials('tokens') clears the cached token so the next call re-exchanges (RFC 5.1)", async () => {
    const p = new McpXaaProvider("s", SERVER_URL, idp(), providerConfig());
    await p.saveTokens({ access_token: "sys-token", token_type: "Bearer", expires_in: 600 });
    expect((await p.tokens())?.access_token).toBe("sys-token");
    await p.invalidateCredentials("tokens");
    expect(await p.tokens()).toBeUndefined();
  });

  it("addClientAuthentication uses Basic auth with the system-AS client", async () => {
    const p = new McpXaaProvider("s", SERVER_URL, idp(), providerConfig());
    const headers = new Headers();
    const params = new URLSearchParams();
    await p.addClientAuthentication(headers, params, new URL("https://as.example.com/token"), {
      issuer: "https://as.example.com",
      token_endpoint: "https://as.example.com/token",
      response_types_supported: ["code"],
      token_endpoint_auth_methods_supported: ["client_secret_basic"],
    });
    expect(headers.get("Authorization")).toBe(`Basic ${Buffer.from("agent-at-mocksys:as-secret").toString("base64")}`);
  });

  it("surfaces a clear error when the IdP client secret is missing", async () => {
    const noSecretIdp: XaaIdpConnection = { ...idp(), clientSecret: undefined, clientSecretEnv: undefined };
    const p = new McpXaaProvider("s", SERVER_URL, noSecretIdp, providerConfig());
    await expect(p.prepareTokenRequest()).rejects.toThrow(/no client secret configured for the IdP client/);
  });
});
