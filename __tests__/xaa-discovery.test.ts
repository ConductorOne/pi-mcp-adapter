import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  buildProtectedResourceMetadataUrl,
  clearXaaDiscoveryCache,
  discoverAuthorizationServer,
  discoverProtectedResource,
  resolveXaaTarget,
} from "../xaa-discovery.ts";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("XAA discovery", () => {
  beforeEach(() => {
    clearXaaDiscoveryCache();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe("buildProtectedResourceMetadataUrl (GAP-9 path-aware PRM)", () => {
    it("includes the MCP path in the well-known URL", () => {
      expect(buildProtectedResourceMetadataUrl("https://api.example.com/mcp")).toBe(
        "https://api.example.com/.well-known/oauth-protected-resource/mcp",
      );
    });

    it("handles a bare-origin endpoint", () => {
      expect(buildProtectedResourceMetadataUrl("https://api.example.com/")).toBe(
        "https://api.example.com/.well-known/oauth-protected-resource",
      );
    });

    it("strips a trailing slash from the path", () => {
      expect(buildProtectedResourceMetadataUrl("https://api.example.com/mcp/")).toBe(
        "https://api.example.com/.well-known/oauth-protected-resource/mcp",
      );
    });
  });

  it("discovers protected-resource metadata path-aware and returns the AS issuer", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({
        resource: "https://api.example.com/mcp",
        authorization_servers: ["https://as.example.com"],
        scopes_supported: ["read:widgets"],
      }),
    );

    const prm = await discoverProtectedResource("https://api.example.com/mcp");

    expect(fetchMock).toHaveBeenCalledWith(
      "https://api.example.com/.well-known/oauth-protected-resource/mcp",
      expect.anything(),
    );
    expect(prm.authorizationServers).toEqual(["https://as.example.com"]);
    expect(prm.resource).toBe("https://api.example.com/mcp");
    expect(prm.scopesSupported).toEqual(["read:widgets"]);
  });

  it("caches PRM by URL", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({ resource: "https://x/mcp", authorization_servers: ["https://as"] }),
    );
    await discoverProtectedResource("https://x/mcp");
    await discoverProtectedResource("https://x/mcp");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("throws when no authorization_servers are present", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ resource: "https://x/mcp" }));
    await expect(discoverProtectedResource("https://x/mcp")).rejects.toThrow(/no authorization_servers/);
  });

  describe("discoverAuthorizationServer", () => {
    it("is liberal about a missing authorization_endpoint (GAP-10)", async () => {
      vi.spyOn(globalThis, "fetch").mockResolvedValue(
        jsonResponse({
          issuer: "https://as.example.com",
          token_endpoint: "https://as.example.com/token",
          grant_types_supported: ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
        }),
      );
      const meta = await discoverAuthorizationServer("https://as.example.com", { requireJwtBearer: true });
      expect(meta.tokenEndpoint).toBe("https://as.example.com/token");
      expect(meta.authorizationEndpoint).toBeUndefined();
    });

    it("rejects a system AS that does not advertise jwt-bearer", async () => {
      vi.spyOn(globalThis, "fetch").mockResolvedValue(
        jsonResponse({
          issuer: "https://as.example.com",
          token_endpoint: "https://as.example.com/token",
          grant_types_supported: ["authorization_code"],
        }),
      );
      await expect(
        discoverAuthorizationServer("https://as.example.com", { requireJwtBearer: true }),
      ).rejects.toThrow(/jwt-bearer/);
    });

    it("falls back to openid-configuration when oauth-authorization-server 404s", async () => {
      const fetchMock = vi
        .spyOn(globalThis, "fetch")
        .mockResolvedValueOnce(new Response("not found", { status: 404 }))
        .mockResolvedValueOnce(
          jsonResponse({ issuer: "https://idp", token_endpoint: "https://idp/token" }),
        );
      const meta = await discoverAuthorizationServer("https://idp");
      expect(meta.tokenEndpoint).toBe("https://idp/token");
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });
  });

  describe("resolveXaaTarget", () => {
    it("honors an explicit authorizationServer override without discovery", async () => {
      const fetchMock = vi.spyOn(globalThis, "fetch");
      const target = await resolveXaaTarget("https://api.example.com/mcp", {
        authorizationServer: "https://override-as.example.com",
        resource: "https://api.example.com/mcp",
      });
      expect(target.audience).toBe("https://override-as.example.com");
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("derives the audience from PRM authorization_servers[0]", async () => {
      vi.spyOn(globalThis, "fetch").mockResolvedValue(
        jsonResponse({
          resource: "https://api.example.com/mcp",
          authorization_servers: ["https://as.example.com"],
        }),
      );
      const target = await resolveXaaTarget("https://api.example.com/mcp");
      expect(target.audience).toBe("https://as.example.com");
      expect(target.resource).toBe("https://api.example.com/mcp");
    });
  });
});
