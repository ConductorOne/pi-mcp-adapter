import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildXaaProviderConfig } from "../xaa-config.ts";
import { usesXaa, supportsOAuth } from "../mcp-auth-flow.ts";

const ENV_VAR = "PI_TEST_XAA_AS_SECRET";

describe("buildXaaProviderConfig", () => {
  beforeEach(() => {
    delete process.env[ENV_VAR];
  });
  afterEach(() => {
    delete process.env[ENV_VAR];
  });

  it("resolves the system-AS client id, secret-from-env, and scope", () => {
    process.env[ENV_VAR] = "as-secret-value";
    const config = buildXaaProviderConfig({
      url: "https://api.example.com/mcp",
      auth: "xaa",
      oauth: { clientId: "agent-at-system", clientSecretEnv: ENV_VAR, scope: "read:widgets" },
    });
    expect(config.client).toEqual({ clientId: "agent-at-system", clientSecret: "as-secret-value" });
    expect(config.scope).toBe("read:widgets");
  });

  it("passes through per-server xaa overrides", () => {
    const config = buildXaaProviderConfig({
      url: "https://api.example.com/mcp",
      auth: "xaa",
      oauth: { clientId: "agent" },
      xaa: { authorizationServer: "https://as.example.com", resource: "https://api.example.com/mcp" },
    });
    expect(config.overrides).toEqual({
      authorizationServer: "https://as.example.com",
      resource: "https://api.example.com/mcp",
    });
  });

  it("throws when the system-AS clientId is missing", () => {
    expect(() =>
      buildXaaProviderConfig({ url: "https://api.example.com/mcp", auth: "xaa", oauth: {} }),
    ).toThrow(/oauth.clientId/);
  });
});

describe("usesXaa / supportsOAuth predicates", () => {
  it("usesXaa is true only for auth:'xaa' with a url", () => {
    expect(usesXaa({ url: "https://x/mcp", auth: "xaa" })).toBe(true);
    expect(usesXaa({ auth: "xaa" })).toBe(false);
    expect(usesXaa({ url: "https://x/mcp", auth: "oauth" })).toBe(false);
  });

  it("supportsOAuth excludes xaa servers", () => {
    expect(supportsOAuth({ url: "https://x/mcp", auth: "xaa" })).toBe(false);
    expect(supportsOAuth({ url: "https://x/mcp", auth: "oauth" })).toBe(true);
    expect(supportsOAuth({ url: "https://x/mcp" })).toBe(true);
  });
});
