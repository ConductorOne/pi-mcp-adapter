import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { acquireIdentity, clearXaaIdentityCache, decodeJwtClaims } from "../xaa-identity.ts";
import type { XaaIdpConnection } from "../types.ts";

function makeJwt(claims: Record<string, unknown>): string {
  const b64 = (obj: unknown) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  return `${b64({ alg: "none", typ: "JWT" })}.${b64(claims)}.sig`;
}

const ENV_VAR = "PI_TEST_XAA_ID_TOKEN";

describe("acquireIdentity (id-token mode)", () => {
  beforeEach(() => {
    clearXaaIdentityCache();
    delete process.env[ENV_VAR];
  });

  afterEach(() => {
    delete process.env[ENV_VAR];
    vi.restoreAllMocks();
  });

  function idp(overrides: Partial<XaaIdpConnection> = {}): XaaIdpConnection {
    return {
      issuer: "https://idp.example.com",
      clientId: "agent-idp-client",
      ...overrides,
    };
  }

  it("reads the id_token from the configured env var", async () => {
    const token = makeJwt({ aud: "agent-idp-client", sub: "user:abc" });
    process.env[ENV_VAR] = token;
    const result = await acquireIdentity(idp({ identity: { mode: "id-token", idTokenEnv: ENV_VAR } }));
    expect(result).toBe(token);
  });

  it("reads an inline id_token", async () => {
    const token = makeJwt({ aud: "agent-idp-client" });
    const result = await acquireIdentity(idp({ identity: { mode: "id-token", idToken: token } }));
    expect(result).toBe(token);
  });

  it("defaults to id-token mode when an id_token source is present", async () => {
    const token = makeJwt({ aud: "agent-idp-client" });
    process.env[ENV_VAR] = token;
    const result = await acquireIdentity(idp({ identity: { idTokenEnv: ENV_VAR } }));
    expect(result).toBe(token);
  });

  it("throws actionable guidance when no id_token is available", async () => {
    await expect(
      acquireIdentity(idp({ identity: { mode: "id-token", idTokenEnv: ENV_VAR } })),
    ).rejects.toThrow(/no id_token was found/);
  });

  it("rejects a malformed id_token", async () => {
    await expect(
      acquireIdentity(idp({ identity: { mode: "id-token", idToken: "not-a-jwt" } })),
    ).rejects.toThrow(/well-formed JWT/);
  });

  it("warns when the id_token aud does not match the IdP clientId (RFC 6.8)", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const token = makeJwt({ aud: "some-other-client" });
    await acquireIdentity(idp({ identity: { mode: "id-token", idToken: token } }));
    expect(warn).toHaveBeenCalledWith(expect.stringContaining("does not include the configured"));
  });
});

describe("decodeJwtClaims", () => {
  it("decodes claims without verifying the signature", () => {
    const token = makeJwt({ sub: "user:xyz", scope: "read:widgets" });
    expect(decodeJwtClaims(token)).toMatchObject({ sub: "user:xyz", scope: "read:widgets" });
  });

  it("returns undefined for a non-JWT", () => {
    expect(decodeJwtClaims("nope")).toBeUndefined();
  });
});
