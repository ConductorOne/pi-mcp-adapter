import { describe, expect, it, vi } from "vitest";
import {
  buildJwtBearerBody,
  mintIdJag,
  redeemJwtBearer,
  ID_JAG_TOKEN_TYPE,
  ID_TOKEN_TOKEN_TYPE,
  JWT_BEARER_GRANT,
  TOKEN_EXCHANGE_GRANT,
} from "../xaa-token-exchange.ts";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function lastCallBody(fetchMock: ReturnType<typeof vi.fn>): URLSearchParams {
  const init = fetchMock.mock.calls.at(-1)![1] as RequestInit;
  return new URLSearchParams(init.body as string);
}

function lastCallHeaders(fetchMock: ReturnType<typeof vi.fn>): Headers {
  const init = fetchMock.mock.calls.at(-1)![1] as RequestInit;
  return init.headers as Headers;
}

describe("mintIdJag (RFC 8693 token exchange / leg 1)", () => {
  it("sends the ID-JAG token-exchange params and Basic client auth", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse({ access_token: "the-id-jag", issued_token_type: ID_JAG_TOKEN_TYPE, token_type: "N_A" }),
    );

    const idJag = await mintIdJag({
      tokenEndpoint: "https://idp/token",
      idToken: "subject-id-token",
      audience: "https://as.example.com",
      client: { clientId: "agent-idp", clientSecret: "s3cret" },
      scope: "read:widgets",
      fetchFn: fetchMock,
    });

    expect(idJag).toBe("the-id-jag");
    const body = lastCallBody(fetchMock);
    expect(body.get("grant_type")).toBe(TOKEN_EXCHANGE_GRANT);
    expect(body.get("requested_token_type")).toBe(ID_JAG_TOKEN_TYPE);
    expect(body.get("subject_token")).toBe("subject-id-token");
    expect(body.get("subject_token_type")).toBe(ID_TOKEN_TOKEN_TYPE);
    expect(body.get("audience")).toBe("https://as.example.com");
    expect(body.get("scope")).toBe("read:widgets");
    expect(lastCallHeaders(fetchMock).get("Authorization")).toBe(
      `Basic ${Buffer.from("agent-idp:s3cret").toString("base64")}`,
    );
  });

  it("omits scope when none is configured (GAP-7: rely on the IdP default held grant)", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ access_token: "id-jag" }));
    await mintIdJag({
      tokenEndpoint: "https://idp/token",
      idToken: "tok",
      audience: "https://as",
      client: { clientId: "agent", clientSecret: "s" },
      fetchFn: fetchMock,
    });
    expect(lastCallBody(fetchMock).has("scope")).toBe(false);
  });

  it("surfaces the IdP error description (C1 collapses denials to invalid_grant)", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse({ error: "invalid_grant", error_description: "no_granted_scopes" }, 400),
    );
    await expect(
      mintIdJag({
        tokenEndpoint: "https://idp/token",
        idToken: "tok",
        audience: "https://as",
        client: { clientId: "agent", clientSecret: "s" },
        fetchFn: fetchMock,
      }),
    ).rejects.toThrow(/invalid_grant: no_granted_scopes/);
  });
});

describe("buildJwtBearerBody / redeemJwtBearer (RFC 7523 / leg 2)", () => {
  it("builds the jwt-bearer assertion body", () => {
    const body = buildJwtBearerBody("the-id-jag");
    expect(body.get("grant_type")).toBe(JWT_BEARER_GRANT);
    expect(body.get("assertion")).toBe("the-id-jag");
  });

  it("redeems an ID-JAG for a system access token", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse({ access_token: "sys-token", token_type: "Bearer", expires_in: 600, scope: "read:widgets" }),
    );
    const result = await redeemJwtBearer({
      tokenEndpoint: "https://as/token",
      idJag: "the-id-jag",
      client: { clientId: "agent-at-mocksys", clientSecret: "mock-as-secret" },
      fetchFn: fetchMock,
    });
    expect(result.accessToken).toBe("sys-token");
    expect(result.expiresIn).toBe(600);
    const body = lastCallBody(fetchMock);
    expect(body.get("grant_type")).toBe(JWT_BEARER_GRANT);
    expect(body.get("assertion")).toBe("the-id-jag");
  });
});
