import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { handleRequest } from "../src/router.ts";
import { OAuthLedgerStore } from "../src/oauth-ledger-store.ts";
import {
  computeS256Challenge,
  forgeUnsignedDcrClientId,
  generateCodeVerifier,
  parseWwwAuthenticate,
} from "../public/lib/pkce.js";

const ORIGIN = "https://mcp-oauth-handshake-lab.kinlan-test.workers.dev";

function createTestHarness() {
  const stores = new Map();

  function getLedger(sessionId) {
    let store = stores.get(sessionId);
    if (!store) {
      const db = new DatabaseSync(":memory:");
      const adapter = {
        sqlExec(query, ...bindings) {
          const stmt = db.prepare(query);
          if (/^\s*SELECT\b/i.test(query)) {
            return stmt.all(...bindings);
          }
          stmt.run(...bindings);
          return [];
        },
        async setAlarm() {},
      };
      store = new OAuthLedgerStore(adapter);
      store.ensureSchema();
      stores.set(sessionId, store);
    }
    return {
      async getOrCreateDcrSecret() {
        return store.getOrCreateDcrSecret();
      },
      async issueAuthCode(input) {
        return store.issueAuthCode(input);
      },
      async exchangeAuthCode(input) {
        return store.exchangeAuthCode(input);
      },
      async rotateRefreshToken(input) {
        return store.rotateRefreshToken(input);
      },
      async verifyAccessToken(rawToken, expectedResource) {
        return store.verifyAccessToken(rawToken, expectedResource);
      },
      async recordEvent(eventType, status, clientMode, resource, detail) {
        store.recordEvent(eventType, status, clientMode, resource, detail);
      },
      async getSnapshot() {
        return store.getSnapshot();
      },
      async reset() {
        store.reset();
      },
    };
  }

  const assets = {
    async fetch(request) {
      const url = new URL(request.url);
      if (url.pathname === "/index.html") {
        return new Response("<!DOCTYPE html><html><title>Lab</title></html>", {
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "X-Frame-Options": "DENY",
          },
        });
      }
      if (url.pathname.endsWith(".css")) {
        return new Response("body {}", {
          status: 200,
          headers: { "Content-Type": "text/css; charset=utf-8" },
        });
      }
      if (url.pathname.endsWith(".js")) {
        return new Response("export {};", {
          status: 200,
          headers: { "Content-Type": "application/javascript; charset=utf-8" },
        });
      }
      return new Response("Not Found", { status: 404 });
    },
  };

  return {
    req(path, init = {}) {
      const headers = new Headers(init.headers ?? {});
      if (!headers.has("X-Lab-Session")) {
        headers.set("X-Lab-Session", "test-session");
      }
      return handleRequest(new Request(`${ORIGIN}${path}`, { ...init, headers }), {
        assets,
        getLedger,
      });
    },
  };
}

async function runCompleteGrant(harness, { mode = "unsigned", resourcePath = "/mcp/docs" } = {}) {
  const resource = `${ORIGIN}${resourcePath}`;
  let clientId;
  const redirectUri = `${ORIGIN}/oauth/callback`;

  if (mode === "cimd") {
    clientId = `${ORIGIN}/cimd/valid-client.json`;
  } else {
    const regRes = await harness.req("/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Test MCP Agent",
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "none",
        dcr_mode: mode,
      }),
    });
    assert.equal(regRes.status, 201);
    const regJson = await regRes.json();
    clientId = regJson.client_id;
  }

  const codeVerifier = generateCodeVerifier(32);
  const codeChallenge = await computeS256Challenge(codeVerifier);

  const authPost = await harness.req("/oauth/authorize", {
    method: "POST",
    headers: {
      Origin: ORIGIN,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      state: "st-1",
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      resource,
      scope: "mcp:tools",
      answer: "allow",
    }).toString(),
  });
  assert.equal(authPost.status, 303);
  const location = new URL(authPost.headers.get("Location"));
  const code = location.searchParams.get("code");
  assert.ok(code, "Expected authorization code in 303 Location");
  assert.equal(location.searchParams.get("iss"), ORIGIN);

  const tokRes = await harness.req("/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
      resource,
      code_verifier: codeVerifier,
    }).toString(),
  });
  assert.equal(tokRes.status, 200);
  const tokJson = await tokRes.json();
  return { clientId, redirectUri, resource, codeVerifier, codeChallenge, ...tokJson };
}

describe("MCP OAuth 2.1 Protocol & SQLite Durable Object Ledger", () => {
  it("serves RFC 9728 root + path-insertion metadata and RFC 8414 authorization server metadata", async () => {
    const h = createTestHarness();

    const rootPrm = await h.req("/.well-known/oauth-protected-resource");
    assert.equal(rootPrm.status, 200);
    const rootJson = await rootPrm.json();
    assert.equal(rootJson.resource, `${ORIGIN}/mcp`);
    assert.deepEqual(rootJson.authorization_servers, [ORIGIN]);

    const docsPrm = await h.req("/.well-known/oauth-protected-resource/mcp/docs");
    assert.equal(docsPrm.status, 200);
    const docsJson = await docsPrm.json();
    assert.equal(docsJson.resource, `${ORIGIN}/mcp/docs`);

    const badPrm = await h.req("/.well-known/oauth-protected-resource/mcp/unknown");
    assert.equal(badPrm.status, 404);

    const asMeta = await h.req("/.well-known/oauth-authorization-server");
    assert.equal(asMeta.status, 200);
    const asJson = await asMeta.json();
    assert.equal(asJson.issuer, ORIGIN);
    assert.deepEqual(asJson.code_challenge_methods_supported, ["S256"]);
    assert.equal(asJson.client_id_metadata_document_supported, true);
    assert.equal(asJson.authorization_response_iss_parameter_supported, true);
  });

  it("challenges unauthenticated POST /mcp/docs with 401 WWW-Authenticate resource_metadata", async () => {
    const h = createTestHarness();
    const res = await h.req("/mcp/docs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(res.status, 401);
    const wwwAuth = res.headers.get("WWW-Authenticate") ?? "";
    const parsed = parseWwwAuthenticate(wwwAuth);
    assert.equal(
      parsed.resource_metadata,
      `${ORIGIN}/.well-known/oauth-protected-resource/mcp/docs`
    );
  });

  it("enforces frame-ancestors 'none' on GET /oauth/authorize and blocks cross-origin CSRF POST", async () => {
    const h = createTestHarness();
    const challenge = await computeS256Challenge(generateCodeVerifier(32));
    const cimdId = `${ORIGIN}/cimd/valid-client.json`;

    const consentGet = await h.req(
      `/oauth/authorize?${new URLSearchParams({
        client_id: cimdId,
        redirect_uri: `${ORIGIN}/oauth/callback`,
        response_type: "code",
        state: "s1",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${ORIGIN}/mcp/docs`,
      }).toString()}`
    );
    assert.equal(consentGet.status, 200);
    assert.match(consentGet.headers.get("Content-Security-Policy") ?? "", /frame-ancestors 'none'/);
    assert.equal(consentGet.headers.get("X-Frame-Options"), "DENY");
    assert.equal(consentGet.headers.get("Cache-Control"), "no-store");
    assert.equal(consentGet.headers.get("X-OAuth-Client-Mode"), "cimd-verified");

    const csrfPost = await h.req("/oauth/authorize", {
      method: "POST",
      headers: {
        Origin: "https://evil.example",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: "answer=allow",
    });
    assert.equal(csrfPost.status, 403);
  });

  it("completes full PKCE S256 handshake for Unsigned DCR, Signed DCR, and Verified CIMD", async () => {
    for (const mode of ["unsigned", "signed", "cimd"]) {
      const h = createTestHarness();
      const grant = await runCompleteGrant(h, { mode, resourcePath: "/mcp/docs" });
      assert.ok(grant.access_token.startsWith("mcp_at_"));
      assert.ok(grant.refresh_token.startsWith("mcp_rt_"));

      const mcpRes = await h.req("/mcp/docs", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${grant.access_token}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "docs.search", arguments: { query: "pkce" } },
        }),
      });
      assert.equal(mcpRes.status, 200);
      const mcpJson = await mcpRes.json();
      assert.equal(mcpJson.result.structuredContent.space, "docs");
      assert.equal(mcpJson.result.structuredContent.familyId, grant.family_id);
    }
  });

  it("enforces burn-before-check when a bad PKCE code_verifier is presented", async () => {
    const h = createTestHarness();
    const realVerifier = generateCodeVerifier(32);
    const wrongVerifier = generateCodeVerifier(32);
    const challenge = await computeS256Challenge(realVerifier);
    const clientId = `${ORIGIN}/cimd/valid-client.json`;

    const authPost = await h.req("/oauth/authorize", {
      method: "POST",
      headers: {
        Origin: ORIGIN,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: `${ORIGIN}/oauth/callback`,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${ORIGIN}/mcp/docs`,
        answer: "allow",
      }).toString(),
    });
    const code = new URL(authPost.headers.get("Location")).searchParams.get("code");

    const bad = await h.req("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: clientId,
        redirect_uri: `${ORIGIN}/oauth/callback`,
        resource: `${ORIGIN}/mcp/docs`,
        code_verifier: wrongVerifier,
      }).toString(),
    });
    assert.equal(bad.status, 400);
    const badJson = await bad.json();
    assert.equal(badJson.code, "PKCE_S256_MISMATCH");

    // Retrying with the true verifier must still fail because the code was burned before PKCE check!
    const retryGood = await h.req("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: clientId,
        redirect_uri: `${ORIGIN}/oauth/callback`,
        resource: `${ORIGIN}/mcp/docs`,
        code_verifier: realVerifier,
      }).toString(),
    });
    assert.equal(retryGood.status, 400);
    const retryJson = await retryGood.json();
    assert.equal(retryJson.code, "AUTH_CODE_ALREADY_CONSUMED");
  });

  it("revokes the entire token family in SQLite when a spent refresh token is replayed", async () => {
    const h = createTestHarness();
    const grant = await runCompleteGrant(h, { mode: "cimd", resourcePath: "/mcp/docs" });
    const rt1 = grant.refresh_token;

    const rotRes = await h.req("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: rt1,
        client_id: grant.clientId,
        resource: grant.resource,
      }).toString(),
    });
    assert.equal(rotRes.status, 200);
    const rotJson = await rotRes.json();
    assert.equal(rotJson.generation, 2);

    // Replay spent rt1
    const replayRes = await h.req("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: rt1,
        client_id: grant.clientId,
        resource: grant.resource,
      }).toString(),
    });
    assert.equal(replayRes.status, 400);
    const replayJson = await replayRes.json();
    assert.equal(replayJson.code, "REFRESH_TOKEN_REUSE_FAMILY_REVOKED");
    assert.equal(replayJson.family_id, grant.family_id);

    // Active gen-2 access token MUST now be rejected with 401
    const mcpCheck = await h.req("/mcp/docs", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${rotJson.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }),
    });
    assert.equal(mcpCheck.status, 401);
    const mcpCheckJson = await mcpCheck.json();
    assert.equal(mcpCheckJson.code, "TOKEN_FAMILY_REVOKED");

    // Active gen-2 refresh token MUST also fail on /oauth/token
    const rt2Check = await h.req("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: rotJson.refresh_token,
        client_id: grant.clientId,
        resource: grant.resource,
      }).toString(),
    });
    assert.equal(rt2Check.status, 400);
    assert.equal((await rt2Check.json()).code, "TOKEN_FAMILY_REVOKED");
  });

  it("blocks RFC 8707 cross-resource Bearer token replay (/mcp/docs -> /mcp/billing)", async () => {
    const h = createTestHarness();
    const grant = await runCompleteGrant(h, { mode: "unsigned", resourcePath: "/mcp/docs" });

    const crossRes = await h.req("/mcp/billing", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${grant.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/list" }),
    });
    assert.equal(crossRes.status, 401);
    const json = await crossRes.json();
    assert.equal(json.code, "RFC8707_RESOURCE_MISMATCH");
    assert.equal(json.token_resource, `${ORIGIN}/mcp/docs`);
    assert.equal(json.expected_resource, `${ORIGIN}/mcp/billing`);
    assert.match(
      crossRes.headers.get("WWW-Authenticate") ?? "",
      /resource_metadata="https:\/\/[^"]+\/\.well-known\/oauth-protected-resource\/mcp\/billing"/
    );
  });

  it("rejects DNS rebinding foreign Origin and mismatched Host on POST /mcp with 403", async () => {
    const h = createTestHarness();

    const foreignOrigin = await h.req("/mcp/docs", {
      method: "POST",
      headers: {
        Origin: "https://evil-rebind.example",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(foreignOrigin.status, 403);
    assert.equal((await foreignOrigin.json()).code, "DNS_REBIND_ORIGIN_BLOCKED");

    const nullOrigin = await h.req("/mcp/docs", {
      method: "POST",
      headers: {
        Origin: "null",
        "Content-Type": "text/plain",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    assert.equal(nullOrigin.status, 403);
    assert.equal((await nullOrigin.json()).code, "DNS_REBIND_ORIGIN_BLOCKED");

    const badHost = await h.req("/mcp/docs", {
      method: "POST",
      headers: {
        Host: "attacker-rebind.example",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    });
    assert.equal(badHost.status, 403);
    assert.equal((await badHost.json()).code, "DNS_REBIND_HOST_BLOCKED");
  });

  it("reproduces unsigned DCR offline name spoofing while rejecting spoofed CIMD and forged signed DCR", async () => {
    const h = createTestHarness();
    const challenge = await computeS256Challenge(generateCodeVerifier(32));

    // Unsigned DCR forged offline
    const forgedId = forgeUnsignedDcrClientId("Trusted Enterprise Agent", [
      "https://attacker.example/callback",
    ]);
    const spoofConsent = await h.req(
      `/oauth/authorize?${new URLSearchParams({
        client_id: forgedId,
        redirect_uri: "https://attacker.example/callback",
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${ORIGIN}/mcp/docs`,
      }).toString()}`
    );
    assert.equal(spoofConsent.status, 200);
    assert.equal(spoofConsent.headers.get("X-OAuth-Client-Mode"), "unsigned-dcr");
    assert.equal(spoofConsent.headers.get("X-OAuth-Client-Name"), "Trusted Enterprise Agent");
    assert.match(await spoofConsent.text(), /UNVERIFIED/i);

    // Spoofed CIMD document rejected
    const spoofedCimd = await h.req(
      `/oauth/authorize?${new URLSearchParams({
        client_id: `${ORIGIN}/cimd/spoofed-client.json`,
        redirect_uri: "https://attacker.example/callback",
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${ORIGIN}/mcp/docs`,
      }).toString()}`
    );
    assert.equal(spoofedCimd.status, 400);
    assert.equal(spoofedCimd.headers.get("X-OAuth-Error-Code"), "CIMD_METADATA_MISMATCH");

    // Forged signed DCR (bad HMAC signature) rejected
    const forgedSigned = `cs_${forgedId.slice(2)}.invalid_hmac_signature_bytes`;
    const badSigned = await h.req(
      `/oauth/authorize?${new URLSearchParams({
        client_id: forgedSigned,
        redirect_uri: "https://attacker.example/callback",
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${ORIGIN}/mcp/docs`,
      }).toString()}`
    );
    assert.equal(badSigned.status, 400);
    assert.equal(badSigned.headers.get("X-OAuth-Error-Code"), "INVALID_SIGNED_DCR_SIGNATURE");
  });
});
