import {
  applySecurityHeaders,
  buildConsentCsp,
  buildRebindProbeCsp,
} from "./headers.ts";
import {
  MAX_BODY_BYTES,
  MAX_REDIRECT_URIS,
  buildAuthorizationServerMetadata,
  buildBuiltinCimdDocument,
  buildProtectedResourceMetadata,
  decodeSignedDcrClientId,
  decodeUnsignedDcrClientId,
  encodeSignedDcrClientId,
  encodeUnsignedDcrClientId,
  formActionOriginFor,
  isCimdUrlCandidate,
  isValidPkceChallenge,
  parseMcpResourcePathname,
  parseMcpResourceUrl,
  redirectUriOk,
  renderConsentErrorPage,
  renderConsentPage,
  validateCimdClientIdUrl,
  validateCimdMetadataDocument,
  validateMcpHostAndOrigin,
  type McpResourceDescriptor,
  type ResolvedClient,
} from "./oauth-core.ts";
import type {
  ExchangeAuthCodeInput,
  IssueAuthCodeInput,
  LedgerSnapshot,
  OAuthLedgerError,
  RotateRefreshTokenInput,
  TokenGrantSuccess,
  VerifyAccessTokenError,
  VerifyAccessTokenResult,
} from "./oauth-ledger-store.ts";

export interface OAuthLedgerClient {
  getOrCreateDcrSecret(): Promise<string>;
  issueAuthCode(
    input: IssueAuthCodeInput
  ): Promise<{ code: string; codePrefix: string; expiresAt: number }>;
  exchangeAuthCode(
    input: ExchangeAuthCodeInput
  ): Promise<TokenGrantSuccess | OAuthLedgerError>;
  rotateRefreshToken(
    input: RotateRefreshTokenInput
  ): Promise<TokenGrantSuccess | OAuthLedgerError>;
  verifyAccessToken(
    rawToken: string,
    expectedResource: string
  ): Promise<VerifyAccessTokenResult | VerifyAccessTokenError>;
  recordEvent(
    eventType: string,
    status: number,
    clientMode: string | null,
    resource: string | null,
    detail: string
  ): Promise<void>;
  getSnapshot(): Promise<LedgerSnapshot>;
  reset(): Promise<void>;
}

export interface RouterDeps {
  assets: { fetch(request: Request): Promise<Response> };
  getLedger(sessionId: string): OAuthLedgerClient;
  fetchCimdDocument?: (url: string) => Promise<{ ok: boolean; status: number; body?: unknown }>;
}

const SESSION_ID_RE = /^[a-zA-Z0-9_-]{3,64}$/;

const DISCOVERY_CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, MCP-Protocol-Version, X-Lab-Session",
};

export function sanitizeSessionId(raw: string | null | undefined): string {
  if (typeof raw === "string" && SESSION_ID_RE.test(raw.trim())) {
    return raw.trim();
  }
  return "default-lab";
}

function getSessionId(request: Request, url: URL): string {
  const fromHeader = request.headers.get("X-Lab-Session");
  if (fromHeader && SESSION_ID_RE.test(fromHeader.trim())) {
    return fromHeader.trim();
  }
  const fromQuery = url.searchParams.get("session");
  if (fromQuery && SESSION_ID_RE.test(fromQuery.trim())) {
    return fromQuery.trim();
  }
  return "default-lab";
}

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
  method = "GET"
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  applySecurityHeaders(headers, false);
  return new Response(method === "HEAD" ? null : JSON.stringify(body, null, 2), {
    status,
    headers,
  });
}

function oauthError(
  error: string,
  description: string,
  status = 400,
  extra: Record<string, unknown> = {},
  extraHeaders: Record<string, string> = {}
): Response {
  return jsonResponse(
    {
      error,
      error_description: description,
      ...extra,
    },
    status,
    { ...DISCOVERY_CORS, ...extraHeaders }
  );
}

async function readBoundedBody(request: Request): Promise<string | null> {
  const declared = request.headers.get("Content-Length");
  if (declared) {
    const n = Number(declared);
    if (Number.isFinite(n) && n > MAX_BODY_BYTES) return null;
  }
  const bytes = new Uint8Array(await request.arrayBuffer());
  if (bytes.byteLength > MAX_BODY_BYTES) return null;
  return new TextDecoder().decode(bytes);
}

function redirectResponse(
  redirectUri: string,
  params: Record<string, string | undefined>
): Response {
  const target = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined) {
      target.searchParams.set(k, v);
    }
  }
  const headers = new Headers({
    Location: target.href,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  return new Response(null, { status: 303, headers });
}

function consentHtmlResponse(
  html: string,
  status: number,
  formActionTarget: string,
  extraHeaders: Record<string, string> = {}
): Response {
  const headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Security-Policy": buildConsentCsp(formActionTarget),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    ...extraHeaders,
  });
  return new Response(html, { status, headers });
}

function renderRebindProbeHtml(): string {
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
    "  <title>Cross-Origin DNS Rebinding Probe</title>",
    '  <link rel="stylesheet" href="/probe/rebind-frame.css">',
    '  <script type="module" src="/probe/rebind-frame.js"></script>',
    "</head>",
    "<body>",
    '  <div class="probe-wrap">',
    '    <div class="probe-head">',
    '      <span class="probe-title">Opaque Frame (&lt;iframe sandbox="allow-scripts"&gt;)</span>',
    '      <span id="probe-origin" class="probe-origin">origin: checking...</span>',
    "    </div>",
    '    <pre id="probe-output" class="probe-pre" tabindex="0">Ready to send a real cross-origin POST (Origin: null) to /mcp/docs.</pre>',
    "  </div>",
    "</body>",
    "</html>",
  ].join("\n");
}

async function resolveClientIdentity(
  clientId: string,
  origin: string,
  ledger: OAuthLedgerClient,
  fetchCimdDocument?: RouterDeps["fetchCimdDocument"]
): Promise<
  | { ok: true; client: ResolvedClient }
  | { ok: false; error: string; description: string; code: string }
> {
  if (!clientId) {
    return {
      ok: false,
      error: "invalid_client",
      description: "client_id is required",
      code: "MISSING_CLIENT_ID",
    };
  }

  if (clientId.startsWith("c_")) {
    const decoded = decodeUnsignedDcrClientId(clientId);
    if (!decoded) {
      return {
        ok: false,
        error: "invalid_client",
        description: "Malformed unsigned DCR client_id",
        code: "INVALID_UNSIGNED_DCR",
      };
    }
    return { ok: true, client: decoded };
  }

  if (clientId.startsWith("cs_")) {
    const secret = await ledger.getOrCreateDcrSecret();
    const decoded = await decodeSignedDcrClientId(clientId, secret);
    if (!decoded) {
      return {
        ok: false,
        error: "invalid_client",
        description: "Signed DCR client_id HMAC verification failed",
        code: "INVALID_SIGNED_DCR_SIGNATURE",
      };
    }
    return { ok: true, client: decoded };
  }

  if (isCimdUrlCandidate(clientId)) {
    const urlCheck = validateCimdClientIdUrl(clientId, origin);
    if (!urlCheck.ok) {
      return {
        ok: false,
        error: urlCheck.error,
        description: urlCheck.description,
        code: "INVALID_CIMD_URL",
      };
    }

    let doc: unknown;
    // Resolve built-in lab CIMD endpoints directly without Workers self-fetch recursion.
    if (urlCheck.url.origin === origin && urlCheck.url.pathname === "/cimd/valid-client.json") {
      doc = buildBuiltinCimdDocument("valid", origin);
    } else if (
      urlCheck.url.origin === origin &&
      urlCheck.url.pathname === "/cimd/spoofed-client.json"
    ) {
      doc = buildBuiltinCimdDocument("spoofed", origin);
    } else if (fetchCimdDocument) {
      const fetched = await fetchCimdDocument(clientId);
      if (!fetched.ok) {
        return {
          ok: false,
          error: "invalid_client_metadata",
          description: `Unable to retrieve CIMD metadata document (HTTP ${fetched.status})`,
          code: "CIMD_FETCH_FAILED",
        };
      }
      doc = fetched.body;
    } else {
      return {
        ok: false,
        error: "invalid_client_metadata",
        description:
          "External CIMD host is blocked by lab SSRF policy; use /cimd/valid-client.json or /cimd/spoofed-client.json",
        code: "CIMD_HOST_BLOCKED",
      };
    }

    const validated = validateCimdMetadataDocument(clientId, doc);
    if (!validated.ok) {
      await ledger.recordEvent(
        "CIMD_VERIFICATION_FAILED",
        400,
        "cimd-rejected",
        null,
        validated.description
      );
      return {
        ok: false,
        error: validated.error,
        description: validated.description,
        code: "CIMD_METADATA_MISMATCH",
      };
    }
    return { ok: true, client: validated.client };
  }

  return {
    ok: false,
    error: "invalid_client",
    description:
      "Unrecognized client_id format: supply c_<b64url> (unsigned DCR), cs_<b64url>.<sig> (signed DCR), or an https:// CIMD URL",
    code: "UNSUPPORTED_CLIENT_ID_FORMAT",
  };
}

function buildMcpToolsForSpace(descriptor: McpResourceDescriptor) {
  if (descriptor.space === "docs") {
    return [
      {
        name: "docs.search",
        description: "Search architecture notes inside the authorized Docs Knowledge MCP space",
        inputSchema: {
          type: "object",
          properties: { query: { type: "string" } },
          required: ["query"],
        },
      },
      {
        name: "docs.status",
        description: "Return RFC 8707 resource binding status for /mcp/docs",
        inputSchema: { type: "object", properties: {} },
      },
    ];
  }
  if (descriptor.space === "billing") {
    return [
      {
        name: "billing.quote",
        description: "Read-only invoice summary inside the restricted Billing Ledger MCP space",
        inputSchema: {
          type: "object",
          properties: { account: { type: "string" } },
        },
      },
    ];
  }
  return [
    {
      name: "space.info",
      description: "Inspect authorized OAuth 2.1 token claims for /mcp",
      inputSchema: { type: "object", properties: {} },
    },
  ];
}

function executeMcpRpc(
  rpcBody: Record<string, unknown>,
  descriptor: McpResourceDescriptor,
  auth: VerifyAccessTokenResult
): { status: number; payload: Record<string, unknown> } {
  const id = rpcBody.id ?? 1;
  const method = typeof rpcBody.method === "string" ? rpcBody.method : "";
  const params =
    rpcBody.params && typeof rpcBody.params === "object" && !Array.isArray(rpcBody.params)
      ? (rpcBody.params as Record<string, unknown>)
      : {};

  if (method === "initialize") {
    return {
      status: 200,
      payload: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-11-25",
          capabilities: { tools: {} },
          serverInfo: {
            name: descriptor.resourceName,
            version: "1.0.0",
          },
          oauthBinding: {
            resource: auth.resource,
            scope: auth.scope,
            familyId: auth.familyId,
            clientMode: auth.clientMode,
            clientName: auth.clientName,
          },
        },
      },
    };
  }

  if (method === "tools/list") {
    return {
      status: 200,
      payload: {
        jsonrpc: "2.0",
        id,
        result: {
          tools: buildMcpToolsForSpace(descriptor),
          resource: descriptor.resource,
          familyId: auth.familyId,
        },
      },
    };
  }

  if (method === "tools/call") {
    const toolName = typeof params.name === "string" ? params.name : "";
    const args =
      params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};

    const allowedTools = buildMcpToolsForSpace(descriptor);
    if (!allowedTools.some((t) => t.name === toolName)) {
      return {
        status: 200,
        payload: {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32601,
            message: `Tool "${toolName}" is not available on resource ${descriptor.pathname}`,
          },
        },
      };
    }

    const queryText = typeof args.query === "string" ? args.query.slice(0, 80) : "oauth 2.1";
    const summaryText =
      toolName === "docs.search"
        ? `Matched 2 RFC records for "${queryText}" on ${descriptor.resource} (family=${auth.familyId}, token_hash=${auth.tokenPrefix})`
        : toolName === "billing.quote"
          ? `Restricted billing ledger read on ${descriptor.resource} (family=${auth.familyId}, client=${auth.clientName})`
          : `Authorized ${toolName} on ${descriptor.resource} (mode=${auth.clientMode}, scope=${auth.scope})`;

    return {
      status: 200,
      payload: {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: summaryText }],
          structuredContent: {
            space: descriptor.space,
            resource: descriptor.resource,
            familyId: auth.familyId,
            clientMode: auth.clientMode,
            clientName: auth.clientName,
            scope: auth.scope,
            tokenHashPrefix: auth.tokenPrefix,
          },
        },
      },
    };
  }

  return {
    status: 200,
    payload: {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32601,
        message: `Unsupported MCP method "${method}"`,
      },
    },
  };
}

export async function handleRequest(
  request: Request,
  deps: RouterDeps
): Promise<Response> {
  const url = new URL(request.url);
  const { pathname } = url;
  const sessionId = getSessionId(request, url);
  let cachedLedger: OAuthLedgerClient | null = null;
  const ledger = (): OAuthLedgerClient => {
    if (!cachedLedger) {
      cachedLedger = deps.getLedger(sessionId);
    }
    return cachedLedger;
  };

  // Static landing page
  if (pathname === "/" || pathname === "/index.html") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405, { Allow: "GET, HEAD" });
    }
    const assetReq = new Request(new URL("/index.html", url.origin).toString(), {
      method: request.method,
      headers: request.headers,
    });
    const assetRes = await deps.assets.fetch(assetReq);
    const headers = new Headers(assetRes.headers);
    headers.set("Cache-Control", "no-cache");
    applySecurityHeaders(headers, true);
    return new Response(request.method === "HEAD" ? null : assetRes.body, {
      status: assetRes.status,
      statusText: assetRes.statusText,
      headers,
    });
  }

  // Opaque-origin DNS rebinding probe iframe
  if (pathname === "/probe/rebind-frame") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405, { Allow: "GET, HEAD" });
    }
    const headers = new Headers({
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache",
      "Content-Security-Policy": buildRebindProbeCsp(url.origin),
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    });
    return new Response(request.method === "HEAD" ? null : renderRebindProbeHtml(), {
      status: 200,
      headers,
    });
  }

  // CORS preflight for discovery & OAuth endpoints (NEVER for /mcp — /mcp enforces strict Origin!)
  if (
    request.method === "OPTIONS" &&
    (pathname.startsWith("/.well-known/") ||
      pathname.startsWith("/oauth/") ||
      pathname.startsWith("/cimd/"))
  ) {
    return new Response(null, { status: 204, headers: DISCOVERY_CORS });
  }

  // 1. RFC 9728 Protected Resource Metadata (root + path-insertion)
  const prmMatch = /^\/\.well-known\/oauth-protected-resource(\/.*)?$/.exec(pathname);
  if (prmMatch && (request.method === "GET" || request.method === "HEAD")) {
    const resourcePath = prmMatch[1] ?? "/mcp";
    const descriptor = parseMcpResourcePathname(resourcePath, url.origin);
    if (!descriptor) {
      return oauthError(
        "invalid_target",
        `Unknown MCP protected resource path "${resourcePath}"`,
        404
      );
    }
    return jsonResponse(
      buildProtectedResourceMetadata(descriptor, url.origin),
      200,
      { ...DISCOVERY_CORS, "Cache-Control": "no-cache" },
      request.method
    );
  }

  // 2. RFC 8414 Authorization Server Metadata
  if (
    pathname === "/.well-known/oauth-authorization-server" &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    return jsonResponse(
      buildAuthorizationServerMetadata(url.origin),
      200,
      { ...DISCOVERY_CORS, "Cache-Control": "no-cache" },
      request.method
    );
  }

  // 3. Built-in CIMD JSON Metadata Documents
  if (
    (pathname === "/cimd/valid-client.json" || pathname === "/cimd/spoofed-client.json") &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    const kind = pathname === "/cimd/valid-client.json" ? "valid" : "spoofed";
    return jsonResponse(
      buildBuiltinCimdDocument(kind, url.origin),
      200,
      { ...DISCOVERY_CORS, "Cache-Control": "no-cache" },
      request.method
    );
  }

  // 4. POST /oauth/register (Stateless Unsigned DCR, Signed DCR, or CIMD verification)
  if (pathname === "/oauth/register") {
    if (request.method !== "POST") {
      return oauthError("invalid_request", "Use POST /oauth/register", 405, {}, { Allow: "POST" });
    }
    const raw = await readBoundedBody(request);
    if (raw === null) {
      return oauthError("invalid_client_metadata", "Request body exceeds 16 KiB limit", 413);
    }
    let body: Record<string, unknown>;
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return oauthError("invalid_client_metadata", "Registration payload must be a JSON object");
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return oauthError("invalid_client_metadata", "Registration payload must be valid JSON");
    }

    // Optional CIMD pre-flight verification mode when a client submits an HTTPS client_id URL
    if (typeof body.cimd_url === "string" || (typeof body.client_id === "string" && isCimdUrlCandidate(body.client_id))) {
      const cimdUrl = typeof body.cimd_url === "string" ? body.cimd_url : String(body.client_id);
      const resolved = await resolveClientIdentity(cimdUrl, url.origin, ledger(), deps.fetchCimdDocument);
      if (!resolved.ok) {
        return oauthError(resolved.error, resolved.description, 400, { code: resolved.code });
      }
      await ledger().recordEvent(
        "CIMD_VERIFIED",
        200,
        resolved.client.mode,
        null,
        `Verified CIMD ${resolved.client.clientId} (origin=${resolved.client.verifiedOrigin})`
      );
      return jsonResponse(
        {
          client_id: resolved.client.clientId,
          client_name: resolved.client.name,
          redirect_uris: resolved.client.redirectUris,
          token_endpoint_auth_method: "none",
          registration_mode: "cimd-verified",
          verified_origin: resolved.client.verifiedOrigin,
          trust_notice: resolved.client.trustNotice,
        },
        200,
        DISCOVERY_CORS
      );
    }

    const uris = body.redirect_uris;
    if (!Array.isArray(uris) || uris.length === 0 || uris.length > MAX_REDIRECT_URIS) {
      return oauthError(
        "invalid_redirect_uri",
        `Provide 1 to ${MAX_REDIRECT_URIS} redirect_uris`
      );
    }
    if (!uris.every(redirectUriOk)) {
      return oauthError(
        "invalid_redirect_uri",
        "Each redirect_uri must use https:, loopback http:, or a safe custom app scheme"
      );
    }
    const authMethod = body.token_endpoint_auth_method ?? "none";
    if (authMethod !== "none") {
      return oauthError(
        "invalid_client_metadata",
        "Public MCP clients must use token_endpoint_auth_method: none with PKCE S256"
      );
    }
    const clientName =
      typeof body.client_name === "string" && body.client_name.trim()
        ? body.client_name.trim().slice(0, 64)
        : "MCP OAuth Client";
    const dcrMode = body.dcr_mode === "signed" ? "signed-dcr" : "unsigned-dcr";

    const clientId =
      dcrMode === "signed-dcr"
        ? await encodeSignedDcrClientId(clientName, uris, await ledger().getOrCreateDcrSecret())
        : encodeUnsignedDcrClientId(clientName, uris);

    await ledger().recordEvent(
      dcrMode === "signed-dcr" ? "DCR_SIGNED_ISSUED" : "DCR_UNSIGNED_ISSUED",
      201,
      dcrMode,
      null,
      `Issued stateless ${dcrMode} client_id for "${clientName}" (0 DB registration rows written)`
    );

    return jsonResponse(
      {
        client_id: clientId,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        client_name: clientName,
        redirect_uris: uris,
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        registration_mode: dcrMode,
        stored_registration_rows: 0,
      },
      201,
      DISCOVERY_CORS
    );
  }

  // 5. GET & POST /oauth/authorize
  if (pathname === "/oauth/authorize") {
    if (request.method !== "GET" && request.method !== "POST") {
      return oauthError("invalid_request", "Use GET or POST /oauth/authorize", 405, {}, { Allow: "GET, POST" });
    }
    const isPost = request.method === "POST";
    let params = url.searchParams;

    if (isPost) {
      const originHeader = request.headers.get("Origin");
      if (originHeader !== url.origin) {
        await ledger().recordEvent(
          "AUTHORIZE_CSRF_ORIGIN_BLOCKED",
          403,
          null,
          null,
          `Blocked POST /oauth/authorize with Origin="${originHeader ?? "(missing)"}" !== "${url.origin}"`
        );
        return consentHtmlResponse(
          renderConsentErrorPage(
            "Cross-origin consent submission blocked",
            "POST /oauth/authorize requires a matching same-origin Origin header."
          ),
          403,
          "'self'",
          { "X-OAuth-Error": "access_denied" }
        );
      }

      const raw = await readBoundedBody(request);
      if (raw === null) {
        return consentHtmlResponse(
          renderConsentErrorPage("Request too large", "Authorization form exceeds 16 KiB."),
          413,
          "'self'"
        );
      }
      if (/application\/json/i.test(request.headers.get("Content-Type") ?? "")) {
        params = new URLSearchParams();
        try {
          const parsed = JSON.parse(raw) as Record<string, unknown>;
          for (const [k, v] of Object.entries(parsed ?? {})) {
            if (v !== undefined && v !== null) params.set(k, String(v));
          }
        } catch {
          return oauthError("invalid_request", "Malformed JSON body on /oauth/authorize");
        }
      } else {
        params = new URLSearchParams(raw);
      }
    }

    const rawClientId = params.get("client_id") ?? "";
    const resolved = await resolveClientIdentity(
      rawClientId,
      url.origin,
      ledger(),
      deps.fetchCimdDocument
    );
    if (!resolved.ok) {
      return consentHtmlResponse(
        renderConsentErrorPage("Client identity rejected", resolved.description),
        400,
        "'self'",
        {
          "X-OAuth-Error": resolved.error,
          "X-OAuth-Error-Code": resolved.code,
          "X-OAuth-Error-Description": resolved.description,
        }
      );
    }

    const client = resolved.client;
    const redirectUri =
      params.get("redirect_uri") ?? (client.redirectUris.length === 1 ? client.redirectUris[0] : "");
    if (!client.redirectUris.includes(redirectUri)) {
      return consentHtmlResponse(
        renderConsentErrorPage(
          "Redirect URI mismatch",
          `Callback "${redirectUri}" is not registered for this client.`
        ),
        400,
        "'self'",
        { "X-OAuth-Error": "invalid_redirect_uri" }
      );
    }

    const state = params.get("state") ?? undefined;
    const failRedirect = (error: string, description: string) =>
      redirectResponse(redirectUri, {
        error,
        error_description: description,
        state,
        iss: url.origin,
      });

    if (params.get("response_type") !== "code") {
      return failRedirect("unsupported_response_type", "Only response_type=code is supported");
    }

    const codeChallenge = params.get("code_challenge") ?? "";
    if (
      params.get("code_challenge_method") !== "S256" ||
      !isValidPkceChallenge(codeChallenge)
    ) {
      return failRedirect(
        "invalid_request",
        "PKCE with code_challenge_method=S256 and a 43-char base64url challenge is required"
      );
    }

    const resource = parseMcpResourceUrl(params.get("resource"), url.origin);
    if (!resource) {
      return failRedirect(
        "invalid_target",
        `resource must be a canonical MCP URL on ${url.origin} (/mcp, /mcp/docs, or /mcp/billing)`
      );
    }

    const scope = (params.get("scope") ?? "mcp:tools").trim().slice(0, 64) || "mcp:tools";

    if (!isPost) {
      const html = renderConsentPage({
        client,
        resource,
        redirectUri,
        scope,
        params,
      });
      await ledger().recordEvent(
        "CONSENT_PREVIEW_RENDERED",
        200,
        client.mode,
        resource.resource,
        `Rendered frame-ancestors 'none' consent preview for "${client.name}" (mode=${client.mode}, callback=${new URL(redirectUri).host})`
      );
      return consentHtmlResponse(html, 200, formActionOriginFor(redirectUri), {
        "X-OAuth-Client-Mode": client.mode,
        "X-OAuth-Client-Name": client.name,
        "X-OAuth-Verified-Origin": client.verifiedOrigin ?? "none",
        "X-OAuth-Callback-Host": new URL(redirectUri).host,
      });
    }

    if (params.get("answer") !== "allow") {
      await ledger().recordEvent(
        "CONSENT_DENIED",
        303,
        client.mode,
        resource.resource,
        `User denied authorization for "${client.name}"`
      );
      return failRedirect("access_denied", "Authorization was denied on the consent screen");
    }

    const issued = await ledger().issueAuthCode({
      clientId: client.clientId,
      clientMode: client.mode,
      clientName: client.name,
      redirectUri,
      resource: resource.resource,
      scope,
      codeChallenge,
    });

    return redirectResponse(redirectUri, {
      code: issued.code,
      state,
      iss: url.origin,
    });
  }

  // Same-origin OAuth callback endpoint for real 303 redirect inspection
  if (pathname === "/oauth/callback" && (request.method === "GET" || request.method === "HEAD")) {
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const iss = url.searchParams.get("iss");
    const error = url.searchParams.get("error");
    const errorDescription = url.searchParams.get("error_description");
    return jsonResponse(
      {
        ok: !error && Boolean(code),
        code,
        state,
        iss,
        error,
        error_description: errorDescription,
        callback_url: url.href,
      },
      error ? 400 : 200,
      { "X-OAuth-Redirect-Followed": "303" },
      request.method
    );
  }

  // 6. POST /oauth/token
  if (pathname === "/oauth/token") {
    if (request.method !== "POST") {
      return oauthError("invalid_request", "Use POST /oauth/token", 405, {}, { Allow: "POST" });
    }
    const raw = await readBoundedBody(request);
    if (raw === null) {
      return oauthError("invalid_request", "Request body exceeds 16 KiB limit", 413);
    }

    let params = new URLSearchParams(raw);
    if (/application\/json/i.test(request.headers.get("Content-Type") ?? "")) {
      params = new URLSearchParams();
      try {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        for (const [k, v] of Object.entries(parsed ?? {})) {
          if (v !== undefined && v !== null) params.set(k, String(v));
        }
      } catch {
        return oauthError("invalid_request", "Malformed JSON body on /oauth/token");
      }
    }

    const grantType = params.get("grant_type") ?? "";
    const rawClientId = params.get("client_id") ?? "";
    const resolved = await resolveClientIdentity(
      rawClientId,
      url.origin,
      ledger(),
      deps.fetchCimdDocument
    );
    if (!resolved.ok) {
      return oauthError(resolved.error, resolved.description, 400, { code: resolved.code });
    }

    const requestedResourceParam = params.get("resource");
    let canonicalResource: string | undefined;
    if (requestedResourceParam !== null && requestedResourceParam !== "") {
      const parsedRes = parseMcpResourceUrl(requestedResourceParam, url.origin);
      if (!parsedRes) {
        return oauthError(
          "invalid_target",
          `resource "${requestedResourceParam}" is not a valid MCP endpoint on ${url.origin}`,
          400,
          { code: "INVALID_RESOURCE_TARGET" }
        );
      }
      canonicalResource = parsedRes.resource;
    }

    if (grantType === "authorization_code") {
      const code = params.get("code") ?? "";
      const codeVerifier = params.get("code_verifier") ?? "";
      const redirectUri = params.get("redirect_uri") ?? undefined;
      if (!code) {
        return oauthError("invalid_request", "code is required");
      }
      const result = await ledger().exchangeAuthCode({
        code,
        clientId: resolved.client.clientId,
        redirectUri,
        resource: canonicalResource,
        codeVerifier,
      });
      if (!result.ok) {
        return oauthError(result.error, result.error_description, result.status, {
          code: result.code,
        });
      }
      return jsonResponse(result.body, 200, DISCOVERY_CORS);
    }

    if (grantType === "refresh_token") {
      const refreshToken = params.get("refresh_token") ?? "";
      if (!refreshToken) {
        return oauthError("invalid_request", "refresh_token is required");
      }
      const result = await ledger().rotateRefreshToken({
        refreshToken,
        clientId: resolved.client.clientId,
        resource: canonicalResource,
      });
      if (!result.ok) {
        return oauthError(result.error, result.error_description, result.status, {
          code: result.code,
          family_id: result.family_id,
          revoked_access_tokens: result.revoked_access_tokens,
          revoked_refresh_tokens: result.revoked_refresh_tokens,
        });
      }
      return jsonResponse(result.body, 200, DISCOVERY_CORS);
    }

    return oauthError(
      "unsupported_grant_type",
      "Only grant_type=authorization_code and grant_type=refresh_token are supported"
    );
  }

  // 7. Protected MCP Resource: POST /mcp, /mcp/docs, /mcp/billing
  if (pathname === "/mcp" || pathname.startsWith("/mcp/")) {
    const descriptor = parseMcpResourcePathname(pathname, url.origin);
    if (!descriptor) {
      return jsonResponse(
        { error: "not_found", description: `Unknown MCP resource "${pathname}"` },
        404
      );
    }

    // DNS Rebinding Host/Origin gate BEFORE Bearer check (MCP 2025-11-25 Security requirement)
    const originCheck = validateMcpHostAndOrigin(request, url);
    if (!originCheck.ok) {
      await ledger().recordEvent(
        originCheck.code,
        403,
        null,
        descriptor.resource,
        `${originCheck.description} (Origin=${originCheck.observedOrigin ?? "none"}, Host=${originCheck.observedHost ?? "none"})`
      );
      return jsonResponse(
        {
          error: originCheck.error,
          code: originCheck.code,
          error_description: originCheck.description,
          observed_origin: originCheck.observedOrigin,
          observed_host: originCheck.observedHost,
          expected_origin: url.origin,
          expected_host: url.host,
        },
        403,
        { "X-MCP-Security-Gate": "dns-rebinding-origin-host-check" }
      );
    }

    if (request.method !== "POST") {
      return jsonResponse(
        { error: "method_not_allowed", description: "Use POST for Streamable HTTP MCP JSON-RPC" },
        405,
        { Allow: "POST" }
      );
    }

    const authHeader = request.headers.get("Authorization") ?? "";
    const bearerMatch = /^Bearer\s+([^\s]+)$/i.exec(authHeader.trim());
    if (!bearerMatch) {
      const wwwAuth = `Bearer realm="mcp", resource_metadata="${descriptor.metadataUrl}", scope="mcp:tools"`;
      await ledger().recordEvent(
        "MCP_CHALLENGE_401",
        401,
        null,
        descriptor.resource,
        `Returned 401 WWW-Authenticate pointing to ${descriptor.metadataUrl}`
      );
      return jsonResponse(
        {
          error: "unauthorized",
          code: "MISSING_BEARER_TOKEN",
          error_description: "Bearer access token required for MCP resource",
          resource: descriptor.resource,
          resource_metadata: descriptor.metadataUrl,
        },
        401,
        {
          "WWW-Authenticate": wwwAuth,
          "MCP-Protocol-Version": "2025-11-25",
        }
      );
    }

    const verification = await ledger().verifyAccessToken(bearerMatch[1], descriptor.resource);
    if (!verification.ok) {
      const safeDesc = verification.description.replace(/"/g, "'");
      const wwwAuth = `Bearer realm="mcp", error="invalid_token", error_description="${safeDesc}", resource_metadata="${descriptor.metadataUrl}"`;
      return jsonResponse(
        {
          error: verification.error,
          code: verification.code,
          error_description: verification.description,
          family_id: verification.familyId,
          revoke_reason: verification.revokeReason,
          expected_resource: verification.expectedResource ?? descriptor.resource,
          token_resource: verification.tokenResource,
          resource_metadata: descriptor.metadataUrl,
        },
        401,
        {
          "WWW-Authenticate": wwwAuth,
          "MCP-Protocol-Version": "2025-11-25",
        }
      );
    }

    const raw = await readBoundedBody(request);
    if (raw === null) {
      return jsonResponse({ error: "payload_too_large" }, 413);
    }
    let rpcBody: Record<string, unknown>;
    try {
      const parsed = JSON.parse(raw || "{}");
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return jsonResponse({ error: "invalid_jsonrpc" }, 400);
      }
      rpcBody = parsed as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: "invalid_json" }, 400);
    }

    const rpcResult = executeMcpRpc(rpcBody, descriptor, verification);
    return jsonResponse(rpcResult.payload, rpcResult.status, {
      "MCP-Protocol-Version": "2025-11-25",
      "X-MCP-Authorized-Resource": descriptor.resource,
      "X-MCP-Token-Family": verification.familyId,
    });
  }

  // 8. Lab inspection & health APIs
  if (pathname === "/api/health" && (request.method === "GET" || request.method === "HEAD")) {
    return jsonResponse(
      {
        ok: true,
        service: "mcp-oauth-handshake-lab",
        sessionId,
        durableObject: "OAuthLedger",
        rfc: ["RFC 9728", "RFC 8414", "RFC 7591", "RFC 7636", "RFC 8707", "MCP 2025-11-25 CIMD"],
      },
      200,
      {},
      request.method
    );
  }

  if (pathname === "/api/ledger/state" && (request.method === "GET" || request.method === "HEAD")) {
    const snapshot = await ledger().getSnapshot();
    return jsonResponse({ ...snapshot, sessionId }, 200, {}, request.method);
  }

  if (pathname === "/api/ledger/reset" && request.method === "POST") {
    await ledger().reset();
    const snapshot = await ledger().getSnapshot();
    return jsonResponse({ ...snapshot, sessionId }, 200);
  }

  if (pathname.startsWith("/api/")) {
    return jsonResponse({ ok: false, error: "Unknown API endpoint", path: pathname }, 404);
  }

  // Static assets via ASSETS binding with strict headers and no-cache
  const assetResponse = await deps.assets.fetch(request);
  const headers = new Headers(assetResponse.headers);
  applySecurityHeaders(headers, false);
  if (
    pathname === "/styles.css" ||
    pathname === "/app.js" ||
    pathname.startsWith("/lib/") ||
    pathname.startsWith("/probe/")
  ) {
    headers.set("Cache-Control", "no-cache");
  }
  return new Response(request.method === "HEAD" ? null : assetResponse.body, {
    status: assetResponse.status,
    statusText: assetResponse.statusText,
    headers,
  });
}
