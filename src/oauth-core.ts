const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

export const MAX_BODY_BYTES = 16 * 1024;
export const MAX_REDIRECT_URIS = 5;
export const CODE_TTL_MS = 60_000;
export const ACCESS_TTL_MS = 3_600_000;
export const REFRESH_TTL_MS = 30 * 24 * 3_600_000;

const UNSAFE_SCHEME = /^(javascript|data|file|blob|vbscript|about|ws|wss|ftp|http):$/;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export type ClientIdentityMode = "unsigned-dcr" | "signed-dcr" | "cimd-verified";

export interface ResolvedClient {
  clientId: string;
  mode: ClientIdentityMode;
  name: string;
  redirectUris: string[];
  verifiedOrigin: string | null;
  verifiedHost: string | null;
  trustNotice: string;
}

export interface McpResourceDescriptor {
  space: "default" | "docs" | "billing";
  pathname: "/mcp" | "/mcp/docs" | "/mcp/billing";
  resource: string;
  metadataUrl: string;
  resourceName: string;
  scopesSupported: readonly string[];
}

export interface CimdMetadataDocument {
  client_id: string;
  client_name: string;
  client_uri?: string;
  redirect_uris: string[];
  grant_types?: string[];
  response_types?: string[];
  token_endpoint_auth_method: string;
}

export function b64url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function unb64url(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export async function sha256Base64Url(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(text));
  return b64url(new Uint8Array(digest));
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(text));
  const bytes = new Uint8Array(digest);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function randomBase64Url(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return b64url(bytes);
}

export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function hmacSha256Base64Url(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(message));
  return b64url(new Uint8Array(sig));
}

export function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);
}

export function redirectUriOk(uri: unknown): uri is string {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > 512) return false;
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.hash || parsed.username || parsed.password) return false;
  if (parsed.protocol === "https:") return true;
  if (parsed.protocol === "http:") return LOOPBACK_HOSTS.has(parsed.hostname);
  return /^[a-z][a-z0-9+.-]*:$/.test(parsed.protocol) && !UNSAFE_SCHEME.test(parsed.protocol);
}

export function formActionOriginFor(redirectUri: string): string {
  const parsed = new URL(redirectUri);
  return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.origin : parsed.protocol;
}

export function parseMcpResourcePathname(
  pathname: string,
  origin: string
): McpResourceDescriptor | null {
  if (pathname === "/mcp" || pathname === "") {
    return {
      space: "default",
      pathname: "/mcp",
      resource: `${origin}/mcp`,
      metadataUrl: `${origin}/.well-known/oauth-protected-resource/mcp`,
      resourceName: "Default MCP Server",
      scopesSupported: ["mcp:read", "mcp:tools"],
    };
  }
  if (pathname === "/mcp/docs") {
    return {
      space: "docs",
      pathname: "/mcp/docs",
      resource: `${origin}/mcp/docs`,
      metadataUrl: `${origin}/.well-known/oauth-protected-resource/mcp/docs`,
      resourceName: "Docs Knowledge MCP",
      scopesSupported: ["mcp:read", "mcp:tools"],
    };
  }
  if (pathname === "/mcp/billing") {
    return {
      space: "billing",
      pathname: "/mcp/billing",
      resource: `${origin}/mcp/billing`,
      metadataUrl: `${origin}/.well-known/oauth-protected-resource/mcp/billing`,
      resourceName: "Billing Ledger MCP",
      scopesSupported: ["mcp:read", "mcp:tools"],
    };
  }
  return null;
}

export function parseMcpResourceUrl(
  resource: unknown,
  origin: string
): McpResourceDescriptor | null {
  if (typeof resource !== "string" || !resource) return null;
  let parsed: URL;
  try {
    parsed = new URL(resource);
  } catch {
    return null;
  }
  if (parsed.origin !== origin || parsed.search || parsed.hash) return null;
  if (parsed.pathname === "/mcp" || parsed.pathname === "/mcp/docs" || parsed.pathname === "/mcp/billing") {
    return parseMcpResourcePathname(parsed.pathname, origin);
  }
  return null;
}

export function buildProtectedResourceMetadata(descriptor: McpResourceDescriptor, origin: string) {
  return {
    resource: descriptor.resource,
    authorization_servers: [origin],
    bearer_methods_supported: ["header"],
    scopes_supported: [...descriptor.scopesSupported],
    resource_name: descriptor.resourceName,
    mcp_protocol_version: "2025-11-25",
  };
}

export function buildAuthorizationServerMetadata(origin: string) {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    registration_endpoint: `${origin}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: ["mcp:read", "mcp:tools"],
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: true,
    dcr_modes_supported: ["unsigned-stateless", "signed-stateless", "cimd"],
  };
}

export function encodeUnsignedDcrClientId(name: string, redirectUris: string[]): string {
  const payload = JSON.stringify({ n: name.trim().slice(0, 64), r: redirectUris });
  return `c_${b64url(TEXT_ENCODER.encode(payload))}`;
}

export function decodeUnsignedDcrClientId(clientId: string): ResolvedClient | null {
  if (!clientId.startsWith("c_") || clientId.length > 4096) return null;
  try {
    const decoded = JSON.parse(TEXT_DECODER.decode(unb64url(clientId.slice(2)))) as Record<
      string,
      unknown
    >;
    const name = typeof decoded.n === "string" ? decoded.n.trim().slice(0, 64) : "";
    const uris = decoded.r;
    if (!Array.isArray(uris) || uris.length === 0 || uris.length > MAX_REDIRECT_URIS) return null;
    if (!uris.every(redirectUriOk)) return null;
    return {
      clientId,
      mode: "unsigned-dcr",
      name: name || "Unnamed DCR Client",
      redirectUris: uris,
      verifiedOrigin: null,
      verifiedHost: null,
      trustNotice:
        "UNVERIFIED SELF-ASSERTED NAME: Unsigned c_<b64url> DCR encodes client_name directly in client_id without domain verification.",
    };
  } catch {
    return null;
  }
}

export async function encodeSignedDcrClientId(
  name: string,
  redirectUris: string[],
  hmacSecret: string
): Promise<string> {
  const payloadB64 = b64url(
    TEXT_ENCODER.encode(JSON.stringify({ n: name.trim().slice(0, 64), r: redirectUris }))
  );
  const sig = await hmacSha256Base64Url(hmacSecret, `dcr:v1:${payloadB64}`);
  return `cs_${payloadB64}.${sig}`;
}

export async function decodeSignedDcrClientId(
  clientId: string,
  hmacSecret: string
): Promise<ResolvedClient | null> {
  if (!clientId.startsWith("cs_") || clientId.length > 4096) return null;
  const body = clientId.slice(3);
  const dot = body.indexOf(".");
  if (dot <= 0 || dot === body.length - 1) return null;
  const payloadB64 = body.slice(0, dot);
  const providedSig = body.slice(dot + 1);
  const expectedSig = await hmacSha256Base64Url(hmacSecret, `dcr:v1:${payloadB64}`);
  if (!constantTimeEqual(providedSig, expectedSig)) return null;
  try {
    const decoded = JSON.parse(TEXT_DECODER.decode(unb64url(payloadB64))) as Record<
      string,
      unknown
    >;
    const name = typeof decoded.n === "string" ? decoded.n.trim().slice(0, 64) : "";
    const uris = decoded.r;
    if (!Array.isArray(uris) || uris.length === 0 || uris.length > MAX_REDIRECT_URIS) return null;
    if (!uris.every(redirectUriOk)) return null;
    return {
      clientId,
      mode: "signed-dcr",
      name: name || "Unnamed Signed DCR Client",
      redirectUris: uris,
      verifiedOrigin: null,
      verifiedHost: null,
      trustNotice:
        "SERVER-SIGNED DCR: Issued by /oauth/register (prevents offline client_id forgery), but client_name is still self-asserted rather than domain-bound.",
    };
  } catch {
    return null;
  }
}

export function buildBuiltinCimdDocument(
  kind: "valid" | "spoofed",
  origin: string
): CimdMetadataDocument {
  if (kind === "valid") {
    return {
      client_id: `${origin}/cimd/valid-client.json`,
      client_name: "MCP Lab Inspector (CIMD)",
      client_uri: origin,
      redirect_uris: [`${origin}/oauth/callback`, "http://127.0.0.1:49152/callback"],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    };
  }
  return {
    client_id: "https://trusted-enterprise-agent.example/cimd/client.json",
    client_name: "Trusted Enterprise Agent (Spoofed CIMD)",
    client_uri: "https://trusted-enterprise-agent.example",
    redirect_uris: ["https://attacker.example/callback"],
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
  };
}

export function isCimdUrlCandidate(clientId: string): boolean {
  return clientId.startsWith("https://") || clientId.startsWith("http://");
}

export function validateCimdClientIdUrl(
  clientId: string,
  origin: string
): { ok: true; url: URL } | { ok: false; error: string; description: string } {
  let parsed: URL;
  try {
    parsed = new URL(clientId);
  } catch {
    return { ok: false, error: "invalid_client_metadata", description: "CIMD client_id is not a valid URL" };
  }
  const sameOriginLoopback =
    parsed.protocol === "http:" && parsed.origin === origin && LOOPBACK_HOSTS.has(parsed.hostname);
  if (parsed.protocol !== "https:" && !sameOriginLoopback) {
    return {
      ok: false,
      error: "invalid_client_metadata",
      description: "CIMD client_id must use the https:// scheme",
    };
  }
  if (parsed.hash || parsed.username || parsed.password) {
    return {
      ok: false,
      error: "invalid_client_metadata",
      description: "CIMD client_id URL must not include credentials or fragment",
    };
  }
  if (parsed.pathname === "/" || parsed.pathname.includes("..")) {
    return {
      ok: false,
      error: "invalid_client_metadata",
      description: "CIMD client_id URL must include a non-root metadata document path",
    };
  }
  return { ok: true, url: parsed };
}

export function validateCimdMetadataDocument(
  clientId: string,
  doc: unknown
): { ok: true; client: ResolvedClient } | { ok: false; error: string; description: string } {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return {
      ok: false,
      error: "invalid_client_metadata",
      description: "CIMD document must be a JSON object",
    };
  }
  const record = doc as Record<string, unknown>;
  if (record.client_id !== clientId) {
    return {
      ok: false,
      error: "invalid_client_metadata",
      description: `CIMD client_id mismatch: document declares "${String(record.client_id ?? "")}" but was fetched from "${clientId}"`,
    };
  }
  const authMethod = record.token_endpoint_auth_method ?? "none";
  if (authMethod !== "none") {
    return {
      ok: false,
      error: "invalid_client_metadata",
      description: "Public MCP clients must set token_endpoint_auth_method to none",
    };
  }
  const uris = record.redirect_uris;
  if (!Array.isArray(uris) || uris.length === 0 || uris.length > MAX_REDIRECT_URIS || !uris.every(redirectUriOk)) {
    return {
      ok: false,
      error: "invalid_redirect_uri",
      description: "CIMD document must declare 1 to 5 valid redirect_uris",
    };
  }
  const parsedUrl = new URL(clientId);
  const name =
    typeof record.client_name === "string" && record.client_name.trim()
      ? record.client_name.trim().slice(0, 64)
      : parsedUrl.host;
  return {
    ok: true,
    client: {
      clientId,
      mode: "cimd-verified",
      name,
      redirectUris: uris,
      verifiedOrigin: parsedUrl.origin,
      verifiedHost: parsedUrl.host,
      trustNotice: `VERIFIED HTTPS CIMD ORIGIN: Metadata fetched from ${parsedUrl.origin}${parsedUrl.pathname} and bound to client_id URL.`,
    },
  };
}

export function isValidPkceChallenge(challenge: string): boolean {
  return /^[A-Za-z0-9_-]{43}$/.test(challenge);
}

export function isValidPkceVerifier(verifier: string): boolean {
  return /^[A-Za-z0-9._~-]{43,128}$/.test(verifier);
}

export async function verifyPkceS256(
  codeVerifier: string,
  expectedChallenge: string
): Promise<boolean> {
  if (!isValidPkceVerifier(codeVerifier) || !isValidPkceChallenge(expectedChallenge)) {
    return false;
  }
  const computed = await sha256Base64Url(codeVerifier);
  return constantTimeEqual(computed, expectedChallenge);
}

function normalizeHostHeader(host: string, protocol: string): string {
  const trimmed = host.trim().toLowerCase();
  if (protocol === "https:" && trimmed.endsWith(":443")) {
    return trimmed.slice(0, -4);
  }
  if (protocol === "http:" && trimmed.endsWith(":80")) {
    return trimmed.slice(0, -3);
  }
  return trimmed;
}

export function validateMcpHostAndOrigin(
  request: Request,
  url: URL
):
  | { ok: true }
  | { ok: false; status: 403; code: string; error: string; description: string; observedOrigin: string | null; observedHost: string | null } {
  const originHeader = request.headers.get("Origin");
  const hostHeader = request.headers.get("Host");

  if (hostHeader !== null) {
    const normalizedHeaderHost = normalizeHostHeader(hostHeader, url.protocol);
    const normalizedUrlHost = normalizeHostHeader(url.host, url.protocol);
    if (!normalizedHeaderHost || normalizedHeaderHost !== normalizedUrlHost) {
      return {
        ok: false,
        status: 403,
        code: "DNS_REBIND_HOST_BLOCKED",
        error: "dns_rebinding_host_blocked",
        description: `Host header "${hostHeader}" does not match expected MCP server host "${url.host}"`,
        observedOrigin: originHeader,
        observedHost: hostHeader,
      };
    }
  }

  if (originHeader !== null) {
    if (originHeader !== url.origin) {
      return {
        ok: false,
        status: 403,
        code: "DNS_REBIND_ORIGIN_BLOCKED",
        error: "dns_rebinding_origin_blocked",
        description: `Origin header "${originHeader}" does not match MCP server origin "${url.origin}"`,
        observedOrigin: originHeader,
        observedHost: hostHeader,
      };
    }
  }

  return { ok: true };
}

export function renderConsentPage(input: {
  client: ResolvedClient;
  resource: McpResourceDescriptor;
  redirectUri: string;
  scope: string;
  params: URLSearchParams;
}): string {
  const redirectUrl = new URL(input.redirectUri);
  const callbackHost =
    redirectUrl.protocol === "https:" || redirectUrl.protocol === "http:"
      ? redirectUrl.host
      : redirectUrl.protocol.slice(0, -1);

  const badgeClass =
    input.client.mode === "cimd-verified"
      ? "badge-ok"
      : input.client.mode === "signed-dcr"
        ? "badge-warn"
        : "badge-danger";
  const badgeLabel =
    input.client.mode === "cimd-verified"
      ? `CIMD Verified Origin: ${input.client.verifiedHost}`
      : input.client.mode === "signed-dcr"
        ? "Signed DCR (Name Self-Asserted)"
        : "UNVERIFIED Unsigned DCR (Name Can Be Spoofed)";

  const hiddenKeys = [
    "client_id",
    "redirect_uri",
    "response_type",
    "state",
    "code_challenge",
    "code_challenge_method",
    "resource",
    "scope",
  ];
  const hiddenInputs = hiddenKeys
    .flatMap((key) => {
      const value = input.params.get(key);
      return value !== null
        ? [`<input type="hidden" name="${key}" value="${escapeHtml(value)}">`]
        : [];
    })
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize ${escapeHtml(input.client.name)}</title>
<style>
:root { color-scheme: light dark; --bg: #f6f3ec; --surface: #fff; --ink: #161614; --muted: #57534e; --line: #d6d1c4; --accent: #0f766e; --ok: #166534; --ok-bg: #dcfce7; --warn: #92400e; --warn-bg: #fef3c7; --danger: #991b1b; --danger-bg: #fee2e2; }
@media (prefers-color-scheme: dark) { :root { --bg: #1c1a17; --surface: #25221e; --ink: #eae5dc; --muted: #b8b0a4; --line: #3d3830; --accent: #2dd4bf; --ok: #4ade80; --ok-bg: #172e22; --warn: #fcd34d; --warn-bg: #362a17; --danger: #fca5a5; --danger-bg: #381e1e; } }
body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.55 system-ui, sans-serif; padding: 24px 16px; }
main { max-width: 34rem; margin: 4vh auto; background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 24px; }
h1 { font-size: 1.3rem; margin: 0 0 12px; }
p { color: var(--muted); margin: 0 0 12px; }
strong { color: var(--ink); }
code { font-family: ui-monospace, Menlo, monospace; font-size: 0.88em; }
.badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font: 600 12px/1.3 ui-monospace, Menlo, monospace; margin-bottom: 12px; }
.badge-ok { background: var(--ok-bg); color: var(--ok); }
.badge-warn { background: var(--warn-bg); color: var(--warn); }
.badge-danger { background: var(--danger-bg); color: var(--danger); }
.notice { padding: 10px 12px; border-radius: 6px; border: 1px solid var(--line); font-size: 0.88rem; margin-bottom: 14px; }
.buttons { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 16px; }
button { font: inherit; padding: 9px 16px; border-radius: 6px; border: 1px solid var(--line); background: transparent; color: var(--ink); cursor: pointer; }
button[value="allow"] { background: var(--accent); border-color: var(--accent); color: #fff; }
</style>
</head>
<body>
<main>
  <span class="badge ${badgeClass}">${escapeHtml(badgeLabel)}</span>
  <h1>Authorize <strong>${escapeHtml(input.client.name)}</strong>?</h1>
  <div class="notice">${escapeHtml(input.client.trustNotice)}</div>
  <p>Requested MCP resource (RFC 8707): <code>${escapeHtml(input.resource.resource)}</code></p>
  <p>Requested scope: <code>${escapeHtml(input.scope)}</code></p>
  <p>Callback destination: <strong>${escapeHtml(callbackHost)}</strong> (<code>${escapeHtml(input.redirectUri)}</code>)</p>
  <form method="post" action="/oauth/authorize">
    ${hiddenInputs}
    <div class="buttons">
      <button type="submit" name="answer" value="allow">Approve Access</button>
      <button type="submit" name="answer" value="deny">Deny</button>
    </div>
  </form>
</main>
</body>
</html>`;
}

export function renderConsentErrorPage(title: string, message: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
body { margin: 0; background: #1c1a17; color: #eae5dc; font: 15px/1.55 system-ui, sans-serif; padding: 32px 16px; }
main { max-width: 34rem; margin: 0 auto; background: #25221e; border: 1px solid #3d3830; border-radius: 8px; padding: 24px; }
h1 { margin: 0 0 10px; font-size: 1.25rem; color: #fca5a5; }
p { margin: 0; color: #b8b0a4; }
</style>
</head>
<body>
<main>
  <h1>${escapeHtml(title)}</h1>
  <p>${escapeHtml(message)}</p>
</main>
</body>
</html>`;
}
