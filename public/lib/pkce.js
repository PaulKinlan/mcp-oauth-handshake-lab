const TEXT_ENCODER = new TextEncoder();

/**
 * Encode bytes into unpadded base64url.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Generate a cryptographically random PKCE code_verifier (RFC 7636).
 * @param {number} [byteLength]
 * @returns {string}
 */
export function generateCodeVerifier(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

/**
 * Compute an RFC 7636 S256 code_challenge using WebCrypto SHA-256.
 * @param {string} verifier
 * @returns {Promise<string>}
 */
export async function computeS256Challenge(verifier) {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(verifier));
  return toBase64Url(new Uint8Array(digest));
}

/**
 * Forge an unsigned stateless DCR client_id (c_<b64url>) offline without contacting /oauth/register.
 * Demonstrates why unsigned DCR cannot authenticate client_name on the consent screen.
 * @param {string} clientName
 * @param {string[]} redirectUris
 * @returns {string}
 */
export function forgeUnsignedDcrClientId(clientName, redirectUris) {
  const json = JSON.stringify({ n: clientName, r: redirectUris });
  return `c_${toBase64Url(TEXT_ENCODER.encode(json))}`;
}

/**
 * Parse key="value" parameters from a WWW-Authenticate: Bearer header.
 * @param {string} headerValue
 * @returns {Record<string, string>}
 */
export function parseWwwAuthenticate(headerValue) {
  /** @type {Record<string, string>} */
  const params = {};
  const text = String(headerValue ?? "");
  const re = /([a-z_]+)="([^"]*)"/gi;
  let match = re.exec(text);
  while (match !== null) {
    params[match[1].toLowerCase()] = match[2];
    match = re.exec(text);
  }
  return params;
}

/**
 * Truncate sensitive token values for wire display while keeping structure verifiable.
 * @param {string} value
 * @returns {string}
 */
export function previewToken(value) {
  const text = String(value ?? "");
  if (text.length <= 24) return text;
  return `${text.slice(0, 14)}...${text.slice(-8)}`;
}

/**
 * Format an HTTP exchange for the wire trace panel.
 * @param {{
 *   label: string;
 *   method: string;
 *   url: string;
 *   requestHeaders?: Record<string, string>;
 *   requestBody?: string | null;
 *   status: number;
 *   responseHeaders?: Record<string, string>;
 *   responseBody?: string;
 *   durationMs?: number;
 * }} entry
 * @returns {string}
 */
export function formatHttpWireTrace(entry) {
  const lines = [];
  lines.push(`[${entry.label}] (${entry.durationMs ?? 0} ms)`);
  lines.push(`> ${entry.method} ${entry.url}`);
  if (entry.requestHeaders) {
    for (const [k, v] of Object.entries(entry.requestHeaders)) {
      lines.push(`> ${k}: ${v}`);
    }
  }
  if (entry.requestBody) {
    lines.push("");
    lines.push(entry.requestBody);
  }
  lines.push("");
  lines.push(`< HTTP ${entry.status}`);
  if (entry.responseHeaders) {
    for (const [k, v] of Object.entries(entry.responseHeaders)) {
      lines.push(`< ${k}: ${v}`);
    }
  }
  if (entry.responseBody) {
    lines.push("");
    lines.push(entry.responseBody);
  }
  return lines.join("\n");
}
