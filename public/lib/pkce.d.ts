export function toBase64Url(bytes: Uint8Array): string;
export function generateCodeVerifier(byteLength?: number): string;
export function computeS256Challenge(verifier: string): Promise<string>;
export function forgeUnsignedDcrClientId(clientName: string, redirectUris: string[]): string;
export function parseWwwAuthenticate(headerValue: string): Record<string, string>;
export function previewToken(value: string): string;
export function formatHttpWireTrace(entry: {
  label: string;
  method: string;
  url: string;
  requestHeaders?: Record<string, string>;
  requestBody?: string | null;
  status: number;
  responseHeaders?: Record<string, string>;
  responseBody?: string;
  durationMs?: number;
}): string;
