# MCP OAuth 2.1 Handshake Lab

Standalone Cloudflare Worker + SQLite Durable Object (`OAuthLedger`) workbench for Track 9 (`agent-bridges-and-discovery`), testing MCP OAuth 2.1 (`2025-11-25`) end-to-end without mocks.

## Implemented Endpoints

- `GET /.well-known/oauth-protected-resource` and path-insertion `/.well-known/oauth-protected-resource/mcp{/docs,/billing}` (RFC 9728)
- `GET /.well-known/oauth-authorization-server` (RFC 8414, advertising `S256` PKCE and `client_id_metadata_document_supported`)
- `GET /cimd/valid-client.json` and `GET /cimd/spoofed-client.json` (Client ID Metadata Documents)
- `POST /oauth/register` supporting stateless unsigned DCR (`c_<b64url>`), stateless HMAC-signed DCR (`cs_<b64url>.<sig>`), and CIMD verification
- `GET /oauth/authorize` and `POST /oauth/authorize` enforcing `frame-ancestors 'none'` consent CSP, same-origin `Origin` CSRF checks, and single-use PKCE `S256` authorization codes
- `POST /oauth/token` enforcing WebCrypto `S256` PKCE verification, burn-before-check code consumption, RFC 8707 `resource` binding, and SQLite refresh-token reuse family revocation
- `POST /mcp`, `POST /mcp/docs`, `POST /mcp/billing` enforcing DNS-rebinding `Origin`/`Host` checks (`403`), `WWW-Authenticate: Bearer resource_metadata="..."` (`401`), RFC 8707 audience checks, and JSON-RPC 2.0 tool execution

## Local Checks

```bash
npm run types
npm run check
```
