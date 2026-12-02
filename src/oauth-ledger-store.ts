import {
  ACCESS_TTL_MS,
  CODE_TTL_MS,
  REFRESH_TTL_MS,
  randomBase64Url,
  sha256Hex,
  verifyPkceS256,
  type ClientIdentityMode,
} from "./oauth-core.ts";

export type SqlRowValue = string | number | null | ArrayBuffer;

export interface DurableStorageAdapter {
  sqlExec<T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
    query: string,
    ...bindings: unknown[]
  ): T[];
  setAlarm(scheduledTimeMs: number): Promise<void>;
}

const ALARM_WINDOW_MS = 60 * 60 * 1000;
const MAX_AUDIT_EVENTS = 80;

export interface IssueAuthCodeInput {
  clientId: string;
  clientMode: ClientIdentityMode;
  clientName: string;
  redirectUri: string;
  resource: string;
  scope: string;
  codeChallenge: string;
  nowMs?: number;
}

export interface ExchangeAuthCodeInput {
  code: string;
  clientId: string;
  redirectUri?: string;
  resource?: string;
  codeVerifier: string;
  nowMs?: number;
}

export interface RotateRefreshTokenInput {
  refreshToken: string;
  clientId: string;
  resource?: string;
  nowMs?: number;
}

export interface VerifyAccessTokenResult {
  ok: true;
  familyId: string;
  clientId: string;
  clientMode: string;
  clientName: string;
  resource: string;
  scope: string;
  tokenPrefix: string;
}

export interface VerifyAccessTokenError {
  ok: false;
  status: 401;
  error: "invalid_token";
  code:
    | "TOKEN_UNKNOWN"
    | "TOKEN_FAMILY_REVOKED"
    | "TOKEN_SUPERSEDED"
    | "TOKEN_EXPIRED"
    | "RFC8707_RESOURCE_MISMATCH";
  description: string;
  familyId?: string;
  expectedResource?: string;
  tokenResource?: string;
  revokeReason?: string | null;
}

export interface TokenGrantSuccess {
  ok: true;
  status: 200;
  body: {
    access_token: string;
    token_type: "Bearer";
    expires_in: number;
    refresh_token: string;
    scope: string;
    resource: string;
    family_id: string;
    generation: number;
  };
}

export interface OAuthLedgerError {
  ok: false;
  status: 400;
  error: string;
  error_description: string;
  code: string;
  family_id?: string;
  revoked_access_tokens?: number;
  revoked_refresh_tokens?: number;
}

export interface LedgerSnapshot {
  ok: true;
  counts: {
    activeFamilies: number;
    revokedFamilies: number;
    authCodesIssued: number;
    authCodesBurnedOnError: number;
    activeAccessTokens: number;
    revokedAccessTokens: number;
    spentRefreshTokens: number;
    revokedRefreshTokens: number;
  };
  tokenFamilies: Array<{
    familyId: string;
    clientMode: string;
    clientName: string;
    resource: string;
    scope: string;
    status: "ACTIVE" | "REVOKED";
    revokeReason: string | null;
    createdAtIso: string;
    revokedAtIso: string | null;
  }>;
  authCodes: Array<{
    codePrefix: string;
    clientMode: string;
    clientName: string;
    resource: string;
    outcome: string;
    createdAtIso: string;
    consumedAtIso: string | null;
  }>;
  refreshTokens: Array<{
    tokenPrefix: string;
    familyId: string;
    generation: number;
    state: "ACTIVE" | "SPENT" | "REVOKED";
    createdAtIso: string;
  }>;
  auditEvents: Array<{
    id: number;
    createdAtIso: string;
    eventType: string;
    status: number;
    clientMode: string | null;
    resource: string | null;
    detail: string;
  }>;
}

interface AuthCodeRow extends Record<string, SqlRowValue> {
  code_hash: string;
  code_prefix: string;
  client_id: string;
  client_mode: string;
  client_name: string;
  redirect_uri: string;
  resource: string;
  scope: string;
  code_challenge: string;
  created_at: number;
  expires_at: number;
  consumed_at: number | null;
  outcome: string;
}

interface RefreshJoinRow extends Record<string, SqlRowValue> {
  token_hash: string;
  token_prefix: string;
  family_id: string;
  client_id: string;
  resource: string;
  scope: string;
  generation: number;
  expires_at: number;
  spent_at: number | null;
  revoked_at: number | null;
  family_revoked_at: number | null;
  family_revoke_reason: string | null;
  client_mode: string;
  client_name: string;
}

interface AccessJoinRow extends Record<string, SqlRowValue> {
  token_hash: string;
  token_prefix: string;
  family_id: string;
  client_id: string;
  resource: string;
  scope: string;
  expires_at: number;
  revoked_at: number | null;
  superseded_at: number | null;
  family_revoked_at: number | null;
  family_revoke_reason: string | null;
  client_mode: string;
  client_name: string;
}

export class OAuthLedgerStore {
  private readonly storage: DurableStorageAdapter;

  constructor(storage: DurableStorageAdapter) {
    this.storage = storage;
  }

  ensureSchema(): void {
    this.storage.sqlExec(`
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      )
    `);
    this.storage.sqlExec(`
      CREATE TABLE IF NOT EXISTS auth_codes (
        code_hash TEXT PRIMARY KEY,
        code_prefix TEXT NOT NULL,
        client_id TEXT NOT NULL,
        client_mode TEXT NOT NULL,
        client_name TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        resource TEXT NOT NULL,
        scope TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER,
        outcome TEXT NOT NULL
      )
    `);
    this.storage.sqlExec(`
      CREATE TABLE IF NOT EXISTS token_families (
        family_id TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        client_mode TEXT NOT NULL,
        client_name TEXT NOT NULL,
        resource TEXT NOT NULL,
        scope TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        revoked_at INTEGER,
        revoke_reason TEXT
      )
    `);
    this.storage.sqlExec(`
      CREATE TABLE IF NOT EXISTS access_tokens (
        token_hash TEXT PRIMARY KEY,
        token_prefix TEXT NOT NULL,
        family_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        resource TEXT NOT NULL,
        scope TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER,
        superseded_at INTEGER
      )
    `);
    this.storage.sqlExec(`
      CREATE TABLE IF NOT EXISTS refresh_tokens (
        token_hash TEXT PRIMARY KEY,
        token_prefix TEXT NOT NULL,
        family_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        resource TEXT NOT NULL,
        scope TEXT NOT NULL,
        generation INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        spent_at INTEGER,
        revoked_at INTEGER
      )
    `);
    this.storage.sqlExec(`
      CREATE TABLE IF NOT EXISTS audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        status INTEGER NOT NULL,
        client_mode TEXT,
        resource TEXT,
        detail TEXT NOT NULL
      )
    `);
  }

  getOrCreateDcrSecret(): string {
    const existing = this.storage.sqlExec<{ value: string }>(
      "SELECT value FROM meta WHERE key = ?",
      "dcr_hmac_secret"
    );
    if (existing.length > 0 && typeof existing[0].value === "string") {
      return existing[0].value;
    }
    const secret = randomBase64Url(32);
    this.storage.sqlExec(
      "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
      "dcr_hmac_secret",
      secret
    );
    return secret;
  }

  recordEvent(
    eventType: string,
    status: number,
    clientMode: string | null,
    resource: string | null,
    detail: string,
    nowMs = Date.now()
  ): void {
    this.storage.sqlExec(
      "INSERT INTO audit_events (created_at, event_type, status, client_mode, resource, detail) VALUES (?, ?, ?, ?, ?, ?)",
      nowMs,
      eventType,
      status,
      clientMode,
      resource,
      detail.slice(0, 360)
    );
    this.storage.sqlExec(
      `DELETE FROM audit_events WHERE id NOT IN (SELECT id FROM audit_events ORDER BY id DESC LIMIT ?)`,
      MAX_AUDIT_EVENTS
    );
  }

  async issueAuthCode(input: IssueAuthCodeInput): Promise<{ code: string; codePrefix: string; expiresAt: number }> {
    const now = input.nowMs ?? Date.now();
    const code = randomBase64Url(32);
    const codeHash = await sha256Hex(code);
    const codePrefix = codeHash.slice(0, 12);
    const expiresAt = now + CODE_TTL_MS;

    this.storage.sqlExec(
      `INSERT INTO auth_codes (
        code_hash, code_prefix, client_id, client_mode, client_name,
        redirect_uri, resource, scope, code_challenge, created_at, expires_at, consumed_at, outcome
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      codeHash,
      codePrefix,
      input.clientId,
      input.clientMode,
      input.clientName,
      input.redirectUri,
      input.resource,
      input.scope,
      input.codeChallenge,
      now,
      expiresAt,
      "PENDING"
    );

    this.recordEvent(
      "AUTH_CODE_ISSUED",
      303,
      input.clientMode,
      input.resource,
      `Issued single-use PKCE S256 auth code hash=${codePrefix} for ${input.clientName}`,
      now
    );

    await this.storage.setAlarm(now + ALARM_WINDOW_MS);
    return { code, codePrefix, expiresAt };
  }

  async exchangeAuthCode(
    input: ExchangeAuthCodeInput
  ): Promise<TokenGrantSuccess | OAuthLedgerError> {
    const now = input.nowMs ?? Date.now();
    const codeHash = await sha256Hex(input.code);
    const rows = this.storage.sqlExec<AuthCodeRow>(
      "SELECT * FROM auth_codes WHERE code_hash = ?",
      codeHash
    );
    if (rows.length === 0) {
      this.recordEvent(
        "AUTH_CODE_UNKNOWN",
        400,
        null,
        input.resource ?? null,
        "Rejected unknown authorization_code",
        now
      );
      return {
        ok: false,
        status: 400,
        error: "invalid_grant",
        error_description: "Authorization code not recognized",
        code: "AUTH_CODE_UNKNOWN",
      };
    }

    const row = rows[0];
    if (row.consumed_at !== null) {
      this.recordEvent(
        "AUTH_CODE_REPLAY_BLOCKED",
        400,
        row.client_mode,
        row.resource,
        `Rejected replay of already-consumed code hash=${row.code_prefix} (prior outcome: ${row.outcome})`,
        now
      );
      return {
        ok: false,
        status: 400,
        error: "invalid_grant",
        error_description: `Authorization code already consumed (burn-before-check; prior outcome: ${row.outcome})`,
        code: "AUTH_CODE_ALREADY_CONSUMED",
      };
    }

    // BURN-BEFORE-CHECK: Mark consumed in SQLite BEFORE validating expiry, client, redirect, resource, or PKCE.
    this.storage.sqlExec(
      "UPDATE auth_codes SET consumed_at = ?, outcome = ? WHERE code_hash = ?",
      now,
      "CONSUMING",
      codeHash
    );

    const burnWithError = (
      error: string,
      code: string,
      description: string
    ): OAuthLedgerError => {
      const outcome = `BURNED_ON_ERROR:${code}`;
      this.storage.sqlExec(
        "UPDATE auth_codes SET outcome = ? WHERE code_hash = ?",
        outcome,
        codeHash
      );
      this.recordEvent(
        "AUTH_CODE_BURNED_ON_ERROR",
        400,
        row.client_mode,
        row.resource,
        `Burned code hash=${row.code_prefix} before issuing tokens (${code}: ${description})`,
        now
      );
      return {
        ok: false,
        status: 400,
        error,
        error_description: description,
        code,
      };
    };

    if (row.expires_at < now) {
      return burnWithError("invalid_grant", "AUTH_CODE_EXPIRED", "Authorization code expired");
    }
    if (input.clientId !== row.client_id) {
      return burnWithError(
        "invalid_grant",
        "CLIENT_ID_MISMATCH",
        "client_id does not match the authorization code"
      );
    }
    if (input.redirectUri !== undefined && input.redirectUri !== row.redirect_uri) {
      return burnWithError(
        "invalid_grant",
        "REDIRECT_URI_MISMATCH",
        "redirect_uri does not match the authorization code"
      );
    }
    if (input.resource !== undefined && input.resource !== row.resource) {
      return burnWithError(
        "invalid_target",
        "RFC8707_RESOURCE_MISMATCH",
        `resource "${input.resource}" does not match code resource "${row.resource}"`
      );
    }

    const pkceValid = await verifyPkceS256(input.codeVerifier, row.code_challenge);
    if (!pkceValid) {
      return burnWithError(
        "invalid_grant",
        "PKCE_S256_MISMATCH",
        "PKCE code_verifier SHA-256 digest does not match code_challenge; code permanently burned"
      );
    }

    this.storage.sqlExec(
      "UPDATE auth_codes SET outcome = ? WHERE code_hash = ?",
      "EXCHANGED",
      codeHash
    );

    const familyId = `fam_${randomBase64Url(12)}`;
    const accessToken = `mcp_at_${randomBase64Url(32)}`;
    const refreshToken = `mcp_rt_${randomBase64Url(32)}`;
    const accessHash = await sha256Hex(accessToken);
    const refreshHash = await sha256Hex(refreshToken);

    this.storage.sqlExec(
      `INSERT INTO token_families (
        family_id, client_id, client_mode, client_name, resource, scope, created_at, revoked_at, revoke_reason
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
      familyId,
      row.client_id,
      row.client_mode,
      row.client_name,
      row.resource,
      row.scope,
      now
    );

    this.storage.sqlExec(
      `INSERT INTO access_tokens (
        token_hash, token_prefix, family_id, client_id, resource, scope, created_at, expires_at, revoked_at, superseded_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
      accessHash,
      accessHash.slice(0, 12),
      familyId,
      row.client_id,
      row.resource,
      row.scope,
      now,
      now + ACCESS_TTL_MS
    );

    this.storage.sqlExec(
      `INSERT INTO refresh_tokens (
        token_hash, token_prefix, family_id, client_id, resource, scope, generation, created_at, expires_at, spent_at, revoked_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
      refreshHash,
      refreshHash.slice(0, 12),
      familyId,
      row.client_id,
      row.resource,
      row.scope,
      1,
      now,
      now + REFRESH_TTL_MS
    );

    this.recordEvent(
      "TOKEN_FAMILY_ISSUED",
      200,
      row.client_mode,
      row.resource,
      `Exchanged code hash=${row.code_prefix} -> family=${familyId} (gen 1, access=${accessHash.slice(0, 8)}, refresh=${refreshHash.slice(0, 8)})`,
      now
    );

    await this.storage.setAlarm(now + ALARM_WINDOW_MS);

    return {
      ok: true,
      status: 200,
      body: {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: Math.floor(ACCESS_TTL_MS / 1000),
        refresh_token: refreshToken,
        scope: row.scope,
        resource: row.resource,
        family_id: familyId,
        generation: 1,
      },
    };
  }

  async rotateRefreshToken(
    input: RotateRefreshTokenInput
  ): Promise<TokenGrantSuccess | OAuthLedgerError> {
    const now = input.nowMs ?? Date.now();
    const refreshHash = await sha256Hex(input.refreshToken);
    const rows = this.storage.sqlExec<RefreshJoinRow>(
      `SELECT
        rt.token_hash, rt.token_prefix, rt.family_id, rt.client_id, rt.resource, rt.scope,
        rt.generation, rt.expires_at, rt.spent_at, rt.revoked_at,
        tf.revoked_at AS family_revoked_at, tf.revoke_reason AS family_revoke_reason,
        tf.client_mode, tf.client_name
       FROM refresh_tokens rt
       JOIN token_families tf ON tf.family_id = rt.family_id
       WHERE rt.token_hash = ?`,
      refreshHash
    );

    if (rows.length === 0) {
      this.recordEvent(
        "REFRESH_UNKNOWN",
        400,
        null,
        input.resource ?? null,
        "Rejected unknown refresh_token",
        now
      );
      return {
        ok: false,
        status: 400,
        error: "invalid_grant",
        error_description: "Refresh token not recognized",
        code: "REFRESH_TOKEN_UNKNOWN",
      };
    }

    const row = rows[0];

    if (input.clientId !== row.client_id) {
      this.recordEvent(
        "REFRESH_CLIENT_MISMATCH",
        400,
        row.client_mode,
        row.resource,
        `Rejected refresh_token hash=${row.token_prefix} presented by wrong client_id`,
        now
      );
      return {
        ok: false,
        status: 400,
        error: "invalid_grant",
        error_description: "Refresh token belongs to a different client_id",
        code: "REFRESH_CLIENT_MISMATCH",
      };
    }

    // REFRESH-TOKEN REUSE KILL-SWITCH: A spent refresh token presented again revokes the ENTIRE token family!
    if (row.spent_at !== null) {
      const accessCountRow = this.storage.sqlExec<{ count: number }>(
        "SELECT COUNT(*) AS count FROM access_tokens WHERE family_id = ? AND revoked_at IS NULL",
        row.family_id
      );
      const refreshCountRow = this.storage.sqlExec<{ count: number }>(
        "SELECT COUNT(*) AS count FROM refresh_tokens WHERE family_id = ? AND revoked_at IS NULL",
        row.family_id
      );
      const revokedAccessCount = Number(accessCountRow[0]?.count ?? 0);
      const revokedRefreshCount = Number(refreshCountRow[0]?.count ?? 0);

      this.storage.sqlExec(
        "UPDATE token_families SET revoked_at = COALESCE(revoked_at, ?), revoke_reason = COALESCE(revoke_reason, ?) WHERE family_id = ?",
        now,
        "refresh_token_reuse_detected",
        row.family_id
      );
      this.storage.sqlExec(
        "UPDATE access_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
        now,
        row.family_id
      );
      this.storage.sqlExec(
        "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
        now,
        row.family_id
      );

      this.recordEvent(
        "REFRESH_REUSE_FAMILY_REVOKED",
        400,
        row.client_mode,
        row.resource,
        `KILL-SWITCH: Spent refresh token gen=${row.generation} (${row.token_prefix}) replayed; revoked family=${row.family_id} (${revokedAccessCount} access, ${revokedRefreshCount} refresh tokens)`,
        now
      );

      return {
        ok: false,
        status: 400,
        error: "invalid_grant",
        error_description:
          "Refresh token reuse detected; entire token family (active access and refresh tokens) revoked in SQLite ledger",
        code: "REFRESH_TOKEN_REUSE_FAMILY_REVOKED",
        family_id: row.family_id,
        revoked_access_tokens: revokedAccessCount,
        revoked_refresh_tokens: revokedRefreshCount,
      };
    }

    if (row.family_revoked_at !== null || row.revoked_at !== null) {
      this.recordEvent(
        "REFRESH_ON_REVOKED_FAMILY",
        400,
        row.client_mode,
        row.resource,
        `Rejected refresh token gen=${row.generation} on revoked family=${row.family_id} (${row.family_revoke_reason ?? "revoked"})`,
        now
      );
      return {
        ok: false,
        status: 400,
        error: "invalid_grant",
        error_description: `Token family ${row.family_id} has been revoked (${row.family_revoke_reason ?? "revoked"})`,
        code: "TOKEN_FAMILY_REVOKED",
        family_id: row.family_id,
      };
    }

    if (row.expires_at < now) {
      return {
        ok: false,
        status: 400,
        error: "invalid_grant",
        error_description: "Refresh token expired",
        code: "REFRESH_TOKEN_EXPIRED",
      };
    }

    if (input.resource !== undefined && input.resource !== row.resource) {
      this.recordEvent(
        "REFRESH_RFC8707_MISMATCH",
        400,
        row.client_mode,
        input.resource,
        `Rejected refresh token for "${row.resource}" requested against "${input.resource}"`,
        now
      );
      return {
        ok: false,
        status: 400,
        error: "invalid_target",
        error_description: `Refresh token is bound to resource "${row.resource}", not "${input.resource}"`,
        code: "RFC8707_RESOURCE_MISMATCH",
      };
    }

    const nextGeneration = Number(row.generation) + 1;
    const newAccessToken = `mcp_at_${randomBase64Url(32)}`;
    const newRefreshToken = `mcp_rt_${randomBase64Url(32)}`;
    const newAccessHash = await sha256Hex(newAccessToken);
    const newRefreshHash = await sha256Hex(newRefreshToken);

    this.storage.sqlExec(
      "UPDATE refresh_tokens SET spent_at = ? WHERE token_hash = ?",
      now,
      refreshHash
    );
    this.storage.sqlExec(
      "UPDATE access_tokens SET superseded_at = COALESCE(superseded_at, ?) WHERE family_id = ? AND revoked_at IS NULL",
      now,
      row.family_id
    );
    this.storage.sqlExec(
      `INSERT INTO access_tokens (
        token_hash, token_prefix, family_id, client_id, resource, scope, created_at, expires_at, revoked_at, superseded_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
      newAccessHash,
      newAccessHash.slice(0, 12),
      row.family_id,
      row.client_id,
      row.resource,
      row.scope,
      now,
      now + ACCESS_TTL_MS
    );
    this.storage.sqlExec(
      `INSERT INTO refresh_tokens (
        token_hash, token_prefix, family_id, client_id, resource, scope, generation, created_at, expires_at, spent_at, revoked_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
      newRefreshHash,
      newRefreshHash.slice(0, 12),
      row.family_id,
      row.client_id,
      row.resource,
      row.scope,
      nextGeneration,
      now,
      now + REFRESH_TTL_MS
    );

    this.recordEvent(
      "REFRESH_ROTATED",
      200,
      row.client_mode,
      row.resource,
      `Rotated family=${row.family_id} gen ${row.generation} (${row.token_prefix} marked SPENT) -> gen ${nextGeneration} (${newRefreshHash.slice(0, 8)})`,
      now
    );

    await this.storage.setAlarm(now + ALARM_WINDOW_MS);

    return {
      ok: true,
      status: 200,
      body: {
        access_token: newAccessToken,
        token_type: "Bearer",
        expires_in: Math.floor(ACCESS_TTL_MS / 1000),
        refresh_token: newRefreshToken,
        scope: row.scope,
        resource: row.resource,
        family_id: row.family_id,
        generation: nextGeneration,
      },
    };
  }

  async verifyAccessToken(
    rawToken: string,
    expectedResource: string,
    nowMs = Date.now()
  ): Promise<VerifyAccessTokenResult | VerifyAccessTokenError> {
    const tokenHash = await sha256Hex(rawToken);
    const rows = this.storage.sqlExec<AccessJoinRow>(
      `SELECT
        at.token_hash, at.token_prefix, at.family_id, at.client_id, at.resource, at.scope,
        at.expires_at, at.revoked_at, at.superseded_at,
        tf.revoked_at AS family_revoked_at, tf.revoke_reason AS family_revoke_reason,
        tf.client_mode, tf.client_name
       FROM access_tokens at
       JOIN token_families tf ON tf.family_id = at.family_id
       WHERE at.token_hash = ?`,
      tokenHash
    );

    if (rows.length === 0) {
      this.recordEvent(
        "MCP_TOKEN_UNKNOWN",
        401,
        null,
        expectedResource,
        "Rejected unknown Bearer token on protected MCP resource",
        nowMs
      );
      return {
        ok: false,
        status: 401,
        error: "invalid_token",
        code: "TOKEN_UNKNOWN",
        description: "Bearer token is not recognized",
      };
    }

    const row = rows[0];
    if (row.family_revoked_at !== null || row.revoked_at !== null) {
      this.recordEvent(
        "MCP_REVOKED_TOKEN_BLOCKED",
        401,
        row.client_mode,
        expectedResource,
        `Blocked revoked token hash=${row.token_prefix} from family=${row.family_id} (${row.family_revoke_reason ?? "revoked"})`,
        nowMs
      );
      return {
        ok: false,
        status: 401,
        error: "invalid_token",
        code: "TOKEN_FAMILY_REVOKED",
        description: `Access token revoked because family ${row.family_id} was terminated (${row.family_revoke_reason ?? "revoked"})`,
        familyId: row.family_id,
        revokeReason: row.family_revoke_reason,
      };
    }

    if (row.superseded_at !== null) {
      return {
        ok: false,
        status: 401,
        error: "invalid_token",
        code: "TOKEN_SUPERSEDED",
        description: "Access token was superseded by refresh rotation",
        familyId: row.family_id,
      };
    }

    if (row.expires_at < nowMs) {
      return {
        ok: false,
        status: 401,
        error: "invalid_token",
        code: "TOKEN_EXPIRED",
        description: "Access token expired",
        familyId: row.family_id,
      };
    }

    if (row.resource !== expectedResource) {
      this.recordEvent(
        "MCP_RFC8707_RESOURCE_MISMATCH",
        401,
        row.client_mode,
        expectedResource,
        `Blocked RFC 8707 cross-resource replay: token aud="${row.resource}" presented to "${expectedResource}"`,
        nowMs
      );
      return {
        ok: false,
        status: 401,
        error: "invalid_token",
        code: "RFC8707_RESOURCE_MISMATCH",
        description: `Token resource audience "${row.resource}" does not match "${expectedResource}" (RFC 8707)`,
        familyId: row.family_id,
        expectedResource,
        tokenResource: row.resource,
      };
    }

    this.recordEvent(
      "MCP_CALL_AUTHORIZED",
      200,
      row.client_mode,
      expectedResource,
      `Authorized Bearer token hash=${row.token_prefix} (family=${row.family_id}, scope=${row.scope})`,
      nowMs
    );

    return {
      ok: true,
      familyId: row.family_id,
      clientId: row.client_id,
      clientMode: row.client_mode,
      clientName: row.client_name,
      resource: row.resource,
      scope: row.scope,
      tokenPrefix: row.token_prefix,
    };
  }

  getSnapshot(): LedgerSnapshot {
    const families = this.storage.sqlExec<{
      family_id: string;
      client_mode: string;
      client_name: string;
      resource: string;
      scope: string;
      created_at: number;
      revoked_at: number | null;
      revoke_reason: string | null;
    }>("SELECT * FROM token_families ORDER BY created_at DESC LIMIT 20");

    const codes = this.storage.sqlExec<{
      code_prefix: string;
      client_mode: string;
      client_name: string;
      resource: string;
      outcome: string;
      created_at: number;
      consumed_at: number | null;
    }>("SELECT code_prefix, client_mode, client_name, resource, outcome, created_at, consumed_at FROM auth_codes ORDER BY created_at DESC LIMIT 20");

    const refreshes = this.storage.sqlExec<{
      token_prefix: string;
      family_id: string;
      generation: number;
      created_at: number;
      spent_at: number | null;
      revoked_at: number | null;
    }>("SELECT token_prefix, family_id, generation, created_at, spent_at, revoked_at FROM refresh_tokens ORDER BY created_at DESC LIMIT 24");

    const events = this.storage.sqlExec<{
      id: number;
      created_at: number;
      event_type: string;
      status: number;
      client_mode: string | null;
      resource: string | null;
      detail: string;
    }>("SELECT id, created_at, event_type, status, client_mode, resource, detail FROM audit_events ORDER BY id DESC LIMIT 30");

    const countQuery = (sql: string): number => {
      const res = this.storage.sqlExec<{ c: number }>(sql);
      return Number(res[0]?.c ?? 0);
    };

    return {
      ok: true,
      counts: {
        activeFamilies: countQuery("SELECT COUNT(*) AS c FROM token_families WHERE revoked_at IS NULL"),
        revokedFamilies: countQuery("SELECT COUNT(*) AS c FROM token_families WHERE revoked_at IS NOT NULL"),
        authCodesIssued: countQuery("SELECT COUNT(*) AS c FROM auth_codes"),
        authCodesBurnedOnError: countQuery("SELECT COUNT(*) AS c FROM auth_codes WHERE outcome LIKE 'BURNED_ON_ERROR:%'"),
        activeAccessTokens: countQuery("SELECT COUNT(*) AS c FROM access_tokens WHERE revoked_at IS NULL AND superseded_at IS NULL"),
        revokedAccessTokens: countQuery("SELECT COUNT(*) AS c FROM access_tokens WHERE revoked_at IS NOT NULL"),
        spentRefreshTokens: countQuery("SELECT COUNT(*) AS c FROM refresh_tokens WHERE spent_at IS NOT NULL"),
        revokedRefreshTokens: countQuery("SELECT COUNT(*) AS c FROM refresh_tokens WHERE revoked_at IS NOT NULL"),
      },
      tokenFamilies: families.map((f) => ({
        familyId: f.family_id,
        clientMode: f.client_mode,
        clientName: f.client_name,
        resource: f.resource,
        scope: f.scope,
        status: f.revoked_at === null ? "ACTIVE" : "REVOKED",
        revokeReason: f.revoke_reason,
        createdAtIso: new Date(f.created_at).toISOString(),
        revokedAtIso: f.revoked_at !== null ? new Date(f.revoked_at).toISOString() : null,
      })),
      authCodes: codes.map((c) => ({
        codePrefix: c.code_prefix,
        clientMode: c.client_mode,
        clientName: c.client_name,
        resource: c.resource,
        outcome: c.outcome,
        createdAtIso: new Date(c.created_at).toISOString(),
        consumedAtIso: c.consumed_at !== null ? new Date(c.consumed_at).toISOString() : null,
      })),
      refreshTokens: refreshes.map((r) => ({
        tokenPrefix: r.token_prefix,
        familyId: r.family_id,
        generation: Number(r.generation),
        state: r.revoked_at !== null ? "REVOKED" : r.spent_at !== null ? "SPENT" : "ACTIVE",
        createdAtIso: new Date(r.created_at).toISOString(),
      })),
      auditEvents: events.map((e) => ({
        id: Number(e.id),
        createdAtIso: new Date(e.created_at).toISOString(),
        eventType: e.event_type,
        status: Number(e.status),
        clientMode: e.client_mode,
        resource: e.resource,
        detail: e.detail,
      })),
    };
  }

  reset(nowMs = Date.now()): void {
    this.storage.sqlExec("DELETE FROM auth_codes");
    this.storage.sqlExec("DELETE FROM access_tokens");
    this.storage.sqlExec("DELETE FROM refresh_tokens");
    this.storage.sqlExec("DELETE FROM token_families");
    this.storage.sqlExec("DELETE FROM audit_events");
    this.recordEvent("LEDGER_RESET", 200, null, null, "Cleared session SQLite OAuth ledger", nowMs);
  }

  cleanupExpired(nowMs = Date.now()): void {
    this.storage.sqlExec("DELETE FROM auth_codes WHERE expires_at < ?", nowMs - 5 * 60_000);
    this.storage.sqlExec("DELETE FROM access_tokens WHERE expires_at < ?", nowMs - 60 * 60_000);
    this.storage.sqlExec("DELETE FROM refresh_tokens WHERE expires_at < ?", nowMs);
  }
}
