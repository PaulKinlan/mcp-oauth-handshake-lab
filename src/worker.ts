import { DurableObject } from "cloudflare:workers";
import { applySecurityHeaders } from "./headers.ts";
import {
  OAuthLedgerStore,
  type DurableStorageAdapter,
  type ExchangeAuthCodeInput,
  type IssueAuthCodeInput,
  type LedgerSnapshot,
  type OAuthLedgerError,
  type RotateRefreshTokenInput,
  type SqlRowValue,
  type TokenGrantSuccess,
  type VerifyAccessTokenError,
  type VerifyAccessTokenResult,
} from "./oauth-ledger-store.ts";
import { handleRequest } from "./router.ts";

function createStorageAdapter(ctx: DurableObjectState): DurableStorageAdapter {
  return {
    sqlExec<T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
      query: string,
      ...bindings: unknown[]
    ): T[] {
      return ctx.storage.sql.exec<T>(query, ...bindings).toArray();
    },
    async setAlarm(scheduledTimeMs: number): Promise<void> {
      await ctx.storage.setAlarm(scheduledTimeMs);
    },
  };
}

/**
 * SQLite-backed Durable Object persisting single-use PKCE auth codes,
 * token families, refresh-token reuse kill-switch state, and security audit logs.
 */
export class OAuthLedger extends DurableObject<Env> {
  private readonly store: OAuthLedgerStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.store = new OAuthLedgerStore(createStorageAdapter(ctx));
    ctx.blockConcurrencyWhile(async () => {
      this.store.ensureSchema();
    });
  }

  async getOrCreateDcrSecret(): Promise<string> {
    return this.store.getOrCreateDcrSecret();
  }

  async issueAuthCode(
    input: IssueAuthCodeInput
  ): Promise<{ code: string; codePrefix: string; expiresAt: number }> {
    return this.store.issueAuthCode(input);
  }

  async exchangeAuthCode(
    input: ExchangeAuthCodeInput
  ): Promise<TokenGrantSuccess | OAuthLedgerError> {
    return this.store.exchangeAuthCode(input);
  }

  async rotateRefreshToken(
    input: RotateRefreshTokenInput
  ): Promise<TokenGrantSuccess | OAuthLedgerError> {
    return this.store.rotateRefreshToken(input);
  }

  async verifyAccessToken(
    rawToken: string,
    expectedResource: string
  ): Promise<VerifyAccessTokenResult | VerifyAccessTokenError> {
    return this.store.verifyAccessToken(rawToken, expectedResource);
  }

  async recordEvent(
    eventType: string,
    status: number,
    clientMode: string | null,
    resource: string | null,
    detail: string
  ): Promise<void> {
    this.store.recordEvent(eventType, status, clientMode, resource, detail);
  }

  async getSnapshot(): Promise<LedgerSnapshot> {
    return this.store.getSnapshot();
  }

  async reset(): Promise<void> {
    this.store.reset();
  }

  override async alarm(): Promise<void> {
    this.store.cleanupExpired();
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await handleRequest(request, {
        assets: env.ASSETS,
        getLedger: (sessionId: string) =>
          env.OAUTH_LEDGER.get(env.OAUTH_LEDGER.idFromName(sessionId)),
      });
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "unhandled worker error",
          error: error instanceof Error ? error.message : String(error),
        })
      );
      const headers = new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      });
      applySecurityHeaders(headers, false);
      return new Response(JSON.stringify({ ok: false, error: "Internal server error" }), {
        status: 500,
        headers,
      });
    }
  },
} satisfies ExportedHandler<Env>;
