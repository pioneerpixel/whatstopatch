import { createHmac } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import type { Env } from "../src/env.ts";
import worker from "../src/index.ts";

/** D1's API on top of node:sqlite, so the tests run the real migration and SQL. */
function createD1() {
  const db = new DatabaseSync(":memory:");
  const migrations = new URL("../migrations/", import.meta.url);
  for (const file of readdirSync(migrations).sort()) db.exec(readFileSync(new URL(file, migrations), "utf8"));

  function executeWith(sql: string, params: SQLInputValue[]) {
    const { changes } = db.prepare(sql).run(...params);
    return { success: true, results: [], meta: { changes: Number(changes) } };
  }
  function bound(sql: string, params: SQLInputValue[] = []): object {
    return {
      bind: (...values: SQLInputValue[]) => bound(sql, values),
      first: async () => db.prepare(sql).get(...params) ?? null,
      all: async () => ({ results: db.prepare(sql).all(...params), success: true }),
      run: async () => executeWith(sql, params),
      execute: () => executeWith(sql, params),
    };
  }
  return {
    db,
    binding: {
      prepare: (sql: string) => bound(sql),
      batch: async (statements: { execute(): unknown }[]) => {
        db.exec("BEGIN");
        try {
          const results = statements.map((s) => s.execute());
          db.exec("COMMIT");
          return results;
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
      },
    },
  };
}

export interface OutgoingCall { method: string; url: string; headers: Headers; body: string; redirect: string }
type Responder = (call: OutgoingCall) => Response | undefined;

export const STRIPE_SECRET = "whsec_test_secret";
export const SYNC_SECRET = "sync-secret-value";
export const SITE = "https://whatstopatch.pages.dev";
export const API = "https://api.test";

export function createHarness(respond: Responder = () => undefined) {
  const { db, binding } = createD1();
  const requests = new Map<string, number>();
  const env = {
    DB: binding as unknown as D1Database,
    RATE_LIMITER: {
      limit: async ({ key }: { key: string }) => {
        requests.set(key, (requests.get(key) ?? 0) + 1);
        return { success: (requests.get(key) ?? 0) <= 10 };
      },
    } as RateLimit,
    HIT_LIMITER: { limit: async () => ({ success: true }) } as RateLimit,
    GITHUB_OWNER: "acme", GITHUB_REPO: "wtp", APP_BASE_URL: SITE, RESEND_FROM_EMAIL: "alerts@site.test",
    STRIPE_SECRET_KEY: "sk_test", STRIPE_WEBHOOK_SECRET: STRIPE_SECRET, STRIPE_PRICE_ID: "price_1",
    INTERNAL_SYNC_SECRET: SYNC_SECRET, GITHUB_DISPATCH_TOKEN: "ghp_test", RESEND_API_KEY: "re_test",
  } satisfies Env as Env;

  const calls: OutgoingCall[] = [];
  globalThis.fetch = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const call: OutgoingCall = {
      method: init.method ?? "GET", url: String(input instanceof Request ? input.url : input),
      headers: new Headers(init.headers as HeadersInit), body: String(init.body ?? ""), redirect: init.redirect ?? "follow",
    };
    calls.push(call);
    return respond(call) ?? new Response("{}", { status: 200 });
  }) as typeof fetch;

  const cache = new Map<string, Response>();
  Object.assign(globalThis, {
    caches: {
      default: {
        match: async (r: Request) => cache.get(r.url)?.clone(),
        put: async (r: Request, response: Response) => void cache.set(r.url, response),
      },
    },
  });

  const background: Promise<unknown>[] = [];
  const ctx = { waitUntil: (p: Promise<unknown>) => void background.push(p), passThroughOnException() {}, props: {} };
  const settle = async () => { while (background.length > 0) await background.shift(); };

  return {
    db, env, calls,
    async request(method: string, path: string, options: { body?: unknown; headers?: Record<string, string> } = {}) {
      const body = options.body === undefined ? undefined
        : typeof options.body === "string" ? options.body : JSON.stringify(options.body);
      const request = new Request(`${API}${path}`, { method, headers: options.headers ?? {}, ...(body ? { body } : {}) });
      const response = await worker.fetch(request as never, env, ctx as never);
      await settle();
      return response;
    },
    async cron() {
      await worker.scheduled({} as never, env, ctx as never);
      await settle();
    },
    addSubscription(over: Record<string, string | null> = {}) {
      const now = new Date().toISOString();
      const row: Record<string, string | null> = {
        id: "sub-1", stripe_checkout_session_id: null, stripe_subscription_id: null, stripe_customer_id: "cus_1",
        subscriber_email: "a@site.test", manage_token: `wtp_${"a".repeat(43)}`, webhook_url: "https://alerts.acme.com/hook",
        webhook_type: "json", stack_slugs: '["nginx"]', status: "active", created_at: now, updated_at: now, ...over,
      };
      const keys = Object.keys(row);
      db.prepare(`INSERT INTO subscriptions (${keys.join()}) VALUES (${keys.map(() => "?").join()})`).run(...Object.values(row));
      return row as Record<string, string>;
    },
    stripeEvent(event: unknown, { secret = STRIPE_SECRET, age = 0 } = {}) {
      const body = JSON.stringify(event);
      const t = Math.floor(Date.now() / 1000) - age;
      const v1 = createHmac("sha256", secret).update(`${t}.${body}`).digest("hex");
      return this.request("POST", "/api/webhooks/stripe", { body, headers: { "Stripe-Signature": `t=${t},v1=${v1}` } });
    },
  };
}
