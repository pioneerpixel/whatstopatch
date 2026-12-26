import type { Env } from "./env.ts";
import { HttpError, isRateLimited, json, log, withCors } from "./http.ts";
import { handleCheckout, handleCheckoutSession } from "./routes/checkout.ts";
import { handleDispatch } from "./routes/dispatch.ts";
import { handleHit } from "./routes/hit.ts";
import {
  handleGetManage, handlePortal, handlePutManage, handleRecover, handleTestWebhook,
} from "./routes/manage.ts";
import { handleRss } from "./routes/rss.ts";
import { handleStripeWebhook } from "./routes/stripe-webhook.ts";
import { runScheduled } from "./scheduled.ts";

type Handler = (request: Request, env: Env, ctx: ExecutionContext) => Promise<Response>;

const ROUTES: Record<string, Partial<Record<string, Handler>>> = {
  "/api/rss": { GET: handleRss },
  "/api/hit": { POST: handleHit },
  "/api/checkout": { POST: handleCheckout },
  "/api/checkout/session": { GET: handleCheckoutSession },
  "/api/webhooks/stripe": { POST: handleStripeWebhook },
  "/api/manage": { GET: handleGetManage, PUT: handlePutManage },
  "/api/manage/test": { POST: handleTestWebhook },
  "/api/manage/recover": { POST: handleRecover },
  "/api/portal": { POST: handlePortal },
  "/api/internal/dispatch-alerts": { POST: handleDispatch },
};

/** Recovery is limited too, but inside its handler, because it has to answer the same way every time. */
const RATE_LIMITED = new Set(["POST /api/checkout", "PUT /api/manage", "POST /api/manage/test", "POST /api/portal"]);

async function route(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const { pathname } = new URL(request.url);
  const methods = Object.hasOwn(ROUTES, pathname) ? ROUTES[pathname] : undefined;
  if (!methods) return json({ error: "Not found." }, 404);
  if (request.method === "OPTIONS") return new Response(null, { status: 204 });

  const handler = methods[request.method === "HEAD" ? "GET" : request.method];
  if (!handler) return json({ error: "Method not allowed." }, 405);
  try {
    if (RATE_LIMITED.has(`${request.method} ${pathname}`) && (await isRateLimited(request, env))) {
      throw new HttpError(429, "Too many requests. Wait a minute, then try again.");
    }
    return await handler(request, env, ctx);
  } catch (error) {
    if (error instanceof HttpError) return json({ error: error.message }, error.status);
    log("error", "request_failed", { path: pathname, message: error instanceof Error ? error.message : String(error) });
    return json({ error: "Something went wrong on our side. Try again in a minute." }, 500);
  }
}

export default {
  async fetch(request, env, ctx) {
    return withCors(request, env, await route(request, env, ctx));
  },
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(runScheduled(env));
  },
} satisfies ExportedHandler<Env>;
