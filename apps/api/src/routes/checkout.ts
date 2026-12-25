import type { CheckoutSessionResponse } from "@whatstopatch/shared/types";
import { validateWebhookUrl } from "@whatstopatch/shared/webhook-url";
import { requireSlugs } from "../catalog.ts";
import { siteUrl, type Env } from "../env.ts";
import { HttpError, json, readJson } from "../http.ts";
import { orderToMetadata } from "../order.ts";
import { stripeRequest } from "../stripe.ts";
import { isAwaitingPayment, parseSlugs, SUBSCRIPTION_COLUMNS, type Subscription } from "../subscriptions.ts";

const TOKEN_WINDOW_MS = 60 * 60 * 1000;

/** Card details are only ever entered on Stripe's own Checkout page. */
export async function handleCheckout(request: Request, env: Env): Promise<Response> {
  const body = await readJson(request);
  const slugs = requireSlugs(body.stack_slugs);
  const webhook = validateWebhookUrl(body.webhook_url);
  if (!webhook.ok) throw new HttpError(400, webhook.reason);

  const id = crypto.randomUUID();
  const site = siteUrl(env);
  // On the subscription, not the session, so that every later event carries it.
  const metadata = Object.entries(orderToMetadata({ id, webhook_url: webhook.url, slugs }));
  const session = await stripeRequest<{ url: string | null }>(
    env,
    "POST",
    "/checkout/sessions",
    {
      mode: "subscription",
      "line_items[0][price]": env.STRIPE_PRICE_ID,
      "line_items[0][quantity]": "1",
      client_reference_id: id,
      ...Object.fromEntries(metadata.map(([key, value]) => [`subscription_data[metadata][${key}]`, value])),
      success_url: `${site}/success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${site}/?stack=${slugs.join(",")}`,
    },
    id,
  );
  if (!session.url) throw new Error("Stripe returned a checkout session without a URL");
  return json({ url: session.url });
}

/** Lets the success page collect the manage token for an hour after payment. */
export async function handleCheckoutSession(request: Request, env: Env): Promise<Response> {
  const sessionId = new URL(request.url).searchParams.get("session_id") ?? "";
  if (!/^cs_[A-Za-z0-9_]{10,250}$/.test(sessionId)) throw new HttpError(400, "The checkout session is not valid.");

  const row = await env.DB.prepare(
    `SELECT ${SUBSCRIPTION_COLUMNS} FROM subscriptions WHERE stripe_checkout_session_id = ?`,
  )
    .bind(sessionId)
    .first<Subscription>();
  const waiting: CheckoutSessionResponse = { manage_token: null };
  if (!row || isAwaitingPayment(row.status)) return json(waiting);

  // created_at is set on activation, so this counts from payment.
  if (Date.now() - Date.parse(row.created_at) > TOKEN_WINDOW_MS) {
    throw new HttpError(410, "This page has expired. Use the manage link you saved, or go to the manage page to get it again.");
  }
  const ready: CheckoutSessionResponse = {
    manage_token: row.manage_token,
    stack_slugs: parseSlugs(row),
    webhook_type: row.webhook_type,
  };
  return json(ready);
}
