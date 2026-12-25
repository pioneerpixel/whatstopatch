import { deliver } from "../deliver.ts";
import type { Env } from "../env.ts";
import { HttpError, json, log, readBody } from "../http.ts";
import { orderFromMetadata, type Order } from "../order.ts";
import { stripeRequest, verifyStripeSignature } from "../stripe.ts";
import { createManageToken, isPaying, SUBSCRIPTION_COLUMNS, type Subscription } from "../subscriptions.ts";

interface StripeEvent {
  id: string;
  type: string;
  data: {
    object: {
      id: string;
      subscription?: string | { id: string } | null;
      customer_details?: { email?: string | null } | null;
    };
  };
}

interface StripeSubscription {
  id: string;
  status: string;
  customer: string | { id: string };
  metadata: Record<string, string>;
}

const idOf = (value: string | { id: string }) => (typeof value === "string" ? value : value.id);

async function alreadyProcessed(env: Env, eventId: string): Promise<boolean> {
  return (await env.DB.prepare("SELECT 1 FROM stripe_events WHERE event_id = ?").bind(eventId).first()) !== null;
}

function subscriptionIdFrom(event: StripeEvent): string | null {
  const object = event.data.object;
  switch (event.type) {
    case "checkout.session.completed":
      return object.subscription ? idOf(object.subscription) : null;
    case "customer.subscription.updated":
    case "customer.subscription.deleted":
      return object.id;
    default:
      return null;
  }
}

export async function handleStripeWebhook(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const payload = await readBody(request);
  const valid = await verifyStripeSignature(payload, request.headers.get("Stripe-Signature"), env.STRIPE_WEBHOOK_SECRET);
  if (!valid) throw new HttpError(400, "The signature is not valid.");

  const event = JSON.parse(payload) as StripeEvent;
  if (await alreadyProcessed(env, event.id)) return json({ received: true, duplicate: true });

  const now = new Date().toISOString();
  const statements = [
    env.DB.prepare("INSERT INTO stripe_events (event_id, processed_at) VALUES (?, ?)").bind(event.id, now),
  ];
  let order: Order | null = null;
  let activation = -1;

  const stripeId = subscriptionIdFrom(event);
  if (stripeId) {
    // Stripe does not guarantee event order, so read the current state instead
    // of trusting the snapshot inside the event.
    const current = await stripeRequest<StripeSubscription>(env, "GET", `/subscriptions/${encodeURIComponent(stripeId)}`);
    order = orderFromMetadata(current.metadata);
    if (order) {
      // The first event for a subscription creates its row, whichever event that is.
      statements.push(
        env.DB.prepare(
          `INSERT INTO subscriptions
             (id, manage_token, webhook_url, webhook_type, stack_slugs, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'incomplete', ?, ?) ON CONFLICT (id) DO NOTHING`,
        ).bind(order.id, createManageToken(), order.webhook_url, order.webhook_type, JSON.stringify(order.slugs), now, now),
      );
      if (isPaying(current.status)) {
        activation = statements.length;
        statements.push(
          env.DB.prepare(
            "UPDATE subscriptions SET status = ?, created_at = ? WHERE id = ? AND status = 'incomplete'",
          ).bind(current.status, now, order.id),
        );
      }
      const email = event.data.object.customer_details?.email?.trim().toLowerCase() ?? null;
      const sessionId = event.type === "checkout.session.completed" ? event.data.object.id : null;
      statements.push(
        env.DB.prepare(
          `UPDATE subscriptions
              SET status = ?, stripe_subscription_id = ?, stripe_customer_id = ?,
                  subscriber_email = COALESCE(?, subscriber_email),
                  stripe_checkout_session_id = COALESCE(?, stripe_checkout_session_id), updated_at = ?
            WHERE id = ?`,
        ).bind(current.status, current.id, idOf(current.customer), email, sessionId, now, order.id),
      );
    }
  }

  // One transaction: if anything fails, the event is not recorded and Stripe's
  // retry runs it again. A concurrent duplicate loses on the primary key.
  let results: D1Result[];
  try {
    results = await env.DB.batch(statements);
  } catch (error) {
    if (await alreadyProcessed(env, event.id)) return json({ received: true, duplicate: true });
    throw error;
  }

  if (order && activation >= 0 && results[activation]?.meta.changes === 1) {
    ctx.waitUntil(sendWelcome(env, order.id));
  }
  return json({ received: true });
}

async function sendWelcome(env: Env, id: string): Promise<void> {
  const row = await env.DB.prepare(`SELECT ${SUBSCRIPTION_COLUMNS} FROM subscriptions WHERE id = ?`)
    .bind(id)
    .first<Subscription>();
  if (!row) return;
  const result = await deliver(env, row, "welcome", []);
  if (!result.ok) log("error", "welcome_failed", { subscription: id, reason: result.reason });
}
