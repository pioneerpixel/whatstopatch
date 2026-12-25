import { escapeXml } from "@whatstopatch/shared/escape";
import { deriveSigningSecret } from "@whatstopatch/shared/signing";
import type { ManageResponse } from "@whatstopatch/shared/types";
import { SAMPLE_ITEM } from "@whatstopatch/shared/webhook-format";
import { validateWebhookUrl } from "@whatstopatch/shared/webhook-url";
import { requireSlugs } from "../catalog.ts";
import { deliver } from "../deliver.ts";
import { siteUrl, type Env } from "../env.ts";
import { HttpError, isRateLimited, json, log, readJson } from "../http.ts";
import { stripeRequest } from "../stripe.ts";
import { authenticate, isPaying, parseSlugs, type Subscription } from "../subscriptions.ts";

/** Resend's free plan stops at 100 emails a day, for all customers together. */
const RECOVERY_COOLDOWN_MS = 6 * 60 * 60 * 1000;

async function describe(row: Subscription): Promise<ManageResponse> {
  return {
    status: row.status,
    stack_slugs: parseSlugs(row),
    webhook_url: row.webhook_url,
    webhook_type: row.webhook_type,
    signing_secret: row.webhook_type === "json" ? await deriveSigningSecret(row.manage_token) : null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

export async function handleGetManage(request: Request, env: Env): Promise<Response> {
  return json(await describe(await authenticate(request, env)));
}

export async function handlePutManage(request: Request, env: Env): Promise<Response> {
  const row = await authenticate(request, env);
  const body = await readJson(request);

  const slugs = body.stack_slugs === undefined ? parseSlugs(row) : requireSlugs(body.stack_slugs);
  let { webhook_url, webhook_type } = row;
  if (body.webhook_url !== undefined) {
    const webhook = validateWebhookUrl(body.webhook_url);
    if (!webhook.ok) throw new HttpError(400, webhook.reason);
    webhook_url = webhook.url;
    webhook_type = webhook.type;
  }

  const updated: Subscription = {
    ...row, webhook_url, webhook_type, stack_slugs: JSON.stringify(slugs), updated_at: new Date().toISOString(),
  };
  await env.DB.prepare(
    "UPDATE subscriptions SET stack_slugs = ?, webhook_url = ?, webhook_type = ?, updated_at = ? WHERE id = ?",
  )
    .bind(updated.stack_slugs, webhook_url, webhook_type, updated.updated_at, row.id)
    .run();
  return json(await describe(updated));
}

export async function handleTestWebhook(request: Request, env: Env): Promise<Response> {
  const row = await authenticate(request, env);
  if (!isPaying(row.status)) throw new HttpError(403, "Reactivate the subscription to send test alerts.");
  const result = await deliver(env, row, "test", [SAMPLE_ITEM]);
  if (!result.ok) throw new HttpError(502, result.reason);
  return json({ ok: true });
}

export async function handlePortal(request: Request, env: Env): Promise<Response> {
  const row = await authenticate(request, env);
  if (!row.stripe_customer_id) throw new HttpError(409, "This subscription has no billing account yet.");
  const session = await stripeRequest<{ url: string }>(env, "POST", "/billing_portal/sessions", {
    customer: row.stripe_customer_id,
    return_url: `${siteUrl(env)}/manage`,
  });
  return json({ url: session.url });
}

/** Always answers the same way, and before any lookup, so it cannot reveal who subscribes. */
export async function handleRecover(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const body = await readJson(request);
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
  const limited = await isRateLimited(request, env);
  if (env.RESEND_API_KEY && isEmail && !limited) {
    ctx.waitUntil(
      sendRecoveryEmail(env, env.RESEND_API_KEY, email).catch((error: unknown) =>
        log("error", "recovery_failed", { message: error instanceof Error ? error.message : "unknown" }),
      ),
    );
  }
  return json({ ok: true });
}

async function sendRecoveryEmail(env: Env, apiKey: string, email: string): Promise<void> {
  const now = new Date();
  // Claiming the send and reading the tokens is one statement, so repeated
  // requests cannot be used to flood someone's inbox.
  const { results } = await env.DB.prepare(
    `UPDATE subscriptions SET recovery_sent_at = ?1
      WHERE subscriber_email = ?2 AND status IN ('active', 'trialing', 'past_due', 'unpaid', 'paused')
        AND (recovery_sent_at IS NULL OR recovery_sent_at < ?3)
      RETURNING manage_token, stack_slugs`,
  )
    .bind(now.toISOString(), email, new Date(now.getTime() - RECOVERY_COOLDOWN_MS).toISOString())
    .all<Pick<Subscription, "manage_token" | "stack_slugs">>();
  if (results.length === 0) return;

  const links = results.map((row) => ({
    url: `${siteUrl(env)}/manage?token=${row.manage_token}`,
    stack: parseSlugs(row).join(", "),
  }));
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: `WhatsToPatch <${env.RESEND_FROM_EMAIL}>`,
      to: [email],
      subject: "Your WhatsToPatch manage link",
      text: [
        "Use this link to manage your alerts:",
        ...links.map((l) => `${l.stack}\n${l.url}`),
        "Anyone with the link can change your alerts, so keep it private.",
        "If you did not ask for this, you can ignore this email.",
      ].join("\n\n"),
      html: [
        "<p>Use this link to manage your alerts:</p>",
        ...links.map((l) => `<p>${escapeXml(l.stack)}<br><a href="${escapeXml(l.url)}">Manage alerts</a></p>`),
        "<p>Anyone with the link can change your alerts, so keep it private.</p>",
        "<p>If you did not ask for this, you can ignore this email.</p>",
      ].join(""),
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error(`Resend answered with HTTP ${response.status}`);
}
