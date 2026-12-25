import { deriveSigningSecret, signatureHeader } from "@whatstopatch/shared/signing";
import type { FeedItem } from "@whatstopatch/shared/types";
import { buildWebhookBody, type MessageKind } from "@whatstopatch/shared/webhook-format";
import { validateWebhookUrl } from "@whatstopatch/shared/webhook-url";
import { siteUrl, type Env } from "./env.ts";
import type { Subscription } from "./subscriptions.ts";

const TIMEOUT_MS = 8_000;

export type WebhookTarget = Pick<Subscription, "id" | "webhook_url" | "webhook_type" | "manage_token">;
export type DeliveryResult = { ok: true } | { ok: false; reason: string };

export async function deliver(
  env: Env,
  target: WebhookTarget,
  kind: MessageKind,
  items: FeedItem[],
): Promise<DeliveryResult> {
  // Checked again here so a stricter rule also covers URLs saved before it existed.
  const checked = validateWebhookUrl(target.webhook_url);
  if (!checked.ok) return checked;

  const id = crypto.randomUUID();
  const now = new Date();
  const body = JSON.stringify(
    buildWebhookBody(target.webhook_type, { kind, items, siteUrl: siteUrl(env), id, createdAt: now.toISOString() }),
  );
  const headers: Record<string, string> = { "Content-Type": "application/json", "User-Agent": "WhatsToPatch-Webhook" };
  if (target.webhook_type === "json") {
    const secret = await deriveSigningSecret(target.manage_token);
    headers["X-WhatsToPatch-Delivery"] = id;
    headers["X-WhatsToPatch-Signature"] = await signatureHeader(secret, body, Math.floor(now.getTime() / 1000));
  }

  try {
    const response = await fetch(checked.url, {
      method: "POST",
      headers,
      body,
      // Following a redirect would let a public host point us at another address.
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    await response.body?.cancel();
    return response.ok ? { ok: true } : { ok: false, reason: `The webhook answered with HTTP ${response.status}.` };
  } catch (error) {
    const timedOut = error instanceof Error && error.name === "TimeoutError";
    return { ok: false, reason: timedOut ? "The webhook did not answer in time." : "The webhook could not be reached." };
  }
}
