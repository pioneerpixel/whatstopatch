import { detectWebhookType } from "@whatstopatch/shared/webhook-url";
import type { WebhookType } from "@whatstopatch/shared/types";

/**
 * An order travels through Stripe as metadata and is stored when Stripe confirms
 * the payment. Checkout needs no login, so saving orders before that would let
 * anyone fill the database and use up its daily limit for everybody.
 */
export interface Order {
  id: string;
  webhook_url: string;
  webhook_type: WebhookType;
  slugs: string[];
}

/** Stripe's limit per value. A webhook URL can have up to 2,048 characters. */
const MAX_VALUE = 500;

const split = (key: string, value: string) =>
  Array.from({ length: Math.ceil(value.length / MAX_VALUE) }, (_, i): [string, string] => [
    `${key}_${i}`, value.slice(i * MAX_VALUE, (i + 1) * MAX_VALUE),
  ]);

function join(metadata: Record<string, string>, key: string): string {
  let value = "";
  for (let i = 0; metadata[`${key}_${i}`]; i++) value += metadata[`${key}_${i}`];
  return value;
}

export const orderToMetadata = (order: Pick<Order, "id" | "webhook_url" | "slugs">): Record<string, string> => ({
  wtp_subscription_id: order.id,
  ...Object.fromEntries([...split("wtp_webhook", order.webhook_url), ...split("wtp_stack", order.slugs.join(","))]),
});

/** Returns null for a Stripe subscription that was not sold by this site. */
export function orderFromMetadata(metadata: Record<string, string>): Order | null {
  const id = metadata.wtp_subscription_id;
  const webhook_url = join(metadata, "wtp_webhook");
  const slugs = join(metadata, "wtp_stack").split(",").filter(Boolean);
  if (!id || !URL.canParse(webhook_url) || slugs.length === 0) return null;
  return { id, webhook_url, webhook_type: detectWebhookType(new URL(webhook_url)), slugs };
}
