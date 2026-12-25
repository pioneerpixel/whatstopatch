import type { WebhookType } from "@whatstopatch/shared/types";
import type { Env } from "./env.ts";
import { bearerToken, HttpError } from "./http.ts";

export interface Subscription {
  id: string;
  stripe_customer_id: string | null;
  manage_token: string;
  webhook_url: string;
  webhook_type: WebhookType;
  stack_slugs: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export const SUBSCRIPTION_COLUMNS =
  "id, stripe_customer_id, manage_token, webhook_url, webhook_type, stack_slugs, status, created_at, updated_at";

const TOKEN_PATTERN = /^wtp_[A-Za-z0-9_-]{43}$/;

export const isPaying = (status: string) => status === "active" || status === "trialing";
export const isAwaitingPayment = (status: string) => status === "incomplete";

export function createManageToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const base64 = btoa(String.fromCharCode(...bytes));
  return `wtp_${base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`;
}

export function parseSlugs(row: Pick<Subscription, "stack_slugs">): string[] {
  return JSON.parse(row.stack_slugs) as string[];
}

/** Finds the subscription for the caller's manage token, or fails with 401. */
export async function authenticate(request: Request, env: Env): Promise<Subscription> {
  const token = bearerToken(request) ?? new URL(request.url).searchParams.get("token");
  if (token && TOKEN_PATTERN.test(token)) {
    const row = await env.DB.prepare(`SELECT ${SUBSCRIPTION_COLUMNS} FROM subscriptions WHERE manage_token = ?`)
      .bind(token)
      .first<Subscription>();
    if (row) return row;
  }
  throw new HttpError(401, "That manage token is not valid.");
}
