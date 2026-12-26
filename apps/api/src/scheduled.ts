import type { Env } from "./env.ts";

const DAY_MS = 24 * 60 * 60 * 1000;

/** Stripe retries an event for 3 days, so older ones cannot come back. */
export async function runScheduled(env: Env): Promise<void> {
  const cutoff = new Date(Date.now() - 30 * DAY_MS).toISOString();
  await env.DB.prepare("DELETE FROM stripe_events WHERE processed_at < ?").bind(cutoff).run();
}
