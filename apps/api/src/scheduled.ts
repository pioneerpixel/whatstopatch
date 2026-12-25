import type { Env } from "./env.ts";
import { log } from "./http.ts";

const DAY_MS = 24 * 60 * 60 * 1000;

async function triggerSync(env: Env): Promise<void> {
  const response = await fetch(`https://api.github.com/repos/${env.GITHUB_OWNER}/${env.GITHUB_REPO}/dispatches`, {
    method: "POST",
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${env.GITHUB_DISPATCH_TOKEN}`,
      "Content-Type": "application/json",
      "User-Agent": "WhatsToPatch-Cron",
      "X-GitHub-Api-Version": "2022-11-28",
    },
    body: JSON.stringify({ event_type: "sync-vulns" }),
    signal: AbortSignal.timeout(15_000),
  });
  await response.body?.cancel();
  if (!response.ok) throw new Error(`GitHub dispatch answered with HTTP ${response.status}`);
}

/** Stripe retries an event for 3 days, so older ones cannot come back. */
async function cleanUp(env: Env): Promise<void> {
  const cutoff = new Date(Date.now() - 30 * DAY_MS).toISOString();
  await env.DB.prepare("DELETE FROM stripe_events WHERE processed_at < ?").bind(cutoff).run();
}

export async function runScheduled(env: Env): Promise<void> {
  const [sync, cleanup] = await Promise.allSettled([triggerSync(env), cleanUp(env)]);
  if (cleanup.status === "rejected") log("error", "cleanup_failed", { message: String(cleanup.reason) });
  // Rethrown so the cron run shows as failed in the dashboard.
  if (sync.status === "rejected") throw sync.reason;
  log("info", "sync_triggered");
}
