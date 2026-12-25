import {
  CVE_ID_PATTERN, MAX_ITEMS_PER_MESSAGE, type DispatchResponse, type FeedItem, type VendorExcerpt,
} from "@whatstopatch/shared/types";
import { deliver, type WebhookTarget } from "../deliver.ts";
import type { Env } from "../env.ts";
import { bearerToken, HttpError, json, log, readJson, secretsMatch } from "../http.ts";
import { parseSlugs } from "../subscriptions.ts";

/**
 * Workers Free allows 50 subrequests per invocation and 6 open connections, so
 * each call handles one page of subscribers and returns a cursor for the next.
 */
const PAGE_SIZE = 30;
const CONCURRENCY = 6;

/** Alerts are offered for three days. New subscribers only get those from the day before they signed up. */
const BEFORE_SIGNUP_MS = 86_400_000;

type Row = WebhookTarget & { stack_slugs: string; created_at: string };

/** An upgrade to KEV counts as a separate alert from the first notice. */
const alertKey = (item: FeedItem) => (item.is_kev ? `${item.cve_id}:kev` : item.cve_id);

const isNumberOrNull = (v: unknown) => v === null || typeof v === "number";

const isStringOrNull = (v: unknown) => v === null || typeof v === "string";

const STRING_FIELDS = ["title", "plain_summary", "advisory_url", "vendor_highlight_phrase", "signal_at"];

function isVendorExcerpt(value: unknown): value is VendorExcerpt {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.source === "string" && isStringOrNull(v.affected) && isStringOrNull(v.says) && typeof v.has_more === "boolean";
}

function isFeedItem(value: unknown): value is FeedItem {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.cve_id === "string" && CVE_ID_PATTERN.test(v.cve_id) &&
    STRING_FIELDS.every((key) => typeof v[key] === "string") &&
    URL.canParse(v.advisory_url as string) && !Number.isNaN(Date.parse(v.signal_at as string)) &&
    (v.vendor === null || isVendorExcerpt(v.vendor)) &&
    typeof v.is_kev === "boolean" && isNumberOrNull(v.epss) && isNumberOrNull(v.cvss) &&
    Array.isArray(v.product_slugs) && v.product_slugs.every((s) => typeof s === "string")
  );
}

export async function handleDispatch(request: Request, env: Env): Promise<Response> {
  const token = bearerToken(request);
  if (!env.INTERNAL_SYNC_SECRET || !token || !(await secretsMatch(token, env.INTERNAL_SYNC_SECRET))) {
    throw new HttpError(401, "Not authorized.");
  }
  const body = await readJson(request);
  const { items } = body;
  if (!Array.isArray(items) || items.length === 0 || items.length > MAX_ITEMS_PER_MESSAGE || !items.every(isFeedItem)) {
    throw new HttpError(400, `Send between 1 and ${MAX_ITEMS_PER_MESSAGE} valid items.`);
  }
  const cursor = typeof body.cursor === "string" ? body.cursor : "";

  const productSlugs = [...new Set(items.flatMap((item) => item.product_slugs))];
  const { results: rows } = await env.DB.prepare(
    `SELECT id, webhook_url, webhook_type, manage_token, stack_slugs, created_at
       FROM subscriptions
      WHERE status IN ('active', 'trialing') AND id > ?1
        AND EXISTS (
          SELECT 1 FROM json_each(subscriptions.stack_slugs) AS mine
           WHERE mine.value IN (SELECT value FROM json_each(?2))
        )
      ORDER BY id LIMIT ?3`,
  )
    .bind(cursor, JSON.stringify(productSlugs), PAGE_SIZE)
    .all<Row>();

  const response: DispatchResponse = {
    delivered: 0,
    failed: 0,
    skipped: 0,
    next_cursor: rows.length === PAGE_SIZE ? (rows.at(-1)?.id ?? null) : null,
  };
  if (rows.length === 0) return json(response);

  const { results: sent } = await env.DB.prepare(
    `SELECT subscription_id, cve_id FROM dispatched_alerts
      WHERE subscription_id IN (SELECT value FROM json_each(?1)) AND cve_id IN (SELECT value FROM json_each(?2))`,
  )
    .bind(JSON.stringify(rows.map((r) => r.id)), JSON.stringify(items.map(alertKey)))
    .all<{ subscription_id: string; cve_id: string }>();
  const alreadySent = new Set(sent.map((s) => `${s.subscription_id} ${s.cve_id}`));

  const jobs: { row: Row; items: FeedItem[] }[] = [];
  for (const row of rows) {
    const mine = new Set(parseSlugs(row));
    const since = Date.parse(row.created_at) - BEFORE_SIGNUP_MS;
    const due = items.filter(
      (item) =>
        item.product_slugs.some((s) => mine.has(s)) && Date.parse(item.signal_at) >= since &&
        !alreadySent.has(`${row.id} ${alertKey(item)}`),
    );
    if (due.length > 0) jobs.push({ row, items: due });
    else response.skipped++;
  }

  const delivered: { s: string; c: string }[] = [];
  for (let i = 0; i < jobs.length; i += CONCURRENCY) {
    const batch = jobs.slice(i, i + CONCURRENCY);
    const outcomes = await Promise.allSettled(batch.map((job) => deliver(env, job.row, "alert", job.items)));
    outcomes.forEach((outcome, index) => {
      const job = batch[index];
      if (!job) return;
      if (outcome.status === "fulfilled" && outcome.value.ok) {
        response.delivered++;
        delivered.push(...job.items.map((item) => ({ s: job.row.id, c: alertKey(item) })));
      } else {
        response.failed++;
        const reason = outcome.status === "fulfilled" && !outcome.value.ok ? outcome.value.reason : "Unexpected error";
        log("error", "delivery_failed", { subscription: job.row.id, reason });
      }
    });
  }

  if (delivered.length > 0) {
    await env.DB.prepare(
      `INSERT OR IGNORE INTO dispatched_alerts (subscription_id, cve_id, delivered_at)
       SELECT json_extract(value, '$.s'), json_extract(value, '$.c'), ?2 FROM json_each(?1)`,
    )
      .bind(JSON.stringify(delivered), new Date().toISOString())
      .run();
  }
  return json(response);
}
