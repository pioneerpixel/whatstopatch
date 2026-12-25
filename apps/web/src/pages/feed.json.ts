import { toFeedItem } from "@whatstopatch/shared/schema";
import type { FeedFile } from "@whatstopatch/shared/types";
import type { APIRoute } from "astro";
import { products, vulnerabilities, vulnerabilitiesFor } from "../lib/data.ts";

/**
 * Read by the Worker for RSS. Capped so that parsing stays within its CPU limit,
 * but a product with few vulnerabilities still has its newest ones in here.
 */
const NEWEST = 200;
const NEWEST_PER_PRODUCT = 5;

export const GET: APIRoute = () => {
  const included = new Set([
    ...vulnerabilities.slice(0, NEWEST),
    ...products.flatMap((p) => vulnerabilitiesFor(p.slug).slice(0, NEWEST_PER_PRODUCT)),
  ]);
  const items = vulnerabilities.filter((v) => included.has(v)).map(toFeedItem);
  const feed: FeedFile = { generated_at: new Date().toISOString(), items };
  return new Response(JSON.stringify(feed), { headers: { "Content-Type": "application/json" } });
};
