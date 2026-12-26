import { escapeXml } from "@whatstopatch/shared/escape";
import { buildAdvisoryUrl, taggedSiteUrl } from "@whatstopatch/shared/text-fragment";
import type { FeedFile, FeedItem } from "@whatstopatch/shared/types";
import { signalLine, vendorLines } from "@whatstopatch/shared/webhook-format";
import { normalizeSlugs } from "../catalog.ts";
import { siteUrl, type Env } from "../env.ts";
import { HttpError } from "../http.ts";

const MAX_ITEMS = 50;
const MAX_AGE_SECONDS = 900;

function renderItem(item: FeedItem, site: string): string {
  const advisory = buildAdvisoryUrl(item.advisory_url, item.vendor_highlight_phrase, item.cve_id);
  // The description is HTML inside XML: values are escaped once as HTML here,
  // then the whole fragment is escaped again for the XML document.
  const html = [
    `<p><strong>${escapeXml(signalLine(item))}</strong></p>`,
    ...(item.title === item.plain_summary ? [] : [`<p>${escapeXml(item.plain_summary)}</p>`]),
    ...vendorLines(item).map(({ label, text }) => `<p><strong>${escapeXml(label)}:</strong> ${escapeXml(text)}</p>`),
    `<p><a href="${escapeXml(advisory)}">Open the official source</a></p>`,
  ].join("");
  // A new guid when CISA lists the CVE makes feed readers show it again.
  const guid = item.is_kev ? `${item.cve_id}:kev` : item.cve_id;
  return [
    "<item>",
    `<title>${escapeXml(`${item.is_kev ? "[Exploited] " : ""}${item.cve_id}: ${item.title}`)}</title>`,
    `<link>${escapeXml(taggedSiteUrl(`${site}/cve/${item.cve_id}`, "rss"))}</link>`,
    `<guid isPermaLink="false">${escapeXml(guid)}</guid>`,
    `<pubDate>${new Date(item.signal_at).toUTCString()}</pubDate>`,
    ...item.product_slugs.map((slug) => `<category>${escapeXml(slug)}</category>`),
    `<description>${escapeXml(html)}</description>`,
    "</item>",
  ].join("");
}

export function renderRss(items: FeedItem[], slugs: string[], site: string, selfUrl: string): string {
  const title = slugs.length > 0 ? `WhatsToPatch: ${slugs.join(", ")}` : "WhatsToPatch: all products";
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>',
    `<title>${escapeXml(title)}</title>`,
    `<link>${escapeXml(taggedSiteUrl(slugs.length > 0 ? `${site}/?stack=${slugs.join(",")}` : site, "rss"))}</link>`,
    "<description>Exploited and high-risk vulnerabilities, with quotes from the vendor where it published them.</description>",
    "<language>en</language>",
    `<ttl>${MAX_AGE_SECONDS / 60}</ttl>`,
    `<atom:link href="${escapeXml(selfUrl)}" rel="self" type="application/rss+xml"/>`,
    ...items.map((item) => renderItem(item, site)),
    "</channel></rss>",
  ].join("\n");
}

export async function handleRss(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const requested = url.searchParams.get("stack");
  const slugs = normalizeSlugs((requested ?? "").split(","));
  if (requested && slugs.length === 0) throw new HttpError(400, "None of the products in `stack` are tracked.");

  const selfUrl = `${url.origin}/api/rss${slugs.length > 0 ? `?stack=${slugs.join(",")}` : ""}`;
  const cacheKey = new Request(selfUrl);
  const cached = await caches.default.match(cacheKey);
  if (cached) return cached;

  const site = siteUrl(env);
  const source = await fetch(`${site}/feed.json`, { signal: AbortSignal.timeout(10_000) });
  if (!source.ok) throw new HttpError(502, "The feed is temporarily unavailable. Try again in a few minutes.");
  const feed = (await source.json()) as FeedFile;
  const wanted = new Set(slugs);
  const items = feed.items
    .filter((item) => wanted.size === 0 || item.product_slugs.some((slug) => wanted.has(slug)))
    .slice(0, MAX_ITEMS);

  const response = new Response(renderRss(items, slugs, site, selfUrl), {
    headers: {
      "Content-Type": "application/rss+xml; charset=utf-8",
      "Cache-Control": `public, max-age=${MAX_AGE_SECONDS}`,
      "Access-Control-Allow-Origin": "*",
    },
  });
  ctx.waitUntil(caches.default.put(cacheKey, response.clone()));
  return response;
}
