import { escapeXml } from "@whatstopatch/shared/escape";
import type { APIRoute } from "astro";
import { products, vulnerabilities, vulnerabilitiesFor } from "../lib/data.ts";

const latest = (dates: string[]) => dates.sort().at(-1);

/** Product pages without a runbook are marked noindex, so they are left out. */
export const GET: APIRoute = ({ site }) => {
  const pages = [
    { path: "/", modified: latest(vulnerabilities.map((v) => v.updated_at)) },
    ...vulnerabilities.map((v) => ({ path: `/cve/${v.cve_id}`, modified: v.updated_at })),
    ...products.flatMap((p) => {
      const list = vulnerabilitiesFor(p.slug);
      return list.length > 0 ? [{ path: `/stack/${p.slug}`, modified: latest(list.map((v) => v.updated_at)) }] : [];
    }),
  ];
  const urls = pages.map(({ path, modified }) =>
    `<url><loc>${escapeXml(new URL(path, site).href)}</loc>${modified ? `<lastmod>${modified}</lastmod>` : ""}</url>`);
  return new Response(
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join("\n")}\n</urlset>\n`,
    { headers: { "Content-Type": "application/xml; charset=utf-8" } },
  );
};
