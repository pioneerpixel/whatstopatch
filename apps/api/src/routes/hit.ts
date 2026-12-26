import { VISIT_SOURCES } from "@whatstopatch/shared/types";
import products from "../../../../data/catalog/products.json";
import { siteUrl, type Env } from "../env.ts";
import { clientNetworkOf, readJson } from "../http.ts";

const siteOf = (host: string) => host.split(".").slice(-2).join(".");

/** The sites our pages link to, including vendors' advisory hosts that differ from their catalog address. Anything else counts as "other", so callers cannot fill the table. */
const LINKED_SITES = new Set([
  "nist.gov", "cisa.gov", "cve.org", "github.com", "mitre.org", "fortinet.com", "alpinelinux.org", "creativecommons.org",
  ...products.map((p) => siteOf(new URL(p.official_advisory_base_url).hostname)),
]);

function countedKey(kind: unknown, key: unknown): string | null {
  if (typeof key !== "string") return null;
  if (kind === "visit") return (VISIT_SOURCES as readonly string[]).includes(key) ? key : null;
  if (kind === "out") return LINKED_SITES.has(siteOf(key)) ? siteOf(key) : "other";
  return null;
}

/** Adds one to a daily total. The answer is the same whether or not it counted. */
export async function handleHit(request: Request, env: Env): Promise<Response> {
  const done = new Response(null, { status: 204 });
  if (request.headers.get("Origin") !== new URL(siteUrl(env)).origin) return done;
  if (!(await env.HIT_LIMITER.limit({ key: clientNetworkOf(request) })).success) return done;
  const { kind, key } = await readJson(request);
  const counted = countedKey(kind, key);
  if (counted === null) return done;
  await env.DB.prepare(
    "INSERT INTO hits (day, kind, key, count) VALUES (?, ?, ?, 1) ON CONFLICT (day, kind, key) DO UPDATE SET count = count + 1 WHERE count < 10000",
  ).bind(new Date().toISOString().slice(0, 10), kind as string, counted).run();
  return done;
}
