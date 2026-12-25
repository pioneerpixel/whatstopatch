import {
  CatalogSchema, KevByProductSchema, MIN_EPSS, ProcessedStateSchema, toFeedItem, VulnerabilitySchema,
  type FeedItem, type KevByProduct, type Product, type Vulnerability,
} from "@whatstopatch/shared/schema";
import rawCatalog from "../../../../data/catalog/products.json";
import rawKev from "../../../../data/state/kev-by-product.json";
import rawState from "../../../../data/state/processed.json";
import { formatDate } from "./format.ts";

const files = import.meta.glob<unknown>("../../../../data/vulns/*.json", { eager: true, import: "default" });

export const products: Product[] = CatalogSchema.parse(rawCatalog);
/** New vulnerabilities are listed from this day on. Only a few older ones are. */
export const trackingSince = formatDate(ProcessedStateSchema.parse(rawState).tracking_since);
export const productNames = new Map(products.map((p) => [p.slug, p.name]));

/** Newest signal first. An invalid file fails the build instead of publishing a thin page. */
export const vulnerabilities: Vulnerability[] = Object.entries(files)
  .map(([file, value]) => {
    const parsed = VulnerabilitySchema.safeParse(value);
    if (!parsed.success) throw new Error(`${file} is not a valid runbook: ${parsed.error.message}`);
    return parsed.data;
  })
  .sort((a, b) => b.signal_at.localeCompare(a.signal_at) || a.cve_id.localeCompare(b.cve_id));

export const feedItems: FeedItem[] = vulnerabilities.map(toFeedItem);

const bySlug = new Map<string, Vulnerability[]>(products.map((p) => [p.slug, []]));
for (const v of vulnerabilities) for (const slug of v.product_slugs) bySlug.get(slug)?.push(v);
export const vulnerabilitiesFor = (slug: string): Vulnerability[] => bySlug.get(slug) ?? [];

export type CisaEntry = KevByProduct[string][number];
const kevLists = KevByProductSchema.parse(rawKev);
const ownPages = new Set(vulnerabilities.map((v) => v.cve_id));

/** Our page about a CVE, or else NVD's. */
export const pageFor = (cveId: string): string => (ownPages.has(cveId) ? `/cve/${cveId}` : `https://nvd.nist.gov/vuln/detail/${cveId}`);

/** What CISA lists for a product and we have no page for. */
export const otherCisaEntries = (slug: string): CisaEntry[] => (kevLists[slug] ?? []).filter((e) => !ownPages.has(e.cve_id));

/**
 * What CISA added for the same product after this CVE. An old notice says which
 * versions fixed this CVE, and those can be affected by a newer one.
 */
export function newerCisaEntries(vuln: Vulnerability): CisaEntry[] {
  const since = vuln.kev?.date_added ?? vuln.published_at.slice(0, 10);
  const newer = vuln.product_slugs.flatMap((slug) => kevLists[slug] ?? []).filter((e) => e.date_added > since && e.cve_id !== vuln.cve_id);
  return [...new Map(newer.map((e) => [e.cve_id, e])).values()].sort((a, b) => b.date_added.localeCompare(a.date_added));
}

export interface Urgency { level: "exploited" | "likely" | "severe" | "clear"; label: string; reason: string }

/** States what the public scores say. What to do about it is for the vendor to say. */
export function urgencyOf(list: Vulnerability[]): Urgency {
  const exploited = list.filter((v) => v.is_kev).length;
  if (exploited > 0) {
    return {
      level: "exploited", label: "Exploited now",
      reason: `CISA has evidence of attacks using ${exploited === 1 ? "one of these vulnerabilities" : `${exploited} of these vulnerabilities`}.`,
    };
  }
  if (list.some((v) => (v.epss?.probability ?? 0) >= MIN_EPSS)) {
    return { level: "likely", label: "Raised chance of attack", reason: "EPSS gives at least one of these a 10% or higher chance of attack in the next 30 days." };
  }
  if (list.length > 0) {
    return { level: "severe", label: "Severe", reason: "CVSS of 8.0 or higher. None is in CISA's list of exploited vulnerabilities." };
  }
  return { level: "clear", label: "Nothing new listed", reason: `We have not listed any new CVE here since ${trackingSince}. Others may exist.` };
}
