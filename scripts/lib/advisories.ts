import type { AdvisoryLink, Product } from "@whatstopatch/shared/schema";
import type { KevEntry, SourceRecord } from "./feeds.ts";

const siteOf = (host: string) => host.split(".").slice(-2).join(".");

function httpsUrls(urls: string[]): URL[] {
  return urls.flatMap((value) => {
    if (!URL.canParse(value)) return [];
    const url = new URL(value);
    return url.protocol === "https:" ? [url] : [];
  });
}

/** CISA puts free text and several URLs in the notes field. */
export function kevUrls(kev: KevEntry | null): string[] {
  return (kev?.notes.match(/https?:\/\/[^\s;]+/g) ?? []).map((url) => url.replace(/[.,)]+$/, ""));
}

/**
 * Picks the official source for a CVE. References can point anywhere, including
 * exploit repositories, so only the vendor's own site, the GitHub Advisory
 * Database, a link CISA chose, or one NVD tagged as a vendor advisory will do.
 */
export function pickAdvisories(record: SourceRecord, kev: KevEntry | null, products: Product[]): AdvisoryLink[] {
  const vendorSites = new Set(
    products
      .map((p) => new URL(p.official_advisory_base_url))
      .filter((u) => u.hostname !== "github.com")
      .map((u) => siteOf(u.hostname)),
  );
  const vendorRepos = products
    .filter((p) => p.official_advisory_base_url.startsWith("https://github.com/"))
    .map((p) => new URL(p.official_advisory_base_url).pathname.split("/").slice(0, 3).join("/").toLowerCase());

  const excluded = (u: URL) => /(?:^|\.)(?:nvd\.nist\.gov|cisa\.gov)$/.test(u.hostname);
  const isVendorOwned = (u: URL) =>
    vendorSites.has(siteOf(u.hostname)) ||
    (u.hostname === "github.com" && vendorRepos.some((repo) => u.pathname.toLowerCase().startsWith(`${repo}/`)));

  const tagged = httpsUrls(record.references.filter((r) => r.tags.includes("Vendor Advisory")).map((r) => r.url));
  const fromKev = httpsUrls(kevUrls(kev));
  const untagged = httpsUrls(record.references.map((r) => r.url));
  const usable = (urls: URL[]) => urls.find((u) => !excluded(u));
  const own = usable([...tagged, ...fromKev, ...untagged].filter(isVendorOwned));
  const primary = own ?? usable(fromKev) ?? usable(tagged);

  const links: AdvisoryLink[] = [];
  if (primary) {
    const label = own ? `${products[0]?.vendor ?? "Vendor"} advisory` : `Advisory on ${primary.hostname.replace(/^www\./, "")}`;
    links.push({ kind: "vendor", label, url: primary.href });
  }
  if (record.ghsa_url && record.ghsa_url !== primary?.href) {
    links.push({ kind: "github", label: "GitHub advisory", url: record.ghsa_url });
  }
  links.push({ kind: "nvd", label: "NVD entry", url: `https://nvd.nist.gov/vuln/detail/${record.cve_id}` });
  if (kev) {
    links.push({
      kind: "cisa",
      label: "CISA KEV entry",
      url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${record.cve_id}`,
    });
  }
  return links;
}
