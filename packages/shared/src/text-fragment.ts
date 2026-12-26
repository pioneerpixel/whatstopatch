import type { VisitSource } from "./types.ts";

/**
 * Percent-encodes text for a `#:~:text=` directive. encodeURIComponent already
 * covers "&", "," and whitespace, but leaves "-" alone, and an unencoded "-" is
 * syntax in a text directive (it marks a prefix or suffix). The remaining
 * characters are encoded so the URL is also safe inside Markdown and Slack links.
 */
export function encodeTextFragment(text: string): string {
  return encodeURIComponent(text.trim().replace(/\s+/g, " ")).replace(
    /[-!'()*~_]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}`,
  );
}

/** Tags a link that leads back to the site, so visits from the feed and alerts can be counted. */
export function taggedSiteUrl(url: string, source: VisitSource): string {
  const tagged = new URL(url);
  tagged.searchParams.set("utm_source", source);
  tagged.searchParams.set("utm_medium", source === "rss" ? "feed" : "alert");
  return tagged.href;
}

/**
 * Builds a deep link that scrolls to and highlights `phrase` on the vendor's page.
 *
 * The UTM parameters go in the query string, before the "#". Anything after
 * ":~:" is stripped by the browser and never reaches the vendor's analytics.
 *
 * `cveId` is added as a second text directive: vendors often reword a
 * description, but nearly always print the CVE number.
 */
export function buildAdvisoryUrl(officialUrl: string, phrase: string, cveId?: string): string {
  const url = new URL(officialUrl);
  const existingHash = url.hash.replace(/^#/, "").split(":~:")[0] ?? "";
  url.hash = "";
  url.searchParams.set("utm_source", "whatstopatch");
  url.searchParams.set("utm_medium", "advisory_link");
  url.searchParams.set("utm_campaign", "cve_runbook");

  const directives = [phrase, cveId]
    .filter((t): t is string => Boolean(t?.trim()))
    .map((t) => `text=${encodeTextFragment(t)}`);
  if (directives.length === 0) return existingHash ? `${url.href}#${existingHash}` : url.href;
  return `${url.href}#${existingHash}:~:${directives.join("&")}`;
}
