import type { FeedItem } from "@whatstopatch/shared/types";

export { formatPercent } from "@whatstopatch/shared/escape";

export const formatDate = (iso: string) =>
  new Date(iso.length === 10 ? `${iso}T00:00:00Z` : iso).toLocaleDateString("en-US", {
    year: "numeric", month: "short", day: "numeric", timeZone: "UTC",
  });

export const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

/** What a list row shows from the vendor: a quote if there is one, or else the affected versions. */
export function vendorLine({ vendor }: FeedItem): { label: string; text: string } {
  if (vendor?.says) return { label: `Quoted from ${vendor.source}`, text: `“${vendor.says}”` };
  if (vendor?.affected) return { label: `Affected, according to ${vendor.source}`, text: vendor.affected };
  return { label: "Official source", text: "Linked on the page. There is no vendor text we can quote." };
}
