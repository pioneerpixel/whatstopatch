import { z } from "zod";
import { describesOnly } from "./advice.ts";
import { truncate } from "./escape.ts";
import { CVE_ID_PATTERN } from "./types.ts";
import type { FeedItem, VendorExcerpt } from "./types.ts";

export * from "./types.ts";

const isoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "expected YYYY-MM-DD");
const isoTimestamp = z.iso.datetime({ offset: true });
const httpsUrl = z.url({ protocol: /^https$/ });

export const SlugSchema = z.string().regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/);
export const CveIdSchema = z.string().regex(CVE_ID_PATTERN);

export const NicheSchema = z.enum(["perimeter", "cloud-stack"]);
export type Niche = z.infer<typeof NicheSchema>;

/**
 * Aliases come in four forms:
 *   "cpe:vendor:product"  exact CPE match; a trailing * on the product matches a prefix
 *   "pkg:ecosystem/name"  exact GitHub Advisory package match
 *   "own:name"            a short name such as "Windows", which only counts in the vendor's own text
 *   anything else         whole-phrase text match, ignoring case
 */
export const ProductSchema = z.object({
  slug: SlugSchema,
  name: z.string().min(1),
  vendor: z.string().min(1),
  niche: NicheSchema,
  category: z.string().min(1),
  aliases: z.array(z.string().min(2)).min(1),
  /** NVD's identifiers for the vendor as an author of CVE records. Only these may be quoted as the vendor. */
  cna: z.array(z.string().min(5)).default([]),
  /** GitHub repositories where the maintainers publish their advisories. */
  repos: z.array(z.string().regex(/^[\w.-]+\/[\w.-]+$/)).default([]),
  official_advisory_base_url: httpsUrl,
  /** Listed only when CISA has it as exploited, for a product with too many severe CVEs to be useful. */
  kev_only: z.boolean().optional(),
});
export type Product = z.infer<typeof ProductSchema>;

export const CatalogSchema = z.array(ProductSchema).superRefine((products, ctx) => {
  const seen = new Set<string>();
  for (const { slug } of products) {
    if (seen.has(slug)) ctx.addIssue({ code: "custom", message: `duplicate slug: ${slug}` });
    seen.add(slug);
  }
});

export const AdvisoryLinkSchema = z.object({
  kind: z.enum(["vendor", "github", "cisa", "nvd"]),
  label: z.string().min(1),
  url: httpsUrl,
});
export type AdvisoryLink = z.infer<typeof AdvisoryLinkSchema>;

const wordCount = (value: string) => value.trim().split(/\s+/).length;

export const HighlightPhraseSchema = z
  .string()
  .trim()
  .min(3)
  .max(120)
  .refine((v) => wordCount(v) >= 3 && wordCount(v) <= 6, "must be 3 to 6 words");

/**
 * The only text about a flaw that we, or a language model, write. What to do
 * about it is for the vendor to say, so a summary with advice in it is invalid.
 */
const PlainSummarySchema = z
  .string()
  .trim()
  .min(20)
  .max(480)
  .refine(describesOnly, "must describe the flaw only, without advice or version numbers");

/** What the language model has to return. Checked again before anything is saved. */
export const DistillationSchema = z.object({
  plain_summary: PlainSummarySchema,
  vendor_highlight_phrase: z.string().trim().max(160),
  product_slugs: z.array(z.string()).default([]),
});
export type Distillation = z.infer<typeof DistillationSchema>;

/** Something the vendor published about a CVE, copied word for word. */
export const VendorNoticeSchema = z.object({
  /** Who wrote it, for example "Fortinet" or "Next.js maintainers". */
  source: z.string().min(2).max(50),
  /** The vendor's own title. Tells several notices about one CVE apart. */
  title: z.string().min(3).max(200).optional(),
  /** Set when the notice is about another vulnerability in the same product: its CVE or GHSA ID. */
  about: z.string().regex(/^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[\w]{4}){3})$/).optional(),
  /** Where to read the original. */
  url: httpsUrl,
  /** The vendor's own list of affected versions, one entry per product. */
  affected: z.array(z.string().min(1).max(500)).max(40),
  quotes: z.array(
    z.object({
      kind: z.enum(["solution", "workaround", "notice"]),
      /** The vendor's own heading, if the text is a section of a longer advisory. */
      title: z.string().min(3).max(80).optional(),
      text: z.string().min(1).max(4_000),
    }),
  ),
});
export type VendorNotice = z.infer<typeof VendorNoticeSchema>;

export const VulnerabilitySchema = z.object({
  cve_id: CveIdSchema,
  title: z.string().min(5).max(200),
  is_kev: z.boolean(),
  kev: z
    .object({
      date_added: isoDate,
      due_date: isoDate,
      known_ransomware_use: z.boolean(),
    })
    .nullable(),
  cvss: z
    .object({ score: z.number().min(0).max(10), vector: z.string().min(1), version: z.string() })
    .nullable(),
  epss: z
    .object({
      probability: z.number().min(0).max(1),
      percentile: z.number().min(0).max(1),
      as_of: isoDate,
    })
    .nullable(),
  cwes: z.array(z.string().regex(/^CWE-\d+$/)),
  plain_summary: PlainSummarySchema,
  /** The notice about this CVE first, then any later ones. Empty if the vendor has no text we can quote. */
  vendor_notices: z.array(VendorNoticeSchema),
  vendor_highlight_phrase: HighlightPhraseSchema,
  product_slugs: z.array(SlugSchema),
  official_description: z.string().min(1),
  /** The first entry is the primary advisory used for highlighted links. */
  advisories: z.array(AdvisoryLinkSchema).min(1),
  published_at: isoTimestamp,
  signal_at: isoTimestamp,
  updated_at: isoTimestamp,
  /** "editorial", or the provider/model that wrote the summary. */
  distilled_by: z.string().min(1),
}).refine((v) => v.is_kev === (v.kev !== null), "is_kev and kev details must agree");
export type Vulnerability = z.infer<typeof VulnerabilitySchema>;

export const ProcessedStateSchema = z.object({
  /** CISA entries from this day on are listed. Older ones are not. */
  tracking_since: isoDate,
  last_synced_at: isoTimestamp,
  processed_cves: z.record(
    CveIdSchema,
    z.object({ hash: z.string(), is_kev: z.boolean(), updated_at: isoTimestamp }),
  ),
  /** Alerts to send after the next deploy, with the number of syncs that have asked for it. */
  pending_alerts: z.record(CveIdSchema, z.number().int().min(1)).default({}),
});
export type ProcessedState = z.infer<typeof ProcessedStateSchema>;

/**
 * The newest entries in CISA's KEV catalog for each of our products, including those
 * we have no page for. They show when a version named in an older notice is out of date.
 */
export const KevByProductSchema = z.record(
  SlugSchema,
  z.array(z.object({ cve_id: CveIdSchema, title: z.string().min(1), date_added: isoDate })),
);
export type KevByProduct = z.infer<typeof KevByProductSchema>;

export function truncateTitle(value: string): string {
  const title = value.replace(/\s+/g, " ").trim();
  return title.length <= 160 ? title : `${title.slice(0, 159).trimEnd()}…`;
}

function excerptOf([notice, ...later]: VendorNotice[]): VendorExcerpt | null {
  if (!notice) return null;
  const quote = notice.quotes[0];
  return {
    source: notice.source,
    affected: notice.affected.length > 0 ? truncate(notice.affected.join("; "), 400) : null,
    // " / " is how a quotation marks a line break.
    says: quote ? truncate(quote.text.trim().replace(/\s*\n\s*/g, " / ").replace(/\s+/g, " "), 500) : null,
    has_more: later.length > 0,
  };
}

export function toFeedItem(v: Vulnerability): FeedItem {
  const primary = v.advisories[0];
  if (!primary) throw new Error(`${v.cve_id} has no advisory link`);
  return {
    cve_id: v.cve_id,
    title: v.title,
    plain_summary: v.plain_summary,
    vendor: excerptOf(v.vendor_notices),
    is_kev: v.is_kev,
    kev_date_added: v.kev?.date_added ?? null,
    epss: v.epss?.probability ?? null,
    cvss: v.cvss?.score ?? null,
    product_slugs: v.product_slugs,
    advisory_url: primary.url,
    vendor_highlight_phrase: v.vendor_highlight_phrase,
    signal_at: v.signal_at,
  };
}
