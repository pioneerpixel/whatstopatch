/**
 * Plain types and constants with no runtime dependencies, so the Worker can use
 * them without bundling Zod. The matching Zod schemas live in schema.ts.
 */

export const WEBHOOK_TYPES = ["slack", "discord", "teams", "json"] as const;
export type WebhookType = (typeof WEBHOOK_TYPES)[number];

export const WEBHOOK_TYPE_LABELS: Record<WebhookType, string> = {
  slack: "Slack",
  discord: "Discord",
  teams: "Microsoft Teams",
  json: "Custom HMAC JSON",
};

/** High-signal gate. KEV entries always pass; everything else needs one of these. */
export const MIN_CVSS = 8.0;
export const MIN_EPSS = 0.1;

/** The utm_source values on links that lead back to the site. Only these are counted. */
export const VISIT_SOURCES = ["rss", "slack", "discord", "teams", "json"] as const;
export type VisitSource = (typeof VISIT_SOURCES)[number];

/** Keeps a Discord message below its 6,000 character embed limit. */
export const MAX_ITEMS_PER_MESSAGE = 5;

export const CVE_ID_PATTERN = /^CVE-\d{4}-\d{4,}$/;

/** A vendor's own words about a CVE, shortened for lists and alerts. */
export interface VendorExcerpt {
  /** Who wrote it. */
  source: string;
  affected: string | null;
  says: string | null;
  /** The vendor published another notice that matters for this CVE. */
  has_more: boolean;
}

/** The compact form of a vulnerability used by search, RSS and webhook alerts. */
export interface FeedItem {
  cve_id: string;
  title: string;
  /** Our description of the flaw. Never says what to do about it. */
  plain_summary: string;
  /** Null when the vendor published no text we can quote. The advisory link is always there. */
  vendor: VendorExcerpt | null;
  is_kev: boolean;
  kev_date_added: string | null;
  /** Probability from 0 to 1. */
  epss: number | null;
  cvss: number | null;
  product_slugs: string[];
  /** Official advisory URL, without tracking parameters or a text fragment. */
  advisory_url: string;
  vendor_highlight_phrase: string;
  /** ISO timestamp of when this became, or was upgraded to, a high-signal item. */
  signal_at: string;
}

export interface FeedFile {
  generated_at: string;
  items: FeedItem[];
}

export interface DispatchRequest {
  items: FeedItem[];
  cursor?: string | null;
}

export interface DispatchResponse {
  delivered: number;
  failed: number;
  skipped: number;
  /** Pass back as `cursor` to continue; null when every subscriber was handled. */
  next_cursor: string | null;
}

export interface CheckoutRequest {
  webhook_url: string;
  stack_slugs: string[];
}

export type CheckoutSessionResponse =
  /** Stripe has not confirmed the payment yet. */
  | { manage_token: null }
  | { manage_token: string; stack_slugs: string[]; webhook_type: WebhookType };

export interface ManageResponse {
  status: string;
  stack_slugs: string[];
  webhook_url: string;
  webhook_type: WebhookType;
  /** Only set for the JSON format, where the receiver has to verify signatures. */
  signing_secret: string | null;
  created_at: string;
  updated_at: string;
}
