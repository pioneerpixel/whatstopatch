import {
  MIN_CVSS, MIN_EPSS, type KevByProduct, type ProcessedState, type Product, type Vulnerability,
} from "@whatstopatch/shared/schema";
import type { EpssScore, KevEntry, SourceRecord } from "./feeds.ts";
import { matchProducts } from "./match.ts";
import { contentHash } from "./state.ts";

export interface Candidate {
  cve_id: string;
  kev: KevEntry | null;
  record: SourceRecord | null;
  /** New to us, upgraded to KEV, or only now matched to a product. A changed KEV entry is refreshed without an alert. */
  alert: boolean;
}

interface CollectInput {
  kev: Map<string, KevEntry>;
  records: Map<string, SourceRecord>;
  catalog: Product[];
  state: ProcessedState;
  /** KEV entries added before this date are not backfilled. */
  kevSince: string;
  /** Saved CVEs without a product. NVD often adds product data days after CISA lists the CVE. */
  unmatched: ReadonlySet<string>;
}

export function collectCandidates({ kev, records, catalog, state, kevSince, unmatched }: CollectInput): Candidate[] {
  const candidates: Candidate[] = [];
  for (const [cve_id, entry] of kev) {
    const previous = state.processed_cves[cve_id];
    const record = records.get(cve_id) ?? null;
    if (!previous) {
      if (entry.dateAdded >= kevSince) candidates.push({ cve_id, kev: entry, record, alert: true });
    } else if (!previous.is_kev || (unmatched.has(cve_id) && matchProducts(catalog, record, entry).length > 0)) {
      candidates.push({ cve_id, kev: entry, record, alert: true });
    } else if (previous.hash !== contentHash(entry, null)) {
      candidates.push({ cve_id, kev: entry, record, alert: false });
    }
  }
  for (const [cve_id, record] of records) {
    if (kev.has(cve_id) || state.processed_cves[cve_id]) continue;
    if (matchProducts(catalog, record, null).length > 0) candidates.push({ cve_id, kev: null, record, alert: true });
  }
  return candidates;
}

/** KEV first (newest first), then by exploit probability, then by severity. */
export function selectHighSignal(candidates: Candidate[], epss: Map<string, EpssScore>): Candidate[] {
  const probability = (c: Candidate) => epss.get(c.cve_id)?.probability ?? 0;
  const severity = (c: Candidate) => c.record?.cvss?.score ?? 0;
  return candidates
    .filter((c) => c.kev !== null || severity(c) >= MIN_CVSS || probability(c) >= MIN_EPSS)
    .sort(
      (a, b) =>
        Number(b.kev !== null) - Number(a.kev !== null) ||
        (b.kev?.dateAdded ?? "").localeCompare(a.kev?.dateAdded ?? "") ||
        probability(b) - probability(a) ||
        severity(b) - severity(a),
    );
}

/**
 * Every alert is sent after this many syncs, which takes three days. The Worker skips subscribers who
 * already have it, so a repeat only reaches those whose webhook was down. Doing
 * that for every alert keeps failed deliveries out of the public state file.
 */
const RUNS_PER_ALERT = 18;

/** Counts one more sync for each alert, and drops the ones that are done. */
export const advanceAlerts = (pending: Record<string, number>): Record<string, number> =>
  Object.fromEntries(Object.entries(pending).flatMap(([id, runs]) => (runs < RUNS_PER_ALERT ? [[id, runs + 1]] : [])));

const MAX_KEV_PER_PRODUCT = 20;

/** Goes by the product that CISA names, and by our own page if there is one. */
export function kevByProduct(kev: Map<string, KevEntry>, catalog: Product[], vulns: Map<string, Vulnerability>): KevByProduct {
  const lists: KevByProduct = Object.fromEntries(catalog.map((p) => [p.slug, []]));
  const entries = [...kev.values()].sort((a, b) => b.dateAdded.localeCompare(a.dateAdded) || b.cveID.localeCompare(a.cveID));
  for (const entry of entries) {
    const slugs = new Set([...matchProducts(catalog, null, entry), ...(vulns.get(entry.cveID)?.product_slugs ?? [])]);
    for (const slug of slugs) {
      const list = lists[slug];
      if (list && list.length < MAX_KEV_PER_PRODUCT) list.push({ cve_id: entry.cveID, title: entry.vulnerabilityName, date_added: entry.dateAdded });
    }
  }
  return lists;
}

/** Longer than the 120 days a sync can look back, so nothing that is dropped comes up again. */
const KEEP_PROCESSED_DAYS = 130;

/** Keeps the state file small. CISA entries stay, because their date does not limit what a sync sees. */
export function withoutOldEntries(processed: ProcessedState["processed_cves"], now: Date): ProcessedState["processed_cves"] {
  const oldest = new Date(now.getTime() - KEEP_PROCESSED_DAYS * 86_400_000).toISOString();
  return Object.fromEntries(Object.entries(processed).filter(([, p]) => p.is_kev || p.updated_at >= oldest));
}

const EPSS_CHANGE = 0.01;

/** Returns the refreshed record, or null when the score barely moved. */
export function withFreshEpss(v: Vulnerability, score: EpssScore | undefined, now: string): Vulnerability | null {
  if (!score || (v.epss && Math.abs(v.epss.probability - score.probability) < EPSS_CHANGE)) return null;
  return { ...v, epss: score, updated_at: now };
}
