import { isDeepStrictEqual } from "node:util";
import { describesOnly, withoutAdvice } from "@whatstopatch/shared/advice";
import {
  MIN_CVSS, truncateTitle, VulnerabilitySchema, type ProcessedState, type Product, type Vulnerability,
} from "@whatstopatch/shared/schema";
import { pickAdvisories } from "./lib/advisories.ts";
import { Distiller, verifiedPhrase, withoutLinks } from "./lib/distill.ts";
import {
  fetchEpss, fetchGhsaRecent, fetchKev, fetchNvdCve, fetchNvdRecent, nvdPause, type EpssScore, type SourceRecord, type VendorProduct,
} from "./lib/feeds.ts";
import { listsProduct, matchProducts, sameVendorProducts } from "./lib/match.ts";
import {
  advanceAlerts, collectCandidates, kevByProduct, selectHighSignal, withFreshEpss, withoutOldEntries, type Candidate,
} from "./lib/select.ts";
import {
  contentHash, loadCatalog, loadKevByProduct, loadState, loadVulnerabilities, saveKevByProduct, saveState, saveVulnerability,
} from "./lib/state.ts";
import { fetchCveRecord, isWrittenByVendor, productsNamedIn, vendorNotices } from "./lib/vendor.ts";

const MAX_PER_RUN = 15;
const DAY_MS = 86_400_000;
const RUNS_PER_DAY = 6;

/**
 * NVD often adds the product, and FIRST the EPSS score, weeks after a CVE is
 * published, so every run goes back to 30 days before the last one, up to the
 * 120 days NVD allows.
 */
export function lookbackDays(lastSyncedAt: string, now = Date.now()): number {
  const missed = Math.ceil((now - Date.parse(lastSyncedAt)) / DAY_MS);
  return Math.min(120, 30 + Math.max(0, missed));
}

/** KEV is required; without NVD or GitHub the run continues with what it has. */
async function optional(name: string, load: () => Promise<SourceRecord[]>): Promise<SourceRecord[]> {
  try {
    const records = await load();
    console.log(`${name}: ${records.length} recent CVEs`);
    return records;
  } catch (error) {
    console.warn(`${name} skipped: ${error instanceof Error ? error.message : String(error)}`);
    return [];
  }
}

/** NVD has the description and CPEs. GitHub has the packages and links to the maintainers' advisories. */
export function mergeRecords(nvd: SourceRecord | undefined, ghsa: SourceRecord | undefined): SourceRecord | null {
  if (!nvd || !ghsa) return nvd ?? ghsa ?? null;
  return {
    ...nvd,
    description: nvd.description || ghsa.description,
    cvss: nvd.cvss ?? ghsa.cvss,
    cwes: nvd.cwes.length > 0 ? nvd.cwes : ghsa.cwes,
    affected: [...ghsa.affected, ...nvd.affected],
    references: [...nvd.references, ...ghsa.references],
    ...(ghsa.ghsa_url ? { ghsa_url: ghsa.ghsa_url } : {}),
    ...(ghsa.title ? { title: ghsa.title } : {}),
  };
}

/** Adds the products that the vendor itself names, when the vendor wrote the CVE record. */
async function readVendorRecord(record: SourceRecord, catalog: Product[]) {
  const wroteIt = catalog.some((p) => record.source !== undefined && p.cna.includes(record.source));
  const cveRecord = wroteIt ? await fetchCveRecord(record.cve_id) : null;
  return { cveRecord, record: cveRecord ? { ...record, named: productsNamedIn(cveRecord) } : record };
}

const isTracked = (catalog: Product[]) => (entry: VendorProduct) => catalog.some((p) => p.aliases.some((alias) => listsProduct(entry, alias, p.vendor)));

const MAX_UNREADABLE = 10;

/**
 * NVD adds product data late, and "Use after free in the JSON parser" does not
 * name a product. So the vendor's own product list is read for every severe CVE
 * that one of our vendors wrote and nothing matched. If the list names none of our
 * products either, the CVE is done and will not be looked up again.
 */
export async function askVendors(records: Map<string, SourceRecord>, kev: Map<string, unknown>, catalog: Product[], state: ProcessedState, now: Date): Promise<number> {
  const authors = new Set(catalog.flatMap((p) => p.cna));
  const open = [...records.values()].filter((r) =>
    r.source !== undefined && authors.has(r.source) && (r.cvss?.score ?? 0) >= MIN_CVSS && !r.affected.some((a) => a.cpe) &&
    !kev.has(r.cve_id) && !state.processed_cves[r.cve_id] && matchProducts(catalog, r, null).length === 0);
  let failures = 0;
  let found = 0;
  const work = async (): Promise<void> => {
    for (let record = open.pop(); record && failures < MAX_UNREADABLE; record = open.pop()) {
      const cveRecord = await fetchCveRecord(record.cve_id).catch(() => { failures++; return null; });
      const named = cveRecord ? productsNamedIn(cveRecord) : [];
      if (named.length === 0) continue;
      const known = { ...record, named };
      if (matchProducts(catalog, known, null).length > 0) {
        records.set(record.cve_id, known);
        found++;
      } else {
        state.processed_cves[record.cve_id] = { hash: contentHash(null, record), is_kev: false, updated_at: now.toISOString() };
      }
    }
  };
  await Promise.all(Array.from({ length: 5 }, work));
  if (failures > 0) console.warn(`${failures} CVE records could not be read. The next sync tries again.`);
  return found;
}

/** Returns null when the vendor's own record shows that none of our products is affected. */
async function buildVulnerability(
  candidate: Candidate, catalog: Product[], epss: EpssScore | undefined, distiller: Distiller, previous?: Vulnerability,
): Promise<Vulnerability | null> {
  const { cve_id, kev } = candidate;
  let found = candidate.record;
  if (!found || found.affected.length === 0) {
    await nvdPause();
    found = mergeRecords((await fetchNvdCve(cve_id)) ?? undefined, found ?? undefined);
  }
  if (!found?.description) {
    if (!kev) throw new Error("no description has been published yet");
    found = {
      cve_id, published_at: `${kev.dateAdded}T00:00:00.000Z`, cvss: null, affected: [], references: [],
      ...found, description: kev.shortDescription, cwes: found?.cwes.length ? found.cwes : kev.cwes,
    };
  }

  const { record, cveRecord } = await readVendorRecord(found, catalog);
  const matched = matchProducts(catalog, record, kev);
  if (!kev && matched.length === 0) return null;
  const allowed = matched.length > 0 ? matched : sameVendorProducts(catalog, record, kev);
  const allowedProducts = catalog.filter((p) => allowed.includes(p.slug));
  // Only a vendor may tell readers what to do, so advice in anyone else's description is left out.
  const shown = isWrittenByVendor(record, allowedProducts) ? record.description : withoutAdvice(record.description);
  const description = shown === "[…]" ? record.description : shown;
  const { result, by } = await distiller.distill({ record: { ...record, description }, kev, allowed });

  // A wrong product would alert the wrong people, so the model can only pick from the allowed ones.
  const chosen = allowed.filter((slug) => result.product_slugs.includes(slug));
  const slugs = chosen.length > 0 ? chosen : matched;
  const products = catalog.filter((p) => slugs.includes(p.slug));
  const now = new Date().toISOString();

  return VulnerabilitySchema.parse({
    cve_id,
    title: truncateTitle(withoutLinks([kev?.vulnerabilityName, record.title].find((t) => t && describesOnly(t)) ?? result.plain_summary)),
    is_kev: kev !== null,
    kev: kev && {
      date_added: kev.dateAdded,
      due_date: kev.dueDate,
      known_ransomware_use: kev.knownRansomwareCampaignUse === "Known",
    },
    cvss: record.cvss,
    epss: epss ?? null,
    cwes: record.cwes.filter((c) => /^CWE-\d+$/.test(c)),
    plain_summary: result.plain_summary,
    vendor_notices: await vendorNotices(record, cveRecord, products, isTracked(catalog)),
    vendor_highlight_phrase: verifiedPhrase(result.vendor_highlight_phrase, description),
    product_slugs: slugs,
    official_description: shown,
    advisories: pickAdvisories(record, kev, products),
    published_at: record.published_at,
    signal_at: candidate.alert || !previous ? now : previous.signal_at,
    updated_at: now,
    distilled_by: by,
  });
}

/** Vendors correct their notices, mostly in the first weeks. Each recent one is compared with the original once a day. */
async function refreshVendorNotices(
  vulns: Map<string, Vulnerability>, records: Map<string, SourceRecord>, catalog: Product[], now: Date,
): Promise<Vulnerability[]> {
  const turn = Math.floor(now.getUTCHours() / (24 / RUNS_PER_DAY));
  const changed: Vulnerability[] = [];
  for (const [index, vuln] of [...vulns.values()].entries()) {
    const found = records.get(vuln.cve_id);
    if (!found || vuln.distilled_by === "editorial" || index % RUNS_PER_DAY !== turn) continue;
    try {
      const { record, cveRecord } = await readVendorRecord(found, catalog);
      const products = catalog.filter((p) => vuln.product_slugs.includes(p.slug));
      const vendor_notices = await vendorNotices(record, cveRecord, products, isTracked(catalog));
      // An empty answer can be a hiccup, so it never replaces a notice we have.
      if (vendor_notices.length === 0 || isDeepStrictEqual(vendor_notices, vuln.vendor_notices)) continue;
      changed.push({ ...vuln, vendor_notices, updated_at: now.toISOString() });
    } catch (error) {
      console.warn(`Vendor notice for ${vuln.cve_id} not checked: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return changed;
}

async function main(): Promise<void> {
  const [catalog, state, vulns] = await Promise.all([loadCatalog(), loadState(), loadVulnerabilities()]);
  const days = lookbackDays(state.last_synced_at);
  const distiller = new Distiller();

  const kev = await fetchKev();
  console.log(`CISA KEV: ${kev.size} entries`);
  const [nvd, ghsa] = await Promise.all([
    optional("NVD", () => fetchNvdRecent(days)),
    optional("GitHub advisories", () => fetchGhsaRecent(days)),
  ]);
  const nvdById = new Map(nvd.map((r) => [r.cve_id, r]));
  const ghsaById = new Map(ghsa.map((r) => [r.cve_id, r]));
  const records = new Map<string, SourceRecord>();
  for (const id of new Set([...nvdById.keys(), ...ghsaById.keys()])) {
    const merged = mergeRecords(nvdById.get(id), ghsaById.get(id));
    if (merged) records.set(id, merged);
  }

  const found = await askVendors(records, kev, catalog, state, new Date());
  console.log(`Vendors' own product lists: ${found} more CVEs in our products`);

  const unmatched = new Set([...vulns.values()].filter((v) => v.product_slugs.length === 0).map((v) => v.cve_id));
  const candidates = collectCandidates({ kev, records, catalog, state, kevSince: state.tracking_since, unmatched });
  const epss = await fetchEpss([...candidates.map((c) => c.cve_id), ...vulns.keys()]);
  const eligible = selectHighSignal(candidates, epss);
  console.log(`${candidates.length} candidates, ${eligible.length} high-signal`);

  if (process.argv.includes("--dry-run")) {
    for (const c of eligible) {
      const products = matchProducts(catalog, c.record, c.kev).join(",") || "-";
      console.log([
        c.cve_id, c.kev ? `KEV ${c.kev.dateAdded}` : "",
        `EPSS ${epss.get(c.cve_id)?.probability ?? "?"}`, `CVSS ${c.record?.cvss?.score ?? "?"}`, products,
      ].join("\t"));
    }
    return;
  }
  if (eligible.length > 0 && !distiller.isConfigured) throw new Error("Set GROQ_API_KEY or GEMINI_API_KEY.");

  const alertsBefore = state.pending_alerts;
  state.pending_alerts = advanceAlerts(state.pending_alerts);
  let changed = !isDeepStrictEqual(alertsBefore, state.pending_alerts);
  let saved = 0;
  let failures = 0;
  for (const candidate of eligible) {
    if (saved + failures >= MAX_PER_RUN) break;
    const { cve_id } = candidate;
    try {
      const vuln = await buildVulnerability(candidate, catalog, epss.get(cve_id), distiller, vulns.get(cve_id));
      if (vuln) {
        await saveVulnerability(vuln);
        vulns.set(cve_id, vuln);
        if (candidate.alert && vuln.product_slugs.length > 0) state.pending_alerts[cve_id] = 1;
        saved++;
      }
      state.processed_cves[cve_id] = {
        hash: contentHash(candidate.kev, candidate.record), is_kev: candidate.kev !== null, updated_at: new Date().toISOString(),
      };
      changed = true;
      console.log(vuln
        ? `Saved ${cve_id} (${vuln.product_slugs.join(", ") || "no tracked product"}) via ${vuln.distilled_by}`
        : `Skipped ${cve_id}: the vendor lists none of our products`);
    } catch (error) {
      // Not recorded as processed, so the next run tries again.
      failures++;
      console.error(`Failed ${cve_id}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  const now = new Date();
  for (const vuln of await refreshVendorNotices(vulns, records, catalog, now)) {
    await saveVulnerability(vuln);
    vulns.set(vuln.cve_id, vuln);
    changed = true;
    console.log(`Updated the vendor notice for ${vuln.cve_id}`);
  }
  for (const vuln of vulns.values()) {
    const refreshed = withFreshEpss(vuln, epss.get(vuln.cve_id), now.toISOString());
    if (!refreshed) continue;
    await saveVulnerability(refreshed);
    changed = true;
    console.log(`Updated EPSS for ${vuln.cve_id}`);
  }

  const kevLists = kevByProduct(kev, catalog, vulns);
  if (!isDeepStrictEqual(kevLists, await loadKevByProduct())) {
    await saveKevByProduct(kevLists);
    changed = true;
  }

  // Alerts go out later, from send-alerts.ts, once the pages they link to are online.
  if (changed) {
    await saveState({ ...state, processed_cves: withoutOldEntries(state.processed_cves, now), last_synced_at: now.toISOString() });
  }
  if (failures > 0 && saved === 0) throw new Error("Every selected CVE failed.");
}

if (process.argv[1] === import.meta.filename) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  });
}
