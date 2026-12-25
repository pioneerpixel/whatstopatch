import { z } from "zod";
import { CVE_ID_PATTERN } from "@whatstopatch/shared/types";
import { fetchJson, fetchPage, sleep } from "./http.ts";

const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL = "https://api.first.org/data/v1/epss";
const NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const GHSA_URL = "https://api.github.com/advisories";

const EPSS_BATCH = 100;
const EPSS_MAX_URL = 2_000;
const DAY_MS = 86_400_000;

// ---------------------------------------------------------------- CISA KEV

const KevEntrySchema = z.object({
  cveID: z.string().regex(CVE_ID_PATTERN),
  vendorProject: z.string(),
  product: z.string(),
  vulnerabilityName: z.string(),
  dateAdded: z.string(),
  shortDescription: z.string(),
  requiredAction: z.string(),
  dueDate: z.string(),
  knownRansomwareCampaignUse: z.string().default("Unknown"),
  notes: z.string().default(""),
  cwes: z.array(z.string()).default([]),
});
export type KevEntry = z.infer<typeof KevEntrySchema>;

export async function fetchKev(): Promise<Map<string, KevEntry>> {
  const data = z.object({ vulnerabilities: z.array(KevEntrySchema).min(1) }).parse(await fetchJson(KEV_URL));
  return new Map(data.vulnerabilities.map((entry) => [entry.cveID, entry]));
}

// -------------------------------------------------------------- FIRST EPSS

const EpssSchema = z.object({
  data: z.array(z.object({ cve: z.string(), epss: z.coerce.number(), percentile: z.coerce.number(), date: z.string() })),
});
export interface EpssScore { probability: number; percentile: number; as_of: string }

/** Splits CVE IDs so that no request exceeds 100 IDs or the API's URL length limit. */
export function epssBatches(cveIds: string[]): string[] {
  const urls: string[] = [];
  let batch: string[] = [];
  const toUrl = (ids: string[]) => `${EPSS_URL}?limit=${EPSS_BATCH}&cve=${ids.join(",")}`;
  for (const id of cveIds) {
    if (batch.length === EPSS_BATCH || toUrl([...batch, id]).length > EPSS_MAX_URL) {
      urls.push(toUrl(batch));
      batch = [];
    }
    batch.push(id);
  }
  if (batch.length > 0) urls.push(toUrl(batch));
  return urls;
}

export async function fetchEpss(cveIds: string[]): Promise<Map<string, EpssScore>> {
  const scores = new Map<string, EpssScore>();
  for (const url of epssBatches([...new Set(cveIds)])) {
    for (const row of EpssSchema.parse(await fetchJson(url)).data) {
      scores.set(row.cve, { probability: row.epss, percentile: row.percentile, as_of: row.date });
    }
  }
  return scores;
}

// ----------------------------------------------------------------- NVD 2.0

const CvssMetricSchema = z.object({
  type: z.string().optional(),
  cvssData: z.object({ version: z.string(), vectorString: z.string(), baseScore: z.number() }),
});
const NvdCveSchema = z.object({
  id: z.string(),
  sourceIdentifier: z.string().default(""),
  published: z.string(),
  vulnStatus: z.string().default(""),
  descriptions: z.array(z.object({ lang: z.string(), value: z.string() })),
  metrics: z
    .object({
      cvssMetricV31: z.array(CvssMetricSchema).optional(),
      cvssMetricV30: z.array(CvssMetricSchema).optional(),
      cvssMetricV40: z.array(CvssMetricSchema).optional(),
    })
    .default({}),
  weaknesses: z.array(z.object({ description: z.array(z.object({ value: z.string() })) })).default([]),
  configurations: z
    .array(
      z.object({
        nodes: z.array(
          z.object({
            cpeMatch: z
              .array(
                z.object({
                  vulnerable: z.boolean(),
                  criteria: z.string(),
                  versionStartIncluding: z.string().optional(),
                  versionStartExcluding: z.string().optional(),
                  versionEndIncluding: z.string().optional(),
                  versionEndExcluding: z.string().optional(),
                }),
              )
              .default([]),
          }),
        ),
      }),
    )
    .default([]),
  references: z.array(z.object({ url: z.string(), tags: z.array(z.string()).default([]) })).default([]),
});
const NvdPageSchema = z.object({
  totalResults: z.number(),
  // Each record is parsed on its own, so one odd entry cannot lose the page.
  vulnerabilities: z.array(z.object({ cve: z.unknown() })),
});

export interface Cvss { score: number; vector: string; version: string }
export interface AffectedPackage { cpe?: string; pkg?: string; range: string; fixed?: string }

/** One source's view of a CVE, reduced to what the pipeline needs. */
/** One line of the product list in a CVE record. */
export interface VendorProduct { vendor: string; product: string }

export interface SourceRecord {
  cve_id: string;
  description: string;
  published_at: string;
  cvss: Cvss | null;
  cwes: string[];
  affected: AffectedPackage[];
  references: { url: string; tags: string[] }[];
  /** NVD's identifier for the organization that wrote the CVE record. */
  source?: string;
  /** The products a vendor names in its own CVE record. */
  named?: VendorProduct[];
  ghsa_url?: string;
  title?: string;
}

type NvdCve = z.infer<typeof NvdCveSchema>;

function pickCvss({ cvssMetricV31, cvssMetricV30, cvssMetricV40 }: NvdCve["metrics"]): Cvss | null {
  const metrics = [cvssMetricV31, cvssMetricV40, cvssMetricV30].find((list) => list && list.length > 0) ?? [];
  const best = metrics.find((m) => m.type === "Primary") ?? metrics[0];
  return best
    ? { score: best.cvssData.baseScore, vector: best.cvssData.vectorString, version: best.cvssData.version }
    : null;
}

function describeRange(match: NvdCve["configurations"][number]["nodes"][number]["cpeMatch"][number]): string {
  const parts = [
    match.versionStartIncluding && `>= ${match.versionStartIncluding}`,
    match.versionStartExcluding && `> ${match.versionStartExcluding}`,
    match.versionEndExcluding && `< ${match.versionEndExcluding}`,
    match.versionEndIncluding && `<= ${match.versionEndIncluding}`,
  ].filter(Boolean);
  if (parts.length > 0) return parts.join(", ");
  const [version, update] = match.criteria.split(":").slice(5, 7);
  if (!version || version === "*" || version === "-") return "all versions";
  return update && update !== "*" && update !== "-" ? `${version} ${update}` : version;
}

/** NVD timestamps are UTC but carry no offset. */
const asUtc = (value: string) => new Date(/Z|[+-]\d{2}:\d{2}$/.test(value) ? value : `${value}Z`).toISOString();

export function parseNvdCve(input: unknown): SourceRecord | null {
  const parsed = NvdCveSchema.safeParse(input);
  if (!parsed.success || !CVE_ID_PATTERN.test(parsed.data.id) || parsed.data.vulnStatus === "Rejected") return null;
  const cve = parsed.data;
  return {
    cve_id: cve.id,
    description: cve.descriptions.find((d) => d.lang === "en")?.value.trim() ?? "",
    published_at: asUtc(cve.published),
    cvss: pickCvss(cve.metrics),
    cwes: [...new Set(cve.weaknesses.flatMap((w) => w.description.map((d) => d.value)))],
    affected: cve.configurations
      .flatMap((c) => c.nodes)
      .flatMap((n) => n.cpeMatch)
      .filter((m) => m.vulnerable)
      .map((m) => ({ cpe: m.criteria.split(":").slice(3, 5).join(":"), range: describeRange(m) })),
    references: cve.references,
    ...(cve.sourceIdentifier ? { source: cve.sourceIdentifier } : {}),
  };
}

const nvdHeaders = (): Record<string, string> => (process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {});
/** NVD allows 5 requests per 30 seconds without a key, and 50 with one. */
export const nvdPause = () => sleep(process.env.NVD_API_KEY ? 700 : 6_500);

export async function fetchNvdRecent(days: number, now = new Date()): Promise<SourceRecord[]> {
  const records: SourceRecord[] = [];
  const pageSize = 2_000;
  for (let startIndex = 0, total = 1; startIndex < total; startIndex += pageSize) {
    if (startIndex > 0) await nvdPause();
    const query = new URLSearchParams({
      pubStartDate: new Date(now.getTime() - days * DAY_MS).toISOString(),
      pubEndDate: now.toISOString(),
      resultsPerPage: String(pageSize),
      startIndex: String(startIndex),
    });
    const page = NvdPageSchema.parse(await fetchJson(`${NVD_URL}?${query}&noRejected`, nvdHeaders()));
    total = page.totalResults;
    for (const { cve } of page.vulnerabilities) {
      const record = parseNvdCve(cve);
      if (record) records.push(record);
    }
  }
  return records;
}

export async function fetchNvdCve(cveId: string): Promise<SourceRecord | null> {
  const page = NvdPageSchema.parse(await fetchJson(`${NVD_URL}?cveId=${cveId}`, nvdHeaders()));
  return parseNvdCve(page.vulnerabilities[0]?.cve);
}

// ------------------------------------------------- GitHub Advisory Database

const ScoreSchema = z.object({ score: z.number().nullable(), vector_string: z.string().nullable() }).nullish();
const GhsaSchema = z.object({
  cve_id: z.string().nullable(),
  html_url: z.string(),
  summary: z.string(),
  description: z.string().nullable(),
  published_at: z.string(),
  withdrawn_at: z.string().nullish(),
  cvss_severities: z.object({ cvss_v3: ScoreSchema, cvss_v4: ScoreSchema }).nullish(),
  cwes: z.array(z.object({ cwe_id: z.string() })).nullish(),
  references: z.array(z.string()).nullish(),
  repository_advisory_url: z.string().nullish(),
  vulnerabilities: z
    .array(
      z.object({
        package: z.object({ ecosystem: z.string(), name: z.string() }).nullable(),
        vulnerable_version_range: z.string().nullable(),
        first_patched_version: z.string().nullable(),
      }),
    )
    .nullish(),
});

/** Turns an API address into the page where the maintainers published the advisory. */
function repositoryAdvisory(apiUrl: string | null | undefined): string[] {
  const match = /^https:\/\/api\.github\.com\/repos\/([^/]+\/[^/]+)\/security-advisories\/(GHSA-[\w-]+)$/.exec(apiUrl ?? "");
  return match ? [`https://github.com/${match[1]}/security/advisories/${match[2]}`] : [];
}

export function parseGhsa(input: unknown): SourceRecord | null {
  const parsed = GhsaSchema.safeParse(input);
  if (!parsed.success) return null;
  const a = parsed.data;
  if (!a.cve_id || !CVE_ID_PATTERN.test(a.cve_id) || a.withdrawn_at) return null;
  // GitHub reports a missing score as 0, not null.
  const metric = [a.cvss_severities?.cvss_v3, a.cvss_severities?.cvss_v4].find((m) => m?.score && m.vector_string);
  return {
    cve_id: a.cve_id,
    title: a.summary,
    description: a.description?.trim() || a.summary,
    published_at: new Date(a.published_at).toISOString(),
    cvss: metric?.score && metric.vector_string
      ? {
          score: metric.score,
          vector: metric.vector_string,
          version: /^CVSS:(\d\.\d)/.exec(metric.vector_string)?.[1] ?? "3.1",
        }
      : null,
    cwes: (a.cwes ?? []).map((c) => c.cwe_id),
    affected: (a.vulnerabilities ?? []).flatMap((v) =>
      v.package
        ? [{
            pkg: `${v.package.ecosystem}/${v.package.name}`.toLowerCase(),
            range: v.vulnerable_version_range ?? "unknown range",
            ...(v.first_patched_version ? { fixed: v.first_patched_version } : {}),
          }]
        : [],
    ),
    references: [...repositoryAdvisory(a.repository_advisory_url), ...(a.references ?? [])].map((url) => ({ url, tags: [] })),
    ghsa_url: a.html_url,
  };
}

export const githubHeaders = (withToken = true): Record<string, string> => ({
  Accept: "application/vnd.github+json",
  "X-GitHub-Api-Version": "2022-11-28",
  ...(withToken && process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
});

export async function fetchGhsaRecent(days: number, now = new Date()): Promise<SourceRecord[]> {
  const since = new Date(now.getTime() - days * DAY_MS).toISOString().slice(0, 10);
  const records: SourceRecord[] = [];
  for (const severity of ["critical", "high"]) {
    const query = new URLSearchParams({ type: "reviewed", severity, published: `>=${since}`, per_page: "100" });
    let url: string | null = `${GHSA_URL}?${query}`;
    while (url) {
      const page: { data: unknown; next: string | null } = await fetchPage(url, githubHeaders());
      for (const item of z.array(z.unknown()).parse(page.data)) {
        const record = parseGhsa(item);
        if (record) records.push(record);
      }
      // The token must not follow a link to another site.
      url = page.next?.startsWith(`${GHSA_URL}?`) ? page.next : null;
    }
  }
  return records;
}
