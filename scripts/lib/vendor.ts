import type { Nodes, Root } from "mdast";
import { fromMarkdown } from "mdast-util-from-markdown";
import { z } from "zod";
import { sentencesOf } from "@whatstopatch/shared/advice";
import type { Product, VendorNotice } from "@whatstopatch/shared/schema";
import { githubHeaders, type SourceRecord, type VendorProduct } from "./feeds.ts";
import { fetchJson } from "./http.ts";

/**
 * Everything we say about affected versions, fixes and workarounds comes from
 * here, copied word for word from one of two official APIs:
 *   - the advisory that the maintainers published in their own GitHub repository
 *   - the CVE record, when the vendor itself wrote it
 * If neither exists there is no notice, and the site only links to the vendor.
 */

const CVE_RECORD_URL = "https://cveawg.mitre.org/api/cve";
const GITHUB_CNA = "security-advisories@github.com";

const MAX_LINES = 30;
const MAX_LINE = 480;
const MAX_QUOTE = 3_900;

const TextSchema = z.array(z.object({ lang: z.string(), value: z.string() })).default([]);
const VersionSchema = z.object({
  version: z.string(),
  status: z.string(),
  versionType: z.string().optional(),
  lessThan: z.string().optional(),
  lessThanOrEqual: z.string().optional(),
  changes: z.array(z.object({ at: z.string(), status: z.string() })).optional(),
});
const CveRecordSchema = z.object({
  containers: z.object({
    cna: z.object({
      affected: z
        .array(
          z.object({
            vendor: z.string().optional(),
            product: z.string().optional(),
            packageName: z.string().optional(),
            platforms: z.array(z.string()).optional(),
            defaultStatus: z.string().optional(),
            versions: z.array(VersionSchema).default([]),
          }),
        )
        .default([]),
      solutions: TextSchema,
      workarounds: TextSchema,
    }),
  }),
});
export type CveRecord = z.infer<typeof CveRecordSchema>["containers"]["cna"];

/** Null for a record in a shape we do not know. An API that is down fails instead, so the next sync tries again. */
export async function fetchCveRecord(cveId: string): Promise<CveRecord | null> {
  const parsed = CveRecordSchema.safeParse(await fetchJson(`${CVE_RECORD_URL}/${cveId}`));
  return parsed.success ? parsed.data.containers.cna : null;
}

const NOTHING = /^\s*(?:no|none|n\/?a|not applicable)?[.\s]*$/i;
const EMPTY = /^(?:n\/a|unknown|unspecified|-)$/i;
const given = (value: string | undefined) => (value && !EMPTY.test(value) ? value : "");

/** The products in the record, to match against the catalog. */
export const productsNamedIn = (record: CveRecord): VendorProduct[] =>
  record.affected.flatMap((a) => (given(a.product) ? [{ vendor: given(a.vendor), product: given(a.product) }] : []));

/** Tidies line breaks only. The words stay as the vendor wrote them. */
function verbatim(text: string, max = MAX_QUOTE): string {
  const lines = text.replace(/\r\n?/g, "\n").split("\n").map((line) => line.replace(/^\t+/, "").trimEnd());
  const clean = lines.join("\n").replace(/\n{3,}/g, "\n\n").trim();
  if (clean.length <= max) return clean;
  const cut = clean.slice(0, max);
  return `${cut.slice(0, Math.max(cut.lastIndexOf("\n"), cut.lastIndexOf(" "))).trimEnd()} […]`;
}

/** Writes a version range the way cve.org shows it: "7.4.0 through 7.4.2", "17 before 17.3". */
function describeVersions({ version, status, versionType, changes = [], ...end }: z.infer<typeof VersionSchema>): string {
  const from = /^(?:0(?:\.0)*|\*)$/.test(version) ? "" : given(version);
  const open = (value: string | undefined) => (value !== undefined && EMPTY.test(value) ? "*" : value);
  const lessThan = open(end.lessThan);
  const lessThanOrEqual = open(end.lessThanOrEqual);
  // Hotfixes inside a range: "11.1.0 before 11.1.5 (unaffected from 11.1.4-h1)".
  const others = changes
    .filter((c) => (status === "affected" ? c.status !== status && c.at !== lessThan : changes.some((other) => other.status === "affected")))
    .map((c) => `${c.status} from ${c.at}`);
  // Spring gives its open-source and its commercial releases different versions with the same fix.
  if (/^(?:oss|commercial|enterprise)$/i.test(versionType ?? "")) others.push(versionType ?? "");
  const note = others.length > 0 ? ` (${others.join(", ")})` : "";
  if (lessThan === "*" || lessThanOrEqual === "*") return (from ? `${from} and later, no end version given` : "all versions") + note;
  // "before 3.19.*" is how a record says "all of 3.19".
  if (lessThan?.endsWith(".*")) return `${from} through ${lessThan}`.trim() + note;
  if (lessThan) return `${from} before ${lessThan}`.trim() + note;
  if (lessThanOrEqual && lessThanOrEqual !== version) return `${from} through ${lessThanOrEqual}`.trim() + note;
  return from && from + note;
}

/** Joins as many parts as fit in a line and says how many are left. */
function joinWithin(parts: string[], max: number): string {
  let line = "";
  for (const [i, part] of parts.entries()) {
    const next = line ? `${line}; ${part}` : part;
    if (next.length > max) {
      const left = parts.length - Math.max(i, 1);
      return (line || verbatim(part, max)) + (left > 0 ? `; and ${left} more` : "");
    }
    line = next;
  }
  return line;
}

const withinMaxLines = (lines: string[]): string[] =>
  lines.length > MAX_LINES ? [...lines.slice(0, MAX_LINES), `and ${lines.length - MAX_LINES} more`] : lines;

/** The page that shows a CVE record. */
const cvePage = (cveId: string) => `https://www.cve.org/CVERecord?id=${cveId}`;

type AffectedProduct = CveRecord["affected"][number];

/** Everything a vendor says about the versions of one product, or "" if there is nothing to show. */
function affectedVersions({ versions, defaultStatus }: AffectedProduct, max: number): string {
  // The Linux kernel lists commits next to versions. Only the versions mean something to a reader.
  const withStatus = (status: string) =>
    [...new Set(versions.filter((v) => v.status === status && v.versionType !== "git").map(describeVersions).filter(Boolean))];
  const affected = withStatus("affected");
  const unaffected = withStatus("unaffected");
  const andUnaffected = (safe: string[]) => {
    const start = affected.length > 0 ? `${joinWithin(affected, max / 2)}; ` : "";
    return `${start}unaffected versions ${joinWithin(safe, max - start.length - 20)}`;
  };
  if (defaultStatus !== "affected") {
    // ">= 8.0.0" has no end, so the safe versions after it matter. Palo Alto also has safe ranges
    // with affected versions in them: "10.2.0 before 10.2.8 (affected from 10.2.8)".
    const open = affected.some((v) => /^>|and later/.test(v));
    const safe = open ? unaffected : unaffected.filter((v) => /\(.*\baffected from/.test(v));
    return safe.length > 0 ? andUnaffected(safe) : joinWithin(affected, max);
  }
  // Citrix lists "before 14.1-73.64" here, and does not mean that 14.1-73.64 is affected too.
  if (unaffected.length === 0) return affected.length > 0 ? joinWithin(affected, max) : "all versions";
  // Ivanti lists only the first safe version here, and does not mean that later ones are affected.
  if (!versions.some((v) => v.status === "unaffected" && v.versionType !== "git" && (v.lessThan || v.lessThanOrEqual))) {
    return andUnaffected(unaffected);
  }
  // Here the vendor means every version that it does not list as unaffected.
  const start = affected.length > 0 ? `${joinWithin(affected, max / 2)}; and all other versions` : "all versions";
  return `${start}, except: ${joinWithin(unaffected, max - start.length - 10)}`;
}

const RELEASE = "(?:[\\w.-]+ ){0,5}(?:patch|fix|update|hotfix|upgrade|mitigation|workaround|version|release)(?:e?s)?\\b";
const FIX = `(?:(?:upgrad|updat|migrat)(?:e|ed|ing)\\b(?!-)|(?:apply|install)(?:ing)? ${RELEASE})`;
/**
 * Tells users to install a fix. Not "curl issues HTTP requests rather than upgrading
 * to HTTPS" or "network policies that should apply to connections".
 */
const TELLS_USERS = new RegExp(
  [
    `\\b(?:recommend(?:s|ed)?|advise[sd]?|encourage[sd]?|urge[sd]?|please)\\b.{0,160}?(?<!-)\\b${FIX}`,
    `\\b(?:should|must|need to) (?:\\w+ )?(?:be )?${FIX}`,
    "^(?:upgrade|update|migrate) (?:to|your|all|any|the)\\b",
    `^(?:upgrade|update|migrate) .{1,80}? to (?:\\S+ ){0,3}?(?:[\\w@/-]*\\W?\\d|${RELEASE})`,
    `^(?:apply|install) ${RELEASE}`,
  ].join("|"),
  "i",
);
/** OpenSSL ends its descriptions with credits and a part "for internal use". Cassandra adds a second description after "--". */
const INTERNAL = /\n+(?:This issue was reported on|--(?: cut \(|\n))[\s\S]*$/;
/** A sentence that starts like this leans on the one before it. */
const LEANS_BACK = /^(?:however|consequently|therefore|thus|hence|as a result|additionally|also|then|otherwise|instead)\b/i;
/**
 * Many vendors put the fix in the description: "Users are recommended to upgrade
 * to ...". It is quoted from there to the end, because the next lines often name
 * the fixed version for each branch. A single line break does not end a sentence,
 * unless "Users ..." follows it. The first sentence says what is broken.
 */
function fixNamedIn(description: string): string {
  const text = description.replace(/\r/g, "").replace(INTERNAL, "");
  const joined = text.replace(/(?<!\n)\n(?!\n|Users )/g, " ").replace(/(?<=[a-z.])(?=Users (?:are|of|should) )/g, "\n").replace(/[ \t]+/g, " ");
  const advice = sentencesOf(joined).find((s, i) => i > 0 && TELLS_USERS.test(s));
  if (!advice || LEANS_BACK.test(advice) || !/^[\p{Lu}\p{N}"'“*]/u.test(advice)) return "";
  const start = text.search(new RegExp(advice.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\s+/g, "\\s+"), "u"));
  if (start < 0) return advice;
  // "Choose one of the following options:\n1. Upgrade to ...\n2. Apply ..."
  const item = /(?<=\n)(?:[^\n]{1,80}:[ \t]*\n+)?[ \t]*(?:\d+\.|[*-])[ \t]+$/.exec(text.slice(0, start));
  return text.slice(item?.index ?? start);
}

/** "Apache Commons Lang (org.apache.commons:commons-lang3)", "PAN-OS (Prisma Access)": one product can have several entries. */
function labelOf({ packageName, platforms = [] }: AffectedProduct, name: string): string {
  const parts = [given(packageName), ...platforms.map(given)].filter((part) => part && part.toLowerCase() !== name.toLowerCase());
  return parts.length > 0 ? `${name} (${verbatim(parts.join(", "), 160)})` : name;
}

export function noticeFromCveRecord(
  record: CveRecord, description: string, source: string, url: string, isTracked: (entry: VendorProduct) => boolean,
): VendorNotice | null {
  const lines = record.affected.flatMap((entry) => {
    const name = given(entry.product) || given(entry.packageName);
    const label = labelOf(entry, name);
    const versions = name && affectedVersions(entry, MAX_LINE - label.length - 20);
    return versions ? [{ tracked: isTracked({ vendor: given(entry.vendor), product: name }), text: `${label}: ${versions}` }] : [];
  });
  const sorted = [...lines.filter((l) => l.tracked), ...lines.filter((l) => !l.tracked)].map((l) => l.text);
  const affected = withinMaxLines(sorted);

  const english = (texts: CveRecord["solutions"]) =>
    texts.filter((t) => t.lang.startsWith("en") && !NOTHING.test(t.value)).map((t) => t.value);
  const solutions = english(record.solutions);
  const inDescription = solutions.length === 0 ? fixNamedIn(description) : "";
  if (inDescription) solutions.push(inDescription);
  const quotes: VendorNotice["quotes"] = [
    ...(solutions.length > 0 ? [{ kind: "solution" as const, text: verbatim(solutions.join("\n")) }] : []),
    ...english(record.workarounds).map((text) => ({ kind: "workaround" as const, text: verbatim(text) })),
  ];
  return affected.length + quotes.length > 0 ? { source, url, affected, quotes } : null;
}

const RepositoryAdvisorySchema = z.object({
  html_url: z.url({ protocol: /^https$/ }),
  cve_id: z.string().nullish(),
  description: z.string().nullable(),
  withdrawn_at: z.string().nullish(),
  vulnerabilities: z
    .array(
      z.object({
        package: z.object({ name: z.string().nullish() }).nullish(),
        vulnerable_version_range: z.string().nullish(),
        patched_versions: z.string().nullish(),
      }),
    )
    .nullish(),
});

/** Headings that never belong to the section before them, whatever their level. */
const NEW_TOPIC = /^(?:credits?|references?|resources?|acknowledge?ments?|details?|impact|timeline|for more information|contact)\b/i;

/**
 * Headings that maintainers use for their users. The whole heading has to match,
 * because many advisories include the reporter's text, with sections such as
 * "Suggested fix" or "Fix status" that are about the code.
 */
const SECTIONS = [
  { kind: "solution", heading: /^(?:patches|(?:patched|fixed) versions?|solutions?(?: and mitigations?)?|resolution|remediation steps|how do i fix the issue\?)$/i },
  { kind: "workaround", heading: /^(?:(?:temporary )?(?:work-?arounds?|mitigations?)|work-?arounds? and mitigations?|mitigations? and work-?arounds?)$/i },
  { kind: "notice", heading: /^(?:expire|rotate|revoke|reset|change)\b.{0,60}\b(?:secrets?|credentials?|passwords?|keys|tokens|sessions)$/i },
] as const;
/** A solution names a release, and not only the one of Go. Otherwise it describes the change in the code. */
const NAMES_RELEASE = /\d+\.\d+|\bupgraded?\b|\bupdate (?:to|your|each|all|both|the)\b|\binstall(?:ing)?\b/i;
const ABOUT_CODE = /^(?:the )?(?:upstream )?(?:patch|fix)\b|^patched versions|\bcode fix\b|\bstd::/i;
/** The questions in GitHub's empty form, such as "_Has the problem been patched?_". */
const FORM_QUESTION = /^_[^_]*\?_\s*$/gm;

/** A line of dashes between this section and the next one. */
const LAST_DIVIDER = /(?:(?:^|\n+)[ \t]*(?:-{3,}|={3,}|\*{3,}|_{3,}))+$/;

/** .NET splits the steps of one section over headings of the same level. */
const SAME_SECTION = /^(?:required|recommended|optional)$/i;
const MAX_HEADING = 300;

interface Range { from: number; to: number }
interface Heading extends Range { title: string; level: number }
type Kind = (typeof SECTIONS)[number]["kind"];

const rangeOf = (node: Nodes): Range => ({ from: node.position?.start.offset ?? 0, to: node.position?.end.offset ?? 0 });

/** Every node, in the order of the text. Not recursive, because lists can be nested very deeply. */
function* nodesIn(root: Root): Generator<Nodes> {
  const open: Nodes[] = [root];
  for (let node = open.pop(); node; node = open.pop()) {
    yield node;
    if (!("children" in node)) continue;
    for (let i = node.children.length - 1; i >= 0; i--) open.push(node.children[i]!);
  }
}

/** HTML comments, which GitHub hides. Nextcloud's form has some. One that is never closed hides everything after it. */
function commentsIn(markdown: string, root: Root): Range[] {
  const comments: Range[] = [];
  for (const node of nodesIn(root)) {
    if (node.type !== "html") continue;
    const { from, to } = rangeOf(node);
    for (const m of markdown.slice(from, to).matchAll(/<!--[\s\S]*?(?:-->|$)/g)) comments.push({ from: from + m.index, to: from + m.index + m[0].length });
  }
  return comments;
}

/** "## Patches", or "**Patches**" on a line of its own. */
const HEADING_LINE = /^(?:(#{2,6})[ \t]+(.{1,300})|\*\*(.{1,300}?)\*\*:?[ \t]*)$/gm;
const UNDERLINED = /^(?![ \t>]|[-*+][ \t]|\d+[.)][ \t])(.{1,300})\n(={3,}|-{3,})[ \t]*$/gm;
/** Code that somebody forgot to close, so everything after it became code. */
const UNCLOSED_CODE = /^(?:`{3}|~{3})(?![\s\S]*\n[ \t]*(?:`{3,}|~{3,})[ \t]*$)/;
const RAW_HTML = /^\s*<(?:pre|script|style|textarea)\b/i;

const plainTitle = (title: string) => title.replace(/<[^>]+>|\*\*|^#+/g, "").replace(/[\s#:]+$/, "").trim();

/**
 * "Upgrade to 1.2.0." with "---" below it is a heading in Markdown, but the vendor meant a
 * divider. A real heading is underlined over its whole length, or has a title we know.
 */
function isUnderlinedTitle(text: string, line: string): boolean {
  const title = plainTitle(text);
  if (NEW_TOPIC.test(title) || SECTIONS.some((s) => s.heading.test(title))) return true;
  return !/[.!?]$/.test(title) && line.length > text.length * 0.75;
}

/**
 * The parser says what is code or hidden. Outside of that, every line that looks like a
 * heading is one, also where Markdown sees text: right after a list, a quote or "</details>".
 */
function headingsOf(markdown: string, root: Root, hidden: Range[]): Heading[] {
  const topLevel = new Set<Nodes>(root.children);
  const headings = new Map<number, Heading>();
  const notText = [...hidden];
  for (const node of nodesIn(root)) {
    const range = rangeOf(node);
    const source = markdown.slice(range.from, range.to);
    if (node.type === "heading" && topLevel.has(node) && source.startsWith("#")) {
      headings.set(range.from, { ...range, title: plainTitle(source.slice(0, MAX_HEADING)), level: node.depth });
    } else if (node.type === "inlineCode" || (node.type === "html" && RAW_HTML.test(source))
      || (node.type === "code" && !(topLevel.has(node) && UNCLOSED_CODE.test(source)))) {
      notText.push(range);
    }
  }
  const add = (m: RegExpExecArray, title: string, level: number) => {
    const heading = { from: m.index, to: m.index + m[0].length, title: plainTitle(title), level };
    if (!headings.has(heading.from) && !notText.some((r) => r.from <= heading.from && heading.from < r.to)) headings.set(heading.from, heading);
  };
  for (const m of markdown.matchAll(UNDERLINED)) {
    if (isUnderlinedTitle(m[1] ?? "", m[2] ?? "")) add(m, m[1] ?? "", m[2]?.startsWith("=") ? 1 : 2);
  }
  for (const m of markdown.matchAll(HEADING_LINE)) add(m, m[2] ?? m[3] ?? "", m[1]?.length ?? 6);
  return [...headings.values()].sort((a, b) => a.from - b.from);
}

/** The sections for users, each up to the next heading of the same or a higher level. */
export function sectionsForUsers(description: string): VendorNotice["quotes"] {
  const markdown = description.replace(/\r\n?/g, "\n");
  // Emphasis does not matter here, and thousands of "*" would keep the parser busy for minutes.
  const root = fromMarkdown(markdown, { extensions: [{ disable: { null: ["attention"] } }] });
  const hidden = commentsIn(markdown, root);
  const shownIn = ({ from, to }: Range): string => {
    let text = "";
    let at = from;
    for (const comment of hidden) {
      if (comment.from < at || comment.to > to) continue;
      text += markdown.slice(at, comment.from);
      at = comment.to;
    }
    return text + markdown.slice(at, to);
  };

  const found: (Heading & { kind: Kind })[] = [];
  let open: (Heading & { kind: Kind }) | null = null;
  for (const heading of headingsOf(markdown, root, hidden)) {
    const { title } = heading;
    const kind = SECTIONS.find((s) => s.heading.test(title))?.kind;
    // A workaround below "Patches" is a section of its own, also as a smaller heading.
    const isOther = kind !== undefined && open?.kind === "solution" && kind !== "solution";
    if (open && !SAME_SECTION.test(title) && (heading.level <= open.level || isOther || NEW_TOPIC.test(title))) {
      open.to = heading.from;
      open = null;
    }
    if (!kind || open) continue;
    const section: Heading & { kind: Kind } = { kind, title, level: heading.level, from: heading.to, to: markdown.length };
    found.push(section);
    open = section;
  }
  return SECTIONS.flatMap(({ kind }) => found.filter((s) => s.kind === kind)).flatMap(({ kind, title, ...range }) => {
    const text = verbatim(shownIn(range).replace(FORM_QUESTION, "")).replace(LAST_DIVIDER, "");
    if (NOTHING.test(text) || (kind === "solution" && !NAMES_RELEASE.test(text.replace(/\bGo \d+\.\d+/g, ""))) || (kind === "workaround" && ABOUT_CODE.test(text))) return [];
    return [{ kind, title, text }];
  });
}

export function noticeFromRepositoryAdvisory(input: unknown, cveId: string, source: string): VendorNotice | null {
  const advisory = RepositoryAdvisorySchema.parse(input);
  if (advisory.withdrawn_at || (advisory.cve_id && advisory.cve_id !== cveId)) return null;
  const packages = (advisory.vulnerabilities ?? []).map((v) => ({
    name: v.package?.name ?? "", range: v.vulnerable_version_range?.trim() ?? "", patched: v.patched_versions?.trim() ?? "",
  }));
  // "Patched versions" is the name of this field in GitHub's form.
  const affected = packages
    .filter((p) => p.range)
    .map((p) => verbatim(`${p.name} ${p.range}${p.patched ? ` (patched versions: ${p.patched})` : ""}`, MAX_LINE));

  const quotes = sectionsForUsers(advisory.description ?? "");
  const lines = withinMaxLines([...new Set(affected)]);
  return lines.length + quotes.length > 0 ? { source, url: advisory.html_url, affected: lines, quotes } : null;
}

const ADVISORY_PAGE = /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/security\/advisories\/(GHSA-[\w-]+)/i;

/** An advisory that the maintainers of one of these products published in their own repository. */
export function maintainerAdvisory(record: SourceRecord, products: Product[]): { product: Product; repo: string; id: string } | null {
  for (const { url } of record.references) {
    const [, repo = "", id = ""] = ADVISORY_PAGE.exec(url) ?? [];
    const product = products.find((p) => p.repos.some((r) => r.toLowerCase() === repo.toLowerCase()));
    if (product && repo) return { product, repo, id };
  }
  return null;
}

/**
 * True when the maintainers reported this CVE in the product's own repository. A project that
 * builds on the product links to its own advisory too, and a repository that only holds
 * advisories, such as nextcloud/security-advisories, covers more than one product.
 */
export function isFromRepositoryOf(record: SourceRecord, product: Product): boolean {
  if (record.source !== GITHUB_CNA || product.repos.length === 0) return false;
  const repos = record.references.flatMap(({ url }) => ADVISORY_PAGE.exec(url)?.[1]?.toLowerCase() ?? []);
  const own = product.repos.map((r) => r.toLowerCase()).filter((r) => !r.endsWith("/security-advisories"));
  return repos.length > 0 && repos.every((r) => own.includes(r));
}

/** True when the CVE description is the vendor's own text. GitHub writes records for maintainers, from their advisories. */
export const isWrittenByVendor = (record: SourceRecord, products: Product[]): boolean =>
  products.some((p) => record.source !== undefined && p.cna.includes(record.source)) ||
  (record.source === GITHUB_CNA && maintainerAdvisory(record, products) !== null);

async function fetchMaintainerNotice(record: SourceRecord, products: Product[]): Promise<VendorNotice | null> {
  const found = maintainerAdvisory(record, products);
  if (!found) return null;
  const url = `https://api.github.com/repos/${found.repo}/security-advisories/${found.id}`;
  // The token of a workflow may not be accepted for other repositories. The advisories are public either way.
  const data = await fetchJson(url, githubHeaders(), 2).catch(() => fetchJson(url, githubHeaders(false), 2));
  return noticeFromRepositoryAdvisory(data, record.cve_id, `${found.product.name} maintainers`);
}

/** The maintainers' own advisory if there is one, or else what the vendor wrote in the CVE record. */
export async function vendorNotices(
  record: SourceRecord, cveRecord: CveRecord | null, products: Product[], isTracked: (entry: VendorProduct) => boolean,
): Promise<VendorNotice[]> {
  const fromMaintainers = await fetchMaintainerNotice(record, products).catch((error: unknown) => {
    console.warn(`No maintainer advisory for ${record.cve_id}: ${error instanceof Error ? error.message : String(error)}`);
    return null;
  });
  if (fromMaintainers) return [fromMaintainers];
  const author = products.find((p) => record.source !== undefined && p.cna.includes(record.source));
  if (!author || !cveRecord) return [];
  // Kernel descriptions are commit messages. They tell developers about the code, not users what to do.
  const description = author.slug === "linux-kernel" ? "" : record.description;
  const notice = noticeFromCveRecord(cveRecord, description, author.vendor, cvePage(record.cve_id), isTracked);
  return notice ? [notice] : [];
}
