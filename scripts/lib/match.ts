import { sentencesOf } from "@whatstopatch/shared/advice";
import type { Product } from "@whatstopatch/shared/schema";
import type { KevEntry, SourceRecord, VendorProduct } from "./feeds.ts";
import { isFromRepositoryOf } from "./vendor.ts";

/** A quick check that saves building thousands of patterns. */
const mentions = (text: string, alias: string) => text.toLowerCase().includes(alias.toLowerCase());
const escapeRegExp = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** "curl_cffi" is not curl. */
const START = "(?<![\\p{L}\\p{N}_])";
/** Also stops at a hyphen, because "django-helpdesk" is not Django. */
const END = "(?![\\p{L}\\p{N}_]|-\\p{L})";
/** "PostgreSQL driver" or "WordPress plugin" is somebody else's product. */
const NOT_AN_ADDON = "(?!\\s+(?:add-?on|backend|binding|client|cms|connector|driver|exporter|extension|integration|library|module|operator|plugin|sd-wan|sdk|theme|wrapper)s?\\b)";

/** Words that can follow a product's name without making it another product, unlike "HAProxy OpenManager". */
const SAME_PRODUCT =
  /^(?:Admin|Advanced|Appliance|Center|Community|Core|Data|Datacenter|Desktop|Edition|Engine|Enterprise|Evolved|Framework|Gateway|HTTP|Middleware|Open|Plus|Pro|Release|Security|Server|Servers|Software|Standard|Stream|Update|Version|Web|Weekly|Wireless)\b/;

const followsAsSibling = (rest: string) => /^\s+\p{Lu}\p{Ll}/u.test(rest) && !SAME_PRODUCT.test(rest.trimStart());

/** Matches a whole phrase, unless it follows "for": "a library for Node.js" is not Node.js. */
function namesProduct(text: string, alias: string): boolean {
  if (!mentions(text, alias)) return false;
  const pattern = new RegExp(`${START}(?<!\\bfor\\s)${escapeRegExp(alias)}${END}${NOT_AN_ADDON}`, "giu");
  return [...text.matchAll(pattern)].some((m) => !followsAsSibling(text.slice(m.index + m[0].length)));
}

/** Microsoft writes "Microsoft Office SharePoint", which is not Office. */
const withoutOfficePrefix = (text: string) => text.replace(/\bOffice (?=SharePoint\b)/gi, "");

/** Words that may come before a product's name in a vendor's product list: "Cisco Secure Firewall Threat Defense". */
const LEAD = /^(?:the|by|build|of|secure|firewall|project|inc|labs)$/i;

/**
 * True when an entry in the vendor's own product list is this product. The name
 * has to be in the product field, because "PostgreSQL: psqlODBC" is not PostgreSQL,
 * and it has to come first, because "Airflow Kubernetes provider" is not Kubernetes.
 */
export function listsProduct({ vendor, product }: VendorProduct, alias: string, ourVendor: string): boolean {
  if (alias.startsWith("own:")) return false;
  // Some names only exist as a vendor: "Go standard library: crypto/tls".
  if (alias.toLowerCase() !== ourVendor.toLowerCase() && namesProduct(vendor, alias)) return true;
  return startsWithProduct(vendor, product, alias, ourVendor, true);
}

function startsWithProduct(vendor: string, product: string, alias: string, ourVendor: string, noSiblings: boolean): boolean {
  const text = `${vendor} ${product}`.trim();
  if (!mentions(text, alias)) return false;
  const pattern = new RegExp(`${START}${escapeRegExp(alias)}${END}${NOT_AN_ADDON}`, "giu");
  const known = new Set(`${vendor} ${ourVendor}`.toLowerCase().split(/\s+/));
  return [...text.matchAll(pattern)].some((m) => {
    const end = m.index + m[0].length;
    if (end <= vendor.length) return false;
    const lead = text.slice(vendor.length, m.index).trim().split(/\s+/).filter(Boolean);
    // "Jenkins: Jenkins JUnit Plugin" is not Jenkins itself.
    const another = noSiblings && (followsAsSibling(text.slice(end)) || /\bplug-?ins?\b/i.test(text.slice(end)));
    return lead.every((word) => known.has(word.toLowerCase()) || LEAD.test(word)) && !another;
  });
}

/**
 * CISA names a part of a product after the product itself: "BIG-IP Configuration
 * Utility", "Jenkins User Interface (UI)". Or it names only the part, as in
 * "Microsoft: Win32k", and its description starts with "Microsoft Windows Win32k".
 * For "Fortinet: Multiple Products", the description lists the products.
 */
function cisaNames(kev: KevEntry, alias: string, { vendor, name }: Product): boolean {
  const cisaVendor = firstWord(kev.vendorProject);
  const sameVendor = cisaVendor === firstWord(vendor) || cisaVendor === firstWord(name);
  const own = alias.startsWith("own:");
  // CISA uses short names too: "Microsoft", "Windows".
  if (own && !sameVendor) return false;
  const plain = alias.replace(/^own:/, "");
  // Apple's entries list several systems: "iOS, iPadOS, and macOS".
  const parts = cisaVendor === "apple" ? kev.product.split(/,\s*(?:and\s+)?|\s+and\s+/) : [kev.product];
  if (parts.some((part) => startsWithProduct(kev.vendorProject, part, plain, vendor, false))) return true;
  if (!own && namesProduct(`${kev.vendorProject} ${kev.product}`, plain)) return true;
  if (!sameVendor) return false;
  const vague = VAGUE.test(kev.product) || firstWord(kev.product) === kev.product.toLowerCase() && firstWord(kev.product) === cisaVendor;
  const description = withoutOfficePrefix(kev.shortDescription);
  return vague ? namesProduct(description, plain) : startsWithProduct("", description, plain, vendor, false);
}

/** The part before the product's name, such as "A flaw was found in the". A full statement is about something else. */
const OPENING =
  "(?:(?:(?!\\bv?\\d+\\.\\d|[.!?]\\s|\\bis an?\\b|\\b(?:allows?|based|built|can|could|did|do|does|fails?|written)\\b).){0,120}" +
  "\\b(?:in|of|affecting|within|when)\\s+)?(?:(?:a|an|the)\\s+)?";

/**
 * True when a description is about the product, not merely mentions it. The name
 * has to come first ("HAProxy 3.5.0 before ..."), or follow a generic opening
 * ("A vulnerability in the web UI of Cisco IOS XE ..."). An opening with a
 * version number in it already belongs to another product, and "a flaw in Django
 * key generation in Acme Clock" is about Acme Clock.
 */
function isAbout(description: string, alias: string, vendor: string): boolean {
  const text = description.replace(/\s+/g, " ");
  const at = text.toLowerCase().indexOf(alias.toLowerCase());
  if (at < 0 || /\bfor\b/i.test(text.slice(0, at))) return false;
  const vendorName = `(?:${escapeRegExp(vendor)}(?:\\s+[\\w.()-]+){0,3}\\s+)?`;
  const match = new RegExp(`^${OPENING}${vendorName}${START}${escapeRegExp(alias)}${END}${NOT_AN_ADDON}`, "iu").exec(text);
  if (!match) return false;
  const rest = text.slice(match[0].length);
  const untilStatement = rest.split(/\bv?\d+\.\d|[.!?,]\s|\b(?:allow|are|before|can|contain|could|did|do|does|during|ha[sd]|is|let|through|version|was|were|when|where|which)/)[0] ?? "";
  return !followsAsSibling(rest) && !/\b(?:in|of) (?:the )?\p{Lu}\p{L}/u.test(untilStatement);
}

/**
 * A vendor writing about its own products needs no careful opening: one mention
 * at the start is enough. The vendor's product list settles the rest (see named).
 */
function vendorNames(description: string, alias: string): boolean {
  if (alias === "own:*") return true;
  const name = alias.replace(/^own:/, "");
  if (!mentions(description, name)) return false;
  const start = sentencesOf(withoutOfficePrefix(description)).slice(0, 2).join(" ");
  return new RegExp(`${START}${escapeRegExp(name)}${END}`, "iu").test(start);
}

function matchesCpe(alias: string, cpe: string): boolean {
  return alias.endsWith("*") ? cpe.startsWith(alias.slice(0, -1)) : cpe === alias;
}

const firstWord = (value: string) => value.toLowerCase().split(/\s+/)[0];
const VAGUE = /\bmultiple\b/i;

/**
 * The products a model may choose from when nothing matched. That only makes sense
 * for a CISA entry as vague as "Fortinet: Multiple Products", and the choice is
 * limited to that vendor. "Fortinet: FortiWeb", or product data from NVD or the
 * vendor, already says that it is not one of ours.
 */
export function sameVendorProducts(catalog: readonly Product[], record: SourceRecord | null, kev: KevEntry | null): string[] {
  if (!kev || !VAGUE.test(kev.product)) return [];
  if (record && record.affected.length + (record.named ?? []).length > 0) return [];
  const vendor = firstWord(kev.vendorProject);
  return catalog.filter((p) => firstWord(p.vendor) === vendor || firstWord(p.name) === vendor).map((p) => p.slug);
}

/**
 * Which catalog products a CVE affects. Structured data and the maintainers' own
 * repository beat text, and the products a vendor names in its own CVE record beat
 * a guess from the description.
 */
export function matchProducts(catalog: readonly Product[], record: SourceRecord | null, kev: KevEntry | null): string[] {
  const affected = record?.affected ?? [];
  const named = record?.named ?? [];
  const cpes = [...new Set(affected.flatMap((a) => (a.cpe ? [a.cpe.toLowerCase()] : [])))];
  const packages = new Set(affected.flatMap((a) => (a.pkg ? [a.pkg] : [])));
  const description = affected.length === 0 && named.length === 0 && !kev ? (record?.description ?? "") : "";

  return catalog
    .filter((product) => {
      if (!kev && product.kev_only) return false;
      if (record && isFromRepositoryOf(record, product)) return true;
      const byVendor = record?.source !== undefined && product.cna.includes(record.source);
      return product.aliases.some((alias) => {
        if (alias.startsWith("cpe:")) return cpes.some((cpe) => matchesCpe(alias.slice(4), cpe));
        if (alias.startsWith("pkg:")) return packages.has(alias.slice(4).toLowerCase());
        if (byVendor && description && vendorNames(description, alias)) return true;
        if (kev && cisaNames(kev, alias, product)) return true;
        if (alias.startsWith("own:")) return false;
        return (
          named.some((entry) => listsProduct(entry, alias, product.vendor)) ||
          isAbout(description, alias, product.vendor)
        );
      });
    })
    .map((product) => product.slug);
}
