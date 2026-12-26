import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { ProcessedState, Vulnerability } from "@whatstopatch/shared/schema";
import { CatalogSchema, toFeedItem, VulnerabilitySchema } from "@whatstopatch/shared/schema";
import { SAMPLE_ITEM } from "@whatstopatch/shared/webhook-format";
import { askVendors, lookbackDays, mergeRecords } from "../ingest.ts";
import { pickAdvisories } from "../lib/advisories.ts";
import { dispatchAlerts } from "../lib/dispatch.ts";
import { impactSentence, shorten, summarySentence, unwrap } from "@whatstopatch/shared/highlight";
import { highlightPhrase, withoutLinks } from "../lib/text.ts";
import {
  epssBatches, fetchGhsaRecent, parseGhsa, parseNvdCve, type KevEntry, type SourceRecord, type VendorProduct,
} from "../lib/feeds.ts";
import { matchProducts } from "../lib/match.ts";
import {
  advanceAlerts, collectCandidates, kevByProduct, selectHighSignal, withFreshEpss, withoutOldEntries,
} from "../lib/select.ts";
import { contentHash } from "../lib/state.ts";
import {
  isWrittenByVendor, noticeFromCveRecord, noticeFromRepositoryAdvisory, productsNamedIn, sectionsForUsers, vendorNotices, type CveRecord,
} from "../lib/vendor.ts";

const read = (file: string) => JSON.parse(readFileSync(new URL(`../../data/${file}`, import.meta.url), "utf8")) as unknown;
const catalog = CatalogSchema.parse(read("catalog/products.json"));

const kevEntry = (over: Partial<KevEntry> = {}): KevEntry => ({
  cveID: "CVE-2026-1000", vendorProject: "Fortinet", product: "FortiOS", vulnerabilityName: "Fortinet FortiOS Bug",
  dateAdded: "2026-12-01", shortDescription: "Fortinet FortiOS contains a bug.", requiredAction: "Patch.",
  dueDate: "2026-12-08", knownRansomwareCampaignUse: "Unknown", notes: "", cwes: [], ...over,
});
const source = (over: Partial<SourceRecord> = {}): SourceRecord => ({
  cve_id: "CVE-2026-1000", description: "", published_at: "2026-12-01T00:00:00.000Z", cvss: null, cwes: [],
  affected: [], references: [], ...over,
});
const about = (description: string) => matchProducts(catalog, source({ description }), null);

test("the catalog has at least 55 products across both niches", () => {
  assert.ok(catalog.length >= 55);
  assert.deepEqual([...new Set(catalog.map((p) => p.niche))].sort(), ["cloud-stack", "perimeter"]);
});

test("descriptions only match the product they are about", () => {
  assert.deepEqual(about("HAProxy 3.5.0 before 3.5.2 contains a heap-based buffer overflow"), ["haproxy"]);
  assert.deepEqual(about("In the Linux kernel, the following vulnerability has been resolved: smb"), ["linux-kernel"]);
  assert.deepEqual(about("A vulnerability in the web UI feature of Cisco IOS XE Software could allow"), ["cisco-ios-xe"]);
  assert.deepEqual(
    about("A vulnerability in the VPN web server of Cisco Secure Firewall Adaptive Security Appliance (ASA) Software"),
    ["cisco-asa-ftd"],
  );
  assert.deepEqual(about("Improper neutralization of quoting syntax in PostgreSQL libpq functions"), ["postgresql"]);

  assert.deepEqual(about("HeadlessX before 2.2.0 contains a flaw where Docker Compose exposes PostgreSQL"), []);
  assert.deepEqual(about("The GiveWP plugin for WordPress is vulnerable to takeover through WordPress core"), []);
  assert.deepEqual(about("A flaw in the PostgreSQL driver of SomeApp allows injection"), []);
  assert.deepEqual(about("atari800 7.0.0 before 7.3.0, when built with libcurl, has a heap overflow"), []);
  assert.deepEqual(about("django-helpdesk is a Django application for managing tickets"), []);
  assert.deepEqual(about("Opera Browser before 140 allowed a remote attacker"), []);
});

test("add-ons, namesakes and passing mentions do not match", () => {
  for (const text of [
    "tj-actions changed-files through 45.0.7 allows remote attackers to discover secrets",
    "curl_cffi is a Python binding for curl. It follows redirects to internal addresses",
    "HAProxy OpenManager before 2.0 contains an authentication bypass",
    "A flaw was found in the Keycloak Operator for Kubernetes",
    "PostgreSQL Anonymizer contains a flaw that lets a user gain superuser privileges",
    "A flaw in Django key generation in Acme Clock 1.2.0 allows forged sessions",
    "Kong Mesh before 2.9 exposes tokens",
  ]) assert.deepEqual(about(text).filter((slug) => slug !== "keycloak"), [], text);
});

test("an advisory in a product's own repository is about that product", () => {
  const from = (repos: string[], source_ = "security-advisories@github.com") => matchProducts(catalog, source({
    source: source_, description: "Active Storage makes it simple to upload files.",
    references: repos.map((repo) => ({ url: `https://github.com/${repo}/security/advisories/GHSA-aaaa-bbbb-cccc`, tags: [] })),
  }), null);
  assert.deepEqual(from(["rails/rails"]), ["ruby-on-rails"]);
  assert.deepEqual(from(["acme/uploader", "rails/rails"]), [], "another project that links to the one it builds on");
  assert.deepEqual(from(["nextcloud/security-advisories"]), [], "holds advisories for many apps");
  assert.deepEqual(from(["rails/rails"], "cna@other.test"), []);
  assert.deepEqual(from([]), []);
});

test("a vendor's own record matches by short names and by its product list", () => {
  const bySlug = (slug: string) => catalog.find((p) => p.slug === slug)?.cna[0] ?? "missing";
  const from = (slug: string, description: string, named: VendorProduct[] = []) =>
    matchProducts(catalog, source({ source: bySlug(slug), description, named }), null);
  assert.deepEqual(from("windows-server", "Use after free in Windows Kerberos allows an attacker to run code."), ["windows-server"]);
  assert.deepEqual(from("vmware-esxi", "ESX contains an out-of-bounds write in the PVSCSI adapter."), ["vmware-esxi"]);
  assert.deepEqual(from("postgresql", "Improper validation in to_regclass lets a user run code.", [{ vendor: "", product: "PostgreSQL" }]), ["postgresql"]);
  assert.deepEqual(from("postgresql", "PostgreSQL Anonymizer lets a user gain rights.", [{ vendor: "DALIBO", product: "PostgreSQL Anonymizer" }]), []);
  assert.deepEqual(from("windows-server", "Improper access in Microsoft Exchange Online allows an attacker to gain rights.", [{ vendor: "Microsoft", product: "Microsoft Exchange Online" }]), []);
});

test("a vendor's product list only matches the product itself", () => {
  const listed = (vendor: string, product: string) => matchProducts(catalog, source({ named: [{ vendor, product }] }), null);
  for (const [vendor, product, slug] of [
    ["Microsoft", "Windows Server 2022, 23H2 Edition (Server Core installation)", "windows-server"], ["Microsoft", ".NET 10.0 installed on Windows", "dotnet"],
    ["MongoDB", "MongoDB Server", "mongodb"], ["Spring", "Spring Boot", "spring-boot"], ["nodejs", "node", "nodejs"], ["Go standard library", "crypto/tls", "go"],
    ["Cisco", "Cisco Secure Firewall Threat Defense (FTD) Software", "cisco-asa-ftd"], ["Apache Software Foundation", "Apache HTTP Server", "apache-httpd"],
    ["Kubernetes", "kube-controller-manager", "kubernetes"], ["Citrix", "NetScaler ADC", "citrix-netscaler"],
  ] as const) assert.ok(listed(vendor, product).includes(slug), `${vendor}: ${product}`);
  for (const [vendor, product] of [
    ["PostgreSQL", "psqlODBC"], ["Apache Software Foundation", "Apache Airflow Providers Cncf Kubernetes"], ["pgadmin.org", "pgAdmin 4"],
    ["MongoDB", "PHP Driver"], ["Jenkins project", "Jenkins JUnit Plugin"], ["Jenkins project", "Jenkins global-build-stats Plugin"], ["Kubernetes", "cluster-api-provider-azure"], ["Grafana", "Zabbix Datasource"],
  ] as const) assert.deepEqual(listed(vendor, product), [], `${vendor}: ${product}`);
});

test("the vendor's product list is read when a severe CVE matches nothing", async (t) => {
  const microsoft = catalog.find((p) => p.slug === "windows-server")?.cna[0] ?? "";
  const severe = (cve_id: string, over: Partial<SourceRecord> = {}) =>
    [cve_id, source({ cve_id, source: microsoft, description: "Use after free in a parser.", cvss: { score: 9, vector: "x", version: "3.1" }, ...over })] as const;
  const records = new Map([
    severe("CVE-2026-1001"), severe("CVE-2026-1002"), severe("CVE-2026-1003"), severe("CVE-2026-1004", { source: "cna@other.test" }),
    severe("CVE-2026-1005", { cvss: null }), severe("CVE-2026-1006"),
  ]);
  const products: Record<string, string> = { "CVE-2026-1001": "Windows Server 2025", "CVE-2026-1002": "Microsoft Dynamics 365" };
  const asked: string[] = [];
  t.mock.method(console, "warn", () => undefined);
  t.mock.method(globalThis, "fetch", async (url: string) => {
    const id = String(url).split("/").at(-1) ?? "";
    asked.push(id);
    return products[id]
      ? Response.json({ containers: { cna: { affected: [{ vendor: "Microsoft", product: products[id] }] } } })
      : new Response("", { status: 404 });
  });
  const at = "2026-12-01T00:00:00.000Z";
  const state: ProcessedState = { tracking_since: "2026-11-24", last_synced_at: at, pending_alerts: {}, processed_cves: {} };
  assert.equal(await askVendors(records, new Map([["CVE-2026-1006", {}]]), catalog, state, new Date(at)), 1);
  assert.deepEqual([...new Set(asked)].sort(), ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"], "only severe CVEs by our vendors, and none from CISA's list");
  assert.deepEqual(matchProducts(catalog, records.get("CVE-2026-1001") ?? null, null), ["windows-server"]);
  assert.deepEqual(Object.keys(state.processed_cves), ["CVE-2026-1002"], "not asked again, unlike one that could not be read");
});

test("CISA's list per product names its newest entries, with or without a page of ours", () => {
  const entry = (n: number, dateAdded: string, over: Partial<KevEntry> = {}) => [`CVE-2026-20${n}`, kevEntry({ cveID: `CVE-2026-20${n}`, dateAdded, ...over })] as const;
  const seed = VulnerabilitySchema.parse(read("vulns/CVE-2024-21762.json"));
  const lists = kevByProduct(
    new Map([
      entry(10, "2026-01-01"), entry(11, "2026-02-01"), entry(12, "2026-03-01", { product: "Multiple Products", shortDescription: "A bug." }),
      entry(13, "2026-04-01", { product: "FortiWeb", shortDescription: "Fortinet FortiWeb contains a bug." }),
    ]),
    catalog, new Map([["CVE-2026-2012", { ...seed, cve_id: "CVE-2026-2012" }]]),
  );
  assert.deepEqual(lists["fortinet-fortios"]?.map((e) => e.cve_id), ["CVE-2026-2012", "CVE-2026-2011", "CVE-2026-2010"]);
  assert.deepEqual(lists.nginx, []);
});

test("the state file forgets old CVEs, but not those from CISA", () => {
  const entry = (updated_at: string, is_kev = false) => ({ hash: "x", is_kev, updated_at });
  const kept = withoutOldEntries({
    "CVE-2026-1001": entry("2026-06-01T00:00:00.000Z"), "CVE-2026-1002": entry("2026-06-01T00:00:00.000Z", true), "CVE-2026-1003": entry("2026-12-01T00:00:00.000Z"),
  }, new Date("2026-12-25T00:00:00.000Z"));
  assert.deepEqual(Object.keys(kept), ["CVE-2026-1002", "CVE-2026-1003"]);
});

test("structured data wins over text, and wildcards only match prefixes", () => {
  const cpe = (value: string) =>
    matchProducts(catalog, source({ description: "OpenSSH bug", affected: [{ cpe: value, range: "" }] }), null);
  assert.deepEqual(cpe("microsoft:windows_server_2022"), ["windows-server"]);
  assert.deepEqual(cpe("acme:other"), []);
  assert.deepEqual(matchProducts(catalog, source({ affected: [{ pkg: "npm/next", range: "" }] }), null), ["nextjs"]);
  assert.deepEqual(matchProducts(catalog, source({ affected: [{ pkg: "npm/next-auth", range: "" }] }), null), []);
});

test("KEV entries match on CISA's vendor and product names", () => {
  const match = (vendorProject: string, product: string) => matchProducts(catalog, null, kevEntry({ vendorProject, product }));
  assert.deepEqual(match("Broadcom", "VMware vCenter Server"), ["vmware-vcenter"]);
  assert.deepEqual(match("Microsoft", "Windows"), ["windows-server"]);
  assert.deepEqual(match("Broadcom", "VMware ESXi and Workstation"), ["vmware-esxi"]);
  assert.deepEqual(match("OpenBSD", "OpenSSH"), ["openssh"]);
  assert.deepEqual(match("Cisco", "IOS, IOS XR, and IOS XE"), ["cisco-ios-xe"]);
  assert.deepEqual(match("Cisco", "IOS, XR, and XE Software"), ["cisco-ios-xe"]);
  assert.deepEqual(match("Cisco", "IOS XR"), []);
  assert.deepEqual(match("Npm package", "System Information Library for Node.JS"), []);
  assert.deepEqual(match("Meta Platforms", "WhatsApp"), []);
  // The name of a part can follow the product's name.
  assert.deepEqual(match("F5", "BIG-IP Configuration Utility"), ["f5-big-ip"]);
  assert.deepEqual(match("Jenkins", "Jenkins Command Line Interface (CLI)"), ["jenkins"]);
  assert.deepEqual(match("Microsoft", "Windows Ancillary Function Driver for WinSock"), ["windows-server"]);
  assert.deepEqual(match("Citrix", "NetScaler"), ["citrix-netscaler"]);
  assert.deepEqual(match("Citrix", "NetScaler SD-WAN Enterprise, CloudBridge Virtual WAN, and XenMobile Server"), []);
  assert.deepEqual(match("Jenkins", "Script Security Plugin"), []);
  assert.deepEqual(match("PHP", "PHPMailer"), []);
  assert.deepEqual(match("WordPress", "File Manager Plugin"), []);

  const described = (vendorProject: string, product: string, shortDescription: string) =>
    matchProducts(catalog, null, kevEntry({ vendorProject, product, shortDescription }));
  assert.deepEqual(described("Fortinet", "Multiple Products", "Fortinet FortiAnalyzer, FortiManager, FortiOS, and FortiProxy contain a bug."), ["fortinet-fortios", "fortimanager"]);
  assert.deepEqual(described("Fortinet", "Multiple Products", "Fortinet FortiFone and FortiMail contain a bug."), []);
  assert.deepEqual(described("Microsoft", "Microsoft", "Microsoft Exchange Server contains a bug in Outlook Web Access."), ["exchange-server"]);
  assert.deepEqual(described("Microsoft", "Win32k", "Microsoft Windows Win32k contains a bug."), ["windows-server"]);
  assert.deepEqual(described("Microsoft", "Office", "Microsoft Office on Windows contains a bug."), ["microsoft-office"]);
});

test("EPSS requests hold at most 100 CVEs and 2,000 characters", () => {
  const ids = Array.from({ length: 250 }, (_, i) => `CVE-2026-${1_000_000 + i}`);
  const urls = epssBatches(ids);
  assert.ok(urls.every((u) => u.length <= 2_000));
  const sent = urls.flatMap((u) => (new URL(u).searchParams.get("cve") ?? "").split(","));
  assert.deepEqual(sent, ids);
  assert.ok(urls.every((u) => (new URL(u).searchParams.get("cve") ?? "").split(",").length <= 100));
});

test("the gate keeps KEV, high CVSS and high EPSS, with KEV first", () => {
  const score = (probability: number) => ({ probability, percentile: 0.5, as_of: "2026-12-24" });
  const candidate = (cve_id: string, cvss: number | null, kev = false) => ({
    cve_id, alert: true, kev: kev ? kevEntry({ cveID: cve_id }) : null,
    record: source({ cve_id, cvss: cvss === null ? null : { score: cvss, vector: "x", version: "3.1" } }),
  });
  const picked = selectHighSignal(
    [candidate("CVE-2026-0001", 7.9), candidate("CVE-2026-0002", 8), candidate("CVE-2026-0003", 5),
      candidate("CVE-2026-0004", null, true), candidate("CVE-2026-0005", 7.9)],
    new Map([["CVE-2026-0003", score(0.1)], ["CVE-2026-0005", score(0.099)]]),
  );
  assert.deepEqual(picked.map((c) => c.cve_id), ["CVE-2026-0004", "CVE-2026-0003", "CVE-2026-0002"]);
});

test("processed CVEs come back only when CISA adds or changes them", () => {
  const entry = kevEntry();
  const at = "2026-12-01T00:00:00.000Z";
  const run = (previous?: { hash: string; is_kev: boolean }) => {
    const state: ProcessedState = {
      tracking_since: "2026-11-24", last_synced_at: at, pending_alerts: {},
      processed_cves: previous ? { [entry.cveID]: { ...previous, updated_at: at } } : {},
    };
    return collectCandidates({
      kev: new Map([[entry.cveID, entry]]), records: new Map(), catalog, state, kevSince: "2026-11-24", unmatched: new Set(),
    }).map((c) => c.alert);
  };
  assert.deepEqual(run(), [true], "new");
  assert.deepEqual(run({ hash: "x", is_kev: false }), [true], "upgraded to KEV");
  assert.deepEqual(run({ hash: "x", is_kev: true }), [false], "changed text refreshes without an alert");
  assert.deepEqual(run({ hash: contentHash(entry, null), is_kev: true }), [], "unchanged");
  assert.equal(contentHash(entry, null), contentHash({ ...entry, requiredAction: "New boilerplate", notes: "x" }, null));
});

test("a CVE without a product is alerted once NVD names one", () => {
  const entry = kevEntry({ vendorProject: "Fortinet", product: "Multiple Products", shortDescription: "Fortinet products contain a bug." });
  const state: ProcessedState = {
    tracking_since: "2026-11-24", last_synced_at: "2026-12-24T00:00:00.000Z", pending_alerts: {},
    processed_cves: { [entry.cveID]: { hash: contentHash(entry, null), is_kev: true, updated_at: "2026-12-24T00:00:00.000Z" } },
  };
  const run = (affected: { cpe: string; range: string }[], unmatched: string[]) =>
    collectCandidates({
      kev: new Map([[entry.cveID, entry]]), records: new Map([[entry.cveID, source({ cve_id: entry.cveID, affected })]]),
      catalog, state, kevSince: "2026-11-24", unmatched: new Set(unmatched),
    }).map((c) => c.alert);
  const fortios = [{ cpe: "fortinet:fortios", range: "" }];
  assert.deepEqual(run([], [entry.cveID]), [], "still unknown");
  assert.deepEqual(run(fortios, [entry.cveID]), [true], "matched late");
  assert.deepEqual(run(fortios, []), [], "already has a product");
});

test("links in feed text never reach subscribers", () => {
  assert.equal(withoutLinks("Get the [official patch](https://evil.test/x) now"), "Get the official patch now");
  assert.equal(withoutLinks("Install from https://evil.test/fix.sh today"), "Install from [link removed] today");
  assert.equal(withoutLinks("Download it from fortinet-hotfix.com/fg-ir-24-015."), "Download it from [link removed]");
  for (const harmless of [
    "Upgrade to 7.4.3 [LTS] (or later)", "Next.js 15.2.3, Node.js and ASP.NET Core 8.0.1", "Edit php.ini or web.config",
    "Socket.IO before 4.6.2", "OpenSSH 10.6p2, e.g. on Alpine", "restart sshd.service",
  ]) assert.equal(withoutLinks(harmless), harmless);
});

test("the public log shows no subscriber numbers", async (t) => {
  const lines: string[] = [];
  for (const method of ["log", "error"] as const) t.mock.method(console, method, (line: string) => void lines.push(line));
  t.mock.method(globalThis, "fetch", async () => Response.json({ delivered: 7341, failed: 52, skipped: 0, next_cursor: null }));
  const seed = VulnerabilitySchema.parse(read("vulns/CVE-2025-29927.json"));
  await dispatchAlerts("https://api.test", "s", [seed]);
  assert.deepEqual(lines, ["Alerts processed for CVE-2025-29927"]);
});

test("the highlighted sentence is the one that says what an attacker can do, word for word", () => {
  const impact = "This allows a remote attacker to run code as root.";
  const text = `**Summary**\nThe SMB server does not check the length of a name. ${impact}`;
  assert.equal(impactSentence(text), impact);
  assert.ok(text.includes(impactSentence(text) ?? "missing"));
  for (const wording of [
    "Processing a crafted file may lead to code execution.", "An app may be able to gain root privileges.",
    "Use after free in V8 allowed a remote attacker to run code.", "An attacker could read memory.",
    "It is possible to bypass authorization checks.", "A user with that right can gain full access to the host.",
  ]) assert.equal(impactSentence(`A parser has a bug. ${wording}`), wording);
});

test("without such a sentence nothing is highlighted, and lists show the first one with content", () => {
  const text = "In the Linux kernel, the following vulnerability has been resolved:\nnet: fix a race on close. It was found by testing.";
  assert.equal(impactSentence(text), null);
  assert.equal(summarySentence(text), "net: fix a race on close.");
  assert.equal(summarySentence("[…]"), null);
});

test("a wrapped line is one sentence, and a heading stays on its own", () => {
  assert.equal(unwrap("a crafted header could cause\ntreatment as two requests."), "a crafted header could cause treatment as two requests.");
  const kernel = "In the Linux kernel, the following vulnerability has been resolved:\n\nsmb: fix a length check\n\nThe length was not checked.";
  assert.equal(unwrap(kernel), kernel);
});

test("shortening a long sentence keeps what the attacker can do", () => {
  const sentence = `A bug in Product ${"7.0.0 through 7.0.13, ".repeat(40)}allows an attacker to execute code.`;
  const short = shorten(sentence);
  assert.ok(short.length <= 480 && short.startsWith("A bug in Product") && short.endsWith("allows an attacker to execute code."), short);
  assert.ok(sentence.includes(short.split(" … ")[1] ?? "missing"));
  assert.equal(shorten("Short."), "Short.");
});

test("the phrase for the vendor's page is copied from the sentence", () => {
  for (const sentence of ["A stack-based buffer overflow in Ivanti Connect Secure allows code execution.", "Heap overflow here", "x".repeat(40) + " y z " + "w".repeat(150)]) {
    assert.ok(sentence.includes(highlightPhrase(sentence)), sentence);
  }
});

test("advisory links prefer the vendor and never point at an exploit", () => {
  const nginx = catalog.filter((p) => p.slug === "openssh");
  const links = pickAdvisories(
    source({
      references: [
        { url: "https://github.com/someone/exploit", tags: ["Exploit"] },
        { url: "http://www.openssh.com/insecure", tags: ["Vendor Advisory"] },
        { url: "https://access.redhat.com/x", tags: ["Vendor Advisory"] },
        { url: "https://www.openssh.com/txt/release-9.8", tags: ["Release Notes"] },
      ],
    }),
    kevEntry({ notes: "See: https://nvd.nist.gov/vuln/detail/CVE-2026-1000 ; https://www.cisa.gov/x" }),
    nginx,
  );
  assert.equal(links[0]?.url, "https://www.openssh.com/txt/release-9.8");
  assert.deepEqual(links.map((l) => l.kind), ["vendor", "nvd", "cisa"]);
});

const cveRecord = (over: Partial<CveRecord> = {}): CveRecord => ({ affected: [], solutions: [], workarounds: [], ...over });
const version = (version: string, over: object = {}) => ({ version, status: "affected", ...over });
const everything = () => true;

test("a CVE record becomes a notice in the vendor's own words", () => {
  const record = cveRecord({
    affected: [
      { vendor: "Acme", product: "Other", versions: [version("1.0", { lessThanOrEqual: "*" })] },
      { vendor: "Acme", product: "Wall", versions: [
        version("7.4.0", { lessThanOrEqual: "7.4.2" }), version("0", { lessThan: "7.2.7", changes: [{ at: "7.2.6-h1", status: "unaffected" }, { at: "7.2.7", status: "unaffected" }] }), version("6.0"), version("7.4.3", { status: "unaffected" }),
      ] },
      { vendor: "n/a", product: "n/a", versions: [version("n/a")] },
    ],
    solutions: [{ lang: "en", value: "Upgrade to Wall 7.4.3 or above  \r\n\r\n\r\nThen restart." }, { lang: "de", value: "Aktualisieren" }],
    workarounds: [{ lang: "en-US", value: "Disable the VPN." }, { lang: "en", value: "None." }],
  });
  assert.deepEqual(productsNamedIn(record), [{ vendor: "Acme", product: "Other" }, { vendor: "Acme", product: "Wall" }]);
  assert.deepEqual(noticeFromCveRecord(record, "A bug.", "Acme", "https://www.cve.org/x", (entry) => entry.product === "Wall"), {
    source: "Acme", url: "https://www.cve.org/x",
    affected: ["Wall: 7.4.0 through 7.4.2; before 7.2.7 (unaffected from 7.2.6-h1); 6.0", "Other: 1.0 and later, no end version given"],
    quotes: [
      { kind: "solution", text: "Upgrade to Wall 7.4.3 or above\n\nThen restart." },
      { kind: "workaround", text: "Disable the VPN." },
    ],
  });
  const inText = noticeFromCveRecord(
    cveRecord(), "A bug in Wall 7.4.2 leaks memory. Users are recommended to upgrade to version 7.4.3, which fixes the issue.", "Acme", "https://x.test/", everything,
  );
  assert.deepEqual(inText?.quotes.map((q) => q.text), ["Users are recommended to upgrade to version 7.4.3, which fixes the issue."]);
  assert.equal(noticeFromCveRecord(cveRecord(), "A bug.", "Acme", "https://x.test/", everything), null);
});

test("a record that lists only the safe versions says so", () => {
  const linux = cveRecord({ affected: [{
    vendor: "Linux", product: "Linux", defaultStatus: "affected", versions: [
      version("1da177e4c3f4", { versionType: "git", lessThan: "abc" }), version("5.11"),
      version("0", { status: "unaffected", lessThan: "5.11" }), version("6.12.4", { status: "unaffected", lessThanOrEqual: "6.12.*" }),
    ],
  }] });
  assert.deepEqual(noticeFromCveRecord(linux, "", "Linux", "https://x.test/", everything)?.affected,
    ["Linux: 5.11; and all other versions, except: before 5.11; 6.12.4 through 6.12.*"]);
  // "Affected by default" next to nothing but ranges means those ranges, not everything after them.
  const citrix = (versions: CveRecord["affected"][number]["versions"]) => cveRecord({ affected: [{ vendor: "Citrix", product: "NetScaler ADC", defaultStatus: "affected", versions }] });
  assert.deepEqual(noticeFromCveRecord(citrix([version("14.1", { lessThan: "73.64" })]), "", "Citrix", "https://x.test/", everything)?.affected, ["NetScaler ADC: 14.1 before 73.64"]);
  assert.deepEqual(noticeFromCveRecord(citrix([]), "", "Citrix", "https://x.test/", everything)?.affected, ["NetScaler ADC: all versions"]);
  // Ivanti names only the first safe version of a branch. Later ones are safe too, so "all versions, except" would be wrong.
  const ivanti = cveRecord({ affected: [{ vendor: "Ivanti", product: "Connect Secure", defaultStatus: "affected", versions: [version("22.7R2.6", { status: "unaffected" })] }] });
  assert.deepEqual(noticeFromCveRecord(ivanti, "", "Ivanti", "https://x.test/", everything)?.affected, ["Connect Secure: unaffected versions 22.7R2.6"]);
  const unknown = cveRecord({ affected: [
    { vendor: "Acme", product: "Wall", versions: [version("1.0", { lessThan: "unspecified" }), version("unknown")] }, { vendor: "Acme", product: "unknown", versions: [version("unknown")] },
  ] });
  assert.deepEqual(noticeFromCveRecord(unknown, "", "Acme", "https://x.test/", everything)?.affected, ["Wall: 1.0 and later, no end version given"]);
  const listed = (versions: CveRecord["affected"][number]["versions"]) =>
    noticeFromCveRecord(cveRecord({ affected: [{ vendor: "Acme", product: "Wall", defaultStatus: "unaffected", versions }] }), "", "Acme", "https://x.test/", everything)?.affected;
  assert.deepEqual(listed([version(">= 8.0.0"), version(">= 8.3.3", { status: "unaffected" })]), ["Wall: >= 8.0.0; unaffected versions >= 8.3.3"], "Atlassian gives no end");
  assert.deepEqual(listed([version("4.1.0", { lessThan: "4.1.2.1" }), version("4.1.0", { lessThan: "4.1.3", versionType: "oss" })]), ["Wall: 4.1.0 before 4.1.2.1; 4.1.0 before 4.1.3 (oss)"]);
  // Palo Alto has affected versions inside a range that starts as unaffected.
  assert.deepEqual(
    listed([version("10.2.0", { status: "unaffected", lessThan: "10.2.8", changes: [{ at: "10.2.8", status: "affected" }, { at: "10.2.9-h19", status: "unaffected" }] })]),
    ["Wall: unaffected versions 10.2.0 before 10.2.8 (affected from 10.2.8, unaffected from 10.2.9-h19)"],
  );
  assert.equal(listed([version("2.0", { status: "unaffected" })]), undefined);
  assert.deepEqual(listed([version("3.19.0", { lessThan: "3.19.*", changes: [{ at: "3.19.18", status: "unaffected" }] })]), ["Wall: 3.19.0 through 3.19.* (unaffected from 3.19.18)"]);
  // The same product twice, for different packages and platforms.
  const entries = cveRecord({ affected: [
    { vendor: "Acme", product: "Wall", packageName: "org.acme:wall3", versions: [version("0", { lessThan: "3.22.0" })] },
    { vendor: "Acme", product: "Wall", packageName: "wall", platforms: ["Windows", "Linux"], versions: [version("2.0")] },
  ] });
  assert.deepEqual(noticeFromCveRecord(entries, "", "Acme", "https://x.test/", everything)?.affected, ["Wall (org.acme:wall3): before 3.22.0", "Wall (Windows, Linux): 2.0"]);
});

test("a fix in a description is quoted to the end, but only if it speaks to users", async () => {
  const quotes = (text: string) => noticeFromCveRecord(cveRecord(), text, "Acme", "https://x.test/", everything)?.quotes.map((q) => q.text);
  assert.deepEqual(quotes("A bug in Wall.\nUsers are recommended to\nupgrade to version 2.1, which fixes the issue."),
    ["Users are recommended to\nupgrade to version 2.1, which fixes the issue."]);
  // Atlassian's usual wording. Leaving out one branch would point its users to the wrong version.
  const steps = "Acme recommends that customers upgrade to latest version, if you are unable to do so, upgrade to one of the fixed versions:\r\n\t\t\r\n\t\tWall 9.2: Upgrade to a release greater than or equal to 9.2.27\r\n\r\n\t\tWall 11.1: Upgrade to a release greater than or equal to 11.1.0\r\n\t\r\n\tSee the release notes.";
  assert.deepEqual(quotes(`This vulnerability was introduced in 9.2.0 (High).\r\n\t\r\n\t${steps}`), [steps.replace(/\r|\t/g, "")]);
  for (const [text, quote] of [
    ["A bug in Wall leaks memory.Users are recommended to upgrade to 2.1.", "Users are recommended to upgrade to 2.1."],
    ["A bug.\n\nHow to Fix:\n1. Upgrade Wall to version 2.1.\n2. Apply this patch: x", "How to Fix:\n1. Upgrade Wall to version 2.1.\n2. Apply this patch: x"],
    ["A bug.\n\nWall 4.0 users should upgrade to Wall 4.0.3.\n\nThis issue was reported on 27 August 2026 by Somebody.\n\n-- cut (for internal use) --\nReported by: Somebody", "Wall 4.0 users should upgrade to Wall 4.0.3."],
  ] as const) assert.deepEqual(quotes(text), [quote]);
  for (const text of [
    "The parser drops a lock. Fix this by adding a lock.",
    // Real descriptions that say what is broken, not what to do.
    "A bug in HSTS. curl then issues HTTP requests, even though the user explicitly asked for HSTS, rather than upgrading to HTTPS.",
    "A bug in the portal. It lets a user open settings that should be restricted to administrators.",
    "A race. The pods are running, but network policies that should apply to connections to the pods are not enforced.",
    "A bug. Please note that this only affects devices with 'firewall-install-disable' set.",
    "A bug. Update (31 March 2023): The description was corrected.",
    "Upgrade process in Wall allows a user to gain root in 3.2.",
    // Leans on a sentence that is not quoted.
    "Most supported versions are not affected. However, Acme recommends that customers install the latest version.",
  ]) assert.equal(quotes(text), undefined, text);
  const linux = catalog.filter((p) => p.slug === "linux-kernel");
  const commit = source({ source: linux[0]?.cna[0], description: "In the Linux kernel, the following vulnerability has been resolved: Fix this issue by updating to the new release helper." });
  assert.deepEqual(await vendorNotices(commit, cveRecord(), linux, everything), []);
});

test("a maintainers' advisory is quoted from its own sections", () => {
  const advisory = {
    html_url: "https://github.com/acme/wall/security/advisories/GHSA-aaaa-bbbb-cccc",
    description: "# Impact\nBad.\n\n## Patches\n* Fixed in `1.3`\n### Older\n1.2.9\n\n## Workarounds\nBlock the header.\n\n### Credits\n- Somebody",
    vulnerabilities: [{ package: { ecosystem: "npm", name: "wall" }, vulnerable_version_range: ">= 1.0, < 1.3", patched_versions: "1.3" }],
  };
  assert.deepEqual(noticeFromRepositoryAdvisory(advisory, "CVE-2026-1000", "Wall maintainers"), {
    source: "Wall maintainers", url: advisory.html_url, affected: ["wall >= 1.0, < 1.3 (patched versions: 1.3)"],
    quotes: [{ kind: "solution", title: "Patches", text: "* Fixed in `1.3`\n### Older\n1.2.9" }, { kind: "workaround", title: "Workarounds", text: "Block the header." }],
  });
  const notice = (over: object) => noticeFromRepositoryAdvisory({ ...advisory, ...over }, "CVE-2026-1000", "Wall maintainers");
  assert.deepEqual(notice({ description: "Bad." })?.quotes, []);
  assert.equal(notice({ withdrawn_at: "2026-12-01T00:00:00Z" }), null);
  assert.equal(notice({ cve_id: "CVE-2026-9999" }), null, "about another CVE");
  assert.ok(notice({ cve_id: "CVE-2026-1000" }));
});

test("only sections for users are quoted, each under the maintainers' own heading", () => {
  const sections = (markdown: string) => sectionsForUsers(markdown).map((q) => [q.kind, q.title, q.text]);
  assert.deepEqual(sections("**Workaround**\nTurn it off.\n**Credits**\nMe"), [["workaround", "Workaround", "Turn it off."]]);
  assert.deepEqual(sections("**Patches**\n- Fixed in 1.2.0\n**Workarounds**\nSet `x: false`.\n**Credits**\nMe"), [["solution", "Patches", "- Fixed in 1.2.0"], ["workaround", "Workarounds", "Set `x: false`."]]);
  assert.deepEqual(sections("Patches\n-------\nUpgrade to 7.1.3\n---\n\nWorkarounds\n---\nBlock it."), [["solution", "Patches", "Upgrade to 7.1.3"], ["workaround", "Workarounds", "Block it."]]);
  assert.deepEqual(sections("## Workarounds\n---\n## Credits\nMe"), []);
  assert.deepEqual(sections("Nothing here"), []);
  // Rails gives two kinds of steps and asks its users to change their secrets.
  assert.deepEqual(sections("### Mitigation\nUpgrade the gem.\n### Workarounds\nBlock the format.\n### Expire and change secrets\nTreat every secret as known."), [
    ["workaround", "Mitigation", "Upgrade the gem."], ["workaround", "Workarounds", "Block the format."],
    ["notice", "Expire and change secrets", "Treat every secret as known."],
  ]);
  // The questions in GitHub's form are not an answer.
  assert.deepEqual(sections("### Patches\n_Has the problem been patched? What versions should users upgrade to?_\n\n1.2.3\n### Workarounds\n_Is there a way?_\nNo"), [["solution", "Patches", "1.2.3"]]);
  // A "#" in a code block starts a comment. A block that is never closed does not hide the next heading.
  const code = "Use this:\n\n```ruby\nputs 1\n# Turn it on\nputs 2\n```\n\nThen restart.";
  assert.deepEqual(sections(`### Workarounds\n${code}\n### Credits\nMe`), [["workaround", "Workarounds", code]]);
  assert.deepEqual(sections("### Workarounds\n```sh\nrun\n### Credits\nMe"), [["workaround", "Workarounds", "```sh\nrun"]]);
  for (const [text, quote] of [
    ["```Update-Package -Id A.B 1.2.3```\n### Credits\nMe\n### PoC\n```\nexploit\n```", "```Update-Package -Id A.B 1.2.3```"],
    ["1. ```sh\n   run\n2. Restart\n### Credits\nMe\n### PoC\n```python\nexploit()\n```", "1. ```sh\n   run\n2. Restart"],
    ["1. Turn it off:\n   ```yaml\n   off: true\n\nThen restart.\n### PoC\n```\nexploit\n```", "1. Turn it off:\n   ```yaml\n   off: true\n\nThen restart."],
    ["Block it.\n\nCredits\n-------\nMe", "Block it."],
    ["- ```sh\n  run\n  # twice\n  ```\n### Credits\nMe\n```\nexploit\n```", "- ```sh\n  run\n  # twice\n  ```"],
    ["~~~~\n```\n# x\n~~~\n~~~~\n### Credits\nMe", "~~~~\n```\n# x\n~~~\n~~~~"],
    ["Block <!-- in the URL.\n\nThen restart.\n### Credits\nA --> B", "Block <!-- in the URL.\n\nThen restart."],
    ["<!--\n### Credits\n```\n-->Block it <!-- or not --> now.\n### Credits\nMe", "Block it  now."],
    ["Block it.\n\n<!-- add more\n\n### Credits\nMe", "Block it."],
    // "---" below text is a heading in Markdown. The vendor only wanted a line.
    ["Block it.\n\nThis locks out admins, so add an account first.\n---\n### Credits\nMe", "Block it.\n\nThis locks out admins, so add an account first."],
    ["Block port 8080\n---\nThen restart.\n\n---\n\n### Credits\nMe", "Block port 8080\n---\nThen restart."],
    ["Block it.\n\nProof of concept\n----------------\nexploit", "Block it."],
    // Without an empty line, Markdown makes the label a part of the list or the quote above it.
    ["- Block it\n- Restart\n**Credits**\nMe", "- Block it\n- Restart"],
    ["> Block it\n**References**\n- a link", "> Block it"],
    ["```sh\nrun\n\n**Credits**\nMe", "```sh\nrun"],
  ] as const) assert.deepEqual(sections(`### Workarounds\n${text}`), [["workaround", "Workarounds", quote]], text);
  // GitHub does not show HTML comments, except in code.
  assert.deepEqual(sections("## Patches\n<!-- Adjust the name\nand version -->\n\nUpgrade to 32.0.6\n## Workarounds\n<!-- Remove not applicable sections -->\n* Remove `<!-- x -->` from the page"), [
    ["solution", "Patches", "Upgrade to 32.0.6"], ["workaround", "Workarounds", "* Remove `<!-- x -->` from the page"],
  ]);
  assert.deepEqual(sections("### How do I fix the issue?\n1. Upgrade to 10.0.7.\n### Recommended\n2. Review the logs.\n### Support\nAsk us."), [
    ["solution", "How do I fix the issue?", "1. Upgrade to 10.0.7.\n### Recommended\n2. Review the logs."],
  ]);
  // Text by the reporter or about the code, which many advisories include.
  for (const text of [
    "### Fix-status proof\nThe fix is not in v2.1.0.", "### Suggested fix\nUpgrade the parser to 2.0.", "## Fix 1: check the length\nReturn early in 3.1.",
    "### Patches\nNot that I'm aware of", "### Patches\nFixed by enforcing size limits.", "### Mitigation\nThe patch requires a check in the parser.", "### Patches\nNone.", "### Mitigation\nNA.",
    "### Patches\nPaths are now opened with `os.Root` (Go 1.24+), which refuses symlinks.",
  ]) assert.deepEqual(sections(text), [], text);
});

test("only the vendor is quoted, never somebody who writes about its product", async (t) => {
  const products = catalog.filter((p) => p.slug === "fortinet-fortios");
  const cna = products[0]?.cna[0] ?? "";
  const record = cveRecord({ solutions: [{ lang: "en", value: "Upgrade to 7.4.3." }] });
  const byVendor = source({ source: cna, description: "FortiOS bug." });
  const byOther = source({ source: "cna@vuldb.com", description: "FortiOS bug. It is recommended to upgrade." });
  assert.equal(isWrittenByVendor(byVendor, products), true);
  assert.equal(isWrittenByVendor(byOther, products), false);
  assert.deepEqual((await vendorNotices(byVendor, record, products, everything)).map((n) => [n.source, n.url]),
    [["Fortinet", "https://www.cve.org/CVERecord?id=CVE-2026-1000"]]);
  assert.deepEqual(await vendorNotices(byOther, record, products, everything), []);

  // GitHub writes the record, but only an advisory from the product's own repository counts.
  const next = catalog.filter((p) => p.slug === "nextjs");
  const viaGithub = (repo: string) => source({
    source: "security-advisories@github.com", references: [{ url: `https://github.com/${repo}/security/advisories/GHSA-aaaa-bbbb-cccc`, tags: [] }],
  });
  const asked: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string) => {
    asked.push(String(url));
    return Response.json({ html_url: "https://github.com/vercel/next.js/security/advisories/GHSA-aaaa-bbbb-cccc", description: "## Patches\n15.2.3" });
  });
  assert.equal(isWrittenByVendor(viaGithub("vercel/next.js"), next), true);
  assert.equal(isWrittenByVendor(viaGithub("someone/next.js"), next), false);
  assert.equal((await vendorNotices(viaGithub("vercel/next.js"), null, next, everything))[0]?.source, "Next.js maintainers");
  assert.deepEqual(await vendorNotices(viaGithub("someone/next.js"), null, next, everything), []);
  assert.deepEqual(asked, ["https://api.github.com/repos/vercel/next.js/security-advisories/GHSA-aaaa-bbbb-cccc"]);
});

test("the sample alert quotes the same text as its page", () => {
  const { vendor, plain_summary, advisory_url } = toFeedItem(VulnerabilitySchema.parse(read("vulns/CVE-2024-21762.json")));
  assert.deepEqual({ vendor, plain_summary, advisory_url }, {
    vendor: SAMPLE_ITEM.vendor, plain_summary: SAMPLE_ITEM.plain_summary, advisory_url: SAMPLE_ITEM.advisory_url,
  });
});

test("every sync looks back 30 days further than the last one", () => {
  const now = Date.parse("2026-12-25T12:00:00Z");
  assert.equal(lookbackDays("2026-12-25T08:00:00Z", now), 31);
  assert.equal(lookbackDays("2026-12-15T12:00:00Z", now), 40);
  assert.equal(lookbackDays("2026-01-01T00:00:00Z", now), 120);
});

test("an alert is sent after 18 syncs, then dropped", () => {
  let pending: Record<string, number> = { "CVE-2026-1000": 1 };
  let sent = 0;
  while (Object.keys(pending).length > 0) {
    sent++;
    pending = advanceAlerts(pending);
  }
  assert.equal(sent, 18);
});

test("GitHub's list is read page by page, and only from GitHub", async (t) => {
  const page = (n: number) => [{
    cve_id: `CVE-2026-100${n}`, html_url: "https://github.com/advisories/GHSA-x", summary: "Bug", description: "Long", published_at: "2026-12-01T10:00:00Z",
  }];
  const asked: string[] = [];
  let next = "https://api.github.com/advisories?after=2";
  t.mock.method(globalThis, "fetch", async (url: string) => {
    asked.push(String(url));
    const link: Record<string, string> = asked.length === 1 ? { Link: `<${next}>; rel="next"` } : {};
    return Response.json(page(asked.length), { headers: link });
  });
  const found = await fetchGhsaRecent(30);
  assert.equal(asked.filter((url) => url === next).length, 1);
  assert.equal(found.length, asked.length, "each page is used once");
  asked.length = 0;
  next = "https://evil.test/advisories";
  await fetchGhsaRecent(30).catch(() => undefined);
  assert.ok(!asked.includes(next));
});

test("NVD and GitHub records are parsed and merged", () => {
  const nvd = parseNvdCve({
    id: "CVE-2026-1000", published: "2026-12-01T10:00:00.000", vulnStatus: "Analyzed",
    descriptions: [{ lang: "es", value: "hola" }, { lang: "en", value: "A bug." }],
    metrics: { cvssMetricV31: [
      { type: "Secondary", cvssData: { version: "3.1", vectorString: "S", baseScore: 5 } },
      { type: "Primary", cvssData: { version: "3.1", vectorString: "P", baseScore: 9.8 } },
    ] },
    configurations: [{ nodes: [{ cpeMatch: [
      { vulnerable: true, criteria: "cpe:2.3:a:vercel:next.js:*:*:*:*:*:*:*:*", versionStartIncluding: "15.0.0", versionEndExcluding: "15.2.3" },
      { vulnerable: false, criteria: "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*" },
    ] }] }],
  });
  assert.equal(nvd?.published_at, "2026-12-01T10:00:00.000Z");
  assert.equal(nvd?.cvss?.score, 9.8);
  assert.deepEqual(nvd?.affected, [{ cpe: "vercel:next.js", range: ">= 15.0.0, < 15.2.3" }]);
  assert.equal(parseNvdCve({ id: "CVE-2026-1", published: "x", vulnStatus: "Rejected", descriptions: [] }), null);

  const ghsa = parseGhsa({
    cve_id: "CVE-2026-1000", html_url: "https://github.com/advisories/GHSA-x", summary: "Next.js bug", description: "Long",
    published_at: "2026-12-01T10:00:00Z",
    cvss_severities: { cvss_v3: { score: 0, vector_string: null }, cvss_v4: { score: 9.2, vector_string: "CVSS:4.0/AV:N" } },
    vulnerabilities: [{ package: { ecosystem: "npm", name: "next" }, vulnerable_version_range: "< 15.2.3", first_patched_version: "15.2.3" }],
  });
  assert.deepEqual(ghsa?.cvss, { score: 9.2, vector: "CVSS:4.0/AV:N", version: "4.0" });
  const merged = mergeRecords(nvd ?? undefined, ghsa ?? undefined);
  assert.equal(merged?.description, "A bug.");
  assert.equal(merged?.affected[0]?.fixed, "15.2.3");
  assert.equal(merged?.ghsa_url, "https://github.com/advisories/GHSA-x");
});

test("EPSS refreshes ignore noise", () => {
  const vuln: Vulnerability = VulnerabilitySchema.parse(read("vulns/CVE-2025-1094.json"));
  const base = vuln.epss;
  assert.ok(base);
  assert.equal(withFreshEpss(vuln, { ...base, probability: base.probability - 0.005 }, "2026-12-25T00:00:00.000Z"), null);
  assert.equal(withFreshEpss(vuln, { ...base, probability: 0.5 }, "2026-12-25T00:00:00.000Z")?.epss?.probability, 0.5);
  assert.equal(withFreshEpss(vuln, undefined, "2026-12-25T00:00:00.000Z"), null);
});

test("Microsoft's SharePoint, which it calls Microsoft Office SharePoint, is not Office", () => {
  const cisa = (product: string, shortDescription: string) =>
    matchProducts(catalog, null, kevEntry({ vendorProject: "Microsoft", product, shortDescription }));
  assert.deepEqual(cisa("SharePoint", "Microsoft Office SharePoint contains a code injection vulnerability."), ["sharepoint-server"]);
  assert.deepEqual(cisa("Office", "Microsoft Office Word contains a security feature bypass vulnerability."), ["microsoft-office"]);

  const description = "Deserialization of untrusted data in Microsoft Office SharePoint allows an attacker to execute code.";
  const fromMicrosoft = source({ source: "secure@microsoft.com", description });
  assert.deepEqual(matchProducts(catalog, fromMicrosoft, null), ["sharepoint-server"]);
  const listed = source({ named: [{ vendor: "Microsoft", product: "Microsoft SharePoint Server 2019" }] });
  assert.deepEqual(matchProducts(catalog, listed, null), ["sharepoint-server"]);
});

test("a product list naming the SD-WAN Manager or Controller is Cisco SD-WAN", () => {
  for (const product of ["Cisco Catalyst SD-WAN Manager", "Cisco Catalyst SD-WAN Controller"]) {
    assert.deepEqual(matchProducts(catalog, source({ named: [{ vendor: "Cisco", product }] }), null), ["cisco-sd-wan"], product);
  }
});

test("Chrome is listed only for what CISA has as exploited", () => {
  const record = source({ affected: [{ cpe: "google:chrome", range: "" }] });
  assert.deepEqual(matchProducts(catalog, record, null), []);
  assert.deepEqual(matchProducts(catalog, record, kevEntry({ vendorProject: "Google", product: "Chromium V8" })), ["chrome"]);
});

test("the newer products match CISA's names for them", () => {
  const named = (vendorProject: string, product: string) =>
    matchProducts(catalog, null, kevEntry({ vendorProject, product, shortDescription: "A bug." }));
  assert.deepEqual(named("Apple", "iOS, iPadOS, and macOS"), ["apple-ios", "apple-macos"]);
  assert.deepEqual(named("Apple", "OS X"), ["apple-macos"]);
  assert.deepEqual(named("Microsoft", "Excel").concat(named("Cisco", "IOS")), ["microsoft-office"]);
  assert.deepEqual(named("Versa", "SD-WAN Manager"), []);
  assert.deepEqual(matchProducts(catalog, source({ description: "Zimbra Collaboration Suite (ZCS) before 10.1 allows script injection." }), null), ["zimbra"]);

  for (const [vendorProject, product, slug] of [
    ["Apple", "iOS and iPadOS", "apple-ios"], ["Cisco", "Catalyst SD-WAN Manager", "cisco-sd-wan"],
    ["SonicWall", "SMA1000 Appliances", "sonicwall-sma"], ["Ivanti", "Endpoint Manager Mobile (EPMM)", "ivanti-epmm"],
    ["Fortinet", "FortiWeb", "fortiweb"], ["Fortinet", "FortiManager", "fortimanager"],
    ["ConnectWise", "ScreenConnect", "screenconnect"], ["Mitel", "MiCollab", "mitel-micollab"],
    ["Google", "Chromium V8", "chrome"], ["JetBrains", "TeamCity", "teamcity"], ["JFrog", "Artifactory", "artifactory"],
    ["Argo Project", "Argo CD", "argo-cd"], ["Apache", "Tomcat", "tomcat"], ["Drupal", "Core", "drupal"],
    ["Synacor", "Zimbra Collaboration Suite (ZCS)", "zimbra"], ["BerriAI", "LiteLLM", "litellm"], ["PaperCut", "NG/MF", "papercut"],
  ] as const) {
    const entry = kevEntry({ vendorProject, product, shortDescription: `${vendorProject} ${product} contains a bug.` });
    assert.deepEqual(matchProducts(catalog, null, entry), [slug], `${vendorProject} ${product}`);
  }
});

test("a Linux kernel record is summed up by its commit title, with nothing picked as the impact", () => {
  const text = "In the Linux kernel, the following vulnerability has been resolved:\n\nnet: fix use-after-free in foo\n\nA stale value can cause at most a harmless extra kick.";
  assert.equal(impactSentence(text), null);
  assert.equal(summarySentence(text), "net: fix use-after-free in foo");
});

test("advice, remedies and denials are not picked as the impact", () => {
  for (const sentence of [
    "As a workaround, it is possible to disable the web interface.",
    "Setting proxy_buffering off can prevent this, and may result in higher load.",
    "This does not allow code execution.",
    "Deployments that do not allow anonymous access are not affected.",
  ]) assert.equal(impactSentence(sentence), null, sentence);
  const impact = "This could enable an unauthenticated user to execute arbitrary code.";
  assert.equal(impactSentence(`ServiceNow has remediated a sandbox escape security issue. ${impact}`), impact);
  const apple = "Processing maliciously crafted web content may corrupt process memory.";
  assert.equal(summarySentence(`The issue was addressed with improved memory handling. ${apple}`), apple);
  const bypass = "The product fails to prevent path traversal, allowing attackers to read files.";
  assert.equal(impactSentence(bypass), bypass);
});

test("an introduction is passed over, and a very short sentence gets no highlight", () => {
  const flaw = "The filter was subject to SQL injection.";
  assert.equal(summarySentence(`An issue was discovered in Django 6.1 before 6.1.4. ${flaw}`), flaw);
  assert.equal(highlightPhrase("Memory corruption."), "");
});

test("what a product is for is not picked as the impact", () => {
  const text = "GeoServer is an open source server that allows users to share and edit geospatial data. The filter does not check its input.";
  assert.equal(impactSentence(text), null);
  assert.equal(summarySentence(text), "The filter does not check its input.");
});

test("a sentence that reports the fix and then says what the flaw allowed is kept", () => {
  const text = "GitLab has remediated an issue in GitLab CE/EE that could have allowed an authenticated user to read secrets.";
  assert.equal(impactSentence(text), text);
});
