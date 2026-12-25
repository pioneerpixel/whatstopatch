import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { describesOnly, withoutAdvice } from "../src/advice.ts";
import { escapeXml, formatPercent, jsonForScript } from "../src/escape.ts";
import { signatureHeader } from "../src/signing.ts";
import { buildAdvisoryUrl, encodeTextFragment } from "../src/text-fragment.ts";
import { MAX_ITEMS_PER_MESSAGE, WEBHOOK_TYPES, type FeedItem } from "../src/types.ts";
import { buildWebhookBody, SAMPLE_ITEM } from "../src/webhook-format.ts";
import { validateWebhookUrl } from "../src/webhook-url.ts";

test("text fragments encode the characters that are syntax in a directive", () => {
  assert.equal(encodeTextFragment("stack-based overflow, A & B"), "stack%2Dbased%20overflow%2C%20A%20%26%20B");
  assert.equal(encodeTextFragment("  two\n words "), "two%20words");
  assert.equal(decodeURIComponent(encodeTextFragment("it's (50%) – done!")), "it's (50%) – done!");
});

test("advisory URLs put UTM parameters in the query, where servers can see them", () => {
  const url = buildAdvisoryUrl("https://vendor.com/a?id=7", "execute arbitrary code", "CVE-2024-21762");
  assert.equal(
    url,
    "https://vendor.com/a?id=7&utm_source=whatstopatch&utm_medium=advisory_link&utm_campaign=cve_runbook" +
      "#:~:text=execute%20arbitrary%20code&text=CVE%2D2024%2D21762",
  );
  assert.equal(new URL(url).searchParams.get("utm_source"), "whatstopatch");
});

test("advisory URLs keep an existing anchor", () => {
  assert.match(buildAdvisoryUrl("https://a.com/notes#10.6p2", "a b c"), /cve_runbook#10\.6p2:~:text=a%20b%20c$/);
  assert.match(buildAdvisoryUrl("https://a.com/notes#x:~:text=old", "new"), /#x:~:text=new$/);
});

test("webhook URLs that could reach a private network are rejected", () => {
  const blocked = [
    "", "nonsense", null, 42,
    "http://hooks.example.com/x", "ftp://a.com", "javascript:alert(1)",
    "https://localhost/x", "https://localhost./x", "https://api.localhost/x",
    "https://printer.local/x", "https://metadata.google.internal/x", "https://intranet/x",
    "https://127.0.0.1/x", "https://10.0.0.5/x", "https://172.16.0.1/x", "https://192.168.1.1/x",
    "https://169.254.169.254/latest/meta-data", "https://8.8.8.8/x",
    "https://2130706433/x", "https://0x7f000001/x", "https://0177.0.0.1/x", "https://127.1/x",
    "https://[::1]/x", "https://[fd00::1]/x", "https://[::ffff:169.254.169.254]/x",
    "https://127.0.0.1.nip.io/x", "https://user:pass@site.com/x", "https://site.com:8443/x",
    `https://site.com/${"a".repeat(2100)}`,
  ];
  for (const url of blocked) assert.equal(validateWebhookUrl(url).ok, false, String(url));
});

test("webhook types are detected from the exact host, not a lookalike", () => {
  const typeOf = (url: string) => {
    const result = validateWebhookUrl(url);
    return result.ok ? result.type : result.reason;
  };
  assert.equal(typeOf("https://hooks.slack.com/services/T/B/x"), "slack");
  assert.equal(typeOf("https://discord.com/api/webhooks/1/x"), "discord");
  assert.equal(typeOf("https://canary.discord.com/api/v10/webhooks/1/x"), "discord");
  assert.equal(typeOf("https://acme.webhook.office.com/webhookb2/x"), "teams");
  assert.equal(typeOf("https://prod-1.westus.logic.azure.com/workflows/x"), "teams");
  assert.equal(typeOf("https://hooks.slack.com.evil.com/x"), "json");
  assert.equal(typeOf("https://discord.com/channels/1"), "json");
  assert.equal(typeOf("https://alerts.acme.com/hook"), "json");
});

test("escapeXml covers all five entities and drops control characters", () => {
  assert.equal(escapeXml(`<a b="c">&'\u0000\u0008x`), "&lt;a b=&quot;c&quot;&gt;&amp;&apos;x");
});

test("jsonForScript cannot close its script element", () => {
  const out = jsonForScript({ a: "</script><script>alert(1)</script>" });
  assert.ok(!out.includes("<"));
  assert.deepEqual(JSON.parse(out), { a: "</script><script>alert(1)</script>" });
});

test("our own text may describe a flaw but never say what to do about it", () => {
  for (const fine of [
    "A flaw in the FortiOS SSL VPN service lets anyone run code on the firewall. No login is needed.",
    "Use after free in the kernel's TCP code lets a local user become root.",
    "The server reads files that should be private, and an attacker can disable the audit log.",
    "The fix for an earlier flaw was incomplete, so TLS 1.3 sessions can still be decrypted.",
    "Next.js skips its middleware when a request has a certain header, so an attacker can get past login checks.",
    "The service listens on 0.0.0.0 and trusts requests that claim to come from 127.0.0.1.",
  ]) assert.equal(describesOnly(fine), true, fine);
  for (const advice of [
    "Attackers can run code. Upgrade to the newest release now.", "Users should block the port.",
    "It is recommended to turn off the web interface.", "Disable the SSL VPN until a patch is available.",
    "The bug is fixed in 7.4.3.", "Affects versions before 7.4.3.", "Attackers can log in. Apply the vendor patch.",
    "A workaround is to remove the module.", "Administrators must restart the service.", "Restart the server.",
    "Please apply the latest security update.", "It is suggested to replace the module.", "The issue has been fixed upstream.",
    "Restrict network access to the management interface.", "Affected devices should be retired and replaced.", "If you cannot upgrade, block the port at the firewall.",
    "Affects 7.4.0 and 7.4.2.", "Version 2.1.4 is not affected.", "FortiOS 7.4.0 through 7.4.2 lets attackers run code.",
  ]) assert.equal(describesOnly(advice), false, advice);
});

test("advice by others is left out and marked, and the rest stays word for word", () => {
  assert.equal(
    withoutAdvice("Foo before 1.2.3 has an overflow in Next.js 15.2.3 mode. It is recommended to upgrade the affected component. Applying a patch is advised. Remote attack is possible."),
    "Foo before 1.2.3 has an overflow in Next.js 15.2.3 mode. […] Remote attack is possible.",
  );
  assert.equal(withoutAdvice("Only a description."), "Only a description.");
});

test("a very high probability is not shown as certain", () => {
  assert.deepEqual([0.9998, 0.9994, 0.1, 1].map(formatPercent), [">99.9%", "99.9%", "10.0%", "100.0%"]);
});

const longest: FeedItem = {
  ...SAMPLE_ITEM,
  title: "T".repeat(200), plain_summary: "*".repeat(480),
  vendor: { source: "S".repeat(50), affected: "_".repeat(400), says: "`".repeat(500), has_more: true }, advisory_url: `https://vendor.com/${"a".repeat(300)}`,
};
const message = (items: FeedItem[]) =>
  ({ kind: "alert", items, siteUrl: "https://site.test", id: "1", createdAt: "2026-01-01T00:00:00Z" }) as const;

test("the largest Discord message stays within the embed limits", () => {
  const body = buildWebhookBody("discord", message(Array(MAX_ITEMS_PER_MESSAGE).fill(longest))) as {
    embeds: { title: string; description: string; fields: { name: string; value: string }[] }[];
  };
  let total = 0;
  for (const embed of body.embeds) {
    assert.ok(embed.title.length <= 256);
    assert.ok(embed.fields.every((f) => f.value.length > 0 && f.value.length <= 1024));
    total += embed.title.length + embed.description.length;
    total += embed.fields.reduce((sum, f) => sum + f.name.length + f.value.length, 0);
  }
  assert.ok(total <= 6000, `total ${total}`);

  const single = buildWebhookBody("discord", message([longest])) as typeof body;
  assert.ok(single.embeds[0]?.fields.every((f) => f.value.length <= 1024));
});

test("Slack sections stay within 3,000 characters and escape mentions", () => {
  const item = { ...longest, title: "<!channel> & more" };
  const body = JSON.stringify(buildWebhookBody("slack", message([item])));
  assert.ok(!body.includes("<!channel>"));
  const { blocks } = JSON.parse(body) as { blocks: { text?: { text: string } }[] };
  assert.ok(blocks.every((b) => (b.text?.text.length ?? 0) <= 3000));
});

test("every format links to the highlighted advisory", () => {
  for (const type of WEBHOOK_TYPES) {
    assert.ok(JSON.stringify(buildWebhookBody(type, message([SAMPLE_ITEM]))).includes(":~:text="), type);
  }
});

test("every format names the vendor next to the vendor's words", () => {
  for (const type of WEBHOOK_TYPES) {
    const quoted = JSON.stringify(buildWebhookBody(type, message([SAMPLE_ITEM])));
    assert.match(quoted, /Upgrade to FortiOS version 7\.4\.3/, type);
    assert.match(quoted, type === "json" ? /"source":"Fortinet"/ : /Quoted from Fortinet/, type);
    const unquoted = JSON.stringify(buildWebhookBody(type, message([{ ...SAMPLE_ITEM, vendor: null }])));
    assert.doesNotMatch(unquoted, /Quoted|according to|pgrade/, type);
  }
});

test("a welcome message shows no vulnerability, and a test says that it is an example", () => {
  for (const type of WEBHOOK_TYPES) {
    const welcome = JSON.stringify(buildWebhookBody(type, { ...message([]), kind: "welcome" }));
    assert.doesNotMatch(welcome, /CVE-|null,null|NaN|Infinity/, type);
    if (type === "json") continue;
    assert.match(welcome, /alerts are on/, type);
    assert.match(JSON.stringify(buildWebhookBody(type, { ...message([SAMPLE_ITEM]), kind: "test" })), /This is an example/, type);
  }
});

test("the signature header can be verified with a standard HMAC", async () => {
  const header = await signatureHeader("whsec_x", '{"a":1}', 1700000000);
  const expected = createHmac("sha256", "whsec_x").update('1700000000.{"a":1}').digest("hex");
  assert.equal(header, `t=1700000000,v1=${expected}`);
});
