import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { deriveSigningSecret } from "@whatstopatch/shared/signing";
import type { FeedItem } from "@whatstopatch/shared/types";
import { SAMPLE_ITEM } from "@whatstopatch/shared/webhook-format";
import { API, createHarness, SITE, SYNC_SECRET, type OutgoingCall } from "./harness.ts";

const TOKEN = `wtp_${"a".repeat(43)}`;
const auth = (token = TOKEN) => ({ Authorization: `Bearer ${token}` });
const reply = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status });
const item = (over: Partial<FeedItem> = {}): FeedItem =>
  ({ ...SAMPLE_ITEM, product_slugs: ["nginx"], signal_at: new Date().toISOString(), ...over });
const isWebhook = (c: OutgoingCall) => c.url.startsWith("https://alerts.acme.com/");

test("CORS allows the site and nothing else", async () => {
  const h = createHarness();
  const allowedOrigin = async (origin: string) => {
    const res = await h.request("OPTIONS", "/api/checkout", { headers: { Origin: origin } });
    assert.equal(res.status, 204);
    return res.headers.get("Access-Control-Allow-Origin");
  };
  assert.equal(await allowedOrigin(SITE), SITE);
  assert.equal(await allowedOrigin("https://evil.test"), null);
  assert.equal(await allowedOrigin("http://localhost:4321"), null);
  assert.equal((await h.request("GET", "/api/nope")).status, 404);
  assert.equal((await h.request("GET", "/api/checkout")).status, 405);
});

test("checkout stores nothing until Stripe confirms the payment", async () => {
  let metadata: Record<string, string> = {};
  const h = createHarness((c) => {
    if (c.url.includes("/checkout/sessions")) return reply({ url: "https://checkout.stripe.com/c/pay/1" });
    if (c.url.includes("/v1/subscriptions/")) return reply({ id: "sub_s", status: "active", customer: "cus_9", metadata });
    return undefined;
  });
  // Longer than one Stripe metadata value may be.
  const webhook_url = `https://hooks.slack.com/services/T/B/${"x".repeat(1_200)}`;
  const res = await h.request("POST", "/api/checkout", {
    body: { webhook_url, stack_slugs: ["nginx", "docker", "nginx", "bogus"] },
  });
  assert.deepEqual(await res.json(), { url: "https://checkout.stripe.com/c/pay/1" });
  const params = new URLSearchParams(h.calls[0]?.body);
  assert.equal(params.get("mode"), "subscription");
  assert.equal(params.get("line_items[0][price]"), "price_1");
  assert.equal(params.get("success_url"), `${SITE}/success?session_id={CHECKOUT_SESSION_ID}`);

  assert.equal(h.db.prepare("SELECT * FROM subscriptions").all().length, 0);
  const session = async () => (await h.request("GET", "/api/checkout/session?session_id=cs_test_1234567890")).json();
  assert.deepEqual(await session(), { manage_token: null });

  metadata = Object.fromEntries([...params].flatMap(([key, value]) => {
    const name = /^subscription_data\[metadata\]\[(\w+)\]$/.exec(key)?.[1];
    return name ? [[name, value]] : [];
  }));
  assert.ok(Object.values(metadata).every((value) => value.length <= 500));
  await h.stripeEvent(completed("evt_1", "cs_test_1234567890"));

  const row = h.db.prepare("SELECT * FROM subscriptions").get() as Record<string, string>;
  assert.equal(row.status, "active");
  assert.equal(row.webhook_url, webhook_url);
  assert.equal(row.webhook_type, "slack");
  assert.equal(row.stack_slugs, '["docker","nginx"]');
  assert.match(row.manage_token ?? "", /^wtp_[\w-]{43}$/);
  assert.ok(h.calls.every((c) => !c.body.includes(row.manage_token ?? "missing")), "the token goes to nobody else");
  assert.deepEqual(await session(), { manage_token: row.manage_token, stack_slugs: ["docker", "nginx"], webhook_type: "slack" });
});

test("checkout rejects unsafe webhook URLs and empty stacks before calling Stripe", async () => {
  const h = createHarness();
  for (const body of [
    { webhook_url: "https://169.254.169.254/", stack_slugs: ["nginx"] },
    { webhook_url: "http://alerts.acme.com/", stack_slugs: ["nginx"] },
    { webhook_url: "https://alerts.acme.com/", stack_slugs: [] },
    { webhook_url: "https://alerts.acme.com/", stack_slugs: "nginx" },
    "not json",
  ]) assert.equal((await h.request("POST", "/api/checkout", { body })).status, 400);
  assert.equal(h.calls.length, 0);
});

const subscription = (status: string) => (c: OutgoingCall) => (c.url.includes("/v1/subscriptions/")
  ? reply({ id: "sub_s", status, customer: "cus_9", metadata: ORDER }) : undefined);
const ORDER = { wtp_subscription_id: "sub-1", wtp_webhook_0: "https://alerts.acme.com/hook", wtp_stack_0: "nginx" };
const completed = (id = "evt_1", session = "cs_test_1234567890") => ({
  id, type: "checkout.session.completed",
  data: { object: { id: session, subscription: "sub_s", customer_details: { email: "New@Site.test" } } },
});

test("payment activates once: retries and later events do not send a second welcome", async () => {
  const h = createHarness(subscription("active"));
  assert.equal((await h.stripeEvent(completed())).status, 200);
  const row = h.db.prepare("SELECT * FROM subscriptions").get() as Record<string, string>;
  assert.equal(row.status, "active");
  assert.equal(row.subscriber_email, "new@site.test");
  assert.equal(row.stripe_customer_id, "cus_9");
  assert.equal(h.calls.filter(isWebhook).length, 1);
  assert.match(h.calls.find(isWebhook)?.body ?? "", /"type":"vulnerability\.welcome".*"vulnerabilities":\[\]/, "no old CVE looks like an alert");

  assert.deepEqual(await (await h.stripeEvent(completed())).json(), { received: true, duplicate: true });
  await h.stripeEvent({ id: "evt_2", type: "customer.subscription.updated", data: { object: { id: "sub_s" } } });
  assert.equal(h.calls.filter(isWebhook).length, 1);

  const session = (await (await h.request("GET", "/api/checkout/session?session_id=cs_test_1234567890")).json()) as { manage_token: string };
  assert.equal(session.manage_token, row.manage_token);
  h.db.exec(`UPDATE subscriptions SET created_at = '${new Date(Date.now() - 61 * 60_000).toISOString()}'`);
  assert.equal((await h.request("GET", "/api/checkout/session?session_id=cs_test_1234567890")).status, 410);
});

test("events that arrive out of order still activate, and cancellation is recorded", async () => {
  let status = "active";
  const h = createHarness((c) => subscription(status)(c));
  await h.stripeEvent({ id: "evt_a", type: "customer.subscription.updated", data: { object: { id: "sub_s" } } });
  await h.stripeEvent(completed("evt_b"));
  assert.equal(h.calls.filter(isWebhook).length, 1);
  status = "canceled";
  await h.stripeEvent({ id: "evt_c", type: "customer.subscription.deleted", data: { object: { id: "sub_s" } } });
  const row = h.db.prepare("SELECT status, subscriber_email FROM subscriptions").get() as Record<string, string>;
  assert.deepEqual({ ...row }, { status: "canceled", subscriber_email: "new@site.test" });
});

test("a failed event is not recorded, so Stripe's retry can succeed", async () => {
  let up = false;
  const h = createHarness((c) => (up ? subscription("active")(c) : reply({}, 500)));
  assert.equal((await h.stripeEvent(completed())).status, 500);
  assert.equal(h.db.prepare("SELECT * FROM subscriptions").all().length, 0);
  up = true;
  assert.deepEqual(await (await h.stripeEvent(completed())).json(), { received: true });
  assert.equal((h.db.prepare("SELECT status FROM subscriptions").get() as { status: string }).status, "active");
});

test("a later payment event keeps what the customer changed, and foreign subscriptions are ignored", async () => {
  const h = createHarness(subscription("active"));
  h.addSubscription({ webhook_url: "https://alerts.acme.com/new", stack_slugs: '["redis"]' });
  await h.stripeEvent({ id: "evt_r", type: "customer.subscription.updated", data: { object: { id: "sub_s" } } });
  const row = h.db.prepare("SELECT webhook_url, stack_slugs, manage_token FROM subscriptions").get();
  assert.deepEqual({ ...row }, { webhook_url: "https://alerts.acme.com/new", stack_slugs: '["redis"]', manage_token: TOKEN });

  const other = createHarness((c) => (c.url.includes("/v1/subscriptions/")
    ? reply({ id: "sub_x", status: "active", customer: "cus_x", metadata: {} }) : undefined));
  assert.equal((await other.stripeEvent(completed())).status, 200);
  assert.equal(other.db.prepare("SELECT * FROM subscriptions").all().length, 0);
});

test("Stripe signatures must be valid and recent", async () => {
  const h = createHarness();
  assert.equal((await h.stripeEvent(completed(), { secret: "wrong" })).status, 400);
  assert.equal((await h.stripeEvent(completed(), { age: 301 })).status, 400);
  assert.equal((await h.request("POST", "/api/webhooks/stripe", { body: "{}" })).status, 400);
  assert.equal(h.calls.length, 0);
});

test("the manage token reads, updates and tests a subscription", async () => {
  const h = createHarness();
  h.addSubscription();
  assert.equal((await h.request("GET", "/api/manage")).status, 401);
  assert.equal((await h.request("GET", "/api/manage", { headers: auth(`wtp_${"b".repeat(43)}`) })).status, 401);
  assert.equal((await h.request("GET", `/api/manage?token=${TOKEN}`)).status, 200);

  const update = (body: unknown) => h.request("PUT", "/api/manage", { headers: auth(), body });
  assert.equal((await update({ webhook_url: "https://10.0.0.1/" })).status, 400);
  assert.equal((await update({ stack_slugs: ["bogus"] })).status, 400);
  const changed = (await (await update({ stack_slugs: ["redis"], webhook_url: "https://discord.com/api/webhooks/1/x" })).json()) as Record<string, unknown>;
  assert.deepEqual(changed.stack_slugs, ["redis"]);
  assert.equal(changed.webhook_type, "discord");
  assert.equal(changed.signing_secret, null);

  assert.equal((await h.request("POST", "/api/manage/test", { headers: auth() })).status, 200);
  assert.equal(h.calls.at(-1)?.url, "https://discord.com/api/webhooks/1/x");
  assert.equal(h.calls.at(-1)?.redirect, "manual");
});

test("a failing webhook is reported by the test ping", async () => {
  const h = createHarness(() => new Response("", { status: 302, headers: { Location: "https://10.0.0.1/" } }));
  h.addSubscription();
  const res = await h.request("POST", "/api/manage/test", { headers: auth() });
  assert.equal(res.status, 502);
  assert.match(((await res.json()) as { error: string }).error, /HTTP 302/);
  assert.equal(h.calls.length, 1);
});

test("the billing portal opens for the token's own customer", async () => {
  const h = createHarness(() => reply({ url: "https://billing.stripe.com/p/1" }));
  h.addSubscription();
  const res = await h.request("POST", "/api/portal", { headers: auth() });
  assert.deepEqual(await res.json(), { url: "https://billing.stripe.com/p/1" });
  assert.equal(new URLSearchParams(h.calls[0]?.body).get("customer"), "cus_1");
  assert.equal((await h.request("POST", "/api/portal")).status, 401);
});

test("recovery answers the same for everyone and emails at most once per 6 hours", async () => {
  const h = createHarness();
  h.addSubscription();
  const recover = async (email: unknown) => (await h.request("POST", "/api/manage/recover", { body: { email } })).json();
  const answers = [await recover("nobody@site.test"), await recover("garbage"), await recover(5), await recover(" A@site.test ")];
  assert.ok(answers.every((a) => JSON.stringify(a) === '{"ok":true}'));
  await recover("a@site.test");
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0]?.url, "https://api.resend.com/emails");
  assert.ok(h.calls[0]?.body.includes(`${SITE}/manage?token=${TOKEN}`));
});

test("a customer whose card failed can still get the link back, but not one who canceled", async () => {
  const h = createHarness();
  for (const status of ["past_due", "unpaid", "paused", "canceled"]) {
    h.addSubscription({ id: status, manage_token: `token-${status}`, status, subscriber_email: `${status}@site.test` });
    await h.request("POST", "/api/manage/recover", { body: { email: `${status}@site.test` } });
  }
  assert.deepEqual(h.calls.map((c) => /token-(\w+)/.exec(c.body)?.[1]), ["past_due", "unpaid", "paused"]);
});

test("one address cannot flood checkout or recovery", async () => {
  const h = createHarness();
  h.addSubscription();
  const headers = { "CF-Connecting-IP": "203.0.113.7" };
  for (let i = 0; i < 10; i++) {
    assert.equal((await h.request("POST", "/api/checkout", { headers, body: {} })).status, 400);
  }
  const limited = await h.request("POST", "/api/checkout", { headers, body: {} });
  assert.equal(limited.status, 429);

  const recovery = await h.request("POST", "/api/manage/recover", { headers, body: { email: "a@site.test" } });
  assert.equal(recovery.status, 200, "still gives nothing away");
  assert.deepEqual(await recovery.json(), { ok: true });
  assert.equal(h.calls.length, 0, "but sends no email");

  const other = { "CF-Connecting-IP": "203.0.113.8" };
  assert.equal((await h.request("POST", "/api/checkout", { headers: other, body: {} })).status, 400);

  const v6 = async (ip: string) => (await h.request("POST", "/api/checkout", { headers: { "CF-Connecting-IP": ip }, body: {} })).status;
  for (let i = 0; i < 10; i++) assert.equal(await v6(`2001:db8:0:${i}:a:b:c:d`), 400);
  assert.equal(await v6("2001:db8::5"), 429, "the same network in its short form");
  assert.equal(await v6("2001:db8:1::5"), 400, "another network");
});

const dispatch = (h: ReturnType<typeof createHarness>, items: FeedItem[], cursor?: string | null) =>
  h.request("POST", "/api/internal/dispatch-alerts", { headers: auth(SYNC_SECRET), body: { items, cursor } });

test("dispatch needs the secret and valid items", async () => {
  const h = createHarness();
  const path = "/api/internal/dispatch-alerts";
  assert.equal((await h.request("POST", path, { body: { items: [item()] } })).status, 401);
  assert.equal((await h.request("POST", path, { headers: auth("wrong"), body: { items: [item()] } })).status, 401);
  assert.equal((await dispatch(h, [])).status, 400);
  assert.equal((await dispatch(h, [{ ...item(), cve_id: "x" }])).status, 400);
  assert.equal((await dispatch(h, [{ ...item(), vendor: { source: "Fortinet" } as FeedItem["vendor"] }])).status, 400);
  assert.equal((await dispatch(h, [item({ vendor: null })])).status, 200);
  assert.equal((await dispatch(h, Array(6).fill(item()))).status, 400);
});

test("dispatch reaches matching paid subscribers once, and again when CISA lists the CVE", async () => {
  const h = createHarness();
  h.addSubscription();
  h.addSubscription({ id: "sub-2", manage_token: "t2", stack_slugs: '["redis"]' });
  h.addSubscription({ id: "sub-3", manage_token: "t3", status: "canceled" });
  h.addSubscription({ id: "sub-4", manage_token: "t4", status: "past_due" });

  const first = item({ is_kev: false });
  assert.deepEqual(await (await dispatch(h, [first])).json(), { delivered: 1, failed: 0, skipped: 0, next_cursor: null });
  assert.deepEqual(await (await dispatch(h, [first])).json(), { delivered: 0, failed: 0, skipped: 1, next_cursor: null });
  assert.deepEqual(await (await dispatch(h, [item({ is_kev: true })])).json(), { delivered: 1, failed: 0, skipped: 0, next_cursor: null });

  const call = h.calls[0];
  assert.ok(call);
  const [t, v1] = (call.headers.get("X-WhatsToPatch-Signature") ?? "").split(",").map((p) => p.split("=")[1]);
  const secret = await deriveSigningSecret(TOKEN);
  assert.equal(v1, createHmac("sha256", secret).update(`${t}.${call.body}`).digest("hex"));
  assert.ok(call.body.includes(":~:text="));
});

test("new subscribers do not get alerts from days before they signed up", async () => {
  const h = createHarness();
  h.addSubscription();
  const hoursAgo = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString();
  const result = async (over: Partial<FeedItem>) => (await (await dispatch(h, [item(over)])).json()) as { delivered: number };
  assert.equal((await result({ cve_id: "CVE-2026-3001", signal_at: hoursAgo(30) })).delivered, 0);
  assert.equal((await result({ cve_id: "CVE-2026-3002", signal_at: hoursAgo(20) })).delivered, 1);
});

test("a failed delivery is counted and retried on the next dispatch", async () => {
  let status = 500;
  const h = createHarness(() => new Response("", { status }));
  h.addSubscription();
  assert.equal(((await (await dispatch(h, [item()])).json()) as { failed: number }).failed, 1);
  status = 200;
  assert.equal(((await (await dispatch(h, [item()])).json()) as { delivered: number }).delivered, 1);
});

test("dispatch pages through subscribers within the subrequest limit", async () => {
  const h = createHarness();
  for (let i = 0; i < 65; i++) {
    h.addSubscription({ id: `s${String(i).padStart(3, "0")}`, manage_token: `t${i}`, webhook_url: `https://alerts.acme.com/${i}` });
  }
  let cursor: string | null = null;
  let pages = 0;
  do {
    const before = h.calls.length;
    const page = (await (await dispatch(h, [item()], cursor)).json()) as { next_cursor: string | null };
    assert.ok(h.calls.length - before <= 50);
    cursor = page.next_cursor;
    pages++;
  } while (cursor);
  assert.equal(pages, 3);
  assert.equal(new Set(h.calls.map((c) => c.url)).size, 65);
});

test("RSS is escaped, filtered, well formed and cached", async () => {
  const items = [
    item({ title: `<script>"x" & 'y'</script>`, plain_summary: "a < b && c ]]>" }),
    item({ cve_id: "CVE-2026-2222", product_slugs: ["redis"] }),
  ];
  const h = createHarness((c) => (c.url === `${SITE}/feed.json` ? reply({ generated_at: "", items }) : undefined));
  const res = await h.request("GET", "/api/rss?stack=nginx,docker,nginx");
  const xml = await res.text();
  assert.match(res.headers.get("Content-Type") ?? "", /application\/rss\+xml/);
  assert.equal(res.headers.get("Cache-Control"), "public, max-age=900");
  assert.ok(xml.includes("&lt;script&gt;&quot;x&quot; &amp; &apos;y&apos;&lt;/script&gt;"));
  assert.ok(!xml.includes("<script>") && !xml.includes("CVE-2026-2222"));
  assert.equal(xml.replace(/&(?:amp|lt|gt|quot|apos);/g, "").includes("&"), false);
  assert.ok(xml.includes(`href="${API}/api/rss?stack=docker,nginx"`));
  assert.match(xml, /Affected, according to Fortinet:.*Quoted from Fortinet:.*Upgrade to FortiOS version 7\.4\.3/);

  await h.request("GET", "/api/rss?stack=docker,nginx");
  assert.equal(h.calls.length, 1, "the same stack in another order is served from cache");
  assert.equal((await h.request("GET", "/api/rss?stack=bogus")).status, 400);
  assert.ok((await (await h.request("GET", "/api/rss")).text()).includes("CVE-2026-2222"));
});

test("the cron asks GitHub to sync and forgets old Stripe events", async () => {
  const h = createHarness();
  const old = new Date(Date.now() - 40 * 86_400_000).toISOString();
  h.addSubscription({ created_at: old });
  h.db.prepare("INSERT INTO stripe_events VALUES ('evt_old', ?)").run(old);
  await h.cron();
  assert.equal(h.calls[0]?.url, "https://api.github.com/repos/acme/wtp/dispatches");
  assert.equal(h.calls[0]?.body, '{"event_type":"sync-vulns"}');
  assert.equal(h.calls[0]?.headers.get("User-Agent"), "WhatsToPatch-Cron");
  assert.equal(h.db.prepare("SELECT * FROM subscriptions").all().length, 1);
  assert.equal(h.db.prepare("SELECT * FROM stripe_events").all().length, 0);

  const failing = createHarness(() => new Response("", { status: 401 }));
  await assert.rejects(failing.cron(), /HTTP 401/);
});
