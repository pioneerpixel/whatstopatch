import assert from "node:assert/strict";
import { test } from "node:test";
import { createHarness, SITE } from "./harness.ts";

test("visits and outbound clicks add up to daily totals, and nothing else is stored", async () => {
  const h = createHarness();
  const hit = (body: unknown, origin = SITE) => h.request("POST", "/api/hit", { body, headers: { Origin: origin } });
  await hit({ kind: "visit", key: "rss" });
  await hit({ kind: "visit", key: "rss" });
  await hit({ kind: "visit", key: "made-up" });
  await hit({ kind: "out", key: "nvd.nist.gov" });
  await hit({ kind: "out", key: "tracker.example" });
  await hit({ kind: "visit", key: "slack" }, "https://elsewhere.test");
  assert.deepEqual(h.db.prepare("SELECT kind, key, count FROM hits ORDER BY kind, key").all().map((row) => ({ ...row })), [
    { kind: "out", key: "nist.gov", count: 1 },
    { kind: "out", key: "other", count: 1 },
    { kind: "visit", key: "rss", count: 2 },
  ]);
});
