import { dispatchAlerts } from "./lib/dispatch.ts";
import { loadState, loadVulnerabilities } from "./lib/state.ts";

/** Runs after a deploy, so that every link in an alert already works. */
const { API_BASE_URL, INTERNAL_SYNC_SECRET } = process.env;
const [state, vulns] = await Promise.all([loadState(), loadVulnerabilities()]);
const pending = Object.keys(state.pending_alerts).flatMap((id) => vulns.get(id) ?? []);

if (pending.length === 0) console.log("No alerts to send.");
else if (API_BASE_URL && INTERNAL_SYNC_SECRET) await dispatchAlerts(API_BASE_URL, INTERNAL_SYNC_SECRET, pending);
else console.warn("Alerts not sent: API_BASE_URL or INTERNAL_SYNC_SECRET is not set.");
