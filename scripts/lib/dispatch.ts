import { toFeedItem, type Vulnerability } from "@whatstopatch/shared/schema";
import { MAX_ITEMS_PER_MESSAGE, type DispatchRequest, type DispatchResponse } from "@whatstopatch/shared/types";

/**
 * Sends alerts page by page. Workflow logs are public, so this never prints how
 * many subscribers there are or whether a delivery failed. The Worker's own
 * private log has those details.
 */
export async function dispatchAlerts(apiBaseUrl: string, secret: string, vulns: Vulnerability[]): Promise<void> {
  const endpoint = `${apiBaseUrl.replace(/\/+$/, "")}/api/internal/dispatch-alerts`;
  for (let i = 0; i < vulns.length; i += MAX_ITEMS_PER_MESSAGE) {
    const chunk = vulns.slice(i, i + MAX_ITEMS_PER_MESSAGE);
    let cursor: string | null = null;
    try {
      do {
        const body: DispatchRequest = { items: chunk.map(toFeedItem), cursor };
        const response = await fetch(endpoint, {
          method: "POST",
          headers: { Authorization: `Bearer ${secret}`, "Content-Type": "application/json" },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(120_000),
        });
        if (!response.ok) throw new Error(`the alert endpoint answered with HTTP ${response.status}`);
        cursor = ((await response.json()) as DispatchResponse).next_cursor;
      } while (cursor);
    } catch (error) {
      console.error(`Alerts not sent: ${error instanceof Error ? error.message : String(error)}`);
    }
    console.log(`Alerts processed for ${chunk.map((v) => v.cve_id).join(", ")}`);
  }
}
