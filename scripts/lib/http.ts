export const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Exponential backoff with full jitter, so parallel clients do not retry in step. */
export function backoffDelay(attempt: number, baseMs = 2_000, maxMs = 60_000): number {
  return Math.round(Math.random() * Math.min(maxMs, baseMs * 2 ** attempt)) + 500;
}

const USER_AGENT = "Mozilla/5.0 (compatible; vulnerability-feed-sync/1.0)";
const RETRYABLE = new Set([403, 408, 425, 429, 500, 502, 503, 504]);

export interface Page { data: unknown; next: string | null }

/** Reads JSON, and the address of the next page if the server names one. */
export async function fetchPage(url: string, headers: Record<string, string> = {}, attempts = 4): Promise<Page> {
  let lastError = new Error(`No attempt was made for ${url}`);
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (attempt > 0) await sleep(backoffDelay(attempt));
    try {
      const response = await fetch(url, {
        headers: { Accept: "application/json", "User-Agent": USER_AGENT, ...headers },
        signal: AbortSignal.timeout(60_000),
      });
      if (response.ok) {
        const next = /<([^>]+)>;\s*rel="next"/.exec(response.headers.get("Link") ?? "")?.[1] ?? null;
        return { data: await response.json(), next };
      }
      await response.body?.cancel();
      lastError = new Error(`${new URL(url).host} answered with HTTP ${response.status}`);
      if (!RETRYABLE.has(response.status)) break;
    } catch (error) {
      lastError = error instanceof Error ? error : new Error(String(error));
    }
  }
  throw lastError;
}

export const fetchJson = async (url: string, headers: Record<string, string> = {}, attempts = 4): Promise<unknown> =>
  (await fetchPage(url, headers, attempts)).data;
