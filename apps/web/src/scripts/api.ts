import { API_BASE_URL } from "../lib/config.ts";

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export async function api<T>(
  path: string,
  options: { method?: "GET" | "POST" | "PUT"; body?: unknown; token?: string } = {},
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method: options.method ?? "GET",
      headers: {
        ...(options.body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(options.token ? { Authorization: `Bearer ${options.token}` } : {}),
      },
      ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
    });
  } catch {
    throw new ApiError(0, "Could not reach the server. Check your connection and try again.");
  }
  const data = (await response.json().catch(() => null)) as (T & { error?: string }) | null;
  if (!response.ok || data === null) {
    throw new ApiError(response.status, data?.error ?? "The server gave an unexpected answer. Try again in a minute.");
  }
  return data;
}

/** Only ever leaves the site for a Stripe page. */
export function goToStripe(target: string): void {
  const url = new URL(target);
  if (url.protocol !== "https:" || !/(?:^|\.)stripe\.com$/.test(url.hostname)) {
    throw new Error("The payment page address was not valid. Try again.");
  }
  window.location.assign(url.href);
}
