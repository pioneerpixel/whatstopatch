import { siteUrl, type Env } from "./env.ts";

const MAX_BODY_BYTES = 64 * 1024;

/** An error whose message is safe to show to the caller. */
export class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}

export function withCors(request: Request, env: Env, response: Response): Response {
  if (response.headers.has("Access-Control-Allow-Origin")) return response;
  const origin = request.headers.get("Origin");
  const allowed = origin !== null && origin === new URL(siteUrl(env)).origin;
  const headers = new Headers(response.headers);
  headers.append("Vary", "Origin");
  if (allowed) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Authorization, Content-Type");
    headers.set("Access-Control-Max-Age", "86400");
  }
  return new Response(response.body, { status: response.status, headers });
}

export async function readBody(request: Request): Promise<string> {
  if (Number(request.headers.get("Content-Length") ?? 0) > MAX_BODY_BYTES) {
    throw new HttpError(413, "The request is too large.");
  }
  const body = await request.text();
  if (body.length > MAX_BODY_BYTES) throw new HttpError(413, "The request is too large.");
  return body;
}

export async function readJson(request: Request): Promise<Record<string, unknown>> {
  let value: unknown;
  try {
    value = JSON.parse(await readBody(request));
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, "The request body is not valid JSON.");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new HttpError(400, "The request body must be a JSON object.");
  }
  return value as Record<string, unknown>;
}

export function bearerToken(request: Request): string | null {
  return /^Bearer (\S+)$/i.exec(request.headers.get("Authorization") ?? "")?.[1] ?? null;
}

/** For routes that make Stripe, Resend or a webhook do something for the caller. */
export async function isRateLimited(request: Request, env: Env): Promise<boolean> {
  const { success } = await env.RATE_LIMITER.limit({ key: clientNetworkOf(request) });
  return !success;
}

export const clientNetworkOf = (request: Request) => clientNetwork(request.headers.get("CF-Connecting-IP") ?? "unknown");

/** An IPv6 customer can get a whole /48, so counting single addresses would limit nobody. */
function clientNetwork(ip: string): string {
  if (!ip.includes(":")) return ip;
  const [start = "", end] = ip.split("::");
  const groups = start.split(":").filter(Boolean);
  // "::" stands for as many zero groups as are missing.
  if (end !== undefined) while (groups.length < 3) groups.push("0");
  return `${groups.slice(0, 3).join(":")}::/48`;
}

/** Compares SHA-256 digests, so timing reveals neither the content nor the length. */
export async function secretsMatch(a: string, b: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [x, y] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  const left = new Uint8Array(x);
  const right = new Uint8Array(y);
  let difference = 0;
  for (let i = 0; i < left.length; i++) difference |= (left[i] ?? 0) ^ (right[i] ?? 0);
  return difference === 0;
}

export function log(level: "info" | "error", event: string, details: Record<string, unknown> = {}): void {
  console[level](JSON.stringify({ event, ...details }));
}
