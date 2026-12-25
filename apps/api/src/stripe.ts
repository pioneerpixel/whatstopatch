import type { Env } from "./env.ts";

const API = "https://api.stripe.com/v1";
const API_VERSION = "2024-06-20";
const TOLERANCE_SECONDS = 300;

export async function stripeRequest<T>(
  env: Env,
  method: "GET" | "POST",
  path: string,
  params: Record<string, string> = {},
  idempotencyKey?: string,
): Promise<T> {
  const response = await fetch(`${API}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
      "Stripe-Version": API_VERSION,
      ...(method === "POST" ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
      ...(idempotencyKey ? { "Idempotency-Key": idempotencyKey } : {}),
    },
    ...(method === "POST" ? { body: new URLSearchParams(params).toString() } : {}),
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) {
    const failure = (await response.json().catch(() => null)) as { error?: { code?: string; type?: string } } | null;
    throw new Error(
      `Stripe ${method} ${path} failed: HTTP ${response.status} ${failure?.error?.code ?? failure?.error?.type ?? ""}`,
    );
  }
  return (await response.json()) as T;
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[0-9a-f]{64}$/i.test(hex)) return null;
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

/** Checks a Stripe-Signature header. crypto.subtle.verify compares in constant time. */
export async function verifyStripeSignature(
  payload: string,
  header: string | null,
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<boolean> {
  if (!header || !secret) return false;
  let timestamp = "";
  const signatures: string[] = [];
  for (const part of header.split(",")) {
    const [key, value = ""] = part.trim().split("=", 2);
    if (key === "t") timestamp = value;
    // Stripe sends one v1 per active secret while an endpoint secret is rotated.
    else if (key === "v1") signatures.push(value);
  }
  if (!/^\d+$/.test(timestamp) || Math.abs(nowSeconds - Number(timestamp)) > TOLERANCE_SECONDS) return false;

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"],
  );
  const signed = encoder.encode(`${timestamp}.${payload}`);
  for (const signature of signatures) {
    const bytes = hexToBytes(signature);
    if (bytes && (await crypto.subtle.verify("HMAC", key, bytes, signed))) return true;
  }
  return false;
}
