const encoder = new TextEncoder();

export function toHex(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (const byte of view) out += byte.toString(16).padStart(2, "0");
  return out;
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  return toHex(await crypto.subtle.sign("HMAC", key, encoder.encode(message)));
}

/**
 * The key a JSON webhook receiver uses to verify deliveries. It is derived from
 * the manage token, so there is nothing extra to store, and sharing it with the
 * receiving service does not reveal the token.
 */
export async function deriveSigningSecret(manageToken: string): Promise<string> {
  return `whsec_${await hmacSha256Hex(manageToken, "whatstopatch-webhook-signing-v1")}`;
}

/** Value of X-WhatsToPatch-Signature: HMAC-SHA256 over "<timestamp>.<raw body>". */
export async function signatureHeader(secret: string, body: string, timestamp: number): Promise<string> {
  return `t=${timestamp},v1=${await hmacSha256Hex(secret, `${timestamp}.${body}`)}`;
}
