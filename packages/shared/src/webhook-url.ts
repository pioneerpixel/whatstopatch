import type { WebhookType } from "./types.ts";

export type WebhookUrlResult =
  | { ok: true; url: string; type: WebhookType }
  | { ok: false; reason: string };

/** Names that only resolve inside a private network, plus reserved test names. */
const BLOCKED_SUFFIXES = [
  "localhost", "local", "internal", "localdomain", "intranet", "private", "corp", "home", "lan",
  "arpa", "test", "invalid", "example", "onion",
];

/** Public DNS services whose names resolve to whatever IP is written in the name. */
const IP_WILDCARD_DNS = ["nip.io", "sslip.io", "xip.io", "localtest.me", "lvh.me", "vcap.me"];

const hasSuffix = (host: string, suffix: string) => host === suffix || host.endsWith(`.${suffix}`);

export function detectWebhookType(url: URL): WebhookType {
  const host = url.hostname.toLowerCase();
  if (host === "hooks.slack.com" || host === "hooks.slack-gov.com") return "slack";
  if (
    /^(?:(?:ptb|canary)\.)?(?:discord|discordapp)\.com$/.test(host) &&
    /^\/api\/(?:v\d+\/)?webhooks\//.test(url.pathname)
  ) {
    return "discord";
  }
  if (
    hasSuffix(host, "webhook.office.com") ||
    hasSuffix(host, "logic.azure.com") ||
    hasSuffix(host, "api.powerplatform.com") ||
    host === "outlook.office.com"
  ) {
    return "teams";
  }
  return "json";
}

/**
 * Accepts only public HTTPS hostnames. The WHATWG URL parser rewrites decimal,
 * hex, octal and shortened IPv4 forms to dotted quads, so checking the parsed
 * hostname covers tricks such as https://2130706433/ and https://0x7f.1/.
 * Deliveries also refuse redirects, so a public host cannot bounce them inward.
 */
export function validateWebhookUrl(input: unknown): WebhookUrlResult {
  if (typeof input !== "string" || input.trim() === "") {
    return { ok: false, reason: "Enter a webhook URL." };
  }
  const raw = input.trim();
  if (raw.length > 2048) return { ok: false, reason: "That webhook URL is too long." };

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: "That is not a valid URL." };
  }
  if (url.protocol !== "https:") return { ok: false, reason: "The webhook URL must start with https://." };
  if (url.username || url.password) {
    return { ok: false, reason: "Remove the username and password from the webhook URL." };
  }
  if (url.port !== "") return { ok: false, reason: "The webhook URL must use the standard HTTPS port." };

  const host = url.hostname.toLowerCase().replace(/\.+$/, "");
  if (host.startsWith("[") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return { ok: false, reason: "Use a hostname, not an IP address." };
  }
  if (!host.includes(".") || BLOCKED_SUFFIXES.some((s) => hasSuffix(host, s))) {
    return { ok: false, reason: "The webhook URL must be reachable from the public internet." };
  }
  if (IP_WILDCARD_DNS.some((s) => hasSuffix(host, s))) {
    return { ok: false, reason: "Hostnames that map to an IP address are not allowed." };
  }

  url.hash = "";
  url.hostname = host;
  return { ok: true, url: url.href, type: detectWebhookType(url) };
}
