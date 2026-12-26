import { signalLabels, truncate } from "./escape.ts";
import { shorten } from "./highlight.ts";
import { buildAdvisoryUrl, taggedSiteUrl } from "./text-fragment.ts";
import type { FeedItem, VisitSource, WebhookType } from "./types.ts";

export type MessageKind = "alert" | "welcome" | "test";

export interface WebhookMessage {
  kind: MessageKind;
  items: FeedItem[];
  siteUrl: string;
  /** Unique per delivery, so JSON receivers can ignore repeats. */
  id: string;
  createdAt: string;
}

const RED = 0xc4161c;
const AMBER = 0xb87900;

export function signalLine(item: FeedItem): string {
  const parts: string[] = [];
  if (item.is_kev) parts.push(signalLabels.kev);
  if (!item.is_kev && item.epss !== null) parts.push(signalLabels.epss(item.epss));
  if (item.cvss !== null) parts.push(signalLabels.cvss(item.cvss));
  return parts.join(", ");
}

function headline({ kind, items }: WebhookMessage): string {
  if (kind === "welcome") return "WhatsToPatch alerts are on";
  if (kind === "test") return "WhatsToPatch test alert";
  return items.length === 1 ? "1 new vulnerability in your stack" : `${items.length} new vulnerabilities in your stack`;
}

function intro({ kind }: WebhookMessage): string | null {
  if (kind === "welcome") return "You will get a message here when a vulnerability in your stack is exploited or high-risk.";
  if (kind === "test") return "Your webhook works. This is an example, not a new vulnerability.";
  return null;
}

const runbookUrl = (msg: WebhookMessage, item: FeedItem, source: VisitSource) =>
  taggedSiteUrl(`${msg.siteUrl}/cve/${item.cve_id}`, source);
const advisoryUrl = (item: FeedItem) =>
  buildAdvisoryUrl(item.advisory_url, item.vendor_highlight_phrase, item.cve_id);

/** The vendor's own words, always with the vendor's name on them. */
export function vendorLines({ vendor }: FeedItem): { label: string; text: string }[] {
  if (!vendor) return [];
  return [
    ...(vendor.affected ? [{ label: `Affected, according to ${vendor.source}`, text: vendor.affected }] : []),
    ...(vendor.says ? [{ label: `Quoted from ${vendor.source}`, text: `“${vendor.says}”` }] : []),
    ...(vendor.has_more ? [{ label: "More from vendors", text: "Its page has more vendor notices." }] : []),
  ];
}

const slackEscape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const slackLink = (url: string, label: string) =>
  `<${url.replace(/&/g, "&amp;").replace(/\|/g, "%7C").replace(/>/g, "%3E")}|${label}>`;

/** Many titles are the description itself, which would print it twice. */
const repeatsTitle = (item: FeedItem) => item.title === item.plain_summary && item.title.length <= 90;

function slackBody(msg: WebhookMessage) {
  const blocks: unknown[] = [
    { type: "header", text: { type: "plain_text", text: headline(msg) } },
  ];
  const lead = intro(msg);
  if (lead) blocks.push({ type: "section", text: { type: "mrkdwn", text: lead } });
  for (const item of msg.items) {
    blocks.push(
      { type: "divider" },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          // Stops Slack from turning addresses inside the text into links.
          verbatim: true,
          text: [
            `*${slackLink(runbookUrl(msg, item, "slack"), item.cve_id)}* ${slackEscape(truncate(item.title, 160))}`,
            `*${signalLine(item)}*`,
            ...(repeatsTitle(item) ? [] : [slackEscape(truncate(item.plain_summary, 480))]),
            ...vendorLines(item).map(({ label, text }) => `*${slackEscape(label)}:* ${slackEscape(text)}`),
            `${slackLink(advisoryUrl(item), "Open the official source")}`,
          ].join("\n"),
        },
      },
    );
  }
  return { text: headline(msg), blocks };
}

const discordEscape = (s: string) => s.replace(/([\\*_~`|>[\]])/g, "\\$1");

function discordBody(msg: WebhookMessage) {
  const lead = intro(msg);
  // Discord allows 6,000 characters for all embeds together.
  const room = Math.floor(750 / Math.max(1, msg.items.length));
  return {
    username: "WhatsToPatch",
    content: lead ? `**${headline(msg)}**\n${lead}` : `**${headline(msg)}**`,
    allowed_mentions: { parse: [] as string[] },
    embeds: msg.items.map((item) => {
      const link = `[Open the official source](${advisoryUrl(item)})`;
      return {
        title: truncate(`${item.cve_id}: ${item.title}`, 110),
        url: runbookUrl(msg, item, "discord"),
        color: item.is_kev ? RED : AMBER,
        ...(repeatsTitle(item) ? {} : { description: discordEscape(shorten(item.plain_summary, 200)) }),
        fields: [
          { name: "Signal", value: signalLine(item) || "High risk", inline: false },
          ...vendorLines(item).map(({ label, text }) => ({ name: label, value: truncate(discordEscape(text), room), inline: false })),
          // A cut-off link would be broken, so long ones fall back to the runbook.
          ...(link.length <= 330 ? [{ name: "Source", value: link, inline: false }] : []),
        ],
      };
    }),
  };
}

function teamsBody(msg: WebhookMessage) {
  const lead = intro(msg);
  const body: unknown[] = [
    { type: "TextBlock", text: headline(msg), weight: "Bolder", size: "Large", wrap: true },
  ];
  if (lead) body.push({ type: "TextBlock", text: lead, wrap: true });
  for (const item of msg.items) {
    body.push({
      type: "Container",
      separator: true,
      spacing: "Medium",
      items: [
        { type: "TextBlock", text: `${item.cve_id}: ${item.title}`, weight: "Bolder", wrap: true },
        {
          type: "TextBlock",
          text: signalLine(item) || "High risk",
          color: item.is_kev ? "Attention" : "Warning",
          weight: "Bolder",
          spacing: "None",
          wrap: true,
        },
        ...(repeatsTitle(item) ? [] : [{ type: "TextBlock", text: item.plain_summary, wrap: true }]),
        ...vendorLines(item).flatMap(({ label, text }) => [
          { type: "TextBlock", text: label, weight: "Bolder", wrap: true },
          { type: "TextBlock", text, spacing: "None", wrap: true },
        ]),
        {
          type: "ActionSet",
          actions: [
            { type: "Action.OpenUrl", title: "Open CVE page", url: runbookUrl(msg, item, "teams") },
            { type: "Action.OpenUrl", title: "Official source", url: advisoryUrl(item) },
          ],
        },
      ],
    });
  }
  return {
    type: "message",
    attachments: [
      {
        contentType: "application/vnd.microsoft.card.adaptive",
        contentUrl: null,
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
          type: "AdaptiveCard",
          version: "1.4",
          msteams: { width: "Full" },
          body,
        },
      },
    ],
  };
}

function jsonBody(msg: WebhookMessage) {
  return {
    id: msg.id,
    type: `vulnerability.${msg.kind}`,
    created_at: msg.createdAt,
    vulnerabilities: msg.items.map((item) => ({
      ...item,
      runbook_url: runbookUrl(msg, item, "json"),
      highlighted_advisory_url: advisoryUrl(item),
    })),
  };
}

export function buildWebhookBody(type: WebhookType, msg: WebhookMessage): Record<string, unknown> {
  switch (type) {
    case "slack": return slackBody(msg);
    case "discord": return discordBody(msg);
    case "teams": return teamsBody(msg);
    case "json": return jsonBody(msg);
  }
}

/** Shown in test pings, and in the preview when nothing is listed for the stack. The same text as on its page. */
export const SAMPLE_ITEM: FeedItem = {
  cve_id: "CVE-2024-21762",
  title: "Fortinet FortiOS SSL VPN out-of-bounds write",
  plain_summary:
    "A out-of-bounds write vulnerability in Fortinet FortiOS 7.4.0 through 7.4.2, FortiOS 7.2.0 through 7.2.6, FortiOS 7.0.0 … allows attacker to execute unauthorized code or commands via specifically crafted requests",
  vendor: {
    source: "Fortinet",
    affected:
      "FortiOS: 7.4.0 through 7.4.2; 7.2.0 through 7.2.6; 7.0.0 through 7.0.13; 6.4.0 through 6.4.14; 6.2.0 through 6.2.15; 6.0.0 through 6.0.18; FortiProxy: 7.4.0 through 7.4.2; 7.2.0 through 7.2.8; 7.0.0 through 7.0.14; 2.0.0 through 2.0.13; 1.2.1 through 1.2.13; 01.02.00; 1.1.4 through 1.1.6; 01.01.00 through 01.01.03; 01.00.00 through 01.00.07",
    says:
      "Upgrade to FortiProxy version 7.4.3 or above / Upgrade to FortiProxy version 7.2.9 or above / Upgrade to FortiProxy version 7.0.15 or above / Upgrade to FortiProxy version 2.0.14 or above / Upgrade to FortiOS version 7.4.3 or above / Upgrade to FortiOS version 7.2.7 or above / Upgrade to FortiOS version 7.0.14 or above / Upgrade to FortiOS version 6.4.15 or above / Upgrade to FortiOS version 6.2.16 or above",
    has_more: true,
  },
  is_kev: true,
  kev_date_added: "2024-02-09",
  epss: 0.8567,
  cvss: 9.8,
  product_slugs: ["fortinet-fortios"],
  advisory_url: "https://fortiguard.fortinet.com/psirt/FG-IR-24-015",
  vendor_highlight_phrase: "execute arbitrary code or command",
  signal_at: "2024-02-09T00:00:00.000Z",
};
