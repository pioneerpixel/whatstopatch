/** Escapes text for XML and HTML, and drops characters XML 1.0 does not allow. */
export function escapeXml(value: string): string {
  return value
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/** Serialises JSON for a <script> element without letting it close the element. */
export function jsonForScript(value: unknown): string {
  return JSON.stringify(value).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}

/** Formats a 0 to 1 probability. Never rounds up to a false certainty of 100%. */
export function formatPercent(p: number): string {
  return p < 1 && p >= 0.9995 ? ">99.9%" : `${(p * 100).toFixed(1)}%`;
}

/** The plain words for the three signals, the same on the site, in the feed and in alerts. */
export const signalLabels = {
  kev: "Known exploited",
  epss: (p: number) => `${p < 0.0005 ? "<0.1%" : formatPercent(p)} attack chance`,
  cvss: (score: number) => `Severity ${score.toFixed(1)}/10`,
};

export function truncate(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 1).trimEnd()}…`;
}
