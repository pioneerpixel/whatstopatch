import { HighlightPhraseSchema } from "@whatstopatch/shared/schema";

/** Chat apps can turn "evil.com/fix" into a link too. "7.4.3", "Next.js" and "ASP.NET" are not domains. */
const BARE_DOMAIN =
  /\b(?!(?:asp|ado|vb)\.net\b|socket\.io\b)(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|info|biz|xyz|top|site|online|shop|club|live|link|click|zip|cloud|co|me|cc|ru|cn)\b(?:\/\S*)?/gi;

/**
 * Anyone can publish an advisory, and its text is shown in alerts, where an
 * address would become a link that subscribers trust. Our only links are the ones we pick.
 */
export function withoutLinks(text: string): string {
  return text
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\b(?:https?:\/\/|www\.)\S+/gi, "[link removed]")
    .replace(BARE_DOMAIN, "[link removed]");
}

/** A few words to highlight on the vendor's page. Highlighting only works on an exact match. */
export function highlightPhrase(sentence: string): string {
  const words = sentence.replace(/\s+/g, " ").trim().split(" ");
  const middle = Math.max(0, Math.min(words.length - 6, 4));
  const phrase = HighlightPhraseSchema.safeParse(words.slice(middle, middle + 6).join(" ").replace(/[.,;:]+$/, "").slice(0, 120));
  // A sentence of one or two words cannot be highlighted. The link then opens the top of the page.
  return phrase.success ? phrase.data : "";
}
