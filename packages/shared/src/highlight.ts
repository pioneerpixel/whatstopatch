/**
 * Picks sentences out of a description. Nothing here writes text: what is shown
 * is always the source's own words.
 */
import { isAdvice, sentencesOf } from "./advice.ts";

/** Wording that says what an attacker can do, or what happens to the system. */
const IMPACT =
  /\b(?:allow(?:s|ed|ing)?|could allow|lets|may (?:be able to|allow|lead to|result in|corrupt|disclose|be executed)|enabl(?:es|ing)|(?:can|could|may|might) enable|could be used to|permit(?:s|ting)?|lead(?:s|ing)? to|result(?:s|ing)? in|can be exploited|it is possible to|(?:can|could|may|might) (?:gain|execute|run|read|write|bypass|obtain|take|access|cause|inject|escalate)|attackers? (?:can|could|may|might))\b/i;

/** Sentences that say nothing about the flaw. */
const BOILERPLATE = /^(?:In the Linux kernel, the following vulnerability has been resolved:?|\[…\]|\*\*[^*]+\*\*)$/i;

/** Says what was done about the flaw, or what a reader can do, and not what the flaw does. */
const REMEDY =
  /\b(?:(?:has|have) (?:remediated|fixed|patched|addressed|resolved)|(?:is|are|was|were|has been|have been) (?:\w+ )?(?:addressed|fixed|remediated|resolved|patched|mitigated)|as a (?:workaround|mitigation)|can be mitigated|(?:can|will|would) (?:prevent|mitigate)|(?<!\b(?:fails?|failed|failure|unable) )to (?:prevent|mitigate) (?:this|the|exploitation))\b/i;

/** GitLab's wording: the fix is mentioned, and then what the flaw allowed. */
const REPORTED_AND_DESCRIBED = /\b(?:has|have) remediated an issue\b.*\b(?:allow|result|lead|enabl|permit)/i;

/** Says that something cannot be done. */
const NEGATED =
  /\b(?:(?:does|do|did|is|are|can|could|will|would)(?: not|n't)|cannot) (?:be )?(?:allow|enable|permit|affected|vulnerable|exploit|exploited|lead|result)\b|\bnot affected\b/i;

/** Introduces the product or the report, and nothing about the flaw. */
const INTRODUCTION = /^(?:An issue (?:was|has been) (?:discovered|found) in\b|(?!.*(?:vulnerab|flaw|inject|overflow|bypass|travers))[^,:]{1,80}? is an? )/i;

/** "X is a server that allows users to share maps" says what X is for. */
const PURPOSE = /^(?!.*(?:vulnerab|flaw|attacker))[^,:]{1,80}? is an? .*\b(?:allows?|lets|enables?) (?:you|users|teams|developers|organi[sz]ations) to\b/i;

/**
 * A Linux kernel description is the text of the commit that fixed the flaw. Its
 * sentences describe the fix, quote documentation or weigh cases, so none is
 * picked as the impact. The line that titles the commit is the summary.
 */
const KERNEL = /^In the Linux kernel, the following vulnerability has been resolved/i;

/**
 * Some descriptions are wrapped at a fixed width. A line that carries on in lower
 * case is the same sentence, so the break becomes a space. The words stay as they are.
 */
export const unwrap = (text: string): string => text.replace(/\r\n/g, "\n").replace(/(?<![.!?:\n])[ \t]*\n[ \t]*(?=[\p{Ll}(])/gu, " ");

const informative = (description: string) => sentencesOf(description).filter((s) => !BOILERPLATE.test(s));

const usable = (sentence: string) => !isAdvice(sentence) && (!REMEDY.test(sentence) || REPORTED_AND_DESCRIBED.test(sentence)) && !NEGATED.test(sentence);

/** The first sentence that says what an attacker can do, exactly as written, if there is one. */
export const impactSentence = (description: string): string | null =>
  KERNEL.test(description) ? null : informative(description).find((s) => IMPACT.test(s) && usable(s) && !PURPOSE.test(s)) ?? null;

/** What lists and alerts show: that sentence, or else the first one that says something. */
export function summarySentence(description: string): string | null {
  if (KERNEL.test(description)) return informative(description)[0] ?? null;
  const rest = informative(description).filter(usable);
  return impactSentence(description) ?? rest.find((s) => !INTRODUCTION.test(s)) ?? rest[0] ?? null;
}

const LEAD = 120;

/**
 * Fits a long sentence by leaving out its middle, marked with "…", so that the part
 * about the attacker is not the part that is lost. A list of versions often comes first.
 */
export function shorten(sentence: string, max = 480): string {
  if (sentence.length <= max) return sentence;
  const at = IMPACT.exec(sentence)?.index ?? 0;
  if (at < max - LEAD) return `${sentence.slice(0, max - 1).trimEnd()}…`;
  const tail = sentence.slice(at, at + max - LEAD - 4);
  return `${sentence.slice(0, LEAD).trimEnd()} … ${tail.trimEnd()}${at + tail.length < sentence.length ? "…" : ""}`;
}
