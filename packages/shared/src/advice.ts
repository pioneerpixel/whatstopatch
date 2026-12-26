/**
 * WhatsToPatch never gives advice of its own. It describes a flaw and quotes
 * what the vendor published. These checks keep advice out of every text that the
 * vendor did not write.
 */

const READERS = "(?:you|users?|customers?|admin(?:istrator)?s?|operators?|organi[sz]ations?|teams?|everyone|installations?)";
const REMEDY = "(?:patch(?:es)?|updates?|upgrades?|fix(?:es)?|hotfix(?:es)?|mitigations?|workarounds?)";

const ADVICE = new RegExp(
  [
    `\\b${READERS} (?:should|must|need to|(?:are|is) (?:\\w+ )?(?:advised|encouraged|urged|recommended))\\b`,
    "\\b(?:recommend(?:s|ed|ation|ations|ing)?|suggested|advisable|we advise|we suggest|make sure)\\b",
    "\\b(?:fix(?:es|ed)?|resolves?|resolved|address(?:es|ed)|patch(?:es|ed)|correct(?:s|ed)) (?:the|this|these) (?:\\w+ )?(?:issues?|vulnerabilit(?:y|ies)|flaws?|bugs?|problems?)\\b",
    "\\b(?:issue|vulnerability|flaw|bug|problem) (?:is|was|has been) (?:\\w+ )?(?:fixed|resolved|addressed|patched|remediated|corrected)\\b",
    "\\b(?:upgrad|updat|migrat)(?:e|ed|es|ing) (?:to|now|immediately|your|from)\\b",
    `\\b(?:appl(?:y|ying)|install(?:ing)?|deploy(?:ing)?) (?:[\\w'-]+ ){0,4}${REMEDY}\\b`,
    `\\b${REMEDY} (?:is|are|was|were|has been|have been) (?:available|released|provided|issued|published|named|called|identified)\\b`,
    "\\b(?:fixed|resolved|addressed|remediated|patched|mitigated|corrected) (?:in|by|with)\\b",
    "\\b(?:users?|you) (?:can|may) (?:downgrade|upgrade|update)\\b",
    "\\b(?:workarounds?|remediation|hotfix(?:es)?|patched versions?)\\b",
    "\\bshould be (?:\\w+ )?(?:applied|blocked|disabled|disconnected|installed|isolated|patched|removed|replaced|reset|restricted|retired|reviewed|rotated|updated|upgraded)\\b",
    "\\b(?:if|until|when) you (?:can|cannot|can't|are unable|upgrade|update|patch)\\b",
    "^(?:please |immediately )?(?:apply|avoid|disable|disconnect|enable|ensure|isolate|migrate|restrict|rotate|uninstall) ",
    // An instruction: "Update the web interface", but not "Use after free in ...".
    "^(?:please |immediately )?(?:upgrade|update|install|apply|patch|disable|enable|block|restrict|remove|uninstall|restart|reboot|rotate|reset|replace|check|review|monitor|ensure|avoid|switch|migrate|turn|limit|use|run|consider|set|configure|isolate|disconnect) (?:the|a|an|all|any|your|this|these|it|them|off|on|to|only|access|affected|exposed|external|that)\\b",
  ].join("|"),
  "i",
);

/**
 * "7.4.0 before 7.4.3": which versions are affected or fixed is for the vendor to
 * say. "HTTP/1.1", "TLS 1.2" and the address 127.0.0.1 are not product versions.
 */
const VERSION_CLAIM =
  /\b(?:before|prior to|through|up to|until|to|and|or|earlier than|older than|later than|versions?|releases?)\s+v?\d+(?:\.\d+)+|(?<![\w./-])v?(?!127\.|0\.0\.0\.0|169\.254\.)\d+(?:\.\d+){2,}/i;

/** Splits at the end of a sentence. The dots in "7.4.3" and "Next.js" do not count. */
export const sentencesOf = (text: string): string[] =>
  text.split(/(?<=[.!?]|\[…\])\s+(?=[\p{Lu}\p{N}*"'“(\[])|\n+/u).map((s) => s.trim()).filter(Boolean);

export const isAdvice = (sentence: string): boolean => ADVICE.test(sentence);

/** True for a summary that only says what is broken and what an attacker can do. */
export const describesOnly = (text: string): boolean =>
  !VERSION_CLAIM.test(text) && !sentencesOf(text).some(isAdvice);

/** Leaves out advice that somebody other than the vendor wrote, and marks where it was. */
export function withoutAdvice(text: string): string {
  const kept: string[] = [];
  for (const sentence of sentencesOf(text)) {
    if (!isAdvice(sentence)) kept.push(sentence);
    else if (kept.at(-1) !== "[…]") kept.push("[…]");
  }
  return kept.join(" ");
}
