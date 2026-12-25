import type { FeedItem, WebhookType } from "@whatstopatch/shared/types";
import { MAX_ITEMS_PER_MESSAGE, WEBHOOK_TYPE_LABELS } from "@whatstopatch/shared/types";
import { buildWebhookBody, SAMPLE_ITEM } from "@whatstopatch/shared/webhook-format";
import { validateWebhookUrl } from "@whatstopatch/shared/webhook-url";
import { API_BASE_URL } from "../lib/config.ts";
import { plural } from "../lib/format.ts";
import { api, goToStripe } from "./api.ts";
import { copyFrom, find, messageOf, showNotice, whileBusy } from "./dom.ts";
import { markToggle, renderRow, renderTag } from "./rows.ts";
import { affects, getStack, loadIndex, onStackChange, toggleProduct } from "./store.ts";

const drawer = find<HTMLDialogElement>("#stack-drawer");
const preview = find<HTMLDialogElement>("#preview-dialog");
const summary = find<HTMLElement>("[data-stack-summary]");
const feed = find<HTMLElement>("[data-stack-feed]");
const rssUrl = find<HTMLInputElement>("[data-rss-url]");
const webhookInput = find<HTMLInputElement>("#webhook-url");
const webhookHint = find<HTMLElement>("[data-webhook-hint]");
const checkoutError = find<HTMLElement>("[data-checkout-error]");

let stackItems: FeedItem[] = [];

function message(text: string): HTMLElement {
  const item = document.createElement("li");
  item.className = "bg-face px-4 py-3";
  item.textContent = text;
  return item;
}

async function refreshFeed(): Promise<void> {
  const slugs = getStack();
  let items: FeedItem[];
  try {
    items = slugs.length > 0 ? await loadIndex() : [];
  } catch (error) {
    summary.textContent = `My stack: ${plural(slugs.length, "product")}`;
    feed.replaceChildren(message(messageOf(error)));
    return;
  }
  // The stack may have changed while the list was loading.
  if (slugs !== getStack()) return;
  stackItems = items.filter((item) => affects(item, slugs));
  const exploited = stackItems.filter((item) => item.is_kev).length;

  if (slugs.length === 0) {
    summary.textContent = "Add products to see only what affects your stack.";
  } else {
    const listed = stackItems.length === 0 ? "nothing listed" : plural(stackItems.length, "vulnerability", "vulnerabilities");
    summary.textContent = `My stack: ${plural(slugs.length, "product")}, ${listed}${exploited > 0 ? `, ${exploited} used in attacks` : ""}`;
  }
  feed.replaceChildren(
    ...(stackItems.length > 0
      ? stackItems.map((item) => renderRow(item, true))
      : [message("Nothing is listed for these products. Follow the feed below to hear when that changes.")]),
  );
}

onStackChange(() => {
  const slugs = getStack();
  document.querySelectorAll<HTMLElement>("[data-stack-toggle]").forEach(markToggle);
  find<HTMLElement>("[data-stack-empty]").hidden = slugs.length > 0;
  find<HTMLElement>("[data-stack-filled]").hidden = slugs.length === 0;
  find("[data-stack-tags]").replaceChildren(...slugs.map(renderTag));
  rssUrl.value = `${API_BASE_URL}/api/rss?stack=${slugs.join(",")}`;
  void refreshFeed();
});
find<HTMLElement>("[data-stack-bar]").hidden = false;

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element)) return;
  const toggle = event.target.closest<HTMLElement>("[data-stack-toggle]");
  if (toggle?.dataset.stackToggle) toggleProduct(toggle.dataset.stackToggle);
  if (event.target.closest("[data-open-drawer]")) drawer.showModal();
  if (event.target.closest("[data-close]")) event.target.closest("dialog")?.close();
  // A click on the backdrop lands on the dialog element itself.
  if (event.target instanceof HTMLDialogElement) event.target.close();
});

find<HTMLSelectElement>("[data-stack-add]").addEventListener("change", (event) => {
  const select = event.currentTarget as HTMLSelectElement;
  if (select.value && !getStack().includes(select.value)) toggleProduct(select.value);
  select.value = "";
});

find<HTMLButtonElement>("[data-copy-rss]").addEventListener("click", (event) => {
  rssUrl.select();
  void copyFrom(event.currentTarget as HTMLButtonElement, rssUrl.value);
});

// ------------------------------------------------------------------ checkout

webhookInput.addEventListener("input", () => {
  checkoutError.hidden = true;
  const value = webhookInput.value.trim();
  if (value === "") {
    webhookHint.textContent = "We detect the format from the address.";
    return;
  }
  const result = validateWebhookUrl(value);
  webhookHint.textContent = result.ok ? `Format: ${WEBHOOK_TYPE_LABELS[result.type]}` : result.reason;
});

find<HTMLFormElement>("[data-checkout-form]").addEventListener("submit", (event) => {
  event.preventDefault();
  checkoutError.hidden = true;
  const webhook = validateWebhookUrl(webhookInput.value);
  if (!webhook.ok) {
    showNotice(checkoutError, webhook.reason);
    webhookInput.focus();
    return;
  }
  const button = find<HTMLButtonElement>('button[type="submit"]', event.currentTarget as HTMLFormElement);
  void whileBusy(button, async () => {
    try {
      const { url } = await api<{ url: string }>("/api/checkout", {
        method: "POST",
        body: { webhook_url: webhook.url, stack_slugs: getStack() },
      });
      goToStripe(url);
    } catch (error) {
      showNotice(checkoutError, messageOf(error));
    }
  });
});

// ------------------------------------------------------------------- preview

const NOTES: Record<WebhookType, string> = {
  slack: "Block Kit message for a Slack incoming webhook.",
  discord: "Embeds for a Discord channel webhook.",
  teams: "Adaptive Card for a Microsoft Teams workflow webhook.",
  json: "Sent with X-WhatsToPatch-Signature: t=<time>,v1=<HMAC-SHA256 of “time.body”>. Your signing secret is on the manage page.",
};
const tabs = [...document.querySelectorAll<HTMLButtonElement>("[data-preview-type]")];

function showPreview(type: WebhookType): void {
  for (const tab of tabs) {
    const selected = tab.dataset.previewType === type;
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
  }
  find("#preview-panel").setAttribute("aria-labelledby", `tab-${type}`);
  find("[data-preview-note]").textContent = NOTES[type];
  const items = stackItems.length > 0 ? stackItems.slice(0, MAX_ITEMS_PER_MESSAGE) : [SAMPLE_ITEM];
  const body = buildWebhookBody(type, {
    kind: stackItems.length > 0 ? "alert" : "test", items, siteUrl: window.location.origin,
    id: "3f0c9a52-7a51-4c1e-9d0e-2b7f6a1d8c44", createdAt: new Date().toISOString(),
  });
  find("[data-preview-code]").textContent = JSON.stringify(body, null, 2);
}

tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => showPreview(tab.dataset.previewType as WebhookType));
  tab.addEventListener("keydown", (event) => {
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    const next = tabs[(index + step + tabs.length) % tabs.length];
    if (step === 0 || !next) return;
    next.focus();
    next.click();
  });
});

find("[data-open-preview]").addEventListener("click", () => {
  const webhook = validateWebhookUrl(webhookInput.value);
  showPreview(webhook.ok ? webhook.type : "slack");
  preview.showModal();
});
