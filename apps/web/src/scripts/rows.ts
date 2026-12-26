import { signalLabels } from "@whatstopatch/shared/escape";
import type { FeedItem } from "@whatstopatch/shared/types";
import { vendorLine } from "../lib/format.ts";
import { cloneTemplate, find } from "./dom.ts";
import { catalogBySlug, getStack } from "./store.ts";

function setSignal(row: HTMLElement, name: string, text: string | null): void {
  const element = find<HTMLElement>(`[data-f="${name}"]`, row);
  element.hidden = text === null;
  if (text !== null) element.textContent = text;
}

export function renderTag(slug: string): HTMLElement {
  const tag = cloneTemplate("tag-template");
  const name = catalogBySlug.get(slug)?.name ?? slug;
  tag.dataset.stackToggle = slug;
  tag.dataset.name = name;
  tag.textContent = name;
  markToggle(tag);
  return tag;
}

export function renderRow(item: FeedItem, compact = false): HTMLElement {
  const row = cloneTemplate(compact ? "compact-row-template" : "row-template");
  const set = (name: string, text: string) => { find(`[data-f="${name}"]`, row).textContent = text; };
  row.classList.toggle("border-live", item.is_kev);
  row.classList.toggle("border-watch", !item.is_kev);
  find<HTMLAnchorElement>('[data-f="link"]', row).href = `/cve/${item.cve_id}`;
  set("title", item.title);
  set("id", item.cve_id);
  set("summary", item.plain_summary);
  const vendor = vendorLine(item);
  set("vendor-label", vendor.label);
  set("vendor-text", vendor.text);
  setSignal(row, "kev", item.is_kev ? signalLabels.kev : null);
  setSignal(row, "epss", item.is_kev || item.epss === null ? null : signalLabels.epss(item.epss));
  setSignal(row, "cvss", item.cvss === null ? null : signalLabels.cvss(item.cvss));
  find('[data-f="products"]', row).replaceChildren(...item.product_slugs.map(renderTag));
  return row;
}

/** Shows whether a product button is in the stack. */
export function markToggle(button: HTMLElement): void {
  const { stackToggle: slug = "", name = slug } = button.dataset;
  const added = getStack().includes(slug);
  button.setAttribute("aria-pressed", String(added));
  button.title = added ? "Remove from your stack" : "Add to your stack";
  if (button.classList.contains("jack")) {
    button.setAttribute("aria-label", `${name}, ${added ? "in your stack" : "add to your stack"}`);
  }
  if (button.classList.contains("add-button")) button.textContent = added ? "✓ In my stack" : "+ Add to My Stack";
}
