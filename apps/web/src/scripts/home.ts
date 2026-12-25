import type { FeedItem } from "@whatstopatch/shared/types";
import { plural } from "../lib/format.ts";
import { find, messageOf } from "./dom.ts";
import { markToggle, renderRow } from "./rows.ts";
import { catalogBySlug, loadIndex } from "./store.ts";

const MAX_RESULTS = 100;

const search = find<HTMLInputElement>("[data-search]");
const kevOnly = find<HTMLInputElement>("[data-kev-only]");
const list = find<HTMLElement>("[data-results]");
const count = find<HTMLElement>("[data-count]");
const showAll = find<HTMLButtonElement>("[data-show-all]");
const nicheButtons = [...document.querySelectorAll<HTMLButtonElement>("[data-niche-filter]")];
const ports = [...document.querySelectorAll<HTMLElement>("[data-port]")];

const initialRows = [...list.children];
const initialCount = count.textContent;
let niche = "all";
let expanded = false;

const nicheOf = (slug: string) => catalogBySlug.get(slug)?.niche;

function searchText(item: FeedItem): string {
  const names = item.product_slugs.flatMap((slug) => [slug, catalogBySlug.get(slug)?.name ?? ""]);
  return [item.cve_id, item.title, item.plain_summary, item.vendor?.affected ?? "", ...names].join(" ").toLowerCase();
}

function filterPorts(terms: string[]): void {
  let matches = 0;
  for (const port of ports) {
    const { slug = "", search: text = "" } = port.dataset;
    const match = (niche === "all" || nicheOf(slug) === niche) && terms.every((t) => text.includes(t));
    if (match) matches++;
    const collapsed = !expanded && terms.length === 0 && matches > Number(showAll.dataset.showAll);
    port.hidden = !match || collapsed;
  }
  showAll.hidden = expanded || terms.length > 0 || matches <= Number(showAll.dataset.showAll);
  showAll.textContent = `Show all ${matches} products`;
}

async function update(): Promise<void> {
  const query = search.value.trim().toLowerCase();
  const terms = query.split(/\s+/).filter(Boolean);
  filterPorts(terms);

  if (terms.length === 0 && niche === "all" && !kevOnly.checked) {
    list.replaceChildren(...initialRows);
    // These rows may have been detached while the stack changed.
    list.querySelectorAll<HTMLElement>("[data-stack-toggle]").forEach(markToggle);
    count.textContent = initialCount;
    return;
  }
  try {
    const items = await loadIndex();
    if (query !== search.value.trim().toLowerCase()) return;
    const results = items.filter(
      (item) =>
        (!kevOnly.checked || item.is_kev) &&
        (niche === "all" || item.product_slugs.some((slug) => nicheOf(slug) === niche)) &&
        terms.every((term) => searchText(item).includes(term)),
    );
    list.replaceChildren(...results.slice(0, MAX_RESULTS).map((item) => renderRow(item)));
    count.textContent = results.length === 0
      ? "Nothing here matches. We only list exploited and high-risk vulnerabilities, so there may be others."
      : `${plural(results.length, "vulnerability", "vulnerabilities")}${results.length > MAX_RESULTS ? `, showing the first ${MAX_RESULTS}` : ""}`;
  } catch (error) {
    count.textContent = messageOf(error);
  }
}

search.addEventListener("input", () => void update());
find<HTMLFormElement>("[data-search-form]").addEventListener("submit", (event) => {
  event.preventDefault();
  find("#latest").scrollIntoView();
});
kevOnly.addEventListener("change", () => void update());
for (const button of nicheButtons) {
  button.addEventListener("click", () => {
    niche = button.dataset.nicheFilter ?? "all";
    for (const other of nicheButtons) other.setAttribute("aria-pressed", String(other === button));
    void update();
  });
}
showAll.addEventListener("click", () => {
  expanded = true;
  void update();
});
// Browsers restore form values when going back.
void update();
