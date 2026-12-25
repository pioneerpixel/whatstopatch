import type { FeedFile, FeedItem } from "@whatstopatch/shared/types";
import { find } from "./dom.ts";

export interface CatalogEntry { slug: string; name: string; niche: "perimeter" | "cloud-stack" }

const STORAGE_KEY = "whatstopatch.stack";

export const catalog = JSON.parse(find("#catalog-data").textContent ?? "[]") as CatalogEntry[];
export const catalogBySlug = new Map(catalog.map((p) => [p.slug, p]));

const clean = (slugs: string[]) => [...new Set(slugs.filter((s) => catalogBySlug.has(s)))];

function readSaved(): string[] {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    return Array.isArray(value) ? clean(value.filter((v): v is string => typeof v === "string")) : [];
  } catch {
    return [];
  }
}

const isHome = window.location.pathname === "/";
const fromUrl = clean((new URLSearchParams(window.location.search).get("stack") ?? "").split(","));
// A shared link such as /?stack=nginx,docker replaces the saved stack.
let stack = fromUrl.length > 0 ? fromUrl : readSaved();

const listeners = new Set<() => void>();

export const getStack = (): readonly string[] => stack;

function save(): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(stack));
  } catch {
    // Storage can be blocked. The stack then lasts until the page is closed.
  }
  if (isHome) {
    const url = new URL(window.location.href);
    if (stack.length > 0) url.searchParams.set("stack", stack.join(","));
    else url.searchParams.delete("stack");
    // Slugs only contain a-z, 0-9 and "-", so the commas can stay readable.
    window.history.replaceState(null, "", url.href.replace(/%2C/g, ","));
  }
}

export function toggleProduct(slug: string): void {
  if (!catalogBySlug.has(slug)) return;
  stack = stack.includes(slug) ? stack.filter((s) => s !== slug) : [...stack, slug];
  save();
  for (const listener of listeners) listener();
}

/** Runs the listener now and after every change. */
export function onStackChange(listener: () => void): void {
  listeners.add(listener);
  listener();
}

let index: Promise<FeedItem[]> | undefined;

export function loadIndex(): Promise<FeedItem[]> {
  index ??= fetch("/search-index.json")
    .then(async (response) => {
      if (!response.ok) throw new Error("The list could not be loaded. Reload the page to try again.");
      return ((await response.json()) as FeedFile).items;
    })
    .catch((error: unknown) => {
      index = undefined;
      throw error;
    });
  return index;
}

export const affects = (item: FeedItem, slugs: readonly string[]) => item.product_slugs.some((s) => slugs.includes(s));

save();
