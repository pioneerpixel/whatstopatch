import products from "../../../data/catalog/products.json";
import { HttpError } from "./http.ts";

const KNOWN_SLUGS: ReadonlySet<string> = new Set(products.map((p) => p.slug));

/** Sorted and de-duplicated, so equal stacks always share one cache entry. */
export function normalizeSlugs(values: readonly unknown[]): string[] {
  const slugs = values
    .filter((v): v is string => typeof v === "string")
    .map((v) => v.trim().toLowerCase())
    .filter((v) => KNOWN_SLUGS.has(v));
  return [...new Set(slugs)].sort();
}

export function requireSlugs(value: unknown): string[] {
  const slugs = Array.isArray(value) ? normalizeSlugs(value) : [];
  if (slugs.length === 0) throw new HttpError(400, "Add at least one product to your stack.");
  return slugs;
}
