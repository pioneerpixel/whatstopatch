import { createHash } from "node:crypto";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  CatalogSchema, KevByProductSchema, ProcessedStateSchema, VulnerabilitySchema,
  type KevByProduct, type ProcessedState, type Product, type Vulnerability,
} from "@whatstopatch/shared/schema";
import type { KevEntry, SourceRecord } from "./feeds.ts";

export const DATA_DIR = path.resolve(import.meta.dirname, "../../data");

/**
 * Only fields that change the runbook. CISA rewrites its boilerplate (required
 * action, notes) across the whole catalog at times, which must not trigger a
 * full re-run.
 */
export function contentHash(kev: KevEntry | null, record: SourceRecord | null): string {
  const relevant = kev
    ? [kev.vendorProject, kev.product, kev.dateAdded, kev.shortDescription, kev.knownRansomwareCampaignUse]
    : [record?.description, record?.cvss?.score];
  return createHash("sha256").update(JSON.stringify(relevant)).digest("hex").slice(0, 32);
}

const readJson = async (file: string): Promise<unknown> => JSON.parse(await readFile(path.join(DATA_DIR, file), "utf8"));

export async function writeData(file: string, value: unknown): Promise<void> {
  const target = path.join(DATA_DIR, file);
  await mkdir(path.dirname(target), { recursive: true });
  await writeFile(target, `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

export async function loadCatalog(): Promise<Product[]> {
  return CatalogSchema.parse(await readJson("catalog/products.json"));
}

export async function loadState(): Promise<ProcessedState> {
  return ProcessedStateSchema.parse(await readJson("state/processed.json"));
}

export async function loadVulnerabilities(): Promise<Map<string, Vulnerability>> {
  const files = (await readdir(path.join(DATA_DIR, "vulns"))).filter((f) => f.endsWith(".json"));
  const entries = await Promise.all(files.map(async (f) => VulnerabilitySchema.parse(await readJson(`vulns/${f}`))));
  return new Map(entries.map((v) => [v.cve_id, v]));
}

export async function loadKevByProduct(): Promise<KevByProduct> {
  return KevByProductSchema.parse(await readJson("state/kev-by-product.json"));
}

export const saveVulnerability = (v: Vulnerability) =>
  writeData(`vulns/${v.cve_id}.json`, VulnerabilitySchema.parse(v));
export const saveState = (state: ProcessedState) =>
  writeData("state/processed.json", ProcessedStateSchema.parse(state));
export const saveKevByProduct = (list: KevByProduct) =>
  writeData("state/kev-by-product.json", KevByProductSchema.parse(list));
