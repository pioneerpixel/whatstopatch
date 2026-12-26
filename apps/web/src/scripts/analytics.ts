import { VISIT_SOURCES } from "@whatstopatch/shared/types";
import { API_BASE_URL } from "../lib/config.ts";

/** No cookies and no identifier: the API only adds one to a daily total. */
const count = (kind: "visit" | "out", key: string) => {
  navigator.sendBeacon?.(`${API_BASE_URL}/api/hit`, JSON.stringify({ kind, key }));
};

/** Tags are removed even for someone who is not counted, so a shared address is not counted as a feed or alert visit. */
function countVisit(counted: boolean): void {
  const url = new URL(window.location.href);
  const source = url.searchParams.get("utm_source") ?? "";
  if (!(VISIT_SOURCES as readonly string[]).includes(source)) return;
  if (counted) count("visit", source);
  for (const name of ["utm_source", "utm_medium", "utm_campaign"]) url.searchParams.delete(name);
  // The commas of a product list stay readable, as the rest of the site writes them.
  window.history.replaceState(window.history.state, "", url.href.replace(/%2C/g, ","));
}

function countOutbound(event: MouseEvent): void {
  if (event.button > 1 || !(event.target instanceof Element)) return;
  const link = event.target.closest<HTMLAnchorElement>("a[href]");
  if (link?.protocol === "https:" && link.hostname !== window.location.hostname) count("out", link.hostname);
}

const PRIVATE_PAGES = /^\/(manage|success)(\.html)?\/?$/;
const optedOut = (navigator as Navigator & { globalPrivacyControl?: boolean }).globalPrivacyControl;

const isPrivate = PRIVATE_PAGES.test(window.location.pathname);

if (!isPrivate) countVisit(!optedOut);
if (!isPrivate && !optedOut) {
  document.addEventListener("click", countOutbound);
  document.addEventListener("auxclick", countOutbound);
}
