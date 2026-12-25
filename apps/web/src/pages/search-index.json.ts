import type { FeedFile } from "@whatstopatch/shared/types";
import type { APIRoute } from "astro";
import { feedItems } from "../lib/data.ts";

/** Everything, for searching in the browser. */
export const GET: APIRoute = () => {
  const index: FeedFile = { generated_at: new Date().toISOString(), items: feedItems };
  return new Response(JSON.stringify(index), { headers: { "Content-Type": "application/json" } });
};
