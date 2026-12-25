import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "astro/config";

export default defineConfig({
  site: process.env.PUBLIC_SITE_URL || "http://localhost:4321",
  output: "static",
  trailingSlash: "never",
  // Writes cve/CVE-….html, which Cloudflare Pages serves without the extension.
  build: { format: "file" },
  devToolbar: { enabled: false },
  vite: { plugins: [tailwindcss()] },
});
