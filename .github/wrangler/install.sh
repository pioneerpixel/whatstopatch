#!/usr/bin/env bash
# Installs the exact Wrangler version from the lockfile next to this script, and
# puts it where npx looks. Without it, wrangler-action would install Wrangler by
# itself: with unpinned dependencies, and with the Cloudflare token in reach.
set -euo pipefail
cd "$(dirname "$0")/../.."

npm ci --prefix .github/wrangler --ignore-scripts --no-audit --no-fund
ln -sf ../../.github/wrangler/node_modules/wrangler/bin/wrangler.js node_modules/.bin/wrangler
(cd apps/api && npx --no-install wrangler --version)
