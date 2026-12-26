# WhatsToPatch

WhatsToPatch shows system administrators which vulnerabilities in their products are exploited or high-risk, and quotes what
the vendor published about each one: affected versions, solutions and workarounds, with a link to the original.

- **Free:** pick the products you run and follow them with an RSS feed. No account needed.
- **Pro, $15 a month:** the same alerts in Slack, Discord, Teams or your own service.

## What gets listed

- every new entry in the CISA Known Exploited Vulnerabilities (KEV) catalog
- CVEs in one of the [products we track](data/catalog/products.json), if CVSS is 8.0 or higher or EPSS is 10% or higher

A CVE counts as one of those products if NVD, GitHub or CISA says so, if the vendor's own list of affected products does, or if
the maintainers published the advisory in the product's own repository. If none of them names a product yet, the CVE's
description decides.

Some products have too many severe CVEs for that to be useful. Those marked `kev_only` in the catalog, currently Google Chrome,
only list what is in the KEV catalog.

## Only the vendor gives advice

WhatsToPatch never writes fixes, commands or recommendations of its own. This rule is built into the code:

- Everything about affected versions, solutions and workarounds is copied from the vendor: from the advisory in the maintainers'
  own GitHub repository, or from the CVE record if the vendor wrote it. Quotes are word for word. Version lists are the vendor's
  data in one format. The vendor's name and a link to the original are always next to them.
- The first six CVEs were added by hand. They also quote pages on the vendors' own websites.
- If the vendor has no text we can quote, the page says so and links to the official source.
- No AI model writes anything. A flaw is described in the official description's own words. Its page highlights the sentence
  about what an attacker can do, and lists and alerts show that sentence. A simple rule picks it, so it can miss. Linux kernel
  entries are summed up by the title of the fix, with nothing highlighted.
- Recognizable advice in somebody else's description of a CVE is left out and marked with […].
- An old notice can name a version that has newer holes. So each page also lists what CISA has
  added for that product since, going by the product names CISA uses.

The checks for advice look for typical wording, so they can miss some. Vendors also change their notices. The original always counts.

## How it works

| Folder | What it does |
| --- | --- |
| [`apps/web`](apps/web) | Static website (Astro, Tailwind) on Cloudflare Pages |
| [`apps/api`](apps/api) | Cloudflare Worker with a D1 database: RSS, Stripe Checkout links, webhook alerts |
| [`scripts`](scripts) | Collects and filters vulnerabilities. Runs in GitHub Actions every 4 hours |
| [`packages/shared`](packages/shared) | Data schemas and helpers used by all three |
| [`data`](data) | Product catalog and published vulnerabilities, updated by the sync |

Subscriber details are kept in the private database and in Stripe, never in this repository or its workflow logs. Card
details are entered on Stripe's own pages and never reach this code.

## Run it locally

You need Node.js 22.23.4 or newer.

```sh
npm install
npm run check                                       # types, tests and build
npm run dev --workspace apps/web                    # website on http://localhost:4321
npx tsx scripts/ingest.ts --dry-run                 # shows what a sync would pick, saves nothing
```

To run the API too, copy `apps/api/.dev.vars.example` to `apps/api/.dev.vars`, then:

```sh
cd apps/api
npx wrangler d1 migrations apply whatstopatch-db --local
npx wrangler dev                                    # API on http://localhost:8787
```

Keep the website running too, because the RSS feeds read their data from it.

[DEPLOY.md](DEPLOY.md) explains the production setup.

## Report a problem

- **Wrong quote or missing product:** open an issue and include a link to the vendor's advisory.
- **Security problem in WhatsToPatch:** report it privately, as described in [SECURITY.md](SECURITY.md).

## Data sources

- [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [EPSS](https://www.first.org/epss/) by FIRST
- [National Vulnerability Database](https://nvd.nist.gov/). This product uses data from the NVD API but is not endorsed or
  certified by the NVD.
- [GitHub Advisory Database](https://github.com/advisories), licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Lists and alerts show one sentence of a description.
- Advisories that maintainers publish in their own GitHub repositories
- [CVE List](https://www.cve.org/), copyright The MITRE Corporation

[data/NOTICE.md](data/NOTICE.md) has the terms.

## License

This project has no open-source license. You are welcome to read the code, but all rights are reserved. The data belongs to its
sources, see [data/NOTICE.md](data/NOTICE.md).
