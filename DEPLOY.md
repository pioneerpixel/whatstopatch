# Deploying WhatsToPatch

Everything runs on free plans, from a public repository. You set up the accounts once, then every push to `main` deploys itself.
You never need to install or log in to Wrangler on your own computer.

You can go live in parts. The website and the RSS feeds only need Cloudflare (step 1) and `INTERNAL_SYNC_SECRET`. Until all three
Stripe secrets are set, the website does not offer webhook alerts. New vulnerabilities need an AI key (step 4), and the 4-hour
schedule needs `GH_DISPATCH_TOKEN` (step 3). After you add a secret, run the Deploy workflow again. Until the variable
`PUBLIC_API_BASE_URL` is set, a push to `main` runs the checks and deploys nothing.

## 1. Cloudflare

1. Open **Workers & Pages** in the dashboard once, so your account gets its `workers.dev` subdomain. Note the name.
   Your API address is then `https://whatstopatch-api.<subdomain>.workers.dev`.
2. Under **Account API tokens**, create a token with these permissions for the account:
   - Workers Scripts: Edit
   - D1: Edit
   - Cloudflare Pages: Edit
   - Account Settings: Read
3. Copy your account ID from the Workers & Pages overview.

The first deploy creates the D1 database and the Pages project, so there is no database ID to copy.

There are no preview deployments. The Pages project is not connected to the repository, so Cloudflare builds nothing for branches
or pull requests, and the workflow only ever deploys `main`. Keep it that way: do not connect the repository in the dashboard. The
Worker's preview addresses are turned off in `apps/api/wrangler.jsonc`.

You do not have to set the site address either. If someone else already has `whatstopatch.pages.dev`, Cloudflare gives the
project a slightly different address, and every deploy looks up the right one. After the first deploy you can see it in the
dashboard under **Workers & Pages**.

To use your own domain, connect it to the Pages project first. Then set it as `PUBLIC_SITE_URL` (see step 5) and run the Deploy
workflow again.

## 2. Stripe

Do this in test mode first, then repeat it in live mode.

1. Create a product with a recurring price of $15 a month. Copy the price ID (`price_…`).
2. Under **Developers > Webhooks**, add the endpoint `https://whatstopatch-api.<subdomain>.workers.dev/api/webhooks/stripe`
   with these events, and copy its signing secret (`whsec_…`):
   - `checkout.session.completed`
   - `customer.subscription.updated`
   - `customer.subscription.deleted`
3. Under **Settings > Billing > Customer portal**, save the settings once. Allow customers to cancel and to update their card.
4. In your [public details](https://dashboard.stripe.com/settings/public), enter a support address that customers may see. It is
   on their receipts.
5. Optional: in the [Checkout settings](https://dashboard.stripe.com/settings/checkout#subscriptions), limit customers to one
   subscription and send them to `https://<your site>/manage`. Then nobody pays twice by accident.
6. Copy the secret key. A restricted key is safer: Checkout Sessions (write), Customer portal (write), Subscriptions (read).

## 3. GitHub token for the 4-hour schedule

Create a [fine-grained personal access token](https://github.com/settings/personal-access-tokens/new) for this repository only,
with **Contents: Read and write**. GitHub asks for that permission to start the sync, but it also allows pushing code, so keep
the token nowhere except in the repository secrets. When it expires the syncs stop, so set yourself a reminder.

## 4. AI and email keys

- **Groq** (first choice): create a key at [console.groq.com](https://console.groq.com/keys).
- **Google AI Studio** (fallback): create a key at [aistudio.google.com](https://aistudio.google.com/apikey).
- **NVD** (optional, makes syncs faster): request a key at [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key).
- **Resend** (optional, for "Lost your token?" emails): verify your domain, then create a key at [resend.com](https://resend.com/api-keys).
  Without it, the manage page sends customers who lose their link to the support details on their Stripe receipt (see step 2).

## 5. GitHub repository settings

Add these under **Settings > Secrets and variables > Actions**.

### Secrets

| Name | Value | Required |
| --- | --- | --- |
| `CLOUDFLARE_API_TOKEN` | Token from step 1 | Yes |
| `CLOUDFLARE_ACCOUNT_ID` | Account ID from step 1 | Yes |
| `INTERNAL_SYNC_SECRET` | A long random string, for example from `openssl rand -hex 32` | Yes |
| `GROQ_API_KEY` | Groq key | For new vulnerabilities, one of these two |
| `GEMINI_API_KEY` | Google AI Studio key | For new vulnerabilities, one of these two |
| `GH_DISPATCH_TOKEN` | Token from step 3 | For the 4-hour schedule |
| `STRIPE_SECRET_KEY` | Secret or restricted key | For webhook alerts |
| `STRIPE_WEBHOOK_SECRET` | `whsec_…` | For webhook alerts |
| `STRIPE_PRICE_ID` | `price_…` | For webhook alerts |
| `NVD_API_KEY` | NVD key | No |
| `RESEND_API_KEY` | Resend key | No |

`GH_DISPATCH_TOKEN` becomes `GITHUB_DISPATCH_TOKEN` in the Worker. GitHub does not accept secret names that start with `GITHUB_`.

### Variables

| Name | Value | Required |
| --- | --- | --- |
| `PUBLIC_API_BASE_URL` | `https://whatstopatch-api.<subdomain>.workers.dev` | Yes |
| `PUBLIC_SITE_URL` | Your own domain, for example `https://patch.example.com` | With your own domain |
| `RESEND_FROM_EMAIL` | Sender on your Resend domain. Default: `alerts@whatstopatch.com` | With Resend |
| `API_BASE_URL` | Only if the sync should use another API address | No |
| `GROQ_MODEL`, `GEMINI_MODEL` | Only to change the AI model | No |

Everyone can read the workflow logs, and variables can appear in them. Put anything private in a secret, and do not use a
personal address for `RESEND_FROM_EMAIL`.

## 6. Settings for a public repository

- **Settings > Actions > General**
  - Require approval for all external contributors before their pull requests run.
  - Set the default workflow permissions to read-only. The workflows ask for more only where they need it.
- **Settings > Advanced Security**
  - Turn on private vulnerability reporting. [SECURITY.md](SECURITY.md) depends on it.
  - Turn on secret scanning with push protection, and Dependabot alerts.
- **Settings > Rules > Rulesets**: for `main`, block force pushes and restrict deletions. Do not require pull requests, because
  the sync pushes its data straight to `main`.
- **Your GitHub account > Settings > Emails**: keep your address private and block pushes that expose it. The address in a
  commit is public for good.

Pull requests from forks run only the CI workflow, which has no secrets. Read changes to `.github/`, `package.json` and
`package-lock.json` with extra care before you merge: after the merge, that code runs in workflows that do have secrets.

If a secret ever ends up in a commit, replace it at the provider right away. Deleting the commit is not enough.

## 7. First deploy

1. Push to `main`. The **Deploy** workflow tests the code, creates the database, and deploys the API and then the site.
2. Run **Sync vulnerabilities** once from the Actions tab. With `GH_DISPATCH_TOKEN` set, it then runs every 4 hours.
3. Try the whole payment flow in Stripe test mode with the card `4242 4242 4242 4242`. The welcome message should reach your
   webhook, and the success page should show your manage link.

## Visitor numbers

The API keeps daily totals of visits from the RSS feed and alerts, and of clicks from the site to other sites. To read the last
30 days, run this in the Cloudflare dashboard under **Storage & Databases > D1 > whatstopatch-db > Console**:

```sql
SELECT kind, key, SUM(count) AS total FROM hits WHERE day >= date('now', '-30 days') GROUP BY kind, key ORDER BY total DESC;
```

Visits are counted only from links that carry our own tags. For page views and referring sites, turn on Web Analytics
for the Pages project under **Workers & Pages > whatstopatch > Metrics**.

## Good to know

- **Actions minutes** are free without a limit for as long as the repository stays public.
- **Failed deliveries:** the sync log does not show subscriber numbers, because it is public. The details are in the Worker's
  logs in the Cloudflare dashboard.
- **First syncs:** each run handles at most 15 CVEs, newest CISA entries first. The last 30 days hold about 650, so the backlog
  takes a little over a week.
- **Alerts** go out at the end of each deploy, once the pages they link to are online. Each one is offered for about three
  days, so a webhook that was down for a while still gets it, and nobody gets it twice. New subscribers get the alerts from the
  day before they signed up.
- **Daily limit:** the free Workers plan stops answering after 100,000 requests a day, until midnight UTC. That includes requests
  from anyone who wants to cause trouble. If it happens, a custom domain lets you add Cloudflare's own rate limiting rules.
- **RSS caching:** Cloudflare only guarantees the Cache API on custom domains. On `workers.dev`, feeds still work, and readers and
  browsers still get the 15-minute cache header.
- **Rotating `INTERNAL_SYNC_SECRET`:** change the secret, then run Deploy. It updates the Worker before it sends alerts.
- **Checking a sync without saving anything:** `npx tsx scripts/ingest.ts --dry-run`.
