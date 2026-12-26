export interface Env {
  DB: D1Database;
  RATE_LIMITER: RateLimit;
  /** Its own limit, so counting clicks never uses up the one for checkout. */
  HIT_LIMITER: RateLimit;

  GITHUB_OWNER: string;
  GITHUB_REPO: string;
  APP_BASE_URL: string;
  RESEND_FROM_EMAIL: string;

  STRIPE_SECRET_KEY: string;
  STRIPE_WEBHOOK_SECRET: string;
  STRIPE_PRICE_ID: string;
  INTERNAL_SYNC_SECRET: string;
  GITHUB_DISPATCH_TOKEN: string;
  /** Optional. Without it, recovery requests are accepted but no email is sent. */
  RESEND_API_KEY?: string;
}

export const siteUrl = (env: Env) => env.APP_BASE_URL.replace(/\/+$/, "");
