CREATE TABLE subscriptions (
  id TEXT PRIMARY KEY,
  stripe_checkout_session_id TEXT UNIQUE,
  stripe_subscription_id TEXT UNIQUE,
  stripe_customer_id TEXT,
  subscriber_email TEXT,
  manage_token TEXT UNIQUE NOT NULL,
  webhook_url TEXT NOT NULL,
  webhook_type TEXT NOT NULL CHECK (webhook_type IN ('slack', 'discord', 'teams', 'json')),
  stack_slugs TEXT NOT NULL CHECK (json_valid(stack_slugs)), -- JSON array of product slugs
  status TEXT NOT NULL, -- the Stripe subscription status
  recovery_sent_at TEXT, -- limits how often a recovery email can be requested
  created_at TEXT NOT NULL, -- when the subscription was activated
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_subscriptions_status ON subscriptions (status, id);
CREATE INDEX idx_subscriptions_email ON subscriptions (subscriber_email);

-- cve_id is 'CVE-…' for a first alert and 'CVE-…:kev' once CISA lists it, so a
-- subscriber hears about the upgrade exactly once.
CREATE TABLE dispatched_alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subscription_id TEXT NOT NULL,
  cve_id TEXT NOT NULL,
  delivered_at TEXT NOT NULL,
  UNIQUE (subscription_id, cve_id)
);

CREATE TABLE stripe_events (
  event_id TEXT PRIMARY KEY,
  processed_at TEXT NOT NULL
);
CREATE INDEX idx_stripe_events_processed ON stripe_events (processed_at);
