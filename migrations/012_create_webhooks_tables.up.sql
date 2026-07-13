CREATE TABLE IF NOT EXISTS webhook_subscriptions (
    id          VARCHAR(50) PRIMARY KEY,
    url         TEXT NOT NULL,
    secret      VARCHAR(255) NOT NULL,
    events      TEXT[] NOT NULL DEFAULT '{}',
    description TEXT,
    is_active   BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Delivery attempts are logged for observability/debugging — an admin
-- (or you, during development) can see whether a subscriber's endpoint
-- is actually receiving events, and why a delivery failed if it did.
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id              VARCHAR(50) PRIMARY KEY,
    subscription_id VARCHAR(50) NOT NULL REFERENCES webhook_subscriptions(id) ON DELETE CASCADE,
    event_type      VARCHAR(100) NOT NULL,
    payload         TEXT NOT NULL,
    status_code     INTEGER,
    success         BOOLEAN NOT NULL DEFAULT false,
    attempt         INTEGER NOT NULL DEFAULT 1,
    error_message   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_subscription_id ON webhook_deliveries(subscription_id);