-- Delivery payloads may contain investigation data. They are retained only
-- until the service's terminal-record retention sweep; never store secrets.
CREATE TABLE webhook_deliveries (
    id BIGSERIAL PRIMARY KEY,
    webhook_id INTEGER REFERENCES webhook_subscriptions(id) ON DELETE SET NULL,
    -- Preserve the history lookup after the subscription is deleted.
    subscription_id INTEGER NOT NULL,
    event_key VARCHAR(200) NOT NULL,
    event_type VARCHAR(100) NOT NULL,
    body TEXT NOT NULL,
    is_test BOOLEAN NOT NULL DEFAULT FALSE,
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'sending', 'succeeded', 'failed')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 5),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMPTZ,
    UNIQUE (subscription_id, event_key)
);

CREATE INDEX webhook_deliveries_due_idx
    ON webhook_deliveries (next_attempt_at, id) WHERE state = 'pending';
CREATE INDEX webhook_deliveries_finished_idx
    ON webhook_deliveries (finished_at) WHERE state IN ('succeeded', 'failed');

CREATE TABLE webhook_delivery_attempts (
    id BIGSERIAL PRIMARY KEY,
    delivery_id BIGINT NOT NULL REFERENCES webhook_deliveries(id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL CHECK (attempt_number BETWEEN 1 AND 5),
    started_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMPTZ,
    outcome TEXT NOT NULL DEFAULT 'sending'
        CHECK (outcome IN ('sending', 'succeeded', 'http_error', 'transport_error',
                           'target_rejected', 'secret_unavailable', 'unavailable', 'unknown')),
    status_code INTEGER CHECK (status_code BETWEEN 100 AND 599),
    UNIQUE (delivery_id, attempt_number)
);
