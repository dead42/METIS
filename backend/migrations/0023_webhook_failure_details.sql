ALTER TABLE webhook_subscriptions
    ADD COLUMN IF NOT EXISTS last_failure_at TIMESTAMP,
    ADD COLUMN IF NOT EXISTS last_failure_kind TEXT,
    ADD COLUMN IF NOT EXISTS last_failure_status INTEGER;
