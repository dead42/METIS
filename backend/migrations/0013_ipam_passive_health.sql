-- Instance-local health is kept with the opt-in schedule, which is excluded
-- from import/export. Importing a backup must not enable collection or alerts.
ALTER TABLE ipam_passive_schedule
    ADD COLUMN stale_after_minutes INTEGER NOT NULL DEFAULT 2880
        CHECK (stale_after_minutes BETWEEN 15 AND 525600),
    ADD COLUMN health_state JSONB NOT NULL DEFAULT '{}'::jsonb;
