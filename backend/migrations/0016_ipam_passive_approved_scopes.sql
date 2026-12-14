-- Scheduled passive discovery is disabled until an administrator explicitly
-- approves both one or more Elasticsearch sources and their CIDR ranges.
ALTER TABLE ipam_passive_schedule
    ADD COLUMN approved_scopes JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE ipam_passive_schedule
    ADD CONSTRAINT ipam_passive_schedule_scopes_array
    CHECK (jsonb_typeof(approved_scopes) = 'array');
