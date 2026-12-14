-- Existing inventory has no known owner; never infer one from the creator.
ALTER TABLE ipam_entries
    ADD COLUMN owner_analyst_id INTEGER REFERENCES analyst_profiles(id) ON DELETE RESTRICT;

CREATE INDEX idx_ipam_entries_owner_analyst ON ipam_entries(owner_analyst_id);
