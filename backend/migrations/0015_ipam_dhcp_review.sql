CREATE TABLE ipam_dhcp_reviews (
    id BIGSERIAL PRIMARY KEY,
    data_source_id INTEGER REFERENCES external_data_sources(id) ON DELETE SET NULL,
    evidence JSONB NOT NULL CHECK (octet_length(evidence::text) <= 8192),
    reason TEXT NOT NULL CHECK (length(reason) <= 100),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'dismissed', 'applied')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reviewed_at TIMESTAMPTZ,
    reviewer_id INTEGER REFERENCES analyst_profiles(id) ON DELETE SET NULL,
    reviewer_name TEXT,
    review_note TEXT,
    ipam_entry_id INTEGER REFERENCES ipam_entries(id) ON DELETE SET NULL,
    decision JSONB
);
CREATE INDEX ipam_dhcp_reviews_status_id ON ipam_dhcp_reviews (status, id);
