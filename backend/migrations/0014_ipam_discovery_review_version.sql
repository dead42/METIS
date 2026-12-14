-- Acceptance is conditional on the exact observation the analyst reviewed.
ALTER TABLE ipam_discoveries
    ADD COLUMN IF NOT EXISTS review_version BIGINT NOT NULL DEFAULT 1;

CREATE OR REPLACE FUNCTION ipam_discovery_increment_review_version() RETURNS trigger AS $$
BEGIN
    NEW.review_version := OLD.review_version + 1;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER ipam_discovery_review_version
    BEFORE UPDATE ON ipam_discoveries
    FOR EACH ROW EXECUTE FUNCTION ipam_discovery_increment_review_version();
