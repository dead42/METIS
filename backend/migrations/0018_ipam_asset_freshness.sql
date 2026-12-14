-- Historical edit/import timestamps are not evidence of asset observation.
ALTER TABLE ipam_entries ADD COLUMN first_observed_at TIMESTAMPTZ;
ALTER TABLE ipam_entries ADD COLUMN last_observed_at TIMESTAMPTZ;
-- Internal lower bound preventing evidence from a previous identity being replayed.
ALTER TABLE ipam_entries ADD COLUMN freshness_observation_floor_at TIMESTAMPTZ;

CREATE INDEX idx_ipam_entries_last_observed ON ipam_entries(last_observed_at);

-- An observation of the previous address or known MAC cannot establish
-- freshness of a newly assigned identity. This also covers import and bulk edits.
CREATE FUNCTION ipam_clear_freshness_on_identity_change() RETURNS trigger AS $$
BEGIN
    NEW.freshness_observation_floor_at := OLD.freshness_observation_floor_at;
    IF OLD.network IS DISTINCT FROM NEW.network
       OR OLD.network_location IS DISTINCT FROM NEW.network_location THEN
        NEW.first_observed_at := NULL;
        NEW.last_observed_at := NULL;
        NEW.freshness_observation_floor_at := GREATEST(OLD.freshness_observation_floor_at, CURRENT_TIMESTAMP);
    ELSIF OLD.mac_address IS DISTINCT FROM NEW.mac_address
          AND (NULLIF(BTRIM(OLD.mac_address), '') IS NOT NULL
               OR OLD.first_observed_at IS NOT NULL OR OLD.last_observed_at IS NOT NULL
               OR OLD.freshness_observation_floor_at IS NOT NULL) THEN
        -- When filling a previously empty MAC, retain only explicitly supplied
        -- new evidence strictly later than every old observation. Never carry
        -- the previous identity's timestamps forward.
        IF (NULLIF(BTRIM(OLD.mac_address), '') IS NULL
                AND NULLIF(BTRIM(NEW.mac_address), '') IS NOT NULL
                AND GREATEST(OLD.first_observed_at, OLD.last_observed_at, OLD.freshness_observation_floor_at) IS NOT NULL
                AND NEW.first_observed_at > GREATEST(OLD.first_observed_at, OLD.last_observed_at, OLD.freshness_observation_floor_at)
                AND NEW.last_observed_at >= NEW.first_observed_at
                AND NEW.last_observed_at <= CURRENT_TIMESTAMP) IS NOT TRUE THEN
            NEW.first_observed_at := NULL;
            NEW.last_observed_at := NULL;
            NEW.freshness_observation_floor_at := GREATEST(OLD.freshness_observation_floor_at, CURRENT_TIMESTAMP);
        ELSE
            NEW.freshness_observation_floor_at := GREATEST(
                OLD.first_observed_at, OLD.last_observed_at, OLD.freshness_observation_floor_at);
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER ipam_clear_freshness_on_identity_change
BEFORE UPDATE OF network, network_location, mac_address ON ipam_entries
FOR EACH ROW EXECUTE FUNCTION ipam_clear_freshness_on_identity_change();
