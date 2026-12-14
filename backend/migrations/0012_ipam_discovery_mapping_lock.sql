-- Serialize *all* mapping mutations, including FK cascades, against scans.
-- A busy scan must not hold an administrator request open indefinitely.
CREATE OR REPLACE FUNCTION ipam_discovery_mapping_lock() RETURNS trigger AS $$
BEGIN
    IF NOT pg_try_advisory_xact_lock(1296389193, 1229996338) THEN
        RAISE EXCEPTION 'Passive discovery is using location mappings; retry the change'
            USING ERRCODE = '55P03';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION ipam_discovery_mapping_contains(address_text text, prefix cidr)
RETURNS boolean AS $$
BEGIN
    RETURN address_text::inet <<= prefix;
EXCEPTION WHEN invalid_text_representation THEN
    RETURN false;
END;
$$ LANGUAGE plpgsql IMMUTABLE STRICT;

CREATE OR REPLACE FUNCTION ipam_discovery_mapping_invalidate() RETURNS trigger AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        UPDATE ipam_discoveries SET location_status = 'unverified', network_location = NULL,
            suggested_fields = COALESCE(suggested_fields, '{}'::jsonb) - 'network_location',
            status = CASE WHEN status = 'accepted' THEN 'pending' ELSE status END,
            updated_at = CURRENT_TIMESTAMP
        WHERE data_source_id = OLD.data_source_id
          AND ipam_discovery_mapping_contains(ip_address, OLD.subnet);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        UPDATE ipam_discoveries SET location_status = 'unverified', network_location = NULL,
            suggested_fields = COALESCE(suggested_fields, '{}'::jsonb) - 'network_location',
            status = CASE WHEN status = 'accepted' THEN 'pending' ELSE status END,
            updated_at = CURRENT_TIMESTAMP
        WHERE data_source_id = NEW.data_source_id
          AND ipam_discovery_mapping_contains(ip_address, NEW.subnet);
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER ipam_discovery_mapping_guard
    BEFORE INSERT OR UPDATE OR DELETE ON ipam_discovery_location_mappings
    FOR EACH ROW EXECUTE FUNCTION ipam_discovery_mapping_lock();
CREATE TRIGGER ipam_discovery_mapping_invalidation
    AFTER INSERT OR UPDATE OR DELETE ON ipam_discovery_location_mappings
    FOR EACH ROW EXECUTE FUNCTION ipam_discovery_mapping_invalidate();
