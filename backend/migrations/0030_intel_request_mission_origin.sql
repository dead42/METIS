-- Existing requests remain global; mission origins are explicit and durable.
ALTER TABLE intel_requests ADD COLUMN IF NOT EXISTS origin_mission_id
    INTEGER REFERENCES missions(id) ON DELETE RESTRICT;
CREATE INDEX IF NOT EXISTS idx_intel_requests_mission
    ON intel_requests (origin_mission_id, id);

LOCK TABLE missions, intel_requests IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM intel_requests r LEFT JOIN missions m ON m.id = r.origin_mission_id
        WHERE r.origin_mission_id IS NOT NULL AND m.visibility IS DISTINCT FROM 'shared'
    ) THEN
        RAISE EXCEPTION 'Cannot enable intel request origin guard: resolve invalid origins first';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION check_intel_request_shared_origin() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE origin_visibility TEXT;
BEGIN
    IF NEW.origin_mission_id IS NOT NULL THEN
        SELECT visibility INTO origin_visibility FROM missions
        WHERE id = NEW.origin_mission_id FOR SHARE;
        IF origin_visibility IS DISTINCT FROM 'shared' THEN
            RAISE EXCEPTION 'Intel request origins require a shared mission';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER check_intel_request_mission_origin
    BEFORE INSERT OR UPDATE OF origin_mission_id ON intel_requests
    FOR EACH ROW EXECUTE FUNCTION check_intel_request_shared_origin();

CREATE OR REPLACE FUNCTION prevent_intel_origin_becoming_restricted() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.visibility IS DISTINCT FROM 'shared' AND EXISTS (
        SELECT 1 FROM intel_requests WHERE origin_mission_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'Mission with intel request origins must remain shared';
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER check_mission_intel_request_origins
    BEFORE UPDATE OF visibility ON missions
    FOR EACH ROW EXECUTE FUNCTION prevent_intel_origin_becoming_restricted();
