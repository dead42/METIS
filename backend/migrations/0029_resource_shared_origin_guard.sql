-- Refuse an unsafe upgrade without changing or deleting existing resources.
LOCK TABLE missions, security_resources IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM security_resources r
        LEFT JOIN missions m ON m.id = r.origin_mission_id
        WHERE r.origin_mission_id IS NOT NULL
          AND m.visibility IS DISTINCT FROM 'shared'
    ) THEN
        RAISE EXCEPTION 'Cannot enable resource origin guard: resolve restricted or missing mission origins first';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION check_resource_shared_origin() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE origin_visibility TEXT;
BEGIN
    IF NEW.origin_mission_id IS NOT NULL THEN
        -- Serialize against a concurrent visibility change.
        SELECT visibility INTO origin_visibility FROM missions
        WHERE id = NEW.origin_mission_id FOR SHARE;
        IF origin_visibility IS DISTINCT FROM 'shared' THEN
            RAISE EXCEPTION 'Resource origins require a shared mission';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER check_security_resource_mission_origin
    BEFORE INSERT OR UPDATE OF origin_mission_id ON security_resources
    FOR EACH ROW EXECUTE FUNCTION check_resource_shared_origin();

CREATE OR REPLACE FUNCTION prevent_resource_origin_becoming_restricted() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.visibility IS DISTINCT FROM 'shared' AND EXISTS (
        SELECT 1 FROM security_resources WHERE origin_mission_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'Mission with resource origins must remain shared';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER check_mission_resource_origins
    BEFORE UPDATE OF visibility ON missions
    FOR EACH ROW EXECUTE FUNCTION prevent_resource_origin_becoming_restricted();
