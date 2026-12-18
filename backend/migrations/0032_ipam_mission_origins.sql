-- Pending persistence foundation. Activate only with scope-aware IPAM callers,
-- bootstrap and backup/import changes; the legacy two-column ON CONFLICT
-- target is incompatible with per-workspace uniqueness.
LOCK TABLE missions, ipam_entries IN SHARE ROW EXCLUSIVE MODE;

ALTER TABLE ipam_entries ADD COLUMN IF NOT EXISTS origin_mission_id
    INTEGER REFERENCES missions(id) ON DELETE RESTRICT;

DO $$
DECLARE
    item RECORD;
BEGIN
    IF current_setting('server_version_num')::INTEGER < 150000 THEN
        RAISE EXCEPTION 'IPAM mission origins require PostgreSQL 15 or newer';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint c
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
        WHERE c.conrelid = 'ipam_entries'::regclass AND c.contype = 'f'
          AND array_length(c.conkey, 1) = 1 AND a.attname = 'origin_mission_id'
          AND c.confrelid = 'missions'::regclass AND c.confdeltype = 'r'
    ) THEN
        RAISE EXCEPTION 'IPAM mission origin requires an ON DELETE RESTRICT foreign key';
    END IF;
    IF EXISTS (
        SELECT 1 FROM ipam_entries e LEFT JOIN missions m ON m.id = e.origin_mission_id
        WHERE e.origin_mission_id IS NOT NULL AND m.visibility IS DISTINCT FROM 'shared'
    ) THEN
        RAISE EXCEPTION 'Invalid IPAM mission origin; resolve before upgrade';
    END IF;

    -- Baseline CREATE TABLE and its later bootstrap block can each create a
    -- differently named two-column constraint. Do not delete/deduplicate rows.
    FOR item IN
        SELECT c.conname, ARRAY(
            SELECT a.attname::TEXT
            FROM unnest(c.conkey) WITH ORDINALITY k(attnum, position)
            JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
            ORDER BY k.position
        ) AS columns
        FROM pg_constraint c
        WHERE c.conrelid = 'ipam_entries'::regclass AND c.contype = 'u'
          AND c.conname IN ('ipam_entries_network_network_location_key',
                            'ipam_entries_network_location_key')
    LOOP
        IF item.columns = ARRAY['network', 'network_location']::TEXT[] THEN
            EXECUTE format('ALTER TABLE ipam_entries DROP CONSTRAINT %I', item.conname);
        ELSIF item.conname = 'ipam_entries_network_location_key'
              AND item.columns = ARRAY['network', 'network_location', 'origin_mission_id']::TEXT[] THEN
            NULL; -- Reapplication after a successful upgrade.
        ELSE
            RAISE EXCEPTION 'Unexpected IPAM constraint definition: %', item.conname;
        END IF;
    END LOOP;

    -- Do not silently leave a custom legacy uniqueness rule behind.
    IF EXISTS (
        SELECT 1 FROM pg_index i
        WHERE i.indrelid = 'ipam_entries'::regclass AND i.indisunique
          AND i.indexprs IS NULL AND i.indnkeyatts = 2
          AND ARRAY(
              SELECT a.attname::TEXT FROM unnest(i.indkey) WITH ORDINALITY k(attnum, position)
              JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
              WHERE k.position <= i.indnkeyatts
              ORDER BY a.attname::TEXT
          ) = ARRAY['network', 'network_location']::TEXT[]
    ) THEN
        RAISE EXCEPTION 'Unknown two-column IPAM unique index must be reviewed before upgrade';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_index i JOIN pg_attribute a
          ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
        WHERE i.indrelid = 'ipam_entries'::regclass AND i.indisunique
          AND i.indexprs IS NULL AND i.indnkeyatts = 1
          AND a.attname IN ('network', 'network_location')
    ) THEN
        RAISE EXCEPTION 'Unknown single-column IPAM unique index must be reviewed before upgrade';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint c WHERE c.conrelid = 'ipam_entries'::regclass
        AND c.conname = 'ipam_entries_network_location_key'
    ) THEN
        -- Keep the legacy bootstrap's name so it cannot re-add its destructive
        -- two-column constraint. NULLS NOT DISTINCT preserves global uniqueness.
        ALTER TABLE ipam_entries ADD CONSTRAINT ipam_entries_network_location_key
            UNIQUE NULLS NOT DISTINCT (network, network_location, origin_mission_id);
    ELSIF NOT EXISTS (
        SELECT 1 FROM pg_constraint c JOIN pg_index i ON i.indexrelid = c.conindid
        WHERE c.conrelid = 'ipam_entries'::regclass
          AND c.conname = 'ipam_entries_network_location_key' AND i.indnullsnotdistinct
    ) THEN
        RAISE EXCEPTION 'IPAM scope constraint must treat null origins as equal';
    END IF;
END;
$$;

CREATE INDEX IF NOT EXISTS idx_ipam_entries_origin_mission ON ipam_entries (origin_mission_id, id);

CREATE OR REPLACE FUNCTION check_ipam_shared_origin() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE origin_visibility TEXT;
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.origin_mission_id IS DISTINCT FROM OLD.origin_mission_id THEN
        RAISE EXCEPTION 'IPAM origin is immutable';
    END IF;
    IF NEW.origin_mission_id IS NOT NULL THEN
        SELECT visibility INTO origin_visibility FROM missions
        WHERE id = NEW.origin_mission_id FOR SHARE;
        IF origin_visibility IS DISTINCT FROM 'shared' THEN
            RAISE EXCEPTION 'IPAM origins require a shared mission';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER check_ipam_entry_mission_origin
    BEFORE INSERT OR UPDATE OF origin_mission_id ON ipam_entries
    FOR EACH ROW EXECUTE FUNCTION check_ipam_shared_origin();

CREATE OR REPLACE FUNCTION prevent_ipam_origin_becoming_restricted() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.visibility IS DISTINCT FROM 'shared' AND EXISTS (
        SELECT 1 FROM ipam_entries WHERE origin_mission_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'Mission with IPAM origins must remain shared';
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER check_mission_ipam_origins
    BEFORE UPDATE OF visibility ON missions
    FOR EACH ROW EXECUTE FUNCTION prevent_ipam_origin_becoming_restricted();
