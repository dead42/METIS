-- Existing channels and their threads remain in the all-accessible Global scope.
ALTER TABLE board_channels ADD COLUMN IF NOT EXISTS origin_mission_id
    INTEGER REFERENCES missions(id) ON DELETE RESTRICT;
ALTER TABLE board_threads ADD COLUMN IF NOT EXISTS origin_mission_id
    INTEGER REFERENCES missions(id) ON DELETE RESTRICT;

UPDATE board_threads AS thread
SET origin_mission_id = channel.origin_mission_id
FROM board_channels AS channel
WHERE channel.id = thread.channel_id
  AND thread.origin_mission_id IS DISTINCT FROM channel.origin_mission_id;

ALTER TABLE board_channels DROP CONSTRAINT IF EXISTS board_channels_name_key;
CREATE UNIQUE INDEX IF NOT EXISTS idx_board_channels_global_name
    ON board_channels (name) WHERE origin_mission_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_board_channels_mission_name
    ON board_channels (origin_mission_id, name) WHERE origin_mission_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_board_channels_origin ON board_channels (origin_mission_id, id);
CREATE INDEX IF NOT EXISTS idx_board_threads_origin ON board_threads (origin_mission_id, channel_id, id);

CREATE OR REPLACE FUNCTION check_board_shared_origin() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE origin_visibility TEXT;
BEGIN
    IF TG_TABLE_NAME = 'board_channels' AND TG_OP = 'UPDATE'
       AND NEW.origin_mission_id IS DISTINCT FROM OLD.origin_mission_id THEN
        RAISE EXCEPTION 'Message Board channel provenance is immutable';
    END IF;
    IF NEW.origin_mission_id IS NOT NULL THEN
        SELECT visibility INTO origin_visibility FROM missions
        WHERE id = NEW.origin_mission_id FOR SHARE;
        IF origin_visibility IS DISTINCT FROM 'shared' THEN
            RAISE EXCEPTION 'Message Board origins require a shared mission';
        END IF;
        PERFORM 1 FROM mission_hunts
        WHERE mission_id = NEW.origin_mission_id AND is_workspace
        FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Message Board origins require a hunt workspace';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER check_board_channel_mission_origin
    BEFORE INSERT OR UPDATE OF origin_mission_id ON board_channels
    FOR EACH ROW EXECUTE FUNCTION check_board_shared_origin();
CREATE OR REPLACE TRIGGER check_board_thread_mission_origin
    BEFORE INSERT OR UPDATE OF origin_mission_id ON board_threads
    FOR EACH ROW EXECUTE FUNCTION check_board_shared_origin();

CREATE OR REPLACE FUNCTION check_board_thread_channel_origin() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE channel_origin INTEGER;
BEGIN
    SELECT origin_mission_id INTO channel_origin FROM board_channels WHERE id = NEW.channel_id;
    IF NOT FOUND OR NEW.origin_mission_id IS DISTINCT FROM channel_origin THEN
        RAISE EXCEPTION 'Message Board thread origin must match its channel';
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER check_board_thread_channel_mission_origin
    BEFORE INSERT OR UPDATE OF channel_id, origin_mission_id ON board_threads
    FOR EACH ROW EXECUTE FUNCTION check_board_thread_channel_origin();

CREATE OR REPLACE FUNCTION prevent_mission_restriction_with_board_origin() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.visibility IS DISTINCT FROM 'shared' AND (
        EXISTS (SELECT 1 FROM board_channels WHERE origin_mission_id = NEW.id)
        OR EXISTS (SELECT 1 FROM board_threads WHERE origin_mission_id = NEW.id)
    ) THEN
        RAISE EXCEPTION 'Mission with Message Board origins must remain shared';
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER check_mission_board_origins
    BEFORE UPDATE OF visibility ON missions
    FOR EACH ROW EXECUTE FUNCTION prevent_mission_restriction_with_board_origin();

CREATE OR REPLACE FUNCTION prevent_board_workspace_relink() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.is_workspace AND (
        EXISTS (SELECT 1 FROM board_channels WHERE origin_mission_id = OLD.mission_id)
        OR EXISTS (SELECT 1 FROM board_threads WHERE origin_mission_id = OLD.mission_id)
    ) THEN
        RAISE EXCEPTION 'Hunt workspace with Message Board origins cannot be relinked';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER prevent_board_workspace_relink
    BEFORE UPDATE OR DELETE ON mission_hunts
    FOR EACH ROW EXECUTE FUNCTION prevent_board_workspace_relink();
