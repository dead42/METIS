-- Pending until routes and every intended query consumer pass trusted workspace
-- context. Only consumers using the scoped manager honor these assignments.
-- Instance-local monotonic revisions must never be rewound by logical restore
-- or TRUNCATE RESTART IDENTITY. The sequence is intentionally unowned.
CREATE SEQUENCE hunt_source_policy_revision_seq AS BIGINT NO CYCLE CACHE 1;
ALTER SEQUENCE hunt_source_policy_revision_seq OWNED BY NONE;
-- The first reader must not observe the sequence's uncalled initial value.
SELECT nextval('hunt_source_policy_revision_seq'::regclass);

CREATE FUNCTION refresh_hunt_source_policy_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Invalidate existing requests even when restore disables normal triggers.
    PERFORM nextval('hunt_source_policy_revision_seq'::regclass);
    RETURN NEW;
END;
$$;
CREATE TRIGGER refresh_hunt_source_policy_revision
    BEFORE INSERT OR UPDATE ON mission_hunts
    FOR EACH ROW EXECUTE FUNCTION refresh_hunt_source_policy_revision();
ALTER TABLE mission_hunts ENABLE ALWAYS TRIGGER refresh_hunt_source_policy_revision;

CREATE TABLE hunt_workspace_data_sources (
    workspace_link_id INTEGER NOT NULL REFERENCES mission_hunts(id) ON DELETE CASCADE,
    source_id INTEGER NOT NULL REFERENCES external_data_sources(id) ON DELETE CASCADE,
    PRIMARY KEY (workspace_link_id, source_id)
);
CREATE INDEX idx_hunt_workspace_data_sources_source ON hunt_workspace_data_sources (source_id);

CREATE FUNCTION check_hunt_source_workspace() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE valid_workspace BOOLEAN;
BEGIN
    SELECT mh.is_workspace AND m.visibility = 'shared' INTO valid_workspace
    FROM mission_hunts mh JOIN missions m ON m.id = mh.mission_id
    WHERE mh.id = NEW.workspace_link_id
    FOR SHARE OF m FOR UPDATE OF mh;
    IF valid_workspace IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'Source assignments require a shared hunt workspace';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER check_hunt_source_workspace
    BEFORE INSERT OR UPDATE OF workspace_link_id ON hunt_workspace_data_sources
    FOR EACH ROW EXECUTE FUNCTION check_hunt_source_workspace();

CREATE FUNCTION bump_hunt_source_policy_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        PERFORM id FROM mission_hunts WHERE is_workspace IS TRUE ORDER BY id FOR UPDATE;
    ELSIF TG_OP = 'INSERT' THEN
        PERFORM id FROM mission_hunts WHERE id = NEW.workspace_link_id FOR UPDATE;
    ELSIF TG_OP = 'DELETE' THEN
        PERFORM id FROM mission_hunts WHERE id = OLD.workspace_link_id FOR UPDATE;
    ELSE
        PERFORM id FROM mission_hunts
        WHERE id IN (OLD.workspace_link_id, NEW.workspace_link_id) ORDER BY id FOR UPDATE;
    END IF;
    PERFORM nextval('hunt_source_policy_revision_seq'::regclass);
    RETURN NULL;
END;
$$;
CREATE TRIGGER bump_hunt_source_policy_revision
    AFTER INSERT OR UPDATE OR DELETE ON hunt_workspace_data_sources
    FOR EACH ROW EXECUTE FUNCTION bump_hunt_source_policy_revision();
ALTER TABLE hunt_workspace_data_sources ENABLE ALWAYS TRIGGER bump_hunt_source_policy_revision;
CREATE TRIGGER bump_hunt_source_policy_revision_on_truncate
    AFTER TRUNCATE ON hunt_workspace_data_sources
    FOR EACH STATEMENT EXECUTE FUNCTION bump_hunt_source_policy_revision();
ALTER TABLE hunt_workspace_data_sources ENABLE ALWAYS TRIGGER bump_hunt_source_policy_revision_on_truncate;

CREATE FUNCTION protect_hunt_source_workspace() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.is_workspace IS DISTINCT FROM TRUE
        OR NEW.mission_id IS DISTINCT FROM OLD.mission_id
        OR NEW.hunt_id IS DISTINCT FROM OLD.hunt_id
        OR NEW.id IS DISTINCT FROM OLD.id) AND EXISTS (
        SELECT 1 FROM hunt_workspace_data_sources WHERE workspace_link_id = OLD.id
    ) THEN
        RAISE EXCEPTION 'Remove source assignments before changing the workspace link';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_hunt_source_workspace
    BEFORE UPDATE OF is_workspace, mission_id, hunt_id, id ON mission_hunts
    FOR EACH ROW EXECUTE FUNCTION protect_hunt_source_workspace();

CREATE FUNCTION protect_hunt_source_visibility() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.visibility IS DISTINCT FROM 'shared' AND EXISTS (
        SELECT 1 FROM mission_hunts mh
        JOIN hunt_workspace_data_sources s ON s.workspace_link_id = mh.id
        WHERE mh.mission_id = OLD.id
    ) THEN
        RAISE EXCEPTION 'Remove source assignments before restricting the workspace';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_hunt_source_visibility
    BEFORE UPDATE OF visibility ON missions
    FOR EACH ROW EXECUTE FUNCTION protect_hunt_source_visibility();
