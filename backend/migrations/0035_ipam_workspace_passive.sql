-- Pending only: requires 0032 and 0033 plus bootstrap and backup integration.
-- Scope-entry IDs are historical provenance; source deletion is restricted to
-- prevent an old observation from silently binding to a different source.
CREATE TABLE ipam_workspace_passive_runs (
    id BIGSERIAL PRIMARY KEY,
    origin_mission_id INTEGER NOT NULL REFERENCES missions(id) ON DELETE RESTRICT,
    source_id INTEGER NOT NULL,
    collected_by INTEGER NOT NULL,
    scope_entries JSONB NOT NULL CHECK (jsonb_typeof(scope_entries) = 'array'),
    scope_networks JSONB NOT NULL CHECK (jsonb_typeof(scope_networks) = 'array'),
    time_range TEXT NOT NULL,
    completeness TEXT NOT NULL CHECK (completeness IN ('complete', 'partial')),
    diagnostics JSONB NOT NULL DEFAULT '{}'::jsonb,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT ipam_ws_passive_run_scope_unique UNIQUE (id, origin_mission_id, source_id),
    CONSTRAINT ipam_ws_passive_source_fk FOREIGN KEY (source_id)
        REFERENCES external_data_sources(id) ON DELETE RESTRICT
);

CREATE TABLE ipam_workspace_passive_observations (
    id BIGSERIAL PRIMARY KEY,
    run_id BIGINT NOT NULL,
    origin_mission_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    ip_address TEXT NOT NULL,
    times_seen BIGINT NOT NULL CHECK (times_seen >= 0),
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    CHECK (first_seen IS NULL OR last_seen IS NULL OR first_seen <= last_seen),
    CONSTRAINT ipam_ws_passive_observation_run_fk
        FOREIGN KEY (run_id, origin_mission_id, source_id)
        REFERENCES ipam_workspace_passive_runs(id, origin_mission_id, source_id) ON DELETE RESTRICT,
    CONSTRAINT ipam_ws_passive_observation_ip_unique UNIQUE (run_id, ip_address)
);

CREATE FUNCTION ipam_workspace_passive_scope_guard() RETURNS trigger AS $$
BEGIN
    IF TG_TABLE_NAME = 'ipam_workspace_passive_runs' THEN
        IF TG_OP = 'UPDATE' THEN
            RAISE EXCEPTION 'Workspace passive run provenance is immutable';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM missions m
            JOIN mission_hunts mh ON mh.mission_id = m.id AND mh.is_workspace
            JOIN hunt_workspace_data_sources s ON s.workspace_link_id = mh.id
            JOIN external_data_sources e ON e.id = s.source_id
            WHERE m.id = NEW.origin_mission_id AND m.visibility = 'shared'
              AND m.archived_at IS NULL AND s.source_id = NEW.source_id
              AND e.enabled IS TRUE AND e.source_type = 'elasticsearch'
        ) THEN
            RAISE EXCEPTION 'Passive discovery requires an assigned enabled workspace source';
        END IF;
        IF jsonb_array_length(NEW.scope_entries) = 0 OR EXISTS (
            SELECT 1 FROM jsonb_array_elements(NEW.scope_entries) item
            LEFT JOIN ipam_entries e ON e.id = (item->>'entry_id')::integer
            WHERE e.id IS NULL OR e.origin_mission_id IS DISTINCT FROM NEW.origin_mission_id
              OR (e.network::inet)::cidr IS DISTINCT FROM (item->>'network')::cidr
        ) OR EXISTS (
            SELECT item->>'network' FROM jsonb_array_elements(NEW.scope_entries) item
            EXCEPT SELECT jsonb_array_elements_text(NEW.scope_networks)
        ) OR EXISTS (
            SELECT jsonb_array_elements_text(NEW.scope_networks)
            EXCEPT SELECT item->>'network' FROM jsonb_array_elements(NEW.scope_entries) item
        ) THEN
            RAISE EXCEPTION 'Passive discovery scope does not match workspace inventory';
        END IF;
    ELSE
        IF TG_OP = 'UPDATE' THEN
            RAISE EXCEPTION 'Workspace passive observations are immutable';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM ipam_workspace_passive_runs r,
                          jsonb_array_elements_text(r.scope_networks) network
            WHERE r.id = NEW.run_id AND r.origin_mission_id = NEW.origin_mission_id
              AND r.source_id = NEW.source_id AND NEW.ip_address::inet <<= network::cidr
              AND masklen(NEW.ip_address::inet) =
                  (CASE family(NEW.ip_address::inet) WHEN 4 THEN 32 ELSE 128 END)
        ) THEN
            RAISE EXCEPTION 'Passive observation is outside its workspace run scope';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER ipam_workspace_passive_run_scope
    BEFORE INSERT OR UPDATE ON ipam_workspace_passive_runs FOR EACH ROW
    EXECUTE FUNCTION ipam_workspace_passive_scope_guard();
CREATE TRIGGER ipam_workspace_passive_observation_scope
    BEFORE INSERT OR UPDATE ON ipam_workspace_passive_observations FOR EACH ROW
    EXECUTE FUNCTION ipam_workspace_passive_scope_guard();
