-- Pending only. Requires 0032 and explicit bootstrap/backup/restore integration.
-- These tables never adopt legacy Global scan jobs or observations.
CREATE TABLE ipam_workspace_scan_jobs (
    id BIGSERIAL PRIMARY KEY,
    origin_mission_id INTEGER NOT NULL REFERENCES missions(id) ON DELETE RESTRICT,
    created_by INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'completed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMPTZ,
    CONSTRAINT ipam_ws_scan_job_scope_unique UNIQUE (id, origin_mission_id)
);

CREATE TABLE ipam_workspace_scan_targets (
    id BIGSERIAL PRIMARY KEY,
    job_id BIGINT NOT NULL,
    origin_mission_id INTEGER NOT NULL,
    ipam_entry_id INTEGER NOT NULL REFERENCES ipam_entries(id) ON DELETE RESTRICT,
    ip_address TEXT NOT NULL,
    ports JSONB NOT NULL CHECK (jsonb_typeof(ports) = 'array'),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'collected')),
    evidence JSONB,
    collected_at TIMESTAMPTZ,
    CONSTRAINT ipam_ws_scan_target_job_scope_fk FOREIGN KEY (job_id, origin_mission_id)
        REFERENCES ipam_workspace_scan_jobs(id, origin_mission_id) ON DELETE RESTRICT,
    CONSTRAINT ipam_ws_scan_target_entry_unique UNIQUE (job_id, ipam_entry_id),
    CONSTRAINT ipam_ws_scan_target_ip_unique UNIQUE (job_id, ip_address)
);

CREATE FUNCTION ipam_workspace_scan_scope_guard() RETURNS trigger AS $$
DECLARE parent_origin INTEGER;
DECLARE parent_network TEXT;
DECLARE parent_excluded BOOLEAN;
BEGIN
    IF TG_TABLE_NAME = 'ipam_workspace_scan_jobs' THEN
        IF TG_OP = 'UPDATE' AND NEW.origin_mission_id IS DISTINCT FROM OLD.origin_mission_id THEN
            RAISE EXCEPTION 'Workspace scan origin is immutable';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM missions m JOIN mission_hunts mh ON mh.mission_id = m.id
                       WHERE m.id = NEW.origin_mission_id AND m.visibility = 'shared'
                         AND m.archived_at IS NULL AND mh.is_workspace) THEN
            RAISE EXCEPTION 'Workspace scan requires an active shared hunt workspace';
        END IF;
    ELSE
        IF TG_OP = 'UPDATE' AND
           (NEW.job_id, NEW.origin_mission_id, NEW.ipam_entry_id, NEW.ip_address, NEW.ports)
           IS DISTINCT FROM
           (OLD.job_id, OLD.origin_mission_id, OLD.ipam_entry_id, OLD.ip_address, OLD.ports) THEN
            RAISE EXCEPTION 'Workspace scan target identity is immutable';
        END IF;
        SELECT origin_mission_id, network, do_not_scan INTO parent_origin, parent_network, parent_excluded
            FROM ipam_entries
            WHERE id = NEW.ipam_entry_id FOR SHARE;
        IF NOT FOUND OR parent_origin IS DISTINCT FROM NEW.origin_mission_id THEN
            RAISE EXCEPTION 'Workspace scan target origin does not match inventory';
        END IF;
        IF COALESCE(parent_excluded, false)
           OR parent_network::inet IS DISTINCT FROM NEW.ip_address::inet
           OR masklen(parent_network::inet) <> (CASE family(parent_network::inet) WHEN 4 THEN 32 ELSE 128 END) THEN
            RAISE EXCEPTION 'Workspace scan target address is stale or excluded';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER ipam_workspace_scan_job_scope
    BEFORE INSERT OR UPDATE ON ipam_workspace_scan_jobs FOR EACH ROW
    EXECUTE FUNCTION ipam_workspace_scan_scope_guard();
CREATE TRIGGER ipam_workspace_scan_target_scope
    BEFORE INSERT OR UPDATE ON ipam_workspace_scan_targets FOR EACH ROW
    EXECUTE FUNCTION ipam_workspace_scan_scope_guard();
