-- Existing resources remain global (NULL); mission deletion must not erase data.
ALTER TABLE security_resources ADD COLUMN IF NOT EXISTS origin_mission_id
    INTEGER REFERENCES missions(id) ON DELETE RESTRICT;
CREATE INDEX IF NOT EXISTS idx_security_resources_mission
    ON security_resources (origin_mission_id, id);
