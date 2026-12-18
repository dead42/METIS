-- Legacy origins and reference links are deliberately NOT promoted to workspaces.
-- Keep the association in an existing exportable, FK-remapped mission table.
ALTER TABLE mission_hunts ADD COLUMN is_workspace BOOLEAN NOT NULL DEFAULT FALSE;
CREATE UNIQUE INDEX uq_hunt_workspace_hunt ON mission_hunts (hunt_id) WHERE is_workspace;
CREATE UNIQUE INDEX uq_hunt_workspace_mission ON mission_hunts (mission_id) WHERE is_workspace;
