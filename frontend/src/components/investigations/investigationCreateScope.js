export function creationWorkspaceId(mission) {
  return mission?.workspace_hunt_id ? mission.id : null
}
