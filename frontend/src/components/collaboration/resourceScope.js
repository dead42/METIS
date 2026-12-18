export const resourceScopeParams = (missionId) => missionId ? { mission_id: missionId } : {}
export const resourceCreatePayload = (data, missionId) => ({
  ...data,
  origin_mission_id: missionId ? Number(missionId) : null,
})
