export function workListScopeFilters(missionId, allRecords) {
  return missionId && !allRecords ? { mission_id: missionId } : {}
}
