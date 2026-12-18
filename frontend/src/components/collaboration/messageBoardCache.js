const THREAD_DETAIL_FAMILIES = new Set([
  'board-thread',
  'board-subscription',
  'board-bookmark',
])

function normalizeMissionScopes(missionIds = []) {
  return [...new Set(missionIds.map(id => id == null ? null : String(id)))]
}

export function boardInvalidationKeys({ families, missionIds, threadId }) {
  const scopes = normalizeMissionScopes(missionIds)
  return families.flatMap(family => scopes.map(scope => (
    THREAD_DETAIL_FAMILIES.has(family) && threadId != null
      ? [family, scope, threadId]
      : [family, scope]
  )))
}

export function invalidateBoardQueries(queryClient, options) {
  return Promise.all(
    boardInvalidationKeys(options).map(queryKey =>
      queryClient.invalidateQueries({ queryKey })
    )
  )
}
