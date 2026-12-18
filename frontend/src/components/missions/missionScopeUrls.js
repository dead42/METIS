export function withMission(path, missionId) {
  const hashIndex = path.indexOf('#')
  const hash = hashIndex < 0 ? '' : path.slice(hashIndex)
  const [pathname, search] = (hashIndex < 0 ? path : path.slice(0, hashIndex)).split('?')
  const params = new URLSearchParams(search)
  if (missionId) params.set('mission', missionId)
  else params.delete('mission')
  const query = params.toString()
  return `${pathname}${query ? `?${query}` : ''}${hash}`
}

export function missionIdFromLocation(pathname, search) {
  return /^\/missions\/(\d+)$/.exec(pathname)?.[1] ??
    new URLSearchParams(search).get('mission') ?? null
}

export function globalWorkspaceTarget(pathname, search, hash = '') {
  const isWorkspaceRecord = /^\/missions(?:\/\d+)?$/.test(pathname) ||
    /^\/hunt-ops\/\d+$/.test(pathname)
  const target = isWorkspaceRecord ? '/hunt-ops' : `${pathname}${search}${hash}`
  return withMission(target, null)
}
