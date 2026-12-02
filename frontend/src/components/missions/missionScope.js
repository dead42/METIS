import { useCallback } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import api, { getMission } from '../../api/client'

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

export function useMissionId() {
  const { pathname, search } = useLocation()
  return /^\/missions\/(\d+)$/.exec(pathname)?.[1] ??
    new URLSearchParams(search).get('mission') ?? null
}

export function useMissionNavigate() {
  const id = useMissionId()
  const navigate = useNavigate()
  return useCallback((path, options) => navigate(withMission(path, id), options), [navigate, id])
}

export function useMissionScope() {
  const id = useMissionId()
  const query = useQuery({
    queryKey: ['mission', id],
    queryFn: () => getMission(id),
    enabled: Boolean(id),
    refetchOnWindowFocus: true,
  })
  const mission = query.isError ? null : query.data
  const canEdit = Boolean(mission?.can_edit && !mission.archived_at)
  return { id, mission, canEdit, canCreate: !id || (canEdit && mission.visibility === 'shared'), error: query.isError }
}

export function useMissions() {
  return useQuery({
    queryKey: ['missions'],
    queryFn: async () => (await api.get('/missions')).data,
  })
}
