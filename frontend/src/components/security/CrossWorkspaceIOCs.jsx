import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import api from '../../api/client'
import { useMissionScope, withMission } from '../missions/missionScope'

const PAGE_SIZE = 50
const MAX_OFFSET = 10000

export default function CrossWorkspaceIOCs({ missionId }) {
  const [offset, setOffset] = useState(0)
  const [linked, setLinked] = useState([])
  const [notice, setNotice] = useState('')
  const scope = useMissionScope()
  const cache = useQueryClient()
  const query = useQuery({
    queryKey: ['crossWorkspaceIOCs', missionId, offset],
    queryFn: async () => {
      const { data } = await api.get('/correlations/iocs/cross-workspace', {
        params: { mission_id: missionId, limit: PAGE_SIZE, offset },
      })
      if (String(data?.mission_id) !== String(missionId) || !Array.isArray(data?.matches)
        || data.offset !== offset || data.limit !== PAGE_SIZE || typeof data.has_more !== 'boolean') {
        throw new Error('Invalid correlation response')
      }
      return data
    },
    retry: false,
  })
  const link = useMutation({
    mutationFn: (id) => api.put(`/missions/${missionId}/references/investigations/${id}`),
    onSuccess: async (_, id) => {
      setLinked((previous) => [...previous, id])
      setNotice(`Investigation #${id} linked to this workspace; the original is unchanged.`)
      await Promise.all([
        cache.invalidateQueries({ queryKey: ['mission', String(missionId)] }),
        cache.invalidateQueries({ queryKey: ['investigations'] }),
        cache.invalidateQueries({ queryKey: ['crossWorkspaceIOCs', missionId] }),
      ])
    },
  })

  const matches = query.data?.matches || []
  return (
    <section className="card space-y-4" aria-label="Cross-workspace IOC matches">
      <h2 className="text-lg font-semibold">Cross-workspace IOC matches</h2>
      <p className="text-sm">Matches use exact, case-sensitive IOC types and values. A shared IOC is a lead, not proof of a relationship. Nothing is linked automatically.</p>
      {scope.error && <p role="alert">Could not load workspace permissions; linking is unavailable.</p>}
      {notice && <p role="status">{notice}</p>}
      {link.isError && <p role="alert">Could not link investigation: {typeof link.error?.response?.data?.detail === 'string' ? link.error.response.data.detail : 'Please try again.'}</p>}
      {query.isFetching && <p role="status">Loading cross-workspace matches…</p>}
      {query.isError && <div role="alert">Could not load cross-workspace matches. <button type="button" className="underline" onClick={() => query.refetch()}>Retry</button></div>}
      {!query.isFetching && !query.isError && query.data && <>
        {matches.length === 0 ? <p>No cross-workspace matches on this page.</p> : (
          <ul className="space-y-3">
            {matches.map((match, index) => {
              const source = match.source
              const existing = linked.some((id) => String(id) === String(source.id))
                || scope.mission?.investigations?.some((item) => String(item.id) === String(source.id))
              return (
                <li key={`${match.investigation.id}-${source.id}-${match.ioc_type}-${match.ioc_value}-${index}`} className="rounded border p-3 space-y-1">
                  <p className="break-all whitespace-pre-wrap"><strong>{match.ioc_type}</strong>: {match.ioc_value}</p>
                  <p>Workspace investigation: <Link className="underline" to={withMission(`/investigations/${match.investigation.id}`, missionId)}>{match.investigation.title} (#{match.investigation.id})</Link></p>
                  <p>Outside investigation: <Link className="underline" to={`/investigations/${source.id}`}>{source.title} (#{source.id})</Link></p>
                  <p>Origin mission: {source.origin_mission ? `${source.origin_mission.name} (#${source.origin_mission.id})` : 'Global or unavailable'}</p>
                  <p>Origin hunt: {source.origin_hunt ? `${source.origin_hunt.title} (#${source.origin_hunt.id})` : 'Global or unavailable'}</p>
                  {scope.canEdit && <button type="button" className="btn-secondary" disabled={link.isPending || Boolean(existing)}
                    onClick={() => { setNotice(''); link.mutate(source.id) }}>
                    {existing ? 'Already associated' : 'Link investigation to workspace'}
                  </button>}
                </li>
              )
            })}
          </ul>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className="btn-secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>Previous</button>
          <span>Page {Math.floor(offset / PAGE_SIZE) + 1} · {matches.length} matches</span>
          <button type="button" className="btn-secondary" disabled={!query.data.has_more || offset >= MAX_OFFSET}
            onClick={() => setOffset(offset + PAGE_SIZE)}>Next</button>
          {query.data.has_more && offset >= MAX_OFFSET && <span>Further results exceed the available pagination limit.</span>}
        </div>
      </>}
    </section>
  )
}
