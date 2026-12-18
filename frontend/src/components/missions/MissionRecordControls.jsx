import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import api from '../../api/client'
import { useMissionId, useMissions, withMission } from './missionScope'

export function WorkListScope({ scope, kind, all, setAll }) {
  return (
    <div className="flex flex-wrap items-center gap-3 text-sm">
      {scope.id ? <label className="flex items-center gap-2">
        <input type="checkbox" checked={all} onChange={(event) => setAll(event.target.checked)} />
        Search all accessible records
      </label> : <span>Showing all accessible records across workspaces.</span>}
      {scope.id && !all && <span>Showing records created or linked in this mission.</span>}
      {scope.id && !scope.canCreate && scope.mission && <span>New native records require an active shared mission and edit access.</span>}
      {scope.error && <p role="alert">This mission could not be opened.</p>}
      {scope.canEdit && <details>
        <summary className="cursor-pointer">Find and link an existing record</summary>
        <MissionReferencePicker mission={scope.mission} kind={kind} />
      </details>}
    </div>
  )
}

export function MissionReferencePicker({ mission, kind }) {
  const [search, setSearch] = useState('')
  const q = search.trim()
  const cache = useQueryClient()
  const { data = [], isError, isFetching, isSuccess } = useQuery({
    queryKey: ['mission-reference-search', kind, q],
    queryFn: async () => (await api.get(`/missions/references/${kind}`, { params: { q } })).data,
    enabled: q.length >= 2,
  })
  const link = useMutation({
    mutationFn: (id) => api.put(`/missions/${mission.id}/references/${kind}/${id}`),
    onSuccess: async () => {
      await Promise.all([
        cache.invalidateQueries({ queryKey: ['mission', String(mission.id)] }),
        cache.invalidateQueries({ queryKey: [kind === 'hunts' ? 'huntOperations' : kind] }),
      ])
      toast.success('Record linked; original unchanged')
    },
    onError: (error) => toast.error(error.response?.data?.detail || 'Could not link record'),
  })
  return (
    <div className="space-y-2 py-2">
      <input className="rounded border bg-transparent px-3 py-2" aria-label="Search accessible records"
        placeholder="Search by name" value={search} onChange={(event) => setSearch(event.target.value)} />
      {isError && <p role="alert">Could not find reference records.</p>}
      {isFetching && <p role="status">Searching…</p>}
      {q.length >= 2 && isSuccess && data.length === 0 && <p>No matching records.</p>}
      <ul className="space-y-1">
        {q.length >= 2 && data.map((item) => {
          const existing = mission[kind].find((record) => record.id === item.id)
          return (
            <li key={item.id} className="flex flex-wrap items-center gap-2">
              <span>{item.label}</span>
              <span className="text-xs">Origin: {item.origin_name ?? 'Global Operations'}</span>
              <button type="button" className="btn-secondary" disabled={link.isPending || Boolean(existing)}
                onClick={() => link.mutate(item.id)}>{existing ? existing.created_here ? 'Created here' : 'Linked here' : 'Link to mission'}</button>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
export function MissionRecordLabel({ origin, missionId }) {
  const { data = [] } = useMissions()
  const mission = data.find((item) => item.id === origin)
  const source = origin ? mission?.name || `Mission #${origin}` : 'Global Operations'
  if (!missionId) return <span className="text-xs">Origin: {source}</span>
  if (String(origin) === missionId) return <span className="text-xs">Created here</span>
  return <span className="text-xs">Linked here · Origin: {source}</span>
}

export function LinkRecordToMission({ kind, recordId, origin }) {
  const missionId = useMissionId()
  const { data = [], isError } = useMissions()
  const [selected, setSelected] = useState('')
  const cache = useQueryClient()
  const missions = data.filter((m) => m.can_edit && !m.archived_at && m.id !== origin)
  const destination = [selected, missionId].find((id) => missions.some((m) => String(m.id) === id)) ?? ''
  const link = useMutation({
    mutationFn: (id) => api.put(`/missions/${id}/references/${kind}/${recordId}`),
    onSuccess: async (_, id) => {
      await Promise.all([
        cache.invalidateQueries({ queryKey: ['mission', id] }),
        cache.invalidateQueries({ queryKey: [kind === 'hunts' ? 'huntOperations' : 'investigations'] }),
      ])
      toast.success('Record linked; original unchanged')
    },
    onError: (error) => toast.error(error.response?.data?.detail || 'Could not link record'),
  })
  const originMission = data.find((mission) => mission.id === origin)
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span>Origin: {originMission ? <Link className="underline" to={`/missions/${originMission.id}`}>{originMission.name}</Link>
        : origin ? `Mission #${origin}` : 'Global Operations'}</span>
      {isError && <span role="alert">Could not load destinations.</span>}
      {missions.length > 0 && <>
        <select aria-label="Destination mission" className="rounded border bg-transparent px-2 py-1 dark:bg-gray-900"
          value={destination} onChange={(event) => setSelected(event.target.value)} disabled={link.isPending}>
          <option value="" disabled>Choose mission</option>
          {missions.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
        </select>
        <button type="button" className="btn-secondary" disabled={!destination || link.isPending}
          onClick={() => link.mutate(destination)}>Link to mission</button>
      </>}
    </div>
  )
}

export function MissionInventoryLink({ id, inventory = false }) {
  const path = inventory ? '/ipam' : '/ipam?inventory=1'
  return <Link className="underline" to={withMission(path, id)}>{inventory ? 'Back to mission assets' : 'Open global inventory'}</Link>
}
