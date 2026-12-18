import { useContext, useState } from 'react'
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import api, { createHuntOperation, getAnalysts, getHuntOperations, getMission } from '../../api/client'
import { useAuth } from '../../contexts/AuthContext'
import { globalWorkspaceTarget, useMissionId, useMissions, withMission } from './missionScope'
import { MissionReferencePicker } from './MissionRecordControls'
import { MissionObservations } from './MissionIPAM'
import { HuntWorkspaceNavigationContext } from './HuntWorkspaceNavigationContext'
import { confirmHuntWorkspaceExit } from './huntWorkspaceNavigation'
import HuntWorkspaceSources from './HuntWorkspaceSources'

const kinds = { investigations: 'Investigations', hunts: 'Hunt operations', assets: 'IPAM assets' }
const resources = { investigations: '/investigations/', hunts: '/hunt-ops/' }
const field = 'rounded border border-gray-400 bg-transparent px-3 py-2'
const button = `${field} hover:bg-gray-500/10 disabled:opacity-50`
const report = (error) => {
  const detail = error.response?.data?.detail
  toast.error(typeof detail === 'string' ? detail : 'The mission request failed')
}

export function MissionSwitcher() {
  const { pathname, search, hash } = useLocation()
  const navigate = useNavigate()
  const cache = useQueryClient()
  const missionId = useMissionId()
  const { hasUnsavedChanges } = useContext(HuntWorkspaceNavigationContext)
  const workPage = /^\/(?:investigations|hunt-ops|ipam)$/.test(pathname)
  const scopedPage = workPage || pathname === '/resources' || pathname === '/create' || /^\/(?:investigations|hunt-ops)\/\d+(?:\/(?:edit|timeline))?$/.test(pathname)
  const { data = [], isError } = useMissions()
  const current = data.find((mission) => String(mission.id) === missionId)
  const [switching, setSwitching] = useState(false)
  const { data: hunts = [], isError: huntsError } = useQuery({
    queryKey: ['workspace-hunt-options'],
    queryFn: async () => {
      const items = []
      let total
      do {
        const page = await getHuntOperations({ exclude_tags: '_template', limit: 200, offset: items.length })
        if (!Array.isArray(page?.items) || !Number.isInteger(page.total)) throw new Error('Invalid hunt list')
        if (!page.items.length && items.length < page.total) throw new Error('Incomplete hunt list')
        items.push(...page.items)
        total = page.total
      } while (items.length < total)
      return items
    },
  })

  async function switchWorkspace(value) {
    if (!confirmHuntWorkspaceExit(hasUnsavedChanges, (message) => window.confirm(message))) return
    if (value === 'missions') {
      navigate('/missions')
      return
    }
    if (value === 'global') {
      navigate(globalWorkspaceTarget(pathname, search, hash), { state: { workspaceScope: 'global' } })
      return
    }
    if (value.startsWith('mission:')) {
      const id = value.slice('mission:'.length)
      navigate(workPage ? withMission(`${pathname}${search}`, id) : `/missions/${id}`)
      return
    }
    setSwitching(true)
    try {
      const huntId = value.slice('hunt:'.length)
      const { data: workspace } = await api.post(`/missions/hunts/${huntId}/workspace`)
      await cache.invalidateQueries({ queryKey: ['missions'] })
      navigate(withMission(`/hunt-ops/${huntId}`, workspace.mission_id))
    } catch (error) {
      report(error)
    } finally {
      setSwitching(false)
    }
  }

  return (
    <div className="mb-3 flex flex-wrap items-center gap-3 text-gray-900 dark:text-gray-100">
      <label htmlFor="metis-workspace" className="font-medium">Workspace</label>
      <select id="metis-workspace" className={`${field} dark:bg-gray-900`}
        disabled={switching}
        value={current ? current.workspace_hunt_id ? `hunt:${current.workspace_hunt_id}` : `mission:${current.id}` : missionId ? 'loading' : pathname === '/missions' ? 'missions' : 'global'}
        onChange={(event) => switchWorkspace(event.target.value)}>
        <option value="global">Global view</option>
        <option value="missions">Browse existing missions</option>
        {missionId && !current && <option value="loading" disabled>Mission workspace</option>}
        {current?.workspace_hunt_id && !hunts.some((hunt) => hunt.id === current.workspace_hunt_id) &&
          <option value={`hunt:${current.workspace_hunt_id}`}>{current.name}</option>}
        <optgroup label="Hunt operations">
          {hunts.map((hunt) => <option key={hunt.id} value={`hunt:${hunt.id}`}>{hunt.title}</option>)}
        </optgroup>
        <optgroup label="Existing missions">
          {data.filter((mission) => !mission.workspace_hunt_id && (!mission.archived_at || mission.id === current?.id)).map((mission) => (
            <option key={mission.id} value={`mission:${mission.id}`}>{mission.name}{mission.archived_at ? ' (archived)' : ''}</option>
          ))}
        </optgroup>
      </select>
      {current && <span>{current.workspace_hunt_id ? 'Hunt workspace' : `${current.visibility === 'restricted' ? 'Restricted' : 'Shared'} mission`}</span>}
      {current && !pathname.startsWith('/missions/') && <Link className="underline" to={`/missions/${current.id}`}>Workspace overview</Link>}
      {current && !scopedPage && pathname !== '/knowledge-graph' && pathname !== '/correlations' && !pathname.startsWith('/missions') && (
        <span>
          {/^\/analytics\/?$/.test(pathname)
            ? 'Analytics defaults to this workspace summary; Global panels load only when selected'
            : 'This page shows global data'}
        </span>
      )}
      {isError && <span role="alert">Could not load missions.</span>}
      {huntsError && <span role="alert">Could not load hunt operations.</span>}
    </div>
  )
}

export default function MissionWorkspace() {
  const { missionId } = useParams()
  return missionId ? <MissionDetail key={missionId} id={missionId} /> : <MissionDirectory />
}

function MissionDirectory() {
  const navigate = useNavigate()
  const cache = useQueryClient()
  const [busy, setBusy] = useState(false)
  const [filter, setFilter] = useState('')
  const { data = [], isError, isPending } = useMissions()
  const missions = data.filter((item) => item.name.toLowerCase().includes(filter.trim().toLowerCase()))

  async function create(event) {
    event.preventDefault()
    setBusy(true)
    try {
      const { data: mission } = await api.post('/missions', Object.fromEntries(new FormData(event.currentTarget)))
      await cache.invalidateQueries({ queryKey: ['missions'] })
      navigate(`/missions/${mission.id}`)
    } catch (error) {
      report(error)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-5 text-gray-900 dark:text-gray-100">
      <h1 className="text-2xl font-bold">Mission Workspaces</h1>
      <form className="flex flex-wrap gap-2" onSubmit={create}>
        <input className={field} name="name" aria-label="Mission name" placeholder="Mission name" required maxLength={160} />
        <input className={field} name="description" aria-label="Mission description" placeholder="Description (optional)" maxLength={8000} />
        <select className={`${field} dark:bg-gray-900`} name="kind" aria-label="Mission type">
          <option value="threat_hunt">Threat hunt</option>
          <option value="incident_operation">Incident operation</option>
        </select>
        <select className={`${field} dark:bg-gray-900`} name="visibility" aria-label="Mission visibility">
          <option value="shared">Shared</option>
          <option value="restricted">Restricted to members</option>
        </select>
        <button className={button} disabled={busy}>Create mission</button>
      </form>
      <input className={field} aria-label="Filter missions" placeholder="Search active and archived missions"
        value={filter} onChange={(event) => setFilter(event.target.value)} />
      {isPending && <p>Loading missions...</p>}
      {isError && <p role="alert">Could not load missions.</p>}
      {!isPending && !isError && !missions.length && <p>No matching missions.</p>}
      <ul className="space-y-2">
        {missions.map((mission) => (
          <li key={mission.id}>
            <Link className="underline" to={`/missions/${mission.id}`}>{mission.name}</Link>
            {' · '}{mission.visibility}{mission.archived_at ? ' · archived' : ''}
          </li>
        ))}
      </ul>
    </div>
  )
}

function MissionDetail({ id }) {
  const { user } = useAuth()
  const cache = useQueryClient()
  const navigate = useNavigate()
  const [busy, setBusy] = useState(false)
  const [kind, setKind] = useState('investigations')
  const { data: mission, isPending, isError } = useQuery({
    queryKey: ['mission', id], queryFn: () => getMission(id), refetchOnWindowFocus: true,
  })
  const canEdit = mission?.can_edit && !mission.archived_at
  const owner = mission?.owner_id === user?.id
  const { data: analysts = [], isError: analystsError } = useQuery({
    queryKey: ['mission-member-analysts'], queryFn: () => getAnalysts(true),
    enabled: Boolean(owner),
  })

  async function change(operation, onSuccess) {
    setBusy(true)
    try {
      const result = await operation()
      await Promise.all([
        cache.invalidateQueries({ queryKey: ['missions'] }),
        cache.invalidateQueries({ queryKey: ['mission', id] }),
      ])
      onSuccess?.(result)
    } catch (error) {
      report(error)
    } finally {
      setBusy(false)
    }
  }

  if (isPending) return <p>Loading mission...</p>
  if (isError) return <p role="alert">This mission could not be opened. <Link className="underline" to="/missions">Browse missions</Link></p>

  return (
    <div className="space-y-6 text-gray-900 dark:text-gray-100">
      <header>
        <Link className="underline" to="/missions">All missions</Link>
        <h1 className="text-2xl font-bold">{mission.name}</h1>
        <p>{mission.kind === 'threat_hunt' ? 'Threat hunt' : 'Incident operation'} · {mission.visibility}{mission.archived_at ? ' · archived' : ''}</p>
        {mission.description && <p className="whitespace-pre-wrap">{mission.description}</p>}
        <nav className="mt-2 flex gap-4">
          {[['/investigations', 'Investigations'], ['/hunt-ops', 'Hunt Ops'], ['/ipam', 'IPAM']].map(([path, label]) => (
            <Link key={path} className="underline" to={withMission(path, id)}>{label}</Link>
          ))}
        </nav>
      </header>
      {mission.visibility === 'restricted' && <p role="note">Mission details, links, and observations are member-only. Linked investigations and hunts remain visible under their existing access rules. New native investigations and hunts are available in shared missions only.</p>}
      {mission.workspace_hunt_id && mission.visibility === 'shared' && !mission.archived_at &&
        <HuntWorkspaceSources key={`${id}:${user?.id}`} missionId={id} userId={user?.id} canEdit={canEdit} />}
      {canEdit && mission.visibility === 'shared' && (
        <section className="flex flex-wrap items-center gap-3">
          <Link className={button} to={`/create?mission=${id}`}>Create investigation here</Link>
          <form className="flex gap-2" onSubmit={(event) => {
            event.preventDefault()
            const title = new FormData(event.currentTarget).get('title').trim()
            if (!title) return
            change(() => createHuntOperation({ title, origin_mission_id: Number(id) }),
              (hunt) => navigate(`/hunt-ops/${hunt.id}?edit=1&mission=${id}`))
          }}>
            <input className={field} name="title" placeholder="New hunt title" aria-label="New hunt title" required maxLength={500} />
            <button className={button} disabled={busy}>Create hunt here</button>
          </form>
        </section>
      )}
      {canEdit && <section className="space-y-2">
        <h2 className="text-lg font-semibold">Find and link an existing record</h2>
        <select className={`${field} dark:bg-gray-900`} aria-label="Reference type" value={kind} onChange={(event) => setKind(event.target.value)}>
          {Object.entries(kinds).map(([key, title]) => <option key={key} value={key}>{title}</option>)}
        </select>{' '}
        <MissionReferencePicker key={kind} mission={mission} kind={kind} />
      </section>}
      {Object.entries(kinds).map(([key, title]) => (
        <section key={key}>
          <h2 className="text-lg font-semibold">{title}</h2>
          {!mission[key].length && <p>None yet.</p>}
          <ul className="space-y-1">
            {mission[key].map((item) => (
              <li key={item.id} className="flex flex-wrap items-center gap-2">
                <Link className="underline" to={withMission(resources[key] ? `${resources[key]}${item.id}` : `/ipam?focus=${item.id}`, id)}>{item.label}</Link>
                <span>· {key === 'hunts' && item.id === mission.workspace_hunt_id ? 'Workspace hunt' : item.created_here ? 'Created here' : 'Linked reference'}</span>
                {canEdit && !item.created_here && !(key === 'hunts' && item.id === mission.workspace_hunt_id) && <button className={button} disabled={busy}
                  onClick={() => change(() => api.delete(`/missions/${id}/references/${key}/${item.id}`))}>Unlink</button>}
              </li>
            ))}
          </ul>
        </section>
      ))}
      <MissionObservations mission={mission} canEdit={canEdit} />
      {owner && <section className="space-y-2">
        <h2 className="text-lg font-semibold">Mission members</h2>
        {analystsError && <p role="alert">Could not load analysts.</p>}
        {mission.member_ids.map((memberId) => (
          <div className="flex items-center gap-2" key={memberId}>
            <span>{analysts.find((analyst) => analyst.id === memberId)?.email ?? `Analyst #${memberId}`}</span>
            <button className={button} disabled={busy}
              onClick={() => change(() => api.delete(`/missions/${id}/members/${memberId}`))}>Remove</button>
          </div>
        ))}
        <form className="flex gap-2" onSubmit={(event) => {
          event.preventDefault()
          const member = new FormData(event.currentTarget).get('analyst')
          if (member) change(() => api.put(`/missions/${id}/members/${member}`))
        }}>
          <select className={`${field} dark:bg-gray-900`} name="analyst" aria-label="Analyst to add" required defaultValue="">
            <option value="" disabled>Select an analyst</option>
            {analysts.filter((analyst) => analyst.id !== user.id && !mission.member_ids.includes(analyst.id))
              .map((analyst) => <option key={analyst.id} value={analyst.id}>{analyst.email}</option>)}
          </select>
          <button className={button} disabled={busy}>Add member</button>
        </form>
        {!mission.archived_at && <button className={button} disabled={busy}
          onClick={() => change(() => api.put(`/missions/${id}/archive`))}>Archive mission</button>}
      </section>}
    </div>
  )
}
