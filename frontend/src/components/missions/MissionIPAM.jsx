import { Link, useSearchParams } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import api from '../../api/client'
import { MissionInventoryLink, MissionReferencePicker } from './MissionRecordControls'
import { useMissionScope, withMission } from './missionScope'

export function MissionObservations({ mission, asset, canEdit }) {
  const cache = useQueryClient()
  const observations = asset ? mission.observations.filter((row) => row.asset_id === asset.id) : mission.observations
  const save = useMutation({
    mutationFn: (body) => api.post(`/missions/${mission.id}/observations`, body),
    onSuccess: () => cache.invalidateQueries({ queryKey: ['mission', String(mission.id)] }),
    onError: (error) => toast.error(error.response?.data?.detail || 'Could not record observation'),
  })
  return (
    <section className="space-y-2">
      <h2 className="text-lg font-semibold">Mission observations</h2>
      {canEdit && mission.assets.length > 0 && (
        <form className="flex flex-wrap items-start gap-2" onSubmit={(event) => {
          event.preventDefault()
          const form = event.currentTarget
          const values = new FormData(form)
          save.mutate({ asset_id: asset?.id ?? Number(values.get('asset')), note: values.get('note') },
            { onSuccess: () => form.reset() })
        }}>
          {!asset && <select className="rounded border bg-transparent px-3 py-2 dark:bg-gray-900" name="asset" aria-label="Observed asset">
            {mission.assets.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
          </select>}
          <textarea className="rounded border bg-transparent px-3 py-2" name="note" aria-label="Observation"
            placeholder="This note stays in the mission" required maxLength={8000} />
          <button className="btn-secondary" disabled={save.isPending}>Record observation</button>
        </form>
      )}
      {!observations.length && <p>No observations yet.</p>}
      {observations.map((observation) => (
        <article key={observation.id} className="border-l pl-3">
          <h3>{observation.asset_label} · {new Date(observation.recorded_at).toLocaleString()}</h3>
          <p className="whitespace-pre-wrap">{observation.note}</p>
        </article>
      ))}
    </section>
  )
}

export default function MissionIPAM() {
  const { id, mission, canEdit, error } = useMissionScope()
  const [params] = useSearchParams()
  if (error) return <p role="alert">This mission could not be opened.</p>
  if (!mission) return <p role="status">Loading mission assets…</p>

  const focus = params.get('focus')
  const asset = mission.assets.find((item) => String(item.id) === focus)
  const assetUrl = asset && withMission(`/ipam?${new URLSearchParams({
    inventory: '1', ipam_view: 'table', ipam_search: asset.network,
  })}`, id)

  return (
    <div className="space-y-5">
      <header className="space-y-2">
        <h1 className="text-2xl font-bold">IPAM · {mission.name}</h1>
        <p>Linked assets come from global IPAM. Observations stay in this mission and do not change inventory.</p>
        <MissionInventoryLink id={id} />
      </header>
      {canEdit && <details>
        <summary className="cursor-pointer">Find and link an inventory asset</summary>
        <MissionReferencePicker mission={mission} kind="assets" />
      </details>}
      <section className="card space-y-3">
        <h2 className="text-lg font-semibold">Linked assets</h2>
        {!mission.assets.length && <p>No assets linked yet.</p>}
        <ul className="flex flex-wrap gap-3">
          {mission.assets.map((item) => (
            <li key={item.id}><Link className="underline" aria-current={item.id === asset?.id ? 'true' : undefined}
              to={withMission(`/ipam?focus=${item.id}`, id)}>{item.label}</Link></li>
          ))}
        </ul>
        {focus && !asset && <p>This asset is not linked to the mission.</p>}
        {asset && <>
          <h3 className="font-semibold">{asset.label}</h3>
          <p>{asset.network}{asset.device_type ? ` · ${asset.device_type}` : ''}</p>
          <Link className="underline" to={assetUrl}>Find this asset in global inventory</Link>
        </>}
      </section>
      <MissionObservations key={asset?.id ?? 'all'} mission={mission} asset={asset} canEdit={canEdit} />
    </div>
  )
}
