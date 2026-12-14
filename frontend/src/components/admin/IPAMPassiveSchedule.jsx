import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api, { listDataSources } from '../../api/client'
import IPAMDiscoveryLocationMappings from './IPAMDiscoveryLocationMappings'
import IPAMPassiveHealth from './IPAMPassiveHealth'

function ApprovedScopes() {
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState(null)
  const [sourceId, setSourceId] = useState('')
  const scopes = useQuery({
    queryKey: ['ipam-passive-scopes'],
    queryFn: async () => (await api.get('/admin/ipam/passive-schedule/scopes')).data,
  })
  const sources = useQuery({ queryKey: ['data-sources'], queryFn: () => listDataSources() })
  useEffect(() => {
    if (draft === null && scopes.data) {
      setDraft(scopes.data.sources.map(source => ({
        ...source,
        cidrsText: source.cidrs.join('\n'),
      })))
    }
  }, [draft, scopes.data])
  const save = useMutation({
    mutationFn: async (value) => (await api.put('/admin/ipam/passive-schedule/scopes', value)).data,
    onSuccess: (result) => {
      setDraft(result.sources.map(source => ({
        ...source,
        source_name: sources.data?.sources?.find(item => item.id === source.source_id)?.name,
        active: true,
        cidrsText: source.cidrs.join('\n'),
      })))
      queryClient.invalidateQueries({ queryKey: ['ipam-passive-scopes'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-passive-schedule'] })
    },
  })
  const candidates = (sources.data?.sources || []).filter(source =>
    source.source_type === 'elasticsearch' && source.enabled &&
    !draft?.some(item => item.source_id === source.id))
  const detail = save.error?.response?.data?.detail
  const errorMessage = typeof detail === 'string' ? detail
    : Array.isArray(detail) ? detail.map(item => item.msg).filter(Boolean).join('; ')
      : detail?.message

  return (
    <section className="rounded-xl border p-5 space-y-4">
      <h3 className="text-lg font-semibold">Approved scheduled collection scopes</h3>
      <p>Scheduled runs query only approved Elasticsearch sources and CIDRs. No approvals means no scheduled collection.</p>
      <p>Only network-connection telemetry with supported IP fields is collected; other discovery agents and enrichers are disabled for scheduled runs.</p>
      <p>Events with both approved and unapproved addresses in the same IP field are excluded from that field's collection.</p>
      <p>IPv4-mapped addresses are treated as IPv4; approve them using IPv4 CIDRs, including when approving broad IPv6 ranges.</p>
      {(scopes.isError || sources.isError) && <p role="alert">Could not load approved scopes or data sources.</p>}
      {(scopes.isLoading || sources.isLoading) ? <p>Loading scopes…</p> : draft && !scopes.isError && !sources.isError && (
        <form className="space-y-3" onSubmit={(event) => {
          event.preventDefault()
          save.mutate({ sources: draft.map(item => ({
            source_id: item.source_id,
            cidrs: item.cidrsText.split(/[\n,]+/).map(value => value.trim()).filter(Boolean),
          })) })
        }}>
          {draft.length === 0 && <p>No sources approved.</p>}
          {draft.map(item => (
            <div key={item.source_id} className="rounded border p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <strong>{item.source_name || `Source ${item.source_id}`}</strong>
                <button type="button" className="underline" disabled={save.isPending}
                  onClick={() => { save.reset(); setDraft(current => current.filter(source => source.source_id !== item.source_id)) }}>Remove</button>
              </div>
              {!item.active && <p role="alert">This approval is inactive or its source identity changed. Remove it and explicitly add the source again if appropriate.</p>}
              <label className="block" htmlFor={`ipam-scope-${item.source_id}`}>Approved CIDRs, one per line
                <textarea id={`ipam-scope-${item.source_id}`} className="block text-black w-full" required rows={3}
                  disabled={save.isPending || !item.active} value={item.cidrsText}
                  onChange={(event) => {
                    const value = event.target.value
                    save.reset()
                    setDraft(current => current.map(source =>
                      source.source_id === item.source_id ? { ...source, cidrsText: value } : source))
                  }} />
              </label>
            </div>
          ))}
          <div className="flex items-center gap-2">
            <label htmlFor="ipam-scope-source">Add enabled source</label>
            <select id="ipam-scope-source" className="text-black" value={sourceId} disabled={save.isPending}
              onChange={(event) => setSourceId(event.target.value)}>
              <option value="">Select a source</option>
              {candidates.map(source => <option key={source.id} value={source.id}>{source.name}</option>)}
            </select>
            <button type="button" className="underline" disabled={!sourceId || save.isPending} onClick={() => {
              const source = candidates.find(item => String(item.id) === sourceId)
              if (!source) return
              save.reset()
              setDraft(current => [...current, { source_id: source.id, source_name: source.name, active: true, cidrsText: '' }])
              setSourceId('')
            }}>Add</button>
          </div>
          <button className="rounded bg-teal-600 px-3 py-2 text-white disabled:opacity-50" type="submit"
            disabled={save.isPending || scopes.isError || sources.isError || draft.some(item => !item.active)}>
            Save approved scopes
          </button>
          {save.isError && <p role="alert">{errorMessage || 'Could not save approved scopes.'}</p>}
          {save.isSuccess && <p role="status">Approved scopes saved.</p>}
        </form>
      )}
    </section>
  )
}

export default function IPAMPassiveSchedule() {
  const queryClient = useQueryClient()
  const [form, setForm] = useState(null)
  const schedule = useQuery({
    queryKey: ['ipam-passive-schedule'],
    queryFn: async () => (await api.get('/admin/ipam/passive-schedule')).data,
  })
  const history = useQuery({
    queryKey: ['ipam-passive-schedule-history'],
    queryFn: async () => (await api.get('/admin/ipam/passive-schedule/history')).data,
    refetchInterval: 30000,
  })
  useEffect(() => {
    if (schedule.data) {
      const { enabled, interval_minutes, time_range, scan_level } = schedule.data
      setForm({ enabled, interval_minutes, time_range, scan_level })
    }
  }, [schedule.data])
  const save = useMutation({
    mutationFn: async (value) => (await api.put('/admin/ipam/passive-schedule', value)).data,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-passive-schedule'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-passive-health'] })
    },
  })

  if (schedule.isLoading) return <p>Loading passive discovery settings…</p>
  if (schedule.isError || !form) return <p role="alert">Could not load passive discovery settings.</p>

  return (
    <>
    <section className="rounded-xl border p-5 space-y-4">
      <h3 className="text-lg font-semibold">Scheduled passive discovery</h3>
      <p>Queries approved Elasticsearch sources and CIDRs for existing telemetry. Does not perform active scans.</p>
      <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); save.mutate(form) }}>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
          Enable scheduled discovery
        </label>
        <label className="block">Interval (minutes, 15–10080)
          <input className="block text-black" type="number" min="15" max="10080" step="1" required
            value={form.interval_minutes} onChange={(e) => setForm({ ...form, interval_minutes: Number(e.target.value) })} />
        </label>
        <label className="block">Telemetry window
          <select className="block text-black" value={form.time_range} onChange={(e) => setForm({ ...form, time_range: e.target.value })}>
            {['1h', '24h', '7d', '30d'].map((value) => <option key={value}>{value}</option>)}
          </select>
        </label>
        <label className="block">Enrichment depth
          <select className="block text-black" value={form.scan_level} onChange={(e) => setForm({ ...form, scan_level: e.target.value })}>
            {['quick', 'balanced', 'deep'].map((value) => <option key={value}>{value}</option>)}
          </select>
        </label>
        <p>Scheduled scope enforcement currently disables enrichers regardless of the selected depth.</p>
        <button className="rounded bg-teal-600 px-3 py-2 text-white disabled:opacity-50" disabled={save.isPending} type="submit">Save</button>
        {save.isError && <p role="alert">Could not save passive discovery settings.</p>}
        {save.isSuccess && <p role="status">Settings saved.</p>}
      </form>
      <p>Next run: {schedule.data.next_run_at || 'Not scheduled'}</p>
      <h4 className="font-semibold">Recent runs</h4>
      {history.isError ? <p role="alert">Could not load run history.</p> : history.isLoading ? <p>Loading history…</p> :
        history.data.history.length === 0 ? <p>No recorded runs.</p> :
          <ul className="space-y-2">{history.data.history.map((run) => (
            <li key={run.id}>
              {run.started_at} — {run.status}
              {run.error && <div>{run.error}</div>}
              {run.result && <pre className="whitespace-pre-wrap">{JSON.stringify(run.result, null, 2)}</pre>}
            </li>
          ))}</ul>}
    </section>
    <ApprovedScopes />
    <IPAMPassiveHealth />
    <IPAMDiscoveryLocationMappings />
    </>
  )
}
