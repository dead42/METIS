import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { formatHealthTime, scheduleAlerts, scheduleConfigKey, scheduleDraft, schedulePayload, scheduleRefreshDecision } from './integrationHealth'

const endpoint = '/admin/integration-health/schedule'

function ScheduleForm({ schedule }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [form, setForm] = useState(() => scheduleDraft(schedule))
  const [baseline, setBaseline] = useState(() => scheduleConfigKey(schedule))
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  const incoming = scheduleConfigKey(schedule)
  const draft = scheduleConfigKey(form)
  const decision = scheduleRefreshDecision(baseline, draft, incoming)
  const conflict = decision === 'conflict'
  useEffect(() => {
    if (decision === 'sync') {
      setForm(scheduleDraft(schedule))
      setBaseline(incoming)
      setSaved(false)
    }
  }, [incoming, baseline, draft])
  const input = `rounded border px-2 py-1.5 w-full ${isDarkMode ? 'bg-[#111] border-gray-700 text-white' : 'bg-white border-gray-300 text-gray-900'}`
  const update = patch => { setForm(previous => ({ ...previous, ...patch })); setSaved(false); setError('') }
  const changeSelection = (index, patch) => update({ selections: form.selections.map((item, i) => i === index ? { ...item, ...patch } : item) })
  const save = useMutation({
    mutationFn: payload => api.put(endpoint, payload),
    onSuccess: () => { setSaved(true); queryClient.invalidateQueries({ queryKey: ['integration-health-schedule'] }); queryClient.invalidateQueries({ queryKey: ['integration-health'] }) },
    onError: err => setError(typeof err.response?.data?.detail === 'string' ? err.response.data.detail : 'Could not save schedule.'),
  })
  const submit = event => {
    event.preventDefault()
    if (conflict) return
    setError('')
    try { save.mutate(schedulePayload(form)) } catch (err) { setError(err.message) }
  }
  const results = schedule.results || {}
  const alerts = scheduleAlerts(schedule)

  return (
    <>
      <div className="text-sm space-y-1">
        <p>Schedule: {schedule.enabled ? 'Enabled' : 'Disabled'} · Run status: {schedule.status || 'Unknown'}</p>
        <p>Next run: {formatHealthTime(schedule.next_run_at)} · Last started: {formatHealthTime(schedule.last_started_at)} · Last finished: {formatHealthTime(schedule.last_finished_at)}</p>
        {['running', 'interrupted', 'recovery_required'].includes(schedule.status) && <p role="alert" className={isDarkMode ? 'text-amber-300' : 'text-amber-800'}>A run is active or was interrupted. If it remains running after restart, selected checks are blocked and offline recovery is required. Schedule updates are blocked while running.</p>}
      </div>
      {alerts.length > 0 && (
        <div role="alert" className="rounded border border-amber-500 p-3 text-sm">
          <p className="font-semibold">Scheduled check alerts</p>
          <ul className="list-disc ml-5">{alerts.map((alert, index) => <li key={`${alert.sourceId}-${index}`}>{alert.sourceId && `Source ${alert.sourceId}: `}{alert.message}</li>)}</ul>
          <p>These alerts appear here when the page is viewed; they are not external notifications.</p>
        </div>
      )}
      <form onSubmit={submit} className="space-y-3">
        <fieldset disabled={save.isPending} className="space-y-3">
        <label className="flex items-start gap-2 text-sm"><input type="checkbox" checked={form.enabled === true} onChange={event => update({ enabled: event.target.checked })} /><span>Enable scheduled checks for the selected sources</span></label>
        <div className="grid gap-3 sm:grid-cols-2 text-sm">
          <label>Interval (seconds, 300–86400)<input type="number" min="300" max="86400" step="1" required className={`${input} mt-1`} value={form.interval_seconds} onChange={event => update({ interval_seconds: event.target.value })} /></label>
          <label>Timeout (seconds, 1–10)<input type="number" min="1" max="10" step="1" required className={`${input} mt-1`} value={form.timeout_seconds} onChange={event => update({ timeout_seconds: event.target.value })} /></label>
        </div>
        <p className="text-sm">Select up to 10 distinct enabled Elasticsearch source IDs. Optional schema checks require an exact index and field together; wildcards are not supported. The server validates source eligibility.</p>
        {form.selections.map((selection, index) => (
          <fieldset key={index} className={`grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto] items-end rounded border p-3 text-sm ${isDarkMode ? 'border-gray-700' : 'border-gray-200'}`}>
            <legend>Source {index + 1}</legend>
            <label>Source ID<input required type="number" min="1" step="1" className={`${input} mt-1`} value={selection.source_id} onChange={event => changeSelection(index, { source_id: event.target.value })} /></label>
            <label>Exact index (optional)<input className={`${input} mt-1`} value={selection.index} onChange={event => changeSelection(index, { index: event.target.value })} /></label>
            <label>Exact field (optional)<input className={`${input} mt-1`} value={selection.field} onChange={event => changeSelection(index, { field: event.target.value })} /></label>
            <button type="button" className="underline py-2" aria-label={`Remove source ${index + 1}`} onClick={() => update({ selections: form.selections.filter((_, i) => i !== index) })}>Remove</button>
          </fieldset>
        ))}
        <div className="flex flex-wrap gap-3">
          <button type="button" disabled={form.selections.length >= 10} className="rounded border px-3 py-2 text-sm disabled:opacity-50" onClick={() => update({ selections: [...form.selections, { source_id: '', index: '', field: '' }] })}>Add source</button>
          <button type="submit" disabled={save.isPending || conflict} className="rounded bg-teal-600 px-3 py-2 text-sm text-white disabled:opacity-50">{save.isPending ? 'Saving...' : 'Save schedule'}</button>
        </div>
        </fieldset>
        {conflict && <p role="alert" className="text-sm text-amber-600">The saved schedule changed while you were editing. Your edits have been retained; reload the saved configuration before saving to avoid overwriting another administrator. <button type="button" className="underline" onClick={() => { setForm(scheduleDraft(schedule)); setBaseline(incoming); setError('') }}>Discard edits and reload</button></p>}
        {error && <p role="alert" className="text-red-500 text-sm">{error}</p>}
        {saved && !conflict && <p role="status" className="text-sm">Schedule saved.</p>}
      </form>
      <div className="text-sm">
        <h4 className="font-semibold">Recorded scheduled results</h4>
        {Object.keys(results).length === 0 ? <p>No scheduled observations recorded.</p> : (
          <ul className="space-y-2 mt-2">
            {Object.entries(results).map(([id, result]) => <li key={id} className={`rounded border p-3 ${isDarkMode ? 'border-gray-700' : 'border-gray-200'}`}>
              <p>Source {id} · Health: {result.health || 'unknown'} · Checked: {formatHealthTime(result.last_checked_at)}</p>
              <p>Schema: {result.schema_check ? `${result.schema_check.status || 'unknown'} · ${result.schema_check.index || 'unknown index'} / ${result.schema_check.field || 'unknown field'} · ${formatHealthTime(result.schema_check.checked_at)}` : 'Unknown / no schema observation'}</p>
            </li>)}
          </ul>
        )}
      </div>
    </>
  )
}

export default function IntegrationHealthSchedule() {
  const { isDarkMode } = useTheme()
  const query = useQuery({
    queryKey: ['integration-health-schedule'],
    queryFn: async () => {
      const { data } = await api.get(endpoint)
      if (typeof data?.enabled !== 'boolean' || !Array.isArray(data.selections)) throw new Error('Invalid schedule response')
      return data
    },
    refetchOnWindowFocus: false,
  })
  return (
    <section className={`space-y-4 rounded-lg border p-4 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`} aria-labelledby="integration-schedule-heading">
      <h3 id="integration-schedule-heading" className="font-semibold">Scheduled integration checks</h3>
      <p className="text-sm">Opt in to scheduled checks of selected sources. Viewing this page does not trigger a probe. Existing health checks continue on their own schedule; schema changes are compared with the first successful baseline for each selection.</p>
      {query.data && <button type="button" disabled={query.isFetching} className="rounded border px-3 py-1 text-sm disabled:opacity-50" onClick={() => query.refetch()}>Refresh status</button>}
      {query.isError && <p role="alert" className="text-red-500">Could not {query.data ? 'refresh' : 'load'} schedule. <button className="underline" onClick={() => query.refetch()}>Retry</button></p>}
      {query.isLoading ? <p role="status">Loading schedule...</p> : query.data && <ScheduleForm schedule={query.data} />}
    </section>
  )
}
