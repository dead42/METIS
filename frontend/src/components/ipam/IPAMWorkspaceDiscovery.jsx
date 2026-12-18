import React, { useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import api from '../../api/client'
import { canCollectWorkspace, discoveryError, scanPorts, selectedWorkspaceIds, workspaceDiscoveryApi } from './workspaceDiscovery'

const readOptions = { retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false, retryOnMount: false }
const show = value => value == null ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value)

function History({ passive, service, missionId, canWrite, busy, perform, locked }) {
  const cache = useQueryClient()
  const kind = passive ? 'passive' : 'scan'
  const [cursors, setCursors] = useState([null])
  const [recordId, setRecordId] = useState(null)
  const before = cursors.at(-1)
  const list = useQuery({
    queryKey: ['ipam-workspace-discovery', missionId, kind, before],
    queryFn: ({ signal }) => service.history(passive, before, signal),
    ...readOptions,
  })
  const result = useQuery({
    queryKey: ['ipam-workspace-discovery-result', missionId, kind, recordId],
    queryFn: ({ signal }) => service.detail(passive, recordId, signal),
    enabled: recordId != null, ...readOptions,
  })
  const title = passive ? 'Passive discovery' : 'Active scan'
  return <section className="space-y-2 border-t pt-3" aria-label={`${title} history`}>
    <h4 className="font-semibold">{title} history</h4>
    <button className="btn-secondary" disabled={list.isFetching || busy} onClick={() => list.refetch()}>Refresh {kind} history</button>
    {list.isFetching && <p role="status">Loading {kind} history…</p>}
    {list.isError && <p role="alert">{title} history unavailable: {discoveryError(list.error)} No Global fallback is used. Workspace schema migrations may still be pending.</p>}
    {list.isError && list.data && <p>Showing the last successful history response; it may be out of date.</p>}
    {!list.isError && list.isSuccess && !list.data.items.length && <p>No {kind} history on this page.</p>}
    {list.data?.items.map(row => <div key={row.id} className="flex flex-wrap items-center gap-2 text-sm">
      <button className="btn-secondary" onClick={() => setRecordId(row.id)}>Open {kind} #{row.id}</button>
      <span>{passive ? `${row.completeness} · source #${row.source_id} · ${row.time_range} · ${show(row.collected_at)} · analyst #${row.collected_by}`
        : `${row.status} · ${show(row.created_at)} · analyst #${row.created_by}`}</span>
    </div>)}
    <div className="flex gap-2">
      <button className="btn-secondary" disabled={cursors.length === 1 || list.isFetching || busy}
        onClick={() => setCursors(previous => previous.slice(0, -1))}>Newer {kind} history</button>
      <button className="btn-secondary" disabled={list.isError || !list.data?.next_before_id || list.isFetching || busy}
        onClick={() => setCursors(previous => [...previous, list.data.next_before_id])}>Older {kind} history</button>
    </div>
    {recordId != null && <section className="space-y-2 rounded border p-3" aria-label={`${title} results`}>
      <h5 className="font-semibold">{title} #{recordId} results</h5>
      <button className="btn-secondary" disabled={result.isFetching || busy} onClick={() => result.refetch()}>Refresh {kind} results</button>
      {result.isFetching && <p role="status">Loading results…</p>}
      {result.isError && <p role="alert">Results unavailable: {discoveryError(result.error)}</p>}
      {result.isError && result.data && <p>Showing the last successful results response; it may be out of date.</p>}
      {result.data && <div className="space-y-2 text-sm">
        <p>Workspace #{result.data.origin_mission_id} · {passive
          ? `source #${result.data.source_id} · analyst #${result.data.collected_by} · ${show(result.data.collected_at)}`
          : `created by analyst #${result.data.created_by} · ${result.data.status} · ${show(result.data.created_at)}`}</p>
        {passive ? <>
          <p>Scope entries: {result.data.scope_entries?.map(entry => `#${entry.entry_id} (${entry.network})`).join(', ') || '—'}</p>
          <p>Scope networks: {result.data.scope_networks?.join(', ') || '—'} · Time range: {result.data.time_range}</p>
          <p role={result.data.completeness === 'partial' ? 'alert' : undefined}>Completeness: {result.data.completeness}.
            {' '}Truncations: {show(result.data.diagnostics?.truncation_count)} · Skipped fields: {show(result.data.diagnostics?.skipped_field_count)}.
            {result.data.completeness === 'partial' && ' Partial results are not a complete account of activity.'}</p>
          <p>Passive source observations only; no inventory creation, identity confirmation, or topology inference.</p>
          <div className="overflow-x-auto"><table className="w-full text-left"><thead><tr><th>Observed IP</th><th>Times seen</th><th>First seen</th><th>Last seen</th></tr></thead>
            <tbody>{result.data.observations.map(row => <tr key={row.id}><td>{row.ip_address}</td><td>{row.times_seen}</td><td>{show(row.first_seen)}</td><td>{show(row.last_seen)}</td></tr>)}</tbody>
          </table></div>
          {!result.data.observations.length && <p>No observations recorded for this run.</p>}
        </> : <>
          <p>Each target is collected separately by an explicit action. TCP open, closed and unknown are observations, not confirmed device identity.</p>
          {result.data.targets.map(target => {
            const action = `target:${recordId}:${target.id}`
            return <div key={target.id} className="rounded border p-2 space-y-1">
              <p>Target #{target.id} · entry #{target.ipam_entry_id} · {target.ip_address} · TCP ports: {target.ports?.join(', ')} · {target.status}</p>
              <p>Collected: {show(target.collected_at)} · Method: {show(target.evidence?.method)} · Provenance: {show(target.evidence?.provenance)}</p>
              {target.evidence?.ports?.length > 0 && <ul className="list-disc pl-5">
                {target.evidence.ports.map(port => <li key={port.port}>TCP {port.port}: {port.status}</li>)}
              </ul>}
              <button className="btn-secondary" disabled={!canWrite || busy || result.isError || result.isFetching ||
                result.data.status !== 'queued' || target.status !== 'pending' || locked[action]}
                onClick={() => perform(action, `Collect target #${target.id} in scan #${recordId}`, () => service.collect(recordId, target.id), () => {
                  cache.invalidateQueries({ queryKey: ['ipam-workspace-discovery-result', missionId, kind, recordId] })
                  cache.invalidateQueries({ queryKey: ['ipam-workspace-discovery', missionId, kind] })
                })}>Collect target #{target.id}</button>
              {locked[action] && <p>Collection attempted. Refresh results to verify; this target cannot be submitted again here.</p>}
            </div>
          })}
        </>}
      </div>}
    </section>}
  </section>
}

export default function IPAMWorkspaceDiscovery({ missionId, scope, user, selectedEntries, inventoryReady }) {
  const service = workspaceDiscoveryApi(api, missionId)
  const canWrite = canCollectWorkspace(user, scope, missionId)
  const cache = useQueryClient()
  const lockKey = ['ipam-workspace-discovery-attempts', missionId]
  const [locked, setLocked] = useState(() => {
    cache.setQueryDefaults(['ipam-workspace-discovery-attempts'], { gcTime: Infinity })
    return cache.getQueryData(lockKey) || {}
  })
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const messageKey = ['ipam-workspace-discovery-messages', missionId]
  const [messages, setMessages] = useState(() => {
    cache.setQueryDefaults(['ipam-workspace-discovery-messages'], { gcTime: Infinity })
    return cache.getQueryData(messageKey) || []
  })
  const [ports, setPorts] = useState('22,80,443')
  const [sourceId, setSourceId] = useState('')
  const [timeRange, setTimeRange] = useState('7d')
  const sources = useQuery({
    queryKey: ['ipam-workspace-discovery-sources', missionId],
    queryFn: ({ signal }) => service.sources(signal),
    enabled: canWrite, ...readOptions,
  })
  // Availability reads never invoke collection; failed schema checks keep writes disabled.
  const availability = useQuery({
    queryKey: ['ipam-workspace-discovery', missionId, 'scan', null],
    queryFn: ({ signal }) => service.history(false, null, signal), ...readOptions,
  })
  const passiveAvailability = useQuery({
    queryKey: ['ipam-workspace-discovery', missionId, 'passive', null],
    queryFn: ({ signal }) => service.history(true, null, signal), ...readOptions,
  })
  let selectionError = ''
  try { selectedWorkspaceIds(selectedEntries, missionId) } catch (error) { selectionError = error.message }
  let portsError = ''
  try { scanPorts(ports) } catch (error) { portsError = error.message }
  const hostError = selectedEntries.some(entry => entry.do_not_scan || !entry.network || entry.network.includes('/'))
  const ready = canWrite && inventoryReady && !busy && !selectionError
  function recordMessage(message) {
    const updated = [...(cache.getQueryData(messageKey) || []), message]
    cache.setQueryData(messageKey, updated)
    setMessages(updated)
  }
  async function perform(action, label, request, onSuccess) {
    if (!canWrite || pending.current || cache.getQueryData(lockKey)?.[action]) return
    pending.current = true
    setBusy(true)
    const attempts = { ...cache.getQueryData(lockKey), [action]: true }
    cache.setQueryData(lockKey, attempts)
    setLocked(attempts)
    try {
      const data = await request()
      recordMessage({ text: `${label}: saved. ${action.startsWith('target:') ? 'Refresh results for persisted evidence.'
        : data.job_id ? `Scan #${data.job_id}; open it in history and collect each target explicitly.`
          : `Run #${data.run_id}; ${data.completeness}. Open history for observations and diagnostics.`}` })
      if (!action.startsWith('target:')) {
        const remaining = { ...cache.getQueryData(lockKey) }
        delete remaining[action]
        cache.setQueryData(lockKey, remaining)
        setLocked(remaining)
      }
      onSuccess?.()
    } catch (error) {
      recordMessage({ error: true, text: `${label}: ${discoveryError(error)} Outcome may be uncertain. This action will not be retried. Refresh history/results to verify before any further work.` })
    } finally {
      pending.current = false
      setBusy(false)
    }
  }
  return <section className="space-y-4 rounded border p-4" aria-label="Workspace scan and passive discovery">
    <h3 className="text-lg font-semibold">Workspace scan &amp; passive discovery</h3>
    <p className="text-sm">Only explicitly selected native inventory entries in workspace #{missionId} are used. Linked assets and Global tools are excluded. Selection clears when changing inventory search or page. Nothing collects automatically, and writes are never automatically retried.</p>
    {!canWrite && <p role="status">Collection requires discovery scan permission and edit access to an active shared hunt workspace. History remains read-only.</p>}
    <p className="text-sm">Selected entries ({selectedEntries.length}/100): {selectedEntries.length
      ? selectedEntries.map(entry => `#${entry.id} ${entry.network}`).join(', ') : 'None — select inventory rows above.'}</p>
    {selectionError && <p className="text-sm">{selectionError}</p>}
    {!inventoryReady && <p role="alert">Inventory is unavailable or refreshing. Selection cannot be submitted.</p>}
    {messages.map((message, index) => <p key={index} role={message.error ? 'alert' : 'status'}>{message.text}</p>)}
    <form className="space-y-2" onSubmit={event => {
      event.preventDefault()
      if (!ready || portsError || hostError || !availability.isSuccess || availability.isFetching || locked.create) return
      perform('create', 'Create scan', () => service.createScan(selectedEntries, ports), () => {
        cache.invalidateQueries({ queryKey: ['ipam-workspace-discovery', missionId, 'scan'] })
      })
    }}>
      <h4 className="font-semibold">1. Queue an active scan</h4>
      <p className="text-sm">Individual IP hosts only (no CIDRs); do-not-scan entries are rejected. Creating a job does not probe hosts. Then open the job below and collect each target once (1 second timeout per port).</p>
      <label className="block text-sm">TCP ports (comma-separated, maximum 16)<br /><input className="rounded border bg-transparent p-1" value={ports} disabled={!canWrite || busy}
        onChange={event => setPorts(event.target.value)} /></label>
      {portsError && <p role="alert">{portsError}</p>}
      {hostError && <p role="alert">Selection includes a CIDR or do-not-scan entry; choose individual IP hosts for active scanning.</p>}
      <button className="btn-secondary" disabled={!ready || Boolean(portsError) || hostError || !availability.isSuccess || availability.isFetching || locked.create}>Create scan job</button>
      {locked.create && <p className="text-sm">Scan creation attempted in this session. Check history; this write cannot be repeated here.</p>}
    </form>
    <form className="space-y-2" onSubmit={event => {
      event.preventDefault()
      const id = Number(sourceId)
      if (!ready || !passiveAvailability.isSuccess || passiveAvailability.isFetching ||
          !sources.isSuccess || sources.isFetching || !sources.data.some(source => source.id === id) || locked.passive) return
      perform('passive', 'Collect passive discovery', () => service.passive(selectedEntries, id, timeRange, sources.data), () => {
        cache.invalidateQueries({ queryKey: ['ipam-workspace-discovery', missionId, 'passive'] })
      })
    }}>
      <h4 className="font-semibold">2. Or collect passive observations</h4>
      <p className="text-sm">Selected hosts or CIDRs bound one query to one explicitly assigned, enabled Elasticsearch source. Configure assignments in workspace data sources. Results never automatically populate inventory.</p>
      {sources.isFetching && <p role="status">Loading workspace source assignments…</p>}
      {sources.isError && <p role="alert">Source assignments unavailable: {discoveryError(sources.error)}</p>}
      {canWrite && <button type="button" className="btn-secondary" disabled={busy || sources.isFetching} onClick={() => sources.refetch()}>Refresh assigned sources</button>}
      {sources.isSuccess && !sources.data.length && <p>No assigned, enabled Elasticsearch sources. No Global source fallback is used.</p>}
      <label className="block text-sm">Assigned source<br /><select value={sourceId} disabled={!canWrite || busy || !sources.isSuccess || sources.isFetching}
        className="rounded border bg-transparent p-1 dark:bg-gray-900" onChange={event => setSourceId(event.target.value)}>
        <option value="">Choose an assigned source</option>
        {sources.data?.map(source => <option key={source.id} value={source.id}>{source.name} (#{source.id})</option>)}
      </select></label>
      <label className="block text-sm">Observation window<br /><select value={timeRange} disabled={!canWrite || busy} className="rounded border bg-transparent p-1 dark:bg-gray-900"
        onChange={event => setTimeRange(event.target.value)}>
        {['1h', '3h', '6h', '12h', '1d', '3d', '7d', '14d', '30d', '24h', '48h', '72h'].map(range => <option key={range}>{range}</option>)}
      </select></label>
      <button className="btn-secondary" disabled={!ready || !passiveAvailability.isSuccess || passiveAvailability.isFetching || !sources.isSuccess || sources.isFetching ||
        !sources.data?.some(source => source.id === Number(sourceId)) || locked.passive}>Collect passive observations</button>
      {locked.passive && <p className="text-sm">Passive collection attempted in this session. Check history; this write cannot be repeated here.</p>}
    </form>
    <History missionId={missionId} service={service} passive={false} canWrite={canWrite} busy={busy} perform={perform} locked={locked} />
    <History missionId={missionId} service={service} passive canWrite={canWrite} busy={busy} perform={perform} locked={locked} />
  </section>
}
