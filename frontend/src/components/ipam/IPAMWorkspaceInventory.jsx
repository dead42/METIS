import React, { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import api from '../../api/client'
import { useMissionScope } from '../missions/missionScope'
import { ipamOrigin, workspaceIPAMApi } from './ipamWorkspace'
import IPAMWorkspaceDiscovery from './IPAMWorkspaceDiscovery'
import { canCollectWorkspace } from './workspaceDiscovery'
import IPAMWorkspaceInterfaces from './IPAMWorkspaceInterfaces'
import IPAMWorkspaceExport from './IPAMWorkspaceExport'
import IPAMWorkspaceImport from './IPAMWorkspaceImport'

const inventory = workspaceIPAMApi(api)
const pageSize = 50
const errorText = error => {
  const detail = error?.response?.data?.detail
  return typeof detail === 'string' ? detail : (error?.message || 'Request failed.')
}
const entryFromParams = params => {
  const value = params.get('ipam_entry')
  if (!value || !/^[1-9]\d*$/.test(value)) return null
  const id = Number(value)
  return Number.isSafeInteger(id) && id <= 2147483647 ? id : null
}

export default function IPAMWorkspaceInventory({ missionId, allowGlobalCreate = false, discoveryUser }) {
  const scope = useMissionScope()
  const [params] = useSearchParams()
  const [search, setSearch] = useState(() => params.get('ipam_search') || '')
  const [page, setPage] = useState(0)
  const [selectedId, setSelectedId] = useState(() => missionId ? entryFromParams(params) : null)
  const [form, setForm] = useState({ network: '', network_location: '', system_name: '', description: '' })
  const [editForm, setEditForm] = useState(null)
  const [notice, setNotice] = useState('')
  const [discoverySelection, setDiscoverySelection] = useState([])
  const cache = useQueryClient()
  const enabled = !missionId || Boolean(scope.mission && String(scope.id) === String(missionId))
  const list = useQuery({
    queryKey: ['ipam-workspace', missionId, search, page],
    queryFn: ({ signal }) => inventory.list(missionId, { limit: pageSize, offset: page * pageSize, ...(search ? { search } : {}) }, signal),
    enabled,
    retry: false,
  })
  const detail = useQuery({
    queryKey: ['ipam-workspace-entry', missionId, selectedId],
    queryFn: ({ signal }) => inventory.detail(selectedId, missionId, signal),
    enabled: enabled && selectedId != null,
    retry: false,
  })
  const create = useMutation({
    mutationFn: body => inventory.create(body, missionId),
    onSuccess: async result => {
      setNotice(result.already_existed ? 'An entry already exists in this scope.' : 'Entry created in this scope.')
      setForm({ network: '', network_location: '', system_name: '', description: '' })
      await cache.invalidateQueries({ queryKey: ['ipam-workspace', missionId] })
      await cache.invalidateQueries({ queryKey: ['ipam'] })
    },
    onError: error => setNotice(errorText(error)),
  })
  const update = useMutation({
    mutationFn: ({ id, body }) => inventory.update(id, body, missionId),
    onSuccess: async result => {
      setEditForm(null)
      setNotice('Entry updated in this workspace.')
      cache.setQueryData(['ipam-workspace-entry', missionId, result.id], result)
      await cache.invalidateQueries({ queryKey: ['ipam-workspace', missionId] })
      await cache.invalidateQueries({ queryKey: ['ipam'] })
    },
    onError: error => setNotice(errorText(error)),
  })
  const canCreate = Boolean(enabled && (missionId ? scope.canCreate : allowGlobalCreate))
  const showDiscovery = Boolean(missionId && discoveryUser !== undefined && enabled)
  const canSelect = showDiscovery && canCollectWorkspace(discoveryUser, scope, missionId)
  const entries = list.data?.entries || []
  const total = list.data?.total || 0
  const fieldClass = 'rounded border bg-transparent px-2 py-1 dark:bg-gray-900'

  return <section className="card space-y-4">
    <h2 className="text-xl font-semibold">{missionId ? 'Workspace inventory' : 'Global inventory'}</h2>
    <p className="text-sm">{missionId
      ? 'Entries created in this workspace. Linked assets are listed above and cannot be selected for workspace collection or included in workspace exports. Topology and other Global tools remain separate.'
      : 'All accessible inventory, including records from workspaces. Details are read-only here.'}</p>
    {missionId && scope.error && <p role="alert">This workspace could not be opened.</p>}
    {missionId && !scope.mission && !scope.error && <p role="status">Loading workspace…</p>}
    {missionId && scope.mission && !canCreate && <p>Creating entries requires edit access to an active shared workspace.</p>}
    {canCreate && <details>
      <summary className="cursor-pointer">{missionId ? 'Create workspace entry' : 'Create Global Operations entry'}</summary>
      <form className="flex flex-wrap gap-2 py-2" onSubmit={event => {
        event.preventDefault()
        if (!canCreate || create.isPending) return
        setNotice('')
        create.mutate(Object.fromEntries(Object.entries(form).map(([key, value]) => [key, value.trim()])))
      }}>
        {[['network', 'IP address or CIDR'], ['network_location', 'Location'], ['system_name', 'System name'], ['description', 'Description']].map(([key, label]) =>
          <label key={key} className="text-sm">{label}<br /><input className={fieldClass} aria-label={label}
            value={form[key]} required={key === 'network' || key === 'network_location'}
            onChange={event => setForm(previous => ({ ...previous, [key]: event.target.value }))} /></label>)}
        <button className="btn-secondary self-end" disabled={create.isPending}>Create entry</button>
      </form>
    </details>}
    {notice && <p role="status">{notice}</p>}
    <label className="text-sm">Search inventory<br /><input className={fieldClass} value={search} onChange={event => {
      setSearch(event.target.value); setPage(0); setSelectedId(null); setEditForm(null); setDiscoverySelection([])
    }} /></label>
    {missionId && <IPAMWorkspaceExport key={`${missionId}:${search}`} missionId={missionId} search={search} canExport={enabled} />}
    {missionId && enabled && <IPAMWorkspaceImport key={`import:${missionId}`} missionId={missionId} scope={scope} user={discoveryUser} />}
    {list.isFetching && <p role="status">Loading inventory…</p>}
    {list.isError && <p role="alert">Could not load inventory: {errorText(list.error)}</p>}
    {list.isSuccess && <>
      <p className="text-sm">{total} entries</p>
      <div className="overflow-x-auto"><table className="w-full text-sm text-left">
        <thead><tr>{showDiscovery && <th>Select for collection</th>}<th>Network</th><th>Location</th><th>System name</th><th>Origin</th><th>Details</th></tr></thead>
        <tbody>{entries.map(entry => <tr key={entry.id} className="border-t border-gray-500">
          {showDiscovery && <td><input type="checkbox" aria-label={`Select entry #${entry.id} ${entry.network} for collection`}
            checked={discoverySelection.includes(entry.id)} disabled={!canSelect || list.isFetching || list.isError}
            onChange={event => setDiscoverySelection(previous => event.target.checked
              ? [...previous, entry.id] : previous.filter(id => id !== entry.id))} /></td>}
          <td>{entry.network}</td><td>{entry.network_location || '—'}</td><td>{entry.system_name || '—'}</td>
          <td>{ipamOrigin(entry)}</td>
          <td><button className="btn-secondary" disabled={update.isPending} onClick={() => { setSelectedId(entry.id); setEditForm(null); setNotice('') }}>Open</button></td>
        </tr>)}</tbody>
      </table></div>
      {!entries.length && <p>No entries found.</p>}
      <div className="flex gap-2 items-center text-sm">
        <button className="btn-secondary" disabled={!page || list.isFetching || update.isPending} onClick={() => { setPage(page - 1); setSelectedId(null); setEditForm(null); setDiscoverySelection([]) }}>Previous</button>
        <span>Page {page + 1}</span>
        <button className="btn-secondary" disabled={(page + 1) * pageSize >= total || list.isFetching || update.isPending} onClick={() => { setPage(page + 1); setSelectedId(null); setEditForm(null); setDiscoverySelection([]) }}>Next</button>
      </div>
    </>}
    {showDiscovery && <IPAMWorkspaceDiscovery key={missionId} missionId={missionId} scope={scope} user={discoveryUser}
      inventoryReady={list.isSuccess && !list.isFetching && !update.isPending}
      selectedEntries={entries.filter(entry => discoverySelection.includes(entry.id))} />}
    {selectedId != null && <section className="space-y-2 border-t pt-3">
      <button className="btn-secondary" disabled={update.isPending} onClick={() => { setSelectedId(null); setEditForm(null) }}>Close details</button>
      {detail.isFetching && <p role="status">Loading entry…</p>}
      {detail.isError && <p role="alert">Could not load entry: {errorText(detail.error)}</p>}
      {detail.isSuccess && <div>
        <h3 className="font-semibold">{detail.data.network}</h3>
        <p>Origin: {ipamOrigin(detail.data)}</p>
        <p>Location: {detail.data.network_location || '—'}</p>
        <p>System name: {detail.data.system_name || '—'}</p>
        <p>Description: {detail.data.description || '—'}</p>
        {canCreate && !editForm && <button className="btn-secondary" onClick={() => {
          setNotice('')
          setEditForm({ network: detail.data.network, system_name: detail.data.system_name || '', description: detail.data.description || '' })
        }}>Edit entry</button>}
        {canCreate && editForm && <form className="flex flex-wrap gap-2 py-2" onSubmit={event => {
          event.preventDefault()
          if (!canCreate || update.isPending) return
          setNotice('')
          update.mutate({ id: selectedId, body: Object.fromEntries(Object.entries(editForm).map(([key, value]) => [key, value.trim()])) })
        }}>
          {[['network', 'IP address or CIDR'], ['system_name', 'System name'], ['description', 'Description']].map(([key, label]) =>
            <label key={key} className="text-sm">{label}<br /><input className={fieldClass} aria-label={`Edit ${label}`}
              value={editForm[key]} required={key === 'network'}
              onChange={event => setEditForm(previous => ({ ...previous, [key]: event.target.value }))} /></label>)}
          <button className="btn-secondary self-end" disabled={update.isPending}>Save changes</button>
          <button className="btn-secondary self-end" type="button" disabled={update.isPending} onClick={() => setEditForm(null)}>Cancel</button>
        </form>}
        {missionId && enabled && <IPAMWorkspaceInterfaces key={`${missionId}:${detail.data.id}`}
          missionId={missionId} entry={detail.data} scope={scope} entryReady={!detail.isFetching && !update.isPending} />}
      </div>}
    </section>}
  </section>
}
