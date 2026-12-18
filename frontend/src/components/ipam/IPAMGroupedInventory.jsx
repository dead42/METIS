import React, { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { bulkDeleteIPAMEntries, bulkUpdateIPAMEntries, clearIPAMField, createDeviceInterface, deleteDeviceInterface,
  deleteIPAMEntry, deleteIPAMSubnet, getFlatIPAMEntry, getGroupedIPAMInventory,
  exportGroupedIPAMInventory, updateDeviceInterface, updateIPAMEntry } from '../../api/client'
import { useConfirm } from '../../hooks/useConfirm'
import { collectMatchingIds, openInventoryDetail, saveInventoryField, togglePageSelection } from './inventorySelection'
import { executeGroupedDeletes, executeGroupedUpdates } from './groupedBulk'
import { CRITICALITY_OPTIONS, DEVICE_TYPES, NETWORK_DEVICE_TYPES, OS_TYPES, SECURITY_ZONE_OPTIONS, validateMAC } from './ipamShared'
import { withMission } from '../missions/missionScopeUrls'

const columns = [
  ['network', 'Network'], ['network_location', 'Location'], ['origin_mission_id', 'Origin'], ['system_name', 'System name'],
  ['vlan', 'VLAN'], ['device_type', 'Type'], ['os', 'OS'],
  ['criticality', 'Criticality'], ['security_zone', 'Zone'], ['description', 'Description'],
  ['freshness_status', 'Freshness'], ['coverage', 'Coverage'], ['comments', 'Comments'],
]

const editOptions = {
  device_type: DEVICE_TYPES, os: OS_TYPES, criticality: CRITICALITY_OPTIONS,
  security_zone: SECURITY_ZONE_OPTIONS,
}
const editable = new Set(['network', 'system_name', 'vlan', 'device_type', 'os', 'criticality', 'security_zone', 'description'])
const subnetLocked = new Set(['device_type', 'os'])
const coverage = [['has_elastic', 'Elastic'], ['has_hx', 'HX'], ['has_sysmon', 'Sysmon'], ['has_vuln_scan', 'Vuln'], ['has_ktc', 'KTC']]
const workspaceEntryUrl = row => withMission(`/ipam?ipam_entry=${encodeURIComponent(row.id)}`, String(row.origin_mission_id))

function InlineCell({ row, field, busy, onUpdate, open }) {
  const [editing, setEditing] = useState(false)
  const [value, setValue] = useState('')
  const [expectedValue, setExpectedValue] = useState(null)
  const workspaceOwned = row.origin_mission_id != null
  const locked = !editable.has(field) || (row.network?.includes('/') && subnetLocked.has(field))
  const save = async nextValue => {
    let result = nextValue
    if (field === 'vlan') {
      result = nextValue === '' ? null : Number(nextValue)
      if (result !== null && (!Number.isInteger(result) || result < 1 || result > 4094)) return
    } else if (typeof result === 'string' && !result.trim()) result = null
    if (await onUpdate(row.id, { [field]: result }, expectedValue)) setEditing(false)
  }
  if (field === 'origin_mission_id') return <span>{workspaceOwned ? `Mission #${row.origin_mission_id}` : 'Global'}</span>
  if (field === 'comments' || field === 'freshness_status') {
    const label = field === 'comments' ? `Comments (${row.comments?.length || 0})` : row[field] ?? '—'
    return <button disabled={busy} onClick={() => open(row.id, row.origin_mission_id)}>{label}</button>
  }
  if (field === 'coverage') return <span className="flex flex-wrap gap-1">{coverage.map(([key, label]) =>
    <button key={key} type="button" disabled={busy || row.network?.includes('/')}
      aria-label={`${label} ${row[key] ? 'enabled' : 'disabled'}; toggle`}
      onClick={() => onUpdate(row.id, { [key]: !row[key] })}
      className={row[key] ? 'text-green-500' : 'text-gray-500'}>{label}</button>)}</span>
  if (editing) {
    const options = editOptions[field]
    return options ? <select aria-label={`Edit ${field}`} value={value}
      onChange={event => { setValue(event.target.value); save(event.target.value) }}
      onKeyDown={event => { if (event.key === 'Escape') setEditing(false) }} autoFocus>
      <option value="">Select</option>{options.map(option => <option key={option}>{option}</option>)}
    </select> : <input aria-label={`Edit ${field}`} type={field === 'vlan' ? 'number' : 'text'} autoFocus
      value={value} onChange={event => setValue(event.target.value)}
      onBlur={() => save(value)} onKeyDown={event => {
        if (event.key === 'Enter') { event.preventDefault(); event.currentTarget.blur() }
        if (event.key === 'Escape') { event.preventDefault(); setEditing(false) }
      }} />
  }
  return locked ? <span>{row[field] ?? '—'}</span> : <button disabled={busy}
    aria-label={`Edit ${field} for ${row.network}`} onClick={() => { setExpectedValue(row[field] ?? null); setValue(String(row[field] ?? '')); setEditing(true) }}>
    {row[field] ?? '—'}
  </button>
}

function Paging({ page, setPage, size, total, disabled, label }) {
  const pages = Math.max(1, Math.ceil(total / size))
  useEffect(() => { if (page > pages) setPage(pages) }, [page, pages, setPage])
  return <div className="flex items-center gap-2 text-sm">
    <button disabled={disabled || page <= 1} onClick={() => setPage(page - 1)}>Previous {label}</button>
    <span>Page {page} of {pages} ({total} {label})</span>
    <button disabled={disabled || page >= pages} onClick={() => setPage(page + 1)}>Next {label}</button>
  </div>
}

function EntryRows({ rows, selected, toggle, open, busy, showGroupControls, groupControls, onUpdate, onDelete, user, visibleColumns }) {
  return rows.map(row => <React.Fragment key={row.id}>
    <tr className="border-t border-gray-500">
      <td><input aria-label={`Select ${row.network} (${row.network_location || 'no location'}, ${row.origin_mission_id != null ? `Mission #${row.origin_mission_id}` : 'Global'})`}
        type="checkbox" disabled={busy} checked={selected.has(row.id)} onChange={() => toggle(row.id)} /></td>
      {visibleColumns.map(([key]) => <td key={key} className="px-2 py-2">
        <InlineCell row={row} field={key} busy={busy} onUpdate={onUpdate} open={open} />
      </td>)}
      <td><button disabled={busy} onClick={() => open(row.id, row.origin_mission_id)}>Open{row.origin_mission_id != null ? ' Global details' : ''}</button>
        {row.origin_mission_id != null && !busy && <a className="underline ml-2" href={workspaceEntryUrl(row)}>Open workspace</a>}
        {user?.is_admin && <button className="ml-2" disabled={busy} onClick={() => onDelete(row)}>Delete</button>}
        {showGroupControls && groupControls(row)}
      </td>
    </tr>
  </React.Fragment>)
}

function NestedEntries({ params, parent, iface, selected, toggle, open, busy, rowProps }) {
  const [page, setPage] = useState(1)
  const query = useMemo(() => ({
    ...params, parent_id: parent, ...(iface == null ? {} : { interface_id: iface }),
    limit: 50, offset: (page - 1) * 50,
  }), [params, parent, iface, page])
  const { data, isLoading, isFetching, error } = useQuery({
    queryKey: ['ipam-grouped', query], queryFn: ({ signal }) => getGroupedIPAMInventory(query, signal),
  })
  return <div className="ml-4 my-2">
    {isLoading && <p>Loading hosts…</p>}
    {error && <p role="alert">Could not load hosts: {error.response?.data?.detail || error.message}</p>}
    {data && <>
      <div className="overflow-x-auto"><table className="w-full text-sm"><tbody>
        <EntryRows rows={data.entries} selected={selected} toggle={toggle} open={open} busy={busy || isFetching} {...rowProps} />
      </tbody></table></div>
      <Paging page={page} setPage={setPage} size={50} total={data.total} disabled={busy || isFetching} label="hosts" />
    </>}
  </div>
}

function InterfaceEditor({ iface = {}, onSave, onCancel, disabled }) {
  const discovered = iface.id < 0
  const [initial] = useState({
    interface_name: iface.interface_name || '', sub_interface: iface.sub_interface || '',
    ip_address: iface.ip_address || '', subnet_mask: iface.subnet_mask || '',
    vlan: iface.vlan ?? '', description: iface.description || '', admin_status: iface.admin_status || 'up',
  })
  const [values, setValues] = useState(initial)
  const save = () => {
    if (!values.interface_name.trim()) return
    const vlan = values.vlan === '' ? null : Number(values.vlan)
    if (vlan !== null && (!Number.isInteger(vlan) || vlan < 1 || vlan > 4094)) return
    const payload = { ...values, interface_name: values.interface_name.trim(), vlan }
    if (discovered) delete payload.sub_interface
    if (iface.id != null) {
      for (const field of Object.keys(payload)) {
        const old = field === 'vlan' ? (initial.vlan === '' ? null : Number(initial.vlan))
          : field === 'interface_name' ? initial[field].trim() : initial[field]
        if (payload[field] === old) delete payload[field]
      }
      if (!Object.keys(payload).length) return onCancel()
    }
    onSave(payload)
  }
  return <div className="flex flex-wrap gap-2">
    {['interface_name', ...(discovered ? [] : ['sub_interface']), 'ip_address', 'subnet_mask', 'vlan', 'description'].map(field =>
      <label key={field}>{field}<input aria-label={field} disabled={disabled}
        className="border rounded px-2 py-1 bg-transparent" value={values[field]}
        onChange={event => setValues(previous => ({ ...previous, [field]: event.target.value }))} /></label>)}
    <label>Status<select value={values.admin_status} disabled={disabled} onChange={event =>
      setValues(previous => ({ ...previous, admin_status: event.target.value }))}>
      {['up', 'down', 'shutdown'].map(status => <option key={status}>{status}</option>)}
    </select></label>
    <button disabled={disabled} onClick={save}>Save interface</button>
    <button disabled={disabled} onClick={onCancel}>Cancel</button>
  </div>
}

function InterfaceRow({ iface, params, parent, selected, toggle, open, busy, rowProps, changeInterface }) {
  const [expanded, setExpanded] = useState(false)
  const [editing, setEditing] = useState(false)
  return <div className="ml-4 border-t border-gray-500 py-2">
    <span>{iface.interface_name}{iface.sub_interface || ''} — {iface.ip_address || 'no IP'} ({iface.child_count} hosts)</span>
    <span className="ml-2">
      {iface.id < 0 && '(discovered) '}
      <button disabled={busy} onClick={() => setEditing(!editing)}>Edit interface</button>
      <button className="ml-2" disabled={busy} onClick={() => changeInterface('delete', iface.id)}>Delete interface</button>
    </span>
    {editing && <InterfaceEditor iface={iface} disabled={busy} onCancel={() => setEditing(false)}
      onSave={async values => { if (await changeInterface('update', iface.id, values)) setEditing(false) }} />}
    {iface.child_count > 0 && <button className="ml-2 underline" onClick={() => setExpanded(!expanded)}>
      {expanded ? 'Hide' : 'Show'} interface hosts
    </button>}
    {expanded && <NestedEntries params={params} parent={parent} iface={iface.id}
      selected={selected} toggle={toggle} open={open} busy={busy} rowProps={rowProps} />}
  </div>
}

function Interfaces({ params, parent, selected, toggle, open, busy, rowProps }) {
  const [page, setPage] = useState(1)
  const [adding, setAdding] = useState(false)
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState('')
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const query = useMemo(() => ({ ...params, parent_id: parent, list_interfaces: true,
    limit: 50, offset: (page - 1) * 50 }), [params, parent, page])
  const { data, isLoading, isFetching, error } = useQuery({
    queryKey: ['ipam-grouped', query], queryFn: ({ signal }) => getGroupedIPAMInventory(query, signal),
  })
  const changeInterface = async (action, id, values) => {
    if (action === 'delete' && !await confirm({ title: 'Delete interface', message: 'Delete this interface?',
      severity: 'danger', confirmLabel: 'Delete' })) return false
    setSaving(true); setMessage('')
    try {
      if (action === 'add') await createDeviceInterface({ entryId: parent, ...values })
      else if (action === 'update') await updateDeviceInterface({ ifaceId: id, ...values })
      else await deleteDeviceInterface(id)
      await Promise.all(['ipam-grouped', 'ipam-all-interfaces', 'ipam'].map(key =>
        queryClient.invalidateQueries({ queryKey: [key] })))
      return true
    } catch (error) {
      setMessage(`Interface ${action} failed: ${error.response?.data?.detail || error.message}`)
      return false
    } finally { setSaving(false) }
  }
  return <div className="ml-4 my-2">
    <button disabled={busy || saving} onClick={() => setAdding(!adding)}>Add interface</button>
    {adding && <InterfaceEditor disabled={busy || saving} onCancel={() => setAdding(false)}
      onSave={async values => { if (await changeInterface('add', null, values)) setAdding(false) }} />}
    {message && <p role="alert">{message}</p>}
    {isLoading && <p>Loading interfaces…</p>}
    {error && <p role="alert">Could not load interfaces: {error.response?.data?.detail || error.message}</p>}
    {data && <>
      {data.interfaces.map(iface => <InterfaceRow key={iface.id} iface={iface} params={params}
        parent={parent} selected={selected} toggle={toggle} open={open} busy={busy || saving || isFetching}
        rowProps={rowProps} changeInterface={changeInterface} />)}
      <Paging page={page} setPage={setPage} size={50} total={data.total} disabled={busy || saving || isFetching} label="interfaces" />
    </>}
  </div>
}

export default function IPAMGroupedInventory({ active, user, onOpenEntry, deletedEntry, isDarkMode,
  filters: controlledFilters, onFilterChange, selected: controlledSelected, onSelectionChange, debouncedSearch }) {
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const [localFilters, setLocalFilters] = useState({})
  const filters = controlledFilters || localFilters
  const changeFilter = (key, value) => {
    if (onFilterChange) onFilterChange(key, value)
    else setLocalFilters(previous => ({ ...previous, [key]: value }))
  }
  const clearFilters = () => {
    if (onFilterChange) onFilterChange(null)
    else setLocalFilters({})
    setColumnFilters({})
  }
  const [columnFilters, setColumnFilters] = useState({})
  const [sort, setSort] = useState({ sort_by: 'network', sort_order: 'asc' })
  const [page, setPage] = useState(1)
  const [localSelected, setLocalSelected] = useState(new Set())
  const selected = controlledSelected || localSelected
  const setSelected = onSelectionChange || setLocalSelected
  const [expanded, setExpanded] = useState({})
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [globalDetail, setGlobalDetail] = useState(null)
  const [field, setField] = useState('description')
  const [bulkValues, setBulkValues] = useState({})
  const [fillEmpty, setFillEmpty] = useState(false)
  const [hiddenColumns, setHiddenColumns] = useState(new Set())
  const opening = useRef(null)
  const bulkInFlight = useRef(false)
  const currentAccess = useRef({ active, user })
  currentAccess.current = { active, user }
  const input = `border rounded px-2 py-1 ${isDarkMode ? 'bg-[#222] border-gray-600 text-white' : 'bg-white border-gray-300 text-gray-900'}`
  const base = useMemo(() => ({ ...filters, ...sort,
    ...(debouncedSearch === undefined ? {} : { search: debouncedSearch || undefined }),
    column_filters: JSON.stringify(columnFilters) }), [filters, sort, columnFilters, debouncedSearch])
  const params = useMemo(() => ({ ...base, limit: 50, offset: (page - 1) * 50 }), [base, page])
  const { data, isLoading, isFetching, error } = useQuery({
    queryKey: ['ipam-grouped', params], queryFn: ({ signal }) => getGroupedIPAMInventory(params, signal), enabled: active,
  })
  useEffect(() => { setPage(1); setExpanded({}) }, [base])
  useEffect(() => {
    if (deletedEntry) setSelected(previous => { const next = new Set(previous); next.delete(deletedEntry.id); return next })
  }, [deletedEntry])
  useEffect(() => {
    if (!active) opening.current?.abort()
    return () => opening.current?.abort()
  }, [active])
  const rows = data?.groups || []
  const searchPending = debouncedSearch !== undefined && (filters.search || '') !== (debouncedSearch || '')
  const groupIds = JSON.stringify(rows.map(row => row.id))
  const { data: pageIds, isFetching: fetchingPageIds, error: pageIdsError } = useQuery({
    queryKey: ['ipam-grouped', 'page-ids', base, groupIds],
    queryFn: () => collectMatchingIds(new Set(), { ...base, group_ids: groupIds }, getGroupedIPAMInventory),
    enabled: active && !searchPending && !isFetching && rows.length > 0,
  })
  const selectedPage = pageIds ? [...pageIds].filter(id => selected.has(id)).length : 0
  const toggle = id => setSelected(previous => togglePageSelection(previous, new Set([id])))
  const visibleColumns = columns.filter(([key]) => !hiddenColumns.has(key))
  const invalidate = async () => Promise.all(['ipam-grouped', 'ipam-flat', 'ipam', 'networkLocations'].map(key =>
    queryClient.invalidateQueries({ queryKey: [key] })))
  const onUpdate = async (id, changes, expectedValue) => {
    setBusy(true); setMessage('')
    try {
      const [[field, value]] = Object.entries(changes)
      await saveInventoryField(id, field, value, expectedValue, updateIPAMEntry, clearIPAMField)
      await invalidate()
      return true
    }
    catch (error) { setMessage(`Update failed: ${error.response?.data?.detail || error.message}`); return false }
    finally { setBusy(false) }
  }
  const onDelete = async row => {
    const origin = row.origin_mission_id == null ? 'Global Operations' : `Mission #${row.origin_mission_id}`
    if (!await confirm({ title: 'Delete entry', message: `Delete ${row.network} (${origin})? Permissions are checked for the persisted origin.`,
      severity: 'danger', confirmLabel: 'Delete' })) return
    if (!currentAccess.current.active || !currentAccess.current.user?.is_admin) {
      setMessage('Action cancelled because the view or permissions changed.')
      return
    }
    setBusy(true); setMessage('')
    try {
      await deleteIPAMEntry(row.id)
      setSelected(previous => { const next = new Set(previous); next.delete(row.id); return next })
      await invalidate()
    } catch (error) { setMessage(`Delete failed: ${error.response?.data?.detail || error.message}`) }
    finally { setBusy(false) }
  }
  const deleteSubnet = async row => {
    if (!await confirm({ title: 'Delete subnet and all IPs',
      message: `Delete Global-origin subnet ${row.network} and its Global-origin IPs at this location, including entries hidden by filters or on other pages? Workspace-origin entries are not included.`,
      severity: 'danger', confirmLabel: 'Delete all' })) return
    setBusy(true); setMessage('')
    try {
      const result = await deleteIPAMSubnet({ entry_id: row.id, network: row.network, network_location: row.network_location })
      setSelected(new Set())
      setMessage(`${result.message || 'Subnet deleted.'} Selection cleared because affected entries may have been deleted.`)
      await invalidate()
    } catch (error) { setMessage(`Subnet deletion failed: ${error.response?.data?.detail || error.message}`) }
    finally { setBusy(false) }
  }
  const rowProps = { onUpdate, onDelete, user, visibleColumns }
  const open = async (id, originMissionId) => {
    opening.current?.abort()
    const controller = new AbortController()
    opening.current = controller
    try {
      await openInventoryDetail(id, controller.signal, getFlatIPAMEntry, entry => {
        if (originMissionId == null) onOpenEntry(entry)
        else setGlobalDetail({ entry, originMissionId })
      })
    }
    catch (err) { if (!controller.signal.aborted) setMessage(`Could not open entry: ${err.response?.data?.detail || err.message}`) }
    finally { if (opening.current === controller) opening.current = null }
  }
  const selectMatching = async () => {
    setBusy(true); setMessage('')
    try { setSelected(await collectMatchingIds(selected, base, getGroupedIPAMInventory)) }
    catch (err) { setMessage(`Selection failed; previous selection retained. ${err.response?.data?.detail || err.message}`) }
    finally { setBusy(false) }
  }
  const exportMatching = async () => {
    setBusy(true); setMessage('')
    try {
      const response = await exportGroupedIPAMInventory(base)
      const url = window.URL.createObjectURL(response.data)
      const link = document.createElement('a')
      link.href = url; link.download = 'ipam_export.xlsx'
      document.body.appendChild(link); link.click(); link.remove(); window.URL.revokeObjectURL(url)
    } catch (error) { setMessage(`Export failed: ${error.response?.data?.detail || error.message}`) }
    finally { setBusy(false) }
  }
  const bulk = async operation => {
    if (!active || !user || busy || bulkInFlight.current || !selected.size ||
        (operation === 'delete' && !user.is_admin)) return
    const ids = [...selected]
    const changes = {}
    if (operation === 'update') {
      for (const [name, raw] of Object.entries(bulkValues)) {
        if (!raw.trim()) return setMessage(`Enter a nonempty value for ${name}.`)
        let updated = raw
        if (name === 'vlan') {
          updated = Number(raw)
          if (!Number.isInteger(updated) || updated < 1 || updated > 4094) return setMessage('VLAN must be between 1 and 4094.')
        }
        if (name === 'mac_address' && !validateMAC(raw)) return setMessage('Enter a valid MAC address.')
        if (name === 'dhcp_enabled' || coverage.some(([key]) => key === name)) updated = raw === 'true'
        changes[name] = updated
      }
      if (!Object.keys(changes).length) return setMessage('Enter at least one field value.')
    }
    bulkInFlight.current = true
    setBusy(true); setMessage('')
    try {
      if (!await confirm({ title: `${operation === 'delete' ? 'Delete' : 'Update'} selected entries`,
        message: `${operation === 'delete' ? 'Delete' : 'Update'} ${ids.length} explicitly selected entries, including off-page and workspace-origin selections? Permissions are checked for each origin.${operation === 'update' ? ' Network-device coverage rules may adjust values.' : ''}`,
        severity: operation === 'delete' ? 'danger' : 'warning', confirmLabel: operation === 'delete' ? 'Delete' : 'Update' })) return
      if (!currentAccess.current.active || !currentAccess.current.user ||
          (operation === 'delete' && !currentAccess.current.user.is_admin)) {
        setMessage('Action cancelled because the view or permissions changed.')
        return
      }
      const result = operation === 'delete'
        ? await executeGroupedDeletes(ids, bulkDeleteIPAMEntries)
        : await executeGroupedUpdates(ids, changes, fillEmpty, bulkUpdateIPAMEntries)
      setSelected(previous => new Set([...previous].filter(id => !result.succeeded.has(id))))
      setMessage(`${result.succeeded.size} entries ${operation === 'delete' ? 'deleted' : 'updated'}; ${result.skipped?.size || 0} skipped. ${result.failure}`)
      await invalidate()
    } finally { bulkInFlight.current = false; setBusy(false) }
  }
  const choices = editOptions[field] || (field === 'dhcp_enabled' || coverage.some(([key]) => key === field) ? ['true', 'false'] : null)
  const setBulkValue = next => setBulkValues(previous => {
    const updated = { ...previous }
    if (next === '') delete updated[field]
    else updated[field] = next
    return updated
  })
  return <section className={`space-y-4 ${isDarkMode ? 'text-gray-200' : 'text-gray-900'}`}>
    <p className="text-sm">Grouped inventory is live, not a shared snapshot: concurrent changes may move, duplicate or omit records between pages. Selection has a fixed upper ID bound but edits may change membership. Table selection is shared with the compatibility view.</p>
    <p className="text-sm">Entry, interface and bulk changes are authorized by the server for each persisted origin. Workspace-origin entries also have read-only Global details. Export includes accessible origins; workspace-origin rows cannot be imported as Global inventory.</p>
    {globalDetail && <div role="dialog" aria-modal="true" aria-label="Global IPAM entry details"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <div className={`max-h-[90vh] w-full max-w-3xl overflow-auto rounded-lg p-4 ${isDarkMode ? 'bg-[#1a1a1a] text-white' : 'bg-white text-gray-900'}`}>
        <div className="flex items-center justify-between">
          <h2 className="font-semibold">Global details · Mission #{globalDetail.originMissionId}</h2>
          <button onClick={() => setGlobalDetail(null)}>Close</button>
        </div>
        <p className="text-sm">Read-only Global record. Workspace links and changes require their own permissions.</p>
        <dl className="mt-3 grid gap-2">
          {Object.entries(globalDetail.entry).map(([key, value]) => <div key={key} className="border-t border-gray-500 pt-1">
            <dt className="font-semibold">{key.replaceAll('_', ' ')}</dt>
            <dd className="whitespace-pre-wrap break-words">{value == null ? '—' : typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value)}</dd>
          </div>)}
        </dl>
      </div>
    </div>}
    <button className={input} disabled={!active || !user || busy || searchPending || isFetching}
      onClick={exportMatching}>Export matching entries to Excel</button>
    <fieldset disabled={busy} className="flex flex-wrap gap-2">
      {[['search', 'Search'], ['location', 'Location (exact)'], ['vlan', 'VLAN or none'],
        ['device_type', 'Device type'], ['os_filter', 'OS'], ['criticality', 'Criticality'],
        ['security_zone', 'Zone']].map(([key, label]) => <label key={key} className="text-xs">{label}<br />
        <input className={input} value={filters[key] || ''} onChange={e => changeFilter(key, e.target.value || undefined)} />
      </label>)}
      {[['owner', ['assigned', 'unassigned']], ['freshness', ['fresh', 'stale', 'unknown']]].map(([key, values]) =>
        <label key={key} className="text-xs">{key}<br /><select className={input} value={filters[key] || ''}
          onChange={e => changeFilter(key, e.target.value || undefined)}>
          <option value="">All</option>{values.map(v => <option key={v}>{v}</option>)}</select></label>)}
      <label className="text-xs"><input type="checkbox" checked={!!filters.missing_location}
        onChange={e => changeFilter('missing_location', e.target.checked)} /> Missing location</label>
      <button className={input} onClick={clearFilters}>Clear filters</button>
    </fieldset>
    <div className="flex flex-wrap gap-2 text-sm">
      <span>{selected.size} selected across pages and filters; {selectedPage} entries on this page.</span>
      <button className={input} disabled={busy || isFetching || searchPending || !data?.total_entries} onClick={selectMatching}>Add all matching to selection</button>
      <button className={input} disabled={busy || !selected.size} onClick={() => setSelected(new Set())}>Clear selection</button>
    </div>
    <fieldset disabled={!active || !user || busy || !selected.size} className="flex flex-wrap gap-2 text-sm">
      <select aria-label="Bulk edit field" className={input} value={field} onChange={e => setField(e.target.value)}>
        {['description', 'system_name', 'interface', 'vlan', 'device_type', 'os', 'mac_address',
          'criticality', 'security_zone', 'gateway', 'dhcp_enabled', 'dhcp_range_start', 'dhcp_range_end', 'dns_primary',
          'dns_secondary', ...coverage.map(([key]) => key)].map(name => <option key={name}>{name}</option>)}
      </select>
      {choices ? <select aria-label="Bulk edit value" className={input} value={bulkValues[field] || ''} onChange={e => setBulkValue(e.target.value)}>
        <option value="">Select value</option>{choices.map(option => <option key={option}>{option}</option>)}</select>
        : <input aria-label="Bulk edit value" className={input} value={bulkValues[field] || ''} onChange={e => setBulkValue(e.target.value)} />}
      <span>Fields: {Object.entries(bulkValues).filter(([, item]) => item !== '').map(([name]) => name).join(', ') || 'none'}</span>
      <button className={input} onClick={() => setBulkValues({})}>Clear bulk values</button>
      <label><input type="checkbox" checked={fillEmpty} onChange={e => setFillEmpty(e.target.checked)} /> Fill empty fields only</label>
      <button className={input} onClick={() => bulk('update')}>Update selected</button>
      {user?.is_admin && <button className={input} onClick={() => bulk('delete')}>Delete selected</button>}
    </fieldset>
    <details><summary>Columns</summary><div className="flex flex-wrap gap-2">
      {columns.filter(([key]) => key !== 'origin_mission_id').map(([key, label]) => <label key={key}><input type="checkbox" checked={!hiddenColumns.has(key)}
        onChange={() => setHiddenColumns(previous => {
          const next = new Set(previous); if (next.has(key)) next.delete(key); else next.add(key); return next
        })} />{label}</label>)}
    </div></details>
    {message && <p role="status">{message}</p>}
    {isLoading && <p>Loading grouped inventory…</p>}
    {error && <p role="alert">Grouped inventory failed: {error.response?.data?.detail || error.message}</p>}
    {pageIdsError && <p role="alert">Could not select this page: {pageIdsError.response?.data?.detail || pageIdsError.message}</p>}
    {data && <>
      <p>{data.total_entries} matching records in {data.total_groups} groups. Sort applies within each location and group class.</p>
      <div className="overflow-x-auto"><table className="w-full text-sm text-left"><thead><tr>
        <th><input type="checkbox" aria-label="Select all entries on this page, including grouped children" disabled={busy || isFetching || searchPending || fetchingPageIds || !!pageIdsError || !pageIds?.size}
          checked={!!pageIds?.size && selectedPage === pageIds.size}
          ref={node => { if (node) node.indeterminate = !!pageIds?.size && selectedPage > 0 && selectedPage < pageIds.size }}
          onChange={() => setSelected(previous => togglePageSelection(previous, pageIds))} /></th>
        {visibleColumns.map(([key, label]) => <th key={key} className="px-2 py-2">
          <button disabled={busy || key === 'coverage' || key === 'comments' || key === 'origin_mission_id'} onClick={() => setSort(prev => ({ sort_by: key,
            sort_order: prev.sort_by === key && prev.sort_order === 'asc' ? 'desc' : 'asc' }))}>
            {label}{sort.sort_by === key ? (sort.sort_order === 'asc' ? ' ↑' : ' ↓') : ''}</button>
          {['network_location', 'device_type', 'vlan', 'os', 'criticality', 'security_zone'].includes(key) &&
            <input aria-label={`Filter ${label} exactly`} placeholder="Exact filter" className={`${input} w-24`}
              disabled={busy} value={columnFilters[key] || ''} onChange={e => setColumnFilters(prev => ({ ...prev, [key]: e.target.value || undefined }))} />}
        </th>)}<th>Actions</th>
      </tr></thead><tbody>
        {rows.map(row => <React.Fragment key={row.id}>
          <EntryRows rows={[row]} selected={selected} toggle={toggle} open={open} busy={busy || isFetching} showGroupControls
            {...rowProps}
            groupControls={() => <span className="ml-2 whitespace-nowrap">
              {row.child_count > 0 && <button className="underline mr-2" onClick={() => setExpanded(prev => ({ ...prev, [`h${row.id}`]: !prev[`h${row.id}`] }))}>Hosts ({row.child_count})</button>}
              {NETWORK_DEVICE_TYPES.has(row.device_type) && <button className="underline" onClick={() => setExpanded(prev => ({ ...prev, [`i${row.id}`]: !prev[`i${row.id}`] }))}>Interfaces ({row.interface_count})</button>}
              {user?.is_admin && row.origin_mission_id == null && row.is_subnet && <button className="underline ml-2" disabled={busy || isFetching} onClick={() => deleteSubnet(row)}>Delete subnet and IPs</button>}
            </span>} />
          {active && (expanded[`h${row.id}`] || expanded[`i${row.id}`]) && <tr><td colSpan={visibleColumns.length + 2}>
            {expanded[`h${row.id}`] && <NestedEntries params={base} parent={row.id} selected={selected} toggle={toggle} open={open} busy={busy} rowProps={rowProps} />}
            {expanded[`i${row.id}`] && <Interfaces params={base} parent={row.id} selected={selected} toggle={toggle} open={open} busy={busy} rowProps={rowProps} />}
          </td></tr>}
        </React.Fragment>)}
      </tbody></table></div>
      <Paging page={page} setPage={setPage} size={50} total={data.total_groups} disabled={busy || isFetching} label="groups" />
    </>}
  </section>
}
