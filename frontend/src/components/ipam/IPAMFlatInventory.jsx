import React, { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { bulkDeleteIPAMEntries, bulkUpdateIPAMEntries, getFlatIPAMEntry, getFlatIPAMInventory } from '../../api/client'
import { useConfirm } from '../../hooks/useConfirm'
import { collectMatchingIds, executeInventoryBatches, openInventoryDetail, togglePageSelection } from './inventorySelection'
import { CRITICALITY_OPTIONS, SECURITY_ZONE_OPTIONS } from './ipamShared'

const columns = [
  ['network', 'Network'], ['network_location', 'Location'], ['system_name', 'System name'],
  ['vlan', 'VLAN'], ['device_type', 'Device type'], ['os', 'OS'],
  ['criticality', 'Criticality'], ['security_zone', 'Zone'], ['freshness_status', 'Freshness'],
]

export default function IPAMFlatInventory({ active, isDarkMode, user, onOpenEntry, deletedEntry }) {
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const [filters, setFilters] = useState({})
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(50)
  const [sort, setSort] = useState({ sort_by: 'network', sort_order: 'asc' })
  const [selected, setSelected] = useState(new Set())
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [openingId, setOpeningId] = useState(null)
  const openingRequest = useRef(null)
  const [field, setField] = useState('description')
  const [value, setValue] = useState('')
  const choices = field === 'criticality' ? CRITICALITY_OPTIONS : field === 'security_zone' ? SECURITY_ZONE_OPTIONS : null
  const params = useMemo(() => ({
    ...filters, ...sort, limit: pageSize, offset: (page - 1) * pageSize,
  }), [filters, sort, pageSize, page])
  const { data, isLoading, isFetching, error } = useQuery({
    queryKey: ['ipam-flat', params],
    queryFn: ({ signal }) => getFlatIPAMInventory(params, signal),
    enabled: active,
  })
  const total = data?.total ?? 0
  const pages = Math.max(1, Math.ceil(total / pageSize))
  useEffect(() => {
    if (data && page > pages) setPage(pages)
  }, [data, page, pages])
  useEffect(() => {
    if (!active) {
      openingRequest.current?.abort()
      openingRequest.current = null
      setOpeningId(null)
    }
    return () => {
      openingRequest.current?.abort()
      openingRequest.current = null
    }
  }, [active])
  useEffect(() => {
    if (!deletedEntry) return
    setSelected(previous => {
      const next = new Set(previous)
      next.delete(deletedEntry.id)
      return next
    })
  }, [deletedEntry])
  const rows = data?.entries || []
  const pageIds = new Set(rows.map(row => row.id))
  const selectedOnPage = rows.filter(row => selected.has(row.id)).length
  const inputClass = `border rounded px-2 py-1 ${isDarkMode ? 'bg-[#222] border-gray-600 text-white' : 'bg-white border-gray-300 text-gray-900'}`
  const setFilter = (key, next) => {
    setPage(1)
    setFilters(previous => ({ ...previous, [key]: next || undefined }))
  }
  const changeSort = key => {
    setPage(1)
    setSort(previous => ({
      sort_by: key,
      sort_order: previous.sort_by === key && previous.sort_order === 'asc' ? 'desc' : 'asc',
    }))
  }
  const openEntry = async id => {
    const controller = new AbortController()
    openingRequest.current = controller
    setOpeningId(id)
    setMessage('')
    try {
      await openInventoryDetail(id, controller.signal, getFlatIPAMEntry, onOpenEntry)
    } catch (err) {
      if (!controller.signal.aborted) setMessage(`Could not open entry: ${err.response?.data?.detail || err.message}`)
    } finally {
      if (openingRequest.current === controller) {
        openingRequest.current = null
        setOpeningId(null)
      }
    }
  }
  const selectMatching = async () => {
    setBusy(true)
    setMessage('')
    try {
      const ids = await collectMatchingIds(selected, filters, getFlatIPAMInventory)
      setSelected(ids)
      setMessage(`Selected ${ids.size} IDs, including previous selections. Matching records were enumerated; concurrent changes may affect the result.`)
    } catch (err) {
      setMessage(`Selection failed; previous selection was retained. ${err.response?.data?.detail || err.message}`)
    } finally {
      setBusy(false)
    }
  }
  const bulkAction = async operation => {
    const ids = [...selected]
    if (!ids.length) return
    let updatedValue = value
    if (operation === 'update') {
      if (!value.trim()) return setMessage('Enter a nonempty value to update.')
      if (field === 'vlan') {
        updatedValue = Number(value)
        if (!Number.isInteger(updatedValue) || updatedValue < 1 || updatedValue > 4094) return setMessage('VLAN must be between 1 and 4094.')
      }
    }
    const approved = await confirm({
      title: operation === 'delete' ? 'Delete selected inventory entries' : 'Update selected inventory entries',
      message: `${operation === 'delete' ? 'Delete' : `Set ${field} to "${value}" for`} ${ids.length} explicitly selected entries, including selections outside the current page or filters?`,
      severity: operation === 'delete' ? 'danger' : 'warning',
      confirmLabel: operation === 'delete' ? 'Delete' : 'Update',
    })
    if (!approved) return
    setBusy(true)
    setMessage('')
    let succeeded = new Set()
    let failure = ''
    try {
      const result = await executeInventoryBatches(ids, operation, field, updatedValue, {
        delete: bulkDeleteIPAMEntries, update: bulkUpdateIPAMEntries,
      })
      succeeded = result.succeeded
      failure = result.failure
    } finally {
      setSelected(previous => new Set([...previous].filter(id => !succeeded.has(id))))
      setMessage(`${succeeded.size} entries ${operation === 'delete' ? 'deleted' : 'updated'}. ${failure}`)
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['ipam-flat'] }),
        queryClient.invalidateQueries({ queryKey: ['ipam'] }),
        queryClient.invalidateQueries({ queryKey: ['networkLocations'] }),
      ])
      setBusy(false)
    }
  }
  return (
    <section className={`space-y-4 ${isDarkMode ? 'text-gray-200' : 'text-gray-900'}`}>
      <p className="text-sm">Flat inventory: each record appears once. Subnet and interface grouping remains available in Table and Dashboard. Selection is separate from those views and persists across flat pages and filters. Concurrent inventory changes may alter pages or matching-ID enumeration; these are not a database snapshot.</p>
      <fieldset disabled={busy} className="flex flex-wrap gap-2">
        {[
          ['search', 'Search'], ['location', 'Location (exact)'], ['vlan', 'VLAN or none'],
          ['device_type', 'Device type (exact)'], ['os_filter', 'OS (exact)'],
          ['criticality', 'Criticality (exact)'], ['security_zone', 'Zone (exact)'],
        ].map(([key, label]) => (
          <label key={key} className="text-xs">{label}<br />
            <input aria-label={label} className={inputClass} value={filters[key] || ''} onChange={e => setFilter(key, e.target.value)} />
          </label>
        ))}
        {[
          ['owner', 'Owner', ['assigned', 'unassigned']],
          ['freshness', 'Freshness', ['fresh', 'stale', 'unknown']],
        ].map(([key, label, options]) => (
          <label key={key} className="text-xs">{label}<br />
            <select className={inputClass} value={filters[key] || ''} onChange={e => setFilter(key, e.target.value)}>
              <option value="">All</option>{options.map(option => <option key={option}>{option}</option>)}
            </select>
          </label>
        ))}
        <label className="text-xs self-end"><input type="checkbox" checked={!!filters.missing_location} onChange={e => setFilter('missing_location', e.target.checked)} /> Missing location</label>
        <button className={`${inputClass} self-end`} onClick={() => { setFilters({}); setPage(1) }}>Clear filters</button>
      </fieldset>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span>{selected.size} selected across pages and filters; {selectedOnPage} on this page.</span>
        <button className={inputClass} disabled={busy || isFetching || !total} onClick={selectMatching}>Add all matching to selection</button>
        <button className={inputClass} disabled={busy || !selected.size} onClick={() => setSelected(new Set())}>Clear selection</button>
      </div>
      <fieldset disabled={busy || !selected.size} className="flex flex-wrap items-center gap-2 text-sm">
        <select aria-label="Bulk edit field" className={inputClass} value={field} onChange={e => { setField(e.target.value); setValue('') }}>
          {['description', 'system_name', 'interface', 'vlan', 'criticality', 'security_zone'].map(name => <option key={name}>{name}</option>)}
        </select>
        {choices
          ? <select aria-label="Bulk edit value" className={inputClass} value={value} onChange={e => setValue(e.target.value)}><option value="">Select value</option>{choices.map(option => <option key={option}>{option}</option>)}</select>
          : <input aria-label="Bulk edit value" className={inputClass} value={value} onChange={e => setValue(e.target.value)} placeholder="New value" />}
        <button className={inputClass} onClick={() => bulkAction('update')}>Update selected</button>
        {user?.is_admin && <button className={inputClass} onClick={() => bulkAction('delete')}>Delete selected</button>}
      </fieldset>
      {message && <p role="status" className="text-sm">{message}</p>}
      {error && <p role="alert" className="text-red-500">Inventory query failed: {error.response?.data?.detail || error.message}</p>}
      {isLoading && <p>Loading inventory…</p>}
      {!isLoading && !error && (
        <>
          <p className="text-sm">{total} matching records; {rows.length} on this page. {isFetching && 'Refreshing…'}</p>
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead><tr>
                <th><input aria-label="Select this page" type="checkbox" disabled={busy || isFetching || !rows.length}
                  checked={pageIds.size > 0 && selectedOnPage === pageIds.size}
                  ref={node => { if (node) node.indeterminate = selectedOnPage > 0 && selectedOnPage < pageIds.size }}
                  onChange={() => setSelected(previous => togglePageSelection(previous, pageIds))} /></th>
                {columns.map(([key, label]) => <th key={key} className="px-2 py-2"><button disabled={busy} onClick={() => changeSort(key)}>{label}{sort.sort_by === key ? (sort.sort_order === 'asc' ? ' ↑' : ' ↓') : ''}</button></th>)}
                <th className="px-2 py-2">Details</th>
              </tr></thead>
              <tbody>{rows.map(row => <tr key={row.id} className="border-t border-gray-500">
                <td><input aria-label={`Select ${row.network} (${row.network_location || 'no location'})`} type="checkbox" disabled={busy || isFetching}
                  checked={selected.has(row.id)} onChange={() => setSelected(previous => togglePageSelection(previous, new Set([row.id])))} /></td>
                {columns.map(([key]) => <td key={key} className="px-2 py-2">{row[key] ?? '—'}</td>)}
                <td className="px-2 py-2"><button className={inputClass} disabled={busy || isFetching || openingId !== null}
                  aria-label={`Open details for ${row.network} (${row.network_location || 'no location'})`}
                  onClick={() => openEntry(row.id)}>{openingId === row.id ? 'Opening…' : 'Open'}</button></td>
              </tr>)}</tbody>
            </table>
          </div>
          <div className="flex gap-2 items-center text-sm">
            <label>Rows per page <select className={inputClass} disabled={busy} value={pageSize} onChange={e => { setPageSize(Number(e.target.value)); setPage(1) }}>{[25, 50, 100, 200].map(size => <option key={size}>{size}</option>)}</select></label>
            <button className={inputClass} disabled={busy || isFetching || page <= 1} onClick={() => setPage(p => p - 1)}>Previous</button>
            <span>Page {page} of {pages}</span>
            <button className={inputClass} disabled={busy || isFetching || page >= pages} onClick={() => setPage(p => p + 1)}>Next</button>
          </div>
        </>
      )}
    </section>
  )
}
