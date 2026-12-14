import React, { useState, useEffect, useCallback, useRef, lazy, Suspense } from 'react'
import { FiChevronRight, FiChevronDown, FiServer, FiGlobe, FiShield, FiMonitor, FiAlertTriangle, FiEdit2, FiSearch, FiShare2, FiList, FiLayers, FiPlus, FiRadio, FiCheck, FiX, FiRefreshCw, FiTrash2, FiMessageSquare, FiDatabase, FiLoader, FiClock, FiActivity, FiSave, FiWifi, FiUser, FiLink, FiTerminal } from 'react-icons/fi'
import toast from 'react-hot-toast'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useTheme } from '../../contexts/ThemeContext'
import { getExplorerSubnet, getExistingExplorerAddresses } from '../../api/ipamExplorer'
import { clampIPAMPage } from '../../utils/ipamDashboard'
import { collectMatchingIds, executeInventoryBatches, executeInventoryUpdates, removeDeletedInventoryId, togglePageSelection } from './inventorySelection'
import { NETWORK_DEVICE_TYPES, DEVICE_TYPES, OS_TYPES, CRITICALITY_OPTIONS, SECURITY_ZONE_OPTIONS, CRITICALITY_COLORS, CoverageDots, validateVLAN, validateMAC } from './ipamShared'
import { getIPAMDiscoveries, acceptIPAMDiscovery, dismissIPAMDiscovery, runIPAMDiscoveryScan, bulkUpdateIPAMEntries, bulkDeleteIPAMEntries, searchIPInDataSources, updateIPAMEntry, appendIPAMComment, runIPAMActiveScan, getIPAMScanJob, getIPAMScanJobResults, approveIPAMScanResult, promoteIPAMScanResult } from '../../api/client'

const IPAMTopology = lazy(() => import('./IPAMTopology'))

function ActiveScanReviewModal({ scan, location, isDarkMode, onClose, onApplied }) {
  const [selected, setSelected] = useState({})
  const [saving, setSaving] = useState(false)
  const [promotingId, setPromotingId] = useState(null)
  const [promotedIds, setPromotedIds] = useState(new Set())
  const results = scan?.results || []
  const actionableResults = results.filter(result => result.review_status === 'pending_review')
  const panel = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const candidateFields = (result) => result.result?.identity_candidate || {}
  const toggle = (resultId, field) => setSelected(prev => ({
    ...prev, [`${resultId}:${field}`]: !prev[`${resultId}:${field}`]
  }))
  const apply = async () => {
    setSaving(true)
    let applied = 0
    let skipped = 0
    try {
      for (const result of actionableResults) {
        if (!result.ipam_entry_id) { skipped += 1; continue }
        const fields = Object.fromEntries(Object.keys(candidateFields(result))
          .filter(field => selected[`${result.id}:${field}`])
          .map(field => [field, candidateFields(result)[field]]))
        if (Object.keys(fields).length) { await approveIPAMScanResult({ resultId: result.id, fields }); applied += 1 }
        else skipped += 1
      }
      toast.success(`${applied} result${applied === 1 ? '' : 's'} applied${skipped ? `, ${skipped} skipped` : ''}`)
      onApplied()
    } catch (e) {
      toast.error(e?.response?.data?.detail || e?.message || 'Failed to apply scan findings')
    } finally { setSaving(false) }
  }
  const promote = async (result) => {
    setPromotingId(result.id)
    try {
      await promoteIPAMScanResult({
        resultId: result.id,
        network_location: location,
        system_name: result.result?.identity_candidate?.system_name,
        device_type: result.result?.identity_candidate?.device_type,
        os: result.result?.identity_candidate?.os,
        description: result.result?.identity_candidate?.description,
      })
      setPromotedIds(prev => new Set(prev).add(result.id))
      toast.success(`${result.ip} added to IPAM`)
      onApplied()
    } catch (e) {
      toast.error(e?.response?.data?.detail || e?.message || 'Failed to add host')
    } finally { setPromotingId(null) }
  }
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true">
      <div className={`w-full max-w-4xl max-h-[85vh] overflow-hidden rounded-xl border shadow-2xl ${panel}`}>
        <div className={`flex items-center justify-between border-b px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div><h3 className="font-semibold">Active Scan Results</h3><p className="mt-1 text-xs text-gray-500">Select the findings you want to add to each IPAM device.</p></div>
          <button onClick={onClose} className="rounded p-1 text-gray-400 hover:text-white" title="Close"><FiX /></button>
        </div>
        <div className="max-h-[65vh] overflow-y-auto p-5 space-y-3">
          {scan.job?.summary?.target_cap_reached && <p className="rounded-lg bg-amber-500/10 px-3 py-2 text-xs text-amber-400">The target limit was reached. This scan covered {scan.job.summary.targets} targets and may not include the entire subnet.</p>}
          {results.length === 0 && <p className="py-8 text-center text-sm text-gray-500">No responsive devices or identity findings were returned.</p>}
          {results.map(result => {
            const fields = candidateFields(result)
            return <div key={result.id} className={`rounded-lg border p-3 ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-gray-50'}`}>
              <div className="flex items-center justify-between"><span className="font-mono text-sm">{result.ip}</span><span className="text-xs text-gray-500">{Math.round((result.confidence || 0) * 100)}% confidence</span></div>
              {result.review_status === 'auto_applied' ? (
                <p className="mt-2 text-xs text-green-400">Already applied automatically. This result is read-only.</p>
              ) : result.ipam_entry_id ? (
                <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {Object.entries(fields).map(([field, value]) => (
                    <label key={field} className="flex items-center gap-2 text-sm">
                      <input aria-label={`Apply ${field}`} type="checkbox" checked={!!selected[`${result.id}:${field}`]} onChange={() => toggle(result.id, field)} />
                      <span className="text-gray-500">{field.replaceAll('_', ' ')}:</span><span className="truncate">{String(value)}</span>
                    </label>
                  ))}
                  {Object.keys(fields).length === 0 && <span className="text-xs text-gray-500">No identity fields detected.</span>}
                </div>
              ) : (
                <div className="mt-2 flex items-center justify-between gap-3">
                  <p className="text-xs text-amber-400">Unregistered host.</p>
                  <button onClick={() => promote(result)} disabled={promotingId === result.id || promotedIds.has(result.id)} className="rounded bg-teal-500 px-2 py-1 text-xs text-white disabled:opacity-50">
                    {promotedIds.has(result.id) ? 'Added' : promotingId === result.id ? 'Adding...' : 'Create IPAM Entry'}
                  </button>
                </div>
              )}
            </div>
          })}
        </div>
        <div className={`flex justify-end gap-2 border-t px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <button onClick={onClose} className="rounded-lg bg-gray-700 px-3 py-2 text-sm text-white">Close</button>
          <button onClick={apply} disabled={saving || actionableResults.length === 0} className="rounded-lg bg-teal-500 px-3 py-2 text-sm text-white disabled:opacity-50">{saving ? 'Applying...' : 'Apply Selected'}</button>
        </div>
      </div>
    </div>
  )
}

export default function IPAMSubnetView({ location, subnet, onNavigate, onEditEntry, onAddEntry, onRefresh: parentRefresh, deletedEntry }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [subView, setSubView] = useState('list')
  const [searchTerm, setSearchTerm] = useState('')
  const [sortField, setSortField] = useState('network')
  const [sortDir, setSortDir] = useState('asc')
  const [page, setPage] = useState(0)
  const [interfacePage, setInterfacePage] = useState(0)
  const [typePage, setTypePage] = useState(0)
  const [osPage, setOsPage] = useState(0)
  const [identityConflict, setIdentityConflict] = useState(false)
  const pageSize = 50
  const hasIdentity = typeof subnet.network === 'string' && !!location && !!subnet.subnet_version
  const { data: result, isLoading, isError, error: queryError, isPlaceholderData } = useQuery({
    queryKey: ['ipam', 'explorer', 'subnet', subnet.id, subnet.network, location, subnet.subnet_version, searchTerm, sortField, sortDir, page, interfacePage, typePage, osPage],
    queryFn: ({ signal }) => getExplorerSubnet(subnet.id, { expected_network: subnet.network, expected_location: location, expected_subnet_version: subnet.subnet_version, search: searchTerm, sort_by: sortField, sort_order: sortDir, limit: pageSize, offset: page * pageSize, interface_offset: interfacePage * pageSize, type_offset: typePage * pageSize, os_offset: osPage * pageSize }, signal),
    enabled: hasIdentity && !identityConflict,
    retry: (count, error) => error?.response?.status !== 409 && count < 3,
    placeholderData: (previous, query) => query?.queryKey[3] === subnet.id &&
      query?.queryKey[4] === subnet.network && query?.queryKey[5] === location &&
      query?.queryKey[6] === subnet.subnet_version ? previous : undefined,
  })
  const onRefresh = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: ['ipam', 'explorer'] })
    parentRefresh?.()
  }, [queryClient, parentRefresh])

  // Discovery state
  const [discoveries, setDiscoveries] = useState([])
  const [discLoading, setDiscLoading] = useState(false)
  const [discError, setDiscError] = useState(null)
  const [showDiscoveries, setShowDiscoveries] = useState(false)
  const [acceptingId, setAcceptingId] = useState(null)

  const [scanPhase, setScanPhase] = useState(null) // 'scanning' | 'fetching' | null
  const [activeScan, setActiveScan] = useState(null)
  const [activeScanLoading, setActiveScanLoading] = useState(null)

  // Selection state
  const [selectedIds, setSelectedIds] = useState(new Set())
  const [deletedIds, setDeletedIds] = useState(new Set())
  const [showBulkEdit, setShowBulkEdit] = useState(false)
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false)
  const [bulkLoading, setBulkLoading] = useState(false)
  const [bulkError, setBulkError] = useState(null)
  const [selectingMatching, setSelectingMatching] = useState(false)
  const matchingRequest = useRef(null)

  useEffect(() => {
    if (!result || isPlaceholderData) return
    setPage(value => clampIPAMPage(value, result.total, pageSize))
    setInterfacePage(value => clampIPAMPage(value, result.interface_total, pageSize))
    setTypePage(value => clampIPAMPage(value, result.overview.types_total, pageSize))
    setOsPage(value => clampIPAMPage(value, result.overview.os_total, pageSize))
  }, [result, isPlaceholderData])

  useEffect(() => () => matchingRequest.current?.abort(), [subnet.id, subnet.network, subnet.subnet_version, location, searchTerm])
  useEffect(() => {
    setSelectedIds(new Set())
    setDeletedIds(new Set())
    setIdentityConflict(false)
  }, [subnet.id, subnet.network, subnet.subnet_version, location])
  useEffect(() => {
    if (!deletedEntry) return
    matchingRequest.current?.abort()
    setSelectedIds(previous => removeDeletedInventoryId(previous, deletedEntry))
    setDeletedIds(previous => new Set([...previous, deletedEntry.id]))
  }, [deletedEntry])
  const subnetConflict = !hasIdentity || identityConflict || queryError?.response?.status === 409
  useEffect(() => {
    if (!subnetConflict) return
    matchingRequest.current?.abort()
    setSelectedIds(new Set())
    setShowBulkEdit(false)
    setShowDeleteConfirm(false)
  }, [subnetConflict])

  // Comments popover state
  const [commentsPopover, setCommentsPopover] = useState(null) // { deviceId, comments, x, y }

  // Expanded device rows (set of device IDs)
  const [expandedDeviceIds, setExpandedDeviceIds] = useState(new Set())
  const toggleDeviceExpanded = useCallback((id) => {
    setExpandedDeviceIds(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id); else next.add(id)
      return next
    })
  }, [])
  
  // Datasource lookup flyout state
  const [dsLookup, setDsLookup] = useState(null) // { ip, deviceId, device, loading, data, error, saving }
  const dsLookupRef = useRef(null)

  const fetchDiscoveries = useCallback(async (skipScan = false) => {
    if (!subnet.network) return
    setDiscLoading(true)
    setDiscError(null)
    setShowDiscoveries(true)
    try {
      // First check if there are already pending discoveries for this subnet
      let result = await getIPAMDiscoveries({ subnet: subnet.network, status: 'pending', limit: 500 })
      const found = result?.entries || []
      const existing = new Set(await getExistingExplorerAddresses(found.map(row => row.ip_address).filter(Boolean)))
      setDiscoveries(found.filter(row => !existing.has(row.ip_address)))
    } catch (e) {
      setDiscError(e.message || 'Failed to load discoveries')
    } finally {
      setDiscLoading(false)
      setScanPhase(null)
    }
  }, [subnet.network])

  const visibleDiscoveries = discoveries

  const handleQuickAccept = useCallback(async (disc) => {
    setAcceptingId(disc.id)
    try {
      const suggested = disc.suggested_fields || {}
      const enrichment = disc.enrichment || {}
      const mac = suggested.mac_address || enrichment.dhcp?.mac_address || enrichment.connection_profile?.mac_address || undefined
      await acceptIPAMDiscovery({
        id: disc.id,
        network: disc.ip_address,
        network_location: location,
        system_name: suggested.system_name || '',
        device_type: suggested.device_type || '',
        os: suggested.os || '',
        vlan: suggested.vlan || undefined,
        mac_address: mac,
        criticality: suggested.criticality || 'medium',
        security_zone: suggested.security_zone || 'internal',
        description: suggested.description || undefined,
      })
      setDiscoveries(prev => prev.filter(d => d.id !== disc.id))
      onRefresh?.()
    } catch (e) {
      const status = e?.response?.status
      const detail = e?.response?.data?.detail || e?.message
      if (status === 409) {
        toast(`${disc.ip_address} is already in IPAM`, { icon: 'ℹ️' })
        // Hide the duplicate so the list reflects reality
        setDiscoveries(prev => prev.filter(d => d.id !== disc.id))
        onRefresh?.()
      } else {
        toast.error(detail || 'Failed to accept discovery')
      }
    } finally {
      setAcceptingId(null)
    }
  }, [location, onRefresh])

  const handleDismiss = useCallback(async (disc) => {
    setAcceptingId(disc.id)
    try {
      await dismissIPAMDiscovery(disc.id)
      setDiscoveries(prev => prev.filter(d => d.id !== disc.id))
    } catch (e) {
      toast.error(e?.response?.data?.detail || e?.message || 'Failed to dismiss')
    } finally {
      setAcceptingId(null)
    }
  }, [])

  const handleActiveScan = useCallback(async (target) => {
    const key = target.ipam_entry_id ? `device-${target.ipam_entry_id}` : 'subnet'
    setActiveScanLoading(key)
    try {
      const job = await runIPAMActiveScan(target.ipam_entry_id
        ? { ipam_entry_id: target.ipam_entry_id, timeout_seconds: 30 }
        : { subnet_cidr: subnet.network, timeout_seconds: 30 })
      let current = job
      for (let attempt = 0; attempt < 180 && (current.status === 'queued' || current.status === 'running'); attempt++) {
        await new Promise(resolve => setTimeout(resolve, Math.min(5000, 1000 + attempt * 25)))
        current = await getIPAMScanJob(job.id)
      }
      if (current.status !== 'completed') throw new Error(current.error?.message || `Scan ${current.status}`)
      const results = await getIPAMScanJobResults(job.id, 1000)
      setActiveScan({ job: current, results })
    } catch (e) {
      toast.error(e?.response?.data?.detail || e?.message || 'Active scan failed')
    } finally { setActiveScanLoading(null) }
  }, [subnet.network])

  const subnetInterfaces = result?.interfaces || []
  const sortedDevices = (result?.entries || []).filter(device => !deletedIds.has(device.id))
  const visibleSelectedCount = sortedDevices.filter(device => selectedIds.has(device.id)).length
  const overview = result?.overview
  const stats = {
    total: overview?.total || 0,
    covPct: overview?.total ? Math.round(100 * overview.covered / overview.total) : 0,
    coveredCount: overview?.covered || 0,
    critMap: overview || {},
    typeMap: overview?.types || {},
    osMap: Object.fromEntries(Object.entries(overview?.os || {}).filter(([name]) => name !== 'Unknown')),
  }

  // Selection helpers
  const toggleSelect = useCallback((id, e) => {
    e.stopPropagation()
    setSelectedIds(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  // Comments popover handler
  const handleShowComments = useCallback((e, device) => {
    e.stopPropagation()
    const rect = e.currentTarget.getBoundingClientRect()
    if (commentsPopover?.deviceId === device.id) {
      setCommentsPopover(null)
      return
    }
    setCommentsPopover({
      deviceId: device.id,
      comments: device.comments || [],
      ip: device.network,
      x: rect.left,
      y: rect.bottom + 4,
    })
  }, [commentsPopover])

  // Datasource lookup handler
  const handleDsLookup = useCallback(async (e, device) => {
    e.stopPropagation()
    const ip = device.network
    if (dsLookup?.ip === ip && !dsLookup?.error) {
      setDsLookup(null)
      return
    }
    setDsLookup({ ip, deviceId: device.id, device, loading: true, data: null, error: null, saving: false })
    try {
      const result = await searchIPInDataSources(ip, '30d')
      setDsLookup({ ip, deviceId: device.id, device, loading: false, data: result, error: null, saving: false })
    } catch (err) {
      setDsLookup({ ip, deviceId: device.id, device, loading: false, data: null, error: err.response?.data?.detail || 'Lookup failed', saving: false })
    }
  }, [dsLookup])

  // Save datasource intel as comment
  const handleSaveDsAsComment = useCallback(async () => {
    if (!dsLookup?.data?.device_intel || !dsLookup?.deviceId) return
    setDsLookup(prev => ({ ...prev, saving: true }))
    try {
      const intel = dsLookup.data.device_intel
      const lines = [`Datasource Intelligence for ${dsLookup.ip} (${dsLookup.data.time_range || '30d'} window):`]
      lines.push(`Total hits: ${dsLookup.data.total_hits?.toLocaleString() || 0} across ${dsLookup.data.total_sources || 0} source(s)`)
      if (intel.ports?.length) lines.push(`Ports: ${intel.ports.map(p => p.port).join(', ')}`)
      if (intel.dns_names?.length) lines.push(`DNS: ${intel.dns_names.map(d => d.name).join(', ')}`)
      if (intel.connections?.length) {
        const top = intel.connections.slice(0, 10)
        lines.push(`Connections: ${top.map(c => `${c.ip} (${c.directions.join('/')}, ${c.count}x)`).join('; ')}`)
      }
      if (intel.usernames?.length) lines.push(`Users: ${intel.usernames.join(', ')}`)
      if (intel.protocols?.length) lines.push(`Protocols: ${intel.protocols.map(([p]) => p).join(', ')}`)
      if (intel.alerts?.length) lines.push(`Alerts: ${intel.alerts.map(a => a.rule).join('; ')}`)
      if (intel.http_hosts?.length) lines.push(`HTTP Hosts: ${intel.http_hosts.join(', ')}`)
      if (intel.user_agents?.length) lines.push(`User Agents: ${intel.user_agents.join('; ')}`)
      
      const newComment = {
        text: lines.join('\n'),
        timestamp: new Date().toISOString(),
        analyst: 'Datasource Lookup'
      }
      await appendIPAMComment(dsLookup.deviceId, newComment)
      toast.success('Intel saved as comment')
      setDsLookup(prev => ({ ...prev, saving: false }))
      if (onRefresh) onRefresh()
    } catch (err) {
      toast.error('Failed to save comment')
      setDsLookup(prev => ({ ...prev, saving: false }))
    }
  }, [dsLookup, onRefresh])

  // Close popovers on outside click
  useEffect(() => {
    const handler = (e) => {
      if (commentsPopover && !e.target.closest('.comments-popover')) setCommentsPopover(null)
      if (dsLookup && dsLookupRef.current && !dsLookupRef.current.contains(e.target) && !e.target.closest('.ds-lookup-trigger')) setDsLookup(null)
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [commentsPopover, dsLookup])

  const toggleSelectAll = useCallback(() => {
    setSelectedIds(prev => togglePageSelection(prev, new Set(sortedDevices.map(d => d.id))))
  }, [sortedDevices])

  const selectMatching = useCallback(async () => {
    const controller = new AbortController()
    matchingRequest.current?.abort()
    matchingRequest.current = controller
    setSelectingMatching(true)
    try {
      const ids = await collectMatchingIds(new Set(), {
        search: searchTerm, expected_network: subnet.network,
        expected_location: location, expected_subnet_version: subnet.subnet_version,
      },
        params => getExplorerSubnet(subnet.id, params, controller.signal))
      if (!controller.signal.aborted) {
        setSelectedIds(previous => new Set([...previous, ...ids]))
        toast.success(`Added ${ids.size} matching devices. Concurrent changes may affect selection.`)
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error.response?.status === 409) setIdentityConflict(true)
        else toast.error(error.response?.data?.detail || 'Could not select matching devices')
      }
    } finally {
      if (matchingRequest.current === controller) {
        matchingRequest.current = null
        setSelectingMatching(false)
      }
    }
  }, [searchTerm, subnet.id, subnet.network, subnet.subnet_version, location])

  const handleBulkDelete = useCallback(async () => {
    if (selectedIds.size === 0) return
    setBulkLoading(true)
    setBulkError(null)
    try {
      const { succeeded, failure } = await executeInventoryBatches([...selectedIds], 'delete', '', '', { delete: bulkDeleteIPAMEntries })
      setSelectedIds(previous => new Set([...previous].filter(id => !succeeded.has(id))))
      if (failure) setBulkError(failure)
      else setShowDeleteConfirm(false)
      onRefresh()
    } catch (e) {
      setBulkError(e.message || 'Bulk delete failed')
    } finally {
      setBulkLoading(false)
    }
  }, [selectedIds, onRefresh])

  const handleBulkUpdate = useCallback(async (changes) => {
    if (selectedIds.size === 0) return
    setBulkLoading(true)
    setBulkError(null)
    try {
      const updates = [...selectedIds].map(id => ({ id, changes }))
      const { success, skipped, failure } = await executeInventoryUpdates(updates, false, bulkUpdateIPAMEntries)
      setSelectedIds(previous => new Set([...previous].filter(id => !success.has(id))))
      if (failure || skipped.size) setBulkError(failure || 'Some entries were skipped and remain selected.')
      else setShowBulkEdit(false)
      onRefresh()
    } catch (e) {
      setBulkError(e.message || 'Bulk update failed')
    } finally {
      setBulkLoading(false)
    }
  }, [selectedIds, onRefresh])

  const handleSort = (field) => {
    setPage(0)
    if (sortField === field) setSortDir(d => d === 'asc' ? 'desc' : 'asc')
    else { setSortField(field); setSortDir('asc') }
  }

  const cardBase = `rounded-xl border transition-all ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200 shadow-sm'}`
  const thCls = `px-4 py-2.5 text-left text-xs font-medium cursor-pointer select-none transition-colors hover:text-teal-400 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`

  const SortIcon = ({ field }) => {
    if (sortField !== field) return null
    return <span className="ml-1 text-teal-400">{sortDir === 'asc' ? '↑' : '↓'}</span>
  }

  if (subnetConflict) return <div role="alert" className="space-y-2 text-sm text-red-500">
    <p>Subnet changed or was deleted. Return to the dashboard and reopen it to refresh.</p>
    <button type="button" className="underline" onClick={() => {
      queryClient.invalidateQueries({ queryKey: ['ipam', 'explorer'] })
      onNavigate({ level: 'dashboard' })
    }}>Return to dashboard</button>
  </div>
  if (isError) return <p role="alert" className="text-sm text-red-500">Could not load subnet devices.</p>
  if (isLoading) return <p className="text-sm text-gray-500">Loading subnet devices...</p>

  return (
    <div className="space-y-5">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2 text-sm flex-wrap">
        <button onClick={() => onNavigate({ level: 'dashboard' })} className={`hover:underline ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>
          Dashboard
        </button>
        <FiChevronRight size={12} className={isDarkMode ? 'text-gray-600' : 'text-gray-400'} />
        <button onClick={() => onNavigate({ level: 'location', location })} className={`hover:underline ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>
          {location}
        </button>
        <FiChevronRight size={12} className={isDarkMode ? 'text-gray-600' : 'text-gray-400'} />
        <span className={`font-mono font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{subnet.network}</span>
        <button
          onClick={(e) => { e.stopPropagation(); onEditEntry(subnet) }}
          className={`p-1 rounded transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500' : 'hover:bg-gray-100 text-gray-400'}`}
          title="Edit subnet"
        >
          <FiEdit2 size={13} />
        </button>
      </div>

      {/* Subnet Info Bar */}
      <div className={`${cardBase} p-4`}>
        <div className="flex flex-wrap items-center gap-6">
          <div className="flex items-center gap-2">
            <FiGlobe size={16} className="text-blue-400" />
            <span className={`text-lg font-mono font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{subnet.network}</span>
          </div>
          {subnet.system_name && (
            <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{subnet.system_name}</span>
          )}
          <div className={`h-8 w-px ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} />
          <div className="flex items-center gap-2">
            <FiServer size={14} className="text-teal-500" />
            <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{stats.total} devices</span>
          </div>
          <div className="flex items-center gap-2">
            <FiShield size={14} className={stats.covPct >= 80 ? 'text-green-500' : stats.covPct >= 50 ? 'text-yellow-500' : 'text-red-500'} />
            <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`} title="Coverage: % of devices with at least 1 monitoring agent (Elastic, HX, Sysmon, Vuln Scan, or KTC). Network devices (routers, switches, firewalls, etc.) only require Vuln Scan or KTC.">{stats.covPct}% coverage</span>
          </div>
          {subnet.vlan && (
            <span className={`text-xs px-2 py-1 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
              VLAN {subnet.vlan}
            </span>
          )}
          {subnet.security_zone && (
            <span className={`text-xs px-2 py-1 rounded capitalize ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
              {subnet.security_zone}
            </span>
          )}
          {subnet.criticality && (
            <span className={`text-xs px-2 py-1 rounded capitalize ${CRITICALITY_COLORS[subnet.criticality]?.text || 'text-gray-400'}`}>
              {subnet.criticality}
            </span>
          )}
          {subnet.gateway && (
            <span className={`text-xs px-2 py-1 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-teal-400' : 'bg-teal-50 text-teal-700'}`}>
              GW {subnet.gateway}
            </span>
          )}
          {subnet.dhcp_enabled && (
            <span className={`text-xs px-2 py-1 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-green-400' : 'bg-green-50 text-green-700'}`}>
              DHCP {subnet.dhcp_range_start && subnet.dhcp_range_end ? `${subnet.dhcp_range_start}–${subnet.dhcp_range_end}` : 'On'}
            </span>
          )}
          {(subnet.dns_primary || subnet.dns_secondary) && (
            <span className={`text-xs px-2 py-1 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-purple-400' : 'bg-purple-50 text-purple-700'}`}>
              DNS {[subnet.dns_primary, subnet.dns_secondary].filter(Boolean).join(' / ')}
            </span>
          )}
          {/* Device type pills */}
          <div className="flex-1" />
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(stats.typeMap).sort((a, b) => b[1] - a[1]).map(([type, count]) => (
              <span key={type} className={`text-[10px] px-2 py-0.5 rounded-full ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                {type} ({count})
              </span>
            ))}
            {(overview?.types_total > pageSize || typePage > 0) && <>
              <button disabled={typePage === 0} onClick={() => setTypePage(typePage - 1)} className="text-xs disabled:opacity-40">Previous types</button>
              <button disabled={(typePage + 1) * pageSize >= overview.types_total} onClick={() => setTypePage(typePage + 1)} className="text-xs disabled:opacity-40">Next types</button>
            </>}
          </div>
        </div>
        {subnet.description && (
          <p className={`mt-2 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{subnet.description}</p>
        )}
      </div>

      {/* Interfaces section (if subnet is a network device) */}
      {(subnetInterfaces.length > 0 || interfacePage > 0) && (
        <div className={cardBase}>
          <div className={`px-4 py-3 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
            <h3 className={`text-xs font-semibold uppercase tracking-wider flex items-center gap-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              <FiLayers size={12} className="text-blue-400" /> Interfaces ({result?.interface_total || 0})
            </h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className={isDarkMode ? 'bg-[#0d0d0d]' : 'bg-gray-50'}>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Interface</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>IP Address</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Subnet Mask</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>VLAN</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Status</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Description</th>
                </tr>
              </thead>
              <tbody className={`divide-y ${isDarkMode ? 'divide-[#1a1a1a]' : 'divide-gray-100'}`}>
                {subnetInterfaces.map(iface => (
                  <tr key={iface.id} className={`transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}`}>
                    <td className={`px-4 py-2 text-sm font-mono ${isDarkMode ? 'text-gray-200' : 'text-gray-900'}`}>
                      {iface.interface_name}{iface.sub_interface ? `.${iface.sub_interface}` : ''}
                    </td>
                    <td className={`px-4 py-2 text-sm font-mono ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{iface.ip_address || '—'}</td>
                    <td className={`px-4 py-2 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{iface.subnet_mask || '—'}</td>
                    <td className={`px-4 py-2 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{iface.vlan || '—'}</td>
                    <td className="px-4 py-2">
                      <span className={`text-xs px-2 py-0.5 rounded-full ${
                        iface.admin_status === 'up'
                          ? 'bg-green-500/20 text-green-400'
                          : 'bg-red-500/20 text-red-400'
                      }`}>
                        {iface.admin_status || 'up'}
                      </span>
                    </td>
                    <td className={`px-4 py-2 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{iface.description || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {(result.interface_total > pageSize || interfacePage > 0) && <div className="flex justify-between p-3 text-xs">
            <button disabled={interfacePage === 0} onClick={() => setInterfacePage(interfacePage - 1)} className="disabled:opacity-40">Previous interfaces</button>
            <span>{interfacePage * pageSize + 1}–{Math.min(result.interface_total, (interfacePage + 1) * pageSize)} of {result.interface_total}</span>
            <button disabled={(interfacePage + 1) * pageSize >= result.interface_total} onClick={() => setInterfacePage(interfacePage + 1)} className="disabled:opacity-40">Next interfaces</button>
          </div>}
        </div>
      )}

      {/* Search + Actions + View Toggle */}
      <div className="flex items-center gap-3">
        <div className={`flex items-center gap-2 flex-1 px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a] text-white' : 'bg-white border-gray-200 text-gray-900'}`}>
          <FiSearch size={14} className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => { matchingRequest.current?.abort(); setSearchTerm(e.target.value); setPage(0) }}
            placeholder="Search devices in this subnet..."
            className={`flex-1 text-sm bg-transparent outline-none ${isDarkMode ? 'placeholder-gray-600' : 'placeholder-gray-400'}`}
          />
        </div>
        {onAddEntry && (
          <button onClick={onAddEntry}
            className="flex items-center gap-1.5 px-3 py-2 text-xs rounded-lg bg-teal-500 hover:bg-teal-600 text-white transition-colors whitespace-nowrap">
            <FiPlus size={12} /> Add Device
          </button>
        )}
        <button onClick={() => fetchDiscoveries(false)} disabled={discLoading}
          className={`flex items-center gap-1.5 px-3 py-2 text-xs rounded-lg transition-colors whitespace-nowrap ${
            isDarkMode ? 'bg-amber-600/20 hover:bg-amber-600/40 text-amber-400 border border-amber-600/30' : 'bg-amber-100 hover:bg-amber-200 text-amber-700 border border-amber-300'
          } ${discLoading ? 'opacity-50' : ''}`}
          title="Scan data sources for devices in this subnet's IP range">
          {discLoading ? <FiRefreshCw size={12} className="animate-spin" /> : <FiRadio size={12} />}
          {scanPhase === 'scanning' ? 'Scanning Sources...' : scanPhase === 'fetching' ? 'Loading Results...' : 'Discover'}
        </button>
        <button onClick={() => handleActiveScan({ subnet_cidr: subnet.network })} disabled={!!activeScanLoading}
          className="flex items-center gap-1.5 px-3 py-2 text-xs rounded-lg bg-orange-500 hover:bg-orange-600 text-white transition-colors whitespace-nowrap disabled:opacity-50"
          title="Actively probe every host in this subnet">
          {activeScanLoading === 'subnet' ? <FiRefreshCw size={12} className="animate-spin" /> : <FiActivity size={12} />}
          {activeScanLoading === 'subnet' ? 'Scanning...' : 'Active Scan Subnet'}
        </button>
        <div className={`flex rounded-lg overflow-hidden border ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <button
            onClick={() => setSubView('list')}
            className={`flex items-center gap-1.5 px-3 py-2 text-xs transition-colors ${
              subView === 'list' ? 'bg-teal-500 text-white' : isDarkMode ? 'bg-[#1a1a1a] text-gray-400 hover:text-white' : 'bg-gray-50 text-gray-600 hover:text-gray-900'
            }`}
          >
            <FiList size={12} /> List
          </button>
          <button
            onClick={() => setSubView('topology')}
            className={`flex items-center gap-1.5 px-3 py-2 text-xs transition-colors ${
              subView === 'topology' ? 'bg-teal-500 text-white' : isDarkMode ? 'bg-[#1a1a1a] text-gray-400 hover:text-white' : 'bg-gray-50 text-gray-600 hover:text-gray-900'
            }`}
          >
            <FiShare2 size={12} /> Topology
          </button>
        </div>
      </div>

      {/* Discovered Devices in Subnet */}
      {showDiscoveries && (
        <div className={`${cardBase} overflow-hidden`}>
          <div className={`px-4 py-3 border-b flex items-center justify-between ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
            <h3 className={`text-xs font-semibold uppercase tracking-wider flex items-center gap-2 ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>
              <FiRadio size={12} /> Discovered Devices in {subnet.network} ({visibleDiscoveries.length})
            </h3>
            <div className="flex items-center gap-2">
              <button onClick={() => fetchDiscoveries(true)} disabled={discLoading}
                className={`p-1.5 rounded transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
                title="Refresh">
                <FiRefreshCw size={12} className={discLoading ? 'animate-spin' : ''} />
              </button>
              <button onClick={() => setShowDiscoveries(false)}
                className={`p-1.5 rounded transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
                title="Close">
                <FiX size={12} />
              </button>
            </div>
          </div>
          {discError ? (
            <div className="px-4 py-4 text-sm text-red-400">{discError}</div>
          ) : visibleDiscoveries.length === 0 ? (
            <div className={`px-4 py-6 text-center text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
              No pending discovered devices in this subnet range. Run a discovery scan from the Discovery tab to find new devices.
            </div>
          ) : (
            <table className="w-full">
              <thead>
                <tr className={isDarkMode ? 'bg-[#0d0d0d]' : 'bg-gray-50'}>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>IP Address</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Suggested Name</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Type</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>OS</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Times Seen</th>
                  <th className={`px-4 py-2 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Source</th>
                  <th className={`px-4 py-2 text-right text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Actions</th>
                </tr>
              </thead>
              <tbody className={`divide-y ${isDarkMode ? 'divide-[#1a1a1a]' : 'divide-gray-100'}`}>
                {visibleDiscoveries.map(disc => {
                  const sf = disc.suggested_fields || {}
                  const isProcessing = acceptingId === disc.id
                  return (
                    <tr key={disc.id} className={`transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}`}>
                      <td className={`px-4 py-2 text-sm font-mono ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>{disc.ip_address}</td>
                      <td className={`px-4 py-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{sf.system_name || '—'}</td>
                      <td className={`px-4 py-2 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{sf.device_type || '—'}</td>
                      <td className={`px-4 py-2 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{sf.os || '—'}</td>
                      <td className={`px-4 py-2 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{disc.times_seen || 1}</td>
                      <td className={`px-4 py-2 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{disc.data_source_name || '—'}</td>
                      <td className="px-4 py-2 text-right">
                        <div className="flex items-center justify-end gap-1">
                          <button onClick={() => handleQuickAccept(disc)} disabled={isProcessing}
                            className="px-2 py-1 text-xs rounded bg-green-500/20 hover:bg-green-500/30 text-green-400 transition-colors disabled:opacity-50"
                            title="Accept & add to IPAM">
                            {isProcessing ? <FiRefreshCw size={10} className="animate-spin" /> : <FiCheck size={10} />}
                          </button>
                          <button onClick={() => handleDismiss(disc)} disabled={isProcessing}
                            className="px-2 py-1 text-xs rounded bg-red-500/20 hover:bg-red-500/30 text-red-400 transition-colors disabled:opacity-50"
                            title="Dismiss">
                            <FiX size={10} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {subView === 'topology' ? (
        <Suspense fallback={
          <div className={`flex items-center justify-center py-20 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-teal-500 mx-auto mb-4"></div>
          </div>
        }>
          <IPAMTopology locationFilter={location} subnetFilter={subnet.network} />
        </Suspense>
      ) : (
        <>
          <div className="flex items-center gap-3 text-xs">
            <button type="button" onClick={selectMatching} disabled={selectingMatching || isPlaceholderData || !result?.total || bulkLoading}
              className="rounded border px-3 py-1.5 disabled:opacity-40">
              {selectingMatching ? 'Selecting matching devices…' : 'Add all matching devices to selection'}
            </button>
            <span className="text-gray-500">Selection persists across pages and searches; matching IDs are not a shared snapshot.</span>
          </div>
          {/* Floating Bulk Toolbar */}
          {selectedIds.size > 0 && (
            <div className={`sticky top-0 z-20 flex items-center gap-3 px-4 py-2.5 rounded-xl border transition-all ${isDarkMode ? 'bg-[#1a1a2e] border-teal-500/30' : 'bg-blue-50 border-blue-200'}`}>
              <span className={`text-sm font-medium ${isDarkMode ? 'text-teal-300' : 'text-blue-700'}`}>
                {selectedIds.size} selected ({visibleSelectedCount} on this page)
              </span>
              <div className="flex-1" />
              <button
                onClick={() => { setBulkError(null); setShowBulkEdit(true) }}
                disabled={selectingMatching}
                className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-teal-500 hover:bg-teal-600 text-white transition-colors"
              >
                <FiEdit2 size={12} /> Bulk Edit
              </button>
              <button
                onClick={() => { setBulkError(null); setShowDeleteConfirm(true) }}
                disabled={selectingMatching}
                className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-red-500/20 hover:bg-red-500/30 text-red-400 border border-red-500/30 transition-colors"
              >
                <FiTrash2 size={12} /> Delete Selected
              </button>
              <button
                onClick={() => setSelectedIds(new Set())}
                className={`p-1.5 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-200 text-gray-500'}`}
                title="Clear selection"
              >
                <FiX size={14} />
              </button>
            </div>
          )}

          {/* Devices Table */}
          <div className={`${cardBase} overflow-hidden`}>
            <table className="w-full">
              <thead>
                <tr className={isDarkMode ? 'bg-[#0d0d0d]' : 'bg-gray-50'}>
                  <th className="px-3 py-2.5 w-10">
                    <input
                      type="checkbox"
                      aria-label="Select devices on this page"
                      checked={sortedDevices.length > 0 && visibleSelectedCount === sortedDevices.length}
                      ref={el => { if (el) el.indeterminate = visibleSelectedCount > 0 && visibleSelectedCount < sortedDevices.length }}
                      onChange={toggleSelectAll}
                      disabled={isPlaceholderData || selectingMatching}
                      className="rounded border-gray-500 text-teal-500 focus:ring-teal-500 cursor-pointer"
                    />
                  </th>
                  <th className="w-8"></th>
                  <th className={thCls} onClick={() => handleSort('network')}>IP Address <SortIcon field="network" /></th>
                  <th className={thCls} onClick={() => handleSort('system_name')}>System Name <SortIcon field="system_name" /></th>
                  <th className={thCls} onClick={() => handleSort('device_type')}>Type <SortIcon field="device_type" /></th>
                  <th className={thCls} onClick={() => handleSort('os')}>OS <SortIcon field="os" /></th>
                  <th className={thCls} onClick={() => handleSort('mac_address')}>MAC <SortIcon field="mac_address" /></th>
                  <th className={thCls} onClick={() => handleSort('criticality')}>Criticality <SortIcon field="criticality" /></th>
                  <th className={`px-4 py-2.5 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Coverage</th>
                  <th className={`px-4 py-2.5 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Description</th>
                  <th className={`px-4 py-2.5 text-right text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}></th>
                </tr>
              </thead>
              <tbody className={`divide-y ${isDarkMode ? 'divide-[#1a1a1a]' : 'divide-gray-100'}`}>
                {sortedDevices.length === 0 ? (
                  <tr>
                    <td colSpan={11} className={`px-4 py-8 text-center text-sm ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                      {searchTerm ? 'No devices match your search.' : 'No devices in this subnet.'}
                    </td>
                  </tr>
                ) : (
                  sortedDevices.map(device => {
                    const critColors = CRITICALITY_COLORS[device.criticality || 'medium']
                    const isSelected = selectedIds.has(device.id)
                    const isExpanded = expandedDeviceIds.has(device.id)
                    return (
                      <React.Fragment key={device.id}>
                      <tr
                        onClick={() => onEditEntry(device)}
                        className={`transition-colors cursor-pointer ${isSelected ? (isDarkMode ? 'bg-teal-500/10' : 'bg-blue-50') : ''} ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}`}
                      >
                        <td className="px-3 py-2.5 w-10" onClick={e => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={(e) => toggleSelect(device.id, e)}
                            className="rounded border-gray-500 text-teal-500 focus:ring-teal-500 cursor-pointer"
                          />
                        </td>
                        <td className="w-8 px-1 py-2.5" onClick={e => e.stopPropagation()}>
                          <button
                            type="button"
                            onClick={() => toggleDeviceExpanded(device.id)}
                            className={`p-1 rounded transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500 hover:text-teal-400' : 'hover:bg-gray-100 text-gray-400 hover:text-blue-600'}`}
                            title={isExpanded ? 'Collapse details' : 'Expand details'}
                            aria-label={isExpanded ? 'Collapse details' : 'Expand details'}
                          >
                            {isExpanded ? <FiChevronDown size={14} /> : <FiChevronRight size={14} />}
                          </button>
                        </td>
                        <td className={`px-4 py-2.5 text-sm font-mono ${isDarkMode ? 'text-gray-200' : 'text-gray-900'}`}>{device.network}</td>
                        <td className={`px-4 py-2.5 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{device.system_name || '—'}</td>
                        <td className={`px-4 py-2.5 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{device.device_type || '—'}</td>
                        <td className={`px-4 py-2.5 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{device.os || '—'}</td>
                        <td className={`px-4 py-2.5 text-xs font-mono ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{device.mac_address || '—'}</td>
                        <td className="px-4 py-2.5">
                          <span className={`inline-flex items-center gap-1.5 text-xs capitalize ${critColors.text}`}>
                            <span className={`w-1.5 h-1.5 rounded-full ${critColors.dot}`} />
                            {device.criticality || 'medium'}
                          </span>
                        </td>
                        <td className="px-4 py-2.5"><CoverageDots entry={device} isDarkMode={isDarkMode} /></td>
                        <td className={`px-4 py-2.5 text-xs max-w-[200px] truncate ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{device.description || '—'}</td>
                        <td className="px-4 py-2.5 text-right">
                          <div className="flex items-center justify-end gap-1">
                            <button
                              onClick={(e) => handleShowComments(e, device)}
                              className={`ds-lookup-trigger relative p-1.5 rounded-lg transition-colors ${commentsPopover?.deviceId === device.id ? (isDarkMode ? 'bg-teal-500/20 text-teal-400' : 'bg-blue-100 text-blue-600') : isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500 hover:text-white' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-700'}`}
                              title="View comments"
                            >
                              <FiMessageSquare size={13} />
                              {device.comments && device.comments.length > 0 && (
                                <span className="absolute -top-0.5 -right-0.5 w-3.5 h-3.5 flex items-center justify-center text-[8px] font-bold rounded-full bg-teal-500 text-white">{device.comments.length > 9 ? '9+' : device.comments.length}</span>
                              )}
                            </button>
                            <button
                              onClick={(e) => handleDsLookup(e, device)}
                              className={`ds-lookup-trigger p-1.5 rounded-lg transition-colors ${dsLookup?.ip === device.network && !dsLookup?.loading ? (isDarkMode ? 'bg-purple-500/20 text-purple-400' : 'bg-purple-100 text-purple-600') : isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500 hover:text-white' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-700'}`}
                              title="Search datasources"
                            >
                              {dsLookup?.ip === device.network && dsLookup?.loading ? (
                                <FiLoader size={13} className="animate-spin" />
                              ) : (
                                <FiDatabase size={13} />
                              )}
                            </button>
                            <button
                              onClick={(e) => { e.stopPropagation(); handleActiveScan({ ipam_entry_id: device.id }) }}
                              disabled={!!activeScanLoading}
                              className={`p-1.5 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-orange-500/20 text-orange-400' : 'hover:bg-orange-100 text-orange-600'} disabled:opacity-40`}
                              title="Active scan device"
                            >
                              {activeScanLoading === `device-${device.id}` ? <FiRefreshCw size={13} className="animate-spin" /> : <FiActivity size={13} />}
                            </button>
                            <button
                              onClick={(e) => { e.stopPropagation(); onEditEntry(device) }}
                              className={`p-1.5 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500 hover:text-white' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-700'}`}
                              title="Edit"
                            >
                              <FiEdit2 size={13} />
                            </button>
                          </div>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className={isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50/60'}>
                          <td></td>
                          <td></td>
                          <td colSpan={9} className="px-4 py-3">
                            <DeviceDetailsPanel device={device} isDarkMode={isDarkMode} />
                          </td>
                        </tr>
                      )}
                      </React.Fragment>
                    )
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Comments Popover */}
          {commentsPopover && (
            <div
              className={`comments-popover fixed z-50 w-80 max-h-72 overflow-y-auto rounded-xl shadow-2xl border ${isDarkMode ? 'bg-[#1e1e1e] border-[#333]' : 'bg-white border-gray-200'}`}
              style={{ left: Math.min(commentsPopover.x, window.innerWidth - 340), top: commentsPopover.y }}
            >
              <div className={`sticky top-0 px-3 py-2 border-b font-medium text-xs flex items-center justify-between ${isDarkMode ? 'bg-[#1e1e1e] border-[#333] text-gray-300' : 'bg-white border-gray-100 text-gray-700'}`}>
                <span>Comments — {commentsPopover.ip}</span>
                <button onClick={() => setCommentsPopover(null)} className={`p-0.5 rounded ${isDarkMode ? 'hover:bg-[#333] text-gray-500' : 'hover:bg-gray-100 text-gray-400'}`}><FiX size={12} /></button>
              </div>
              {(!commentsPopover.comments || commentsPopover.comments.length === 0) ? (
                <div className={`px-3 py-4 text-center text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>No comments yet. Open the detail panel to add comments.</div>
              ) : (
                <div className="divide-y divide-gray-800/20">
                  {commentsPopover.comments.map((c, i) => (
                    <div key={i} className={`px-3 py-2 text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <div className="flex items-center justify-between mb-0.5">
                        <span className={`font-medium ${isDarkMode ? 'text-teal-400' : 'text-blue-600'}`}>{c.author || 'Unknown'}</span>
                        <span className={`text-[10px] ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{c.timestamp ? new Date(c.timestamp).toLocaleString() : ''}</span>
                      </div>
                      <p className="whitespace-pre-wrap">{c.text || c.content || JSON.stringify(c)}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Datasource Lookup Flyout */}
          {dsLookup && !dsLookup.loading && (
            <div
              ref={dsLookupRef}
              className={`fixed z-50 right-4 top-16 w-[460px] max-h-[85vh] overflow-y-auto rounded-xl shadow-2xl border ${isDarkMode ? 'bg-[#1a1a1a] border-[#333]' : 'bg-white border-gray-200'}`}
            >
              <div className={`sticky top-0 z-10 px-4 py-3 border-b flex items-center justify-between ${isDarkMode ? 'bg-[#1a1a1a] border-[#333]' : 'bg-white border-gray-100'}`}>
                <div className="flex items-center gap-2">
                  <FiDatabase size={14} className={isDarkMode ? 'text-purple-400' : 'text-purple-600'} />
                  <span className={`text-sm font-semibold ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>Device Intel — {dsLookup.ip}</span>
                </div>
                <div className="flex items-center gap-1">
                  {dsLookup.data?.device_intel && Object.keys(dsLookup.data.device_intel).length > 0 && (
                    <button
                      onClick={handleSaveDsAsComment}
                      disabled={dsLookup.saving}
                      className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[10px] font-medium transition-colors ${isDarkMode ? 'bg-teal-500/15 text-teal-400 hover:bg-teal-500/25' : 'bg-teal-50 text-teal-700 hover:bg-teal-100'} disabled:opacity-50`}
                      title="Save intel as comment on this device"
                    >
                      <FiSave size={10} /> {dsLookup.saving ? 'Saving...' : 'Save as Comment'}
                    </button>
                  )}
                  <button onClick={() => setDsLookup(null)} className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#333] text-gray-500' : 'hover:bg-gray-100 text-gray-400'}`}><FiX size={14} /></button>
                </div>
              </div>

              {dsLookup.error ? (
                <div className="px-4 py-6 text-center">
                  <FiAlertTriangle size={20} className="mx-auto mb-2 text-red-400" />
                  <p className={`text-sm ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>{dsLookup.error}</p>
                </div>
              ) : dsLookup.data ? (() => {
                const intel = dsLookup.data.device_intel || {}
                const sectionCls = `rounded-lg border p-3 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-100'}`
                const labelCls = `text-[10px] font-semibold uppercase tracking-wider mb-2 flex items-center gap-1.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`
                const pillCls = `inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono ${isDarkMode ? 'bg-[#1e1e1e] text-gray-300' : 'bg-gray-100 text-gray-700'}`
                return (
                  <div className="p-4 space-y-3">
                    {/* Summary bar */}
                    <div className="flex items-center gap-3 flex-wrap">
                      <div className={`px-3 py-1.5 rounded-lg text-center ${isDarkMode ? 'bg-purple-500/10' : 'bg-purple-50'}`}>
                        <div className={`text-lg font-bold ${isDarkMode ? 'text-purple-400' : 'text-purple-700'}`}>{dsLookup.data.total_hits?.toLocaleString() || 0}</div>
                        <div className={`text-[10px] ${isDarkMode ? 'text-purple-500' : 'text-purple-500'}`}>Total Hits</div>
                      </div>
                      <div className={`px-3 py-1.5 rounded-lg text-center ${isDarkMode ? 'bg-teal-500/10' : 'bg-teal-50'}`}>
                        <div className={`text-lg font-bold ${isDarkMode ? 'text-teal-400' : 'text-teal-700'}`}>{dsLookup.data.total_sources || 0}</div>
                        <div className={`text-[10px] ${isDarkMode ? 'text-teal-500' : 'text-teal-500'}`}>Sources</div>
                      </div>
                      <div className={`flex items-center gap-1 text-[10px] ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                        <FiClock size={10} /> {dsLookup.data.time_range || '30d'}
                      </div>
                    </div>

                    {/* Ports */}
                    {intel.ports?.length > 0 && (
                      <div>
                        <div className={labelCls}><FiTerminal size={11} /> Ports ({intel.ports.length})</div>
                        <div className={sectionCls}>
                          <div className="flex flex-wrap gap-1">
                            {intel.ports.map((p, i) => (
                              <span key={i} className={pillCls}>
                                {p.port}{p.direction?.includes('dst') ? ' ▸' : p.direction?.includes('src') ? ' ◂' : ''} <span className={`ml-1 text-[9px] ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>×{p.count}</span>
                              </span>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Connections */}
                    {intel.connections?.length > 0 && (
                      <div>
                        <div className={labelCls}><FiLink size={11} /> Connections ({intel.connections.length})</div>
                        <div className={`${sectionCls} space-y-0 divide-y ${isDarkMode ? 'divide-[#1e1e1e]' : 'divide-gray-100'}`}>
                          {intel.connections.slice(0, 15).map((c, i) => (
                            <div key={i} className="flex items-center justify-between py-1.5 first:pt-0 last:pb-0">
                              <div className="flex items-center gap-2 min-w-0">
                                <span className={`text-[10px] font-mono truncate ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{c.ip}</span>
                                {c.directions?.map(d => (
                                  <span key={d} className={`text-[9px] px-1 rounded ${d === 'outbound' ? (isDarkMode ? 'bg-blue-500/15 text-blue-400' : 'bg-blue-50 text-blue-600') : (isDarkMode ? 'bg-amber-500/15 text-amber-400' : 'bg-amber-50 text-amber-600')}`}>{d === 'outbound' ? '→ OUT' : '← IN'}</span>
                                ))}
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                {c.ports?.length > 0 && <span className={`text-[9px] ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>:{c.ports.slice(0, 3).join(',')}</span>}
                                <span className={`text-[10px] font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{c.count}×</span>
                              </div>
                            </div>
                          ))}
                          {intel.connections.length > 15 && <div className={`text-[9px] text-center pt-1 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>+{intel.connections.length - 15} more</div>}
                        </div>
                      </div>
                    )}

                    {/* DNS Names */}
                    {intel.dns_names?.length > 0 && (
                      <div>
                        <div className={labelCls}><FiGlobe size={11} /> DNS Names ({intel.dns_names.length})</div>
                        <div className={sectionCls}>
                          <div className="flex flex-wrap gap-1">
                            {intel.dns_names.map((d, i) => (
                              <span key={i} className={pillCls}>{d.name} <span className={`ml-1 text-[9px] ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>×{d.count}</span></span>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Usernames */}
                    {intel.usernames?.length > 0 && (
                      <div>
                        <div className={labelCls}><FiUser size={11} /> Usernames ({intel.usernames.length})</div>
                        <div className={sectionCls}>
                          <div className="flex flex-wrap gap-1">
                            {intel.usernames.map((u, i) => (
                              <span key={i} className={`${pillCls} ${isDarkMode ? '!bg-cyan-500/10 !text-cyan-400' : '!bg-cyan-50 !text-cyan-700'}`}>{u}</span>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Protocols */}
                    {intel.protocols?.length > 0 && (
                      <div>
                        <div className={labelCls}><FiWifi size={11} /> Protocols</div>
                        <div className={sectionCls}>
                          <div className="flex flex-wrap gap-1">
                            {intel.protocols.map(([proto, count], i) => (
                              <span key={i} className={pillCls}>{proto} <span className={`ml-1 text-[9px] ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>×{count}</span></span>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Alerts */}
                    {intel.alerts?.length > 0 && (
                      <div>
                        <div className={`${labelCls} !text-red-400`}><FiAlertTriangle size={11} /> Alerts ({intel.alerts.length})</div>
                        <div className={`rounded-lg border p-2 space-y-1 ${isDarkMode ? 'bg-red-500/5 border-red-500/20' : 'bg-red-50 border-red-100'}`}>
                          {intel.alerts.map((a, i) => (
                            <div key={i} className="flex items-start gap-2">
                              <span className={`shrink-0 w-1.5 h-1.5 rounded-full mt-1.5 ${typeof a.severity === 'number' ? (a.severity >= 3 ? 'bg-red-500' : a.severity >= 2 ? 'bg-yellow-500' : 'bg-blue-500') : 'bg-red-400'}`} />
                              <span className={`text-[10px] ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{a.rule}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* HTTP Hosts */}
                    {intel.http_hosts?.length > 0 && (
                      <div>
                        <div className={labelCls}><FiGlobe size={11} /> HTTP Hosts</div>
                        <div className={sectionCls}>
                          <div className="flex flex-wrap gap-1">
                            {intel.http_hosts.map((h, i) => <span key={i} className={pillCls}>{h}</span>)}
                          </div>
                        </div>
                      </div>
                    )}

                    {/* User Agents */}
                    {intel.user_agents?.length > 0 && (
                      <div>
                        <div className={labelCls}><FiMonitor size={11} /> User Agents</div>
                        <div className={sectionCls}>
                          {intel.user_agents.map((ua, i) => (
                            <div key={i} className={`text-[10px] py-0.5 break-all ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{ua}</div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Discovery Enrichment */}
                    {dsLookup.data.discovery_enrichment && (
                      <div>
                        <div className={labelCls}><FiActivity size={11} /> Discovery Enrichment</div>
                        <div className={`${sectionCls} space-y-1.5 text-xs`}>
                          {Object.entries(dsLookup.data.discovery_enrichment).map(([key, val]) => (
                            val && <div key={key}><span className={`font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{key.replace(/_/g, ' ')}:</span> {typeof val === 'object' ? JSON.stringify(val) : String(val)}</div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Per-source index breakdown (collapsible) */}
                    {dsLookup.data.sources?.length > 0 && (
                      <details className="mt-1">
                        <summary className={`text-[10px] font-semibold uppercase tracking-wider cursor-pointer flex items-center gap-1.5 ${isDarkMode ? 'text-gray-600 hover:text-gray-400' : 'text-gray-400 hover:text-gray-600'}`}>
                          Source Index Breakdown ({dsLookup.data.sources.length} source{dsLookup.data.sources.length !== 1 ? 's' : ''})
                        </summary>
                        <div className="mt-2 space-y-2">
                          {dsLookup.data.sources.map((src, idx) => (
                            <div key={idx}>
                              <div className={`text-[10px] font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{src.source_name || `Source ${idx + 1}`} — {src.total_hits?.toLocaleString() || 0} hits</div>
                              {src.indices && Object.entries(src.indices).length > 0 && (
                                <div className={`rounded-lg border overflow-hidden ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
                                  {Object.entries(src.indices).sort(([,a],[,b]) => (b.total||0) - (a.total||0)).slice(0, 8).map(([idxName, idxData], j) => (
                                    <div key={j} className={`flex items-center justify-between px-3 py-1 text-[10px] ${j > 0 ? (isDarkMode ? 'border-t border-[#1e1e1e]' : 'border-t border-gray-50') : ''} ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                                      <span className="font-mono truncate max-w-[260px]">{idxName}</span>
                                      <span className={`font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{idxData.total?.toLocaleString()}</span>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      </details>
                    )}

                    {Object.keys(intel).length === 0 && !dsLookup.data.discovery_enrichment && (dsLookup.data.total_hits || 0) === 0 && (
                      <div className={`text-center py-4 text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                        No datasource results found for this IP.
                      </div>
                    )}
                  </div>
                )
              })() : null}
            </div>
          )}

          {/* Summary footer */}
          <div className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
            {sortedDevices.length} of {result?.total || 0} matching devices shown
            {Object.keys(stats.osMap).length > 0 && (
              <span> · OS: {Object.entries(stats.osMap).map(([os, c]) => `${os} (${c})`).join(', ')}</span>
            )}
            {(overview?.os_total > pageSize || osPage > 0) && <>
              <button disabled={osPage === 0} onClick={() => setOsPage(osPage - 1)} className="ml-2 disabled:opacity-40">Previous OS</button>
              <button disabled={(osPage + 1) * pageSize >= overview.os_total} onClick={() => setOsPage(osPage + 1)} className="ml-2 disabled:opacity-40">Next OS</button>
            </>}
          </div>
          {((result?.total || 0) > pageSize || page > 0) && <div className="flex justify-between text-xs">
            <button disabled={page === 0} onClick={() => setPage(page - 1)} className="disabled:opacity-40">Previous devices</button>
            <span>{page * pageSize + 1}–{Math.min(result.total, (page + 1) * pageSize)} of {result.total}</span>
            <button disabled={(page + 1) * pageSize >= result.total} onClick={() => setPage(page + 1)} className="disabled:opacity-40">Next devices</button>
          </div>}
        </>
      )}

      {activeScan && (
        <ActiveScanReviewModal
          scan={activeScan}
          location={location}
          isDarkMode={isDarkMode}
          onClose={() => setActiveScan(null)}
          onApplied={() => { setActiveScan(null); onRefresh?.() }}
        />
      )}

      {/* Bulk Edit Modal */}
      {showBulkEdit && (
        <BulkEditModal
          isDarkMode={isDarkMode}
          count={selectedIds.size}
          loading={bulkLoading}
          error={bulkError}
          onApply={handleBulkUpdate}
          onClose={() => setShowBulkEdit(false)}
        />
      )}

      {/* Delete Confirmation Modal */}
      {showDeleteConfirm && (
        <DeleteConfirmModal
          isDarkMode={isDarkMode}
          count={selectedIds.size}
          selectedDevices={sortedDevices.filter(d => selectedIds.has(d.id))}
          loading={bulkLoading}
          error={bulkError}
          onConfirm={handleBulkDelete}
          onClose={() => setShowDeleteConfirm(false)}
        />
      )}
    </div>
  )
}

/* ───────────── Inline Device Details Panel ───────────── */
function DeviceDetailsPanel({ device, isDarkMode }) {
  const labelCls = `text-[10px] uppercase tracking-wider font-semibold ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`
  const valueCls = `text-xs ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`
  const monoCls = `text-xs font-mono ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`
  const cardCls = `rounded-lg border p-3 ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`
  const dim = isDarkMode ? 'text-gray-600' : 'text-gray-400'

  const Field = ({ label, value, mono }) => (
    <div className="flex flex-col gap-0.5 min-w-0">
      <span className={labelCls}>{label}</span>
      <span className={`${mono ? monoCls : valueCls} truncate`}>{value || <span className={dim}>—</span>}</span>
    </div>
  )

  const comments = Array.isArray(device.comments) ? device.comments : []
  const tags = Array.isArray(device.tags) ? device.tags : []

  // Try to surface common discovery / port info if present on the device record
  const ports = Array.isArray(device.ports) ? device.ports : (Array.isArray(device.open_ports) ? device.open_ports : [])
  const protocols = Array.isArray(device.protocols) ? device.protocols : []
  const dnsNames = Array.isArray(device.dns_names) ? device.dns_names : []

  return (
    <div className="space-y-3">
      {/* Identity grid */}
      <div className={cardCls}>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <Field label="IP Address" value={device.network} mono />
          <Field label="System Name" value={device.system_name} />
          <Field label="Type" value={device.device_type} />
          <Field label="OS" value={device.os} />
          <Field label="MAC" value={device.mac_address} mono />
          <Field label="VLAN" value={device.vlan} />
          <Field label="Location" value={device.location} />
          <Field label="Zone" value={device.security_zone || device.zone} />
          <Field label="Criticality" value={device.criticality} />
          <Field label="Vendor" value={device.vendor} />
          <Field label="Owner" value={device.owner} />
          <Field label="Last Seen" value={device.last_seen ? new Date(device.last_seen).toLocaleString() : null} />
        </div>
      </div>

      {/* Description */}
      {device.description && (
        <div className={cardCls}>
          <div className={labelCls}>Description</div>
          <p className={`mt-1 text-xs whitespace-pre-wrap ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{device.description}</p>
        </div>
      )}

      {/* Tags */}
      {tags.length > 0 && (
        <div className={cardCls}>
          <div className={labelCls}>Tags</div>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {tags.map((t, i) => (
              <span key={i} className={`px-2 py-0.5 rounded-full text-[10px] ${isDarkMode ? 'bg-teal-500/15 text-teal-300 border border-teal-500/30' : 'bg-teal-50 text-teal-700 border border-teal-200'}`}>
                {typeof t === 'string' ? t : (t.name || JSON.stringify(t))}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Ports / Protocols / DNS */}
      {(ports.length > 0 || protocols.length > 0 || dnsNames.length > 0) && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {ports.length > 0 && (
            <div className={cardCls}>
              <div className={labelCls}>Open Ports</div>
              <div className="mt-1.5 flex flex-wrap gap-1">
                {ports.slice(0, 24).map((p, i) => (
                  <span key={i} className={`px-1.5 py-0.5 rounded font-mono text-[10px] ${isDarkMode ? 'bg-[#1c1c1c] text-gray-300 border border-[#2a2a2a]' : 'bg-gray-100 text-gray-700 border border-gray-200'}`}>
                    {typeof p === 'object' ? (p.port + (p.proto ? `/${p.proto}` : '')) : p}
                  </span>
                ))}
                {ports.length > 24 && <span className={`text-[10px] ${dim}`}>+{ports.length - 24} more</span>}
              </div>
            </div>
          )}
          {protocols.length > 0 && (
            <div className={cardCls}>
              <div className={labelCls}>Protocols</div>
              <div className="mt-1.5 flex flex-wrap gap-1">
                {protocols.slice(0, 16).map((p, i) => (
                  <span key={i} className={`px-1.5 py-0.5 rounded text-[10px] ${isDarkMode ? 'bg-[#1c1c1c] text-gray-300 border border-[#2a2a2a]' : 'bg-gray-100 text-gray-700 border border-gray-200'}`}>
                    {Array.isArray(p) ? p[0] : (typeof p === 'object' ? p.name : p)}
                  </span>
                ))}
              </div>
            </div>
          )}
          {dnsNames.length > 0 && (
            <div className={cardCls}>
              <div className={labelCls}>DNS Names</div>
              <div className="mt-1.5 space-y-0.5">
                {dnsNames.slice(0, 8).map((d, i) => (
                  <div key={i} className={`text-xs font-mono ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    {typeof d === 'object' ? (d.name || d.hostname) : d}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Comments */}
      <div className={cardCls}>
        <div className="flex items-center justify-between">
          <div className={labelCls}>Comments {comments.length > 0 && <span className={isDarkMode ? 'text-gray-400' : 'text-gray-600'}>({comments.length})</span>}</div>
        </div>
        {comments.length === 0 ? (
          <div className={`mt-1 text-xs ${dim}`}>No comments yet. Open the detail panel to add comments.</div>
        ) : (
          <div className={`mt-1.5 divide-y ${isDarkMode ? 'divide-[#1f1f1f]' : 'divide-gray-100'}`}>
            {comments.map((c, i) => (
              <div key={i} className="py-1.5">
                <div className="flex items-center justify-between mb-0.5">
                  <span className={`text-xs font-medium ${isDarkMode ? 'text-teal-400' : 'text-blue-600'}`}>{c.author || 'Unknown'}</span>
                  <span className={`text-[10px] ${dim}`}>{c.timestamp ? new Date(c.timestamp).toLocaleString() : ''}</span>
                </div>
                <p className={`text-xs whitespace-pre-wrap ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{c.text || c.content || JSON.stringify(c)}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

/* ───────────── Bulk Edit Modal ───────────── */
function BulkEditModal({ isDarkMode, count, loading, error, onApply, onClose }) {
  const [fields, setFields] = useState({})
  const [enabled, setEnabled] = useState({})
  const [validationErr, setValidationErr] = useState(null)

  const toggleField = (key) => {
    setEnabled(prev => {
      const next = { ...prev, [key]: !prev[key] }
      if (!next[key]) {
        setFields(prev => { const n = { ...prev }; delete n[key]; return n })
      }
      return next
    })
  }

  const setField = (key, val) => setFields(prev => ({ ...prev, [key]: val }))

  const handleApply = () => {
    setValidationErr(null)
    const changes = {}
    // Only include enabled fields
    for (const [key, on] of Object.entries(enabled)) {
      if (!on) continue
      if (key === 'vlan') {
        const v = fields.vlan
        if (v !== '' && v !== undefined && v !== null) {
          if (!validateVLAN(v)) { setValidationErr('VLAN must be 1–4094'); return }
          changes.vlan = parseInt(v, 10)
        }
      } else if (key === 'mac_address') {
        if (fields.mac_address && !validateMAC(fields.mac_address)) { setValidationErr('Invalid MAC format (AA:BB:CC:DD:EE:FF)'); return }
        changes.mac_address = fields.mac_address || ''
      } else {
        changes[key] = fields[key]
      }
    }
    if (Object.keys(changes).length === 0) { setValidationErr('Enable at least one field to update'); return }

    // Network device coverage auto-rules
    if (changes.device_type && NETWORK_DEVICE_TYPES.has(changes.device_type)) {
      changes.has_elastic = false
      changes.has_hx = false
      changes.has_sysmon = false
    }
    onApply(changes)
  }

  const bg = isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const labelCls = `text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`
  const inputCls = `w-full px-2.5 py-1.5 text-sm rounded-lg border outline-none ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`
  const selectCls = `${inputCls} cursor-pointer`

  const BULK_FIELDS = [
    { key: 'device_type', label: 'Device Type', type: 'select', options: DEVICE_TYPES },
    { key: 'os', label: 'OS', type: 'select', options: OS_TYPES },
    { key: 'criticality', label: 'Criticality', type: 'select', options: CRITICALITY_OPTIONS },
    { key: 'security_zone', label: 'Security Zone', type: 'select', options: SECURITY_ZONE_OPTIONS },
    { key: 'vlan', label: 'VLAN', type: 'number' },
    { key: 'mac_address', label: 'MAC Address', type: 'text', placeholder: 'AA:BB:CC:DD:EE:FF' },
    { key: 'description', label: 'Description', type: 'text', placeholder: 'Description...' },
    { key: 'has_elastic', label: 'Elastic Agent', type: 'bool' },
    { key: 'has_hx', label: 'HX Agent', type: 'bool' },
    { key: 'has_sysmon', label: 'Sysmon', type: 'bool' },
    { key: 'has_vuln_scan', label: 'Vuln Scan', type: 'bool' },
    { key: 'has_ktc', label: 'KTC', type: 'bool' },
  ]

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60" onClick={onClose}>
      <div className={`w-full max-w-lg rounded-xl border shadow-2xl ${bg} max-h-[80vh] flex flex-col`} onClick={e => e.stopPropagation()}>
        <div className={`px-5 py-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <h2 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Bulk Edit — {count} device{count !== 1 ? 's' : ''}
          </h2>
          <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
            Toggle the fields you want to change. Only enabled fields will be updated.
          </p>
        </div>
        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-3">
          {BULK_FIELDS.map(f => (
            <div key={f.key} className={`flex items-center gap-3 p-2.5 rounded-lg transition-colors ${enabled[f.key] ? (isDarkMode ? 'bg-teal-500/10' : 'bg-blue-50') : ''}`}>
              <input
                type="checkbox"
                checked={!!enabled[f.key]}
                onChange={() => toggleField(f.key)}
                className="rounded border-gray-500 text-teal-500 focus:ring-teal-500 cursor-pointer flex-shrink-0"
              />
              <label className={`${labelCls} w-28 flex-shrink-0`}>{f.label}</label>
              <div className="flex-1">
                {f.type === 'select' ? (
                  <select
                    disabled={!enabled[f.key]}
                    value={fields[f.key] || ''}
                    onChange={e => setField(f.key, e.target.value)}
                    className={`${selectCls} ${!enabled[f.key] ? 'opacity-40' : ''}`}
                  >
                    <option value="">— Select —</option>
                    {f.options.map(o => <option key={o} value={o}>{typeof o === 'string' ? o.charAt(0).toUpperCase() + o.slice(1) : o}</option>)}
                  </select>
                ) : f.type === 'bool' ? (
                  <div className="flex items-center gap-3">
                    <label className={`flex items-center gap-1.5 text-xs cursor-pointer ${!enabled[f.key] ? 'opacity-40' : ''} ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <input
                        type="radio"
                        name={f.key}
                        disabled={!enabled[f.key]}
                        checked={fields[f.key] === true}
                        onChange={() => setField(f.key, true)}
                        className="text-teal-500 focus:ring-teal-500"
                      /> Yes
                    </label>
                    <label className={`flex items-center gap-1.5 text-xs cursor-pointer ${!enabled[f.key] ? 'opacity-40' : ''} ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <input
                        type="radio"
                        name={f.key}
                        disabled={!enabled[f.key]}
                        checked={fields[f.key] === false}
                        onChange={() => setField(f.key, false)}
                        className="text-teal-500 focus:ring-teal-500"
                      /> No
                    </label>
                  </div>
                ) : f.type === 'number' ? (
                  <input
                    type="number"
                    disabled={!enabled[f.key]}
                    value={fields[f.key] ?? ''}
                    onChange={e => setField(f.key, e.target.value)}
                    placeholder={f.placeholder || ''}
                    min={1} max={4094}
                    className={`${inputCls} ${!enabled[f.key] ? 'opacity-40' : ''}`}
                  />
                ) : (
                  <input
                    type="text"
                    disabled={!enabled[f.key]}
                    value={fields[f.key] ?? ''}
                    onChange={e => setField(f.key, e.target.value)}
                    placeholder={f.placeholder || ''}
                    className={`${inputCls} ${!enabled[f.key] ? 'opacity-40' : ''}`}
                  />
                )}
              </div>
            </div>
          ))}
        </div>
        <div className={`px-5 py-4 border-t flex items-center gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          {(validationErr || error) && (
            <span className="text-xs text-red-400 flex-1">{validationErr || error}</span>
          )}
          <div className="flex-1" />
          <button onClick={onClose} className={`px-4 py-2 text-xs rounded-lg transition-colors ${isDarkMode ? 'text-gray-400 hover:bg-[#1a1a1a]' : 'text-gray-600 hover:bg-gray-100'}`}>Cancel</button>
          <button
            onClick={handleApply}
            disabled={loading}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-teal-500 hover:bg-teal-600 text-white transition-colors disabled:opacity-50"
          >
            {loading ? 'Updating...' : `Apply to ${count} Device${count !== 1 ? 's' : ''}`}
          </button>
        </div>
      </div>
    </div>
  )
}

/* ───────────── Delete Confirmation Modal ───────────── */
function DeleteConfirmModal({ isDarkMode, count, selectedDevices, loading, error, onConfirm, onClose }) {
  const bg = isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const maxShow = 10
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60" onClick={onClose}>
      <div className={`w-full max-w-md rounded-xl border shadow-2xl ${bg}`} onClick={e => e.stopPropagation()}>
        <div className={`px-5 py-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <h2 className={`text-base font-semibold text-red-400 flex items-center gap-2`}>
            <FiTrash2 size={16} /> Delete {count} Device{count !== 1 ? 's' : ''}
          </h2>
        </div>
        <div className="px-5 py-4 space-y-3">
          <p className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            This will permanently delete the following IPAM entries. This action cannot be undone.
          </p>
          <div className={`max-h-48 overflow-y-auto rounded-lg border p-3 space-y-1 ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
            {selectedDevices.slice(0, maxShow).map(d => (
              <div key={d.id} className={`flex items-center gap-2 text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                <span className="font-mono">{d.network}</span>
                {d.system_name && <span className={isDarkMode ? 'text-gray-500' : 'text-gray-400'}>— {d.system_name}</span>}
              </div>
            ))}
            {count > Math.min(selectedDevices.length, maxShow) && (
              <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>...and {count - Math.min(selectedDevices.length, maxShow)} more</div>
            )}
          </div>
          {error && <p className="text-xs text-red-400">{error}</p>}
        </div>
        <div className={`px-5 py-4 border-t flex items-center justify-end gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <button onClick={onClose} className={`px-4 py-2 text-xs rounded-lg transition-colors ${isDarkMode ? 'text-gray-400 hover:bg-[#1a1a1a]' : 'text-gray-600 hover:bg-gray-100'}`}>Cancel</button>
          <button
            onClick={onConfirm}
            disabled={loading}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-red-500 hover:bg-red-600 text-white transition-colors disabled:opacity-50"
          >
            {loading ? 'Deleting...' : `Delete ${count} Device${count !== 1 ? 's' : ''}`}
          </button>
        </div>
      </div>
    </div>
  )
}
