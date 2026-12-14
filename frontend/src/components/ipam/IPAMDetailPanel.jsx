import React, { useState, useEffect, useMemo } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FiX, FiSave, FiTrash2, FiChevronDown, FiChevronRight, FiGlobe, FiLock, FiPlus, FiMessageSquare, FiRadio, FiAlertCircle, FiCopy, FiZap, FiShield } from 'react-icons/fi'
import { createIPAMEntry, updateIPAMEntry, deleteIPAMEntry, getAnalysts, getDeviceInterfaces, createDeviceInterface, updateDeviceInterface, deleteDeviceInterface, cloneIPAMEntry, getIPAMMacVendor, getIPAMScanResultsQueue, approveIPAMScanResult, rejectIPAMScanResult } from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import toast from 'react-hot-toast'
import IPAMScanObservation from './IPAMScanObservation'
import { NETWORK_DEVICE_TYPES, DEVICE_TYPES, OS_TYPES, NETWORK_OS_TYPES, CRITICALITY_OPTIONS, SECURITY_ZONE_OPTIONS, MAC_REGEX } from './ipamShared'

export default function IPAMDetailPanel({ entry, mode, onClose, onSaved, onDeleted, networkLocations, existingEntries, onSubnetExpand, confirm }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  
  const isCreate = mode === 'create'
  const isNetwork = useMemo(() => {
    return entry?.network?.includes('/') || false
  }, [entry?.network])

  // Form state
  const [form, setForm] = useState({
    network: '',
    network_location: '',
    system_name: '',
    owner_analyst_id: '',
    vlan: '',
    interface: '',
    mac_address: '',
    device_type: '',
    os: '',
    description: '',
    has_elastic: false,
    has_hx: false,
    has_sysmon: false,
    has_vuln_scan: false,
    has_ktc: false,
    criticality: 'medium',
    security_zone: 'internal',
    gateway: '',
    dhcp_enabled: false,
    dhcp_range_start: '',
    dhcp_range_end: '',
    dns_primary: '',
    dns_secondary: '',
    os_hash: '',
    baseline_os_hash: '',
  })

  const [errors, setErrors] = useState({})
  const [comments, setComments] = useState([])
  const [newComment, setNewComment] = useState('')
  const [expandedSections, setExpandedSections] = useState({
    identity: true,
    network: true,
    subnet: true,
    classification: true,
    monitoring: true,
    discovery: false,
    comments: false,
    interfaces: false,
  })
  const [dirty, setDirty] = useState(false)

  // F1: MAC vendor lookup state
  const [macVendor, setMacVendor] = useState('')

  // F1: Fetch MAC vendor through backend (no browser-side third-party call)
  useEffect(() => {
    const mac = form.mac_address
    if (!mac || mac.length < 6) { setMacVendor(''); return }
    const cleaned = mac.replace(/[:\-\.]/g, '').toUpperCase()
    if (cleaned.length < 6) { setMacVendor(''); return }
    const controller = new AbortController()
    getIPAMMacVendor(mac, controller.signal)
      .then((result) => setMacVendor((result?.vendor || '').trim()))
      .catch(() => setMacVendor(''))
    return () => controller.abort()
  }, [form.mac_address])

  // Interface state
  const [showAddInterface, setShowAddInterface] = useState(false)
  const [newIface, setNewIface] = useState({ interface_name: '', sub_interface: '', ip_address: '', subnet_mask: '', vlan: '', description: '', admin_status: 'up' })
  const [editingIfaceId, setEditingIfaceId] = useState(null)
  const [editIfaceData, setEditIfaceData] = useState({})

  // Detect if current form network is CIDR
  const isFormNetwork = useMemo(() => form.network?.includes('/'), [form.network])

  // Load entry data into form
  useEffect(() => {
    if (entry && !isCreate) {
      setForm({
        network: entry.network || '',
        network_location: entry.network_location || '',
        system_name: entry.system_name || '',
        owner_analyst_id: entry.owner_analyst_id == null ? '' : String(entry.owner_analyst_id),
        vlan: entry.vlan ?? '',
        interface: entry.interface || '',
        mac_address: entry.mac_address || '',
        device_type: entry.device_type || '',
        os: entry.os || '',
        description: entry.description || '',
        has_elastic: entry.has_elastic || false,
        has_hx: entry.has_hx || false,
        has_sysmon: entry.has_sysmon || false,
        has_vuln_scan: entry.has_vuln_scan || false,
        has_ktc: entry.has_ktc || false,
        criticality: entry.criticality || 'medium',
        security_zone: entry.security_zone || 'internal',
        gateway: entry.gateway || '',
        dhcp_enabled: entry.dhcp_enabled || false,
        dhcp_range_start: entry.dhcp_range_start || '',
        dhcp_range_end: entry.dhcp_range_end || '',
        dns_primary: entry.dns_primary || '',
        dns_secondary: entry.dns_secondary || '',
        os_hash: entry.os_hash || '',
        baseline_os_hash: entry.baseline_os_hash || '',
      })
      setComments(entry.comments || [])
      setDirty(false)
      setErrors({})
    } else if (isCreate) {
      // If entry has preset values (e.g., network_location from filter)
      const suggested = entry?.suggested_fields || entry?._suggested_fields || {}
      setForm(f => ({
        ...f,
        network_location: entry?.network_location || '',
        // F3: pre-populate from discovery data
        ...Object.fromEntries(
          Object.entries(suggested).filter(([, v]) => v != null && v !== '')
        ),
      }))
    }
  }, [entry, isCreate])

  const { data: analysts = [], isLoading: analystsLoading, isError: analystsError } = useQuery({
    queryKey: ['ipam-owner-analysts'],
    queryFn: () => getAnalysts(false),
  })
  const eligibleAnalysts = analysts.filter(analyst => !analyst.registration_status || analyst.registration_status === 'approved')
  const ownerListed = eligibleAnalysts.some(analyst => String(analyst.id) === form.owner_analyst_id)

  // Fetch interfaces for Router/Switch entries
  const { data: interfaces = [], refetch: refetchInterfaces } = useQuery({
    queryKey: ['device-interfaces', entry?.id],
    queryFn: () => getDeviceInterfaces(entry.id),
    enabled: !!entry?.id && NETWORK_DEVICE_TYPES.has(entry.device_type || form.device_type),
  })

  // Active-scan discovery history for this entry
  const { data: scanHistory = [], isLoading: scanHistoryLoading, isError: scanHistoryError, error: scanHistoryErrorDetail } = useQuery({
    queryKey: ['ipam-entry-scan-history', entry?.id],
    queryFn: () => getIPAMScanResultsQueue({ ipam_entry_id: entry.id, limit: 10 }),
    enabled: !isCreate && !!entry?.id,
  })

  const approveScanResultMutation = useMutation({
    mutationFn: approveIPAMScanResult,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-entry-scan-history', entry?.id] })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-flat'] })
      toast.success('Result approved')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to approve result'),
  })

  const rejectScanResultMutation = useMutation({
    mutationFn: rejectIPAMScanResult,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-entry-scan-history', entry?.id] })
      toast.success('Result rejected')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to reject result'),
  })

  // Mutations
  const createMutation = useMutation({
    mutationFn: createIPAMEntry,
    onSuccess: (data) => {
      toast.success('Entry created')
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      onSaved?.(data)
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to create entry')
  })

  const updateMutation = useMutation({
    mutationFn: updateIPAMEntry,
    onSuccess: () => {
      toast.success('Entry updated')
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      setDirty(false)
      onSaved?.()
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to update entry')
  })

  const deleteMutation = useMutation({
    mutationFn: deleteIPAMEntry,
    onSuccess: () => {
      toast.success('Entry deleted')
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      onDeleted?.()
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to delete entry')
  })

  // E2: Clone entry mutation
  const cloneMutation = useMutation({
    mutationFn: () => cloneIPAMEntry(entry.id),
    onSuccess: (newEntry) => {
      toast.success('Entry cloned — editing clone now')
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      onSaved?.(newEntry)
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to clone entry')
  })

  // F2: Subnet auto-defaults — compute gateway from CIDR
  const handleAutoFillDefaults = () => {
    const network = form.network
    if (!network || !network.includes('/')) {
      toast.error('Enter a CIDR network (e.g. 10.0.0.0/24) first')
      return
    }
    try {
      const [base, maskStr] = network.split('/')
      const mask = parseInt(maskStr, 10)
      const parts = base.split('.').map(Number)
      if (parts.length !== 4 || parts.some(isNaN) || isNaN(mask) || mask < 0 || mask > 32) throw new Error()
      // First usable IP = base + 1 (for /30 and below), or base+0 for /31, /32
      const gatewayParts = [...parts]
      if (mask < 31) gatewayParts[3] = gatewayParts[3] + 1
      const gateway = gatewayParts.join('.')
      // DHCP range: .10 to .250 in last octet
      const dhcpStart = [...parts]; dhcpStart[3] = Math.min(parts[3] + 10, 254)
      const dhcpEnd = [...parts]; dhcpEnd[3] = Math.min(Math.pow(2, 32 - mask) - 3 + parts[3], 254)
      setForm(f => ({
        ...f,
        gateway,
        dhcp_range_start: dhcpStart.join('.'),
        dhcp_range_end: dhcpEnd.join('.'),
      }))
      setDirty(true)
      toast.success('Network defaults auto-filled')
    } catch {
      toast.error('Could not parse CIDR network')
    }
  }

  // Interface mutations
  const createIfaceMutation = useMutation({
    mutationFn: createDeviceInterface,
    onSuccess: () => { refetchInterfaces(); queryClient.invalidateQueries({ queryKey: ['ipam', 'dashboard-summary'] }); queryClient.invalidateQueries({ queryKey: ['ipam-all-interfaces'] }); setShowAddInterface(false); setNewIface({ interface_name: '', sub_interface: '', ip_address: '', subnet_mask: '', vlan: '', description: '', admin_status: 'up' }); toast.success('Interface added') },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to add interface')
  })

  const updateIfaceMutation = useMutation({
    mutationFn: updateDeviceInterface,
    onSuccess: () => { refetchInterfaces(); queryClient.invalidateQueries({ queryKey: ['ipam', 'dashboard-summary'] }); queryClient.invalidateQueries({ queryKey: ['ipam-all-interfaces'] }); setEditingIfaceId(null); toast.success('Interface updated') },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to update interface')
  })

  const deleteIfaceMutation = useMutation({
    mutationFn: deleteDeviceInterface,
    onSuccess: () => { refetchInterfaces(); queryClient.invalidateQueries({ queryKey: ['ipam', 'dashboard-summary'] }); queryClient.invalidateQueries({ queryKey: ['ipam-all-interfaces'] }); toast.success('Interface deleted') },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to delete interface')
  })

  const updateField = (field, value) => {
    setForm(prev => {
      const next = { ...prev, [field]: value }
      // Auto-enforce: network devices can't have elastic/hx/sysmon
      if (field === 'device_type' && NETWORK_DEVICE_TYPES.has(value)) {
        next.has_elastic = false
        next.has_hx = false
        next.has_sysmon = false
      }
      return next
    })
    setDirty(true)
    // Clear field error on change
    if (errors[field]) {
      setErrors(prev => { const n = { ...prev }; delete n[field]; return n })
    }
  }

  // Validation
  const validate = () => {
    const errs = {}
    if (!form.network.trim()) errs.network = 'Network/IP is required'
    else {
      try {
        const v = form.network.trim()
        // Basic IP/CIDR format check
        if (v.includes('/')) {
          const [ip, prefix] = v.split('/')
          if (!ip || isNaN(Number(prefix))) errs.network = 'Invalid CIDR notation'
        }
      } catch { errs.network = 'Invalid network format' }
    }
    if (!form.network_location.trim()) errs.network_location = 'Location is required'
    if (form.vlan !== '' && form.vlan !== null) {
      const v = Number(form.vlan)
      if (isNaN(v) || v < 1 || v > 4094) errs.vlan = 'VLAN must be 1-4094'
    }
    if (form.mac_address && !MAC_REGEX.test(form.mac_address)) {
      errs.mac_address = 'Format: AA:BB:CC:DD:EE:FF'
    }
    if (form.description && form.description.length > 1000) {
      errs.description = 'Max 1000 characters'
    }
    // Duplicate check on create
    if (isCreate && form.network.trim() && form.network_location.trim() && existingEntries) {
      const dup = existingEntries.find(e =>
        e.network?.toLowerCase() === form.network.trim().toLowerCase() &&
        e.network_location?.toLowerCase() === form.network_location.trim().toLowerCase()
      )
      if (dup) errs.network = 'Entry already exists at this location'
    }
    setErrors(errs)
    return Object.keys(errs).length === 0
  }

  const handleSave = async () => {
    if (!validate()) return

    const data = {
      ...form,
      vlan: form.vlan === '' ? null : Number(form.vlan),
      mac_address: form.mac_address || null,
      system_name: form.system_name || null,
      interface: form.interface || null,
      device_type: form.device_type || null,
      os: form.os || null,
      description: form.description || null,
      os_hash: form.os_hash ? form.os_hash.trim() : null,
      baseline_os_hash: form.baseline_os_hash ? form.baseline_os_hash.trim() : null,
    }
    delete data.owner_analyst_id
    if (!(isCreate && isFormNetwork) &&
        (isCreate ? form.owner_analyst_id !== '' : form.owner_analyst_id !== (entry.owner_analyst_id == null ? '' : String(entry.owner_analyst_id)))) {
      data.owner_analyst_id = form.owner_analyst_id === '' ? null : Number(form.owner_analyst_id)
    }

    // Network entries: clear device-specific fields
    if (isFormNetwork) {
      data.device_type = null
      data.os = null
      data.mac_address = null
      data.has_elastic = false
      data.has_hx = false
      data.has_sysmon = false
      data.has_vuln_scan = false
      data.has_ktc = false
      data.os_hash = null
      data.baseline_os_hash = null
    } else {
      // Host entries: clear subnet-only fields
      data.gateway = null
      data.dhcp_enabled = false
      data.dhcp_range_start = null
      data.dhcp_range_end = null
      data.dns_primary = null
      data.dns_secondary = null
    }

    if (isCreate) {
      // Check if CIDR → trigger subnet expansion flow
      if (data.network.includes('/')) {
        onSubnetExpand?.(data)
        return
      }
      createMutation.mutate(data)
    } else {
      updateMutation.mutate({ id: entry.id, ...data, comments })
    }
  }

  const handleDelete = async () => {
    const ok = await confirm({
      title: 'Delete Entry',
      message: `Delete ${entry.network}? This cannot be undone.`,
      severity: 'danger',
      confirmLabel: 'Delete'
    })
    if (ok) deleteMutation.mutate(entry.id)
  }

  const handleClose = async () => {
    if (dirty) {
      const ok = await confirm({
        title: 'Unsaved Changes',
        message: 'You have unsaved changes. Discard them?',
        severity: 'warning',
        confirmLabel: 'Discard'
      })
      if (!ok) return
    }
    onClose()
  }

  const addComment = () => {
    if (!newComment.trim()) return
    const comment = {
      text: newComment.trim(),
      analyst: user?.analyst_name || 'Unknown',
      timestamp: new Date().toISOString()
    }
    setComments(prev => [...prev, comment])
    setNewComment('')
    setDirty(true)
  }

  const toggleSection = (section) => {
    setExpandedSections(prev => ({ ...prev, [section]: !prev[section] }))
  }

  const isDeviceNetwork = NETWORK_DEVICE_TYPES.has(form.device_type)
  const showInterfaces = !isCreate && !isFormNetwork && isDeviceNetwork

  // Keyboard shortcuts: Ctrl+S to save, Esc to close
  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) {
        e.preventDefault()
        if (isCreate || dirty) handleSave()
      } else if (e.key === 'Escape') {
        // Don't intercept if a confirm dialog or other modal is open
        if (document.querySelector('[role="dialog"]:not([data-ipam-detail])')) return
        handleClose()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dirty, isCreate, form, comments])

  // Styles
  const bg = isDarkMode ? 'bg-[#0d1117]' : 'bg-white'
  const border = isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'
  const inputCls = `w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#333] text-white placeholder-gray-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'} focus:outline-none focus:ring-2 focus:ring-teal-500 focus:border-transparent`
  const labelCls = `block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`
  const sectionHeaderCls = `flex items-center gap-2 cursor-pointer py-2 px-3 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-200' : 'hover:bg-gray-50 text-gray-800'}`
  const errorCls = 'text-red-400 text-xs mt-1'

  const SectionHeader = ({ section, label, icon: Icon, count }) => (
    <button onClick={() => toggleSection(section)} className={sectionHeaderCls}>
      {expandedSections[section] ? <FiChevronDown size={14} /> : <FiChevronRight size={14} />}
      {Icon && <Icon size={14} className="text-teal-500" />}
      <span className="font-medium text-sm">{label}</span>
      {count !== undefined && (
        <span className={`ml-auto text-xs px-1.5 py-0.5 rounded-full ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>{count}</span>
      )}
    </button>
  )

  const FieldError = ({ field }) => errors[field] ? <p className={errorCls}><FiAlertCircle className="inline mr-1" size={11} />{errors[field]}</p> : null

  return (
    <div className={`h-full flex flex-col ${bg} border-l ${border} overflow-hidden`}>
      {/* Header */}
      <div className={`flex items-center justify-between px-4 py-3 border-b ${border} shrink-0`}>
        <div className="flex items-center gap-2 min-w-0">
          {isFormNetwork && (
            <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium ${isDarkMode ? 'bg-blue-500/20 text-blue-400' : 'bg-blue-100 text-blue-700'}`}>
              <FiGlobe size={11} /> Network
            </span>
          )}
          <h3 className={`font-semibold text-sm truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            {isCreate ? 'New Entry' : `Edit Entry: ${entry?.network || ''}`}
          </h3>
        </div>
        <button onClick={handleClose} className={`p-1.5 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}>
          <FiX size={18} />
        </button>
        {/* E2: Clone entry button */}
        {!isCreate && entry?.id && (
          <button
            onClick={() => cloneMutation.mutate()}
            disabled={cloneMutation.isPending}
            title="Clone this entry"
            className={`p-1.5 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-teal-900/30 text-teal-400 hover:text-teal-300' : 'hover:bg-teal-50 text-teal-600'}`}
          >
            <FiCopy size={16} />
          </button>
        )}
      </div>

      {/* Meta info for edit mode */}
      {!isCreate && entry && (
        <div className={`px-4 py-2 border-b ${border} flex flex-wrap gap-x-4 gap-y-1 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          {entry.created_at && <span>Created: {new Date(entry.created_at).toLocaleDateString()}</span>}
          {entry.updated_at && <span>Updated: {new Date(entry.updated_at).toLocaleDateString()}</span>}
          {entry.entry_origin && <span>Record origin: {entry.entry_origin.replace(/_/g, ' ')}</span>}
          {entry.origin_metadata?.data_source_name && <span>Discovery source: {entry.origin_metadata.data_source_name}</span>}
          {entry.freshness_status && <span title="Based on recorded trustworthy observations, not inventory edits or device availability.">
            Observation freshness: {entry.freshness_status}{entry.freshness_status === 'stale' ? ' (90 days)' : ''}
          </span>}
          {entry.first_observed_at && <span>First observed: {new Date(entry.first_observed_at).toLocaleString()}</span>}
          {entry.last_observed_at && <span>Last observed: {new Date(entry.last_observed_at).toLocaleString()}</span>}
        </div>
      )}
      {!isCreate && entry?.origin_metadata?.suggestion_provenance?.fields && (
        <details className={`px-4 py-2 border-b text-xs ${border} ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          <summary className="cursor-pointer">Original discovery suggestions</summary>
          <p>These are the proposals at creation, not necessarily the accepted or current values.</p>
          <ul className="mt-1 space-y-1">
            {Object.entries(entry.origin_metadata.suggestion_provenance.fields).filter(([, detail]) => detail && typeof detail === 'object' && !Array.isArray(detail)).map(([field, detail]) => (
              <li key={field}>
                {field.replace(/_/g, ' ')}: {typeof detail.value === 'object' ? JSON.stringify(detail.value) : String(detail.value)}
                {' · '}{detail.kind === 'location_mapping' ? 'Administrator mapping' : (Array.isArray(detail.agents) ? detail.agents.join(', ') : '') || 'Source not recorded'}
                {' · '}Observed: {detail.observed_at || 'not recorded'} · Confidence: {detail.confidence ?? 'not recorded'}
                {Object.hasOwn(entry.origin_metadata.accepted_values_at_creation || {}, field) &&
                  ` · At creation: ${entry.origin_metadata.accepted_values_at_creation[field] ?? '(empty)'}`}
              </li>
            ))}
          </ul>
        </details>
      )}

      {/* Scrollable form body */}
      <div className="flex-1 overflow-y-auto px-4 py-3 space-y-1">

        {/* === Identity Section === */}
        <SectionHeader section="identity" label="Identity" />
        {expandedSections.identity && (
          <div className="pl-3 pr-1 pb-3 space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className={labelCls}>Network / IP *</label>
                <input
                  type="text"
                  value={form.network}
                  onChange={(e) => updateField('network', e.target.value)}
                  placeholder="192.168.1.5 or 10.0.0.0/24"
                  disabled={!isCreate}
                  className={`${inputCls} ${!isCreate ? 'opacity-60 cursor-not-allowed' : ''} ${errors.network ? 'border-red-500 focus:ring-red-500' : ''}`}
                />
                <FieldError field="network" />
              </div>
              <div>
                <label className={labelCls}>System Name</label>
                <input
                  type="text"
                  value={form.system_name}
                  onChange={(e) => updateField('system_name', e.target.value)}
                  placeholder="WORKSTATION-01"
                  className={inputCls}
                />
              </div>
            </div>
            <div>
              <label className={labelCls} htmlFor="ipam-owner">Asset owner</label>
              <select id="ipam-owner" value={form.owner_analyst_id}
                onChange={(e) => updateField('owner_analyst_id', e.target.value)}
                disabled={analystsLoading || analystsError || (isCreate && isFormNetwork)}
                className={inputCls}>
                <option value="">Unassigned</option>
                {form.owner_analyst_id && !ownerListed &&
                  <option value={form.owner_analyst_id}>Current owner: {entry?.owner_analyst_email || `analyst #${form.owner_analyst_id}`}</option>}
                {eligibleAnalysts.map(analyst => (
                  <option key={analyst.id} value={String(analyst.id)}>
                    {[analyst.first_name, analyst.last_name].filter(Boolean).join(' ') || analyst.email || `Analyst #${analyst.id}`}
                    {analyst.email ? ` (${analyst.email})` : ''}{!analyst.is_active ? ' — inactive' : ''}
                  </option>
                ))}
              </select>
              {analystsError && <p role="alert" className="text-sm text-red-500">Could not load analysts; existing ownership will be preserved.</p>}
              {isCreate && isFormNetwork && <p className="text-xs text-gray-500">Assign ownership after creating a subnet.</p>}
            </div>
            {!isFormNetwork && (
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className={labelCls}>Device Type</label>
                  <select value={form.device_type} onChange={(e) => updateField('device_type', e.target.value)} className={inputCls}>
                    <option value="">Select type...</option>
                    {DEVICE_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
                  </select>
                </div>
                <div>
                  <label className={labelCls}>Operating System</label>
                  <select value={form.os} onChange={(e) => updateField('os', e.target.value)} className={inputCls}>
                    <option value="">Select OS...</option>
                    {(isDeviceNetwork ? NETWORK_OS_TYPES : OS_TYPES).map(o => <option key={o} value={o}>{o}</option>)}
                  </select>
                </div>
                <div>
                  <label className={labelCls}>MAC Address</label>
                  <input
                    type="text"
                    value={form.mac_address}
                    onChange={(e) => updateField('mac_address', e.target.value)}
                    placeholder="AA:BB:CC:DD:EE:FF or AA-BB-CC-DD-EE-FF"
                    className={`${inputCls} ${errors.mac_address ? 'border-red-500 focus:ring-red-500' : ''}`}
                  />
                  {/* F1: MAC vendor display */}
                  {macVendor && (
                    <p className={`text-xs mt-1 ${isDarkMode ? 'text-teal-400' : 'text-teal-700'}`}>Vendor: {macVendor}</p>
                  )}
                  <FieldError field="mac_address" />
                </div>
              </div>
            )}
            {!isFormNetwork && isDeviceNetwork && (
              <div className="space-y-3">
                <div>
                  <label className={labelCls}>
                    OS / Firmware Hash <span className={isDarkMode ? 'text-gray-500' : 'text-gray-400'}>(optional)</span>
                    {form.os_hash && form.baseline_os_hash && form.os_hash.trim().toLowerCase() !== form.baseline_os_hash.trim().toLowerCase() && (
                      <span className="ml-2 px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-500/20 text-amber-400" title="Current hash differs from approved baseline">DRIFT</span>
                    )}
                    {form.os_hash && form.baseline_os_hash && form.os_hash.trim().toLowerCase() === form.baseline_os_hash.trim().toLowerCase() && (
                      <span className="ml-2 px-1.5 py-0.5 rounded text-[10px] font-medium bg-green-500/20 text-green-400" title="Matches approved baseline">OK</span>
                    )}
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={form.os_hash}
                      onChange={(e) => updateField('os_hash', e.target.value)}
                      placeholder="MD5 / SHA1 / SHA256 / SHA512 hex digest"
                      spellCheck={false}
                      autoCapitalize="none"
                      autoCorrect="off"
                      className={`${inputCls} font-mono text-xs`}
                    />
                    {form.os_hash && (
                      <button
                        type="button"
                        onClick={() => { navigator.clipboard?.writeText(form.os_hash); toast.success('Hash copied') }}
                        className={`px-2 py-2 text-xs rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400 hover:bg-[#2a2a2a]' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'}`}
                        title="Copy hash to clipboard"
                      >
                        Copy
                      </button>
                    )}
                  </div>
                </div>
                <div>
                  <label className={labelCls}>
                    Baseline Hash <span className={isDarkMode ? 'text-gray-500' : 'text-gray-400'}>(approved firmware)</span>
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={form.baseline_os_hash}
                      onChange={(e) => updateField('baseline_os_hash', e.target.value)}
                      placeholder="Set this when you've approved the current firmware"
                      spellCheck={false}
                      autoCapitalize="none"
                      autoCorrect="off"
                      className={`${inputCls} font-mono text-xs`}
                    />
                    {form.os_hash && form.os_hash !== form.baseline_os_hash && (
                      <button
                        type="button"
                        onClick={() => updateField('baseline_os_hash', form.os_hash)}
                        className="px-2 py-2 text-xs rounded-lg bg-teal-500/20 text-teal-400 hover:bg-teal-500/30"
                        title="Promote the current hash to baseline"
                      >
                        Approve
                      </button>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* === Network Section === */}
        <SectionHeader section="network" label="Network" />
        {expandedSections.network && (
          <div className="pl-3 pr-1 pb-3 space-y-3">
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className={labelCls}>
                  Location *
                  {!isCreate && <FiLock size={10} className="inline ml-1 opacity-50" />}
                </label>
                <input
                  type="text"
                  value={form.network_location}
                  onChange={(e) => updateField('network_location', e.target.value)}
                  placeholder="Location / Owner"
                  disabled={!isCreate}
                  list="detail-locations-list"
                  className={`${inputCls} ${!isCreate ? 'opacity-60 cursor-not-allowed' : ''} ${errors.network_location ? 'border-red-500 focus:ring-red-500' : ''}`}
                />
                <datalist id="detail-locations-list">
                  {(networkLocations || []).map(loc => <option key={loc} value={loc} />)}
                </datalist>
                <FieldError field="network_location" />
              </div>
              <div>
                <label className={labelCls}>VLAN</label>
                <input
                  type="number"
                  value={form.vlan}
                  onChange={(e) => updateField('vlan', e.target.value)}
                  placeholder="100"
                  min={1}
                  max={4094}
                  className={`${inputCls} ${errors.vlan ? 'border-red-500 focus:ring-red-500' : ''}`}
                />
                <FieldError field="vlan" />
              </div>
              <div>
                <label className={labelCls}>Security Zone</label>
                <select value={form.security_zone} onChange={(e) => updateField('security_zone', e.target.value)} className={inputCls}>
                  {SECURITY_ZONE_OPTIONS.map(z => <option key={z} value={z}>{z.charAt(0).toUpperCase() + z.slice(1)}</option>)}
                </select>
              </div>
            </div>
            {!isFormNetwork && (
              <div>
                <label className={labelCls}>Interface</label>
                <input
                  type="text"
                  value={form.interface}
                  onChange={(e) => updateField('interface', e.target.value)}
                  placeholder="GigabitEthernet0/0"
                  className={inputCls}
                />
              </div>
            )}

          </div>
        )}

        {/* === Subnet Properties Section (only for CIDR entries) === */}
        {isFormNetwork && (
          <>
            <SectionHeader section="subnet" label="Subnet Properties" />
            {expandedSections.subnet && (
              <div className="pl-3 pr-1 pb-3 space-y-3">
                {/* F2: Auto-fill defaults button */}
                <button
                  type="button"
                  onClick={handleAutoFillDefaults}
                  className={`flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium transition-colors ${isDarkMode ? 'bg-teal-900/30 border border-teal-800/40 text-teal-400 hover:bg-teal-900/50' : 'bg-teal-50 border border-teal-200 text-teal-700 hover:bg-teal-100'}`}
                  title="Auto-fill gateway, DHCP range from CIDR"
                >
                  <FiZap size={12} /> Auto-fill Network Defaults
                </button>
                <div>
                  <label className={labelCls}>Gateway</label>
                  <input
                    type="text"
                    value={form.gateway}
                    onChange={(e) => updateField('gateway', e.target.value)}
                    placeholder="e.g. 10.0.0.1"
                    className={inputCls}
                  />
                </div>
                <div className="flex items-center gap-3">
                  <label className={labelCls + ' mb-0'}>DHCP Enabled</label>
                  <button
                    type="button"
                    onClick={() => updateField('dhcp_enabled', !form.dhcp_enabled)}
                    className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors ${form.dhcp_enabled ? 'bg-blue-500' : isDarkMode ? 'bg-zinc-600' : 'bg-gray-300'}`}
                  >
                    <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${form.dhcp_enabled ? 'translate-x-4.5' : 'translate-x-0.5'}`} />
                  </button>
                </div>
                {form.dhcp_enabled && (
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className={labelCls}>DHCP Range Start</label>
                      <input
                        type="text"
                        value={form.dhcp_range_start}
                        onChange={(e) => updateField('dhcp_range_start', e.target.value)}
                        placeholder="e.g. 10.0.0.100"
                        className={inputCls}
                      />
                    </div>
                    <div>
                      <label className={labelCls}>DHCP Range End</label>
                      <input
                        type="text"
                        value={form.dhcp_range_end}
                        onChange={(e) => updateField('dhcp_range_end', e.target.value)}
                        placeholder="e.g. 10.0.0.200"
                        className={inputCls}
                      />
                    </div>
                  </div>
                )}
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className={labelCls}>DNS Primary</label>
                    <input
                      type="text"
                      value={form.dns_primary}
                      onChange={(e) => updateField('dns_primary', e.target.value)}
                      placeholder="e.g. 8.8.8.8"
                      className={inputCls}
                    />
                  </div>
                  <div>
                    <label className={labelCls}>DNS Secondary</label>
                    <input
                      type="text"
                      value={form.dns_secondary}
                      onChange={(e) => updateField('dns_secondary', e.target.value)}
                      placeholder="e.g. 8.8.4.4"
                      className={inputCls}
                    />
                  </div>
                </div>
              </div>
            )}
          </>
        )}

        {/* === Classification Section === */}
        <SectionHeader section="classification" label="Classification" />
        {expandedSections.classification && (
          <div className="pl-3 pr-1 pb-3 space-y-3">
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className={labelCls}>Criticality</label>
                <select value={form.criticality} onChange={(e) => updateField('criticality', e.target.value)} className={inputCls}>
                  {CRITICALITY_OPTIONS.map(c => <option key={c} value={c}>{c.charAt(0).toUpperCase() + c.slice(1)}</option>)}
                </select>
              </div>
              <div className="col-span-2">
                <label className={labelCls}>Description</label>
                <textarea
                  value={form.description}
                  onChange={(e) => updateField('description', e.target.value)}
                  placeholder="Description..."
                  rows={2}
                  className={`${inputCls} resize-none ${errors.description ? 'border-red-500 focus:ring-red-500' : ''}`}
                />
                <FieldError field="description" />
              </div>
            </div>
          </div>
        )}

        {/* === Monitoring Coverage Section === */}
        {!isFormNetwork && (
          <>
            <SectionHeader section="monitoring" label="Monitoring Coverage" />
            {expandedSections.monitoring && (
              <div className="pl-3 pr-1 pb-3">
                <div className="grid grid-cols-3 gap-x-6 gap-y-2">
                  {[
                    { key: 'has_elastic', label: 'Elastic Agent', naForNetwork: true },
                    { key: 'has_hx', label: 'HX Agent', naForNetwork: true },
                    { key: 'has_sysmon', label: 'Sysmon', naForNetwork: true },
                    { key: 'has_vuln_scan', label: 'Vulnerability Scan', naForNetwork: false },
                    { key: 'has_ktc', label: 'KTC', naForNetwork: false },
                  ].map(toggle => {
                    const disabled = toggle.naForNetwork && isDeviceNetwork
                    return (
                      <label key={toggle.key} className={`flex items-center gap-3 py-1.5 ${disabled ? 'opacity-40' : 'cursor-pointer'}`} title={disabled ? "Network devices (Router/Switch/Firewall) don't run host-based agents" : undefined}>
                        <button
                          type="button"
                          disabled={disabled}
                          onClick={() => !disabled && updateField(toggle.key, !form[toggle.key])}
                          className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors focus:outline-none focus:ring-2 focus:ring-teal-500 ${
                            form[toggle.key] ? 'bg-teal-500' : isDarkMode ? 'bg-gray-600' : 'bg-gray-300'
                          } ${disabled ? 'cursor-not-allowed' : ''}`}
                          role="switch"
                          aria-checked={form[toggle.key]}
                        >
                          <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${form[toggle.key] ? 'translate-x-[18px]' : 'translate-x-[3px]'}`} />
                        </button>
                        <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                          {toggle.label}
                          {disabled && <span className="ml-1 text-xs opacity-60">(N/A)</span>}
                        </span>
                      </label>
                    )
                  })}
                </div>
              </div>
            )}
          </>
        )}

        {isFormNetwork && (
          <div className={`pl-3 pr-1 pb-3 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
            Monitoring toggles are not applicable for network entries.
          </div>
        )}

        {/* === Discovered by Active Scan Section === */}
        {!isCreate && (
          <>
            <SectionHeader section="discovery" label="Discovered by Active Scan" icon={FiShield} count={scanHistory.length} />
            {expandedSections.discovery && (
              <div className="pl-3 pr-1 pb-3 space-y-3">
                <div className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  {entry?.last_active_scan_at ? (
                    <span>Last scanned: {new Date(entry.last_active_scan_at).toLocaleString()}</span>
                  ) : (
                    <span>Never scanned by the active scan engine.</span>
                  )}
                </div>
                {Array.isArray(entry?.discovered_open_ports) && entry.discovered_open_ports.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {entry.discovered_open_ports.map(port => (
                      <span key={port} className={`px-2 py-0.5 rounded text-xs font-mono ${isDarkMode ? 'bg-[#1a1a1a] text-amber-400' : 'bg-amber-50 text-amber-700'}`}>
                        {port}
                      </span>
                    ))}
                  </div>
                )}

                {scanHistoryLoading ? (
                  <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Loading scan results...</p>
                ) : scanHistoryError ? (
                  <p role="alert" className="text-xs text-red-500">{scanHistoryErrorDetail?.response?.status === 403 ? 'You do not have permission to view scan results.' : 'Unable to load scan results.'}</p>
                ) : scanHistory.length === 0 ? (
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No scan results recorded for this entry yet.</p>
                ) : (
                  <div className="space-y-2">
                    {scanHistory.map(result => (
                      <div key={result.id} className={`rounded-lg border px-2.5 py-2 ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-gray-50'}`}>
                        <div className="flex items-center justify-between gap-2">
                          <span className={`text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                            Job #{result.job_id} · {result.method} · confidence {Math.round((result.confidence || 0) * 100)}%
                          </span>
                          <span className={`text-[10px] px-1.5 py-0.5 rounded-full uppercase ${isDarkMode ? 'bg-[#1e293b] text-gray-300' : 'bg-gray-200 text-gray-600'}`}>
                            {result.review_status}
                          </span>
                        </div>
                        <IPAMScanObservation result={result} isDarkMode={isDarkMode} />
                        {result.review_status === 'pending_review' && (
                          <div className="flex gap-2 mt-1.5">
                            <button
                              onClick={() => approveScanResultMutation.mutate(result.id)}
                              className={`px-2 py-1 rounded text-xs font-medium ${isDarkMode ? 'bg-emerald-700 hover:bg-emerald-600 text-white' : 'bg-emerald-500 hover:bg-emerald-600 text-white'}`}
                            >
                              Approve
                            </button>
                            <button
                              onClick={() => rejectScanResultMutation.mutate(result.id)}
                              className={`px-2 py-1 rounded text-xs font-medium ${isDarkMode ? 'bg-red-900/40 text-red-200' : 'bg-red-100 text-red-700'}`}
                            >
                              Reject
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        )}

        {/* === Comments / History Section === */}
        {!isCreate && (
          <>
            <SectionHeader section="comments" label="Comments & History" icon={FiMessageSquare} count={comments.length} />
            {expandedSections.comments && (
              <div className="pl-3 pr-1 pb-3 space-y-2">
                {comments.length === 0 && (
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No comments or history yet.</p>
                )}
                {[...comments]
                  .sort((a, b) => {
                    const ta = a?.timestamp ? new Date(a.timestamp).getTime() : 0
                    const tb = b?.timestamp ? new Date(b.timestamp).getTime() : 0
                    return tb - ta // newest first
                  })
                  .map((c, i) => {
                    // F5: Treat auto-generated change/creation entries as "history" timeline events
                    const text = c?.text || ''
                    const isChange = text.includes('→') || text.startsWith('Updated by') || text.startsWith('Entry created')
                    return (
                      <div key={i} className={`p-2 rounded-lg text-sm border-l-2 ${isChange ? 'border-blue-500/50' : 'border-teal-500/50'} ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                        <div className="flex items-center gap-2 mb-1">
                          <span className={`text-xs px-1.5 py-0.5 rounded font-medium ${isChange ? 'bg-blue-500/20 text-blue-400' : 'bg-teal-500/20 text-teal-400'}`}>
                            {isChange ? 'CHANGE' : 'NOTE'}
                          </span>
                          <span className="text-teal-500 text-xs font-medium">{c.analyst}</span>
                          <span className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                            {c.timestamp ? new Date(c.timestamp).toLocaleString() : ''}
                          </span>
                        </div>
                        <p className={`text-xs whitespace-pre-wrap ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{text}</p>
                      </div>
                    )
                  })}
                <div className="flex gap-2 pt-1">
                  <input
                    type="text"
                    value={newComment}
                    onChange={(e) => setNewComment(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && addComment()}
                    placeholder="Add a comment..."
                    className={`${inputCls} flex-1`}
                  />
                  <button onClick={addComment} disabled={!newComment.trim()} className="px-3 py-2 bg-teal-500 text-white text-xs rounded-lg hover:bg-teal-600 disabled:opacity-50 transition-colors">Add</button>
                </div>
              </div>
            )}
          </>
        )}

        {/* === Interfaces Section (Router/Switch only) === */}
        {showInterfaces && (
          <>
            <SectionHeader section="interfaces" label="Interfaces" icon={FiRadio} count={interfaces.length} />
            {expandedSections.interfaces && (
              <div className="pl-3 pr-1 pb-3 space-y-2">
                {interfaces.length === 0 && !showAddInterface && (
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No interfaces configured.</p>
                )}
                {interfaces.map(iface => (
                  <div key={iface.id} className={`p-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                    {editingIfaceId === iface.id ? (
                      <div className="space-y-2">
                        <div className="grid grid-cols-2 gap-2">
                          <input type="text" value={editIfaceData.interface_name || ''} onChange={(e) => setEditIfaceData(d => ({...d, interface_name: e.target.value}))} placeholder="Interface Name" className={inputCls} />
                          <input type="text" value={editIfaceData.ip_address || ''} onChange={(e) => setEditIfaceData(d => ({...d, ip_address: e.target.value}))} placeholder="IP Address" className={inputCls} />
                          <input type="text" value={editIfaceData.subnet_mask || ''} onChange={(e) => setEditIfaceData(d => ({...d, subnet_mask: e.target.value}))} placeholder="Subnet Mask" className={inputCls} />
                          <input type="number" value={editIfaceData.vlan || ''} onChange={(e) => setEditIfaceData(d => ({...d, vlan: e.target.value}))} placeholder="VLAN" className={inputCls} />
                          <input type="text" value={editIfaceData.description || ''} onChange={(e) => setEditIfaceData(d => ({...d, description: e.target.value}))} placeholder="Description" className={inputCls} />
                          <select value={editIfaceData.admin_status || 'up'} onChange={(e) => setEditIfaceData(d => ({...d, admin_status: e.target.value}))} className={inputCls}>
                            <option value="up">Up</option>
                            <option value="down">Down</option>
                            <option value="shutdown">Shutdown</option>
                          </select>
                        </div>
                        <div className="flex gap-2">
                          <button onClick={() => updateIfaceMutation.mutate({ ifaceId: iface.id, ...editIfaceData, vlan: editIfaceData.vlan ? Number(editIfaceData.vlan) : null })} className="px-2 py-1 bg-teal-500 text-white text-xs rounded hover:bg-teal-600">Save</button>
                          <button onClick={() => setEditingIfaceId(null)} className={`px-2 py-1 text-xs rounded ${isDarkMode ? 'bg-[#333] text-gray-300 hover:bg-[#444]' : 'bg-gray-200 text-gray-600 hover:bg-gray-300'}`}>Cancel</button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3 min-w-0">
                          <span className={`font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>{iface.interface_name}</span>
                          {iface.sub_interface && <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>.{iface.sub_interface}</span>}
                          {iface.ip_address && <span className="text-teal-500 text-xs">{iface.ip_address}{iface.subnet_mask ? `/${iface.subnet_mask}` : ''}</span>}
                          {iface.vlan && <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>VLAN {iface.vlan}</span>}
                          <span className={`px-1.5 py-0.5 rounded text-xs ${
                            iface.admin_status === 'up' ? 'bg-green-500/20 text-green-400' :
                            iface.admin_status === 'down' ? 'bg-red-500/20 text-red-400' :
                            'bg-yellow-500/20 text-yellow-400'
                          }`}>{iface.admin_status}</span>
                        </div>
                        <div className="flex gap-1">
                          <button onClick={() => { setEditingIfaceId(iface.id); setEditIfaceData({ interface_name: iface.interface_name, sub_interface: iface.sub_interface || '', ip_address: iface.ip_address || '', subnet_mask: iface.subnet_mask || '', vlan: iface.vlan || '', description: iface.description || '', admin_status: iface.admin_status || 'up' }) }} className={`p-1 rounded text-xs ${isDarkMode ? 'hover:bg-[#333] text-gray-400' : 'hover:bg-gray-200 text-gray-500'}`}>Edit</button>
                          <button onClick={async () => { const ok = await confirm({ title: 'Delete Interface', message: `Delete ${iface.interface_name}?`, severity: 'danger', confirmLabel: 'Delete' }); if (ok) deleteIfaceMutation.mutate(iface.id) }} className="p-1 rounded text-xs text-red-400 hover:bg-red-500/10">Del</button>
                        </div>
                      </div>
                    )}
                  </div>
                ))}

                {showAddInterface ? (
                  <div className={`p-3 rounded-lg border ${border} space-y-2`}>
                    <div className="grid grid-cols-2 gap-2">
                      <input type="text" value={newIface.interface_name} onChange={(e) => setNewIface(d => ({...d, interface_name: e.target.value}))} placeholder="Interface Name *" className={inputCls} />
                      <input type="text" value={newIface.sub_interface} onChange={(e) => setNewIface(d => ({...d, sub_interface: e.target.value}))} placeholder="Sub-Interface" className={inputCls} />
                      <input type="text" value={newIface.ip_address} onChange={(e) => setNewIface(d => ({...d, ip_address: e.target.value}))} placeholder="IP Address" className={inputCls} />
                      <input type="text" value={newIface.subnet_mask} onChange={(e) => setNewIface(d => ({...d, subnet_mask: e.target.value}))} placeholder="Subnet Mask" className={inputCls} />
                      <input type="number" value={newIface.vlan} onChange={(e) => setNewIface(d => ({...d, vlan: e.target.value}))} placeholder="VLAN" className={inputCls} />
                      <select value={newIface.admin_status} onChange={(e) => setNewIface(d => ({...d, admin_status: e.target.value}))} className={inputCls}>
                        <option value="up">Up</option>
                        <option value="down">Down</option>
                        <option value="shutdown">Shutdown</option>
                      </select>
                    </div>
                    <input type="text" value={newIface.description} onChange={(e) => setNewIface(d => ({...d, description: e.target.value}))} placeholder="Description" className={`${inputCls}`} />
                    <div className="flex gap-2">
                      <button onClick={() => { if (!newIface.interface_name.trim()) { toast.error('Interface name required'); return } createIfaceMutation.mutate({ entryId: entry.id, ...newIface, vlan: newIface.vlan ? Number(newIface.vlan) : null }) }} className="px-3 py-1.5 bg-teal-500 text-white text-xs rounded-lg hover:bg-teal-600">Add</button>
                      <button onClick={() => setShowAddInterface(false)} className={`px-3 py-1.5 text-xs rounded-lg ${isDarkMode ? 'bg-[#333] text-gray-300 hover:bg-[#444]' : 'bg-gray-200 text-gray-600 hover:bg-gray-300'}`}>Cancel</button>
                    </div>
                  </div>
                ) : (
                  <button onClick={() => setShowAddInterface(true)} className={`flex items-center gap-1 text-xs text-teal-500 hover:text-teal-400 transition-colors py-1`}>
                    <FiPlus size={12} /> Add Interface
                  </button>
                )}
              </div>
            )}
          </>
        )}
      </div>

      {/* Footer actions */}
      <div className={`px-4 py-3 border-t ${border} flex items-center gap-2 shrink-0`}>
        <button
          onClick={handleSave}
          disabled={(!isCreate && !dirty) || createMutation.isPending || updateMutation.isPending}
          title={(!isCreate && !dirty) ? 'No changes to save' : undefined}
          className="flex items-center gap-1.5 px-4 py-2 bg-teal-500 text-white text-sm rounded-lg hover:bg-teal-600 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
        >
          <FiSave size={14} />
          {isCreate ? 'Create' : (createMutation.isPending || updateMutation.isPending) ? 'Saving…' : 'Save'}
        </button>
        {!isCreate && (
          <button
            onClick={handleDelete}
            disabled={deleteMutation.isPending}
            className="flex items-center gap-1.5 px-4 py-2 bg-red-500/10 text-red-400 text-sm rounded-lg hover:bg-red-500/20 disabled:opacity-50 transition-colors"
          >
            <FiTrash2 size={14} />
            Delete
          </button>
        )}
        <button
          onClick={handleClose}
          className={`ml-auto px-4 py-2 text-sm rounded-lg transition-colors ${isDarkMode ? 'bg-[#1a1a1a] text-gray-300 hover:bg-[#2a2a2a]' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'}`}
        >
          Cancel
        </button>
      </div>
    </div>
  )
}
