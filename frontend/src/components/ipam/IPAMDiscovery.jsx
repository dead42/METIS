import React, { useState, useMemo, useCallback, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  FiSearch, FiRefreshCw, FiCheck, FiX, FiChevronDown, FiChevronUp,
  FiActivity, FiAlertTriangle, FiGlobe, FiServer, FiMonitor,
  FiClock, FiDatabase, FiTrash2, FiCheckSquare, FiCpu, FiWifi,
  FiLock, FiHardDrive, FiPrinter, FiShare2, FiShield, FiRadio,
  FiDownload, FiRotateCw, FiFilter, FiArrowUp, FiArrowDown, FiPlay
} from 'react-icons/fi'
import toast from 'react-hot-toast'
import {
  getIPAMDiscoveries, getIPAMDiscoveryStats, runIPAMDiscoveryScan,
  ingestIPAMDhcpLeases,
  acceptIPAMDiscovery, dismissIPAMDiscovery,
  bulkAcceptIPAMDiscoveries, bulkDismissIPAMDiscoveries, clearIPAMDiscoveries,
  reEnrichIPAMDiscovery, aiClassifyIPAMDiscovery, exportIPAMDiscoveriesCSV,
  searchIPInDataSources
} from '../../api/client'
import { useAuth } from '../../contexts/AuthContext'
import { useTheme } from '../../contexts/ThemeContext'
import { useConfirm } from '../../hooks/useConfirm'
import { NETWORK_DEVICE_TYPES, DEVICE_TYPES, OS_TYPES, CRITICALITY_OPTIONS, SECURITY_ZONE_OPTIONS, validateVLAN, validateMAC } from './ipamShared'
import IPAMDHCPReview from './IPAMDHCPReview'

function formatBytes(bytes) {
  if (!bytes || bytes === 0) return '0 B'
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.floor(Math.log(Math.abs(bytes)) / Math.log(1024))
  return `${(bytes / Math.pow(1024, i)).toFixed(1)} ${sizes[i]}`
}

function formatCount(n) {
  if (!n) return '0'
  if (n >= 1000000) return `${(n / 1000000).toFixed(1)}M`
  if (n >= 1000) return `${(n / 1000).toFixed(1)}K`
  return String(n)
}

const TRUNCATION_DETAILS = {
  request_limit: 'Request limit reached. Try a narrower time window or fewer indices.',
  page_limit: 'Page limit reached. Try a narrower time window or fewer indices.',
  missing_after_key: 'Pagination could not continue because the source omitted its next-page key. Check the source query and response.',
  index_limit: 'Index limit reached. Ask an administrator to narrow the source indices.',
  terms_limit: 'Aggregation terms limit reached. Try a narrower time window.',
  accepted_discovery_limit: 'Accepted discovery lookup limit reached. Ask an administrator to review discovery volume.',
}

function scanSourcesWithErrors(result) {
  return result?.source_errors ?? result?.unavailable_sources ?? []
}

function scanHasPartialResults(result) {
  return scanSourcesWithErrors(result).length > 0 || (result?.enrichment_errors || []).length > 0 ||
    (result?.agent_errors || []).length > 0 || (result?.truncations || []).length > 0
}

// L5: Render a count with full-precision tooltip
function CountCell({ value, className }) {
  const v = value || 0
  return (
    <span className={className} title={v.toLocaleString()}>{formatCount(v)}</span>
  )
}

function timeAgo(dateStr) {
  if (!dateStr) return 'N/A'
  const d = new Date(dateStr)
  const now = new Date()
  const secs = Math.floor((now - d) / 1000)
  if (secs < 60) return 'Just now'
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`
  return `${Math.floor(secs / 86400)}d ago`
}

// Role icon/color mapping
const ROLE_CONFIG = {
  server: { icon: FiServer, color: 'text-blue-400', bg: 'bg-blue-500/10', label: 'Server' },
  client: { icon: FiMonitor, color: 'text-green-400', bg: 'bg-green-500/10', label: 'Client' },
  router: { icon: FiShare2, color: 'text-purple-400', bg: 'bg-purple-500/10', label: 'Router' },
  switch: { icon: FiWifi, color: 'text-cyan-400', bg: 'bg-cyan-500/10', label: 'Switch' },
  firewall: { icon: FiShield, color: 'text-red-400', bg: 'bg-red-500/10', label: 'Firewall' },
  access_point: { icon: FiRadio, color: 'text-indigo-400', bg: 'bg-indigo-500/10', label: 'Access Point' },
  printer: { icon: FiPrinter, color: 'text-orange-400', bg: 'bg-orange-500/10', label: 'Printer' },
  peer: { icon: FiActivity, color: 'text-yellow-400', bg: 'bg-yellow-500/10', label: 'Peer' },
  unknown: { icon: FiGlobe, color: 'text-gray-400', bg: 'bg-gray-500/10', label: 'Unknown' },
}

// Accept modal for single discovery
function AcceptModal({ discovery, onAccept, onClose, isDarkMode }) {
  const suggested = discovery.suggested_fields || {}
  const enrichment = discovery.enrichment || {}
  const conn = enrichment.connection_profile || {}
  const alerts = enrichment.alerts || {}
  const dns = enrichment.dns || {}
  const osFp = enrichment.os_fingerprint || {}
  const netInf = enrichment.network_inference || {}
  const dhcp = enrichment.dhcp || {}
  const profile = conn.traffic_profile || {}
  const fieldProvenance = Object.entries(enrichment.suggestion_provenance?.fields || {})
    .filter(([field, detail]) => detail && suggested[field] !== undefined &&
      JSON.stringify(suggested[field]) === JSON.stringify(detail.value))

  const [fields, setFields] = useState({
    network: discovery.ip_address,
    network_location: discovery.location_status === 'mapped' ? discovery.network_location || '' : '',
    system_name: suggested.system_name || '',
    device_type: suggested.device_type || '',
    os: suggested.os || '',
    vlan: suggested.vlan || '',
    description: suggested.description || '',
    mac_address: enrichment.dhcp?.mac_address || enrichment.connection_profile?.mac_address || '',
    has_elastic: false,
    has_hx: false,
    has_sysmon: false,
    has_vuln_scan: false,
    has_ktc: false,
    criticality: 'medium',
    security_zone: 'internal',
  })
  const [datasourceLookup, setDatasourceLookup] = useState({ loading: false, data: null, error: null })

  const handleDatasourceLookup = async () => {
    setDatasourceLookup({ loading: true, data: null, error: null })
    try {
      const data = await searchIPInDataSources(discovery.ip_address, '30d')
      const dnsCandidates = (data.device_intel?.dns_names || [])
        .map(item => typeof item === 'string' ? item : item.name)
        .filter(name => typeof name === 'string')
        .map(name => name.trim().replace(/\.$/, ''))
        .filter(name => name && !/^\d{1,3}(\.\d{1,3}){3}$/.test(name))
      const uniqueDnsCandidates = [...new Set(dnsCandidates)]
      if (uniqueDnsCandidates.length === 1) {
        setFields(prev => prev.system_name.trim() ? prev : { ...prev, system_name: uniqueDnsCandidates[0] })
      }
      const macCandidates = (data.device_intel?.mac_addresses || [])
        .map(item => typeof item === 'string' ? { address: item, count: 1 } : item)
        .filter(item => typeof item.address === 'string')
        .map(item => ({
          address: item.address.trim().replace(/-/g, ':').toUpperCase(),
          count: Number(item.count) || 1,
        }))
        .filter(item => /^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(item.address))
      const uniqueMacCandidates = [...new Map(macCandidates.map(item => [item.address, item])).values()]
      if (uniqueMacCandidates.length === 1) {
        setFields(prev => prev.mac_address.trim() ? prev : { ...prev, mac_address: uniqueMacCandidates[0].address })
      }
      setDatasourceLookup({ loading: false, data, error: null })
    } catch (err) {
      setDatasourceLookup({
        loading: false,
        data: null,
        error: err.response?.data?.detail || 'Datasource lookup failed. Try again later.',
      })
    }
  }

  const applyDnsCandidate = (name) => {
    setFields(prev => prev.system_name.trim() ? prev : { ...prev, system_name: name })
  }

  const handleSubmit = () => {
    if (fields.vlan && !validateVLAN(fields.vlan)) {
      toast.error('VLAN must be between 1 and 4094')
      return
    }
    if (fields.mac_address && !validateMAC(fields.mac_address)) {
      toast.error('Invalid MAC address format (e.g. AA:BB:CC:DD:EE:FF)')
      return
    }
    if (fields.description && fields.description.length > 1000) {
      toast.error('Description must be under 1000 characters')
      return
    }
    // Force coverage flags off for network devices
    const data = { id: discovery.id, review_version: discovery.review_version, ...fields }
    if (NETWORK_DEVICE_TYPES.has(data.device_type)) {
      data.has_elastic = false
      data.has_hx = false
      data.has_sysmon = false
    }
    onAccept(data)
  }

  const isNetDev = NETWORK_DEVICE_TYPES.has(fields.device_type)

  const inputCls = `w-full px-3 py-2 rounded-lg border transition-colors ${
    isDarkMode
      ? 'bg-[#1e1e1e] border-[#3a3a3a] text-white focus:border-teal-500'
      : 'bg-white border-gray-300 text-gray-900 focus:border-teal-500'
  } outline-none`

  const labelCls = `block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`
  const subCls = `text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
      <div className={`w-full max-w-3xl rounded-xl shadow-2xl border ${
        isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
      }`}>
        <div className={`px-6 py-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Add to IPAM: {discovery.ip_address}
          </h3>
          <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
            Review and verify proposed values before adding them to IPAM. Discovery and enrichment are not authoritative records.
          </p>
        </div>

        <div className="px-6 py-4 max-h-[70vh] overflow-y-auto">
          <div className={`mb-4 rounded-lg border p-3 text-sm ${isDarkMode ? 'border-[#333] bg-[#151515] text-gray-300' : 'border-gray-200 bg-gray-50 text-gray-700'}`}>
            <div className="font-medium">Discovery observation</div>
            <div>Source: {discovery.data_source_name || (discovery.data_source_id != null ? `Source ${discovery.data_source_id}` : 'Not reported')}</div>
            <div>First observed: {discovery.first_seen || 'Not reported'} · Last observed: {discovery.last_seen || 'Not reported'}</div>
            <div>Location: {discovery.location_status === 'mapped' ? `${discovery.network_location} (mapped)` : discovery.location_status === 'ambiguous' ? 'Ambiguous — select a location' : 'Unverified — select a location'}</div>
            <div className={`${subCls} mt-1`}>These times describe the discovery, not the observation time of each proposed field.</div>
          </div>
          <div className={`mb-4 rounded-lg border p-3 text-sm ${isDarkMode ? 'border-[#333] bg-[#151515] text-gray-300' : 'border-gray-200 bg-gray-50 text-gray-700'}`}>
            <div className="font-medium">Suggestion provenance</div>
            <p className={subCls}>Applies to the proposed values, not any edits made during review.</p>
            {fieldProvenance.length === 0 ? <p>Field-level provenance is unavailable.</p> :
              <ul className="mt-2 space-y-1">
                {fieldProvenance.map(([field, detail]) => (
                  <li key={field}>
                    <span className="font-medium">{field.replace(/_/g, ' ')}:</span>{' '}
                    {detail.kind === 'location_mapping' ? 'Administrator mapping' : detail.kind === 'default' ? 'Default value' : (Array.isArray(detail.agents) && detail.agents.length ? detail.agents.join(', ') : 'Contributing agent not recorded')}
                    {' · '}Source: {detail.data_source_name || (detail.data_source_id != null ? `Source ${detail.data_source_id}` : 'not recorded')}
                    {' · '}Observed: {detail.observed_at || 'not recorded'}
                    {' · '}Confidence: {detail.confidence ?? 'not recorded'}
                  </li>
                ))}
              </ul>}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Left: Enrichment Summary */}
            <div className={`space-y-3 p-4 rounded-lg ${isDarkMode ? 'bg-[#151515]' : 'bg-gray-50'}`}>
              <div className={`text-xs font-semibold uppercase tracking-wide ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                Discovery enrichment (suggested)
              </div>
              {profile.role && (
                <div className="flex justify-between items-center">
                  <span className={subCls}>Role</span>
                  <span
                    className={`text-sm font-medium ${ROLE_CONFIG[profile.role]?.color || 'text-gray-400'}`}
                    title="Confidence based on port analysis, protocol distribution, and traffic patterns"
                  >
                    {ROLE_CONFIG[profile.role]?.label || profile.role} ({Math.round((profile.confidence || 0) * 100)}%)
                  </span>
                </div>
              )}
              {(osFp.os_summary?.os_version || osFp.os_summary?.os_family) && (
                <div className="flex justify-between items-center">
                  <span className={subCls}>OS Detected</span>
                  <span className={`text-sm ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
                    {osFp.os_summary?.os_version || osFp.os_summary?.os_family}
                  </span>
                </div>
              )}
              {conn.total_connections > 0 && (
                <div className="flex justify-between items-center">
                  <span className={subCls}>Connections</span>
                  <span className={`text-sm ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
                    {formatCount(conn.total_connections)} ({formatCount(conn.inbound_connections)} in / {formatCount(conn.outbound_connections)} out)
                  </span>
                </div>
              )}
              {(conn.services?.length > 0) && (
                <div>
                  <span className={subCls}>Services</span>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {conn.services.slice(0, 6).map((s, i) => (
                      <span key={i} className={`px-1.5 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#252525] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>
                        {typeof s === 'object' ? (s.service || `port-${s.port}`) : s}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              {alerts.total_alerts > 0 && (
                <div className="flex justify-between items-center">
                  <span className={subCls}>IDS Alerts</span>
                  <span className="text-sm text-red-400 font-medium">{alerts.total_alerts}</span>
                </div>
              )}
              {netInf.suggested_network && (
                <div className="flex justify-between items-center">
                  <span className={subCls}>Subnet</span>
                  <span className={`text-sm font-mono ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
                    {netInf.suggested_network}
                  </span>
                </div>
              )}
              {dns.hostnames?.length > 0 && (
                <div>
                  <span className={subCls}>DNS</span>
                  {dns.hostnames.slice(0, 3).map((h, i) => (
                    <div key={i} className={`text-xs mt-0.5 ${isDarkMode ? 'text-cyan-400' : 'text-cyan-600'}`}>{h}</div>
                  ))}
                </div>
              )}
              {(dhcp.hostname || dhcp.mac_vendor || conn.mac_vendor) && (
                <div className="flex justify-between items-center">
                  <span className={subCls}>Hardware</span>
                  <span className={`text-xs ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>
                    {dhcp.mac_vendor || conn.mac_vendor}
                  </span>
                </div>
              )}
              {Object.keys(enrichment).length === 0 && (
                <div className={`text-sm italic ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  No enrichment data available
                </div>
              )}
            </div>

            {/* Right: Form Fields */}
            <div className="space-y-3">
              <div className={`text-xs font-semibold uppercase tracking-wide ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                Proposed IPAM values
              </div>
              <div className={`rounded-lg border p-3 ${isDarkMode ? 'border-[#333] bg-[#151515]' : 'border-gray-200 bg-gray-50'}`}>
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className={`text-sm font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>Datasource lookup</div>
                    <div className={subCls}>Search the last 30 days for this IP and suggest a DNS name.</div>
                  </div>
                  <button type="button" onClick={handleDatasourceLookup} disabled={datasourceLookup.loading}
                    className="shrink-0 px-3 py-2 rounded-lg bg-teal-600 hover:bg-teal-700 text-white text-xs disabled:opacity-50">
                    <FiSearch className={`inline mr-1 ${datasourceLookup.loading ? 'animate-pulse' : ''}`} size={12} />
                    {datasourceLookup.loading ? 'Searching…' : 'Search'}
                  </button>
                </div>
                {datasourceLookup.error && <div className="mt-2 text-xs text-red-400">{datasourceLookup.error}</div>}
                {datasourceLookup.data && (() => {
                  const names = [...new Set((datasourceLookup.data.device_intel?.dns_names || [])
                    .map(item => typeof item === 'string' ? item : item.name)
                    .filter(name => typeof name === 'string')
                    .map(name => name.trim().replace(/\.$/, ''))
                    .filter(name => name && !/^\d{1,3}(\.\d{1,3}){3}$/.test(name)))]
                  const macCandidates = [...new Map((datasourceLookup.data.device_intel?.mac_addresses || [])
                    .map(item => typeof item === 'string' ? { address: item, count: 1 } : item)
                    .filter(item => typeof item.address === 'string')
                    .map(item => ({ address: item.address.trim().replace(/-/g, ':').toUpperCase(), count: Number(item.count) || 1 }))
                    .filter(item => /^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(item.address))
                    .map(item => [item.address, item]))].map(([, item]) => item)
                  return (
                    <div className={`mt-2 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                      <div>{datasourceLookup.data.total_hits || 0} matching event(s) across {datasourceLookup.data.total_sources || 0} source(s).</div>
                      {names.length > 0 ? (
                        <div className="mt-1 space-y-1">
                          <div>DNS name suggestion{names.length > 1 ? 's' : ''} (review before using):</div>
                          {names.slice(0, 5).map(name => (
                            <button key={name} type="button" onClick={() => applyDnsCandidate(name)}
                              disabled={!!fields.system_name.trim()}
                              className={`mr-1 rounded px-2 py-1 font-mono ${fields.system_name === name ? 'bg-teal-500/20 text-teal-400' : 'bg-black/10 hover:bg-teal-500/20'} disabled:cursor-not-allowed disabled:opacity-70`}>
                              {name}{fields.system_name === name ? ' · applied' : ''}
                            </button>
                          ))}
                          {fields.system_name.trim() && fields.system_name !== names[0] && (
                            <div className="mt-1">System Name already has a value; lookup will not overwrite it.</div>
                          )}
                        </div>
                      ) : <div className="mt-1">No DNS name was available to prefill.</div>}
                      {macCandidates.length > 0 ? (
                        <div className="mt-2 space-y-1">
                          <div>MAC address candidate{macCandidates.length > 1 ? 's' : ''} associated with this IP:</div>
                          {macCandidates.slice(0, 5).map(({ address, count }) => (
                            <button key={address} type="button"
                              onClick={() => setFields(prev => prev.mac_address.trim() ? prev : { ...prev, mac_address: address })}
                              disabled={!!fields.mac_address.trim()}
                              className={`mr-1 rounded px-2 py-1 font-mono ${fields.mac_address === address ? 'bg-teal-500/20 text-teal-400' : 'bg-black/10 hover:bg-teal-500/20'} disabled:cursor-not-allowed disabled:opacity-70`}>
                              {address} <span className="font-sans opacity-70">({count} event{count === 1 ? '' : 's'})</span>
                              {fields.mac_address === address ? ' · applied' : ''}
                            </button>
                          ))}
                          {fields.mac_address.trim() && !macCandidates.some(item => item.address === fields.mac_address.toUpperCase()) && (
                            <div className="mt-1">MAC Address already has a value; lookup will not overwrite it.</div>
                          )}
                        </div>
                      ) : <div className="mt-1">No MAC address was present in the matching datasource events.</div>}
                      <div className="mt-1 opacity-75">Source: connected data sources · 30-day window</div>
                    </div>
                  )
                })()}
              </div>
              <div>
                <label className={labelCls}>Network / IP <span className={subCls}>(IP or CIDR, e.g. 192.168.1.10 or 10.0.0.0/24)</span></label>
                <input className={inputCls} value={fields.network}
                  onChange={e => setFields(prev => ({ ...prev, network: e.target.value }))} />
              </div>
              <div>
                <label className={labelCls}>Network Location *</label>
                <input className={inputCls} value={fields.network_location}
                  onChange={e => setFields(prev => ({ ...prev, network_location: e.target.value }))}
                  placeholder="e.g. HQ-Building-A" />
                <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  Verify the location against the observation before accepting.
                </p>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className={labelCls}>System Name</label>
                  <input className={inputCls} value={fields.system_name}
                    onChange={e => setFields(prev => ({ ...prev, system_name: e.target.value }))} />
                </div>
                <div>
                  <label className={labelCls}>Device Type</label>
                  <select className={inputCls} value={fields.device_type}
                    onChange={e => setFields(prev => ({ ...prev, device_type: e.target.value }))}>
                    <option value="">—</option>
                    {DEVICE_TYPES.map(dt => <option key={dt} value={dt}>{dt}</option>)}
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className={labelCls}>OS</label>
                  <select className={inputCls} value={fields.os}
                    onChange={e => setFields(prev => ({ ...prev, os: e.target.value }))}>
                    <option value="">—</option>
                    {OS_TYPES.map(o => <option key={o} value={o}>{o}</option>)}
                  </select>
                </div>
                <div>
                  <label className={labelCls}>VLAN</label>
                  <input type="number" className={inputCls} value={fields.vlan}
                    onChange={e => setFields(prev => ({ ...prev, vlan: e.target.value }))}
                    min={1} max={4094} />
                </div>
              </div>
              <div>
                <label className={labelCls}>Description</label>
                <textarea className={`${inputCls} resize-none`} rows={2} value={fields.description}
                  onChange={e => setFields(prev => ({ ...prev, description: e.target.value }))} />
              </div>
              <div>
                <label className={labelCls}>MAC Address</label>
                <input className={inputCls} value={fields.mac_address}
                  onChange={e => setFields(prev => ({ ...prev, mac_address: e.target.value }))}
                  placeholder="e.g. AA:BB:CC:DD:EE:FF" />
              </div>
              <div className="flex gap-6 flex-wrap">
                <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'} ${isNetDev ? 'opacity-40' : ''}`}>
                  <input type="checkbox" checked={fields.has_elastic} disabled={isNetDev}
                    onChange={e => setFields(prev => ({ ...prev, has_elastic: e.target.checked }))} />
                  Elastic Agent
                </label>
                <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'} ${isNetDev ? 'opacity-40' : ''}`}>
                  <input type="checkbox" checked={fields.has_hx} disabled={isNetDev}
                    onChange={e => setFields(prev => ({ ...prev, has_hx: e.target.checked }))} />
                  HX Agent
                </label>
                <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'} ${isNetDev ? 'opacity-40' : ''}`}>
                  <input type="checkbox" checked={fields.has_sysmon} disabled={isNetDev}
                    onChange={e => setFields(prev => ({ ...prev, has_sysmon: e.target.checked }))} />
                  Sysmon
                </label>
                <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  <input type="checkbox" checked={fields.has_vuln_scan}
                    onChange={e => setFields(prev => ({ ...prev, has_vuln_scan: e.target.checked }))} />
                  Vuln Scan
                </label>
                <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  <input type="checkbox" checked={fields.has_ktc}
                    onChange={e => setFields(prev => ({ ...prev, has_ktc: e.target.checked }))} />
                  KTC
                </label>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className={labelCls}>Criticality</label>
                  <select className={inputCls} value={fields.criticality}
                    onChange={e => setFields(prev => ({ ...prev, criticality: e.target.value }))}>
                    {CRITICALITY_OPTIONS.map(c => <option key={c} value={c}>{c.charAt(0).toUpperCase() + c.slice(1)}</option>)}
                  </select>
                </div>
                <div>
                  <label className={labelCls}>Security Zone</label>
                  <select className={inputCls} value={fields.security_zone}
                    onChange={e => setFields(prev => ({ ...prev, security_zone: e.target.value }))}>
                    {SECURITY_ZONE_OPTIONS.map(z => <option key={z} value={z}>{z.charAt(0).toUpperCase() + z.slice(1)}</option>)}
                  </select>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className={`px-6 py-4 border-t flex justify-end gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <button onClick={onClose} className={`px-4 py-2 rounded-lg transition-colors ${
            isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white' : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
          }`}>Cancel</button>
          <button onClick={handleSubmit} disabled={!fields.network_location}
            className="px-4 py-2 rounded-lg bg-teal-500 hover:bg-teal-600 text-white transition-colors disabled:opacity-50">
            <FiCheck className="inline mr-1" /> Add to IPAM
          </button>
        </div>
      </div>
    </div>
  )
}

// Enrichment detail panel
function EnrichmentPanel({ enrichment, isDarkMode }) {
  if (!enrichment || Object.keys(enrichment).length === 0) {
    return (
      <p className={`text-sm italic ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
        No enrichment data available
      </p>
    )
  }

  const conn = enrichment.connection_profile || {}
  const alerts = enrichment.alerts || {}
  const dns = enrichment.dns || {}
  const osData = enrichment.os_fingerprint || {}
  const netInfer = enrichment.network_inference || {}
  const dhcp = enrichment.dhcp || {}
  const netDevice = enrichment.network_device || {}
  const kerberos = enrichment.kerberos || {}
  const smb = enrichment.smb || {}
  const files = enrichment.files || {}
  const profile = conn.traffic_profile || {}
  const osSummary = osData.os_summary || {}

  const sectionCls = `p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`
  const headCls = `text-xs font-semibold uppercase tracking-wide mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`
  const valCls = `text-sm ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`
  const subCls = `text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`
  const tagCls = `inline-block px-1.5 py-0.5 rounded text-xs font-medium mr-1 mb-1`

  return (
    <div className="space-y-3">
      {/* Row 1: OS, Network Inference, Device Role */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {/* OS Fingerprint */}
        <div className={sectionCls}>
          <div className={headCls}><FiCpu className="inline mr-1" /> OS Fingerprint</div>
          {osSummary.os_family && osSummary.os_family !== 'Unknown' ? (
            <div className="space-y-1">
              <div className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {osSummary.os_version || osSummary.os_family}
              </div>
              <div className={subCls}>
                Confidence: {Math.round((osSummary.confidence || 0) * 100)}%
                {osSummary.sources?.length > 0 && ` — via ${osSummary.sources.join(', ')}`}
              </div>
              {osData.user_agents?.length > 0 && (
                <div className="mt-1.5">
                  <span className={subCls}>User-Agents:</span>
                  {osData.user_agents.slice(0, 2).map((ua, i) => (
                    <div key={i} className={`text-xs mt-0.5 truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                      {ua.user_agent.slice(0, 80)}{ua.user_agent.length > 80 ? '...' : ''} <span className={subCls}>({ua.count})</span>
                    </div>
                  ))}
                </div>
              )}
              {osData.server_headers?.length > 0 && (
                <div className="mt-1.5">
                  <span className={subCls}>HTTP Server:</span>
                  {osData.server_headers.slice(0, 3).map((sh, i) => (
                    <div key={i} className={`text-xs mt-0.5 font-mono ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>
                      {sh.server.slice(0, 60)} <span className={subCls}>({sh.count})</span>
                    </div>
                  ))}
                </div>
              )}
              {osData.ssh_banners?.length > 0 && (
                <div className="mt-1.5">
                  <span className={subCls}>SSH:</span>
                  {osData.ssh_banners.slice(0, 2).map((b, i) => (
                    <div key={i} className={`text-xs mt-0.5 font-mono ${isDarkMode ? 'text-cyan-400' : 'text-cyan-600'}`}>
                      {b.slice(0, 60)}
                    </div>
                  ))}
                </div>
              )}
              {osData.hassh?.length > 0 && (
                <div className="mt-1.5">
                  <span className={subCls}>HASSH:</span>
                  {osData.hassh.slice(0, 2).map((h, i) => (
                    <div key={i} className={`text-xs mt-0.5 font-mono truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                      {h.hash.slice(0, 32)}... <span className={subCls}>({h.field})</span>
                    </div>
                  ))}
                </div>
              )}
              {osData.software_detected?.length > 0 && (
                <div className="mt-1.5">
                  <span className={subCls}>Software:</span>
                  {osData.software_detected.slice(0, 3).map((sw, i) => (
                    <div key={i} className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      {sw.name} {sw.version && `v${sw.version}`} <span className={subCls}>({sw.type})</span>
                    </div>
                  ))}
                </div>
              )}
              {osData.known_services?.length > 0 && (
                <div className="mt-1.5">
                  <span className={subCls}>Known Services:</span>
                  {osData.known_services.slice(0, 4).map((ks, i) => (
                    <div key={i} className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <span className="font-mono">{ks.port}/{ks.protocol}</span> {ks.service && `— ${ks.service}`}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <div className={`text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Not identified</div>
          )}
        </div>

        {/* Network Inference */}
        <div className={sectionCls}>
          <div className={headCls}><FiWifi className="inline mr-1" /> Network</div>
          {Object.keys(netInfer).length > 0 ? (
            <div className="space-y-1">
              {netInfer.suggested_network && (
                <div className={valCls}>
                  <span className={subCls}>Likely Subnet:</span>{' '}
                  <span className="font-mono font-medium">{netInfer.suggested_network}</span>
                </div>
              )}
              {netInfer.gateway_guess && (
                <div className={valCls}>
                  <span className={subCls}>Gateway:</span>{' '}
                  <span className="font-mono">{netInfer.gateway_guess}</span>
                </div>
              )}
              {netInfer.vlans_detected?.length > 0 && (
                <div className={valCls}>
                  <span className={subCls}>VLAN(s):</span> {netInfer.vlans_detected.join(', ')}
                </div>
              )}
              <div className={valCls}>
                <span className={subCls}>Local Peers:</span> {netInfer.local_peers_count || 0}
              </div>
              <div className={valCls}>
                <span className={subCls}>Remote Subnets:</span> {netInfer.remote_subnets_count || 0}
              </div>
              {netInfer.remote_subnets?.length > 0 && (
                <div className="mt-1">
                  <span className={subCls}>Reaches:</span>
                  <div className="flex flex-wrap mt-0.5">
                    {netInfer.remote_subnets.slice(0, 6).map((s, i) => (
                      <span key={i} className={`${tagCls} ${isDarkMode ? 'bg-purple-500/10 text-purple-400' : 'bg-purple-100 text-purple-700'}`}>
                        {s}
                      </span>
                    ))}
                    {netInfer.remote_subnets.length > 6 && (
                      <span className={subCls}>+{netInfer.remote_subnets.length - 6} more</span>
                    )}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className={`text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No network data</div>
          )}
        </div>

        {/* Device Role & Traffic */}
        <div className={sectionCls}>
          <div className={headCls}><FiActivity className="inline mr-1" /> Traffic Profile</div>
          <div className="space-y-1">
            {profile.role && (
              <div className={valCls}>
                <span className={subCls}>Role:</span>{' '}
                <span className={`font-semibold ${ROLE_CONFIG[profile.role]?.color || 'text-gray-400'}`}>
                  {ROLE_CONFIG[profile.role]?.label || profile.role}
                </span>
                <span className={subCls}> ({Math.round((profile.confidence || 0) * 100)}%)</span>
              </div>
            )}
            {profile.reason && (
              <div className={`text-xs italic ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{profile.reason}</div>
            )}
            <div className={valCls}>
              <span className={subCls}>Connections:</span> {formatCount(conn.total_connections)}
              <span className={subCls}> ({formatCount(conn.inbound_connections)} in / {formatCount(conn.outbound_connections)} out)</span>
            </div>
            <div className={valCls}>
              <span className={subCls}>Clients:</span> {conn.unique_clients || 0}
              <span className="mx-2">|</span>
              <span className={subCls}>Destinations:</span> {conn.unique_destinations || 0}
            </div>
            <div className={valCls}>
              <span className={subCls}>Traffic:</span> {formatBytes(conn.bytes_in)} in / {formatBytes(conn.bytes_out)} out
            </div>
            {conn.protocols?.length > 0 && (
              <div className={valCls}>
                <span className={subCls}>Protocols:</span> {conn.protocols.join(', ')}
              </div>
            )}
            {conn.detected_protocols?.length > 0 && (
              <div className={valCls}>
                <span className={subCls}>App Protocols:</span> {conn.detected_protocols.join(', ')}
              </div>
            )}
            {conn.subnets_reached > 0 && (
              <div className={valCls}>
                <span className={subCls}>Subnets Reached:</span> {conn.subnets_reached}
              </div>
            )}
            {/* MAC Vendor */}
            {conn.mac_vendor && (
              <div className={valCls}>
                <span className={subCls}>Hardware:</span>{' '}
                <span className={`${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>{conn.mac_vendor}</span>
              </div>
            )}
            {/* Network Device Signals (routing, ICMP, multicast) */}
            {(netDevice.routing_signals?.length > 0 || netDevice.multicast_destinations?.length > 0 ||
              netDevice.icmp_activity?.total_icmp > 0) && (
              <div className="mt-2 pt-2 border-t border-dashed" style={{ borderColor: isDarkMode ? '#2a2a2a' : '#e5e7eb' }}>
                <span className={`text-xs font-medium ${isDarkMode ? 'text-purple-400' : 'text-purple-600'}`}>
                  <FiShare2 className="inline mr-1" />Infrastructure Signals
                </span>
                {netDevice.routing_signals?.map((sig, i) => (
                  <div key={i} className={`text-xs mt-0.5 ${isDarkMode ? 'text-purple-300' : 'text-purple-700'}`}>
                    {sig}
                  </div>
                ))}
                {netDevice.multicast_destinations?.filter(m => !netDevice.routing_signals?.some(s => s.includes(m.address))).slice(0, 3).map((m, i) => (
                  <div key={i} className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    Multicast: {m.label} x{m.count}
                  </div>
                ))}
                {netDevice.icmp_activity?.total_icmp > 0 && (
                  <div className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    ICMP: {netDevice.icmp_activity.total_icmp} packets
                    {Object.entries(netDevice.icmp_activity.types || {}).slice(0, 3).map(([t, c]) => ` | type ${t}: ${c}`).join('')}
                  </div>
                )}
                {netDevice.device_class_hint && (
                  <div className={`text-xs mt-1 font-medium ${isDarkMode ? 'text-purple-400' : 'text-purple-600'}`}>
                    Detected: {netDevice.device_class_hint} ({Math.round((netDevice.device_class_confidence || 0) * 100)}% confidence)
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Row 2: Services/Ports, Alerts, DNS/TLS */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {/* Services & Ports */}
        {conn.services?.length > 0 && (
          <div className={sectionCls}>
            <div className={headCls}><FiHardDrive className="inline mr-1" /> Services & Ports</div>
            <div className="space-y-0.5">
              {conn.listening_ports?.length > 0 && (
                <div className="mb-1.5">
                  <span className={`text-xs font-medium ${isDarkMode ? 'text-blue-400' : 'text-blue-600'}`}>Listening (Server)</span>
                  {conn.listening_ports.slice(0, 8).map((p, i) => (
                    <div key={i} className={`flex items-center justify-between text-xs mt-0.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <span className="font-mono">{p.port}</span>
                      <span className={isDarkMode ? 'text-gray-400' : 'text-gray-500'}>{p.service || `port-${p.port}`}</span>
                      <span className={subCls}>{formatCount(p.count)}</span>
                    </div>
                  ))}
                </div>
              )}
              {conn.connecting_to_ports?.length > 0 && (
                <div>
                  <span className={`text-xs font-medium ${isDarkMode ? 'text-green-400' : 'text-green-600'}`}>Connecting To</span>
                  {conn.connecting_to_ports.slice(0, 5).map((p, i) => (
                    <div key={i} className={`flex items-center justify-between text-xs mt-0.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <span className="font-mono">{p.port}</span>
                      <span className={isDarkMode ? 'text-gray-400' : 'text-gray-500'}>{p.service || `port-${p.port}`}</span>
                      <span className={subCls}>{formatCount(p.count)}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Alerts */}
        {Object.keys(alerts).length > 0 && (
          <div className={sectionCls}>
            <div className={headCls}><FiAlertTriangle className="inline mr-1" /> IDS Alerts</div>
            <div className="space-y-1">
              <div className={valCls}>
                <span className={subCls}>Total Alerts:</span>{' '}
                <span className={alerts.total_alerts > 0 ? 'text-red-400 font-medium' : ''}>
                  {formatCount(alerts.total_alerts)}
                </span>
              </div>
              {alerts.severities && Object.keys(alerts.severities).length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {Object.entries(alerts.severities).map(([sev, count]) => (
                    <span key={sev} className={`${tagCls} ${
                      sev === '1' ? 'bg-red-500/20 text-red-400' :
                      sev === '2' ? 'bg-orange-500/20 text-orange-400' :
                      'bg-yellow-500/20 text-yellow-400'
                    }`}>Sev {sev}: {count}</span>
                  ))}
                </div>
              )}
              {alerts.top_signatures?.length > 0 && (
                <div className="mt-1">
                  <span className={subCls}>Top Signatures:</span>
                  {alerts.top_signatures.slice(0, 4).map((s, i) => (
                    <div key={i} className={`text-xs mt-0.5 truncate ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      • {s.signature} <span className={subCls}>({s.count})</span>
                    </div>
                  ))}
                </div>
              )}
              {alerts.categories?.length > 0 && (
                <div className="flex flex-wrap mt-1 gap-1">
                  {alerts.categories.slice(0, 4).map((c, i) => (
                    <span key={i} className={`${tagCls} ${isDarkMode ? 'bg-gray-700 text-gray-300' : 'bg-gray-200 text-gray-700'}`}>
                      {c}
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {/* DNS, DHCP & TLS */}
        <div className={sectionCls}>
          <div className={headCls}><FiGlobe className="inline mr-1" /> Identity & DNS</div>
          <div className="space-y-1">
            {/* DHCP hostname / MAC / vendor */}
            {(dhcp.hostname || dhcp.mac_address || dhcp.mac_vendor) && (
              <div className="mb-2 pb-2 border-b border-dashed" style={{ borderColor: isDarkMode ? '#2a2a2a' : '#e5e7eb' }}>
                <span className={`text-xs font-medium ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>DHCP</span>
                {dhcp.hostname && (
                  <div className={`text-sm font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    {dhcp.hostname}{dhcp.domain ? `.${dhcp.domain}` : ''}
                  </div>
                )}
                {dhcp.mac_address && (
                  <div className={`text-xs font-mono ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    MAC: {dhcp.mac_address}
                  </div>
                )}
                {dhcp.mac_vendor && (
                  <div className={`text-xs ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>
                    {dhcp.mac_vendor}
                  </div>
                )}
              </div>
            )}
            {/* Connection profile MAC vendor fallback */}
            {!dhcp.mac_vendor && conn.mac_vendor && (
              <div className={`text-xs mb-1 ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>
                Hardware: {conn.mac_vendor}
              </div>
            )}
            {dns.hostnames?.length > 0 ? (
              <div>
                <span className={subCls}>DNS Hostnames:</span>
                {dns.hostnames.slice(0, 5).map((h, i) => (
                  <div key={i} className={`text-xs mt-0.5 ${isDarkMode ? 'text-cyan-400' : 'text-cyan-600'}`}>
                    {h}
                  </div>
                ))}
                {dns.hostnames.length > 5 && <div className={subCls}>+{dns.hostnames.length - 5} more</div>}
              </div>
            ) : (
              !dhcp.hostname && <div className={subCls}>No DNS hostnames found</div>
            )}
            {dns.dns_query_count > 0 && (
              <div className={valCls}>
                <span className={subCls}>DNS Queries:</span> {formatCount(dns.dns_query_count)}
              </div>
            )}
            {dns.top_queries?.length > 0 && (
              <div className="mt-1">
                <span className={subCls}>Top Queried Domains:</span>
                {dns.top_queries.slice(0, 5).map((q, i) => (
                  <div key={i} className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    {q.domain} <span className={subCls}>({q.count})</span>
                  </div>
                ))}
              </div>
            )}
            {dns.dns_servers_used?.length > 0 && (
              <div className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                DNS Servers: {dns.dns_servers_used.join(', ')}
              </div>
            )}
            {/* TLS Info */}
            {osData.tls_info && Object.keys(osData.tls_info).length > 0 && (
              <div className="mt-2 pt-2 border-t border-dashed" style={{ borderColor: isDarkMode ? '#2a2a2a' : '#e5e7eb' }}>
                <span className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  <FiLock className="inline mr-1" />TLS
                </span>
                {osData.tls_info.tls_versions?.length > 0 && (
                  <div className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    Versions: {osData.tls_info.tls_versions.join(', ')}
                  </div>
                )}
                {osData.tls_info.server_names?.length > 0 && (
                  <div className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    SNI: {(osData.tls_info.server_names || []).slice(0, 3).map(s => typeof s === 'object' ? s.name : s).join(', ')}
                  </div>
                )}
                {osData.tls_info.ja3_hashes?.length > 0 && (
                  <div className={`text-xs mt-0.5 font-mono truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    JA3: {osData.tls_info.ja3_hashes[0].slice(0, 32)}...
                  </div>
                )}
                {osData.tls_info.cert_subjects?.length > 0 && (
                  <div className={`text-xs mt-0.5 truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    Cert: {osData.tls_info.cert_subjects[0]}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Row 3: Certificates, Kerberos/SMB/AD, Security Notices & Files */}
      {(osData.certificates?.length > 0 || Object.keys(kerberos).length > 0 ||
        Object.keys(smb).length > 0 || netDevice.notices?.length > 0 || Object.keys(files).length > 0) && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {/* Certificates */}
          {osData.certificates?.length > 0 && (
            <div className={sectionCls}>
              <div className={headCls}><FiLock className="inline mr-1" /> Certificates</div>
              <div className="space-y-2">
                {osData.certificates.slice(0, 4).map((cert, i) => (
                  <div key={i} className={`text-xs p-2 rounded ${isDarkMode ? 'bg-[#151515]' : 'bg-white'}`}>
                    {cert.subject && (
                      <div className={`font-medium truncate ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
                        {cert.subject}
                      </div>
                    )}
                    {cert.issuer && (
                      <div className={`truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                        Issuer: {cert.issuer}
                      </div>
                    )}
                    {cert.expiry_date && (
                      <div className={cert.expired
                        ? 'text-red-400 font-medium'
                        : (isDarkMode ? 'text-green-400' : 'text-green-600')
                      }>
                        {cert.expired ? '⚠ Expired' : 'Valid'} — {cert.expiry_date}
                      </div>
                    )}
                    {cert.san_dns?.length > 0 && (
                      <div className={isDarkMode ? 'text-gray-500' : 'text-gray-400'}>
                        SAN: {cert.san_dns.slice(0, 3).join(', ')}{cert.san_dns.length > 3 ? ` +${cert.san_dns.length - 3}` : ''}
                      </div>
                    )}
                    {cert.key_alg && (
                      <div className={isDarkMode ? 'text-gray-500' : 'text-gray-400'}>
                        Algorithm: {cert.key_alg}
                      </div>
                    )}
                  </div>
                ))}
                {osData.certificates.length > 4 && (
                  <div className={subCls}>+{osData.certificates.length - 4} more certificates</div>
                )}
              </div>
            </div>
          )}

          {/* Kerberos & SMB (AD Domain) */}
          {(Object.keys(kerberos).length > 0 || Object.keys(smb).length > 0) && (
            <div className={sectionCls}>
              <div className={headCls}><FiShield className="inline mr-1" /> AD / Kerberos / SMB</div>
              <div className="space-y-1">
                {kerberos.realms?.length > 0 && (
                  <div className={valCls}>
                    <span className={subCls}>Realm:</span>{' '}
                    <span className={`font-mono font-medium ${isDarkMode ? 'text-yellow-400' : 'text-yellow-600'}`}>
                      {kerberos.realms.join(', ')}
                    </span>
                  </div>
                )}
                {kerberos.principals?.length > 0 && (
                  <div className="mt-1">
                    <span className={subCls}>Principals:</span>
                    {kerberos.principals.slice(0, 5).map((p, i) => (
                      <div key={i} className={`text-xs mt-0.5 font-mono ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                        {p}
                      </div>
                    ))}
                  </div>
                )}
                {kerberos.service_principals?.length > 0 && (
                  <div className="mt-1">
                    <span className={subCls}>Service Principals:</span>
                    {kerberos.service_principals.slice(0, 3).map((sp, i) => (
                      <div key={i} className={`text-xs mt-0.5 font-mono ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                        {sp}
                      </div>
                    ))}
                  </div>
                )}
                {(kerberos.auth_results?.success > 0 || kerberos.auth_results?.failure > 0) && (
                  <div className={`text-xs mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    Auth: <span className="text-green-400">{kerberos.auth_results.success} ok</span>
                    {kerberos.auth_results.failure > 0 && (
                      <span className="text-red-400 ml-2">{kerberos.auth_results.failure} fail</span>
                    )}
                  </div>
                )}
                {kerberos.encryption_types?.length > 0 && (
                  <div className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                    Ciphers: {kerberos.encryption_types.join(', ')}
                  </div>
                )}
                {/* SMB */}
                {smb.shares?.length > 0 && (
                  <div className="mt-2 pt-2 border-t border-dashed" style={{ borderColor: isDarkMode ? '#2a2a2a' : '#e5e7eb' }}>
                    <span className={`text-xs font-medium ${isDarkMode ? 'text-blue-400' : 'text-blue-600'}`}>SMB Shares</span>
                    {smb.shares.slice(0, 5).map((sh, i) => (
                      <div key={i} className={`text-xs mt-0.5 font-mono ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                        {sh}
                      </div>
                    ))}
                  </div>
                )}
                {smb.smb_dialect && (
                  <div className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                    SMB Dialect: {smb.smb_dialect}
                  </div>
                )}
                {smb.files_accessed?.length > 0 && (
                  <div className="mt-1">
                    <span className={subCls}>Files Accessed:</span>
                    {smb.files_accessed.slice(0, 3).map((f, i) => (
                      <div key={i} className={`text-xs mt-0.5 truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                        {f}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Security Notices & Files */}
          {(netDevice.notices?.length > 0 || Object.keys(files).length > 0) && (
            <div className={sectionCls}>
              <div className={headCls}><FiAlertTriangle className="inline mr-1" /> Notices & Files</div>
              <div className="space-y-1">
                {netDevice.notices?.length > 0 && (
                  <div>
                    <span className={`text-xs font-medium ${isDarkMode ? 'text-orange-400' : 'text-orange-600'}`}>
                      Zeek Notices ({netDevice.notices.length})
                    </span>
                    {netDevice.notices.slice(0, 6).map((n, i) => (
                      <div key={i} className={`text-xs mt-0.5 ${
                        n.category === 'security'
                          ? (isDarkMode ? 'text-red-400' : 'text-red-600')
                          : (isDarkMode ? 'text-gray-300' : 'text-gray-700')
                      }`}>
                        <span className={`${tagCls} ${
                          n.category === 'security' ? 'bg-red-500/20 text-red-400' :
                          n.category === 'anomaly' ? 'bg-yellow-500/20 text-yellow-400' :
                          (isDarkMode ? 'bg-gray-700 text-gray-300' : 'bg-gray-200 text-gray-700')
                        }`}>{n.category}</span>
                        <span className="font-medium">{n.note}</span>
                        {n.msg && <div className={`ml-2 truncate ${subCls}`}>{n.msg}</div>}
                      </div>
                    ))}
                    {netDevice.notices.length > 6 && (
                      <div className={subCls}>+{netDevice.notices.length - 6} more</div>
                    )}
                  </div>
                )}
                {/* File Hashes */}
                {files.files?.length > 0 && (
                  <div className={netDevice.notices?.length > 0 ? 'mt-2 pt-2 border-t border-dashed' : ''} style={netDevice.notices?.length > 0 ? { borderColor: isDarkMode ? '#2a2a2a' : '#e5e7eb' } : {}}>
                    <span className={`text-xs font-medium ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>
                      <FiDatabase className="inline mr-1" />Files ({files.total_files || files.files.length})
                    </span>
                    {Object.keys(files.mime_types || {}).length > 0 && (
                      <div className="flex flex-wrap gap-1 mt-1">
                        {Object.entries(files.mime_types).slice(0, 5).map(([mime, count], i) => (
                          <span key={i} className={`${tagCls} ${isDarkMode ? 'bg-gray-700 text-gray-300' : 'bg-gray-200 text-gray-700'}`}>
                            {mime} ({count})
                          </span>
                        ))}
                      </div>
                    )}
                    {files.files.slice(0, 4).map((f, i) => (
                      <div key={i} className={`text-xs mt-1 p-1.5 rounded ${isDarkMode ? 'bg-[#151515]' : 'bg-white'}`}>
                        {f.filename && <div className={`truncate ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{f.filename}</div>}
                        {f.mime_type && <div className={subCls}>{f.mime_type} {f.size ? `(${formatBytes(f.size)})` : ''}</div>}
                        {(f.sha256 || f.sha1 || f.md5) && (
                          <div className={`font-mono truncate ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                            {f.sha256 ? `SHA256: ${f.sha256.slice(0, 24)}...` : f.sha1 ? `SHA1: ${f.sha1.slice(0, 24)}...` : `MD5: ${f.md5}`}
                          </div>
                        )}
                      </div>
                    ))}
                    {files.files.length > 4 && (
                      <div className={subCls}>+{files.files.length - 4} more files</div>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

// Dismiss confirmation modal with optional reason
function DismissModal({ discovery, onDismiss, onClose, isDarkMode, isPending }) {
  const PRESET_REASONS = [
    'Known device - not needed',
    'Temporary/transient IP',
    'Already tracked elsewhere',
    'False positive',
    'Out of scope',
  ]
  const [presetReason, setPresetReason] = useState('')
  const [customReason, setCustomReason] = useState('')
  const isCustom = presetReason === '__custom__'
  const finalReason = isCustom ? customReason.trim() : presetReason
  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
      <div className={`w-full max-w-md rounded-xl shadow-2xl border ${
        isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
      }`}>
        <div className={`px-6 py-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Dismiss: {discovery.ip_address}
          </h3>
        </div>
        <div className="px-6 py-4 space-y-3">
          <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            This device won't appear in pending discoveries. You can optionally provide a reason.
          </p>
          <div>
            <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              Reason (optional)
            </label>
            <select
              value={presetReason}
              onChange={e => setPresetReason(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border text-sm ${
                isDarkMode ? 'bg-[#1e1e1e] border-[#3a3a3a] text-white' : 'bg-white border-gray-300 text-gray-900'
              }`}
            >
              <option value="">No reason specified</option>
              {PRESET_REASONS.map(r => <option key={r} value={r}>{r}</option>)}
              <option value="__custom__">Other (specify…)</option>
            </select>
            {isCustom && (
              <textarea
                value={customReason}
                onChange={e => setCustomReason(e.target.value)}
                rows={3}
                maxLength={500}
                placeholder="Enter a custom reason (max 500 chars)"
                className={`mt-2 w-full px-3 py-2 rounded-lg border text-sm resize-none ${
                  isDarkMode ? 'bg-[#1e1e1e] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                }`}
              />
            )}
          </div>
        </div>
        <div className={`px-6 py-4 border-t flex justify-end gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <button onClick={onClose} className={`px-4 py-2 rounded-lg transition-colors ${
            isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white' : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
          }`}>Cancel</button>
          <button
            onClick={() => onDismiss(discovery.id, finalReason || null)}
            disabled={(isCustom && !finalReason) || isPending}
            className="px-4 py-2 rounded-lg bg-red-500/80 hover:bg-red-600 text-white transition-colors disabled:opacity-50">
            {isPending ? <FiRotateCw className="inline mr-1 animate-spin" /> : <FiX className="inline mr-1" />}
            {isPending ? 'Dismissing…' : 'Dismiss'}
          </button>
        </div>
      </div>
    </div>
  )
}

// Typed-confirmation modal (for destructive actions). User must type the magic word.
// Main discovery row component
function DiscoveryRow({
  discovery,
  isDarkMode,
  onAccept,
  onDismiss,
  onReEnrich,
  onAiClassify,
  reEnrichPending,
  aiClassifyPending,
  isSelected,
  onToggleSelect,
  canBulk,
  canAccept,
  canDismiss,
  canReEnrich,
}) {
  const [expanded, setExpanded] = useState(false)
  const enrichment = discovery.enrichment || {}
  const suggested = discovery.suggested_fields || {}
  const conn = enrichment.connection_profile || {}
  const alerts = enrichment.alerts || {}
  const dns = enrichment.dns || {}
  const osFp = enrichment.os_fingerprint || {}
  const netInf = enrichment.network_inference || {}
  const dhcp = enrichment.dhcp || {}
  const profile = conn.traffic_profile || {}

  const roleConfig = ROLE_CONFIG[profile.role] || ROLE_CONFIG.unknown
  const RoleIcon = roleConfig.icon

  const hasAlerts = (alerts.total_alerts || 0) > 0
  const vendor = dhcp.mac_vendor || conn.mac_vendor || suggested.hardware_vendor || ''

  return (
    <>
      <tr
        className={`transition-colors cursor-pointer ${
          isDarkMode
            ? `hover:bg-[#1e1e1e] ${expanded ? 'bg-[#1e1e1e]' : ''}`
            : `hover:bg-gray-50 ${expanded ? 'bg-gray-50' : ''}`
        } ${discovery.status !== 'pending' ? 'opacity-60' : ''}`}
        onClick={() => setExpanded(!expanded)}
      >
        {/* Checkbox — always render placeholder so column alignment is stable (M12) */}
        <td className="px-3 py-2.5" onClick={e => e.stopPropagation()}>
          {canBulk && discovery.status === 'pending' ? (
            <input type="checkbox" checked={isSelected}
              onChange={() => onToggleSelect(discovery)}
              className="w-4 h-4 cursor-pointer"
              aria-label={`Select discovery ${discovery.ip_address}`} />
          ) : (
            <input type="checkbox" disabled className="w-4 h-4 opacity-30 cursor-not-allowed"
              aria-hidden="true" tabIndex={-1} />
          )}
        </td>

        {/* IP Address */}
        <td className={`px-3 py-2.5 font-mono text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          <div className="flex items-center gap-2">
            <div>
              {discovery.ip_address}
              <div className={`text-xs font-sans font-normal ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                {discovery.location_status === 'mapped' ? `${discovery.network_location} (mapped)` : discovery.location_status === 'ambiguous' ? 'Location ambiguous' : 'Location unverified'}
              </div>
              {vendor && (
                <div className={`text-xs font-sans font-normal ${isDarkMode ? 'text-amber-400/70' : 'text-amber-600'}`}>
                  {vendor}
                </div>
              )}
            </div>
            {hasAlerts && (
              <FiAlertTriangle className="text-red-400 flex-shrink-0" size={14} title={`${alerts.total_alerts} alerts`} />
            )}
          </div>
        </td>

        {/* Inferred Role */}
        <td className="px-3 py-2.5">
          <span className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-full text-xs font-medium ${roleConfig.bg} ${roleConfig.color}`}>
            <RoleIcon size={12} /> {roleConfig.label}
          </span>
        </td>

        {/* OS */}
        <td className={`px-3 py-2.5 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          {osFp.os_summary?.os_version || osFp.os_summary?.os_family || '—'}
        </td>

        {/* Suggested Name */}
        <td className={`px-3 py-2.5 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          <div>
            {suggested.system_name || dhcp.hostname || (dns.hostnames?.[0]) || '—'}
            {dhcp.hostname && dhcp.domain && (
              <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>.{dhcp.domain}</div>
            )}
          </div>
        </td>

        {/* Connections */}
        <td className={`px-3 py-2.5 text-sm text-center ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          <CountCell value={conn.total_connections || discovery.times_seen} />
        </td>

        {/* Services */}
        <td className={`px-3 py-2.5 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          <div className="flex flex-wrap gap-1">
            {(conn.services || []).slice(0, 3).map((s, i) => (
              <span key={typeof s === 'object' ? `${s.port}-${s.service}` : s} className={`px-1.5 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#252525] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>
                {typeof s === 'object' ? (s.service || `port-${s.port}`) : s}
              </span>
            ))}
            {(conn.services?.length || 0) > 3 && (
              <span
                className={`px-1.5 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#1e1e1e] text-gray-400' : 'bg-gray-100 text-gray-500'}`}
                title={(conn.services || []).slice(3).map(s => typeof s === 'object' ? (s.service || `port-${s.port}`) : s).join(', ')}
              >
                +{conn.services.length - 3}
              </span>
            )}
            {(!conn.services || conn.services.length === 0) && '—'}
          </div>
        </td>

        {/* Alerts */}
        <td className={`px-3 py-2.5 text-sm text-center ${hasAlerts ? 'text-red-400 font-medium' : isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
          {alerts.total_alerts || 0}
        </td>

        {/* Subnet */}
        <td className={`px-3 py-2.5 text-xs font-mono ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
          {netInf.suggested_network || '—'}
        </td>

        {/* Last Seen */}
        <td className={`px-3 py-2.5 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
          {timeAgo(discovery.last_seen)}
        </td>

        {/* Status */}
        <td className="px-3 py-2.5 text-center">
          {discovery.status === 'pending' ? (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-amber-500/10 text-amber-400">
              Pending
            </span>
          ) : discovery.status === 'accepted' ? (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-green-500/10 text-green-400">
              <FiCheck size={10} /> Added
            </span>
          ) : (
            <div>
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-gray-500/10 text-gray-400">
                Dismissed
              </span>
              {discovery.dismiss_reason && (
                <div className={`text-xs mt-0.5 truncate max-w-[120px] ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}
                  title={discovery.dismiss_reason}>
                  {discovery.dismiss_reason}
                </div>
              )}
            </div>
          )}
        </td>

        {/* Actions */}
        <td className="px-3 py-2.5" onClick={e => e.stopPropagation()}>
          <div className="flex items-center gap-1">
            {discovery.status === 'pending' && (
              <>
                {canAccept && (
                  <button onClick={() => onAccept(discovery)} title="Accept & Add to IPAM" aria-label={`Accept ${discovery.ip_address} and add to IPAM`}
                    className="p-1.5 rounded-lg bg-teal-500/10 text-teal-400 hover:bg-teal-500/20 transition-colors">
                    <FiCheck size={14} />
                  </button>
                )}
                {canDismiss && (
                  <button onClick={() => onDismiss(discovery)} title="Dismiss and review reason" aria-label={`Dismiss ${discovery.ip_address}`}
                    className="p-1.5 rounded-lg bg-red-500/10 text-red-400 hover:bg-red-500/20 transition-colors">
                    <FiX size={14} />
                  </button>
                )}
              </>
            )}
            {canReEnrich && (
              <>
                <button onClick={() => onReEnrich(discovery.id)} title={reEnrichPending ? 'Re-enriching…' : 'Re-enrich'} aria-label={`${reEnrichPending ? 'Re-enriching' : 'Re-enrich'} ${discovery.ip_address}`}
                  disabled={reEnrichPending}
                  className={`p-1.5 rounded-lg transition-colors disabled:opacity-60 disabled:cursor-wait ${
                    isDarkMode ? 'bg-blue-500/10 text-blue-400 hover:bg-blue-500/20' : 'bg-blue-50 text-blue-500 hover:bg-blue-100'
                  }`}>
                  <FiRotateCw size={14} className={reEnrichPending ? 'animate-spin' : ''} />
                </button>
                <button onClick={() => onAiClassify(discovery.id)} title={aiClassifyPending ? 'Classifying…' : 'AI Classification'} aria-label={`${aiClassifyPending ? 'Classifying' : 'AI classify'} ${discovery.ip_address}`}
                  className={`p-1.5 rounded-lg transition-colors ${
                    isDarkMode ? 'bg-purple-500/10 text-purple-400 hover:bg-purple-500/20' : 'bg-purple-50 text-purple-500 hover:bg-purple-100'
                  }`}
                  disabled={aiClassifyPending}>
                  <FiCpu size={14} className={aiClassifyPending ? 'animate-pulse' : ''} />
                </button>
              </>
            )}
          </div>
        </td>

        {/* Expand */}
        <td className="px-2 py-2.5">
          {expanded ? <FiChevronUp size={14} className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} />
                    : <FiChevronDown size={14} className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} />}
        </td>
      </tr>

      {/* Expanded enrichment panel */}
      {expanded && (
        <tr>
          <td colSpan={13} className={`px-4 py-3 ${isDarkMode ? 'bg-[#151515] border-t border-b border-[#2a2a2a]' : 'bg-gray-100 border-t border-b border-gray-200'}`}>
            <EnrichmentPanel enrichment={enrichment} isDarkMode={isDarkMode} />
          </td>
        </tr>
      )}
    </>
  )
}


export default function IPAMDiscovery({ viewState, setViewState }) {
  const { user } = useAuth()
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const confirm = useConfirm()

  const { status: statusFilter, search: searchTerm, sortCol, sortDir } = viewState
  const setViewField = (field, value) => setViewState(previous => ({
    ...previous,
    [field]: typeof value === 'function' ? value(previous[field]) : value,
  }))
  const setStatusFilter = value => setViewField('status', value)
  const setSearchTerm = value => setViewField('search', value)
  const setSortCol = value => setViewField('sortCol', value)
  const setSortDir = value => setViewField('sortDir', value)
  const [selectedIds, setSelectedIds] = useState(new Map())
  const [bulkOutcome, setBulkOutcome] = useState(null)
  const [acceptingDiscovery, setAcceptingDiscovery] = useState(null)
  const [dismissingDiscovery, setDismissingDiscovery] = useState(null)
  const [scanTimeRange, setScanTimeRange] = useState('7d')
  const [scanLevel, setScanLevel] = useState('balanced')
  const [scanResult, setScanResult] = useState(null)
  const [dhcpResult, setDhcpResult] = useState(null)
  const [bulkLocation, setBulkLocation] = useState('')
  const [showBulkAcceptInput, setShowBulkAcceptInput] = useState(false)
  const [discoveryPage, setDiscoveryPage] = useState(0)
  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false)
  // M10: persist advanced filters across reloads
  const [roleFilter, setRoleFilter] = useState(() => {
    try { return localStorage.getItem('ipamDiscovery.roleFilter') || '' } catch { return '' }
  })
  const [alertsFilter, setAlertsFilter] = useState(() => {
    try { return localStorage.getItem('ipamDiscovery.alertsFilter') || '' } catch { return '' }
  })
  const [subnetFilter, setSubnetFilter] = useState(() => {
    try { return localStorage.getItem('ipamDiscovery.subnetFilter') || '' } catch { return '' }
  })
  // M9: typed confirmation for destructive Clear-All
  const DISCOVERY_PAGE_SIZE = 50

  // Persist filter changes
  useEffect(() => { try { localStorage.setItem('ipamDiscovery.roleFilter', roleFilter) } catch {} }, [roleFilter])
  useEffect(() => { try { localStorage.setItem('ipamDiscovery.alertsFilter', alertsFilter) } catch {} }, [alertsFilter])
  useEffect(() => { try { localStorage.setItem('ipamDiscovery.subnetFilter', subnetFilter) } catch {} }, [subnetFilter])

  const discoveryPerms = useMemo(() => new Set(user?.ipam_discovery_permissions || []), [user?.ipam_discovery_permissions])
  const canManageDiscovery = !!user && (user.is_admin || user.can_manage_ipam_discovery)
  const canRunDiscoveryScan = !!user && (canManageDiscovery || discoveryPerms.has('ipam_discovery_scan'))
  const canAccept = !!user && (canManageDiscovery || discoveryPerms.has('ipam_discovery_accept'))
  const canDismiss = !!user && (canManageDiscovery || discoveryPerms.has('ipam_discovery_dismiss'))
  const canReEnrich = !!user && (canManageDiscovery || discoveryPerms.has('ipam_discovery_reenrich'))
  const canBulk = !!user && (canManageDiscovery || discoveryPerms.has('ipam_discovery_bulk'))

  // Queries
  const discoveryParams = {
    status: statusFilter || undefined,
    search: searchTerm || undefined,
    role: roleFilter || undefined,
    alerts: alertsFilter || undefined,
    subnet_text: subnetFilter || undefined,
    sort_by: sortCol || undefined,
    sort_dir: sortDir,
    limit: DISCOVERY_PAGE_SIZE,
    offset: discoveryPage * DISCOVERY_PAGE_SIZE,
  }
  const { data: discoveriesData, isLoading, isFetching, isError: discoveriesError, refetch: refetchDiscoveries } = useQuery({
    queryKey: ['ipam-discoveries', discoveryParams],
    queryFn: () => getIPAMDiscoveries(discoveryParams),
    refetchInterval: 30000,
  })

  const { data: stats, isLoading: statsLoading, isError: statsError, refetch: refetchStats } = useQuery({
    queryKey: ['ipam-discovery-stats'],
    queryFn: getIPAMDiscoveryStats,
    refetchInterval: 30000,
  })

  const pageItems = discoveriesData?.entries || []
  const totalDiscoveries = discoveriesData?.total ?? 0

  useEffect(() => {
    if (!discoveriesData || isFetching) return
    const lastPage = Math.max(0, Math.ceil(totalDiscoveries / DISCOVERY_PAGE_SIZE) - 1)
    if (discoveryPage > lastPage) setDiscoveryPage(lastPage)
  }, [discoveriesData, isFetching, totalDiscoveries, discoveryPage])

  const invalidateDiscoveries = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: ['ipam-discoveries'] })
    queryClient.invalidateQueries({ queryKey: ['ipam-discovery-stats'] })
  }, [queryClient])

  // Mutations
  const scanMutation = useMutation({
    mutationFn: runIPAMDiscoveryScan,
    onMutate: () => setScanResult(null),
    onSuccess: (data) => {
      setScanResult(data)
      if (data.error) {
        toast.error(data.error)
      } else if (scanHasPartialResults(data)) {
        toast('Scan returned partial results. See details below.', { icon: '⚠️' })
      } else if (data.inventory_reconciliation?.suppressed_observations > 0 && !data.inventory_reconciliation.location_verified) {
        toast('Some observations were suppressed using IP-only inventory matches. See details below.', { icon: '⚠️' })
      } else if (data.discovered === 0) {
        toast((data.message || 'No new IPs found') , { icon: 'i' })
      } else {
        toast.success(`Scan results: ${data.discovered} source observations found, ${data.enriched} enriched`)
      }
      invalidateDiscoveries()
    },
    onError: (err) => {
      if (err.code === 'ECONNABORTED') {
        // The scan keeps running server-side and persists its own results.
        toast('Scan is taking longer than expected and is still running. Results will appear as they are saved.', { icon: 'i' })
        invalidateDiscoveries()
        return
      }
      toast.error(`Scan failed: ${err.response?.data?.detail || err.message}. Partial results may have been saved.`)
      invalidateDiscoveries()
    },
  })

  const acceptMutation = useMutation({
    mutationFn: acceptIPAMDiscovery,
    onSuccess: () => {
      toast.success('Device added to IPAM')
      setAcceptingDiscovery(null)
      invalidateDiscoveries()
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
    },
    onError: (err) => {
      const detail = err.response?.data?.detail
      if (detail?.code === 'stale_review' || detail?.code === 'not_pending') {
        invalidateDiscoveries()
        toast.error('Discovery changed. Close this review and reopen it to check the latest values.')
      } else {
        toast.error(`Accept failed: ${typeof detail === 'string' ? detail : detail?.message || err.message}`)
      }
    },
  })

  const dismissMutation = useMutation({
    mutationFn: ({ id, reason }) => dismissIPAMDiscovery(id, reason),
    onSuccess: () => {
      setDismissingDiscovery(null)
      invalidateDiscoveries()
    },
  })

  const dhcpIngestMutation = useMutation({
    mutationFn: ingestIPAMDhcpLeases,
    onMutate: () => setDhcpResult(null),
    onSuccess: (data) => {
      setDhcpResult(data)
      if (data.error) {
        toast.error(data.error)
      } else if (!data.collection_complete || data.review_required) {
        toast('DHCP observations need review. See details below.', { icon: '⚠️' })
      } else if (!data.leases_found) {
        toast('No DHCP leases found in this window', { icon: 'i' })
      } else {
        toast.success(
          `${data.leases_found} lease(s): ${data.macs_updated} MAC(s) updated, ` +
          `${data.hostnames_filled} hostname(s) filled`
        )
      }
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-dhcp-reviews'] })
      invalidateDiscoveries()
    },
    onError: (err) => toast.error(`DHCP ingest failed: ${err.response?.data?.detail || err.message}`),
  })

  const reEnrichMutation = useMutation({
    mutationFn: reEnrichIPAMDiscovery,
    onSuccess: (data) => {
      invalidateDiscoveries()
    },
  })

  const aiClassifyMutation = useMutation({
    mutationFn: aiClassifyIPAMDiscovery,
    onSuccess: (data) => {
      invalidateDiscoveries()
    },
  })

  const bulkAcceptMutation = useMutation({
    mutationFn: bulkAcceptIPAMDiscoveries,
    onSuccess: (data) => {
      setBulkOutcome(data)
      if (data.failed) toast.error(`${data.created} accepted; ${data.failed} could not be accepted. See details below.`)
      else toast.success(`${data.created} devices added to IPAM`)
      setSelectedIds(new Map())
      setShowBulkAcceptInput(false)
      invalidateDiscoveries()
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
    },
    onError: (err) => toast.error(`Bulk accept failed: ${err.response?.data?.detail || err.message}`),
  })

  const bulkDismissMutation = useMutation({
    mutationFn: bulkDismissIPAMDiscoveries,
    onSuccess: (data) => {
      toast.success(`${data.updated} discoveries dismissed`)
      setSelectedIds(new Map())
      invalidateDiscoveries()
    },
    onError: (err) => toast.error(`Bulk dismiss failed: ${err.response?.data?.detail || err.message}`),
  })

  const clearMutation = useMutation({
    mutationFn: clearIPAMDiscoveries,
    onSuccess: (data) => {
      toast.success(`Cleared ${data.deleted} ${data.status} discoveries`)
      setSelectedIds(new Map())
      invalidateDiscoveries()
    },
    onError: (err) => toast.error(`Clear failed: ${err.response?.data?.detail || err.message}`),
  })

  // Handlers
  const toggleSelect = (discovery) => {
    setSelectedIds(prev => {
      const next = new Map(prev)
      if (next.has(discovery.id)) next.delete(discovery.id)
      else next.set(discovery.id, discovery.review_version)
      return next
    })
  }

  const toggleSelectAll = () => {
    // Scope to current page only
    const pagePendingIds = pageItems.filter(d => d.status === 'pending').map(d => d.id)
    const allSelected = pagePendingIds.length > 0 && pagePendingIds.every(id => selectedIds.has(id))
    if (allSelected) {
      setSelectedIds(prev => {
        const next = new Map(prev)
        pagePendingIds.forEach(id => next.delete(id))
        return next
      })
    } else {
      setSelectedIds(prev => {
        const next = new Map(prev)
        pageItems.filter(d => d.status === 'pending').forEach(d => {
          if (!next.has(d.id)) next.set(d.id, d.review_version)
        })
        return next
      })
    }
  }

  const handleBulkAccept = () => {
    if (!bulkLocation.trim()) {
      toast.error('Please enter a network location')
      return
    }
    if ([...selectedIds.values()].some(version => !Number.isInteger(version) || version < 1)) {
      toast.error('A selected discovery is missing its review version. Refresh and select it again.')
      return
    }
    setBulkOutcome(null)
    bulkAcceptMutation.mutate({
      ids: [...selectedIds.keys()],
      network_location: bulkLocation,
      review_versions: Object.fromEntries([...selectedIds].map(([id, version]) => [String(id), version])),
    })
  }

  const handleBulkDismiss = async () => {
    const ok = await confirm({
      title: 'Dismiss discoveries',
      message: `Dismiss ${selectedIds.size} selected discoveries?`,
      confirmLabel: 'Dismiss',
      severity: 'warning',
    })
    if (!ok) return
    bulkDismissMutation.mutate([...selectedIds.keys()])
  }

  const handleClearAll = async () => {
    const label = (statusFilter || 'pending').charAt(0).toUpperCase() + (statusFilter || 'pending').slice(1)
    const ok = await confirm({
      title: `Clear All ${label} Discoveries`,
      message: `Permanently delete all ${stats?.[statusFilter] ?? '?'} ${statusFilter || 'pending'} discoveries. This cannot be undone.`,
      severity: 'danger',
      confirmLabel: 'Delete All',
      typeToConfirm: 'DELETE',
    })
    if (ok) clearMutation.mutate(statusFilter || 'pending')
  }

  const handleExportCSV = async () => {
    try {
      const blob = await exportIPAMDiscoveriesCSV(statusFilter || null)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      // L3: include time component in filename so same-day exports don't collide
      const ts = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14) // YYYYMMDDHHMMSS
      a.download = `discoveries_${statusFilter || 'all'}_${ts}.csv`
      a.click()
      URL.revokeObjectURL(url)
      toast.success('CSV exported')
    } catch (err) {
      toast.error('Export failed')
    }
  }

  const downloadDhcpResult = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(dhcpResult, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'dhcp-ingest-review.json'
    link.click()
    URL.revokeObjectURL(url)
  }

  const handleSort = (col) => {
    if (sortCol === col) {
      setSortDir(d => d === 'asc' ? 'desc' : 'asc')
    } else {
      setSortCol(col)
      setSortDir('asc')
    }
    setDiscoveryPage(0)
    setSelectedIds(new Map())
  }

  const handleStatsClick = (status) => {
    setStatusFilter(status)
    setDiscoveryPage(0)
    setSelectedIds(new Map())
  }

  const reviewOrder = !sortCol ? 'default'
    : sortCol === 'last_seen' && sortDir === 'desc' ? 'newest'
      : sortCol === 'last_seen' && sortDir === 'asc' ? 'oldest'
        : sortCol === 'alerts' && sortDir === 'desc' ? 'alerts' : 'custom'
  const setReviewOrder = (order) => {
    const orders = {
      default: { sortCol: null, sortDir: 'asc' },
      newest: { sortCol: 'last_seen', sortDir: 'desc' },
      oldest: { sortCol: 'last_seen', sortDir: 'asc' },
      alerts: { sortCol: 'alerts', sortDir: 'desc' },
    }
    if (!orders[order]) return
    setViewState(previous => ({ ...previous, ...orders[order] }))
    setDiscoveryPage(0)
    setSelectedIds(new Map())
  }

  const SortHeader = ({ col, label, align = 'left' }) => (
    <th
      className={`px-3 py-2.5 text-${align} text-xs font-semibold uppercase tracking-wide cursor-pointer select-none transition-colors ${
        isDarkMode
          ? (sortCol === col ? 'text-teal-300 font-bold' : 'text-gray-400 hover:text-teal-300')
          : (sortCol === col ? 'text-teal-700 font-bold' : 'text-gray-500 hover:text-teal-700')
      }`}
      onClick={() => handleSort(col)}
      aria-sort={sortCol === col ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
    >
      <span className="inline-flex items-center gap-1">
        {label}
        {sortCol === col && (sortDir === 'asc' ? <FiArrowUp size={11} /> : <FiArrowDown size={11} />)}
      </span>
    </th>
  )

  const statCardCls = (active) => `rounded-lg p-3 border cursor-pointer transition-all ${
    active
      ? isDarkMode ? 'bg-teal-900/20 border-teal-600/50 ring-1 ring-teal-500/30' : 'bg-teal-50 border-teal-300 ring-1 ring-teal-200'
      : isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] hover:border-[#3a3a3a]' : 'bg-white border-gray-200 hover:border-gray-300'
  }`
  const statLabelCls = `text-xs uppercase tracking-wide ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`
  const statValueCls = `text-2xl font-bold mt-1 ${isDarkMode ? 'text-white' : 'text-gray-900'}`

  const pagePendingIds = pageItems.filter(d => d.status === 'pending').map(d => d.id)
  const allPageSelected = pagePendingIds.length > 0 && pagePendingIds.every(id => selectedIds.has(id))

  const activeFilterCount = [roleFilter, alertsFilter, subnetFilter].filter(Boolean).length
  const sourceErrors = scanSourcesWithErrors(scanResult)
  const enrichmentErrors = scanResult?.enrichment_errors || []
  const agentErrors = scanResult?.agent_errors || []
  const truncations = scanResult?.truncations || []
  const hasPartialResults = scanHasPartialResults(scanResult)
  const inventoryMatch = scanResult?.inventory_reconciliation
  const hasSuppressedObservations = inventoryMatch?.suppressed_observations > 0
  const locationCounts = inventoryMatch?.observation_location_counts
  const hasUnverifiedLocations = (locationCounts?.unverified || 0) + (locationCounts?.ambiguous || 0) > 0
  const statValue = (key) => stats ? (stats[key] ?? 0) : statsLoading ? '…' : '—'

  return (
    <div className="space-y-4">
      {/* Stats Cards — clickable to filter */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div
          className={statCardCls(statusFilter === 'pending')}
          onClick={() => handleStatsClick('pending')}
          role="button" tabIndex={0}
          onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); handleStatsClick('pending') } }}
          aria-label={`Filter to pending discoveries (${statValue('pending')})`}
        >
          <div className={statLabelCls}>Pending</div>
          <div className={`${statValueCls} text-amber-400`}>{statValue('pending')}</div>
        </div>
        <div
          className={statCardCls(statusFilter === 'accepted')}
          onClick={() => handleStatsClick('accepted')}
          role="button" tabIndex={0}
          onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); handleStatsClick('accepted') } }}
          aria-label={`Filter to accepted discoveries (${statValue('accepted')})`}
        >
          <div className={statLabelCls}>Accepted</div>
          <div className={`${statValueCls} text-green-400`}>{statValue('accepted')}</div>
        </div>
        <div
          className={statCardCls(statusFilter === 'dismissed')}
          onClick={() => handleStatsClick('dismissed')}
          role="button" tabIndex={0}
          onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); handleStatsClick('dismissed') } }}
          aria-label={`Filter to dismissed discoveries (${statValue('dismissed')})`}
        >
          <div className={statLabelCls}>Dismissed</div>
          <div className={`${statValueCls} text-gray-400`}>{statValue('dismissed')}</div>
        </div>
        <div
          className={statCardCls(statusFilter === '')}
          onClick={() => handleStatsClick('')}
          role="button" tabIndex={0}
          onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); handleStatsClick('') } }}
          aria-label={`Show all discoveries (${statValue('total')})`}
        >
          <div className={statLabelCls}>Total</div>
          <div className={statValueCls}>{statValue('total')}</div>
        </div>
        <div className={`rounded-lg p-3 border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
          <div className={statLabelCls}>Last discovery update</div>
          <div className={`text-sm font-medium mt-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            {stats ? (stats.last_scan ? timeAgo(stats.last_scan) : 'Never') : statsLoading ? 'Loading…' : 'Unavailable'}
          </div>
        </div>
      </div>
      {statsError && (
        <p role="alert" className="text-sm text-amber-500">
          Could not load discovery statistics{stats ? '; showing previously loaded data' : ''}.{' '}
          <button onClick={() => refetchStats()} className="underline">Retry</button>
        </p>
      )}

      {/* Controls */}
      <div className={`flex flex-wrap items-center gap-3 p-3 rounded-lg border ${
        isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
      }`}>
        {/* Scan Button */}
        {canRunDiscoveryScan && (
          <div className="flex items-center gap-2">
            <select value={scanTimeRange} onChange={e => setScanTimeRange(e.target.value)}
              className={`px-3 py-2 rounded-lg border text-sm ${
                isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-white' : 'bg-gray-100 border-gray-300 text-gray-900'
              }`}>
              <option value="24h">Last 24h</option>
              <option value="3d">Last 3 days</option>
              <option value="7d">Last 7 days</option>
              <option value="14d">Last 14 days</option>
              <option value="30d">Last 30 days</option>
            </select>
            {canRunDiscoveryScan && <select value={scanLevel} onChange={e => setScanLevel(e.target.value)}
              className={`px-3 py-2 rounded-lg border text-sm ${
                isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-white' : 'bg-gray-100 border-gray-300 text-gray-900'
              }`}>
              <option value="quick">Quick</option>
              <option value="balanced">Balanced</option>
              <option value="deep">Deep</option>
            </select>}
            {canRunDiscoveryScan && <button
              onClick={() => scanMutation.mutate({ time_range: scanTimeRange, scan_level: scanLevel })}
              disabled={scanMutation.isPending}
              className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
                isDarkMode
                  ? 'bg-teal-600 hover:bg-teal-700 text-white disabled:opacity-50'
                  : 'bg-teal-500 hover:bg-teal-600 text-white disabled:opacity-50'
              }`}
            >
              <FiRefreshCw className={scanMutation.isPending ? 'animate-spin' : ''} size={14} />
              {scanMutation.isPending ? 'Scanning...' : 'Run Discovery Scan'}
            </button>}
            <button
              onClick={() => dhcpIngestMutation.mutate({ time_range: scanTimeRange })}
              disabled={dhcpIngestMutation.isPending}
              title="Harvest DHCP lease bindings and apply IP/MAC/hostname to IPAM"
              className={`flex items-center gap-2 px-3 py-2 rounded-lg border text-sm transition-colors ${
                isDarkMode
                  ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-300 hover:border-[#4a4a4a]'
                  : 'bg-gray-100 border-gray-300 text-gray-700 hover:border-gray-400'
              } disabled:opacity-50`}
            >
              <FiDatabase className={dhcpIngestMutation.isPending ? 'animate-pulse' : ''} size={13} />
              {dhcpIngestMutation.isPending ? 'Ingesting...' : 'Ingest DHCP'}
            </button>
          </div>
        )}

        <div className="flex-1" />

        {/* Advanced filter toggle */}
        <button
          onClick={() => setShowAdvancedFilters(!showAdvancedFilters)}
          className={`flex items-center gap-1 px-3 py-2 rounded-lg border text-sm transition-colors ${
            showAdvancedFilters || activeFilterCount > 0
              ? isDarkMode ? 'bg-teal-600/20 border-teal-600/40 text-teal-400' : 'bg-teal-50 border-teal-300 text-teal-600'
              : isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-300 hover:border-[#4a4a4a]' : 'bg-gray-100 border-gray-300 text-gray-700 hover:border-gray-400'
          }`}
        >
          <FiFilter size={13} />
          Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ''}
        </button>

        {/* Search */}
        <div className="relative">
          <FiSearch className={`absolute left-3 top-1/2 -translate-y-1/2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} size={14} />
          <input
            placeholder="Search IPs, hostnames..."
            value={searchTerm}
            maxLength={200}
            onChange={e => {
              setSearchTerm(e.target.value)
              setDiscoveryPage(0)
              if (selectedIds.size > 0) setSelectedIds(new Map())
            }}
            aria-label="Search discoveries"
            className={`pl-9 pr-3 py-2 rounded-lg border text-sm w-64 ${
              isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-gray-100 border-gray-300 text-gray-900'
            }`}
          />
        </div>

        {/* Status Filter */}
        <select value={statusFilter} onChange={e => { setStatusFilter(e.target.value); setDiscoveryPage(0); setSelectedIds(new Map()) }}
          className={`px-3 py-2 rounded-lg border text-sm ${
            isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-white' : 'bg-gray-100 border-gray-300 text-gray-900'
          }`}>
          <option value="pending">Pending</option>
          <option value="accepted">Accepted</option>
          <option value="dismissed">Dismissed</option>
          <option value="">All</option>
        </select>

        <label className="flex items-center gap-2 text-sm">
          Review order
          <select value={reviewOrder} onChange={e => setReviewOrder(e.target.value)}
            className={`px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-white' : 'bg-gray-100 border-gray-300 text-gray-900'}`}>
            <option value="default">Default priority</option>
            <option value="newest">Newest observations</option>
            <option value="oldest">Oldest / unknown observations</option>
            <option value="alerts">Most alerts</option>
            {reviewOrder === 'custom' && <option value="custom">Custom column sort</option>}
          </select>
        </label>

        {/* Export CSV */}
        <button
          onClick={handleExportCSV}
          className={`flex items-center gap-1 px-3 py-2 rounded-lg border text-sm transition-colors ${
            isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-300 hover:border-[#4a4a4a]' : 'bg-gray-100 border-gray-300 text-gray-700 hover:border-gray-400'
          }`}
          title="Export all discoveries in the selected status; search and advanced filters are not applied"
        >
          <FiDownload size={13} /> Export
        </button>

        {/* Clear all in current status filter (admin only) */}
        {statusFilter && canBulk && (
          <button
            onClick={handleClearAll}
            disabled={clearMutation.isPending}
            className={`flex items-center gap-1 px-3 py-2 rounded-lg text-sm transition-colors ${
              isDarkMode ? 'bg-red-600/20 text-red-400 hover:bg-red-600/30' : 'bg-red-100 text-red-600 hover:bg-red-200'
            }`}
            title={`Permanently delete all ${statusFilter} discoveries`}
          >
            <FiTrash2 size={13} /> Clear All {statusFilter.charAt(0).toUpperCase() + statusFilter.slice(1)}
          </button>
        )}
      </div>

      {user && !canRunDiscoveryScan && (
        <p className="text-sm text-gray-500">You do not have permission to run discovery scans.</p>
      )}

      {scanResult && (
        <div role={scanResult.error || hasPartialResults || hasUnverifiedLocations || (hasSuppressedObservations && !inventoryMatch?.location_verified) ? 'alert' : 'status'}
          className={`rounded-lg border p-3 text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-gray-300' : 'bg-white border-gray-200 text-gray-700'}`}>
          <p className="font-medium">
            {scanResult.error || (hasPartialResults
              ? 'Discovery scan returned partial results'
              : scanResult.discovered === 0 ? 'Discovery scan found no new IPs' : 'Discovery scan results')}
          </p>
          <p>
            Effective window: {scanResult.effective_time_range || scanResult.time_range || 'Unavailable'}
            {scanResult.requested_time_range && scanResult.effective_time_range &&
              scanResult.requested_time_range !== scanResult.effective_time_range &&
              ` (requested ${scanResult.requested_time_range})`}
            {' · '}{scanResult.discovered ?? 0} source observations · {scanResult.enriched ?? 0} enriched
          </p>
          {scanResult.message && !hasPartialResults && <p>{scanResult.message}</p>}
          {hasPartialResults && <p>Results may be incomplete. Review the affected sources and queries below before relying on them.</p>}
          {locationCounts && (
            <p>Location matching: {locationCounts.mapped} mapped · {locationCounts.unverified} unverified · {locationCounts.ambiguous} ambiguous. Unverified and ambiguous observations require review.</p>
          )}
          {hasSuppressedObservations && (
            <div className={`mt-2 ${isDarkMode ? 'text-amber-400' : 'text-amber-700'}`}>
              <p className="font-medium">{inventoryMatch.location_verified ? 'Existing hosts matched by IP and mapped location.' : 'Warning: observations were suppressed based on IP-only inventory matches; location was not verified.'}</p>
              <p>
                Suppressed observations: {inventoryMatch.suppressed_observations} ·
                Unique IPs suppressed: {inventoryMatch.suppressed_ips ?? 'Not reported'} ·
                IPs in multiple locations: {inventoryMatch.multi_location_ips ?? 'Not reported'}
              </p>
              {inventoryMatch.multi_location_examples?.length > 0 &&
                <p>Multiple-location IP examples: {inventoryMatch.multi_location_examples.join(', ')}</p>}
              {inventoryMatch.note && <p>{inventoryMatch.note}</p>}
            </div>
          )}
          {scanResult.discovered === 0 && !scanResult.error && !scanResult.unavailable_sources && !scanResult.source_errors &&
            <p>Source availability details were not reported for this scan.</p>}
          {sourceErrors.length > 0 && (
            <div className="mt-2">
              <p className="font-medium">Unavailable sources:</p>
              <ul className="list-disc ml-5">
                {sourceErrors.map((source, index) => (
                  <li key={`${source.source_id ?? source.source_name ?? index}-${index}`}>
                    {source.source_name || source.source || source.source_id || 'Unknown source'}: {source.error || 'Unavailable'}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {agentErrors.length > 0 && (
            <div className="mt-2">
              <p className="font-medium">Discovery agent errors:</p>
              <ul className="list-disc ml-5">
                {agentErrors.map((error, index) => (
                  <li key={index}>
                    Source: {error.source_name || error.source_id || 'Not reported'} · Agent: {error.agent || 'Not reported'}
                    {error.field && ` · Field: ${error.field}`}
                    {error.indices?.length > 0 && ` · Indices: ${error.indices.join(', ')}`}
                    {` · Error: ${error.error || 'Not reported'}`}
                  </li>
                ))}
              </ul>
              <p>Check the affected source and query, then retry the scan.</p>
            </div>
          )}
          {truncations.length > 0 && (
            <div className="mt-2">
              <p className="font-medium">Discovery truncations:</p>
              <ul className="list-disc ml-5">
                {truncations.map((item, index) => (
                  <li key={index}>
                    {item.source_name || item.source_id ? `Source: ${item.source_name || item.source_id} · ` : ''}
                    {item.agent && `Agent: ${item.agent} · `}
                    {item.field && `Field: ${item.field} · `}
                    {item.indices?.length > 0 && `Indices: ${item.indices.join(', ')} · `}
                    {item.omitted_indices?.length > 0 && `Omitted indices: ${item.omitted_indices.join(', ')} · `}
                    {item.limit != null && `Limit: ${item.limit} · `}
                    {`Reason: ${item.reason || 'Not reported'}. ${TRUNCATION_DETAILS[item.reason] || 'Review the affected query and scan limits.'}`}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {enrichmentErrors.length > 0 && (
            <div className="mt-2">
              <p className="font-medium">Enrichment errors:</p>
              <ul className="list-disc ml-5">
                {enrichmentErrors.map((error, index) => (
                  <li key={`${error.ip ?? index}-${index}`}>{error.ip || 'Unknown IP'}: {error.error || 'Enrichment failed'}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
      {dhcpResult && (
        <div role={dhcpResult.error || !dhcpResult.collection_complete || dhcpResult.review_required ? 'alert' : 'status'}
          className={`rounded-lg border p-3 text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-gray-300' : 'bg-white border-gray-200 text-gray-700'}`}>
          <p className="font-medium">DHCP collection results</p>
          {dhcpResult.error && <p>{dhcpResult.error}</p>}
          <p>{dhcpResult.leases_found ?? 0} observations · {dhcpResult.macs_updated ?? 0} MACs filled · {dhcpResult.hostnames_filled ?? 0} hostnames filled · {dhcpResult.review_required ?? 0} need review</p>
          {!dhcpResult.collection_complete && <p>Collection was incomplete; no identity updates were applied.</p>}
          {(dhcpResult.source_errors || []).map((error, index) => (
            <p key={`source-${index}`}>Source {error.source || error.source_id || 'unknown'}: {error.error || 'failed'}</p>
          ))}
          {(dhcpResult.truncations || []).map((item, index) => (
            <p key={`truncation-${index}`}>Collection limit: {item.reason || 'truncated'}{item.source ? ` · ${item.source}` : ''}</p>
          ))}
          {dhcpResult.review_required > 0 && (
            <>
              <p className="mt-2">
                {(dhcpResult.observations || []).filter(item => item.outcome === 'review' && item.review_id).length === dhcpResult.review_required
                  ? 'Review observations were saved to the administrator DHCP review queue.'
                  : 'Some review observations were not confirmed saved. Download them before leaving this view.'}
              </p>
              <ul className="list-disc ml-5">
                {(dhcpResult.observations || []).filter(item => item.outcome === 'review').slice(0, 50).map((item, index) => (
                  <li key={index}>
                    {item.ip} · {item.source || `Source ${item.data_source_id}`} · {item.reason?.replace(/_/g, ' ')}
                    {item.mac && ` · MAC ${item.mac}`}{item.hostname && ` · hostname ${item.hostname}`}
                    {item.network_location && ` · location ${item.network_location}`}
                  </li>
                ))}
              </ul>
              {dhcpResult.review_required > 50 && <p>Showing the first 50 review observations.</p>}
              <button type="button" className="mt-2 underline" onClick={downloadDhcpResult}>Download all observations</button>
            </>
          )}
        </div>
      )}
      {user?.is_admin && <IPAMDHCPReview />}

      {/* Advanced Filters Panel */}
      {showAdvancedFilters && (
        <div className={`flex flex-wrap items-center gap-3 p-3 rounded-lg border ${
          isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
        }`}>
          <div className="flex items-center gap-2">
            <label className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Role:</label>
            <select value={roleFilter} onChange={e => { setRoleFilter(e.target.value); setDiscoveryPage(0); setSelectedIds(new Map()) }}
              className={`px-2 py-1.5 rounded-lg border text-sm ${
                isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-white' : 'bg-gray-100 border-gray-300 text-gray-900'
              }`}>
              <option value="">All Roles</option>
              {Object.entries(ROLE_CONFIG).map(([key, cfg]) => (
                <option key={key} value={key}>{cfg.label}</option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-2">
            <label className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Alerts:</label>
            <select value={alertsFilter} onChange={e => { setAlertsFilter(e.target.value); setDiscoveryPage(0); setSelectedIds(new Map()) }}
              className={`px-2 py-1.5 rounded-lg border text-sm ${
                isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-white' : 'bg-gray-100 border-gray-300 text-gray-900'
              }`}>
              <option value="">All</option>
              <option value="has_alerts">Has Alerts</option>
              <option value="no_alerts">No Alerts</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <label className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Subnet:</label>
            <input value={subnetFilter} onChange={e => { setSubnetFilter(e.target.value); setDiscoveryPage(0); setSelectedIds(new Map()) }}
              maxLength={100} placeholder="All subnets" aria-label="Filter subnet"
              className={`px-2 py-1.5 rounded-lg border text-sm ${
                isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-white' : 'bg-gray-100 border-gray-300 text-gray-900'
              }`} />
          </div>
          {activeFilterCount > 0 && (
            <button onClick={() => { setRoleFilter(''); setAlertsFilter(''); setSubnetFilter(''); setDiscoveryPage(0); setSelectedIds(new Map()) }}
              className={`text-xs ${isDarkMode ? 'text-gray-400 hover:text-white' : 'text-gray-500 hover:text-gray-900'}`}>
              Clear filters
            </button>
          )}
        </div>
      )}

      {/* Bulk actions bar */}
      {bulkOutcome?.failed > 0 && (
        <div role="alert" className={`rounded-lg border p-3 text-sm ${isDarkMode ? 'border-amber-800 text-amber-300' : 'border-amber-300 text-amber-800'}`}>
          <p>{bulkOutcome.created} accepted; {bulkOutcome.failed} failed. Refresh and review changed discoveries before retrying.</p>
          <ul>{bulkOutcome.errors?.map(error => <li key={error.id}>Discovery {error.id}: {error.error}</li>)}</ul>
        </div>
      )}
      {selectedIds.size > 0 && (() => {
        const visiblePendingIds = new Set(pageItems.filter(d => d.status === 'pending').map(d => d.id))
        const hiddenSelected = [...selectedIds.keys()].filter(id => !visiblePendingIds.has(id)).length
        return (
        <div className={`flex items-center gap-3 p-3 rounded-lg border ${
          isDarkMode ? 'bg-teal-900/20 border-teal-600/30' : 'bg-teal-50 border-teal-200'
        }`}>
          <span className={`text-sm font-medium ${isDarkMode ? 'text-teal-300' : 'text-teal-700'}`}>
            <FiCheckSquare className="inline mr-1" /> {selectedIds.size} selected
            {hiddenSelected > 0 && (
              <span className={`ml-2 text-xs font-normal ${isDarkMode ? 'text-amber-300' : 'text-amber-700'}`}
                title="Some selected items are not visible on this page">
                ({hiddenSelected} not on this page)
              </span>
            )}
          </span>

          {(canBulk && canAccept && showBulkAcceptInput) ? (
            <div className="flex items-center gap-2">
              <input
                value={bulkLocation}
                onChange={e => setBulkLocation(e.target.value)}
                placeholder="Network Location"
                className={`px-3 py-1.5 rounded-lg border text-sm w-48 ${
                  isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-white' : 'bg-white border-gray-300 text-gray-900'
                }`}
              />
              <button onClick={handleBulkAccept} disabled={bulkAcceptMutation.isPending}
                className="px-3 py-1.5 rounded-lg bg-teal-500 text-white text-sm hover:bg-teal-600 disabled:opacity-50">
                {bulkAcceptMutation.isPending ? 'Adding...' : 'Confirm'}
              </button>
              <button onClick={() => setShowBulkAcceptInput(false)}
                className={`px-3 py-1.5 rounded-lg text-sm ${isDarkMode ? 'bg-[#2a2a2a] text-white' : 'bg-gray-200 text-gray-700'}`}>
                Cancel
              </button>
            </div>
          ) : (
            <>
              {canBulk && canAccept && (
                <button onClick={() => setShowBulkAcceptInput(true)}
                  className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-teal-500 text-white text-sm hover:bg-teal-600">
                  <FiCheck size={13} /> Accept All
                </button>
              )}
              {canBulk && canDismiss && (
                <button
                  onClick={handleBulkDismiss}
                  disabled={bulkDismissMutation.isPending}
                  className={`flex items-center gap-1 px-3 py-1.5 rounded-lg text-sm ${
                    isDarkMode ? 'bg-[#2a2a2a] text-gray-300 hover:bg-[#3a3a3a]' : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                  }`}
                >
                  <FiX size={13} /> Dismiss All
                </button>
              )}
              <button onClick={() => setSelectedIds(new Map())}
                className={`text-sm ${isDarkMode ? 'text-gray-400 hover:text-white' : 'text-gray-500 hover:text-gray-900'}`}>
                Clear selection
              </button>
            </>
          )}
        </div>
        )
      })()}

      {discoveriesError && (
        <p role="alert" className="text-sm text-amber-500">
          Could not load discoveries{discoveriesData ? '; showing previously loaded data' : ''}.{' '}
          <button onClick={() => refetchDiscoveries()} className="underline">Retry</button>
        </p>
      )}

      {/* Discovery Table */}
      {isLoading ? (
        <div className={`flex items-center justify-center py-20 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          <div className="text-center">
            <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-teal-500 mx-auto mb-4"></div>
            <p className="text-sm">Loading discoveries...</p>
          </div>
        </div>
      ) : discoveriesError && !discoveriesData ? null : pageItems.length === 0 ? (
        <div className={`text-center py-16 rounded-lg border ${
          isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
        }`}>
          <FiDatabase className={`mx-auto mb-3 ${isDarkMode ? 'text-gray-600' : 'text-gray-300'}`} size={48} />
          <p className={`text-lg font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
            {statusFilter === 'pending' ? 'No pending discoveries' : 'No discoveries found'}
          </p>
          {/* L2: echo active filters so empty state is context-aware */}
          {(searchTerm || activeFilterCount > 0) && (
            <p className={`text-sm mt-1 ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>
              Active filters:
              {searchTerm && <span className="ml-1 font-mono">search="{searchTerm}"</span>}
              {roleFilter && <span className="ml-1">role={ROLE_CONFIG[roleFilter]?.label || roleFilter}</span>}
              {alertsFilter && <span className="ml-1">alerts={alertsFilter === 'has_alerts' ? 'yes' : 'no'}</span>}
              {subnetFilter && <span className="ml-1 font-mono">subnet={subnetFilter}</span>}
              <button
                onClick={() => { setSearchTerm(''); setRoleFilter(''); setAlertsFilter(''); setSubnetFilter(''); setDiscoveryPage(0); setSelectedIds(new Map()) }}
                className={`ml-2 underline ${isDarkMode ? 'hover:text-white' : 'hover:text-gray-900'}`}
              >clear all</button>
            </p>
          )}
          <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
            {canRunDiscoveryScan ? 'Run a discovery scan to find devices from connected data sources' : user ? 'You do not have permission to run discovery scans' : 'You must be signed in to run discovery scans'}
          </p>
        </div>
      ) : (
        <div className={`rounded-lg border overflow-hidden ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className={isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}>
                  <th className={`px-3 py-2.5 text-left ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`} style={{ width: '3%' }}>
                    {canBulk && (
                      <input type="checkbox"
                        checked={allPageSelected}
                        onChange={toggleSelectAll}
                        className="w-4 h-4 cursor-pointer" />
                    )}
                  </th>
                  <SortHeader col="ip" label="IP Address" />
                  <SortHeader col="role" label="Role" />
                  <SortHeader col="os" label="OS" />
                  <SortHeader col="name" label="Name / DNS" />
                  <SortHeader col="connections" label="Connections" align="center" />
                  <th className={`px-3 py-2.5 text-left text-xs font-semibold uppercase tracking-wide ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Services</th>
                  <SortHeader col="alerts" label="Alerts" align="center" />
                  <SortHeader col="subnet" label="Subnet" />
                  <SortHeader col="last_seen" label="Last Seen" />
                  <SortHeader col="status" label="Status" align="center" />
                  <th className={`px-3 py-2.5 text-center text-xs font-semibold uppercase tracking-wide ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Actions</th>
                  <th style={{ width: '2%' }}></th>
                </tr>
              </thead>
              <tbody className={`divide-y ${isDarkMode ? 'divide-[#2a2a2a]' : 'divide-gray-100'}`}>
                {pageItems.map(disc => (
                  <DiscoveryRow
                    key={disc.id}
                    discovery={disc}
                    isDarkMode={isDarkMode}
                    onAccept={setAcceptingDiscovery}
                    onDismiss={setDismissingDiscovery}
                    onReEnrich={(id) => toast.promise(reEnrichMutation.mutateAsync(id), {
                      loading: `Re-enriching ${disc.ip_address}…`,
                      success: data => `Re-enriched: ${data.enrichment_agents?.length || 0} agents ran`,
                      error: err => `Re-enrich failed: ${err.response?.data?.detail || err.message}`,
                    })}
                    onAiClassify={(id) => toast.promise(aiClassifyMutation.mutateAsync(id), {
                      loading: `AI is classifying ${disc.ip_address}…`,
                      success: data => {
                        const aiType = data.ai_classification?.device_type || 'unknown'
                        const confidence = Math.round((data.ai_classification?.confidence || 0) * 100)
                        return `AI classification: ${aiType} (${confidence}% confidence)`
                      },
                      error: err => `AI classification failed: ${err.response?.data?.detail || err.message}`,
                    })}
                    reEnrichPending={reEnrichMutation.isPending && reEnrichMutation.variables === disc.id}
                    aiClassifyPending={aiClassifyMutation.isPending && aiClassifyMutation.variables === disc.id}
                    isSelected={selectedIds.has(disc.id)}
                    onToggleSelect={toggleSelect}
                    canBulk={canBulk}
                    canAccept={canAccept}
                    canDismiss={canDismiss}
                    canReEnrich={canReEnrich}
                  />
                ))}
              </tbody>
            </table>
          </div>
          <div className={`px-4 py-2 text-xs flex items-center justify-between ${isDarkMode ? 'text-gray-500 bg-[#1a1a1a] border-t border-[#2a2a2a]' : 'text-gray-400 bg-gray-50 border-t border-gray-200'}`}>
            <span>Showing {discoveryPage * DISCOVERY_PAGE_SIZE + 1}–{discoveryPage * DISCOVERY_PAGE_SIZE + pageItems.length} of {totalDiscoveries} discoveries</span>
            {totalDiscoveries > DISCOVERY_PAGE_SIZE && (
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setDiscoveryPage(p => Math.max(0, p - 1))}
                  disabled={discoveryPage === 0}
                  className={`px-2 py-1 rounded text-xs ${discoveryPage === 0 ? 'opacity-40 cursor-not-allowed' : 'hover:bg-gray-700/50 cursor-pointer'}`}
                >
                  ← Prev
                </button>
                <span>Page {discoveryPage + 1} of {Math.ceil(totalDiscoveries / DISCOVERY_PAGE_SIZE)}</span>
                <button
                  onClick={() => setDiscoveryPage(p => Math.min(Math.ceil(totalDiscoveries / DISCOVERY_PAGE_SIZE) - 1, p + 1))}
                  disabled={(discoveryPage + 1) * DISCOVERY_PAGE_SIZE >= totalDiscoveries}
                  className={`px-2 py-1 rounded text-xs ${(discoveryPage + 1) * DISCOVERY_PAGE_SIZE >= totalDiscoveries ? 'opacity-40 cursor-not-allowed' : 'hover:bg-gray-700/50 cursor-pointer'}`}
                >
                  Next →
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Accept Modal */}
      {acceptingDiscovery && (
        <AcceptModal
          discovery={acceptingDiscovery}
          isDarkMode={isDarkMode}
          onAccept={(data) => acceptMutation.mutate(data)}
          onClose={() => setAcceptingDiscovery(null)}
        />
      )}

      {/* Dismiss Modal */}
      {dismissingDiscovery && (
        <DismissModal
          discovery={dismissingDiscovery}
          isDarkMode={isDarkMode}
          isPending={dismissMutation.isPending}
          onDismiss={(id, reason) => toast.promise(dismissMutation.mutateAsync({ id, reason }), {
            loading: `Dismissing ${dismissingDiscovery.ip_address}…`,
            success: 'Discovery dismissed',
            error: err => `Dismiss failed: ${err.response?.data?.detail || err.message}`,
          })}
          onClose={() => setDismissingDiscovery(null)}
        />
      )}
    </div>
  )
}
