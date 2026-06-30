import React, { useMemo, useState } from 'react'
import { FiServer, FiGlobe, FiShield, FiActivity, FiMonitor, FiAlertTriangle, FiChevronRight, FiLayers, FiCpu, FiWifi, FiMapPin, FiPlus, FiTrash2, FiEdit2 } from 'react-icons/fi'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { useTheme } from '../../contexts/ThemeContext'
import { useConfirm } from '../../hooks/useConfirm'
import Modal from '../common/Modal'
import { ipToNumber, isIPInSubnet } from '../../utils/ipam'
import { getIPAMLocations, createIPAMLocation, updateIPAMLocation, deleteIPAMLocation, createIPAMEntry, expandIPAMSubnet } from '../../api/client'
import { NETWORK_DEVICE_TYPES, CRITICALITY_COLORS } from './ipamShared'

const ZONE_COLORS = {
  dmz:        { bg: 'bg-red-500/15', text: 'text-red-400', icon: '\u{1F534}' },
  external:   { bg: 'bg-orange-500/15', text: 'text-orange-400', icon: '\u{1F7E0}' },
  internal:   { bg: 'bg-blue-500/15', text: 'text-blue-400', icon: '\u{1F535}' },
  management: { bg: 'bg-purple-500/15', text: 'text-purple-400', icon: '\u{1F7E3}' },
  guest:      { bg: 'bg-yellow-500/15', text: 'text-yellow-400', icon: '\u{1F7E1}' },
  restricted: { bg: 'bg-pink-500/15', text: 'text-pink-400', icon: '\u{1F534}' },
}

const DEVICE_TYPE_ICONS = {
  'Server': FiServer,
  'Client': FiMonitor,
  'Router': FiWifi,
  'Switch': FiLayers,
  'Mobile Device': FiCpu,
}

export default function IPAMDashboard({ entries, allInterfaces, onNavigate }) {
  const { isDarkMode } = useTheme()

  const stats = useMemo(() => {
    if (!entries?.length) return null

    const totalEntries = entries.length
    const subnets = entries.filter(e => e.network?.includes('/'))
    const devices = entries.filter(e => !e.network?.includes('/'))
    const totalDevices = devices.length
    const totalSubnets = subnets.length

    // Location grouping
    const locationMap = {}
    entries.forEach(e => {
      const loc = e.network_location || 'Unknown'
      if (!locationMap[loc]) locationMap[loc] = { subnets: [], devices: [], entries: [] }
      locationMap[loc].entries.push(e)
      if (e.network?.includes('/')) locationMap[loc].subnets.push(e)
      else locationMap[loc].devices.push(e)
    })

    // Coverage stats (devices only)
    const coverageFields = ['has_elastic', 'has_hx', 'has_sysmon', 'has_vuln_scan', 'has_ktc']
    const coverageCounts = {}
    coverageFields.forEach(f => { coverageCounts[f] = 0 })
    let coverableDevices = 0 // devices that CAN have coverage (non-network)

    devices.forEach(d => {
      const isNetDev = NETWORK_DEVICE_TYPES.has(d.device_type)
      if (!isNetDev) {
        coverableDevices++
        if (d.has_elastic) coverageCounts.has_elastic++
        if (d.has_hx) coverageCounts.has_hx++
        if (d.has_sysmon) coverageCounts.has_sysmon++
      }
      if (d.has_vuln_scan) coverageCounts.has_vuln_scan++
      if (d.has_ktc) coverageCounts.has_ktc++
    })

    // Overall coverage: % of devices with at least one monitoring agent
    const devicesWithAnyCoverage = devices.filter(d => {
      const isNetDev = NETWORK_DEVICE_TYPES.has(d.device_type)
      if (isNetDev) return d.has_vuln_scan || d.has_ktc
      return d.has_elastic || d.has_hx || d.has_sysmon || d.has_vuln_scan || d.has_ktc
    }).length
    const overallCoverage = totalDevices > 0 ? Math.round((devicesWithAnyCoverage / totalDevices) * 100) : 0
    const uncoveredDevices = totalDevices - devicesWithAnyCoverage

    // Criticality breakdown
    const criticalityMap = { critical: 0, high: 0, medium: 0, low: 0 }
    entries.forEach(e => {
      const c = e.criticality || 'medium'
      if (criticalityMap[c] !== undefined) criticalityMap[c]++
    })

    // Zone breakdown
    const zoneMap = {}
    entries.forEach(e => {
      const z = e.security_zone || 'internal'
      zoneMap[z] = (zoneMap[z] || 0) + 1
    })

    // Device type breakdown (devices only)
    const deviceTypeMap = {}
    devices.forEach(d => {
      const t = d.device_type || 'Unknown'
      deviceTypeMap[t] = (deviceTypeMap[t] || 0) + 1
    })

    // OS breakdown (devices only)
    const osMap = {}
    devices.forEach(d => {
      const o = d.os || 'Unknown'
      if (o && o !== 'Unknown') osMap[o] = (osMap[o] || 0) + 1
    })

    return {
      totalEntries, totalDevices, totalSubnets, overallCoverage, uncoveredDevices,
      coverageCounts, coverableDevices, criticalityMap, zoneMap, deviceTypeMap, osMap,
      locationMap, totalInterfaces: allInterfaces?.length || 0
    }
  }, [entries, allInterfaces])

  if (!stats) {
    return (
      <div className={`flex items-center justify-center py-20 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
        <p className="text-sm">No IPAM data available.</p>
      </div>
    )
  }

  const cardBase = `rounded-xl border p-3 transition-all ${
    isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200 shadow-sm'
  }`

  const StatCard = ({ icon: Icon, label, value, sub, color = 'text-teal-400', onClick }) => (
    <div className={`${cardBase} ${onClick ? 'cursor-pointer hover:border-teal-500/50 hover:shadow-lg' : ''}`} onClick={onClick}>
      <div className="flex items-center gap-2">
        <div className={`p-1.5 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
          <Icon size={16} className={color} />
        </div>
        <div className="min-w-0 flex-1">
          <p className={`text-lg font-bold leading-tight ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{value}</p>
          <p className={`text-[10px] leading-tight ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{label}</p>
        </div>
      </div>
      {sub && <p className={`mt-1 text-[10px] ${isDarkMode ? 'text-gray-400' : 'text-gray-400'}`}>{sub}</p>}
    </div>
  )

  const CoverageBar = ({ label, count, total, color }) => {
    const pct = total > 0 ? Math.round((count / total) * 100) : 0
    return (
      <div className="space-y-0.5">
        <div className="flex items-center justify-between">
          <span className={`text-[11px] ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{label}</span>
          <span className={`text-[11px] font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{count}/{total} ({pct}%)</span>
        </div>
        <div className={`h-1.5 rounded-full ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-100'}`}>
          <div className={`h-1.5 rounded-full transition-all ${color}`} style={{ width: `${pct}%` }} />
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-3">
      {/* Summary Cards Row */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-5 gap-2">
        <StatCard icon={FiServer} label="Total Devices" value={stats.totalDevices} sub={`${stats.totalSubnets} subnets`} />
        <StatCard icon={FiGlobe} label="Networks" value={stats.totalSubnets} sub={`${Object.keys(stats.locationMap).length} locations`} />
        <StatCard
          icon={FiShield}
          label="Coverage"
          value={`${stats.overallCoverage}%`}
          sub={stats.uncoveredDevices > 0 ? `${stats.uncoveredDevices} unmonitored` : 'All monitored'}
          color={stats.overallCoverage >= 80 ? 'text-green-400' : stats.overallCoverage >= 50 ? 'text-yellow-400' : 'text-red-400'}
        />
        <StatCard icon={FiActivity} label="Interfaces" value={stats.totalInterfaces} sub="Device interfaces" color="text-blue-400" />
        <StatCard
          icon={FiAlertTriangle}
          label="Critical Assets"
          value={stats.criticalityMap.critical}
          sub={`${stats.criticalityMap.high} high priority`}
          color="text-red-400"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        {/* Monitoring Coverage Panel */}
        <div className={cardBase}>
          <h3 className={`text-xs font-semibold mb-2 flex items-center gap-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
            <FiShield size={12} className="text-teal-500" /> Monitoring Coverage
          </h3>
          <div className="space-y-1.5">
            <CoverageBar label="Elastic Agent" count={stats.coverageCounts.has_elastic} total={stats.coverableDevices} color="bg-teal-500" />
            <CoverageBar label="HX Agent" count={stats.coverageCounts.has_hx} total={stats.coverableDevices} color="bg-blue-500" />
            <CoverageBar label="Sysmon" count={stats.coverageCounts.has_sysmon} total={stats.coverableDevices} color="bg-amber-500" />
            <CoverageBar label="Vuln Scan" count={stats.coverageCounts.has_vuln_scan} total={stats.totalDevices} color="bg-purple-500" />
            <CoverageBar label="KTC" count={stats.coverageCounts.has_ktc} total={stats.totalDevices} color="bg-cyan-500" />
          </div>
        </div>

        {/* Criticality Breakdown */}
        <div className={cardBase}>
          <h3 className={`text-xs font-semibold mb-2 flex items-center gap-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
            <FiAlertTriangle size={12} className="text-orange-500" /> Criticality Distribution
          </h3>
          <div className="space-y-1">
            {Object.entries(stats.criticalityMap).map(([level, count]) => {
              const colors = CRITICALITY_COLORS[level] || CRITICALITY_COLORS.medium
              const pct = stats.totalEntries > 0 ? Math.round((count / stats.totalEntries) * 100) : 0
              return (
                <div key={level} className="flex items-center gap-2">
                  <span className={`text-[11px] font-medium w-12 capitalize ${colors.text}`}>{level}</span>
                  <div className={`flex-1 h-3.5 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-100'}`}>
                    <div className={`h-3.5 rounded ${colors.bar} flex items-center px-2 transition-all`} style={{ width: `${Math.max(pct, 2)}%` }}>
                      {pct > 10 && <span className="text-[9px] font-medium text-white">{count}</span>}
                    </div>
                  </div>
                  {pct <= 10 && <span className={`text-[11px] ${isDarkMode ? 'text-gray-300' : 'text-gray-400'}`}>{count}</span>}
                </div>
              )
            })}
          </div>

          {/* Device Types */}
          <h3 className={`text-xs font-semibold mt-3 mb-1.5 flex items-center gap-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
            <FiCpu size={12} className="text-blue-500" /> Device Types
          </h3>
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(stats.deviceTypeMap).sort((a, b) => b[1] - a[1]).map(([type, count]) => {
              const TypeIcon = DEVICE_TYPE_ICONS[type] || FiServer
              return (
                <div key={type} className={`flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] ${
                  isDarkMode ? 'bg-[#1a1a1a] text-gray-300' : 'bg-gray-50 text-gray-700'
                }`}>
                  <TypeIcon size={10} className="text-teal-500" />
                  <span>{type}</span>
                  <span className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{count}</span>
                </div>
              )
            })}
          </div>
        </div>

        {/* Zone Breakdown */}
        <div className={cardBase}>
          <h3 className={`text-xs font-semibold mb-2 flex items-center gap-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
            <FiGlobe size={12} className="text-purple-500" /> Security Zones
          </h3>
          <div className="space-y-1">
            {Object.entries(stats.zoneMap).sort((a, b) => b[1] - a[1]).map(([zone, count]) => {
              const colors = ZONE_COLORS[zone] || { bg: 'bg-gray-500/15', text: 'text-gray-400', icon: 'u{26AA}' }
              const pct = stats.totalEntries > 0 ? Math.round((count / stats.totalEntries) * 100) : 0
              return (
                <div key={zone} className={`flex items-center gap-2 px-2 py-1 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                  <span className="text-xs">{colors.icon}</span>
                  <span className={`text-[11px] font-medium capitalize flex-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{zone}</span>
                  <span className={`text-[11px] font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{count}</span>
                  <span className={`text-[9px] ${isDarkMode ? 'text-gray-400' : 'text-gray-400'}`}>{pct}%</span>
                </div>
              )
            })}
          </div>

          {/* OS Breakdown */}
          {Object.keys(stats.osMap).length > 0 && (
            <>
              <h3 className={`text-xs font-semibold mt-3 mb-1.5 flex items-center gap-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
                <FiMonitor size={12} className="text-indigo-500" /> Operating Systems
              </h3>
              <div className="space-y-0.5">
                {Object.entries(stats.osMap).sort((a, b) => b[1] - a[1]).map(([os, count]) => (
                  <div key={os} className="flex items-center justify-between">
                    <span className={`text-[11px] ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{os}</span>
                    <span className={`text-[11px] font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{count}</span>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </div>

      {/* Location > Subnet Explorer */}
      <LocationSubnetExplorer
        stats={stats}
        isDarkMode={isDarkMode}
        cardBase={cardBase}
        onNavigate={onNavigate}
      />
    </div>
  )
}

function LocationSubnetExplorer({ stats, isDarkMode, cardBase, onNavigate }) {
  const queryClient = useQueryClient()
  const confirm = useConfirm()

  // Fetch locations from DB (includes empty locations not in stats.locationMap)
  const { data: dbLocations = [] } = useQuery({
    queryKey: ['ipam-locations'],
    queryFn: getIPAMLocations,
    staleTime: 30000,
  })

  // Merge DB locations with entry-derived stats
  const mergedLocations = useMemo(() => {
    const result = []
    const seenNames = new Set()
    dbLocations.forEach(loc => {
      seenNames.add(loc.name)
      const entryData = stats.locationMap[loc.name]
      result.push({
        name: loc.name, id: loc.id, description: loc.description,
        site_type: loc.site_type, contact: loc.contact,
        devices: entryData?.devices || [], subnets: entryData?.subnets || [], entries: entryData?.entries || [],
      })
    })
    Object.entries(stats.locationMap).forEach(([name, data]) => {
      if (!seenNames.has(name)) {
        result.push({ name, id: null, devices: data.devices, subnets: data.subnets, entries: data.entries })
      }
    })
    return result.sort((a, b) => (a.name || '').localeCompare(b.name || '', undefined, { sensitivity: 'base' }))
  }, [dbLocations, stats.locationMap])

  const [selectedLocation, setSelectedLocation] = useState(mergedLocations[0]?.name || null)
  const [showAddLocation, setShowAddLocation] = useState(false)
  const [showAddSubnet, setShowAddSubnet] = useState(false)
  const [newLocName, setNewLocName] = useState('')
  const [newLocDesc, setNewLocDesc] = useState('')
  const [newLocSiteType, setNewLocSiteType] = useState('office')
  const [newLocContact, setNewLocContact] = useState('')
  const [newSubnetCIDR, setNewSubnetCIDR] = useState('')
  const [newSubnetName, setNewSubnetName] = useState('')
  const [newSubnetVlan, setNewSubnetVlan] = useState('')
  const [showEditLocation, setShowEditLocation] = useState(false)
  const [editLocName, setEditLocName] = useState('')
  const [editLocDesc, setEditLocDesc] = useState('')
  const [editLocSiteType, setEditLocSiteType] = useState('office')
  const [editLocContact, setEditLocContact] = useState('')

  const selectedData = useMemo(() => mergedLocations.find(l => l.name === selectedLocation) || null, [mergedLocations, selectedLocation])
  const selectedDbLoc = useMemo(() => dbLocations.find(l => l.name === selectedLocation) || null, [dbLocations, selectedLocation])

  const subnetDetails = useMemo(() => {
    if (!selectedData) return []
    return selectedData.subnets.map(sub => {
      const children = selectedData.devices.filter(d => isIPInSubnet(d.network, sub.network))
      const coveredCount = children.filter(d => {
        const isNet = NETWORK_DEVICE_TYPES.has(d.device_type)
        if (isNet) return d.has_vuln_scan || d.has_ktc
        return d.has_elastic || d.has_hx || d.has_sysmon || d.has_vuln_scan || d.has_ktc
      }).length
      const covPct = children.length > 0 ? Math.round((coveredCount / children.length) * 100) : 0
      return { subnet: sub, childCount: children.length, coveredCount, covPct }
    }).sort((a, b) => b.childCount - a.childCount)
  }, [selectedData])

  const standaloneCount = useMemo(() => {
    if (!selectedData) return 0
    const subnetted = new Set()
    selectedData.subnets.forEach(sub => {
      selectedData.devices.forEach(d => { if (isIPInSubnet(d.network, sub.network)) subnetted.add(d.id) })
    })
    return selectedData.devices.filter(d => !subnetted.has(d.id)).length
  }, [selectedData])

  const locStats = useMemo(() => {
    if (!selectedData) return null
    const devCount = selectedData.devices.length
    const coveredCount = selectedData.devices.filter(d => {
      const isNet = NETWORK_DEVICE_TYPES.has(d.device_type)
      if (isNet) return d.has_vuln_scan || d.has_ktc
      return d.has_elastic || d.has_hx || d.has_sysmon || d.has_vuln_scan || d.has_ktc
    }).length
    const covPct = devCount > 0 ? Math.round((coveredCount / devCount) * 100) : 0
    const critCount = selectedData.entries.filter(e => e.criticality === 'critical').length
    return { devCount, covPct, critCount, subCount: selectedData.subnets.length }
  }, [selectedData])

  // Mutations
  const createLocMutation = useMutation({
    mutationFn: createIPAMLocation,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['ipam-locations'] })
      toast.success(`Location "${data.name}" created`)
      setSelectedLocation(data.name)
      setShowAddLocation(false)
      setNewLocName(''); setNewLocDesc(''); setNewLocSiteType('office'); setNewLocContact('')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to create location'),
  })

  const deleteLocMutation = useMutation({
    mutationFn: deleteIPAMLocation,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-locations'] })
      toast.success('Location deleted')
      setSelectedLocation(mergedLocations[0]?.name || null)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Cannot delete location with entries'),
  })

  const editLocMutation = useMutation({
    mutationFn: updateIPAMLocation,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['ipam-locations'] })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      toast.success(`Location "${data.name}" updated`)
      setShowEditLocation(false)
      // If the name changed, follow it so the right-side detail keeps the same row selected
      if (data?.name && data.name !== selectedLocation) {
        setSelectedLocation(data.name)
      }
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to update location'),
  })

  const addSubnetMutation = useMutation({
    mutationFn: async ({ network, network_location, system_name, vlan }) => {
      await expandIPAMSubnet({ network, network_location, system_name, vlan })
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-locations'] })
      toast.success('Subnet added')
      setShowAddSubnet(false)
      setNewSubnetCIDR(''); setNewSubnetName(''); setNewSubnetVlan('')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to add subnet'),
  })

  const handleCreateLocation = (e) => {
    e.preventDefault()
    if (!newLocName.trim()) return
    createLocMutation.mutate({ name: newLocName.trim(), description: newLocDesc.trim() || null, site_type: newLocSiteType, contact: newLocContact.trim() || null })
  }

  const openEditLocation = () => {
    if (!selectedDbLoc) return
    setEditLocName(selectedDbLoc.name || '')
    setEditLocDesc(selectedDbLoc.description || '')
    setEditLocSiteType(selectedDbLoc.site_type || 'office')
    setEditLocContact(selectedDbLoc.contact || '')
    setShowEditLocation(true)
  }

  const handleUpdateLocation = (e) => {
    e.preventDefault()
    if (!selectedDbLoc || !editLocName.trim()) return
    editLocMutation.mutate({
      id: selectedDbLoc.id,
      name: editLocName.trim(),
      description: editLocDesc.trim() || null,
      site_type: editLocSiteType,
      contact: editLocContact.trim() || null,
    })
  }

  const handleDeleteLocation = async () => {
    if (!selectedDbLoc) return
    const entryCount = selectedData?.entries?.length || 0
    if (entryCount > 0) {
      toast.error(`Cannot delete "${selectedDbLoc.name}" — it still has ${entryCount} entr${entryCount === 1 ? 'y' : 'ies'}. Remove or reassign them first.`)
      return
    }
    const ok = await confirm({
      title: 'Delete location?',
      message: `Remove "${selectedDbLoc.name}"? This cannot be undone.`,
      severity: 'danger',
      confirmLabel: 'Delete',
    })
    if (ok) deleteLocMutation.mutate(selectedDbLoc.id)
  }

  const handleAddSubnet = (e) => {
    e.preventDefault()
    if (!newSubnetCIDR.trim() || !selectedLocation) return
    if (!newSubnetCIDR.includes('/')) { toast.error('Enter a valid CIDR (e.g. 10.0.1.0/24)'); return }
    addSubnetMutation.mutate({ network: newSubnetCIDR.trim(), network_location: selectedLocation, system_name: newSubnetName.trim() || null, vlan: newSubnetVlan ? parseInt(newSubnetVlan) : null })
  }

  const inputClass = `w-full px-3 py-2 rounded-lg border text-sm outline-none transition-colors ${
    isDarkMode ? 'bg-[#1a1a1a] border-[#333] text-white placeholder-gray-600 focus:border-teal-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400 focus:border-teal-500'
  }`

  const SITE_TYPES = ['office', 'datacenter', 'remote', 'lab', 'field', 'other']

  return (
    <div>
      <div className="flex items-center justify-between mb-3">
        <h3 className={`text-sm font-semibold ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
          Locations ({mergedLocations.length})
        </h3>
        <button onClick={() => setShowAddLocation(true)} className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-teal-600 text-white hover:bg-teal-700 transition-colors">
          <FiPlus size={12} /> Add Location
        </button>
      </div>

      {/* Add Location Modal */}
      <Modal isOpen={showAddLocation} onClose={() => setShowAddLocation(false)} title="New Location" size="md">
        <form onSubmit={handleCreateLocation} className="space-y-3">
          <div>
            <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Name *</label>
            <input className={inputClass} value={newLocName} onChange={e => setNewLocName(e.target.value)} placeholder="e.g. BLDG 1549" autoFocus required />
          </div>
          <div>
            <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Description</label>
            <input className={inputClass} value={newLocDesc} onChange={e => setNewLocDesc(e.target.value)} placeholder="Optional description" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Site Type</label>
              <select className={inputClass} value={newLocSiteType} onChange={e => setNewLocSiteType(e.target.value)}>
                {SITE_TYPES.map(t => <option key={t} value={t}>{t.charAt(0).toUpperCase() + t.slice(1)}</option>)}
              </select>
            </div>
            <div>
              <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Contact</label>
              <input className={inputClass} value={newLocContact} onChange={e => setNewLocContact(e.target.value)} placeholder="POC name" />
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setShowAddLocation(false)} className={`px-4 py-2 rounded-lg text-sm ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-100'}`}>Cancel</button>
            <button type="submit" disabled={createLocMutation.isPending} className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50">
              {createLocMutation.isPending ? 'Creating...' : 'Create Location'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Edit Location Modal */}
      <Modal isOpen={showEditLocation && !!selectedDbLoc} onClose={() => setShowEditLocation(false)} title="Edit Location" size="md">
        {selectedDbLoc && (
          <form onSubmit={handleUpdateLocation} className="space-y-3">
            {editLocName.trim() !== (selectedDbLoc.name || '') && (
              <div className={`flex items-start gap-2 p-2.5 rounded-lg border text-xs ${isDarkMode ? 'bg-yellow-500/10 border-yellow-500/30 text-yellow-300' : 'bg-yellow-50 border-yellow-300 text-yellow-800'}`}>
                <FiAlertTriangle size={14} className="flex-shrink-0 mt-0.5" />
                <span>Renaming will rewrite the <strong>network_location</strong> on every entry currently assigned to “{selectedDbLoc.name}”.</span>
              </div>
            )}
            <div>
              <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Name *</label>
              <input className={inputClass} value={editLocName} onChange={e => setEditLocName(e.target.value)} autoFocus required />
            </div>
            <div>
              <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Description</label>
              <input className={inputClass} value={editLocDesc} onChange={e => setEditLocDesc(e.target.value)} placeholder="Optional description" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Site Type</label>
                <select className={inputClass} value={editLocSiteType} onChange={e => setEditLocSiteType(e.target.value)}>
                  {SITE_TYPES.map(t => <option key={t} value={t}>{t.charAt(0).toUpperCase() + t.slice(1)}</option>)}
                </select>
              </div>
              <div>
                <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Contact</label>
                <input className={inputClass} value={editLocContact} onChange={e => setEditLocContact(e.target.value)} placeholder="POC name" />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowEditLocation(false)} className={`px-4 py-2 rounded-lg text-sm ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-100'}`}>Cancel</button>
              <button type="submit" disabled={editLocMutation.isPending} className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50">
                {editLocMutation.isPending ? 'Saving...' : 'Save Changes'}
              </button>
            </div>
          </form>
        )}
      </Modal>

      {/* Add Subnet Modal */}
      <Modal isOpen={showAddSubnet && !!selectedLocation} onClose={() => setShowAddSubnet(false)} title="Add Subnet" subtitle={selectedLocation ? `to ${selectedLocation}` : null} size="md">
        <form onSubmit={handleAddSubnet} className="space-y-3">
          <div>
            <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>CIDR Network *</label>
            <input className={inputClass} value={newSubnetCIDR} onChange={e => setNewSubnetCIDR(e.target.value)} placeholder="e.g. 10.0.1.0/24" autoFocus required />
          </div>
          <div>
            <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Subnet Name</label>
            <input className={inputClass} value={newSubnetName} onChange={e => setNewSubnetName(e.target.value)} placeholder="e.g. Server Subnet" />
          </div>
          <div>
            <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>VLAN</label>
            <input type="number" className={inputClass} value={newSubnetVlan} onChange={e => setNewSubnetVlan(e.target.value)} placeholder="e.g. 100" min="1" max="4094" />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setShowAddSubnet(false)} className={`px-4 py-2 rounded-lg text-sm ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-100'}`}>Cancel</button>
            <button type="submit" disabled={addSubnetMutation.isPending} className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50">
              {addSubnetMutation.isPending ? 'Adding...' : 'Add Subnet'}
            </button>
          </div>
        </form>
      </Modal>

      <div className={`flex gap-0 rounded-xl border overflow-hidden ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`} style={{ height: '480px' }}>
        {/* Left: Scrollable location list */}
        <div className={`w-72 shrink-0 overflow-y-auto border-r ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          {mergedLocations.map((loc) => {
            const isSelected = loc.name === selectedLocation
            const devCount = loc.devices.length
            const subCount = loc.subnets.length
            const coveredCount = loc.devices.filter(d => {
              const isNet = NETWORK_DEVICE_TYPES.has(d.device_type)
              if (isNet) return d.has_vuln_scan || d.has_ktc
              return d.has_elastic || d.has_hx || d.has_sysmon || d.has_vuln_scan || d.has_ktc
            }).length
            const covPct = devCount > 0 ? Math.round((coveredCount / devCount) * 100) : 0
            const isEmpty = loc.entries.length === 0

            return (
              <button
                key={loc.name}
                onClick={() => setSelectedLocation(loc.name)}
                className={`w-full text-left px-4 py-3 border-b transition-colors ${
                  isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'
                } ${isSelected
                  ? isDarkMode ? 'bg-teal-500/10 border-l-2 border-l-teal-500' : 'bg-teal-50 border-l-2 border-l-teal-500'
                  : isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className={`text-sm font-medium truncate pr-2 ${
                    isSelected ? (isDarkMode ? 'text-teal-400' : 'text-teal-700') : (isDarkMode ? 'text-gray-200' : 'text-gray-800')
                  }`}>{loc.name}</span>
                  {isEmpty
                    ? <span className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-yellow-500/15 text-yellow-500' : 'bg-yellow-100 text-yellow-700'}`}>Empty</span>
                    : <span className={`text-xs shrink-0 ${isDarkMode ? 'text-gray-400' : 'text-gray-400'}`}>{devCount}</span>
                  }
                </div>
                {!isEmpty && (() => {
                  const orphanCount = (() => {
                    const subnetted = new Set()
                    loc.subnets.forEach(sub => {
                      loc.devices.forEach(d => { if (isIPInSubnet(d.network, sub.network)) subnetted.add(d.id) })
                    })
                    return loc.devices.filter(d => !subnetted.has(d.id)).length
                  })()
                  return (
                    <div className="flex items-center gap-2 mt-1">
                      <div className={`flex-1 h-1 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-100'}`}>
                        <div className={`h-1 rounded-full ${covPct >= 80 ? 'bg-green-500' : covPct >= 50 ? 'bg-yellow-500' : 'bg-red-500'}`} style={{ width: `${covPct}%` }} />
                      </div>
                      <span className={`text-[10px] ${isDarkMode ? 'text-gray-400' : 'text-gray-400'}`}>{subCount}s</span>
                      {orphanCount > 0 && (
                        <span className={`text-[10px] px-1 py-0 rounded ${isDarkMode ? 'bg-amber-500/15 text-amber-500' : 'bg-amber-100 text-amber-700'}`}>{orphanCount}?</span>
                      )}
                    </div>
                  )
                })()}
                {loc.site_type && loc.site_type !== 'office' && (
                  <span className={`text-[10px] mt-0.5 inline-block ${isDarkMode ? 'text-gray-400' : 'text-gray-400'}`}>{loc.site_type}</span>
                )}
              </button>
            )
          })}
        </div>

        {/* Right: Subnet detail for selected location */}
        <div className="flex-1 overflow-y-auto p-4">
          {selectedLocation && selectedData ? (
            <>
              <div className="flex items-center justify-between mb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <FiMapPin size={16} className="text-teal-500" />
                    <h4 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{selectedLocation}</h4>
                  </div>
                  {selectedDbLoc?.description && (
                    <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{selectedDbLoc.description}</p>
                  )}
                  <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    {locStats?.devCount || 0} devices · {locStats?.subCount || 0} subnets{locStats?.devCount > 0 ? ` · ${locStats.covPct}% coverage` : ''}
                    {locStats?.critCount > 0 && <span className="text-red-400 ml-2">· {locStats.critCount} critical</span>}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button onClick={() => setShowAddSubnet(true)} className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-teal-600 text-white hover:bg-teal-700 transition-colors">
                    <FiPlus size={12} /> Add Subnet
                  </button>
                  {selectedData.entries.length > 0 && (
                    <button onClick={() => onNavigate({ level: 'location', location: selectedLocation })} className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${isDarkMode ? 'bg-teal-500/15 text-teal-400 hover:bg-teal-500/25' : 'bg-teal-50 text-teal-700 hover:bg-teal-100'}`}>
                      View All <FiChevronRight size={12} />
                    </button>
                  )}
                  {selectedDbLoc && (
                    <button onClick={openEditLocation}
                      className={`flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs transition-colors ${isDarkMode ? 'text-gray-300 hover:bg-[#1a1a1a]' : 'text-gray-600 hover:bg-gray-100'}`}
                      title="Edit location">
                      <FiEdit2 size={12} />
                    </button>
                  )}
                  {selectedDbLoc && (
                    <button onClick={handleDeleteLocation}
                      disabled={deleteLocMutation.isPending}
                      className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs text-red-400 hover:bg-red-500/10 transition-colors disabled:opacity-50"
                      title={selectedData.entries.length > 0 ? `Cannot delete \u2014 ${selectedData.entries.length} entr${selectedData.entries.length === 1 ? 'y' : 'ies'} still assigned` : 'Delete location'}>
                      <FiTrash2 size={12} />
                    </button>
                  )}
                </div>
              </div>

              {subnetDetails.length > 0 ? (
                <div className="flex flex-col gap-2">
                  {subnetDetails.map(({ subnet, childCount, coveredCount, covPct }) => (
                    <button key={subnet.id} onClick={() => onNavigate({ level: 'subnet', location: selectedLocation, subnet })}
                      className={`w-full text-left px-4 py-3 rounded-lg border transition-all group flex items-center gap-4 ${isDarkMode ? 'bg-[#111] border-[#2a2a2a] hover:border-teal-500/50 hover:bg-[#151515]' : 'bg-white border-gray-200 hover:border-teal-300 hover:shadow-sm'}`}>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-3 mb-1">
                          <span className={`text-sm font-mono font-semibold ${isDarkMode ? 'text-gray-100' : 'text-gray-800'}`}>{subnet.network}</span>
                          {subnet.system_name && <span className={`text-xs truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{subnet.system_name}</span>}
                        </div>
                        <div className="flex items-center gap-3">
                          <span className={`text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>{childCount} device{childCount !== 1 ? 's' : ''} · {coveredCount} covered</span>
                          <div className="flex items-center gap-2 flex-1 max-w-xs">
                            <div className={`flex-1 h-1.5 rounded-full ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-100'}`}>
                              <div className={`h-1.5 rounded-full transition-all ${covPct >= 80 ? 'bg-green-500' : covPct >= 50 ? 'bg-yellow-500' : covPct > 0 ? 'bg-red-500' : 'bg-gray-600'}`} style={{ width: `${Math.max(covPct, childCount > 0 ? 2 : 0)}%` }} />
                            </div>
                            <span className={`text-xs font-medium ${covPct >= 80 ? 'text-green-400' : covPct >= 50 ? 'text-yellow-400' : covPct > 0 ? 'text-red-400' : isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{covPct}%</span>
                          </div>
                        </div>
                        {(subnet.gateway || subnet.dhcp_enabled || subnet.dns_primary) && (
                          <div className="flex items-center gap-2 mt-1 flex-wrap">
                            {subnet.gateway && <span className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-teal-400' : 'bg-teal-50 text-teal-600'}`}>GW {subnet.gateway}</span>}
                            {subnet.dhcp_enabled && <span className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-green-400' : 'bg-green-50 text-green-600'}`}>DHCP</span>}
                            {subnet.dns_primary && <span className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-purple-400' : 'bg-purple-50 text-purple-600'}`}>DNS</span>}
                          </div>
                        )}
                      </div>
                      <FiChevronRight size={14} className={`shrink-0 transition-transform group-hover:translate-x-0.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} />
                    </button>
                  ))}
                </div>
              ) : (
                <div className={`flex flex-col items-center justify-center py-12 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  <FiGlobe size={32} className="mb-3 opacity-30" />
                  <p className="text-sm">No subnets in this location</p>
                  <p className="text-xs mt-1">Click "Add Subnet" to define a network range</p>
                </div>
              )}
              {standaloneCount > 0 && (
                <button
                  onClick={() => onNavigate({ level: 'location', location: selectedLocation, showOrphans: true })}
                  className={`text-[10px] mt-3 flex items-center gap-1.5 group transition-colors ${isDarkMode ? 'text-amber-500/80 hover:text-amber-400' : 'text-amber-600 hover:text-amber-700'}`}
                >
                  <span className={`inline-flex items-center justify-center w-4 h-4 rounded-full text-[9px] font-bold ${isDarkMode ? 'bg-amber-500/20 text-amber-400' : 'bg-amber-100 text-amber-700'}`}>{standaloneCount}</span>
                  <span className="group-hover:underline">standalone device{standaloneCount !== 1 ? 's' : ''} not assigned to a subnet</span>
                  <FiChevronRight size={10} className="opacity-0 group-hover:opacity-100 transition-opacity" />
                </button>
              )}
            </>
          ) : (
            <div className={`flex items-center justify-center h-full ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
              <p className="text-sm">Select a location to view subnets</p>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
