import React, { useState, useEffect, useRef, lazy, Suspense } from 'react'
import { FiChevronRight, FiServer, FiGlobe, FiShield, FiMonitor, FiAlertTriangle, FiLayers, FiCpu, FiWifi, FiShare2, FiList, FiEdit2, FiSearch, FiPlus, FiX, FiTrash2 } from 'react-icons/fi'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { useTheme } from '../../contexts/ThemeContext'
import { useConfirm } from '../../hooks/useConfirm'
import { CRITICALITY_COLORS, CoverageDots } from './ipamShared'
import { expandIPAMSubnet, deleteIPAMEntry } from '../../api/client'
import { getExplorerLocation } from '../../api/ipamExplorer'
import { clampIPAMPage } from '../../utils/ipamDashboard'

const IPAMTopology = lazy(() => import('./IPAMTopology'))

export default function IPAMLocationView({ location, onNavigate, onEditEntry, showOrphans = false }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const [subView, setSubView] = useState('list') // 'list' or 'topology'
  const [searchTerm, setSearchTerm] = useState('')
  const [subnetPage, setSubnetPage] = useState(0)
  const [devicePage, setDevicePage] = useState(0)
  const [typePage, setTypePage] = useState(0)
  const pageSize = 50
  const { data: result, isError, isLoading, isPlaceholderData } = useQuery({
    queryKey: ['ipam', 'explorer', 'location-view', location, searchTerm, subnetPage, devicePage, typePage],
    queryFn: ({ signal }) => getExplorerLocation({ name: location, search: searchTerm, limit: pageSize, subnet_offset: subnetPage * pageSize, device_offset: devicePage * pageSize, type_offset: typePage * pageSize }, signal),
    placeholderData: (previous, query) => query?.queryKey[3] === location ? previous : undefined,
  })
  const orphanSectionRef = useRef(null)
  const [highlightOrphans, setHighlightOrphans] = useState(showOrphans)

  // Add subnet state
  const [showAddSubnet, setShowAddSubnet] = useState(false)
  const [newSubnetCIDR, setNewSubnetCIDR] = useState('')
  const [newSubnetName, setNewSubnetName] = useState('')
  const [newSubnetVlan, setNewSubnetVlan] = useState('')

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

  // Delete a subnet row. Child devices remain in the IPAM table; the dashboard
  // simply re-renders them in the "Standalone Devices" section since they no
  // longer fall inside any subnet for this location.
  const deleteSubnetMutation = useMutation({
    mutationFn: async (id) => deleteIPAMEntry(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-locations'] })
      toast.success('Subnet deleted')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to delete subnet'),
  })

  const handleDeleteSubnet = async (e, subnet) => {
    e.preventDefault()
    e.stopPropagation()
    const childCount = subnetChildCounts[subnet.id] || 0
    const childMsg = childCount > 0
      ? ` Its ${childCount} device${childCount === 1 ? '' : 's'} will remain in IPAM as standalone (orphaned) entries.`
      : ''
    const ok = await confirm({
      title: 'Delete subnet?',
      message: `Remove subnet ${subnet.network}${subnet.system_name ? ` (${subnet.system_name})` : ''} from ${location}.${childMsg}`,
      severity: 'danger',
      confirmLabel: 'Delete',
    })
    if (!ok) return
    deleteSubnetMutation.mutate(subnet.id)
  }

  const handleAddSubnet = (e) => {
    e.preventDefault()
    if (!newSubnetCIDR.trim()) return
    if (!newSubnetCIDR.includes('/')) { toast.error('Enter a valid CIDR (e.g. 10.0.1.0/24)'); return }
    addSubnetMutation.mutate({ network: newSubnetCIDR.trim(), network_location: location, system_name: newSubnetName.trim() || null, vlan: newSubnetVlan ? parseInt(newSubnetVlan) : null })
  }

  const filteredSubnets = result?.subnets || []
  const filteredStandalone = result?.devices || []
  const standaloneDevices = filteredStandalone
  const subnetChildCounts = Object.fromEntries(filteredSubnets.map(s => [s.id, s.child_count]))
  const overview = result?.overview
  const stats = {
    total: overview?.entries || 0, devices: overview?.devices || 0, subnets: overview?.subnets || 0,
    covPct: overview?.devices ? Math.round(100 * overview.covered / overview.devices) : 0,
    critMap: { critical: overview?.critical || 0 }, typeMap: overview?.types || {},
  }
  useEffect(() => {
    if (!result || isPlaceholderData) return
    setSubnetPage(page => clampIPAMPage(page, result.subnet_total, pageSize))
    setDevicePage(page => clampIPAMPage(page, result.device_total, pageSize))
    setTypePage(page => clampIPAMPage(page, result.overview.type_total, pageSize))
  }, [result, isPlaceholderData])

  // Auto-scroll to orphan section when showOrphans is true
  useEffect(() => {
    if (showOrphans && orphanSectionRef.current && standaloneDevices.length > 0) {
      setTimeout(() => {
        orphanSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
      }, 150)
      // Clear highlight after 10 seconds
      const timer = setTimeout(() => setHighlightOrphans(false), 10000)
      return () => clearTimeout(timer)
    }
  }, [showOrphans, standaloneDevices.length])

  const cardBase = `rounded-xl border transition-all ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200 shadow-sm'}`

  if (isError) return <p role="alert" className="text-sm text-red-500">Could not load location entries.</p>
  if (isLoading) return <p className="text-sm text-gray-500">Loading location entries...</p>

  return (
    <div className="space-y-5">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2 text-sm">
        <button onClick={() => onNavigate({ level: 'dashboard' })} className={`hover:underline ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>
          Dashboard
        </button>
        <FiChevronRight size={12} className={isDarkMode ? 'text-gray-600' : 'text-gray-400'} />
        <span className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{location}</span>
      </div>

      {/* Stats Bar */}
      <div className={`${cardBase} p-4`}>
        <div className="flex flex-wrap items-center gap-6">
          <div>
            <span className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{stats.total}</span>
            <span className={`text-xs ml-1.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>entries</span>
          </div>
          <div className={`h-8 w-px ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} />
          <div className="flex items-center gap-2">
            <FiServer size={14} className="text-teal-500" />
            <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{stats.devices} devices</span>
          </div>
          <div className="flex items-center gap-2">
            <FiGlobe size={14} className="text-blue-500" />
            <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{stats.subnets} subnets</span>
          </div>
          <div className="flex items-center gap-2">
            <FiShield size={14} className={stats.covPct >= 80 ? 'text-green-500' : stats.covPct >= 50 ? 'text-yellow-500' : 'text-red-500'} />
            <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{stats.covPct}% coverage</span>
          </div>
          {stats.critMap.critical > 0 && (
            <div className="flex items-center gap-2">
              <FiAlertTriangle size={14} className="text-red-500" />
              <span className="text-sm text-red-400">{stats.critMap.critical} critical</span>
            </div>
          )}
          {overview?.standalone > 0 && (
            <button
              onClick={() => { setHighlightOrphans(true); setTimeout(() => orphanSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50); setTimeout(() => setHighlightOrphans(false), 4000) }}
              className={`flex items-center gap-1.5 px-2 py-1 rounded-lg text-xs transition-colors ${isDarkMode ? 'bg-amber-500/10 text-amber-400 hover:bg-amber-500/20' : 'bg-amber-50 text-amber-700 hover:bg-amber-100'}`}
            >
              <FiAlertTriangle size={12} />
              {overview.standalone} orphaned
            </button>
          )}
          <div className="flex-1" />
          {/* Device type pills */}
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(stats.typeMap).sort((a, b) => b[1] - a[1]).map(([type, count]) => (
              <span key={type} className={`text-[10px] px-2 py-0.5 rounded-full ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                {type} ({count})
              </span>
            ))}
            {(overview?.type_total > pageSize || typePage > 0) && <>
              <button disabled={typePage === 0} onClick={() => setTypePage(typePage - 1)} className="text-xs disabled:opacity-40">Previous types</button>
              <button disabled={(typePage + 1) * pageSize >= overview.type_total} onClick={() => setTypePage(typePage + 1)} className="text-xs disabled:opacity-40">Next types</button>
            </>}
          </div>
        </div>
      </div>

      {/* Search + View Toggle */}
      <div className="flex items-center gap-3">
        <div className={`flex items-center gap-2 flex-1 px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a] text-white' : 'bg-white border-gray-200 text-gray-900'}`}>
          <FiSearch size={14} className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => { setSearchTerm(e.target.value); setSubnetPage(0); setDevicePage(0) }}
            placeholder="Search subnets and devices..."
            className={`flex-1 text-sm bg-transparent outline-none ${isDarkMode ? 'placeholder-gray-600' : 'placeholder-gray-400'}`}
          />
        </div>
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

      {subView === 'topology' ? (
        <Suspense fallback={
          <div className={`flex items-center justify-center py-20 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-teal-500 mx-auto mb-4"></div>
          </div>
        }>
          <IPAMTopology locationFilter={location} />
        </Suspense>
      ) : (
        <div className="space-y-4">
          {/* Subnet Cards */}
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className={`text-xs font-semibold uppercase tracking-wider ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                Subnets ({result?.subnet_total || 0})
              </h3>
              {!showAddSubnet && (
                <button
                  onClick={() => setShowAddSubnet(true)}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-teal-600 text-white hover:bg-teal-700 transition-colors"
                >
                  <FiPlus size={12} /> Add Subnet
                </button>
              )}
            </div>
            {((result?.subnet_total || 0) > pageSize || subnetPage > 0) && <div className="flex justify-between mt-3 text-xs">
              <button disabled={subnetPage === 0} onClick={() => setSubnetPage(subnetPage - 1)} className="disabled:opacity-40">Previous subnets</button>
              <span>{subnetPage * pageSize + 1}–{Math.min(result.subnet_total, (subnetPage + 1) * pageSize)} of {result.subnet_total}</span>
              <button disabled={(subnetPage + 1) * pageSize >= result.subnet_total} onClick={() => setSubnetPage(subnetPage + 1)} className="disabled:opacity-40">Next subnets</button>
            </div>}

              {/* Add Subnet Form */}
              {showAddSubnet && (
                <form onSubmit={handleAddSubnet} className={`mb-4 p-4 rounded-xl border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                  <div className="flex items-center justify-between mb-3">
                    <h4 className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Add Subnet to {location}</h4>
                    <button type="button" onClick={() => { setShowAddSubnet(false); setNewSubnetCIDR(''); setNewSubnetName(''); setNewSubnetVlan('') }} className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500' : 'hover:bg-gray-200 text-gray-400'}`}><FiX size={14} /></button>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div>
                      <label className={`block text-[10px] font-medium mb-1 uppercase tracking-wider ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>CIDR *</label>
                      <input
                        value={newSubnetCIDR}
                        onChange={e => setNewSubnetCIDR(e.target.value)}
                        placeholder="e.g. 10.236.16.0/24"
                        className={`w-full px-3 py-2 rounded-lg border text-sm font-mono outline-none transition-colors ${isDarkMode ? 'bg-[#1a1a1a] border-[#333] text-white placeholder-gray-600 focus:border-teal-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400 focus:border-teal-500'}`}
                        autoFocus
                        required
                      />
                    </div>
                    <div>
                      <label className={`block text-[10px] font-medium mb-1 uppercase tracking-wider ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Name</label>
                      <input
                        value={newSubnetName}
                        onChange={e => setNewSubnetName(e.target.value)}
                        placeholder="e.g. Server Subnet"
                        className={`w-full px-3 py-2 rounded-lg border text-sm outline-none transition-colors ${isDarkMode ? 'bg-[#1a1a1a] border-[#333] text-white placeholder-gray-600 focus:border-teal-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400 focus:border-teal-500'}`}
                      />
                    </div>
                    <div>
                      <label className={`block text-[10px] font-medium mb-1 uppercase tracking-wider ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>VLAN</label>
                      <input
                        type="number"
                        value={newSubnetVlan}
                        onChange={e => setNewSubnetVlan(e.target.value)}
                        placeholder="e.g. 100"
                        min="1" max="4094"
                        className={`w-full px-3 py-2 rounded-lg border text-sm outline-none transition-colors ${isDarkMode ? 'bg-[#1a1a1a] border-[#333] text-white placeholder-gray-600 focus:border-teal-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400 focus:border-teal-500'}`}
                      />
                    </div>
                  </div>
                  <div className="flex justify-end gap-2 mt-3">
                    <button type="button" onClick={() => { setShowAddSubnet(false); setNewSubnetCIDR(''); setNewSubnetName(''); setNewSubnetVlan('') }} className={`px-4 py-2 rounded-lg text-sm ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-100'}`}>Cancel</button>
                    <button type="submit" disabled={addSubnetMutation.isPending} className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50 transition-colors">
                      {addSubnetMutation.isPending ? 'Adding...' : 'Add Subnet'}
                    </button>
                  </div>
                </form>
              )}
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                {filteredSubnets.map(subnet => {
                  const childCount = subnetChildCounts[subnet.id] || 0
                  const critColors = CRITICALITY_COLORS[subnet.criticality || 'medium']
                  return (
                    <div
                      key={subnet.id}
                      onClick={() => onNavigate({ level: 'subnet', location, subnet })}
                      className={`${cardBase} p-4 text-left hover:border-teal-500/50 group w-full cursor-pointer relative`}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); onNavigate({ level: 'subnet', location, subnet }) } }}
                    >
                      <button
                        type="button"
                        onClick={(e) => handleDeleteSubnet(e, subnet)}
                        disabled={deleteSubnetMutation.isPending}
                        title="Delete subnet"
                        className={`absolute top-2 right-2 p-1.5 rounded-lg opacity-0 group-hover:opacity-100 transition-all disabled:opacity-50 ${isDarkMode ? 'hover:bg-red-500/15 text-gray-500 hover:text-red-400' : 'hover:bg-red-50 text-gray-400 hover:text-red-600'}`}
                      >
                        <FiTrash2 size={13} />
                      </button>
                      <div className="flex items-start justify-between mb-2 pr-7">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <FiGlobe size={14} className="text-blue-400 shrink-0" />
                            <span className={`text-sm font-mono font-semibold truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                              {subnet.network}
                            </span>
                          </div>
                          {subnet.system_name && (
                            <p className={`text-xs mt-1 truncate ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{subnet.system_name}</p>
                          )}
                        </div>
                        <FiChevronRight size={14} className={`shrink-0 transition-transform group-hover:translate-x-1 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} />
                      </div>
                      <div className="flex items-center gap-3 mt-3">
                        <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                          {childCount} device{childCount !== 1 ? 's' : ''}
                        </span>
                        {subnet.vlan && (
                          <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                            VLAN {subnet.vlan}
                          </span>
                        )}
                        {subnet.security_zone && subnet.security_zone !== 'internal' && (
                          <span className={`text-xs px-1.5 py-0.5 rounded capitalize ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                            {subnet.security_zone}
                          </span>
                        )}
                        <div className={`w-2 h-2 rounded-full ${critColors.dot}`} title={subnet.criticality || 'medium'} />
                      </div>
                      {subnet.description && (
                        <p className={`text-xs mt-2 truncate ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{subnet.description}</p>
                      )}
                    </div>
                  )
                })}
              </div>
          </div>

          {/* Standalone Devices (not in any subnet) */}
          {(filteredStandalone.length > 0 || devicePage > 0) && (
            <div ref={orphanSectionRef} className={`transition-all duration-1000 rounded-xl ${highlightOrphans ? (isDarkMode ? 'ring-2 ring-amber-500/50 bg-amber-500/5' : 'ring-2 ring-amber-400/50 bg-amber-50') : ''}`}>
              <div className="flex items-center justify-between mb-3">
                <h3 className={`text-xs font-semibold uppercase tracking-wider flex items-center gap-2 ${highlightOrphans ? (isDarkMode ? 'text-amber-400' : 'text-amber-700') : (isDarkMode ? 'text-gray-500' : 'text-gray-500')}`}>
                  <span className={`inline-flex items-center justify-center w-5 h-5 rounded-full text-[10px] font-bold ${isDarkMode ? 'bg-amber-500/20 text-amber-400' : 'bg-amber-100 text-amber-700'}`}>{result?.device_total || 0}</span>
                  Standalone Devices — Not Assigned to a Subnet
                </h3>
                {highlightOrphans && (
                  <button
                    onClick={() => setHighlightOrphans(false)}
                    className={`flex items-center gap-1 px-2 py-1 rounded-lg text-xs transition-colors ${isDarkMode ? 'text-amber-400 hover:bg-amber-500/15' : 'text-amber-700 hover:bg-amber-100'}`}
                    title="Dismiss highlight"
                  >
                    <FiX size={12} /> Dismiss
                  </button>
                )}
              </div>
              {(result.device_total > pageSize || devicePage > 0) && <div className="flex justify-between mt-3 text-xs">
                <button disabled={devicePage === 0} onClick={() => setDevicePage(devicePage - 1)} className="disabled:opacity-40">Previous devices</button>
                <span>{devicePage * pageSize + 1}–{Math.min(result.device_total, (devicePage + 1) * pageSize)} of {result.device_total}</span>
                <button disabled={(devicePage + 1) * pageSize >= result.device_total} onClick={() => setDevicePage(devicePage + 1)} className="disabled:opacity-40">Next devices</button>
              </div>}
              <div className={`${cardBase} overflow-hidden`}>
                <table className="w-full">
                  <thead>
                    <tr className={isDarkMode ? 'bg-[#0d0d0d]' : 'bg-gray-50'}>
                      <th className={`px-4 py-2.5 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>IP Address</th>
                      <th className={`px-4 py-2.5 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>System Name</th>
                      <th className={`px-4 py-2.5 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Type</th>
                      <th className={`px-4 py-2.5 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>OS</th>
                      <th className={`px-4 py-2.5 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Criticality</th>
                      <th className={`px-4 py-2.5 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Coverage</th>
                      <th className={`px-4 py-2.5 text-right text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}></th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${isDarkMode ? 'divide-[#1a1a1a]' : 'divide-gray-100'}`}>
                    {filteredStandalone.map(device => {
                      const critColors = CRITICALITY_COLORS[device.criticality || 'medium']
                      return (
                        <tr
                          key={device.id}
                          onClick={() => onEditEntry(device)}
                          className={`transition-colors cursor-pointer ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}`}
                        >
                          <td className={`px-4 py-2.5 text-sm font-mono ${isDarkMode ? 'text-gray-200' : 'text-gray-900'}`}>{device.network}</td>
                          <td className={`px-4 py-2.5 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{device.system_name || '—'}</td>
                          <td className={`px-4 py-2.5 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{device.device_type || '—'}</td>
                          <td className={`px-4 py-2.5 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{device.os || '—'}</td>
                          <td className="px-4 py-2.5">
                            <span className={`inline-flex items-center gap-1.5 text-xs capitalize ${critColors.text}`}>
                              <span className={`w-1.5 h-1.5 rounded-full ${critColors.dot}`} />
                              {device.criticality || 'medium'}
                            </span>
                          </td>
                          <td className="px-4 py-2.5"><CoverageDots entry={device} isDarkMode={isDarkMode} /></td>
                          <td className="px-4 py-2.5 text-right">
                            <button
                              onClick={(e) => { e.stopPropagation(); onEditEntry(device) }}
                              className={`p-1.5 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500 hover:text-white' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-700'}`}
                              title="Edit"
                            >
                              <FiEdit2 size={13} />
                            </button>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
