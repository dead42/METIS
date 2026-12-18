import React, { useState, useRef, useMemo, useEffect, lazy, Suspense } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiDownload, FiUpload, FiPlus, FiTrash2, FiSave, FiX, FiMessageSquare, FiChevronDown, FiChevronUp, FiChevronRight, FiSearch, FiFilter, FiGrid, FiShare2, FiList, FiEdit2, FiMonitor, FiRadio, FiLock, FiGlobe, FiLayout, FiEye, FiAlertTriangle, FiActivity, FiServer, FiLayers } from 'react-icons/fi'
import SubnetCalculator from './SubnetCalculator'
import IPAMDetailPanel from './IPAMDetailPanel'
import IPAMDashboard from './IPAMDashboard'
import IPAMFlatInventory from './IPAMFlatInventory'
import IPAMGroupedInventory from './IPAMGroupedInventory'
import IPAMLocationView from './IPAMLocationView'
import IPAMSubnetView from './IPAMSubnetView'
import { getExplorerSubnetByNetwork } from '../../api/ipamExplorer'
import { useSearchParams } from 'react-router-dom'
import MissionIPAM from '../missions/MissionIPAM'
import { MissionInventoryLink } from '../missions/MissionRecordControls'
import { useMissionId } from '../missions/missionScope'
import IPAMWorkspaceInventory from './IPAMWorkspaceInventory'
import toast from 'react-hot-toast'
import IPAMScanObservation from './IPAMScanObservation'
import { getIPAMEntries, getFlatIPAMEntry, getNetworkLocations, createIPAMEntry, updateIPAMEntry, clearIPAMField, deleteIPAMEntry, bulkDeleteIPAMEntries, importIPAMExcel, exportIPAMExcel, bulkUpdateIPAMEntries, expandIPAMSubnet, deleteIPAMSubnet, downloadIPAMTemplate, getDeviceInterfaces, getAllDeviceInterfaces, createDeviceInterface, updateDeviceInterface, deleteDeviceInterface, getIPAMImportHistory, quickAddIPAMEntries, cloneIPAMEntry, listIPAMScanProfiles, createIPAMScanProfile, updateIPAMScanProfile, deleteIPAMScanProfile, toggleIPAMScanProfile, duplicateIPAMScanProfile, runIPAMActiveScan, getIPAMScanJobs, getIPAMScanJobsCount, cancelIPAMScanJob, rerunIPAMScanJob, getIPAMScanResultsQueue, approveIPAMScanResult, rejectIPAMScanResult, promoteIPAMScanResult, batchReviewIPAMScanResults, listIPAMDeviceCandidates, dismissIPAMDeviceCandidate } from '../../api/client'
import { useAuth } from '../../contexts/AuthContext'
import { useTheme } from '../../contexts/ThemeContext'
import FirstVisitHint from '../common/FirstVisitHint'
import ResponsiveTable from '../common/ResponsiveTable'
import { ipToNumber, isIPInSubnet } from '../../utils/ipam'
import { useConfirm } from '../../hooks/useConfirm'
import { NETWORK_DEVICE_TYPES, DEVICE_TYPES, OS_TYPES, CRITICALITY_OPTIONS, SECURITY_ZONE_OPTIONS, MAC_REGEX, validateVLAN as sharedValidateVLAN, validateMAC, CoverageDots as SharedCoverageDots } from './ipamShared'
import { executeInventoryBatches, executeInventoryUpdates, pageEntryIds, saveInventoryField, togglePageSelection } from './inventorySelection'

// Lazy load topology view (C4 - code split heavy Three.js dependency)
const IPAMTopology = lazy(() => import('./IPAMTopology'))
const IPAMTopologyLab = lazy(() => import('./IPAMTopologyLab'))
const IPAMDiscovery = lazy(() => import('./IPAMDiscovery'))
const IPAMDevices = lazy(() => import('./IPAMDevices'))

// Fields that are non-editable for network/CIDR entries (subnets)
const SUBNET_LOCKED_FIELDS = new Set(['device_type', 'os', 'mac_address', 'has_elastic', 'has_hx', 'has_sysmon', 'has_vuln_scan', 'has_ktc'])

// Editable columns configuration for bulk edit
const EDITABLE_COLUMNS = {
  system_name: { type: 'text', label: 'System Name' },
  vlan: { type: 'number', label: 'VLAN' },
  interface: { type: 'text', label: 'Interface' },
  mac_address: { type: 'text', label: 'MAC Address' },
  device_type: { type: 'select', label: 'Device Type', options: DEVICE_TYPES },
  os: { type: 'select', label: 'Operating System', options: OS_TYPES },
  description: { type: 'text', label: 'Description' },
  has_elastic: { type: 'boolean', label: 'Elastic Agent' },
  has_hx: { type: 'boolean', label: 'HX Agent' },
  has_sysmon: { type: 'boolean', label: 'Sysmon' },
  has_vuln_scan: { type: 'boolean', label: 'Vuln Scan' },
  has_ktc: { type: 'boolean', label: 'KTC' },
  criticality: { type: 'select', label: 'Criticality', options: CRITICALITY_OPTIONS },
  security_zone: { type: 'select', label: 'Security Zone', options: SECURITY_ZONE_OPTIONS },
  // D1: network/subnet fields
  gateway: { type: 'text', label: 'Gateway' },
  dhcp_range_start: { type: 'text', label: 'DHCP Start' },
  dhcp_range_end: { type: 'text', label: 'DHCP End' },
  dns_primary: { type: 'text', label: 'DNS Primary' },
  dns_secondary: { type: 'text', label: 'DNS Secondary' },
}

// Coverage dot component - uses shared component with table-size dots
const CoverageDots = ({ entry, isDarkMode }) => (
  <SharedCoverageDots entry={entry} isDarkMode={isDarkMode} dotSize="text-base" />
)

const organizeEntries = (entries, allInterfaces = []) => {
  // Group entries by network_location first
  const locationGroups = {}
  
  // Build a map of interfaces by parent_entry_id
  const interfacesByParent = {}
  allInterfaces.forEach(iface => {
    if (!interfacesByParent[iface.parent_entry_id]) {
      interfacesByParent[iface.parent_entry_id] = []
    }
    interfacesByParent[iface.parent_entry_id].push(iface)
  })
  
  entries.forEach(entry => {
    const location = entry.network_location || 'Unknown'
    if (!locationGroups[location]) {
      locationGroups[location] = { subnets: [], individualIPs: [] }
    }
    
    if (entry.network.includes('/')) {
      locationGroups[location].subnets.push(entry)
    } else {
      locationGroups[location].individualIPs.push(entry)
    }
  })
  
  const organized = []
  
  // Process each location group separately
  Object.keys(locationGroups).sort().forEach(location => {
    const { subnets, individualIPs } = locationGroups[location]
    
    // Sort subnets by network address
    subnets.sort((a, b) => {
      const aIP = a.network.split('/')[0]
      const bIP = b.network.split('/')[0]
      const aNum = ipToNumber(aIP)
      const bNum = ipToNumber(bIP)
      if (aNum !== bNum) return aNum - bNum
      const aMask = parseInt(a.network.split('/')[1]) || 32
      const bMask = parseInt(b.network.split('/')[1]) || 32
      return bMask - aMask
    })
    
    const processedIPs = new Set()
    
    // D2 optimization: Pre-build a map by /24 prefix for faster subnet matching
    const ipsByPrefix = {}
    individualIPs.forEach(ipEntry => {
      const parts = ipEntry.network.split('.')
      if (parts.length === 4) {
        // Group by first 3 octets for quick filtering
        const prefix = parts.slice(0, 3).join('.')
        if (!ipsByPrefix[prefix]) ipsByPrefix[prefix] = []
        ipsByPrefix[prefix].push(ipEntry)
      }
    })
    
    subnets.forEach(subnet => {
      organized.push({ ...subnet, isSubnet: true, children: [] })
      const currentOrg = organized[organized.length - 1]
      
      // Process interface children FIRST so they claim devices before general subnet matching
      if (NETWORK_DEVICE_TYPES.has(subnet.device_type) && interfacesByParent[subnet.id]) {
        const ifaces = interfacesByParent[subnet.id]
        currentOrg.deviceInterfaces = ifaces.map(iface => {
          const ifaceWithChildren = { ...iface, interfaceChildren: [] }
          if (iface.ip_address && iface.ip_address.includes('/')) {
            Object.values(ipsByPrefix).flat().forEach(ipEntry => {
              if (!processedIPs.has(ipEntry.id) && isIPInSubnet(ipEntry.network, iface.ip_address)) {
                ifaceWithChildren.interfaceChildren.push({ ...ipEntry, isChild: true, parentInterfaceId: iface.id })
                processedIPs.add(ipEntry.id)
              }
            })
            ifaceWithChildren.interfaceChildren.sort((a, b) => ipToNumber(a.network) - ipToNumber(b.network))
          }
          return ifaceWithChildren
        })
      }
      
      // Then match remaining IPs as generic subnet children
      // Use prefix lookup for faster matching
      const subnetIP = subnet.network.split('/')[0]
      const mask = parseInt(subnet.network.split('/')[1]) || 32
      
      if (mask >= 24) {
        // For /24 and smaller, only check IPs with matching prefix
        const prefix = subnetIP.split('.').slice(0, 3).join('.')
        const candidates = ipsByPrefix[prefix] || []
        candidates.forEach(ipEntry => {
          if (!processedIPs.has(ipEntry.id) && isIPInSubnet(ipEntry.network, subnet.network)) {
            currentOrg.children.push({ ...ipEntry, isChild: true })
            processedIPs.add(ipEntry.id)
          }
        })
      } else {
        // For larger subnets, use prefix-based pre-filtering
        const subnetParts = subnetIP.split('.').map(Number)
        const prefixOctets = Math.floor(mask / 8)
        Object.entries(ipsByPrefix).forEach(([prefix, candidates]) => {
          const prefParts = prefix.split('.').map(Number)
          let matches = true
          for (let o = 0; o < prefixOctets && o < 3; o++) {
            if (prefParts[o] !== subnetParts[o]) { matches = false; break }
          }
          if (!matches) return
          candidates.forEach(ipEntry => {
            if (!processedIPs.has(ipEntry.id) && isIPInSubnet(ipEntry.network, subnet.network)) {
              currentOrg.children.push({ ...ipEntry, isChild: true })
              processedIPs.add(ipEntry.id)
            }
          })
        })
      }
      
      // Sort child IPs
      currentOrg.children.sort((a, b) => {
        return ipToNumber(a.network) - ipToNumber(b.network)
      })
    })
    
    // Also attach interfaces to non-subnet Router/Switch entries (individual IPs)
    individualIPs.forEach(ipEntry => {
      if (!processedIPs.has(ipEntry.id)) {
        const entryData = { ...ipEntry, isSubnet: false, children: [] }
        if (NETWORK_DEVICE_TYPES.has(ipEntry.device_type) && interfacesByParent[ipEntry.id]) {
          const ifaces = interfacesByParent[ipEntry.id]
          entryData.deviceInterfaces = ifaces.map(iface => {
            const ifaceWithChildren = { ...iface, interfaceChildren: [] }
            if (iface.ip_address && iface.ip_address.includes('/')) {
              Object.values(ipsByPrefix).flat().forEach(candidate => {
                if (!processedIPs.has(candidate.id) && isIPInSubnet(candidate.network, iface.ip_address)) {
                  ifaceWithChildren.interfaceChildren.push({ ...candidate, isChild: true, parentInterfaceId: iface.id })
                  processedIPs.add(candidate.id)
                }
              })
              ifaceWithChildren.interfaceChildren.sort((a, b) => ipToNumber(a.network) - ipToNumber(b.network))
            }
            return ifaceWithChildren
          })
        }
        organized.push(entryData)
      }
    })
  })
  
  return organized
}

// ============================================================================
// Device Interfaces Panel (for Router/Switch entries)
// ============================================================================
function DeviceInterfacesPanel({ entryId, isDarkMode }) {
  const queryClient = useQueryClient()
  const [interfaces, setInterfaces] = useState([])
  const [loading, setLoading] = useState(true)
  const [showAddForm, setShowAddForm] = useState(false)
  const [editingIface, setEditingIface] = useState(null)
  const [newIface, setNewIface] = useState({
    interface_name: '', sub_interface: '', ip_address: '',
    subnet_mask: '', vlan: '', description: '', admin_status: 'up'
  })

  const fetchInterfaces = async () => {
    try {
      const data = await getDeviceInterfaces(entryId)
      setInterfaces(data)
    } catch (e) {
      toast.error('Failed to load interfaces')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { fetchInterfaces() }, [entryId])

  const handleAddInterface = async () => {
    if (!newIface.interface_name.trim()) {
      toast.error('Interface Name is required')
      return
    }
    try {
      await createDeviceInterface({
        entryId,
        interface_name: newIface.interface_name,
        sub_interface: newIface.sub_interface || null,
        ip_address: newIface.ip_address || null,
        subnet_mask: newIface.subnet_mask || null,
        vlan: newIface.vlan ? parseInt(newIface.vlan, 10) : null,
        description: newIface.description || null,
        admin_status: newIface.admin_status || 'up'
      })
      toast.success('Interface added')
      setNewIface({ interface_name: '', sub_interface: '', ip_address: '', subnet_mask: '', vlan: '', description: '', admin_status: 'up' })
      setShowAddForm(false)
      fetchInterfaces()
      queryClient.invalidateQueries({ queryKey: ['ipam-all-interfaces'] })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
    } catch (e) {
      toast.error(e.response?.data?.detail || 'Failed to add interface')
    }
  }

  const handleDeleteInterface = async (ifaceId) => {
    try {
      await deleteDeviceInterface(ifaceId)
      toast.success('Interface deleted')
      fetchInterfaces()
      queryClient.invalidateQueries({ queryKey: ['ipam-all-interfaces'] })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
    } catch (e) {
      toast.error('Failed to delete interface')
    }
  }

  const handleUpdateInterface = async (ifaceId, updates) => {
    try {
      await updateDeviceInterface({ ifaceId, ...updates })
      toast.success('Interface updated')
      setEditingIface(null)
      fetchInterfaces()
      queryClient.invalidateQueries({ queryKey: ['ipam-all-interfaces'] })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
    } catch (e) {
      toast.error('Failed to update interface')
    }
  }

  const inputClass = `w-full px-2 py-1 rounded border text-xs ${
    isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-white border-gray-300 text-gray-900'
  } focus:outline-none focus:ring-1 focus:ring-blue-500`

  return (
    <div className={`mb-4 p-3 rounded-lg border ${isDarkMode ? 'border-blue-800/40 bg-[#0d1220]' : 'border-blue-200 bg-blue-50'}`}>
      <div className="flex items-center justify-between mb-2">
        <h4 className={`text-sm font-semibold ${isDarkMode ? 'text-blue-400' : 'text-blue-700'}`}>
          Interfaces ({interfaces.length})
        </h4>
        <button
          onClick={() => setShowAddForm(!showAddForm)}
          className={`flex items-center gap-1 px-2 py-1 rounded text-xs transition-colors ${
            isDarkMode ? 'bg-blue-600 hover:bg-blue-700 text-white' : 'bg-blue-500 hover:bg-blue-600 text-white'
          }`}
        >
          <FiPlus size={12} /> Add Interface
        </button>
      </div>

      {/* Add Interface Form */}
      {showAddForm && (
        <div className={`mb-3 p-2 rounded border ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-white'}`}>
          <div className="grid grid-cols-4 gap-2 mb-2">
            <input placeholder="Interface Name *" value={newIface.interface_name} onChange={e => setNewIface({...newIface, interface_name: e.target.value})} className={inputClass} />
            <input placeholder="Sub-Interface (e.g. .100)" value={newIface.sub_interface} onChange={e => setNewIface({...newIface, sub_interface: e.target.value})} className={inputClass} />
            <input placeholder="IP Address" value={newIface.ip_address} onChange={e => setNewIface({...newIface, ip_address: e.target.value})} className={inputClass} />
            <input placeholder="Subnet Mask" value={newIface.subnet_mask} onChange={e => setNewIface({...newIface, subnet_mask: e.target.value})} className={inputClass} />
          </div>
          <div className="grid grid-cols-4 gap-2 mb-2">
            <input type="number" placeholder="VLAN" min="1" max="4094" value={newIface.vlan} onChange={e => setNewIface({...newIface, vlan: e.target.value})} className={inputClass} />
            <input placeholder="Description" value={newIface.description} onChange={e => setNewIface({...newIface, description: e.target.value})} className={inputClass} />
            <select value={newIface.admin_status} onChange={e => setNewIface({...newIface, admin_status: e.target.value})} className={inputClass}>
              <option value="up">Up</option>
              <option value="down">Down</option>
              <option value="shutdown">Shutdown</option>
            </select>
            <div className="flex gap-1">
              <button onClick={handleAddInterface} className="flex-1 px-2 py-1 bg-blue-500 hover:bg-blue-600 text-white rounded text-xs">Save</button>
              <button onClick={() => setShowAddForm(false)} className={`flex-1 px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      {/* Interfaces Table */}
      {loading ? (
        <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Loading interfaces...</div>
      ) : interfaces.length === 0 ? (
        <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No interfaces configured. Click "Add Interface" to add one.</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className={isDarkMode ? 'bg-[#1a1a2a]' : 'bg-blue-100'}>
                <th className="px-2 py-1 text-left font-medium">Interface</th>
                <th className="px-2 py-1 text-left font-medium">Sub-Int</th>
                <th className="px-2 py-1 text-left font-medium">IP Address</th>
                <th className="px-2 py-1 text-left font-medium">Subnet Mask</th>
                <th className="px-2 py-1 text-left font-medium">VLAN</th>
                <th className="px-2 py-1 text-left font-medium">Description</th>
                <th className="px-2 py-1 text-left font-medium">Status</th>
                <th className="px-2 py-1 text-center font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {interfaces.map(iface => (
                <tr key={iface.id} className={`border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                  {editingIface === iface.id ? (
                    <EditableInterfaceRow
                      iface={iface}
                      isDarkMode={isDarkMode}
                      onSave={(updates) => handleUpdateInterface(iface.id, updates)}
                      onCancel={() => setEditingIface(null)}
                    />
                  ) : (
                    <>
                      <td className="px-2 py-1 font-mono">{iface.interface_name}</td>
                      <td className="px-2 py-1 font-mono">{iface.sub_interface || '-'}</td>
                      <td className="px-2 py-1 font-mono">{iface.ip_address || '-'}</td>
                      <td className="px-2 py-1">{iface.subnet_mask || '-'}</td>
                      <td className="px-2 py-1">{iface.vlan ?? '-'}</td>
                      <td className="px-2 py-1">{iface.description || '-'}</td>
                      <td className="px-2 py-1">
                        <span className={`px-1 py-0.5 rounded text-xs ${
                          iface.admin_status === 'up' ? 'bg-green-500/20 text-green-400' :
                          iface.admin_status === 'down' ? 'bg-red-500/20 text-red-400' :
                          'bg-yellow-500/20 text-yellow-400'
                        }`}>{iface.admin_status}</span>
                      </td>
                      <td className="px-2 py-1 text-center">
                        <div className="flex items-center justify-center gap-1">
                          <button onClick={() => setEditingIface(iface.id)} className={`p-1 rounded transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-200'}`}>
                            <FiEdit2 size={12} />
                          </button>
                          <button onClick={() => handleDeleteInterface(iface.id)} className="p-1 rounded text-red-400 hover:bg-red-500/20 transition-colors">
                            <FiTrash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

// Editable row for inline interface editing
function EditableInterfaceRow({ iface, isDarkMode, onSave, onCancel }) {
  const [vals, setVals] = useState({
    interface_name: iface.interface_name || '',
    sub_interface: iface.sub_interface || '',
    ip_address: iface.ip_address || '',
    subnet_mask: iface.subnet_mask || '',
    vlan: iface.vlan ?? '',
    description: iface.description || '',
    admin_status: iface.admin_status || 'up'
  })
  const cls = `w-full px-1 py-0.5 rounded border text-xs ${
    isDarkMode ? 'bg-[#1a1a1a] border-blue-500 text-white' : 'bg-white border-blue-500 text-gray-900'
  } focus:outline-none`

  return (
    <>
      <td className="px-2 py-1"><input value={vals.interface_name} onChange={e => setVals({...vals, interface_name: e.target.value})} className={cls} /></td>
      <td className="px-2 py-1"><input value={vals.sub_interface} onChange={e => setVals({...vals, sub_interface: e.target.value})} className={cls} /></td>
      <td className="px-2 py-1"><input value={vals.ip_address} onChange={e => setVals({...vals, ip_address: e.target.value})} className={cls} /></td>
      <td className="px-2 py-1"><input value={vals.subnet_mask} onChange={e => setVals({...vals, subnet_mask: e.target.value})} className={cls} /></td>
      <td className="px-2 py-1"><input type="number" min="1" max="4094" value={vals.vlan} onChange={e => setVals({...vals, vlan: e.target.value})} className={cls} /></td>
      <td className="px-2 py-1"><input value={vals.description} onChange={e => setVals({...vals, description: e.target.value})} className={cls} /></td>
      <td className="px-2 py-1">
        <select value={vals.admin_status} onChange={e => setVals({...vals, admin_status: e.target.value})} className={cls}>
          <option value="up">Up</option>
          <option value="down">Down</option>
          <option value="shutdown">Shutdown</option>
        </select>
      </td>
      <td className="px-2 py-1 text-center">
        <div className="flex items-center justify-center gap-1">
          <button onClick={() => onSave({
            interface_name: vals.interface_name,
            sub_interface: vals.sub_interface || null,
            ip_address: vals.ip_address || null,
            subnet_mask: vals.subnet_mask || null,
            vlan: vals.vlan ? parseInt(vals.vlan, 10) : null,
            description: vals.description || null,
            admin_status: vals.admin_status
          })} className="px-1.5 py-0.5 bg-blue-500 text-white rounded text-xs">Save</button>
          <button onClick={onCancel} className={`px-1.5 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>Cancel</button>
        </div>
      </td>
    </>
  )
}

const IPAM_SCAN_JOB_STATUS_OPTIONS = ['queued', 'running', 'completed', 'failed', 'cancelled']
const IPAM_SCAN_JOBS_PAGE_SIZE = 15
const IPAM_SCAN_REVIEW_STATUS_OPTIONS = [
  { value: 'pending_review', label: 'Pending Review' },
  { value: 'unregistered_host', label: 'Unregistered Hosts' },
  { value: 'auto_applied', label: 'Auto Applied' },
  { value: 'approved', label: 'Approved' },
  { value: 'rejected', label: 'Rejected' },
  { value: 'no_signal', label: 'No Signal' },
]

function IPAMActiveScanning({ entries = [], isDarkMode }) {
  const [consoleTab, setConsoleTab] = useState('profiles')
  const tabs = [
    { id: 'profiles', label: 'Profiles' },
    { id: 'jobs', label: 'Jobs' },
    { id: 'review', label: 'Review' },
  ]

  const { data: runningCount } = useQuery({
    queryKey: ['ipam-scan-stat-running'],
    queryFn: () => getIPAMScanJobsCount({ status: 'running' }),
    refetchInterval: 10000,
  })
  const { data: queuedCount } = useQuery({
    queryKey: ['ipam-scan-stat-queued'],
    queryFn: () => getIPAMScanJobsCount({ status: 'queued' }),
    refetchInterval: 10000,
  })
  const { data: completedCount } = useQuery({
    queryKey: ['ipam-scan-stat-completed'],
    queryFn: () => getIPAMScanJobsCount({ status: 'completed' }),
    refetchInterval: 15000,
  })
  const { data: pendingResults = [] } = useQuery({
    queryKey: ['ipam-scan-stat-pending-review'],
    queryFn: () => getIPAMScanResultsQueue({ review_status: 'pending_review', limit: 200 }),
    refetchInterval: 15000,
  })
  const { data: profileList = [] } = useQuery({
    queryKey: ['ipam-scan-stat-profiles'],
    queryFn: () => listIPAMScanProfiles(false),
    refetchInterval: 30000,
  })

  const activeJobs = (runningCount?.total ?? 0) + (queuedCount?.total ?? 0)
  const dueSoonCount = profileList.filter(p => {
    if (!p.next_run_at) return false
    const diffMs = new Date(p.next_run_at).getTime() - Date.now()
    return diffMs >= 0 && diffMs <= 60 * 60 * 1000
  }).length

  const statCards = [
    { label: 'Active jobs', value: activeJobs },
    { label: 'Pending review', value: pendingResults.length },
    { label: 'Due within 1h', value: dueSoonCount },
    { label: 'Completed scans', value: completedCount?.total ?? 0 },
  ]

  return (
    <div className="space-y-4">
      <div>
        <h2 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Active Scanning</h2>
        <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          Administer active scan profiles, monitor job execution, and review low-confidence device identity findings before they touch IPAM.
        </p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {statCards.map(card => (
          <div key={card.label} className={`rounded-xl border px-4 py-3 ${isDarkMode ? 'border-[#2a2a2a] bg-[#0f1720]' : 'border-gray-200 bg-white'}`}>
            <div className={`text-2xl font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{card.value}</div>
            <div className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{card.label}</div>
          </div>
        ))}
      </div>

      <div
        role="tablist"
        aria-label="Active scanning views"
        className={`inline-flex rounded-xl border p-1 gap-1 ${isDarkMode ? 'border-[#2a2a2a] bg-[#0f1720]' : 'border-gray-200 bg-white'}`}
        onKeyDown={(e) => {
          if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft' && e.key !== 'Home' && e.key !== 'End') return
          e.preventDefault()
          const idx = tabs.findIndex(t => t.id === consoleTab)
          let nextIdx = idx
          if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length
          else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length
          else if (e.key === 'Home') nextIdx = 0
          else if (e.key === 'End') nextIdx = tabs.length - 1
          const nextTab = tabs[nextIdx]
          setConsoleTab(nextTab.id)
          document.getElementById(`ipam-scan-tab-${nextTab.id}`)?.focus()
        }}
      >
        {tabs.map(tab => (
          <button
            key={tab.id}
            id={`ipam-scan-tab-${tab.id}`}
            role="tab"
            aria-selected={consoleTab === tab.id}
            aria-controls={`ipam-scan-panel-${tab.id}`}
            tabIndex={consoleTab === tab.id ? 0 : -1}
            onClick={() => setConsoleTab(tab.id)}
            className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
              consoleTab === tab.id
                ? (isDarkMode ? 'bg-teal-600 text-white' : 'bg-teal-500 text-white')
                : (isDarkMode ? 'text-gray-300 hover:bg-[#1a1a1a]' : 'text-gray-600 hover:bg-gray-100')
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {consoleTab === 'profiles' && (
        <div role="tabpanel" id="ipam-scan-panel-profiles" aria-labelledby="ipam-scan-tab-profiles">
          <IPAMScanProfilesTab entries={entries} isDarkMode={isDarkMode} />
        </div>
      )}
      {consoleTab === 'jobs' && (
        <div role="tabpanel" id="ipam-scan-panel-jobs" aria-labelledby="ipam-scan-tab-jobs">
          <IPAMScanJobsTab isDarkMode={isDarkMode} />
        </div>
      )}
      {consoleTab === 'review' && (
        <div role="tabpanel" id="ipam-scan-panel-review" aria-labelledby="ipam-scan-tab-review">
          <IPAMScanReviewTab isDarkMode={isDarkMode} />
        </div>
      )}
    </div>
  )
}

const DEFAULT_SCAN_METHODS = {
  tcp_probe: true,
  banner_grab: true,
  snmp_probe: true,
  snmp_community: 'public',
  dns_probe: true,
  tls_probe: true,
  udp_probe: true,
  http_fingerprint: true,
  topology_discovery: true,
}

const DEFAULT_SCAN_SCHEDULE = { enabled: false, frequency: 'manual', time: '02:00', day_of_week: 'monday' }

const DAY_OF_WEEK_OPTIONS = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']

function IPAMScanProfilesTab({ entries = [], isDarkMode }) {
  const queryClient = useQueryClient()
  const [profileName, setProfileName] = useState('')
  const [scopeType, setScopeType] = useState('subnet')
  const [scopeTarget, setScopeTarget] = useState('')
  const [lastRunJobId, setLastRunJobId] = useState(null)
  const [editingProfileId, setEditingProfileId] = useState(null)
  const [methods, setMethods] = useState(DEFAULT_SCAN_METHODS)
  const [schedule, setSchedule] = useState(DEFAULT_SCAN_SCHEDULE)
  const [rateLimitPerSecond, setRateLimitPerSecond] = useState(25)
  const [concurrency, setConcurrency] = useState(10)
  const [timeoutSeconds, setTimeoutSeconds] = useState(30)

  const deviceTypes = useMemo(() => {
    const values = new Set()
    entries.forEach(entry => {
      if (entry.device_type) values.add(entry.device_type)
    })
    return [...values].sort()
  }, [entries])

  const subnetOptions = useMemo(() => {
    return entries
      .filter(entry => entry.network && entry.network.includes('/'))
      .map(entry => entry.network)
      .filter((value, index, arr) => arr.indexOf(value) === index)
      .sort()
  }, [entries])

  const deviceOptions = useMemo(() => {
    return entries
      .filter(entry => !entry.network.includes('/'))
      .map(entry => ({
        id: entry.id,
        label: `${entry.network}${entry.system_name ? ` • ${entry.system_name}` : ''}${entry.device_type ? ` • ${entry.device_type}` : ''}`,
        value: entry.id,
      }))
      .sort((a, b) => a.label.localeCompare(b.label))
  }, [entries])

  const { data: profiles = [] } = useQuery({
    queryKey: ['ipam-active-scan-profiles'],
    queryFn: () => listIPAMScanProfiles(false),
  })

  const resetForm = () => {
    setEditingProfileId(null)
    setProfileName('')
    setScopeTarget('')
    setScopeType('subnet')
    setMethods(DEFAULT_SCAN_METHODS)
    setSchedule(DEFAULT_SCAN_SCHEDULE)
    setRateLimitPerSecond(25)
    setConcurrency(10)
    setTimeoutSeconds(30)
  }

  const createProfileMutation = useMutation({
    mutationFn: createIPAMScanProfile,
    onSuccess: () => {
      resetForm()
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-profiles'] })
      toast.success('Active scan profile created')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to create scan profile'),
  })

  const updateProfileMutation = useMutation({
    mutationFn: updateIPAMScanProfile,
    onSuccess: () => {
      resetForm()
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-profiles'] })
      toast.success('Scan profile updated')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to update scan profile'),
  })

  const runProfileMutation = useMutation({
    mutationFn: runIPAMActiveScan,
    onSuccess: (job) => {
      setLastRunJobId(job?.id || null)
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-jobs'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-jobs-count'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-profiles'] })
      toast.success(`Scan started${job?.id ? ` (job #${job.id})` : ''}. Check the Jobs tab for progress.`)
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to start scan'),
  })

  const deleteProfileMutation = useMutation({
    mutationFn: deleteIPAMScanProfile,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-profiles'] })
      toast.success('Scan profile deleted')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to delete scan profile'),
  })

  const toggleProfileMutation = useMutation({
    mutationFn: toggleIPAMScanProfile,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-profiles'] })
      toast.success('Scan profile updated')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to update scan profile'),
  })

  const duplicateProfileMutation = useMutation({
    mutationFn: duplicateIPAMScanProfile,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-profiles'] })
      toast.success('Scan profile duplicated')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to duplicate scan profile'),
  })

  const handleSubmitProfile = () => {
    const name = profileName.trim() || `Active Scan ${new Date().toLocaleString()}`
    const target = scopeTarget.trim()
    const scope = {}

    if (scopeType === 'subnet') {
      if (!target) {
        toast.error('Select or enter a subnet to scan')
        return
      }
      scope.subnet_cidr = target
    } else if (scopeType === 'device_type') {
      if (!target) {
        toast.error('Select a device type to scan')
        return
      }
      scope.device_type = target
    } else if (scopeType === 'device') {
      if (!target) {
        toast.error('Select a device to scan')
        return
      }
      scope.ipam_entry_id = Number(target)
    }

    const payload = {
      name,
      enabled: true,
      scope_type: scopeType,
      scope,
      methods,
      rate_limit_per_second: Number(rateLimitPerSecond) || 25,
      concurrency: Number(concurrency) || 10,
      timeout_seconds: Number(timeoutSeconds) || 30,
      schedule,
    }

    if (editingProfileId) {
      updateProfileMutation.mutate({ profileId: editingProfileId, ...payload })
    } else {
      createProfileMutation.mutate(payload)
    }
  }

  const handleEditProfile = (profile) => {
    setEditingProfileId(profile.id)
    setProfileName(profile.name || '')
    setScopeType(profile.scope_type || 'subnet')
    setScopeTarget(String(
      profile.scope?.subnet_cidr || profile.scope?.device_type || profile.scope?.ipam_entry_id || ''
    ))
    setMethods({ ...DEFAULT_SCAN_METHODS, ...(profile.methods || {}) })
    setSchedule({ ...DEFAULT_SCAN_SCHEDULE, ...(profile.schedule || {}) })
    setRateLimitPerSecond(profile.rate_limit_per_second || 25)
    setConcurrency(profile.concurrency || 10)
    setTimeoutSeconds(profile.timeout_seconds || 30)
  }

  const handleRunProfile = (profile) => {
    const payload = { profile_id: profile.id, timeout_seconds: profile.timeout_seconds || 30 }
    runProfileMutation.mutate(payload)
  }

  const handleDeleteProfile = (profileId) => {
    if (editingProfileId === profileId) resetForm()
    deleteProfileMutation.mutate(profileId)
  }

  const handleToggleProfile = (profile) => {
    toggleProfileMutation.mutate({ profileId: profile.id, enabled: !profile.enabled })
  }

  const handleDuplicateProfile = (profileId) => {
    duplicateProfileMutation.mutate(profileId)
  }

  const isSaving = createProfileMutation.isPending || updateProfileMutation.isPending
  const checkboxCls = 'flex items-center gap-2 text-sm cursor-pointer select-none'
  const numberInputCls = `w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`

  return (
    <>
      <div className={`rounded-xl border p-5 ${isDarkMode ? 'border-[#2a2a2a] bg-[#0f1720]' : 'border-gray-200 bg-white'}`}>
        <div className="flex items-center justify-between gap-3 flex-wrap mb-4">
          <div>
            <h3 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {editingProfileId ? `Edit Profile #${editingProfileId}` : 'Create Profile'}
            </h3>
            <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              Direct scans at subnets, devices, or device classes already in IPAM, and control how/when they run.
            </p>
          </div>
          {editingProfileId && (
            <button onClick={resetForm} className={`px-3 py-1.5 rounded-lg text-xs ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>
              Cancel edit
            </button>
          )}
        </div>

        {/* Scope */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 mb-4">
          <select value={scopeType} onChange={e => { setScopeType(e.target.value); setScopeTarget('') }} className={`px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`}>
            <option value="subnet">Subnet</option>
            <option value="device">Device</option>
            <option value="device_type">Device type</option>
          </select>

          <input value={profileName} onChange={e => setProfileName(e.target.value)} placeholder="Profile name" className={`px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-gray-50 border-gray-300 text-gray-900 placeholder-gray-400'}`} />

          {scopeType === 'subnet' && (
            <select value={scopeTarget} onChange={e => setScopeTarget(e.target.value)} className={`md:col-span-2 px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`}>
              <option value="">Choose subnet...</option>
              {subnetOptions.map(option => <option key={option} value={option}>{option}</option>)}
            </select>
          )}

          {scopeType === 'device_type' && (
            <select value={scopeTarget} onChange={e => setScopeTarget(e.target.value)} className={`md:col-span-2 px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`}>
              <option value="">Choose device type...</option>
              {deviceTypes.map(option => <option key={option} value={option}>{option}</option>)}
            </select>
          )}

          {scopeType === 'device' && (
            <select value={scopeTarget} onChange={e => setScopeTarget(e.target.value)} className={`md:col-span-2 px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`}>
              <option value="">Choose device...</option>
              {deviceOptions.map(option => <option key={option.id} value={option.value}>{option.label}</option>)}
            </select>
          )}
        </div>

        {/* Methods */}
        <div className="mb-4">
          <div className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Collection methods</div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mb-2">
            {[
              ['tcp_probe', 'TCP probe'],
              ['banner_grab', 'Banner grab'],
              ['snmp_probe', 'SNMP'],
              ['dns_probe', 'DNS PTR'],
              ['tls_probe', 'TLS cert CN'],
              ['udp_probe', 'UDP (NetBIOS/mDNS/SSDP)'],
              ['http_fingerprint', 'HTTP fingerprint'],
              ['topology_discovery', 'Topology (LLDP/CDP/ARP)'],
            ].map(([key, label]) => (
              <label key={key} className={`${checkboxCls} ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                <input type="checkbox" checked={!!methods[key]} onChange={e => setMethods(m => ({ ...m, [key]: e.target.checked }))} />
                {label}
              </label>
            ))}
          </div>
          {methods.snmp_probe && (
            <input
              value={methods.snmp_community || ''}
              onChange={e => setMethods(m => ({ ...m, snmp_community: e.target.value }))}
              placeholder="SNMP community string (default: public)"
              className={`px-3 py-2 rounded-lg border text-sm w-full md:w-64 ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-gray-50 border-gray-300 text-gray-900 placeholder-gray-400'}`}
            />
          )}
        </div>

        {/* Rate limit / concurrency / timeout */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-4">
          <div>
            <label className={`text-xs font-medium mb-1 block ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Rate limit (attempts/sec)</label>
            <input type="number" min={1} max={5000} value={rateLimitPerSecond} onChange={e => setRateLimitPerSecond(e.target.value)} className={numberInputCls} />
          </div>
          <div>
            <label className={`text-xs font-medium mb-1 block ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Concurrency</label>
            <input type="number" min={1} max={200} value={concurrency} onChange={e => setConcurrency(e.target.value)} className={numberInputCls} />
          </div>
          <div>
            <label className={`text-xs font-medium mb-1 block ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Timeout (sec)</label>
            <input type="number" min={5} max={300} value={timeoutSeconds} onChange={e => setTimeoutSeconds(e.target.value)} className={numberInputCls} />
          </div>
        </div>

        {/* Schedule */}
        <div className="mb-4">
          <div className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Schedule</div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
            <div>
              <select
                value={schedule.enabled ? schedule.frequency : 'manual'}
                onChange={e => {
                  const frequency = e.target.value
                  setSchedule(s => ({ ...s, frequency, enabled: frequency !== 'manual' }))
                }}
                className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`}
              >
                <option value="manual">Manual only</option>
                <option value="hourly">Hourly</option>
                <option value="daily">Daily</option>
                <option value="weekly">Weekly</option>
              </select>
            </div>
            {schedule.enabled && (schedule.frequency === 'daily' || schedule.frequency === 'weekly') && (
              <div>
                <label className={`text-xs font-medium mb-1 block ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Time (UTC)</label>
                <input type="time" value={schedule.time || '02:00'} onChange={e => setSchedule(s => ({ ...s, time: e.target.value }))} className={numberInputCls} />
              </div>
            )}
            {schedule.enabled && schedule.frequency === 'weekly' && (
              <div>
                <label className={`text-xs font-medium mb-1 block ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Day of week</label>
                <select value={schedule.day_of_week || 'monday'} onChange={e => setSchedule(s => ({ ...s, day_of_week: e.target.value }))} className={numberInputCls}>
                  {DAY_OF_WEEK_OPTIONS.map(d => <option key={d} value={d}>{d.charAt(0).toUpperCase() + d.slice(1)}</option>)}
                </select>
              </div>
            )}
          </div>
        </div>

        <button
          onClick={handleSubmitProfile}
          disabled={isSaving}
          className={`px-4 py-2 rounded-lg text-sm font-medium ${isDarkMode ? 'bg-teal-600 hover:bg-teal-700 text-white disabled:opacity-60' : 'bg-teal-500 hover:bg-teal-600 text-white disabled:opacity-60'}`}
        >
          {isSaving ? 'Saving...' : editingProfileId ? 'Save Changes' : 'Create Profile'}
        </button>
      </div>

      <div className={`rounded-xl border p-5 mt-4 ${isDarkMode ? 'border-[#2a2a2a] bg-[#101b22]' : 'border-gray-200 bg-white'}`}>
        <div className="flex items-center justify-between mb-4">
          <h3 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Saved Profiles</h3>
          {lastRunJobId && <span className={`text-xs ${isDarkMode ? 'text-teal-400' : 'text-teal-700'}`}>Last run: job #{lastRunJobId}</span>}
        </div>

        {profiles.length === 0 ? (
          <div className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>No scan profiles yet. Create one from the form above.</div>
        ) : (
          <div className="space-y-3">
            {profiles.map(profile => {
              const enabledMethods = Object.entries(profile.methods || {})
                .filter(([k, v]) => v === true && k !== 'credentialless_check')
                .map(([k]) => k.replace('_probe', '').replace('_grab', ''))
              const scheduleLabel = profile.schedule?.enabled ? profile.schedule.frequency : 'manual'
              return (
                <div key={profile.id} className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-3 py-3 ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-gray-50'}`}>
                  <div>
                    <div className={`font-medium flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                      {profile.name}
                      <span className={`text-[10px] px-1.5 py-0.5 rounded-full uppercase ${isDarkMode ? 'bg-[#1e293b] text-gray-300' : 'bg-gray-200 text-gray-600'}`}>{scheduleLabel}</span>
                    </div>
                    <div className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                      {profile.scope_type === 'subnet' && profile.scope?.subnet_cidr ? `Subnet: ${profile.scope.subnet_cidr}` : ''}
                      {profile.scope_type === 'device_type' && profile.scope?.device_type ? `Device type: ${profile.scope.device_type}` : ''}
                      {profile.scope_type === 'device' && profile.scope?.ipam_entry_id ? `Device ID: ${profile.scope.ipam_entry_id}` : ''}
                      {enabledMethods.length > 0 ? ` · Methods: ${enabledMethods.join(', ')}` : ''}
                      {profile.next_run_at ? ` · Next run: ${new Date(profile.next_run_at).toLocaleString()}` : ''}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button onClick={() => handleRunProfile(profile)} disabled={runProfileMutation.isPending} className={`px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white' : 'bg-gray-200 hover:bg-gray-300 text-gray-800'}`}>
                      Run scan
                    </button>
                    <button onClick={() => handleEditProfile(profile)} className={`px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#1e293b] text-indigo-200' : 'bg-indigo-100 text-indigo-700'}`}>
                      Edit
                    </button>
                    <button onClick={() => handleToggleProfile(profile)} className={`px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#1e293b] text-sky-200' : 'bg-sky-100 text-sky-800'}`}>
                      {profile.enabled ? 'Disable' : 'Enable'}
                    </button>
                    <button onClick={() => handleDuplicateProfile(profile.id)} className={`px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#1b1b1b] text-gray-200' : 'bg-gray-100 text-gray-700'}`}>
                      Duplicate
                    </button>
                    <button onClick={() => handleDeleteProfile(profile.id)} className={`px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-red-900/40 text-red-200' : 'bg-red-100 text-red-700'}`}>
                      Delete
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </>
  )
}

function IPAMScanJobsTab({ isDarkMode }) {
  const queryClient = useQueryClient()
  const [statusFilter, setStatusFilter] = useState('')
  const [page, setPage] = useState(0)

  const { data: jobs = [] } = useQuery({
    queryKey: ['ipam-active-scan-jobs', statusFilter, page],
    queryFn: () => getIPAMScanJobs({ limit: IPAM_SCAN_JOBS_PAGE_SIZE, offset: page * IPAM_SCAN_JOBS_PAGE_SIZE, status: statusFilter || null }),
    refetchInterval: 5000,
  })

  const { data: countData } = useQuery({
    queryKey: ['ipam-active-scan-jobs-count', statusFilter],
    queryFn: () => getIPAMScanJobsCount({ status: statusFilter || null }),
    refetchInterval: 5000,
  })
  const total = countData?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / IPAM_SCAN_JOBS_PAGE_SIZE))

  const cancelJobMutation = useMutation({
    mutationFn: cancelIPAMScanJob,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-jobs'] })
      toast.success('Scan job cancelled')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to cancel scan job'),
  })

  const rerunJobMutation = useMutation({
    mutationFn: rerunIPAMScanJob,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-active-scan-jobs'] })
      toast.success('Scan job rerun started')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to rerun scan job'),
  })

  const statusBadgeClass = (status) => {
    switch (status) {
      case 'completed': return isDarkMode ? 'bg-emerald-900/40 text-emerald-200' : 'bg-emerald-100 text-emerald-700'
      case 'running': return isDarkMode ? 'bg-sky-900/40 text-sky-200' : 'bg-sky-100 text-sky-700'
      case 'queued': return isDarkMode ? 'bg-yellow-900/40 text-yellow-200' : 'bg-yellow-100 text-yellow-700'
      case 'failed': return isDarkMode ? 'bg-red-900/40 text-red-200' : 'bg-red-100 text-red-700'
      default: return isDarkMode ? 'bg-gray-700 text-gray-300' : 'bg-gray-200 text-gray-600'
    }
  }

  const formatDuration = (job) => {
    if (!job.started_at) return null
    const start = new Date(job.started_at).getTime()
    const end = job.finished_at ? new Date(job.finished_at).getTime() : Date.now()
    const seconds = Math.max(0, Math.round((end - start) / 1000))
    if (seconds < 60) return `${seconds}s`
    return `${Math.floor(seconds / 60)}m ${seconds % 60}s`
  }

  return (
    <div className={`rounded-xl border p-5 ${isDarkMode ? 'border-[#2a2a2a] bg-[#0d1720]' : 'border-gray-200 bg-white'}`}>
      <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
        <div>
          <h3 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Scan Jobs</h3>
          <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Monitor, cancel, or retry active scan executions.</p>
        </div>
        <select value={statusFilter} onChange={e => { setStatusFilter(e.target.value); setPage(0) }} className={`px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`}>
          <option value="">All statuses</option>
          {IPAM_SCAN_JOB_STATUS_OPTIONS.map(s => <option key={s} value={s}>{s}</option>)}
        </select>
      </div>

      {jobs.length === 0 ? (
        <div className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>No scan jobs match this filter.</div>
      ) : (
        <div className="space-y-2">
          {jobs.map(job => (
            <div key={job.id} className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-sm ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-gray-50'}`}>
              <div>
                <div className={`font-medium flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  Job #{job.id}
                  <span className={`px-2 py-0.5 rounded-full text-xs inline-flex items-center gap-1 ${statusBadgeClass(job.status)}`}>
                    {job.status === 'running' && <span className="w-1.5 h-1.5 rounded-full bg-current animate-pulse" aria-hidden="true" />}
                    {job.status}
                  </span>
                  <span className={`text-xs px-2 py-0.5 rounded-full ${isDarkMode ? 'bg-[#1e293b] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>{job.trigger_type}</span>
                  {formatDuration(job) && (
                    <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{formatDuration(job)}</span>
                  )}
                </div>
                <div className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  {job.summary?.targets ?? 0} targets
                  {job.status === 'running' && job.summary?.phase === 'scanning' && ' · scanning…'}
                  {typeof job.summary?.auto_applied === 'number' && ` · ${job.summary.auto_applied} auto-applied`}
                  {typeof job.summary?.pending_review === 'number' && ` · ${job.summary.pending_review} pending review`}
                  {typeof job.summary?.unregistered === 'number' && job.summary.unregistered > 0 && ` · ${job.summary.unregistered} unregistered`}
                  {typeof job.summary?.dead_hosts === 'number' && job.summary.dead_hosts > 0 && ` · ${job.summary.dead_hosts} unresponsive`}
                  {typeof job.summary?.snmp_responsive_targets === 'number' && job.summary.snmp_responsive_targets === 0 && job.summary?.methods?.includes('snmp_probe') && ' · no SNMP responses'}
                  {job.summary?.target_cap_reached && ' · target cap reached (results truncated)'}
                  {job.error?.message && ` · error: ${job.error.message}`}
                </div>
                {job.summary?.topology_warning && (
                  <div className={`mt-1 max-w-3xl text-xs ${isDarkMode ? 'text-amber-300' : 'text-amber-700'}`}>
                    {job.summary.topology_warning}
                  </div>
                )}
              </div>
              <div className="flex items-center gap-2">
                {job.status !== 'completed' && job.status !== 'failed' && job.status !== 'cancelled' && (
                  <button onClick={() => cancelJobMutation.mutate(job.id)} className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-red-900/40 text-red-200' : 'bg-red-100 text-red-700'}`}>
                    Cancel
                  </button>
                )}
                {(job.status === 'failed' || job.status === 'cancelled') && job.profile_id && (
                  <button onClick={() => rerunJobMutation.mutate(job.id)} className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-teal-900/40 text-teal-200' : 'bg-teal-100 text-teal-700'}`}>
                    Rerun
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {total > IPAM_SCAN_JOBS_PAGE_SIZE && (
        <div className="flex items-center justify-between mt-4 text-xs">
          <span className={isDarkMode ? 'text-gray-400' : 'text-gray-600'}>Page {page + 1} of {totalPages} ({total} jobs)</span>
          <div className="flex gap-2">
            <button disabled={page === 0} onClick={() => setPage(p => Math.max(0, p - 1))} className={`px-2 py-1 rounded disabled:opacity-40 ${isDarkMode ? 'bg-[#1a1a1a] text-gray-200' : 'bg-gray-200 text-gray-700'}`}>Prev</button>
            <button disabled={page + 1 >= totalPages} onClick={() => setPage(p => p + 1)} className={`px-2 py-1 rounded disabled:opacity-40 ${isDarkMode ? 'bg-[#1a1a1a] text-gray-200' : 'bg-gray-200 text-gray-700'}`}>Next</button>
          </div>
        </div>
      )}
    </div>
  )
}

function IPAMDeviceCandidatesPanel({ isDarkMode }) {
  const queryClient = useQueryClient()
  const { data: candidates = [], isLoading } = useQuery({
    queryKey: ['ipam-device-candidates', 'new'],
    queryFn: () => listIPAMDeviceCandidates('new'),
    refetchInterval: 30000,
  })

  const dismissMutation = useMutation({
    mutationFn: dismissIPAMDeviceCandidate,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-device-candidates'] })
      toast.success('Candidate dismissed')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to dismiss candidate'),
  })

  // Candidates are unresolved topology neighbors (e.g. LLDP/CDP/FDB peers that
  // could not be matched to an existing IPAM entry). They are never turned into
  // confirmed topology edges automatically — an analyst reviews them here.
  if (!isLoading && candidates.length === 0) return null

  const sourceLabel = (src) => {
    if (src === 'topology_neighbor') return 'Topology neighbor'
    return src || 'Unknown'
  }

  return (
    <div className={`rounded-xl border p-5 mb-4 ${isDarkMode ? 'border-[#2a2a2a] bg-[#0d1720]' : 'border-gray-200 bg-white'}`}>
      <div className="mb-3">
        <h3 className={`text-base font-semibold flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          <FiShare2 className="opacity-70" />
          Device Candidates
          <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${isDarkMode ? 'bg-amber-500/15 text-amber-300' : 'bg-amber-100 text-amber-700'}`}>{candidates.length}</span>
        </h3>
        <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          Unresolved neighbors discovered by topology collection (LLDP/CDP/FDB) that could not be matched to an existing IPAM record. Add them to IPAM to confirm, or dismiss false positives.
        </p>
      </div>
      {isLoading ? (
        <div className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Loading candidates…</div>
      ) : (
        <div className="space-y-2">
          {candidates.map(c => (
            <div key={c.id} className={`rounded-lg border px-3 py-2.5 flex flex-wrap items-center justify-between gap-2 ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-gray-50'}`}>
              <div>
                <div className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  {c.name || c.host}
                  {c.already_managed && (
                    <span className={`ml-2 px-1.5 py-0.5 rounded text-[10px] font-medium ${isDarkMode ? 'bg-emerald-500/15 text-emerald-300' : 'bg-emerald-100 text-emerald-700'}`}>Already managed</span>
                  )}
                </div>
                <div className={`text-xs flex items-center gap-2 flex-wrap ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  <span>{c.host}</span>
                  {c.device_type && <span>· {c.device_type}</span>}
                  {c.platform_hint && <span>· {c.platform_hint}</span>}
                  <span>· {sourceLabel(c.source)}</span>
                  <span>· confidence {Math.round((c.confidence || 0) * 100)}%</span>
                </div>
              </div>
              <button
                onClick={() => dismissMutation.mutate(c.id)}
                disabled={dismissMutation.isPending}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#333] text-gray-300 disabled:opacity-60' : 'bg-gray-200 hover:bg-gray-300 text-gray-700 disabled:opacity-60'}`}
              >
                Dismiss
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function IPAMScanReviewTab({ isDarkMode }) {
  const queryClient = useQueryClient()
  const [reviewStatus, setReviewStatus] = useState('pending_review')
  const [selectedIds, setSelectedIds] = useState(new Set())
  const [promotingId, setPromotingId] = useState(null)
  const [promoteForm, setPromoteForm] = useState({ network_location: '', system_name: '', device_type: '', os: '', description: '' })

  const { data: results = [], isLoading: resultsLoading, isError: resultsError, error: resultsErrorDetail } = useQuery({
    queryKey: ['ipam-scan-review-queue', reviewStatus],
    queryFn: () => getIPAMScanResultsQueue({ review_status: reviewStatus, limit: 100 }),
    refetchInterval: 10000,
  })

  const { data: networkLocations = [] } = useQuery({
    queryKey: ['networkLocations'],
    queryFn: getNetworkLocations,
  })

  const toggleSelected = (id) => {
    setSelectedIds(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const toggleSelectAll = () => {
    const pending = results.filter(r => r.review_status === 'pending_review').map(r => r.id)
    setSelectedIds(prev => (prev.size === pending.length ? new Set() : new Set(pending)))
  }

  const approveMutation = useMutation({
    mutationFn: approveIPAMScanResult,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-scan-review-queue'] })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      toast.success('Result approved')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to approve result'),
  })

  const rejectMutation = useMutation({
    mutationFn: rejectIPAMScanResult,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-scan-review-queue'] })
      toast.success('Result rejected')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to reject result'),
  })

  const bulkApproveMutation = useMutation({
    mutationFn: (ids) => batchReviewIPAMScanResults({ resultIds: ids, action: 'approve' }),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['ipam-scan-review-queue'] })
      setSelectedIds(new Set())
      if (data?.failed_count) {
        toast.error(`Approved ${data.succeeded_count}; failed IDs: ${(data.failed || []).join(', ')}. Review individually.`)
      } else {
        toast.success(`Approved ${data?.succeeded_count ?? 0} result(s)`)
      }
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Bulk approve failed'),
  })

  const bulkRejectMutation = useMutation({
    mutationFn: (ids) => batchReviewIPAMScanResults({ resultIds: ids, action: 'reject' }),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['ipam-scan-review-queue'] })
      setSelectedIds(new Set())
      if (data?.failed_count) {
        toast.error(`Rejected ${data.succeeded_count}; failed IDs: ${(data.failed || []).join(', ')}. Review individually.`)
      } else {
        toast.success(`Rejected ${data?.succeeded_count ?? 0} result(s)`)
      }
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Bulk reject failed'),
  })

  const promoteMutation = useMutation({
    mutationFn: promoteIPAMScanResult,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam-scan-review-queue'] })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      setPromotingId(null)
      setPromoteForm({ network_location: '', system_name: '', device_type: '', os: '', description: '' })
      toast.success('IPAM entry created')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to create IPAM entry'),
  })

  const startPromote = (result) => {
    const candidate = result.result?.identity_candidate || {}
    setPromotingId(result.id)
    setPromoteForm({
      network_location: '',
      system_name: candidate.system_name || '',
      device_type: candidate.device_type || '',
      os: candidate.os || '',
      description: candidate.description || '',
    })
  }

  const submitPromote = () => {
    if (!promoteForm.network_location.trim()) {
      toast.error('Network location is required')
      return
    }
    promoteMutation.mutate({ resultId: promotingId, ...promoteForm })
  }

  const evidenceBadges = (evidence) => {
    if (!evidence) return []
    const badges = []
    if (evidence.snmp_confirmed) badges.push('SNMP')
    if (evidence.dns_confirmed) badges.push('DNS')
    if (evidence.tls_confirmed) badges.push('TLS')
    if (evidence.banner_matched) badges.push('Banner')
    return badges
  }

  const pendingCount = results.filter(r => r.review_status === 'pending_review').length

  return (
    <div>
    <IPAMDeviceCandidatesPanel isDarkMode={isDarkMode} />
    <div className={`rounded-xl border p-5 ${isDarkMode ? 'border-[#2a2a2a] bg-[#0d1720]' : 'border-gray-200 bg-white'}`}>
      <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
        <div>
          <h3 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Result Review</h3>
          <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Low-confidence findings and identity conflicts wait here before touching IPAM records. Nonconflicting high-confidence findings may be auto-applied and logged.
          </p>
        </div>
        <select value={reviewStatus} onChange={e => { setReviewStatus(e.target.value); setSelectedIds(new Set()) }} className={`px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`}>
          {IPAM_SCAN_REVIEW_STATUS_OPTIONS.map(opt => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
        </select>
      </div>

      {pendingCount > 0 && (
        <div className={`flex items-center gap-3 mb-3 px-3 py-2 rounded-lg text-xs ${isDarkMode ? 'bg-[#111] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
          <label className={`flex items-center gap-2 cursor-pointer ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            <input type="checkbox" checked={selectedIds.size === pendingCount && pendingCount > 0} onChange={toggleSelectAll} />
            Select all pending ({pendingCount})
          </label>
          {selectedIds.size > 0 && (
            <div className="flex gap-2 ml-auto">
              <button onClick={() => bulkApproveMutation.mutate([...selectedIds])} className={`px-3 py-1.5 rounded-lg font-medium ${isDarkMode ? 'bg-emerald-700 hover:bg-emerald-600 text-white' : 'bg-emerald-500 hover:bg-emerald-600 text-white'}`}>
                Approve {selectedIds.size} selected
              </button>
              <button onClick={() => bulkRejectMutation.mutate([...selectedIds])} className={`px-3 py-1.5 rounded-lg font-medium ${isDarkMode ? 'bg-red-900/40 text-red-200' : 'bg-red-100 text-red-700'}`}>
                Reject {selectedIds.size} selected
              </button>
            </div>
          )}
        </div>
      )}

      {resultsLoading ? (
        <div className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Loading scan results...</div>
      ) : resultsError ? (
        <div role="alert" className="text-sm text-red-500">{resultsErrorDetail?.response?.status === 403 ? 'You do not have permission to view scan results.' : 'Unable to load scan results.'}</div>
      ) : results.length === 0 ? (
        <div className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>No results in this category.</div>
      ) : (
        <div className="space-y-2">
          {results.map(result => (
            <div key={result.id} className={`rounded-lg border px-3 py-3 ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-gray-50'}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-start gap-2">
                  {result.review_status === 'pending_review' && (
                    <input type="checkbox" className="mt-1" checked={selectedIds.has(result.id)} onChange={() => toggleSelected(result.id)} />
                  )}
                  <div>
                    <div className={`font-medium flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                      {result.ip || `Entry #${result.ipam_entry_id}`}
                      {result.review_status === 'pending_review' && result.ipam_entry_id && (
                        <span title="Approving updates an existing IPAM record" className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${isDarkMode ? 'bg-amber-500/15 text-amber-300' : 'bg-amber-100 text-amber-700'}`}>Profile update</span>
                      )}
                      {result.review_status === 'pending_review' && !result.ipam_entry_id && (
                        <span title="Approving fills in identity on a new/blank record" className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${isDarkMode ? 'bg-sky-500/15 text-sky-300' : 'bg-sky-100 text-sky-700'}`}>New identity</span>
                      )}
                    </div>
                    <div className={`text-xs flex items-center gap-2 flex-wrap ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                      <span>Job #{result.job_id} · {result.method} · confidence {Math.round((result.confidence || 0) * 100)}%</span>
                      {evidenceBadges(result.evidence).map(badge => (
                        <span key={badge} className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${isDarkMode ? 'bg-[#1e293b] text-sky-300' : 'bg-sky-100 text-sky-700'}`}>{badge}</span>
                      ))}
                    </div>
                  </div>
                </div>
                {result.review_status === 'pending_review' && (
                  <div className="flex gap-2">
                    <button onClick={() => approveMutation.mutate(result.id)} className={`px-3 py-1.5 rounded-lg text-xs font-medium ${isDarkMode ? 'bg-emerald-700 hover:bg-emerald-600 text-white' : 'bg-emerald-500 hover:bg-emerald-600 text-white'}`}>
                      Approve
                    </button>
                    <button onClick={() => rejectMutation.mutate(result.id)} className={`px-3 py-1.5 rounded-lg text-xs font-medium ${isDarkMode ? 'bg-red-900/40 text-red-200' : 'bg-red-100 text-red-700'}`}>
                      Reject
                    </button>
                  </div>
                )}
                {result.review_status === 'unregistered_host' && (
                  <div className="flex gap-2">
                    <button onClick={() => startPromote(result)} className={`px-3 py-1.5 rounded-lg text-xs font-medium ${isDarkMode ? 'bg-indigo-700 hover:bg-indigo-600 text-white' : 'bg-indigo-500 hover:bg-indigo-600 text-white'}`}>
                      Create IPAM Entry
                    </button>
                  </div>
                )}
              </div>
              <IPAMScanObservation result={result} isDarkMode={isDarkMode} />
              {promotingId === result.id && (
                <div className={`mt-3 rounded-lg border p-3 space-y-2 ${isDarkMode ? 'border-[#2a2a2a] bg-[#0d1720]' : 'border-gray-200 bg-white'}`}>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    <div>
                      <input
                        value={promoteForm.network_location}
                        onChange={e => setPromoteForm(f => ({ ...f, network_location: e.target.value }))}
                        placeholder="Network location *"
                        list="promote-locations-list"
                        className={`w-full px-2.5 py-1.5 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-gray-50 border-gray-300 text-gray-900 placeholder-gray-400'}`}
                      />
                      <datalist id="promote-locations-list">
                        {networkLocations.map(loc => <option key={loc} value={loc} />)}
                      </datalist>
                    </div>
                    <input
                      value={promoteForm.system_name}
                      onChange={e => setPromoteForm(f => ({ ...f, system_name: e.target.value }))}
                      placeholder="System name"
                      className={`px-2.5 py-1.5 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-gray-50 border-gray-300 text-gray-900 placeholder-gray-400'}`}
                    />
                    <select value={promoteForm.device_type} onChange={e => setPromoteForm(f => ({ ...f, device_type: e.target.value }))} className={`px-2.5 py-1.5 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`}>
                      <option value="">Device type...</option>
                      {DEVICE_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
                    </select>
                    <select value={promoteForm.os} onChange={e => setPromoteForm(f => ({ ...f, os: e.target.value }))} className={`px-2.5 py-1.5 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-gray-50 border-gray-300 text-gray-900'}`}>
                      <option value="">Operating system...</option>
                      {OS_TYPES.map(o => <option key={o} value={o}>{o}</option>)}
                    </select>
                  </div>
                  <textarea
                    value={promoteForm.description}
                    onChange={e => setPromoteForm(f => ({ ...f, description: e.target.value }))}
                    placeholder="Description"
                    rows={2}
                    className={`w-full px-2.5 py-1.5 rounded border text-sm resize-none ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-gray-50 border-gray-300 text-gray-900 placeholder-gray-400'}`}
                  />
                  <div className="flex gap-2">
                    <button onClick={submitPromote} disabled={promoteMutation.isPending} className={`px-3 py-1.5 rounded-lg text-xs font-medium ${isDarkMode ? 'bg-emerald-700 hover:bg-emerald-600 text-white disabled:opacity-60' : 'bg-emerald-500 hover:bg-emerald-600 text-white disabled:opacity-60'}`}>
                      {promoteMutation.isPending ? 'Creating...' : 'Create'}
                    </button>
                    <button onClick={() => setPromotingId(null)} className={`px-3 py-1.5 rounded-lg text-xs font-medium ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>
                      Cancel
                    </button>
                  </div>
                </div>
              )}
              {result.result?.identity_candidate && Object.keys(result.result.identity_candidate).length > 0 && (
                result.current_fields ? (
                  <div className={`mt-2 text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    <div className={`mb-1 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Proposed changes</div>
                    <div className="flex flex-col gap-1">
                      {Object.entries(result.result.identity_candidate).map(([key, value]) => {
                        const before = result.current_fields?.[key]
                        const changed = String(before ?? '') !== String(value ?? '')
                        return (
                          <div key={key} className="flex flex-wrap items-center gap-1">
                            <span className={`px-1.5 py-0.5 rounded font-medium ${isDarkMode ? 'bg-[#1e293b] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>{key}</span>
                            <span className={`px-1.5 py-0.5 rounded line-through ${isDarkMode ? 'bg-[#2a2a2a] text-gray-500' : 'bg-gray-200 text-gray-500'}`}>{before ? String(before) : '—'}</span>
                            <span aria-hidden="true" className={isDarkMode ? 'text-gray-500' : 'text-gray-400'}>→</span>
                            <span className={`px-1.5 py-0.5 rounded ${changed ? (isDarkMode ? 'bg-emerald-500/15 text-emerald-300' : 'bg-emerald-100 text-emerald-700') : (isDarkMode ? 'bg-[#1e293b] text-gray-300' : 'bg-gray-200 text-gray-700')}`}>{String(value)}</span>
                          </div>
                        )
                      })}
                    </div>
                  </div>
                ) : (
                  <div className={`mt-2 text-xs flex flex-wrap gap-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    {Object.entries(result.result.identity_candidate).map(([key, value]) => (
                      <span key={key} className={`px-2 py-0.5 rounded ${isDarkMode ? 'bg-[#1e293b]' : 'bg-gray-200'}`}>{key}: {String(value)}</span>
                    ))}
                  </div>
                )
              )}
              {Array.isArray(result.result?.open_ports) && result.result.open_ports.length > 0 && (
                <div className={`mt-1 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Open ports: {result.result.open_ports.join(', ')}</div>
              )}
              {result.reviewed_by && (
                <div className={`mt-1 text-xs italic ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Reviewed by {result.reviewed_by}</div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
    </div>
  )
}


export default function IPAM() {
  const missionId = useMissionId()
  const [params] = useSearchParams()
  const { user } = useAuth()
  if (missionId && params.get('inventory') !== '1') return <div key={missionId} className="space-y-6">
    <MissionIPAM />
    <IPAMWorkspaceInventory missionId={missionId} discoveryUser={user} />
  </div>
  if (missionId) return <div key={missionId} className="space-y-4">
    <p className="text-sm">Global inventory across all workspaces, read-only from this mission. Switch to Global Operations for global tools. <MissionInventoryLink id={missionId} inventory /></p>
    <IPAMWorkspaceInventory missionId={null} />
  </div>
  return <GlobalIPAM key="global" />
}

function GlobalIPAM() {
  const { user } = useAuth()
  const [editingCell, setEditingCell] = useState(null)
  const [editValue, setEditValue] = useState('')
  const [expandedRowId, setExpandedRowId] = useState(null)
  const [expandedInterfacesIds, setExpandedInterfacesIds] = useState(new Set())
  const [newComments, setNewComments] = useState({})
  const [selectedEntries, setSelectedEntries] = useState(new Set())
  const [detailPanelEntry, setDetailPanelEntry] = useState(null) // null=closed, object=edit, 'create'=new
  const [flatDeletedEntry, setFlatDeletedEntry] = useState(null)

  // URL-based drilldown routing: read initial state from URL params
  const [viewMode, setViewMode] = useState(() => {
    const params = new URLSearchParams(window.location.search)
    const v = params.get('ipam_view')
    if (v === 'grouped') return 'table'
    if (v === 'table') return 'legacy'
    return ['dashboard', 'legacy', 'flat', 'topology', 'topology_lab', 'discovery', 'active', 'devices'].includes(v) ? v : 'dashboard'
  })
  const [drilldown, setDrilldown] = useState(() => {
    const params = new URLSearchParams(window.location.search)
    const level = params.get('ipam_level') || 'dashboard'
    const location = params.get('ipam_location')
    const subnetNetwork = params.get('ipam_subnet')
    if (level === 'subnet' && location && subnetNetwork) return { level, location, subnetNetwork }
    if (level === 'location' && location) return { level, location }
    return { level: 'dashboard' }
  })
  const [searchTerm, setSearchTerm] = useState(() => {
    const p = new URLSearchParams(window.location.search)
    return p.get('ipam_search') || ''
  })
  const [networkLocationFilter, setNetworkLocationFilter] = useState(() => {
    const p = new URLSearchParams(window.location.search)
    return p.get('ipam_filter_location') || 'all'
  })
  const [vlanFilter, setVlanFilter] = useState(() => {
    const p = new URLSearchParams(window.location.search)
    return p.get('ipam_filter_vlan') || 'all'
  })
  const [deviceTypeFilter, setDeviceTypeFilter] = useState(() => {
    const p = new URLSearchParams(window.location.search)
    return p.get('ipam_filter_device_type') || 'all'
  })
  const [osFilter, setOsFilter] = useState(() => {
    const p = new URLSearchParams(window.location.search)
    return p.get('ipam_filter_os') || 'all'
  })
  // E3: Criticality and security zone filters
  const [criticalityFilter, setCriticalityFilter] = useState(() => {
    const p = new URLSearchParams(window.location.search)
    return p.get('ipam_filter_criticality') || 'all'
  })
  const [securityZoneFilter, setSecurityZoneFilter] = useState(() => {
    const p = new URLSearchParams(window.location.search)
    return p.get('ipam_filter_security_zone') || 'all'
  })
  const [ownerFilter, setOwnerFilter] = useState(() => {
    const value = new URLSearchParams(window.location.search).get('ipam_filter_owner')
    return ['assigned', 'unassigned'].includes(value) ? value : 'all'
  })
  const [freshnessFilter, setFreshnessFilter] = useState(() => {
    const value = new URLSearchParams(window.location.search).get('ipam_filter_freshness')
    return ['fresh', 'stale', 'unknown'].includes(value) ? value : 'all'
  })
  const [missingLocationFilter, setMissingLocationFilter] = useState(
    () => new URLSearchParams(window.location.search).get('ipam_missing_location') === '1'
  )
  const [discoveryViewState, setDiscoveryViewState] = useState(() => {
    const params = new URLSearchParams(window.location.search)
    const status = params.get('discovery_status')
    const sortCol = params.get('discovery_sort')
    return {
      status: ['', 'pending', 'accepted', 'dismissed'].includes(status) ? status : 'pending',
      search: params.get('discovery_search') || '',
      sortCol: ['ip', 'role', 'os', 'name', 'connections', 'alerts', 'subnet', 'last_seen', 'status'].includes(sortCol) ? sortCol : null,
      sortDir: params.get('discovery_sort_dir') === 'desc' ? 'desc' : 'asc',
    }
  })
  const [deviceViewState, setDeviceViewState] = useState(() => {
    const params = new URLSearchParams(window.location.search)
    return {
      search: params.get('ipam_device_search') || '',
      status: params.get('ipam_device_status') || 'all',
      platform: params.get('ipam_device_platform') || 'all',
    }
  })
  const [showImportModal, setShowImportModal] = useState(false)
  const [importMode, setImportMode] = useState('insert_only')
  const [showSubnetCalculator, setShowSubnetCalculator] = useState(false)
  const [importLocation, setImportLocation] = useState(() => {
    try { return localStorage.getItem('ipam_last_import_location') || '' } catch { return '' }
  })
  const [savedImportLocation, setSavedImportLocation] = useState('')
  const [pendingFile, setPendingFile] = useState(null)
  // Sorting state
  const [sortField, setSortField] = useState(null)
  const [sortDirection, setSortDirection] = useState('asc')
  // Column-specific filters
  const [columnFilters, setColumnFilters] = useState({})
  // P2: Pagination state
  const [currentPage, setCurrentPage] = useState(1)
  const [pageSize, setPageSize] = useState(50)
  // Bulk edit state
  const [showBulkEditModal, setShowBulkEditModal] = useState(false)
  const [bulkEditValues, setBulkEditValues] = useState({})
  const [activeColumnDropdown, setActiveColumnDropdown] = useState(null)
  // Subnet children collapse/pagination state
  const [expandedSubnets, setExpandedSubnets] = useState(new Set())
  const [subnetChildPages, setSubnetChildPages] = useState({})
  const CHILDREN_PAGE_SIZE = 100
  const [isExporting, setIsExporting] = useState(false)
  const [debouncedSearch, setDebouncedSearch] = useState('')
  // C5: Quick Paste / mass add modal
  const [showPasteModal, setShowPasteModal] = useState(false)
  const [pasteText, setPasteText] = useState('')
  const [pasteLocation, setPasteLocation] = useState('')
  const [pasteDeviceType, setPasteDeviceType] = useState('')
  const [pasteVlan, setPasteVlan] = useState('')
  const [pastePreview, setPastePreview] = useState(null)
  const [pasteApplying, setPasteApplying] = useState(false)
  // C3: Import history modal
  const [showImportHistory, setShowImportHistory] = useState(false)
  const [importHistory, setImportHistory] = useState(null)
  // D2: fill-empty-only toggle for bulk edit
  const [bulkFillEmptyOnly, setBulkFillEmptyOnly] = useState(false)
  // E4: Column visibility toggle (hidden by default: gateway, dhcp fields, dns)
  const [hiddenColumns, setHiddenColumns] = useState(new Set(['gateway', 'dhcp_range_start', 'dhcp_range_end', 'dns_primary', 'dns_secondary']))
  const [showColumnPicker, setShowColumnPicker] = useState(false)
  const groupedFilters = useMemo(() => ({
    search: searchTerm || undefined,
    location: networkLocationFilter === 'all' ? undefined : networkLocationFilter,
    vlan: vlanFilter === 'all' ? undefined : vlanFilter,
    device_type: deviceTypeFilter === 'all' ? undefined : deviceTypeFilter,
    os_filter: osFilter === 'all' ? undefined : osFilter,
    criticality: criticalityFilter === 'all' ? undefined : criticalityFilter,
    security_zone: securityZoneFilter === 'all' ? undefined : securityZoneFilter,
    owner: ownerFilter === 'all' ? undefined : ownerFilter,
    freshness: freshnessFilter === 'all' ? undefined : freshnessFilter,
    missing_location: missingLocationFilter,
  }), [searchTerm, networkLocationFilter, vlanFilter, deviceTypeFilter, osFilter, criticalityFilter,
    securityZoneFilter, ownerFilter, freshnessFilter, missingLocationFilter])
  const changeGroupedFilter = (key, value) => {
    const setters = {
      search: setSearchTerm, location: setNetworkLocationFilter, vlan: setVlanFilter,
      device_type: setDeviceTypeFilter, os_filter: setOsFilter, criticality: setCriticalityFilter,
      security_zone: setSecurityZoneFilter, owner: setOwnerFilter, freshness: setFreshnessFilter,
      missing_location: setMissingLocationFilter,
    }
    if (key === null) {
      Object.entries(setters).forEach(([name, setter]) =>
        setter(name === 'search' ? '' : name === 'missing_location' ? false : 'all'))
    } else if (setters[key]) {
      setters[key](key === 'search' ? value || '' : key === 'missing_location' ? !!value : value || 'all')
    }
  }
  const fileInputRef = useRef(null)
  const queryClient = useQueryClient()
  const { isDarkMode } = useTheme()

  // Keyboard back navigation (Alt+Left) for dashboard drill-down
  useEffect(() => {
    const handleKeyDown = (e) => {
      if (viewMode !== 'dashboard') return
      // Alt+Left arrow to go up one level
      if (e.altKey && e.key === 'ArrowLeft') {
        e.preventDefault()
        if (drilldown.level === 'subnet') {
          setDrilldown({ level: 'location', location: drilldown.location })
        } else if (drilldown.level === 'location') {
          setDrilldown({ level: 'dashboard' })
        }
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [viewMode, drilldown])

  // E6: keyboard shortcut 'N' to open new entry panel (when not in input/textarea)
  useEffect(() => {
    const handleNewEntryKey = (e) => {
      if (e.key === 'n' && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const tag = document.activeElement?.tagName?.toLowerCase()
        if (tag === 'input' || tag === 'textarea' || tag === 'select' || document.activeElement?.isContentEditable) return
        if (viewMode === 'legacy') {
          e.preventDefault()
          setDetailPanelEntry('create')
        }
      }
    }
    window.addEventListener('keydown', handleNewEntryKey)
    return () => window.removeEventListener('keydown', handleNewEntryKey)
  }, [viewMode])

  // Sync drilldown/viewMode state to URL search params
  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    params.set('ipam_view', viewMode === 'legacy' ? 'table' : viewMode === 'table' ? 'grouped' : viewMode)
    if (searchTerm.trim()) params.set('ipam_search', searchTerm.trim())
    else params.delete('ipam_search')
    if (networkLocationFilter !== 'all') params.set('ipam_filter_location', networkLocationFilter)
    else params.delete('ipam_filter_location')
    if (vlanFilter !== 'all') params.set('ipam_filter_vlan', vlanFilter)
    else params.delete('ipam_filter_vlan')
    if (deviceTypeFilter !== 'all') params.set('ipam_filter_device_type', deviceTypeFilter)
    else params.delete('ipam_filter_device_type')
    if (osFilter !== 'all') params.set('ipam_filter_os', osFilter)
    else params.delete('ipam_filter_os')
    if (criticalityFilter !== 'all') params.set('ipam_filter_criticality', criticalityFilter)
    else params.delete('ipam_filter_criticality')
    if (securityZoneFilter !== 'all') params.set('ipam_filter_security_zone', securityZoneFilter)
    else params.delete('ipam_filter_security_zone')
    if (ownerFilter !== 'all') params.set('ipam_filter_owner', ownerFilter)
    else params.delete('ipam_filter_owner')
    if (freshnessFilter !== 'all') params.set('ipam_filter_freshness', freshnessFilter)
    else params.delete('ipam_filter_freshness')
    if (missingLocationFilter) params.set('ipam_missing_location', '1')
    else params.delete('ipam_missing_location')
    if (discoveryViewState.search) params.set('discovery_search', discoveryViewState.search)
    else params.delete('discovery_search')
    if (discoveryViewState.status !== 'pending') params.set('discovery_status', discoveryViewState.status)
    else params.delete('discovery_status')
    if (discoveryViewState.sortCol) {
      params.set('discovery_sort', discoveryViewState.sortCol)
      params.set('discovery_sort_dir', discoveryViewState.sortDir)
    } else {
      params.delete('discovery_sort')
      params.delete('discovery_sort_dir')
    }
    if (deviceViewState.search) params.set('ipam_device_search', deviceViewState.search)
    else params.delete('ipam_device_search')
    if (deviceViewState.status !== 'all') params.set('ipam_device_status', deviceViewState.status)
    else params.delete('ipam_device_status')
    if (deviceViewState.platform !== 'all') params.set('ipam_device_platform', deviceViewState.platform)
    else params.delete('ipam_device_platform')
    if (viewMode === 'dashboard') {
      params.set('ipam_level', drilldown.level)
      if (drilldown.location) params.set('ipam_location', drilldown.location)
      else params.delete('ipam_location')
      if (drilldown.level === 'subnet' && drilldown.subnet?.network) {
        params.set('ipam_subnet', drilldown.subnet.network)
      } else if (drilldown.subnetNetwork) {
        params.set('ipam_subnet', drilldown.subnetNetwork)
      } else {
        params.delete('ipam_subnet')
      }
    } else {
      params.delete('ipam_level')
      params.delete('ipam_location')
      params.delete('ipam_subnet')
    }
    const newUrl = `${window.location.pathname}?${params.toString()}${window.location.hash}`
    window.history.replaceState(null, '', newUrl)
  }, [
    viewMode,
    drilldown,
    searchTerm,
    networkLocationFilter,
    vlanFilter,
    deviceTypeFilter,
    osFilter,
    criticalityFilter,
    securityZoneFilter,
    ownerFilter,
    freshnessFilter,
    missingLocationFilter,
    discoveryViewState,
    deviceViewState,
  ])

  // U7: Debounce search input
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchTerm), 250)
    return () => clearTimeout(timer)
  }, [searchTerm])

  // U1: Global Escape key handler for modals
  useEffect(() => {
    const handleEscape = (e) => {
      if (e.key === 'Escape') {
        if (detailPanelEntry) setDetailPanelEntry(null)
        else if (showBulkEditModal) setShowBulkEditModal(false)
        else if (showImportModal && !importMutation?.isPending) cancelImport()
      }
    }
    document.addEventListener('keydown', handleEscape)
    return () => document.removeEventListener('keydown', handleEscape)
  }, [showBulkEditModal, showImportModal])

  // Close dropdown when clicking outside
  useEffect(() => {
    const handleClickOutside = (e) => {
      if (activeColumnDropdown && !e.target.closest('.column-dropdown')) {
        setActiveColumnDropdown(null)
      }
    }
    document.addEventListener('click', handleClickOutside)
    return () => document.removeEventListener('click', handleClickOutside)
  }, [activeColumnDropdown])

  // Fetch IPAM entries
  const { data: entries = [], isLoading, error } = useQuery({
    queryKey: ['ipam'],
    queryFn: getIPAMEntries,
    enabled: !['flat', 'table', 'dashboard'].includes(viewMode),
    staleTime: 60000 // A9: Match IPAMLookup staleTime (1 minute)
  })

  // Resolve URL-based subnet navigation without loading the inventory.
  useEffect(() => {
    if (viewMode !== 'dashboard' || !drilldown.subnetNetwork || !drilldown.location) return
    const controller = new AbortController()
    getExplorerSubnetByNetwork(drilldown.subnetNetwork, drilldown.location, controller.signal)
      .then(subnet => setDrilldown(prev =>
        prev.subnetNetwork === subnet.network && prev.location === drilldown.location
          ? { ...prev, subnet, subnetNetwork: undefined } : prev))
      .catch(error => {
        if (controller.signal.aborted) return
        if (error.response?.status === 404) setDrilldown({ level: 'location', location: drilldown.location })
        else toast.error('Unable to load subnet')
      })
    return () => controller.abort()
  }, [viewMode, drilldown.subnetNetwork, drilldown.location])

  // Fetch all device interfaces for grouping
  const { data: allInterfaces = [] } = useQuery({
    queryKey: ['ipam-all-interfaces'],
    queryFn: getAllDeviceInterfaces,
    enabled: !['flat', 'table', 'dashboard'].includes(viewMode),
    staleTime: 60000
  })

  // Fetch network locations
  const { data: networkLocations = [] } = useQuery({
    queryKey: ['networkLocations'],
    queryFn: getNetworkLocations
  })

  // Filter entries based on search and filters - memoized for performance
  const filteredEntries = useMemo(() => {
    let result = entries.filter(entry => {
      // Search term filter (searches across multiple fields)
      const searchLower = debouncedSearch.toLowerCase()
      const matchesSearch = !debouncedSearch || 
        (entry.network && entry.network.toLowerCase().includes(searchLower)) ||
        (entry.system_name && entry.system_name.toLowerCase().includes(searchLower)) ||
        (entry.device_type && entry.device_type.toLowerCase().includes(searchLower)) ||
        (entry.os && entry.os.toLowerCase().includes(searchLower)) ||
        (entry.description && entry.description.toLowerCase().includes(searchLower)) ||
        (entry.vlan && entry.vlan.toString().includes(searchLower))

      // Network location filter
      const matchesNetworkLocation = networkLocationFilter === 'all' || 
        (entry.network_location && entry.network_location === networkLocationFilter)

      // VLAN filter
      const matchesVlan = vlanFilter === 'all' || 
        (vlanFilter === 'none' && !entry.vlan) ||
        (entry.vlan && entry.vlan.toString() === vlanFilter)

      // Device type filter
      const matchesDeviceType = deviceTypeFilter === 'all' || 
        (entry.device_type && entry.device_type === deviceTypeFilter)

      // OS filter
      const matchesOS = osFilter === 'all' || 
        (entry.os && entry.os === osFilter)

      // E3: Criticality filter
      const matchesCriticality = criticalityFilter === 'all' ||
        ((entry.criticality || 'medium') === criticalityFilter)

      // E3: Security zone filter
      const matchesZone = securityZoneFilter === 'all' ||
        ((entry.security_zone || 'internal') === securityZoneFilter)
      const matchesOwner = ownerFilter === 'all' ||
        (ownerFilter === 'unassigned' ? entry.owner_analyst_id == null : entry.owner_analyst_id != null)
      const matchesFreshness = freshnessFilter === 'all' || entry.freshness_status === freshnessFilter
      const matchesLocationQuality = !missingLocationFilter || !entry.network_location?.trim()

      // Column-specific filters
      const matchesColumnFilters = Object.entries(columnFilters).every(([field, value]) => {
        if (!value || value === 'all') return true
        const entryValue = entry[field]
        if (value === '__empty__') return !entryValue
        if (typeof entryValue === 'boolean') return String(entryValue) === value
        return String(entryValue) === value
      })

      return matchesSearch && matchesNetworkLocation && matchesVlan && matchesDeviceType && matchesOS && matchesCriticality && matchesZone && matchesOwner && matchesFreshness && matchesLocationQuality && matchesColumnFilters
    })

    // Apply sorting
    if (sortField) {
      result = [...result].sort((a, b) => {
        let aVal = a[sortField]
        let bVal = b[sortField]
        
        // Handle nulls
        if (aVal == null && bVal == null) return 0
        if (aVal == null) return sortDirection === 'asc' ? 1 : -1
        if (bVal == null) return sortDirection === 'asc' ? -1 : 1
        
        // Handle booleans
        if (typeof aVal === 'boolean') {
          aVal = aVal ? 1 : 0
          bVal = bVal ? 1 : 0
        }
        
        // Handle numbers
        if (typeof aVal === 'number' && typeof bVal === 'number') {
          return sortDirection === 'asc' ? aVal - bVal : bVal - aVal
        }
        
        // String comparison
        const comparison = String(aVal).localeCompare(String(bVal), undefined, { numeric: true, sensitivity: 'base' })
        return sortDirection === 'asc' ? comparison : -comparison
      })
    }

    return result
  }, [entries, debouncedSearch, networkLocationFilter, vlanFilter, deviceTypeFilter, osFilter, criticalityFilter, securityZoneFilter, ownerFilter, freshnessFilter, missingLocationFilter, columnFilters, sortField, sortDirection])

  // Get unique values for filters - memoized for performance
  const uniqueVlans = useMemo(() => {
    return [...new Set(entries.map(e => e.vlan).filter(v => v))].sort((a, b) => a - b)
  }, [entries])
  
  const uniqueDeviceTypes = useMemo(() => {
    return [...new Set(entries.map(e => e.device_type).filter(d => d))].sort()
  }, [entries])
  
  const uniqueOSTypes = useMemo(() => {
    return [...new Set(entries.map(e => e.os).filter(o => o))].sort()
  }, [entries])

  // Organize entries into subnets and IPs - memoized for performance
  const organizedEntries = useMemo(() => {
    return organizeEntries(filteredEntries, allInterfaces)
  }, [filteredEntries, allInterfaces])

  // P2: Paginate organized entries
  const totalPages = Math.max(1, Math.ceil(organizedEntries.length / pageSize))
  const paginatedEntries = useMemo(() => {
    const start = (currentPage - 1) * pageSize
    return organizedEntries.slice(start, start + pageSize)
  }, [organizedEntries, currentPage, pageSize])
  const currentPageIds = useMemo(() => pageEntryIds(paginatedEntries), [paginatedEntries])
  const selectedPageCount = [...currentPageIds].filter(id => selectedEntries.has(id)).length
  const selectedMatchingCount = filteredEntries.filter(entry => selectedEntries.has(entry.id)).length

  // Reset to page 1 when filters change
  useEffect(() => {
    setCurrentPage(1)
  }, [searchTerm, networkLocationFilter, vlanFilter, deviceTypeFilter, osFilter, criticalityFilter, securityZoneFilter, ownerFilter, freshnessFilter, missingLocationFilter, columnFilters, sortField, sortDirection])

  // Create entry mutation
  const createMutation = useMutation({
    mutationFn: createIPAMEntry,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['networkLocations'] })
      toast.success('Entry created successfully')
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to create entry')
    }
  })

  // Update entry mutation
  const updateMutation = useMutation({
    mutationFn: ({ id, expectedValue, ...data }) => {
      const fields = Object.entries(data)
      return fields.length === 1
        ? saveInventoryField(id, fields[0][0], fields[0][1], expectedValue, updateIPAMEntry, clearIPAMField)
        : updateIPAMEntry({ id, ...data })
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      toast.success('Entry updated successfully')
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to update entry')
      setEditingCell(null) // Clear on error too
    }
  })

  // Delete entry mutation
  const deleteMutation = useMutation({
    mutationFn: deleteIPAMEntry,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      toast.success('Entry deleted successfully')
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to delete entry')
    }
  })

  const bulkDeleteMutation = useMutation({
    mutationFn: ids => executeInventoryBatches(ids, 'delete', '', '', { delete: bulkDeleteIPAMEntries }),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-grouped'] })
      setSelectedEntries(previous => new Set([...previous].filter(id => !data.succeeded.has(id))))
      const message = `Deleted ${data.succeeded.size} entries. ${data.failure}`
      if (data.failure) toast.error(message)
      else toast.success(message)
    },
    onError: (error) => {
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      toast.error(error.response?.data?.detail || 'Failed to delete some entries')
    }
  })

  // Delete subnet + all IPs mutation
  const deleteSubnetMutation = useMutation({
    mutationFn: deleteIPAMSubnet,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['networkLocations'] })
      toast.success(data?.message || 'Subnet deleted')
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to delete subnet')
    }
  })

  // Bulk update mutation
  const bulkUpdateMutation = useMutation({
    mutationFn: ({ updates, fillEmptyOnly = false }) =>
      executeInventoryUpdates(updates, fillEmptyOnly, bulkUpdateIPAMEntries),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-flat'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-grouped'] })
      setSelectedEntries(previous => new Set([...previous].filter(id => !data.success.has(id))))
      setShowBulkEditModal(false)
      setBulkEditValues({})
      const message = `Updated ${data.success.size}; ${data.skipped.size} needed no update. ${data.failure}`
      if (data.failure) toast.error(message)
      else toast.success(message)
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to update entries')
    }
  })

  // Import Excel mutation
  const importMutation = useMutation({
    mutationFn: importIPAMExcel,
    onSuccess: (data) => {
      // B7: Only invalidate queries when data was actually applied
      if (data.mode === 'apply') {
        queryClient.invalidateQueries({ queryKey: ['ipam'] })
        queryClient.invalidateQueries({ queryKey: ['ipam-grouped'] })
        queryClient.invalidateQueries({ queryKey: ['networkLocations'] })
      }
      // Close the import modal and clean up
      setShowImportModal(false)
      setPendingFile(null)
      // Show preview/result in UI instead of only toast
      setImportResult(data)
      // notify the user a preview is available
      if (data.mode === 'dry_run') {
        toast.success(`Dry-run parsed ${data.total_rows} rows (${data.duplicates_found} duplicates)`)
      } else if (data.mode === 'apply') {
        toast.success(data.message || 'Import applied')
      } else {
        toast.success('Import completed')
      }
    },
    onError: (error) => {
      const msg = error.response?.data?.detail || error.message || 'Failed to import file'
      toast.error(msg)
      // Close modal on error too
      setShowImportModal(false)
      setPendingFile(null)
    }
  })

  // State for import preview/result
  const [importResult, setImportResult] = useState(null)
  const [lastUploadedFile, setLastUploadedFile] = useState(null)
  // B3: Track apply-in-progress state to prevent double-clicks
  const [applyingImport, setApplyingImport] = useState(false)

  const applyImport = async () => {
    if (!lastUploadedFile) return
    if (!savedImportLocation.trim()) {
      toast.error('Network Location is required')
      return
    }
    if (applyingImport) return // B4: Prevent double-click
    setApplyingImport(true)
    try {
      const data = await importIPAMExcel({ file: lastUploadedFile, network_location: savedImportLocation, apply: true, mode: importMode })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-grouped'] })
      queryClient.invalidateQueries({ queryKey: ['networkLocations'] }) // B10: Also invalidate locations
      setImportResult(data)
      setLastUploadedFile(null) // B11: Release file from memory after apply
      if (data.errored || data.interfaces_errored || data.interface_preview?.some(row => !row.parent_matched)) {
        toast.error(data.message || 'Import completed with errors; review the results')
      } else {
        toast.success(data.message || 'Applied import')
      }
    } catch (e) {
      const detail = e.response?.data
      const reason = typeof detail?.detail === 'string' ? detail.detail : (e.message || 'Failed to apply import')
      const msg = `${reason} Inspect inventory before retrying.`
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-grouped'] })
      queryClient.invalidateQueries({ queryKey: ['networkLocations'] })
      setImportResult({ ...detail, mode: 'error', detail: msg })
      setLastUploadedFile(null)
      toast.error(msg)
    } finally {
      setApplyingImport(false)
    }
  }

  const validateIP = (value) => {
    if (!value || !value.trim()) return false
    const trimmed = value.trim()
    
    // Check for CIDR suffix
    let ipPart = trimmed
    let cidrPart = null
    if (trimmed.includes('/')) {
      const parts = trimmed.split('/')
      if (parts.length !== 2) return false
      ipPart = parts[0]
      cidrPart = parts[1]
    }
    
    // IPv4 validation with octet range check (E2: validates 0-255)
    const ipv4Parts = ipPart.split('.')
    if (ipv4Parts.length === 4) {
      const validOctets = ipv4Parts.every(p => {
        const n = Number(p)
        return /^\d{1,3}$/.test(p) && n >= 0 && n <= 255
      })
      if (!validOctets) return false
      if (cidrPart !== null) {
        const mask = Number(cidrPart)
        return /^\d{1,2}$/.test(cidrPart) && mask >= 0 && mask <= 32
      }
      return true
    }
    
    // IPv6 pattern (simplified - covers common compressed forms)
    const ipv6Pattern = /^([\da-fA-F]{1,4}:){7}[\da-fA-F]{1,4}$|^::1$|^fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}$|^::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])$|^([0-9a-fA-F]{1,4}:){1,7}:$|^([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}$|^([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}$|^([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}$|^([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}$|^([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}$|^[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})$|^::$/
    
    return ipv6Pattern.test(ipPart)
  }

  const validateVLAN = (value) => {
    const num = parseInt(value, 10)
    return !isNaN(num) && num >= 1 && num <= 4094
  }

  const handleCellClick = (entryId, field, currentValue, entryNetwork) => {
    if (field === 'freshness_status') {
      setDetailPanelEntry(entries.find(entry => entry.id === entryId))
      return
    }
    if (field === 'comments') {
      // Toggle the expanded row to show/hide comments
      if (expandedRowId === entryId) {
        setExpandedRowId(null)
        setNewComments(prev => { const next = {...prev}; delete next[entryId]; return next })
      } else {
        setExpandedRowId(entryId)
      }
      return
    }
    
    // Prevent editing network_location - it's locked after creation
    if (field === 'network_location') {
      toast.error('Network Location cannot be edited after creation')
      return
    }
    
    // Prevent editing certain fields for network/CIDR entries
    if (entryNetwork && entryNetwork.includes('/') && SUBNET_LOCKED_FIELDS.has(field)) {
      toast.error('This field is not editable for network entries')
      return
    }
    
    if (field === 'has_elastic' || field === 'has_hx' || field === 'has_sysmon' || field === 'has_vuln_scan' || field === 'has_ktc') {
      const newValue = !currentValue
      const updateData = {
        [field]: newValue
      }
      updateMutation.mutate({ id: entryId, ...updateData })
      return
    }
    
    setEditingCell({ entryId, field, expectedValue: currentValue ?? null })
    if (field === 'vlan') {
      setEditValue(currentValue || '')
    } else {
      setEditValue(currentValue || '')
    }
  }

  const handleCellSave = (entryId, overrideValue) => {
    if (!editingCell) return
    if (updateMutation.isPending) return // Prevent duplicate saves

    const field = editingCell.field
    let value = overrideValue !== undefined ? overrideValue : editValue

    // Validate based on field
    if (field === 'network') {
      if (!validateIP(value)) {
        toast.error('Invalid IP address format')
        return
      }
    } else if (field === 'vlan') {
      if (value && !validateVLAN(value)) {
        toast.error('VLAN must be a number between 1 and 4094')
        return
      }
      value = value ? parseInt(value, 10) : null
    } else if (field === 'has_elastic' || field === 'has_hx' || field === 'has_sysmon' || field === 'has_vuln_scan' || field === 'has_ktc') {
      // Boolean fields - ensure it's a boolean
      value = Boolean(value)
    } else if (typeof value === 'string' && value.trim() === '') {
      // F4: Convert empty strings to null for cleaner data
      value = null
    }

    const updateData = {
      [field]: value
    }

    // Clear editing cell immediately to prevent re-triggers
    setEditingCell(null)
    updateMutation.mutate({ id: entryId, ...updateData, expectedValue: editingCell.expectedValue })
  }

  const handleCellKeyDown = (e, entryId) => {
    if (e.key === 'Enter') {
      handleCellSave(entryId)
    } else if (e.key === 'Escape') {
      setEditingCell(null)
    }
  }

  const handleAddComment = (entryId) => {
    const commentText = (newComments[entryId] || '').trim()
    if (!commentText) {
      toast.error('Comment cannot be empty')
      return
    }
    if (!user) {
      toast.error('You must be logged in to add comments')
      return
    }

    const analystFullName = user.name || user.email
    
    // Use fresh data from query cache to avoid stale entries
    const cachedData = queryClient.getQueryData(['ipam'])
    const freshEntries = cachedData?.entries || entries
    const entry = freshEntries.find(e => e.id === entryId)
    if (!entry) return

    const existingComments = entry.comments || []
    const updatedComments = [
      ...existingComments,
      {
        text: commentText,
        analyst: analystFullName,
        timestamp: new Date().toISOString()
      }
    ]

    updateMutation.mutate(
      { id: entryId, comments: updatedComments },
      {
        onSuccess: () => {
          queryClient.invalidateQueries({ queryKey: ['ipam'] })
          setNewComments(prev => { const next = {...prev}; delete next[entryId]; return next })
          toast.success('Comment added')
          // Keep the row expanded to show the new comment
          setExpandedRowId(entryId)
        }
      }
    )
  }

  const handleExport = async () => {
    setIsExporting(true)
    try {
      // F4: Pass current UI filters so the export matches what the user sees in the table.
      const filters = {
        search: debouncedSearch || undefined,
        network_location: networkLocationFilter,
        vlan: vlanFilter,
        device_type: deviceTypeFilter,
        os_filter: osFilter,
        missing_owner: ownerFilter === 'all' ? undefined : ownerFilter === 'unassigned',
        freshness_status: freshnessFilter,
        missing_location: missingLocationFilter ? true : undefined,
      }
      const hasActiveFilter = !!debouncedSearch ||
        networkLocationFilter !== 'all' || vlanFilter !== 'all' ||
        deviceTypeFilter !== 'all' || osFilter !== 'all' || ownerFilter !== 'all' || freshnessFilter !== 'all' || missingLocationFilter
      const response = await exportIPAMExcel(filters)
      
      const url = window.URL.createObjectURL(new Blob([response.data]))
      const link = document.createElement('a')
      link.href = url
      const suffix = hasActiveFilter ? '_filtered' : ''
      link.setAttribute('download', `ipam_export${suffix}_${new Date().toISOString().split('T')[0]}.xlsx`)
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.URL.revokeObjectURL(url)
      toast.success(hasActiveFilter ? 'Filtered export successful' : 'Export successful')
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to export data')
    } finally {
      setIsExporting(false)
    }
  }

  const handleDownloadTemplate = async (fmt = 'xlsx') => {
    try {
      const response = await downloadIPAMTemplate({ format: fmt })
      const url = window.URL.createObjectURL(new Blob([response.data]))
      const link = document.createElement('a')
      link.href = url
      const filename = fmt === 'csv' ? 'ipam_import_template.csv' : 'ipam_import_template.xlsx'
      link.setAttribute('download', filename)
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.URL.revokeObjectURL(url)
      toast.success(`${fmt.toUpperCase()} template downloaded`)
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to download template')
    }
  }

  const handleImport = (e) => {
    const file = e.target.files?.[0]
    if (file) {
      setPendingFile(file)
      setShowImportModal(true)
      e.target.value = '' // Reset input
    }
  }

  const confirmImport = () => {
    if (!importLocation.trim()) {
      toast.error('Network Location/Owner is required for import')
      return
    }
    if (pendingFile) {
      setSavedImportLocation(importLocation)
      setLastUploadedFile(pendingFile)
      try { localStorage.setItem('ipam_last_import_location', importLocation) } catch { /* storage unavailable */ }
      importMutation.mutate({ file: pendingFile, network_location: importLocation, mode: importMode })
      // Keep modal open — it will close on success/error via mutation callbacks
    }
  }

  const cancelImport = () => {
    setShowImportModal(false)
    setPendingFile(null)
  }

  // C1: Drag-drop import handler
  const handleDrop = (e) => {
    e.preventDefault()
    e.stopPropagation()
    const file = e.dataTransfer?.files?.[0]
    if (file) {
      setPendingFile(file)
      setShowImportModal(true)
    }
  }
  const handleDragOver = (e) => { e.preventDefault(); e.stopPropagation() }

  // C3: Load import history
  const loadImportHistory = async () => {
    try {
      const history = await getIPAMImportHistory(30)
      setImportHistory(history)
      setShowImportHistory(true)
    } catch (e) {
      toast.error('Failed to load import history')
    }
  }

  // C5: Quick Paste preview
  const handlePastePreview = async () => {
    if (!pasteText.trim() || !pasteLocation.trim()) {
      toast.error('Network list and location are required')
      return
    }
    try {
      const result = await quickAddIPAMEntries({
        networks: pasteText,
        network_location: pasteLocation,
        device_type: pasteDeviceType || undefined,
        vlan: pasteVlan ? parseInt(pasteVlan, 10) : undefined,
        dry_run: true,
      })
      setPastePreview(result)
    } catch (e) {
      toast.error(e.response?.data?.detail || 'Preview failed')
    }
  }

  const handlePasteApply = async () => {
    if (!pasteText.trim() || !pasteLocation.trim()) {
      toast.error('Network list and location are required')
      return
    }
    if (pasteApplying) return
    setPasteApplying(true)
    try {
      const result = await quickAddIPAMEntries({
        networks: pasteText,
        network_location: pasteLocation,
        device_type: pasteDeviceType || undefined,
        vlan: pasteVlan ? parseInt(pasteVlan, 10) : undefined,
        dry_run: false,
      })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      queryClient.invalidateQueries({ queryKey: ['ipam-grouped'] })
      queryClient.invalidateQueries({ queryKey: ['networkLocations'] })
      toast.success(`Added ${result.created} of ${result.valid} valid entries`)
      setShowPasteModal(false)
      setPasteText(''); setPasteLocation(''); setPastePreview(null)
    } catch (e) {
      toast.error(e.response?.data?.detail || 'Failed to add entries')
    } finally {
      setPasteApplying(false)
    }
  }

  const toggleSelection = (id) => {
    const newSelected = new Set(selectedEntries)
    if (newSelected.has(id)) {
      newSelected.delete(id)
    } else {
      newSelected.add(id)
    }
    setSelectedEntries(newSelected)
  }

  const toggleSelectAll = () => {
    setSelectedEntries(previous => togglePageSelection(previous, currentPageIds))
  }

  const confirm = useConfirm()

  const handleBulkDelete = async () => {
    if (selectedEntries.size === 0) return
    const ok = await confirm({
      title: 'Delete IPAM Entries',
      message: `Delete ${selectedEntries.size} selected entries? This cannot be undone.`,
      severity: 'danger',
      confirmLabel: 'Delete All'
    })
    if (ok) bulkDeleteMutation.mutate(Array.from(selectedEntries))
  }

  // Sorting handler
  const handleSort = (field) => {
    if (sortField === field) {
      setSortDirection(sortDirection === 'asc' ? 'desc' : 'asc')
    } else {
      setSortField(field)
      setSortDirection('asc')
    }
  }

  // Column filter handler
  const handleColumnFilter = (field, value) => {
    setColumnFilters(prev => ({
      ...prev,
      [field]: value === 'all' ? undefined : value
    }))
    setActiveColumnDropdown(null)
  }

  // Clear column filters
  const clearColumnFilters = () => {
    setColumnFilters({})
    setSortField(null)
    setSortDirection('asc')
  }

  // P2: Memoized unique values for column filter dropdowns
  const uniqueColumnValuesCache = useMemo(() => {
    const cache = {}
    const filterableFields = ['network_location', 'vlan', 'device_type', 'os', 'has_elastic', 'has_hx', 'has_sysmon', 'has_vuln_scan', 'has_ktc', 'criticality', 'security_zone']
    filterableFields.forEach(field => {
      const values = [...new Set(entries.map(e => {
        const val = e[field]
        if (typeof val === 'boolean') return String(val)
        return val
      }).filter(v => v != null && v !== ''))]
      cache[field] = values.sort((a, b) => String(a).localeCompare(String(b), undefined, { numeric: true }))
    })
    return cache
  }, [entries])

  const getUniqueColumnValues = (field) => {
    return uniqueColumnValuesCache[field] || []
  }

  const previewIds = useMemo(() => [...selectedEntries].slice(0, 10), [selectedEntries])
  const { data: groupedPreview = [] } = useQuery({
    queryKey: ['ipam-grouped-preview', previewIds],
    queryFn: async ({ signal }) => Promise.all(previewIds.map(async id => {
      try { return await getFlatIPAMEntry(id, signal) }
      catch { return { id, network: `Entry #${id}`, system_name: 'Unavailable' } }
    })),
    enabled: showBulkEditModal && viewMode === 'table' && previewIds.length > 0,
  })

  // Get selected entries data for preview (D6: memoized)
  const selectedEntriesData = useMemo(() => {
    return viewMode === 'table' ? groupedPreview : entries.filter(e => selectedEntries.has(e.id))
  }, [entries, selectedEntries, groupedPreview, viewMode])

  // Handle bulk edit from column header
  const handleColumnBulkEdit = async (field, value) => {
    const ids = Array.from(selectedEntries)
    const ok = await confirm({
      title: 'Column Bulk Edit',
      message: `Set "${field}" to "${value}" for ${ids.length} selected entries?`,
      severity: 'warning',
      confirmLabel: 'Update All'
    })
    if (!ok) return
    const updates = ids.map(id => ({
      id,
      changes: { [field]: value }
    }))
    bulkUpdateMutation.mutate({ updates })
    setActiveColumnDropdown(null)
  }

  // Handle bulk edit modal submit (E3: added validation)
  const handleBulkEditSubmit = () => {
    // Filter out empty values
    const changes = {}
    Object.entries(bulkEditValues).forEach(([field, value]) => {
      if (value !== undefined && value !== '' && value !== null) {
        changes[field] = value
      }
    })

    if (Object.keys(changes).length === 0) {
      toast.error('Please select at least one field to update')
      return
    }

    // E3: Validate bulk edit values
    if (changes.vlan !== undefined) {
      const vlanNum = parseInt(changes.vlan, 10)
      if (isNaN(vlanNum) || vlanNum < 1 || vlanNum > 4094) {
        toast.error('VLAN must be a number between 1 and 4094')
        return
      }
      changes.vlan = vlanNum
    }

    const ids = Array.from(selectedEntries)
    const updates = ids.map(id => ({ id, changes }))
    bulkUpdateMutation.mutate({ updates, fillEmptyOnly: bulkFillEmptyOnly })
  }

  const columns = [
    { key: 'network', label: 'Network', width: '12%', sortable: true },
    { key: 'system_name', label: 'System Name', width: '11%', sortable: true },
    { key: 'device_type', label: 'Type', width: '8%', sortable: true, filterable: true },
    { key: 'network_location', label: 'Location', width: '10%', sortable: true, filterable: true },
    { key: 'freshness_status', label: 'Observation freshness', width: '8%', sortable: false },
    { key: 'vlan', label: 'VLAN', width: '5%', sortable: true, filterable: true },
    { key: 'security_zone', label: 'Zone', width: '7%', sortable: true, filterable: true },
    { key: 'criticality', label: 'Criticality', width: '7%', sortable: true, filterable: true },
    { key: 'coverage', label: 'Coverage', width: '9%', sortable: false },
    { key: 'os', label: 'OS', width: '7%', sortable: true, filterable: true },
    { key: 'description', label: 'Description', width: '15%', sortable: true },
    { key: 'comments', label: 'Comments', width: '5%' }
  ]

  // E4: Filter columns by visibility
  const visibleColumns = columns.filter(col => !hiddenColumns.has(col.key))

  return (
    <div className="w-full p-6 min-h-[calc(100vh-120px)] flex flex-col" onDrop={handleDrop} onDragOver={handleDragOver}>
      <div className="mb-6 flex items-center justify-between">
        <FirstVisitHint id="ipam" message="Manage IP addresses, subnets, and network assets. Use the topology view to visualize your network and the subnet calculator for planning." position="bottom">
        <div>
          <h1 className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            IPAM
          </h1>
          <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            {viewMode === 'dashboard' ? 'IP Address Management — dashboard'
              : viewMode === 'table' ? 'IP Address Management — server-paged grouped inventory'
              : viewMode === 'flat' ? 'IP Address Management — server-paged flat inventory'
              : `IP Address Management - ${filteredEntries.length} of ${entries.length} entries shown`}
          </p>
          {/* B1: Large dataset warning */}
          {!['flat', 'table', 'dashboard'].includes(viewMode) && entries.length >= 5000 && (
            <p className={`text-xs mt-1 flex items-center gap-1 ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>
              <FiAlertTriangle size={12} /> Large inventory — use Flat Inventory for server-side pagination
            </p>
          )}
        </div>
        </FirstVisitHint>

        <div className="flex gap-3">
          {selectedEntries.size > 0 && (viewMode === 'table' || viewMode === 'legacy') && (
            <>
              <button
                onClick={handleBulkDelete}
                disabled={bulkDeleteMutation.isPending}
                className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
                  bulkDeleteMutation.isPending ? 'opacity-50 cursor-not-allowed' : ''
                } ${
                  isDarkMode 
                    ? 'bg-red-500 hover:bg-red-600 text-white' 
                    : 'bg-red-500 hover:bg-red-600 text-white'
                }`}
              >
                {bulkDeleteMutation.isPending ? (
                  <span className="animate-spin h-4 w-4 border-2 border-white border-t-transparent rounded-full" />
                ) : (
                  <FiTrash2 />
                )} Delete Selected ({selectedEntries.size})
              </button>
              <button
                onClick={() => {
                  setBulkEditValues({})
                  setShowBulkEditModal(true)
                }}
                className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
                  isDarkMode 
                    ? 'bg-teal-600 hover:bg-teal-700 text-white' 
                    : 'bg-teal-500 hover:bg-teal-600 text-white'
                }`}
              >
                <FiEdit2 /> Bulk Edit ({selectedEntries.size})
              </button>
            </>
          )}
          
          {viewMode !== 'flat' && <button
            onClick={() => setDetailPanelEntry('create')}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
              isDarkMode 
                ? 'bg-teal-500 hover:bg-teal-600 text-white' 
                : 'bg-teal-500 hover:bg-teal-600 text-white'
            }`}
          >
            <FiPlus /> Add Entry
          </button>}

          {(viewMode === 'table' || viewMode === 'legacy') && (
          <>
          <button
            onClick={() => fileInputRef.current?.click()}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
              isDarkMode 
                ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white border border-[#3a3a3a]' 
                : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
            }`}
            title="Import CSV, TSV, or Excel file — only Network/IP column is required. Column names are flexible (e.g., 'IP', 'Network', 'IP Address' all work)."
          >
            <FiUpload /> Import
          </button>
          <button
            onClick={() => setShowPasteModal(true)}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
              isDarkMode 
                ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white border border-[#3a3a3a]' 
                : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
            }`}
            title="Paste a list of IP addresses / CIDRs to quickly add them"
          >
            <FiMessageSquare size={14} /> Quick Paste
          </button>
          {/* E4: Column visibility picker */}
          {viewMode === 'legacy' && <div className="relative">
            <button
              onClick={() => setShowColumnPicker(p => !p)}
              className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
                isDarkMode 
                  ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white border border-[#3a3a3a]' 
                  : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
              }`}
              title="Toggle column visibility"
            >
              <FiEye size={14} /> Columns
            </button>
            {showColumnPicker && (
              <div className={`absolute right-0 top-full mt-1 z-40 rounded-lg shadow-lg border p-3 min-w-[200px] ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' : 'bg-white border-gray-200 text-gray-900'}`}>
                <p className={`text-xs font-semibold mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Toggle Columns</p>
                {columns.map(col => (
                  <label key={col.key} className="flex items-center gap-2 text-sm py-1 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={!hiddenColumns.has(col.key)}
                      onChange={() => setHiddenColumns(prev => {
                        const next = new Set(prev)
                        if (next.has(col.key)) next.delete(col.key)
                        else next.add(col.key)
                        return next
                      })}
                      className="accent-teal-500"
                    />
                    {col.label}
                  </label>
                ))}
              </div>
            )}
          </div>}
          <input
            ref={fileInputRef}
            type="file"
            accept=".xlsx,.xls,.xlsm,.csv,.tsv,.txt"
            onChange={handleImport}
            className="hidden"
          />

          {viewMode === 'legacy' && <button
            onClick={handleExport}
            disabled={isExporting}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
              isExporting ? 'opacity-50 cursor-not-allowed' : ''
            } ${
              isDarkMode 
                ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white border border-[#3a3a3a]' 
                : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
            }`}
          >
            <FiDownload /> {isExporting ? 'Exporting...' : 'Export Excel'}
          </button>}

          <div className="flex rounded-lg overflow-hidden border border-blue-800/40">
            <button
              onClick={() => handleDownloadTemplate('xlsx')}
              className={`flex items-center gap-2 px-3 py-2 transition-colors ${
                isDarkMode
                  ? 'bg-blue-900/40 hover:bg-blue-800/50 text-blue-300'
                  : 'bg-blue-100 hover:bg-blue-200 text-blue-800'
              }`}
              title="Download XLSX template with examples and instructions"
            >
              <FiDownload /> Template (XLSX)
            </button>
            <button
              onClick={() => handleDownloadTemplate('csv')}
              className={`flex items-center gap-2 px-3 py-2 border-l transition-colors ${
                isDarkMode
                  ? 'bg-blue-900/40 hover:bg-blue-800/50 text-blue-300 border-blue-800/40'
                  : 'bg-blue-100 hover:bg-blue-200 text-blue-800 border-blue-300'
              }`}
              title="Download simple single-sheet CSV template"
            >
              CSV
            </button>
          </div>
          </>
          )}

          {!['flat', 'table', 'dashboard'].includes(viewMode) && <button
            onClick={() => setShowSubnetCalculator(true)}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
              isDarkMode 
                ? 'bg-purple-600 hover:bg-purple-700 text-white' 
                : 'bg-purple-500 hover:bg-purple-600 text-white'
            }`}
            title="Subnet Calculator - Calculate subnet details, generate IP ranges, and check for conflicts"
          >
            <FiGrid /> Subnet Calculator
          </button>}

          {/* View Toggle */}
          <div
            role="tablist"
            aria-label="IPAM views"
            onKeyDown={(e) => {
              if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft' && e.key !== 'Home' && e.key !== 'End') return
              e.preventDefault()
              const order = ['dashboard', 'table', 'legacy', 'flat', 'topology', 'topology_lab', 'discovery', 'active', 'devices']
              const idx = order.indexOf(viewMode)
              let nextIdx = idx < 0 ? 0 : idx
              if (e.key === 'ArrowRight') nextIdx = (idx + 1) % order.length
              else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + order.length) % order.length
              else if (e.key === 'Home') nextIdx = 0
              else if (e.key === 'End') nextIdx = order.length - 1
              const next = order[nextIdx]
              if (next === 'dashboard') { setViewMode('dashboard'); setDrilldown({ level: 'dashboard' }) }
              else setViewMode(next)
              document.getElementById(`ipam-view-tab-${next}`)?.focus()
            }}
            className={`flex rounded-lg overflow-hidden border ${
            isDarkMode ? 'border-[#3a3a3a]' : 'border-gray-300'
          }`}>
            <button
              id="ipam-view-tab-dashboard"
              role="tab"
              aria-selected={viewMode === 'dashboard'}
              tabIndex={viewMode === 'dashboard' ? 0 : -1}
              onClick={() => { setViewMode('dashboard'); setDrilldown({ level: 'dashboard' }) }}
              className={`flex items-center gap-2 px-4 py-2 transition-colors ${
                viewMode === 'dashboard'
                  ? 'bg-teal-500 text-white'
                  : isDarkMode
                    ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                    : 'bg-gray-100 hover:bg-gray-200 text-gray-700'
              }`}
              title="Dashboard & Drill-down View"
            >
              <FiLayout /> Dashboard
            </button>
            <button
              id="ipam-view-tab-table"
              role="tab"
              aria-selected={viewMode === 'table'}
              tabIndex={viewMode === 'table' ? 0 : -1}
              onClick={() => setViewMode('table')}
              className={`flex items-center gap-2 px-4 py-2 transition-colors ${
                viewMode === 'table' ? 'bg-teal-500 text-white'
                  : isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                    : 'bg-gray-100 hover:bg-gray-200 text-gray-700'
              }`}
              title="Server-paged grouped inventory"
            >
              <FiList /> Grouped Inventory
            </button>
            <button
              id="ipam-view-tab-legacy"
              role="tab"
              aria-selected={viewMode === 'legacy'}
              tabIndex={viewMode === 'legacy' ? 0 : -1}
              onClick={() => setViewMode('legacy')}
              className={`flex items-center gap-2 px-4 py-2 transition-colors ${
                viewMode === 'legacy' ? 'bg-teal-500 text-white'
                  : isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                    : 'bg-gray-100 hover:bg-gray-200 text-gray-700'
              }`}
              title="Compatibility view: loads the complete inventory"
            >
              <FiList /> Table (compatibility)
            </button>
            <button
              id="ipam-view-tab-flat"
              role="tab"
              aria-selected={viewMode === 'flat'}
              tabIndex={viewMode === 'flat' ? 0 : -1}
              onClick={() => setViewMode('flat')}
              className={`flex items-center gap-2 px-4 py-2 transition-colors ${
                viewMode === 'flat' ? 'bg-teal-500 text-white'
                  : isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                    : 'bg-gray-100 hover:bg-gray-200 text-gray-700'
              }`}
              title="Server-paged flat inventory"
            >
              <FiList /> Flat Inventory
            </button>
            <button
              id="ipam-view-tab-topology"
              role="tab"
              aria-selected={viewMode === 'topology'}
              tabIndex={viewMode === 'topology' ? 0 : -1}
              onClick={() => setViewMode('topology')}
              className={`flex items-center gap-2 px-4 py-2 transition-colors ${
                viewMode === 'topology'
                  ? 'bg-teal-500 text-white'
                  : isDarkMode
                    ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                    : 'bg-gray-100 hover:bg-gray-200 text-gray-700'
              }`}
              title="Network Topology View"
            >
              <FiShare2 /> Topology
            </button>
            <button
              id="ipam-view-tab-topology_lab"
              role="tab"
              aria-selected={viewMode === 'topology_lab'}
              tabIndex={viewMode === 'topology_lab' ? 0 : -1}
              onClick={() => setViewMode('topology_lab')}
              className={`flex items-center gap-2 px-4 py-2 transition-colors ${
                viewMode === 'topology_lab'
                  ? 'bg-teal-500 text-white'
                  : isDarkMode
                    ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                    : 'bg-gray-100 hover:bg-gray-200 text-gray-700'
              }`}
              title="Layered topology preview"
            >
              <FiLayers /> Topology Lab <span className={`rounded px-1 py-0.5 text-[9px] font-semibold uppercase ${viewMode === 'topology_lab' ? 'bg-white/20 text-white' : 'bg-amber-500/15 text-amber-600 dark:text-amber-300'}`}>In Development</span>
            </button>
            <button
              id="ipam-view-tab-discovery"
              role="tab"
              aria-selected={viewMode === 'discovery'}
              tabIndex={viewMode === 'discovery' ? 0 : -1}
              onClick={() => setViewMode('discovery')}
              className={`flex items-center gap-2 px-4 py-2 transition-colors ${
                viewMode === 'discovery'
                  ? 'bg-teal-500 text-white'
                  : isDarkMode
                    ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                    : 'bg-gray-100 hover:bg-gray-200 text-gray-700'
              }`}
              title="Discover devices from connected data sources"
            >
              <FiRadio /> Discovery
            </button>
            <button
              id="ipam-view-tab-active"
              role="tab"
              aria-selected={viewMode === 'active'}
              tabIndex={viewMode === 'active' ? 0 : -1}
              onClick={() => setViewMode('active')}
              className={`flex items-center gap-2 px-4 py-2 transition-colors ${
                viewMode === 'active'
                  ? 'bg-teal-500 text-white'
                  : isDarkMode
                    ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                    : 'bg-gray-100 hover:bg-gray-200 text-gray-700'
              }`}
              title="Create and run active IPAM scan profiles"
            >
              <FiActivity /> Active Scanning
            </button>
            <button
              id="ipam-view-tab-devices"
              role="tab"
              aria-selected={viewMode === 'devices'}
              tabIndex={viewMode === 'devices' ? 0 : -1}
              onClick={() => setViewMode('devices')}
              className={`flex items-center gap-2 px-4 py-2 transition-colors ${
                viewMode === 'devices'
                  ? 'bg-teal-500 text-white'
                  : isDarkMode
                    ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                    : 'bg-gray-100 hover:bg-gray-200 text-gray-700'
              }`}
              title="Connect to switches, firewalls, and hypervisors to pull their configuration"
            >
              <FiServer /> Devices
            </button>
          </div>
        </div>
      </div>

      <div hidden={viewMode !== 'flat'}>
        <IPAMFlatInventory active={viewMode === 'flat'} isDarkMode={isDarkMode} user={user}
          onOpenEntry={setDetailPanelEntry} deletedEntry={flatDeletedEntry} />
      </div>
      <div hidden={viewMode !== 'table'}>
        <IPAMGroupedInventory active={viewMode === 'table'} user={user} isDarkMode={isDarkMode}
          selected={selectedEntries} onSelectionChange={setSelectedEntries}
          filters={groupedFilters} onFilterChange={changeGroupedFilter}
          debouncedSearch={debouncedSearch}
          onOpenEntry={setDetailPanelEntry} deletedEntry={flatDeletedEntry} />
      </div>

      {viewMode === 'devices' && (
        <Suspense fallback={<div className="py-20 text-center text-sm text-gray-500">Loading devices...</div>}>
          <IPAMDevices locationFilter={networkLocationFilter === 'all' ? undefined : networkLocationFilter}
            onClearLocationFilter={() => setNetworkLocationFilter('all')}
            viewState={deviceViewState} setViewState={setDeviceViewState} />
        </Suspense>
      )}

      {viewMode === 'active' && (
        <IPAMActiveScanning entries={entries} isDarkMode={isDarkMode} />
      )}

      {/* Import Preview / Result Panel */}
      {importResult && (
        <div className={`mb-6 p-4 rounded-lg border ${isDarkMode ? 'bg-[#0b1220] border-[#233044]' : 'bg-white border-gray-200'}`}>
          <div className="flex items-center justify-between mb-2">
            <div>
              <strong className="text-sm">Import Preview</strong>
              <div className="text-xs text-gray-500">Mode: {importResult.mode}</div>
            </div>
            <div className="flex items-center gap-2">
              {importResult.mode === 'dry_run' && (
                <button onClick={applyImport} disabled={applyingImport} className={`px-3 py-1 text-white rounded ${applyingImport ? 'bg-green-400 cursor-not-allowed' : 'bg-green-500 hover:bg-green-600'}`}>
                  {applyingImport ? 'Applying...' : 'Apply Import'}
                </button>
              )}
              <button onClick={() => { setImportResult(null); setLastUploadedFile(null); setSavedImportLocation('') }} className="px-3 py-1 bg-gray-200 hover:bg-gray-300 rounded">
                Close
              </button>
            </div>
          </div>

          {importResult.detail && <p role="alert" className="mb-2 text-sm text-red-600">{importResult.detail}</p>}
          <div className="text-xs text-gray-600 mb-2 flex flex-wrap gap-x-4 gap-y-1">
            <span>Total rows: {importResult.total_rows ?? importResult.total_count ?? '-' }</span>
            {importResult.mode === 'dry_run' && (
              <span>Duplicates: {importResult.duplicates_found ?? 0}</span>
            )}
            {importResult.mode === 'apply' && (
              <>
                <span className="text-green-600 font-medium">Added: {importResult.created ?? 0}</span>
                <span className="text-blue-500 font-medium">Updated: {importResult.updated ?? 0}</span>
                <span className="text-gray-500 font-medium">Skipped: {importResult.skipped ?? 0}</span>
                {(importResult.errored ?? 0) > 0 && (
                  <span className="text-red-500 font-medium">Errored: {importResult.errored}</span>
                )}
              </>
            )}
            {importResult.invalid_ips > 0 && (
              <span className="text-amber-600 font-medium">⚠ Invalid IPs: {importResult.invalid_ips}</span>
            )}
            {importResult.interfaces_total > 0 && (
              <span className="text-blue-400 font-medium">Interfaces: {importResult.interfaces_total}</span>
            )}
            {importResult.interfaces_errored > 0 && (
              <span className="text-red-500 font-medium">Interface errors: {importResult.interfaces_errored}</span>
            )}
            {importResult.mode === 'apply' && importResult.interface_preview?.some(row => !row.parent_matched) && (
              <span className="text-red-500 font-medium">
                Interfaces not imported: {importResult.interface_preview.filter(row => !row.parent_matched).length}
              </span>
            )}
            {importResult.import_mode && (
              <span className="text-gray-400">Mode: {importResult.import_mode}</span>
            )}
          </div>

          {/* Header collisions — duplicate target fields silently dropped (T1.2) */}
          {importResult.header_collisions && importResult.header_collisions.length > 0 && (
            <div className={`mb-3 p-2 rounded border text-xs ${isDarkMode ? 'bg-amber-900/20 border-amber-800/40 text-amber-200' : 'bg-amber-50 border-amber-300 text-amber-900'}`}>
              <div className="font-semibold mb-1">⚠ Header collisions detected ({importResult.header_collisions.length}) — these columns were IGNORED</div>
              <ul className="ml-4 list-disc max-h-32 overflow-y-auto">
                {importResult.header_collisions.map((c, i) => (
                  <li key={i}>
                    <span className="font-mono">col {c.col_index} "{c.original_header}"</span> &rarr; would have mapped to <span className="font-mono">{c.attempted_field}</span>. {c.reason}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Row-level errors (apply with errors) */}
          {importResult.row_errors && importResult.row_errors.length > 0 && (
            <div className={`mb-3 p-2 rounded border text-xs ${isDarkMode ? 'bg-red-900/20 border-red-800/40 text-red-300' : 'bg-red-50 border-red-200 text-red-800'}`}>
              <div className="font-semibold mb-1">Row errors ({importResult.row_errors.length})</div>
              <div className="max-h-32 overflow-y-auto">
                <table className="w-full">
                  <thead>
                    <tr><th className="text-left px-1">Row</th><th className="text-left px-1">Network</th><th className="text-left px-1">Message</th></tr>
                  </thead>
                  <tbody>
                    {importResult.row_errors.slice(0, 100).map((err, i) => (
                      <tr key={i}>
                        <td className="px-1">{err.row}</td>
                        <td className="px-1">{err.network || '-'}</td>
                        <td className="px-1">{err.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {importResult.row_errors.length > 100 && (
                  <div className="mt-1">Showing first 100 of {importResult.row_errors.length} errors.</div>
                )}
              </div>
            </div>
          )}

          <div className="overflow-x-auto max-h-64">
            <table className="w-full text-xs">
              <thead>
                <tr className="bg-gray-50 dark:bg-[#1a1a1a]">
                  <th className="px-2 py-1">Original</th>
                  <th className="px-2 py-1">Parsed</th>
                  <th className="px-2 py-1">Valid</th>
                  <th className="px-2 py-1">System</th>
                  <th className="px-2 py-1">VLAN</th>
                  <th className="px-2 py-1">Device Type</th>
                  <th className="px-2 py-1">OS</th>
                  <th className="px-2 py-1">Criticality</th>
                  <th className="px-2 py-1">Zone</th>
                  <th className="px-2 py-1">Warnings</th>
                </tr>
              </thead>
              <tbody>
                {(importResult.preview || []).slice(0, 50).map((row, idx) => (
                  <tr key={idx} className={`${idx % 2 === 0 ? 'bg-white dark:bg-[#111111]' : 'bg-gray-50 dark:bg-[#1a1a1a]'}${row.field_warnings && row.field_warnings.length > 0 ? ' border-l-2 border-amber-400' : ''}`}>
                    <td className="px-2 py-1">{row.original}</td>
                    <td className="px-2 py-1">{row.parsed_network}</td>
                    <td className="px-2 py-1">
                      {row.ip_valid ? (
                        <span className="text-green-600">✓</span>
                      ) : (
                        <span className="text-amber-600" title={row.ip_error || 'Invalid IP'}>⚠</span>
                      )}
                    </td>
                    <td className="px-2 py-1">{row.system_name || '-'}</td>
                    <td className="px-2 py-1">{row.vlan ?? '-'}</td>
                    <td className="px-2 py-1">{row.device_type || '-'}</td>
                    <td className="px-2 py-1">{row.os || '-'}</td>
                    <td className="px-2 py-1">{row.criticality || '-'}</td>
                    <td className="px-2 py-1">{row.security_zone || '-'}</td>
                    <td className="px-2 py-1">
                      {row.field_warnings && row.field_warnings.length > 0 ? (
                        <span
                          className="text-amber-500 cursor-help font-semibold"
                          title={row.field_warnings.join('\n')}
                        >⚠ {row.field_warnings.length}</span>
                      ) : (
                        <span className="text-gray-300">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {/* B9: Truncation warning */}
            {(importResult.preview || []).length > 50 && (
              <div className="text-xs text-amber-500 mt-1 px-2">Showing first 50 of {importResult.preview.length} entries.</div>
            )}
            {/* Field-warnings summary */}
            {(importResult.preview || []).some(r => r.field_warnings && r.field_warnings.length > 0) && (
              <div className="text-xs text-amber-600 mt-1 px-2">
                ⚠ Some rows had invalid field values that were cleared. Hover the warning count in each row for details.
              </div>
            )}
          </div>

          {/* Interface Preview (Sheet 2) */}
          {importResult.interface_preview && importResult.interface_preview.length > 0 && (
            <div className="mt-4">
              <strong className="text-xs block mb-1">Device Interfaces (Sheet 2)</strong>
              <div className="overflow-x-auto max-h-40">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="bg-blue-50 dark:bg-blue-900/20">
                      <th className="px-2 py-1">Sheet row</th>
                      <th className="px-2 py-1">Parent Network</th>
                      <th className="px-2 py-1">Interface</th>
                      <th className="px-2 py-1">Sub-Int</th>
                      <th className="px-2 py-1">IP Address</th>
                      <th className="px-2 py-1">VLAN</th>
                      <th className="px-2 py-1">Status</th>
                      <th className="px-2 py-1">Match</th>
                    </tr>
                  </thead>
                  <tbody>
                    {importResult.interface_preview.slice(0, 30).map((row, idx) => (
                      <tr key={idx} className={idx % 2 === 0 ? 'bg-white dark:bg-[#111111]' : 'bg-gray-50 dark:bg-[#1a1a1a]'}>
                        <td className="px-2 py-1">{row.source_row ?? '-'}</td>
                        <td className="px-2 py-1">{row.parent_network || '-'}</td>
                        <td className="px-2 py-1">{row.interface_name || '-'}</td>
                        <td className="px-2 py-1">{row.sub_interface || '-'}</td>
                        <td className="px-2 py-1">{row.ip_address || '-'}</td>
                        <td className="px-2 py-1">{row.vlan ?? '-'}</td>
                        <td className="px-2 py-1">{row.admin_status || '-'}</td>
                        <td className="px-2 py-1">
                          {row.parent_error ? (
                            <span className="text-red-600">{row.parent_error}</span>
                          ) : row.parent_matched ? (
                            <span className="text-green-600">✓</span>
                          ) : (
                            <span className="text-amber-600" title="Parent device not found">⚠</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {importResult.interface_preview.length > 30 && (
                  <div className="text-xs text-amber-500 mt-1 px-2">Showing first 30 of {importResult.interface_preview.length} interfaces.</div>
                )}
              </div>
              {importResult.interface_preview.slice(30).some(row => !row.parent_matched) && (
                <details className="mt-2 text-xs text-red-600">
                  <summary>Show additional interface errors</summary>
                  <ul className="list-disc pl-5">
                    {importResult.interface_preview.slice(30).map((row, idx) => !row.parent_matched && (
                      <li key={idx}>
                        Sheet row {row.source_row ?? 'unknown'}: {row.parent_network || '-'} / {row.interface_name || '-'}{row.sub_interface || ''} — {row.parent_error || 'Parent device not found'}
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </div>
          )}
        </div>
      )}

      {/* Import Location Modal */}
      {showImportModal && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50" role="dialog" aria-modal="true" aria-label="Import IPAM entries">
          <div className={`rounded-lg p-6 max-w-md w-full mx-4 ${
            isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'
          }`}>
            <h3 className={`text-xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Import IPAM Entries
            </h3>
            <p className={`text-sm mb-3 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              Enter the Network Location/Owner to distinguish these entries from other networks with duplicate IP addresses.
              <span className="block mt-2 text-teal-500 font-semibold">This cannot be changed after import.</span>
            </p>
            <div className={`text-xs mb-4 p-3 rounded-lg border ${
              isDarkMode ? 'bg-blue-900/20 border-blue-800/40 text-blue-300' : 'bg-blue-50 border-blue-200 text-blue-800'
            }`}>
              <p className="font-semibold mb-1">Import Tips:</p>
              <ul className="list-disc list-inside space-y-1">
                <li><strong>Single sheet</strong> — only Network/IP is required. Column names are flexible.</li>
                <li><strong>CSV, TSV, or XLSX</strong> — all supported. Use the Template buttons for a starter file.</li>
                <li><strong>XLSX Sheet 2 (Device Interfaces)</strong> — optional, for router/switch sub-interfaces.</li>
              </ul>
            </div>
            <div className="mb-4">
              <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Import Mode
              </label>
              <div className="flex flex-col gap-2 text-sm">
                <label className={`flex items-start gap-2 cursor-pointer ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
                  <input type="radio" name="importMode" value="insert_only" checked={importMode === 'insert_only'} onChange={(e) => setImportMode(e.target.value)} className="mt-1" />
                  <span><strong>Insert only</strong> <span className="text-xs text-gray-500">— skip rows whose Network already exists in this location (default, safest).</span></span>
                </label>
                <label className={`flex items-start gap-2 cursor-pointer ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
                  <input type="radio" name="importMode" value="upsert" checked={importMode === 'upsert'} onChange={(e) => setImportMode(e.target.value)} className="mt-1" />
                  <span><strong>Insert + Update</strong> <span className="text-xs text-gray-500">— create new rows and update existing ones (only fields present in the file are overwritten).</span></span>
                </label>
                <label className={`flex items-start gap-2 cursor-pointer ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
                  <input type="radio" name="importMode" value="update_only" checked={importMode === 'update_only'} onChange={(e) => setImportMode(e.target.value)} className="mt-1" />
                  <span><strong>Update only</strong> <span className="text-xs text-gray-500">— update existing rows; skip any Network not already present.</span></span>
                </label>
              </div>
            </div>
            <div className="mb-6">
              <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Network Location/Owner *
              </label>
              <input
                type="text"
                list="import-locations-list"
                value={importLocation}
                onChange={(e) => setImportLocation(e.target.value)}
                placeholder="e.g., HQ-Building-A, Cloud-AWS, Customer-XYZ"
                className={`w-full px-3 py-2 rounded-lg border ${
                  isDarkMode 
                    ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-500' 
                    : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                } focus:outline-none focus:ring-2 focus:ring-teal-500`}
                autoFocus
              />
              <datalist id="import-locations-list">
                {networkLocations.map(location => (
                  <option key={location} value={location} />
                ))}
              </datalist>
              <p className={`text-xs mt-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                Select an existing location or type a new one
              </p>
            </div>
            <div className="flex gap-3 justify-end">
              {/* C3: Import History link */}
              <button
                onClick={loadImportHistory}
                className={`mr-auto text-sm underline ${isDarkMode ? 'text-gray-400 hover:text-gray-300' : 'text-gray-500 hover:text-gray-700'}`}
                type="button"
              >
                View Import History
              </button>
              <button
                onClick={cancelImport}
                disabled={importMutation.isPending}
                className={`px-4 py-2 rounded-lg transition-colors ${
                  importMutation.isPending ? 'opacity-50 cursor-not-allowed' : ''
                } ${
                  isDarkMode 
                    ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white border border-[#3a3a3a]' 
                    : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
                }`}
              >
                Cancel
              </button>
              <button
                onClick={confirmImport}
                disabled={importMutation.isPending}
                className={`flex items-center gap-2 px-4 py-2 bg-teal-500 hover:bg-teal-600 text-white rounded-lg transition-colors ${
                  importMutation.isPending ? 'opacity-50 cursor-not-allowed' : ''
                }`}
              >
                {importMutation.isPending && (
                  <span className="animate-spin h-4 w-4 border-2 border-white border-t-transparent rounded-full" />
                )}
                {importMutation.isPending ? 'Importing...' : 'Continue'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Dashboard Drill-down View */}
      {viewMode === 'dashboard' && (
        <div className="mb-6 flex-1 min-h-0">
          {drilldown.level === 'dashboard' && (
            <IPAMDashboard
              onNavigate={(nav) => setDrilldown(nav)}
            />
          )}
          {drilldown.level === 'location' && (
            <IPAMLocationView
              location={drilldown.location}
              showOrphans={drilldown.showOrphans || false}
              onNavigate={(nav) => setDrilldown(nav)}
              onEditEntry={(entry) => setDetailPanelEntry(entry)}
            />
          )}
          {drilldown.level === 'subnet' && drilldown.subnet && (
            <IPAMSubnetView
              location={drilldown.location}
              subnet={drilldown.subnet}
              deletedEntry={flatDeletedEntry}
              onNavigate={(nav) => setDrilldown(nav)}
              onEditEntry={(entry) => setDetailPanelEntry(entry)}
              onAddEntry={() => setDetailPanelEntry({ _create: true, network_location: drilldown.location })}
              onRefresh={() => { queryClient.invalidateQueries({ queryKey: ['ipam'] }); queryClient.invalidateQueries({ queryKey: ['ipam-all-interfaces'] }) }}
            />
          )}
        </div>
      )}


      {/* Search and Filter Controls - hidden in topology/topology_lab/discovery/dashboard/active scanning views */}
      {viewMode === 'legacy' && (
      <div className={`mb-6 p-4 rounded-lg border ${
        isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
      }`}>
        <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
          {/* Search */}
          <div className="md:col-span-2">
            <label className={`block text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              <FiSearch className="inline mr-1" /> Search
            </label>
            <input
              type="text"
              placeholder="Search IP, hostname, VLAN, device type, OS, description..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border ${
                isDarkMode 
                  ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-500' 
                  : 'bg-white border-gray-300 text-gray-900'
              } focus:outline-none focus:ring-2 focus:ring-teal-500`}
            />
          </div>

          {/* Network Location Filter */}
          <div>
            <label className={`block text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              <FiFilter className="inline mr-1" /> Network Location
            </label>
            <select
              value={networkLocationFilter}
              onChange={(e) => setNetworkLocationFilter(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border ${
                isDarkMode 
                  ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                  : 'bg-white border-gray-300 text-gray-900'
              } focus:outline-none focus:ring-2 focus:ring-teal-500`}
            >
              <option value="all">All Locations</option>
              {networkLocations.map(loc => (
                <option key={loc} value={loc}>{loc}</option>
              ))}
            </select>
          </div>

          {/* VLAN Filter */}
          <div>
            <label className={`block text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              <FiFilter className="inline mr-1" /> VLAN
            </label>
            <select
              value={vlanFilter}
              onChange={(e) => setVlanFilter(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border ${
                isDarkMode 
                  ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                  : 'bg-white border-gray-300 text-gray-900'
              } focus:outline-none focus:ring-2 focus:ring-teal-500`}
            >
              <option value="all">All VLANs</option>
              <option value="none">No VLAN</option>
              {uniqueVlans.map(vlan => (
                <option key={vlan} value={vlan}>VLAN {vlan}</option>
              ))}
            </select>
          </div>

          {/* Device Type Filter */}
          <div>
            <label className={`block text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              <FiFilter className="inline mr-1" /> Device Type
            </label>
            <select
              value={deviceTypeFilter}
              onChange={(e) => setDeviceTypeFilter(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border ${
                isDarkMode 
                  ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                  : 'bg-white border-gray-300 text-gray-900'
              } focus:outline-none focus:ring-2 focus:ring-teal-500`}
            >
              <option value="all">All Device Types</option>
              {uniqueDeviceTypes.map(type => (
                <option key={type} value={type}>{type}</option>
              ))}
            </select>
          </div>

          {/* OS Filter */}
          <div>
            <label className={`block text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              <FiFilter className="inline mr-1" /> Operating System
            </label>
            <select
              value={osFilter}
              onChange={(e) => setOsFilter(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border ${
                isDarkMode 
                  ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                  : 'bg-white border-gray-300 text-gray-900'
              } focus:outline-none focus:ring-2 focus:ring-teal-500`}
            >
              <option value="all">All Operating Systems</option>
              {uniqueOSTypes.map(os => (
                <option key={os} value={os}>{os}</option>
              ))}
            </select>
          </div>

          {/* E3: Criticality Filter */}
          <div>
            <label className={`block text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              <FiFilter className="inline mr-1" /> Criticality
            </label>
            <select
              value={criticalityFilter}
              onChange={(e) => setCriticalityFilter(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border ${
                isDarkMode 
                  ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                  : 'bg-white border-gray-300 text-gray-900'
              } focus:outline-none focus:ring-2 focus:ring-teal-500`}
            >
              <option value="all">All Criticalities</option>
              {CRITICALITY_OPTIONS.map(c => (
                <option key={c} value={c}>{c.charAt(0).toUpperCase() + c.slice(1)}</option>
              ))}
            </select>
          </div>

          {/* E3: Security Zone Filter */}
          <div>
            <label className={`block text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              <FiFilter className="inline mr-1" /> Security Zone
            </label>
            <select
              value={securityZoneFilter}
              onChange={(e) => setSecurityZoneFilter(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border ${
                isDarkMode 
                  ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                  : 'bg-white border-gray-300 text-gray-900'
              } focus:outline-none focus:ring-2 focus:ring-teal-500`}
            >
              <option value="all">All Zones</option>
              {SECURITY_ZONE_OPTIONS.map(z => (
                <option key={z} value={z}>{z.charAt(0).toUpperCase() + z.slice(1)}</option>
              ))}
            </select>
          </div>
          <div>
            <label className={`block text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`} htmlFor="ipam-owner-filter">
              <FiFilter className="inline mr-1" /> Ownership
            </label>
            <select id="ipam-owner-filter" value={ownerFilter} onChange={(e) => setOwnerFilter(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' : 'bg-white border-gray-300 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}>
              <option value="all">All ownership</option>
              <option value="assigned">Assigned</option>
              <option value="unassigned">Unassigned</option>
            </select>
          </div>
          <div>
            <label className={`block text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`} htmlFor="ipam-freshness-filter">
              <FiFilter className="inline mr-1" /> Observation freshness
            </label>
            <select id="ipam-freshness-filter" value={freshnessFilter} onChange={(e) => setFreshnessFilter(e.target.value)}
              className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' : 'bg-white border-gray-300 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}>
              <option value="all">All observations</option>
              <option value="fresh">Fresh (within 90 days)</option>
              <option value="stale">Stale (90 days or older)</option>
              <option value="unknown">Unknown</option>
            </select>
            <p className={`mt-1 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Based on recorded DHCP or matching-MAC NBSTAT observations. NBSTAT is unauthenticated; freshness is not a device availability check.</p>
          </div>
          <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            <input type="checkbox" checked={missingLocationFilter} onChange={(e) => setMissingLocationFilter(e.target.checked)} />
            Missing location
          </label>
        </div>

        {/* Active Filters Display & Clear Button */}
        {(searchTerm || networkLocationFilter !== 'all' || vlanFilter !== 'all' || deviceTypeFilter !== 'all' || osFilter !== 'all' || criticalityFilter !== 'all' || securityZoneFilter !== 'all' || ownerFilter !== 'all' || freshnessFilter !== 'all' || missingLocationFilter || Object.keys(columnFilters).length > 0 || sortField) && (
          <div className="mt-3 flex items-center justify-between">
            <div className="flex items-center gap-2 flex-wrap">
              <span className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                Active filters:
              </span>
              {searchTerm && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-100 text-teal-800'}`}>
                  Search: "{searchTerm}"
                </span>
              )}
              {networkLocationFilter !== 'all' && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-cyan-900/30 text-cyan-400' : 'bg-cyan-100 text-cyan-800'}`}>
                  Location: {networkLocationFilter}
                </span>
              )}
              {vlanFilter !== 'all' && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-100 text-blue-800'}`}>
                  {vlanFilter === 'none' ? 'No VLAN' : `VLAN ${vlanFilter}`}
                </span>
              )}
              {deviceTypeFilter !== 'all' && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-purple-900/30 text-purple-400' : 'bg-purple-100 text-purple-800'}`}>
                  Device: {deviceTypeFilter}
                </span>
              )}
              {osFilter !== 'all' && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-green-900/30 text-green-400' : 'bg-green-100 text-green-800'}`}>
                  OS: {osFilter}
                </span>
              )}
              {criticalityFilter !== 'all' && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-red-900/30 text-red-400' : 'bg-red-100 text-red-800'}`}>
                  Criticality: {criticalityFilter}
                </span>
              )}
              {securityZoneFilter !== 'all' && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-purple-900/30 text-purple-400' : 'bg-purple-100 text-purple-800'}`}>
                  Zone: {securityZoneFilter}
                </span>
              )}
              {ownerFilter !== 'all' && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-100 text-teal-800'}`}>
                  Ownership: {ownerFilter}
                </span>
              )}
              {freshnessFilter !== 'all' && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-100 text-teal-800'}`}>
                  Observation freshness: {freshnessFilter}
                </span>
              )}
              {missingLocationFilter && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-amber-900/30 text-amber-400' : 'bg-amber-100 text-amber-800'}`}>
                  Missing location
                </span>
              )}
              {Object.entries(columnFilters).map(([field, value]) => value && (
                <span key={field} className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-amber-900/30 text-amber-400' : 'bg-amber-100 text-amber-800'}`}>
                  {columns.find(c => c.key === field)?.label || field}: {typeof value === 'boolean' ? (value ? 'Yes' : 'No') : value}
                </span>
              ))}
              {sortField && (
                <span className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-indigo-900/30 text-indigo-400' : 'bg-indigo-100 text-indigo-800'}`}>
                  Sort: {columns.find(c => c.key === sortField)?.label || sortField} ({sortDirection === 'asc' ? '↑' : '↓'})
                </span>
              )}
            </div>
            <button
              onClick={() => {
                setSearchTerm('')
                setNetworkLocationFilter('all')
                setVlanFilter('all')
                setDeviceTypeFilter('all')
                setOsFilter('all')
                setCriticalityFilter('all')
                setSecurityZoneFilter('all')
                setOwnerFilter('all')
                setFreshnessFilter('all')
                setMissingLocationFilter(false)
                setColumnFilters({})
                setSortField(null)
                setSortDirection('asc')
              }}
              className={`text-xs px-3 py-1 rounded-lg ${
                isDarkMode 
                  ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300' 
                  : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
              }`}
            >
              Clear All Filters
            </button>
          </div>
        )}
      </div>
      )}

      {/* Discovery View */}
      {viewMode === 'discovery' && (
        <Suspense fallback={
          <div className={`flex items-center justify-center py-20 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            <div className="text-center">
              <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-teal-500 mx-auto mb-4"></div>
              <p className="text-sm">Loading discovery view...</p>
            </div>
          </div>
        }>
          <IPAMDiscovery viewState={discoveryViewState} setViewState={setDiscoveryViewState} />
        </Suspense>
      )}

      {/* Topology View (C4: lazy loaded with Suspense) */}
      {viewMode === 'topology' && (
        <Suspense fallback={
          <div className={`flex items-center justify-center py-20 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            <div className="text-center">
              <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-teal-500 mx-auto mb-4"></div>
              <p className="text-sm">Loading topology view...</p>
            </div>
          </div>
        }>
          {networkLocationFilter !== 'all' && (
            <div className={`mb-3 rounded-lg border p-3 text-sm ${isDarkMode ? 'border-teal-800 text-gray-200' : 'border-teal-200 text-gray-700'}`}>
              Showing topology for inventory location: <strong>{networkLocationFilter}</strong>{' '}
              <button type="button" className="underline" onClick={() => setNetworkLocationFilter('all')}>
                Clear location filter
              </button>
            </div>
          )}
          <IPAMTopology locationFilter={networkLocationFilter === 'all' ? undefined : networkLocationFilter} />
        </Suspense>
      )}

      {viewMode === 'topology_lab' && (
        <Suspense fallback={
          <div className={`flex items-center justify-center py-20 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            <div className="text-center">
              <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-teal-500 mx-auto mb-4"></div>
              <p className="text-sm">Loading topology lab...</p>
            </div>
          </div>
        }>
          <IPAMTopologyLab />
        </Suspense>
      )}

      {/* Table View */}
      {viewMode === 'legacy' && (
      <div>
      {/* D3: Select-all-matching banner */}
      {selectedEntries.size > 0 && selectedMatchingCount < filteredEntries.length && (
        <div className={`mb-2 px-4 py-2 rounded-lg flex items-center justify-between text-sm ${
          isDarkMode ? 'bg-blue-900/30 border border-blue-800/40 text-blue-300' : 'bg-blue-50 border border-blue-200 text-blue-800'
        }`}>
          <span>{selectedMatchingCount} of {filteredEntries.length} matching entries selected ({selectedEntries.size} total).</span>
          <button
            onClick={() => setSelectedEntries(previous => new Set([...previous, ...filteredEntries.map(e => e.id)]))}
            className={`ml-3 underline font-medium ${isDarkMode ? 'text-blue-400 hover:text-blue-300' : 'text-blue-700 hover:text-blue-900'}`}
          >
            Select all {filteredEntries.length} matching entries
          </button>
        </div>
      )}
      <div className={`rounded-lg border overflow-hidden ${
        isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'
      }`}>
        <ResponsiveTable>
          <table className="w-full">
            <thead>
              <tr className={isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}>
                <th className={`px-4 py-3 text-left sticky left-0 z-[5] ${isDarkMode ? 'text-gray-300 bg-[#1a1a1a]' : 'text-gray-700 bg-gray-50'}`} style={{ width: '3%' }}>
                  <input
                    type="checkbox"
                    checked={currentPageIds.size > 0 && selectedPageCount === currentPageIds.size}
                    ref={element => { if (element) element.indeterminate = selectedPageCount > 0 && selectedPageCount < currentPageIds.size }}
                    onChange={toggleSelectAll}
                    aria-label="Select all entries on this page, including grouped children"
                    className="w-4 h-4 cursor-pointer"
                  />
                </th>
                {visibleColumns.map((col) => {
                  const isSorted = sortField === col.key
                  const hasColumnFilter = columnFilters[col.key]
                  const editableCol = EDITABLE_COLUMNS[col.key]
                  const hasSelection = selectedEntries.size > 0
                  const isDropdownOpen = activeColumnDropdown === col.key || activeColumnDropdown === `filter-${col.key}`
                  
                  return (
                    <th
                      key={col.key}
                      style={{ width: col.width }}
                      className={`px-4 py-3 text-left text-xs font-semibold uppercase tracking-wider relative column-dropdown ${
                        isDarkMode ? 'text-gray-300' : 'text-gray-700'
                      } ${col.sortable ? 'cursor-pointer select-none hover:bg-opacity-50' : ''}`}
                      onClick={col.sortable ? () => handleSort(col.key) : undefined}
                      aria-sort={col.sortable ? (isSorted ? (sortDirection === 'asc' ? 'ascending' : 'descending') : 'none') : undefined}
                    >
                      <div className="flex items-center gap-1">
                        <span className={`${hasColumnFilter ? (isDarkMode ? 'text-teal-400' : 'text-teal-600') : ''}`}>
                          {col.label}
                        </span>
                        
                        {/* Sort indicator */}
                        {col.sortable && (
                          <span className={`flex items-center ml-1 ${isSorted ? (isDarkMode ? 'text-teal-400' : 'text-teal-600') : (isDarkMode ? 'text-gray-500' : 'text-gray-400')}`}>
                            {isSorted ? (
                              sortDirection === 'asc' ? <FiChevronUp className="w-3 h-3" /> : <FiChevronDown className="w-3 h-3" />
                            ) : (
                              <FiChevronDown className="w-3 h-3 opacity-50" />
                            )}
                          </span>
                        )}
                        
                        {/* Filter dropdown button */}
                        {col.filterable && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation()
                              setActiveColumnDropdown(isDropdownOpen ? null : `filter-${col.key}`)
                            }}
                            className={`ml-1 p-0.5 rounded transition-colors ${
                              hasColumnFilter 
                                ? (isDarkMode ? 'text-teal-400' : 'text-teal-600')
                                : (isDarkMode ? 'hover:bg-[#3a3a3a] text-gray-500' : 'hover:bg-gray-200 text-gray-400')
                            }`}
                            title={`Filter by ${col.label}`}
                          >
                            <FiFilter className="w-3 h-3" />
                          </button>
                        )}
                        
                        {/* Bulk edit button - only for editable columns when entries selected */}
                        {editableCol && hasSelection && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation()
                              setActiveColumnDropdown(isDropdownOpen ? null : col.key)
                            }}
                            className={`ml-1 p-0.5 rounded transition-colors ${
                              isDarkMode 
                                ? 'hover:bg-[#3a3a3a] text-teal-400' 
                                : 'hover:bg-gray-200 text-teal-600'
                            }`}
                            title={`Bulk edit ${col.label} for ${selectedEntries.size} selected`}
                          >
                            <FiEdit2 className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                      
                      {/* Filter Dropdown Menu */}
                      {col.filterable && activeColumnDropdown === `filter-${col.key}` && (
                        <div 
                          className={`absolute left-0 top-full mt-1 z-50 min-w-[180px] max-h-[300px] overflow-y-auto rounded-lg shadow-xl border ${
                            isDarkMode 
                              ? 'bg-[#1a1a1a] border-[#3a3a3a]' 
                              : 'bg-white border-gray-200'
                          }`}
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className={`px-3 py-2 text-xs border-b ${
                            isDarkMode ? 'border-[#3a3a3a] text-gray-400' : 'border-gray-200 text-gray-500'
                          }`}>
                            Filter by {col.label}
                          </div>
                          <div
                            className={`px-3 py-2 cursor-pointer text-sm ${
                              !columnFilters[col.key] 
                                ? (isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-100 text-teal-800')
                                : (isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-700')
                            }`}
                            onClick={() => handleColumnFilter(col.key, 'all')}
                          >
                            All
                          </div>
                          {getUniqueColumnValues(col.key).map(val => (
                            <div
                              key={String(val)}
                              className={`px-3 py-2 cursor-pointer text-sm ${
                                columnFilters[col.key] === String(val)
                                  ? (isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-100 text-teal-800')
                                  : (isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-700')
                              }`}
                              onClick={() => handleColumnFilter(col.key, String(val))}
                            >
                              {typeof val === 'boolean' ? (val ? 'Yes' : 'No') : val}
                            </div>
                          ))}
                        </div>
                      )}
                      
                      {/* Bulk Edit Dropdown Menu */}
                      {editableCol && activeColumnDropdown === col.key && (
                        <div 
                          className={`absolute left-0 top-full mt-1 z-50 min-w-[200px] rounded-lg shadow-xl border ${
                            isDarkMode 
                              ? 'bg-[#1a1a1a] border-[#3a3a3a]' 
                              : 'bg-white border-gray-200'
                          }`}
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className={`px-3 py-2 text-xs border-b ${
                            isDarkMode ? 'border-[#3a3a3a] text-gray-400' : 'border-gray-200 text-gray-500'
                          }`}>
                            Set {col.label} for {selectedEntries.size} entries
                          </div>
                          {editableCol.type === 'select' && editableCol.options.map(opt => (
                            <div
                              key={opt}
                              className={`px-3 py-2 cursor-pointer text-sm ${
                                isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-700'
                              }`}
                              onClick={() => handleColumnBulkEdit(col.key, opt)}
                            >
                              {opt}
                            </div>
                          ))}
                          {editableCol.type === 'boolean' && (
                            <>
                              <div
                                className={`px-3 py-2 cursor-pointer text-sm ${
                                  isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-700'
                                }`}
                                onClick={() => handleColumnBulkEdit(col.key, true)}
                              >
                                Yes
                              </div>
                              <div
                                className={`px-3 py-2 cursor-pointer text-sm ${
                                  isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-700'
                                }`}
                                onClick={() => handleColumnBulkEdit(col.key, false)}
                              >
                                No
                              </div>
                            </>
                          )}
                          {(editableCol.type === 'text' || editableCol.type === 'number') && (
                            <div className="p-3">
                              <input
                                type={editableCol.type}
                                placeholder={`Enter ${col.label.toLowerCase()}`}
                                className={`w-full px-2 py-1 rounded border text-sm ${
                                  isDarkMode 
                                    ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-500' 
                                    : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                                } focus:outline-none focus:ring-2 focus:ring-teal-500`}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter' && e.target.value) {
                                    handleColumnBulkEdit(col.key, editableCol.type === 'number' ? Number(e.target.value) : e.target.value)
                                  }
                                }}
                              />
                              <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                                Press Enter to apply
                              </p>
                            </div>
                          )}
                        </div>
                      )}
                    </th>
                  )
                })}
                <th className={`px-4 py-3 text-left text-xs font-semibold uppercase tracking-wider ${
                  isDarkMode ? 'text-gray-300' : 'text-gray-700'
                }`} style={{ width: '9%' }}>
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className={isDarkMode ? 'bg-[#0a0a0a]' : 'bg-white'}>
              {isLoading ? (
                // C2: Loading skeleton rows
                Array.from({ length: 8 }).map((_, i) => (
                  <tr key={`skeleton-${i}`} className={isDarkMode ? 'border-b border-[#2a2a2a]' : 'border-b border-gray-200'}>
                    <td className="px-4 py-3"><div className={`w-4 h-4 rounded animate-pulse ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} /></td>
                    {visibleColumns.map((col) => (
                      <td key={col.key} className="px-4 py-3">
                        <div className={`h-4 rounded animate-pulse ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} style={{ width: `${40 + Math.random() * 40}%` }} />
                      </td>
                    ))}
                    <td className="px-4 py-3"><div className={`w-8 h-4 rounded animate-pulse ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} /></td>
                  </tr>
                ))
              ) : error ? (
                <tr>
                  <td colSpan={visibleColumns.length + 2} className="px-4 py-8 text-center">
                    <div className="text-sm text-red-500">
                      Error loading data
                    </div>
                  </td>
                </tr>
              ) : entries.length === 0 ? (
                <tr>
                  <td colSpan={visibleColumns.length + 2} className="px-4 py-8 text-center">
                    <div className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                      No entries found. Click "Add Entry" to create one.
                    </div>
                  </td>
                </tr>
              ) : filteredEntries.length === 0 ? (
                // C3: Empty state when filters return 0 results
                <tr>
                  <td colSpan={visibleColumns.length + 2} className="px-4 py-8 text-center">
                    <div className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                      No entries match your current filters. Try adjusting or clearing filters.
                    </div>
                  </td>
                </tr>
              ) : (
                paginatedEntries.map((entry) => (
                  <React.Fragment key={entry.id}>
                  <tr
                    className={`${
                      isDarkMode 
                        ? 'border-b border-[#2a2a2a] hover:bg-[#1a1a1a]' 
                        : 'border-b border-gray-200 hover:bg-gray-50'
                    } transition-colors ${expandedRowId === entry.id ? (isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50') : ''} ${entry.isSubnet ? 'font-semibold' : ''} ${detailPanelEntry?.id === entry.id ? (isDarkMode ? 'ring-1 ring-teal-500/50' : 'ring-1 ring-teal-400/50') : ''} ${entry.os_hash && entry.baseline_os_hash && entry.os_hash !== entry.baseline_os_hash ? (isDarkMode ? 'bg-amber-950/20' : 'bg-amber-50/50') : ''}`}
                  >
                    <td className={`px-4 py-2 sticky left-0 z-[5] ${isDarkMode ? 'bg-[#0d0d0d]' : 'bg-white'}`} onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        checked={selectedEntries.has(entry.id)}
                        onChange={() => toggleSelection(entry.id)}
                        className="w-4 h-4 cursor-pointer"
                      />
                    </td>
                    {visibleColumns.map((col) => (
                      <td
                        key={col.key}
                        className={`px-4 py-2 ${col.key !== 'coverage' && !(entry.isSubnet && SUBNET_LOCKED_FIELDS.has(col.key)) ? 'cursor-pointer' : ''}`}
                        onClick={col.key !== 'coverage' && !(entry.isSubnet && SUBNET_LOCKED_FIELDS.has(col.key)) ? () => handleCellClick(entry.id, col.key, entry[col.key], entry.network) : undefined}
                      >
                        {editingCell?.entryId === entry.id && editingCell?.field === col.key ? (
                          col.key === 'device_type' ? (
                            <select
                              value={editValue}
                              onChange={(e) => { setEditValue(e.target.value); handleCellSave(entry.id, e.target.value) }}
                              autoFocus
                              className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                            >
                              <option value="">Select Type</option>
                              {DEVICE_TYPES.map(type => <option key={type} value={type}>{type}</option>)}
                            </select>
                          ) : col.key === 'os' ? (
                            <select
                              value={editValue}
                              onChange={(e) => { setEditValue(e.target.value); handleCellSave(entry.id, e.target.value) }}
                              autoFocus
                              className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                            >
                              <option value="">Select OS</option>
                              {OS_TYPES.map(os => <option key={os} value={os}>{os}</option>)}
                            </select>
                          ) : col.key === 'criticality' ? (
                            <select
                              value={editValue}
                              onChange={(e) => { setEditValue(e.target.value); handleCellSave(entry.id, e.target.value) }}
                              autoFocus
                              className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                            >
                              {CRITICALITY_OPTIONS.map(c => <option key={c} value={c}>{c.charAt(0).toUpperCase() + c.slice(1)}</option>)}
                            </select>
                          ) : col.key === 'security_zone' ? (
                            <select
                              value={editValue}
                              onChange={(e) => { setEditValue(e.target.value); handleCellSave(entry.id, e.target.value) }}
                              autoFocus
                              className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                            >
                              {SECURITY_ZONE_OPTIONS.map(z => <option key={z} value={z}>{z.charAt(0).toUpperCase() + z.slice(1)}</option>)}
                            </select>
                          ) : (
                            <input
                              type={col.key === 'vlan' ? 'number' : 'text'}
                              value={editValue}
                              onChange={(e) => setEditValue(e.target.value)}
                              onBlur={() => handleCellSave(entry.id)}
                              onKeyDown={(e) => handleCellKeyDown(e, entry.id)}
                              min={col.key === 'vlan' ? '1' : undefined}
                              max={col.key === 'vlan' ? '4094' : undefined}
                              autoFocus
                              className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                            />
                          )
                        ) : col.key === 'coverage' ? (
                          <CoverageDots entry={entry} isDarkMode={isDarkMode} />
                        ) : col.key === 'comments' ? (
                          <div className={`flex items-center gap-1 text-sm ${isDarkMode ? 'text-teal-400 hover:text-teal-300' : 'text-teal-600 hover:text-teal-700'} cursor-pointer`}>
                            {expandedRowId === entry.id ? <FiChevronDown size={14} /> : <FiChevronRight size={14} />}
                            <FiMessageSquare size={14} />
                            {entry.comments?.length || 0}
                          </div>
                        ) : col.key === 'criticality' ? (
                          <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${
                            entry.criticality === 'critical' ? 'bg-red-500/20 text-red-400' :
                            entry.criticality === 'high' ? 'bg-orange-500/20 text-orange-400' :
                            entry.criticality === 'medium' ? 'bg-yellow-500/20 text-yellow-400' :
                            'bg-green-500/20 text-green-400'
                          }`}>
                            {(entry.criticality || 'medium').charAt(0).toUpperCase() + (entry.criticality || 'medium').slice(1)}
                          </span>
                        ) : col.key === 'security_zone' ? (
                          <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${
                            entry.security_zone === 'dmz' ? 'bg-purple-500/20 text-purple-400' :
                            entry.security_zone === 'management' ? 'bg-blue-500/20 text-blue-400' :
                            entry.security_zone === 'external' ? 'bg-red-500/20 text-red-400' :
                            entry.security_zone === 'restricted' ? 'bg-amber-500/20 text-amber-400' :
                            entry.security_zone === 'guest' ? 'bg-cyan-500/20 text-cyan-400' :
                            'bg-teal-500/20 text-teal-400'
                          }`}>
                            {(entry.security_zone || 'internal').charAt(0).toUpperCase() + (entry.security_zone || 'internal').slice(1)}
                          </span>
                        ) : col.key === 'network_location' ? (
                          <span className={`text-sm flex items-center gap-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                            {entry[col.key] || '-'}
                            <FiLock size={10} className={`${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} title="Locked after creation" />
                          </span>
                        ) : col.key === 'network' && entry.isSubnet ? (
                          <span className={`text-sm flex items-center gap-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                            {entry[col.key] || '-'}
                            <span className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-xs font-medium ${isDarkMode ? 'bg-blue-500/20 text-blue-400' : 'bg-blue-100 text-blue-700'}`}>
                              <FiGlobe size={10} /> Network
                            </span>
                            {(() => {
                              // F7: Subnet utilization indicator (catalogued IPs / usable hosts)
                              const cidr = entry.network && entry.network.includes('/') ? entry.network.split('/')[1] : null
                              const mask = cidr !== null ? parseInt(cidr, 10) : NaN
                              if (isNaN(mask) || mask < 0 || mask > 32) return null
                              // Usable host count: 2^(32-mask) - 2 for /30 and larger; /31 and /32 are special
                              let usable
                              if (mask >= 31) usable = mask === 32 ? 1 : 2
                              else usable = Math.pow(2, 32 - mask) - 2
                              const used = (entry.children || []).length
                              const pct = usable > 0 ? Math.min(100, Math.round((used / usable) * 100)) : 0
                              const color = pct >= 90 ? 'text-red-400' : pct >= 70 ? 'text-amber-400' : pct >= 30 ? 'text-teal-400' : isDarkMode ? 'text-gray-500' : 'text-gray-400'
                              return (
                                <span className={`text-xs font-mono ${color}`} title={`${used} catalogued IP${used === 1 ? '' : 's'} of ${usable} usable host${usable === 1 ? '' : 's'} in this subnet`}>
                                  {used}/{usable} ({pct}%)
                                </span>
                              )
                            })()}
                          </span>
                        ) : entry.isSubnet && SUBNET_LOCKED_FIELDS.has(col.key) ? (
                          <span className={`text-sm flex items-center gap-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                            {entry[col.key] || '-'}
                          </span>
                        ) : (
                          <span className={`text-sm flex items-center gap-1 ${
                            isDarkMode ? 'text-gray-300' : 'text-gray-700'
                          }`}>
                            {entry[col.key] || '-'}
                            {/* F4: OS drift badge on system_name column */}
                            {col.key === 'system_name' && entry.os_hash && entry.baseline_os_hash && entry.os_hash !== entry.baseline_os_hash && (
                              <span className="px-1 py-0.5 rounded text-[10px] font-bold bg-amber-500/20 text-amber-600 border border-amber-500/40" title="OS config drifted from baseline">
                                DRIFT
                              </span>
                            )}
                          </span>
                        )}
                      </td>
                    ))}
                    <td className="px-4 py-2">
                      <div className="flex items-center gap-1">
                        <button
                          onClick={(e) => { e.stopPropagation(); setDetailPanelEntry(entry) }}
                          className={`p-1 rounded transition-colors ${isDarkMode ? 'hover:bg-teal-500/20 text-teal-400' : 'hover:bg-teal-50 text-teal-600'}`}
                          title="Edit entry"
                        >
                          <FiEdit2 size={16} />
                        </button>
                        {NETWORK_DEVICE_TYPES.has(entry.device_type) && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation()
                              setExpandedInterfacesIds(prev => {
                                const next = new Set(prev)
                                if (next.has(entry.id)) next.delete(entry.id)
                                else next.add(entry.id)
                                return next
                              })
                            }}
                            className={`p-1 rounded transition-colors ${
                              expandedInterfacesIds.has(entry.id)
                                ? (isDarkMode ? 'bg-blue-500/30 text-blue-300' : 'bg-blue-100 text-blue-700')
                                : (isDarkMode ? 'hover:bg-blue-500/20 text-blue-400' : 'hover:bg-blue-50 text-blue-600')
                            }`}
                            title="Interfaces"
                          >
                            <FiRadio size={16} />
                          </button>
                        )}
                        {(entry.network || entry.system_name) && (
                          <a
                            href={`rdp://${(entry.network || entry.system_name).split('/')[0]}`}
                            onClick={(e) => e.stopPropagation()}
                            className={`p-1 rounded ${isDarkMode ? 'hover:bg-blue-500/20 text-blue-400' : 'hover:bg-blue-50 text-blue-600'} transition-colors`}
                            title={`RDP to ${(entry.network || entry.system_name).split('/')[0]}`}
                          >
                            <FiMonitor size={16} />
                          </a>
                        )}
                        {entry.isSubnet && entry.children && entry.children.length > 0 ? (
                          <button
                            onClick={async () => {
                              const ok = await confirm({
                                title: 'Delete Subnet & All IPs',
                                message: `Delete subnet ${entry.network} and all ${entry.children.length.toLocaleString()} IP entries within it? This cannot be undone.`,
                                severity: 'danger',
                                confirmLabel: 'Delete All'
                              })
                              if (ok) {
                                deleteSubnetMutation.mutate({
                                  entry_id: entry.id,
                                  network: entry.network,
                                  network_location: entry.network_location
                                })
                              }
                            }}
                            className="text-red-500 hover:text-red-600"
                            title="Delete subnet & all IPs"
                          >
                            <FiTrash2 size={18} />
                          </button>
                        ) : (
                          <button
                            onClick={async () => {
                              if (await confirm({ title: 'Delete Entry', message: 'Are you sure you want to delete this IPAM entry?', severity: 'danger', confirmLabel: 'Delete' })) {
                                deleteMutation.mutate(entry.id)
                              }
                            }}
                            className="text-red-500 hover:text-red-600"
                            title="Delete"
                          >
                            <FiTrash2 size={18} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                  {/* Expanded Interfaces Row (Router/Switch only) */}
                  {expandedInterfacesIds.has(entry.id) && NETWORK_DEVICE_TYPES.has(entry.device_type) && (
                    <tr className={`${
                      isDarkMode ? 'bg-[#0a0a0a] border-b border-[#2a2a2a]' : 'bg-gray-100 border-b border-gray-200'
                    }`}>
                      <td colSpan={columns.length + 2} className="px-4 py-4">
                        <DeviceInterfacesPanel
                          entryId={entry.id}
                          isDarkMode={isDarkMode}
                        />
                      </td>
                    </tr>
                  )}
                  {/* Expanded Comments Row */}
                  {expandedRowId === entry.id && (
                    <tr className={`${
                      isDarkMode ? 'bg-[#0a0a0a] border-b border-[#2a2a2a]' : 'bg-gray-100 border-b border-gray-200'
                    }`}>
                      <td colSpan={columns.length + 2} className="px-4 py-4">
                        <div className="space-y-3">
                          {/* Existing Comments */}
                          {entry.comments && entry.comments.length > 0 ? (
                            <div className="space-y-2 mb-4">
                              <h4 className={`text-sm font-semibold mb-2 ${
                                isDarkMode ? 'text-gray-300' : 'text-gray-700'
                              }`}>Comments ({entry.comments.length})</h4>
                              {entry.comments.map((comment, idx) => (
                                <div key={idx} className={`p-3 rounded-lg ${
                                  isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'
                                }`}>
                                  <div className="flex items-center justify-between mb-1">
                                    <span className={`text-sm font-semibold ${
                                      isDarkMode ? 'text-teal-400' : 'text-teal-600'
                                    }`}>
                                      {comment.analyst}
                                    </span>
                                    <span className={`text-xs ${
                                      isDarkMode ? 'text-gray-500' : 'text-gray-600'
                                    }`}>
                                      {new Date(comment.timestamp).toLocaleString()}
                                    </span>
                                  </div>
                                  <p className={`text-sm ${
                                    isDarkMode ? 'text-gray-300' : 'text-gray-700'
                                  }`}>
                                    {comment.text}
                                  </p>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <p className={`text-sm mb-4 ${
                              isDarkMode ? 'text-gray-500' : 'text-gray-600'
                            }`}>No comments yet</p>
                          )}
                          
                          {/* Add New Comment */}
                          <div className="space-y-2">
                            <h4 className={`text-sm font-semibold ${
                              isDarkMode ? 'text-gray-300' : 'text-gray-700'
                            }`}>Add Comment</h4>
                            <div className="flex gap-2">
                              <input
                                type="text"
                                value={newComments[entry.id] || ''}
                                onChange={(e) => setNewComments(prev => ({...prev, [entry.id]: e.target.value}))}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter' && !e.shiftKey) {
                                    e.preventDefault()
                                    handleAddComment(entry.id)
                                  } else if (e.key === 'Escape') {
                                    setExpandedRowId(null)
                                    setNewComments(prev => { const next = {...prev}; delete next[entry.id]; return next })
                                  }
                                }}
                                placeholder="Add a comment..."
                                className={`flex-1 px-3 py-2 rounded-lg border text-sm ${
                                  isDarkMode 
                                    ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white placeholder-gray-500' 
                                    : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                                } focus:outline-none focus:ring-2 focus:ring-teal-500`}
                              />
                              <button
                                onClick={() => handleAddComment(entry.id)}
                                className="px-4 py-2 bg-teal-500 hover:bg-teal-600 text-white rounded-lg transition-colors text-sm"
                              >
                                Add
                              </button>
                              <button
                                onClick={() => {
                                  setExpandedRowId(null)
                                  setNewComments(prev => { const next = {...prev}; delete next[entry.id]; return next })
                                }}
                                className={`px-4 py-2 rounded-lg transition-colors text-sm ${
                                  isDarkMode
                                    ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                                    : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
                                }`}
                              >
                                Cancel
                              </button>
                            </div>
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                  
                  {/* Interface sub-rows (always visible for Router/Switch with interfaces) */}
                  {entry.deviceInterfaces && entry.deviceInterfaces.length > 0 && entry.deviceInterfaces.map(iface => (
                    <React.Fragment key={`iface-${iface.id}`}>
                      {/* Interface header row */}
                      <tr className={`${isDarkMode ? 'border-b border-blue-900/30 bg-[#0d1220]' : 'border-b border-blue-200 bg-blue-50/50'}`}>
                        <td className="px-4 py-1.5"></td>
                        <td className="px-4 py-1.5 pl-8" colSpan={2}>
                          <div className="flex items-center gap-2">
                            <FiRadio size={12} className={isDarkMode ? 'text-blue-400' : 'text-blue-600'} />
                            <span className={`text-xs font-semibold font-mono ${isDarkMode ? 'text-blue-300' : 'text-blue-700'}`}>
                              {iface.interface_name}{iface.sub_interface ? iface.sub_interface : ''}
                            </span>
                            {iface.ip_address && (
                              <span className={`text-xs font-mono ${isDarkMode ? 'text-blue-400/70' : 'text-blue-600/70'}`}>
                                — {iface.ip_address}
                                {iface.subnet_mask ? ` (${iface.subnet_mask})` : ''}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-4 py-1.5">
                          <span className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{iface.vlan ?? '-'}</span>
                        </td>
                        <td className="px-4 py-1.5" colSpan={columns.length - 4}>
                          <span className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{iface.description || ''}</span>
                        </td>
                        <td className="px-4 py-1.5">
                          <span className={`px-1.5 py-0.5 rounded text-xs ${
                            iface.admin_status === 'up' ? 'bg-green-500/20 text-green-400' :
                            iface.admin_status === 'down' ? 'bg-red-500/20 text-red-400' :
                            'bg-yellow-500/20 text-yellow-400'
                          }`}>{iface.admin_status || 'up'}</span>
                        </td>
                        <td className="px-4 py-1.5">
                          {iface.interfaceChildren && iface.interfaceChildren.length > 0 && (
                            <span className={`text-xs ${isDarkMode ? 'text-blue-400' : 'text-blue-600'}`}>
                              {iface.interfaceChildren.length} device{iface.interfaceChildren.length !== 1 ? 's' : ''} in subnet
                            </span>
                          )}
                        </td>
                      </tr>
                      {/* Devices grouped under this interface */}
                      {iface.interfaceChildren && iface.interfaceChildren.map(child => (
                        <tr
                          key={`iface-child-${child.id}`}
                          className={`${
                            isDarkMode
                              ? 'border-b border-[#2a2a2a] hover:bg-[#1a1a1a] bg-[#0a0f18]'
                              : 'border-b border-gray-200 hover:bg-gray-50 bg-blue-50/20'
                          } transition-colors`}
                        >
                          <td className="px-4 py-2" onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              checked={selectedEntries.has(child.id)}
                              onChange={() => toggleSelection(child.id)}
                              className="w-4 h-4 cursor-pointer"
                            />
                          </td>
                          {visibleColumns.map((col, colIdx) => (
                            <td
                              key={col.key}
                              className={`px-4 py-2 text-sm ${col.key !== 'coverage' ? 'cursor-pointer' : ''} ${colIdx === 0 ? 'pl-14' : ''}`}
                              onClick={col.key !== 'coverage' ? () => handleCellClick(child.id, col.key, child[col.key], child.network) : undefined}
                            >
                              {colIdx === 0 ? (
                                <span className={isDarkMode ? 'text-gray-300' : 'text-gray-700'}>
                                  <span className={`mr-1 ${isDarkMode ? 'text-blue-500/40' : 'text-blue-400/60'}`}>├─</span>
                                  {child[col.key] || '-'}
                                </span>
                              ) : col.key === 'coverage' ? (
                                <CoverageDots entry={child} isDarkMode={isDarkMode} />
                              ) : col.key === 'comments' ? (
                                <div className={`flex items-center gap-1 text-sm ${isDarkMode ? 'text-teal-400 hover:text-teal-300' : 'text-teal-600 hover:text-teal-700'} cursor-pointer`}
                                  onClick={(e) => { e.stopPropagation(); setExpandedRowId(expandedRowId === child.id ? null : child.id) }}>
                                  {expandedRowId === child.id ? <FiChevronDown size={14} /> : <FiChevronRight size={14} />}
                                  <FiMessageSquare size={14} />
                                  {child.comments?.length || 0}
                                </div>
                              ) : col.key === 'criticality' ? (
                                <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${
                                  child.criticality === 'critical' ? 'bg-red-500/20 text-red-400' :
                                  child.criticality === 'high' ? 'bg-orange-500/20 text-orange-400' :
                                  child.criticality === 'medium' ? 'bg-yellow-500/20 text-yellow-400' :
                                  'bg-green-500/20 text-green-400'
                                }`}>
                                  {(child.criticality || 'medium').charAt(0).toUpperCase() + (child.criticality || 'medium').slice(1)}
                                </span>
                              ) : col.key === 'security_zone' ? (
                                <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${
                                  child.security_zone === 'dmz' ? 'bg-purple-500/20 text-purple-400' :
                                  child.security_zone === 'internal' ? 'bg-teal-500/20 text-teal-400' :
                                  child.security_zone === 'external' ? 'bg-red-500/20 text-red-400' :
                                  'bg-gray-500/20 text-gray-400'
                                }`}>
                                  {(child.security_zone || '-').charAt(0).toUpperCase() + (child.security_zone || '-').slice(1)}
                                </span>
                              ) : (
                                <span className={isDarkMode ? 'text-gray-300' : 'text-gray-700'}>
                                  {child[col.key] ?? '-'}
                                </span>
                              )}
                            </td>
                          ))}
                          <td className="px-4 py-2">
                            <div className="flex items-center gap-1">
                              <button
                                onClick={() => setDetailPanelEntry(child)}
                                className={`p-1 rounded transition-colors ${isDarkMode ? 'hover:bg-teal-500/20 text-teal-400' : 'hover:bg-teal-50 text-teal-600'}`}
                                title="Edit entry"
                              >
                                <FiEdit2 size={14} />
                              </button>
                              <button
                                onClick={async () => {
                                  if (await confirm({ title: 'Delete Entry', message: 'Are you sure?', severity: 'danger', confirmLabel: 'Delete' })) {
                                    deleteMutation.mutate(child.id)
                                  }
                                }}
                                className="text-red-500 hover:text-red-600"
                                title="Delete"
                              >
                                <FiTrash2 size={16} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </React.Fragment>
                  ))}

                  {/* Subnet children toggle bar */}
                  {entry.isSubnet && entry.children && entry.children.length > 0 && (
                    <tr className={`${isDarkMode ? 'border-b border-[#2a2a2a] bg-[#0d1117]' : 'border-b border-gray-200 bg-gray-50'}`}>
                      <td colSpan={columns.length + 2} className="px-4 py-1.5">
                        <button
                          onClick={() => {
                            setExpandedSubnets(prev => {
                              const next = new Set(prev)
                              if (next.has(entry.id)) next.delete(entry.id); else next.add(entry.id)
                              return next
                            })
                            if (!subnetChildPages[entry.id]) setSubnetChildPages(p => ({ ...p, [entry.id]: 1 }))
                          }}
                          className={`flex items-center gap-2 text-xs font-medium ${isDarkMode ? 'text-teal-400 hover:text-teal-300' : 'text-teal-600 hover:text-teal-700'}`}
                        >
                          {expandedSubnets.has(entry.id) ? <FiChevronDown size={14} /> : <FiChevronRight size={14} />}
                          {entry.children.length.toLocaleString()} host{entry.children.length !== 1 ? 's' : ''}
                          {expandedSubnets.has(entry.id) ? ' — click to collapse' : ' — click to expand'}
                        </button>
                      </td>
                    </tr>
                  )}
                  {/* Child IP addresses under this subnet */}
                  {entry.isSubnet && expandedSubnets.has(entry.id) && entry.children && entry.children.slice(0, (subnetChildPages[entry.id] || 1) * CHILDREN_PAGE_SIZE).map((childEntry) => (
                    <React.Fragment key={childEntry.id}>
                    <tr
                      className={`${
                        isDarkMode 
                          ? 'border-b border-[#2a2a2a] hover:bg-[#1a1a1a]' 
                          : 'border-b border-gray-200 hover:bg-gray-50'
                      } transition-colors ${expandedRowId === childEntry.id ? (isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50') : ''}`}
                    >
                      {/* Checkbox for child entry */}
                      <td className="px-4 py-2" onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          checked={selectedEntries.has(childEntry.id)}
                          onChange={() => toggleSelection(childEntry.id)}
                          className="w-4 h-4 cursor-pointer"
                        />
                      </td>
                      
                      {visibleColumns.map((col, colIdx) => (
                        <td
                          key={col.key}
                          className={`px-4 py-2 ${col.key !== 'coverage' ? 'cursor-pointer' : ''} ${colIdx === 0 ? 'pl-12' : ''}`}
                          onClick={col.key !== 'coverage' ? () => handleCellClick(childEntry.id, col.key, childEntry[col.key], childEntry.network) : undefined}
                        >
                          {editingCell?.entryId === childEntry.id && editingCell?.field === col.key ? (
                            col.key === 'device_type' ? (
                              <select
                                value={editValue}
                                onChange={(e) => { setEditValue(e.target.value); handleCellSave(childEntry.id, e.target.value) }}
                                autoFocus
                                className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                              >
                                <option value="">Select Type</option>
                                {DEVICE_TYPES.map(type => <option key={type} value={type}>{type}</option>)}
                              </select>
                            ) : col.key === 'os' ? (
                              <select
                                value={editValue}
                                onChange={(e) => { setEditValue(e.target.value); handleCellSave(childEntry.id, e.target.value) }}
                                autoFocus
                                className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                              >
                                <option value="">Select OS</option>
                                {OS_TYPES.map(os => <option key={os} value={os}>{os}</option>)}
                              </select>
                            ) : col.key === 'criticality' ? (
                              <select
                                value={editValue}
                                onChange={(e) => { setEditValue(e.target.value); handleCellSave(childEntry.id, e.target.value) }}
                                autoFocus
                                className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                              >
                                {CRITICALITY_OPTIONS.map(c => <option key={c} value={c}>{c.charAt(0).toUpperCase() + c.slice(1)}</option>)}
                              </select>
                            ) : col.key === 'security_zone' ? (
                              <select
                                value={editValue}
                                onChange={(e) => { setEditValue(e.target.value); handleCellSave(childEntry.id, e.target.value) }}
                                autoFocus
                                className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                              >
                                {SECURITY_ZONE_OPTIONS.map(z => <option key={z} value={z}>{z.charAt(0).toUpperCase() + z.slice(1)}</option>)}
                              </select>
                            ) : (
                              <input
                                type={col.key === 'vlan' ? 'number' : 'text'}
                                value={editValue}
                                onChange={(e) => setEditValue(e.target.value)}
                                onBlur={() => handleCellSave(childEntry.id)}
                                onKeyDown={(e) => handleCellKeyDown(e, childEntry.id)}
                                min={col.key === 'vlan' ? '1' : undefined}
                                max={col.key === 'vlan' ? '4094' : undefined}
                                autoFocus
                                className={`w-full px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-teal-500 text-white' : 'bg-white border-teal-500 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                              />
                            )
                          ) : (
                            <div 
                              className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-900'} ${colIdx === 0 ? 'flex items-center' : ''} ${col.key === 'comments' ? 'flex items-center gap-1' : ''}`}
                            >
                              {colIdx === 0 && (
                                <span className={`mr-2 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>└─</span>
                              )}
                              {col.key === 'coverage' ? (
                                <CoverageDots entry={childEntry} isDarkMode={isDarkMode} />
                              ) : col.key === 'comments' ? (
                                <div className={`flex items-center gap-1 ${isDarkMode ? 'text-teal-400 hover:text-teal-300' : 'text-teal-600 hover:text-teal-700'} cursor-pointer`}>
                                  {expandedRowId === childEntry.id ? <FiChevronDown size={14} /> : <FiChevronRight size={14} />}
                                  <FiMessageSquare size={14} />
                                  {(childEntry[col.key] || []).length}
                                </div>
                              ) : col.key === 'criticality' ? (
                                <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${
                                  childEntry.criticality === 'critical' ? 'bg-red-500/20 text-red-400' :
                                  childEntry.criticality === 'high' ? 'bg-orange-500/20 text-orange-400' :
                                  childEntry.criticality === 'medium' ? 'bg-yellow-500/20 text-yellow-400' :
                                  'bg-green-500/20 text-green-400'
                                }`}>
                                  {(childEntry.criticality || 'medium').charAt(0).toUpperCase() + (childEntry.criticality || 'medium').slice(1)}
                                </span>
                              ) : col.key === 'security_zone' ? (
                                <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${
                                  childEntry.security_zone === 'dmz' ? 'bg-purple-500/20 text-purple-400' :
                                  childEntry.security_zone === 'management' ? 'bg-blue-500/20 text-blue-400' :
                                  childEntry.security_zone === 'external' ? 'bg-red-500/20 text-red-400' :
                                  childEntry.security_zone === 'restricted' ? 'bg-amber-500/20 text-amber-400' :
                                  childEntry.security_zone === 'guest' ? 'bg-cyan-500/20 text-cyan-400' :
                                  'bg-teal-500/20 text-teal-400'
                                }`}>
                                  {(childEntry.security_zone || 'internal').charAt(0).toUpperCase() + (childEntry.security_zone || 'internal').slice(1)}
                                </span>
                              ) : (
                                childEntry[col.key] || ''
                              )}
                            </div>
                          )}
                        </td>
                      ))}
                      <td className="px-4 py-2">
                        <div className="flex items-center gap-1">
                          <button
                            onClick={() => setDetailPanelEntry(childEntry)}
                            className={`p-1 rounded transition-colors ${isDarkMode ? 'hover:bg-teal-500/20 text-teal-400' : 'hover:bg-teal-50 text-teal-600'}`}
                            title="Edit entry"
                          >
                            <FiEdit2 size={16} />
                          </button>
                          {(childEntry.network || childEntry.system_name) && (
                            <a
                              href={`rdp://${(childEntry.network || childEntry.system_name).split('/')[0]}`}
                              onClick={(e) => e.stopPropagation()}
                              className={`p-1 rounded ${isDarkMode ? 'hover:bg-blue-500/20 text-blue-400' : 'hover:bg-blue-50 text-blue-600'} transition-colors`}
                              title={`RDP to ${(childEntry.network || childEntry.system_name).split('/')[0]}`}
                            >
                              <FiMonitor size={16} />
                            </a>
                          )}
                          <button
                            onClick={async (e) => {
                              e.stopPropagation()
                              if (await confirm({ title: 'Delete Entry', message: 'Are you sure you want to delete this IPAM entry?', severity: 'danger', confirmLabel: 'Delete' })) {
                                deleteMutation.mutate(childEntry.id)
                              }
                            }}
                            className={`p-1 rounded ${
                              isDarkMode 
                                ? 'hover:bg-red-500/20 text-red-400' 
                                : 'hover:bg-red-50 text-red-600'
                            } transition-colors`}
                            title="Delete"
                          >
                            <FiTrash2 size={18} />
                          </button>
                        </div>
                      </td>
                    </tr>
                    
                    {/* Expanded Comments Row for Child */}
                    {expandedRowId === childEntry.id && (
                      <tr className={`${
                        isDarkMode ? 'bg-[#0a0a0a] border-b border-[#2a2a2a]' : 'bg-gray-100 border-b border-gray-200'
                      }`}>
                        <td colSpan={columns.length + 2} className="px-4 py-4 pl-12">
                          <div className="space-y-3">
                            {/* Existing Comments */}
                            {childEntry.comments && childEntry.comments.length > 0 ? (
                              <div className="space-y-2 mb-4">
                                <h4 className={`text-sm font-semibold mb-2 ${
                                  isDarkMode ? 'text-gray-300' : 'text-gray-700'
                                }`}>Comments ({childEntry.comments.length})</h4>
                                {childEntry.comments.map((comment, idx) => (
                                  <div key={idx} className={`p-3 rounded-lg ${
                                    isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'
                                  }`}>
                                    <div className="flex items-center justify-between mb-1">
                                      <span className={`text-sm font-semibold ${
                                        isDarkMode ? 'text-teal-400' : 'text-teal-600'
                                      }`}>
                                        {comment.analyst}
                                      </span>
                                      <span className={`text-xs ${
                                        isDarkMode ? 'text-gray-500' : 'text-gray-600'
                                      }`}>
                                        {new Date(comment.timestamp).toLocaleString()}
                                      </span>
                                    </div>
                                    <p className={`text-sm ${
                                      isDarkMode ? 'text-gray-300' : 'text-gray-700'
                                    }`}>
                                      {comment.text}
                                    </p>
                                  </div>
                                ))}
                              </div>
                            ) : (
                              <p className={`text-sm mb-4 ${
                                isDarkMode ? 'text-gray-500' : 'text-gray-600'
                              }`}>No comments yet</p>
                            )}
                            
                            {/* Add New Comment */}
                            <div className="space-y-2">
                              <h4 className={`text-sm font-semibold ${
                                isDarkMode ? 'text-gray-300' : 'text-gray-700'
                              }`}>Add Comment</h4>
                              <div className="flex gap-2">
                                <input
                                  type="text"
                                  value={newComments[childEntry.id] || ''}
                                  onChange={(e) => setNewComments(prev => ({...prev, [childEntry.id]: e.target.value}))}
                                  onKeyDown={(e) => {
                                    if (e.key === 'Enter' && !e.shiftKey) {
                                      e.preventDefault()
                                      handleAddComment(childEntry.id)
                                    } else if (e.key === 'Escape') {
                                      setExpandedRowId(null)
                                      setNewComments(prev => { const next = {...prev}; delete next[childEntry.id]; return next })
                                    }
                                  }}
                                  placeholder="Add a comment..."
                                  className={`flex-1 px-3 py-2 rounded-lg border text-sm ${
                                    isDarkMode 
                                      ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white placeholder-gray-500' 
                                      : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                                  } focus:outline-none focus:ring-2 focus:ring-teal-500`}
                                />
                                <button
                                  onClick={() => handleAddComment(childEntry.id)}
                                  className="px-4 py-2 bg-teal-500 hover:bg-teal-600 text-white rounded-lg transition-colors text-sm"
                                >
                                  Add
                                </button>
                                <button
                                  onClick={() => {
                                    setExpandedRowId(null)
                                    setNewComments(prev => { const next = {...prev}; delete next[childEntry.id]; return next })
                                  }}
                                  className={`px-4 py-2 rounded-lg transition-colors text-sm ${
                                    isDarkMode 
                                      ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a] text-gray-300' 
                                      : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
                                  }`}
                                >
                                  Cancel
                                </button>
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                    </React.Fragment>
                  ))}
                  {/* Show more button for large subnet children */}
                  {entry.isSubnet && expandedSubnets.has(entry.id) && entry.children && (subnetChildPages[entry.id] || 1) * CHILDREN_PAGE_SIZE < entry.children.length && (
                    <tr className={`${isDarkMode ? 'border-b border-[#2a2a2a] bg-[#0d1117]' : 'border-b border-gray-200 bg-gray-50'}`}>
                      <td colSpan={columns.length + 2} className="px-4 py-2 text-center">
                        <button
                          onClick={() => setSubnetChildPages(p => ({ ...p, [entry.id]: (p[entry.id] || 1) + 1 }))}
                          className={`text-xs font-medium px-4 py-1 rounded ${isDarkMode ? 'text-teal-400 hover:bg-[#1a2332]' : 'text-teal-600 hover:bg-teal-50'}`}
                        >
                          Showing {Math.min((subnetChildPages[entry.id] || 1) * CHILDREN_PAGE_SIZE, entry.children.length).toLocaleString()} of {entry.children.length.toLocaleString()} — Load {Math.min(CHILDREN_PAGE_SIZE, entry.children.length - (subnetChildPages[entry.id] || 1) * CHILDREN_PAGE_SIZE).toLocaleString()} more
                        </button>
                      </td>
                    </tr>
                  )}
                  </React.Fragment>
                ))
              )}
            </tbody>
          </table>
        </ResponsiveTable>
      </div>

      </div>
      )}

      {/* Detail Panel Modal */}
      {detailPanelEntry && (
        <div className="fixed inset-0 z-50 flex items-center justify-center">
          <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setDetailPanelEntry(null)} />
          <div className={`relative w-full max-w-4xl max-h-[90vh] overflow-y-auto rounded-xl border shadow-2xl ${
            isDarkMode ? 'border-[#2a2a2a] bg-[#0d0d0d]' : 'border-gray-200 bg-white'
          }`}>
            <IPAMDetailPanel
              entry={detailPanelEntry === 'create' ? null : detailPanelEntry?._create ? detailPanelEntry : detailPanelEntry}
              mode={detailPanelEntry === 'create' || detailPanelEntry?._create ? 'create' : 'edit'}
              onClose={() => setDetailPanelEntry(null)}
              onSaved={() => {
                queryClient.invalidateQueries({ queryKey: ['ipam-flat'] })
                queryClient.invalidateQueries({ queryKey: ['ipam-grouped'] })
                queryClient.invalidateQueries({ queryKey: ['ipam'] })
                queryClient.invalidateQueries({ queryKey: ['networkLocations'] })
                queryClient.invalidateQueries({ queryKey: ['ipam-entries'] })
                queryClient.invalidateQueries({ queryKey: ['device-interfaces-all'] })
                setDetailPanelEntry(null)
              }}
              onDeleted={() => {
                setFlatDeletedEntry({ id: detailPanelEntry.id })
                setDetailPanelEntry(null)
                queryClient.invalidateQueries({ queryKey: ['ipam-flat'] })
                queryClient.invalidateQueries({ queryKey: ['ipam-grouped'] })
                queryClient.invalidateQueries({ queryKey: ['ipam'] })
                queryClient.invalidateQueries({ queryKey: ['networkLocations'] })
                queryClient.invalidateQueries({ queryKey: ['ipam-entries'] })
              }}
              networkLocations={networkLocations}
              existingEntries={entries}
              onSubnetExpand={async (data) => {
                try {
                  const result = await expandIPAMSubnet(data)
                  queryClient.invalidateQueries({ queryKey: ['ipam-flat'] })
                  queryClient.invalidateQueries({ queryKey: ['ipam-grouped'] })
                  queryClient.invalidateQueries({ queryKey: ['ipam'] })
                  queryClient.invalidateQueries({ queryKey: ['networkLocations'] })
                  toast.success(`Subnet expanded: ${result.created} entries created` + (result.skipped > 0 ? `, ${result.skipped} duplicates skipped` : ''))
                  setDetailPanelEntry(null)
                } catch (error) {
                  toast.error(error.response?.data?.detail || 'Failed to expand subnet')
                }
              }}
              confirm={confirm}
            />
          </div>
        </div>
      )}

      {viewMode === 'legacy' && (
      <div className={`mt-4 flex flex-wrap items-center justify-between gap-4 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
        <div>
          <p>Showing {paginatedEntries.length} of {organizedEntries.length} entries{organizedEntries.length !== entries.length ? ` (${entries.length} total)` : ''}</p>
          <p className="mt-1 text-xs">Click a row to open the detail form. Press Escape or click outside to close.</p>
        </div>
        {totalPages > 1 && (
          <div className="flex items-center gap-2">
            <select
              value={pageSize}
              onChange={(e) => { setPageSize(Number(e.target.value)); setCurrentPage(1) }}
              className={`text-xs px-2 py-1 rounded border ${isDarkMode ? 'bg-gray-800 border-gray-700 text-gray-300' : 'bg-white border-gray-300 text-gray-700'}`}
            >
              {[25, 50, 100, 200].map(s => (
                <option key={s} value={s}>{s} / page</option>
              ))}
            </select>
            <button onClick={() => setCurrentPage(p => Math.max(1, p - 1))} disabled={currentPage === 1}
              className={`px-2 py-1 rounded text-xs ${currentPage === 1 ? 'opacity-40 cursor-not-allowed' : 'hover:bg-gray-200 dark:hover:bg-gray-700'}`}>Prev</button>
            <span className="text-xs">{currentPage} / {totalPages}</span>
            <button onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))} disabled={currentPage === totalPages}
              className={`px-2 py-1 rounded text-xs ${currentPage === totalPages ? 'opacity-40 cursor-not-allowed' : 'hover:bg-gray-200 dark:hover:bg-gray-700'}`}>Next</button>
          </div>
        )}
      </div>
      )}

      {/* Subnet Calculator Modal */}
      <SubnetCalculator
        isOpen={showSubnetCalculator}
        onClose={() => setShowSubnetCalculator(false)}
        existingEntries={entries}
      />

      {/* Bulk Edit Modal */}
      {showBulkEditModal && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50" role="dialog" aria-modal="true" aria-label="Bulk edit entries">
          <div className={`rounded-lg p-6 max-w-2xl w-full mx-4 max-h-[90vh] overflow-y-auto ${
            isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'
          }`}>
            <div className="flex items-center justify-between mb-4">
              <h3 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Bulk Edit {selectedEntries.size} Entries
              </h3>
              <button
                onClick={() => setShowBulkEditModal(false)}
                className={`p-2 rounded-lg ${
                  isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-600'
                }`}
                aria-label="Close bulk edit modal"
              >
                <FiX className="w-5 h-5" />
              </button>
            </div>

            <p className={`text-sm mb-4 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              Set values for the fields below. Only fields with values will be updated.
            </p>

            {/* Bulk Edit Form */}
            <div className="grid grid-cols-2 gap-4 mb-6">
              {Object.entries(EDITABLE_COLUMNS).map(([field, config]) => (
                <div key={field}>
                  <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    {config.label}
                  </label>
                  {config.type === 'select' ? (
                    <select
                      value={bulkEditValues[field] ?? ''}
                      onChange={(e) => setBulkEditValues(prev => ({ ...prev, [field]: e.target.value || undefined }))}
                      className={`w-full px-3 py-2 rounded-lg border text-sm ${
                        isDarkMode 
                          ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                          : 'bg-white border-gray-300 text-gray-900'
                      } focus:outline-none focus:ring-2 focus:ring-teal-500`}
                    >
                      <option value="">-- No change --</option>
                      {config.options.map(opt => (
                        <option key={opt} value={opt}>{opt}</option>
                      ))}
                    </select>
                  ) : config.type === 'boolean' ? (
                    <select
                      value={bulkEditValues[field] ?? ''}
                      onChange={(e) => setBulkEditValues(prev => ({ ...prev, [field]: e.target.value === '' ? undefined : e.target.value === 'true' }))}
                      className={`w-full px-3 py-2 rounded-lg border text-sm ${
                        isDarkMode 
                          ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                          : 'bg-white border-gray-300 text-gray-900'
                      } focus:outline-none focus:ring-2 focus:ring-teal-500`}
                    >
                      <option value="">-- No change --</option>
                      <option value="true">Yes</option>
                      <option value="false">No</option>
                    </select>
                  ) : (
                    <input
                      type={config.type}
                      value={bulkEditValues[field] ?? ''}
                      onChange={(e) => setBulkEditValues(prev => ({ ...prev, [field]: e.target.value || undefined }))}
                      placeholder={`Enter ${config.label.toLowerCase()}`}
                      className={`w-full px-3 py-2 rounded-lg border text-sm ${
                        isDarkMode 
                          ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-500' 
                          : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                      } focus:outline-none focus:ring-2 focus:ring-teal-500`}
                    />
                  )}
                </div>
              ))}
            </div>

            {/* D2: Fill-empty-only toggle */}
            <div className={`mb-4 flex items-center gap-2 p-3 rounded-lg border ${isDarkMode ? 'border-[#3a3a3a] bg-[#0a0a0a]' : 'border-gray-200 bg-gray-50'}`}>
              <input
                type="checkbox"
                id="bulkFillEmptyOnly"
                checked={bulkFillEmptyOnly}
                onChange={(e) => setBulkFillEmptyOnly(e.target.checked)}
                className="w-4 h-4 accent-teal-500"
              />
              <label htmlFor="bulkFillEmptyOnly" className={`text-sm cursor-pointer select-none ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Only fill empty fields <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>(skip entries that already have a value)</span>
              </label>
            </div>

            {/* Preview of selected entries */}
            <div className={`mb-4 p-3 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
              <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                Selected entries preview:
              </p>
              <div className="max-h-32 overflow-y-auto">
                {selectedEntriesData.slice(0, 10).map(entry => (
                  <div key={entry.id} className={`text-xs py-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    {entry.network} - {entry.system_name || entry.network_location || 'N/A'}
                  </div>
                ))}
                {selectedEntries.size > 10 && (
                  <div className={`text-xs py-1 italic ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                    ...and {selectedEntries.size - 10} more
                  </div>
                )}
              </div>
            </div>

            {/* Action buttons */}
            <div className="flex justify-end gap-3">
              <button
                onClick={() => setShowBulkEditModal(false)}
                className={`px-4 py-2 rounded-lg ${
                  isDarkMode 
                    ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white' 
                    : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
                }`}
              >
                Cancel
              </button>
              <button
                onClick={handleBulkEditSubmit}
                disabled={bulkUpdateMutation.isPending}
                className={`px-4 py-2 rounded-lg flex items-center gap-2 ${
                  isDarkMode 
                    ? 'bg-teal-500 hover:bg-teal-600 text-white disabled:opacity-50' 
                    : 'bg-teal-500 hover:bg-teal-600 text-white disabled:opacity-50'
                }`}
              >
                {bulkUpdateMutation.isPending ? 'Updating...' : `Update ${selectedEntries.size} Entries`}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* C5: Quick Paste Modal */}
      {showPasteModal && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50" role="dialog" aria-modal="true">
          <div className={`rounded-lg p-6 max-w-lg w-full mx-4 max-h-[90vh] overflow-y-auto ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}`}>
            <div className="flex items-center justify-between mb-4">
              <h3 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Quick Paste IPs</h3>
              <button onClick={() => { setShowPasteModal(false); setPastePreview(null) }} className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}>
                <FiX />
              </button>
            </div>
            <p className={`text-sm mb-4 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              Paste one IP address or CIDR per line. Only Network/IP is required.
            </p>
            <div className="space-y-3 mb-4">
              <div>
                <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>IP / CIDR List *</label>
                <textarea
                  value={pasteText}
                  onChange={(e) => setPasteText(e.target.value)}
                  rows={8}
                  placeholder={"192.168.1.1\n10.0.0.0/24\n172.16.5.20"}
                  className={`w-full px-3 py-2 rounded-lg border text-sm font-mono ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-600' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Location *</label>
                  <input
                    type="text"
                    list="paste-locations-list"
                    value={pasteLocation}
                    onChange={(e) => setPasteLocation(e.target.value)}
                    placeholder="e.g. HQ-Datacenter"
                    className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-600' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                  />
                  <datalist id="paste-locations-list">
                    {networkLocations.map(l => <option key={l} value={l} />)}
                  </datalist>
                </div>
                <div>
                  <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Device Type</label>
                  <select
                    value={pasteDeviceType}
                    onChange={(e) => setPasteDeviceType(e.target.value)}
                    className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' : 'bg-white border-gray-300 text-gray-900'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                  >
                    <option value="">-- None --</option>
                    {DEVICE_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
                  </select>
                </div>
              </div>
              <div>
                <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>VLAN</label>
                <input
                  type="number"
                  value={pasteVlan}
                  onChange={(e) => setPasteVlan(e.target.value)}
                  min="1" max="4094"
                  placeholder="e.g. 100"
                  className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-600' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'} focus:outline-none focus:ring-2 focus:ring-teal-500`}
                />
              </div>
            </div>
            {pastePreview && (
              <div className={`mb-4 p-3 rounded-lg text-sm border ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-gray-300' : 'bg-gray-50 border-gray-200 text-gray-700'}`}>
                <p className="font-semibold mb-1">Preview:</p>
                <p>{pastePreview.valid} valid IPs found • {pastePreview.invalid} skipped</p>
                {pastePreview.invalid > 0 && (
                  <p className="text-amber-500 text-xs mt-1">Invalid lines will be skipped</p>
                )}
              </div>
            )}
            <div className="flex gap-3 justify-end">
              <button
                onClick={() => { setShowPasteModal(false); setPastePreview(null) }}
                className={`px-4 py-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white border border-[#3a3a3a]' : 'bg-gray-200 hover:bg-gray-300 text-gray-900'}`}
              >
                Cancel
              </button>
              <button
                onClick={handlePastePreview}
                className={`px-4 py-2 rounded-lg border ${isDarkMode ? 'border-teal-700 text-teal-400 hover:bg-teal-900/20' : 'border-teal-500 text-teal-700 hover:bg-teal-50'}`}
              >
                Preview
              </button>
              <button
                onClick={handlePasteApply}
                disabled={pasteApplying}
                className="px-4 py-2 rounded-lg bg-teal-500 hover:bg-teal-600 text-white disabled:opacity-50"
              >
                {pasteApplying ? 'Adding...' : 'Add Entries'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* C3: Import History Modal */}
      {showImportHistory && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50" role="dialog" aria-modal="true">
          <div className={`rounded-lg p-6 max-w-2xl w-full mx-4 max-h-[85vh] overflow-y-auto ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}`}>
            <div className="flex items-center justify-between mb-4">
              <h3 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Import History</h3>
              <button onClick={() => setShowImportHistory(false)} className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}>
                <FiX />
              </button>
            </div>
            {importHistory.length === 0 ? (
              <p className={`text-sm text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No import history found.</p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className={isDarkMode ? 'text-gray-400 border-b border-[#3a3a3a]' : 'text-gray-600 border-b border-gray-200'}>
                    <th className="text-left pb-2 pr-4">Date</th>
                    <th className="text-left pb-2 pr-4">Location</th>
                    <th className="text-right pb-2 pr-4">Inserted</th>
                    <th className="text-right pb-2 pr-4">Updated</th>
                    <th className="text-right pb-2">Skipped</th>
                  </tr>
                </thead>
                <tbody>
                  {importHistory.map((h, i) => (
                    <tr key={i} className={`${isDarkMode ? 'border-b border-[#2a2a2a] text-gray-300' : 'border-b border-gray-100 text-gray-700'} py-1`}>
                      <td className="py-2 pr-4">{h.imported_at ? new Date(h.imported_at).toLocaleString() : '-'}</td>
                      <td className="py-2 pr-4">{h.network_location || '-'}</td>
                      <td className="py-2 pr-4 text-right text-green-500">{h.inserted ?? '-'}</td>
                      <td className="py-2 pr-4 text-right text-blue-500">{h.updated ?? '-'}</td>
                      <td className="py-2 text-right text-amber-500">{h.skipped ?? '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
