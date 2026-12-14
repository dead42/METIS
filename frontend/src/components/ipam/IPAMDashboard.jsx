import React, { useEffect, useMemo, useState } from 'react'
import { FiServer, FiGlobe, FiShield, FiActivity, FiAlertTriangle } from 'react-icons/fi'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { useTheme } from '../../contexts/ThemeContext'
import { useConfirm } from '../../hooks/useConfirm'
import { clampIPAMPage, dashboardCardsFromSummary } from '../../utils/ipamDashboard'
import { createIPAMLocation, updateIPAMLocation, deleteIPAMLocation, expandIPAMSubnet } from '../../api/client'
import { getExplorerSummary, getExplorerLocations, getExplorerLocation } from '../../api/ipamExplorer'
import IPAMLocationList from './IPAMLocationList'
import IPAMLocationDetail from './IPAMLocationDetail'
import IPAMLocationModals from './IPAMLocationModals'

export default function IPAMDashboard({ onNavigate }) {
  const { isDarkMode } = useTheme()

  const { data: dashboardSummary, isError: summaryError } = useQuery({
    queryKey: ['ipam', 'dashboard-summary'],
    queryFn: ({ signal }) => getExplorerSummary(signal),
  })
  const cards = dashboardSummary?.summary ? dashboardCardsFromSummary(dashboardSummary.summary) : null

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

  return (
    <div className="space-y-3 h-full flex flex-col">
      {summaryError && (
        <p role="alert" className="text-sm text-amber-500">
          Dashboard summary could not be loaded.
        </p>
      )}
      {/* Summary Cards Row */}
      {cards && <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-5 gap-2">
        <StatCard icon={FiServer} label="Total Devices" value={cards.totalDevices} sub={`${cards.totalSubnets} subnets`} />
        <StatCard icon={FiGlobe} label="Networks" value={cards.totalSubnets} sub={`${cards.totalLocations} locations`} />
        <StatCard
          icon={FiShield}
          label="Coverage"
          value={`${cards.overallCoverage}%`}
          sub={cards.uncoveredDevices > 0 ? `${cards.uncoveredDevices} unmonitored` : 'All monitored'}
          color={cards.overallCoverage >= 80 ? 'text-green-400' : cards.overallCoverage >= 50 ? 'text-yellow-400' : 'text-red-400'}
        />
        <StatCard icon={FiActivity} label="Interfaces" value={cards.totalInterfaces} sub="Device interfaces" color="text-blue-400" />
        <StatCard
          icon={FiAlertTriangle}
          label="Critical Assets"
          value={cards.critical}
          sub={`${cards.high} high priority`}
          color="text-red-400"
        />
      </div>}

      {/* Location > Subnet Explorer */}
      <div className="flex-1 min-h-0">
        <LocationSubnetExplorer
          isDarkMode={isDarkMode}
          cardBase={cardBase}
          onNavigate={onNavigate}
        />
      </div>
    </div>
  )
}

function LocationSubnetExplorer({ isDarkMode, cardBase, onNavigate }) {
  const queryClient = useQueryClient()
  const confirm = useConfirm()

  const [selectedLocation, setSelectedLocation] = useState(null)
  const [locationSearch, setLocationSearch] = useState('')
  const [locationPage, setLocationPage] = useState(0)
  const [subnetPage, setSubnetPage] = useState(0)
  const pageSize = 50
  const { data: locationResult, isError: locationsError } = useQuery({
    queryKey: ['ipam', 'explorer', 'locations', locationSearch, locationPage],
    queryFn: ({ signal }) => getExplorerLocations({ search: locationSearch, limit: pageSize, offset: locationPage * pageSize }, signal),
  })
  const mergedLocations = locationResult?.locations || []
  const { data: locationDetail, isError: detailError } = useQuery({
    queryKey: ['ipam', 'explorer', 'location', selectedLocation, subnetPage],
    queryFn: ({ signal }) => getExplorerLocation({ name: selectedLocation, limit: pageSize, subnet_offset: subnetPage * pageSize, subnet_sort: 'children' }, signal),
    enabled: !!selectedLocation,
  })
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

  useEffect(() => {
    if (locationResult) setLocationPage(page => clampIPAMPage(page, locationResult.total, pageSize))
  }, [locationResult])
  useEffect(() => {
    if (locationDetail) setSubnetPage(page => clampIPAMPage(page, locationDetail.subnet_total, pageSize))
  }, [locationDetail])

  useEffect(() => {
    if (!locationResult) return
    if (selectedLocation && mergedLocations.some(location => location.name === selectedLocation)) return
    setSelectedLocation(mergedLocations[0]?.name || null)
  }, [locationResult, selectedLocation])

  const selectedData = useMemo(() => mergedLocations.find(l => l.name === selectedLocation) || null, [mergedLocations, selectedLocation])
  const selectedDbLoc = selectedData?.id ? selectedData : null

  const subnetDetails = (locationDetail?.subnets || []).map(subnet => ({
    subnet, childCount: subnet.child_count, coveredCount: subnet.covered_count,
    covPct: subnet.child_count ? Math.round(100 * subnet.covered_count / subnet.child_count) : 0,
  }))

  const overview = locationDetail?.overview
  const locStats = overview && {
    devCount: overview.devices, subCount: overview.subnets, critCount: overview.critical,
    covPct: overview.devices ? Math.round(100 * overview.covered / overview.devices) : 0,
    standaloneCount: overview.standalone, originCounts: overview.origins, originTotal: overview.entries,
    dominantOrigin: Object.entries(overview.origins).sort((a, b) => b[1] - a[1])[0]?.[0] || 'legacy',
  }

  // Mutations
  const createLocMutation = useMutation({
    mutationFn: createIPAMLocation,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['ipam-locations'] })
      queryClient.invalidateQueries({ queryKey: ['ipam', 'explorer'] })
      toast.success(`Location "${data.name}" created`)
      setLocationSearch(data.name)
      setLocationPage(0)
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
      queryClient.invalidateQueries({ queryKey: ['ipam', 'explorer'] })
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
        setLocationSearch(data.name)
        setLocationPage(0)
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
    const entryCount = selectedData?.entries || 0
    if (entryCount > 0) {
      toast.error(`Cannot delete "${selectedDbLoc.name}" - it still has ${entryCount} entr${entryCount === 1 ? 'y' : 'ies'}. Remove or reassign them first.`)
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

  return (
    <div className="flex flex-col h-full min-h-[680px]">
      <IPAMLocationModals
        isDarkMode={isDarkMode}
        selectedLocation={selectedLocation}
        selectedDbLocation={selectedDbLoc}
        addLocation={{
          isOpen: showAddLocation,
          isPending: createLocMutation.isPending,
          values: { name: newLocName, description: newLocDesc, siteType: newLocSiteType, contact: newLocContact },
          onChange: (field, value) => {
            if (field === 'name') setNewLocName(value)
            if (field === 'description') setNewLocDesc(value)
            if (field === 'siteType') setNewLocSiteType(value)
            if (field === 'contact') setNewLocContact(value)
          },
          onClose: () => setShowAddLocation(false),
          onSubmit: handleCreateLocation,
        }}
        editLocation={{
          isOpen: showEditLocation,
          isPending: editLocMutation.isPending,
          values: { name: editLocName, description: editLocDesc, siteType: editLocSiteType, contact: editLocContact },
          onChange: (field, value) => {
            if (field === 'name') setEditLocName(value)
            if (field === 'description') setEditLocDesc(value)
            if (field === 'siteType') setEditLocSiteType(value)
            if (field === 'contact') setEditLocContact(value)
          },
          onClose: () => setShowEditLocation(false),
          onSubmit: handleUpdateLocation,
        }}
        addSubnet={{
          isOpen: showAddSubnet,
          isPending: addSubnetMutation.isPending,
          values: { cidr: newSubnetCIDR, name: newSubnetName, vlan: newSubnetVlan },
          onChange: (field, value) => {
            if (field === 'cidr') setNewSubnetCIDR(value)
            if (field === 'name') setNewSubnetName(value)
            if (field === 'vlan') setNewSubnetVlan(value)
          },
          onClose: () => setShowAddSubnet(false),
          onSubmit: handleAddSubnet,
        }}
      />

      <div className={`flex gap-0 rounded-xl border overflow-hidden w-full flex-1 min-h-0 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`} style={{ minHeight: '680px' }}>
        <IPAMLocationList
          locations={mergedLocations}
          locationSearch={locationSearch}
          selectedLocation={selectedLocation}
          isDarkMode={isDarkMode}
          onLocationSearchChange={value => { setLocationSearch(value); setLocationPage(0) }}
          onLocationSelect={value => { setSelectedLocation(value); setSubnetPage(0) }}
          onAddLocation={() => setShowAddLocation(true)}
          page={locationPage}
          total={locationResult?.total || 0}
          pageSize={pageSize}
          onPageChange={setLocationPage}
          isError={locationsError}
        />

        <IPAMLocationDetail
          selectedLocation={selectedLocation}
          selectedData={selectedData}
          selectedDbLocation={selectedDbLoc}
          locationOverview={locStats}
          subnetDetails={subnetDetails}
          detailError={detailError}
          detailLoading={!locationDetail && !!selectedLocation && !detailError}
          subnetPage={subnetPage}
          subnetTotal={locationDetail?.subnet_total || 0}
          pageSize={pageSize}
          onSubnetPageChange={setSubnetPage}
          isDarkMode={isDarkMode}
          isDeleting={deleteLocMutation.isPending}
          onAddSubnet={() => setShowAddSubnet(true)}
          onEditLocation={openEditLocation}
          onDeleteLocation={handleDeleteLocation}
          onNavigate={onNavigate}
        />
      </div>
    </div>
  )
}
