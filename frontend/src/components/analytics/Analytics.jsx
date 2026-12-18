import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { useTheme } from '../../contexts/ThemeContext'
import { getInvestigations, getAnalyticsSummary, getIPAMEntries, getSecurityRulesAnalytics, getCorrelationAnalytics, getIntelRequestStats } from '../../api/client'
import { isIPInSubnet } from '../../utils/ipam'
import { useState, useMemo } from 'react'
import { FiCalendar, FiDownload, FiServer, FiActivity, FiPieChart, FiShield, FiTarget, FiZap } from 'react-icons/fi'
import { useMissionId } from '../missions/missionScope'

import OverviewTab from './OverviewTab'
import InvestigationsTab from './InvestigationsTab'
import MissionAnalyticsSummary from './MissionAnalyticsSummary'
import DetectionTab from './DetectionTab'
import IPAMTab from './IPAMTab'
import CorrelationsTab from './CorrelationsTab'
import KillChainTab from './KillChainTab'

const TABS = [
  { id: 'overview', label: 'Overview', icon: FiPieChart },
  { id: 'investigations', label: 'Investigations', icon: FiActivity },
  { id: 'killchain', label: 'Kill Chain', icon: FiZap },
  { id: 'rules', label: 'Detection Engineering', icon: FiShield },
  { id: 'ipam', label: 'IPAM', icon: FiServer },
  { id: 'correlations', label: 'Correlations', icon: FiTarget }
]

function Analytics() {
  const missionId = useMissionId()
  return <AnalyticsView key={missionId || 'global'} missionId={missionId} />
}

function AnalyticsView({ missionId }) {
  const { isDarkMode } = useTheme()
  const navigate = useNavigate()
  const [dateRange, setDateRange] = useState(30)
  const [activeTab, setActiveTab] = useState('overview')
  const [showGlobalPanels, setShowGlobalPanels] = useState(false)
  const globalPanelsVisible = !missionId || showGlobalPanels

  // --- Queries (lazy-load per tab) ---
  const { data: investigations = [], isLoading: investigationsLoading } = useQuery({
    queryKey: ['investigations'],
    queryFn: getInvestigations,
    staleTime: 5 * 60 * 1000,
    enabled: globalPanelsVisible,
  })

  const { data: analytics, isLoading: analyticsLoading } = useQuery({
    queryKey: ['analytics', dateRange],
    queryFn: () => getAnalyticsSummary(dateRange),
    staleTime: 5 * 60 * 1000,
    enabled: globalPanelsVisible,
  })

  const { data: ipamEntries = [], isLoading: ipamLoading } = useQuery({
    queryKey: ['ipam'],
    queryFn: getIPAMEntries,
    staleTime: 5 * 60 * 1000,
    enabled: globalPanelsVisible && (activeTab === 'overview' || activeTab === 'ipam'),
  })

  const { data: rulesAnalytics, isLoading: rulesLoading } = useQuery({
    queryKey: ['rules-analytics'],
    queryFn: getSecurityRulesAnalytics,
    staleTime: 5 * 60 * 1000,
    enabled: globalPanelsVisible && (activeTab === 'overview' || activeTab === 'rules'),
  })

  const { data: correlationData, isLoading: correlationsLoading } = useQuery({
    queryKey: ['correlation-analytics'],
    queryFn: getCorrelationAnalytics,
    staleTime: 5 * 60 * 1000,
    enabled: globalPanelsVisible && activeTab === 'correlations',
  })

  const { data: intelStats } = useQuery({
    queryKey: ['intelRequestStats'],
    queryFn: getIntelRequestStats,
    staleTime: 5 * 60 * 1000,
    enabled: globalPanelsVisible && activeTab === 'overview',
  })

  // --- Memoised data transforms ---
  const rulesData = useMemo(() => {
    if (!rulesAnalytics) return null

    const typeData = (rulesAnalytics.by_type || []).map(item => ({
      name: item.rule_type || 'Unknown', value: item.count
    }))
    const severityData = (rulesAnalytics.by_severity || []).map(item => ({
      name: item.severity ? item.severity.charAt(0).toUpperCase() + item.severity.slice(1) : 'Unknown',
      value: item.count,
      color: ({ critical: '#ff4757', high: '#14B8A6', medium: '#ffd93d', low: '#4a9eff' })[item.severity] || '#6b7280'
    }))
    const statusData = (rulesAnalytics.by_status || []).map(item => ({
      name: item.status ? item.status.charAt(0).toUpperCase() + item.status.slice(1) : 'Unknown',
      value: item.count,
      color: ({ active: '#10b981', testing: '#ffd93d', disabled: '#6b7280', deprecated: '#ff4757' })[item.status] || '#6b7280'
    }))
    const sourceData = (rulesAnalytics.by_source || []).map(item => ({
      name: item.source || 'Unknown', value: item.count
    }))
    const mitreData = (rulesAnalytics.top_mitre_techniques || []).map(item => ({
      name: item.technique || 'Unknown', count: item.count
    }))
    const monthlyData = (rulesAnalytics.monthly_created || []).map(item => {
      const date = new Date(item.month)
      return { month: date.toLocaleDateString('en-US', { month: 'short', year: '2-digit' }), count: item.count }
    })
    const authorData = (rulesAnalytics.by_author || []).map(item => ({
      name: item.author || 'Unknown', count: item.count
    }))

    const activeCount = statusData.find(s => s.name.toLowerCase() === 'active')?.value || 0
    const testingCount = statusData.find(s => s.name.toLowerCase() === 'testing')?.value || 0
    const disabledCount = statusData.find(s => s.name.toLowerCase() === 'disabled')?.value || 0

    return {
      totalRules: rulesAnalytics.total_rules || 0,
      typeData, severityData, statusData, sourceData, mitreData, monthlyData, authorData,
      mostLinked: rulesAnalytics.most_linked_to_investigations || [],
      recentActivity: rulesAnalytics.recent_activity || [],
      activeCount, testingCount, disabledCount
    }
  }, [rulesAnalytics])

  const ipamAnalytics = useMemo(() => {
    if (!ipamEntries.length) return null

    const subnets = ipamEntries.filter(e => e.network?.includes('/'))
    const individualIPs = ipamEntries.filter(e => e.network && !e.network.includes('/'))

    const deviceTypes = {}
    ipamEntries.forEach(entry => { const t = entry.device_type || 'Unknown'; deviceTypes[t] = (deviceTypes[t] || 0) + 1 })
    const deviceTypeData = Object.entries(deviceTypes).map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value)

    const osTypes = {}
    ipamEntries.forEach(entry => { const os = entry.os || 'Unknown'; osTypes[os] = (osTypes[os] || 0) + 1 })
    const osData = Object.entries(osTypes).map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value)

    const vlans = {}
    ipamEntries.forEach(entry => { if (entry.vlan) { const v = `VLAN ${entry.vlan}`; vlans[v] = (vlans[v] || 0) + 1 } })
    const vlanData = Object.entries(vlans).map(([name, value]) => ({ name, value }))
      .sort((a, b) => parseInt(a.name.split(' ')[1]) - parseInt(b.name.split(' ')[1])).slice(0, 15)

    const entriesWithComments = ipamEntries.filter(e => e.comments && e.comments.length > 0).length
    const commentRate = (entriesWithComments / ipamEntries.length * 100).toFixed(1)
    const entriesWithDescription = ipamEntries.filter(e => e.description && e.description.trim()).length
    const documentationRate = (entriesWithDescription / ipamEntries.length * 100).toFixed(1)

    const subnetUtilization = subnets.map(subnet => {
      const [, mask] = subnet.network.split('/')
      const maskBits = parseInt(mask)
      const totalHosts = Math.pow(2, 32 - maskBits) - 2
      const ipsInSubnet = individualIPs.filter(ipEntry => {
        try { return isIPInSubnet(ipEntry.network, subnet.network) } catch { return false }
      }).length
      const utilization = totalHosts > 0 ? (ipsInSubnet / totalHosts * 100).toFixed(1) : 0
      return {
        subnet: subnet.network, name: subnet.system_name || subnet.network,
        allocated: ipsInSubnet, total: totalHosts, utilization: parseFloat(utilization)
      }
    }).sort((a, b) => b.utilization - a.utilization).slice(0, 10)

    // Criticality distribution
    const criticalities = {}
    ipamEntries.forEach(entry => { const c = entry.criticality || 'medium'; criticalities[c] = (criticalities[c] || 0) + 1 })
    const criticalityData = Object.entries(criticalities).map(([name, value]) => ({ name: name.charAt(0).toUpperCase() + name.slice(1), value }))

    // Security zone distribution
    const zones = {}
    ipamEntries.forEach(entry => { const z = entry.security_zone || 'internal'; zones[z] = (zones[z] || 0) + 1 })
    const securityZoneData = Object.entries(zones).map(([name, value]) => ({ name: name.charAt(0).toUpperCase() + name.slice(1), value }))

    // Monitoring coverage rates
    const sysmonCount = ipamEntries.filter(e => e.has_sysmon).length
    const vulnScanCount = ipamEntries.filter(e => e.has_vuln_scan).length
    const ktcCount = ipamEntries.filter(e => e.has_ktc).length
    const elasticCount = ipamEntries.filter(e => e.has_elastic).length
    const hxCount = ipamEntries.filter(e => e.has_hx).length
    const monitoringCoverage = {
      elastic: ipamEntries.length > 0 ? (elasticCount / ipamEntries.length * 100).toFixed(1) : 0,
      hx: ipamEntries.length > 0 ? (hxCount / ipamEntries.length * 100).toFixed(1) : 0,
      sysmon: ipamEntries.length > 0 ? (sysmonCount / ipamEntries.length * 100).toFixed(1) : 0,
      vulnScan: ipamEntries.length > 0 ? (vulnScanCount / ipamEntries.length * 100).toFixed(1) : 0,
      ktc: ipamEntries.length > 0 ? (ktcCount / ipamEntries.length * 100).toFixed(1) : 0,
      elasticCount, hxCount, sysmonCount, vulnScanCount, ktcCount
    }

    return {
      totalEntries: ipamEntries.length, subnetsCount: subnets.length, individualIPsCount: individualIPs.length,
      deviceTypeData, osData, vlanData, commentRate, documentationRate, subnetUtilization,
      entriesWithComments, entriesWithDescription, criticalityData, securityZoneData, monitoringCoverage
    }
  }, [ipamEntries])

  const statisticsData = useMemo(() => {
    const empty = { statusData: [], priorityData: [], timelineData: [], incidentTypeData: [],
      avgResolutionTime: 0, trend: 0, totalCount: 0, closedCount: 0, openCount: 0, inProgressCount: 0 }
    if (!investigations.length) return empty

    const cutoffDate = new Date()
    cutoffDate.setDate(cutoffDate.getDate() - dateRange)
    const filtered = investigations.filter(inv => new Date(inv.created_at) >= cutoffDate)

    const statusData = [
      { name: 'Open', value: filtered.filter(i => i.status === 'Open').length, color: '#4a9eff' },
      { name: 'In Progress', value: filtered.filter(i => i.status === 'In Progress').length, color: '#ffd93d' },
      { name: 'Closed', value: filtered.filter(i => i.status === 'Closed').length, color: '#00d4aa' },
    ].filter(d => d.value > 0)

    const priorityData = [
      { name: 'Low', value: filtered.filter(i => i.severity === 'Low').length, color: '#9ca3af' },
      { name: 'Medium', value: filtered.filter(i => i.severity === 'Medium').length, color: '#ffd93d' },
      { name: 'High', value: filtered.filter(i => i.severity === 'High').length, color: '#14B8A6' },
      { name: 'Critical', value: filtered.filter(i => i.severity === 'Critical').length, color: '#ff4757' },
    ].filter(d => d.value > 0)

    const closed = filtered.filter(i => i.status === 'Closed')
    let avgResolutionTime = 0
    if (closed.length > 0) {
      const totalTime = closed.reduce((sum, inv) => {
        if (inv.updated_at && inv.created_at) {
          return sum + (new Date(inv.updated_at) - new Date(inv.created_at)) / (1000 * 60 * 60 * 24)
        }
        return sum
      }, 0)
      avgResolutionTime = totalTime / closed.length
    }

    const prevCutoff = new Date()
    prevCutoff.setDate(prevCutoff.getDate() - (dateRange * 2))
    const prevPeriod = investigations.filter(inv => {
      const c = new Date(inv.created_at); return c >= prevCutoff && c < cutoffDate
    })
    const trend = prevPeriod.length > 0 ? ((filtered.length - prevPeriod.length) / prevPeriod.length) * 100 : 0

    const days = dateRange <= 7 ? dateRange : dateRange <= 30 ? 30 : 90
    const timelineData = Array.from({ length: days }, (_, i) => {
      const date = new Date(); date.setDate(date.getDate() - (days - 1 - i))
      const dateStr = date.toISOString().split('T')[0]
      return {
        date: new Date(dateStr).toLocaleDateString('en-US', { month: 'short', day: 'numeric' }),
        count: filtered.filter(inv => inv.created_at.startsWith(dateStr)).length,
        closed: closed.filter(inv => inv.updated_at?.startsWith(dateStr)).length
      }
    })

    const incidentTypes = {}
    filtered.forEach(inv => { const t = inv.incident_type || 'Unknown'; incidentTypes[t] = (incidentTypes[t] || 0) + 1 })
    const incidentTypeData = Object.entries(incidentTypes).map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count)

    return {
      statusData, priorityData, timelineData, incidentTypeData, avgResolutionTime, trend,
      totalCount: filtered.length, closedCount: closed.length,
      openCount: filtered.filter(i => i.status === 'Open').length,
      inProgressCount: filtered.filter(i => i.status === 'In Progress').length
    }
  }, [investigations, dateRange])

  const assignmentData = useMemo(() => {
    const m = analytics?.assignment_metrics
    if (!m) return null
    const statusDistribution = [
      { name: 'Accepted', value: m.accepted || 0, color: '#10b981' },
      { name: 'Pending', value: m.pending || 0, color: '#f59e0b' },
      { name: 'Declined', value: m.declined || 0, color: '#ef4444' },
      { name: 'Unassigned', value: m.unassigned || 0, color: '#6b7280' },
    ].filter(d => d.value > 0)
    return { ...m, statusDistribution, totalTracked: (m.accepted || 0) + (m.pending || 0) + (m.declined || 0) + (m.unassigned || 0) }
  }, [analytics])

  const analystData = useMemo(() => {
    if (!analytics?.by_analyst) return []
    return Object.entries(analytics.by_analyst).map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count).slice(0, 10)
  }, [analytics])

  // B4 FIX: escape embedded quotes in CSV cells
  // B5 FIX: export only date-filtered investigations, not all
  const exportToCSV = () => {
    const cutoffDate = new Date()
    cutoffDate.setDate(cutoffDate.getDate() - dateRange)
    const filtered = investigations.filter(inv => new Date(inv.created_at) >= cutoffDate)
    if (!filtered.length) return

    const headers = ['Title', 'Status', 'Severity', 'Incident Type', 'Analyst', 'Created At', 'Updated At']
    const rows = filtered.map(inv => [
      inv.title, inv.status, inv.severity, inv.incident_type, inv.analyst, inv.created_at, inv.updated_at || 'N/A'
    ])

    const escapeCell = (cell) => {
      const str = String(cell ?? '')
      return `"${str.replace(/"/g, '""')}"`
    }

    const csvContent = [
      headers.join(','),
      ...rows.map(row => row.map(escapeCell).join(','))
    ].join('\n')

    const blob = new Blob([csvContent], { type: 'text/csv' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `analytics-${new Date().toISOString().split('T')[0]}.csv`
    link.click()
    URL.revokeObjectURL(url)
  }

  if (globalPanelsVisible && (investigationsLoading || analyticsLoading)) {
    return (
      <div className={`min-h-screen flex items-center justify-center ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
        <div className="text-center">
          <div className="spinner mx-auto"></div>
          <p className={`mt-4 ${isDarkMode ? 'text-gray-200' : 'text-gray-600'}`}>Loading analytics...</p>
        </div>
      </div>
    )
  }

  return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
      <div className="w-full space-y-6 px-6 py-6">
        {/* Header */}
        <div className="flex justify-between items-center">
          <h2 className="section-header">Analytics &amp; Insights</h2>
          <div className="flex gap-3 items-center">
            {missionId && (
              <button
                type="button"
                className="btn-secondary"
                aria-expanded={showGlobalPanels}
                onClick={() => setShowGlobalPanels((visible) => !visible)}
              >
                {showGlobalPanels ? 'Hide Global Panels' : 'Show Global Panels'}
              </button>
            )}
            {globalPanelsVisible && activeTab === 'investigations' && (
              <div className="flex items-center gap-2">
                {missionId && <span className="text-xs text-gray-500">Global range</span>}
                <FiCalendar className={isDarkMode ? 'text-gray-400' : 'text-gray-600'} />
                <select value={dateRange} onChange={(e) => setDateRange(parseInt(e.target.value))} className="select-field">
                  <option value={7}>Last 7 days</option>
                  <option value={30}>Last 30 days</option>
                  <option value={90}>Last 90 days</option>
                  <option value={365}>Last year</option>
                </select>
              </div>
            )}
            {globalPanelsVisible && activeTab === 'overview' && (
              <div className="flex items-center gap-2">
                {missionId && <span className="text-xs text-gray-500">Global range</span>}
                <FiCalendar className={isDarkMode ? 'text-gray-400' : 'text-gray-600'} />
                <select value={dateRange} onChange={(e) => setDateRange(parseInt(e.target.value))} className="select-field">
                  <option value={7}>Last 7 days</option>
                  <option value={30}>Last 30 days</option>
                  <option value={90}>Last 90 days</option>
                  <option value={365}>Last year</option>
                </select>
              </div>
            )}
            {globalPanelsVisible && (
              <button onClick={exportToCSV} className="btn-secondary flex items-center gap-2">
                <FiDownload size={16} />{missionId ? 'Export Global CSV' : 'Export CSV'}
              </button>
            )}
          </div>
        </div>

        {missionId && <MissionAnalyticsSummary missionId={missionId} />}

        {globalPanelsVisible && (
          <div id="global-analytics-panels" className="space-y-6">
            {missionId && (
              <div className={`rounded-lg border px-4 py-3 ${isDarkMode ? 'border-amber-500/30 bg-amber-500/5 text-amber-200' : 'border-amber-300 bg-amber-50 text-amber-900'}`}>
                <h3 className="text-sm font-semibold">Global Analytics panels</h3>
                <p className="mt-1 text-xs">
                  These existing panels include all accessible data; they are not filtered to this hunt workspace.
                </p>
              </div>
            )}

            {/* Tabs */}
            <div className={`border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <div className="flex gap-1">
                {TABS.map(tab => {
                  const Icon = tab.icon
                  return (
                    <button key={tab.id} onClick={() => setActiveTab(tab.id)}
                      className={`flex items-center gap-2 px-6 py-3 font-medium transition-colors relative ${
                        activeTab === tab.id
                          ? isDarkMode ? 'text-teal-500' : 'text-teal-600'
                          : isDarkMode ? 'text-gray-400 hover:text-gray-300' : 'text-gray-600 hover:text-gray-900'
                      }`}>
                      <Icon size={18} />{tab.label}
                      {activeTab === tab.id && <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-teal-500" />}
                    </button>
                  )
                })}
              </div>
            </div>

            {/* Tab Content */}
            {activeTab === 'overview' && (
              <OverviewTab statisticsData={statisticsData} assignmentData={assignmentData} ipamAnalytics={ipamAnalytics} rulesData={rulesData} intelStats={intelStats} onNavigate={navigate} dateRange={dateRange} />
            )}
            {activeTab === 'investigations' && (
              <InvestigationsTab statisticsData={statisticsData} assignmentData={assignmentData} analystData={analystData} dateRange={dateRange} onNavigate={navigate} />
            )}
            {activeTab === 'killchain' && <KillChainTab />}
            {activeTab === 'rules' && <DetectionTab rulesData={rulesData} />}
            {activeTab === 'ipam' && <IPAMTab ipamAnalytics={ipamAnalytics} />}
            {activeTab === 'correlations' && (
              <CorrelationsTab correlationData={correlationData} correlationsLoading={correlationsLoading} />
            )}
          </div>
        )}
      </div>
    </div>
  )
}

export default Analytics
