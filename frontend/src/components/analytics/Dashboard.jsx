import { useState, useMemo } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import FirstVisitHint from '../common/FirstVisitHint'
import { 
  FiAlertCircle, FiCheckCircle, FiClock, FiFileText, FiTrendingUp, 
  FiShield, FiServer, FiPlus, FiUsers, FiActivity, FiAlertTriangle,
  FiArrowRight, FiBarChart2, FiUserCheck, FiZap, FiRefreshCw, FiCpu,
  FiCrosshair, FiInbox, FiTarget
} from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { useAIFeature } from '../../contexts/AIFeatureContext'
import ExecutiveSummary from '../ExecutiveSummary'
import GlobalAIChat from './GlobalAIChat'
import { 
  getDashboardSummary,
  getAnalyticsSummary, 
  getSecurityRulesAnalytics,
  getIPAMEntries,
  getIPAMStats,
  getPendingRegistrations,
  getInvestigations,
  getMitreTechniqueMap,
  getIntelRequestStats,
  listIntelRequests,
  getHuntOperations,
  getMitreCoverageReport
} from '../../api/client'
import { format } from 'date-fns'
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, AreaChart, Area, XAxis, YAxis, CartesianGrid } from 'recharts'
import { SEVERITY_HEX, STATUS_HEX } from '../common/statusColors'

const SEVERITY_COLORS = SEVERITY_HEX
const STATUS_COLORS = STATUS_HEX

const SEVERITY_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3 }
const OPEN_RFI_STATUSES = ['submitted', 'assigned', 'in_progress']
const DASHBOARD_QUERY_KEYS = [
  ['dashboard-summary'], ['investigations'], ['analytics', 30], ['intel-request-stats'],
  ['intel-requests-dashboard'], ['hunt-operations-dashboard'], ['mitre-coverage-dashboard'], ['ipam-stats'],
]

const severityBadgeClass = (severity) => (
  severity === 'Critical' ? 'badge-severity-critical' :
  severity === 'High' ? 'badge-severity-high' :
  severity === 'Medium' ? 'badge-severity-medium' :
  'badge-severity-low'
)

const daysSince = (value) => {
  const time = value ? new Date(value).getTime() : NaN
  return Number.isNaN(time) ? null : Math.max(0, Math.floor((Date.now() - time) / 86400000))
}

function StatusCard({ icon: Icon, label, value, detail, tone = 'text-teal-500', valueClass, detailClass, onClick }) {
  const { isDarkMode } = useTheme()
  return (
    <button
      type="button"
      onClick={onClick}
      className="card p-3 text-left transition-all hover:-translate-y-0.5 hover:border-teal-500/40"
    >
      <div className="flex items-center gap-2 mb-1">
        <Icon className={tone} size={15} />
        <span className={`text-[11px] font-medium uppercase tracking-wide truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{label}</span>
      </div>
      <p className={`text-2xl font-bold ${valueClass || (isDarkMode ? 'text-white' : 'text-gray-900')}`}>{value}</p>
      <p className={`text-[11px] mt-0.5 truncate ${detailClass || (isDarkMode ? 'text-gray-500' : 'text-gray-500')}`}>{detail}</p>
    </button>
  )
}

function QuickActionButton({ icon: Icon, label, onClick, color = 'teal', disabled = false }) {
  const colorClasses = {
    teal: 'bg-teal-500 hover:bg-teal-600 text-white',
    blue: 'bg-blue-500 hover:bg-blue-600 text-white',
    green: 'bg-green-500 hover:bg-green-600 text-white',
    purple: 'bg-purple-500 hover:bg-purple-600 text-white',
    cyan: 'bg-cyan-500 hover:bg-cyan-600 text-white',
    amber: 'bg-amber-500 hover:bg-amber-600 text-white',
    gray: 'bg-gray-400 text-gray-200'
  }
  
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className={`flex items-center gap-2 px-4 py-3 rounded-lg font-medium transition-all duration-200 ${colorClasses[color] || colorClasses.teal} ${
        disabled ? 'opacity-50 cursor-not-allowed' : 'hover:scale-105 hover:shadow-lg'
      }`}
      title={disabled ? 'AI features are disabled by administrator' : undefined}
    >
      <Icon size={18} />
      <span>{label}</span>
    </button>
  )
}

function MiniPieChart({ data, colors }) {
  const { isDarkMode } = useTheme()
  
  if (!data || data.length === 0) return null
  
  return (
    <ResponsiveContainer width="100%" height={120}>
      <PieChart>
        <Pie
          data={data}
          cx="50%"
          cy="50%"
          innerRadius={30}
          outerRadius={50}
          paddingAngle={2}
          dataKey="value"
        >
          {data.map((entry, index) => (
            <Cell key={`cell-${index}`} fill={colors[entry.name] || '#6b7280'} />
          ))}
        </Pie>
        <Tooltip 
          contentStyle={{ 
            backgroundColor: isDarkMode ? '#1a1a1a' : '#fff',
            border: `1px solid ${isDarkMode ? '#2a2a2a' : '#e5e7eb'}`,
            borderRadius: '8px',
            color: isDarkMode ? '#fff' : '#000'
          }}
        />
      </PieChart>
    </ResponsiveContainer>
  )
}

function Dashboard() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const { aiEnabled } = useAIFeature()
  const isAdmin = user?.is_admin
  const [showExecSummary, setShowExecSummary] = useState(false)
  const [showGlobalChat, setShowGlobalChat] = useState(false)
  
  // Primary dashboard data (pre-aggregated)
  const { data: dashData, isLoading: dashLoading, isError: dashError, refetch: dashRefetch, dataUpdatedAt, isFetching: dashFetching } = useQuery({
    queryKey: ['dashboard-summary'],
    queryFn: getDashboardSummary,
    staleTime: 2 * 60 * 1000,
  })
  
  // Recent investigations (for the table)
  const { data: investigations = [], isLoading: invLoading, isError: invError } = useQuery({
    queryKey: ['investigations'],
    queryFn: getInvestigations,
  })
  
  // Analytics (for avg close time, comments, attachments)
  const { data: analytics, isLoading: analyticsLoading, isError: analyticsError } = useQuery({
    queryKey: ['analytics', 30],
    queryFn: () => getAnalyticsSummary(30),
  })
  
  // Detection Engineering query
  const { data: rulesAnalytics, isLoading: rulesLoading } = useQuery({
    queryKey: ['rules-analytics'],
    queryFn: getSecurityRulesAnalytics,
  })

  // MITRE technique map for name resolution
  const { data: techniqueMap = {} } = useQuery({
    queryKey: ['mitre-technique-map'],
    queryFn: () => getMitreTechniqueMap(),
    staleTime: 10 * 60 * 1000,
  })
  
  // IPAM query
  const { data: ipamData, isLoading: ipamLoading } = useQuery({
    queryKey: ['ipam-dashboard'],
    queryFn: () => getIPAMEntries({ limit: 1000 }),
  })
  
  // IPAM aggregated stats (security-tool coverage %)
  const { data: ipamStats } = useQuery({
    queryKey: ['ipam-stats'],
    queryFn: getIPAMStats,
    staleTime: 5 * 60 * 1000,
  })

  // Intel Requests stats (RFI workflow)
  const { data: intelStats } = useQuery({
    queryKey: ['intel-request-stats'],
    queryFn: getIntelRequestStats,
    staleTime: 2 * 60 * 1000,
  })

  // Intel Requests (tracking panel, per-analyst RFI load, turnaround)
  const { data: intelRequests = [] } = useQuery({
    queryKey: ['intel-requests-dashboard'],
    queryFn: () => listIntelRequests(),
    staleTime: 2 * 60 * 1000,
  })

  // Hunt Operations (active-hunt count)
  const { data: huntData } = useQuery({
    queryKey: ['hunt-operations-dashboard'],
    queryFn: () => getHuntOperations({ limit: 200 }),
    staleTime: 2 * 60 * 1000,
  })

  // MITRE ATT&CK coverage report
  const { data: mitreCoverage } = useQuery({
    queryKey: ['mitre-coverage-dashboard'],
    queryFn: () => getMitreCoverageReport(),
    staleTime: 10 * 60 * 1000,
  })
  
  // Pending registrations (admin only)
  const { data: pendingRegistrations = [] } = useQuery({
    queryKey: ['pending-registrations'],
    queryFn: getPendingRegistrations,
    enabled: isAdmin,
  })
  
  // Computed values with useMemo (P1 fix)
  const ipamEntries = useMemo(() => 
    Array.isArray(ipamData) ? ipamData : (ipamData?.entries || []),
  [ipamData])

  const totalRules = rulesAnalytics?.total_rules || 0
  const activeRules = useMemo(() => 
    rulesAnalytics?.by_status?.find(s => s.status === 'active')?.count || 0,
  [rulesAnalytics])
  
  const recentInvestigations = useMemo(() => 
    [...investigations].sort((a, b) => new Date(b.created_at) - new Date(a.created_at)).slice(0, 5),
  [investigations])
  
  // Severity distribution data
  const severityData = useMemo(() => 
    Object.entries(
      investigations.reduce((acc, inv) => {
        acc[inv.severity] = (acc[inv.severity] || 0) + 1
        return acc
      }, {})
    ).map(([name, value]) => ({ name, value })),
  [investigations])
  
  // Status distribution data
  const statusData = useMemo(() => 
    Object.entries(
      investigations.reduce((acc, inv) => {
        acc[inv.status] = (acc[inv.status] || 0) + 1
        return acc
      }, {})
    ).map(([name, value]) => ({ name, value })),
  [investigations])
  
  // Device type distribution
  const deviceTypes = useMemo(() => 
    ipamEntries.reduce((acc, entry) => {
      const type = entry.device_type || 'Unknown'
      acc[type] = (acc[type] || 0) + 1
      return acc
    }, {}),
  [ipamEntries])
  
  const activeInvestigations = useMemo(() =>
    investigations.filter(inv => (inv.status || '').trim() !== 'Closed'),
  [investigations])

  // Stale cases, most severe first, with the owner resolved from the case list
  const staleRows = useMemo(() => {
    const analystById = new Map(investigations.map(inv => [inv.id, inv.analyst]))
    return (dashData?.stale_investigations || [])
      .map(row => ({ ...row, analyst: analystById.get(row.id) || null }))
      .sort((a, b) =>
        (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) || b.days_stale - a.days_stale)
  }, [dashData, investigations])

  const rfiList = useMemo(() => (Array.isArray(intelRequests) ? intelRequests : []), [intelRequests])
  const openRfis = useMemo(() =>
    rfiList
      .filter(r => OPEN_RFI_STATUSES.includes(r.status))
      .map(r => ({ ...r, ageDays: daysSince(r.created_at), overdue: !!r.due_date && new Date(r.due_date) < new Date() }))
      .sort((a, b) => (b.ageDays ?? 0) - (a.ageDays ?? 0)),
  [rfiList])

  // Median days from submission to completion for requests completed in the last 30 days
  const rfiTurnaroundDays = useMemo(() => {
    const cutoff = Date.now() - 30 * 86400000
    const spans = rfiList
      .filter(r => r.status === 'completed' && r.completed_at && r.created_at && new Date(r.completed_at).getTime() >= cutoff)
      .map(r => (new Date(r.completed_at) - new Date(r.created_at)) / 86400000)
      .filter(days => days >= 0)
      .sort((a, b) => a - b)
    if (spans.length === 0) return null
    const mid = Math.floor(spans.length / 2)
    return spans.length % 2 ? spans[mid] : (spans[mid - 1] + spans[mid]) / 2
  }, [rfiList])

  // Per-analyst load: open cases, stale cases, and assigned open intel requests
  const supportRows = useMemo(() => {
    const rows = new Map()
    const row = (name) => {
      if (!rows.has(name)) rows.set(name, { name, cases: 0, stale: 0, rfis: 0 })
      return rows.get(name)
    }
    activeInvestigations.forEach(inv => { if (inv.analyst) row(inv.analyst).cases += 1 })
    staleRows.forEach(s => { if (s.analyst) row(s.analyst).stale += 1 })
    openRfis.forEach(r => { if (r.assigned_to) row(r.assigned_to).rfis += 1 })
    return [...rows.values()].sort((a, b) => (b.cases + b.rfis) - (a.cases + a.rfis) || b.stale - a.stale)
  }, [activeInvestigations, staleRows, openRfis])

  const maxSupportLoad = Math.max(...supportRows.map(r => r.cases + r.rfis), 1)

  const unassigned = useMemo(() => ({
    cases: activeInvestigations.filter(inv => !inv.analyst).length,
    rfis: openRfis.filter(r => !r.assigned_to).length,
    pending: activeInvestigations.filter(inv => inv.assignment_status === 'pending').length,
  }), [activeInvestigations, openRfis])

  // New cases in the last 7 days against the 7 days before
  const weekTrend = useMemo(() => {
    const trend = dashData?.trend_data || []
    const sum = (rows) => rows.reduce((total, day) => total + (day.count || 0), 0)
    return { current: sum(trend.slice(-7)), previous: sum(trend.slice(-14, -7)) }
  }, [dashData])

  const refreshDashboard = () => {
    DASHBOARD_QUERY_KEYS.forEach(queryKey => queryClient.invalidateQueries({ queryKey }))
  }


  // Operational status derived from hunt/intel/mitre/ipam queries
  const huntStats = useMemo(() => {
    const items = huntData?.items || []
    const active = items.filter(h => h.status === 'active' || h.status === 'in_progress').length
    const review = items.filter(h => h.status === 'under_review').length
    return { total: huntData?.total ?? items.length, active, review }
  }, [huntData])

  const coveragePct = mitreCoverage?.summary?.coverage_pct ?? null
  const coverageGaps = mitreCoverage?.summary?.total_gaps ?? null

  // Highest security-tool coverage % from IPAM stats (EDR/agent visibility)
  const edrCoverage = useMemo(() => {
    if (!ipamStats) return null
    return {
      elastic: Number(ipamStats.elastic_pct) || 0,
      hx: Number(ipamStats.hx_pct) || 0,
      sysmon: Number(ipamStats.sysmon_pct) || 0,
    }
  }, [ipamStats])
  const noEndpointAgents = edrCoverage != null && edrCoverage.elastic === 0 && edrCoverage.hx === 0 && edrCoverage.sysmon === 0
  
  // R1: Error state
  const hasError = dashError || invError || analyticsError
  if (hasError) {
    return (
      <div className={`min-h-screen flex items-center justify-center ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
        <div className="text-center max-w-md">
          <FiAlertTriangle size={48} className="mx-auto mb-4 text-red-500" />
          <h3 className={`text-xl font-bold mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Dashboard Load Error
          </h3>
          <p className={`mb-4 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Some data could not be loaded. Please try again.
          </p>
          <button onClick={() => dashRefetch()} className="btn-primary flex items-center gap-2 mx-auto">
            <FiRefreshCw size={16} />Retry
          </button>
        </div>
      </div>
    )
  }

  // P4: Gate loading on all active queries
  if (dashLoading || invLoading || analyticsLoading) {
    return (
      <div className={`min-h-screen flex items-center justify-center ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
        <div className="text-center">
          <div className="spinner mx-auto"></div>
          <p className={`mt-4 ${isDarkMode ? 'text-gray-200' : 'text-gray-600'}`}>Loading dashboard...</p>
        </div>
      </div>
    )
  }
  
  return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
      <div className="w-full space-y-6 px-6 py-6">
        {/* Header */}
        <div className="animate-fadeIn flex items-center justify-between">
          <FirstVisitHint id="dashboard" message="Your real-time overview of investigation metrics, severity trends, and analyst workload. Cards are clickable for quick navigation." position="bottom">
          <div>
            <h2 className="section-header">Dashboard Overview</h2>
            <div className={`flex items-center gap-3 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              <span>What is happening, what needs focus, and who needs support</span>
              <button
                type="button"
                onClick={refreshDashboard}
                className="flex items-center gap-1 text-teal-500 hover:text-teal-400"
                title="Refresh dashboard data"
              >
                <FiRefreshCw size={13} className={dashFetching ? 'animate-spin' : ''} />
                {dataUpdatedAt ? `Updated ${format(new Date(dataUpdatedAt), 'HH:mm')}` : 'Refresh'}
              </button>
            </div>
          </div>
          </FirstVisitHint>
          
          {/* Admin Alerts */}
          {isAdmin && pendingRegistrations.length > 0 && (
            <button
              onClick={() => navigate('/admin/settings')}
              className="flex items-center gap-2 px-4 py-2 bg-red-500/10 border border-red-500/30 rounded-lg text-red-500 hover:bg-red-500/20 transition-colors"
            >
              <FiAlertTriangle size={18} />
              <span className="font-medium">{pendingRegistrations.length} Pending Approval{pendingRegistrations.length > 1 ? 's' : ''}</span>
            </button>
          )}
        </div>
        
        {/* Quick Actions */}
        <div className={`card p-4 ${isDarkMode ? 'bg-[#111]' : 'bg-white'}`}>
          <div className="flex items-center justify-between mb-3">
            <h3 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Quick Actions
            </h3>
          </div>
          <div className="flex flex-wrap gap-3">
            <QuickActionButton icon={FiPlus} label="New Investigation" onClick={() => navigate('/create')} color="teal" />
            <QuickActionButton icon={FiServer} label="Add IPAM Entry" onClick={() => navigate('/ipam')} color="cyan" />
            <QuickActionButton icon={FiShield} label="Detection Engineering" onClick={() => navigate('/rules')} color="purple" />
            <QuickActionButton icon={FiBarChart2} label="Analytics" onClick={() => navigate('/analytics')} color="blue" />
            <QuickActionButton icon={FiFileText} label="Export Reports" onClick={() => navigate('/export')} color="green" />
            <QuickActionButton
              icon={FiZap}
              label={aiEnabled ? 'Executive Summary' : 'AI Off'}
              onClick={() => aiEnabled && setShowExecSummary(true)}
              color={aiEnabled ? 'amber' : 'gray'}
              disabled={!aiEnabled}
            />
            <QuickActionButton
              icon={FiCpu}
              label={aiEnabled ? 'AI Chat' : 'AI Off'}
              onClick={() => aiEnabled && setShowGlobalChat(true)}
              color={aiEnabled ? 'teal' : 'gray'}
              disabled={!aiEnabled}
            />
          </div>
        </div>

        {/* Executive Summary Flyout */}
        <ExecutiveSummary isOpen={showExecSummary} onClose={() => setShowExecSummary(false)} />

        {/* B1: Global AI Chat Flyout */}
        <GlobalAIChat isOpen={showGlobalChat} onClose={() => setShowGlobalChat(false)} />
        
        {/* What is happening: one compact, clickable status strip */}
        <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3">
          <StatusCard
            icon={FiAlertCircle} tone="text-yellow-500" label="Open"
            value={dashData?.open ?? investigations.filter(i => i.status === 'Open').length}
            detail={unassigned.cases > 0 ? `${unassigned.cases} unassigned` : 'All assigned'}
            onClick={() => navigate('/investigations?status=Open')}
          />
          <StatusCard
            icon={FiClock} tone="text-teal-500" label="In Progress"
            value={dashData?.in_progress ?? investigations.filter(i => i.status === 'In Progress').length}
            detail={staleRows.length > 0 ? `${staleRows.length} stale` : 'None stale'}
            onClick={() => navigate('/investigations?status=In Progress')}
          />
          <StatusCard
            icon={FiCheckCircle} tone="text-green-500" label="Resolved"
            value={dashData?.closed ?? investigations.filter(i => i.status === 'Closed').length}
            detail={(dashData?.closed ?? 0) === 0 ? 'None closed yet' : 'Closed cases'}
            onClick={() => navigate('/investigations?status=Closed')}
          />
          <StatusCard
            icon={FiFileText} tone="text-teal-500" label="Total Cases"
            value={dashData?.total ?? investigations.length}
            detail={`${weekTrend.current} new this week · ${weekTrend.previous} last`}
            onClick={() => navigate('/investigations')}
          />
          <StatusCard
            icon={FiCrosshair} tone="text-teal-500" label="Active Hunts"
            value={huntStats.active}
            detail={`${huntStats.review > 0 ? `${huntStats.review} under review · ` : ''}${huntStats.total} total`}
            onClick={() => navigate('/hunt-ops')}
          />
          <StatusCard
            icon={FiInbox} tone="text-amber-500" label="Open Intel RFIs"
            value={(Number(intelStats?.submitted) || 0) + (Number(intelStats?.assigned) || 0) + (Number(intelStats?.in_progress) || 0)}
            detail={`${(Number(intelStats?.overdue) || 0) > 0 ? `${intelStats.overdue} overdue` : `${Number(intelStats?.total) || 0} total`}${(Number(intelStats?.critical_open) || 0) > 0 ? ` · ${intelStats.critical_open} critical` : ''}`}
            detailClass={(Number(intelStats?.overdue) || 0) > 0 ? 'text-red-500' : undefined}
            onClick={() => navigate('/intel-requests')}
          />
          <StatusCard
            icon={FiTarget} tone="text-red-500" label="ATT&CK Coverage"
            value={coveragePct == null ? '—' : `${coveragePct}%`}
            valueClass={coveragePct == null ? (isDarkMode ? 'text-gray-600' : 'text-gray-400') : coveragePct >= 50 ? 'text-green-500' : 'text-yellow-500'}
            detail={coverageGaps != null ? `${coverageGaps} technique gaps` : 'No coverage data'}
            onClick={() => navigate('/mitre')}
          />
          <StatusCard
            icon={FiShield} tone="text-cyan-500" label="Endpoint Visibility"
            value={edrCoverage == null ? '—' : `${Math.round(edrCoverage.elastic)}%`}
            valueClass={edrCoverage == null || noEndpointAgents
              ? (isDarkMode ? 'text-gray-500' : 'text-gray-400')
              : (edrCoverage.elastic >= 80 ? 'text-green-500' : edrCoverage.elastic >= 50 ? 'text-yellow-500' : 'text-red-500')}
            detail={edrCoverage == null ? 'No IPAM data' : noEndpointAgents ? 'No agents recorded in IPAM' : `HX ${Math.round(edrCoverage.hx)}% · Sysmon ${Math.round(edrCoverage.sysmon)}%`}
            onClick={() => navigate('/ipam')}
          />
        </div>

        {/* What needs focus: stale cases and intel requests */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="card border-l-4 border-yellow-500">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <FiClock className="text-yellow-500" size={20} />
                <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  Stale Investigations ({staleRows.length})
                </h4>
              </div>
              <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>No update in 7+ days</span>
            </div>
            {staleRows.length === 0 ? (
              <p className={`text-sm py-6 text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                Nothing needs attention. Every open case was updated in the last 7 days.
              </p>
            ) : (
              <div className="space-y-2 max-h-72 overflow-y-auto">
                {staleRows.slice(0, 8).map(s => (
                  <div
                    key={s.id}
                    className={`flex items-center justify-between gap-3 p-3 rounded-lg cursor-pointer ${isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a]' : 'bg-gray-50 hover:bg-gray-100'}`}
                    onClick={() => navigate(`/investigations/${s.id}`)}
                  >
                    <div className="flex-1 min-w-0">
                      <p className={`text-sm font-medium truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                        <span className={`font-mono mr-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>#{s.id}</span>{s.title}
                      </p>
                      <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                        {s.status} · {s.analyst || 'Unassigned'} · {s.days_stale} days without update
                      </p>
                    </div>
                    <span className={`badge ${severityBadgeClass(s.severity)}`}>{s.severity}</span>
                  </div>
                ))}
                {staleRows.length > 8 && (
                  <p className={`text-xs text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                    +{staleRows.length - 8} more
                  </p>
                )}
              </div>
            )}
          </div>

          <div className="card border-l-4 border-amber-500">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <FiInbox className="text-amber-500" size={20} />
                <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  Intel Requests ({openRfis.length} open)
                </h4>
              </div>
              <button onClick={() => navigate('/intel-requests')} className="text-amber-500 hover:text-amber-400 transition-colors" title="Open Intel Requests">
                <FiArrowRight size={18} />
              </button>
            </div>
            <div className="grid grid-cols-4 gap-2 mb-4">
              {[
                { label: 'New', value: intelStats?.submitted },
                { label: 'Assigned', value: intelStats?.assigned },
                { label: 'In progress', value: intelStats?.in_progress },
                { label: 'Completed', value: intelStats?.completed },
              ].map(item => (
                <div key={item.label} className={`p-2 rounded-lg text-center ${isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'}`}>
                  <p className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{Number(item.value) || 0}</p>
                  <p className={`text-[10px] ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{item.label}</p>
                </div>
              ))}
            </div>
            {openRfis.length === 0 ? (
              <p className={`text-sm py-4 text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                No open intel requests.
              </p>
            ) : (
              <div className="space-y-2 max-h-52 overflow-y-auto">
                {openRfis.slice(0, 5).map(r => (
                  <div
                    key={r.id}
                    className={`flex items-center justify-between gap-3 p-3 rounded-lg cursor-pointer ${isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a]' : 'bg-gray-50 hover:bg-gray-100'}`}
                    onClick={() => navigate(`/intel-requests/${r.id}`)}
                  >
                    <div className="flex-1 min-w-0">
                      <p className={`text-sm font-medium truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{r.title}</p>
                      <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                        From {r.requested_by} · {r.assigned_to ? `with ${r.assigned_to}` : 'unassigned'}
                        {r.ageDays != null ? ` · open ${r.ageDays}d` : ''}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {r.overdue && <span className="text-xs font-semibold text-red-500">Overdue</span>}
                      <span className={`text-xs px-2 py-0.5 rounded capitalize ${
                        r.priority === 'critical' ? 'bg-red-500/15 text-red-500' :
                        r.priority === 'high' ? 'bg-orange-500/15 text-orange-500' :
                        isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'
                      }`}>{r.priority}</span>
                    </div>
                  </div>
                ))}
                {openRfis.length > 5 && (
                  <p className={`text-xs text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                    Oldest 5 of {openRfis.length} open requests
                  </p>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Who needs support: load per analyst and work with no owner */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="card lg:col-span-2">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <FiUsers className="text-teal-500" size={20} />
                <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Workload by Analyst</h4>
              </div>
              <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Open cases, stale cases, assigned intel requests</span>
            </div>
            {supportRows.length === 0 ? (
              <p className={`text-sm py-6 text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No assigned work.</p>
            ) : (
              <div className="max-h-72 overflow-y-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className={`text-xs uppercase tracking-wide ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                      <th className="text-left font-medium pb-2">Analyst</th>
                      <th className="text-left font-medium pb-2 w-2/5">Load</th>
                      <th className="text-right font-medium pb-2">Open cases</th>
                      <th className="text-right font-medium pb-2">Stale</th>
                      <th className="text-right font-medium pb-2">Intel RFIs</th>
                    </tr>
                  </thead>
                  <tbody>
                    {supportRows.map(row => (
                      <tr key={row.name} className={`border-t ${isDarkMode ? 'border-[#1f1f1f]' : 'border-gray-100'}`}>
                        <td className={`py-2 pr-3 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{row.name}</td>
                        <td className="py-2 pr-3">
                          <div className={`h-2 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}>
                            <div className="h-2 rounded-full bg-teal-500" style={{ width: `${((row.cases + row.rfis) / maxSupportLoad) * 100}%` }} />
                          </div>
                        </td>
                        <td className={`py-2 text-right font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{row.cases}</td>
                        <td className={`py-2 text-right font-semibold ${row.stale > 0 ? 'text-yellow-500' : isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{row.stale}</td>
                        <td className={`py-2 text-right font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{row.rfis}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="card">
            <div className="flex items-center gap-2 mb-4">
              <FiUserCheck className="text-teal-500" size={20} />
              <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Work Without an Owner</h4>
            </div>
            <div className="space-y-2">
              {[
                { label: 'Unassigned open cases', value: unassigned.cases, to: '/investigations' },
                { label: 'Assignments awaiting acceptance', value: unassigned.pending, to: '/investigations' },
                { label: 'Unassigned intel requests', value: unassigned.rfis, to: '/intel-requests' },
              ].map(item => (
                <button
                  key={item.label}
                  type="button"
                  onClick={() => navigate(item.to)}
                  className={`w-full flex items-center justify-between p-3 rounded-lg text-left ${isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a]' : 'bg-gray-50 hover:bg-gray-100'}`}
                >
                  <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{item.label}</span>
                  <span className={`text-lg font-bold ${item.value > 0 ? 'text-yellow-500' : isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{item.value}</span>
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* 30-Day Trend Sparkline (R3) */}
        {dashData?.trend_data && (
          <div className="card">
            <div className="flex items-center justify-between mb-4">
              <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Investigation Trend (30 Days)
              </h4>
              <FiTrendingUp className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} size={18} />
            </div>
            <ResponsiveContainer width="100%" height={120}>
              <AreaChart data={dashData.trend_data}>
                <defs>
                  <linearGradient id="trendGradient" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#14B8A6" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#14B8A6" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis dataKey="date" hide />
                <YAxis hide />
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: isDarkMode ? '#1a1a1a' : '#fff',
                    border: `1px solid ${isDarkMode ? '#2a2a2a' : '#e5e7eb'}`,
                    borderRadius: '8px',
                    color: isDarkMode ? '#fff' : '#000'
                  }}
                  labelFormatter={(label) => {
                    try {
                      return new Date(label).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
                    } catch { return label }
                  }}
                />
                <Area type="monotone" dataKey="count" stroke="#14B8A6" fill="url(#trendGradient)" strokeWidth={2} name="Created" />
              </AreaChart>
            </ResponsiveContainer>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mt-4">
              {[
                { label: 'New cases, last 7 days', value: weekTrend.current, note: `${weekTrend.previous} the week before` },
                { label: 'Average time to close', value: analytics?.avg_time_to_close ? `${Math.round(analytics.avg_time_to_close)}d` : 'N/A', note: 'Last 30 days' },
                { label: 'Median intel turnaround', value: rfiTurnaroundDays == null ? 'N/A' : `${rfiTurnaroundDays.toFixed(1)}d`, note: 'Completed in last 30 days' },
              ].map(item => (
                <div key={item.label} className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'}`}>
                  <p className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{item.value}</p>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{item.label}</p>
                  <p className={`text-[10px] ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{item.note}</p>
                </div>
              ))}
            </div>
          </div>
        )}
        
        {/* Secondary Metrics Row: Rules, IPAM, Analytics */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {/* Detection Engineering Summary */}
          <div className="card">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <div className="w-10 h-10 rounded-lg bg-purple-500/20 flex items-center justify-center">
                  <FiShield className="text-purple-500" size={20} />
                </div>
                <div>
                  <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Detection Engineering</h4>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Detection coverage</p>
                </div>
              </div>
              <button onClick={() => navigate('/rules')} className="text-purple-500 hover:text-purple-400 transition-colors">
                <FiArrowRight size={18} />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'}`}>
                <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{totalRules}</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Total Rules</p>
              </div>
              <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'}`}>
                <p className="text-2xl font-bold text-green-500">{activeRules}</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Active</p>
              </div>
            </div>
            {rulesAnalytics?.top_mitre_techniques?.slice(0, 5).length > 0 && (
              <div className="mt-4">
                <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Top MITRE Techniques</p>
                <div className="space-y-1">
                  {rulesAnalytics.top_mitre_techniques.slice(0, 5).map((t, i) => (
                    <div key={i} onClick={() => navigate('/mitre')}
                      className={`flex items-center gap-2 px-2 py-1 rounded cursor-pointer transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-100'}`}>
                      <span className={`text-xs font-mono ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>{t.technique}</span>
                      <span className={`text-xs truncate flex-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{techniqueMap[t.technique]?.name || ''}</span>
                      <span className={`text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{t.count}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
          
          {/* IPAM Summary */}
          <div className="card">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <div className="w-10 h-10 rounded-lg bg-cyan-500/20 flex items-center justify-center">
                  <FiServer className="text-cyan-500" size={20} />
                </div>
                <div>
                  <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>IPAM</h4>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Network inventory</p>
                </div>
              </div>
              <button onClick={() => navigate('/ipam')} className="text-cyan-500 hover:text-cyan-400 transition-colors">
                <FiArrowRight size={18} />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'}`}>
                <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{ipamEntries.length}</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Total Entries</p>
              </div>
              <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'}`}>
                <p className="text-2xl font-bold text-cyan-500">{Object.keys(deviceTypes).length}</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Device Types</p>
              </div>
            </div>
            {edrCoverage && (
              <div className="mt-4">
                <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Security-Tool Coverage</p>
                <div className="space-y-2">
                  {[
                    { label: 'Elastic', value: edrCoverage.elastic },
                    { label: 'HX', value: edrCoverage.hx },
                    { label: 'Sysmon', value: edrCoverage.sysmon },
                  ].map((tool) => (
                    <div key={tool.label} className="flex items-center gap-2">
                      <span className={`text-xs w-14 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{tool.label}</span>
                      <div className={`flex-1 h-1.5 rounded-full overflow-hidden ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-200'}`}>
                        <div
                          className={`h-full rounded-full ${tool.value >= 80 ? 'bg-green-500' : tool.value >= 50 ? 'bg-yellow-500' : 'bg-red-500'}`}
                          style={{ width: `${Math.min(100, Math.max(0, tool.value))}%` }}
                        />
                      </div>
                      <span className={`text-xs font-medium w-9 text-right ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{Math.round(tool.value)}%</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {!edrCoverage && Object.entries(deviceTypes).slice(0, 3).length > 0 && (
              <div className="mt-4">
                <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Top Device Types</p>
                <div className="flex flex-wrap gap-1">
                  {Object.entries(deviceTypes).slice(0, 3).map(([type, count], i) => (
                    <span key={i} className={`text-xs px-2 py-1 rounded ${isDarkMode ? 'bg-cyan-900/30 text-cyan-400' : 'bg-cyan-100 text-cyan-700'}`}>
                      {type}: {count}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
          
          {/* Key Analytics */}
          <div className="card">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <div className="w-10 h-10 rounded-lg bg-blue-500/20 flex items-center justify-center">
                  <FiActivity className="text-blue-500" size={20} />
                </div>
                <div>
                  <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Analytics</h4>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Last 30 days</p>
                </div>
              </div>
              <button onClick={() => navigate('/analytics')} className="text-blue-500 hover:text-blue-400 transition-colors">
                <FiArrowRight size={18} />
              </button>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div className={`p-3 rounded-lg text-center ${isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'}`}>
                <p className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  {analytics?.avg_time_to_close ? `${Math.round(analytics.avg_time_to_close)}d` : 'N/A'}
                </p>
                <p className={`text-[10px] ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Avg Close</p>
              </div>
              <div className={`p-3 rounded-lg text-center ${isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'}`}>
                <p className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  {analytics?.total_attachments ?? 0}
                </p>
                <p className={`text-[10px] ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Files</p>
              </div>
              <div className={`p-3 rounded-lg text-center ${isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'}`}>
                <p className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  {analytics?.total_comments ?? 0}
                </p>
                <p className={`text-[10px] ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>Comments</p>
              </div>
            </div>
          </div>
        </div>
        
        {/* Charts Row */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Severity Distribution */}
          <div className="card">
            <h4 className={`font-semibold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Severity Distribution
            </h4>
            {severityData.length > 0 ? (
              <>
                <MiniPieChart data={severityData} colors={SEVERITY_COLORS} />
                <div className="flex flex-wrap justify-center gap-2 mt-2">
                  {severityData.map((item, idx) => (
                    <div key={idx} className="flex items-center gap-1">
                      <div className="w-3 h-3 rounded-full" style={{ backgroundColor: SEVERITY_COLORS[item.name] || '#6b7280' }} />
                      <span className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                        {item.name}: {item.value}
                      </span>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <p className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No data</p>
            )}
          </div>
          
          {/* Status Distribution */}
          <div className="card">
            <h4 className={`font-semibold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Status Distribution
            </h4>
            {statusData.length > 0 ? (
              <>
                <MiniPieChart data={statusData} colors={STATUS_COLORS} />
                <div className="flex flex-wrap justify-center gap-2 mt-2">
                  {statusData.map((item, idx) => (
                    <div key={idx} className="flex items-center gap-1">
                      <div className="w-3 h-3 rounded-full" style={{ backgroundColor: STATUS_COLORS[item.name] || '#6b7280' }} />
                      <span className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                        {item.name}: {item.value}
                      </span>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <p className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No data</p>
            )}
          </div>
          
        </div>

        {/* Recent Investigations */}
        <div className="card animate-fadeIn" style={{ animationDelay: '0.2s' }}>
          <div className="flex items-center justify-between mb-6">
            <h3 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Recent Investigations
            </h3>
            <button 
              onClick={() => navigate('/investigations')}
              className="text-teal-500 hover:text-teal-400 font-semibold transition-all duration-200 hover:gap-2 flex items-center gap-1"
            >
              View All 
              <span className="transform group-hover:translate-x-1 transition-transform">→</span>
            </button>
          </div>
          
          {recentInvestigations.length === 0 ? (
            <div className="text-center py-12 animate-fadeIn">
              <div className="w-16 h-16 bg-gray-200 dark:bg-gray-800 rounded-full flex items-center justify-center mx-auto mb-4">
                <FiFileText size={32} className={isDarkMode ? 'text-gray-600' : 'text-gray-400'} />
              </div>
              <p className={`mb-4 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>No investigations yet</p>
              <button onClick={() => navigate('/create')} className="btn-primary">Create First Investigation</button>
            </div>
          ) : (
            <div className="space-y-3 stagger-animation">
              {recentInvestigations.map((inv) => (
                <div
                  key={inv.id}
                  className={`table-row p-5 rounded-xl cursor-pointer border transition-all duration-300 hover:-translate-y-1 ${
                    isDarkMode 
                      ? 'border-[#2a2a2a] hover:border-teal-500/50 hover:shadow-glow-teal' 
                      : 'border-gray-200 hover:border-teal-500/50 hover:shadow-lg'
                  }`}
                  onClick={() => navigate(`/investigations/${inv.id}`)}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex-1">
                      <div className="flex items-center gap-2 mb-1">
                        <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                          {inv.title}
                        </h4>
                        {inv.analyst && (
                          <span className={`text-xs px-2 py-0.5 rounded-full flex items-center gap-1 ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                            <FiUserCheck size={10} />
                            {inv.analyst}
                          </span>
                        )}
                      </div>
                      <p className={`text-sm mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-600'}`}>
                        {inv.description?.substring(0, 100)}{inv.description?.length > 100 ? '...' : ''}
                      </p>
                      <div className="flex items-center gap-2">
                        {inv.tags && inv.tags.length > 0 && (
                          <div className="flex flex-wrap gap-1">
                            {inv.tags.slice(0, 3).map((tag, idx) => (
                              <span key={idx} className="inline-flex items-center px-2 py-0.5 bg-teal-500/20 text-teal-600 dark:text-teal-400 rounded-full text-xs">
                                #{tag}
                              </span>
                            ))}
                            {inv.tags.length > 3 && (
                              <span className="text-xs text-gray-500 dark:text-gray-400">+{inv.tags.length - 3}</span>
                            )}
                          </div>
                        )}
                        {inv.incident_type && (
                          <span className={`text-xs px-2 py-0.5 rounded ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                            {inv.incident_type}
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-4 ml-4">
                      <span className={`badge ${
                        inv.status === 'Open' ? 'badge-status-open' :
                        inv.status === 'In Progress' ? 'badge-status-progress' :
                        'badge-status-closed'
                      }`}>
                        {inv.status}
                      </span>
                      {/* B8 FIX: added Informational severity badge */}
                      <span className={`badge ${
                        inv.severity === 'Critical' ? 'badge-severity-critical' :
                        inv.severity === 'High' ? 'badge-severity-high' :
                        inv.severity === 'Medium' ? 'badge-severity-medium' :
                        inv.severity === 'Low' ? 'badge-severity-low' :
                        'badge-severity-low'
                      }`}>
                        {inv.severity}
                      </span>
                      {/* B3 FIX: guard against null created_at */}
                      <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-500'}`}>
                        {inv.created_at ? format(new Date(inv.created_at), 'MMM d, yyyy') : 'N/A'}
                      </span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

export default Dashboard
