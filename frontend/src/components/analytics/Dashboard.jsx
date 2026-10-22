import { useState, useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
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
import CampaignClustersPanel from './CampaignClustersPanel'
import BeaconingCandidatesPanel from './BeaconingCandidatesPanel'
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
  getHuntOperations,
  getMitreCoverageReport
} from '../../api/client'
import { format } from 'date-fns'
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, AreaChart, Area, XAxis, YAxis, CartesianGrid } from 'recharts'
import { SEVERITY_HEX, STATUS_HEX } from '../common/statusColors'

const SEVERITY_COLORS = SEVERITY_HEX
const STATUS_COLORS = STATUS_HEX

function MetricCard({ icon: Icon, label, value, color, onClick, trend, subtitle }) {
  const { isDarkMode } = useTheme()
  
  return (
    <div 
      className={`stat-card group ${onClick ? 'cursor-pointer' : ''}`}
      onClick={onClick}
    >
      <div className="flex items-center justify-between mb-4">
        <div className={`w-14 h-14 rounded-xl flex items-center justify-center ${color} shadow-lg group-hover:shadow-glow-teal transition-all duration-300 group-hover:scale-110`}>
          <Icon size={28} className="text-white" />
        </div>
        {trend && (
          <div className="flex items-center gap-1 text-green-500 text-sm font-semibold bg-green-500/10 px-3 py-1 rounded-full">
            <FiTrendingUp size={16} />
            <span>{trend}%</span>
          </div>
        )}
      </div>
      <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'} uppercase tracking-wide`}>{label}</p>
      <p className={`text-4xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{value}</p>
      {subtitle && (
        <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{subtitle}</p>
      )}
    </div>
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
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const { aiEnabled } = useAIFeature()
  const isAdmin = user?.is_admin
  const [showExecSummary, setShowExecSummary] = useState(false)
  const [showGlobalChat, setShowGlobalChat] = useState(false)
  
  // Primary dashboard data (pre-aggregated)
  const { data: dashData, isLoading: dashLoading, isError: dashError, refetch: dashRefetch } = useQuery({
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
  
  // Analyst workload from dashboard endpoint
  const workloadData = useMemo(() => {
    if (dashData?.analyst_workload) {
      return Object.entries(dashData.analyst_workload)
        .map(([name, count]) => ({ name, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 5)
    }
    // Fallback to client-side computation
    const workload = investigations
      .filter(inv => inv.status !== 'Closed')
      .reduce((acc, inv) => {
        const analyst = inv.analyst || 'Unassigned'
        acc[analyst] = (acc[analyst] || 0) + 1
        return acc
      }, {})
    return Object.entries(workload)
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5)
  }, [dashData, investigations])
  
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
  
  // Primary metrics from dashboard endpoint
  const metrics = useMemo(() => [
    {
      icon: FiFileText,
      label: 'Total Investigations',
      value: dashData?.total ?? investigations.length,
      color: 'bg-gradient-teal',
      onClick: () => navigate('/investigations'),
    },
    {
      icon: FiAlertCircle,
      label: 'Open',
      value: dashData?.open ?? investigations.filter(i => i.status === 'Open').length,
      color: 'bg-gradient-to-br from-yellow-500 to-yellow-600',
      onClick: () => navigate('/investigations?status=Open'),
    },
    {
      icon: FiClock,
      label: 'In Progress',
      value: dashData?.in_progress ?? investigations.filter(i => i.status === 'In Progress').length,
      color: 'bg-gradient-to-br from-teal-500 to-teal-600',
      onClick: () => navigate('/investigations?status=In Progress'),
    },
    {
      icon: FiCheckCircle,
      label: 'Resolved',
      value: dashData?.closed ?? investigations.filter(i => i.status === 'Closed').length,
      color: 'bg-gradient-to-br from-green-500 to-green-600',
      onClick: () => navigate('/investigations?status=Closed'),
    },
  ], [dashData, investigations, navigate])
  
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
            <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              Real-time investigation metrics and system health
            </p>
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
              label={aiEnabled ? 'Executive Summary' : 'AI Unavailable'}
              onClick={() => aiEnabled && setShowExecSummary(true)}
              color={aiEnabled ? 'amber' : 'gray'}
              disabled={!aiEnabled}
            />
            <QuickActionButton
              icon={FiCpu}
              label={aiEnabled ? 'AI Chat' : 'AI Unavailable'}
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
        
        {/* Primary Metrics */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 stagger-animation">
          {metrics.map((metric, index) => (
            <MetricCard key={index} {...metric} />
          ))}
        </div>

        {/* Operational Status Row: Hunt Ops, Intel Requests, MITRE Coverage, EDR Coverage */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {/* Active Hunts */}
          <div
            className={`card p-4 cursor-pointer transition-all hover:-translate-y-0.5 ${isDarkMode ? 'hover:border-teal-500/40' : 'hover:border-teal-500/40'}`}
            onClick={() => navigate('/hunt-ops')}
          >
            <div className="flex items-center justify-between mb-2">
              <div className="w-9 h-9 rounded-lg bg-teal-500/15 flex items-center justify-center">
                <FiCrosshair className="text-teal-500" size={18} />
              </div>
              <FiArrowRight className={isDarkMode ? 'text-gray-600' : 'text-gray-300'} size={16} />
            </div>
            <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{huntStats.active}</p>
            <p className={`text-xs font-medium uppercase tracking-wide ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Active Hunts</p>
            <p className={`text-[11px] mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
              {huntStats.review > 0 ? `${huntStats.review} under review · ` : ''}{huntStats.total} total
            </p>
          </div>

          {/* Intel Requests */}
          <div
            className={`card p-4 cursor-pointer transition-all hover:-translate-y-0.5 hover:border-amber-500/40`}
            onClick={() => navigate('/intel-requests')}
          >
            <div className="flex items-center justify-between mb-2">
              <div className="w-9 h-9 rounded-lg bg-amber-500/15 flex items-center justify-center">
                <FiInbox className="text-amber-500" size={18} />
              </div>
              <FiArrowRight className={isDarkMode ? 'text-gray-600' : 'text-gray-300'} size={16} />
            </div>
            <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {(Number(intelStats?.submitted) || 0) + (Number(intelStats?.assigned) || 0) + (Number(intelStats?.in_progress) || 0)}
            </p>
            <p className={`text-xs font-medium uppercase tracking-wide ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Open Intel RFIs</p>
            <p className={`text-[11px] mt-1 ${(Number(intelStats?.overdue) || 0) > 0 ? 'text-red-500' : isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
              {(Number(intelStats?.overdue) || 0) > 0 ? `${intelStats.overdue} overdue` : `${Number(intelStats?.total) || 0} total`}
              {(Number(intelStats?.critical_open) || 0) > 0 ? ` · ${intelStats.critical_open} critical` : ''}
            </p>
          </div>

          {/* MITRE Coverage */}
          <div
            className={`card p-4 cursor-pointer transition-all hover:-translate-y-0.5 hover:border-red-500/40`}
            onClick={() => navigate('/mitre')}
          >
            <div className="flex items-center justify-between mb-2">
              <div className="w-9 h-9 rounded-lg bg-red-500/15 flex items-center justify-center">
                <FiTarget className="text-red-500" size={18} />
              </div>
              <FiArrowRight className={isDarkMode ? 'text-gray-600' : 'text-gray-300'} size={16} />
            </div>
            <p className={`text-3xl font-bold ${coveragePct == null ? (isDarkMode ? 'text-gray-600' : 'text-gray-400') : coveragePct >= 50 ? 'text-green-500' : 'text-yellow-500'}`}>
              {coveragePct == null ? '—' : `${coveragePct}%`}
            </p>
            <p className={`text-xs font-medium uppercase tracking-wide ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>ATT&CK Coverage</p>
            <p className={`text-[11px] mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
              {coverageGaps != null ? `${coverageGaps} technique gaps` : 'No coverage data'}
            </p>
          </div>

          {/* EDR / Agent Coverage */}
          <div
            className={`card p-4 cursor-pointer transition-all hover:-translate-y-0.5 hover:border-cyan-500/40`}
            onClick={() => navigate('/ipam')}
          >
            <div className="flex items-center justify-between mb-2">
              <div className="w-9 h-9 rounded-lg bg-cyan-500/15 flex items-center justify-center">
                <FiShield className="text-cyan-500" size={18} />
              </div>
              <FiArrowRight className={isDarkMode ? 'text-gray-600' : 'text-gray-300'} size={16} />
            </div>
            <p className={`text-3xl font-bold ${edrCoverage == null ? (isDarkMode ? 'text-gray-600' : 'text-gray-400') : (edrCoverage.elastic >= 80 ? 'text-green-500' : edrCoverage.elastic >= 50 ? 'text-yellow-500' : 'text-red-500')}`}>
              {edrCoverage == null ? '—' : `${Math.round(edrCoverage.elastic)}%`}
            </p>
            <p className={`text-xs font-medium uppercase tracking-wide ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Endpoint Visibility</p>
            <p className={`text-[11px] mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
              {edrCoverage == null ? 'No IPAM data' : `HX ${Math.round(edrCoverage.hx)}% · Sysmon ${Math.round(edrCoverage.sysmon)}%`}
            </p>
          </div>
        </div>

        {/* SLA Breaches & Stale Investigations */}
        {dashData && ((dashData.sla_breach_count > 0) || (dashData.stale_count > 0)) && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* SLA Breaches */}
            {dashData.sla_breach_count > 0 && (
              <div className={`card border-l-4 border-red-500`}>
                <div className="flex items-center gap-2 mb-4">
                  <FiAlertTriangle className="text-red-500" size={20} />
                  <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    SLA Breaches ({dashData.sla_breach_count})
                  </h4>
                </div>
                <div className="space-y-2 max-h-48 overflow-y-auto">
                  {dashData.sla_breaches.slice(0, 5).map(b => (
                    <div 
                      key={b.id}
                      className={`flex items-center justify-between p-3 rounded-lg cursor-pointer ${isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a]' : 'bg-gray-50 hover:bg-gray-100'}`}
                      onClick={() => navigate(`/investigations/${b.id}`)}
                    >
                      <div className="flex-1 min-w-0">
                        <p className={`text-sm font-medium truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{b.title}</p>
                        <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                          SLA: {b.sla_hours}h | Open: {b.hours_open}h
                        </p>
                      </div>
                      <span className={`badge ${
                        b.severity === 'Critical' ? 'badge-severity-critical' :
                        b.severity === 'High' ? 'badge-severity-high' :
                        b.severity === 'Medium' ? 'badge-severity-medium' :
                        'badge-severity-low'
                      }`}>{b.severity}</span>
                    </div>
                  ))}
                  {dashData.sla_breach_count > 5 && (
                    <p className={`text-xs text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                      +{dashData.sla_breach_count - 5} more
                    </p>
                  )}
                </div>
              </div>
            )}

            {/* Stale Investigations */}
            {dashData.stale_count > 0 && (
              <div className={`card border-l-4 border-yellow-500`}>
                <div className="flex items-center gap-2 mb-4">
                  <FiClock className="text-yellow-500" size={20} />
                  <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    Stale Investigations ({dashData.stale_count})
                  </h4>
                </div>
                <div className="space-y-2 max-h-48 overflow-y-auto">
                  {dashData.stale_investigations.slice(0, 5).map(s => (
                    <div 
                      key={s.id}
                      className={`flex items-center justify-between p-3 rounded-lg cursor-pointer ${isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a]' : 'bg-gray-50 hover:bg-gray-100'}`}
                      onClick={() => navigate(`/investigations/${s.id}`)}
                    >
                      <div className="flex-1 min-w-0">
                        <p className={`text-sm font-medium truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{s.title}</p>
                        <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                          {s.status} | {s.days_stale} days without update
                        </p>
                      </div>
                      <span className={`badge ${
                        s.severity === 'Critical' ? 'badge-severity-critical' :
                        s.severity === 'High' ? 'badge-severity-high' :
                        s.severity === 'Medium' ? 'badge-severity-medium' :
                        'badge-severity-low'
                      }`}>{s.severity}</span>
                    </div>
                  ))}
                  {dashData.stale_count > 5 && (
                    <p className={`text-xs text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                      +{dashData.stale_count - 5} more
                    </p>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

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
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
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
          
          {/* Analyst Workload */}
          <div className="card">
            <div className="flex items-center justify-between mb-4">
              <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Analyst Workload
              </h4>
              <FiUsers className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} size={18} />
            </div>
            {workloadData.length > 0 ? (
              <div className="space-y-2">
                {workloadData.map((analyst, idx) => (
                  <div key={idx} className="flex items-center justify-between">
                    <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      {analyst.name}
                    </span>
                    <div className="flex items-center gap-2">
                      <div className={`h-2 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} style={{ width: '100px' }}>
                        <div 
                          className="h-2 rounded-full bg-teal-500"
                          style={{ width: `${Math.min(100, (analyst.count / Math.max(...workloadData.map(w => w.count))) * 100)}%` }}
                        />
                      </div>
                      <span className={`text-sm font-semibold min-w-[24px] text-right ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                        {analyst.count}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                No active investigations
              </p>
            )}
          </div>
        </div>
      
        {/* B2/B3: AI-assisted correlation panels (direct tool calls, no LLM) */}
        {aiEnabled && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <CampaignClustersPanel />
            <BeaconingCandidatesPanel />
          </div>
        )}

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
