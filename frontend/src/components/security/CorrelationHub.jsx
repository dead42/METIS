import { useState, useMemo, useCallback } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { useTheme } from '../../contexts/ThemeContext'
import { useAIFeature } from '../../contexts/AIFeatureContext'
import CampaignClustersPanel from '../analytics/CampaignClustersPanel'
import BeaconingCandidatesPanel from '../analytics/BeaconingCandidatesPanel'
import {
  BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid,
  Tooltip, Legend, ResponsiveContainer, Treemap
} from 'recharts'
import {
  FiTarget, FiSearch, FiShield, FiGrid, FiAlertTriangle,
  FiServer, FiLink, FiDownload, FiChevronDown, FiChevronRight,
  FiExternalLink, FiFilter, FiX, FiActivity, FiLayers,
  FiCrosshair, FiBarChart2, FiFileText, FiHash, FiGlobe, FiCopy
} from 'react-icons/fi'
import { toast } from 'react-hot-toast'
import {
  getIOCCorrelations,
  getCampaignClusters,
  getAssetRiskDashboard,
  getCorrelationAnalytics,
  getMitreHeatmap,
  getMitreTechniqueMap,
  getRuleEffectiveness,
  getCorrelationReport,
  exportCorrelationReport,
} from '../../api/client'
import { SEVERITY_HEX, severityBadgeStyle } from '../common/statusColors'
import { useMissionId } from '../missions/missionScope'
import CrossWorkspaceIOCs from './CrossWorkspaceIOCs'

// ─── Constants ────────────────────────────────────────────────────────────────

const TABS = [
  { id: 'iocs', label: 'IOC Pivot', icon: FiTarget },
  { id: 'campaigns', label: 'Campaigns', icon: FiLayers },
  { id: 'leads', label: 'Clusters & Beaconing', icon: FiActivity },
  { id: 'mitre', label: 'MITRE Heatmap', icon: FiGrid },
  { id: 'assets', label: 'Asset Risk', icon: FiServer },
  { id: 'analytics', label: 'Correlation Stats', icon: FiBarChart2 },
  { id: 'effectiveness', label: 'Rule Effectiveness', icon: FiShield },
  { id: 'report', label: 'Reports', icon: FiFileText },
]

const SEVERITY_COLORS = SEVERITY_HEX
const STATUS_COLORS = { covered: '#10b981', gap: '#ef4444', unused_rule: '#6366f1', none: '#6b7280' }
const IOC_TYPE_ICONS = { ip_addresses: FiGlobe, domains: FiGlobe, file_hashes: FiHash, urls: FiLink, email_addresses: FiTarget }

// ─── IOC Correlation Tab ──────────────────────────────────────────────────────

function IOCPivotTab({ isDarkMode }) {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState('all')
  const [sharedOnly, setSharedOnly] = useState(true)

  const { data, isLoading } = useQuery({
    queryKey: ['iocCorrelations'],
    queryFn: getIOCCorrelations,
    staleTime: 60000,
  })

  const iocs = data?.iocs || []

  const filtered = useMemo(() => {
    let result = iocs
    if (sharedOnly) result = result.filter(i => i.investigations.length >= 2)
    if (typeFilter !== 'all') result = result.filter(i => i.type === typeFilter)
    if (search) {
      const q = search.toLowerCase()
      result = result.filter(i => i.value.toLowerCase().includes(q))
    }
    return result
  }, [iocs, search, typeFilter, sharedOnly])

  const types = useMemo(() => {
    const s = new Set(iocs.map(i => i.type))
    return ['all', ...Array.from(s).sort()]
  }, [iocs])

  const [expandedIOC, setExpandedIOC] = useState(null)

  if (isLoading) return <LoadingState isDarkMode={isDarkMode} />

  return (
    <div className="space-y-4">
      {/* Stats Bar */}
      <div className="grid grid-cols-3 gap-4">
        <StatCard isDarkMode={isDarkMode} label="Total Unique IOCs" value={data?.total || 0} />
        <StatCard isDarkMode={isDarkMode} label="Shared Across Investigations" value={data?.shared || 0} color="text-teal-500" />
        <StatCard isDarkMode={isDarkMode} label="IOC Types" value={types.length - 1} />
      </div>

      {/* Filters */}
      <div className={`flex flex-wrap gap-3 items-center p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
        <div className="relative flex-1 min-w-[200px]">
          <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={16} />
          <input
            value={search} onChange={e => setSearch(e.target.value)}
            placeholder="Search IOCs (IP, domain, hash...)"
            className={`w-full pl-9 pr-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#252525] text-white border-[#333]' : 'bg-white text-gray-900 border-gray-200'} border`}
          />
        </div>
        <select value={typeFilter} onChange={e => setTypeFilter(e.target.value)}
          className={`px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#252525] text-white border-[#333]' : 'bg-white border-gray-200'} border`}>
          {types.map(t => <option key={t} value={t}>{t === 'all' ? 'All Types' : t.replace('_', ' ')}</option>)}
        </select>
        <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
          <input type="checkbox" checked={sharedOnly} onChange={e => setSharedOnly(e.target.checked)} className="rounded" />
          Shared only
        </label>
      </div>

      {/* IOC Table */}
      <div className={`rounded-lg border overflow-hidden ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <table className="w-full text-sm">
          <thead className={isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}>
            <tr>
              <th className={`text-left px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>IOC Value</th>
              <th className={`text-left px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Type</th>
              <th className={`text-center px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Investigations</th>
              <th className={`text-left px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Severities</th>
              <th className={`text-center px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {filtered.slice(0, 100).map((ioc, idx) => {
              const isExpanded = expandedIOC === ioc.value
              const sevs = {}
              ioc.investigations.forEach(inv => { sevs[inv.severity] = (sevs[inv.severity] || 0) + 1 })
              return (
                <IOCRow key={ioc.value + idx} ioc={ioc} sevs={sevs} isExpanded={isExpanded}
                  onToggle={() => setExpandedIOC(isExpanded ? null : ioc.value)}
                  onNavigate={id => navigate(`/investigations/${id}`)}
                  isDarkMode={isDarkMode} />
              )
            })}
            {filtered.length === 0 && (
              <tr><td colSpan={5} className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No IOCs found</td></tr>
            )}
          </tbody>
        </table>
      </div>
      {filtered.length > 100 && <p className={`text-center text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Showing 100 of {filtered.length} results</p>}
    </div>
  )
}

function IOCRow({ ioc, sevs, isExpanded, onToggle, onNavigate, isDarkMode }) {
  return (
    <>
      <tr className={`border-t cursor-pointer transition-colors ${isDarkMode ? 'border-[#2a2a2a] hover:bg-[#1a1a1a]' : 'border-gray-100 hover:bg-gray-50'}`} onClick={onToggle}>
        <td className="px-4 py-3">
          <div className="flex items-center gap-2">
            {isExpanded ? <FiChevronDown size={14} /> : <FiChevronRight size={14} />}
            <code className={`text-xs ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>{ioc.value}</code>
            <button onClick={e => { e.stopPropagation(); navigator.clipboard.writeText(ioc.value); toast.success('Copied') }}
              className="opacity-0 group-hover:opacity-100 hover:text-teal-500"><FiCopy size={12} /></button>
          </div>
        </td>
        <td className="px-4 py-3">
          <span className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#252525] text-gray-300' : 'bg-gray-100 text-gray-600'}`}>
            {ioc.type.replace('_', ' ')}
          </span>
        </td>
        <td className="px-4 py-3 text-center">
          <span className={`px-2 py-0.5 rounded-full text-xs font-bold ${ioc.investigations.length >= 3 ? 'bg-red-500/20 text-red-400' : ioc.investigations.length >= 2 ? 'bg-teal-500/20 text-teal-400' : isDarkMode ? 'bg-[#252525] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
            {ioc.investigations.length}
          </span>
        </td>
        <td className="px-4 py-3">
          <div className="flex gap-1">
            {Object.entries(sevs).map(([sev, count]) => (
              <span key={sev} className="px-1.5 py-0.5 rounded text-xs text-white" style={{ backgroundColor: SEVERITY_COLORS[sev] || '#6b7280' }}>
                {count} {sev}
              </span>
            ))}
          </div>
        </td>
        <td className="px-4 py-3 text-center">
          <button onClick={e => { e.stopPropagation(); navigator.clipboard.writeText(ioc.value); toast.success('Copied') }}
            className={`p-1 rounded hover:bg-teal-500/20 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`} title="Copy IOC">
            <FiCopy size={14} />
          </button>
        </td>
      </tr>
      {isExpanded && (
        <tr className={isDarkMode ? 'bg-[#111]' : 'bg-gray-50'}>
          <td colSpan={5} className="px-8 py-3">
            <div className="space-y-1">
              <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                Investigations containing this IOC:
              </p>
              {ioc.investigations.map(inv => (
                <div key={inv.id} className={`flex items-center gap-3 p-2 rounded cursor-pointer transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-white'}`}
                  onClick={e => { e.stopPropagation(); onNavigate(inv.id) }}>
                  <span className="px-1.5 py-0.5 rounded text-xs text-white" style={{ backgroundColor: SEVERITY_COLORS[inv.severity] || '#6b7280' }}>{inv.severity}</span>
                  <span className={`text-sm ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>#{inv.id} – {inv.title}</span>
                  <span className={`text-xs ml-auto ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{inv.status}</span>
                  <FiExternalLink size={12} className="text-teal-500" />
                </div>
              ))}
            </div>
          </td>
        </tr>
      )}
    </>
  )
}

// ─── Campaign Clustering Tab ──────────────────────────────────────────────────

function CampaignsTab({ isDarkMode }) {
  const navigate = useNavigate()
  const { data, isLoading } = useQuery({
    queryKey: ['campaignClusters'],
    queryFn: getCampaignClusters,
    staleTime: 60000,
  })
  const [expandedCampaign, setExpandedCampaign] = useState(null)

  if (isLoading) return <LoadingState isDarkMode={isDarkMode} />

  const campaigns = data?.campaigns || []

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <StatCard isDarkMode={isDarkMode} label="Campaign Clusters" value={campaigns.length} color="text-purple-500" />
        <StatCard isDarkMode={isDarkMode} label="Total Linked Investigations" value={campaigns.reduce((s, c) => s + c.investigation_count, 0)} />
      </div>

      {campaigns.length === 0 ? (
        <EmptyState isDarkMode={isDarkMode} message="No campaign clusters detected. Clusters form when investigations share 2+ IOCs, tags, or affected systems." />
      ) : (
        <div className="space-y-3">
          {campaigns.map(campaign => {
            const isExpanded = expandedCampaign === campaign.id
            return (
              <div key={campaign.id} className={`rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
                <button onClick={() => setExpandedCampaign(isExpanded ? null : campaign.id)}
                  className="w-full flex items-center justify-between p-4 text-left">
                  <div className="flex items-center gap-3">
                    {isExpanded ? <FiChevronDown size={16} /> : <FiChevronRight size={16} />}
                    <div>
                      <div className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                        Campaign Cluster ({campaign.investigation_count} investigations)
                      </div>
                      <div className="flex gap-1 mt-1 flex-wrap">
                        {campaign.shared_tags.slice(0, 8).map(tag => (
                          <span key={tag} className="px-2 py-0.5 bg-teal-500/20 text-teal-500 rounded-full text-xs">#{tag}</span>
                        ))}
                        {campaign.shared_tags.length > 8 && (
                          <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>+{campaign.shared_tags.length - 8} more</span>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="flex gap-1">
                      {Object.entries(campaign.severity_distribution).map(([sev, count]) => (
                        <span key={sev} className="px-1.5 py-0.5 rounded text-xs text-white" style={{ backgroundColor: SEVERITY_COLORS[sev] || '#6b7280' }}>
                          {count}
                        </span>
                      ))}
                    </div>
                    <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                      {campaign.shared_iocs_count} shared IOCs
                    </span>
                  </div>
                </button>

                {isExpanded && (
                  <div className={`border-t p-4 space-y-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                    <div className="grid grid-cols-3 gap-4">
                      <div>
                        <p className={`text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Time Range</p>
                        <p className={`text-sm ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                          {campaign.first_seen ? new Date(campaign.first_seen).toLocaleDateString() : '—'} → {campaign.last_seen ? new Date(campaign.last_seen).toLocaleDateString() : '—'}
                        </p>
                      </div>
                      <div>
                        <p className={`text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Shared Systems</p>
                        <div className="flex gap-1 flex-wrap">
                          {campaign.shared_systems.slice(0, 5).map(s => (
                            <span key={s} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-blue-500/20 text-blue-400' : 'bg-blue-100 text-blue-700'}`}>{s}</span>
                          ))}
                        </div>
                      </div>
                      <div>
                        <p className={`text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Status Breakdown</p>
                        <div className="flex gap-1 flex-wrap">
                          {Object.entries(campaign.status_distribution).map(([st, count]) => (
                            <span key={st} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#252525] text-gray-300' : 'bg-gray-100 text-gray-600'}`}>{count} {st}</span>
                          ))}
                        </div>
                      </div>
                    </div>
                    <div>
                      <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Investigations</p>
                      <div className="space-y-1">
                        {campaign.investigations.map(inv => (
                          <div key={inv.id}
                            onClick={() => navigate(`/investigations/${inv.id}`)}
                            className={`flex items-center gap-3 p-2 rounded cursor-pointer transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}`}>
                            <span className="px-1.5 py-0.5 rounded text-xs text-white" style={{ backgroundColor: SEVERITY_COLORS[inv.severity] || '#6b7280' }}>{inv.severity}</span>
                            <span className={`text-sm flex-1 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>#{inv.id} – {inv.title}</span>
                            <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{inv.status}</span>
                            <FiExternalLink size={12} className="text-teal-500" />
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

// ─── MITRE ATT&CK Heatmap Tab ────────────────────────────────────────────────

function MitreHeatmapTab({ isDarkMode }) {
  const navigate = useNavigate()
  const { data, isLoading } = useQuery({
    queryKey: ['mitreHeatmap'],
    queryFn: getMitreHeatmap,
    staleTime: 60000,
  })
  const { data: techniqueMap = {} } = useQuery({
    queryKey: ['mitre-technique-map'],
    queryFn: () => getMitreTechniqueMap(),
    staleTime: 10 * 60 * 1000,
  })
  const [statusFilter, setStatusFilter] = useState('all')
  const [selectedTech, setSelectedTech] = useState(null)

  if (isLoading) return <LoadingState isDarkMode={isDarkMode} />

  const techniques = data?.techniques || []
  const filtered = statusFilter === 'all' ? techniques : techniques.filter(t => t.status === statusFilter)

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-4 gap-4">
        <StatCard isDarkMode={isDarkMode} label="Total Techniques" value={data?.total_techniques || 0} />
        <StatCard isDarkMode={isDarkMode} label="Covered" value={data?.covered || 0} color="text-green-500" />
        <StatCard isDarkMode={isDarkMode} label="Detection Gaps" value={data?.gaps || 0} color="text-red-500" />
        <StatCard isDarkMode={isDarkMode} label="Unused Rules" value={data?.unused_rules || 0} color="text-indigo-500" />
      </div>

      <div className={`flex items-center gap-3 p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
        <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Filter:</span>
        {['all', 'covered', 'gap', 'unused_rule'].map(f => (
          <button key={f} onClick={() => setStatusFilter(f)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${statusFilter === f
              ? 'bg-teal-500 text-white'
              : isDarkMode ? 'bg-[#252525] text-gray-300 hover:bg-[#333]' : 'bg-white text-gray-600 hover:bg-gray-100'
            }`}>
            {f === 'all' ? 'All' : f === 'covered' ? 'Covered' : f === 'gap' ? 'Detection Gaps' : 'Unused Rules'}
          </button>
        ))}
      </div>

      {/* Heatmap Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-2">
        {filtered.map(tech => {
          const bg = tech.status === 'covered' ? 'bg-green-500/20 border-green-500/40'
            : tech.status === 'gap' ? 'bg-red-500/20 border-red-500/40'
            : tech.status === 'unused_rule' ? 'bg-indigo-500/20 border-indigo-500/40'
            : isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'

          return (
            <div key={tech.technique} onClick={() => setSelectedTech(selectedTech === tech.technique ? null : tech.technique)}
              className={`p-3 rounded-lg border ${bg} text-center cursor-pointer hover:ring-1 hover:ring-teal-500/50 transition ${selectedTech === tech.technique ? 'ring-2 ring-teal-500' : ''}`}>
              <div className={`text-xs font-mono font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{tech.technique}</div>
              {techniqueMap[tech.technique]?.name && (
                <div className={`text-[10px] mt-0.5 truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{techniqueMap[tech.technique].name}</div>
              )}
              <div className="flex justify-center gap-2 mt-1">
                <span className="text-xs" title="Investigations">
                  <FiAlertTriangle size={10} className="inline mr-0.5" />{tech.investigation_count}
                </span>
                <span className="text-xs" title="Rules">
                  <FiShield size={10} className="inline mr-0.5" />{tech.rule_count}
                </span>
                {tech.hunt_count > 0 && (
                  <span className="text-xs text-cyan-400" title="Hunts">
                    <FiCrosshair size={10} className="inline mr-0.5" />{tech.hunt_count}
                  </span>
                )}
              </div>
              <div className={`text-[10px] mt-1 ${tech.status === 'gap' ? 'text-red-400 font-medium' : tech.status === 'covered' ? 'text-green-400' : isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                {tech.status === 'gap' ? 'NO RULE' : tech.status === 'covered' ? 'COVERED' : tech.status === 'unused_rule' ? 'NO HITS' : '—'}
              </div>
            </div>
          )
        })}
      </div>

      {filtered.length === 0 && <EmptyState isDarkMode={isDarkMode} message="No MITRE techniques found. Add T-codes as investigation tags or security rule MITRE techniques." />}

      {/* Drill-down Panel */}
      {selectedTech && (() => {
        const tech = techniques.find(t => t.technique === selectedTech)
        if (!tech) return null
        const info = techniqueMap[selectedTech]
        return (
          <div className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
            <div className="flex items-center justify-between mb-3">
              <div>
                <span className="font-mono text-teal-400 font-bold mr-2">{selectedTech}</span>
                {info?.name && <span className={isDarkMode ? 'text-white' : 'text-gray-900'}>{info.name}</span>}
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => navigate(`/mitre?technique=${encodeURIComponent(selectedTech)}`)}
                  className="text-xs text-teal-400 hover:underline flex items-center gap-1"><FiExternalLink size={12} /> View in MITRE</button>
                <button onClick={() => setSelectedTech(null)} className={`${isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'}`}><FiX size={16} /></button>
              </div>
            </div>
            <div className="grid grid-cols-3 gap-3 text-sm">
              <div className={`p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
                <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Investigations</div>
                <div className={`font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{tech.investigation_count}</div>
              </div>
              <div className={`p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
                <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Rules</div>
                <div className={`font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{tech.rule_count}</div>
              </div>
              <div className={`p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
                <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Hunts</div>
                <div className={`font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{tech.hunt_count || 0}</div>
              </div>
            </div>
            {info?.tactic_ids?.length > 0 && (
              <div className="flex flex-wrap gap-1 mt-2">
                {info.tactic_ids.map(t => <span key={t} className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-600'}`}>{t}</span>)}
              </div>
            )}
          </div>
        )
      })()}

      {/* Legend */}
      <div className={`flex gap-4 p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
        <span className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Legend:</span>
        <span className="flex items-center gap-1 text-xs"><span className="w-3 h-3 rounded bg-green-500/40" /> Covered (investigation/hunt + rule)</span>
        <span className="flex items-center gap-1 text-xs"><span className="w-3 h-3 rounded bg-red-500/40" /> Detection Gap (investigation/hunt, no rule)</span>
        <span className="flex items-center gap-1 text-xs"><span className="w-3 h-3 rounded bg-indigo-500/40" /> Unused Rule (rule, no investigation/hunt)</span>
      </div>
    </div>
  )
}

// ─── Asset Risk Dashboard Tab ─────────────────────────────────────────────────

function AssetRiskTab({ isDarkMode }) {
  const navigate = useNavigate()
  const { data, isLoading } = useQuery({
    queryKey: ['assetRisk'],
    queryFn: getAssetRiskDashboard,
    staleTime: 60000,
  })
  const [expandedAsset, setExpandedAsset] = useState(null)
  const [search, setSearch] = useState('')

  if (isLoading) return <LoadingState isDarkMode={isDarkMode} />

  const assets = data?.assets || []
  const filtered = search ? assets.filter(a => a.system.toLowerCase().includes(search.toLowerCase())) : assets

  // Chart data – top 10 by risk score
  const chartData = assets.slice(0, 10).map(a => ({
    name: a.system.length > 15 ? a.system.substring(0, 15) + '...' : a.system,
    risk: a.risk_score,
    investigations: a.investigation_count,
  }))

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-4">
        <StatCard isDarkMode={isDarkMode} label="Unique Assets" value={assets.length} />
        <StatCard isDarkMode={isDarkMode} label="Highest Risk Score" value={assets[0]?.risk_score || 0} color="text-red-500" />
        <StatCard isDarkMode={isDarkMode} label="Active Incidents on Assets" value={assets.reduce((s, a) => s + a.active_investigations, 0)} color="text-teal-500" />
      </div>

      {/* Risk Score Chart */}
      {chartData.length > 0 && (
        <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Top 10 Assets by Risk Score</h3>
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={chartData} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
              <XAxis type="number" tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 12 }} />
              <YAxis type="category" dataKey="name" width={120} tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 11 }} />
              <Tooltip contentStyle={{ backgroundColor: isDarkMode ? '#1a1a1a' : '#fff', border: `1px solid ${isDarkMode ? '#333' : '#e5e7eb'}`, borderRadius: 8 }} />
              <Bar dataKey="risk" fill="#ef4444" radius={[0, 4, 4, 0]} name="Risk Score" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Search */}
      <div className={`relative ${isDarkMode ? '' : ''}`}>
        <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={16} />
        <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search assets..."
          className={`w-full pl-9 pr-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#1a1a1a] text-white border-[#333]' : 'bg-gray-50 text-gray-900 border-gray-200'} border`} />
      </div>

      {/* Asset Table */}
      <div className={`rounded-lg border overflow-hidden ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <table className="w-full text-sm">
          <thead className={isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}>
            <tr>
              <th className={`text-left px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>System</th>
              <th className={`text-center px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Risk</th>
              <th className={`text-center px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Investigations</th>
              <th className={`text-center px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Active</th>
              <th className={`text-left px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Severities</th>
              <th className={`text-center px-4 py-3 font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>IOCs</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map(asset => {
              const isExpanded = expandedAsset === asset.system
              return (
                <AssetRow key={asset.system} asset={asset} isExpanded={isExpanded}
                  onToggle={() => setExpandedAsset(isExpanded ? null : asset.system)}
                  onNavigate={id => navigate(`/investigations/${id}`)} isDarkMode={isDarkMode} />
              )
            })}
            {filtered.length === 0 && (
              <tr><td colSpan={6} className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No assets found</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function AssetRow({ asset, isExpanded, onToggle, onNavigate, isDarkMode }) {
  const riskColor = asset.risk_score >= 30 ? 'text-red-500' : asset.risk_score >= 15 ? 'text-teal-500' : asset.risk_score >= 5 ? 'text-yellow-500' : 'text-green-500'
  return (
    <>
      <tr className={`border-t cursor-pointer transition-colors ${isDarkMode ? 'border-[#2a2a2a] hover:bg-[#1a1a1a]' : 'border-gray-100 hover:bg-gray-50'}`} onClick={onToggle}>
        <td className="px-4 py-3">
          <div className="flex items-center gap-2">
            {isExpanded ? <FiChevronDown size={14} /> : <FiChevronRight size={14} />}
            <FiServer size={14} className="text-blue-500" />
            <span className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{asset.system}</span>
          </div>
        </td>
        <td className={`px-4 py-3 text-center font-bold ${riskColor}`}>{asset.risk_score}</td>
        <td className="px-4 py-3 text-center">{asset.investigation_count}</td>
        <td className="px-4 py-3 text-center">
          {asset.active_investigations > 0 && <span className="px-2 py-0.5 rounded-full bg-red-500/20 text-red-400 text-xs font-bold">{asset.active_investigations}</span>}
        </td>
        <td className="px-4 py-3">
          <div className="flex gap-1">
            {Object.entries(asset.severities).map(([sev, count]) => (
              <span key={sev} className="px-1.5 py-0.5 rounded text-xs text-white" style={{ backgroundColor: SEVERITY_COLORS[sev] || '#6b7280' }}>{count}</span>
            ))}
          </div>
        </td>
        <td className="px-4 py-3 text-center">{asset.ioc_count}</td>
      </tr>
      {isExpanded && (
        <tr className={isDarkMode ? 'bg-[#111]' : 'bg-gray-50'}>
          <td colSpan={6} className="px-8 py-3">
            <div className="grid grid-cols-2 gap-4 mb-3">
              <div>
                <p className={`text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Tags</p>
                <div className="flex gap-1 flex-wrap">
                  {asset.tags.slice(0, 10).map(t => (
                    <span key={t} className="px-2 py-0.5 bg-teal-500/20 text-teal-500 rounded-full text-xs">#{t}</span>
                  ))}
                </div>
              </div>
              <div>
                <p className={`text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Incident Types</p>
                <div className="flex gap-1 flex-wrap">
                  {Object.entries(asset.incident_types).map(([t, c]) => (
                    <span key={t} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#252525] text-gray-300' : 'bg-gray-100 text-gray-600'}`}>{c}× {t}</span>
                  ))}
                </div>
              </div>
            </div>
            <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Investigations</p>
            <div className="space-y-1">
              {asset.investigations.map(inv => (
                <div key={inv.id} onClick={e => { e.stopPropagation(); onNavigate(inv.id) }}
                  className={`flex items-center gap-3 p-2 rounded cursor-pointer transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-white'}`}>
                  <span className="px-1.5 py-0.5 rounded text-xs text-white" style={{ backgroundColor: SEVERITY_COLORS[inv.severity] || '#6b7280' }}>{inv.severity}</span>
                  <span className={`text-sm flex-1 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>#{inv.id} – {inv.title}</span>
                  <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{inv.status}</span>
                  <FiExternalLink size={12} className="text-teal-500" />
                </div>
              ))}
            </div>
          </td>
        </tr>
      )}
    </>
  )
}

// ─── Correlation Analytics Tab ────────────────────────────────────────────────

function CorrelationAnalyticsTab({ isDarkMode }) {
  const { data, isLoading } = useQuery({
    queryKey: ['correlationAnalytics'],
    queryFn: getCorrelationAnalytics,
    staleTime: 60000,
  })

  if (isLoading) return <LoadingState isDarkMode={isDarkMode} />
  if (!data) return <EmptyState isDarkMode={isDarkMode} message="No correlation data available" />

  const iocChartData = (data.top_shared_iocs || []).slice(0, 10).map(i => ({
    name: i.value.length > 20 ? i.value.substring(0, 20) + '...' : i.value,
    count: i.count, type: i.type,
  }))

  const systemChartData = (data.top_targeted_systems || []).slice(0, 10).map(s => ({
    name: s.system.length > 15 ? s.system.substring(0, 15) + '...' : s.system,
    count: s.count,
  }))

  const tagChartData = (data.top_tags || []).slice(0, 12).map(t => ({
    name: t.tag, value: t.count,
  }))

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-4">
        <StatCard isDarkMode={isDarkMode} label="Unique IOCs" value={data.total_unique_iocs || 0} />
        <StatCard isDarkMode={isDarkMode} label="Shared IOCs" value={data.total_shared_iocs || 0} color="text-teal-500" />
        <StatCard isDarkMode={isDarkMode} label="Tag Co-occurrences" value={(data.tag_cooccurrence || []).length} color="text-purple-500" />
      </div>

      <div className="grid grid-cols-2 gap-4">
        {/* Top Shared IOCs */}
        <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Top Shared IOCs</h3>
          {iocChartData.length > 0 ? (
            <ResponsiveContainer width="100%" height={250}>
              <BarChart data={iocChartData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis type="number" tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 12 }} />
                <YAxis type="category" dataKey="name" width={150} tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: isDarkMode ? '#1a1a1a' : '#fff', border: `1px solid ${isDarkMode ? '#333' : '#e5e7eb'}`, borderRadius: 8 }} />
                <Bar dataKey="count" fill="#f97316" radius={[0, 4, 4, 0]} name="Investigations" />
              </BarChart>
            </ResponsiveContainer>
          ) : <EmptyState isDarkMode={isDarkMode} message="No shared IOCs" small />}
        </div>

        {/* Most Targeted Systems */}
        <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Most Targeted Systems</h3>
          {systemChartData.length > 0 ? (
            <ResponsiveContainer width="100%" height={250}>
              <BarChart data={systemChartData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis type="number" tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 12 }} />
                <YAxis type="category" dataKey="name" width={120} tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 11 }} />
                <Tooltip contentStyle={{ backgroundColor: isDarkMode ? '#1a1a1a' : '#fff', border: `1px solid ${isDarkMode ? '#333' : '#e5e7eb'}`, borderRadius: 8 }} />
                <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} name="Investigations" />
              </BarChart>
            </ResponsiveContainer>
          ) : <EmptyState isDarkMode={isDarkMode} message="No system data" small />}
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4">
        {/* Tag Distribution */}
        <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Tag Distribution</h3>
          {tagChartData.length > 0 ? (
            <ResponsiveContainer width="100%" height={250}>
              <PieChart>
                <Pie data={tagChartData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={90} label={({ name, value }) => `#${name} (${value})`} labelLine={false}>
                  {tagChartData.map((_, i) => <Cell key={i} fill={['#f97316', '#3b82f6', '#10b981', '#8b5cf6', '#ef4444', '#eab308', '#06b6d4', '#ec4899', '#14b8a6', '#f43f5e', '#a855f7', '#84cc16'][i % 12]} />)}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: isDarkMode ? '#1a1a1a' : '#fff', border: `1px solid ${isDarkMode ? '#333' : '#e5e7eb'}`, borderRadius: 8 }} />
              </PieChart>
            </ResponsiveContainer>
          ) : <EmptyState isDarkMode={isDarkMode} message="No tag data" small />}
        </div>

        {/* Tag Co-occurrence */}
        <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Tag Co-occurrence (frequently paired)</h3>
          <div className="space-y-1 max-h-[250px] overflow-y-auto custom-scrollbar">
            {(data.tag_cooccurrence || []).map((pair, i) => (
              <div key={i} className={`flex items-center gap-2 p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                <span className="px-2 py-0.5 bg-teal-500/20 text-teal-500 rounded-full text-xs">#{pair.tag1}</span>
                <FiLink size={12} className={isDarkMode ? 'text-gray-600' : 'text-gray-300'} />
                <span className="px-2 py-0.5 bg-teal-500/20 text-teal-500 rounded-full text-xs">#{pair.tag2}</span>
                <span className={`text-xs ml-auto font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{pair.count}×</span>
              </div>
            ))}
            {(data.tag_cooccurrence || []).length === 0 && <EmptyState isDarkMode={isDarkMode} message="No co-occurring tags" small />}
          </div>
        </div>
      </div>
    </div>
  )
}

// ─── Rule Effectiveness Tab ───────────────────────────────────────────────────

function RuleEffectivenessTab({ isDarkMode }) {
  const navigate = useNavigate()
  const { data, isLoading } = useQuery({
    queryKey: ['ruleEffectiveness'],
    queryFn: getRuleEffectiveness,
    staleTime: 60000,
  })

  if (isLoading) return <LoadingState isDarkMode={isDarkMode} />
  if (!data) return <EmptyState isDarkMode={isDarkMode} message="No rule effectiveness data" />

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-4 gap-4">
        <StatCard isDarkMode={isDarkMode} label="Total Rules" value={data.total_rules || 0} />
        <StatCard isDarkMode={isDarkMode} label="Linked to Investigations" value={data.linked_rules || 0} color="text-green-500" />
        <StatCard isDarkMode={isDarkMode} label="Rule Coverage" value={`${data.rule_coverage_pct || 0}%`} color="text-blue-500" />
        <StatCard isDarkMode={isDarkMode} label="Investigation Coverage" value={`${data.investigation_coverage_pct || 0}%`} color="text-teal-500" />
      </div>

      <div className="grid grid-cols-2 gap-4">
        {/* Most Linked Rules */}
        <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            <FiShield className="inline mr-2" size={14} />Most Effective Rules
          </h3>
          <div className="space-y-1 max-h-[300px] overflow-y-auto custom-scrollbar">
            {(data.most_linked_rules || []).filter(r => r.link_count > 0).map(rule => (
              <div key={rule.id} onClick={() => navigate('/rules')}
                className={`flex items-center gap-3 p-2 rounded cursor-pointer transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}`}>
                <span className="px-1.5 py-0.5 rounded text-xs text-white" style={severityBadgeStyle(rule.severity)}>
                  {rule.severity}
                </span>
                <span className={`text-sm flex-1 truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{rule.name}</span>
                <span className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#252525] text-gray-300' : 'bg-gray-100 text-gray-600'}`}>{rule.rule_type}</span>
                <span className="px-2 py-0.5 rounded-full bg-green-500/20 text-green-400 text-xs font-bold">{rule.link_count}</span>
              </div>
            ))}
            {(data.most_linked_rules || []).filter(r => r.link_count > 0).length === 0 && (
              <EmptyState isDarkMode={isDarkMode} message="No rules linked to investigations yet" small />
            )}
          </div>
        </div>

        {/* Detection Gaps */}
        <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            <FiAlertTriangle className="inline mr-2 text-red-500" size={14} />Detection Gaps (No Matching Rule)
          </h3>
          <div className="space-y-1 max-h-[300px] overflow-y-auto custom-scrollbar">
            {(data.detection_gaps || []).map(inv => (
              <div key={inv.id} onClick={() => navigate(`/investigations/${inv.id}`)}
                className={`flex items-center gap-3 p-2 rounded cursor-pointer transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}`}>
                <span className="px-1.5 py-0.5 rounded text-xs text-white" style={{ backgroundColor: SEVERITY_COLORS[inv.severity] || '#6b7280' }}>{inv.severity}</span>
                <span className={`text-sm flex-1 truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>#{inv.id} – {inv.title}</span>
                <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{inv.status}</span>
              </div>
            ))}
            {(data.detection_gaps || []).length === 0 && (
              <EmptyState isDarkMode={isDarkMode} message="All investigations have matching rules!" small />
            )}
          </div>
        </div>
      </div>

      {/* FP-Only Rules */}
      {(data.fp_only_rules || []).length > 0 && (
        <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            <FiFilter className="inline mr-2 text-yellow-500" size={14} />Tuning Candidates (Rules Matching Only False Positives)
          </h3>
          <div className="space-y-1">
            {data.fp_only_rules.map(rule => (
              <div key={rule.id} className={`flex items-center gap-3 p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                <span className={`text-sm ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{rule.name}</span>
                <span className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#252525] text-gray-300' : 'bg-gray-100 text-gray-600'}`}>{rule.rule_type}</span>
                <span className="text-xs text-yellow-500 ml-auto">{rule.fp_count} false positive(s)</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

// ─── Correlation Report Tab ───────────────────────────────────────────────────

function CorrelationReportTab({ isDarkMode }) {
  const navigate = useNavigate()
  const [filterType, setFilterType] = useState('tag')
  const [filterValue, setFilterValue] = useState('')
  const [activeFilter, setActiveFilter] = useState(null)

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['correlationReport', activeFilter],
    queryFn: () => {
      if (!activeFilter) return null
      return getCorrelationReport(activeFilter)
    },
    enabled: !!activeFilter,
    staleTime: 30000,
  })

  const handleGenerate = () => {
    if (!filterValue.trim()) {
      toast.error('Enter a filter value')
      return
    }
    setActiveFilter({ [filterType]: filterValue.trim() })
  }

  const handleExport = async (format) => {
    if (!activeFilter) return
    try {
      const response = await exportCorrelationReport({ ...activeFilter, format })
      const blob = new Blob([response.data], { type: format === 'json' ? 'application/json' : 'text/csv' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `correlation_report.${format}`
      a.click()
      URL.revokeObjectURL(url)
      toast.success(`Report exported as ${format.toUpperCase()}`)
    } catch (err) {
      toast.error('Export failed')
    }
  }

  return (
    <div className="space-y-4">
      {/* Generator */}
      <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
        <h3 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Generate Correlation Report</h3>
        <div className="flex gap-3 items-end">
          <div>
            <label className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Filter By</label>
            <select value={filterType} onChange={e => setFilterType(e.target.value)}
              className={`block mt-1 px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#252525] text-white border-[#333]' : 'bg-white border-gray-200'} border`}>
              <option value="tag">Tag</option>
              <option value="ioc">IOC</option>
              <option value="system">System</option>
            </select>
          </div>
          <div className="flex-1">
            <label className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Value</label>
            <input value={filterValue} onChange={e => setFilterValue(e.target.value)}
              placeholder={filterType === 'tag' ? 'e.g., apt29' : filterType === 'ioc' ? 'e.g., 185.220.101.34' : 'e.g., DC01-PROD'}
              onKeyDown={e => e.key === 'Enter' && handleGenerate()}
              className={`block mt-1 w-full px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#252525] text-white border-[#333]' : 'bg-white border-gray-200'} border`} />
          </div>
          <button onClick={handleGenerate} className="px-4 py-2 bg-teal-500 text-white rounded-lg text-sm font-medium hover:bg-teal-600 transition-colors">
            Generate
          </button>
        </div>
      </div>

      {isLoading && <LoadingState isDarkMode={isDarkMode} />}

      {data && (
        <div className="space-y-4">
          {/* Report Header */}
          <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
            <div className="flex items-center justify-between mb-3">
              <h3 className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Report: {filterType} = "{activeFilter?.[filterType]}"  •  {data.investigation_count} investigations
              </h3>
              <div className="flex gap-2">
                <button onClick={() => handleExport('csv')} className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1 ${isDarkMode ? 'bg-[#252525] text-gray-300 hover:bg-[#333]' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'}`}>
                  <FiDownload size={12} /> CSV
                </button>
                <button onClick={() => handleExport('json')} className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1 ${isDarkMode ? 'bg-[#252525] text-gray-300 hover:bg-[#333]' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'}`}>
                  <FiDownload size={12} /> JSON
                </button>
              </div>
            </div>

            <div className="grid grid-cols-4 gap-3">
              <div className={`p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>MITRE Techniques</p>
                <p className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{(data.mitre_techniques || []).length}</p>
              </div>
              <div className={`p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Unique IOCs</p>
                <p className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{(data.ioc_table || []).length}</p>
              </div>
              <div className={`p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Affected Systems</p>
                <p className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{(data.systems || []).length}</p>
              </div>
              <div className={`p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Tags</p>
                <p className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{(data.tags || []).length}</p>
              </div>
            </div>
          </div>

          {/* Investigations List */}
          <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
            <h4 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Linked Investigations</h4>
            <div className="space-y-1 max-h-[300px] overflow-y-auto custom-scrollbar">
              {(data.investigations || []).map(inv => (
                <div key={inv.id} onClick={() => navigate(`/investigations/${inv.id}`)}
                  className={`flex items-center gap-3 p-2 rounded cursor-pointer transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}`}>
                  <span className="px-1.5 py-0.5 rounded text-xs text-white" style={{ backgroundColor: SEVERITY_COLORS[inv.severity] || '#6b7280' }}>{inv.severity}</span>
                  <span className={`text-sm flex-1 truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>#{inv.id} – {inv.title}</span>
                  <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{inv.status}</span>
                  <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{inv.incident_type}</span>
                  <FiExternalLink size={12} className="text-teal-500" />
                </div>
              ))}
            </div>
          </div>

          {/* IOC Table */}
          {(data.ioc_table || []).length > 0 && (
            <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
              <h4 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Shared IOC Table</h4>
              <div className={`rounded border overflow-hidden ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                <table className="w-full text-sm">
                  <thead className={isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}>
                    <tr>
                      <th className={`text-left px-3 py-2 text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>IOC</th>
                      <th className={`text-left px-3 py-2 text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Type</th>
                      <th className={`text-center px-3 py-2 text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Count</th>
                      <th className={`text-left px-3 py-2 text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>First Seen</th>
                      <th className={`text-left px-3 py-2 text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Last Seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.ioc_table.map((entry, i) => (
                      <tr key={i} className={`border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
                        <td className="px-3 py-2"><code className={`text-xs ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>{entry.value}</code></td>
                        <td className="px-3 py-2 text-xs">{entry.type}</td>
                        <td className="px-3 py-2 text-center text-xs font-bold">{entry.count}</td>
                        <td className={`px-3 py-2 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{entry.first_seen ? new Date(entry.first_seen).toLocaleDateString() : '—'}</td>
                        <td className={`px-3 py-2 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{entry.last_seen ? new Date(entry.last_seen).toLocaleDateString() : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* MITRE Techniques & Systems */}
          <div className="grid grid-cols-2 gap-4">
            {(data.mitre_techniques || []).length > 0 && (
              <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
                <h4 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>MITRE ATT&CK Techniques</h4>
                <div className="flex gap-1 flex-wrap">
                  {data.mitre_techniques.map(t => (
                    <span key={t} className="px-2 py-1 bg-indigo-500/20 text-indigo-400 rounded text-xs font-mono">{t}</span>
                  ))}
                </div>
              </div>
            )}
            {(data.systems || []).length > 0 && (
              <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
                <h4 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Affected Systems</h4>
                <div className="flex gap-1 flex-wrap">
                  {data.systems.map(s => (
                    <span key={s} className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-blue-500/20 text-blue-400' : 'bg-blue-100 text-blue-700'}`}>{s}</span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {!activeFilter && !isLoading && (
        <EmptyState isDarkMode={isDarkMode} message={'Select a filter and click Generate to create a correlation report. Try tag="apt29" or system="DC01-PROD".'} />
      )}
    </div>
  )
}

// ─── Shared UI Components ─────────────────────────────────────────────────────

function StatCard({ isDarkMode, label, value, color = '' }) {
  return (
    <div className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
      <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{label}</p>
      <p className={`text-2xl font-bold ${color || (isDarkMode ? 'text-white' : 'text-gray-900')}`}>{value}</p>
    </div>
  )
}

function LoadingState({ isDarkMode }) {
  return (
    <div className="flex items-center justify-center py-16">
      <div className="text-center">
        <div className="spinner mb-4" />
        <p className={isDarkMode ? 'text-gray-400' : 'text-gray-500'}>Loading...</p>
      </div>
    </div>
  )
}

function EmptyState({ isDarkMode, message, small }) {
  return (
    <div className={`text-center ${small ? 'py-6' : 'py-12'}`}>
      <p className={`text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{message}</p>
    </div>
  )
}

// ─── Main CorrelationHub Component ────────────────────────────────────────────

export default function CorrelationHub() {
  const missionId = useMissionId()
  return <CorrelationHubScope key={missionId || 'global'} missionId={missionId} />
}

function CorrelationHubScope({ missionId }) {
  const [showGlobal, setShowGlobal] = useState(false)
  if (!missionId) return <GlobalCorrelationHub />
  return (
    <div className="space-y-4">
      <header className="card space-y-2">
        <h1 className="text-xl font-bold">Correlation Hub · {showGlobal ? 'Global' : `Workspace #${missionId}`}</h1>
        <p className="text-sm">{showGlobal
          ? 'Global correlations are not limited to the selected workspace.'
          : 'Compare this workspace’s investigations with investigations outside it.'}</p>
        <button type="button" className="btn-secondary" onClick={() => setShowGlobal(!showGlobal)}>
          {showGlobal ? 'Return to workspace correlations' : 'Show Global correlations (outside workspace)'}
        </button>
      </header>
      {showGlobal ? <GlobalCorrelationHub /> : <CrossWorkspaceIOCs key={missionId} missionId={missionId} />}
    </div>
  )
}

function GlobalCorrelationHub() {
  const { isDarkMode } = useTheme()
  const { aiEnabled } = useAIFeature()
  const [activeTab, setActiveTab] = useState('iocs')

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Correlation Hub</h2>
        <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
          Cross-investigation correlations, campaign clustering, MITRE mapping, and rule effectiveness
        </p>
      </div>

      {/* Tabs */}
      <div className={`border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <div className="flex gap-1 overflow-x-auto">
          {TABS.map(tab => {
            const Icon = tab.icon
            return (
              <button key={tab.id} onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-2 px-4 py-3 font-medium transition-colors relative whitespace-nowrap text-sm ${
                  activeTab === tab.id
                    ? (isDarkMode ? 'text-teal-500' : 'text-teal-600')
                    : (isDarkMode ? 'text-gray-400 hover:text-gray-300' : 'text-gray-600 hover:text-gray-900')
                }`}>
                <Icon size={16} />
                {tab.label}
                {activeTab === tab.id && <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-teal-500" />}
              </button>
            )
          })}
        </div>
      </div>

      {/* Tab Content */}
      {activeTab === 'iocs' && <IOCPivotTab isDarkMode={isDarkMode} />}
      {activeTab === 'campaigns' && <CampaignsTab isDarkMode={isDarkMode} />}
      {activeTab === 'leads' && (aiEnabled ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <CampaignClustersPanel />
          <BeaconingCandidatesPanel />
        </div>
      ) : (
        <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          Campaign clusters and C2 beaconing candidates are available when AI features are enabled by an administrator.
        </p>
      ))}
      {activeTab === 'mitre' && <MitreHeatmapTab isDarkMode={isDarkMode} />}
      {activeTab === 'assets' && <AssetRiskTab isDarkMode={isDarkMode} />}
      {activeTab === 'analytics' && <CorrelationAnalyticsTab isDarkMode={isDarkMode} />}
      {activeTab === 'effectiveness' && <RuleEffectivenessTab isDarkMode={isDarkMode} />}
      {activeTab === 'report' && <CorrelationReportTab isDarkMode={isDarkMode} />}
    </div>
  )
}
