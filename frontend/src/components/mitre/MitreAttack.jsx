import { useState, useMemo, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { useAIFeature } from '../../contexts/AIFeatureContext'
import toast from 'react-hot-toast'
import {
  FiSearch, FiRefreshCw, FiUpload, FiShield, FiTarget, FiUsers, FiBox,
  FiChevronRight, FiChevronDown, FiExternalLink, FiAlertTriangle,
  FiCheckCircle, FiXCircle, FiInfo, FiDatabase, FiClock, FiGrid,
  FiLayers, FiCrosshair, FiActivity, FiArrowLeft, FiFilter, FiDownload,
  FiZap, FiGlobe, FiBookOpen, FiFolder, FiShare2, FiEye, FiMap,
  FiFileText, FiTool, FiLink
} from 'react-icons/fi'
import {
  getMitreStatus, getMitreSyncHistory, syncMitreData, uploadMitreBundle,
  scanMitreDirectory, importMitreDirectory,
  searchMitreTechniques, getMitreTechnique, getMitreTechniqueGroups,
  getMitreTechniqueSoftware, getMitreTechniqueMitigations,
  getMitreTactics, searchMitreGroups, getMitreGroupProfile,
  getMitreGroupCoverage, searchMitreSoftware, getMitreCampaigns,
  getMitreCoverageReport, getWatchlist, addToWatchlist, removeFromWatchlist, getWatchlistAlerts,
  getMitreNavigatorExport, bulkAutoMapRules, getMitreTechniquePivot,
  aiSuggestRuleForTechnique,
} from '../../api/client'
import { AI_RULE_PREFILL_STORAGE_KEY } from '../security/RuleAIAssistant'

// Tactic color map for visual coding
const TACTIC_COLORS = {
  'reconnaissance': '#6366f1',
  'resource-development': '#8b5cf6',
  'initial-access': '#ef4444',
  'execution': '#f97316',
  'persistence': '#eab308',
  'privilege-escalation': '#84cc16',
  'defense-evasion': '#22c55e',
  'credential-access': '#14b8a6',
  'discovery': '#06b6d4',
  'lateral-movement': '#3b82f6',
  'collection': '#6366f1',
  'command-and-control': '#a855f7',
  'exfiltration': '#ec4899',
  'impact': '#f43f5e',
}

const TACTIC_SHORT_LABELS = {
  'reconnaissance': 'Recon',
  'resource-development': 'Res Dev',
  'initial-access': 'Init Access',
  'execution': 'Execution',
  'persistence': 'Persist',
  'privilege-escalation': 'Priv Esc',
  'defense-evasion': 'Def Evasion',
  'credential-access': 'Cred Access',
  'discovery': 'Discovery',
  'lateral-movement': 'Lat Move',
  'collection': 'Collection',
  'command-and-control': 'C2',
  'exfiltration': 'Exfil',
  'impact': 'Impact',
}

export default function MitreAttack() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const VALID_TABS = ['techniques', 'groups', 'software', 'campaigns', 'matrix', 'coverage', 'watchlist']
  const initialTab = VALID_TABS.includes(searchParams.get('tab')) ? searchParams.get('tab') : 'techniques'
  const [activeTab, setActiveTab] = useState(initialTab)
  const [selectedTechnique, setSelectedTechnique] = useState(null)
  const [selectedGroup, setSelectedGroup] = useState(null)
  const [techSearch, setTechSearch] = useState(searchParams.get('search') || '')
  const [groupSearch, setGroupSearch] = useState('')
  const [softwareSearch, setSoftwareSearch] = useState('')
  const [tacticFilter, setTacticFilter] = useState('')
  const [platformFilter, setPlatformFilter] = useState('')
  const [softwareTypeFilter, setSoftwareTypeFilter] = useState('')
  const [groupSort, setGroupSort] = useState('name')
  const [domainFilter, setDomainFilter] = useState('enterprise-attack')
  const [showSyncPanel, setShowSyncPanel] = useState(false)
  const [airgapDetected, setAirgapDetected] = useState(false)
  const [dirPath, setDirPath] = useState('/app/data/mitre/attack-stix-data')
  const [dirScanResult, setDirScanResult] = useState(null)
  const [watchlistNote, setWatchlistNote] = useState('')
  const [addingGroupId, setAddingGroupId] = useState(null)
  const [techPage, setTechPage] = useState(0)
  const [showPivot, setShowPivot] = useState(null)
  const TECH_PAGE_SIZE = 50

  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const inputBg = isDarkMode ? 'bg-[#1a1a1a] border-[#333] text-white' : 'bg-white border-gray-300 text-gray-900'
  const hoverBg = isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-600'

  // Honor ?tab=, ?search=, ?group= and ?technique= from deep links (e.g. Knowledge
  // Graph node double-click, correlation workspace), then clear them so they don't
  // override later manual tab changes.
  useEffect(() => {
    const tabParam = searchParams.get('tab')
    const searchParam = searchParams.get('search')
    const groupParam = searchParams.get('group')
    const techniqueParam = searchParams.get('technique')
    if (!tabParam && !searchParam && !groupParam && !techniqueParam) return
    if (tabParam && VALID_TABS.includes(tabParam)) setActiveTab(tabParam)
    if (searchParam) setTechSearch(searchParam)
    if (groupParam) { setSelectedGroup(groupParam); setActiveTab('groups') }
    if (techniqueParam) { setSelectedTechnique(techniqueParam); setActiveTab('techniques') }
    setSearchParams({}, { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams])

  // ── Queries ──
  const { data: status } = useQuery({ queryKey: ['mitre-status'], queryFn: getMitreStatus, staleTime: 60000 })
  const { data: tactics } = useQuery({
    queryKey: ['mitre-tactics', domainFilter],
    queryFn: () => getMitreTactics(domainFilter),
    staleTime: 300000,
  })
  const { data: techniques, isLoading: techLoading } = useQuery({
    queryKey: ['mitre-techniques', techSearch, tacticFilter, platformFilter, domainFilter],
    queryFn: () => searchMitreTechniques({
      q: techSearch, domain: domainFilter, tactic: tacticFilter || undefined,
      platform: platformFilter || undefined, limit: 2000,
    }),
    staleTime: 120000,
  })
  const { data: groups, isLoading: groupsLoading } = useQuery({
    queryKey: ['mitre-groups', groupSearch, domainFilter],
    queryFn: () => searchMitreGroups({ q: groupSearch, domain: domainFilter, limit: 300 }),
    staleTime: 120000,
    enabled: activeTab === 'groups' || activeTab === 'techniques' || activeTab === 'watchlist',
  })
  const { data: software } = useQuery({
    queryKey: ['mitre-software', softwareSearch, domainFilter],
    queryFn: () => searchMitreSoftware({ q: softwareSearch, domain: domainFilter, limit: 300 }),
    staleTime: 120000,
    enabled: activeTab === 'software',
  })
  const { data: campaigns } = useQuery({
    queryKey: ['mitre-campaigns', domainFilter],
    queryFn: () => getMitreCampaigns(domainFilter, 300),
    staleTime: 120000,
    enabled: activeTab === 'campaigns',
  })
  const { data: syncHistory } = useQuery({
    queryKey: ['mitre-sync-history'],
    queryFn: () => getMitreSyncHistory(20),
    staleTime: 30000,
    enabled: showSyncPanel,
  })

  // Group profile query
  const { data: groupProfile, isLoading: profileLoading, isError: profileError } = useQuery({
    queryKey: ['mitre-group-profile', selectedGroup],
    queryFn: () => getMitreGroupProfile(selectedGroup),
    enabled: !!selectedGroup,
    staleTime: 120000,
    retry: 1,
  })

  // Coverage query
  const { data: coverageData } = useQuery({
    queryKey: ['mitre-group-coverage', selectedGroup],
    queryFn: () => getMitreGroupCoverage(selectedGroup),
    enabled: !!selectedGroup,
    staleTime: 60000,
  })

  // Technique detail queries
  const { data: techniqueDetail } = useQuery({
    queryKey: ['mitre-technique', selectedTechnique],
    queryFn: () => getMitreTechnique(selectedTechnique),
    enabled: !!selectedTechnique,
    staleTime: 120000,
  })
  const { data: techGroups } = useQuery({
    queryKey: ['mitre-technique-groups', selectedTechnique],
    queryFn: () => getMitreTechniqueGroups(selectedTechnique),
    enabled: !!selectedTechnique,
    staleTime: 120000,
  })
  const { data: techSoftware } = useQuery({
    queryKey: ['mitre-technique-software', selectedTechnique],
    queryFn: () => getMitreTechniqueSoftware(selectedTechnique),
    enabled: !!selectedTechnique,
    staleTime: 120000,
  })
  const { data: techMitigations } = useQuery({
    queryKey: ['mitre-technique-mitigations', selectedTechnique],
    queryFn: () => getMitreTechniqueMitigations(selectedTechnique),
    enabled: !!selectedTechnique,
    staleTime: 120000,
  })

  // Technique Pivot query
  const { data: pivotData, isLoading: pivotLoading } = useQuery({
    queryKey: ['mitre-technique-pivot', showPivot],
    queryFn: () => getMitreTechniquePivot(showPivot),
    enabled: !!showPivot,
    staleTime: 60000,
  })

  // ── Mutations ──
  const syncMutation = useMutation({
    mutationFn: (domains) => syncMitreData(domains),
    onSuccess: (data) => {
      setAirgapDetected(false)
      toast.success('MITRE ATT&CK data synced successfully')
      qc.invalidateQueries({ queryKey: ['mitre'] })
      qc.invalidateQueries({ queryKey: ['mitre-sync-history'] })
    },
    onError: (err) => {
      const status = err.response?.status
      const detail = err.response?.data?.detail || err.message
      if (status === 503) {
        setAirgapDetected(true)
        toast.error('No internet access — use Upload STIX Bundle instead')
      } else {
        toast.error(`Sync failed: ${detail}`)
      }
    },
  })

  const uploadMutation = useMutation({
    mutationFn: (formData) => uploadMitreBundle(formData),
    onSuccess: () => {
      toast.success('STIX bundle uploaded successfully')
      qc.invalidateQueries({ queryKey: ['mitre'] })
      qc.invalidateQueries({ queryKey: ['mitre-sync-history'] })
    },
    onError: (err) => toast.error(`Upload failed: ${err.response?.data?.detail || err.message}`),
  })

  const dirScanMutation = useMutation({
    mutationFn: (path) => scanMitreDirectory(path),
    onSuccess: (data) => {
      setDirScanResult(data)
      if (data.bundles?.length > 0) {
        toast.success(`Found ${data.bundles.length} STIX bundle(s)`)
      } else {
        toast.error('No STIX bundles found in that directory')
      }
    },
    onError: (err) => toast.error(`Scan failed: ${err.response?.data?.detail || err.message}`),
  })

  const dirImportMutation = useMutation({
    mutationFn: (path) => importMitreDirectory(path),
    onSuccess: (data) => {
      const domains = Object.keys(data.results || {})
      toast.success(`Imported ${domains.length} domain(s): ${domains.join(', ')}`)
      setDirScanResult(null)
      qc.invalidateQueries({ queryKey: ['mitre'] })
      qc.invalidateQueries({ queryKey: ['mitre-sync-history'] })
    },
    onError: (err) => toast.error(`Import failed: ${err.response?.data?.detail || err.message}`),
  })

  const bulkMapMutation = useMutation({
    mutationFn: bulkAutoMapRules,
    onSuccess: (data) => {
      toast.success(`Mapped ${data.newly_mapped} rules (${data.still_unmapped} remain unmapped)`)
      qc.invalidateQueries({ queryKey: ['mitreCoverageReport'] })
    },
    onError: (err) => toast.error(`Bulk mapping failed: ${err.response?.data?.detail || err.message}`),
  })

  const handleUpload = (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    const fd = new FormData()
    fd.append('file', file)
    fd.append('domain', domainFilter)
    uploadMutation.mutate(fd)
    e.target.value = ''
  }

  const handleNavigatorExport = async () => {
    try {
      const data = await getMitreNavigatorExport(domainFilter)
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `metis-mitre-coverage-${domainFilter}.json`
      a.click()
      URL.revokeObjectURL(url)
      toast.success('Navigator layer exported')
    } catch (err) {
      toast.error('Export failed: ' + (err.response?.data?.detail || err.message))
    }
  }

  const hasData = status?.stats?.techniques > 0

  // Filtered software with type filter
  const filteredSoftware = useMemo(() => {
    if (!software) return []
    if (!softwareTypeFilter) return software
    return software.filter(s => s.software_type === softwareTypeFilter)
  }, [software, softwareTypeFilter])

  // Sorted groups
  const sortedGroups = useMemo(() => {
    if (!groups) return []
    const g = [...groups]
    if (groupSort === 'name') g.sort((a, b) => a.name.localeCompare(b.name))
    else if (groupSort === 'aliases') g.sort((a, b) => (b.aliases?.length || 0) - (a.aliases?.length || 0))
    return g
  }, [groups, groupSort])

  // ── Tab Content ──
  const TABS = [
    { id: 'techniques', label: 'Techniques', icon: FiCrosshair, count: status?.stats?.techniques },
    { id: 'groups', label: 'Threat Groups', icon: FiUsers, count: status?.stats?.groups },
    { id: 'software', label: 'Software', icon: FiBox, count: status?.stats?.software },
    { id: 'campaigns', label: 'Campaigns', icon: FiActivity, count: status?.stats?.campaigns },
    { id: 'matrix', label: 'Matrix View', icon: FiGrid },
    { id: 'coverage', label: 'Coverage', icon: FiShield },
    { id: 'watchlist', label: 'Watchlist', icon: FiAlertTriangle },
  ]

  // ════════════════════════════════════════
  // TECHNIQUE DETAIL PANEL
  // ════════════════════════════════════════
  const TechniqueDetail = () => {
    if (!techniqueDetail) return null
    const t = techniqueDetail
    return (
      <div className={`border rounded-xl p-6 ${cardBg}`}>
        <div className="flex items-center justify-between mb-4">
          <button onClick={() => setSelectedTechnique(null)}
            className={`flex items-center gap-1 text-sm ${textSecondary} hover:text-teal-400`}>
            <FiArrowLeft size={14} /> Back
          </button>
          <div className="flex items-center gap-3">
            <button onClick={() => setShowPivot(t.attack_id)}
              className="flex items-center gap-1 text-sm text-blue-400 hover:text-blue-300">
              <FiLink size={12} /> Pivot View
            </button>
            {t.url && (
              <a href={t.url} target="_blank" rel="noopener noreferrer"
                className="flex items-center gap-1 text-sm text-teal-400 hover:text-teal-300">
                View on ATT&CK <FiExternalLink size={12} />
              </a>
            )}
            <button onClick={() => navigate(`/knowledge-graph?center_type=mitre_technique&center_id=${encodeURIComponent(t.attack_id)}&depth=2`)}
              className="flex items-center gap-1 text-sm text-purple-400 hover:text-purple-300">
              <FiShare2 size={12} /> Graph
            </button>
          </div>
        </div>
        <h2 className={`text-2xl font-bold ${textPrimary} mb-1`}>{t.attack_id} — {t.name}</h2>
        <div className="flex flex-wrap gap-2 mb-4">
          {(t.tactic_ids || []).map(tac => (
            <span key={tac} className="px-2 py-0.5 rounded text-xs font-medium text-white"
              style={{ backgroundColor: TACTIC_COLORS[tac] || '#6b7280' }}>
              {tac.replace(/-/g, ' ')}
            </span>
          ))}
          {(t.platforms || []).map(p => (
            <span key={p} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#1a1a1a] text-gray-300' : 'bg-gray-100 text-gray-700'}`}>{p}</span>
          ))}
          {t.is_subtechnique && <span className="px-2 py-0.5 rounded text-xs bg-blue-500/20 text-blue-400">Sub-technique of {t.parent_id}</span>}
          {t.deprecated && <span className="px-2 py-0.5 rounded text-xs bg-red-500/20 text-red-400">Deprecated</span>}
        </div>
        {t.description && (
          <div className="mb-4">
            <h3 className={`text-sm font-semibold mb-1 ${textSecondary}`}>Description</h3>
            <p className={`text-sm ${textSecondary} whitespace-pre-wrap max-h-60 overflow-y-auto`}>{t.description?.substring(0, 2000)}</p>
          </div>
        )}
        {t.detection && (
          <div className="mb-4">
            <h3 className="text-sm font-semibold mb-1 text-orange-400">Detection Guidance</h3>
            <p className={`text-sm ${textSecondary} whitespace-pre-wrap max-h-40 overflow-y-auto`}>{t.detection?.substring(0, 1500)}</p>
          </div>
        )}

        {/* Related groups */}
        {techGroups?.length > 0 && (
          <div className="mb-4">
            <h3 className={`text-sm font-semibold mb-2 ${textSecondary}`}>
              <FiUsers className="inline mr-1" />Used By ({techGroups.length} groups)
            </h3>
            <div className="flex flex-wrap gap-1.5">
              {techGroups.map(g => (
                <button key={g.attack_id} onClick={() => { setSelectedGroup(g.attack_id); setSelectedTechnique(null); setActiveTab('groups') }}
                  className="px-2 py-1 rounded text-xs bg-purple-500/20 text-purple-300 hover:bg-purple-500/30 transition">
                  {g.name} ({g.attack_id})
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Related software */}
        {techSoftware?.length > 0 && (
          <div className="mb-4">
            <h3 className={`text-sm font-semibold mb-2 ${textSecondary}`}>
              <FiBox className="inline mr-1" />Software ({techSoftware.length})
            </h3>
            <div className="flex flex-wrap gap-1.5">
              {techSoftware.map(s => (
                <span key={s.attack_id} className="px-2 py-1 rounded text-xs bg-cyan-500/20 text-cyan-300">
                  {s.name} ({s.attack_id})
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Mitigations */}
        {techMitigations?.length > 0 && (
          <div className="mb-4">
            <h3 className={`text-sm font-semibold mb-2 ${textSecondary}`}>
              <FiShield className="inline mr-1" />Mitigations ({techMitigations.length})
            </h3>
            <div className="space-y-1">
              {techMitigations.map(m => (
                <div key={m.attack_id} className={`px-3 py-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                  <span className="text-xs font-mono text-teal-400 mr-2">{m.attack_id}</span>
                  <span className={`text-sm ${textPrimary}`}>{m.name}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    )
  }

  // ════════════════════════════════════════
  // GROUP PROFILE PANEL
  // ════════════════════════════════════════
  const GroupProfile = () => {
    if (profileLoading) return <div className={`text-center py-8 ${textSecondary}`}>Loading profile...</div>
    if (profileError) return (
      <div className={`text-center py-8 ${textSecondary}`}>
        <p className="text-red-400 mb-2">Failed to load group profile</p>
        <button onClick={() => setSelectedGroup(null)} className="text-sm text-teal-400 hover:underline">Back to Groups</button>
      </div>
    )
    if (!groupProfile) return null
    const { group, techniques: gTechs, indirect_techniques, software: gSw, campaigns: gCamps } = groupProfile
    return (
      <div className={`border rounded-xl p-6 ${cardBg}`}>
        <div className="flex items-center justify-between mb-4">
          <button onClick={() => setSelectedGroup(null)}
            className={`flex items-center gap-1 text-sm ${textSecondary} hover:text-teal-400`}>
            <FiArrowLeft size={14} /> Back to Groups
          </button>
          <div className="flex items-center gap-3">
            {group.url && (
              <a href={group.url} target="_blank" rel="noopener noreferrer"
                className="flex items-center gap-1 text-sm text-teal-400 hover:text-teal-300">
                View on ATT&CK <FiExternalLink size={12} />
              </a>
            )}
            <button onClick={() => navigate(`/knowledge-graph?center_type=threat_actor&center_id=${encodeURIComponent(group.attack_id)}&depth=2`)}
              className="flex items-center gap-1 text-sm text-purple-400 hover:text-purple-300">
              <FiShare2 size={12} /> View in Graph
            </button>
          </div>
        </div>
        <h2 className={`text-2xl font-bold ${textPrimary} mb-1`}>{group.name}</h2>
        <p className="text-sm text-teal-400 font-mono mb-2">{group.attack_id}</p>
        {group.aliases?.length > 0 && (
          <div className="flex flex-wrap gap-1.5 mb-3">
            {group.aliases.map(a => (
              <span key={a} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#1e1e1e] text-gray-300' : 'bg-gray-100 text-gray-700'}`}>{a}</span>
            ))}
          </div>
        )}
        {group.description && (
          <p className={`text-sm ${textSecondary} mb-4 max-h-40 overflow-y-auto whitespace-pre-wrap`}>{group.description?.substring(0, 2000)}</p>
        )}

        {/* Coverage Analysis */}
        {coverageData && (
          <div className={`border rounded-lg p-4 mb-4 ${isDarkMode ? 'border-[#333] bg-[#1a1a1a]' : 'border-gray-200 bg-gray-50'}`}>
            <h3 className={`text-sm font-semibold mb-2 flex items-center gap-1 ${textPrimary}`}>
              <FiTarget size={14} /> Detection Coverage
            </h3>
            <div className="grid grid-cols-4 gap-3">
              <div className="text-center">
                <div className={`text-2xl font-bold ${textPrimary}`}>{coverageData.total_techniques}</div>
                <div className={`text-xs ${textSecondary}`}>Total TTPs</div>
              </div>
              <div className="text-center">
                <div className="text-2xl font-bold text-green-400">{coverageData.covered_by_rules}</div>
                <div className={`text-xs ${textSecondary}`}>Have Rules</div>
              </div>
              <div className="text-center">
                <div className="text-2xl font-bold text-blue-400">{coverageData.covered_by_hunts}</div>
                <div className={`text-xs ${textSecondary}`}>Have Hunts</div>
              </div>
              <div className="text-center">
                <div className="text-2xl font-bold text-red-400">{coverageData.gaps}</div>
                <div className={`text-xs ${textSecondary}`}>Gaps</div>
              </div>
            </div>
            <div className="mt-2">
              <div className={`w-full rounded-full h-2 ${isDarkMode ? 'bg-[#333]' : 'bg-gray-200'}`}>
                <div className="bg-green-500 h-2 rounded-full transition-all"
                  style={{ width: `${coverageData.coverage_percent || 0}%` }} />
              </div>
              <p className={`text-xs mt-1 ${textSecondary}`}>{coverageData.coverage_percent}% detection coverage</p>
            </div>
          </div>
        )}

        {/* Stats */}
        <div className="grid grid-cols-3 gap-3 mb-4">
          <div className={`border rounded-lg p-3 text-center ${cardBg}`}>
            <FiCrosshair className="mx-auto mb-1 text-orange-400" size={18} />
            <div className={`text-xl font-bold ${textPrimary}`}>{groupProfile.technique_count}</div>
            <div className={`text-xs ${textSecondary}`}>Techniques</div>
          </div>
          <div className={`border rounded-lg p-3 text-center ${cardBg}`}>
            <FiBox className="mx-auto mb-1 text-cyan-400" size={18} />
            <div className={`text-xl font-bold ${textPrimary}`}>{groupProfile.software_count}</div>
            <div className={`text-xs ${textSecondary}`}>Software</div>
          </div>
          <div className={`border rounded-lg p-3 text-center ${cardBg}`}>
            <FiActivity className="mx-auto mb-1 text-purple-400" size={18} />
            <div className={`text-xl font-bold ${textPrimary}`}>{groupProfile.campaign_count}</div>
            <div className={`text-xs ${textSecondary}`}>Campaigns</div>
          </div>
        </div>

        {/* Direct Techniques */}
        {gTechs?.length > 0 && (
          <div className="mb-4">
            <h3 className={`text-sm font-semibold mb-2 ${textPrimary}`}>
              Direct Techniques ({gTechs.length})
            </h3>
            <div className="max-h-60 overflow-y-auto space-y-1">
              {gTechs.map(t => (
                <button key={t.attack_id} onClick={() => { setSelectedTechnique(t.attack_id); setSelectedGroup(null); setActiveTab('techniques') }}
                  className={`w-full text-left px-3 py-1.5 rounded text-sm ${hoverBg} transition flex items-center gap-2`}>
                  <span className="font-mono text-teal-400 w-24 flex-shrink-0">{t.attack_id}</span>
                  <span className={textPrimary}>{t.name}</span>
                  <div className="flex gap-1 ml-auto">
                    {(t.tactic_ids || []).map(tac => (
                      <span key={tac} className="px-1.5 py-0.5 rounded text-[9px] font-medium text-white"
                        style={{ backgroundColor: TACTIC_COLORS[tac] || '#6b7280' }}>
                        {TACTIC_SHORT_LABELS[tac] || tac}
                      </span>
                    ))}
                  </div>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Indirect Techniques (via software) */}
        {indirect_techniques?.length > 0 && (
          <div className="mb-4">
            <h3 className={`text-sm font-semibold mb-2 ${textPrimary}`}>
              Via Software ({indirect_techniques.length})
            </h3>
            <div className="max-h-40 overflow-y-auto space-y-1">
              {indirect_techniques.map(t => (
                <button key={t.attack_id} onClick={() => { setSelectedTechnique(t.attack_id); setSelectedGroup(null); setActiveTab('techniques') }}
                  className={`w-full text-left px-3 py-1.5 rounded text-sm ${hoverBg} transition flex items-center gap-2`}>
                  <span className="font-mono text-cyan-400 w-24 flex-shrink-0">{t.attack_id}</span>
                  <span className={textPrimary}>{t.name}</span>
                  {t.via_software && <span className="text-xs text-cyan-400 ml-auto">via {t.via_software}</span>}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Software */}
        {gSw?.length > 0 && (
          <div className="mb-4">
            <h3 className={`text-sm font-semibold mb-2 ${textPrimary}`}>
              <FiBox className="inline mr-1" />Software Used ({gSw.length})
            </h3>
            <div className="flex flex-wrap gap-1.5">
              {gSw.map(s => (
                <span key={s.attack_id} className="px-2 py-1 rounded text-xs bg-cyan-500/20 text-cyan-300">
                  {s.name} ({s.attack_id}) — {s.software_type}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Campaigns */}
        {gCamps?.length > 0 && (
          <div className="mb-4">
            <h3 className={`text-sm font-semibold mb-2 ${textPrimary}`}>
              <FiActivity className="inline mr-1" />Campaigns ({gCamps.length})
            </h3>
            <div className="space-y-1">
              {gCamps.map(c => (
                <div key={c.attack_id} className={`px-3 py-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                  <span className="text-xs font-mono text-purple-400 mr-2">{c.attack_id}</span>
                  <span className={`text-sm ${textPrimary}`}>{c.name}</span>
                  {c.first_seen && <span className={`text-xs ml-2 ${textSecondary}`}>({c.first_seen} — {c.last_seen || 'present'})</span>}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    )
  }

  // ════════════════════════════════════════
  // MATRIX VIEW
  // ════════════════════════════════════════
  const MatrixView = () => {
    if (!tactics?.length || !techniques?.length) return <div className={`text-center py-8 ${textSecondary}`}>Loading matrix... (Sync data first)</div>
    const tacticOrder = ['reconnaissance', 'resource-development', 'initial-access', 'execution',
      'persistence', 'privilege-escalation', 'defense-evasion', 'credential-access',
      'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact']
    const sortedTactics = tactics.sort((a, b) => tacticOrder.indexOf(a.shortname) - tacticOrder.indexOf(b.shortname))
    const techByTactic = {}
    sortedTactics.forEach(t => { techByTactic[t.shortname] = [] })
    techniques.forEach(t => {
      (t.tactic_ids || []).forEach(tid => {
        if (techByTactic[tid]) techByTactic[tid].push(t)
      })
    })

    return (
      <div className="overflow-x-auto">
        <div className="inline-flex gap-1 min-w-max">
          {sortedTactics.map(tac => (
            <div key={tac.attack_id} className="w-44 flex-shrink-0">
              <div className="px-2 py-2 rounded-t-lg text-center text-xs font-bold text-white mb-1"
                style={{ backgroundColor: TACTIC_COLORS[tac.shortname] || '#6b7280' }}>
                {tac.name}
                <div className="text-[10px] font-normal opacity-70 mt-0.5">
                  {(techByTactic[tac.shortname] || []).length} techniques
                </div>
              </div>
              <div className="space-y-0.5 max-h-[60vh] overflow-y-auto custom-scrollbar">
                {(techByTactic[tac.shortname] || []).map(tech => (
                  <button key={tech.attack_id}
                    onClick={() => { setSelectedTechnique(tech.attack_id); setActiveTab('techniques') }}
                    className={`w-full text-left px-1.5 py-1 rounded text-[10px] leading-tight border ${cardBg} ${hoverBg} transition group`}
                    title={`${tech.attack_id} — ${tech.name}`}>
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-teal-400">{tech.attack_id}</span>
                      {tech.is_subtechnique && <span className="text-[8px] text-gray-500">sub</span>}
                    </div>
                    <span className={`${textPrimary} line-clamp-1`}>{tech.name}</span>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    )
  }

  // ════════════════════════════════════════
  // SYNC PANEL (Admin)
  // ════════════════════════════════════════
  const SyncPanel = () => (
    <div className={`border rounded-xl p-5 mb-4 ${cardBg}`}>
      <div className="flex items-center justify-between mb-4">
        <h3 className={`text-lg font-semibold ${textPrimary}`}>
          <FiDatabase className="inline mr-2" />MITRE ATT&CK Data Management
        </h3>
        <button onClick={() => setShowSyncPanel(false)} className={`text-sm ${textSecondary} hover:text-red-400`}>Close</button>
      </div>

      {/* Current Status */}
      {status?.sync_status?.length > 0 ? (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-4">
          {status.sync_status.map(s => (
            <div key={s.domain} className={`border rounded-lg p-3 ${isDarkMode ? 'border-[#333] bg-[#1a1a1a]' : 'border-gray-200 bg-gray-50'}`}>
              <div className="flex items-center justify-between mb-1">
                <span className={`text-sm font-medium ${textPrimary}`}>{s.domain}</span>
                <span className={`text-xs px-1.5 py-0.5 rounded ${s.status === 'success' ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'}`}>{s.status}</span>
              </div>
              <div className={`text-xs ${textSecondary}`}>
                v{s.version} • {s.techniques_count} techniques • {s.groups_count} groups
              </div>
              <div className={`text-xs ${textSecondary} mt-1`}>
                <FiClock className="inline mr-1" size={10} />
                {s.synced_at ? new Date(s.synced_at).toLocaleString() : 'Never'}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className={`border rounded-lg p-4 mb-4 text-center ${isDarkMode ? 'border-yellow-500/30 bg-yellow-500/10' : 'border-yellow-300 bg-yellow-50'}`}>
          <FiAlertTriangle className="mx-auto mb-2 text-yellow-400" size={24} />
          <p className={`text-sm ${textPrimary}`}>No MITRE ATT&CK data loaded yet</p>
          <p className={`text-xs ${textSecondary}`}>Upload a STIX bundle or sync from GitHub to load ATT&CK data</p>
        </div>
      )}

      {/* Airgap Warning */}
      {airgapDetected && (
        <div className={`border rounded-lg p-4 mb-4 ${isDarkMode ? 'border-orange-500/30 bg-orange-500/10' : 'border-orange-300 bg-orange-50'}`}>
          <div className="flex items-start gap-3">
            <FiAlertTriangle className="text-orange-400 mt-0.5 flex-shrink-0" size={18} />
            <div>
              <p className={`text-sm font-medium ${textPrimary}`}>Airgapped Environment Detected</p>
              <p className={`text-xs ${textSecondary} mt-1`}>
                This system has no internet access. Clone or download the STIX data repo from
                <span className="font-mono text-orange-400 ml-1">github.com/mitre-attack/attack-stix-data</span>
                {' '}on a connected machine, copy it to this system, then use <strong>Import from Directory</strong> or <strong>Upload STIX Bundle</strong> below.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Sync Actions */}
      <div className="flex flex-wrap gap-3 mb-4">
        <label className="flex items-center gap-2 px-4 py-2 rounded-lg bg-purple-500 text-white hover:bg-purple-600 cursor-pointer transition text-sm">
          <FiUpload size={14} /> Upload STIX Bundle
          <input type="file" accept=".json" onChange={handleUpload} className="hidden" />
        </label>
        {!airgapDetected && (
          <>
            <button onClick={() => syncMutation.mutate(['enterprise-attack'])}
              disabled={syncMutation.isPending}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-teal-500 text-white hover:bg-teal-600 disabled:opacity-50 transition text-sm">
              <FiRefreshCw size={14} className={syncMutation.isPending ? 'animate-spin' : ''} />
              {syncMutation.isPending ? 'Syncing...' : 'Sync Enterprise'}
            </button>
            <button onClick={() => syncMutation.mutate(['enterprise-attack', 'ics-attack'])}
              disabled={syncMutation.isPending}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-500 text-white hover:bg-blue-600 disabled:opacity-50 transition text-sm">
              <FiRefreshCw size={14} className={syncMutation.isPending ? 'animate-spin' : ''} />
              {syncMutation.isPending ? 'Syncing...' : 'Sync Enterprise + ICS'}
            </button>
          </>
        )}
        {user?.is_admin && (
          <button onClick={() => bulkMapMutation.mutate()}
            disabled={bulkMapMutation.isPending}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-orange-500 text-white hover:bg-orange-600 disabled:opacity-50 transition text-sm"
            title="Scan all security rules without MITRE mappings and auto-extract technique IDs">
            <FiZap size={14} className={bulkMapMutation.isPending ? 'animate-spin' : ''} />
            {bulkMapMutation.isPending ? 'Mapping...' : 'Bulk Map Unmapped Rules'}
          </button>
        )}
      </div>

      {/* Directory Import */}
      <div className={`border rounded-lg p-4 mb-4 ${isDarkMode ? 'border-[#333] bg-[#1a1a1a]' : 'border-gray-200 bg-gray-50'}`}>
        <h4 className={`text-sm font-semibold mb-2 ${textPrimary}`}>
          <FiFolder className="inline mr-2" size={14} />Import from Cloned Repo Directory
        </h4>
        <p className={`text-xs ${textSecondary} mb-3`}>
          Clone <span className="font-mono">mitre-attack/attack-stix-data</span> via git, copy to the server, and point to the repo folder.
          The default path maps to the Docker volume at <span className="font-mono">/app/data/mitre/</span>.
        </p>
        <div className="flex gap-2 mb-3">
          <input
            type="text"
            value={dirPath}
            onChange={e => { setDirPath(e.target.value); setDirScanResult(null) }}
            placeholder="/app/data/mitre/attack-stix-data"
            className={`flex-1 border rounded-lg px-3 py-2 text-sm ${inputBg}`}
          />
          <button
            onClick={() => dirScanMutation.mutate(dirPath)}
            disabled={dirScanMutation.isPending || !dirPath.trim()}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-500 text-white hover:bg-indigo-600 disabled:opacity-50 transition text-sm whitespace-nowrap"
          >
            <FiSearch size={14} className={dirScanMutation.isPending ? 'animate-pulse' : ''} />
            {dirScanMutation.isPending ? 'Scanning...' : 'Scan'}
          </button>
        </div>

        {/* Scan Results */}
        {dirScanResult?.bundles?.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center gap-2 flex-wrap">
              {dirScanResult.bundles.map(b => (
                <span key={b.domain} className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full ${isDarkMode ? 'bg-indigo-500/20 text-indigo-300' : 'bg-indigo-100 text-indigo-700'}`}>
                  <FiCheckCircle size={11} /> {b.domain} v{b.version} ({b.object_count.toLocaleString()} objects)
                </span>
              ))}
            </div>
            <button
              onClick={() => dirImportMutation.mutate(dirPath)}
              disabled={dirImportMutation.isPending}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-green-500 text-white hover:bg-green-600 disabled:opacity-50 transition text-sm"
            >
              <FiDownload size={14} className={dirImportMutation.isPending ? 'animate-spin' : ''} />
              {dirImportMutation.isPending ? 'Importing...' : `Import ${dirScanResult.bundles.length} Bundle(s)`}
            </button>
          </div>
        )}
        {dirScanResult?.bundles?.length === 0 && (
          <p className="text-xs text-red-400">No STIX bundles found. Ensure the directory contains enterprise-attack/enterprise-attack.json etc.</p>
        )}
      </div>

      {/* Sync History */}
      {syncHistory?.length > 0 && (
        <div>
          <h4 className={`text-sm font-semibold mb-2 ${textSecondary}`}>Sync History</h4>
          <div className="max-h-40 overflow-y-auto space-y-1">
            {syncHistory.map(h => (
              <div key={h.id} className={`flex items-center gap-3 px-3 py-1.5 rounded text-xs ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                {h.status === 'success' ? <FiCheckCircle className="text-green-400" size={12} /> : <FiXCircle className="text-red-400" size={12} />}
                <span className={textSecondary}>{h.synced_at ? new Date(h.synced_at).toLocaleString() : ''}</span>
                <span className={textPrimary}>{h.domain} v{h.version}</span>
                <span className={textSecondary}>{h.techniques_count}T / {h.groups_count}G / {h.relationships_count}R</span>
                {h.error && <span className="text-red-400 truncate max-w-xs">{h.error}</span>}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )

  // ════════════════════════════════════════
  // MAIN RENDER
  // ════════════════════════════════════════
  return (
    <div className="space-y-4">
      {/* Pivot Panel Modal */}
      {showPivot && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm"
          onClick={() => setShowPivot(null)}>
          <div className={`w-full max-w-3xl max-h-[80vh] overflow-y-auto rounded-xl border shadow-2xl ${isDarkMode ? 'bg-[#0f0f0f] border-[#2a2a2a]' : 'bg-white border-gray-200'} p-6`}
            onClick={e => e.stopPropagation()}>
            {pivotLoading ? (
              <div className={`text-center py-8 ${textSecondary}`}>Loading cross-references...</div>
            ) : !pivotData?.technique ? (
              <div className={`text-center py-8 ${textSecondary}`}>Technique not found</div>
            ) : (
              <>
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h3 className={`text-lg font-bold ${textPrimary}`}>
                      <span className="text-teal-400 font-mono mr-2">{pivotData.technique.attack_id}</span>
                      {pivotData.technique.name}
                    </h3>
                    <p className={`text-sm ${textSecondary}`}>Cross-entity usage across METIS</p>
                  </div>
                  <button onClick={() => setShowPivot(null)} className={`text-sm ${textSecondary} hover:text-red-400`}>✕</button>
                </div>
                <div className="grid grid-cols-4 gap-3 mb-4">
                  {[
                    { label: 'Investigations', count: pivotData.counts?.investigations || 0, color: 'text-blue-400', icon: FiFileText },
                    { label: 'Rules', count: pivotData.counts?.rules || 0, color: 'text-green-400', icon: FiShield },
                    { label: 'Hunt Ops', count: pivotData.counts?.hunts || 0, color: 'text-orange-400', icon: FiTarget },
                    { label: 'Groups', count: pivotData.counts?.groups || 0, color: 'text-purple-400', icon: FiUsers },
                  ].map((s, i) => {
                    const Icon = s.icon
                    return (
                      <div key={i} className={`p-3 rounded-lg border text-center ${cardBg}`}>
                        <Icon className={`mx-auto mb-1 ${s.color}`} size={16} />
                        <div className={`text-xl font-bold ${s.color}`}>{s.count}</div>
                        <div className={`text-[10px] ${textSecondary}`}>{s.label}</div>
                      </div>
                    )
                  })}
                </div>
                {pivotData.investigations?.length > 0 && (
                  <div className="mb-4">
                    <h4 className={`text-sm font-semibold mb-2 ${textPrimary}`}>Investigations ({pivotData.investigations.length})</h4>
                    <div className="space-y-1 max-h-40 overflow-y-auto">
                      {pivotData.investigations.map(inv => (
                        <button key={inv.id} onClick={() => { setShowPivot(null); navigate(`/investigations/${inv.id}`) }}
                          className={`w-full text-left px-3 py-2 rounded text-sm ${hoverBg} flex items-center gap-2 transition`}>
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                            inv.severity === 'critical' ? 'bg-red-500/20 text-red-400' :
                            inv.severity === 'high' ? 'bg-orange-500/20 text-orange-400' :
                            'bg-blue-500/20 text-blue-400'
                          }`}>{inv.severity}</span>
                          <span className={textPrimary}>{inv.title}</span>
                          <span className={`text-xs ml-auto ${textSecondary}`}>{inv.status}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}
                {pivotData.rules?.length > 0 && (
                  <div className="mb-4">
                    <h4 className={`text-sm font-semibold mb-2 ${textPrimary}`}>Detection Rules ({pivotData.rules.length})</h4>
                    <div className="space-y-1 max-h-40 overflow-y-auto">
                      {pivotData.rules.map(r => (
                        <div key={r.id} className={`px-3 py-2 rounded text-sm ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'} flex items-center gap-2`}>
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                            r.severity === 'critical' ? 'bg-red-500/20 text-red-400' :
                            r.severity === 'high' ? 'bg-orange-500/20 text-orange-400' :
                            'bg-green-500/20 text-green-400'
                          }`}>{r.severity || r.rule_type}</span>
                          <span className={textPrimary}>{r.name}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {pivotData.hunts?.length > 0 && (
                  <div className="mb-4">
                    <h4 className={`text-sm font-semibold mb-2 ${textPrimary}`}>Hunt Operations ({pivotData.hunts.length})</h4>
                    <div className="space-y-1 max-h-32 overflow-y-auto">
                      {pivotData.hunts.map(h => (
                        <div key={h.id} className={`px-3 py-2 rounded text-sm ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'} flex items-center gap-2`}>
                          <FiTarget size={12} className="text-orange-400" />
                          <span className={textPrimary}>{h.name}</span>
                          <span className={`text-xs ml-auto ${textSecondary}`}>{h.status}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {pivotData.groups?.length > 0 && (
                  <div>
                    <h4 className={`text-sm font-semibold mb-2 ${textPrimary}`}>Threat Groups ({pivotData.groups.length})</h4>
                    <div className="flex flex-wrap gap-1.5">
                      {pivotData.groups.map(g => (
                        <button key={g.attack_id}
                          onClick={() => { setShowPivot(null); setSelectedGroup(g.attack_id); setActiveTab('groups') }}
                          className="px-2 py-1 rounded text-xs bg-purple-500/20 text-purple-300 hover:bg-purple-500/30 transition">
                          {g.name} ({g.attack_id})
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className={`text-2xl font-bold ${textPrimary}`}>MITRE ATT&CK</h1>
          <p className={`text-sm ${textSecondary}`}>
            Knowledge base with {status?.stats?.techniques || 0} techniques, {status?.stats?.groups || 0} groups, {status?.stats?.software || 0} software
          </p>
        </div>
        <div className="flex items-center gap-2">
          {/* Domain Selector */}
          <select value={domainFilter} onChange={e => { setDomainFilter(e.target.value); setSelectedTechnique(null); setSelectedGroup(null); setTechPage(0) }}
            className={`rounded-lg px-3 py-2 text-sm border ${inputBg}`}>
            <option value="enterprise-attack">Enterprise</option>
            <option value="ics-attack">ICS</option>
            <option value="mobile-attack">Mobile</option>
          </select>
          {hasData && (
            <button onClick={handleNavigatorExport}
              className={`flex items-center gap-1.5 px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'border-[#333] text-gray-300 hover:bg-[#1a1a1a]' : 'border-gray-200 text-gray-700 hover:bg-gray-50'} transition`}
              title="Export as ATT&CK Navigator JSON layer">
              <FiMap size={14} /> Navigator Export
            </button>
          )}
          {user?.is_admin && (
            <button onClick={() => setShowSyncPanel(!showSyncPanel)}
              className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-teal-500 text-white hover:bg-teal-600 transition text-sm">
              <FiDatabase size={14} /> {showSyncPanel ? 'Hide' : 'Admin Sync'}
            </button>
          )}
        </div>
      </div>

      {/* Sync Panel */}
      {showSyncPanel && user?.is_admin && <SyncPanel />}

      {/* No Data Warning */}
      {!hasData && !showSyncPanel && (
        <div className={`border rounded-xl p-6 text-center ${isDarkMode ? 'border-yellow-500/30 bg-yellow-500/10' : 'border-yellow-300 bg-yellow-50'}`}>
          <FiAlertTriangle className="mx-auto mb-2 text-yellow-400" size={32} />
          <h3 className={`text-lg font-semibold mb-1 ${textPrimary}`}>No MITRE ATT&CK Data</h3>
          <p className={`text-sm mb-3 ${textSecondary}`}>
            Ask an admin to sync MITRE ATT&CK data from the Admin Sync panel, or upload a STIX JSON bundle.
          </p>
        </div>
      )}

      {/* Tab navigation */}
      {hasData && (
        <>
          <div className={`flex gap-1 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'} overflow-x-auto`}>
            {TABS.map(tab => {
              const Icon = tab.icon
              return (
                <button key={tab.id} onClick={() => { setActiveTab(tab.id); setSelectedTechnique(null); setSelectedGroup(null) }}
                  className={`flex items-center gap-1.5 px-4 py-2.5 text-sm font-medium whitespace-nowrap transition border-b-2 ${
                    activeTab === tab.id
                      ? 'border-teal-400 text-teal-400'
                      : `border-transparent ${textSecondary} hover:text-teal-400`
                  }`}>
                  <Icon size={15} />
                  {tab.label}
                  {tab.count != null && <span className={`text-xs px-1.5 rounded-full ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-100'}`}>{tab.count}</span>}
                </button>
              )
            })}
          </div>

          {/* ── TECHNIQUES TAB ── */}
          {activeTab === 'techniques' && (
            selectedTechnique ? <TechniqueDetail /> : (
              <div>
                {/* Filters */}
                <div className="flex flex-wrap gap-2 mb-3">
                  <div className="relative flex-1 min-w-[200px]">
                    <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={14} />
                    <input type="text" value={techSearch} onChange={e => { setTechSearch(e.target.value); setTechPage(0) }}
                      placeholder="Search by ID or name (e.g. T1059 or PowerShell)..."
                      className={`w-full pl-9 pr-3 py-2 rounded-lg text-sm border ${inputBg}`} />
                  </div>
                  <select value={tacticFilter} onChange={e => { setTacticFilter(e.target.value); setTechPage(0) }}
                    className={`rounded-lg px-3 py-2 text-sm border ${inputBg}`}>
                    <option value="">All Tactics</option>
                    {(tactics || []).map(t => (
                      <option key={t.shortname} value={t.shortname}>{t.name}</option>
                    ))}
                  </select>
                  <select value={platformFilter} onChange={e => { setPlatformFilter(e.target.value); setTechPage(0) }}
                    className={`rounded-lg px-3 py-2 text-sm border ${inputBg}`}>
                    <option value="">All Platforms</option>
                    {Object.entries({
                      'Operating Systems': ['Windows', 'Linux', 'macOS'],
                      'Cloud': ['Azure AD', 'Google Workspace', 'Office 365', 'SaaS', 'IaaS'],
                      'Other': ['Network', 'Containers', 'PRE'],
                    }).map(([group, platforms]) => (
                      <optgroup key={group} label={group}>
                        {platforms.map(p => <option key={p} value={p}>{p}</option>)}
                      </optgroup>
                    ))}
                  </select>
                </div>
                {/* Results */}
                <div className={`border rounded-xl overflow-hidden ${cardBg}`}>
                  <div className="max-h-[65vh] overflow-y-auto">
                    {techLoading ? (
                      <div className={`text-center py-8 ${textSecondary}`}>Loading techniques...</div>
                    ) : techniques?.length === 0 ? (
                      <div className={`text-center py-8 ${textSecondary}`}>No techniques found</div>
                    ) : (
                      <table className="w-full">
                        <thead className={`sticky top-0 ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                          <tr className={`text-xs ${textSecondary} border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                            <th className="text-left px-3 py-2 w-28">ID</th>
                            <th className="text-left px-3 py-2">Name</th>
                            <th className="text-left px-3 py-2 w-64">Tactics</th>
                            <th className="text-left px-3 py-2 w-40">Platforms</th>
                            <th className="text-left px-3 py-2 w-10"></th>
                          </tr>
                        </thead>
                        <tbody>
                          {techniques?.slice(techPage * TECH_PAGE_SIZE, (techPage + 1) * TECH_PAGE_SIZE).map(t => (
                            <tr key={t.attack_id}
                              onClick={() => setSelectedTechnique(t.attack_id)}
                              className={`cursor-pointer ${hoverBg} border-b ${isDarkMode ? 'border-[#1a1a1a]' : 'border-gray-100'} transition`}>
                              <td className={`px-3 py-2 font-mono text-sm text-teal-400 ${t.is_subtechnique ? 'pl-7' : ''}`}>
                                {t.is_subtechnique && <span className="text-gray-500 mr-1">↳</span>}
                                {t.attack_id}
                              </td>
                              <td className={`px-3 py-2 text-sm ${textPrimary} ${t.is_subtechnique ? 'opacity-80' : ''}`}>{t.name}</td>
                              <td className="px-3 py-2">
                                <div className="flex flex-wrap gap-1">
                                  {(t.tactic_ids || []).map(tac => (
                                    <span key={tac} className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium text-white"
                                      style={{ backgroundColor: TACTIC_COLORS[tac] || '#6b7280' }}>
                                      <span className="w-1.5 h-1.5 rounded-full bg-white/40" />
                                      {TACTIC_SHORT_LABELS[tac] || tac}
                                    </span>
                                  ))}
                                </div>
                              </td>
                              <td className={`px-3 py-2 text-xs ${textSecondary}`}>
                                {(t.platforms || []).slice(0, 3).join(', ')}
                                {(t.platforms || []).length > 3 && <span> +{t.platforms.length - 3}</span>}
                              </td>
                              <td className="px-3 py-1">
                                <button onClick={(e) => { e.stopPropagation(); setShowPivot(t.attack_id) }}
                                  className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-200'} transition`}
                                  title="View cross-references">
                                  <FiLink size={12} className="text-blue-400" />
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                  {/* Pagination */}
                  {techniques?.length > 0 && (
                    <div className={`flex items-center justify-between px-3 py-2 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                      <span className={`text-xs ${textSecondary}`}>
                        {Math.min(techPage * TECH_PAGE_SIZE + 1, techniques.length)}–{Math.min((techPage + 1) * TECH_PAGE_SIZE, techniques.length)} of {techniques.length}
                        {techniques.length >= 2000 && <span className="text-yellow-500 ml-1">(limit reached — refine search)</span>}
                        {(tacticFilter || platformFilter) && (
                          <span className="ml-2 opacity-70">
                            {tacticFilter && `Tactic: ${tacticFilter}`}
                            {tacticFilter && platformFilter && ' · '}
                            {platformFilter && `Platform: ${platformFilter}`}
                          </span>
                        )}
                      </span>
                      {techniques.length > TECH_PAGE_SIZE && (
                        <div className="flex items-center gap-1">
                          <button disabled={techPage === 0} onClick={() => setTechPage(p => p - 1)}
                            className={`px-2 py-1 rounded text-xs ${techPage === 0 ? 'opacity-30 cursor-default' : isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-600'}`}>Prev</button>
                          <button disabled={(techPage + 1) * TECH_PAGE_SIZE >= techniques.length} onClick={() => setTechPage(p => p + 1)}
                            className={`px-2 py-1 rounded text-xs ${(techPage + 1) * TECH_PAGE_SIZE >= techniques.length ? 'opacity-30 cursor-default' : isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-600'}`}>Next</button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )
          )}

          {/* ── GROUPS TAB ── */}
          {activeTab === 'groups' && (
            selectedGroup ? <GroupProfile /> : (
              <div>
                <div className="flex gap-2 mb-3">
                  <div className="relative flex-1">
                    <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={14} />
                    <input type="text" value={groupSearch} onChange={e => setGroupSearch(e.target.value)}
                      placeholder="Search groups by name or alias (e.g. APT29, Cozy Bear)..."
                      className={`w-full pl-9 pr-3 py-2 rounded-lg text-sm border ${inputBg}`} />
                  </div>
                  <select value={groupSort} onChange={e => setGroupSort(e.target.value)}
                    className={`rounded-lg px-3 py-2 text-sm border ${inputBg}`}>
                    <option value="name">Sort: Name</option>
                    <option value="aliases">Sort: Most Aliases</option>
                  </select>
                </div>
                {groups?.length >= 300 && (
                  <p className={`text-xs text-yellow-500 mb-2`}>Showing maximum 300 groups — refine your search to find more</p>
                )}
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {groupsLoading ? (
                    <div className={`col-span-full text-center py-8 ${textSecondary}`}>Loading groups...</div>
                  ) : sortedGroups?.length === 0 ? (
                    <div className={`col-span-full text-center py-8 ${textSecondary}`}>No groups found</div>
                  ) : sortedGroups?.map(g => (
                    <button key={g.attack_id} onClick={() => setSelectedGroup(g.attack_id)}
                      className={`text-left border rounded-xl p-4 ${cardBg} ${hoverBg} transition`}>
                      <div className="flex items-center justify-between mb-1">
                        <span className={`font-semibold ${textPrimary}`}>{g.name}</span>
                        <span className="text-xs font-mono text-teal-400">{g.attack_id}</span>
                      </div>
                      {g.aliases?.length > 0 && (
                        <div className="flex flex-wrap gap-1 mb-2">
                          {g.aliases.slice(0, 4).map(a => (
                            <span key={a} className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#1e1e1e] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>{a}</span>
                          ))}
                          {g.aliases.length > 4 && <span className={`text-[10px] ${textSecondary}`}>+{g.aliases.length - 4} more</span>}
                        </div>
                      )}
                      <p className={`text-xs ${textSecondary} line-clamp-2`}>{g.description?.substring(0, 150)}</p>
                    </button>
                  ))}
                </div>
              </div>
            )
          )}

          {/* ── SOFTWARE TAB ── */}
          {activeTab === 'software' && (
            <div>
              <div className="flex gap-2 mb-3">
                <div className="relative flex-1">
                  <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={14} />
                  <input type="text" value={softwareSearch} onChange={e => setSoftwareSearch(e.target.value)}
                    placeholder="Search software (e.g. Cobalt Strike, Mimikatz)..."
                    className={`w-full pl-9 pr-3 py-2 rounded-lg text-sm border ${inputBg}`} />
                </div>
                <div className={`flex rounded-lg border overflow-hidden ${isDarkMode ? 'border-[#333]' : 'border-gray-300'}`}>
                  {[{ value: '', label: 'All' }, { value: 'malware', label: 'Malware' }, { value: 'tool', label: 'Tools' }].map(opt => (
                    <button key={opt.value} onClick={() => setSoftwareTypeFilter(opt.value)}
                      className={`px-3 py-2 text-sm transition ${softwareTypeFilter === opt.value
                        ? 'bg-teal-500 text-white'
                        : isDarkMode ? 'bg-[#1a1a1a] text-gray-300 hover:bg-[#2a2a2a]' : 'bg-white text-gray-700 hover:bg-gray-50'
                      }`}>{opt.label}</button>
                  ))}
                </div>
              </div>
              <div className={`border rounded-xl overflow-hidden ${cardBg}`}>
                <div className="max-h-[65vh] overflow-y-auto">
                  <table className="w-full">
                    <thead className={`sticky top-0 ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                      <tr className={`text-xs ${textSecondary} border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                        <th className="text-left px-3 py-2 w-24">ID</th>
                        <th className="text-left px-3 py-2">Name</th>
                        <th className="text-left px-3 py-2 w-24">Type</th>
                        <th className="text-left px-3 py-2 w-40">Platforms</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredSoftware?.map(s => (
                        <tr key={s.attack_id} className={`${hoverBg} border-b ${isDarkMode ? 'border-[#1a1a1a]' : 'border-gray-100'}`}>
                          <td className="px-3 py-2 font-mono text-sm text-cyan-400">{s.attack_id}</td>
                          <td className={`px-3 py-2 text-sm ${textPrimary}`}>
                            {s.name}
                            {s.aliases?.length > 1 && (
                              <span className={`text-xs ml-2 ${textSecondary}`}>
                                aka {s.aliases.filter(a => a !== s.name).slice(0, 2).join(', ')}
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            <span className={`text-xs px-1.5 py-0.5 rounded ${
                              s.software_type === 'malware' ? 'bg-red-500/20 text-red-400' : 'bg-blue-500/20 text-blue-400'
                            }`}>{s.software_type}</span>
                          </td>
                          <td className={`px-3 py-2 text-xs ${textSecondary}`}>
                            {(s.platforms || []).slice(0, 3).join(', ')}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {filteredSoftware?.length > 0 && (
                  <div className={`px-3 py-2 border-t text-xs ${textSecondary} ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                    {filteredSoftware.length} {softwareTypeFilter || 'software'} items
                    {software?.length >= 300 && !softwareTypeFilter && <span className="text-yellow-500 ml-1">(limit reached)</span>}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ── CAMPAIGNS TAB ── */}
          {activeTab === 'campaigns' && (
            <div className={`border rounded-xl overflow-hidden ${cardBg}`}>
              <div className="max-h-[65vh] overflow-y-auto">
                <table className="w-full">
                  <thead className={`sticky top-0 ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                    <tr className={`text-xs ${textSecondary} border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                      <th className="text-left px-3 py-2 w-24">ID</th>
                      <th className="text-left px-3 py-2">Name</th>
                      <th className="text-left px-3 py-2 w-32">First Seen</th>
                      <th className="text-left px-3 py-2 w-32">Last Seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {campaigns?.map(c => (
                      <tr key={c.attack_id} className={`${hoverBg} border-b ${isDarkMode ? 'border-[#1a1a1a]' : 'border-gray-100'}`}>
                        <td className="px-3 py-2 font-mono text-sm text-purple-400">{c.attack_id}</td>
                        <td className={`px-3 py-2 text-sm ${textPrimary}`}>{c.name}</td>
                        <td className={`px-3 py-2 text-xs ${textSecondary}`}>{c.first_seen || '—'}</td>
                        <td className={`px-3 py-2 text-xs ${textSecondary}`}>{c.last_seen || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* ── MATRIX TAB ── */}
          {activeTab === 'matrix' && <MatrixView />}

          {/* ── COVERAGE TAB (C2) ── */}
          {activeTab === 'coverage' && (
            <CoverageTab isDarkMode={isDarkMode} cardBg={cardBg} textPrimary={textPrimary} textSecondary={textSecondary}
              hoverBg={hoverBg} domainFilter={domainFilter} navigate={navigate}
              onTechniqueClick={(id) => { setSelectedTechnique(id); setActiveTab('techniques') }}
              onPivotClick={(id) => setShowPivot(id)} />
          )}

          {/* ── WATCHLIST TAB (D3) ── */}
          {activeTab === 'watchlist' && (
            <WatchlistTab isDarkMode={isDarkMode} cardBg={cardBg} textPrimary={textPrimary} textSecondary={textSecondary}
              hoverBg={hoverBg} user={user} groups={groups} groupSearch={groupSearch}
              setGroupSearch={setGroupSearch} watchlistNote={watchlistNote} setWatchlistNote={setWatchlistNote}
              addingGroupId={addingGroupId} setAddingGroupId={setAddingGroupId} />
          )}
        </>
      )}
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════
// COVERAGE TAB SUB-COMPONENT (C2)
// ═══════════════════════════════════════════════════════════════
const GENERATOR_RULE_TYPES_D8 = ['sigma', 'suricata', 'yara', 'elastic', 'splunk']

function CoverageTab({ isDarkMode, cardBg, textPrimary, textSecondary, hoverBg, domainFilter, navigate, onTechniqueClick, onPivotClick }) {
  const { aiEnabled } = useAIFeature()
  const [suggestTechnique, setSuggestTechnique] = useState(null) // { technique_id, name }
  const { data: report, isLoading } = useQuery({
    queryKey: ['mitreCoverageReport', domainFilter],
    queryFn: () => getMitreCoverageReport(domainFilter),
  })

  if (isLoading) return <div className={`text-sm ${textSecondary} animate-pulse p-4`}>Loading coverage report...</div>
  if (!report) return <div className={`text-sm ${textSecondary} p-4`}>No coverage data available.</div>

  const { summary, tactic_breakdown, coverage_gaps, total_gap_count } = report

  return (
    <div className="space-y-4">
      {/* Summary Cards */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        {[
          { label: 'Total Techniques', value: summary?.total_techniques || 0, color: 'text-teal-400' },
          { label: 'Covered', value: summary?.covered_techniques || 0, color: 'text-green-500' },
          { label: 'Coverage %', value: `${summary?.coverage_pct || 0}%`, color: (summary?.coverage_pct || 0) >= 50 ? 'text-green-500' : 'text-yellow-500' },
          { label: 'By Rules', value: summary?.covered_by_rules || 0, color: 'text-blue-400' },
          { label: 'Gaps', value: summary?.total_gaps || 0, color: 'text-red-500' },
        ].map((s, i) => (
          <div key={i} className={`p-4 rounded-lg border ${cardBg}`}>
            <p className={`text-xs ${textSecondary}`}>{s.label}</p>
            <p className={`text-2xl font-bold ${s.color}`}>{s.value}</p>
          </div>
        ))}
      </div>

      {/* Tactic Breakdown */}
      {tactic_breakdown && tactic_breakdown.length > 0 && (
        <div className={`p-4 rounded-lg border ${cardBg}`}>
          <h4 className={`font-semibold mb-3 ${textPrimary}`}>Coverage by Tactic</h4>
          <div className="space-y-2">
            {tactic_breakdown.map((t, i) => {
              const pct = t.total > 0 ? Math.round((t.covered / t.total) * 100) : 0
              return (
                <div key={t.tactic_id}>
                  <div className="flex items-center justify-between mb-1">
                    <div className="flex items-center gap-2">
                      <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: TACTIC_COLORS[t.tactic_id] || '#6b7280' }} />
                      <span className={`text-sm ${textPrimary}`}>{t.tactic}</span>
                    </div>
                    <span className={`text-xs ${textSecondary}`}>{t.covered}/{t.total} ({pct}%)</span>
                  </div>
                  <div className={`h-2 rounded-full ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-200'}`}>
                    <div className={`h-full rounded-full transition-all ${
                      pct >= 75 ? 'bg-green-500' : pct >= 40 ? 'bg-yellow-500' : 'bg-red-500'
                    }`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Coverage Gaps — clickable */}
      {coverage_gaps && coverage_gaps.length > 0 && (
        <div className={`p-4 rounded-lg border ${cardBg}`}>
          <h4 className={`font-semibold mb-3 ${textPrimary} flex items-center gap-2`}>
            <FiAlertTriangle className="text-red-500" size={16} />
            Uncovered Techniques ({total_gap_count || coverage_gaps.length})
            {total_gap_count > coverage_gaps.length && (
              <span className={`text-xs font-normal ${textSecondary}`}>showing {coverage_gaps.length} of {total_gap_count}</span>
            )}
          </h4>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2 max-h-96 overflow-y-auto">
            {coverage_gaps.map((gap) => (
              <button key={gap.technique_id} onClick={() => onTechniqueClick?.(gap.technique_id)}
                className={`text-left text-sm p-2 rounded ${isDarkMode ? 'bg-[#0a0a0a] hover:bg-[#1a1a1a]' : 'bg-gray-50 hover:bg-gray-100'} border ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'} transition group`}>
                <div className="flex items-center justify-between">
                  <span className="font-mono text-purple-400">{gap.technique_id}</span>
                  <span className="flex items-center gap-1.5">
                    {aiEnabled && (
                      <FiZap size={10} className="text-teal-400 opacity-0 group-hover:opacity-100 cursor-pointer transition"
                        onClick={(e) => { e.stopPropagation(); setSuggestTechnique({ technique_id: gap.technique_id, name: gap.name }) }}
                        title="Suggest rule for this technique" />
                    )}
                    <FiLink size={10} className="text-blue-400 opacity-0 group-hover:opacity-100 cursor-pointer transition"
                      onClick={(e) => { e.stopPropagation(); onPivotClick?.(gap.technique_id) }}
                      title="Pivot view" />
                  </span>
                </div>
                <span className={`${textSecondary}`}>{gap.name || ''}</span>
                {gap.tactic_ids?.length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-1">
                    {gap.tactic_ids.slice(0, 3).map(tac => (
                      <span key={tac} className="text-[9px] px-1 py-0.5 rounded text-white"
                        style={{ backgroundColor: TACTIC_COLORS[tac] || '#6b7280' }}>
                        {TACTIC_SHORT_LABELS[tac] || tac}
                      </span>
                    ))}
                  </div>
                )}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* D8: AI-suggest-rule-for-uncovered-MITRE-technique */}
      <SuggestRuleForTechniqueModal
        technique={suggestTechnique}
        onClose={() => setSuggestTechnique(null)}
        navigate={navigate}
        isDarkMode={isDarkMode}
      />
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════
// D8: SUGGEST-RULE-FOR-TECHNIQUE MODAL (Coverage Tab)
// ═══════════════════════════════════════════════════════════════
function SuggestRuleForTechniqueModal({ technique, onClose, navigate, isDarkMode }) {
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)
  const [ruleType, setRuleType] = useState('sigma')

  const runSuggest = async (type) => {
    if (!technique) return
    setLoading(true)
    setError(null)
    try {
      const res = await aiSuggestRuleForTechnique({ technique_id: technique.technique_id, rule_type: type })
      if (res.generated) setResult(res)
      else setError(res.error || 'Failed to generate a rule for this technique')
    } catch (e) {
      setError(e?.response?.data?.detail || e.message || 'Failed to generate a rule for this technique')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (technique) {
      setResult(null)
      setError(null)
      runSuggest(ruleType)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [technique])

  if (!technique) return null

  const handleCreateRule = () => {
    if (!result?.generated) return
    try {
      sessionStorage.setItem(AI_RULE_PREFILL_STORAGE_KEY, JSON.stringify(result.generated))
    } catch { /* sessionStorage unavailable — navigation still works, just without prefill */ }
    onClose()
    navigate('/rules?ai_prefill=1')
  }

  return (
    <div className="fixed inset-0 bg-black/50 z-50 flex items-center justify-center p-4" onClick={onClose}>
      <div
        className={`w-full max-w-2xl max-h-[85vh] overflow-y-auto rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className={`flex items-center justify-between p-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div>
            <h3 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Suggest Rule for {technique.technique_id}
            </h3>
            <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{technique.name}</p>
          </div>
          <button onClick={onClose} className="p-2 text-gray-400 hover:text-red-400"><FiXCircle size={18} /></button>
        </div>

        <div className="p-4 space-y-3">
          <div className="flex flex-wrap gap-2">
            {GENERATOR_RULE_TYPES_D8.map(t => (
              <button
                key={t}
                onClick={() => { setRuleType(t); runSuggest(t) }}
                disabled={loading}
                className={`px-3 py-1 rounded-full text-xs font-medium border transition-all ${
                  ruleType === t
                    ? 'bg-teal-500/20 text-teal-400 border-teal-500/40 ring-1 ring-teal-400'
                    : isDarkMode ? 'text-gray-500 bg-[#0f0f0f] border-[#2a2a2a] hover:text-gray-300' : 'text-gray-500 bg-gray-100 border-gray-200 hover:text-gray-700'
                }`}
              >
                {t}
              </button>
            ))}
          </div>

          {loading && (
            <div className="flex items-center gap-2 text-sm text-teal-400 py-6 justify-center">
              <FiRefreshCw className="animate-spin" size={16} /> Generating rule for {technique.technique_id}...
            </div>
          )}

          {error && !loading && (
            <div className="flex items-start gap-2 p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">
              <FiAlertTriangle size={16} className="flex-shrink-0 mt-0.5" />
              <span className="whitespace-pre-wrap">{error}</span>
            </div>
          )}

          {result?.generated && !loading && (
            <div className={`rounded-lg border overflow-hidden ${isDarkMode ? 'bg-[#161b22] border-teal-500/20' : 'bg-teal-50/50 border-teal-200'}`}>
              <div className={`px-4 py-2.5 border-b ${isDarkMode ? 'border-teal-500/20' : 'border-teal-200'}`}>
                <span className={`text-sm font-semibold ${isDarkMode ? 'text-teal-300' : 'text-teal-700'}`}>{result.generated.name}</span>
                <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{result.generated.description}</p>
              </div>

              {/* Same syntax-validation display pattern as Generate */}
              {result.validation && (
                <div className={`px-4 py-2 border-b text-xs flex items-start gap-2 ${
                  result.validation.valid
                    ? (isDarkMode ? 'bg-green-500/10 border-teal-500/20 text-green-400' : 'bg-green-50 border-teal-200 text-green-700')
                    : (isDarkMode ? 'bg-red-500/10 border-teal-500/20 text-red-400' : 'bg-red-50 border-teal-200 text-red-700')
                }`}>
                  {result.validation.valid
                    ? <FiCheckCircle size={14} className="flex-shrink-0 mt-0.5" />
                    : <FiAlertTriangle size={14} className="flex-shrink-0 mt-0.5" />}
                  <div>
                    <span className="font-semibold">
                      {result.validation.valid ? 'Syntax: Valid' : `Syntax: ${result.validation.errors.length} error(s) found — review before use`}
                    </span>
                    {!result.validation.valid && result.validation.errors.length > 0 && (
                      <ul className="mt-1 list-disc list-inside space-y-0.5">
                        {result.validation.errors.map((e, i) => <li key={i}>{e}</li>)}
                      </ul>
                    )}
                  </div>
                </div>
              )}

              <div className="px-4 py-3 space-y-2 text-sm max-h-[240px] overflow-y-auto">
                <div className="flex flex-wrap gap-1.5">
                  <span className="px-2 py-0.5 rounded text-xs font-medium bg-teal-500/20 text-teal-400">{result.generated.rule_type}</span>
                  {result.generated.mitre_techniques?.map(t => (
                    <span key={t} className="px-1.5 py-0.5 rounded text-xs font-mono bg-purple-500/15 text-purple-300">{t}</span>
                  ))}
                </div>
                <pre className={`text-xs p-3 rounded-lg overflow-x-auto max-h-[160px] ${isDarkMode ? 'bg-[#0d1117] text-gray-300' : 'bg-gray-900 text-gray-200'}`}>
                  {result.generated.rule_content}
                </pre>
              </div>

              <div className={`flex items-center gap-2 px-4 py-3 border-t ${isDarkMode ? 'border-teal-500/20' : 'border-teal-200'}`}>
                <button
                  onClick={handleCreateRule}
                  className="flex-1 flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold bg-teal-500 text-white hover:bg-teal-600 transition-colors"
                >
                  <FiExternalLink size={14} /> Load into Rule Editor
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}


function WatchlistTab({ isDarkMode, cardBg, textPrimary, textSecondary, hoverBg, user, groups, groupSearch, setGroupSearch, watchlistNote, setWatchlistNote, addingGroupId, setAddingGroupId }) {
  const qc = useQueryClient()

  const { data: watchlist, isLoading: loadingWatchlist } = useQuery({
    queryKey: ['mitreWatchlist'],
    queryFn: getWatchlist,
  })

  const { data: alerts } = useQuery({
    queryKey: ['mitreWatchlistAlerts'],
    queryFn: getWatchlistAlerts,
  })

  const addMutation = useMutation({
    mutationFn: ({ group_attack_id, group_name }) => addToWatchlist(group_attack_id, group_name, watchlistNote),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['mitreWatchlist'] })
      qc.invalidateQueries({ queryKey: ['mitreWatchlistAlerts'] })
      toast.success('Added to watchlist')
      setAddingGroupId(null)
      setWatchlistNote('')
    },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to add'),
  })

  const removeMutation = useMutation({
    mutationFn: (group_attack_id) => removeFromWatchlist(group_attack_id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['mitreWatchlist'] })
      qc.invalidateQueries({ queryKey: ['mitreWatchlistAlerts'] })
      toast.success('Removed from watchlist')
    },
  })

  const watchedIds = new Set((watchlist || []).map(w => w.group_attack_id))

  return (
    <div className="space-y-4">
      {/* Alerts Banner */}
      {alerts && alerts.length > 0 && (
        <div className={`p-4 rounded-lg border border-red-500/30 ${isDarkMode ? 'bg-red-950/20' : 'bg-red-50'}`}>
          <h4 className="font-semibold text-red-500 flex items-center gap-2 mb-2">
            <FiAlertTriangle size={16} /> Coverage Alerts ({alerts.length})
          </h4>
          <div className="space-y-2">
            {alerts.map((a) => (
              <div key={a.group_attack_id || a.group_name} className={`text-sm p-2 rounded ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-white'} border ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                <span className="font-medium text-red-400">{a.group_name}</span>
                <span className={` ml-2 ${textSecondary}`}>— {a.gap_count} uncovered technique(s)</span>
                {a.gap_techniques && (
                  <div className="flex flex-wrap gap-1 mt-1">
                    {a.gap_techniques.slice(0, 8).map((t, j) => (
                      <span key={j} className="text-xs font-mono px-1.5 py-0.5 rounded bg-red-500/10 text-red-400">{t}</span>
                    ))}
                    {a.gap_techniques.length > 8 && <span className={`text-xs ${textSecondary}`}>+{a.gap_techniques.length - 8} more</span>}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Current Watchlist */}
      <div className={`p-4 rounded-lg border ${cardBg}`}>
        <h4 className={`font-semibold mb-3 ${textPrimary}`}>Watched Threat Groups ({watchlist?.length || 0})</h4>
        {loadingWatchlist ? (
          <p className={`text-sm ${textSecondary} animate-pulse`}>Loading watchlist...</p>
        ) : watchlist && watchlist.length > 0 ? (
          <div className="space-y-2">
            {watchlist.map((w) => (
              <div key={w.group_attack_id} className={`flex items-center justify-between p-3 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#0a0a0a]' : 'border-gray-100 bg-gray-50'}`}>
                <div>
                  <span className={`font-medium ${textPrimary}`}>{w.group_name}</span>
                  <span className="ml-2 text-xs font-mono text-purple-400">{w.group_attack_id}</span>
                  {w.notes && <p className={`text-xs ${textSecondary} mt-0.5`}>{w.notes}</p>}
                  {w.coverage && (
                    <div className="flex items-center gap-3 mt-1 text-xs">
                      <span className="text-green-500">{w.coverage.covered} covered</span>
                      <span className="text-red-500">{w.coverage.gaps} gaps</span>
                      <span className={textSecondary}>{w.coverage.total} total techniques</span>
                    </div>
                  )}
                </div>
                <button onClick={() => removeMutation.mutate(w.group_attack_id)}
                  disabled={removeMutation.isPending}
                  className="text-red-500 hover:text-red-400 text-sm px-3 py-1 rounded border border-red-500/30 hover:bg-red-500/10">
                  Remove
                </button>
              </div>
            ))}
          </div>
        ) : (
          <p className={`text-sm ${textSecondary}`}>No groups on watchlist. Search below to add groups.</p>
        )}
      </div>

      {/* Add Group to Watchlist */}
      <div className={`p-4 rounded-lg border ${cardBg}`}>
        <h4 className={`font-semibold mb-3 ${textPrimary}`}>Add Group to Watchlist</h4>
        <div className="flex gap-2 mb-3">
          <div className="relative flex-1">
            <FiSearch className={`absolute left-3 top-2.5 ${textSecondary}`} size={14} />
            <input type="text" value={groupSearch} onChange={(e) => setGroupSearch(e.target.value)}
              placeholder="Search threat groups..."
              className={`w-full pl-9 pr-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-200 text-gray-900'}`}
            />
          </div>
        </div>
        {groups && groups.length > 0 && (
          <div className="max-h-60 overflow-y-auto space-y-1">
            {groups.filter(g => !watchedIds.has(g.attack_id)).slice(0, 20).map((g) => (
              <div key={g.attack_id} className={`flex items-center justify-between p-2 rounded ${hoverBg} border ${isDarkMode ? 'border-[#1a1a1a]' : 'border-gray-100'}`}>
                <div>
                  <span className={`font-medium text-sm ${textPrimary}`}>{g.name}</span>
                  <span className="ml-2 text-xs font-mono text-purple-400">{g.attack_id}</span>
                </div>
                {addingGroupId === g.attack_id ? (
                  <div className="flex items-center gap-2">
                    <input type="text" value={watchlistNote} onChange={(e) => setWatchlistNote(e.target.value)}
                      placeholder="Note (optional)"
                      className={`text-xs px-2 py-1 rounded border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-200'}`}
                    />
                    <button onClick={() => addMutation.mutate({ group_attack_id: g.attack_id, group_name: g.name })}
                      disabled={addMutation.isPending}
                      className="text-xs px-2 py-1 rounded bg-teal-600 text-white hover:bg-teal-500">
                      {addMutation.isPending ? '...' : 'Add'}
                    </button>
                    <button onClick={() => { setAddingGroupId(null); setWatchlistNote('') }}
                      className={`text-xs ${textSecondary} hover:text-red-400`}>Cancel</button>
                  </div>
                ) : (
                  <button onClick={() => setAddingGroupId(g.attack_id)}
                    className="text-xs px-2 py-1 rounded border border-teal-500/30 text-teal-500 hover:bg-teal-500/10">
                    + Watch
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
