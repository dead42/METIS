import React, { useContext, useState, useRef, useEffect, useDeferredValue, useMemo, Fragment } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useParams, useNavigate, useLocation, useSearchParams, Link } from 'react-router-dom'
import FirstVisitHint from '../common/FirstVisitHint'
import {
  FiPlus, FiSearch, FiCrosshair, FiChevronLeft, FiShare2,
  FiTarget, FiShield, FiFileText, FiMap, FiLink, FiMessageSquare,
  FiEye, FiEdit2, FiTrash2, FiX, FiAlertTriangle,
  FiUser, FiChevronRight, FiBookOpen,
  FiLayers, FiGlobe, FiDatabase, FiActivity, FiHash, FiList,
  FiServer, FiCheckCircle, FiXCircle, FiHelpCircle, FiZap,
  FiDownload, FiUpload, FiPaperclip, FiUsers, FiClock,
  FiBarChart2, FiSave, FiCopy, FiChevronDown, FiChevronUp,
  FiCalendar, FiRefreshCw, FiAward, FiClipboard, FiPhone, FiMail,
  FiGrid, FiFile, FiImage, FiSend, FiExternalLink, FiGitBranch, FiBookmark
} from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { useAIFeature } from '../../contexts/AIFeatureContext'
import toast from 'react-hot-toast'
import { getAnalystName } from '../../utils/analysts'
import { useConfirm } from '../../hooks/useConfirm'
import HuntCreationWizard from './HuntCreationWizard'
import { useMissionId, useMissionNavigate, useMissionScope, withMission } from '../missions/missionScope'
import { LinkRecordToMission, MissionRecordLabel, WorkListScope } from '../missions/MissionRecordControls'
import { workListScopeFilters } from '../missions/workListScope'
import { HuntWorkspaceNavigationContext } from '../missions/HuntWorkspaceNavigationContext'
import api, {
  getHuntOperations, getHuntOperationFull, getHuntAnalytics, createHuntOperation,
  updateHuntOperation, deleteHuntOperation, cloneHuntOperation,
  getThreatActors, createThreatActor,
  getActorIOCs, addActorIOC, deleteActorIOC,
  getActorInfra, addActorInfra, deleteActorInfra,
  getActorTTPs, addActorTTP, deleteActorTTP,
  getActorTimeline, addActorTimelineEvent, deleteActorTimelineEvent,
  getIntelReports, createIntelReport, updateIntelReport,
  getIntelReportIOCs, getIntelReportActors,
  linkHuntActor, unlinkHuntActor, importMitreGroupToHunt,
  linkHuntIntel, unlinkHuntIntel,
  createHuntPhase, updateHuntPhase, deleteHuntPhase, reorderHuntPhases,
  createPhaseSubtask, updatePhaseSubtask, deletePhaseSubtask, reorderPhaseSubtasks,
  createHuntHypothesis, updateHuntHypothesis, deleteHuntHypothesis,
  addHypothesisDetection, deleteHypothesisDetection,
  getHuntCollectionScope, getHuntCollectionReadiness, collectHuntDetectionResult,
  collectHuntHypothesisResults, collectedResultToEvidence,
  addHuntEvidence, updateHuntEvidence, deleteHuntEvidence,
  addHuntComment, updateHuntComment, deleteHuntComment,
  linkHuntInvestigation, unlinkHuntInvestigation, getInvestigationSuggestions, getInvestigations,
  linkHuntRule, unlinkHuntRule, getSecurityRules,
  linkHuntIPAM, unlinkHuntIPAM, getHuntIPAMSuggestions,
  addHypothesisInvestigation, updateHypothesisInvestigation, deleteHypothesisInvestigation,
  getIPAMEntries, getNetworkLocations, createIPAMEntry, updateIPAMEntry, importIPAMExcel, getAnalysts,
  addHuntTeamMember, updateHuntTeamMember, deleteHuntTeamMember, transferHuntOwnership,
  uploadHuntAttachment, deleteHuntAttachment, downloadHuntAttachment,
  getHuntStatusHistory,
  convertHuntToInvestigation, saveHuntAsTemplate, getHuntTemplates,
  uploadIntelAttachment, getIntelAttachments, downloadIntelAttachment, deleteIntelAttachment,
  previewIntelAttachment,
  getIntelReportComments, addIntelReportComment, updateIntelReportComment, deleteIntelReportComment,
  bulkImportIOCs,
  searchMitreTechniques, searchMitreGroups, getMitreGroupProfile,
  autoGenerateHypotheses, autoPopulateDataSources, suggestRulesForHunt,
  getHuntCoverageGaps, getSoftwareForTechniques, checkHuntOverlap,
  getHypothesisLibraryEntries, createHypothesisLibraryEntry, updateHypothesisLibraryEntry, deleteHypothesisLibraryEntry,
  getIocCrossReferences,
} from '../../api/client'
import {
  STATUS_COLORS, PRIORITY_COLORS, HYPOTHESIS_STATUS_COLORS,
  MITRE_TACTICS, TEAM_ROLES, HYPOTHESIS_LIBRARY,
} from './constants'

// ============================================================================
// Constants (icons-dependent — kept here)
// ============================================================================
const TABS = [
  { key: 'overview', label: 'Overview', icon: FiEye },
  { key: 'analytics', label: 'Analytics', icon: FiBarChart2 },
  { key: 'scoping', label: 'Scoping', icon: FiClipboard },
  { key: 'actors', label: 'Threat Actors', icon: FiTarget },
  { key: 'intel', label: 'Intelligence', icon: FiBookOpen },
  { key: 'plan', label: 'Hunt Plan', icon: FiMap },
  { key: 'hypotheses', label: 'Hypotheses', icon: FiActivity },
  { key: 'evidence', label: 'Evidence Board', icon: FiDatabase },
  { key: 'links', label: 'Linked Items', icon: FiLink },
  { key: 'attachments', label: 'Attachments', icon: FiPaperclip },
  { key: 'comments', label: 'Comments', icon: FiMessageSquare },
  { key: 'history', label: 'History', icon: FiClock },
]

// MITRE_TACTICS and TEAM_ROLES imported from ./constants

// ============================================================================
// Helper: Badge
// ============================================================================
function Badge({ children, colorClass }) {
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${colorClass}`}>
      {children}
    </span>
  )
}

// ============================================================================
// Main HuntOps Component
// ============================================================================
export default function HuntOps() {
  const { id } = useParams()
  const missionId = useMissionId()
  const [searchParams] = useSearchParams()

  // --- If ID is present, show dossier view ---
  if (id) {
    return <HuntWorkspaceEntry key={id} huntId={parseInt(id)} autoEdit={searchParams.get('edit') === '1'} />
  }

  // --- Otherwise show list ---
  return <HuntOpsList key={missionId ?? 'global'} />
}

function HuntWorkspaceEntry({ huntId, autoEdit }) {
  const navigate = useNavigate()
  const location = useLocation()
  const missionId = useMissionId()
  const cache = useQueryClient()
  const [resolution, setResolution] = useState(null)
  const [attempt, setAttempt] = useState(0)
  const [viewWithoutWorkspace, setViewWithoutWorkspace] = useState(false)
  const { data: hunt, isLoading, error } = useQuery({
    queryKey: ['huntFull', huntId],
    queryFn: () => getHuntOperationFull(huntId),
  })
  const hasHunt = Boolean(hunt)
  const isTemplate = (hunt?.tags || []).includes('_template')

  useEffect(() => {
    if (!hasHunt || isTemplate || viewWithoutWorkspace) return
    let active = true
    setResolution(null)
    api.post(`/missions/hunts/${huntId}/workspace`)
      .then(async ({ data }) => {
        await Promise.all([
          cache.invalidateQueries({ queryKey: ['missions'] }),
          cache.invalidateQueries({ queryKey: ['workspace-hunt-options'] }),
        ])
        if (!active) return
        setResolution({ missionId: String(data.mission_id) })
      })
      .catch((err) => {
        if (active) setResolution({ error: err.response?.data?.detail || 'Could not open this hunt workspace.' })
      })
    return () => { active = false }
  }, [huntId, hasHunt, isTemplate, cache, attempt, viewWithoutWorkspace])

  useEffect(() => {
    if (resolution?.missionId && resolution.missionId !== missionId && !viewWithoutWorkspace) {
      navigate(withMission(`${location.pathname}${location.search}${location.hash}`, resolution.missionId), { replace: true })
    }
  }, [resolution, missionId, location.pathname, location.search, location.hash, navigate, viewWithoutWorkspace])

  if (isLoading) return <p role="status">Loading hunt operation…</p>
  if (error || !hunt) return <HuntDossier huntId={huntId} autoEdit={autoEdit} />
  if (isTemplate) return <HuntDossier huntId={huntId} autoEdit={autoEdit} />
  if (viewWithoutWorkspace && !missionId) return <>
    <p role="note">This hunt is open in Global view; its workspace could not be opened.</p>
    <HuntDossier huntId={huntId} autoEdit={autoEdit} />
  </>
  if (resolution?.error) return <div role="alert">
    <p>{typeof resolution.error === 'string' ? resolution.error : 'Could not open this hunt workspace.'}</p>
    <button className="btn-secondary" onClick={() => setAttempt((value) => value + 1)}>Retry</button>
    <button className="btn-secondary ml-2" onClick={() => {
      setViewWithoutWorkspace(true)
      navigate(withMission(`${location.pathname}${location.search}${location.hash}`, null), {
        replace: true, state: { workspaceScope: 'global' },
      })
    }}>Open in Global view</button>
  </div>
  if (!resolution || resolution.missionId !== missionId) return <p role="status">Opening hunt workspace…</p>
  return <HuntDossier huntId={huntId} autoEdit={autoEdit} />
}

// ============================================================================
// Hunt Operations List
// ============================================================================
function HuntOpsList() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const confirm = useConfirm()
  const navigate = useMissionNavigate()
  const scope = useMissionScope()
  const [allRecords, setAllRecords] = useState(false)
  const queryClient = useQueryClient()

  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [priorityFilter, setPriorityFilter] = useState('')
  const [huntTypeFilter, setHuntTypeFilter] = useState('')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')
  const [page, setPage] = useState(0)
  const [showCreateWizard, setShowCreateWizard] = useState(false)
  const PAGE_SIZE = 24
  const deferredSearch = useDeferredValue(search)

  // Reset page when filters change
  useEffect(() => { setPage(0) }, [deferredSearch, statusFilter, priorityFilter, huntTypeFilter, dateFrom, dateTo])

  const scopeFilters = workListScopeFilters(scope.id, allRecords)
  const { data, isLoading, isError } = useQuery({
    queryKey: ['huntOperations', scopeFilters, deferredSearch, statusFilter, priorityFilter, huntTypeFilter, dateFrom, dateTo, page],
    queryFn: () => getHuntOperations({
      ...scopeFilters,
      search: deferredSearch || undefined,
      status: statusFilter || undefined,
      priority: priorityFilter || undefined,
      hunt_type: huntTypeFilter || undefined,
      date_from: dateFrom || undefined,
      date_to: dateTo || undefined,
      exclude_tags: '_template',
      limit: PAGE_SIZE,
      offset: page * PAGE_SIZE,
    }),
  })

  const hunts = data?.items || []
  const totalHunts = data?.total || 0
  const totalPages = Math.ceil(totalHunts / PAGE_SIZE)

  const createMutation = useMutation({
    mutationFn: (data) => createHuntOperation({ ...data, origin_mission_id: scope.mission?.id }),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['huntOperations'] })
      if (scope.id) queryClient.invalidateQueries({ queryKey: ['mission', scope.id] })
      if (created?.id) navigate(`/hunt-ops/${created.id}?edit=1`)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to create hunt'),
  })

  const deleteMutation = useMutation({
    mutationFn: deleteHuntOperation,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntOperations'] })
      queryClient.invalidateQueries({ queryKey: ['workspace-hunt-options'] })
      toast.success('Hunt operation deleted')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to delete hunt'),
  })

  const cloneMutation = useMutation({
    mutationFn: cloneHuntOperation,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['huntOperations'] })
      toast.success('Hunt cloned successfully')
      if (data?.id) navigate(`/hunt-ops/${data.id}`)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to clone hunt'),
  })

  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputBg = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <FirstVisitHint id="huntops" message="Plan and execute threat hunts. Track hypotheses, findings, and IOCs through the complete hunt lifecycle." position="bottom">
        <div>
          <h1 className={`text-2xl font-bold ${textPrimary}`}>Hunt Operations</h1>
          <p className={`text-sm mt-1 ${textSecondary}`}>
            Manage threat hunting campaigns, hypotheses, and detection validation
          </p>
        </div>
        </FirstVisitHint>
        <div className="flex items-center gap-2">
          {/* Template Library link */}
          <Link
            to={withMission('/hunt-ops/templates', scope.id)}
            className={`flex items-center gap-2 px-3 py-2 rounded-lg border text-sm transition-all ${
              isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-400 hover:text-yellow-400 hover:border-yellow-500/40' : 'bg-white border-gray-300 text-gray-500 hover:text-yellow-700 hover:border-yellow-300'
            }`}
            title="Browse template library"
          >
            <FiCopy size={15} />
            Templates
          </Link>
          <button
            onClick={() => setShowCreateWizard(true)}
            disabled={createMutation.isPending || !scope.canCreate}
            className="btn-primary flex items-center gap-2"
          >
            {createMutation.isPending ? <><FiRefreshCw size={18} className="animate-spin" /> Creating...</> : <><FiPlus size={18} /> New Hunt</>}
          </button>
        </div>
      </div>

      {showCreateWizard && scope.canCreate && (
        <HuntCreationWizard
          mission={scope.mission}
          onClose={() => setShowCreateWizard(false)}
          onManualCreate={() => {
            setShowCreateWizard(false)
            createMutation.mutate({ title: 'Untitled Hunt' })
          }}
        />
      )}
      <WorkListScope scope={scope} kind="hunts" all={allRecords} setAll={(value) => { setAllRecords(value); setPage(0) }} />

      {/* Filters */}
      <div className={`p-4 rounded-xl border ${cardBg} flex flex-wrap gap-4 items-center`}>
        <div className="relative flex-1 min-w-[200px]">
          <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={16} />
          <input
            type="text"
            placeholder="Search hunts..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            className={`w-full pl-10 pr-4 py-2 rounded-lg border ${inputBg} focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
          />
        </div>
        <select
          value={statusFilter}
          onChange={e => setStatusFilter(e.target.value)}
          className={`px-3 py-2 rounded-lg border ${inputBg}`}
        >
          <option value="">All Statuses</option>
          <option value="draft">Draft</option>
          <option value="active">Active</option>
          <option value="in_progress">In Progress</option>
          <option value="under_review">Under Review</option>
          <option value="completed">Completed</option>
          <option value="cancelled">Cancelled</option>
        </select>
        <select
          value={priorityFilter}
          onChange={e => setPriorityFilter(e.target.value)}
          className={`px-3 py-2 rounded-lg border ${inputBg}`}
        >
          <option value="">All Priorities</option>
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select>
        <select
          value={huntTypeFilter}
          onChange={e => setHuntTypeFilter(e.target.value)}
          className={`px-3 py-2 rounded-lg border ${inputBg}`}
        >
          <option value="">All Types</option>
          <option value="hypothesis">Hypothesis</option>
          <option value="intelligence">Intelligence</option>
          <option value="situational">Situational</option>
          <option value="baseline">Baseline</option>
          <option value="model_assisted">Model Assisted</option>
          <option value="custom">Custom</option>
        </select>
        <div className="flex items-center gap-2">
          <FiCalendar size={14} className={textSecondary} />
          <input type="date" value={dateFrom} onChange={e => setDateFrom(e.target.value)}
            className={`px-2 py-1.5 rounded-lg border text-sm ${inputBg}`} title="From date" />
          <span className={textSecondary}>–</span>
          <input type="date" value={dateTo} onChange={e => setDateTo(e.target.value)}
            className={`px-2 py-1.5 rounded-lg border text-sm ${inputBg}`} title="To date" />
        </div>
      </div>

      {/* Hunt Cards Grid */}
      {isError ? <p role="alert">Could not load hunts for this view.</p> : isLoading ? (
        <div className="flex items-center justify-center py-20">
          <div className="spinner" />
        </div>
      ) : hunts.length === 0 ? (
        <div className={`text-center py-20 ${textSecondary}`}>
          <FiCrosshair size={48} className="mx-auto mb-4 opacity-30" />
          <p className="text-lg font-medium">No hunt operations found</p>
          <p className="text-sm mt-1">Create your first hunt to get started</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {hunts.map(hunt => (
            <div
              key={hunt.id}
              className={`p-5 rounded-xl border border-l-4 ${cardBg} hover:shadow-lg transition-all cursor-pointer group ${
                hunt.priority === 'critical' ? 'border-l-red-500' :
                hunt.priority === 'high' ? 'border-l-orange-500' :
                hunt.priority === 'medium' ? 'border-l-yellow-500' : 'border-l-blue-400'
              }`}
              onClick={() => navigate(`/hunt-ops/${hunt.id}`)}
            >
              <div className="flex items-start justify-between mb-3">
                <h3 className={`font-semibold text-base ${textPrimary} group-hover:text-teal-500 transition-colors line-clamp-2`}>
                  {hunt.title}
                </h3>
                <MissionRecordLabel origin={hunt.origin_mission_id} missionId={!allRecords ? scope.id : null} />
                <div className="flex gap-1 ml-2 flex-shrink-0 flex-wrap">
                  {/* F2: Template badge */}
                  {(hunt.tags || []).includes('_template') && (
                    <Badge colorClass={isDarkMode ? 'bg-yellow-500/20 text-yellow-400' : 'bg-yellow-100 text-yellow-700'}>[T]</Badge>
                  )}
                  <Badge colorClass={STATUS_COLORS[hunt.status] || STATUS_COLORS.draft}>
                    {hunt.status?.replace('_', ' ')}
                  </Badge>
                </div>
              </div>

              {(hunt.hypothesis || hunt.mission) && (
                <p className={`text-sm ${textSecondary} line-clamp-2 mb-3`}>
                  {hunt.hypothesis || hunt.mission}
                </p>
              )}

              <div className="flex items-center gap-3 text-xs">
                <Badge colorClass={PRIORITY_COLORS[hunt.priority] || PRIORITY_COLORS.medium}>
                  {hunt.priority}
                </Badge>
                {hunt.lead_analyst_name && (
                  <span className={`flex items-center gap-1 ${textSecondary}`}>
                    <FiUser size={12} /> {hunt.lead_analyst_name}
                  </span>
                )}
                {hunt.recurring_schedule && (
                  <span className={`flex items-center gap-1 ${isDarkMode ? 'text-purple-400' : 'text-purple-600'}`}>
                    <FiRefreshCw size={11} /> {hunt.recurring_schedule}
                  </span>
                )}
                {(hunt.status === 'active' || hunt.status === 'in_progress') && hunt.updated_at && (() => {
                  const days = Math.floor((Date.now() - new Date(hunt.updated_at).getTime()) / 86400000)
                  return days >= 14 ? (
                    <span className="flex items-center gap-1 text-amber-500" title={`No updates for ${days} days`}>
                      <FiAlertTriangle size={11} /> {days}d stale
                    </span>
                  ) : null
                })()}
              </div>

              <div className={`flex items-center gap-4 mt-3 pt-3 border-t text-xs ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'} ${textSecondary}`}>
                <span><FiLayers size={12} className="inline mr-1" />{hunt.phases_completed || 0}/{hunt.phase_count || 0} phases</span>
                {hunt.hypothesis_count > 0 && <span><FiActivity size={12} className="inline mr-1" />{hunt.hypothesis_count} hypotheses</span>}
                {hunt.evidence_count > 0 && <span><FiDatabase size={12} className="inline mr-1" />{hunt.evidence_count} evidence</span>}
                <span><FiMessageSquare size={12} className="inline mr-1" />{hunt.comment_count || 0}</span>
                {hunt.team_member_count > 0 && <span><FiUsers size={12} className="inline mr-1" />{hunt.team_member_count}</span>}
                {(hunt.mitre_techniques?.length || 0) > 0 && <span><FiTarget size={12} className="inline mr-1" />{hunt.mitre_techniques.length} techniques</span>}
              </div>

              {/* Phase progress bar — U3: shows incomplete phases on hover */}
              <div className="mt-1">
                {hunt.phase_count > 0 ? (
                  <div title={`${hunt.phases_completed || 0} of ${hunt.phase_count} phases completed`}>
                    <div className={`h-1.5 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}>
                      <div
                        className="h-full rounded-full bg-teal-500 transition-all"
                        style={{ width: `${Math.round(((hunt.phases_completed || 0) / hunt.phase_count) * 100)}%` }}
                      />
                    </div>
                    <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                      {hunt.phases_completed || 0}/{hunt.phase_count} phases
                    </p>
                  </div>
                ) : (
                  <div className={`h-1.5 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} />
                )}
              </div>

              {/* Clone & Delete buttons - stop propagation */}
              <div className="flex justify-end gap-1 mt-2">
                {!scope.id && <button
                  onClick={(e) => {
                    e.stopPropagation()
                    cloneMutation.mutate(hunt.id)
                  }}
                  disabled={cloneMutation.isPending}
                  className={`p-1.5 rounded-lg opacity-0 group-hover:opacity-100 transition-all ${
                    isDarkMode ? 'hover:bg-teal-900/30 text-teal-400' : 'hover:bg-teal-50 text-teal-600'
                  }`}
                  title="Clone as template"
                >
                  <FiCopy size={14} />
                </button>}
                <button
                  onClick={async (e) => {
                    e.stopPropagation()
                    const ok = await confirm({
                      title: 'Delete Hunt',
                      message: 'Delete this hunt operation? All associated data will be permanently removed.',
                      severity: 'danger',
                      confirmLabel: 'Delete'
                    })
                    if (ok) deleteMutation.mutate(hunt.id)
                  }}
                  className={`p-1.5 rounded-lg opacity-0 group-hover:opacity-100 transition-all ${
                    isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'
                  }`}
                  title="Delete hunt"
                >
                  <FiTrash2 size={14} />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between mt-4">
          <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
            Showing {page * PAGE_SIZE + 1}–{Math.min((page + 1) * PAGE_SIZE, totalHunts)} of {totalHunts} hunts
          </span>
          <div className="flex gap-1">
            <button onClick={() => setPage(p => Math.max(0, p - 1))} disabled={page === 0}
              className={`px-3 py-1.5 rounded-lg text-sm border ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-300' : 'bg-white border-gray-300 text-gray-700'} disabled:opacity-30`}>
              Previous
            </button>
            {Array.from({ length: Math.min(totalPages, 7) }, (_, i) => {
              let pageNum = i
              if (totalPages > 7) {
                const start = Math.max(0, Math.min(page - 3, totalPages - 7))
                pageNum = start + i
              }
              return (
                <button key={pageNum} onClick={() => setPage(pageNum)}
                  className={`w-8 h-8 rounded-lg text-sm font-medium ${pageNum === page ? 'bg-teal-500 text-white' : isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:text-white' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'}`}>
                  {pageNum + 1}
                </button>
              )
            })}
            <button onClick={() => setPage(p => Math.min(totalPages - 1, p + 1))} disabled={page >= totalPages - 1}
              className={`px-3 py-1.5 rounded-lg text-sm border ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-300' : 'bg-white border-gray-300 text-gray-700'} disabled:opacity-30`}>
              Next
            </button>
          </div>
        </div>
      )}

    </div>
  )
}

// ============================================================================
// REMOVED: CreateHuntModal - replaced by instant draft creation flow
// New hunts are created as drafts and opened directly in edit mode
// ============================================================================
// ============================================================================
// Status Workflow Select with Guardrails (U2)
// ============================================================================
const STATUS_TRANSITIONS = {
  draft: ['active', 'cancelled'],
  active: ['in_progress', 'under_review', 'completed', 'cancelled'],
  in_progress: ['active', 'under_review', 'completed', 'cancelled'],
  under_review: ['active', 'in_progress', 'completed', 'cancelled'],
  completed: ['active'],
  cancelled: ['draft'],
}
const TERMINAL_STATUSES = ['completed', 'cancelled']
const STATUS_LABELS = { draft: 'Draft', active: 'Active', in_progress: 'In Progress', under_review: 'Under Review', completed: 'Completed', cancelled: 'Cancelled' }

function HuntStatusSelect({ currentStatus, canEdit, onStatusChange, onAutoCloseHypotheses, isDarkMode, hunt }) {
  const confirm = useConfirm()
  const allowedNext = STATUS_TRANSITIONS[currentStatus] || []

  const handleChange = async (e) => {
    const newStatus = e.target.value
    if (newStatus === currentStatus) return

    // W4: Completion readiness check
    if (newStatus === 'completed' && hunt) {
      const warnings = []
      const incompletePhases = (hunt.phases || []).filter(p => p.status !== 'completed' && p.status !== 'skipped')
      if (incompletePhases.length > 0) warnings.push(`${incompletePhases.length} phase(s) not completed`)
      const openHyps = (hunt.hypotheses || []).filter(h => h.status === 'pending' || h.status === 'under_test')
      if (openHyps.length > 0) warnings.push(`${openHyps.length} hypothesis(es) still open`)
      if (!hunt.outcomes && !hunt.completion_summary) warnings.push('No outcomes or summary written')
      if ((hunt.evidence || []).length === 0) warnings.push('No evidence collected')

      const warningText = warnings.length > 0
        ? `Before completing, review these items:\\n\\n${warnings.map(w => '• ' + w).join('\\n')}\\n\\nContinue anyway?`
        : 'This will mark the hunt as completed. You can reopen it later if needed.'

      const ok = await confirm({
        title: warnings.length > 0 ? 'Completion Readiness Check' : 'Mark hunt as Completed?',
        message: warningText,
        severity: warnings.length > 0 ? 'warning' : 'info',
        confirmLabel: warnings.length > 0 ? 'Complete Anyway' : 'Complete',
      })
      if (!ok) { e.target.value = currentStatus; return }

      // A2: Offer to auto-close open hypotheses
      if (onAutoCloseHypotheses) {
        const openHyps = (hunt.hypotheses || []).filter(h => h.status === 'pending' || h.status === 'under_test')
        if (openHyps.length > 0) {
          const autoClose = await confirm({
            title: 'Close Open Hypotheses?',
            message: `You have ${openHyps.length} open hypothesis(es). Mark them all as inconclusive?`,
            severity: 'info',
            confirmLabel: 'Yes, mark inconclusive',
          })
          if (autoClose) {
            onStatusChange(newStatus)
            await onAutoCloseHypotheses()
            return
          }
        }
      }
    } else if (newStatus === 'cancelled') {
      const ok = await confirm({
        title: 'Cancel this hunt?',
        message: 'This will cancel the hunt. You can reactivate it later from Draft.',
        severity: 'danger',
        confirmLabel: 'Cancel Hunt',
      })
      if (!ok) { e.target.value = currentStatus; return }
    }
    onStatusChange(newStatus)
  }

  return (
    <select
      value={currentStatus}
      onChange={handleChange}
      disabled={!canEdit}
      className={`px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-700'} ${!canEdit ? 'opacity-50 cursor-not-allowed' : ''}`}
    >
      <option value={currentStatus}>{STATUS_LABELS[currentStatus] || currentStatus}</option>
      {allowedNext.map(s => (
        <option key={s} value={s}>{STATUS_LABELS[s]}</option>
      ))}
    </select>
  )
}

// ============================================================================
// Hunt Dossier View (Tabbed)
// ============================================================================
function HuntDossier({ huntId, autoEdit }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const navigate = useMissionNavigate()
  const queryClient = useQueryClient()
  const [activeTab, setActiveTab] = useState('overview')
  const [isEditing, setIsEditing] = useState(false)
  const [dirtyTabs, setDirtyTabs] = useState(new Set()) // U5: tracks which tabs have unsaved edits
  const { setHasUnsavedChanges } = useContext(HuntWorkspaceNavigationContext)

  useEffect(() => {
    setHasUnsavedChanges(dirtyTabs.size > 0)
    return () => setHasUnsavedChanges(false)
  }, [dirtyTabs, setHasUnsavedChanges])

  const markTabDirty = (tabKey, isDirty) => {
    setDirtyTabs(prev => {
      const next = new Set(prev)
      if (isDirty) next.add(tabKey)
      else next.delete(tabKey)
      return next
    })
  }

  const { data: hunt, isLoading, error } = useQuery({
    queryKey: ['huntFull', huntId],
    queryFn: () => getHuntOperationFull(huntId),
  })

  // Permission flags based on user_role from backend
  const userRole = hunt?.user_role || 'viewer'
  const isCreator = userRole === 'creator' || userRole === 'admin'
  const canEdit = userRole === 'creator' || userRole === 'member' || userRole === 'admin'

  const updateMutation = useMutation({
    mutationFn: (data) => updateHuntOperation(huntId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      queryClient.invalidateQueries({ queryKey: ['huntOperations'] })
      toast.success('Hunt updated')
      setIsEditing(false)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Update failed'),
  })

  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-32">
        <div className="spinner" />
      </div>
    )
  }

  if (error || !hunt) {
    return (
      <div className="text-center py-32">
        <FiAlertTriangle size={48} className="mx-auto mb-4 text-red-400" />
        <p className={textPrimary}>Hunt operation not found</p>
        <button onClick={() => navigate('/hunt-ops')} className="btn-primary mt-4">Back to Hunt Ops</button>
      </div>
    )
  }

  const generateReport = async () => {
    try {
      toast.loading('Generating PDF report...', { id: 'hunt-export' })
      const response = await fetch(`/api/hunt-operations/${huntId}/export/pdf`, {
        method: 'GET',
        credentials: 'include',
      })
      if (!response.ok) {
        const err = await response.json().catch(() => ({ detail: 'Export failed' }))
        throw new Error(err.detail || 'Export failed')
      }
      const blob = await response.blob()
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      const safeTitle = hunt.title ? hunt.title.replace(/[^a-zA-Z0-9_\- ]/g, '').replace(/\s+/g, '_').slice(0, 60) : 'hunt_report'
      a.download = `Hunt_Report_${safeTitle}.pdf`
      document.body.appendChild(a)
      a.click()
      window.URL.revokeObjectURL(url)
      a.remove()
      toast.success('Hunt report exported as PDF', { id: 'hunt-export' })
    } catch (err) {
      toast.error(err.message || 'Failed to export report', { id: 'hunt-export' })
    }
  }

  return (
    <div className="space-y-4">
      {/* Header Bar */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <button
            onClick={() => navigate('/hunt-ops')}
            className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
          >
            <FiChevronLeft size={20} />
          </button>
          <div>
            <h1 className={`text-xl font-bold ${textPrimary}`}>{hunt.title}</h1>
            <LinkRecordToMission kind="hunts" recordId={huntId} origin={hunt.origin_mission_id} />
            <div className="flex items-center gap-2 mt-1">
              <Badge colorClass={STATUS_COLORS[hunt.status] || STATUS_COLORS.draft}>
                {hunt.status?.replace('_', ' ')}
              </Badge>
              <Badge colorClass={PRIORITY_COLORS[hunt.priority] || PRIORITY_COLORS.medium}>
                {hunt.priority}
              </Badge>
              {hunt.tlp && (
                <span className={`text-xs font-mono ${textSecondary}`}>{hunt.tlp}</span>
              )}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={generateReport}
            className={`flex items-center gap-1 px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-300 hover:text-white' : 'bg-white border-gray-300 text-gray-600 hover:text-gray-800'}`}>
            <FiDownload size={14} /> Export Report
          </button>
          <button onClick={() => navigate(`/knowledge-graph?center_type=hunt&center_id=${huntId}&depth=2`)}
            className={`flex items-center gap-1 px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-300 hover:text-white' : 'bg-white border-gray-300 text-gray-600 hover:text-gray-800'}`}>
            <FiShare2 size={14} /> View in Graph
          </button>
          <HuntStatusSelect
            currentStatus={hunt.status}
            canEdit={canEdit}
            onStatusChange={(newStatus) => updateMutation.mutate({ status: newStatus })}
            onAutoCloseHypotheses={async () => {
              const openHyps = (hunt.hypotheses || []).filter(h => h.status === 'pending' || h.status === 'under_test')
              if (openHyps.length === 0) return
              const results = await Promise.allSettled(
                openHyps.map(h => updateHuntHypothesis(huntId, h.id, { status: 'inconclusive', verdict_rationale: 'Auto-closed on hunt completion' }))
              )
              const succeeded = results.filter(r => r.status === 'fulfilled').length
              queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
              toast.success(`Marked ${succeeded} hypothesis(es) as inconclusive`)
            }}
            isDarkMode={isDarkMode}
            hunt={hunt}
          />
        </div>
      </div>

      {/* Segmented Progress Bar — U3: show incomplete phases */}
      {hunt.phases?.length > 0 && (() => {
        const incompletePhasesU3 = hunt.phases.filter(p => p.status !== 'completed' && p.status !== 'skipped')
        return (
        <div className={`p-4 rounded-xl border ${cardBg}`}>
          <div className="flex items-center justify-between mb-2">
            <span className={`text-sm font-medium ${textPrimary}`}>Hunt Progress</span>
            <span className={`text-xs ${textSecondary}`}>
              {hunt.phases.filter(p => p.status === 'completed').length}/{hunt.phases.length} phases completed
            </span>
          </div>
          <div className="flex gap-1">
            {hunt.phases.map((phase, i) => {
              const phaseColor = phase.status === 'completed' ? 'bg-teal-500' :
                phase.status === 'in_progress' ? 'bg-blue-500' :
                phase.status === 'skipped' ? 'bg-gray-400' :
                isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'
              return (
                <div key={phase.id || i} className="flex-1 group relative">
                  <div className={`h-3 rounded ${phaseColor} transition-all`} />
                  <div className="absolute bottom-full mb-1 left-1/2 -translate-x-1/2 hidden group-hover:block z-10">
                    <div className={`px-2 py-1 rounded text-xs whitespace-nowrap ${isDarkMode ? 'bg-[#2a2a2a] text-gray-200' : 'bg-gray-800 text-white'}`}>
                      {phase.name}: {phase.status?.replace('_', ' ')}
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
          <div className="flex gap-3 mt-2">
            {[
              { label: 'Completed', color: 'bg-teal-500' },
              { label: 'In Progress', color: 'bg-blue-500' },
              { label: 'Not Started', color: isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200' },
              { label: 'Skipped', color: 'bg-gray-400' },
            ].map(item => (
              <div key={item.label} className="flex items-center gap-1">
                <div className={`w-2.5 h-2.5 rounded ${item.color}`} />
                <span className={`text-xs ${textSecondary}`}>{item.label}</span>
              </div>
            ))}
          </div>
          {incompletePhasesU3.length > 0 && (
            <div className={`mt-3 pt-3 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
              <p className={`text-xs font-medium mb-1.5 ${isDarkMode ? 'text-yellow-400' : 'text-yellow-600'}`}>
                {incompletePhasesU3.length} incomplete phase{incompletePhasesU3.length > 1 ? 's' : ''}:
              </p>
              <div className="flex flex-wrap gap-1.5">
                {incompletePhasesU3.map(p => (
                  <span key={p.id} className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs ${
                    p.status === 'in_progress'
                      ? isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-50 text-blue-700'
                      : isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'
                  }`}>
                    {p.status === 'in_progress' && <span className="w-1.5 h-1.5 rounded-full bg-blue-500 flex-shrink-0" />}
                    {p.name}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
        )
      })()}

      {/* Horizontal Tabs */}
      <div className={`border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <nav className="flex gap-0 overflow-x-auto">
          {TABS.map(tab => {
            const Icon = tab.icon
            const isActive = activeTab === tab.key
            return (
              <button
                key={tab.key}
                onClick={() => setActiveTab(tab.key)}
                className={`flex items-center gap-2 px-4 py-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
                  isActive
                    ? 'border-teal-500 text-teal-500'
                    : `border-transparent ${isDarkMode ? 'text-gray-400 hover:text-gray-200' : 'text-gray-500 hover:text-gray-700'}`
                }`}
              >
                <Icon size={16} />
                {tab.label}
                {dirtyTabs.has(tab.key) && <span className="w-1.5 h-1.5 rounded-full bg-orange-400 flex-shrink-0" title="Unsaved changes" />}
              </button>
            )
          })}
        </nav>
      </div>

      {/* Tab Content */}
      <div className="min-h-[400px]">
        {activeTab === 'overview' && <OverviewTab hunt={hunt} huntId={huntId} autoEdit={autoEdit} canEdit={canEdit} isCreator={isCreator} onNavigateTab={setActiveTab} onDirtyChange={(d) => markTabDirty('overview', d)} />}
        {activeTab === 'actors' && <ActorsTab huntId={huntId} actors={hunt.actors || []} canEdit={canEdit} />}
        {activeTab === 'intel' && <IntelTab huntId={huntId} intel={hunt.intel || []} canEdit={canEdit} />}
        {activeTab === 'plan' && <PlanTab huntId={huntId} phases={hunt.phases || []} ipamLinks={hunt.ipam_links || []} canEdit={canEdit} teamMembers={hunt.team_members || []} hypotheses={hunt.hypotheses || []} />}
        {activeTab === 'hypotheses' && <HypothesesTab huntId={huntId} hypotheses={hunt.hypotheses || []} canEdit={canEdit} hunt={hunt} />}
        {activeTab === 'evidence' && <EvidenceTab huntId={huntId} evidence={hunt.evidence || []} phases={hunt.phases || []} ipamLinks={hunt.ipam_links || []} investigationLinks={hunt.investigation_links || []} hypotheses={hunt.hypotheses || []} canEdit={canEdit} onNavigateTab={setActiveTab} />}
        {activeTab === 'scoping' && <ScopingTab huntId={huntId} hunt={hunt} ipamLinks={hunt.ipam_links || []} canEdit={canEdit} onDirtyChange={(d) => markTabDirty('scoping', d)} />}
        {activeTab === 'links' && <LinksTab huntId={huntId} hunt={hunt} investigations={hunt.investigation_links || []} rules={hunt.rule_links || []} ipamLinks={hunt.ipam_links || []} canEdit={canEdit} />}
        {activeTab === 'analytics' && <HuntAnalyticsTab huntId={huntId} hunt={hunt} />}
        {activeTab === 'attachments' && <AttachmentsTab huntId={huntId} attachments={hunt.attachments || []} canEdit={canEdit} />}
        {activeTab === 'comments' && <CommentsTab huntId={huntId} comments={hunt.comments || []} canEdit={canEdit} />}
        {activeTab === 'history' && <HistoryTab huntId={huntId} hunt={hunt} statusHistory={hunt.status_history || []} comments={(hunt.comments || []).filter(c => c.comment_type === 'update')} onNavigateTab={setActiveTab} />}

      </div>
    </div>
  )
}

// ============================================================================
// Quick Actions Bar (W1) — Surfaces auto-features proactively
// ============================================================================
function QuickActionsBar({ huntId, hunt, isDarkMode }) {
  const queryClient = useQueryClient()
  const [loading, setLoading] = useState(null)
  const [suggestedRules, setSuggestedRules] = useState(null) // F4: store suggested rules
  const { aiEnabled } = useAIFeature()
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'

  const hasTechniques = (hunt.mitre_techniques?.length || 0) > 0
  const hasHypotheses = (hunt.hypotheses?.length || 0) > 0

  const linkRuleMutation = useMutation({
    mutationFn: (ruleId) => linkHuntRule(huntId, ruleId, 'suggested'),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Rule linked') },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to link rule'),
  })

  const actions = [
    ...(hasTechniques && !hasHypotheses ? [{
      key: 'hypotheses',
      label: 'Generate Hypotheses',
      description: 'Auto-generate hypotheses from MITRE techniques',
      icon: FiActivity,
      color: 'text-purple-400 bg-purple-500/10 border-purple-500/30 hover:bg-purple-500/20',
      action: async () => {
        setLoading('hypotheses')
        try {
          const generated = await autoGenerateHypotheses(hunt.mitre_techniques)
          for (const h of generated) {
            await createHuntHypothesis(huntId, {
              title: `${h.technique_name} (${h.technique_id})`,
              statement: h.hypothesis,
              rationale: h.detection_hint || undefined,
              adversary_technique: h.technique_id,
              priority: 'primary',
            })
          }
          queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
          toast.success(`Generated ${generated.length} hypotheses`)
        } catch { toast.error('Failed to generate hypotheses') }
        setLoading(null)
      }
    }] : []),
    ...(hasTechniques ? [{
      key: 'datasources',
      label: 'Auto-populate Data Sources',
      description: 'Find data sources for your techniques from MITRE',
      icon: FiDatabase,
      color: 'text-blue-400 bg-blue-500/10 border-blue-500/30 hover:bg-blue-500/20',
      action: async () => {
        setLoading('datasources')
        try {
          const res = await autoPopulateDataSources(hunt.mitre_techniques)
          if (res?.data_sources?.length) {
            const newSources = [...new Set([...(hunt.data_sources || []), ...res.data_sources.map(d => d.name)])]
            await updateHuntOperation(huntId, { data_sources: newSources })
            queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
            toast.success(`Added ${res.data_sources.length} data sources`)
          } else { toast.info('No additional data sources found') }
        } catch { toast.error('Failed to populate data sources') }
        setLoading(null)
      }
    }] : []),
    ...(hasTechniques ? [{
      key: 'rules',
      label: 'Find Matching Rules',
      description: 'Discover detection rules that cover your techniques',
      icon: FiShield,
      color: 'text-teal-400 bg-teal-500/10 border-teal-500/30 hover:bg-teal-500/20',
      action: async () => {
        setLoading('rules')
        try {
          const res = await suggestRulesForHunt(huntId)
          const rules = res?.rules || []
          if (rules.length > 0) {
            setSuggestedRules(rules)
          } else {
            toast.info('No matching detection rules found for these techniques')
          }
        } catch { toast.error('Failed to find rules') }
        setLoading(null)
      }
    }] : []),
  ]

  if (actions.length === 0) return null

  return (
    <>
      <div className={`p-4 rounded-xl border ${cardBg}`}>
        <div className="flex items-center gap-2 mb-3">
          <FiZap size={16} className="text-yellow-500" />
          <span className={`text-sm font-semibold ${textPrimary}`}>Quick Actions</span>
          <span className={`text-xs ${textSecondary}`}>AI-powered automation</span>
        </div>
        <div className="flex flex-wrap gap-2">
          {actions.map(a => {
            const Icon = a.icon
            const isDisabled = !aiEnabled || loading === a.key
            return (
              <button key={a.key} onClick={a.action} disabled={isDisabled}
                className={`flex items-center gap-2 px-3 py-2 rounded-lg border text-sm transition-all ${!aiEnabled ? 'text-gray-500 bg-gray-500/10 border-gray-500/30 cursor-not-allowed opacity-50' : a.color} ${loading === a.key ? 'opacity-50' : ''}`}
                title={!aiEnabled ? 'AI features are disabled by administrator' : a.description}>
                {loading === a.key ? <FiRefreshCw size={14} className="animate-spin" /> : <Icon size={14} />}
                {a.label}
              </button>
            )
          })}
        </div>
      </div>

      {/* F4: Suggested Rules Modal */}
      {suggestedRules && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4" onClick={() => setSuggestedRules(null)}>
          <div className={`w-full max-w-2xl max-h-[80vh] rounded-xl border shadow-2xl flex flex-col ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}
            onClick={e => e.stopPropagation()}>
            <div className={`px-5 py-4 border-b flex items-center justify-between flex-shrink-0 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <div className="flex items-center gap-2">
                <FiShield size={18} className="text-teal-500" />
                <span className={`font-semibold ${textPrimary}`}>Matching Detection Rules ({suggestedRules.length})</span>
              </div>
              <button onClick={() => setSuggestedRules(null)} className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}>
                <FiX size={18} />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-4 space-y-2">
              <p className={`text-sm mb-3 ${textSecondary}`}>
                Found {suggestedRules.length} detection rules that cover your hunt's MITRE techniques. Click to link them.
              </p>
              {suggestedRules.map(r => {
                const alreadyLinked = (hunt.rule_links || []).some(lr => lr.id === r.id)
                return (
                  <div key={r.id} className={`flex items-center justify-between p-3 rounded-lg border ${isDarkMode ? 'bg-[#2a2a2a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className={`text-xs font-mono text-purple-400`}>#{r.id}</span>
                        {r.severity && <Badge colorClass={PRIORITY_COLORS[r.severity] || 'bg-gray-500/20 text-gray-400'}>{r.severity}</Badge>}
                        {r.rule_type && <span className={`text-xs ${textSecondary}`}>{r.rule_type}</span>}
                        {r.mitre_technique && <span className={`text-xs text-blue-400`}>{r.mitre_technique}</span>}
                      </div>
                      <p className={`text-sm font-medium mt-0.5 truncate ${textPrimary}`}>{r.name || r.rule_name}</p>
                    </div>
                    <button
                      onClick={() => !alreadyLinked && linkRuleMutation.mutate(r.id)}
                      disabled={alreadyLinked || linkRuleMutation.isPending}
                      className={`ml-3 flex-shrink-0 px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
                        alreadyLinked
                          ? 'bg-green-500/20 text-green-400 cursor-default'
                          : 'bg-teal-500/20 text-teal-400 hover:bg-teal-500/30'
                      }`}>
                      {alreadyLinked ? <><FiCheckCircle size={12} className="inline mr-1" />Linked</> : <><FiPlus size={12} className="inline mr-1" />Link</>}
                    </button>
                  </div>
                )
              })}
            </div>
            <div className={`px-5 py-3 border-t flex-shrink-0 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <button onClick={() => setSuggestedRules(null)} className="btn-secondary text-sm">Close</button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}

// ============================================================================
// Overview Tab
// ============================================================================
function OverviewTab({ hunt, huntId, autoEdit, canEdit, isCreator, onNavigateTab, onDirtyChange }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const [isEditing, setIsEditing] = useState(false)
  const [editForm, setEditForm] = useState({})

  // U5: notify parent of dirty state
  useEffect(() => { onDirtyChange?.(isEditing) }, [isEditing])
  const autoEditTriggered = useRef(false)

  // Unsaved changes guard + U4: keyboard shortcuts
  useEffect(() => {
    if (!isEditing) return
    const handler = (e) => {
      if (e.ctrlKey && e.key === 's') { e.preventDefault(); updateMutation.mutate(editForm) }
      else if (e.key === 'Escape') { setIsEditing(false) }
      else if (e.type === 'beforeunload') { e.preventDefault(); e.returnValue = '' }
    }
    window.addEventListener('beforeunload', handler)
    window.addEventListener('keydown', handler)
    return () => { window.removeEventListener('beforeunload', handler); window.removeEventListener('keydown', handler) }
  }, [isEditing, editForm])

  const [techSearch, setTechSearch] = useState('')
  const deferredTechSearch = useDeferredValue(techSearch)
  const { data: mitreTechResults } = useQuery({
    queryKey: ['overview-mitre-techniques', deferredTechSearch],
    queryFn: () => searchMitreTechniques({ q: deferredTechSearch, domain: 'enterprise-attack', limit: 100 }),
    staleTime: 120000,
    enabled: isEditing,
  })
  const liveTechniques = (mitreTechResults || []).map(t => `${t.attack_id} - ${t.name}`)

  const [showTeamAdd, setShowTeamAdd] = useState(false)
  const [teamForm, setTeamForm] = useState({ analyst_id: '', role: 'analyst', time_budget_hours: '', notes: '' })
  const [expandedSections, setExpandedSections] = useState({
    mission: true, data: false, team: true, analytic: false,
    mitre: true, escalation: false, success: false, outcomes: false, schedule: false,
  })

  const toggleSection = (key) => setExpandedSections(s => ({ ...s, [key]: !s[key] }))

  const updateMutation = useMutation({
    mutationFn: (data) => updateHuntOperation(huntId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Updated')
      setIsEditing(false)
    },
    onError: () => toast.error('Update failed'),
  })

  const addTeamMutation = useMutation({
    mutationFn: (data) => addHuntTeamMember(huntId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Team member added')
      setShowTeamAdd(false)
      setTeamForm({ analyst_id: '', role: 'analyst', time_budget_hours: '', notes: '' })
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to add team member'),
  })

  const removeTeamMutation = useMutation({
    mutationFn: (memberId) => deleteHuntTeamMember(huntId, memberId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Team member removed')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to remove team member'),
  })

  const updateTeamMutation = useMutation({
    mutationFn: ({ memberId, data }) => updateHuntTeamMember(huntId, memberId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Team member updated')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to update team member'),
  })

  const [showTransfer, setShowTransfer] = useState(false)
  const [transferTargetId, setTransferTargetId] = useState('')
  const transferMutation = useMutation({
    mutationFn: (newOwnerId) => transferHuntOwnership(huntId, newOwnerId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Ownership transferred')
      setShowTransfer(false)
      setTransferTargetId('')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to transfer ownership'),
  })

  const { data: analysts } = useQuery({
    queryKey: ['analysts'],
    queryFn: () => getAnalysts(),
  })

  const startEdit = () => {
    setEditForm({
      title: hunt.title || '',
      hypothesis: hunt.hypothesis || '',
      objective: hunt.objective || '',
      mission: hunt.mission || '',
      priority: hunt.priority || 'medium',
      tlp: hunt.tlp || 'TLP:AMBER',
      hunt_type: hunt.hunt_type || 'threat_focused',
      start_date: hunt.start_date || '',
      end_date: hunt.end_date || '',
      timeframe_start: hunt.timeframe_start || '',
      timeframe_end: hunt.timeframe_end || '',
      tags: hunt.tags || [],
      data_sources: hunt.data_sources || [],
      known_gaps: hunt.known_gaps || [],
      analytic_methods: hunt.analytic_methods || '',
      starter_queries: hunt.starter_queries || [],
      triage_criteria: hunt.triage_criteria || '',
      investigation_procedures: hunt.investigation_procedures || '',
      escalation_criteria: hunt.escalation_criteria || '',
      containment_playbooks: hunt.containment_playbooks || '',
      success_criteria: hunt.success_criteria || [],
      outcomes: hunt.outcomes || '',
      metrics: hunt.metrics || {},
      follow_up_actions: hunt.follow_up_actions || [],
      completion_summary: hunt.completion_summary || '',
      recommendations: hunt.recommendations || '',
      recurring_schedule: hunt.recurring_schedule || '',
      maturity_assessment: hunt.maturity_assessment || '',
      mitre_tactics: hunt.mitre_tactics || [],
      mitre_techniques: hunt.mitre_techniques || [],
      lead_analyst_id: hunt.lead_analyst_id || null,
    })
    setIsEditing(true)
  }

  // Auto-start edit mode when navigating from "New Hunt" button
  useEffect(() => {
    if (autoEdit && !autoEditTriggered.current && hunt) {
      autoEditTriggered.current = true
      startEdit()
    }
  }, [autoEdit, hunt])

  const inputCls = isDarkMode
    ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200'
    : 'bg-white border-gray-300 text-gray-900'

  // Collapsible section header
  const SectionHeader = ({ sectionKey, icon: Icon, title, count }) => (
    <button onClick={() => toggleSection(sectionKey)}
      className={`w-full flex items-center justify-between p-3 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
      <div className="flex items-center gap-2">
        <Icon size={16} className="text-teal-500" />
        <span className={`font-semibold text-sm ${textPrimary}`}>{title}</span>
        {count !== undefined && <span className={`text-xs px-1.5 py-0.5 rounded-full ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>{count}</span>}
      </div>
      {expandedSections[sectionKey] ? <FiChevronUp size={16} className={textSecondary} /> : <FiChevronDown size={16} className={textSecondary} />}
    </button>
  )

  // Tag list helper for edit mode
  const EditableTagList = ({ label, items, setItems, placeholder, colorCls }) => {
    const [input, setInput] = useState('')
    return (
      <div>
        <label className={`block text-xs font-medium mb-1 ${textSecondary}`}>{label}</label>
        <div className="flex gap-2">
          <input type="text" value={input} onChange={e => setInput(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); if (input.trim() && !items.includes(input.trim())) { setItems([...items, input.trim()]); setInput('') }}}}
            className={`flex-1 px-3 py-1.5 rounded border text-sm ${inputCls}`} placeholder={placeholder} />
        </div>
        {items.length > 0 && (
          <div className="flex flex-wrap gap-1 mt-1">
            {items.map((item, i) => (
              <span key={i} className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs ${colorCls || (isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-600')}`}>
                {item}
                <button onClick={() => setItems(items.filter((_, j) => j !== i))}><FiX size={10} /></button>
              </span>
            ))}
          </div>
        )}
      </div>
    )
  }

  const [convertModal, setConvertModal] = useState(false) // F1
  const [savingTemplate, setSavingTemplate] = useState(false) // F2

  // B5: Check if an investigation already exists from this hunt
  const existingConversions = (hunt.investigation_links || []).filter(l => l.link_type === 'converted_from' || l.source === 'conversion')

  const convertMutation = useMutation({
    mutationFn: () => convertHuntToInvestigation(huntId),
    onSuccess: (data) => {
      toast.success(`Investigation #${data.investigation_id} created successfully`)
      setConvertModal(false)
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to convert hunt'),
  })

  const handleSaveAsTemplate = async () => {
    setSavingTemplate(true)
    try {
      const templateTitle = `[Template] ${hunt.title}`
      await saveHuntAsTemplate(huntId, templateTitle)
      toast.success('Hunt saved as template')
      queryClient.invalidateQueries({ queryKey: ['huntOperations'] })
    } catch { toast.error('Failed to save as template') }
    setSavingTemplate(false)
  }

  const teamMembers = hunt.team_members || []

  return (
    <div className="space-y-4">
      {/* Top Actions */}
      <div className="flex justify-between items-center flex-wrap gap-2">
        {/* F1 & F2: Action buttons */}
        <div className="flex items-center gap-2">
          {canEdit && (hunt.status === 'completed' || hunt.status === 'under_review') && (
            <button
              onClick={async () => {
                if (existingConversions.length > 0) {
                  const ok = await confirm({
                    title: 'Investigation Already Exists',
                    message: `This hunt has already been converted to ${existingConversions.length} investigation(s). Create another one anyway?`,
                    severity: 'warning',
                    confirmLabel: 'Create Another',
                  })
                  if (!ok) return
                }
                setConvertModal(true)
              }}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border text-sm transition-all ${isDarkMode ? 'bg-blue-500/15 border-blue-500/30 text-blue-400 hover:bg-blue-500/25' : 'bg-blue-50 border-blue-200 text-blue-600 hover:bg-blue-100'}`}
              title="Create an investigation pre-filled with this hunt's findings"
            >
              <FiFileText size={14} /> Convert to Investigation{existingConversions.length > 0 && ` (${existingConversions.length})`}
            </button>
          )}
          {canEdit && !isEditing && (
            <button
              onClick={handleSaveAsTemplate}
              disabled={savingTemplate}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border text-sm transition-all ${isDarkMode ? 'bg-yellow-500/10 border-yellow-500/30 text-yellow-400 hover:bg-yellow-500/20' : 'bg-yellow-50 border-yellow-200 text-yellow-600 hover:bg-yellow-100'}`}
              title="Clone this hunt as a reusable template"
            >
              {savingTemplate ? <FiRefreshCw size={14} className="animate-spin" /> : <FiCopy size={14} />}
              Save as Template
            </button>
          )}
        </div>
        {canEdit && (
          <button onClick={isEditing ? () => setIsEditing(false) : startEdit}
            className={`text-sm flex items-center gap-1 ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>
            {isEditing ? <><FiX size={14} /> Cancel Edit</> : <><FiEdit2 size={14} /> Edit Hunt</>}
          </button>
        )}
      </div>

      {/* F1: Convert to Investigation confirmation modal */}
      {convertModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4" onClick={() => setConvertModal(false)}>
          <div className={`w-full max-w-lg rounded-xl border shadow-2xl ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}
            onClick={e => e.stopPropagation()}>
            <div className={`px-5 py-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <div className="flex items-center gap-2">
                <FiFileText size={18} className="text-blue-500" />
                <span className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Convert Hunt to Investigation</span>
              </div>
            </div>
            <div className="p-5 space-y-3">
              <p className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                This will create a new investigation pre-populated with:
              </p>
              <ul className={`text-sm space-y-1.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                <li className="flex items-center gap-2"><FiCheckCircle size={14} className="text-green-500 flex-shrink-0" /> Hunt title, objectives, and confirmed hypothesis summaries</li>
                <li className="flex items-center gap-2"><FiCheckCircle size={14} className="text-green-500 flex-shrink-0" /> IOCs collected from the Evidence Board ({(hunt.evidence || []).filter(e => e.ioc_value).length} IOCs found)</li>
                <li className="flex items-center gap-2"><FiCheckCircle size={14} className="text-green-500 flex-shrink-0" /> MITRE ATT&CK techniques ({(hunt.mitre_techniques || []).length} techniques)</li>
                <li className="flex items-center gap-2"><FiCheckCircle size={14} className="text-green-500 flex-shrink-0" /> Affected systems from IPAM scope ({(hunt.ipam_links || []).length} assets)</li>
              </ul>
              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                The new investigation will be automatically linked back to this hunt.
              </p>
            </div>
            <div className={`px-5 py-3 border-t flex justify-end gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <button onClick={() => setConvertModal(false)} className="btn-secondary text-sm">Cancel</button>
              <button onClick={() => convertMutation.mutate()} disabled={convertMutation.isPending}
                className="btn-primary text-sm flex items-center gap-2">
                {convertMutation.isPending ? <FiRefreshCw size={14} className="animate-spin" /> : <FiFileText size={14} />}
                Create Investigation
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Quick Actions Bar (W1) */}
      {canEdit && !isEditing && (hunt.mitre_techniques?.length > 0 || hunt.hypotheses?.length === 0) && (
        <QuickActionsBar huntId={huntId} hunt={hunt} isDarkMode={isDarkMode} />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Main Content - Left 2 columns */}
        <div className="lg:col-span-2 space-y-4">
          {/* Hunt Details Card */}
          <div className={`p-5 rounded-xl border ${cardBg}`}>
            <h3 className={`font-semibold mb-4 ${textPrimary}`}>Hunt Details</h3>
            {isEditing ? (
              <div className="space-y-3">
                <input type="text" value={editForm.title} onChange={e => setEditForm(f => ({ ...f, title: e.target.value }))}
                  autoFocus={autoEdit}
                  onFocus={e => { if (autoEdit && e.target.value === 'Untitled Hunt') e.target.select() }}
                  className={`w-full px-4 py-2 rounded-lg border ${inputCls}`} placeholder="Title" />
                <textarea value={editForm.mission} onChange={e => setEditForm(f => ({ ...f, mission: e.target.value }))}
                  className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} placeholder="Mission Statement" />
                <textarea value={editForm.hypothesis} onChange={e => setEditForm(f => ({ ...f, hypothesis: e.target.value }))}
                  className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={3} placeholder="Hypothesis" />
                <textarea value={editForm.objective} onChange={e => setEditForm(f => ({ ...f, objective: e.target.value }))}
                  className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} placeholder="Objective" />
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  <select value={editForm.hunt_type} onChange={e => setEditForm(f => ({ ...f, hunt_type: e.target.value }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
                    <option value="threat_focused">Threat Focused</option><option value="baseline">Baseline</option>
                    <option value="detection_gap">Detection Gap</option><option value="intel_driven">Intel Driven</option>
                  </select>
                  <select value={editForm.priority} onChange={e => setEditForm(f => ({ ...f, priority: e.target.value }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
                    <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option>
                  </select>
                  <select value={editForm.tlp} onChange={e => setEditForm(f => ({ ...f, tlp: e.target.value }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
                    <option>TLP:WHITE</option><option>TLP:GREEN</option><option>TLP:AMBER</option><option>TLP:AMBER+STRICT</option><option>TLP:RED</option>
                  </select>
                  <select value={editForm.lead_analyst_id || ''} onChange={e => setEditForm(f => ({ ...f, lead_analyst_id: e.target.value ? parseInt(e.target.value) : null }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
                    <option value="">Lead: Unassigned</option>
                    {(analysts || []).map(a => <option key={a.id} value={a.id}>{getAnalystName(a)}</option>)}
                  </select>
                </div>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  <div><label className={`text-xs ${textSecondary}`}>Start Date</label><input type="date" value={editForm.start_date} onChange={e => setEditForm(f => ({ ...f, start_date: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border ${inputCls}`} /></div>
                  <div><label className={`text-xs ${textSecondary}`}>End Date</label><input type="date" value={editForm.end_date} onChange={e => setEditForm(f => ({ ...f, end_date: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border ${inputCls}`} /></div>
                  <div><label className={`text-xs ${textSecondary}`}>Timeframe Start</label><input type="date" value={editForm.timeframe_start} onChange={e => setEditForm(f => ({ ...f, timeframe_start: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border ${inputCls}`} /></div>
                  <div><label className={`text-xs ${textSecondary}`}>Timeframe End</label><input type="date" value={editForm.timeframe_end} onChange={e => setEditForm(f => ({ ...f, timeframe_end: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border ${inputCls}`} /></div>
                </div>
                <EditableTagList label="Tags" items={editForm.tags} setItems={v => setEditForm(f => ({ ...f, tags: v }))} placeholder="Add tag..." colorCls={isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-100 text-teal-700'} />
                <button onClick={() => updateMutation.mutate(editForm)} className="btn-primary" disabled={updateMutation.isPending} title="Ctrl+S">
                  {updateMutation.isPending ? 'Saving...' : 'Save All Changes'}
                </button>
              </div>
            ) : (
              <div className="space-y-4">
                {hunt.mission && (
                  <div>
                    <p className={`text-xs font-medium uppercase ${textSecondary}`}>Mission</p>
                    <p className={`mt-1 ${textPrimary}`}>{hunt.mission}</p>
                  </div>
                )}
                <div>
                  <p className={`text-xs font-medium uppercase ${textSecondary}`}>Hypothesis</p>
                  <p className={`mt-1 ${textPrimary}`}>{hunt.hypothesis || <span className={textSecondary}>Not specified</span>}</p>
                </div>
                <div>
                  <p className={`text-xs font-medium uppercase ${textSecondary}`}>Objective</p>
                  <p className={`mt-1 ${textPrimary}`}>{hunt.objective || <span className={textSecondary}>Not specified</span>}</p>
                </div>
                {hunt.hunt_type && (
                  <div>
                    <p className={`text-xs font-medium uppercase ${textSecondary}`}>Hunt Type</p>
                    <Badge colorClass="bg-indigo-500/20 text-indigo-500">{hunt.hunt_type?.replace('_', ' ')}</Badge>
                  </div>
                )}
                {hunt.completion_summary && (
                  <div>
                    <p className={`text-xs font-medium uppercase ${textSecondary}`}>Completion Summary</p>
                    <p className={`mt-1 ${textPrimary}`}>{hunt.completion_summary}</p>
                  </div>
                )}
                {hunt.recommendations && (
                  <div>
                    <p className={`text-xs font-medium uppercase ${textSecondary}`}>Recommendations</p>
                    <p className={`mt-1 ${textPrimary}`}>{hunt.recommendations}</p>
                  </div>
                )}
                {hunt.tags?.length > 0 && (
                  <div>
                    <p className={`text-xs font-medium uppercase ${textSecondary}`}>Tags</p>
                    <div className="flex flex-wrap gap-1.5 mt-1">
                      {hunt.tags.map(tag => (
                        <span key={tag} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-100 text-teal-700'}`}>
                          {tag}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Data Sources & Coverage Gaps */}
          <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
            <SectionHeader sectionKey="data" icon={FiDatabase} title="Data Sources & Coverage Gaps"
              count={(hunt.data_sources?.length || 0) + (hunt.known_gaps?.length || 0)} />
            {expandedSections.data && (
              <div className="px-5 pb-5 space-y-3">
                {isEditing ? (
                  <>
                    <EditableTagList label="Data Sources" items={editForm.data_sources} setItems={v => setEditForm(f => ({ ...f, data_sources: v }))} placeholder="e.g., Windows Security, EDR, DNS..."
                      colorCls={isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-100 text-blue-700'} />
                    <EditableTagList label="Known Gaps" items={editForm.known_gaps} setItems={v => setEditForm(f => ({ ...f, known_gaps: v }))} placeholder="e.g., Missing Linux logs..."
                      colorCls={isDarkMode ? 'bg-yellow-900/30 text-yellow-400' : 'bg-yellow-100 text-yellow-700'} />
                  </>
                ) : (
                  <>
                    <div>
                      <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Data Sources</p>
                      {(hunt.data_sources?.length > 0) ? (
                        <div className="flex flex-wrap gap-1.5">
                          {hunt.data_sources.map((ds, i) => (
                            <span key={i} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-100 text-blue-700'}`}>{ds}</span>
                          ))}
                        </div>
                      ) : <p className={`text-sm ${textSecondary}`}>No data sources defined</p>}
                    </div>
                    <div>
                      <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Known Coverage Gaps</p>
                      {(hunt.known_gaps?.length > 0) ? (
                        <div className="flex flex-wrap gap-1.5">
                          {hunt.known_gaps.map((g, i) => (
                            <span key={i} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-yellow-900/30 text-yellow-400' : 'bg-yellow-100 text-yellow-700'}`}>{g}</span>
                          ))}
                        </div>
                      ) : <p className={`text-sm ${textSecondary}`}>No known gaps identified</p>}
                    </div>
                  </>
                )}
              </div>
            )}
          </div>

          {/* Analytic Methods & Starter Queries */}
          <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
            <SectionHeader sectionKey="analytic" icon={FiBarChart2} title="Analytic Methods & Starter Queries"
              count={hunt.starter_queries?.length || 0} />
            {expandedSections.analytic && (
              <div className="px-5 pb-5 space-y-3">
                {isEditing ? (
                  <>
                    <div>
                      <label className={`text-xs font-medium ${textSecondary}`}>Analytic Methods</label>
                      <textarea value={editForm.analytic_methods} onChange={e => setEditForm(f => ({ ...f, analytic_methods: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none mt-1`} rows={3}
                        placeholder="Statistical analysis, stack counting, frequency analysis, etc." />
                    </div>
                    <div>
                      <label className={`text-xs font-medium ${textSecondary}`}>Starter Queries</label>
                      <div className="space-y-2 mt-1">
                        {(editForm.starter_queries || []).map((q, i) => (
                          <div key={i} className={`p-3 rounded-lg border ${isDarkMode ? 'bg-[#2a2a2a] border-[#333]' : 'bg-gray-50 border-gray-200'} space-y-2`}>
                            <div className="flex gap-2">
                              <input type="text" value={q.name || ''} placeholder="Query name"
                                onChange={e => { const qs = [...editForm.starter_queries]; qs[i] = { ...qs[i], name: e.target.value }; setEditForm(f => ({ ...f, starter_queries: qs })) }}
                                className={`flex-1 px-2 py-1.5 text-sm rounded border ${inputCls}`} />
                              <select value={q.platform || ''} onChange={e => { const qs = [...editForm.starter_queries]; qs[i] = { ...qs[i], platform: e.target.value }; setEditForm(f => ({ ...f, starter_queries: qs })) }}
                                className={`px-2 py-1.5 text-sm rounded border ${inputCls}`}>
                                <option value="">Platform</option>
                                {['Splunk', 'Elastic/KQL', 'Microsoft Sentinel', 'CrowdStrike', 'Carbon Black', 'SQL', 'Sigma', 'Yara', 'Other'].map(p => <option key={p} value={p}>{p}</option>)}
                              </select>
                              <button onClick={() => setEditForm(f => ({ ...f, starter_queries: f.starter_queries.filter((_, j) => j !== i) }))}
                                className={`p-1.5 rounded ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                                <FiTrash2 size={14} />
                              </button>
                            </div>
                            <textarea value={q.query || ''} placeholder="Enter query..."
                              onChange={e => { const qs = [...editForm.starter_queries]; qs[i] = { ...qs[i], query: e.target.value }; setEditForm(f => ({ ...f, starter_queries: qs })) }}
                              className={`w-full px-2 py-1.5 text-xs font-mono rounded border ${inputCls} resize-none`} rows={3} />
                          </div>
                        ))}
                        <button onClick={() => setEditForm(f => ({ ...f, starter_queries: [...(f.starter_queries || []), { name: '', query: '', platform: '' }] }))}
                          className={`w-full py-2 border-2 border-dashed rounded-lg text-sm flex items-center justify-center gap-1 ${isDarkMode ? 'border-[#3a3a3a] text-gray-400 hover:text-teal-400 hover:border-teal-500/30' : 'border-gray-300 text-gray-500 hover:text-teal-600 hover:border-teal-500/50'}`}>
                          <FiPlus size={14} /> Add Query
                        </button>
                      </div>
                    </div>
                  </>
                ) : (
                  <>
                    <div>
                      <p className={`text-xs font-medium uppercase ${textSecondary}`}>Analytic Methods</p>
                      <p className={`mt-1 text-sm ${textPrimary}`}>{hunt.analytic_methods || <span className={textSecondary}>Not defined</span>}</p>
                    </div>
                    {hunt.starter_queries?.length > 0 && (
                      <div>
                        <p className={`text-xs font-medium uppercase ${textSecondary} mb-2`}>Starter Queries</p>
                        <div className="space-y-2">
                          {hunt.starter_queries.map((q, i) => (
                            <div key={i} className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                              <div className="flex items-center justify-between mb-1">
                                <span className={`text-sm font-medium ${textPrimary}`}>{q.name || `Query ${i + 1}`}</span>
                                {q.platform && <Badge colorClass="bg-blue-500/20 text-blue-400">{q.platform}</Badge>}
                              </div>
                              <pre className={`text-xs font-mono whitespace-pre-wrap ${textSecondary}`}>{q.query || q}</pre>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}
          </div>

          {/* Escalation & Triage */}
          <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
            <SectionHeader sectionKey="escalation" icon={FiAlertTriangle} title="Escalation & Triage Criteria" />
            {expandedSections.escalation && (
              <div className="px-5 pb-5 space-y-3">
                {isEditing ? (
                  <>
                    <div><label className={`text-xs font-medium ${textSecondary}`}>Triage Criteria</label>
                      <textarea value={editForm.triage_criteria} onChange={e => setEditForm(f => ({ ...f, triage_criteria: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none mt-1`} rows={2} placeholder="When to escalate findings to triage..." /></div>
                    <div><label className={`text-xs font-medium ${textSecondary}`}>Investigation Procedures</label>
                      <textarea value={editForm.investigation_procedures} onChange={e => setEditForm(f => ({ ...f, investigation_procedures: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none mt-1`} rows={2} placeholder="Steps to investigate confirmed findings..." /></div>
                    <div><label className={`text-xs font-medium ${textSecondary}`}>Escalation Criteria</label>
                      <textarea value={editForm.escalation_criteria} onChange={e => setEditForm(f => ({ ...f, escalation_criteria: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none mt-1`} rows={2} placeholder="Criteria for escalation to IR..." /></div>
                    <div><label className={`text-xs font-medium ${textSecondary}`}>Containment Playbooks</label>
                      <textarea value={editForm.containment_playbooks} onChange={e => setEditForm(f => ({ ...f, containment_playbooks: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none mt-1`} rows={2} placeholder="Pre-approved containment actions..." /></div>
                  </>
                ) : (
                  <>
                    {[
                      { label: 'Triage Criteria', value: hunt.triage_criteria },
                      { label: 'Investigation Procedures', value: hunt.investigation_procedures },
                      { label: 'Escalation Criteria', value: hunt.escalation_criteria },
                      { label: 'Containment Playbooks', value: hunt.containment_playbooks },
                    ].map(item => (
                      <div key={item.label}>
                        <p className={`text-xs font-medium uppercase ${textSecondary}`}>{item.label}</p>
                        <p className={`mt-1 text-sm whitespace-pre-wrap ${textPrimary}`}>{item.value || <span className={textSecondary}>Not defined</span>}</p>
                      </div>
                    ))}
                  </>
                )}
              </div>
            )}
          </div>

          {/* Success Criteria */}
          <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
            <SectionHeader sectionKey="success" icon={FiCheckCircle} title="Success Criteria" count={hunt.success_criteria?.length || 0} />
            {expandedSections.success && (
              <div className="px-5 pb-5">
                {isEditing ? (
                  <EditableTagList label="" items={editForm.success_criteria} setItems={v => setEditForm(f => ({ ...f, success_criteria: v }))} placeholder="Add a success criterion..."
                    colorCls={isDarkMode ? 'bg-green-900/30 text-green-400' : 'bg-green-100 text-green-700'} />
                ) : (
                  (hunt.success_criteria?.length > 0) ? (
                    <ul className="space-y-1">
                      {hunt.success_criteria.map((c, i) => (
                        <li key={i} className={`flex items-start gap-2 text-sm ${textPrimary}`}>
                          <FiCheckCircle size={14} className="text-green-500 mt-0.5 flex-shrink-0" />
                          {c}
                        </li>
                      ))}
                    </ul>
                  ) : <p className={`text-sm ${textSecondary}`}>No success criteria defined</p>
                )}
              </div>
            )}
          </div>

          {/* Outcomes, Metrics & Follow-Up */}
          <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
            <SectionHeader sectionKey="outcomes" icon={FiBarChart2} title="Outcomes, Metrics & Follow-Up" />
            {expandedSections.outcomes && (
              <div className="px-5 pb-5 space-y-3">
                {isEditing ? (
                  <>
                    <div><label className={`text-xs font-medium ${textSecondary}`}>Outcomes</label>
                      <textarea value={editForm.outcomes} onChange={e => setEditForm(f => ({ ...f, outcomes: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none mt-1`} rows={3} placeholder="Hunt outcomes..." /></div>
                    <div><label className={`text-xs font-medium ${textSecondary}`}>Completion Summary</label>
                      <textarea value={editForm.completion_summary} onChange={e => setEditForm(f => ({ ...f, completion_summary: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none mt-1`} rows={2} placeholder="Summary of hunt completion..." /></div>
                    <div><label className={`text-xs font-medium ${textSecondary}`}>Recommendations</label>
                      <textarea value={editForm.recommendations} onChange={e => setEditForm(f => ({ ...f, recommendations: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none mt-1`} rows={2} placeholder="Post-hunt recommendations..." /></div>
                    <EditableTagList label="Follow-Up Actions" items={editForm.follow_up_actions} setItems={v => setEditForm(f => ({ ...f, follow_up_actions: v }))} placeholder="Add follow-up action..."
                      colorCls={isDarkMode ? 'bg-orange-900/30 text-orange-400' : 'bg-orange-100 text-orange-700'} />
                  </>
                ) : (
                  <>
                    <div><p className={`text-xs font-medium uppercase ${textSecondary}`}>Outcomes</p>
                      <p className={`mt-1 text-sm whitespace-pre-wrap ${textPrimary}`}>{hunt.outcomes || <span className={textSecondary}>Not yet recorded</span>}</p></div>
                    {hunt.follow_up_actions?.length > 0 && (
                      <div>
                        <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Follow-Up Actions</p>
                        <ul className="space-y-1">
                          {hunt.follow_up_actions.map((a, i) => (
                            <li key={i} className={`flex items-start gap-2 text-sm ${textPrimary}`}>
                              <FiChevronRight size={14} className="text-orange-500 mt-0.5 flex-shrink-0" />{a}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}
          </div>

          {/* Recurring Schedule & Maturity */}
          <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
            <SectionHeader sectionKey="schedule" icon={FiRefreshCw} title="Recurring Schedule & Maturity" />
            {expandedSections.schedule && (
              <div className="px-5 pb-5 space-y-3">
                {isEditing ? (
                  <>
                    <div><label className={`text-xs font-medium ${textSecondary}`}>Recurring Schedule</label>
                      <input type="text" value={editForm.recurring_schedule} onChange={e => setEditForm(f => ({ ...f, recurring_schedule: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} mt-1`} placeholder="e.g., Monthly, Quarterly, Ad-hoc..." /></div>
                    <div><label className={`text-xs font-medium ${textSecondary}`}>Maturity Assessment</label>
                      <textarea value={editForm.maturity_assessment} onChange={e => setEditForm(f => ({ ...f, maturity_assessment: e.target.value }))}
                        className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none mt-1`} rows={2} placeholder="Hunt maturity level and assessment notes..." /></div>
                  </>
                ) : (
                  <>
                    <div><p className={`text-xs font-medium uppercase ${textSecondary}`}>Recurring Schedule</p>
                      <p className={`mt-1 text-sm ${textPrimary}`}>{hunt.recurring_schedule || <span className={textSecondary}>Not scheduled</span>}</p></div>
                    <div><p className={`text-xs font-medium uppercase ${textSecondary}`}>Maturity Assessment</p>
                      <p className={`mt-1 text-sm ${textPrimary}`}>{hunt.maturity_assessment || <span className={textSecondary}>Not assessed</span>}</p></div>
                  </>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Sidebar - Right column */}
        <div className="space-y-4">
          {/* Summary */}
          <div className={`p-5 rounded-xl border ${cardBg}`}>
            <h3 className={`font-semibold mb-3 ${textPrimary}`}>Summary</h3>
            <div className="space-y-2">
              {[
                { label: 'Lead Analyst', value: hunt.lead_analyst_name || 'Unassigned' },
                { label: 'Created By', value: hunt.created_by_name || '—' },
                { label: 'Created', value: hunt.created_at ? new Date(hunt.created_at).toLocaleDateString() : '—' },
                { label: 'Start Date', value: hunt.start_date || '—' },
                { label: 'End Date', value: hunt.end_date || '—' },
                { label: 'Hunt Type', value: hunt.hunt_type?.replace('_', ' ') || '—' },
                { label: 'Timeframe', value: (hunt.timeframe_start || hunt.timeframe_end) ? `${hunt.timeframe_start || '?'} → ${hunt.timeframe_end || '?'}` : '—' },
              ].map(item => (
                <div key={item.label} className="flex justify-between items-center">
                  <span className={`text-sm ${textSecondary}`}>{item.label}</span>
                  <span className={`text-sm font-medium ${textPrimary}`}>{item.value}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Counts */}
          <div className={`p-5 rounded-xl border ${cardBg}`}>
            <h3 className={`font-semibold mb-3 ${textPrimary}`}>Counts</h3>
            <div className="grid grid-cols-2 gap-3">
              {[
                { label: 'Actors', count: hunt.actor_count || 0, icon: FiTarget, tab: 'actors' },
                { label: 'Intel', count: hunt.intel_count || 0, icon: FiBookOpen, tab: 'intel' },
                { label: 'Phases', count: hunt.phase_count || 0, icon: FiLayers, tab: 'plan' },
                { label: 'Hypotheses', count: hunt.hypothesis_count || 0, icon: FiActivity, tab: 'hypotheses' },
                { label: 'Evidence', count: hunt.evidence_count || 0, icon: FiDatabase, tab: 'evidence' },
                { label: 'Comments', count: hunt.comment_count || 0, icon: FiMessageSquare, tab: 'comments' },
            ].map(item => {
              const Icon = item.icon
              return (
                <div key={item.label} onClick={() => onNavigateTab?.(item.tab)}
                  className={`flex items-center gap-2 p-2 rounded-lg cursor-pointer transition-all ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#333]' : 'bg-gray-50 hover:bg-gray-100'}`}
                  title={`Go to ${item.label} tab`}>
                  <Icon size={14} className="text-teal-500" />
                  <div>
                    <p className={`text-lg font-bold ${textPrimary}`}>{item.count}</p>
                    <p className={`text-xs ${textSecondary}`}>{item.label}</p>
                  </div>
                </div>
              )
            })}
          </div>
        </div>

        {/* MITRE ATT&CK */}
        <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
          <SectionHeader sectionKey="mitre" icon={FiTarget} title="MITRE ATT&CK"
            count={(hunt.mitre_tactics?.length || 0) + (hunt.mitre_techniques?.length || 0)} />
          {expandedSections.mitre && (
            <div className="px-5 pb-5 space-y-2">
              {isEditing ? (
                <>
                  <div>
                    <label className={`text-xs font-medium ${textSecondary}`}>Tactics</label>
                    <div className="flex flex-wrap gap-1 mt-1">
                      {MITRE_TACTICS.map(t => {
                        const sel = editForm.mitre_tactics?.includes(t)
                        return (
                          <button key={t} type="button" onClick={() => setEditForm(f => ({
                            ...f,
                            mitre_tactics: sel ? f.mitre_tactics.filter(x => x !== t) : [...(f.mitre_tactics || []), t],
                          }))} className={`px-2 py-0.5 rounded text-xs transition-colors ${sel ? 'bg-purple-500/30 text-purple-400 ring-1 ring-purple-500' : isDarkMode ? 'bg-[#2a2a2a] text-gray-500 hover:text-gray-300' : 'bg-gray-100 text-gray-400 hover:text-gray-600'}`}>
                            {t}
                          </button>
                        )
                      })}
                    </div>
                  </div>
                  <div>
                    <label className={`text-xs font-medium ${textSecondary}`}>Techniques</label>
                    {/* Selected techniques */}
                    {editForm.mitre_techniques?.length > 0 && (
                      <div className="flex flex-wrap gap-1 mt-1 mb-1">
                        {editForm.mitre_techniques.map(t => (
                          <span key={t} className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs bg-blue-500/30 text-blue-400 ring-1 ring-blue-500">
                            {t}
                            <button type="button" onClick={() => setEditForm(f => ({
                              ...f, mitre_techniques: f.mitre_techniques.filter(x => x !== t),
                            }))}><FiX size={10} /></button>
                          </span>
                        ))}
                      </div>
                    )}
                    {/* Live search results to add */}
                    <input type="text" value={techSearch} onChange={e => setTechSearch(e.target.value)}
                      placeholder="Search techniques..." className={`w-full px-3 py-1.5 rounded-lg border text-sm mt-1 ${inputCls}`} />
                    <div className="flex flex-wrap gap-1 mt-1 max-h-40 overflow-y-auto">
                      {liveTechniques.filter(t => !editForm.mitre_techniques?.includes(t)).map(t => (
                        <button key={t} type="button" onClick={() => setEditForm(f => ({
                          ...f,
                          mitre_techniques: [...(f.mitre_techniques || []), t],
                        }))} className={`px-2 py-0.5 rounded text-xs transition-colors ${isDarkMode ? 'bg-[#2a2a2a] text-gray-500 hover:text-gray-300' : 'bg-gray-100 text-gray-400 hover:text-gray-600'}`}>
                          {t}
                        </button>
                      ))}
                    </div>
                  </div>
                </>
              ) : (
                <>
                  {hunt.mitre_tactics?.length > 0 && (
                    <div>
                      <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Tactics</p>
                      <div className="flex flex-wrap gap-1">
                        {hunt.mitre_tactics.map(t => (
                          <span key={t} className="px-2 py-0.5 rounded text-xs bg-purple-500/20 text-purple-600 dark:text-purple-400">{t}</span>
                        ))}
                      </div>
                    </div>
                  )}
                  {hunt.mitre_techniques?.length > 0 && (
                    <div>
                      <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Techniques</p>
                      <div className="flex flex-wrap gap-1">
                        {hunt.mitre_techniques.map(t => (
                          <span key={t} className="px-2 py-0.5 rounded text-xs bg-blue-500/20 text-blue-600 dark:text-blue-400">{t}</span>
                        ))}
                      </div>
                    </div>
                  )}
                  {!hunt.mitre_tactics?.length && !hunt.mitre_techniques?.length && (
                    <p className={`text-sm ${textSecondary}`}>No MITRE mappings yet — click Edit to add</p>
                  )}

                  {/* B4: Coverage Gaps */}
                  <HuntMitreInsights huntId={huntId} techniques={hunt.mitre_techniques || []}
                    isDarkMode={isDarkMode} textPrimary={textPrimary} textSecondary={textSecondary} cardBg={cardBg} />
                </>
              )}
            </div>
          )}
        </div>

        {/* Team Members */}
        <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
          <SectionHeader sectionKey="team" icon={FiUsers} title="Team Members" count={teamMembers.length} />
          {expandedSections.team && (
            <div className="px-5 pb-5 space-y-2">
              {teamMembers.map(m => (
                <div key={m.id} className={`flex items-center justify-between p-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                  <div>
                    <p className={`text-sm font-medium ${textPrimary}`}>{m.analyst_name || `Analyst #${m.analyst_id}`}</p>
                    <div className="flex items-center gap-2">
                      <Badge colorClass="bg-indigo-500/20 text-indigo-500">{m.role?.replace('_', ' ')}</Badge>
                      {m.time_budget_hours && <span className={`text-xs ${textSecondary}`}>{m.time_budget_hours}h budget</span>}
                    </div>
                  </div>
                  {isCreator && <button onClick={async () => {
                    const ok = await confirm({ title: 'Remove Team Member', message: `Remove ${m.analyst_name || 'this member'} from the hunt team?`, severity: 'danger', confirmLabel: 'Remove' })
                    if (ok) removeTeamMutation.mutate(m.id)
                  }} className="text-red-500 hover:text-red-400"><FiTrash2 size={14} /></button>}
                </div>
              ))}
              {isCreator && (showTeamAdd ? (
                <div className={`space-y-2 p-3 rounded-lg border ${isDarkMode ? 'border-[#3a3a3a]' : 'border-gray-200'}`}>
                  <select value={teamForm.analyst_id} onChange={e => setTeamForm(f => ({ ...f, analyst_id: e.target.value }))} className={`w-full px-3 py-1.5 rounded border text-sm ${inputCls}`}>
                    <option value="">Select Analyst</option>
                    {(analysts || []).map(a => <option key={a.id} value={a.id}>{getAnalystName(a)}</option>)}
                  </select>
                  <select value={teamForm.role} onChange={e => setTeamForm(f => ({ ...f, role: e.target.value }))} className={`w-full px-3 py-1.5 rounded border text-sm ${inputCls}`}>
                    {TEAM_ROLES.map(r => <option key={r.value} value={r.value}>{r.label}</option>)}
                  </select>
                  <div className="flex gap-2">
                    <button onClick={() => addTeamMutation.mutate({ analyst_id: parseInt(teamForm.analyst_id), role: teamForm.role })}
                      className="btn-primary text-sm flex-1" disabled={!teamForm.analyst_id}>Add</button>
                    <button onClick={() => setShowTeamAdd(false)} className="btn-secondary text-sm">Cancel</button>
                  </div>
                </div>
              ) : (
                <button onClick={() => setShowTeamAdd(true)} className={`w-full text-sm flex items-center justify-center gap-1 py-2 rounded-lg border border-dashed ${isDarkMode ? 'border-[#3a3a3a] text-gray-500 hover:text-gray-300' : 'border-gray-300 text-gray-400 hover:text-gray-600'}`}>
                  <FiPlus size={14} /> Add Member
                </button>
              ))}
              {isCreator && (
                <div className={`mt-3 pt-3 border-t ${isDarkMode ? 'border-[#333]' : 'border-gray-200'}`}>
                  {showTransfer ? (
                    <div className={`space-y-2 p-3 rounded-lg border ${isDarkMode ? 'border-[#3a3a3a]' : 'border-gray-200'}`}>
                      <p className={`text-xs font-medium ${textSecondary}`}>Transfer ownership to:</p>
                      <select value={transferTargetId} onChange={e => setTransferTargetId(e.target.value)} className={`w-full px-3 py-1.5 rounded border text-sm ${inputCls}`}>
                        <option value="">Select new owner</option>
                        {(analysts || []).filter(a => a.id !== hunt.created_by).map(a => <option key={a.id} value={a.id}>{getAnalystName(a)}</option>)}
                      </select>
                      <div className="flex gap-2">
                        <button onClick={() => { if (transferTargetId) transferMutation.mutate(parseInt(transferTargetId)) }}
                          className="btn-primary text-sm flex-1" disabled={!transferTargetId || transferMutation.isPending}>Transfer</button>
                        <button onClick={() => { setShowTransfer(false); setTransferTargetId('') }} className="btn-secondary text-sm">Cancel</button>
                      </div>
                    </div>
                  ) : (
                    <button onClick={() => setShowTransfer(true)} className={`w-full text-sm flex items-center justify-center gap-1 py-2 rounded-lg border border-dashed ${isDarkMode ? 'border-[#3a3a3a] text-gray-500 hover:text-gray-300' : 'border-gray-300 text-gray-400 hover:text-gray-600'}`}>
                      <FiRefreshCw size={14} /> Transfer Ownership
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
    </div>
  )
}

// ============================================================================
// Actors Tab
// ============================================================================
function ActorsTab({ huntId, actors, canEdit }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [showLinkModal, setShowLinkModal] = useState(false)
  const [showCreateModal, setShowCreateModal] = useState(false)
  const [showMitreImport, setShowMitreImport] = useState(false)
  const [expandedActor, setExpandedActor] = useState(null)

  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const unlinkMutation = useMutation({
    mutationFn: (actorId) => unlinkHuntActor(huntId, actorId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Actor unlinked')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to unlink actor'),
  })

  const linkMutation = useMutation({
    mutationFn: ({ actorId, role }) => linkHuntActor(huntId, actorId, role),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Actor linked')
      setShowLinkModal(false)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to link actor'),
  })

  const createActorMutation = useMutation({
    mutationFn: createThreatActor,
    onSuccess: (created) => {
      if (created?.id) {
        linkMutation.mutate({ actorId: created.id, role: 'primary' })
      }
      queryClient.invalidateQueries({ queryKey: ['threatActors'] })
      toast.success('Threat actor created and linked')
      setShowCreateModal(false)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to create actor'),
  })

  const mitreImportMutation = useMutation({
    mutationFn: (attackId) => importMitreGroupToHunt(huntId, attackId),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success(`Imported ${data.actor_name}: ${data.techniques_count} techniques, ${data.software_count} software, ${data.campaign_count} campaigns`)
      setShowMitreImport(false)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to import MITRE group'),
  })

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className={`font-semibold ${textPrimary}`}>Linked Threat Actors ({actors.length})</h3>
        {canEdit && <div className="flex gap-2">
          <button onClick={() => setShowMitreImport(true)} className="btn-secondary flex items-center gap-1 text-sm">
            <FiDatabase size={14} /> Import from MITRE
          </button>
          <button onClick={() => setShowLinkModal(true)} className="btn-secondary flex items-center gap-1 text-sm">
            <FiLink size={14} /> Link Existing
          </button>
          <button onClick={() => setShowCreateModal(true)} className="btn-primary flex items-center gap-1 text-sm">
            <FiPlus size={14} /> New Actor
          </button>
        </div>}
      </div>

      {actors.length === 0 ? (
        <div className={`text-center py-12 ${textSecondary}`}>
          <FiTarget size={36} className="mx-auto mb-3 opacity-30" />
          <p>No threat actors linked yet</p>
        </div>
      ) : (
        <div className="space-y-3">
          {actors.map(actor => (
            <div key={actor.id} className={`p-4 rounded-xl border ${cardBg}`}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${isDarkMode ? 'bg-red-900/30' : 'bg-red-100'}`}>
                    <FiTarget size={18} className="text-red-500" />
                  </div>
                  <div>
                    <h4 className={`font-medium ${textPrimary}`}>{actor.name}</h4>
                    <div className="flex items-center gap-2 mt-0.5">
                      <span className={`text-xs ${textSecondary}`}>{actor.actor_type}</span>
                      {actor.origin_country && <span className={`text-xs ${textSecondary}`}>• {actor.origin_country}</span>}
                      <Badge colorClass={STATUS_COLORS[actor.status] || 'bg-gray-500/20 text-gray-400'}>
                        {actor.status}
                      </Badge>
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setExpandedActor(expandedActor === actor.id ? null : actor.id)}
                    className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
                    title="View details"
                  >
                    <FiChevronRight size={16} className={`transition-transform ${expandedActor === actor.id ? 'rotate-90' : ''}`} />
                  </button>
                  <button
                    onClick={() => navigate(`/knowledge-graph?center_type=threat_actor&center_id=${actor.id}&depth=2`)}
                    className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
                    title="View in Knowledge Graph"
                  >
                    <FiShare2 size={16} />
                  </button>
                  {canEdit && <button
                    onClick={() => unlinkMutation.mutate(actor.id)}
                    className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}
                    title="Unlink actor"
                  >
                    <FiX size={16} />
                  </button>}
                </div>
              </div>
              {actor.description && (
                <p className={`text-sm mt-2 ${textSecondary}`}>{actor.description}</p>
              )}
              {actor.aliases?.length > 0 && (
                <div className="flex flex-wrap gap-1 mt-2">
                  {actor.aliases.map(a => (
                    <span key={a} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-600'}`}>{a}</span>
                  ))}
                </div>
              )}

              {/* Expanded actor detail with sub-entity tabs */}
              {expandedActor === actor.id && (
                <ActorDetailPanel actorId={actor.id} />
              )}
            </div>
          ))}
        </div>
      )}

      {/* Link existing actor modal */}
      {showLinkModal && (
        <LinkActorModal
          onClose={() => setShowLinkModal(false)}
          onLink={(actorId) => linkMutation.mutate({ actorId, role: 'primary' })}
          excludeIds={actors.map(a => a.id)}
        />
      )}

      {/* Create new actor modal */}
      {showCreateModal && (
        <CreateActorModal
          onClose={() => setShowCreateModal(false)}
          onSubmit={(data) => createActorMutation.mutate(data)}
          isPending={createActorMutation.isPending}
        />
      )}

      {/* Import MITRE group modal */}
      {showMitreImport && (
        <ImportMitreGroupModal
          onClose={() => setShowMitreImport(false)}
          onImport={(attackId) => mitreImportMutation.mutate(attackId)}
          isPending={mitreImportMutation.isPending}
          existingActorNames={actors.map(a => a.name)}
        />
      )}
    </div>
  )
}

// ============================================================================
// Actor Detail Panel (IOCs, Infra, TTPs, Timeline)
// ============================================================================
function ActorDetailPanel({ actorId }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const [subTab, setSubTab] = useState('iocs')
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const { data: iocs = [] } = useQuery({ queryKey: ['actorIOCs', actorId], queryFn: () => getActorIOCs(actorId) })
  const { data: infra = [] } = useQuery({ queryKey: ['actorInfra', actorId], queryFn: () => getActorInfra(actorId) })
  const { data: ttps = [] } = useQuery({ queryKey: ['actorTTPs', actorId], queryFn: () => getActorTTPs(actorId) })
  const { data: timeline = [] } = useQuery({ queryKey: ['actorTimeline', actorId], queryFn: () => getActorTimeline(actorId) })

  const [showAddForm, setShowAddForm] = useState(false)
  const [addForm, setAddForm] = useState({})

  const addIOCMutation = useMutation({
    mutationFn: (data) => addActorIOC(actorId, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['actorIOCs', actorId] }); toast.success('IOC added'); setShowAddForm(false) },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to add IOC'),
  })

  const addInfraMutation = useMutation({
    mutationFn: (data) => addActorInfra(actorId, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['actorInfra', actorId] }); toast.success('Infrastructure added'); setShowAddForm(false) },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to add infrastructure'),
  })

  const addTTPMutation = useMutation({
    mutationFn: (data) => addActorTTP(actorId, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['actorTTPs', actorId] }); toast.success('TTP added'); setShowAddForm(false) },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to add TTP'),
  })

  const addTimelineMutation = useMutation({
    mutationFn: (data) => addActorTimelineEvent(actorId, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['actorTimeline', actorId] }); toast.success('Event added'); setShowAddForm(false) },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to add timeline event'),
  })

  const subTabs = [
    { key: 'iocs', label: `IOCs (${iocs.length})` },
    { key: 'infra', label: `Infrastructure (${infra.length})` },
    { key: 'ttps', label: `TTPs (${ttps.length})` },
    { key: 'timeline', label: `Timeline (${timeline.length})` },
  ]

  return (
    <div className={`mt-3 pt-3 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
      <div className="flex items-center gap-2 mb-3 overflow-x-auto">
        {subTabs.map(t => (
          <button key={t.key} onClick={() => { setSubTab(t.key); setShowAddForm(false) }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition-colors ${
              subTab === t.key
                ? 'bg-teal-500/20 text-teal-500'
                : isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-500 hover:bg-gray-100'
            }`}>
            {t.label}
          </button>
        ))}
        <button onClick={() => { setShowAddForm(!showAddForm); setAddForm({}) }}
          className="ml-auto px-3 py-1.5 rounded-lg text-xs font-medium text-teal-500 hover:bg-teal-500/10">
          <FiPlus size={14} className="inline mr-1" /> Add
        </button>
      </div>

      {/* Add form */}
      {showAddForm && (
        <div className={`p-3 rounded-lg mb-3 ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
          {subTab === 'iocs' && (
            <div className="flex gap-2 items-end flex-wrap">
              <select onChange={e => setAddForm(f => ({ ...f, ioc_type: e.target.value }))} className={`px-2 py-1.5 rounded border text-sm ${inputCls}`}>
                <option value="">Type</option>
                {['ip', 'domain', 'hash', 'url', 'email', 'certificate', 'mutex', 'registry', 'other'].map(t => <option key={t} value={t}>{t}</option>)}
              </select>
              <input placeholder="Value" onChange={e => setAddForm(f => ({ ...f, value: e.target.value }))} className={`flex-1 px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              <input placeholder="Context" onChange={e => setAddForm(f => ({ ...f, context: e.target.value }))} className={`flex-1 px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              <button onClick={() => addForm.ioc_type && addForm.value && addIOCMutation.mutate(addForm)} className="btn-primary text-sm px-3 py-1.5">Add</button>
            </div>
          )}
          {subTab === 'infra' && (
            <div className="flex gap-2 items-end flex-wrap">
              <input placeholder="Value (IP/Domain)" onChange={e => setAddForm(f => ({ ...f, value: e.target.value }))} className={`flex-1 px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              <select onChange={e => setAddForm(f => ({ ...f, infra_type: e.target.value }))} className={`px-2 py-1.5 rounded border text-sm ${inputCls}`}>
                {['c2', 'staging', 'exfil', 'phishing', 'distribution', 'proxy', 'other'].map(t => <option key={t} value={t}>{t}</option>)}
              </select>
              <input placeholder="Hosting Provider" onChange={e => setAddForm(f => ({ ...f, hosting_provider: e.target.value }))} className={`flex-1 px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              <button onClick={() => addForm.value && addInfraMutation.mutate(addForm)} className="btn-primary text-sm px-3 py-1.5">Add</button>
            </div>
          )}
          {subTab === 'ttps' && (
            <div className="flex gap-2 items-end flex-wrap">
              <input placeholder="Technique ID (e.g., T1566)" onChange={e => setAddForm(f => ({ ...f, technique_id: e.target.value }))} className={`px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              <input placeholder="Technique Name" onChange={e => setAddForm(f => ({ ...f, technique_name: e.target.value }))} className={`flex-1 px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              <input placeholder="Procedure Description" onChange={e => setAddForm(f => ({ ...f, procedure_description: e.target.value }))} className={`flex-1 px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              <button onClick={() => addForm.technique_id && addTTPMutation.mutate(addForm)} className="btn-primary text-sm px-3 py-1.5">Add</button>
            </div>
          )}
          {subTab === 'timeline' && (
            <div className="flex gap-2 items-end flex-wrap">
              <input type="date" onChange={e => setAddForm(f => ({ ...f, event_date: e.target.value }))} className={`px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              <select onChange={e => setAddForm(f => ({ ...f, event_type: e.target.value }))} className={`px-2 py-1.5 rounded border text-sm ${inputCls}`}>
                {['campaign', 'tool_release', 'infrastructure_change', 'public_report', 'attribution_update', 'other'].map(t => <option key={t} value={t}>{t}</option>)}
              </select>
              <input placeholder="Description *" onChange={e => setAddForm(f => ({ ...f, description: e.target.value }))} className={`flex-1 px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              <button onClick={() => addForm.description && addTimelineMutation.mutate(addForm)} className="btn-primary text-sm px-3 py-1.5">Add</button>
            </div>
          )}
        </div>
      )}

      {/* Data list */}
      {subTab === 'iocs' && (
        <div className="space-y-1">
          {iocs.length === 0 ? <p className={`text-sm ${textSecondary}`}>No IOCs</p> : iocs.map(ioc => (
            <div key={ioc.id} className={`flex items-center justify-between px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
              <div className="flex items-center gap-3">
                <Badge colorClass="bg-orange-500/20 text-orange-500">{ioc.ioc_type}</Badge>
                <span className={`font-mono text-sm ${textPrimary}`}>{ioc.value}</span>
                {ioc.context && <span className={`text-xs ${textSecondary}`}>— {ioc.context}</span>}
              </div>
              <button onClick={() => { deleteActorIOC(actorId, ioc.id).then(() => queryClient.invalidateQueries({ queryKey: ['actorIOCs', actorId] })) }}
                className="text-red-400 hover:text-red-300 p-1"><FiTrash2 size={13} /></button>
            </div>
          ))}
        </div>
      )}
      {subTab === 'infra' && (
        <div className="space-y-1">
          {infra.length === 0 ? <p className={`text-sm ${textSecondary}`}>No infrastructure</p> : infra.map(inf => (
            <div key={inf.id} className={`flex items-center justify-between px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
              <div className="flex items-center gap-3">
                <Badge colorClass="bg-purple-500/20 text-purple-500">{inf.infra_type}</Badge>
                <span className={`font-mono ${textPrimary}`}>{inf.value}</span>
                {inf.hosting_provider && <span className={textSecondary}>({inf.hosting_provider})</span>}
              </div>
              <button onClick={() => { deleteActorInfra(actorId, inf.id).then(() => queryClient.invalidateQueries({ queryKey: ['actorInfra', actorId] })) }}
                className="text-red-400 hover:text-red-300 p-1"><FiTrash2 size={13} /></button>
            </div>
          ))}
        </div>
      )}
      {subTab === 'ttps' && (
        <div className="space-y-1">
          {ttps.length === 0 ? <p className={`text-sm ${textSecondary}`}>No TTPs</p> : ttps.map(ttp => (
            <div key={ttp.id} className={`flex items-center justify-between px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
              <div className="flex items-center gap-3">
                <span className="px-2 py-0.5 rounded text-xs bg-blue-500/20 text-blue-500 font-mono">{ttp.technique_id || '—'}</span>
                <span className={textPrimary}>{ttp.technique_name || ttp.procedure_description || '—'}</span>
              </div>
              <button onClick={() => { deleteActorTTP(actorId, ttp.id).then(() => queryClient.invalidateQueries({ queryKey: ['actorTTPs', actorId] })) }}
                className="text-red-400 hover:text-red-300 p-1"><FiTrash2 size={13} /></button>
            </div>
          ))}
        </div>
      )}
      {subTab === 'timeline' && (
        <div className="space-y-1">
          {timeline.length === 0 ? <p className={`text-sm ${textSecondary}`}>No timeline events</p> : timeline.map(ev => (
            <div key={ev.id} className={`flex items-center justify-between px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
              <div className="flex items-center gap-3">
                <span className={`text-xs ${textSecondary}`}>{ev.event_date || '—'}</span>
                <Badge colorClass="bg-cyan-500/20 text-cyan-500">{ev.event_type}</Badge>
                <span className={textPrimary}>{ev.description}</span>
              </div>
              <button onClick={() => { deleteActorTimelineEvent(actorId, ev.id).then(() => queryClient.invalidateQueries({ queryKey: ['actorTimeline', actorId] })) }}
                className="text-red-400 hover:text-red-300 p-1"><FiTrash2 size={13} /></button>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

// ============================================================================
// Link Actor Modal
// ============================================================================
function LinkActorModal({ onClose, onLink, excludeIds = [] }) {
  const { isDarkMode } = useTheme()
  const [search, setSearch] = useState('')
  const deferredSearch = useDeferredValue(search)
  const { data } = useQuery({
    queryKey: ['threatActors', deferredSearch],
    queryFn: () => getThreatActors({ search: deferredSearch || undefined, limit: 20 }),
  })
  const actors = (data?.items || []).filter(a => !excludeIds.includes(a.id))
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const modalBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4" onClick={onClose}>
      <div className={`w-full max-w-lg rounded-xl border ${modalBg} shadow-2xl`} onClick={e => e.stopPropagation()}>
        <div className="p-4 border-b border-inherit">
          <h3 className={`font-semibold ${textPrimary}`}>Link Threat Actor</h3>
          <input type="text" placeholder="Search actors..." value={search} onChange={e => setSearch(e.target.value)}
            className={`w-full mt-3 px-4 py-2 rounded-lg border ${inputCls}`} />
        </div>
        <div className="p-2 max-h-[400px] overflow-y-auto">
          {actors.length === 0 ? (
            <p className="text-center py-8 text-gray-400 text-sm">No actors found</p>
          ) : actors.map(a => (
            <button key={a.id} onClick={() => onLink(a.id)}
              className={`w-full text-left px-4 py-3 rounded-lg flex items-center gap-3 ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
              <FiTarget size={16} className="text-red-400 flex-shrink-0" />
              <div>
                <p className={`font-medium text-sm ${textPrimary}`}>{a.name}</p>
                <p className="text-xs text-gray-400">{a.actor_type} • {a.status}</p>
              </div>
            </button>
          ))}
        </div>
        <div className="p-4 border-t border-inherit">
          <button onClick={onClose} className="btn-secondary w-full">Cancel</button>
        </div>
      </div>
    </div>
  )
}

// ============================================================================
// Create Actor Modal
// ============================================================================
function CreateActorModal({ onClose, onSubmit, isPending }) {
  const { isDarkMode } = useTheme()
  const [form, setForm] = useState({
    name: '', description: '', actor_type: 'unknown',
    attribution_confidence: 'low', origin_country: '', motivation: 'unknown', status: 'active',
    aliases: [], tags: [],
  })
  const [aliasInput, setAliasInput] = useState('')
  const modalBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4" onClick={onClose}>
      <div className={`w-full max-w-xl rounded-xl border ${modalBg} shadow-2xl max-h-[90vh] overflow-y-auto`} onClick={e => e.stopPropagation()}>
        <div className="p-6 border-b border-inherit">
          <h2 className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>New Threat Actor</h2>
        </div>
        <div className="p-6 space-y-4">
          <input type="text" placeholder="Actor Name *" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))}
            className={`w-full px-4 py-2.5 rounded-lg border ${inputCls}`} />
          <textarea placeholder="Description" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))}
            className={`w-full px-4 py-2.5 rounded-lg border ${inputCls} resize-none`} rows={3} />
          <div className="grid grid-cols-3 gap-3">
            <select value={form.actor_type} onChange={e => setForm(f => ({ ...f, actor_type: e.target.value }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
              {['unknown', 'apt', 'cybercrime', 'hacktivist', 'insider', 'nation_state'].map(t => <option key={t} value={t}>{t}</option>)}
            </select>
            <select value={form.motivation} onChange={e => setForm(f => ({ ...f, motivation: e.target.value }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
              {['unknown', 'espionage', 'financial', 'destruction', 'ideological'].map(t => <option key={t} value={t}>{t}</option>)}
            </select>
            <input type="text" placeholder="Origin Country" value={form.origin_country} onChange={e => setForm(f => ({ ...f, origin_country: e.target.value }))}
              className={`px-3 py-2 rounded-lg border ${inputCls}`} />
          </div>
          <div>
            <label className={`block text-sm mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Aliases</label>
            <div className="flex gap-2">
              <input type="text" value={aliasInput} onChange={e => setAliasInput(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); if (aliasInput.trim()) { setForm(f => ({ ...f, aliases: [...f.aliases, aliasInput.trim()] })); setAliasInput('') }}}}
                className={`flex-1 px-3 py-2 rounded-lg border ${inputCls}`} placeholder="Add alias, press Enter" />
            </div>
            {form.aliases.length > 0 && (
              <div className="flex flex-wrap gap-1 mt-2">
                {form.aliases.map(a => (
                  <span key={a} className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-600'}`}>
                    {a} <button onClick={() => setForm(f => ({ ...f, aliases: f.aliases.filter(x => x !== a) }))}><FiX size={10} /></button>
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
        <div className="p-6 border-t border-inherit flex justify-end gap-3">
          <button onClick={onClose} className="btn-secondary">Cancel</button>
          <button onClick={() => onSubmit(form)} disabled={!form.name.trim() || isPending} className="btn-primary disabled:opacity-50">
            {isPending ? 'Creating...' : 'Create Actor'}
          </button>
        </div>
      </div>
    </div>
  )
}

// ============================================================================
// Import MITRE ATT&CK Group Modal
// ============================================================================
function ImportMitreGroupModal({ onClose, onImport, isPending, existingActorNames = [] }) {
  const { isDarkMode } = useTheme()
  const [search, setSearch] = useState('')
  const deferredSearch = useDeferredValue(search)
  const [selectedGroup, setSelectedGroup] = useState(null)
  const [groupProfile, setGroupProfile] = useState(null)
  const [loadingProfile, setLoadingProfile] = useState(false)

  const { data: groups = [] } = useQuery({
    queryKey: ['mitreGroupSearch', deferredSearch],
    queryFn: () => searchMitreGroups(deferredSearch),
    enabled: deferredSearch.length >= 2,
  })

  const modalBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const cardBg = isDarkMode ? 'bg-[#232323] border-[#333]' : 'bg-gray-50 border-gray-200'

  const handleSelect = async (group) => {
    setSelectedGroup(group)
    setLoadingProfile(true)
    try {
      const profile = await getMitreGroupProfile(group.attack_id)
      setGroupProfile(profile)
    } catch {
      toast.error('Failed to load group profile')
    } finally {
      setLoadingProfile(false)
    }
  }

  const alreadyLinked = selectedGroup && existingActorNames.includes(selectedGroup.name)

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4" onClick={onClose}>
      <div className={`w-full max-w-2xl rounded-xl border ${modalBg} shadow-2xl max-h-[90vh] flex flex-col`} onClick={e => e.stopPropagation()}>
        <div className="p-6 border-b border-inherit">
          <h2 className={`text-lg font-bold ${textPrimary}`}>Import MITRE ATT&CK Threat Group</h2>
          <p className={`text-sm mt-1 ${textSecondary}`}>Search and import a threat group with all associated techniques, software, and campaigns</p>
          <input type="text" placeholder="Search MITRE groups (e.g. APT28, Lazarus, FIN7)..." value={search} onChange={e => { setSearch(e.target.value); setSelectedGroup(null); setGroupProfile(null) }}
            className={`w-full mt-3 px-4 py-2.5 rounded-lg border ${inputCls}`} autoFocus />
        </div>

        <div className="flex-1 overflow-y-auto p-4">
          {!selectedGroup ? (
            <div className="space-y-1">
              {deferredSearch.length < 2 ? (
                <p className={`text-center py-8 text-sm ${textSecondary}`}>Type at least 2 characters to search</p>
              ) : groups.length === 0 ? (
                <p className={`text-center py-8 text-sm ${textSecondary}`}>No groups found</p>
              ) : groups.map(g => (
                <button key={g.attack_id} onClick={() => handleSelect(g)}
                  className={`w-full text-left px-4 py-3 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
                  <div className="flex items-center gap-3">
                    <div className={`w-8 h-8 rounded flex items-center justify-center flex-shrink-0 ${isDarkMode ? 'bg-red-900/30' : 'bg-red-100'}`}>
                      <FiTarget size={14} className="text-red-500" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={`font-medium text-sm ${textPrimary}`}>{g.name}</span>
                        <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>{g.attack_id}</span>
                        {existingActorNames.includes(g.name) && (
                          <span className="text-xs px-1.5 py-0.5 rounded bg-yellow-500/20 text-yellow-500">Already linked</span>
                        )}
                      </div>
                      {g.aliases?.length > 0 && (
                        <p className={`text-xs mt-0.5 ${textSecondary}`}>aka: {g.aliases.slice(0, 5).join(', ')}{g.aliases.length > 5 ? '...' : ''}</p>
                      )}
                      {g.description && <p className={`text-xs mt-0.5 line-clamp-1 ${textSecondary}`}>{g.description}</p>}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          ) : (
            <div className="space-y-4">
              <button onClick={() => { setSelectedGroup(null); setGroupProfile(null) }}
                className={`flex items-center gap-1 text-sm ${textSecondary} hover:text-blue-400`}>
                <FiChevronLeft size={14} /> Back to results
              </button>

              <div className={`p-4 rounded-xl border ${cardBg}`}>
                <div className="flex items-center gap-3 mb-3">
                  <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${isDarkMode ? 'bg-red-900/30' : 'bg-red-100'}`}>
                    <FiTarget size={18} className="text-red-500" />
                  </div>
                  <div>
                    <h3 className={`font-bold ${textPrimary}`}>{selectedGroup.name}</h3>
                    <span className={`text-xs ${textSecondary}`}>{selectedGroup.attack_id}</span>
                  </div>
                </div>
                {selectedGroup.description && (
                  <p className={`text-sm ${textSecondary} mb-3 line-clamp-4`}>{selectedGroup.description}</p>
                )}
                {selectedGroup.aliases?.length > 0 && (
                  <div className="flex flex-wrap gap-1 mb-3">
                    {selectedGroup.aliases.map(a => (
                      <span key={a} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-600'}`}>{a}</span>
                    ))}
                  </div>
                )}
              </div>

              {loadingProfile ? (
                <div className={`text-center py-6 ${textSecondary}`}>
                  <FiRefreshCw size={20} className="mx-auto mb-2 animate-spin" />
                  <p className="text-sm">Loading group profile...</p>
                </div>
              ) : groupProfile && (
                <div className="space-y-3">
                  <h4 className={`font-semibold text-sm ${textPrimary}`}>What will be imported:</h4>
                  <div className="grid grid-cols-2 gap-3">
                    <div className={`p-3 rounded-lg border ${cardBg}`}>
                      <div className="flex items-center gap-2 mb-1">
                        <FiZap size={14} className="text-orange-400" />
                        <span className={`text-xs font-medium ${textSecondary}`}>Direct Techniques</span>
                      </div>
                      <p className={`text-lg font-bold ${textPrimary}`}>{groupProfile.techniques?.length || 0}</p>
                    </div>
                    <div className={`p-3 rounded-lg border ${cardBg}`}>
                      <div className="flex items-center gap-2 mb-1">
                        <FiLayers size={14} className="text-blue-400" />
                        <span className={`text-xs font-medium ${textSecondary}`}>Via Software</span>
                      </div>
                      <p className={`text-lg font-bold ${textPrimary}`}>{groupProfile.indirect_techniques?.length || 0}</p>
                    </div>
                    <div className={`p-3 rounded-lg border ${cardBg}`}>
                      <div className="flex items-center gap-2 mb-1">
                        <FiDatabase size={14} className="text-purple-400" />
                        <span className={`text-xs font-medium ${textSecondary}`}>Software / Tools</span>
                      </div>
                      <p className={`text-lg font-bold ${textPrimary}`}>{groupProfile.software?.length || 0}</p>
                      {groupProfile.software?.length > 0 && (
                        <p className={`text-xs mt-1 ${textSecondary} line-clamp-2`}>{groupProfile.software.map(s => s.name).join(', ')}</p>
                      )}
                    </div>
                    <div className={`p-3 rounded-lg border ${cardBg}`}>
                      <div className="flex items-center gap-2 mb-1">
                        <FiCalendar size={14} className="text-green-400" />
                        <span className={`text-xs font-medium ${textSecondary}`}>Campaigns</span>
                      </div>
                      <p className={`text-lg font-bold ${textPrimary}`}>{groupProfile.campaigns?.length || 0}</p>
                      {groupProfile.campaigns?.length > 0 && (
                        <p className={`text-xs mt-1 ${textSecondary} line-clamp-2`}>{groupProfile.campaigns.map(c => c.name).join(', ')}</p>
                      )}
                    </div>
                  </div>
                  <div className={`p-3 rounded-lg border ${cardBg}`}>
                    <div className="flex items-center gap-2 mb-1">
                      <FiHash size={14} className="text-cyan-400" />
                      <span className={`text-xs font-medium ${textSecondary}`}>Total Unique Techniques</span>
                    </div>
                    <p className={`text-lg font-bold ${textPrimary}`}>{groupProfile.all_techniques?.length || 0}</p>
                    <p className={`text-xs mt-1 ${textSecondary}`}>Will be merged into hunt&apos;s MITRE technique coverage</p>
                  </div>
                </div>
              )}

              {alreadyLinked && (
                <div className="flex items-center gap-2 p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/30">
                  <FiAlertTriangle size={14} className="text-yellow-500 flex-shrink-0" />
                  <p className="text-xs text-yellow-500">An actor with this name is already linked. Importing will update the existing link with new technique data.</p>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="p-4 border-t border-inherit flex justify-end gap-3">
          <button onClick={onClose} className="btn-secondary">Cancel</button>
          {selectedGroup && groupProfile && (
            <button onClick={() => onImport(selectedGroup.attack_id)} disabled={isPending}
              className="btn-primary disabled:opacity-50 flex items-center gap-2">
              {isPending ? (
                <><FiRefreshCw size={14} className="animate-spin" /> Importing...</>
              ) : (
                <><FiDownload size={14} /> Import {selectedGroup.name}</>
              )}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}

// ============================================================================
// Intel Tab
// ============================================================================
function IntelTab({ huntId, intel, canEdit }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [showLinkModal, setShowLinkModal] = useState(false)
  const [showCreateModal, setShowCreateModal] = useState(false)
  const [expandedReport, setExpandedReport] = useState(null)
  const [editingReport, setEditingReport] = useState(null)
  const [editForm, setEditForm] = useState({})
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const unlinkMutation = useMutation({
    mutationFn: (reportId) => unlinkHuntIntel(huntId, reportId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Report unlinked') },
  })

  const linkMutation = useMutation({
    mutationFn: (reportId) => linkHuntIntel(huntId, reportId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Report linked'); setShowLinkModal(false) },
  })

  const updateMutation = useMutation({
    mutationFn: ({ id, data }) => updateIntelReport(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Report updated')
      setEditingReport(null)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to update report'),
  })

  const TLP_COLORS = {
    'TLP:WHITE': 'bg-gray-500/20 text-gray-500',
    'TLP:GREEN': 'bg-green-500/20 text-green-500',
    'TLP:AMBER': 'bg-yellow-500/20 text-yellow-600 dark:text-yellow-400',
    'TLP:AMBER+STRICT': 'bg-orange-500/20 text-orange-500',
    'TLP:RED': 'bg-red-500/20 text-red-500',
  }

  const CONFIDENCE_COLORS = {
    low: 'bg-gray-500/20 text-gray-400',
    medium: 'bg-yellow-500/20 text-yellow-500',
    high: 'bg-orange-500/20 text-orange-500',
    confirmed: 'bg-green-500/20 text-green-500',
  }

  const RELEVANCE_COLORS = {
    direct: 'bg-red-500/20 text-red-400',
    contextual: 'bg-blue-500/20 text-blue-400',
    background: 'bg-gray-500/20 text-gray-400',
  }

  const startEdit = (report) => {
    setEditingReport(report.id)
    setEditForm({
      title: report.title || '', summary: report.summary || '', full_content: report.full_content || '',
      source_name: report.source_name || '', report_type: report.report_type || 'raw_report',
      source_type: report.source_type || 'osint', tlp: report.tlp || 'TLP:AMBER',
      confidence: report.confidence || 'medium', relevance: report.relevance || 'contextual',
    })
  }

  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className={`font-semibold ${textPrimary}`}>Linked Intelligence ({intel.length})</h3>
        {canEdit && <div className="flex gap-2">
          <button onClick={() => setShowLinkModal(true)} className="btn-secondary flex items-center gap-1 text-sm">
            <FiLink size={14} /> Link Existing
          </button>
          <button onClick={() => setShowCreateModal(true)} className="btn-primary flex items-center gap-1 text-sm">
            <FiPlus size={14} /> New Report
          </button>
        </div>}
      </div>

      {intel.length === 0 ? (
        <div className={`text-center py-12 ${textSecondary}`}>
          <FiBookOpen size={36} className="mx-auto mb-3 opacity-30" />
          <p>No intelligence reports linked</p>
          <p className="text-xs mt-1">Link existing reports or create new ones to build your intelligence picture</p>
        </div>
      ) : (
        <div className="space-y-3">
          {intel.map(report => (
            <div key={report.id} className={`rounded-xl border ${cardBg}`}>
              <div className="p-4 flex items-start justify-between">
                <div className="flex-1 min-w-0 cursor-pointer" onClick={() => setExpandedReport(expandedReport === report.id ? null : report.id)}>
                  <div className="flex items-center gap-2 mb-1 flex-wrap">
                    <Badge colorClass={TLP_COLORS[report.tlp] || TLP_COLORS['TLP:AMBER']}>{report.tlp}</Badge>
                    <Badge colorClass="bg-blue-500/20 text-blue-500">{report.report_type?.replace(/_/g, ' ')}</Badge>
                    {report.confidence && <Badge colorClass={CONFIDENCE_COLORS[report.confidence] || CONFIDENCE_COLORS.medium}>{report.confidence}</Badge>}
                    {report.relevance && <Badge colorClass={RELEVANCE_COLORS[report.relevance] || RELEVANCE_COLORS.contextual}>{report.relevance}</Badge>}
                    <span className={`text-xs ${textSecondary}`}>
                      {expandedReport === report.id ? <FiChevronUp size={14} /> : <FiChevronDown size={14} />}
                    </span>
                  </div>
                  <h4 className={`font-medium ${textPrimary}`}>{report.title}</h4>
                  {report.summary && expandedReport !== report.id && <p className={`text-sm mt-1 line-clamp-2 ${textSecondary}`}>{report.summary}</p>}
                  <div className={`flex items-center gap-3 mt-2 text-xs ${textSecondary}`}>
                    <span>{report.source_type} {report.source_name ? `— ${report.source_name}` : ''}</span>
                    {report.publish_date && <span><FiCalendar size={10} className="inline mr-1" />{report.publish_date}</span>}
                    {report.tags?.length > 0 && (
                      <span className="flex items-center gap-1">{report.tags.slice(0, 3).map(t => (
                        <span key={t} className={`px-1.5 py-0 rounded text-[10px] ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>{t}</span>
                      ))}{report.tags.length > 3 && <span>+{report.tags.length - 3}</span>}</span>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-1 flex-shrink-0 ml-2">
                  <button onClick={() => navigate(`/knowledge-graph?center_type=intel_report&center_id=${report.id}&depth=2`)}
                    className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
                    title="View in Knowledge Graph">
                    <FiShare2 size={16} />
                  </button>
                  {canEdit && <>
                    <button onClick={() => startEdit(report)}
                      className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
                      title="Edit report">
                      <FiEdit2 size={16} />
                    </button>
                    <button onClick={() => unlinkMutation.mutate(report.id)}
                      className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}
                      title="Unlink report">
                      <FiX size={16} />
                    </button>
                  </>}
                </div>
              </div>

              {/* Expanded Detail View */}
              {expandedReport === report.id && (
                <IntelReportExpandedView
                  report={report} reportId={report.id} huntId={huntId}
                  isDarkMode={isDarkMode} canEdit={canEdit}
                  textPrimary={textPrimary} textSecondary={textSecondary}
                />
              )}

              {/* Inline Edit Form */}
              {editingReport === report.id && (
                <div className={`px-4 pb-4 pt-2 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
                  <div className="space-y-3">
                    <input type="text" value={editForm.title} onChange={e => setEditForm(f => ({ ...f, title: e.target.value }))}
                      className={`w-full px-3 py-2 rounded-lg border text-sm ${inputCls}`} placeholder="Title" />
                    <div className="grid grid-cols-4 gap-2">
                      <select value={editForm.report_type} onChange={e => setEditForm(f => ({ ...f, report_type: e.target.value }))} className={`px-2 py-1.5 rounded-lg border text-xs ${inputCls}`}>
                        {['raw_report', 'finished_intel', 'indicator_feed', 'sitrep', 'advisory', 'flash_alert'].map(t => <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>)}
                      </select>
                      <select value={editForm.source_type} onChange={e => setEditForm(f => ({ ...f, source_type: e.target.value }))} className={`px-2 py-1.5 rounded-lg border text-xs ${inputCls}`}>
                        {['osint', 'humint', 'sigint', 'vendor', 'government', 'internal', 'partner'].map(t => <option key={t} value={t}>{t}</option>)}
                      </select>
                      <select value={editForm.tlp} onChange={e => setEditForm(f => ({ ...f, tlp: e.target.value }))} className={`px-2 py-1.5 rounded-lg border text-xs ${inputCls}`}>
                        {['TLP:WHITE', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'].map(t => <option key={t} value={t}>{t}</option>)}
                      </select>
                      <select value={editForm.confidence} onChange={e => setEditForm(f => ({ ...f, confidence: e.target.value }))} className={`px-2 py-1.5 rounded-lg border text-xs ${inputCls}`}>
                        {['low', 'medium', 'high', 'confirmed'].map(t => <option key={t} value={t}>{t}</option>)}
                      </select>
                    </div>
                    <textarea value={editForm.summary} onChange={e => setEditForm(f => ({ ...f, summary: e.target.value }))}
                      className={`w-full px-3 py-2 rounded-lg border text-sm ${inputCls} resize-y`} rows={3} placeholder="Summary" />
                    <textarea value={editForm.full_content} onChange={e => setEditForm(f => ({ ...f, full_content: e.target.value }))}
                      className={`w-full px-3 py-2 rounded-lg border text-sm ${inputCls} resize-y`} rows={5} placeholder="Full content" />
                    <div className="flex justify-end gap-2">
                      <button onClick={() => setEditingReport(null)} className="btn-secondary text-sm">Cancel</button>
                      <button onClick={() => updateMutation.mutate({ id: report.id, data: editForm })}
                        disabled={!editForm.title?.trim() || updateMutation.isPending}
                        className="btn-primary text-sm disabled:opacity-50">
                        {updateMutation.isPending ? 'Saving...' : 'Save Changes'}
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {showLinkModal && (
        <LinkIntelModal
          onClose={() => setShowLinkModal(false)}
          onLink={(reportId) => linkMutation.mutate(reportId)}
          excludeIds={intel.map(r => r.id)}
        />
      )}
      {showCreateModal && (
        <CreateIntelModal
          onClose={() => setShowCreateModal(false)}
          onCreated={(reportId) => {
            linkMutation.mutate(reportId)
            queryClient.invalidateQueries({ queryKey: ['intelReports'] })
            setShowCreateModal(false)
          }}
        />
      )}
    </div>
  )
}

// ============================================================================
// Intel Report Expanded View (detail, IOCs, actors, comments, attachments)
// ============================================================================
function IntelReportExpandedView({ report, reportId, huntId, isDarkMode, canEdit, textPrimary, textSecondary }) {
  const [activeSection, setActiveSection] = useState('details')
  const sectionBtnCls = (key) => `px-3 py-1.5 text-xs rounded-lg font-medium transition-colors ${
    activeSection === key
      ? (isDarkMode ? 'bg-teal-500/20 text-teal-400' : 'bg-teal-100 text-teal-700')
      : (isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-500 hover:bg-gray-100')
  }`

  return (
    <div className={`border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
      <div className={`flex gap-1 px-4 pt-3 pb-2 overflow-x-auto`}>
        <button className={sectionBtnCls('details')} onClick={() => setActiveSection('details')}>
          <FiFileText size={12} className="inline mr-1" />Details
        </button>
        <button className={sectionBtnCls('comments')} onClick={() => setActiveSection('comments')}>
          <FiMessageSquare size={12} className="inline mr-1" />Comments
        </button>
        <button className={sectionBtnCls('attachments')} onClick={() => setActiveSection('attachments')}>
          <FiPaperclip size={12} className="inline mr-1" />Attachments
        </button>
        <button className={sectionBtnCls('iocs')} onClick={() => setActiveSection('iocs')}>
          <FiAlertTriangle size={12} className="inline mr-1" />IOCs
        </button>
        <button className={sectionBtnCls('actors')} onClick={() => setActiveSection('actors')}>
          <FiTarget size={12} className="inline mr-1" />Actors
        </button>
      </div>

      <div className="px-4 pb-4">
        {activeSection === 'details' && (
          <div className="space-y-3">
            {report.summary && (
              <div>
                <h5 className={`text-xs font-medium mb-1 ${textSecondary}`}>Summary</h5>
                <p className={`text-sm whitespace-pre-wrap ${textPrimary}`}>{report.summary}</p>
              </div>
            )}
            {report.full_content && (
              <div>
                <h5 className={`text-xs font-medium mb-1 ${textSecondary}`}>Full Content</h5>
                <div className={`text-sm whitespace-pre-wrap max-h-[400px] overflow-y-auto p-3 rounded-lg ${isDarkMode ? 'bg-[#0d0d0d]' : 'bg-gray-50'} ${textPrimary}`}>
                  {report.full_content}
                </div>
              </div>
            )}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              <div><span className={textSecondary}>Source:</span> <span className={textPrimary}>{report.source_type}{report.source_name ? ` — ${report.source_name}` : ''}</span></div>
              <div><span className={textSecondary}>Confidence:</span> <span className={textPrimary}>{report.confidence || 'medium'}</span></div>
              <div><span className={textSecondary}>Relevance:</span> <span className={textPrimary}>{report.relevance || 'contextual'}</span></div>
              <div><span className={textSecondary}>Created:</span> <span className={textPrimary}>{report.created_at ? new Date(report.created_at).toLocaleDateString() : '—'}</span></div>
              {report.publish_date && <div><span className={textSecondary}>Published:</span> <span className={textPrimary}>{report.publish_date}</span></div>}
              {report.expiration_date && <div><span className={textSecondary}>Expires:</span> <span className={textPrimary}>{report.expiration_date}</span></div>}
            </div>
            {report.tags?.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {report.tags.map(tag => (
                  <span key={tag} className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs ${isDarkMode ? 'bg-teal-500/20 text-teal-400' : 'bg-teal-100 text-teal-700'}`}>
                    <FiHash size={10} />{tag}
                  </span>
                ))}
              </div>
            )}
            {!report.summary && !report.full_content && (
              <p className={`text-sm text-center py-4 ${textSecondary}`}>No details available. Edit the report to add content.</p>
            )}
          </div>
        )}

        {activeSection === 'comments' && (
          <IntelCommentsPanel reportId={reportId} isDarkMode={isDarkMode} />
        )}

        {activeSection === 'attachments' && (
          <IntelAttachmentsPanel reportId={reportId} huntId={huntId} isDarkMode={isDarkMode} />
        )}

        {activeSection === 'iocs' && (
          <IntelIOCsPanel reportId={reportId} isDarkMode={isDarkMode} />
        )}

        {activeSection === 'actors' && (
          <IntelActorsPanel reportId={reportId} isDarkMode={isDarkMode} />
        )}
      </div>
    </div>
  )
}

// ============================================================================
// Intel IOCs Panel (read-only list of report IOCs)
// ============================================================================
function IntelIOCsPanel({ reportId, isDarkMode }) {
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const { data: iocs = [] } = useQuery({
    queryKey: ['intelIOCs', reportId],
    queryFn: () => getIntelReportIOCs(reportId),
  })

  const IOC_ICONS = { ip: FiServer, domain: FiGlobe, hash: FiHash, url: FiLink, email: FiMail }

  if (iocs.length === 0) return (
    <div className={`text-center py-6 ${textSecondary}`}>
      <FiAlertTriangle size={24} className="mx-auto mb-2 opacity-30" />
      <p className="text-sm">No IOCs extracted yet</p>
      <p className="text-xs mt-1">Use Bulk IOC Import from the Attachments tab</p>
    </div>
  )

  return (
    <div className="space-y-1 max-h-[300px] overflow-y-auto">
      {iocs.map(ioc => {
        const Icon = IOC_ICONS[ioc.ioc_type] || FiAlertTriangle
        return (
          <div key={ioc.id} className={`flex items-center gap-2 py-1.5 px-2 rounded text-sm ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
            <Icon size={12} className="text-red-400 flex-shrink-0" />
            <span className={`px-1.5 py-0 rounded text-[10px] uppercase font-medium ${isDarkMode ? 'bg-red-500/20 text-red-400' : 'bg-red-100 text-red-600'}`}>{ioc.ioc_type}</span>
            <span className={`font-mono text-xs truncate ${textPrimary}`}>{ioc.value}</span>
            {ioc.context && <span className={`text-xs truncate ${textSecondary}`}>— {ioc.context}</span>}
          </div>
        )
      })}
    </div>
  )
}

// ============================================================================
// Intel Actors Panel (read-only list of linked actors)
// ============================================================================
function IntelActorsPanel({ reportId, isDarkMode }) {
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const navigate = useNavigate()
  const { data: actors = [] } = useQuery({
    queryKey: ['intelActors', reportId],
    queryFn: () => getIntelReportActors(reportId),
  })

  if (actors.length === 0) return (
    <div className={`text-center py-6 ${textSecondary}`}>
      <FiTarget size={24} className="mx-auto mb-2 opacity-30" />
      <p className="text-sm">No threat actors linked</p>
    </div>
  )

  return (
    <div className="space-y-1 max-h-[300px] overflow-y-auto">
      {actors.map(actor => (
        <div key={actor.id} className={`flex items-center justify-between py-2 px-2 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
          <div className="flex items-center gap-2">
            <FiTarget size={12} className="text-red-400" />
            <span className={`text-sm font-medium ${textPrimary}`}>{actor.name}</span>
            {actor.origin && <span className={`text-xs ${textSecondary}`}>{actor.origin}</span>}
          </div>
          <button onClick={() => navigate(`/knowledge-graph?center_type=threat_actor&center_id=${actor.id}&depth=2`)}
            className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#333] text-gray-400' : 'hover:bg-gray-200 text-gray-500'}`}>
            <FiShare2 size={12} />
          </button>
        </div>
      ))}
    </div>
  )
}

// ============================================================================
// Intel Comments Panel
// ============================================================================
function IntelCommentsPanel({ reportId, isDarkMode }) {
  const { user } = useAuth()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [newComment, setNewComment] = useState('')
  const [editingId, setEditingId] = useState(null)
  const [editContent, setEditContent] = useState('')
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const { data: comments = [] } = useQuery({
    queryKey: ['intelComments', reportId],
    queryFn: () => getIntelReportComments(reportId),
  })

  const addMut = useMutation({
    mutationFn: (content) => addIntelReportComment(reportId, content),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['intelComments', reportId] }); setNewComment(''); toast.success('Comment added') },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to add comment'),
  })

  const updateMut = useMutation({
    mutationFn: ({ id, content }) => updateIntelReportComment(id, content),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['intelComments', reportId] }); setEditingId(null); toast.success('Comment updated') },
  })

  const deleteMut = useMutation({
    mutationFn: deleteIntelReportComment,
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['intelComments', reportId] }); toast.success('Comment deleted') },
  })

  return (
    <div className="space-y-3">
      {/* Add comment */}
      <div className="flex gap-2">
        <div className={`w-8 h-8 rounded-full flex items-center justify-center flex-shrink-0 ${isDarkMode ? 'bg-teal-500/20 text-teal-400' : 'bg-teal-100 text-teal-600'}`}>
          <FiUser size={14} />
        </div>
        <div className="flex-1">
          <textarea value={newComment} onChange={e => setNewComment(e.target.value)}
            placeholder="Add a comment..."
            className={`w-full px-3 py-2 rounded-lg border text-sm ${inputCls} resize-none`} rows={2} />
          <div className="flex justify-end mt-1">
            <button onClick={() => addMut.mutate(newComment.trim())} disabled={!newComment.trim() || addMut.isPending}
              className="btn-primary text-xs px-3 py-1.5 disabled:opacity-50 flex items-center gap-1">
              <FiSend size={11} /> {addMut.isPending ? 'Posting...' : 'Post'}
            </button>
          </div>
        </div>
      </div>

      {/* Comments list */}
      {comments.length === 0 ? (
        <p className={`text-center py-4 text-sm ${textSecondary}`}>No comments yet. Be the first to add one.</p>
      ) : (
        <div className="space-y-3">
          {comments.map(c => (
            <div key={c.id} className={`flex gap-2 group`}>
              <div className={`w-8 h-8 rounded-full flex items-center justify-center flex-shrink-0 text-xs font-medium ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-600'}`}>
                {(c.analyst_name || '?').charAt(0).toUpperCase()}
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2">
                  <span className={`text-sm font-medium ${textPrimary}`}>{c.analyst_name || 'Unknown'}</span>
                  <span className={`text-xs ${textSecondary}`}>{c.created_at ? new Date(c.created_at).toLocaleString() : ''}</span>
                  {c.updated_at && c.updated_at !== c.created_at && <span className={`text-xs italic ${textSecondary}`}>(edited)</span>}
                </div>
                {editingId === c.id ? (
                  <div className="mt-1">
                    <textarea value={editContent} onChange={e => setEditContent(e.target.value)}
                      className={`w-full px-3 py-2 rounded-lg border text-sm ${inputCls} resize-none`} rows={2} />
                    <div className="flex gap-2 mt-1">
                      <button onClick={() => updateMut.mutate({ id: c.id, content: editContent.trim() })} disabled={!editContent.trim()}
                        className="btn-primary text-xs px-2 py-1 disabled:opacity-50">Save</button>
                      <button onClick={() => setEditingId(null)} className="btn-secondary text-xs px-2 py-1">Cancel</button>
                    </div>
                  </div>
                ) : (
                  <p className={`text-sm mt-0.5 whitespace-pre-wrap ${textPrimary}`}>{c.content}</p>
                )}
                {editingId !== c.id && (c.analyst_id === user?.analyst_id || user?.is_admin) && (
                  <div className="flex gap-2 mt-1 opacity-0 group-hover:opacity-100 transition-opacity">
                    <button onClick={() => { setEditingId(c.id); setEditContent(c.content) }}
                      className={`text-xs ${isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'}`}>Edit</button>
                    <button onClick={async () => { if (await confirm({ title: 'Delete Comment', message: 'Delete this comment?', severity: 'warning', confirmLabel: 'Delete' })) deleteMut.mutate(c.id) }}
                      className={`text-xs ${isDarkMode ? 'text-red-500/70 hover:text-red-400' : 'text-red-400 hover:text-red-600'}`}>Delete</button>
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

// ============================================================================
// Link Intel Modal
// ============================================================================
function LinkIntelModal({ onClose, onLink, excludeIds = [] }) {
  const { isDarkMode } = useTheme()
  const [search, setSearch] = useState('')
  const deferredSearch = useDeferredValue(search)
  const { data } = useQuery({
    queryKey: ['intelReports', deferredSearch],
    queryFn: () => getIntelReports({ search: deferredSearch || undefined, limit: 20 }),
  })
  const reports = (data?.items || []).filter(r => !excludeIds.includes(r.id))
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const modalBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4" onClick={onClose}>
      <div className={`w-full max-w-lg rounded-xl border ${modalBg} shadow-2xl`} onClick={e => e.stopPropagation()}>
        <div className="p-4 border-b border-inherit">
          <h3 className={`font-semibold ${textPrimary}`}>Link Intel Report</h3>
          <input type="text" placeholder="Search reports..." value={search} onChange={e => setSearch(e.target.value)}
            className={`w-full mt-3 px-4 py-2 rounded-lg border ${inputCls}`} />
        </div>
        <div className="p-2 max-h-[400px] overflow-y-auto">
          {reports.length === 0 ? (
            <p className="text-center py-8 text-gray-400 text-sm">No reports found</p>
          ) : reports.map(r => (
            <button key={r.id} onClick={() => onLink(r.id)}
              className={`w-full text-left px-4 py-3 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
              <p className={`font-medium text-sm ${textPrimary}`}>{r.title}</p>
              <p className="text-xs text-gray-400">{r.report_type} • {r.source_type} • {r.tlp}</p>
            </button>
          ))}
        </div>
        <div className="p-4 border-t border-inherit">
          <button onClick={onClose} className="btn-secondary w-full">Cancel</button>
        </div>
      </div>
    </div>
  )
}

// ============================================================================
// Create Intel Modal
// ============================================================================
function CreateIntelModal({ onClose, onCreated }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const fileInputRef = useRef(null)
  const [form, setForm] = useState({
    title: '', report_type: 'raw_report', source_type: 'osint', source_name: '',
    tlp: 'TLP:AMBER', summary: '', full_content: '', confidence: 'medium',
    relevance: 'contextual', publish_date: '', expiration_date: '', tags: [],
  })
  const [tagInput, setTagInput] = useState('')
  const [pendingFiles, setPendingFiles] = useState([])
  const [submitting, setSubmitting] = useState(false)
  const modalBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const labelCls = `block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`

  const addTag = () => {
    const tag = tagInput.trim()
    if (tag && !form.tags.includes(tag)) {
      setForm(f => ({ ...f, tags: [...f.tags, tag] }))
    }
    setTagInput('')
  }

  const removeTag = (tag) => setForm(f => ({ ...f, tags: f.tags.filter(t => t !== tag) }))

  const handleAddFiles = (e) => {
    const files = Array.from(e.target.files || [])
    const valid = files.filter(f => {
      if (f.size > 50 * 1024 * 1024) { toast.error(`${f.name} exceeds 50MB limit`); return false }
      return true
    })
    setPendingFiles(prev => [...prev, ...valid])
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  const removeFile = (idx) => setPendingFiles(prev => prev.filter((_, i) => i !== idx))

  const formatSize = (bytes) => {
    if (!bytes) return '—'
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  }

  const getFileIcon = (filename) => {
    const ext = filename?.split('.').pop()?.toLowerCase() || ''
    if (['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg'].includes(ext)) return { icon: FiImage, color: 'text-purple-400' }
    if (ext === 'pdf') return { icon: FiFileText, color: 'text-red-400' }
    if (['csv', 'json', 'xml', 'yaml', 'yml'].includes(ext)) return { icon: FiDatabase, color: 'text-blue-400' }
    if (['yar', 'yara', 'sigma', 'rule', 'snort'].includes(ext)) return { icon: FiShield, color: 'text-orange-400' }
    if (['pcap', 'pcapng', 'evtx'].includes(ext)) return { icon: FiActivity, color: 'text-green-400' }
    return { icon: FiFile, color: 'text-gray-400' }
  }

  const handleSubmit = async () => {
    setSubmitting(true)
    try {
      const data = { ...form }
      if (!data.publish_date) delete data.publish_date
      if (!data.expiration_date) delete data.expiration_date
      if (!data.full_content) delete data.full_content
      if (!data.source_name) delete data.source_name

      const created = await createIntelReport(data)
      if (!created?.id) throw new Error('Failed to create report')

      // Upload attachments to the new report
      if (pendingFiles.length > 0) {
        let uploaded = 0
        for (const file of pendingFiles) {
          try {
            const formData = new FormData()
            formData.append('file', file)
            await uploadIntelAttachment(created.id, formData)
            uploaded++
          } catch { toast.error(`Failed to upload ${file.name}`) }
        }
        if (uploaded > 0) {
          queryClient.invalidateQueries({ queryKey: ['intelAttachments', created.id] })
        }
      }

      toast.success(`Intel report created${pendingFiles.length > 0 ? ` with ${pendingFiles.length} attachment(s)` : ''}`)
      onCreated(created.id)
    } catch (err) {
      toast.error(err?.response?.data?.detail || err?.message || 'Failed to create report')
    }
    setSubmitting(false)
  }

  const CONFIDENCE_COLORS = { low: 'text-gray-400', medium: 'text-yellow-500', high: 'text-orange-500', confirmed: 'text-green-500' }

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4" onClick={onClose}>
      <div className={`w-full max-w-4xl rounded-xl border ${modalBg} shadow-2xl max-h-[90vh] flex flex-col`} onClick={e => e.stopPropagation()}>
        <div className="p-6 border-b border-inherit flex-shrink-0">
          <h2 className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>New Intel Report</h2>
          <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Create a new intelligence report with all relevant details</p>
        </div>
        <div className="p-6 space-y-5 overflow-y-auto flex-1">
          {/* Title */}
          <div>
            <label className={labelCls}>Title *</label>
            <input type="text" placeholder="Report title" value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))}
              className={`w-full px-4 py-2.5 rounded-lg border ${inputCls}`} />
          </div>

          {/* Row: Type, Source, TLP */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div>
              <label className={labelCls}>Report Type</label>
              <select value={form.report_type} onChange={e => setForm(f => ({ ...f, report_type: e.target.value }))} className={`w-full px-3 py-2.5 rounded-lg border ${inputCls}`}>
                {['raw_report', 'finished_intel', 'indicator_feed', 'sitrep', 'advisory', 'flash_alert'].map(t => <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>)}
              </select>
            </div>
            <div>
              <label className={labelCls}>Source Type</label>
              <select value={form.source_type} onChange={e => setForm(f => ({ ...f, source_type: e.target.value }))} className={`w-full px-3 py-2.5 rounded-lg border ${inputCls}`}>
                {['osint', 'humint', 'sigint', 'vendor', 'government', 'internal', 'partner'].map(t => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
            <div>
              <label className={labelCls}>TLP</label>
              <select value={form.tlp} onChange={e => setForm(f => ({ ...f, tlp: e.target.value }))} className={`w-full px-3 py-2.5 rounded-lg border ${inputCls}`}>
                {['TLP:WHITE', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'].map(t => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
            <div>
              <label className={labelCls}>Confidence</label>
              <select value={form.confidence} onChange={e => setForm(f => ({ ...f, confidence: e.target.value }))}
                className={`w-full px-3 py-2.5 rounded-lg border ${inputCls} ${CONFIDENCE_COLORS[form.confidence] || ''}`}>
                {['low', 'medium', 'high', 'confirmed'].map(t => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
          </div>

          {/* Row: Source Name, Relevance */}
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className={labelCls}>Source Name</label>
              <input type="text" placeholder="e.g. Mandiant, CrowdStrike, internal SOC" value={form.source_name}
                onChange={e => setForm(f => ({ ...f, source_name: e.target.value }))}
                className={`w-full px-4 py-2.5 rounded-lg border ${inputCls}`} />
            </div>
            <div>
              <label className={labelCls}>Relevance</label>
              <select value={form.relevance} onChange={e => setForm(f => ({ ...f, relevance: e.target.value }))} className={`w-full px-3 py-2.5 rounded-lg border ${inputCls}`}>
                {['direct', 'contextual', 'background'].map(t => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
          </div>

          {/* Row: Dates */}
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className={labelCls}>Publish Date</label>
              <input type="date" value={form.publish_date} onChange={e => setForm(f => ({ ...f, publish_date: e.target.value }))}
                className={`w-full px-4 py-2.5 rounded-lg border ${inputCls}`} />
            </div>
            <div>
              <label className={labelCls}>Expiration Date</label>
              <input type="date" value={form.expiration_date} onChange={e => setForm(f => ({ ...f, expiration_date: e.target.value }))}
                className={`w-full px-4 py-2.5 rounded-lg border ${inputCls}`} />
            </div>
          </div>

          {/* Summary */}
          <div>
            <label className={labelCls}>Summary</label>
            <textarea placeholder="Brief executive summary of the report..." value={form.summary}
              onChange={e => setForm(f => ({ ...f, summary: e.target.value }))}
              className={`w-full px-4 py-2.5 rounded-lg border ${inputCls} resize-y`} rows={3} />
          </div>

          {/* Full Content */}
          <div>
            <label className={labelCls}>Full Content</label>
            <textarea placeholder="Detailed analysis, findings, and technical details..." value={form.full_content}
              onChange={e => setForm(f => ({ ...f, full_content: e.target.value }))}
              className={`w-full px-4 py-2.5 rounded-lg border ${inputCls} resize-y`} rows={6} />
          </div>

          {/* Tags */}
          <div>
            <label className={labelCls}>Tags</label>
            <div className="flex gap-2">
              <input type="text" placeholder="Add tag and press Enter" value={tagInput}
                onChange={e => setTagInput(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); addTag() } }}
                className={`flex-1 px-4 py-2 rounded-lg border ${inputCls}`} />
              <button type="button" onClick={addTag} className="btn-secondary text-sm px-3">Add</button>
            </div>
            {form.tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mt-2">
                {form.tags.map(tag => (
                  <span key={tag} className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs ${isDarkMode ? 'bg-teal-500/20 text-teal-400' : 'bg-teal-100 text-teal-700'}`}>
                    <FiHash size={10} />{tag}
                    <button onClick={() => removeTag(tag)} className="ml-0.5 hover:text-red-400"><FiX size={10} /></button>
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Attachments */}
          <div>
            <label className={labelCls}>Attachments</label>
            <input type="file" ref={fileInputRef} onChange={handleAddFiles} multiple className="hidden" />
            <div className={`rounded-lg border-2 border-dashed p-4 text-center cursor-pointer transition-colors ${
              isDarkMode ? 'border-[#3a3a3a] hover:border-teal-500/50 hover:bg-[#2a2a2a]/50' : 'border-gray-300 hover:border-teal-500/50 hover:bg-gray-50'
            }`} onClick={() => fileInputRef.current?.click()}>
              <FiUpload size={20} className={`mx-auto mb-1.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} />
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Click to add files or drag & drop</p>
              <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>PDF, images, PCAP, YARA, CSV, JSON — up to 50MB each</p>
            </div>
            {pendingFiles.length > 0 && (
              <div className="mt-2 space-y-1">
                {pendingFiles.map((file, idx) => {
                  const { icon: FileIcon, color: iconColor } = getFileIcon(file.name)
                  return (
                    <div key={idx} className={`flex items-center justify-between py-1.5 px-2 rounded ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                      <div className="flex items-center gap-2 min-w-0">
                        <FileIcon size={14} className={`${iconColor} flex-shrink-0`} />
                        <span className={`text-xs truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{file.name}</span>
                        <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{formatSize(file.size)}</span>
                      </div>
                      <button onClick={() => removeFile(idx)} className={`p-1 rounded ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                        <FiX size={12} />
                      </button>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        </div>
        <div className="p-6 border-t border-inherit flex justify-end gap-3 flex-shrink-0">
          <button onClick={onClose} disabled={submitting} className="btn-secondary">Cancel</button>
          <button onClick={handleSubmit} disabled={!form.title.trim() || submitting} className="btn-primary disabled:opacity-50">
            {submitting ? 'Creating...' : `Create Report${pendingFiles.length > 0 ? ` (${pendingFiles.length} file${pendingFiles.length > 1 ? 's' : ''})` : ''}`}
          </button>
        </div>
      </div>
    </div>
  )
}

// ============================================================================
// Plan Tab (Phases) with IPAM device linking
// ============================================================================

// ─── MOCKUP: Phase Pipeline Ribbon (D1) ─────────────────────────────────────
// Visual prototype only. Renders the phases as a horizontal CI/CD-style
// chevron pipeline above the detailed cards. Click a segment to scroll the
// matching phase card into view. Sub-task and linked-hypothesis counts are
// shown as placeholders ("—") until those features land (B-series / C-series).
function PhasePipelineRibbon({ phases, ipamLinks = [], hypotheses = [], subtasksByPhase = {} }) {
  const { isDarkMode } = useTheme()
  if (!phases || phases.length === 0) return null

  const STATUS_META = {
    completed:   { label: 'Done',        dot: 'bg-emerald-500', fill: isDarkMode ? 'bg-emerald-500/15 border-emerald-500/40' : 'bg-emerald-50 border-emerald-300', text: isDarkMode ? 'text-emerald-300' : 'text-emerald-700' },
    in_progress: { label: 'In Progress', dot: 'bg-blue-500',    fill: isDarkMode ? 'bg-blue-500/15 border-blue-500/40'       : 'bg-blue-50 border-blue-300',       text: isDarkMode ? 'text-blue-300'    : 'text-blue-700'    },
    skipped:     { label: 'Skipped',     dot: 'bg-amber-500',   fill: isDarkMode ? 'bg-amber-500/15 border-amber-500/40'     : 'bg-amber-50 border-amber-300',     text: isDarkMode ? 'text-amber-300'   : 'text-amber-700'   },
    not_started: { label: 'Not Started', dot: 'bg-gray-400',    fill: isDarkMode ? 'bg-[#1c1c1c] border-[#2c2c2c]'           : 'bg-gray-50 border-gray-200',       text: isDarkMode ? 'text-gray-400'    : 'text-gray-600'    },
  }

  const total = phases.length
  const done = phases.filter(p => p.status === 'completed').length
  const inProg = phases.filter(p => p.status === 'in_progress').length
  const skipped = phases.filter(p => p.status === 'skipped').length
  const pct = total > 0 ? Math.round((done / total) * 100) : 0

  const scrollTo = (id) => {
    const el = document.getElementById(`phase-card-${id}`)
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' })
      el.classList.add('ring-2', 'ring-teal-500/60')
      setTimeout(() => el.classList.remove('ring-2', 'ring-teal-500/60'), 1400)
    }
  }

  const containerCls = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const subText = isDarkMode ? 'text-gray-500' : 'text-gray-500'
  const headText = isDarkMode ? 'text-gray-300' : 'text-gray-700'

  return (
    <div className={`rounded-xl border ${containerCls} p-3 space-y-2.5`}>
      {/* Summary header */}
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div className="flex items-center gap-3">
          <span className={`text-xs font-semibold uppercase tracking-wider ${headText}`}>Hunt Pipeline</span>
          <span className={`text-xs ${subText}`}>{done}/{total} complete</span>
          {inProg > 0 && <span className="text-xs px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-400 border border-blue-500/30">{inProg} in progress</span>}
          {skipped > 0 && <span className="text-xs px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-400 border border-amber-500/30">{skipped} skipped</span>}
        </div>
        <div className="flex items-center gap-2 min-w-[180px]">
          <div className={`flex-1 h-1.5 rounded-full overflow-hidden ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}>
            <div className="h-full bg-gradient-to-r from-teal-500 to-emerald-500 transition-all" style={{ width: `${pct}%` }} />
          </div>
          <span className={`text-xs font-mono ${headText}`}>{pct}%</span>
        </div>
      </div>

      {/* Chevron segments */}
      <div className="flex items-stretch gap-1 overflow-x-auto pb-1">
        {phases.map((p, idx) => {
          const meta = STATUS_META[p.status] || STATUS_META.not_started
          const deviceCount = (ipamLinks || []).filter(l => l.phase_id === p.id).length
          // Sub-task counts come from local mockup state (B-series). Real persistence comes later.
          const subs = subtasksByPhase[p.id] || []
          const subtaskCount = subs.length || (Array.isArray(p.subtasks) ? p.subtasks.length : null)
          const subtaskDone = subs.filter(s => s.done).length
          const subtaskPct = subtaskCount > 0 ? Math.round((subtaskDone / subtaskCount) * 100) : 0
          const linkedHyps = (hypotheses || []).filter(h => h.phase_id === p.id).length
          const isLast = idx === phases.length - 1
          return (
            <button
              key={p.id}
              type="button"
              onClick={() => scrollTo(p.id)}
              title={`${p.name}\nStatus: ${meta.label}\nDevices: ${deviceCount}`}
              className={`group relative flex-1 min-w-[150px] text-left border ${meta.fill} px-3 py-2 transition-all hover:brightness-110 ${isLast ? 'rounded-r-md' : ''} ${idx === 0 ? 'rounded-l-md' : ''}`}
              style={!isLast ? { clipPath: 'polygon(0 0, calc(100% - 12px) 0, 100% 50%, calc(100% - 12px) 100%, 0 100%, 12px 50%)' } : (idx !== 0 ? { clipPath: 'polygon(0 0, 100% 0, 100% 100%, 0 100%, 12px 50%)' } : undefined)}
            >
              <div className="flex items-center justify-between mb-0.5">
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className={`w-1.5 h-1.5 rounded-full ${meta.dot} flex-shrink-0`} />
                  <span className={`text-[10px] uppercase tracking-wider font-semibold ${subText}`}>P{idx + 1}</span>
                </div>
                <span className={`text-[9px] uppercase tracking-wider ${meta.text} font-semibold`}>{meta.label}</span>
              </div>
              <div className={`text-xs font-medium truncate ${isDarkMode ? 'text-gray-100' : 'text-gray-900'}`}>{p.name}</div>
              {subtaskCount > 0 && (
                <div className={`mt-1 h-1 rounded-full overflow-hidden ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}>
                  <div className="h-full bg-gradient-to-r from-teal-500 to-emerald-500 transition-all" style={{ width: `${subtaskPct}%` }} />
                </div>
              )}
              <div className={`mt-1 flex items-center gap-2 text-[10px] ${subText}`}>
                <span title="Linked devices" className="inline-flex items-center gap-0.5"><FiServer size={9} />{deviceCount}</span>
                <span title="Sub-tasks complete" className="inline-flex items-center gap-0.5"><FiCheckCircle size={9} />{subtaskCount ? `${subtaskDone}/${subtaskCount}` : '—'}</span>
                <span title="Linked hypotheses (coming soon)" className="inline-flex items-center gap-0.5 opacity-70"><FiActivity size={9} />{linkedHyps || '—'}</span>
              </div>
            </button>
          )
        })}
      </div>

      <div className={`text-[10px] italic ${subText}`}>
        Phase status is auto-derived from sub-tasks and linked hypotheses. Use the per-phase status menu to skip a phase.
      </div>
    </div>
  )
}

function PlanTab({ huntId, phases, ipamLinks, canEdit, teamMembers = [], hypotheses = [] }) {
  const { isDarkMode } = useTheme()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [showAdd, setShowAdd] = useState(false)
  const [editingPhase, setEditingPhase] = useState(null)
  const [editPhaseForm, setEditPhaseForm] = useState({})
  const [form, setForm] = useState({ name: '', description: '', instructions: '', acceptance_criteria: '', assigned_analysts: '', data_sources: '', status: 'not_started', sort_order: phases.length })
  const [showTemplates, setShowTemplates] = useState(false)

  const PHASE_TEMPLATES = [
    { name: 'Initial Triage', description: 'Review alerts, scope the environment, and identify initial indicators', instructions: 'Collect initial artifacts, validate alert fidelity, determine if further investigation is warranted' },
    { name: 'Data Collection', description: 'Gather relevant logs, telemetry, and forensic artifacts', instructions: 'Pull logs from identified data sources, capture network traffic, collect endpoint telemetry' },
    { name: 'Analysis & Correlation', description: 'Analyze collected data, correlate across sources, test hypotheses', instructions: 'Run hunt queries, correlate IOCs across data sources, validate or invalidate hypotheses' },
    { name: 'Findings Documentation', description: 'Document all findings, evidence, and conclusions', instructions: 'Record evidence in Evidence Board, update hypothesis verdicts, document gaps and false positives' },
    { name: 'Reporting & Handoff', description: 'Prepare final report, recommend follow-up actions, close out hunt', instructions: 'Generate hunt report, brief stakeholders, create follow-up investigations or detection rules as needed' },
  ]
  const [expandedPhaseIpam, setExpandedPhaseIpam] = useState(null)
  // Subtasks now come from the backend on each phase as `phase.subtasks`.
  const subtasksByPhase = useMemo(() => {
    const map = {}
    ;(phases || []).forEach(p => { map[p.id] = Array.isArray(p.subtasks) ? p.subtasks : [] })
    return map
  }, [phases])
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const PHASE_COLORS = {
    not_started: 'border-l-gray-400',
    in_progress: 'border-l-blue-500',
    completed: 'border-l-green-500',
    skipped: 'border-l-yellow-500',
  }

  const createMutation = useMutation({
    mutationFn: (data) => createHuntPhase(huntId, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Phase added'); setShowAdd(false); setForm({ name: '', description: '', instructions: '', acceptance_criteria: '', assigned_analysts: '', data_sources: '', status: 'not_started', sort_order: phases.length + 1 }) },
  })

  const updateMutation = useMutation({
    mutationFn: ({ phaseId, data }) => updateHuntPhase(huntId, phaseId, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Phase updated'); setEditingPhase(null) },
  })

  const reorderMutation = useMutation({
    mutationFn: (phaseIds) => reorderHuntPhases(huntId, phaseIds),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }) },
  })

  const deleteMutation = useMutation({
    mutationFn: (phaseId) => deleteHuntPhase(huntId, phaseId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Phase deleted') },
  })

  const startPhaseEdit = (phase) => {
    setEditPhaseForm({
      name: phase.name || '',
      description: phase.description || '',
      instructions: phase.instructions || '',
      acceptance_criteria: phase.acceptance_criteria || '',
      assigned_analysts: Array.isArray(phase.assigned_analysts) ? phase.assigned_analysts.join(', ') : phase.assigned_analysts || '',
      data_sources: Array.isArray(phase.data_sources) ? phase.data_sources.join(', ') : phase.data_sources || '',
      status: phase.status || 'not_started',
    })
    setEditingPhase(phase.id)
  }

  return (
    <div className="space-y-4">
      {/* MOCKUP: D1 Pipeline Ribbon */}
      <PhasePipelineRibbon phases={phases} ipamLinks={ipamLinks} hypotheses={hypotheses} subtasksByPhase={subtasksByPhase} />

      <div className="flex items-center justify-between">
        <h3 className={`font-semibold ${textPrimary}`}>Hunt Phases ({phases.length})</h3>
        {canEdit && <div className="flex items-center gap-2">
          {phases.length === 0 && (
            <button onClick={() => setShowTemplates(!showTemplates)} className="btn-secondary flex items-center gap-1 text-sm">
              <FiClipboard size={14} /> Import Standard Phases
            </button>
          )}
          <button onClick={() => setShowAdd(!showAdd)} className="btn-primary flex items-center gap-1 text-sm">
            <FiPlus size={14} /> Add Phase
          </button>
        </div>}
      </div>

      {/* W1: Phase Templates */}
      {showTemplates && (
        <div className={`p-4 rounded-xl border ${cardBg} space-y-3`}>
          <div className="flex items-center justify-between">
            <span className={`text-sm font-medium ${textPrimary}`}>Standard Hunt Phases</span>
            <span className={`text-xs ${textSecondary}`}>Click to import all 5 phases at once</span>
          </div>
          <div className="space-y-2">
            {PHASE_TEMPLATES.map((t, i) => (
              <div key={i} className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                <h4 className={`text-sm font-medium ${textPrimary}`}>{i + 1}. {t.name}</h4>
                <p className={`text-xs mt-0.5 ${textSecondary}`}>{t.description}</p>
              </div>
            ))}
          </div>
          <div className="flex gap-2">
            <button onClick={() => setShowTemplates(false)} className="btn-secondary text-sm">Cancel</button>
            <button onClick={async () => {
              const results = await Promise.allSettled(
                PHASE_TEMPLATES.map((t, i) => createMutation.mutateAsync({ ...t, status: 'not_started', sort_order: i }))
              )
              const failed = results.filter(r => r.status === 'rejected')
              const succeeded = results.filter(r => r.status === 'fulfilled')
              setShowTemplates(false)
              if (failed.length === 0) {
                toast.success(`Imported ${succeeded.length} standard phases`)
              } else if (succeeded.length === 0) {
                toast.error('Failed to import phases — please try again')
              } else {
                toast.success(`Imported ${succeeded.length} phases (${failed.length} failed)`)
              }
            }} className="btn-primary text-sm" disabled={createMutation.isPending}>
              {createMutation.isPending ? 'Importing...' : 'Import All Phases'}
            </button>
          </div>
        </div>
      )}

      {showAdd && (
        <div className={`p-4 rounded-xl border ${cardBg} space-y-3`}>
          <input type="text" placeholder="Phase Name *" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))}
            className={`w-full px-4 py-2 rounded-lg border ${inputCls}`} />
          <textarea placeholder="Description" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))}
            className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} />
          <textarea placeholder="Instructions" value={form.instructions} onChange={e => setForm(f => ({ ...f, instructions: e.target.value }))}
            className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} />
          <textarea placeholder="Acceptance Criteria" value={form.acceptance_criteria} onChange={e => setForm(f => ({ ...f, acceptance_criteria: e.target.value }))}
            className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} />
          {/* U4: Team member picker for assigned analysts */}
          {teamMembers.length > 0 ? (
            <div>
              <label className={`text-xs font-medium ${textSecondary} mb-1 block`}>Assigned Analysts</label>
              <div className="flex flex-wrap gap-2">
                {teamMembers.map(m => {
                  const selected = (form.assigned_analysts || '').split(',').map(s => s.trim()).filter(Boolean).includes(m.analyst_name)
                  return (
                    <button key={m.id} type="button"
                      onClick={() => {
                        const current = (form.assigned_analysts || '').split(',').map(s => s.trim()).filter(Boolean)
                        const next = selected ? current.filter(n => n !== m.analyst_name) : [...current, m.analyst_name]
                        setForm(f => ({ ...f, assigned_analysts: next.join(', ') }))
                      }}
                      className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border text-xs transition-all ${
                        selected
                          ? 'border-teal-500 bg-teal-500/15 text-teal-400'
                          : isDarkMode ? 'border-[#3a3a3a] bg-[#2a2a2a] text-gray-400 hover:border-teal-500/50' : 'border-gray-300 bg-white text-gray-600 hover:border-teal-400'
                      }`}>
                      <FiUser size={11} /> {m.analyst_name}
                      {selected && <FiCheckCircle size={11} />}
                    </button>
                  )
                })}
              </div>
            </div>
          ) : (
            <input type="text" placeholder="Assigned Analysts (comma-separated)" value={form.assigned_analysts} onChange={e => setForm(f => ({ ...f, assigned_analysts: e.target.value }))}
              className={`w-full px-4 py-2 rounded-lg border ${inputCls}`} />
          )}
          <input type="text" placeholder="Data Sources (comma-separated)" value={form.data_sources} onChange={e => setForm(f => ({ ...f, data_sources: e.target.value }))}
            className={`w-full px-4 py-2 rounded-lg border ${inputCls}`} />
          <div className="flex gap-3">
            <button onClick={() => setShowAdd(false)} className="btn-secondary text-sm">Cancel</button>
            <button onClick={() => {
              if (!form.name.trim()) return
              const payload = {
                ...form,
                assigned_analysts: typeof form.assigned_analysts === 'string'
                  ? form.assigned_analysts.split(',').map(s => s.trim()).filter(Boolean)
                  : form.assigned_analysts || [],
                data_sources: typeof form.data_sources === 'string'
                  ? form.data_sources.split(',').map(s => s.trim()).filter(Boolean)
                  : form.data_sources || [],
              }
              createMutation.mutate(payload)
            }} className="btn-primary text-sm" disabled={createMutation.isPending}>
              {createMutation.isPending ? 'Adding...' : 'Add Phase'}
            </button>
          </div>
        </div>
      )}

      {phases.length === 0 ? (
        <div className={`text-center py-12 ${textSecondary}`}>
          <FiMap size={36} className="mx-auto mb-3 opacity-30" />
          <p>No phases defined yet</p>
        </div>
      ) : (
        <div className="space-y-3">
          {phases.map((phase, idx) => (
            <div key={phase.id} id={`phase-card-${phase.id}`} className={`p-4 rounded-xl border-l-4 border transition-all ${cardBg} ${PHASE_COLORS[phase.status] || 'border-l-gray-400'}`}>
              {editingPhase === phase.id ? (
                <div className="space-y-3">
                  <input type="text" value={editPhaseForm.name} onChange={e => setEditPhaseForm(f => ({ ...f, name: e.target.value }))}
                    className={`w-full px-4 py-2 rounded-lg border ${inputCls}`} placeholder="Phase Name" />
                  <textarea value={editPhaseForm.description} onChange={e => setEditPhaseForm(f => ({ ...f, description: e.target.value }))}
                    className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} placeholder="Description" />
                  <textarea value={editPhaseForm.instructions} onChange={e => setEditPhaseForm(f => ({ ...f, instructions: e.target.value }))}
                    className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} placeholder="Instructions" />
                  <textarea value={editPhaseForm.acceptance_criteria} onChange={e => setEditPhaseForm(f => ({ ...f, acceptance_criteria: e.target.value }))}
                    className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} placeholder="Acceptance Criteria" />
                  {/* U4: Team member picker in edit mode */}
                  {teamMembers.length > 0 ? (
                    <div>
                      <label className={`text-xs font-medium ${textSecondary} mb-1 block`}>Assigned Analysts</label>
                      <div className="flex flex-wrap gap-2">
                        {teamMembers.map(m => {
                          const selected = (editPhaseForm.assigned_analysts || '').split(',').map(s => s.trim()).filter(Boolean).includes(m.analyst_name)
                          return (
                            <button key={m.id} type="button"
                              onClick={() => {
                                const current = (editPhaseForm.assigned_analysts || '').split(',').map(s => s.trim()).filter(Boolean)
                                const next = selected ? current.filter(n => n !== m.analyst_name) : [...current, m.analyst_name]
                                setEditPhaseForm(f => ({ ...f, assigned_analysts: next.join(', ') }))
                              }}
                              className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border text-xs transition-all ${
                                selected
                                  ? 'border-teal-500 bg-teal-500/15 text-teal-400'
                                  : isDarkMode ? 'border-[#3a3a3a] bg-[#2a2a2a] text-gray-400 hover:border-teal-500/50' : 'border-gray-300 bg-white text-gray-600 hover:border-teal-400'
                              }`}>
                              <FiUser size={11} /> {m.analyst_name}
                              {selected && <FiCheckCircle size={11} />}
                            </button>
                          )
                        })}
                      </div>
                    </div>
                  ) : (
                    <input type="text" value={editPhaseForm.assigned_analysts} onChange={e => setEditPhaseForm(f => ({ ...f, assigned_analysts: e.target.value }))}
                      className={`w-full px-4 py-2 rounded-lg border ${inputCls}`} placeholder="Assigned Analysts" />
                  )}
                  <input type="text" value={editPhaseForm.data_sources} onChange={e => setEditPhaseForm(f => ({ ...f, data_sources: e.target.value }))}
                    className={`w-full px-4 py-2 rounded-lg border ${inputCls}`} placeholder="Data Sources" />
                  <select value={editPhaseForm.status} onChange={e => setEditPhaseForm(f => ({ ...f, status: e.target.value }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
                    <option value="not_started">Not Started</option><option value="in_progress">In Progress</option>
                    <option value="completed">Completed</option><option value="skipped">Skipped</option>
                  </select>
                  <div className="flex gap-2">
                    <button onClick={() => {
                      const payload = {
                        ...editPhaseForm,
                        assigned_analysts: typeof editPhaseForm.assigned_analysts === 'string'
                          ? editPhaseForm.assigned_analysts.split(',').map(s => s.trim()).filter(Boolean)
                          : editPhaseForm.assigned_analysts || [],
                        data_sources: typeof editPhaseForm.data_sources === 'string'
                          ? editPhaseForm.data_sources.split(',').map(s => s.trim()).filter(Boolean)
                          : editPhaseForm.data_sources || [],
                      }
                      updateMutation.mutate({ phaseId: phase.id, data: payload })
                    }} className="btn-primary text-sm" disabled={updateMutation.isPending}>
                      {updateMutation.isPending ? 'Saving...' : 'Save Phase'}
                    </button>
                    <button onClick={() => setEditingPhase(null)} className="btn-secondary text-sm">Cancel</button>
                  </div>
                </div>
              ) : (
                <>
                  <div className="flex items-center justify-between">
                    <div>
                      <span className={`text-xs font-medium ${textSecondary}`}>Phase {idx + 1}</span>
                      <h4 className={`font-medium ${textPrimary}`}>{phase.name}</h4>
                    </div>
                    <div className="flex items-center gap-2">
                      {canEdit && <div className="flex flex-col mr-1">
                        <button
                          onClick={() => {
                            if (idx === 0) return;
                            const ids = phases.map(p => p.id);
                            [ids[idx - 1], ids[idx]] = [ids[idx], ids[idx - 1]];
                            reorderMutation.mutate(ids);
                          }}
                          disabled={idx === 0}
                          className={`p-0.5 rounded ${idx === 0 ? 'opacity-30 cursor-not-allowed' : isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
                          title="Move up"
                        >
                          <FiChevronUp size={12} />
                        </button>
                        <button
                          onClick={() => {
                            if (idx === phases.length - 1) return;
                            const ids = phases.map(p => p.id);
                            [ids[idx], ids[idx + 1]] = [ids[idx + 1], ids[idx]];
                            reorderMutation.mutate(ids);
                          }}
                          disabled={idx === phases.length - 1}
                          className={`p-0.5 rounded ${idx === phases.length - 1 ? 'opacity-30 cursor-not-allowed' : isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
                          title="Move down"
                        >
                          <FiChevronDown size={12} />
                        </button>
                      </div>}
                      <select
                        value={phase.status === 'skipped' ? 'skipped' : '__auto'}
                        onChange={e => {
                          const v = e.target.value
                          if (v === '__auto') {
                            // Un-skip: clear status (server will recompute on next change). Send null status to recompute.
                            updateMutation.mutate({ phaseId: phase.id, data: { status: 'not_started' } })
                          } else {
                            updateMutation.mutate({ phaseId: phase.id, data: { status: 'skipped' } })
                          }
                        }}
                        className={`px-2 py-1 rounded border text-xs ${inputCls}`}
                        disabled={!canEdit}
                        title="Status is auto-derived. Use this menu to mark a phase as skipped."
                      >
                        <option value="__auto">Auto: {(phase.status || 'not_started').replace(/_/g, ' ')}</option>
                        <option value="skipped">Skipped (override)</option>
                      </select>
                      {phase.status_auto && (
                        <span title="Auto-derived from sub-tasks and linked hypotheses"
                          className={`inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded text-[9px] uppercase tracking-wider ${isDarkMode ? 'bg-purple-500/15 text-purple-300 border border-purple-500/30' : 'bg-purple-50 text-purple-700 border border-purple-200'}`}>
                          <FiZap size={9} />auto
                        </span>
                      )}
                      {canEdit && <button onClick={() => startPhaseEdit(phase)}
                        className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a] text-teal-400' : 'hover:bg-gray-100 text-teal-600'}`}>
                        <FiEdit2 size={14} />
                      </button>}
                      {canEdit && <button onClick={async () => { if (await confirm({ title: 'Delete Phase', message: 'Are you sure you want to delete this phase?', severity: 'danger', confirmLabel: 'Delete' })) deleteMutation.mutate(phase.id) }}
                        className={`p-1 rounded ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                        <FiTrash2 size={14} />
                      </button>}
                    </div>
                  </div>
                  {phase.description && <p className={`text-sm mt-2 ${textSecondary}`}>{phase.description}</p>}
                  {phase.instructions && (
                    <div className={`mt-2 p-3 rounded-lg text-sm ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'} ${textSecondary}`}>
                      <span className="font-medium">Instructions:</span> {phase.instructions}
                    </div>
                  )}
                  {phase.acceptance_criteria && (
                    <div className={`mt-2 p-3 rounded-lg text-sm ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'} ${textSecondary}`}>
                      <span className="font-medium">Acceptance Criteria:</span> {phase.acceptance_criteria}
                    </div>
                  )}
                  {phase.assigned_analysts && (Array.isArray(phase.assigned_analysts) ? phase.assigned_analysts.length > 0 : !!phase.assigned_analysts) && (
                    <p className={`text-xs mt-1 ${textSecondary}`}><FiUsers size={11} className="inline mr-1" />Assigned: {Array.isArray(phase.assigned_analysts) ? phase.assigned_analysts.join(', ') : phase.assigned_analysts}</p>
                  )}
                  {phase.data_sources && (Array.isArray(phase.data_sources) ? phase.data_sources.length > 0 : !!phase.data_sources) && (
                    <p className={`text-xs mt-1 ${textSecondary}`}><FiDatabase size={11} className="inline mr-1" />Data: {Array.isArray(phase.data_sources) ? phase.data_sources.join(', ') : phase.data_sources}</p>
                  )}
                </>
              )}

              {/* IPAM Devices linked to this phase */}
              {editingPhase !== phase.id && (
              <div className={`mt-3 pt-3 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
                <div className="flex items-center justify-between mb-2">
                  <span className={`text-xs font-medium ${textSecondary}`}>
                    <FiServer size={12} className="inline mr-1" />
                    Devices ({(ipamLinks || []).filter(l => l.phase_id === phase.id).length})
                  </span>
                  <button onClick={() => setExpandedPhaseIpam(expandedPhaseIpam === phase.id ? null : phase.id)}
                    className="text-xs text-teal-500 hover:text-teal-400 flex items-center gap-1">
                    <FiPlus size={11} /> Add Device
                  </button>
                </div>
                {(ipamLinks || []).filter(l => l.phase_id === phase.id).map(link => (
                  <PhaseIPAMEntry key={link.link_id} link={link} huntId={huntId} canEdit={canEdit} />
                ))}
                {expandedPhaseIpam === phase.id && (
                  <PhaseIPAMLinker huntId={huntId} phaseId={phase.id} />
                )}
              </div>
              )}

              {/* Sub-tasks (Bundle B) */}
              {editingPhase !== phase.id && (
                <SubtaskChecklist
                  huntId={huntId}
                  phaseId={phase.id}
                  subtasks={subtasksByPhase[phase.id] || []}
                  canEdit={canEdit}
                  teamMembers={teamMembers}
                />
              )}

              {/* Linked hypotheses for this phase (Bundle B) */}
              {editingPhase !== phase.id && (
                <LinkedHypothesesPanel phase={phase} hypotheses={hypotheses} />
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

// ─── Sub-task checklist for a phase (Bundle B) ──────────────────────────────
// Backed by /api/hunt-operations/{id}/phases/{pid}/subtasks. Supports
// 1-level nesting via parent_subtask_id and per-task due dates.
function SubtaskChecklist({ huntId, phaseId, subtasks, canEdit, teamMembers = [] }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [collapsed, setCollapsed] = useState(false)
  const [addingParent, setAddingParent] = useState(null) // null = closed, '' = top-level, <id> = child of id
  const [draft, setDraft] = useState({ title: '', assignee: '', priority: 'med', due_date: '' })
  const [editingId, setEditingId] = useState(null)
  const [editDraft, setEditDraft] = useState({ title: '', assignee: '', priority: 'med', due_date: '' })

  const text = isDarkMode ? 'text-gray-200' : 'text-gray-800'
  const muted = isDarkMode ? 'text-gray-500' : 'text-gray-500'
  const sub = isDarkMode ? 'text-gray-400' : 'text-gray-600'
  const border = isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#333] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const rowBg = isDarkMode ? 'bg-[#1c1c1c] hover:bg-[#2a2a2a]' : 'bg-gray-50 hover:bg-gray-100'

  const PRIORITY = {
    high: { label: 'High', cls: 'bg-red-500/15 text-red-400 border-red-500/30' },
    med:  { label: 'Med',  cls: 'bg-amber-500/15 text-amber-400 border-amber-500/30' },
    low:  { label: 'Low',  cls: 'bg-gray-500/15 text-gray-400 border-gray-500/30' },
  }

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })

  const createMutation = useMutation({
    mutationFn: (payload) => createPhaseSubtask(huntId, phaseId, payload),
    onSuccess: () => { invalidate() },
    onError: (e) => toast.error(e?.response?.data?.detail || 'Failed to add sub-task'),
  })
  const updateMutation = useMutation({
    mutationFn: ({ id, data }) => updatePhaseSubtask(huntId, phaseId, id, data),
    onSuccess: () => { invalidate() },
    onError: (e) => toast.error(e?.response?.data?.detail || 'Failed to update sub-task'),
  })
  const deleteMutation = useMutation({
    mutationFn: (id) => deletePhaseSubtask(huntId, phaseId, id),
    onSuccess: () => { invalidate(); toast.success('Sub-task deleted') },
    onError: (e) => toast.error(e?.response?.data?.detail || 'Failed to delete sub-task'),
  })
  const reorderMutation = useMutation({
    mutationFn: (ids) => reorderPhaseSubtasks(huntId, phaseId, ids),
    onSuccess: () => { invalidate() },
    onError: () => toast.error('Failed to reorder sub-tasks'),
  })

  // Group: top-level + children-of
  const topLevel = subtasks.filter(s => !s.parent_subtask_id)
  const childrenOf = (pid) => subtasks.filter(s => s.parent_subtask_id === pid)
  const allCount = subtasks.length
  const allDone = subtasks.filter(s => s.done).length
  const pct = allCount > 0 ? Math.round((allDone / allCount) * 100) : 0

  const submitAdd = () => {
    if (!draft.title.trim()) return
    const payload = {
      title: draft.title.trim(),
      assignee: draft.assignee || null,
      priority: draft.priority,
      due_date: draft.due_date || null,
      parent_subtask_id: addingParent || null,
      sort_order: addingParent ? childrenOf(addingParent).length : topLevel.length,
    }
    createMutation.mutate(payload)
    setDraft({ title: '', assignee: '', priority: 'med', due_date: '' })
    setAddingParent(null)
  }

  const startEdit = (s) => {
    setEditDraft({
      title: s.title || '',
      assignee: s.assignee || '',
      priority: s.priority || 'med',
      due_date: s.due_date ? String(s.due_date).slice(0, 10) : '',
    })
    setEditingId(s.id)
  }
  const saveEdit = (id) => {
    updateMutation.mutate({ id, data: {
      title: editDraft.title.trim() || 'Untitled',
      assignee: editDraft.assignee || null,
      priority: editDraft.priority,
      due_date: editDraft.due_date || null,
    }})
    setEditingId(null)
  }

  const move = (siblingList, idx, dir) => {
    const target = idx + dir
    if (target < 0 || target >= siblingList.length) return
    const ids = siblingList.map(s => s.id)
    ;[ids[idx], ids[target]] = [ids[target], ids[idx]]
    // reorder API only updates sort_order at one level — siblings always share a parent
    reorderMutation.mutate(ids)
  }

  const formatDue = (d) => {
    if (!d) return null
    const date = new Date(d)
    const today = new Date(); today.setHours(0,0,0,0)
    const diffDays = Math.round((date - today) / 86400000)
    let cls = muted
    if (diffDays < 0) cls = 'text-red-400'
    else if (diffDays === 0) cls = 'text-amber-400'
    else if (diffDays <= 3) cls = 'text-amber-300'
    return { label: date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }), cls }
  }

  const renderRow = (s, idx, siblingList, depth = 0) => {
    const due = formatDue(s.due_date)
    const kids = depth === 0 ? childrenOf(s.id) : []
    return (
      <Fragment key={s.id}>
        <div className={`group flex items-start gap-2 px-2 py-1.5 rounded ${rowBg} transition-colors`} style={depth > 0 ? { marginLeft: 22 } : undefined}>
          <input
            type="checkbox"
            checked={!!s.done}
            onChange={e => updateMutation.mutate({ id: s.id, data: { done: e.target.checked } })}
            disabled={!canEdit}
            className="mt-1 cursor-pointer accent-teal-500"
          />
          {editingId === s.id ? (
            <div className="flex-1 space-y-1">
              <input type="text" value={editDraft.title} onChange={e => setEditDraft(d => ({ ...d, title: e.target.value }))}
                className={`w-full px-2 py-1 rounded border text-xs ${inputCls}`} />
              <div className="flex flex-wrap items-center gap-2">
                {teamMembers.length > 0 ? (
                  <select value={editDraft.assignee} onChange={e => setEditDraft(d => ({ ...d, assignee: e.target.value }))}
                    className={`px-2 py-1 rounded border text-xs ${inputCls}`}>
                    <option value="">Unassigned</option>
                    {teamMembers.map(m => <option key={m.id} value={m.analyst_name}>{m.analyst_name}</option>)}
                  </select>
                ) : (
                  <input type="text" placeholder="Assignee" value={editDraft.assignee} onChange={e => setEditDraft(d => ({ ...d, assignee: e.target.value }))}
                    className={`px-2 py-1 rounded border text-xs ${inputCls}`} />
                )}
                <select value={editDraft.priority} onChange={e => setEditDraft(d => ({ ...d, priority: e.target.value }))}
                  className={`px-2 py-1 rounded border text-xs ${inputCls}`}>
                  <option value="high">High</option><option value="med">Med</option><option value="low">Low</option>
                </select>
                <input type="date" value={editDraft.due_date} onChange={e => setEditDraft(d => ({ ...d, due_date: e.target.value }))}
                  className={`px-2 py-1 rounded border text-xs ${inputCls}`} />
                <button onClick={() => saveEdit(s.id)} className="text-xs text-teal-500 hover:text-teal-400">Save</button>
                <button onClick={() => setEditingId(null)} className={`text-xs ${muted} hover:underline`}>Cancel</button>
              </div>
            </div>
          ) : (
            <>
              <div className="flex-1 min-w-0">
                <div className={`text-xs ${s.done ? `line-through ${muted}` : text}`}>{s.title}</div>
                <div className={`mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] ${muted}`}>
                  {s.assignee ? (
                    <span className="inline-flex items-center gap-0.5"><FiUser size={9} />{s.assignee}</span>
                  ) : (
                    <span className="italic opacity-70">unassigned</span>
                  )}
                  {s.priority && PRIORITY[s.priority] && (
                    <span className={`px-1 py-px rounded border text-[9px] uppercase tracking-wider ${PRIORITY[s.priority].cls}`}>{PRIORITY[s.priority].label}</span>
                  )}
                  {due && (
                    <span className={`inline-flex items-center gap-0.5 ${due.cls}`} title="Due date">
                      <FiClock size={9} />{due.label}
                    </span>
                  )}
                </div>
              </div>
              {canEdit && (
                <div className="flex items-center gap-0.5 opacity-0 group-hover:opacity-100 transition-opacity">
                  <button onClick={() => move(siblingList, idx, -1)} disabled={idx === 0} className={`p-0.5 rounded ${idx === 0 ? 'opacity-30' : 'hover:bg-black/20'} ${muted}`} title="Move up"><FiChevronUp size={11} /></button>
                  <button onClick={() => move(siblingList, idx, 1)} disabled={idx === siblingList.length - 1} className={`p-0.5 rounded ${idx === siblingList.length - 1 ? 'opacity-30' : 'hover:bg-black/20'} ${muted}`} title="Move down"><FiChevronDown size={11} /></button>
                  {depth === 0 && (
                    <button onClick={() => { setAddingParent(s.id); setDraft({ title: '', assignee: '', priority: 'med', due_date: '' }) }} className={`p-0.5 rounded hover:bg-black/20 ${muted}`} title="Add sub-task"><FiPlus size={11} /></button>
                  )}
                  <button onClick={() => startEdit(s)} className={`p-0.5 rounded hover:bg-black/20 ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`} title="Edit"><FiEdit2 size={11} /></button>
                  <button onClick={() => deleteMutation.mutate(s.id)} className="p-0.5 rounded hover:bg-red-500/20 text-red-400" title="Delete"><FiX size={11} /></button>
                </div>
              )}
            </>
          )}
        </div>
        {/* Children of this top-level row */}
        {kids.map((c, ci) => renderRow(c, ci, kids, depth + 1))}
        {/* Inline add-child form */}
        {addingParent === s.id && depth === 0 && renderAddForm({ asChild: true })}
      </Fragment>
    )
  }

  const renderAddForm = ({ asChild = false } = {}) => (
    <div className={`px-2 py-2 rounded space-y-1.5 border ${border} ${isDarkMode ? 'bg-[#181818]' : 'bg-white'}`}
         style={asChild ? { marginLeft: 22 } : undefined}>
      <input type="text" autoFocus placeholder={asChild ? 'Sub-step title' : "Sub-task title (e.g. 'Pull vCenter audit logs for last 30 days')"}
        value={draft.title} onChange={e => setDraft(d => ({ ...d, title: e.target.value }))}
        onKeyDown={e => { if (e.key === 'Enter') submitAdd(); if (e.key === 'Escape') setAddingParent(null) }}
        className={`w-full px-2 py-1 rounded border text-xs ${inputCls}`} />
      <div className="flex flex-wrap items-center gap-2">
        {teamMembers.length > 0 ? (
          <select value={draft.assignee} onChange={e => setDraft(d => ({ ...d, assignee: e.target.value }))}
            className={`px-2 py-1 rounded border text-xs ${inputCls}`}>
            <option value="">Unassigned</option>
            {teamMembers.map(m => <option key={m.id} value={m.analyst_name}>{m.analyst_name}</option>)}
          </select>
        ) : (
          <input type="text" placeholder="Assignee (optional)" value={draft.assignee} onChange={e => setDraft(d => ({ ...d, assignee: e.target.value }))}
            className={`px-2 py-1 rounded border text-xs ${inputCls}`} />
        )}
        <select value={draft.priority} onChange={e => setDraft(d => ({ ...d, priority: e.target.value }))}
          className={`px-2 py-1 rounded border text-xs ${inputCls}`}>
          <option value="high">High</option><option value="med">Med</option><option value="low">Low</option>
        </select>
        <input type="date" value={draft.due_date} onChange={e => setDraft(d => ({ ...d, due_date: e.target.value }))}
          className={`px-2 py-1 rounded border text-xs ${inputCls}`} title="Due date (optional)" />
        <button onClick={submitAdd} disabled={createMutation.isPending} className="btn-primary text-xs px-2 py-1">{createMutation.isPending ? 'Adding…' : 'Add'}</button>
        <button onClick={() => setAddingParent(null)} className={`text-xs ${muted} hover:underline`}>Cancel</button>
      </div>
    </div>
  )

  return (
    <div className={`mt-3 pt-3 border-t ${border}`}>
      <div className="flex items-center justify-between mb-2">
        <button onClick={() => setCollapsed(c => !c)} className={`flex items-center gap-1.5 text-xs font-medium ${sub} hover:text-teal-400`}>
          {collapsed ? <FiChevronRight size={12} /> : <FiChevronDown size={12} />}
          <FiCheckCircle size={12} />
          Sub-tasks
          <span className={muted}>({allDone}/{allCount})</span>
        </button>
        <div className="flex items-center gap-2">
          {allCount > 0 && (
            <div className={`w-24 h-1 rounded-full overflow-hidden ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}>
              <div className="h-full bg-gradient-to-r from-teal-500 to-emerald-500 transition-all" style={{ width: `${pct}%` }} />
            </div>
          )}
          {canEdit && !collapsed && (
            <button onClick={() => { setAddingParent(''); setDraft({ title: '', assignee: '', priority: 'med', due_date: '' }) }} className="text-xs text-teal-500 hover:text-teal-400 flex items-center gap-1">
              <FiPlus size={11} /> Add
            </button>
          )}
        </div>
      </div>

      {!collapsed && (
        <div className="space-y-1">
          {allCount === 0 && addingParent !== '' && (
            <p className={`text-xs italic ${muted}`}>No sub-tasks yet. Break the phase into actionable steps.</p>
          )}

          {topLevel.map((s, idx) => renderRow(s, idx, topLevel, 0))}

          {addingParent === '' && renderAddForm()}
        </div>
      )}
    </div>
  )
}

// ─── Linked hypotheses panel for a phase ────────────────────────────────────
function LinkedHypothesesPanel({ phase, hypotheses }) {
  const { isDarkMode } = useTheme()
  const [collapsed, setCollapsed] = useState(true)
  const linked = (hypotheses || []).filter(h => h.phase_id === phase.id)
  if (linked.length === 0) return null

  const text = isDarkMode ? 'text-gray-200' : 'text-gray-800'
  const muted = isDarkMode ? 'text-gray-500' : 'text-gray-500'
  const sub = isDarkMode ? 'text-gray-400' : 'text-gray-600'
  const border = isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'
  const rowBg = isDarkMode ? 'bg-[#1c1c1c]' : 'bg-gray-50'

  const VERDICT = {
    confirmed:    { icon: FiCheckCircle, cls: 'text-green-400' },
    denied:       { icon: FiXCircle,    cls: 'text-red-400' },
    inconclusive: { icon: FiHelpCircle, cls: 'text-yellow-400' },
    under_test:   { icon: FiActivity,   cls: 'text-blue-400' },
    pending:      { icon: FiClock,      cls: muted },
  }

  return (
    <div className={`mt-3 pt-3 border-t ${border}`}>
      <button onClick={() => setCollapsed(c => !c)} className={`flex items-center gap-1.5 text-xs font-medium ${sub} hover:text-purple-400`}>
        {collapsed ? <FiChevronRight size={12} /> : <FiChevronDown size={12} />}
        <FiActivity size={12} />
        Linked Hypotheses
        <span className={muted}>({linked.length})</span>
      </button>
      {!collapsed && (
        <div className="mt-2 space-y-1">
          {linked.map(h => {
            const v = VERDICT[h.status] || VERDICT.pending
            const Icon = v.icon
            return (
              <div key={h.id} className={`flex items-start gap-2 px-2 py-1.5 rounded ${rowBg}`}>
                <Icon size={12} className={`mt-0.5 ${v.cls}`} />
                <div className="flex-1 min-w-0">
                  <div className={`text-xs ${text} truncate`}>{h.title}</div>
                  <div className={`mt-0.5 flex items-center gap-1.5 text-[10px] ${muted}`}>
                    <span className="capitalize">{(h.status || 'pending').replace('_', ' ')}</span>
                    {h.priority && <span>· {h.priority}</span>}
                    {h.detection_count > 0 && <span>· {h.detection_count} detection{h.detection_count !== 1 ? 's' : ''}</span>}
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

// Phase IPAM entry (small card)
function PhaseIPAMEntry({ link, huntId, canEdit }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const unlinkMutation = useMutation({
    mutationFn: () => unlinkHuntIPAM(huntId, link.link_id),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Device removed') },
  })

  return (
    <div className={`flex items-center justify-between text-xs px-2 py-1.5 rounded mb-1 ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
      <div className="flex items-center gap-2 min-w-0">
        <FiServer size={11} className="text-teal-500 flex-shrink-0" />
        <span className={`font-mono truncate ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>{link.network}</span>
        {link.system_name && <span className={textSecondary}>({link.system_name})</span>}
        {link.device_type && <Badge colorClass="bg-blue-500/10 text-blue-400">{link.device_type}</Badge>}
        {link.has_elastic && <span className="text-green-500" title="Has Elastic">E</span>}
      </div>
      {canEdit && <button onClick={() => unlinkMutation.mutate()} className="text-red-400 hover:text-red-300 p-0.5 flex-shrink-0">
        <FiX size={12} />
      </button>}
    </div>
  )
}

// Unified IPAM Linker — replaces PhaseIPAMLinker, EvidenceIPAMLinker, ScopingIPAMLinker
function IPAMLinker({ huntId, linkPayload = {}, searchLimit = 15, showRelevanceInput = false,
  defaultShowSuggestions = false, suggestionsHelpText = null, placeholder = 'Search IPAM entries...',
  successMessage = 'Device linked', containerClass, maxHeight = 'max-h-48', showEmptyOnSuggestions = false,
  renderItem }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [search, setSearch] = useState('')
  const [showSuggestions, setShowSuggestions] = useState(defaultShowSuggestions)
  const [relevance, setRelevance] = useState('')
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const deferredSearch = useDeferredValue(search)

  const { data: searchResults } = useQuery({
    queryKey: ['ipamSearch', deferredSearch],
    queryFn: () => getIPAMEntries({ search: deferredSearch, limit: searchLimit }),
    enabled: deferredSearch.length >= 2,
  })

  const { data: suggestions } = useQuery({
    queryKey: ['huntIpamSuggestions', huntId],
    queryFn: () => getHuntIPAMSuggestions(huntId),
    enabled: showSuggestions,
  })

  const linkMutation = useMutation({
    mutationFn: (ipamEntryId) => linkHuntIPAM(huntId, {
      ipam_entry_id: ipamEntryId,
      ...linkPayload,
      ...(showRelevanceInput && relevance ? { relevance } : {}),
    }),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success(successMessage) },
  })

  const items = search.length >= 2 ? (searchResults?.items || searchResults || []) : (showSuggestions ? (suggestions || []) : [])
  const defaultContainer = isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'

  const defaultRenderItem = (entry) => (
    <div className="flex items-center gap-2 min-w-0">
      <FiServer size={14} className="text-teal-500 flex-shrink-0" />
      <span className={`font-mono ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>{entry.network}</span>
      {entry.system_name && <span className={textSecondary}>{entry.system_name}</span>}
      {entry.device_type && <span className={`text-xs ${textSecondary}`}>• {entry.device_type}</span>}
    </div>
  )

  const itemRenderer = renderItem || defaultRenderItem

  return (
    <div className={containerClass || `p-3 rounded-lg ${defaultContainer} space-y-2`}>
      <div className="flex gap-2">
        <input type="text" placeholder={placeholder} value={search}
          onChange={e => { setSearch(e.target.value); setShowSuggestions(false) }}
          className={`flex-1 px-3 py-2 rounded-lg border text-sm ${inputCls}`} />
        <button onClick={() => { setShowSuggestions(!showSuggestions); setSearch('') }}
          className={`text-xs px-3 py-2 rounded-lg border ${showSuggestions ? 'border-teal-500 text-teal-500' : isDarkMode ? 'border-[#3a3a3a] text-gray-400' : 'border-gray-300 text-gray-500'}`}>
          <FiZap size={12} className="inline mr-1" />Suggestions
        </button>
      </div>
      {showRelevanceInput && (
        <input type="text" placeholder="Relevance note (optional)" value={relevance}
          onChange={e => setRelevance(e.target.value)}
          className={`w-full px-3 py-2 rounded-lg border text-sm ${inputCls}`} />
      )}
      {suggestionsHelpText && showSuggestions && !search && (
        <p className={`text-xs ${textSecondary}`}>{suggestionsHelpText}</p>
      )}
      {items.length > 0 ? (
        <div className={`${maxHeight} overflow-y-auto space-y-1`}>
          {items.map(entry => (
            <div key={entry.id} className={`flex items-center justify-between px-3 py-2 rounded-lg text-sm cursor-pointer ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-100'}`}
              onClick={() => linkMutation.mutate(entry.id)}>
              {itemRenderer(entry)}
              <FiPlus size={14} className="text-teal-500 flex-shrink-0" />
            </div>
          ))}
        </div>
      ) : (search.length >= 2 || (showEmptyOnSuggestions && showSuggestions)) ? (
        <p className={`text-xs ${textSecondary}`}>No IPAM entries found</p>
      ) : null}
    </div>
  )
}

// Phase IPAM linker — thin wrapper
function PhaseIPAMLinker({ huntId, phaseId }) {
  return <IPAMLinker huntId={huntId} linkPayload={{ phase_id: phaseId }}
    searchLimit={10} placeholder="Search IPAM (IP, hostname...)" successMessage="Device linked" maxHeight="max-h-40" />
}

// ============================================================================
// Hypotheses Tab
// ============================================================================
function HypothesesTab({ huntId, hypotheses, canEdit, hunt }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [showAdd, setShowAdd] = useState(false)
  const [form, setForm] = useState({ title: '', statement: '', rationale: '', adversary_technique: '', target_scope: [], data_sources: '', expected_indicators: '', success_criteria: '', priority: 'primary', phase_id: null })
  const [expandedHyp, setExpandedHyp] = useState(null)
  const [verdictModal, setVerdictModal] = useState(null) // { hypId, newStatus }
  const [verdictRationale, setVerdictRationale] = useState('')
  const [hypView, setHypView] = useState('list') // 'list' | 'grid'
  const [hypPage, setHypPage] = useState(0)
  const HYP_PAGE_SIZE = 25
  const [scopePickerHyp, setScopePickerHyp] = useState(null) // hypothesis id showing device picker
  const [showLibrary, setShowLibrary] = useState(false) // F8: hypothesis library
  const [libraryTacticFilter, setLibraryTacticFilter] = useState('All')
  const [librarySearch, setLibrarySearch] = useState('')
  const [libraryView, setLibraryView] = useState('browse') // 'browse' | 'add'
  const [libraryForm, setLibraryForm] = useState({ title: '', statement: '', tactic: '', adversary_technique: '', data_sources: '', expected_indicators: '', priority: 'primary' })
  const [editingLibEntry, setEditingLibEntry] = useState(null) // entry being edited

  // User-defined hypothesis library entries
  const { data: userLibEntries = [], refetch: refetchLib, isLoading: libLoading } = useQuery({
    queryKey: ['hypothesisLibrary'],
    queryFn: getHypothesisLibraryEntries,
    enabled: showLibrary,
  })
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const VERDICT_STATUSES = ['confirmed', 'denied', 'inconclusive']

  const createMutation = useMutation({
    mutationFn: (data) => createHuntHypothesis(huntId, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Hypothesis added'); setShowAdd(false); setForm({ title: '', statement: '', rationale: '', adversary_technique: '', target_scope: [], data_sources: '', expected_indicators: '', success_criteria: '', priority: 'primary', phase_id: null }) },
  })

  const updateMutation = useMutation({
    mutationFn: ({ hypId, data }) => updateHuntHypothesis(huntId, hypId, data),
    onSuccess: (_, variables) => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Hypothesis updated')
      setVerdictModal(null)
      setVerdictRationale('')
      // A3: Suggest detection stub when hypothesis is confirmed with a MITRE technique
      if (variables.data?.status === 'confirmed') {
        const hyp = hypotheses.find(h => h.id === variables.hypId)
        if (hyp?.adversary_technique) {
          setTimeout(() => {
            toast((t) => (
              <div className="flex items-center gap-3">
                <FiTarget size={16} className="text-teal-400 flex-shrink-0" />
                <div>
                  <p className="font-medium text-sm">Hypothesis confirmed for {hyp.adversary_technique}</p>
                  <p className="text-xs text-gray-400 mt-0.5">Generate a detection rule for this technique?</p>
                </div>
                <button
                  onClick={() => { toast.dismiss(t.id); window.location.href = '/security-rules/new?sigma_technique=' + encodeURIComponent(hyp.adversary_technique) + '&hunt_id=' + huntId }}
                  className="px-2 py-1 rounded bg-teal-500 text-white text-xs flex-shrink-0">
                  Create Rule
                </button>
              </div>
            ), { duration: 8000 })
          }, 500)
        }
      }
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (hypId) => deleteHuntHypothesis(huntId, hypId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Hypothesis deleted') },
  })

  const handleStatusChange = (hypId, newStatus, hypTitle) => {
    if (VERDICT_STATUSES.includes(newStatus)) {
      setVerdictModal({ hypId, newStatus, hypTitle })
      setVerdictRationale('')
    } else {
      updateMutation.mutate({ hypId, data: { status: newStatus } })
    }
  }

  const submitVerdict = () => {
    if (!verdictModal) return
    updateMutation.mutate({
      hypId: verdictModal.hypId,
      data: {
        status: verdictModal.newStatus,
        verdict_rationale: verdictRationale,
        verdict_by: user?.analyst_id,
      },
    })
  }

  return (
    <>
    {/* U2: Verdict modal rendered as proper overlay */}
    {verdictModal && (
      <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4" onClick={() => setVerdictModal(null)}>
        <div className={`w-full max-w-lg rounded-xl border shadow-2xl ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}
          onClick={e => e.stopPropagation()}>
          <div className={`px-5 py-4 border-b flex items-center gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'} ${
            verdictModal.newStatus === 'confirmed' ? 'border-b-green-500/30' :
            verdictModal.newStatus === 'denied' ? 'border-b-red-500/30' : 'border-b-yellow-500/30'
          }`}>
            {verdictModal.newStatus === 'confirmed' ? <FiCheckCircle size={20} className="text-green-500" /> :
             verdictModal.newStatus === 'denied' ? <FiXCircle size={20} className="text-red-500" /> :
             <FiHelpCircle size={20} className="text-yellow-500" />}
            <div>
              <p className={`font-semibold ${textPrimary}`}>Record Verdict</p>
              <div className="flex items-center gap-2 mt-0.5">
                <Badge colorClass={HYPOTHESIS_STATUS_COLORS[verdictModal.newStatus] || HYPOTHESIS_STATUS_COLORS.pending}>
                  {verdictModal.newStatus?.replace('_', ' ')}
                </Badge>
                {verdictModal.hypTitle && <span className={`text-sm ${textSecondary} truncate max-w-[280px]`}>{verdictModal.hypTitle}</span>}
              </div>
            </div>
          </div>
          <div className="p-5">
            <label className={`block text-sm font-medium mb-2 ${textPrimary}`}>
              Verdict Rationale <span className="text-red-400">*</span>
            </label>
            <textarea
              value={verdictRationale}
              onChange={e => setVerdictRationale(e.target.value)}
              className={`w-full px-3 py-2.5 rounded-lg border ${inputCls} resize-none text-sm`}
              rows={4}
              placeholder="Explain the rationale for this verdict — what evidence supports this conclusion?"
              autoFocus
            />
          </div>
          <div className={`px-5 py-3 border-t flex justify-end gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
            <button onClick={() => { setVerdictModal(null); setVerdictRationale('') }} className="btn-secondary text-sm">Cancel</button>
            <button onClick={submitVerdict} disabled={updateMutation.isPending || !verdictRationale.trim()}
              className={`px-4 py-2 rounded-lg text-sm font-medium transition-all disabled:opacity-50 ${
                verdictModal.newStatus === 'confirmed' ? 'bg-green-600 hover:bg-green-700 text-white' :
                verdictModal.newStatus === 'denied' ? 'bg-red-600 hover:bg-red-700 text-white' :
                'btn-primary'
              }`}>
              {updateMutation.isPending ? 'Saving...' : 'Record Verdict'}
            </button>
          </div>
        </div>
      </div>
    )}

    {/* F8: Hypothesis library modal */}
    {showLibrary && (() => {
      const allEntries = [
        ...HYPOTHESIS_LIBRARY.map(h => ({ ...h, _builtin: true })),
        ...userLibEntries.map(h => ({ ...h, id: `u_${h.id}`, _builtin: false, _dbId: h.id })),
      ]
      const tactics = ['All', ...Array.from(new Set(allEntries.map(h => h.tactic).filter(Boolean)))]
      const filtered = allEntries.filter(h =>
        (libraryTacticFilter === 'All' || h.tactic === libraryTacticFilter) &&
        (!librarySearch || h.title?.toLowerCase().includes(librarySearch.toLowerCase()) || h.statement?.toLowerCase().includes(librarySearch.toLowerCase()))
      )

      const handleSaveEntry = async () => {
        if (!libraryForm.title.trim()) return toast.error('Title is required')
        try {
          if (editingLibEntry) {
            await updateHypothesisLibraryEntry(editingLibEntry._dbId, libraryForm)
            toast.success('Entry updated')
          } else {
            await createHypothesisLibraryEntry(libraryForm)
            toast.success('Added to library')
          }
          refetchLib()
          setLibraryView('browse')
          setEditingLibEntry(null)
          setLibraryForm({ title: '', statement: '', tactic: '', adversary_technique: '', data_sources: '', expected_indicators: '', priority: 'primary' })
        } catch { toast.error('Failed to save entry') }
      }

      const handleDeleteEntry = async (dbId) => {
        const ok = await confirm({ title: 'Remove Entry', message: 'Remove this entry from the library?', severity: 'danger', confirmLabel: 'Remove' })
        if (!ok) return
        try {
          await deleteHypothesisLibraryEntry(dbId)
          toast.success('Entry removed')
          refetchLib()
        } catch { toast.error('Failed to remove entry') }
      }

      return (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4" onClick={() => { setShowLibrary(false); setLibraryView('browse') }}>
          <div className={`w-full max-w-3xl max-h-[85vh] flex flex-col rounded-xl border shadow-2xl ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}
            onClick={e => e.stopPropagation()}>
            {/* Header */}
            <div className={`px-5 py-4 border-b flex items-center justify-between flex-shrink-0 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <div className="flex items-center gap-2">
                <FiBookOpen size={18} className="text-teal-500" />
                <h3 className={`font-semibold ${textPrimary}`}>Hypothesis Library</h3>
                <span className={`text-xs px-2 py-0.5 rounded-full ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>{allEntries.length} entries</span>
              </div>
              <div className="flex items-center gap-2">
                {libraryView === 'browse' && (
                  <button onClick={() => { setLibraryView('add'); setEditingLibEntry(null); setLibraryForm({ title: '', statement: '', tactic: '', adversary_technique: '', data_sources: '', expected_indicators: '', priority: 'primary' }) }}
                    className="btn-primary text-xs flex items-center gap-1">
                    <FiPlus size={12} /> Add Entry
                  </button>
                )}
                <button onClick={() => { setShowLibrary(false); setLibraryView('browse') }} className={textSecondary}><FiX size={18} /></button>
              </div>
            </div>

            {libraryView === 'browse' ? (
              <>
                {/* Search + tactic tabs */}
                <div className={`px-5 pt-3 pb-2 border-b flex-shrink-0 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
                  <input
                    value={librarySearch} onChange={e => setLibrarySearch(e.target.value)}
                    placeholder="Search hypotheses..."
                    className={`w-full mb-2 px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200 placeholder-gray-500' : 'bg-gray-50 border-gray-200 text-gray-800 placeholder-gray-400'}`}
                  />
                  <div className="flex flex-wrap gap-1">
                    {tactics.map(t => (
                      <button key={t} onClick={() => setLibraryTacticFilter(t)}
                        className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-colors ${
                          libraryTacticFilter === t ? 'bg-teal-500 text-white' : isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:text-gray-200' : 'bg-gray-100 text-gray-600 hover:text-gray-800'
                        }`}>{t}</button>
                    ))}
                  </div>
                </div>
                {/* Entries */}
                <div className="overflow-y-auto p-4 space-y-3">
                  {libLoading && <p className={`text-sm ${textSecondary}`}>Loading...</p>}
                  {!libLoading && filtered.length === 0 && <p className={`text-sm ${textSecondary}`}>No entries match your filter.</p>}
                  {filtered.map(h => (
                    <div key={h.id} className={`p-4 rounded-xl border ${isDarkMode ? 'bg-[#1e1e1e] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 mb-1 flex-wrap">
                            {h.tactic && <span className={`text-xs px-2 py-0.5 rounded-full ${isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-50 text-teal-700'}`}>{h.tactic}</span>}
                            {h.adversary_technique && <span className={`text-xs px-2 py-0.5 rounded font-mono ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-200 text-gray-600'}`}>{h.adversary_technique}</span>}
                            <span className={`text-xs px-2 py-0.5 rounded-full ${h.priority === 'primary' ? (isDarkMode ? 'bg-orange-900/30 text-orange-400' : 'bg-orange-50 text-orange-600') : (isDarkMode ? 'bg-gray-800 text-gray-500' : 'bg-gray-100 text-gray-500')}`}>{h.priority}</span>
                            {!h._builtin && <span className={`text-xs px-2 py-0.5 rounded-full ${isDarkMode ? 'bg-purple-900/30 text-purple-400' : 'bg-purple-50 text-purple-700'}`}>Custom</span>}
                          </div>
                          <p className={`font-medium text-sm ${textPrimary}`}>{h.title}</p>
                          <p className={`text-xs mt-1 ${textSecondary}`}>{h.statement}</p>
                          {h.data_sources && <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Data: {h.data_sources}</p>}
                        </div>
                        <div className="flex items-center gap-1 flex-shrink-0">
                          {!h._builtin && (
                            <>
                              <button onClick={() => { setEditingLibEntry(h); setLibraryForm({ title: h.title || '', statement: h.statement || '', tactic: h.tactic || '', adversary_technique: h.adversary_technique || '', data_sources: h.data_sources || '', expected_indicators: h.expected_indicators || '', priority: h.priority || 'primary' }); setLibraryView('add') }}
                                className={`p-1.5 rounded-lg ${isDarkMode ? 'text-gray-400 hover:text-gray-200' : 'text-gray-400 hover:text-gray-700'}`} title="Edit"><FiEdit2 size={13} /></button>
                              <button onClick={() => handleDeleteEntry(h._dbId)}
                                className="p-1.5 rounded-lg text-red-400 hover:text-red-300" title="Remove"><FiTrash2 size={13} /></button>
                            </>
                          )}
                          {canEdit && (
                            <button
                              onClick={() => {
                                setForm(f => ({ ...f, title: h.title, statement: h.statement, adversary_technique: h.adversary_technique || '', data_sources: h.data_sources || '', expected_indicators: h.expected_indicators || '', priority: h.priority || 'primary' }))
                                setShowLibrary(false); setLibraryView('browse')
                                setShowAdd(true)
                              }}
                              className="btn-primary text-xs">
                              Use This
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              /* Add/Edit form */
              <div className="overflow-y-auto p-5 space-y-4">
                <h4 className={`font-medium text-sm ${textPrimary}`}>{editingLibEntry ? 'Edit Library Entry' : 'Add to Hypothesis Library'}</h4>
                <div className="grid grid-cols-2 gap-3">
                  <div className="col-span-2">
                    <label className={`text-xs font-medium ${textSecondary} block mb-1`}>Title <span className="text-red-400">*</span></label>
                    <input value={libraryForm.title} onChange={e => setLibraryForm(f => ({ ...f, title: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-gray-50 border-gray-200 text-gray-800'}`} placeholder="Hypothesis title" />
                  </div>
                  <div className="col-span-2">
                    <label className={`text-xs font-medium ${textSecondary} block mb-1`}>Statement</label>
                    <textarea value={libraryForm.statement} onChange={e => setLibraryForm(f => ({ ...f, statement: e.target.value }))} rows={3} className={`w-full px-3 py-2 rounded-lg border text-sm resize-none ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-gray-50 border-gray-200 text-gray-800'}`} placeholder="Hypothesis statement..." />
                  </div>
                  <div>
                    <label className={`text-xs font-medium ${textSecondary} block mb-1`}>Tactic</label>
                    <input value={libraryForm.tactic} onChange={e => setLibraryForm(f => ({ ...f, tactic: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-gray-50 border-gray-200 text-gray-800'}`} placeholder="e.g. Persistence" />
                  </div>
                  <div>
                    <label className={`text-xs font-medium ${textSecondary} block mb-1`}>Technique</label>
                    <input value={libraryForm.adversary_technique} onChange={e => setLibraryForm(f => ({ ...f, adversary_technique: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-gray-50 border-gray-200 text-gray-800'}`} placeholder="e.g. T1078" />
                  </div>
                  <div>
                    <label className={`text-xs font-medium ${textSecondary} block mb-1`}>Priority</label>
                    <select value={libraryForm.priority} onChange={e => setLibraryForm(f => ({ ...f, priority: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-gray-50 border-gray-200 text-gray-800'}`}>
                      <option value="primary">Primary</option>
                      <option value="secondary">Secondary</option>
                      <option value="supporting">Supporting</option>
                    </select>
                  </div>
                  <div>
                    <label className={`text-xs font-medium ${textSecondary} block mb-1`}>Data Sources</label>
                    <input value={libraryForm.data_sources} onChange={e => setLibraryForm(f => ({ ...f, data_sources: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-gray-50 border-gray-200 text-gray-800'}`} placeholder="e.g. EDR, Sysmon" />
                  </div>
                  <div className="col-span-2">
                    <label className={`text-xs font-medium ${textSecondary} block mb-1`}>Expected Indicators</label>
                    <input value={libraryForm.expected_indicators} onChange={e => setLibraryForm(f => ({ ...f, expected_indicators: e.target.value }))} className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-gray-50 border-gray-200 text-gray-800'}`} placeholder="e.g. Unusual parent processes" />
                  </div>
                </div>
                <div className="flex justify-end gap-2 pt-2">
                  <button onClick={() => { setLibraryView('browse'); setEditingLibEntry(null) }} className={`px-4 py-2 rounded-lg border text-sm ${isDarkMode ? 'border-[#3a3a3a] text-gray-300' : 'border-gray-300 text-gray-600'}`}>Cancel</button>
                  <button onClick={handleSaveEntry} className="btn-primary text-sm">{editingLibEntry ? 'Save Changes' : 'Add to Library'}</button>
                </div>
              </div>
            )}
          </div>
        </div>
      )
    })()}


    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className={`font-semibold ${textPrimary}`}>Hunt Hypotheses ({hypotheses.length})</h3>
        <div className="flex items-center gap-2">
          <div className={`flex rounded-lg border ${isDarkMode ? 'border-[#3a3a3a]' : 'border-gray-200'}`}>
            <button onClick={() => setHypView('list')}
              className={`p-1.5 rounded-l-lg transition-colors ${hypView === 'list' ? 'bg-teal-500/15 text-teal-500' : isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'}`}
              title="List view"><FiList size={14} /></button>
            <button onClick={() => setHypView('grid')}
              className={`p-1.5 rounded-r-lg transition-colors ${hypView === 'grid' ? 'bg-teal-500/15 text-teal-500' : isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'}`}
              title="Grid view"><FiGrid size={14} /></button>
          </div>
          {canEdit && (
            <div className="flex items-center gap-2">
              <button onClick={() => { setShowLibrary(true); setShowAdd(false) }} className={`flex items-center gap-1 px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'border-[#3a3a3a] text-gray-300 hover:text-white' : 'border-gray-300 text-gray-600 hover:text-gray-800'}`}>
                <FiBookOpen size={14} /> Browse Library
              </button>
              <button onClick={() => { setShowAdd(!showAdd); setShowLibrary(false) }} className="btn-primary flex items-center gap-1 text-sm">
                <FiPlus size={14} /> Add Hypothesis
              </button>
            </div>
          )}
        </div>
      </div>

      {showAdd && (() => {
        // Build context suggestions from hunt data
        const huntTechniques = (hunt?.mitre_techniques || []).map(t => typeof t === 'string' ? t : `${t.attack_id} - ${t.name}`)
        const huntActors = (hunt?.actors || []).map(a => a.name || a.actor_name)
        const huntScoping = [hunt?.scoping_scope, hunt?.scoping_networks, hunt?.scoping_hosts, hunt?.scoping_users].filter(Boolean)
        const huntPhases = (hunt?.phases || []).map(p => p.name)
        const huntDataSources = Array.isArray(hunt?.data_sources) ? hunt.data_sources : (typeof hunt?.data_sources === 'string' ? hunt.data_sources.split(',').map(s => s.trim()).filter(Boolean) : [])

        return (
        <div className={`p-5 rounded-xl border ${cardBg} space-y-4`}>
          <div className={`flex items-center gap-2 pb-3 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
            <FiActivity size={18} className="text-teal-500" />
            <h4 className={`font-semibold ${textPrimary}`}>Develop Hypothesis</h4>
          </div>

          {/* Title */}
          <div>
            <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>Hypothesis Title *</label>
            <input type="text" placeholder="e.g. Adversary uses scheduled tasks for persistence" value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))}
              className={`w-full px-4 py-2 rounded-lg border ${inputCls}`} />
          </div>

          {/* Statement (If-Then) */}
          <div>
            <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>Hypothesis Statement</label>
            <textarea placeholder="If [adversary behavior] then [observable evidence] will be found in [data source]" value={form.statement} onChange={e => setForm(f => ({ ...f, statement: e.target.value }))}
              className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Adversary Technique (What) */}
            <div>
              <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>
                <FiTarget size={11} className="inline mr-1" />Adversary Technique (What)
              </label>
              {huntTechniques.length > 0 ? (
                <select value={form.adversary_technique} onChange={e => setForm(f => ({ ...f, adversary_technique: e.target.value }))}
                  className={`w-full px-3 py-2 rounded-lg border ${inputCls}`}>
                  <option value="">Select technique from hunt...</option>
                  {huntTechniques.map(t => <option key={t} value={t}>{t}</option>)}
                  <option value="__custom">Custom / Other</option>
                </select>
              ) : (
                <input type="text" placeholder="MITRE technique or adversary behavior" value={form.adversary_technique} onChange={e => setForm(f => ({ ...f, adversary_technique: e.target.value }))}
                  className={`w-full px-3 py-2 rounded-lg border ${inputCls}`} />
              )}
              {form.adversary_technique === '__custom' && (
                <input type="text" placeholder="Enter custom technique" className={`w-full px-3 py-2 rounded-lg border ${inputCls} mt-1`}
                  onChange={e => setForm(f => ({ ...f, adversary_technique: e.target.value }))} />
              )}
              {huntActors.length > 0 && (
                <p className={`text-xs mt-1 ${textSecondary}`}>
                  <FiAlertTriangle size={10} className="inline mr-1" />Actors: {huntActors.join(', ')}
                </p>
              )}
            </div>

            {/* Target / Scope — multi-select from scoping devices */}
            <div>
              <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>
                <FiLayers size={11} className="inline mr-1" />Target / Scope
              </label>
              {(() => {
                const ipamDevices = hunt?.ipam_links || []
                const selectedDevices = form.target_scope || []
                if (ipamDevices.length === 0) return (
                  <p className={`text-sm py-2 ${textSecondary}`}>No devices in scoping. Add devices in the Scoping tab first.</p>
                )
                return (
                  <div>
                    {/* Selected devices */}
                    {selectedDevices.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 mb-2">
                        {selectedDevices.map(deviceId => {
                          const dev = ipamDevices.find(d => String(d.ipam_entry_id) === String(deviceId))
                          return dev ? (
                            <span key={deviceId} className={`inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs font-medium ${isDarkMode ? 'bg-teal-900/30 text-teal-400 ring-1 ring-teal-500/30' : 'bg-teal-100 text-teal-700 ring-1 ring-teal-200'}`}>
                              <FiServer size={10} />
                              {dev.system_name || dev.network} {dev.network && dev.system_name ? `(${dev.network})` : ''}
                              <button type="button" onClick={() => setForm(f => ({ ...f, target_scope: f.target_scope.filter(id => id !== deviceId) }))}
                                className="ml-0.5 hover:text-red-400"><FiX size={10} /></button>
                            </span>
                          ) : null
                        })}
                      </div>
                    )}
                    {/* Device list */}
                    <div className={`max-h-36 overflow-y-auto rounded-lg border ${isDarkMode ? 'border-[#3a3a3a]' : 'border-gray-200'}`}>
                      {ipamDevices.map(dev => {
                        const isSelected = selectedDevices.includes(String(dev.ipam_entry_id))
                        return (
                          <label key={dev.ipam_entry_id || dev.link_id}
                            className={`flex items-center gap-2 px-3 py-2 text-xs cursor-pointer transition-colors ${
                              isSelected
                                ? isDarkMode ? 'bg-teal-900/20' : 'bg-teal-50'
                                : isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'
                            } ${isDarkMode ? 'border-b border-[#2a2a2a]' : 'border-b border-gray-100'} last:border-b-0`}>
                            <input type="checkbox" checked={isSelected}
                              onChange={() => {
                                const id = String(dev.ipam_entry_id)
                                setForm(f => ({ ...f, target_scope: isSelected ? f.target_scope.filter(d => d !== id) : [...f.target_scope, id] }))
                              }}
                              className="rounded border-gray-400 text-teal-500 focus:ring-teal-500" />
                            <FiServer size={12} className={textSecondary} />
                            <span className={`font-medium ${textPrimary}`}>{dev.system_name || dev.network || 'Unknown'}</span>
                            {dev.network && <span className={textSecondary}>({dev.network})</span>}
                            {dev.device_type && <span className={`px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>{dev.device_type}</span>}
                            {dev.os && <span className={textSecondary}>{dev.os}</span>}
                          </label>
                        )
                      })}
                    </div>
                    <p className={`text-xs mt-1 ${textSecondary}`}>{selectedDevices.length} of {ipamDevices.length} devices selected</p>
                  </div>
                )
              })()}
            </div>

            {/* Data Sources (Evidence) */}
            <div>
              <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>
                <FiDatabase size={11} className="inline mr-1" />Data Sources (Evidence)
              </label>
              <textarea placeholder="Log sources, telemetry, or tools to query" value={form.data_sources} onChange={e => setForm(f => ({ ...f, data_sources: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} />
              {huntDataSources.length > 0 && (
                <div className="flex flex-wrap gap-1 mt-1">
                  {huntDataSources.map((ds, i) => (
                    <button key={i} type="button" onClick={() => setForm(f => ({ ...f, data_sources: f.data_sources ? f.data_sources + ', ' + ds : ds }))}
                      className={`px-1.5 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'} cursor-pointer`}
                      title="Click to add">{ds}</button>
                  ))}
                </div>
              )}
            </div>

            {/* Expected Indicators */}
            <div>
              <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>
                <FiHash size={11} className="inline mr-1" />Expected Indicators
              </label>
              <textarea placeholder="Artifacts, patterns, or IOCs that would confirm this hypothesis" value={form.expected_indicators} onChange={e => setForm(f => ({ ...f, expected_indicators: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} />
            </div>
          </div>

          {/* Reasoning */}
          <div>
            <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>
              <FiBookOpen size={11} className="inline mr-1" />Reasoning
            </label>
            <textarea placeholder="Why is this hypothesis worth testing? What intel or TTPs support it?" value={form.rationale} onChange={e => setForm(f => ({ ...f, rationale: e.target.value }))}
              className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} />
          </div>

          {/* Success Criteria */}
          <div>
            <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>
              <FiCheckCircle size={11} className="inline mr-1" />Success Criteria
            </label>
            <textarea placeholder="What constitutes a confirmed or denied result? Define thresholds and conditions." value={form.success_criteria} onChange={e => setForm(f => ({ ...f, success_criteria: e.target.value }))}
              className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={2} />
          </div>

          {/* Priority + Phase + Actions */}
          <div className="flex flex-wrap items-center gap-3">
            <div>
              <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>Priority</label>
              <select value={form.priority} onChange={e => setForm(f => ({ ...f, priority: e.target.value }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
                <option value="primary">Primary</option>
                <option value="secondary">Secondary</option>
                <option value="supporting">Supporting</option>
              </select>
            </div>
            <div>
              <label className={`text-xs font-medium mb-1 block ${textSecondary}`}>
                <FiLayers size={11} className="inline mr-1" />Plan Phase
              </label>
              <select value={form.phase_id || ''} onChange={e => setForm(f => ({ ...f, phase_id: e.target.value ? Number(e.target.value) : null }))}
                className={`px-3 py-2 rounded-lg border ${inputCls}`}>
                <option value="">(no phase)</option>
                {(hunt?.phases || []).map(p => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
            </div>
            <div className="flex-1" />
            <button onClick={() => setShowAdd(false)} className="btn-secondary text-sm">Cancel</button>
            <button onClick={() => {
              if (!form.title.trim()) { toast.error('Title is required'); return }
              // Convert target_scope array to comma-separated device names for storage
              const ipamDevices = hunt?.ipam_links || []
              const scopeNames = (form.target_scope || []).map(id => {
                const dev = ipamDevices.find(d => String(d.ipam_entry_id) === String(id))
                return dev ? (dev.system_name || dev.network || `Device #${id}`) : `Device #${id}`
              })
              createMutation.mutate({ ...form, target_scope: scopeNames.join(', ') })
            }} className="btn-primary text-sm" disabled={createMutation.isPending}>
              {createMutation.isPending ? 'Adding...' : 'Create Hypothesis'}
            </button>
          </div>

          {/* Context hints */}
          {(huntPhases.length > 0 || huntActors.length > 0) && (
            <div className={`p-3 rounded-lg text-xs ${isDarkMode ? 'bg-teal-900/15 border border-teal-500/20' : 'bg-teal-50 border border-teal-100'}`}>
              <span className={`font-medium ${isDarkMode ? 'text-teal-400' : 'text-teal-700'}`}>Hunt Context:</span>
              {huntActors.length > 0 && <span className={`ml-2 ${textSecondary}`}>Actors: {huntActors.join(', ')}</span>}
              {huntPhases.length > 0 && <span className={`ml-2 ${textSecondary}`}>Phases: {huntPhases.join(', ')}</span>}
              {(hunt?.mitre_tactics || []).length > 0 && <span className={`ml-2 ${textSecondary}`}>Tactics: {hunt.mitre_tactics.join(', ')}</span>}
            </div>
          )}
        </div>
        )
      })()}

      {hypotheses.length === 0 ? (
        <div className={`text-center py-16 ${textSecondary}`}>
          <FiActivity size={40} className="mx-auto mb-4 opacity-30" />
          <p className="text-base font-medium">No hypotheses defined yet</p>
          <p className="text-sm mt-1 opacity-75 max-w-sm mx-auto">Add a hypothesis to begin testing your hunt theory. Each hypothesis should be falsifiable and tied to observable behavior.</p>
        </div>
      ) : (
        <>
        <div className={hypView === 'grid' ? 'grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4' : 'space-y-4'}>
          {hypotheses.slice(hypPage * HYP_PAGE_SIZE, (hypPage + 1) * HYP_PAGE_SIZE).map(hyp => (
            <div key={hyp.id} className={`p-4 rounded-xl border ${cardBg} ${hypView === 'grid' ? 'flex flex-col' : ''}`}>
              <div className="flex items-start justify-between">
                <div className="flex-1">
                  <div className="flex items-center gap-2 mb-1">
                    <Badge colorClass={HYPOTHESIS_STATUS_COLORS[hyp.status] || HYPOTHESIS_STATUS_COLORS.pending}>
                      {hyp.status?.replace('_', ' ')}
                    </Badge>
                    <Badge colorClass={hyp.priority === 'primary' ? 'bg-purple-500/20 text-purple-500' : hyp.priority === 'secondary' ? 'bg-blue-500/20 text-blue-500' : 'bg-gray-500/20 text-gray-400'}>
                      {hyp.priority}
                    </Badge>
                    {hyp.detection_count > 0 && (
                      <span className={`text-xs ${textSecondary}`}>{hyp.detection_count} detections linked</span>
                    )}
                  </div>
                  <h4 className={`font-medium ${textPrimary}`}>{hyp.title}</h4>
                  {hyp.statement && <p className={`text-sm mt-1 ${textSecondary}`}>{hyp.statement}</p>}
                  {hyp.adversary_technique && (
                    <div className={`flex items-center gap-1 mt-1.5 text-xs ${isDarkMode ? 'text-purple-400' : 'text-purple-600'}`}>
                      <FiTarget size={11} /><span className="font-medium">Technique:</span> {hyp.adversary_technique}
                    </div>
                  )}
                  {hyp.target_scope && (
                    <div className={`flex items-center gap-1 mt-1 text-xs ${textSecondary}`}>
                      <FiLayers size={11} /><span className="font-medium">Scope:</span> {hyp.target_scope}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-1 ml-3">
                  <select
                    value={hyp.status}
                    onChange={e => handleStatusChange(hyp.id, e.target.value, hyp.title)}
                    className={`px-2 py-1 rounded border text-xs ${inputCls}`}
                    disabled={!canEdit}
                  >
                    <option value="pending">Pending</option>
                    <option value="under_test">Under Test</option>
                    <option value="confirmed">Confirmed</option>
                    <option value="denied">Denied</option>
                    <option value="inconclusive">Inconclusive</option>
                  </select>
                  {(hunt?.phases || []).length > 0 && (
                    <select
                      value={hyp.phase_id || ''}
                      onChange={e => updateMutation.mutate({ hypId: hyp.id, data: { phase_id: e.target.value ? Number(e.target.value) : 0 } })}
                      disabled={!canEdit}
                      title="Plan phase"
                      className={`px-2 py-1 rounded border text-xs ${inputCls}`}>
                      <option value="">(no phase)</option>
                      {(hunt?.phases || []).map(p => (
                        <option key={p.id} value={p.id}>{p.name}</option>
                      ))}
                    </select>
                  )}
                  <button onClick={() => setExpandedHyp(expandedHyp === hyp.id ? null : hyp.id)}
                    className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}>
                    <FiChevronRight size={16} className={`transition-transform ${expandedHyp === hyp.id ? 'rotate-90' : ''}`} />
                  </button>
                  {canEdit && <button onClick={async () => { if (await confirm({ title: 'Delete Hypothesis', message: 'Are you sure you want to delete this hypothesis?', severity: 'danger', confirmLabel: 'Delete' })) deleteMutation.mutate(hyp.id) }}
                    className={`p-1 rounded ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                    <FiTrash2 size={14} />
                  </button>}
                  <button
                    title="Save to Library"
                    onClick={async () => {
                      try {
                        await createHypothesisLibraryEntry({
                          title: hyp.title,
                          statement: hyp.statement,
                          tactic: hyp.tactic || '',
                          adversary_technique: hyp.adversary_technique || '',
                          data_sources: hyp.data_sources || '',
                          expected_indicators: hyp.expected_indicators || '',
                          priority: hyp.priority || 'primary',
                        })
                        toast.success('Saved to hypothesis library')
                      } catch { toast.error('Failed to save to library') }
                    }}
                    className={`p-1 rounded ${isDarkMode ? 'hover:bg-purple-900/30 text-purple-400' : 'hover:bg-purple-50 text-purple-500'}`}>
                    <FiBookmark size={14} />
                  </button>
                </div>
              </div>

              {/* Verdict info */}
              {hyp.verdict_rationale && (
                <div className={`mt-3 p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                  <span className={`text-xs font-medium ${textSecondary}`}>Verdict Rationale:</span>
                  <p className={`text-sm mt-1 ${textPrimary}`}>{hyp.verdict_rationale}</p>
                  {hyp.verdict_by_name && <p className={`text-xs mt-1 ${textSecondary}`}>By {hyp.verdict_by_name}</p>}
                </div>
              )}

              {/* Detections panel */}
              {expandedHyp === hyp.id && (
                <>
                  {/* Structured hypothesis details */}
                  {(hyp.data_sources || hyp.expected_indicators || hyp.rationale || hyp.success_criteria) && (
                    <div className={`mt-3 grid grid-cols-1 md:grid-cols-2 gap-3`}>
                      {hyp.data_sources && (
                        <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                          <span className={`text-xs font-medium flex items-center gap-1 ${textSecondary}`}><FiDatabase size={11} />Data Sources</span>
                          <p className={`text-sm mt-1 ${textPrimary}`}>{hyp.data_sources}</p>
                        </div>
                      )}
                      {hyp.expected_indicators && (
                        <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                          <span className={`text-xs font-medium flex items-center gap-1 ${textSecondary}`}><FiHash size={11} />Expected Indicators</span>
                          <p className={`text-sm mt-1 ${textPrimary}`}>{hyp.expected_indicators}</p>
                        </div>
                      )}
                      {hyp.rationale && (
                        <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                          <span className={`text-xs font-medium flex items-center gap-1 ${textSecondary}`}><FiBookOpen size={11} />Reasoning</span>
                          <p className={`text-sm mt-1 ${textPrimary}`}>{hyp.rationale}</p>
                        </div>
                      )}
                      {hyp.success_criteria && (
                        <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                          <span className={`text-xs font-medium flex items-center gap-1 ${textSecondary}`}><FiCheckCircle size={11} />Success Criteria</span>
                          <p className={`text-sm mt-1 ${textPrimary}`}>{hyp.success_criteria}</p>
                        </div>
                      )}
                    </div>
                  )}
                  <HypothesisDetectionsPanel huntId={huntId} hypothesis={hyp} canEdit={canEdit} />

                  {/* Scoped Devices */}
                  <div className={`mt-3 pt-3 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
                    <div className="flex items-center justify-between mb-2">
                      <span className={`text-sm font-medium flex items-center gap-1 ${textPrimary}`}>
                        <FiServer size={13} />Scoped Devices
                        {hyp.target_scope && <span className={`text-xs ${textSecondary} ml-1`}>({hyp.target_scope.split(', ').filter(Boolean).length})</span>}
                      </span>
                      {canEdit && (
                        <button onClick={() => setScopePickerHyp(scopePickerHyp === hyp.id ? null : hyp.id)}
                          className="text-xs text-teal-500 hover:text-teal-400 flex items-center gap-1">
                          <FiPlus size={12} />{scopePickerHyp === hyp.id ? 'Close' : 'Add Devices'}
                        </button>
                      )}
                    </div>
                    {/* Show current devices */}
                    {hyp.target_scope ? (
                      <div className="flex flex-wrap gap-1.5 mb-2">
                        {hyp.target_scope.split(', ').filter(Boolean).map((name, i) => {
                          // C3: Check if device is still in hunt's IPAM scope
                          const scopeDeviceNames = (hunt?.ipam_links || []).map(l => l.system_name || l.network || `Device #${l.ipam_entry_id}`)
                          const isStale = scopeDeviceNames.length > 0 && !scopeDeviceNames.includes(name)
                          return (
                          <span key={i} className={`inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs ${
                            isStale
                              ? isDarkMode ? 'bg-yellow-900/30 text-yellow-400 border border-yellow-800/40' : 'bg-yellow-50 text-yellow-700 border border-yellow-200'
                              : isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-600'
                          }`}>
                            {isStale && <FiAlertTriangle size={10} title="Device no longer in hunt scope" />}
                            <FiServer size={10} />{name}
                            {canEdit && <button type="button" onClick={() => {
                              const updated = hyp.target_scope.split(', ').filter(Boolean).filter((_, idx) => idx !== i).join(', ')
                              updateMutation.mutate({ hypId: hyp.id, data: { target_scope: updated } })
                            }} className="ml-0.5 hover:text-red-400"><FiX size={10} /></button>}
                          </span>
                          )
                        })}
                      </div>
                    ) : (
                      <p className={`text-xs ${textSecondary} mb-2`}>No devices scoped for this hypothesis</p>
                    )}
                    {/* Device picker */}
                    {scopePickerHyp === hyp.id && (() => {
                      const ipamDevices = hunt?.ipam_links || []
                      const currentNames = hyp.target_scope ? hyp.target_scope.split(', ').filter(Boolean) : []
                      if (ipamDevices.length === 0) return <p className={`text-xs ${textSecondary}`}>No devices in scoping. Add them in the Scoping tab.</p>
                      return (
                        <div className={`rounded-lg border ${isDarkMode ? 'border-[#3a3a3a]' : 'border-gray-200'} max-h-40 overflow-y-auto`}>
                          {ipamDevices.map(dev => {
                            const devName = dev.system_name || dev.network || `Device #${dev.ipam_entry_id}`
                            const isLinked = currentNames.includes(devName)
                            return (
                              <label key={dev.ipam_entry_id || dev.link_id}
                                className={`flex items-center gap-2 px-3 py-2 text-xs cursor-pointer transition-colors ${
                                  isLinked ? (isDarkMode ? 'bg-teal-900/20' : 'bg-teal-50') : (isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50')
                                } ${isDarkMode ? 'border-b border-[#2a2a2a]' : 'border-b border-gray-100'} last:border-b-0`}>
                                <input type="checkbox" checked={isLinked}
                                  onChange={() => {
                                    const newNames = isLinked
                                      ? currentNames.filter(n => n !== devName)
                                      : [...currentNames, devName]
                                    updateMutation.mutate({ hypId: hyp.id, data: { target_scope: newNames.join(', ') } })
                                  }}
                                  className="rounded border-gray-400 text-teal-500 focus:ring-teal-500" />
                                <FiServer size={12} className={textSecondary} />
                                <span className={`font-medium ${textPrimary}`}>{devName}</span>
                                {dev.network && dev.system_name && <span className={textSecondary}>({dev.network})</span>}
                                {dev.device_type && <span className={`px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#333] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>{dev.device_type}</span>}
                              </label>
                            )
                          })}
                        </div>
                      )
                    })()}
                  </div>

                  <HypothesisInvestigationPanel huntId={huntId} hypothesis={hyp} canEdit={canEdit} />
                </>
              )}
            </div>
          ))}
        </div>
        {hypotheses.length > HYP_PAGE_SIZE && (
          <div className="flex items-center justify-between pt-2">
            <span className={`text-xs ${textSecondary}`}>{hypPage * HYP_PAGE_SIZE + 1}–{Math.min((hypPage + 1) * HYP_PAGE_SIZE, hypotheses.length)} of {hypotheses.length}</span>
            <div className="flex gap-1">
              <button onClick={() => setHypPage(p => Math.max(0, p - 1))} disabled={hypPage === 0}
                className={`px-2.5 py-1 rounded text-xs border transition-all ${hypPage === 0 ? 'opacity-40 cursor-not-allowed' : ''} ${isDarkMode ? 'border-[#2a2a2a] text-gray-400 hover:text-white' : 'border-gray-200 text-gray-500 hover:text-gray-900'}`}>
                ← Prev
              </button>
              <button onClick={() => setHypPage(p => Math.min(Math.ceil(hypotheses.length / HYP_PAGE_SIZE) - 1, p + 1))} disabled={(hypPage + 1) * HYP_PAGE_SIZE >= hypotheses.length}
                className={`px-2.5 py-1 rounded text-xs border transition-all ${(hypPage + 1) * HYP_PAGE_SIZE >= hypotheses.length ? 'opacity-40 cursor-not-allowed' : ''} ${isDarkMode ? 'border-[#2a2a2a] text-gray-400 hover:text-white' : 'border-gray-200 text-gray-500 hover:text-gray-900'}`}>
                Next →
              </button>
            </div>
          </div>
        )}
        </>
      )}
    </div>
  </>
  )
}

// ============================================================================
// Hypothesis Detections Panel
// ============================================================================
function HypothesisDetectionsPanel({ huntId, hypothesis, canEdit }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [showAdd, setShowAdd] = useState(false)
  const [form, setForm] = useState({ role: 'supporting', description: '', expected_outcome: '', rule_id: '' })
  const [ruleSearch, setRuleSearch] = useState('')
  const deferredRuleSearch = useDeferredValue(ruleSearch)
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const detections = hypothesis.detections || []

  const [collectRange, setCollectRange] = useState('7d')
  const [collectSource, setCollectSource] = useState('')
  const { data: scope } = useQuery({
    queryKey: ['huntCollectionScope', huntId],
    queryFn: () => getHuntCollectionScope(huntId),
    enabled: detections.length > 0,
    staleTime: 30000,
  })
  const sources = scope?.sources || []
  const sourceId = collectSource ? parseInt(collectSource) : (sources[0]?.source_id)
  const scopeCount = (scope?.indicators?.ip?.length || 0) + (scope?.indicators?.domain?.length || 0)
  const { data: readiness, isFetching: readinessLoading } = useQuery({
    queryKey: ['huntCollectionReadiness', huntId, collectRange, sourceId],
    queryFn: () => getHuntCollectionReadiness(huntId, collectRange, sourceId),
    enabled: sources.length > 0 && detections.length > 0,
    staleTime: 60000,
  })
  const collectMutation = useMutation({
    mutationFn: (detId) => collectHuntDetectionResult(huntId, detId, { time_range: collectRange, source_id: sourceId }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      const label = res.result_type?.replace('_', ' ')
      toast.success(res.result_type === 'inconclusive' ? 'Collected: inconclusive, not enough source data' : `Collected: ${label}${res.hit_count ? ` (${res.hit_count})` : ''}`)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Collection failed'),
  })
  const collectAllMutation = useMutation({
    mutationFn: () => collectHuntHypothesisResults(huntId, hypothesis.id, { time_range: collectRange, source_id: sourceId }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      const counts = res.results.reduce((acc, r) => ({ ...acc, [r.result_type]: (acc[r.result_type] || 0) + 1 }), {})
      toast.success(`Collected for ${res.results.length} detection${res.results.length === 1 ? '' : 's'}: ${Object.entries(counts).map(([k, v]) => `${v} ${k.replace('_', ' ')}`).join(', ')}`)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Collection failed'),
  })
  const evidenceMutation = useMutation({
    mutationFn: ({ detId, resultId }) => collectedResultToEvidence(huntId, detId, resultId),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      queryClient.invalidateQueries({ queryKey: ['huntCollectionScope', huntId] })
      toast.success(res.created ? `Added ${res.created} evidence item${res.created === 1 ? '' : 's'}${res.skipped ? ` (${res.skipped} already present)` : ''}` : 'Nothing new to add')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Could not add evidence'),
  })
  const readinessWarning = readiness?.reachable === false ? readiness.message
    : readiness?.reachable && (readiness.alerts_events === 0 && readiness.zeek_events === 0) ? 'No alert or Zeek data in this window. A search would not be conclusive.'
    : null
  const canCollect = canEdit && sources.length > 0 && scopeCount > 0 && readiness?.reachable !== false
  const ROLE_COLORS = {
    supporting: 'bg-green-500/20 text-green-500',
    disproving: 'bg-red-500/20 text-red-500',
    gap: 'bg-yellow-500/20 text-yellow-500',
  }

  // B3: Rule search
  const { data: ruleResults } = useQuery({
    queryKey: ['ruleSearch', deferredRuleSearch],
    queryFn: () => getSecurityRules({ search: deferredRuleSearch, limit: 10 }),
    enabled: deferredRuleSearch.length >= 2,
    staleTime: 30000,
  })
  const searchedRules = ruleResults?.items || ruleResults || []

  const addMutation = useMutation({
    mutationFn: (data) => addHypothesisDetection(huntId, hypothesis.id, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Detection linked'); setShowAdd(false) },
  })

  const deleteMutation = useMutation({
    mutationFn: (detId) => deleteHypothesisDetection(huntId, hypothesis.id, detId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Detection removed') },
  })

  return (
    <div className={`mt-3 pt-3 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
      <div className="flex items-center justify-between mb-2">
        <span className={`text-sm font-medium ${textPrimary}`}>Linked Detections ({detections.length})</span>
        {canEdit && <button onClick={() => setShowAdd(!showAdd)} className="text-xs text-teal-500 hover:text-teal-400 flex items-center gap-1">
          <FiPlus size={12} /> Add Detection
        </button>}
      </div>

      {canEdit && showAdd && (
        <div className={`p-3 rounded-lg mb-3 ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'} space-y-2`}>
          <div className="flex gap-2">
            <select value={form.role} onChange={e => setForm(f => ({ ...f, role: e.target.value }))} className={`px-2 py-1.5 rounded border text-sm ${inputCls}`}>
              <option value="supporting">Supporting</option>
              <option value="disproving">Disproving</option>
              <option value="gap">Gap</option>
            </select>
            {/* B3: Rule search instead of raw ID */}
            <div className="relative flex-1">
              <input type="text" placeholder="Search rules by name..." value={ruleSearch}
                onChange={e => { setRuleSearch(e.target.value); setForm(f => ({ ...f, rule_id: '' })) }}
                className={`w-full px-2 py-1.5 rounded border text-sm ${inputCls}`} />
              {form.rule_id && (
                <span className="absolute right-2 top-1/2 -translate-y-1/2 text-xs text-teal-500 font-mono">#{form.rule_id}</span>
              )}
              {ruleSearch.length >= 2 && searchedRules.length > 0 && !form.rule_id && (
                <div className={`absolute z-20 top-full mt-1 w-full rounded-lg border shadow-lg max-h-40 overflow-y-auto ${isDarkMode ? 'bg-[#1a1a1a] border-[#3a3a3a]' : 'bg-white border-gray-200'}`}>
                  {searchedRules.map(r => (
                    <button key={r.id} type="button"
                      onClick={() => { setForm(f => ({ ...f, rule_id: r.id })); setRuleSearch(r.name || r.rule_name || `Rule #${r.id}`) }}
                      className={`w-full text-left px-3 py-2 text-xs hover:${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'} ${textPrimary}`}>
                      <span className="font-mono text-purple-400 mr-2">#{r.id}</span>
                      <span className="font-medium">{r.name || r.rule_name}</span>
                      {r.platform && <span className={`ml-2 ${textSecondary}`}>({r.platform})</span>}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
          <div className="flex gap-2">
            <input type="text" placeholder="Description" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))}
              className={`flex-1 px-2 py-1.5 rounded border text-sm ${inputCls}`} />
            <button onClick={() => addMutation.mutate({ ...form, rule_id: form.rule_id ? parseInt(form.rule_id) : null })} className="btn-primary text-sm px-3 py-1.5">Add</button>
          </div>
        </div>
      )}

      {detections.length > 0 && sources.length > 0 && (
        <div className={`p-2 rounded-lg mb-2 text-xs ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
          <div className="flex flex-wrap items-center gap-2">
            <span className={`font-medium ${textPrimary}`}>Collect from Security Onion</span>
            <span className={textSecondary}>
              {scopeCount > 0
                ? `Scope: ${scope.indicators.ip.length} IP${scope.indicators.ip.length === 1 ? '' : 's'}, ${scope.indicators.domain.length} domain${scope.indicators.domain.length === 1 ? '' : 's'} (from IOC evidence and linked IPAM assets)`
                : 'No scope yet. Add IP or domain IOC evidence or link IPAM assets.'}
            </span>
            <select value={collectRange} onChange={e => setCollectRange(e.target.value)} aria-label="Collection time range" className={`px-1.5 py-1 rounded border ${inputCls}`}>
              {(scope?.time_ranges || ['1h', '24h', '7d', '30d']).map(t => <option key={t} value={t}>Last {t}</option>)}
            </select>
            {sources.length > 1 && (
              <select value={collectSource || String(sources[0].source_id)} onChange={e => setCollectSource(e.target.value)} aria-label="Security Onion source" className={`px-1.5 py-1 rounded border ${inputCls}`}>
                {sources.map(s => <option key={s.source_id} value={s.source_id}>{s.source_name}</option>)}
              </select>
            )}
            {canCollect && detections.length > 1 && (
              <button onClick={() => collectAllMutation.mutate()} disabled={collectAllMutation.isPending || collectMutation.isPending}
                title="Run one search and record the result against every linked detection"
                className="ml-auto text-teal-500 hover:text-teal-400 disabled:opacity-40 px-2 py-1 rounded border border-teal-500/40">
                {collectAllMutation.isPending ? 'Collecting...' : `Collect all (${detections.length})`}
              </button>
            )}
          </div>
          <div className={`mt-1 ${readinessWarning ? 'text-yellow-500' : textSecondary}`}>
            {readinessLoading && !readiness ? 'Checking source data...'
              : readinessWarning ? readinessWarning
              : readiness?.reachable ? `Source data in window: ${readiness.alerts_events ?? 'unavailable'} alerts, ${readiness.zeek_events ?? 'unavailable'} Zeek events`
              : null}
          </div>
        </div>
      )}

      {detections.length === 0 ? (
        <p className={`text-sm ${textSecondary}`}>No detections linked</p>
      ) : (
        <div className="space-y-2">
          {detections.map(det => (
            <div key={det.id} className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Badge colorClass={ROLE_COLORS[det.role] || ROLE_COLORS.supporting}>{det.role}</Badge>
                  {det.rule_name && <span className={`text-sm font-medium ${textPrimary}`}>{det.rule_name}</span>}
                  {det.description && <span className={`text-sm ${textSecondary}`}>{det.description}</span>}
                </div>
                {canEdit && <div className="flex items-center gap-1">
                  {sources.length > 0 && (
                    <button onClick={() => collectMutation.mutate(det.id)} disabled={!canCollect || collectMutation.isPending}
                      title={scopeCount === 0 ? 'Add IP or domain IOC evidence or link IPAM assets first' : 'Search Security Onion for this hunt\'s scope and record the result'}
                      className="text-xs text-teal-500 hover:text-teal-400 disabled:opacity-40 disabled:cursor-not-allowed px-2 py-1 rounded border border-teal-500/40">
                      {collectMutation.isPending && collectMutation.variables === det.id ? 'Collecting...' : 'Collect'}
                    </button>
                  )}
                  <button onClick={() => deleteMutation.mutate(det.id)} className="text-red-400 hover:text-red-300 p-1" aria-label="Remove detection">
                    <FiTrash2 size={13} />
                  </button>
                </div>}
              </div>
              {det.expected_outcome && <p className={`text-xs mt-1 ${textSecondary}`}>Expected: {det.expected_outcome}</p>}
              {det.results?.length > 0 && (
                <div className="mt-2 space-y-1">
                  {det.results.map(r => (
                    <div key={r.id} className={`flex items-start gap-2 text-xs ${textSecondary}`}>
                      <Badge colorClass={r.result_type === 'hits_found' ? 'bg-green-500/20 text-green-500' : r.result_type === 'no_hits' ? 'bg-gray-500/20 text-gray-400' : 'bg-yellow-500/20 text-yellow-500'}>
                        {r.result_type?.replace('_', ' ')}
                      </Badge>
                      {r.collection && <Badge colorClass="bg-teal-500/20 text-teal-500">auto</Badge>}
                      {r.collection && <span>{new Date(r.submitted_at).toLocaleString()}</span>}
                      {r.hit_count != null && <span>{r.hit_count} hits</span>}
                      {r.notes && <span>— {r.notes}</span>}
                      {canEdit && r.collection?.observations?.length > 0 && (
                        <button onClick={() => evidenceMutation.mutate({ detId: det.id, resultId: r.id })} disabled={evidenceMutation.isPending}
                          title="Save the alert rules and outside peers from this collection as hunt evidence"
                          className="ml-auto flex-shrink-0 text-teal-500 hover:text-teal-400 disabled:opacity-40 px-1.5 py-0.5 rounded border border-teal-500/40">
                          Add {r.collection.observations.length} finding{r.collection.observations.length === 1 ? '' : 's'} to evidence
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

// ============================================================================
// Hypothesis Investigation Evidence Panel (prove/disprove with investigations)
// ============================================================================
function HypothesisInvestigationPanel({ huntId, hypothesis, canEdit }) {
  const { isDarkMode } = useTheme()
  const navigate = useMissionNavigate()
  const scope = useMissionScope()
  const queryClient = useQueryClient()
  const [showAdd, setShowAdd] = useState(false)
  const [showSuggestions, setShowSuggestions] = useState(false)
  const [searchQuery, setSearchQuery] = useState('')
  const deferredSearch = useDeferredValue(searchQuery)
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const investigations = hypothesis.investigation_evidence || []
  const linkedIds = useMemo(() => new Set(investigations.map(i => i.id || i.investigation_id)), [investigations])

  const { data: suggestions } = useQuery({
    queryKey: ['huntInvSuggestions', huntId],
    queryFn: () => getInvestigationSuggestions(huntId),
    enabled: showSuggestions,
  })

  // Search all investigations when user types
  const { data: searchResults, isFetching: searchFetching } = useQuery({
    queryKey: ['invSearch', deferredSearch],
    queryFn: () => getInvestigations({ search: deferredSearch }),
    enabled: showAdd && !showSuggestions && deferredSearch.length >= 1,
    keepPreviousData: true,
  })

  // Normalise: API returns a plain array (no pagination params sent)
  const searchList = useMemo(() => {
    const raw = Array.isArray(searchResults) ? searchResults : (searchResults?.items || [])
    return raw.filter(inv => !linkedIds.has(inv.id))
  }, [searchResults, linkedIds])

  const DISPOSITION_ICONS = {
    supports: { icon: FiCheckCircle, color: 'text-green-500', bgColor: 'bg-green-500/20 text-green-500' },
    refutes: { icon: FiXCircle, color: 'text-red-500', bgColor: 'bg-red-500/20 text-red-500' },
    inconclusive: { icon: FiHelpCircle, color: 'text-yellow-500', bgColor: 'bg-yellow-500/20 text-yellow-500' },
  }

  const addMutation = useMutation({
    mutationFn: (data) => addHypothesisInvestigation(huntId, hypothesis.id, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Investigation linked'); setShowAdd(false) },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to link investigation'),
  })

  const updateMutation = useMutation({
    mutationFn: ({ linkId, data }) => updateHypothesisInvestigation(huntId, hypothesis.id, linkId, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Disposition updated') },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to update disposition'),
  })

  const deleteMutation = useMutation({
    mutationFn: (linkId) => deleteHypothesisInvestigation(huntId, hypothesis.id, linkId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Investigation removed') },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to remove investigation'),
  })

  return (
    <div className={`mt-3 pt-3 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
      <div className="flex items-center justify-between mb-2">
        <span className={`text-sm font-medium ${textPrimary}`}>
          <FiFileText size={13} className="inline mr-1" />
          Investigation Evidence ({investigations.length})
        </span>
        <div className="flex gap-2">
          {canEdit && scope.canCreate && <button onClick={() => navigate('/create', { state: { fromHuntId: huntId, fromHypothesisId: hypothesis.id, hypothesisTitle: hypothesis.title } })}
            className="text-xs text-blue-500 hover:text-blue-400 flex items-center gap-1">
            <FiPlus size={12} /> Create Investigation
          </button>}
          {canEdit && <button onClick={() => { setShowAdd(!showAdd); setShowSuggestions(false); setSearchQuery('') }} className="text-xs text-teal-500 hover:text-teal-400 flex items-center gap-1">
            <FiPlus size={12} /> Attach Investigation
          </button>}
        </div>
      </div>

      {/* Linked investigations */}
      {investigations.length > 0 && (
        <div className="space-y-2 mb-3">
          {investigations.map(inv => {
            const disp = DISPOSITION_ICONS[inv.disposition] || DISPOSITION_ICONS.inconclusive
            const DispIcon = disp.icon
            return (
              <div key={inv.link_id} className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
                <div className="flex items-start justify-between">
                  <div className="flex items-start gap-2 min-w-0">
                    <DispIcon size={16} className={`mt-0.5 flex-shrink-0 ${disp.color}`} />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <Badge colorClass={disp.bgColor}>{inv.disposition}</Badge>
                        <Badge colorClass={STATUS_COLORS[inv.status] || 'bg-gray-500/20 text-gray-400'}>{inv.status}</Badge>
                        <Badge colorClass={PRIORITY_COLORS[inv.severity] || 'bg-gray-500/20 text-gray-400'}>{inv.severity}</Badge>
                      </div>
                      <h5 className={`text-sm font-medium mt-1 ${textPrimary}`}>{inv.title}</h5>
                      <p className={`text-xs ${textSecondary}`}>{inv.incident_type}</p>
                      {inv.notes && <p className={`text-xs mt-1 italic ${textSecondary}`}>{inv.notes}</p>}
                      {inv.affected_systems && (
                        <p className={`text-xs mt-1 font-mono ${textSecondary}`}>Systems: {inv.affected_systems}</p>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 flex-shrink-0 ml-2">
                    <select value={inv.disposition}
                      onChange={e => updateMutation.mutate({ linkId: inv.link_id, data: { disposition: e.target.value } })}
                      disabled={!canEdit}
                      className={`px-1.5 py-1 rounded border text-xs ${inputCls}`}>
                      <option value="supports">Supports</option>
                      <option value="refutes">Refutes</option>
                      <option value="inconclusive">Inconclusive</option>
                    </select>
                    {canEdit && <button onClick={() => deleteMutation.mutate(inv.link_id)}
                      className="text-red-400 hover:text-red-300 p-1">
                      <FiTrash2 size={13} />
                    </button>}
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      )}

      {/* Add investigation (suggestions or search) */}
      {showAdd && (
        <div className={`p-3 rounded-lg border ${isDarkMode ? 'bg-[#1c1c1c] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'} space-y-2`}>
          {/* Toggle: Suggestions vs Search */}
          <div className={`flex rounded-lg border text-xs overflow-hidden w-fit ${isDarkMode ? 'border-[#3a3a3a]' : 'border-gray-200'}`}>
            <button
              onClick={() => setShowSuggestions(false)}
              className={`px-3 py-1.5 transition-colors ${!showSuggestions ? 'bg-teal-500 text-white' : isDarkMode ? 'text-gray-400 hover:text-gray-200' : 'text-gray-500 hover:text-gray-700'}`}>
              <FiSearch size={11} className="inline mr-1" />Search
            </button>
            <button
              onClick={() => setShowSuggestions(true)}
              className={`px-3 py-1.5 transition-colors ${showSuggestions ? 'bg-teal-500 text-white' : isDarkMode ? 'text-gray-400 hover:text-gray-200' : 'text-gray-500 hover:text-gray-700'}`}>
              <FiZap size={11} className="inline mr-1" />Suggestions
            </button>
          </div>

          {/* Search mode */}
          {!showSuggestions && (
            <div className="space-y-2">
              <div className="relative">
                <FiSearch size={13} className={`absolute left-2.5 top-1/2 -translate-y-1/2 ${textSecondary}`} />
                <input
                  type="text"
                  autoFocus
                  placeholder="Search by title, ID, type, tags…"
                  value={searchQuery}
                  onChange={e => setSearchQuery(e.target.value)}
                  className={`w-full pl-8 pr-3 py-1.5 rounded border text-xs ${inputCls}`}
                />
                {searchFetching && (
                  <FiRefreshCw size={11} className={`absolute right-2.5 top-1/2 -translate-y-1/2 ${textSecondary} animate-spin`} />
                )}
              </div>
              {searchQuery.length >= 1 && (
                <div className={`max-h-56 overflow-y-auto rounded border ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                  {searchList.length === 0 && !searchFetching ? (
                    <p className={`text-xs p-3 text-center italic ${textSecondary}`}>No matching investigations found</p>
                  ) : (
                    searchList
                      .map(inv => (
                        <div key={inv.id} className={`flex items-center justify-between px-3 py-2 text-xs border-b last:border-b-0 ${isDarkMode ? 'border-[#2a2a2a] hover:bg-[#2a2a2a]' : 'border-gray-100 hover:bg-gray-100'}`}>
                          <div className="flex-1 min-w-0 pr-2">
                            <div className="flex items-center gap-1.5 mb-0.5">
                              <Badge colorClass={STATUS_COLORS[inv.status] || 'bg-gray-500/20 text-gray-400'}>{inv.status}</Badge>
                              <Badge colorClass={PRIORITY_COLORS[inv.severity] || 'bg-gray-500/20 text-gray-400'}>{inv.severity}</Badge>
                              {inv.incident_type && <span className={textSecondary}>{inv.incident_type}</span>}
                            </div>
                            <p className={`font-medium truncate ${textPrimary}`}>{inv.title}</p>
                            {inv.assigned_to_name && <p className={`text-[10px] mt-0.5 ${textSecondary}`}>Assigned: {inv.assigned_to_name}</p>}
                          </div>
                          <div className="flex items-center gap-1 flex-shrink-0">
                            <button onClick={() => addMutation.mutate({ investigation_id: inv.id, disposition: 'supports' })}
                              className="p-1 rounded hover:bg-green-500/20" title="Supports">
                              <FiCheckCircle size={14} className="text-green-500" />
                            </button>
                            <button onClick={() => addMutation.mutate({ investigation_id: inv.id, disposition: 'refutes' })}
                              className="p-1 rounded hover:bg-red-500/20" title="Refutes">
                              <FiXCircle size={14} className="text-red-500" />
                            </button>
                            <button onClick={() => addMutation.mutate({ investigation_id: inv.id, disposition: 'inconclusive' })}
                              className="p-1 rounded hover:bg-yellow-500/20" title="Inconclusive">
                              <FiHelpCircle size={14} className="text-yellow-500" />
                            </button>
                          </div>
                        </div>
                      ))
                  )}
                </div>
              )}
              {searchQuery.length === 0 && (
                <p className={`text-xs italic ${textSecondary}`}>Type to search all investigations</p>
              )}
            </div>
          )}

          {/* Suggestions mode */}
          {showSuggestions && (
            <>
              <p className={`text-xs ${textSecondary}`}>Suggested based on matching IOCs, tags, and MITRE techniques:</p>
              {(suggestions || []).length > 0 ? (
                <div className={`max-h-48 overflow-y-auto rounded border ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                  {(suggestions || []).map(inv => (
                    <div key={inv.id} className={`flex items-center justify-between px-3 py-2 text-xs border-b last:border-b-0 ${isDarkMode ? 'border-[#2a2a2a] hover:bg-[#2a2a2a]' : 'border-gray-100 hover:bg-gray-100'}`}>
                      <div className="min-w-0 flex-1 pr-2">
                        <div className="flex items-center gap-1.5 mb-0.5">
                          <Badge colorClass={STATUS_COLORS[inv.status] || 'bg-gray-500/20 text-gray-400'}>{inv.status}</Badge>
                          <Badge colorClass={PRIORITY_COLORS[inv.severity] || 'bg-gray-500/20 text-gray-400'}>{inv.severity}</Badge>
                          <span className={textSecondary}>{inv.incident_type}</span>
                        </div>
                        <p className={`font-medium truncate ${textPrimary}`}>{inv.title}</p>
                      </div>
                      <div className="flex gap-1 flex-shrink-0">
                        <button onClick={() => addMutation.mutate({ investigation_id: inv.id, disposition: 'supports' })}
                          className="p-1 rounded hover:bg-green-500/20" title="Supports">
                          <FiCheckCircle size={14} className="text-green-500" />
                        </button>
                        <button onClick={() => addMutation.mutate({ investigation_id: inv.id, disposition: 'refutes' })}
                          className="p-1 rounded hover:bg-red-500/20" title="Refutes">
                          <FiXCircle size={14} className="text-red-500" />
                        </button>
                        <button onClick={() => addMutation.mutate({ investigation_id: inv.id, disposition: 'inconclusive' })}
                          className="p-1 rounded hover:bg-yellow-500/20" title="Inconclusive">
                          <FiHelpCircle size={14} className="text-yellow-500" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className={`text-xs italic ${textSecondary}`}>No suggested investigations found. Try adding evidence IOCs or linking intel reports first.</p>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}

// ============================================================================
// Evidence Tab
// ============================================================================
function EvidenceTab({ huntId, evidence, phases, ipamLinks, investigationLinks, hypotheses, canEdit, onNavigateTab }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [showAdd, setShowAdd] = useState(false)
  const [showLinkInvestigation, setShowLinkInvestigation] = useState(false)
  const [showLinkIPAM, setShowLinkIPAM] = useState(false)
  const [editingEvidence, setEditingEvidence] = useState(null)
  const [editEvForm, setEditEvForm] = useState({})
  const [form, setForm] = useState({ evidence_type: 'observation', title: '', content: '', phase_id: null, tags: [] })
  const [tagInput, setTagInput] = useState('')
  const [evFilter, setEvFilter] = useState({ type: '', phase: '', search: '' })
  const [evPage, setEvPage] = useState(0)
  const EV_PAGE_SIZE = 25
  const deferredEvFilter = useDeferredValue(evFilter) // M5: smooth filtering UX
  const isFilterStale = evFilter !== deferredEvFilter
  // M4: IOC validation
  const IOC_PATTERNS = {
    ip: /^\d{1,3}(\.\d{1,3}){3}$/,
    domain: /^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$/i,
    hash: /^[a-fA-F0-9]{32,64}$/,
    url: /^https?:\/\/.+/,
    email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  }
  const iocValid = form.evidence_type === 'ioc' && form.ioc_type && form.ioc_value
    ? (IOC_PATTERNS[form.ioc_type] ? IOC_PATTERNS[form.ioc_type].test(form.ioc_value) : true)
    : null
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const EVIDENCE_ICONS = {
    observation: FiEye,
    ioc: FiHash,
    file: FiFileText,
    ipam_ref: FiGlobe,
    investigation_ref: FiList,
    rule_ref: FiShield,
    screenshot: FiEye,
  }

  const createMutation = useMutation({
    mutationFn: (data) => addHuntEvidence(huntId, data),
    onSuccess: (_, variables) => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Evidence added')
      setShowAdd(false)
      setForm({ evidence_type: 'observation', title: '', content: '', phase_id: null, tags: [] })
      // A1: IOC cross-reference check
      if (variables.evidence_type === 'ioc' && variables.ioc_value) {
        getIocCrossReferences(huntId, variables.ioc_value).then(({ count, refs }) => {
          if (count > 0) {
            toast((t) => (
              <div className="flex items-start gap-2">
                <FiAlertTriangle size={15} className="text-yellow-400 flex-shrink-0 mt-0.5" />
                <div>
                  <p className="text-sm font-medium">IOC seen in {count} other hunt{count !== 1 ? 's' : ''}</p>
                  <p className="text-xs text-gray-400 mt-0.5">{refs.slice(0, 2).map(r => r.hunt_title).join(', ')}{count > 2 ? ` +${count - 2} more` : ''}</p>
                </div>
              </div>
            ), { duration: 6000, icon: null })
          }
        }).catch(() => {})
      }
    },
  })

  const updateEvMutation = useMutation({
    mutationFn: ({ evId, data }) => updateHuntEvidence(huntId, evId, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Evidence updated'); setEditingEvidence(null) },
    onError: () => toast.error('Update failed'),
  })

  const deleteMutation = useMutation({
    mutationFn: (evId) => deleteHuntEvidence(huntId, evId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Evidence removed') },
  })

  const startEditEvidence = (ev) => {
    setEditEvForm({ title: ev.title || '', content: ev.content || '', tags: ev.tags || [], evidence_type: ev.evidence_type })
    setEditingEvidence(ev.id)
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className={`font-semibold ${textPrimary}`}>Evidence Board ({evidence.length})</h3>
        {canEdit && <button onClick={() => setShowAdd(!showAdd)} className="btn-primary flex items-center gap-1 text-sm">
          <FiPlus size={14} /> Add Evidence
        </button>}
      </div>

      {showAdd && (
        <div className={`p-4 rounded-xl border ${cardBg} space-y-3`}>
          <div className="grid grid-cols-2 gap-3">
            <select value={form.evidence_type} onChange={e => setForm(f => ({ ...f, evidence_type: e.target.value }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
              <option value="observation">Observation</option>
              <option value="ioc">IOC</option>
              <option value="file">File</option>
              <option value="screenshot">Screenshot</option>
            </select>
            {phases.length > 0 && (
              <select value={form.phase_id || ''} onChange={e => setForm(f => ({ ...f, phase_id: e.target.value ? parseInt(e.target.value) : null }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
                <option value="">No Phase</option>
                {phases.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            )}
          </div>
          <input type="text" placeholder="Title" value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))}
            className={`w-full px-4 py-2 rounded-lg border ${inputCls}`} />
          <textarea placeholder="Content / Description" value={form.content} onChange={e => setForm(f => ({ ...f, content: e.target.value }))}
            className={`w-full px-4 py-2 rounded-lg border ${inputCls} resize-none`} rows={3} />
          {form.evidence_type === 'ioc' && (
            <div className="space-y-2">
              <div className="grid grid-cols-2 gap-3">
                <select value={form.ioc_type || ''} onChange={e => setForm(f => ({ ...f, ioc_type: e.target.value }))} className={`px-3 py-2 rounded-lg border ${inputCls}`}>
                  <option value="">IOC Type</option>
                  {['ip', 'domain', 'hash', 'url', 'email', 'certificate', 'mutex', 'registry', 'other'].map(t => <option key={t} value={t}>{t}</option>)}
                </select>
                <div className="relative">
                  <input type="text" placeholder="IOC Value" value={form.ioc_value || ''} onChange={e => setForm(f => ({ ...f, ioc_value: e.target.value }))}
                    maxLength={2048}
                    className={`w-full px-3 py-2 rounded-lg border ${inputCls} ${iocValid === false ? 'border-red-500' : iocValid === true ? 'border-green-500' : ''}`} />
                  {iocValid === false && <FiAlertTriangle size={14} className="absolute right-3 top-1/2 -translate-y-1/2 text-red-400" />}
                  {iocValid === true && <FiCheckCircle size={14} className="absolute right-3 top-1/2 -translate-y-1/2 text-green-400" />}
                </div>
              </div>
              {iocValid === false && (
                <p className="text-xs text-red-400"><FiAlertTriangle size={11} className="inline mr-1" />
                  Invalid format for {form.ioc_type}.{' '}
                  {form.ioc_type === 'ip' && 'Expected: 192.168.1.1'}
                  {form.ioc_type === 'domain' && 'Expected: example.com'}
                  {form.ioc_type === 'hash' && 'Expected: MD5/SHA1/SHA256 hex string'}
                  {form.ioc_type === 'url' && 'Expected: https://...'}
                  {form.ioc_type === 'email' && 'Expected: user@domain.com'}
                </p>
              )}
            </div>
          )}
          {/* Tags */}
          <div>
            <div className="flex flex-wrap gap-1 mb-1">
              {(form.tags || []).map(tag => (
                <span key={tag} className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-100 text-teal-700'}`}>
                  {tag} <button type="button" onClick={() => setForm(f => ({ ...f, tags: f.tags.filter(t => t !== tag) }))} className="hover:text-red-400"><FiX size={10} /></button>
                </span>
              ))}
            </div>
            <input type="text" placeholder="Add tag and press Enter" value={tagInput} onChange={e => setTagInput(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter' && tagInput.trim()) { e.preventDefault(); if (!form.tags.includes(tagInput.trim())) setForm(f => ({ ...f, tags: [...f.tags, tagInput.trim()] })); setTagInput('') } }}
              className={`w-full px-3 py-2 rounded-lg border text-sm ${inputCls}`} />
          </div>
          <div className="flex gap-3">
            <button onClick={() => setShowAdd(false)} className="btn-secondary text-sm">Cancel</button>
            <button onClick={() => createMutation.mutate(form)} className="btn-primary text-sm" disabled={createMutation.isPending}>
              {createMutation.isPending ? 'Adding...' : 'Add Evidence'}
            </button>
          </div>
        </div>
      )}

      {evidence.length === 0 ? (
        <div className={`text-center py-16 ${textSecondary}`}>
          <FiDatabase size={40} className="mx-auto mb-4 opacity-30" />
          <p className="text-base font-medium">No evidence collected yet</p>
          <p className="text-sm mt-1 opacity-75 max-w-sm mx-auto">Document observations, IOCs, artifacts, and findings here as you progress through the hunt.</p>
        </div>
      ) : (
        <>
          {/* U6: Evidence Filters */}
          {evidence.length > 3 && (
            <div className={`flex flex-wrap gap-3 items-center`}>
              <div className="relative flex-1 min-w-[160px]">
                <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={14} />
                <input type="text" placeholder="Search evidence..." value={evFilter.search}
                  onChange={e => { setEvFilter(f => ({ ...f, search: e.target.value })); setEvPage(0) }}
                  className={`w-full pl-9 pr-3 py-1.5 rounded-lg border text-sm ${inputCls}`} />
              </div>
              <select value={evFilter.type} onChange={e => { setEvFilter(f => ({ ...f, type: e.target.value })); setEvPage(0) }}
                className={`px-2 py-1.5 rounded-lg border text-sm ${inputCls}`}>
                <option value="">All Types</option>
                <option value="observation">Observation</option>
                <option value="ioc">IOC</option>
                <option value="file">File</option>
                <option value="screenshot">Screenshot</option>
              </select>
              {phases.length > 0 && (
                <select value={evFilter.phase} onChange={e => { setEvFilter(f => ({ ...f, phase: e.target.value })); setEvPage(0) }}
                  className={`px-2 py-1.5 rounded-lg border text-sm ${inputCls}`}>
                  <option value="">All Phases</option>
                  {phases.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
                </select>
              )}
              {(evFilter.type || evFilter.phase || evFilter.search) && (
                <button onClick={() => { setEvFilter({ type: '', phase: '', search: '' }); setEvPage(0) }}
                  className={`text-xs ${textSecondary} hover:text-red-400`}>Clear</button>
              )}
            </div>
          )}
          {(() => {
            let filtered = evidence
            if (deferredEvFilter.type) filtered = filtered.filter(e => e.evidence_type === deferredEvFilter.type)
            if (deferredEvFilter.phase) filtered = filtered.filter(e => String(e.phase_id) === String(deferredEvFilter.phase))
            if (deferredEvFilter.search) {
              const q = deferredEvFilter.search.toLowerCase()
              filtered = filtered.filter(e => (e.title || '').toLowerCase().includes(q) || (e.content || '').toLowerCase().includes(q) || (e.ioc_value || '').toLowerCase().includes(q) || (e.tags || []).some(t => t.toLowerCase().includes(q)))
            }
            const totalEvPages = Math.ceil(filtered.length / EV_PAGE_SIZE)
            const pagedEv = filtered.slice(evPage * EV_PAGE_SIZE, (evPage + 1) * EV_PAGE_SIZE)
            return filtered.length === 0 ? (
              <p className={`text-center py-8 ${textSecondary}`}>No evidence matches your filters</p>
            ) : (
              <>
        <div className={`grid grid-cols-1 md:grid-cols-2 gap-3 transition-opacity ${isFilterStale ? 'opacity-50' : 'opacity-100'}`}>
          {pagedEv.map(ev => {
            const Icon = EVIDENCE_ICONS[ev.evidence_type] || FiEye
            if (editingEvidence === ev.id) {
              return (
                <div key={ev.id} className={`p-4 rounded-xl border ${cardBg} space-y-2`}>
                  <input type="text" value={editEvForm.title} onChange={e => setEditEvForm(f => ({ ...f, title: e.target.value }))}
                    className={`w-full px-3 py-2 rounded-lg border ${inputCls}`} placeholder="Title" />
                  <textarea value={editEvForm.content} onChange={e => setEditEvForm(f => ({ ...f, content: e.target.value }))}
                    className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none`} rows={3} placeholder="Content" />
                  <div>
                    <div className="flex flex-wrap gap-1 mb-1">
                      {(editEvForm.tags || []).map(tag => (
                        <span key={tag} className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-teal-900/30 text-teal-400' : 'bg-teal-100 text-teal-700'}`}>
                          {tag} <button type="button" onClick={() => setEditEvForm(f => ({ ...f, tags: f.tags.filter(t => t !== tag) }))} className="hover:text-red-400"><FiX size={10} /></button>
                        </span>
                      ))}
                    </div>
                    <input type="text" placeholder="Add tag and press Enter"
                      onKeyDown={e => { if (e.key === 'Enter' && e.target.value.trim()) { e.preventDefault(); const v = e.target.value.trim(); if (!(editEvForm.tags || []).includes(v)) setEditEvForm(f => ({ ...f, tags: [...(f.tags || []), v] })); e.target.value = '' } }}
                      className={`w-full px-3 py-1.5 rounded-lg border text-sm ${inputCls}`} />
                  </div>
                  <div className="flex gap-2">
                    <button onClick={() => updateEvMutation.mutate({ evId: ev.id, data: editEvForm })} className="btn-primary text-sm" disabled={updateEvMutation.isPending}>
                      {updateEvMutation.isPending ? 'Saving...' : 'Save'}
                    </button>
                    <button onClick={() => setEditingEvidence(null)} className="btn-secondary text-sm">Cancel</button>
                  </div>
                </div>
              )
            }
            return (
              <div key={ev.id} className={`p-4 rounded-xl border ${cardBg}`}>
                <div className="flex items-start justify-between">
                  <div className="flex items-start gap-3">
                    <div className={`w-8 h-8 rounded-lg flex items-center justify-center flex-shrink-0 ${isDarkMode ? 'bg-teal-900/30' : 'bg-teal-100'}`}>
                      <Icon size={16} className="text-teal-500" />
                    </div>
                    <div>
                      <Badge colorClass="bg-teal-500/20 text-teal-500">{ev.evidence_type}</Badge>
                      {ev.title && <h4 className={`font-medium mt-1 ${textPrimary}`}>{ev.title}</h4>}
                      {ev.content && <p className={`text-sm mt-1 ${textSecondary} line-clamp-3`}>{ev.content}</p>}
                      {ev.ioc_value && <p className={`text-sm font-mono mt-1 ${textPrimary}`}>[{ev.ioc_type}] {ev.ioc_value}</p>}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 flex-shrink-0">
                    {canEdit && <button onClick={() => startEditEvidence(ev)}
                      className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a] text-teal-400' : 'hover:bg-gray-100 text-teal-600'}`}>
                      <FiEdit2 size={14} />
                    </button>}
                    {canEdit && <button onClick={async () => { if (await confirm({ title: 'Delete Evidence', message: 'Are you sure you want to delete this evidence?', severity: 'danger', confirmLabel: 'Delete' })) deleteMutation.mutate(ev.id) }}
                      className={`p-1 rounded ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                      <FiTrash2 size={14} />
                    </button>}
                  </div>
                </div>
                <div className={`flex items-center gap-3 mt-2 text-xs ${textSecondary}`}>
                  {ev.submitted_by_name && <span><FiUser size={11} className="inline mr-1" />{ev.submitted_by_name}</span>}
                  {ev.created_at && <span>{new Date(ev.created_at).toLocaleDateString()}</span>}
                  {ev.phase_id && (() => { const ph = phases.find(p => p.id === ev.phase_id); return ph ? (
                    <button onClick={() => onNavigateTab?.('plan')} className="flex items-center gap-1 text-teal-500 hover:text-teal-400 transition-colors" title="Go to Plan tab">
                      <FiLayers size={11} />{ph.name}
                    </button>
                  ) : null })()}
                </div>
                {ev.tags?.length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-2">
                    {ev.tags.map(tag => (
                      <span key={tag} className={`px-2 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-600'}`}>{tag}</span>
                    ))}
                  </div>
                )}
              </div>
            )
          })}
        </div>
        {totalEvPages > 1 && (
          <div className="flex items-center justify-between pt-2">
            <span className={`text-xs ${textSecondary}`}>{evPage * EV_PAGE_SIZE + 1}–{Math.min((evPage + 1) * EV_PAGE_SIZE, filtered.length)} of {filtered.length}</span>
            <div className="flex gap-1">
              <button onClick={() => setEvPage(p => Math.max(0, p - 1))} disabled={evPage === 0}
                className={`px-2.5 py-1 rounded text-xs border transition-all ${evPage === 0 ? 'opacity-40 cursor-not-allowed' : ''} ${isDarkMode ? 'border-[#2a2a2a] text-gray-400 hover:text-white' : 'border-gray-200 text-gray-500 hover:text-gray-900'}`}>
                ← Prev
              </button>
              <button onClick={() => setEvPage(p => Math.min(totalEvPages - 1, p + 1))} disabled={evPage >= totalEvPages - 1}
                className={`px-2.5 py-1 rounded text-xs border transition-all ${evPage >= totalEvPages - 1 ? 'opacity-40 cursor-not-allowed' : ''} ${isDarkMode ? 'border-[#2a2a2a] text-gray-400 hover:text-white' : 'border-gray-200 text-gray-500 hover:text-gray-900'}`}>
                Next →
              </button>
            </div>
          </div>
        )}
              </>
            )
          })()}
        </>
      )}

      {/* IPAM Devices Section */}
      <div className={`mt-6 pt-4 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <div className="flex items-center justify-between mb-3">
          <h3 className={`font-semibold ${textPrimary}`}>
            <FiServer size={16} className="inline mr-2" />
            Linked IPAM Devices ({(ipamLinks || []).length})
          </h3>
          <button onClick={() => setShowLinkIPAM(!showLinkIPAM)} className="btn-secondary flex items-center gap-1 text-sm" disabled={!canEdit}>
            <FiPlus size={14} /> Link Device
          </button>
        </div>
        {showLinkIPAM && <EvidenceIPAMLinker huntId={huntId} />}
        {(ipamLinks || []).length > 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {(ipamLinks || []).map(link => (
              <EvidenceIPAMCard key={link.link_id} link={link} huntId={huntId} canEdit={canEdit} />
            ))}
          </div>
        ) : (
          <p className={`text-sm ${textSecondary}`}>No IPAM devices linked. Use "Link Device" or add devices from Hunt Plan phases.</p>
        )}
      </div>

      {/* Linked Investigations Section */}
      <div className={`mt-6 pt-4 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <div className="flex items-center justify-between mb-3">
          <h3 className={`font-semibold ${textPrimary}`}>
            <FiList size={16} className="inline mr-2" />
            Linked Investigations
          </h3>
          {canEdit && <button onClick={() => setShowLinkInvestigation(!showLinkInvestigation)} className="btn-secondary flex items-center gap-1 text-sm">
            <FiZap size={14} /> Find Related
          </button>}
        </div>

        {/* Hunt-level investigation links */}
        {(() => {
          // Hypothesis-sourced links: flatten hypotheses[].investigation_evidence, tagging each with hypothesis title
          const hypLinks = (hypotheses || []).flatMap(hyp =>
            (hyp.investigation_evidence || []).map(inv => ({
              id: inv.investigation_id,
              title: inv.title,
              status: inv.status,
              severity: inv.severity,
              incident_type: inv.incident_type,
              disposition: inv.disposition,
              sourceHypothesis: hyp.title,
              sourceType: 'hypothesis',
            }))
          )
          // Hunt-level links
          const huntLinks = (investigationLinks || []).map(inv => ({
            id: inv.id,
            title: inv.title,
            status: inv.status,
            severity: inv.severity,
            incident_type: inv.incident_type,
            link_type: inv.link_type,
            sourceType: 'hunt',
          }))
          // Merge, deduplicate by id (prefer hypothesis entries for richer info)
          const seen = new Set()
          const merged = [...hypLinks, ...huntLinks].filter(inv => {
            if (seen.has(inv.id)) return false
            seen.add(inv.id); return true
          })

          if (merged.length === 0) return (
            <p className={`text-sm ${textSecondary}`}>
              No investigations linked yet. Use "Find Related" to discover matching investigations, or link them directly from a hypothesis.
            </p>
          )

          return (
            <div className="space-y-2">
              {merged.map(inv => (
                <div key={inv.id} className={`flex items-center justify-between p-3 rounded-xl border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 flex-wrap mb-0.5">
                      {inv.status && <Badge colorClass={STATUS_COLORS[inv.status] || 'bg-gray-500/20 text-gray-400'}>{inv.status}</Badge>}
                      {inv.severity && <Badge colorClass={PRIORITY_COLORS[inv.severity] || 'bg-gray-500/20 text-gray-400'}>{inv.severity}</Badge>}
                      {inv.incident_type && <span className={`text-xs ${textSecondary}`}>{inv.incident_type}</span>}
                      {inv.disposition && <Badge colorClass="bg-purple-500/10 text-purple-400">{inv.disposition}</Badge>}
                      {inv.link_type && inv.sourceType === 'hunt' && <Badge colorClass="bg-blue-500/10 text-blue-400">{inv.link_type}</Badge>}
                    </div>
                    <p className={`text-sm font-medium ${isDarkMode ? 'text-gray-100' : 'text-gray-800'}`}>{inv.title}</p>
                    {inv.sourceHypothesis && (
                      <p className={`text-xs mt-0.5 ${textSecondary}`}>
                        <FiGitBranch size={11} className="inline mr-1" />
                        Linked via hypothesis: <span className={`italic ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>{inv.sourceHypothesis}</span>
                      </p>
                    )}
                  </div>
                  <a
                    href={`/investigations/${inv.id}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className={`ml-3 flex-shrink-0 flex items-center gap-1 text-xs px-3 py-1.5 rounded-lg border transition-colors ${
                      isDarkMode
                        ? 'border-[#3a3a3a] text-teal-400 hover:bg-teal-900/30'
                        : 'border-gray-300 text-teal-600 hover:bg-teal-50'
                    }`}
                  >
                    <FiExternalLink size={12} /> View
                  </a>
                </div>
              ))}
            </div>
          )
        })()}

        {showLinkInvestigation && <div className="mt-4"><EvidenceInvestigationSuggestions huntId={huntId} /></div>}
      </div>
    </div>
  )
}

// Evidence IPAM card
function EvidenceIPAMCard({ link, huntId, canEdit }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'

  const unlinkMutation = useMutation({
    mutationFn: () => unlinkHuntIPAM(huntId, link.link_id),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('IPAM device unlinked') },
  })

  return (
    <div className={`p-3 rounded-xl border ${cardBg}`}>
      <div className="flex items-start justify-between">
        <div className="flex items-start gap-2">
          <div className={`w-8 h-8 rounded-lg flex items-center justify-center flex-shrink-0 ${isDarkMode ? 'bg-blue-900/30' : 'bg-blue-100'}`}>
            <FiServer size={16} className="text-blue-500" />
          </div>
          <div>
            <p className={`font-mono text-sm font-medium ${textPrimary}`}>{link.network}</p>
            {link.system_name && <p className={`text-xs ${textSecondary}`}>{link.system_name}</p>}
            <div className="flex items-center gap-2 mt-1 flex-wrap">
              {link.device_type && <Badge colorClass="bg-blue-500/10 text-blue-400">{link.device_type}</Badge>}
              {link.network_location && <Badge colorClass="bg-purple-500/10 text-purple-400">{link.network_location}</Badge>}
              {link.phase_name && <Badge colorClass="bg-teal-500/10 text-teal-400">Phase: {link.phase_name}</Badge>}
              {link.has_elastic && <Badge colorClass="bg-green-500/10 text-green-400">Elastic</Badge>}
              {link.has_hx && <Badge colorClass="bg-orange-500/10 text-orange-400">HX</Badge>}
            </div>
            {link.os && <p className={`text-xs mt-1 ${textSecondary}`}>OS: {link.os}</p>}
            {link.relevance && <p className={`text-xs mt-1 italic ${textSecondary}`}>{link.relevance}</p>}
          </div>
        </div>
        {canEdit && <button onClick={() => unlinkMutation.mutate()}
          className={`p-1 rounded flex-shrink-0 ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
          <FiX size={14} />
        </button>}
      </div>
    </div>
  )
}

// Evidence IPAM linker — thin wrapper
function EvidenceIPAMLinker({ huntId }) {
  const { isDarkMode } = useTheme()
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  return <IPAMLinker huntId={huntId} showRelevanceInput defaultShowSuggestions
    searchLimit={15} placeholder="Search IPAM by IP, hostname, device type..."
    successMessage="IPAM device linked" maxHeight="max-h-60" showEmptyOnSuggestions
    containerClass={`p-4 rounded-xl border ${cardBg} mb-4 space-y-3`}
    suggestionsHelpText="Suggested devices based on hunt evidence IOCs, data sources, and linked investigation systems:" />
}

// Evidence Investigation Suggestions
function EvidenceInvestigationSuggestions({ huntId }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'

  const { data: suggestions, isLoading } = useQuery({
    queryKey: ['huntInvSuggestions', huntId],
    queryFn: () => getInvestigationSuggestions(huntId),
  })

  const linkMutation = useMutation({
    mutationFn: (invId) => linkHuntInvestigation(huntId, invId, 'related'),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); queryClient.invalidateQueries({ queryKey: ['huntInvSuggestions', huntId] }); toast.success('Investigation linked') },
  })

  return (
    <div className={`p-4 rounded-xl border ${cardBg} mb-4`}>
      <p className={`text-xs mb-3 ${textSecondary}`}>
        Suggested investigations based on matching IOCs, MITRE techniques, tags, and keywords from your intelligence and hypotheses:
      </p>
      {isLoading ? (
        <p className={`text-sm ${textSecondary}`}>Loading suggestions...</p>
      ) : (suggestions || []).length > 0 ? (
        <div className="space-y-2 max-h-60 overflow-y-auto">
          {(suggestions || []).map(inv => (
            <div key={inv.id} className={`flex items-center justify-between p-2 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5 flex-wrap">
                  <Badge colorClass={STATUS_COLORS[inv.status] || 'bg-gray-500/20 text-gray-400'}>{inv.status}</Badge>
                  <Badge colorClass={PRIORITY_COLORS[inv.severity] || 'bg-gray-500/20 text-gray-400'}>{inv.severity}</Badge>
                  <span className={`text-xs ${textSecondary}`}>{inv.incident_type}</span>
                </div>
                <p className={`text-sm font-medium mt-0.5 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>{inv.title}</p>
                {inv.description && <p className={`text-xs mt-0.5 ${textSecondary} line-clamp-1`}>{inv.description}</p>}
              </div>
              <button onClick={() => linkMutation.mutate(inv.id)}
                className="btn-primary text-xs px-3 py-1 flex-shrink-0 ml-2">
                <FiLink size={12} className="inline mr-1" />Link
              </button>
            </div>
          ))}
        </div>
      ) : (
        <p className={`text-sm ${textSecondary}`}>No matching investigations found. Add evidence IOCs, link intel reports, or define hypotheses to improve suggestions.</p>
      )}
    </div>
  )
}

// ============================================================================
// Scoping Tab
// ============================================================================
function ScopingTab({ huntId, hunt, ipamLinks, canEdit, onDirtyChange }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode
    ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200 focus:ring-teal-500'
    : 'bg-white border-gray-300 text-gray-900 focus:ring-teal-500'

  const [isEditing, setIsEditing] = useState(false)
  const [editForm, setEditForm] = useState({})
  const [showIpamLinker, setShowIpamLinker] = useState(false)
  const [showCreateIpam, setShowCreateIpam] = useState(false)
  const [showImportIpam, setShowImportIpam] = useState(false)

  const updateMutation = useMutation({
    mutationFn: (data) => updateHuntOperation(huntId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Scoping details updated')
      setIsEditing(false)
      onDirtyChange?.(false)
    },
    onError: () => toast.error('Update failed'),
  })

  const unlinkIpamMutation = useMutation({
    mutationFn: (linkId) => unlinkHuntIPAM(huntId, linkId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Device unlinked')
    },
  })

  const startEdit = () => {
    setEditForm({
      scope_description: hunt.scope_description || '',
      scope_constraints: hunt.scope_constraints || '',
      scope_rules_of_engagement: hunt.scope_rules_of_engagement || '',
      start_date: hunt.start_date || '',
      end_date: hunt.end_date || '',
      timeframe_start: hunt.timeframe_start || '',
      timeframe_end: hunt.timeframe_end || '',
      customer_poc_name: hunt.customer_poc_name || '',
      customer_poc_email: hunt.customer_poc_email || '',
      customer_poc_phone: hunt.customer_poc_phone || '',
      customer_poc_org: hunt.customer_poc_org || '',
      system_owner_name: hunt.system_owner_name || '',
      system_owner_email: hunt.system_owner_email || '',
      system_owner_phone: hunt.system_owner_phone || '',
      system_owner_org: hunt.system_owner_org || '',
    })
    setIsEditing(true)
    onDirtyChange?.(true)
  }

  // U5: notify parent when editing stops (via mutation success or cancel)
  const stopEdit = () => { setIsEditing(false); onDirtyChange?.(false) }

  // U4: Ctrl+S to save, Esc to cancel
  useEffect(() => {
    if (!isEditing) return
    const handler = (e) => {
      if (e.ctrlKey && e.key === 's') { e.preventDefault(); updateMutation.mutate(editForm) }
      if (e.key === 'Escape') { stopEdit() }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [isEditing, editForm])

  // H4: Warn before leaving with unsaved scoping changes
  useEffect(() => {
    if (!isEditing) return
    const handler = (e) => { e.preventDefault(); e.returnValue = '' }
    window.addEventListener('beforeunload', handler)
    return () => window.removeEventListener('beforeunload', handler)
  }, [isEditing])

  const ContactCard = ({ title, icon: Icon, nameKey, emailKey, phoneKey, orgKey }) => {
    const name = isEditing ? editForm[nameKey] : hunt[nameKey]
    const email = isEditing ? editForm[emailKey] : hunt[emailKey]
    const phone = isEditing ? editForm[phoneKey] : hunt[phoneKey]
    const org = isEditing ? editForm[orgKey] : hunt[orgKey]

    if (!isEditing && !name && !email && !phone && !org) {
      return (
        <div className={`p-4 rounded-xl border ${cardBg}`}>
          <h4 className={`text-sm font-semibold mb-2 flex items-center gap-2 ${textPrimary}`}>
            <Icon size={16} className="text-teal-500" /> {title}
          </h4>
          <p className={`text-sm ${textSecondary} italic`}>Not specified</p>
        </div>
      )
    }

    return (
      <div className={`p-4 rounded-xl border ${cardBg}`}>
        <h4 className={`text-sm font-semibold mb-3 flex items-center gap-2 ${textPrimary}`}>
          <Icon size={16} className="text-teal-500" /> {title}
        </h4>
        {isEditing ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Name</label>
              <input type="text" value={editForm[nameKey]} onChange={e => setEditForm(f => ({ ...f, [nameKey]: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="Full name" />
            </div>
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Organization</label>
              <input type="text" value={editForm[orgKey]} onChange={e => setEditForm(f => ({ ...f, [orgKey]: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="Organization" />
            </div>
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Email</label>
              <input type="email" value={editForm[emailKey]} onChange={e => setEditForm(f => ({ ...f, [emailKey]: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="email@example.com" />
            </div>
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Phone</label>
              <input type="tel" value={editForm[phoneKey]} onChange={e => setEditForm(f => ({ ...f, [phoneKey]: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="+1 (555) 000-0000" />
            </div>
          </div>
        ) : (
          <div className="space-y-2">
            {name && <p className={`text-sm font-medium ${textPrimary}`}>{name}</p>}
            {org && <p className={`text-xs ${textSecondary}`}>{org}</p>}
            <div className="flex flex-wrap gap-3 mt-1">
              {email && (
                <span className={`text-xs flex items-center gap-1 ${textSecondary}`}>
                  <FiMail size={12} /> {email}
                </span>
              )}
              {phone && (
                <span className={`text-xs flex items-center gap-1 ${textSecondary}`}>
                  <FiPhone size={12} /> {phone}
                </span>
              )}
            </div>
          </div>
        )}
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {/* Header with edit toggle */}
      <div className="flex items-center justify-between">
        <h3 className={`font-semibold ${textPrimary}`}>Hunt Scoping</h3>
        <div className="flex gap-2">
          {isEditing ? (
            <>
              <button onClick={stopEdit}
                className={`px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'border-[#3a3a3a] text-gray-400 hover:text-gray-200' : 'border-gray-300 text-gray-500 hover:text-gray-700'}`}>
                Cancel
              </button>
              <button onClick={() => updateMutation.mutate(editForm)}
                disabled={updateMutation.isPending}
                className="btn-primary flex items-center gap-1 text-sm" title="Ctrl+S">
                <FiSave size={14} /> {updateMutation.isPending ? 'Saving...' : 'Save'}
              </button>
            </>
          ) : (
            canEdit && <button onClick={startEdit}
              className={`flex items-center gap-1 px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'border-[#3a3a3a] text-gray-300 hover:text-white' : 'border-gray-300 text-gray-600 hover:text-gray-800'}`}>
              <FiEdit2 size={14} /> Edit Scoping
            </button>
          )}
        </div>
      </div>

      {/* Date Frames */}
      <div className={`p-4 rounded-xl border ${cardBg}`}>
        <h4 className={`text-sm font-semibold mb-3 flex items-center gap-2 ${textPrimary}`}>
          <FiCalendar size={16} className="text-teal-500" /> Hunt Date Frames
        </h4>
        {isEditing ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Hunt Start Date</label>
              <input type="date" value={editForm.start_date} onChange={e => setEditForm(f => ({ ...f, start_date: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} />
            </div>
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Hunt End Date</label>
              <input type="date" value={editForm.end_date} onChange={e => setEditForm(f => ({ ...f, end_date: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} />
            </div>
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Data Timeframe Start</label>
              <input type="date" value={editForm.timeframe_start} onChange={e => setEditForm(f => ({ ...f, timeframe_start: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} />
              <p className={`text-xs mt-1 ${textSecondary}`}>Earliest date for log/data analysis</p>
            </div>
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Data Timeframe End</label>
              <input type="date" value={editForm.timeframe_end} onChange={e => setEditForm(f => ({ ...f, timeframe_end: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} />
              <p className={`text-xs mt-1 ${textSecondary}`}>Latest date for log/data analysis</p>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Hunt Period</p>
              <p className={`text-sm ${textPrimary}`}>
                {hunt.start_date || hunt.end_date
                  ? `${hunt.start_date || '—'} → ${hunt.end_date || '—'}`
                  : <span className="italic text-gray-500">Not set</span>}
              </p>
            </div>
            <div>
              <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Data Timeframe</p>
              <p className={`text-sm ${textPrimary}`}>
                {hunt.timeframe_start || hunt.timeframe_end
                  ? `${hunt.timeframe_start || '—'} → ${hunt.timeframe_end || '—'}`
                  : <span className="italic text-gray-500">Not set</span>}
              </p>
            </div>
          </div>
        )}
      </div>

      {/* Scope Description & Constraints */}
      <div className={`p-4 rounded-xl border ${cardBg}`}>
        <h4 className={`text-sm font-semibold mb-3 flex items-center gap-2 ${textPrimary}`}>
          <FiClipboard size={16} className="text-teal-500" /> Scope Details
        </h4>
        {isEditing ? (
          <div className="space-y-4">
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Scope Description</label>
              <textarea rows={3} value={editForm.scope_description}
                onChange={e => setEditForm(f => ({ ...f, scope_description: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`}
                placeholder="Describe the scope of this hunt operation — systems, networks, data types, boundaries..." />
            </div>
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Constraints / Limitations</label>
              <textarea rows={2} value={editForm.scope_constraints}
                onChange={e => setEditForm(f => ({ ...f, scope_constraints: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`}
                placeholder="Any out-of-scope items, restricted systems, time limitations, approval requirements..." />
            </div>
            <div>
              <label className={`text-xs font-medium ${textSecondary}`}>Rules of Engagement</label>
              <textarea rows={2} value={editForm.scope_rules_of_engagement}
                onChange={e => setEditForm(f => ({ ...f, scope_rules_of_engagement: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`}
                placeholder="Communication protocols, escalation procedures, authorized actions..." />
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div>
              <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Description</p>
              <p className={`text-sm ${textPrimary} whitespace-pre-wrap`}>
                {hunt.scope_description || <span className="italic text-gray-500">Not specified</span>}
              </p>
            </div>
            {hunt.scope_constraints && (
              <div>
                <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Constraints</p>
                <p className={`text-sm ${textPrimary} whitespace-pre-wrap`}>{hunt.scope_constraints}</p>
              </div>
            )}
            {hunt.scope_rules_of_engagement && (
              <div>
                <p className={`text-xs font-medium uppercase ${textSecondary} mb-1`}>Rules of Engagement</p>
                <p className={`text-sm ${textPrimary} whitespace-pre-wrap`}>{hunt.scope_rules_of_engagement}</p>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Points of Contact */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <ContactCard title="Customer Point of Contact" icon={FiUser}
          nameKey="customer_poc_name" emailKey="customer_poc_email"
          phoneKey="customer_poc_phone" orgKey="customer_poc_org" />
        <ContactCard title="Information System Owner" icon={FiShield}
          nameKey="system_owner_name" emailKey="system_owner_email"
          phoneKey="system_owner_phone" orgKey="system_owner_org" />
      </div>

      {/* In-Scope IPAM Devices */}
      <div className={`p-4 rounded-xl border ${cardBg}`}>
        <div className="flex items-center justify-between mb-3">
          <h4 className={`text-sm font-semibold flex items-center gap-2 ${textPrimary}`}>
            <FiServer size={16} className="text-teal-500" /> In-Scope IPAM Devices ({(ipamLinks || []).length})
          </h4>
          {canEdit && <div className="flex gap-2">
            <button onClick={() => setShowIpamLinker(!showIpamLinker)}
              className={`flex items-center gap-1 px-3 py-1.5 rounded-lg border text-sm ${
                showIpamLinker ? 'border-teal-500 text-teal-500' :
                isDarkMode ? 'border-[#3a3a3a] text-gray-300 hover:text-white' : 'border-gray-300 text-gray-600 hover:text-gray-800'
              }`}>
              <FiSearch size={14} /> Link Existing
            </button>
            <button onClick={() => setShowCreateIpam(!showCreateIpam)}
              className={`flex items-center gap-1 px-3 py-1.5 rounded-lg border text-sm ${
                showCreateIpam ? 'border-teal-500 text-teal-500' :
                isDarkMode ? 'border-[#3a3a3a] text-gray-300 hover:text-white' : 'border-gray-300 text-gray-600 hover:text-gray-800'
              }`}>
              <FiPlus size={14} /> New Entry
            </button>
            <button onClick={() => setShowImportIpam(!showImportIpam)}
              className={`flex items-center gap-1 px-3 py-1.5 rounded-lg border text-sm ${
                showImportIpam ? 'border-teal-500 text-teal-500' :
                isDarkMode ? 'border-[#3a3a3a] text-gray-300 hover:text-white' : 'border-gray-300 text-gray-600 hover:text-gray-800'
              }`}>
              <FiUpload size={14} /> Import Excel
            </button>
          </div>}
        </div>

        {showIpamLinker && (
          <div className="mb-4">
            <ScopingIPAMLinker huntId={huntId} />
          </div>
        )}

        {showCreateIpam && (
          <div className="mb-4">
            <ScopingIPAMCreator huntId={huntId} onDone={() => setShowCreateIpam(false)} />
          </div>
        )}

        {showImportIpam && (
          <div className="mb-4">
            <ScopingIPAMImporter huntId={huntId} onDone={() => setShowImportIpam(false)} />
          </div>
        )}

        {(ipamLinks || []).length === 0 ? (
          <div className={`text-center py-8 ${textSecondary}`}>
            <FiServer size={32} className="mx-auto mb-2 opacity-30" />
            <p className="text-sm">No IPAM devices linked to this hunt</p>
            <p className="text-xs mt-1">Add in-scope systems and networks for reference</p>
          </div>
        ) : (
          <div className="space-y-2">
            {(ipamLinks || []).map(link => (
              <ScopingIPAMCard key={link.link_id} link={link} huntId={huntId} canEdit={canEdit} />
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

function ScopingIPAMLinker({ huntId }) {
  return <IPAMLinker huntId={huntId} searchLimit={15}
    placeholder="Search existing IPAM entries (IP, hostname, VLAN...)"
    successMessage="Device linked to hunt" maxHeight="max-h-48" />
}

function ScopingIPAMImporter({ huntId, onDone }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const fileInputRef = useRef(null)
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const [importLocation, setImportLocation] = useState('')
  const [pendingFile, setPendingFile] = useState(null)
  const [importResult, setImportResult] = useState(null)
  const [lastUploadedFile, setLastUploadedFile] = useState(null)
  const [savedLocation, setSavedLocation] = useState('')

  const { data: locations } = useQuery({
    queryKey: ['ipamLocations'],
    queryFn: getNetworkLocations,
  })

  const importMutation = useMutation({
    mutationFn: importIPAMExcel,
    onSuccess: (data) => {
      setImportResult(data)
      if (data.mode === 'dry_run') {
        toast.success(`Parsed ${data.total_rows} rows (${data.duplicates_found} duplicates, ${data.invalid_ips || 0} invalid)`)
      } else if (data.mode === 'apply') {
        toast.success(data.message || 'Import applied')
        queryClient.invalidateQueries({ queryKey: ['ipam'] })
        queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
        // Auto-link imported entries to this hunt
        autoLinkImported(savedLocation)
      }
    },
    onError: (err) => toast.error(err?.response?.data?.detail || err?.message || 'Import failed'),
  })

  const autoLinkImported = async (location) => {
    try {
      const entries = await getIPAMEntries({ search: location, limit: 500 })
      const items = entries?.items || entries || []
      const locationLower = location.toLowerCase()
      const matching = items.filter(e => (e.network_location || '').toLowerCase() === locationLower)
      let linked = 0
      for (const entry of matching) {
        try {
          await linkHuntIPAM(huntId, { ipam_entry_id: entry.id })
          linked++
        } catch { /* skip already linked */ }
      }
      if (linked > 0) {
        queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
        toast.success(`Auto-linked ${linked} imported entries to this hunt`)
      }
    } catch { /* non-critical */ }
  }

  const handleFileSelect = (e) => {
    const file = e.target.files?.[0]
    if (file) {
      setPendingFile(file)
      setImportResult(null)
      e.target.value = ''
    }
  }

  const handleDryRun = () => {
    if (!pendingFile) return toast.error('Select a file first')
    if (!importLocation.trim()) return toast.error('Network location is required')
    setSavedLocation(importLocation.trim())
    setLastUploadedFile(pendingFile)
    importMutation.mutate({ file: pendingFile, network_location: importLocation.trim(), apply: false })
  }

  const handleApply = () => {
    if (!lastUploadedFile || !savedLocation) return
    importMutation.mutate({ file: lastUploadedFile, network_location: savedLocation, apply: true })
  }

  return (
    <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'} space-y-3`}>
      <p className={`text-xs font-medium ${textSecondary}`}>
        Import an Excel file (.xlsx) into IPAM and auto-link entries to this hunt. Only the Network/IP column is required.
      </p>

      {/* File + Location row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>Excel File *</label>
          <div className="flex gap-2 mt-1">
            <button onClick={() => fileInputRef.current?.click()}
              className={`flex items-center gap-1 px-3 py-2 rounded-lg border text-sm ${
                isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200 hover:bg-[#333]' : 'bg-white border-gray-300 text-gray-700 hover:bg-gray-50'
              }`}>
              <FiUpload size={14} /> {pendingFile ? 'Change File' : 'Choose File'}
            </button>
            <input ref={fileInputRef} type="file" accept=".xlsx,.xls" onChange={handleFileSelect} className="hidden" />
            {pendingFile && <span className={`text-xs self-center truncate max-w-[160px] ${textSecondary}`}>{pendingFile.name}</span>}
          </div>
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>Network Location *</label>
          <input type="text" value={importLocation} onChange={e => setImportLocation(e.target.value)}
            list="import-loc-list" placeholder="e.g., HQ-Building-A, Cloud-AWS"
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} />
          {locations?.length > 0 && (
            <datalist id="import-loc-list">
              {locations.map(loc => <option key={loc} value={loc} />)}
            </datalist>
          )}
          <p className={`text-xs mt-0.5 ${textSecondary}`}>Cannot be changed after import</p>
        </div>
        <div className="flex items-end gap-2">
          <button onClick={handleDryRun} disabled={importMutation.isPending || !pendingFile}
            className={`flex items-center gap-1 px-3 py-2 rounded-lg border text-sm ${
              isDarkMode ? 'border-[#3a3a3a] text-gray-200 hover:bg-[#333]' : 'border-gray-300 text-gray-700 hover:bg-gray-50'
            } disabled:opacity-40`}>
            <FiEye size={14} /> {importMutation.isPending && importResult?.mode !== 'apply' ? 'Parsing...' : 'Preview'}
          </button>
        </div>
      </div>

      {/* Preview Results */}
      {importResult && (
        <div className={`rounded-lg border p-3 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
          <div className="flex items-center justify-between mb-2">
            <div className="flex items-center gap-3">
              <span className={`text-xs font-semibold ${
                importResult.mode === 'apply' ? 'text-green-500' : 'text-blue-400'
              }`}>
                {importResult.mode === 'apply' ? 'Applied' : 'Dry-Run Preview'}
              </span>
              <span className={`text-xs ${textSecondary}`}>
                {importResult.total_rows ?? importResult.total_count ?? '-'} rows
              </span>
              {(importResult.duplicates_found ?? 0) > 0 && (
                <span className="text-xs text-amber-500">{importResult.duplicates_found} duplicates</span>
              )}
              {(importResult.invalid_ips ?? 0) > 0 && (
                <span className="text-xs text-red-400">{importResult.invalid_ips} invalid IPs</span>
              )}
            </div>
            <div className="flex gap-2">
              {importResult.mode === 'dry_run' && (
                <button onClick={handleApply} disabled={importMutation.isPending}
                  className="px-3 py-1 rounded-lg text-xs bg-green-600 text-white hover:bg-green-700 disabled:opacity-40">
                  {importMutation.isPending ? 'Applying...' : 'Apply Import'}
                </button>
              )}
              {importResult.mode === 'apply' && (
                <button onClick={onDone}
                  className="px-3 py-1 rounded-lg text-xs bg-teal-500 text-white hover:bg-teal-600">
                  Done
                </button>
              )}
              <button onClick={() => setImportResult(null)}
                className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'text-gray-400 hover:text-gray-200' : 'text-gray-500 hover:text-gray-700'}`}>
                <FiX size={14} />
              </button>
            </div>
          </div>
          {importResult.message && (
            <p className={`text-xs mb-2 ${importResult.mode === 'apply' ? 'text-green-400' : textSecondary}`}>{importResult.message}</p>
          )}
          <div className="overflow-x-auto max-h-52">
            <table className="w-full text-xs">
              <thead>
                <tr className={isDarkMode ? 'text-gray-400' : 'text-gray-500'}>
                  <th className="text-left py-1 pr-3">Network/IP</th>
                  <th className="text-left py-1 pr-3">Valid</th>
                  <th className="text-left py-1 pr-3">System</th>
                  <th className="text-left py-1 pr-3">VLAN</th>
                  <th className="text-left py-1 pr-3">Device</th>
                  <th className="text-left py-1 pr-3">OS</th>
                  <th className="text-left py-1">Status</th>
                </tr>
              </thead>
              <tbody>
                {(importResult.preview || []).slice(0, 50).map((row, idx) => (
                  <tr key={idx} className={`${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'} border-t`}>
                    <td className={`py-1 pr-3 font-mono ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>{row.parsed_network || row.original}</td>
                    <td className="py-1 pr-3">{row.ip_valid ? <span className="text-green-500">✓</span> : <span className="text-amber-500">⚠</span>}</td>
                    <td className={`py-1 pr-3 ${textSecondary}`}>{row.system_name || '—'}</td>
                    <td className={`py-1 pr-3 ${textSecondary}`}>{row.vlan ?? '—'}</td>
                    <td className={`py-1 pr-3 ${textSecondary}`}>{row.device_type || '—'}</td>
                    <td className={`py-1 pr-3 ${textSecondary}`}>{row.os || '—'}</td>
                    <td className="py-1">
                      {row.duplicate_existing_id ? <span className="text-amber-500">Dup (exists)</span>
                        : row.duplicate_in_upload ? <span className="text-amber-500">Dup (file)</span>
                        : <span className="text-green-500">New</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="flex justify-end">
        <button onClick={onDone}
          className={`px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'border-[#3a3a3a] text-gray-400' : 'border-gray-300 text-gray-500'}`}>
          Close
        </button>
      </div>
    </div>
  )
}

function ScopingIPAMCreator({ huntId, onDone }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const DEVICE_TYPES = ['Server', 'Client', 'Router', 'Switch', 'Mobile Device']
  const OS_TYPES = ['Windows', 'Linux', 'MacOS', 'Palo Alto', 'Cisco', 'Vsphere', 'Other']
  const NETWORK_DEVICE_TYPES = new Set(['Router', 'Switch'])

  const [form, setForm] = useState({
    network: '', network_location: '', system_name: '', vlan: '',
    interface: '', mac_address: '', device_type: '', os: '', description: '',
    has_elastic: false, has_hx: false, has_sysmon: false,
    has_vuln_scan: false, has_ktc: false,
    criticality: 'medium', security_zone: 'internal',
  })

  const { data: locations } = useQuery({
    queryKey: ['ipamLocations'],
    queryFn: getNetworkLocations,
  })

  const createAndLinkMutation = useMutation({
    mutationFn: async (entry) => {
      const created = await createIPAMEntry(entry)
      await linkHuntIPAM(huntId, { ipam_entry_id: created.id })
      return created
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      toast.success('IPAM entry created and linked to hunt')
      setForm({ network: '', network_location: '', system_name: '', vlan: '',
        interface: '', mac_address: '', device_type: '', os: '', description: '',
        has_elastic: false, has_hx: false, has_sysmon: false,
        has_vuln_scan: false, has_ktc: false,
        criticality: 'medium', security_zone: 'internal' })
      onDone()
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to create IPAM entry'),
  })

  const handleSubmit = () => {
    if (!form.network.trim()) return toast.error('Network/IP is required')
    if (!form.network_location.trim()) return toast.error('Network location is required')
    if (form.vlan && (isNaN(form.vlan) || +form.vlan < 1 || +form.vlan > 4094)) return toast.error('VLAN must be 1-4094')
    const isNetDev = NETWORK_DEVICE_TYPES.has(form.device_type)
    const entry = {
      ...form,
      vlan: form.vlan ? parseInt(form.vlan) : null,
      mac_address: form.mac_address || null,
      system_name: form.system_name || null,
      interface: form.interface || null,
      device_type: form.device_type || null,
      os: form.os || null,
      description: form.description || null,
      has_elastic: isNetDev ? false : form.has_elastic,
      has_hx: isNetDev ? false : form.has_hx,
      has_sysmon: isNetDev ? false : form.has_sysmon,
      comments: [],
    }
    createAndLinkMutation.mutate(entry)
  }

  return (
    <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'} space-y-3`}>
      <p className={`text-xs font-medium ${textSecondary}`}>Create a new IPAM entry and automatically link it to this hunt</p>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>Network / IP *</label>
          <input type="text" value={form.network} onChange={e => setForm(f => ({ ...f, network: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="10.0.1.50 or 10.0.1.0/24" />
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>Network Location *</label>
          <input type="text" value={form.network_location} onChange={e => setForm(f => ({ ...f, network_location: e.target.value }))}
            list="ipam-locations-list"
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="Building A / DMZ / Cloud" />
          {locations?.length > 0 && (
            <datalist id="ipam-locations-list">
              {locations.map(loc => <option key={loc} value={loc} />)}
            </datalist>
          )}
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>System Name</label>
          <input type="text" value={form.system_name} onChange={e => setForm(f => ({ ...f, system_name: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="srv-web-01" />
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>Device Type</label>
          <select value={form.device_type} onChange={e => setForm(f => ({ ...f, device_type: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`}>
            <option value="">Select...</option>
            {DEVICE_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>OS</label>
          <select value={form.os} onChange={e => setForm(f => ({ ...f, os: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`}>
            <option value="">Select...</option>
            {OS_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>VLAN</label>
          <input type="number" value={form.vlan} onChange={e => setForm(f => ({ ...f, vlan: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="100" min="1" max="4094" />
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>Interface</label>
          <input type="text" value={form.interface} onChange={e => setForm(f => ({ ...f, interface: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="eth0" />
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>MAC Address</label>
          <input type="text" value={form.mac_address} onChange={e => setForm(f => ({ ...f, mac_address: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="AA:BB:CC:DD:EE:FF" />
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>Criticality</label>
          <select value={form.criticality} onChange={e => setForm(f => ({ ...f, criticality: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`}>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
        <div>
          <label className={`text-xs font-medium ${textSecondary}`}>Security Zone</label>
          <select value={form.security_zone} onChange={e => setForm(f => ({ ...f, security_zone: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`}>
            <option value="dmz">DMZ</option>
            <option value="internal">Internal</option>
            <option value="management">Management</option>
            <option value="guest">Guest</option>
            <option value="external">External</option>
            <option value="restricted">Restricted</option>
          </select>
        </div>
        <div className="md:col-span-2">
          <label className={`text-xs font-medium ${textSecondary}`}>Description</label>
          <input type="text" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))}
            className={`w-full px-3 py-2 rounded-lg border text-sm mt-1 ${inputCls}`} placeholder="Primary web server for external services" />
        </div>
      </div>
      <div className="flex items-center gap-6 flex-wrap">
        <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          <input type="checkbox" checked={form.has_elastic} onChange={e => setForm(f => ({ ...f, has_elastic: e.target.checked }))}
            className="rounded border-gray-400" disabled={NETWORK_DEVICE_TYPES.has(form.device_type)} />
          Elastic Agent
        </label>
        <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          <input type="checkbox" checked={form.has_hx} onChange={e => setForm(f => ({ ...f, has_hx: e.target.checked }))}
            className="rounded border-gray-400" disabled={NETWORK_DEVICE_TYPES.has(form.device_type)} />
          HX Agent
        </label>
        <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          <input type="checkbox" checked={form.has_sysmon} onChange={e => setForm(f => ({ ...f, has_sysmon: e.target.checked }))}
            className="rounded border-gray-400" disabled={NETWORK_DEVICE_TYPES.has(form.device_type)} />
          Sysmon
        </label>
        <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          <input type="checkbox" checked={form.has_vuln_scan} onChange={e => setForm(f => ({ ...f, has_vuln_scan: e.target.checked }))}
            className="rounded border-gray-400" />
          Vuln Scan
        </label>
        <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          <input type="checkbox" checked={form.has_ktc} onChange={e => setForm(f => ({ ...f, has_ktc: e.target.checked }))}
            className="rounded border-gray-400" />
          KTC
        </label>
      </div>
      <div className="flex justify-end gap-2">
        <button onClick={onDone}
          className={`px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'border-[#3a3a3a] text-gray-400' : 'border-gray-300 text-gray-500'}`}>
          Cancel
        </button>
        <button onClick={handleSubmit} disabled={createAndLinkMutation.isPending}
          className="btn-primary flex items-center gap-1 text-sm">
          <FiPlus size={14} /> {createAndLinkMutation.isPending ? 'Creating...' : 'Create & Link'}
        </button>
      </div>
    </div>
  )
}

function ScopingIPAMCard({ link, huntId, canEdit }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [isEditing, setIsEditing] = useState(false)
  const [editForm, setEditForm] = useState({})
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const DEVICE_TYPES = ['Server', 'Client', 'Router', 'Switch', 'Mobile Device']
  const OS_TYPES = ['Windows', 'Linux', 'MacOS', 'Palo Alto', 'Cisco', 'Vsphere', 'Other']
  const NETWORK_DEVICE_TYPES = new Set(['Router', 'Switch'])

  const unlinkMutation = useMutation({
    mutationFn: () => unlinkHuntIPAM(huntId, link.link_id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Device removed from scope')
    },
  })

  const updateMutation = useMutation({
    mutationFn: (data) => updateIPAMEntry({ id: link.ipam_entry_id, ...data }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
      toast.success('IPAM entry updated')
      setIsEditing(false)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Update failed'),
  })

  const startEdit = () => {
    setEditForm({
      network: link.network || '',
      system_name: link.system_name || '',
      vlan: link.vlan || '',
      device_type: link.device_type || '',
      os: link.os || '',
      description: link.description || '',
      interface: link.interface || '',
      mac_address: link.mac_address || '',
      has_elastic: link.has_elastic || false,
      has_hx: link.has_hx || false,
      has_sysmon: link.has_sysmon || false,
      has_vuln_scan: link.has_vuln_scan || false,
      has_ktc: link.has_ktc || false,
      criticality: link.criticality || 'medium',
      security_zone: link.security_zone || 'internal',
    })
    setIsEditing(true)
  }

  const handleSave = () => {
    const isNetDev = NETWORK_DEVICE_TYPES.has(editForm.device_type)
    const data = {
      ...editForm,
      vlan: editForm.vlan ? parseInt(editForm.vlan) : null,
      mac_address: editForm.mac_address || null,
      system_name: editForm.system_name || null,
      interface: editForm.interface || null,
      device_type: editForm.device_type || null,
      os: editForm.os || null,
      description: editForm.description || null,
      has_elastic: isNetDev ? false : editForm.has_elastic,
      has_hx: isNetDev ? false : editForm.has_hx,
      has_sysmon: isNetDev ? false : editForm.has_sysmon,
    }
    updateMutation.mutate(data)
  }

  if (isEditing) {
    return (
      <div className={`p-4 rounded-xl border-2 border-teal-500/40 ${cardBg}`}>
        <div className="flex items-center justify-between mb-3">
          <span className={`text-xs font-medium ${textSecondary}`}>
            Editing IPAM Entry — <span className="font-mono text-teal-500">{link.network}</span>
            {link.network_location && <span className="text-gray-500 ml-1">({link.network_location})</span>}
          </span>
          <div className="flex gap-2">
            <button onClick={() => setIsEditing(false)} className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'text-gray-400 hover:text-gray-200' : 'text-gray-500 hover:text-gray-700'}`}>Cancel</button>
            <button onClick={handleSave} disabled={updateMutation.isPending}
              className="px-2 py-1 rounded text-xs bg-teal-500/20 text-teal-400 hover:bg-teal-500/30">
              {updateMutation.isPending ? 'Saving...' : 'Save'}
            </button>
          </div>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          <div>
            <label className={`text-xs ${textSecondary}`}>Network/IP</label>
            <input type="text" value={editForm.network} onChange={e => setEditForm(f => ({ ...f, network: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`} />
          </div>
          <div>
            <label className={`text-xs ${textSecondary}`}>System Name</label>
            <input type="text" value={editForm.system_name} onChange={e => setEditForm(f => ({ ...f, system_name: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`} />
          </div>
          <div>
            <label className={`text-xs ${textSecondary}`}>Device Type</label>
            <select value={editForm.device_type} onChange={e => setEditForm(f => ({ ...f, device_type: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`}>
              <option value="">—</option>
              {DEVICE_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
            </select>
          </div>
          <div>
            <label className={`text-xs ${textSecondary}`}>VLAN</label>
            <input type="number" value={editForm.vlan} onChange={e => setEditForm(f => ({ ...f, vlan: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`} min="1" max="4094" />
          </div>
          <div>
            <label className={`text-xs ${textSecondary}`}>OS</label>
            <select value={editForm.os} onChange={e => setEditForm(f => ({ ...f, os: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`}>
              <option value="">—</option>
              {OS_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
            </select>
          </div>
          <div>
            <label className={`text-xs ${textSecondary}`}>Interface</label>
            <input type="text" value={editForm.interface} onChange={e => setEditForm(f => ({ ...f, interface: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`} />
          </div>
          <div>
            <label className={`text-xs ${textSecondary}`}>MAC Address</label>
            <input type="text" value={editForm.mac_address} onChange={e => setEditForm(f => ({ ...f, mac_address: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`} placeholder="AA:BB:CC:DD:EE:FF" />
          </div>
          <div>
            <label className={`text-xs ${textSecondary}`}>Criticality</label>
            <select value={editForm.criticality} onChange={e => setEditForm(f => ({ ...f, criticality: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`}>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div>
            <label className={`text-xs ${textSecondary}`}>Security Zone</label>
            <select value={editForm.security_zone} onChange={e => setEditForm(f => ({ ...f, security_zone: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`}>
              <option value="dmz">DMZ</option>
              <option value="internal">Internal</option>
              <option value="management">Management</option>
              <option value="guest">Guest</option>
              <option value="external">External</option>
              <option value="restricted">Restricted</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label className={`text-xs ${textSecondary}`}>Description</label>
            <input type="text" value={editForm.description} onChange={e => setEditForm(f => ({ ...f, description: e.target.value }))}
              className={`w-full px-2 py-1.5 rounded border text-xs mt-0.5 ${inputCls}`} />
          </div>
        </div>
        <div className="flex items-center gap-4 mt-2 flex-wrap">
          <label className={`flex items-center gap-1.5 text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
            <input type="checkbox" checked={editForm.has_elastic} onChange={e => setEditForm(f => ({ ...f, has_elastic: e.target.checked }))}
              className="rounded border-gray-400" disabled={NETWORK_DEVICE_TYPES.has(editForm.device_type)} />
            Elastic
          </label>
          <label className={`flex items-center gap-1.5 text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
            <input type="checkbox" checked={editForm.has_hx} onChange={e => setEditForm(f => ({ ...f, has_hx: e.target.checked }))}
              className="rounded border-gray-400" disabled={NETWORK_DEVICE_TYPES.has(editForm.device_type)} />
            HX
          </label>
          <label className={`flex items-center gap-1.5 text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
            <input type="checkbox" checked={editForm.has_sysmon} onChange={e => setEditForm(f => ({ ...f, has_sysmon: e.target.checked }))}
              className="rounded border-gray-400" disabled={NETWORK_DEVICE_TYPES.has(editForm.device_type)} />
            Sysmon
          </label>
          <label className={`flex items-center gap-1.5 text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
            <input type="checkbox" checked={editForm.has_vuln_scan} onChange={e => setEditForm(f => ({ ...f, has_vuln_scan: e.target.checked }))}
              className="rounded border-gray-400" />
            Vuln Scan
          </label>
          <label className={`flex items-center gap-1.5 text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
            <input type="checkbox" checked={editForm.has_ktc} onChange={e => setEditForm(f => ({ ...f, has_ktc: e.target.checked }))}
              className="rounded border-gray-400" />
            KTC
          </label>
        </div>
      </div>
    )
  }

  return (
    <div className={`p-3 rounded-xl border ${cardBg} flex items-center justify-between group`}>
      <div className="flex items-center gap-3 min-w-0">
        <FiServer size={16} className="text-blue-400 flex-shrink-0" />
        <div className="min-w-0">
          <div className="flex items-center gap-2 mb-0.5 flex-wrap">
            <span className={`font-mono text-sm ${textPrimary}`}>{link.network}</span>
            {link.system_name && <span className={`text-xs ${textSecondary}`}>({link.system_name})</span>}
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            {link.device_type && <Badge colorClass="bg-blue-500/10 text-blue-400">{link.device_type}</Badge>}
            {link.network_location && <Badge colorClass="bg-purple-500/10 text-purple-400">{link.network_location}</Badge>}
            {link.vlan && <Badge colorClass="bg-gray-500/10 text-gray-400">VLAN {link.vlan}</Badge>}
            {link.os && <span className={`text-xs ${textSecondary}`}>{link.os}</span>}
            {link.has_elastic && <Badge colorClass="bg-green-500/10 text-green-400">Elastic</Badge>}
            {link.has_hx && <Badge colorClass="bg-orange-500/10 text-orange-400">HX</Badge>}
            {link.has_sysmon && <Badge colorClass="bg-cyan-500/10 text-cyan-400">Sysmon</Badge>}
            {link.has_vuln_scan && <Badge colorClass="bg-yellow-500/10 text-yellow-400">Vuln Scan</Badge>}
            {link.has_ktc && <Badge colorClass="bg-pink-500/10 text-pink-400">KTC</Badge>}
            {link.criticality && <Badge colorClass="bg-red-500/10 text-red-400">{link.criticality}</Badge>}
            {link.security_zone && <Badge colorClass="bg-indigo-500/10 text-indigo-400">{link.security_zone}</Badge>}
          </div>
          {link.notes && <p className={`text-xs mt-1 ${textSecondary}`}>{link.notes}</p>}
        </div>
      </div>
      <div className="flex gap-1 opacity-0 group-hover:opacity-100 transition-all">
        {canEdit && <button onClick={startEdit}
          className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400 hover:text-teal-400' : 'hover:bg-gray-100 text-gray-400 hover:text-teal-600'}`}
          title="Edit IPAM entry">
          <FiEdit2 size={14} />
        </button>}
        {canEdit && <button onClick={() => unlinkMutation.mutate()}
          className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}
          title="Remove from scope">
          <FiX size={14} />
        </button>}
      </div>
    </div>
  )
}

// ============================================================================
// Links Tab (Investigations, Rules & IPAM)
// ============================================================================
function LinksTab({ huntId, hunt, investigations, rules, ipamLinks, canEdit }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const [activeSubTab, setActiveSubTab] = useState('investigations') // U1: sub-tabs
  const [showLinkInv, setShowLinkInv] = useState(false)
  const [showLinkRule, setShowLinkRule] = useState(false)
  const [ruleSearch, setRuleSearch] = useState('')
  const [ruleResults, setRuleResults] = useState([])
  const [ruleSearching, setRuleSearching] = useState(false)
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const unlinkInvMutation = useMutation({
    mutationFn: (invId) => unlinkHuntInvestigation(huntId, invId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Investigation unlinked') },
  })

  const unlinkRuleMutation = useMutation({
    mutationFn: (ruleId) => unlinkHuntRule(huntId, ruleId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Rule unlinked') },
  })

  const linkRuleMutation = useMutation({
    mutationFn: (ruleId) => linkHuntRule(huntId, ruleId, 'related'),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Rule linked'); setShowLinkRule(false) },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to link rule'),
  })

  const unlinkIpamMutation = useMutation({
    mutationFn: (linkId) => unlinkHuntIPAM(huntId, linkId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('IPAM device unlinked') },
  })

  const searchRules = async () => {
    if (!ruleSearch.trim()) return
    setRuleSearching(true)
    try {
      const res = await getSecurityRules({ search: ruleSearch })
      setRuleResults(res?.items || res || [])
    } catch { setRuleResults([]); toast.error('Rule search failed') }
    setRuleSearching(false)
  }

  // U1: Extract IOCs from evidence
  const iocEvidence = (hunt?.evidence || []).filter(e => e.ioc_type && e.ioc_value)
  // Group IOCs by type
  const iocsByType = iocEvidence.reduce((acc, ev) => {
    const t = ev.ioc_type || 'unknown'
    if (!acc[t]) acc[t] = []
    acc[t].push(ev)
    return acc
  }, {})

  const subTabs = [
    { key: 'investigations', label: 'Investigations', count: investigations.length, icon: FiFileText },
    { key: 'rules', label: 'Detection Rules', count: rules.length, icon: FiShield },
    { key: 'ipam', label: 'IPAM Assets', count: (ipamLinks || []).length, icon: FiServer },
    { key: 'iocs', label: 'IOCs', count: iocEvidence.length, icon: FiHash },
  ]

  return (
    <div className="space-y-4">
      {/* U1: Sub-tab navigation */}
      <div className={`flex gap-1 p-1 rounded-xl ${isDarkMode ? 'bg-[#111]' : 'bg-gray-100'}`}>
        {subTabs.map(st => {
          const Icon = st.icon
          return (
            <button key={st.key} onClick={() => setActiveSubTab(st.key)}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-all flex-1 justify-center ${
                activeSubTab === st.key
                  ? isDarkMode ? 'bg-[#1a1a1a] text-white shadow' : 'bg-white text-gray-900 shadow'
                  : isDarkMode ? 'text-gray-400 hover:text-gray-200' : 'text-gray-500 hover:text-gray-700'
              }`}>
              <Icon size={14} />
              {st.label}
              <span className={`text-xs px-1.5 py-0.5 rounded-full font-normal ${
                activeSubTab === st.key
                  ? isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-600'
                  : isDarkMode ? 'bg-[#1a1a1a] text-gray-500' : 'bg-gray-200 text-gray-500'
              }`}>{st.count}</span>
            </button>
          )
        })}
      </div>

      {/* Investigations sub-tab */}
      {activeSubTab === 'investigations' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h3 className={`font-semibold ${textPrimary}`}>Linked Investigations ({investigations.length})</h3>
            {canEdit && <button onClick={() => setShowLinkInv(!showLinkInv)} className="btn-secondary flex items-center gap-1 text-sm">
              <FiZap size={14} /> Find &amp; Link
            </button>}
          </div>
          {showLinkInv && <EvidenceInvestigationSuggestions huntId={huntId} />}
          {investigations.length === 0 ? (
            <div className={`text-center py-12 ${textSecondary}`}>
              <FiFileText size={36} className="mx-auto mb-3 opacity-30" />
              <p className="text-sm font-medium">No investigations linked</p>
              <p className="text-xs mt-1 opacity-75">Use &quot;Find &amp; Link&quot; to connect related investigations or create a new one from this hunt</p>
            </div>
          ) : (
            <div className="space-y-2">
              {investigations.map(inv => (
                <div key={inv.id} className={`p-3 rounded-xl border ${cardBg} flex items-center justify-between`}>
                  <div>
                    <div className="flex items-center gap-2 mb-0.5">
                      <Badge colorClass={STATUS_COLORS[inv.status] || 'bg-gray-500/20 text-gray-400'}>{inv.status}</Badge>
                      <Badge colorClass={PRIORITY_COLORS[inv.severity] || 'bg-gray-500/20 text-gray-400'}>{inv.severity}</Badge>
                      <span className={`text-xs ${textSecondary}`}>{inv.link_type?.replace('_', ' ')}</span>
                    </div>
                    <h4 className={`font-medium ${textPrimary}`}>{inv.title}</h4>
                    <span className={`text-xs ${textSecondary}`}>{inv.incident_type}</span>
                  </div>
                  {canEdit && <button onClick={() => unlinkInvMutation.mutate(inv.id)}
                    className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                    <FiX size={16} />
                  </button>}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Detection Rules sub-tab */}
      {activeSubTab === 'rules' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h3 className={`font-semibold ${textPrimary}`}>Linked Detection Rules ({rules.length})</h3>
            {canEdit && <button onClick={() => { setShowLinkRule(!showLinkRule); setRuleResults([]) }} className="btn-secondary flex items-center gap-1 text-sm">
              <FiPlus size={14} /> Link Rule
            </button>}
          </div>
          {showLinkRule && (
            <div className={`p-4 rounded-xl border ${cardBg} space-y-2`}>
              <div className="flex gap-2">
                <input type="text" value={ruleSearch} onChange={e => setRuleSearch(e.target.value)}
                  onKeyDown={e => e.key === 'Enter' && searchRules()}
                  className={`flex-1 px-3 py-2 rounded-lg border ${inputCls}`} placeholder="Search rules by name, type, technique..." />
                <button onClick={searchRules} className="btn-primary text-sm" disabled={ruleSearching}>
                  {ruleSearching ? 'Searching...' : 'Search'}
                </button>
              </div>
              {ruleResults.length > 0 && (
                <div className="max-h-48 overflow-y-auto space-y-1">
                  {ruleResults.filter(r => !rules.some(lr => lr.id === r.id)).map(r => (
                    <div key={r.id} className={`flex items-center justify-between p-2 rounded-lg cursor-pointer ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}
                      onClick={() => linkRuleMutation.mutate(r.id)}>
                      <div>
                        <p className={`text-sm font-medium ${textPrimary}`}>{r.name}</p>
                        <div className="flex items-center gap-2">
                          {r.rule_type && <span className={`text-xs ${textSecondary}`}>{r.rule_type}</span>}
                          {r.severity && <Badge colorClass={PRIORITY_COLORS[r.severity] || 'bg-gray-500/20 text-gray-400'}>{r.severity}</Badge>}
                          {r.mitre_technique && <span className={`text-xs ${textSecondary}`}>{r.mitre_technique}</span>}
                        </div>
                      </div>
                      <FiPlus size={14} className="text-teal-500" />
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
          {rules.length === 0 ? (
            <div className={`text-center py-12 ${textSecondary}`}>
              <FiShield size={36} className="mx-auto mb-3 opacity-30" />
              <p className="text-sm font-medium">No detection rules linked</p>
              <p className="text-xs mt-1 opacity-75">Link rules to close the detection engineering feedback loop</p>
            </div>
          ) : (
            <div className="space-y-2">
              {rules.map(rule => (
                <div key={rule.id} className={`p-3 rounded-xl border ${cardBg} flex items-center justify-between`}>
                  <div>
                    <div className="flex items-center gap-2 mb-0.5">
                      <FiShield size={14} className="text-blue-400" />
                      <span className={`text-xs ${textSecondary}`}>{rule.link_type?.replace('_', ' ')}</span>
                    </div>
                    <h4 className={`font-medium ${textPrimary}`}>{rule.name}</h4>
                    <span className={`text-xs ${textSecondary}`}>{rule.rule_type} • {rule.status}</span>
                  </div>
                  {canEdit && <button onClick={() => unlinkRuleMutation.mutate(rule.id)}
                    className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                    <FiX size={16} />
                  </button>}
                </div>
              ))}
            </div>
          )}
          {/* Detection Engineering Feedback Loop */}
          <div className={`p-4 rounded-xl border ${isDarkMode ? 'border-teal-500/20 bg-teal-500/5' : 'border-teal-200 bg-teal-50'}`}>
            <h4 className={`text-sm font-semibold mb-1 ${isDarkMode ? 'text-teal-400' : 'text-teal-700'}`}><FiShield size={14} className="inline mr-1" />Detection Engineering Feedback</h4>
            <p className={`text-xs mb-3 ${textSecondary}`}>Generate a detection rule stub from this hunt's findings to close the feedback loop.</p>
            <button onClick={() => {
              const confirmedHyps = (hunt?.hypotheses || []).filter(h => h.status === 'confirmed')
              const techniques = hunt?.mitre_techniques || []
              const tactics = hunt?.mitre_tactics || []
              const iocs = (hunt?.evidence || []).filter(e => e.ioc_value).map(e => `${e.ioc_type}: ${e.ioc_value}`)
              const lines = [
                `# Detection Rule Stub from Hunt: ${hunt?.title}`,
                `# Generated: ${new Date().toISOString()}`,
                '',
                `# Hunt ID: ${huntId}`,
                `# Priority: ${hunt?.priority}`,
                techniques.length ? `# MITRE Techniques: ${techniques.join(', ')}` : '',
                tactics.length ? `# MITRE Tactics: ${tactics.join(', ')}` : '',
                '',
                confirmedHyps.length ? '# Confirmed Hypotheses:' : '',
                ...confirmedHyps.map(h => `#   - ${h.title}: ${h.verdict_rationale || h.statement || ''}`),
                '',
                iocs.length ? '# IOCs Found:' : '',
                ...iocs.map(i => `#   - ${i}`),
                '',
                '# Data Sources: ' + (hunt?.data_sources || []).join(', '),
                '',
                `title: "Detection from Hunt - ${hunt?.title}"`,
                `description: "${hunt?.objective || hunt?.hypothesis || ''}"`,
                `severity: "${hunt?.priority || 'medium'}"`,
                `status: "draft"`,
                techniques.length ? `mitre_technique: "${techniques[0]}"` : '',
                `rule_type: "sigma"`,
                '',
                '# TODO: Add detection logic based on hunt findings',
                'detection:',
                '  selection:',
                '    # Add your selection criteria here',
                '  condition: selection',
              ].filter(Boolean)
              const text = lines.join('\n')
              navigator.clipboard.writeText(text).then(() => {
                toast.success('Rule stub copied to clipboard — paste it in the Detection Rules page')
              }).catch(() => {
                const blob = new Blob([text], { type: 'text/yaml' })
                const url = window.URL.createObjectURL(blob)
                const a = document.createElement('a')
                a.href = url; a.download = `hunt-${huntId}-rule-stub.yml`
                document.body.appendChild(a); a.click()
                window.URL.revokeObjectURL(url); a.remove()
                toast.success('Rule stub downloaded')
              })
            }} className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'border-teal-500/30 text-teal-400 hover:bg-teal-500/10' : 'border-teal-500/30 text-teal-600 hover:bg-teal-50'}`}>
              <FiAward size={14} /> Generate Detection Rule Stub
            </button>
          </div>
        </div>
      )}

      {/* IPAM Assets sub-tab */}
      {activeSubTab === 'ipam' && (
        <div className="space-y-3">
          <h3 className={`font-semibold ${textPrimary}`}>Linked IPAM Assets ({(ipamLinks || []).length})</h3>
          {(ipamLinks || []).length === 0 ? (
            <div className={`text-center py-12 ${textSecondary}`}>
              <FiServer size={36} className="mx-auto mb-3 opacity-30" />
              <p className="text-sm font-medium">No IPAM assets linked</p>
              <p className="text-xs mt-1 opacity-75">Link devices from the Evidence Board or Hunt Plan tabs</p>
            </div>
          ) : (
            <div className="space-y-2">
              {(ipamLinks || []).map(link => (
                <div key={link.link_id} className={`p-3 rounded-xl border ${cardBg} flex items-center justify-between`}>
                  <div className="flex items-center gap-3">
                    <FiServer size={16} className="text-blue-400" />
                    <div>
                      <div className="flex items-center gap-2 mb-0.5">
                        <span className={`font-mono text-sm ${textPrimary}`}>{link.network}</span>
                        {link.system_name && <span className={`text-xs ${textSecondary}`}>({link.system_name})</span>}
                      </div>
                      <div className="flex items-center gap-2 flex-wrap">
                        {link.device_type && <Badge colorClass="bg-blue-500/10 text-blue-400">{link.device_type}</Badge>}
                        {link.network_location && <Badge colorClass="bg-purple-500/10 text-purple-400">{link.network_location}</Badge>}
                        {link.phase_name && <Badge colorClass="bg-teal-500/10 text-teal-400">Phase: {link.phase_name}</Badge>}
                        {link.has_elastic && <Badge colorClass="bg-green-500/10 text-green-400">Elastic</Badge>}
                      </div>
                    </div>
                  </div>
                  {canEdit && <button onClick={() => unlinkIpamMutation.mutate(link.link_id)}
                    className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                    <FiX size={16} />
                  </button>}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* IOCs sub-tab (U1) */}
      {activeSubTab === 'iocs' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h3 className={`font-semibold ${textPrimary}`}>IOCs from Evidence ({iocEvidence.length})</h3>
            <span className={`text-xs ${textSecondary}`}>Source: Evidence Board</span>
          </div>
          {iocEvidence.length === 0 ? (
            <div className={`text-center py-12 ${textSecondary}`}>
              <FiHash size={36} className="mx-auto mb-3 opacity-30" />
              <p className="text-sm font-medium">No IOCs collected yet</p>
              <p className="text-xs mt-1 opacity-75">Add evidence items with IOC type and value on the Evidence Board tab</p>
            </div>
          ) : (
            <div className="space-y-4">
              {Object.entries(iocsByType).map(([type, items]) => (
                <div key={type}>
                  <div className="flex items-center gap-2 mb-2">
                    <FiHash size={13} className="text-orange-400" />
                    <span className={`text-sm font-semibold uppercase tracking-wide ${isDarkMode ? 'text-orange-300' : 'text-orange-600'}`}>{type}</span>
                    <span className={`text-xs ${textSecondary}`}>({items.length})</span>
                  </div>
                  <div className="space-y-1">
                    {items.map(ev => (
                      <div key={ev.id} className={`p-2.5 rounded-lg border ${cardBg} flex items-center justify-between gap-3`}>
                        <div className="min-w-0 flex-1">
                          <span className={`font-mono text-sm ${textPrimary} break-all`}>{ev.ioc_value}</span>
                          {ev.source && <span className={`ml-2 text-xs ${textSecondary}`}>via {ev.source}</span>}
                        </div>
                        <div className="flex items-center gap-2 flex-shrink-0">
                          {ev.confidence && <Badge colorClass="bg-blue-500/10 text-blue-400">{ev.confidence}</Badge>}
                          <button onClick={() => navigator.clipboard.writeText(ev.ioc_value).then(() => toast.success('Copied'))}
                            className={`p-1 rounded text-xs ${isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'}`}
                            title="Copy to clipboard">
                            <FiCopy size={12} />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
              {/* Export all IOCs */}
              <button onClick={() => {
                const lines = iocEvidence.map(ev => `${ev.ioc_type},${ev.ioc_value}`)
                const text = 'type,value\n' + lines.join('\n')
                navigator.clipboard.writeText(text).then(() => toast.success(`${iocEvidence.length} IOCs copied as CSV`))
              }} className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border text-sm ${isDarkMode ? 'border-orange-500/30 text-orange-400 hover:bg-orange-500/10' : 'border-orange-200 text-orange-600 hover:bg-orange-50'}`}>
                <FiDownload size={13} /> Export All IOCs as CSV
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

// ============================================================================
// Comments Tab
// ============================================================================
function CommentsTab({ huntId, comments, canEdit }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [content, setContent] = useState('')
  const [editingComment, setEditingComment] = useState(null)
  const [editContent, setEditContent] = useState('')
  const [commentFilter, setCommentFilter] = useState('all') // 'all' | 'analyst' | 'update'
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const addMutation = useMutation({
    mutationFn: (text) => addHuntComment(huntId, text),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Comment added'); setContent('') },
  })

  const updateCommentMutation = useMutation({
    mutationFn: ({ commentId, text }) => updateHuntComment(huntId, commentId, text),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Comment updated'); setEditingComment(null) },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Update failed'),
  })

  const deleteCommentMutation = useMutation({
    mutationFn: (commentId) => deleteHuntComment(huntId, commentId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Comment deleted') },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Delete failed'),
  })

  const canModify = (comment) => {
    return user?.analyst_id === comment.analyst_id || user?.is_admin
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className={`font-semibold ${textPrimary}`}>Comments ({comments.length})</h3>
        {/* U7: Comment Type Filter */}
        <div className="flex gap-1">
          {[
            { key: 'all', label: 'All' },
            { key: 'analyst', label: 'Analyst' },
            { key: 'update', label: 'System' },
          ].map(f => (
            <button key={f.key} onClick={() => setCommentFilter(f.key)}
              className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-all ${
                commentFilter === f.key
                  ? 'bg-teal-500/15 text-teal-500 ring-1 ring-teal-500/30'
                  : isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'
              }`}>
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* Add comment */}
      {canEdit && <div className={`p-4 rounded-xl border ${cardBg}`}>
        <textarea
          value={content}
          onChange={e => setContent(e.target.value)}
          placeholder="Add a comment..."
          className={`w-full px-4 py-2.5 rounded-lg border ${inputCls} resize-none`}
          rows={3}
        />
        <div className="flex justify-end mt-2">
          <button
            onClick={() => content.trim() && addMutation.mutate(content)}
            disabled={!content.trim() || addMutation.isPending}
            className="btn-primary text-sm disabled:opacity-50"
          >
            {addMutation.isPending ? 'Posting...' : 'Post Comment'}
          </button>
        </div>
      </div>}

      {/* Comments list */}
      {comments.length === 0 ? (
        <div className={`text-center py-8 ${textSecondary}`}>
          <FiMessageSquare size={32} className="mx-auto mb-2 opacity-30" />
          <p>No comments yet</p>
        </div>
      ) : (
        <div className="space-y-3">
          {comments.filter(c => commentFilter === 'all' ? true : commentFilter === 'analyst' ? c.comment_type !== 'update' : c.comment_type === 'update').map(c => (
            <div key={c.id} className={`p-4 rounded-xl border ${cardBg} ${c.comment_type === 'update' ? (isDarkMode ? 'border-l-4 border-l-blue-500/50' : 'border-l-4 border-l-blue-300') : ''}`}>
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  <div className={`w-7 h-7 rounded-full flex items-center justify-center ${c.comment_type === 'update' ? 'bg-blue-500/20' : 'bg-blue-500'}`}>
                    {c.comment_type === 'update'
                      ? <FiRefreshCw size={13} className="text-blue-400" />
                      : <FiUser size={13} className="text-white" />}
                  </div>
                  <span className={`text-sm font-medium ${textPrimary}`}>{c.analyst_name || 'System'}</span>
                  {c.comment_type === 'update' && (
                    <Badge colorClass="bg-blue-500/15 text-blue-500">auto-update</Badge>
                  )}
                  <span className={`text-xs ${textSecondary}`}>
                    {c.created_at ? new Date(c.created_at).toLocaleString() : ''}
                  </span>
                </div>
                {canModify(c) && c.comment_type !== 'update' && editingComment !== c.id && (
                  <div className="flex items-center gap-1">
                    <button onClick={() => { setEditingComment(c.id); setEditContent(c.content) }}
                      className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a] text-teal-400' : 'hover:bg-gray-100 text-teal-600'}`}>
                      <FiEdit2 size={13} />
                    </button>
                    <button onClick={async () => { if (await confirm({ title: 'Delete Comment', message: 'Delete this comment?', severity: 'warning', confirmLabel: 'Delete' })) deleteCommentMutation.mutate(c.id) }}
                      className={`p-1 rounded ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                      <FiTrash2 size={13} />
                    </button>
                  </div>
                )}
              </div>
              {editingComment === c.id ? (
                <div className="space-y-2">
                  <textarea value={editContent} onChange={e => setEditContent(e.target.value)}
                    className={`w-full px-3 py-2 rounded-lg border ${inputCls} resize-none`} rows={3} />
                  <div className="flex gap-2">
                    <button onClick={() => updateCommentMutation.mutate({ commentId: c.id, text: editContent })}
                      className="btn-primary text-sm" disabled={updateCommentMutation.isPending}>
                      {updateCommentMutation.isPending ? 'Saving...' : 'Save'}
                    </button>
                    <button onClick={() => setEditingComment(null)} className="btn-secondary text-sm">Cancel</button>
                  </div>
                </div>
              ) : (
                <p className={`text-sm ${textPrimary} whitespace-pre-wrap`}>{c.content}</p>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

// ============================================================================
// Attachments Tab
// ============================================================================
function AttachmentsTab({ huntId, attachments, canEdit }) {
  const { isDarkMode } = useTheme()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const fileInputRef = useRef(null)
  const [uploading, setUploading] = useState(false)
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const deleteMutation = useMutation({
    mutationFn: (attId) => deleteHuntAttachment(huntId, attId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] }); toast.success('Attachment deleted') },
    onError: () => toast.error('Delete failed'),
  })

  const handleUpload = async (e) => {
    const files = e.target.files
    if (!files?.length) return
    setUploading(true)
    try {
      for (const file of files) {
        if (file.size > 25 * 1024 * 1024) {
          toast.error(`${file.name} exceeds 25MB limit`)
          continue
        }
        const formData = new FormData()
        formData.append('file', file)
        await uploadHuntAttachment(huntId, formData)
      }
      queryClient.invalidateQueries({ queryKey: ['huntFull', huntId] })
      toast.success('Upload complete')
    } catch (err) {
      toast.error(err?.response?.data?.detail || 'Upload failed')
    }
    setUploading(false)
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  const handleDownload = async (att) => {
    try {
      const blob = await downloadHuntAttachment(huntId, att.id)
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = att.filename
      document.body.appendChild(a)
      a.click()
      window.URL.revokeObjectURL(url)
      a.remove()
    } catch {
      toast.error('Download failed')
    }
  }

  const formatSize = (bytes) => {
    if (!bytes) return '—'
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  }

  const getIcon = (contentType) => {
    if (contentType?.startsWith('image/')) return FiEye
    if (contentType?.includes('pdf') || contentType?.startsWith('text/')) return FiFileText
    return FiPaperclip
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className={`font-semibold ${textPrimary}`}>Attachments ({attachments.length})</h3>
        {canEdit && <div>
          <input type="file" ref={fileInputRef} onChange={handleUpload} multiple className="hidden" />
          <button onClick={() => fileInputRef.current?.click()} className="btn-primary flex items-center gap-1 text-sm" disabled={uploading}>
            <FiUpload size={14} /> {uploading ? 'Uploading...' : 'Upload File'}
          </button>
        </div>}
      </div>

      {attachments.length === 0 ? (
        <div className={`text-center py-12 ${textSecondary}`}>
          <FiPaperclip size={36} className="mx-auto mb-3 opacity-30" />
          <p>No attachments yet</p>
          <p className="text-xs mt-1">Upload files up to 25MB</p>
        </div>
      ) : (
        <div className="space-y-2">
          {attachments.map(att => {
            const Icon = getIcon(att.content_type)
            return (
              <div key={att.id} className={`p-4 rounded-xl border ${cardBg} flex items-center justify-between`}>
                <div className="flex items-center gap-3 min-w-0">
                  <div className={`w-10 h-10 rounded-lg flex items-center justify-center flex-shrink-0 ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-100'}`}>
                    <Icon size={18} className="text-teal-500" />
                  </div>
                  <div className="min-w-0">
                    <p className={`text-sm font-medium truncate ${textPrimary}`}>{att.filename}</p>
                    <div className={`flex items-center gap-2 text-xs ${textSecondary}`}>
                      <span>{formatSize(att.file_size)}</span>
                      {att.uploaded_by_name && <span>by {att.uploaded_by_name}</span>}
                      {att.uploaded_at && <span>{new Date(att.uploaded_at).toLocaleDateString()}</span>}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-1 flex-shrink-0">
                  <button onClick={() => handleDownload(att)}
                    className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-teal-400' : 'hover:bg-gray-100 text-teal-600'}`}>
                    <FiDownload size={16} />
                  </button>
                  {canEdit && <button onClick={async () => { if (await confirm({ title: 'Delete Attachment', message: 'Delete this attachment?', severity: 'warning', confirmLabel: 'Delete' })) deleteMutation.mutate(att.id) }}
                    className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`}>
                    <FiTrash2 size={16} />
                  </button>}
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

// ============================================================================
// Intel Attachments Panel (expandable under each intel report)
// ============================================================================
function IntelAttachmentsPanel({ reportId, huntId, isDarkMode }) {
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const { user } = useAuth()
  const fileInputRef = useRef(null)
  const bulkInputRef = useRef(null)
  const [uploading, setUploading] = useState(false)
  const [previewAtt, setPreviewAtt] = useState(null)
  const [previewUrl, setPreviewUrl] = useState(null)
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const { data: attachments = [] } = useQuery({
    queryKey: ['intelAttachments', reportId],
    queryFn: () => getIntelAttachments(reportId),
  })

  const deleteMut = useMutation({
    mutationFn: deleteIntelAttachment,
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['intelAttachments', reportId] }); toast.success('Attachment deleted') },
  })

  const handleUpload = async (e) => {
    const files = e.target.files
    if (!files?.length) return
    setUploading(true)
    try {
      for (const file of files) {
        if (file.size > 50 * 1024 * 1024) { toast.error(`${file.name} exceeds 50MB limit`); continue }
        const formData = new FormData()
        formData.append('file', file)
        await uploadIntelAttachment(reportId, formData)
      }
      queryClient.invalidateQueries({ queryKey: ['intelAttachments', reportId] })
      toast.success('Upload complete')
    } catch (err) {
      toast.error(err?.response?.data?.detail || 'Upload failed')
    }
    setUploading(false)
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  const handleBulkImport = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    const ext = file.name.split('.').pop().toLowerCase()
    if (!['csv', 'json'].includes(ext)) { toast.error('Only CSV or JSON files supported'); return }
    try {
      const formData = new FormData()
      formData.append('file', file)
      const result = await bulkImportIOCs(huntId, reportId, formData)
      toast.success(`Imported ${result.count} IOCs`)
      queryClient.invalidateQueries({ queryKey: ['intelAttachments', reportId] })
    } catch (err) {
      toast.error(err?.response?.data?.detail || 'IOC import failed')
    }
    if (bulkInputRef.current) bulkInputRef.current.value = ''
  }

  const handleDownload = async (att) => {
    try {
      const response = await downloadIntelAttachment(att.id)
      const blob = response.data || response
      const url = window.URL.createObjectURL(blob instanceof Blob ? blob : new Blob([blob]))
      const a = document.createElement('a')
      a.href = url; a.download = att.filename
      document.body.appendChild(a); a.click()
      window.URL.revokeObjectURL(url); a.remove()
    } catch { toast.error('Download failed') }
  }

  const handlePreview = async (att) => {
    try {
      const response = await previewIntelAttachment(att.id)
      const blob = response.data || response
      const url = window.URL.createObjectURL(blob instanceof Blob ? blob : new Blob([blob], { type: att.content_type }))
      setPreviewAtt(att)
      setPreviewUrl(url)
    } catch { toast.error('Preview not available for this file type') }
  }

  const closePreview = () => {
    if (previewUrl) window.URL.revokeObjectURL(previewUrl)
    setPreviewAtt(null)
    setPreviewUrl(null)
  }

  const formatSize = (bytes) => {
    if (!bytes) return '—'
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  }

  const getFileIcon = (filename, contentType) => {
    const ext = filename?.split('.').pop()?.toLowerCase() || ''
    if (['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg'].includes(ext) || contentType?.startsWith('image/')) return { icon: FiImage, color: 'text-purple-400' }
    if (ext === 'pdf' || contentType === 'application/pdf') return { icon: FiFileText, color: 'text-red-400' }
    if (['csv', 'json', 'xml', 'yaml', 'yml'].includes(ext)) return { icon: FiDatabase, color: 'text-blue-400' }
    if (['txt', 'md', 'log'].includes(ext) || contentType?.startsWith('text/')) return { icon: FiFileText, color: 'text-gray-400' }
    if (['yar', 'yara', 'sigma', 'rule', 'snort'].includes(ext)) return { icon: FiShield, color: 'text-orange-400' }
    if (['pcap', 'pcapng', 'evtx'].includes(ext)) return { icon: FiActivity, color: 'text-green-400' }
    if (['zip', 'gz', 'tar'].includes(ext)) return { icon: FiLayers, color: 'text-yellow-400' }
    if (['doc', 'docx', 'xls', 'xlsx'].includes(ext)) return { icon: FiFile, color: 'text-blue-500' }
    return { icon: FiPaperclip, color: 'text-teal-500' }
  }

  const isPreviewable = (att) => {
    const ext = att.filename?.split('.').pop()?.toLowerCase() || ''
    const ct = att.content_type || ''
    return ct.startsWith('image/') || ct === 'application/pdf' || ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg', 'pdf'].includes(ext)
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <span className={`text-xs font-medium ${textSecondary}`}>Attachments ({attachments.length})</span>
        <div className="flex gap-1">
          <input type="file" ref={bulkInputRef} onChange={handleBulkImport} accept=".csv,.json" className="hidden" />
          <button onClick={() => bulkInputRef.current?.click()}
            className={`px-2 py-1 text-xs rounded flex items-center gap-1 ${isDarkMode ? 'bg-[#2a2a2a] text-teal-400 hover:bg-[#333]' : 'bg-gray-100 text-teal-600 hover:bg-gray-200'}`}>
            <FiUpload size={11} /> Bulk IOC
          </button>
          <input type="file" ref={fileInputRef} onChange={handleUpload} multiple className="hidden" />
          <button onClick={() => fileInputRef.current?.click()} disabled={uploading}
            className={`px-2 py-1 text-xs rounded flex items-center gap-1 ${isDarkMode ? 'bg-[#2a2a2a] text-teal-400 hover:bg-[#333]' : 'bg-gray-100 text-teal-600 hover:bg-gray-200'}`}>
            <FiUpload size={11} /> {uploading ? 'Uploading...' : 'Upload'}
          </button>
        </div>
      </div>

      {attachments.length === 0 ? (
        <div className={`text-center py-6 ${textSecondary}`}>
          <FiPaperclip size={24} className="mx-auto mb-2 opacity-30" />
          <p className="text-sm">No attachments yet</p>
          <p className="text-xs mt-1">Upload PDFs, images, PCAP files, YARA rules, and more</p>
        </div>
      ) : (
        <div className="space-y-1">
          {attachments.map(att => {
            const { icon: FileIcon, color: iconColor } = getFileIcon(att.filename, att.content_type)
            const canPreview = isPreviewable(att)
            return (
              <div key={att.id} className={`flex items-center justify-between py-1.5 px-2 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'}`}>
                <div className="flex items-center gap-2 min-w-0">
                  <FileIcon size={14} className={`${iconColor} flex-shrink-0`} />
                  <span className={`text-xs truncate ${textPrimary}`}>{att.filename}</span>
                  <span className={`text-xs ${textSecondary}`}>{formatSize(att.file_size)}</span>
                </div>
                <div className="flex gap-1 flex-shrink-0">
                  {canPreview && (
                    <button onClick={() => handlePreview(att)} className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#333] text-blue-400' : 'hover:bg-gray-200 text-blue-600'}`} title="Preview">
                      <FiEye size={12} />
                    </button>
                  )}
                  <button onClick={() => handleDownload(att)} className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#333] text-teal-400' : 'hover:bg-gray-200 text-teal-600'}`} title="Download">
                    <FiDownload size={12} />
                  </button>
                  <button onClick={async () => { if (await confirm({ title: 'Delete Attachment', message: 'Delete this attachment?', severity: 'warning', confirmLabel: 'Delete' })) deleteMut.mutate(att.id) }}
                    className={`p-1 rounded ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'}`} title="Delete">
                    <FiTrash2 size={12} />
                  </button>
                </div>
              </div>
            )
          })}
        </div>
      )}

      {/* Preview Modal */}
      {previewAtt && previewUrl && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-[60] p-6" onClick={closePreview}>
          <div className={`w-full max-w-5xl max-h-[90vh] rounded-xl border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'} shadow-2xl flex flex-col`} onClick={e => e.stopPropagation()}>
            <div className={`px-4 py-3 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'} flex items-center justify-between flex-shrink-0`}>
              <div className="flex items-center gap-2 min-w-0">
                <FiEye size={16} className="text-teal-500" />
                <span className={`text-sm font-medium truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{previewAtt.filename}</span>
                <span className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{formatSize(previewAtt.file_size)}</span>
              </div>
              <div className="flex items-center gap-2 flex-shrink-0">
                <button onClick={() => handleDownload(previewAtt)} className="btn-secondary text-xs px-2 py-1 flex items-center gap-1">
                  <FiDownload size={11} /> Download
                </button>
                <button onClick={closePreview} className={`p-1.5 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}>
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="flex-1 overflow-auto p-4 flex items-center justify-center min-h-[400px]">
              {previewAtt.content_type?.startsWith('image/') || ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg'].includes(previewAtt.filename?.split('.').pop()?.toLowerCase()) ? (
                <img src={previewUrl} alt={previewAtt.filename} className="max-w-full max-h-[70vh] object-contain rounded" />
              ) : (
                <iframe src={previewUrl} title={previewAtt.filename} className="w-full h-full min-h-[70vh] rounded border-0" />
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

// ============================================================================
// History Tab (Status + Change Timeline)
// ============================================================================
function HistoryTab({ huntId, hunt, statusHistory, comments, onNavigateTab }) {
  const { isDarkMode } = useTheme()
  const [historyFilter, setHistoryFilter] = useState('all')
  const [histPage, setHistPage] = useState(0)
  const HIST_PAGE_SIZE = 25
  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  // W3: Build unified timeline from all hunt activity
  const timeline = [
    ...statusHistory.map(h => ({
      type: 'status',
      date: h.changed_at,
      user: h.changed_by || 'System',
      content: `Status changed from **${h.old_status}** to **${h.new_status}**`,
      old: h.old_status,
      new: h.new_status,
      icon: FiRefreshCw, iconColor: 'text-purple-400', iconBg: 'bg-purple-500/20',
    })),
    ...comments.map(c => ({
      type: 'change',
      date: c.created_at,
      user: c.analyst_name || 'System',
      content: c.content,
      icon: FiEdit2, iconColor: 'text-blue-400', iconBg: 'bg-blue-500/20',
    })),
    ...(hunt?.hypotheses || []).map(h => ({
      type: 'activity',
      date: h.created_at,
      user: h.created_by_name || 'Analyst',
      content: `Hypothesis created: "${h.title}" [${h.status}]`,
      icon: FiActivity, iconColor: 'text-orange-400', iconBg: 'bg-orange-500/20',
    })),
    ...(hunt?.evidence || []).map(e => ({
      type: 'activity',
      date: e.created_at,
      user: e.submitted_by_name || 'Analyst',
      content: `Evidence added: [${e.evidence_type}] ${e.title || (e.content ? e.content.slice(0, 60) : 'Untitled')}`,
      icon: FiDatabase, iconColor: 'text-teal-400', iconBg: 'bg-teal-500/20',
    })),
    ...(hunt?.phases || []).filter(p => p.status === 'completed').map(p => ({
      type: 'activity',
      date: p.updated_at || p.created_at,
      user: 'System',
      content: `Phase completed: "${p.name}"`,
      icon: FiCheckCircle, iconColor: 'text-green-400', iconBg: 'bg-green-500/20',
    })),
  ].sort((a, b) => new Date(b.date) - new Date(a.date))

  const filteredTimeline = historyFilter === 'all' ? timeline
    : historyFilter === 'status' ? timeline.filter(t => t.type === 'status')
    : historyFilter === 'changes' ? timeline.filter(t => t.type === 'change')
    : timeline.filter(t => t.type === 'activity')

  const totalHistPages = Math.ceil(filteredTimeline.length / HIST_PAGE_SIZE)
  const pagedTimeline = filteredTimeline.slice(histPage * HIST_PAGE_SIZE, (histPage + 1) * HIST_PAGE_SIZE)

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className={`font-semibold ${textPrimary}`}>Activity Timeline ({timeline.length})</h3>
        <div className="flex gap-1">
          {[
            { key: 'all', label: 'All' },
            { key: 'status', label: 'Status' },
            { key: 'changes', label: 'Edits' },
            { key: 'activity', label: 'Activity' },
          ].map(f => (
            <button key={f.key} onClick={() => { setHistoryFilter(f.key); setHistPage(0) }}
              className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-all ${
                historyFilter === f.key
                  ? 'bg-teal-500/15 text-teal-500 ring-1 ring-teal-500/30'
                  : isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'
              }`}>
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {filteredTimeline.length === 0 ? (
        <div className={`text-center py-12 ${textSecondary}`}>
          <FiClock size={36} className="mx-auto mb-3 opacity-30" />
          <p>No changes recorded yet</p>
        </div>
      ) : (
        <>
        <div className="relative">
          <div className={`absolute left-5 top-0 bottom-0 w-0.5 ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} />
          <div className="space-y-4">
            {pagedTimeline.map((entry, idx) => {
              const EntryIcon = entry.icon || FiEdit2
              return (
              <div key={idx} className="flex gap-4 relative">
                <div className={`w-10 h-10 rounded-full flex items-center justify-center flex-shrink-0 z-10 ${entry.iconBg || 'bg-blue-500/20'}`}>
                  <EntryIcon size={16} className={entry.iconColor || 'text-blue-400'} />
                </div>
                <div className={`flex-1 p-4 rounded-xl border ${cardBg}`}>
                  <div className="flex items-center justify-between mb-1">
                    <span className={`text-sm font-medium ${textPrimary}`}>{entry.user}</span>
                    <span className={`text-xs ${textSecondary}`}>
                      {entry.date ? new Date(entry.date).toLocaleString() : ''}
                    </span>
                  </div>
                  {entry.type === 'status' ? (
                    <div className="flex items-center gap-2">
                      <Badge colorClass={STATUS_COLORS[entry.old] || 'bg-gray-500/20 text-gray-500'}>{entry.old?.replace('_', ' ')}</Badge>
                      <span className={textSecondary}>→</span>
                      <Badge colorClass={STATUS_COLORS[entry.new] || 'bg-gray-500/20 text-gray-500'}>{entry.new?.replace('_', ' ')}</Badge>
                    </div>
                  ) : (
                    <div className={`text-sm ${textSecondary} whitespace-pre-wrap`}>
                      {entry.content?.split('\n').map((line, i) => {
                        const boldMatch = line.match(/\*\*(.+?)\*\*/)
                        if (boldMatch) {
                          return <p key={i}>{line.replace(/\*\*(.+?)\*\*/g, '$1')}</p>
                        }
                        return <p key={i}>{line}</p>
                      })}
                    </div>
                  )}
                </div>
              </div>
              )
            })}
          </div>
        </div>
        {totalHistPages > 1 && (
          <div className="flex items-center justify-between pt-2">
            <span className={`text-xs ${textSecondary}`}>{histPage * HIST_PAGE_SIZE + 1}–{Math.min((histPage + 1) * HIST_PAGE_SIZE, filteredTimeline.length)} of {filteredTimeline.length}</span>
            <div className="flex gap-1">
              <button onClick={() => setHistPage(p => Math.max(0, p - 1))} disabled={histPage === 0}
                className={`px-2.5 py-1 rounded text-xs border transition-all ${histPage === 0 ? 'opacity-40 cursor-not-allowed' : ''} ${isDarkMode ? 'border-[#2a2a2a] text-gray-400 hover:text-white' : 'border-gray-200 text-gray-500 hover:text-gray-900'}`}>
                ← Prev
              </button>
              <button onClick={() => setHistPage(p => Math.min(totalHistPages - 1, p + 1))} disabled={histPage >= totalHistPages - 1}
                className={`px-2.5 py-1 rounded text-xs border transition-all ${histPage >= totalHistPages - 1 ? 'opacity-40 cursor-not-allowed' : ''} ${isDarkMode ? 'border-[#2a2a2a] text-gray-400 hover:text-white' : 'border-gray-200 text-gray-500 hover:text-gray-900'}`}>
                Next →
              </button>
            </div>
          </div>
        )}
        </>
      )}
    </div>
  )
}

// ============================================================================
// Hunt Analytics Tab
// ============================================================================
function HuntAnalyticsTab({ huntId, hunt }) {
  const { isDarkMode } = useTheme()
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const cardBg = isDarkMode ? 'bg-[#1e1e1e] border-[#2a2a2a]' : 'bg-white border-gray-200'

  const { data: analytics, isLoading } = useQuery({
    queryKey: ['huntAnalytics', huntId],
    queryFn: () => getHuntAnalytics(huntId),
    staleTime: 30 * 1000,
  })

  const { data: gaps } = useQuery({
    queryKey: ['huntCoverageGaps', huntId],
    queryFn: () => getHuntCoverageGaps(huntId),
    staleTime: 60 * 1000,
    enabled: (hunt?.mitre_techniques?.length || 0) > 0,
  })

  if (isLoading) return <div className={`p-8 text-center ${textSecondary}`}>Loading analytics...</div>
  if (!analytics) return <div className={`p-8 text-center ${textSecondary}`}>No analytics available</div>

  const progressColor = analytics.phase_progress >= 75 ? 'bg-green-500' : analytics.phase_progress >= 40 ? 'bg-yellow-500' : 'bg-red-500'
  const coveragePercent = gaps?.coverage_percent || 0
  const coverageColor = coveragePercent >= 75 ? 'text-green-500' : coveragePercent >= 40 ? 'text-yellow-500' : 'text-red-500'

  // Hypothesis visual breakdown
  const hypTotal = analytics.total_hypotheses || 0
  const hypStatuses = Object.entries(analytics.hypothesis_breakdown || {})
  const HYP_COLORS = { confirmed: 'bg-green-500', denied: 'bg-red-500', pending: 'bg-gray-400', under_test: 'bg-blue-500', inconclusive: 'bg-yellow-500' }

  // Evidence visual breakdown
  const evTotal = analytics.total_evidence || 0
  const evStatuses = Object.entries(analytics.evidence_by_type || {})
  const EV_COLORS = { artifact: 'bg-blue-500', log: 'bg-teal-500', screenshot: 'bg-purple-500', ioc: 'bg-red-500', network: 'bg-orange-500', other: 'bg-gray-500' }

  // MITRE tactic coverage
  const huntTactics = hunt?.mitre_tactics || []
  const huntTechniques = hunt?.mitre_techniques || []

  // Custom metrics
  const customMetrics = hunt?.metrics && typeof hunt.metrics === 'object' ? Object.entries(hunt.metrics) : []

  // Team members
  const teamMembers = hunt?.team_members || []

  // F7: Confirm rate and time to complete
  const confirmedCount = (analytics.hypothesis_breakdown || {})['confirmed'] || 0
  const confirmRate = hypTotal > 0 ? Math.round((confirmedCount / hypTotal) * 100) : null
  const timeToComplete = hunt?.start_date && hunt?.end_date
    ? Math.ceil((new Date(hunt.end_date) - new Date(hunt.start_date)) / 86400000)
    : null

  return (
    <div className="p-6 space-y-6">
      {/* Top metrics */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        {[
          { label: 'Days Active', value: analytics.days_active, icon: FiCalendar, color: 'text-blue-500' },
          { label: 'Phase Progress', value: `${analytics.phase_progress}%`, icon: FiLayers, color: progressColor.replace('bg-', 'text-') },
          { label: 'Hypotheses', value: analytics.total_hypotheses, icon: FiActivity, color: 'text-purple-500' },
          { label: 'Evidence Items', value: analytics.total_evidence, icon: FiDatabase, color: 'text-teal-500' },
          { label: 'MITRE Coverage', value: `${coveragePercent}%`, icon: FiShield, color: coverageColor },
        ].map(m => {
          const Icon = m.icon
          return (
            <div key={m.label} className={`p-4 rounded-xl border ${cardBg}`}>
              <div className="flex items-center gap-2 mb-1">
                <Icon size={14} className={m.color} />
                <span className={`text-xs ${textSecondary}`}>{m.label}</span>
              </div>
              <p className={`text-2xl font-bold ${textPrimary}`}>{m.value}</p>
            </div>
          )
        })}
      </div>

      {/* F7: Additional KPIs — Confirm Rate + Time to Complete */}
      {(confirmRate !== null || timeToComplete !== null) && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {confirmRate !== null && (
            <div className={`p-4 rounded-xl border ${cardBg}`}>
              <div className="flex items-center gap-2 mb-1">
                <FiCheckCircle size={14} className={confirmRate >= 50 ? 'text-green-500' : confirmRate >= 25 ? 'text-yellow-500' : 'text-red-400'} />
                <span className={`text-xs font-medium ${textSecondary}`}>Hypothesis Confirm Rate</span>
              </div>
              <p className={`text-2xl font-bold ${textPrimary}`}>{confirmRate}%</p>
              <div className={`mt-2 h-1.5 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-100'}`}>
                <div className={`h-full rounded-full ${confirmRate >= 50 ? 'bg-green-500' : confirmRate >= 25 ? 'bg-yellow-500' : 'bg-red-400'}`}
                  style={{ width: `${confirmRate}%` }} />
              </div>
              <p className={`text-xs mt-1 ${textSecondary}`}>{confirmedCount} of {hypTotal} hypotheses confirmed</p>
            </div>
          )}
          <div className={`p-4 rounded-xl border ${cardBg}`}>
            <div className="flex items-center gap-2 mb-1">
              <FiClock size={14} className="text-orange-400" />
              <span className={`text-xs font-medium ${textSecondary}`}>Time to Complete</span>
            </div>
            {timeToComplete !== null ? (
              <>
                <p className={`text-2xl font-bold ${textPrimary}`}>{timeToComplete} days</p>
                <p className={`text-xs mt-1 ${textSecondary}`}>{hunt.start_date} → {hunt.end_date}</p>
              </>
            ) : (
              <>
                <p className={`text-2xl font-bold ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>In Progress</p>
                <p className={`text-xs mt-1 ${textSecondary}`}>{analytics.days_active} days elapsed so far</p>
              </>
            )}
          </div>
        </div>
      )}

      {/* Phase progress + Hypothesis breakdown side by side */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Phase progress */}
        <div className={`p-5 rounded-xl border ${cardBg}`}>
          <h3 className={`font-semibold mb-3 ${textPrimary}`}>Phase Progress</h3>
          <div className={`w-full h-3 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}>
            <div className={`h-3 rounded-full ${progressColor} transition-all`} style={{ width: `${analytics.phase_progress}%` }} />
          </div>
          <p className={`text-sm mt-2 ${textSecondary}`}>{analytics.completed_phases} of {analytics.total_phases} phases completed</p>
          {Object.keys(analytics.phase_breakdown || {}).length > 0 && (
            <div className="flex flex-wrap gap-2 mt-3">
              {Object.entries(analytics.phase_breakdown).map(([status, count]) => (
                <span key={status} className={`text-xs px-2 py-1 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-100'} ${textSecondary}`}>
                  {status.replace('_', ' ')}: {count}
                </span>
              ))}
            </div>
          )}
        </div>

        {/* Hypothesis visual breakdown */}
        <div className={`p-5 rounded-xl border ${cardBg}`}>
          <h3 className={`font-semibold mb-3 ${textPrimary}`}>Hypothesis Breakdown</h3>
          {hypTotal > 0 ? (
            <>
              {/* Stacked bar */}
              <div className="flex h-4 rounded-full overflow-hidden mb-3">
                {hypStatuses.map(([status, count]) => (
                  <div key={status} className={`${HYP_COLORS[status] || 'bg-gray-400'} transition-all`}
                    style={{ width: `${(count / hypTotal) * 100}%` }}
                    title={`${status}: ${count}`} />
                ))}
              </div>
              <div className="space-y-1.5">
                {hypStatuses.map(([status, count]) => (
                  <div key={status} className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <div className={`w-2.5 h-2.5 rounded-full ${HYP_COLORS[status] || 'bg-gray-400'}`} />
                      <span className={`text-sm capitalize ${textSecondary}`}>{status.replace('_', ' ')}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className={`text-sm font-medium ${textPrimary}`}>{count}</span>
                      <span className={`text-xs ${textSecondary}`}>({Math.round((count / hypTotal) * 100)}%)</span>
                    </div>
                  </div>
                ))}
              </div>
            </>
          ) : <p className={`text-sm ${textSecondary}`}>No hypotheses yet</p>}
        </div>
      </div>

      {/* Evidence breakdown + MITRE Tactic Heatmap */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Evidence breakdown */}
        <div className={`p-5 rounded-xl border ${cardBg}`}>
          <h3 className={`font-semibold mb-3 ${textPrimary}`}>Evidence by Type</h3>
          {evTotal > 0 ? (
            <>
              <div className="flex h-4 rounded-full overflow-hidden mb-3">
                {evStatuses.map(([type, count]) => (
                  <div key={type} className={`${EV_COLORS[type] || 'bg-gray-400'} transition-all`}
                    style={{ width: `${(count / evTotal) * 100}%` }}
                    title={`${type}: ${count}`} />
                ))}
              </div>
              <div className="space-y-1.5">
                {evStatuses.map(([type, count]) => (
                  <div key={type} className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <div className={`w-2.5 h-2.5 rounded-full ${EV_COLORS[type] || 'bg-gray-400'}`} />
                      <span className={`text-sm capitalize ${textSecondary}`}>{type.replace('_', ' ')}</span>
                    </div>
                    <span className={`text-sm font-medium ${textPrimary}`}>{count}</span>
                  </div>
                ))}
              </div>
            </>
          ) : <p className={`text-sm ${textSecondary}`}>No evidence yet</p>}
        </div>

        {/* MITRE Tactic Heatmap */}
        <div className={`p-5 rounded-xl border ${cardBg}`}>
          <h3 className={`font-semibold mb-3 ${textPrimary}`}>MITRE Tactic Coverage</h3>
          {MITRE_TACTICS.length > 0 ? (
            <div className="grid grid-cols-3 md:grid-cols-4 gap-1.5">
              {MITRE_TACTICS.map(tactic => {
                const active = huntTactics.includes(tactic)
                return (
                  <div key={tactic} className={`px-2 py-2.5 rounded text-center text-xs leading-tight transition-all ${
                    active
                      ? 'bg-purple-500/25 text-purple-400 ring-1 ring-purple-500/40 font-medium'
                      : isDarkMode ? 'bg-[#1a1a1a] text-gray-600' : 'bg-gray-50 text-gray-300'
                  }`} title={tactic}>
                    {tactic}
                  </div>
                )
              })}
            </div>
          ) : null}
          <div className={`flex items-center gap-3 mt-3 text-xs ${textSecondary}`}>
            <span>{huntTactics.length}/{MITRE_TACTICS.length} tactics</span>
            <span>{huntTechniques.length} techniques</span>
            {gaps && <span className={coverageColor}>{gaps.covered} covered / {gaps.gaps} gaps</span>}
          </div>
        </div>
      </div>

      {/* Team Activity + Custom Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Activity */}
        <div className={`p-5 rounded-xl border ${cardBg}`}>
          <h3 className={`font-semibold mb-3 ${textPrimary}`}>Activity Summary</h3>
          <div className="grid grid-cols-3 gap-4">
            <div>
              <p className={`text-xl font-bold ${textPrimary}`}>{analytics.analyst_comments}</p>
              <p className={`text-xs ${textSecondary}`}>Analyst Comments</p>
            </div>
            <div>
              <p className={`text-xl font-bold ${textPrimary}`}>{analytics.update_comments}</p>
              <p className={`text-xs ${textSecondary}`}>System Updates</p>
            </div>
            <div>
              <p className={`text-xl font-bold ${textPrimary}`}>{analytics.total_comments}</p>
              <p className={`text-xs ${textSecondary}`}>Total</p>
            </div>
          </div>
          {/* Team breakdown */}
          {teamMembers.length > 0 && (
            <div className="mt-4 pt-4 border-t" style={{ borderColor: isDarkMode ? '#2a2a2a' : '#e5e7eb' }}>
              <p className={`text-xs font-medium uppercase mb-2 ${textSecondary}`}>Team ({teamMembers.length})</p>
              <div className="space-y-1.5">
                {teamMembers.map(m => (
                  <div key={m.id} className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <FiUser size={12} className="text-teal-500" />
                      <span className={`text-sm ${textPrimary}`}>{m.analyst_name}</span>
                    </div>
                    <span className={`text-xs px-2 py-0.5 rounded-full capitalize ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-100'} ${textSecondary}`}>{m.role}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Custom Metrics */}
        <div className={`p-5 rounded-xl border ${cardBg}`}>
          <h3 className={`font-semibold mb-3 ${textPrimary}`}>Custom Metrics</h3>
          {customMetrics.length > 0 ? (
            <div className="space-y-2">
              {customMetrics.map(([key, value]) => (
                <div key={key} className="flex items-center justify-between">
                  <span className={`text-sm ${textSecondary}`}>{key.replace(/_/g, ' ')}</span>
                  <span className={`text-sm font-medium ${textPrimary}`}>{typeof value === 'object' ? JSON.stringify(value) : String(value)}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className={`text-sm ${textSecondary}`}>No custom metrics set. Edit in Overview tab under "Outcomes, Metrics & Follow-Up" to add key-value metrics.</p>
          )}
          {/* Follow-up actions */}
          {hunt?.follow_up_actions?.length > 0 && (
            <div className="mt-4 pt-4 border-t" style={{ borderColor: isDarkMode ? '#2a2a2a' : '#e5e7eb' }}>
              <p className={`text-xs font-medium uppercase mb-2 ${textSecondary}`}>Follow-up Actions ({hunt.follow_up_actions.length})</p>
              <ul className="space-y-1">
                {hunt.follow_up_actions.map((a, i) => (
                  <li key={i} className={`flex items-start gap-2 text-sm ${textPrimary}`}>
                    <FiChevronRight size={14} className="text-orange-500 mt-0.5 flex-shrink-0" />{a}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

// ============================================================================
// Hunt MITRE Insights (B3/B4/B5) — Inline panels in MITRE section
// ============================================================================
function HuntMitreInsights({ huntId, techniques, isDarkMode, textPrimary, textSecondary, cardBg }) {
  const [showSection, setShowSection] = useState(null) // 'gaps' | 'rules' | 'software'
  const navigate = useNavigate()

  const { data: gaps, isLoading: loadingGaps } = useQuery({
    queryKey: ['huntCoverageGaps', huntId],
    queryFn: () => getHuntCoverageGaps(huntId),
    enabled: showSection === 'gaps',
  })

  const { data: suggestedRules, isLoading: loadingRules } = useQuery({
    queryKey: ['huntSuggestRules', huntId],
    queryFn: () => suggestRulesForHunt(huntId),
    enabled: showSection === 'rules',
  })

  const { data: software, isLoading: loadingSoftware } = useQuery({
    queryKey: ['huntSoftware', JSON.stringify(techniques)],
    queryFn: () => getSoftwareForTechniques(techniques),
    enabled: showSection === 'software' && techniques.length > 0,
  })

  if (techniques.length === 0) return null

  const toggle = (s) => setShowSection(prev => prev === s ? null : s)

  return (
    <div className="mt-3 pt-3 border-t border-dashed" style={{ borderColor: isDarkMode ? '#2a2a2a' : '#e5e7eb' }}>
      <div className="flex flex-wrap gap-2 mb-2">
        <button onClick={() => toggle('gaps')}
          className={`text-xs px-2.5 py-1 rounded-full border transition-colors ${showSection === 'gaps' ? 'border-red-500/50 bg-red-500/10 text-red-400' : isDarkMode ? 'border-[#2a2a2a] text-gray-500 hover:text-gray-300' : 'border-gray-200 text-gray-500 hover:text-gray-700'}`}>
          Coverage Gaps
        </button>
        <button onClick={() => toggle('rules')}
          className={`text-xs px-2.5 py-1 rounded-full border transition-colors ${showSection === 'rules' ? 'border-teal-500/50 bg-teal-500/10 text-teal-400' : isDarkMode ? 'border-[#2a2a2a] text-gray-500 hover:text-gray-300' : 'border-gray-200 text-gray-500 hover:text-gray-700'}`}>
          Suggested Rules
        </button>
        <button onClick={() => toggle('software')}
          className={`text-xs px-2.5 py-1 rounded-full border transition-colors ${showSection === 'software' ? 'border-yellow-500/50 bg-yellow-500/10 text-yellow-400' : isDarkMode ? 'border-[#2a2a2a] text-gray-500 hover:text-gray-300' : 'border-gray-200 text-gray-500 hover:text-gray-700'}`}>
          Related Software
        </button>
      </div>

      {showSection === 'gaps' && (
        <div className="space-y-1">
          {loadingGaps ? <p className={`text-xs ${textSecondary} animate-pulse`}>Checking coverage...</p> : (
            gaps?.techniques?.map((t, i) => (
              <div key={i} className={`flex items-center justify-between text-xs p-1.5 rounded ${
                t.rule_count > 0
                  ? isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'
                  : isDarkMode ? 'bg-red-950/20' : 'bg-red-50'
              }`}>
                <div>
                  <span className="font-mono text-purple-400">{t.attack_id}</span>
                  {t.name && <span className={`ml-2 ${textSecondary}`}>{t.name}</span>}
                </div>
                <span className={t.rule_count > 0 ? 'text-green-500' : 'text-red-500'}>
                  {t.rule_count > 0 ? `✓ ${t.rule_count} rule(s)` : '✗ Gap'}
                </span>
              </div>
            )) || <p className={`text-xs ${textSecondary}`}>No data</p>
          )}
          {gaps?.techniques?.length > 0 && (
            <div className={`flex items-center gap-3 mt-2 pt-2 border-t text-xs ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <span className="text-green-500">{gaps.covered} covered</span>
              <span className="text-red-500">{gaps.gaps} gaps</span>
              <span className={textSecondary}>{gaps.coverage_percent}% coverage</span>
            </div>
          )}
        </div>
      )}

      {showSection === 'rules' && (
        <div className="space-y-1">
          {loadingRules ? <p className={`text-xs ${textSecondary} animate-pulse`}>Finding rules...</p> : (
            suggestedRules?.rules?.length > 0 ? suggestedRules.rules.map((r, i) => (
              <div key={i} className={`flex items-center justify-between text-xs p-1.5 rounded cursor-pointer ${isDarkMode ? 'bg-[#0a0a0a] hover:bg-[#111]' : 'bg-gray-50 hover:bg-gray-100'}`}
                onClick={() => navigate(`/rules?highlight=${r.rule_id}`)}>
                <div>
                  <span className={`font-medium ${textPrimary}`}>{r.rule_name}</span>
                  <span className={` ml-2 ${textSecondary}`}>{r.shared_techniques?.join(', ')}</span>
                </div>
                <FiChevronRight size={12} className={textSecondary} />
              </div>
            )) : <p className={`text-xs ${textSecondary}`}>No matching rules found</p>
          )}
        </div>
      )}

      {showSection === 'software' && (
        <div className="space-y-1">
          {loadingSoftware ? <p className={`text-xs ${textSecondary} animate-pulse`}>Finding software...</p> : (
            software?.software?.length > 0 ? software.software.map((s, i) => (
              <div key={i} className={`text-xs p-1.5 rounded ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
                <span className={`font-medium ${textPrimary}`}>{s.name}</span>
                <span className="ml-2 font-mono text-purple-400">{s.attack_id}</span>
                {s.type && <span className={` ml-2 ${textSecondary}`}>({s.type})</span>}
              </div>
            )) : <p className={`text-xs ${textSecondary}`}>No related software found</p>
          )}
        </div>
      )}
    </div>
  )
}
