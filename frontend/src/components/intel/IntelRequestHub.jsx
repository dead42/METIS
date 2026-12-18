import { useState, useMemo, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useParams } from 'react-router-dom'
import {
  FiPlus, FiSearch, FiFilter, FiAlertTriangle, FiClock, FiUser,
  FiCheckCircle, FiXCircle, FiArrowLeft, FiFileText, FiChevronDown,
  FiTrash2, FiEdit2, FiMessageSquare, FiPaperclip, FiSend, FiDownload,
  FiTarget, FiShield, FiActivity, FiDatabase, FiEye, FiX, FiImage,
  FiMaximize2
} from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { getAnalystName } from '../../utils/analysts'
import { useConfirm } from '../../hooks/useConfirm'
import { useMissionId, useMissionNavigate, useMissions } from '../missions/missionScope'
import {
  listIntelRequests, getIntelRequest, getIntelRequestStats, createIntelRequest,
  updateIntelRequest, deleteIntelRequest, getIntelRequestComments, addIntelRequestComment,
  getIntelRequestAttachments, uploadIntelRequestAttachment, downloadIntelRequestAttachment,
  previewIntelRequestAttachment, previewIntelRequestAttachmentBlob, getInvestigationIntelRequests,
  deleteIntelRequestComment, deleteIntelRequestAttachment, getAnalysts,
} from '../../api/client'
import EmptyState from '../common/EmptyState'
import toast from 'react-hot-toast'

const REQUEST_TYPE_LABELS = {
  threat_intel: 'Threat Intel',
  attribution: 'Attribution',
  ttp_analysis: 'TTP Analysis',
  malware_analysis: 'Malware Analysis',
  ioc_enrichment: 'IOC Enrichment',
}

const REQUEST_TYPE_ICONS = {
  threat_intel: FiShield,
  attribution: FiTarget,
  ttp_analysis: FiActivity,
  malware_analysis: FiAlertTriangle,
  ioc_enrichment: FiDatabase,
}

const PRIORITY_COLORS = {
  critical: 'bg-red-500/15 text-red-500 ring-1 ring-red-500/30',
  high: 'bg-orange-500/15 text-orange-500 ring-1 ring-orange-500/30',
  medium: 'bg-yellow-500/15 text-yellow-500 ring-1 ring-yellow-500/30',
  low: 'bg-green-500/15 text-green-500 ring-1 ring-green-500/30',
}

const STATUS_COLORS = {
  submitted: 'bg-blue-500/15 text-blue-400 ring-1 ring-blue-500/30',
  assigned: 'bg-purple-500/15 text-purple-400 ring-1 ring-purple-500/30',
  in_progress: 'bg-yellow-500/15 text-yellow-400 ring-1 ring-yellow-500/30',
  completed: 'bg-green-500/15 text-green-400 ring-1 ring-green-500/30',
  rejected: 'bg-red-500/15 text-red-400 ring-1 ring-red-500/30',
  cancelled: 'bg-gray-500/15 text-gray-400 ring-1 ring-gray-500/30',
}

const STATUS_LABELS = {
  submitted: 'Submitted',
  assigned: 'Assigned',
  in_progress: 'In Progress',
  completed: 'Completed',
  rejected: 'Rejected',
  cancelled: 'Cancelled',
}

export default function IntelRequestHub() {
  const { id } = useParams()
  if (id) return <IntelRequestDetail requestId={parseInt(id)} />
  return <IntelRequestList />
}

// ============================================================================
// LIST VIEW
// ============================================================================

function IntelRequestList() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const navigate = useMissionNavigate()
  const missionId = useMissionId()
  const { data: missions = [] } = useMissions()
  const queryClient = useQueryClient()
  const confirm = useConfirm()

  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [priorityFilter, setPriorityFilter] = useState('')
  const [typeFilter, setTypeFilter] = useState('')

  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const { data: requests = [], isLoading, isError } = useQuery({
    queryKey: ['intelRequests', missionId, statusFilter, priorityFilter, typeFilter],
    queryFn: () => listIntelRequests({ mission_id: missionId, status: statusFilter, priority: priorityFilter, request_type: typeFilter }),
  })

  const { data: stats = {}, isError: statsError } = useQuery({
    queryKey: ['intelRequestStats', missionId],
    queryFn: () => getIntelRequestStats({ missionId }),
  })

  const deleteMutation = useMutation({
    mutationFn: deleteIntelRequest,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['intelRequests'] })
      queryClient.invalidateQueries({ queryKey: ['intelRequestStats'] })
      toast.success('Request deleted')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Delete failed'),
  })

  const filtered = useMemo(() => {
    if (!search.trim()) return requests
    const q = search.toLowerCase()
    return requests.filter(r =>
      r.title?.toLowerCase().includes(q) ||
      r.requested_by?.toLowerCase().includes(q) ||
      r.assigned_to?.toLowerCase().includes(q) ||
      r.description?.toLowerCase().includes(q) ||
      r.investigation_title?.toLowerCase().includes(q)
    )
  }, [requests, search])

  const FilterPill = ({ label, value, current, setter }) => (
    <button
      onClick={() => setter(current === value ? '' : value)}
      className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-all ${
        current === value
          ? 'bg-teal-500/15 text-teal-500 ring-1 ring-teal-500/30'
          : isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'
      }`}
    >{label}</button>
  )

  if (isLoading) {
    return <div className="flex items-center justify-center py-32"><div className="spinner" /></div>
  }
  if (isError || statsError) {
    return <p role="alert" className="text-red-500">Could not load intel requests for this workspace.</p>
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className={`text-2xl font-bold ${textPrimary}`}>Intel Support Requests</h1>
          <p className={`text-sm mt-1 ${textSecondary}`}>CTI collaboration hub for threat intelligence requests</p>
          <p className={`text-xs mt-1 ${textSecondary}`}>{missionId ? 'Showing requests created in this workspace.' : 'Showing all requests.'}</p>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { label: 'Total', value: stats.total || 0, color: 'text-teal-400' },
          { label: 'Open', value: (stats.submitted || 0) + (stats.assigned || 0) + (stats.in_progress || 0), color: 'text-blue-400' },
          { label: 'Completed', value: stats.completed || 0, color: 'text-green-400' },
          { label: 'Critical Open', value: stats.critical_open || 0, color: 'text-red-400' },
        ].map(s => (
          <div key={s.label} className={`p-4 rounded-xl border ${cardBg}`}>
            <p className={`text-xs ${textSecondary}`}>{s.label}</p>
            <p className={`text-2xl font-bold ${s.color}`}>{s.value}</p>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className={`p-4 rounded-xl border ${cardBg}`}>
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[200px]">
            <FiSearch className={`absolute left-3 top-1/2 -translate-y-1/2 ${textSecondary}`} size={14} />
            <input
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search requests..."
              className={`w-full pl-9 pr-4 py-2 rounded-lg border text-sm ${inputCls}`}
            />
          </div>
          <div className="flex items-center gap-1 flex-wrap">
            <FiFilter size={12} className={textSecondary} />
            <FilterPill label="Submitted" value="submitted" current={statusFilter} setter={setStatusFilter} />
            <FilterPill label="Assigned" value="assigned" current={statusFilter} setter={setStatusFilter} />
            <FilterPill label="In Progress" value="in_progress" current={statusFilter} setter={setStatusFilter} />
            <FilterPill label="Completed" value="completed" current={statusFilter} setter={setStatusFilter} />
            <span className={`mx-1 ${textSecondary}`}>|</span>
            <FilterPill label="Critical" value="critical" current={priorityFilter} setter={setPriorityFilter} />
            <FilterPill label="High" value="high" current={priorityFilter} setter={setPriorityFilter} />
            <FilterPill label="Medium" value="medium" current={priorityFilter} setter={setPriorityFilter} />
            <span className={`mx-1 ${textSecondary}`}>|</span>
            {Object.entries(REQUEST_TYPE_LABELS).map(([k, v]) => (
              <FilterPill key={k} label={v} value={k} current={typeFilter} setter={setTypeFilter} />
            ))}
          </div>
        </div>
      </div>

      {/* Request List */}
      {filtered.length === 0 ? (
        <EmptyState preset={search || statusFilter || priorityFilter || typeFilter ? 'filtered-empty' : 'empty-list'}
          heading={search ? 'No matching requests' : 'No intel requests yet'}
          message="Intel requests are created from investigations when additional CTI support is needed."
        />
      ) : (
        <div className="space-y-3">
          {filtered.map(req => {
            const TypeIcon = REQUEST_TYPE_ICONS[req.request_type] || FiFileText
            return (
              <div
                key={req.id}
                onClick={() => navigate(`/intel-requests/${req.id}`)}
                className={`group p-4 rounded-xl border ${cardBg} cursor-pointer hover:ring-1 hover:ring-teal-500/30 transition-all`}
              >
                <div className="flex items-start gap-4">
                  <div className={`p-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-100'}`}>
                    <TypeIcon size={18} className="text-teal-400" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <h3 className={`font-semibold ${textPrimary} truncate`}>{req.title}</h3>
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-medium ${PRIORITY_COLORS[req.priority]}`}>
                        {req.priority?.toUpperCase()}
                      </span>
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-medium ${STATUS_COLORS[req.status]}`}>
                        {STATUS_LABELS[req.status] || req.status}
                      </span>
                    </div>
                    <div className={`flex items-center gap-4 mt-1 text-xs ${textSecondary}`}>
                      <span className="flex items-center gap-1">
                        <FiFileText size={11} />
                        {req.investigation_title || `Investigation #${req.investigation_id}`}
                      </span>
                      <span className="flex items-center gap-1">
                        <FiUser size={11} />
                        {req.requested_by}
                      </span>
                      <span>Origin: {req.origin_mission_id ? (missions.find(m => m.id === req.origin_mission_id)?.name || `Mission #${req.origin_mission_id}`) : 'Global Operations'}</span>
                      {req.assigned_to && (
                        <span className="flex items-center gap-1">
                          <FiArrowLeft size={11} className="rotate-180" />
                          {req.assigned_to}
                        </span>
                      )}
                      <span className="flex items-center gap-1">
                        <FiClock size={11} />
                        {new Date(req.created_at).toLocaleDateString()}
                      </span>
                    </div>
                    {req.description && (
                      <p className={`text-xs mt-1 ${textSecondary} line-clamp-1`}>{req.description}</p>
                    )}
                  </div>
                  <button
                    onClick={async (e) => {
                      e.stopPropagation()
                      if (await confirm({ title: 'Delete Request', message: 'Delete this intel request?', severity: 'warning', confirmLabel: 'Delete' }))
                        deleteMutation.mutate(req.id)
                    }}
                    className={`p-1.5 rounded ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'} opacity-0 group-hover:opacity-100`}
                  >
                    <FiTrash2 size={14} />
                  </button>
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
// DETAIL VIEW
// ============================================================================

function IntelRequestDetail({ requestId }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const navigate = useMissionNavigate()
  const { data: missions = [] } = useMissions()
  const queryClient = useQueryClient()
  const confirm = useConfirm()

  const [commentText, setCommentText] = useState('')
  const [showAssign, setShowAssign] = useState(false)
  const [responseText, setResponseText] = useState('')
  const [showRespond, setShowRespond] = useState(false)
  const [previewAtt, setPreviewAtt] = useState(null)
  const [previewBlobUrl, setPreviewBlobUrl] = useState(null)

  // Fetch blob URL for PDF previews (cookies won't pass in iframes)
  useEffect(() => {
    if (!previewAtt) {
      if (previewBlobUrl) { URL.revokeObjectURL(previewBlobUrl); setPreviewBlobUrl(null) }
      return
    }
    if (previewAtt.file_type === 'application/pdf') {
      let cancelled = false
      previewIntelRequestAttachmentBlob(previewAtt.id).then(resp => {
        if (!cancelled) setPreviewBlobUrl(URL.createObjectURL(resp.data))
      }).catch(() => {
        if (!cancelled) toast.error('Failed to load PDF preview')
      })
      return () => { cancelled = true }
    }
  }, [previewAtt])

  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const { data: req, isLoading, error } = useQuery({
    queryKey: ['intelRequest', requestId],
    queryFn: () => getIntelRequest(requestId),
  })

  const { data: comments = [], isLoading: commentsLoading } = useQuery({
    queryKey: ['intelRequestComments', requestId],
    queryFn: () => getIntelRequestComments(requestId),
  })

  const { data: attachments = [], isLoading: attachmentsLoading } = useQuery({
    queryKey: ['intelRequestAttachments', requestId],
    queryFn: () => getIntelRequestAttachments(requestId),
  })

  const invalidateAll = () => {
    queryClient.invalidateQueries({ queryKey: ['intelRequest', requestId] })
    queryClient.invalidateQueries({ queryKey: ['intelRequestComments', requestId] })
    queryClient.invalidateQueries({ queryKey: ['intelRequestAttachments', requestId] })
    queryClient.invalidateQueries({ queryKey: ['intelRequests'] })
    queryClient.invalidateQueries({ queryKey: ['intelRequestStats'] })
  }

  const updateMutation = useMutation({
    mutationFn: (data) => updateIntelRequest(requestId, data),
    onSuccess: () => { invalidateAll(); toast.success('Request updated') },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Update failed'),
  })

  const commentMutation = useMutation({
    mutationFn: (payload) => addIntelRequestComment(requestId, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['intelRequestComments', requestId] })
      setCommentText('')
      toast.success('Comment added')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to add comment'),
  })

  const attachMutation = useMutation({
    mutationFn: (file) => uploadIntelRequestAttachment(requestId, file),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['intelRequestAttachments', requestId] })
      toast.success('File uploaded')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Upload failed'),
  })

  const MAX_FILE_SIZE = 25 * 1024 * 1024 // 25 MB

  const handleFileUpload = (e) => {
    const file = e.target.files[0]
    if (file) {
      if (file.size > MAX_FILE_SIZE) {
        toast.error(`File too large (${(file.size / 1024 / 1024).toFixed(1)} MB). Max is 25 MB.`)
      } else {
        attachMutation.mutate(file)
      }
    }
    e.target.value = ''
  }

  const deleteCommentMutation = useMutation({
    mutationFn: deleteIntelRequestComment,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['intelRequestComments', requestId] })
      toast.success('Comment deleted')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Delete failed'),
  })

  const deleteAttachmentMutation = useMutation({
    mutationFn: deleteIntelRequestAttachment,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['intelRequestAttachments', requestId] })
      toast.success('Attachment deleted')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Delete failed'),
  })

  const handleDownload = async (att) => {
    try {
      const response = await downloadIntelRequestAttachment(att.id)
      const blob = new Blob([response.data])
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = att.filename
      a.click()
      window.URL.revokeObjectURL(url)
    } catch {
      toast.error('Download failed')
    }
  }

  if (isLoading) return <div className="flex items-center justify-center py-32"><div className="spinner" /></div>
  if (error || !req) {
    return (
      <div className="text-center py-32">
        <FiAlertTriangle size={48} className="mx-auto mb-4 text-red-400" />
        <p className={textPrimary}>Intel request not found</p>
        <button onClick={() => navigate('/intel-requests')} className="btn-primary mt-4">Go Back</button>
      </div>
    )
  }

  const TypeIcon = REQUEST_TYPE_ICONS[req.request_type] || FiFileText
  const isOverdue = req.due_date && !['completed', 'rejected', 'cancelled'].includes(req.status) && new Date(req.due_date) < new Date()

  return (
    <div className="space-y-6">
      {/* Back nav */}      <button onClick={() => navigate('/intel-requests')} className={`flex items-center gap-2 text-sm ${textSecondary} hover:text-teal-400 transition-colors`}>
        <FiArrowLeft size={14} /> Back to Intel Hub
      </button>

      {/* Header Card */}
      <div className={`p-6 rounded-xl border ${cardBg}`}>
        <div className="flex items-start gap-4">
          <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-100'}`}>
            <TypeIcon size={24} className="text-teal-400" />
          </div>
          <div className="flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className={`text-xl font-bold ${textPrimary}`}>{req.title}</h1>
              <p className={`text-xs ${textSecondary}`}>Origin: {req.origin_mission_id ? (missions.find(m => m.id === req.origin_mission_id)?.name || `Mission #${req.origin_mission_id}`) : 'Global Operations'}</p>
              <span className={`px-2 py-0.5 rounded-full text-[10px] font-medium ${PRIORITY_COLORS[req.priority]}`}>
                {req.priority?.toUpperCase()}
              </span>
              <span className={`px-2 py-0.5 rounded-full text-[10px] font-medium ${STATUS_COLORS[req.status]}`}>
                {STATUS_LABELS[req.status]}
              </span>
              {isOverdue && (
                <span className="px-2 py-0.5 rounded-full text-[10px] font-medium bg-red-500/20 text-red-400 ring-1 ring-red-500/40 animate-pulse">
                  OVERDUE
                </span>
              )}
            </div>
            <p className={`text-sm mt-1 ${textSecondary}`}>
              {REQUEST_TYPE_LABELS[req.request_type]} &middot; Requested by {req.requested_by} &middot; {new Date(req.created_at).toLocaleString()}
            </p>
            {req.investigation_id && (
              <button
                onClick={() => navigate(`/investigations/${req.investigation_id}`)}
                className={`text-xs mt-1 text-teal-400 hover:underline`}
              >
                View linked investigation #{req.investigation_id}
              </button>
            )}
          </div>
        </div>

        {/* Description */}
        {req.description && (
          <div className={`mt-4 p-3 rounded-lg ${isDarkMode ? 'bg-[#111]' : 'bg-gray-50'}`}>
            <p className={`text-sm ${textSecondary} whitespace-pre-wrap`}>{req.description}</p>
          </div>
        )}

        {/* Response Summary */}
        {req.response_summary && (
          <div className={`mt-4 p-3 rounded-lg border ${isDarkMode ? 'bg-green-900/10 border-green-800/30' : 'bg-green-50 border-green-200'}`}>
            <p className="text-xs font-semibold text-green-500 mb-1">Response Summary</p>
            <p className={`text-sm ${textSecondary} whitespace-pre-wrap`}>{req.response_summary}</p>
          </div>
        )}

        {/* Action Bar */}
        <div className="flex items-center gap-2 mt-4 flex-wrap">
          {/* Status change */}
          {req.status !== 'completed' && req.status !== 'cancelled' && (
            <>
              {req.status === 'submitted' && (
                <button onClick={() => setShowAssign(!showAssign)} className="btn-primary text-xs flex items-center gap-1" disabled={updateMutation.isPending}>
                  <FiUser size={12} /> Assign
                </button>
              )}
              {(req.status === 'assigned' || req.status === 'submitted') && (
                <button
                  onClick={() => updateMutation.mutate({ status: 'in_progress' })}
                  className="btn-primary text-xs flex items-center gap-1"
                  disabled={updateMutation.isPending}
                >
                  <FiActivity size={12} /> Start Work
                </button>
              )}
              {req.status === 'in_progress' && (
                <button onClick={() => setShowRespond(!showRespond)} className="btn-primary text-xs flex items-center gap-1" disabled={updateMutation.isPending}>
                  <FiCheckCircle size={12} /> Complete
                </button>
              )}
              <button
                onClick={async () => {
                  if (await confirm({ title: 'Cancel Request', message: 'Cancel this intel request?', severity: 'warning', confirmLabel: 'Cancel Request' }))
                    updateMutation.mutate({ status: 'cancelled' })
                }}
                disabled={updateMutation.isPending}
                className={`text-xs px-3 py-1.5 rounded-lg ${isDarkMode ? 'text-gray-400 hover:text-red-400 hover:bg-red-900/20' : 'text-gray-500 hover:text-red-500 hover:bg-red-50'} transition-colors`}
              >
                Cancel Request
              </button>
            </>
          )}

          {/* Priority change */}
          <select
            value={req.priority}
            onChange={e => updateMutation.mutate({ priority: e.target.value })}
            className={`text-xs px-2 py-1.5 rounded-lg border ${inputCls}`}
          >
            <option value="low">Low Priority</option>
            <option value="medium">Medium Priority</option>
            <option value="high">High Priority</option>
            <option value="critical">Critical Priority</option>
          </select>
        </div>

        {/* Assign Panel */}
        {showAssign && <AssignPanel req={req} onAssign={(data) => {
          updateMutation.mutate({ ...data, status: 'assigned' })
          setShowAssign(false)
        }} onClose={() => setShowAssign(false)} />}

        {/* Respond / Complete Panel */}
        {showRespond && (
          <div className={`mt-4 p-4 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
            <p className={`text-sm font-semibold mb-2 ${textPrimary}`}>Complete Request — Response Summary</p>
            <textarea
              value={responseText}
              onChange={e => setResponseText(e.target.value)}
              placeholder="Provide a summary of findings, analysis results, or actions taken..."
              className={`w-full px-3 py-2 rounded-lg border text-sm ${inputCls} resize-none`}
              rows={4}
            />
            <div className="flex gap-2 mt-2">
              <button
                onClick={() => { updateMutation.mutate({ status: 'completed', response_summary: responseText }); setShowRespond(false); setResponseText('') }}
                className="btn-primary text-xs"
                disabled={!responseText.trim()}
              >Mark Complete</button>
              <button onClick={() => setShowRespond(false)} className={`text-xs ${textSecondary}`}>Cancel</button>
            </div>
          </div>
        )}
      </div>

      {/* Two-column layout */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-4">
          <div className={`p-4 rounded-xl border ${cardBg}`}>
            <h3 className={`text-sm font-semibold mb-4 ${textPrimary} flex items-center gap-2`}>
              <FiMessageSquare size={14} /> Discussion ({comments.length})
            </h3>

            {commentsLoading ? (
              <div className="flex items-center justify-center py-6"><div className="spinner" /></div>
            ) : comments.length === 0 ? (
              <p className={`text-sm ${textSecondary} text-center py-4`}>No comments yet. Start the discussion below.</p>
            ) : null}


            <div className="space-y-3 max-h-[500px] overflow-y-auto">
              {comments.map(c => (
                <div key={c.id} className={`group p-3 rounded-lg ${isDarkMode ? 'bg-[#111]' : 'bg-gray-50'}`}>
                  <div className="flex items-center gap-2 mb-1">
                    <span className={`text-xs font-semibold ${textPrimary}`}>{c.author}</span>
                    <span className={`text-[10px] ${textSecondary}`}>{new Date(c.created_at).toLocaleString()}</span>
                    {c.comment_type === 'response' && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-green-500/15 text-green-400 font-medium">Response</span>
                    )}
                    {(c.author_id === user?.analyst_id || user?.is_admin) && (
                      <button
                        onClick={async () => {
                          if (await confirm({ title: 'Delete Comment', message: 'Delete this comment?', severity: 'warning', confirmLabel: 'Delete' }))
                            deleteCommentMutation.mutate(c.id)
                        }}
                        className={`ml-auto p-1 rounded opacity-0 group-hover:opacity-100 ${isDarkMode ? 'hover:bg-red-900/30 text-red-400' : 'hover:bg-red-50 text-red-500'} transition-all`}
                      >
                        <FiTrash2 size={12} />
                      </button>
                    )}
                  </div>
                  <p className={`text-sm ${textSecondary} whitespace-pre-wrap`}>{c.content}</p>
                </div>
              ))}
            </div>

            {/* Add comment */}
            <div className="mt-4 flex gap-2">
              <textarea
                value={commentText}
                onChange={e => setCommentText(e.target.value)}
                placeholder="Add a comment or update..."
                className={`flex-1 px-3 py-2 rounded-lg border text-sm ${inputCls} resize-none`}
                rows={2}
              />
              <button
                onClick={() => commentMutation.mutate({
                  content: commentText,
                  author: user?.name,
                  author_id: user?.analyst_id,
                  comment_type: 'update',
                })}
                disabled={!commentText.trim() || commentMutation.isPending}
                className="btn-primary self-end text-xs flex items-center gap-1"
              >
                <FiSend size={12} /> Send
              </button>
            </div>
          </div>
        </div>

        {/* Sidebar */}
        <div className="space-y-4">
          {/* Details Card */}
          <div className={`p-4 rounded-xl border ${cardBg}`}>
            <h3 className={`text-sm font-semibold mb-3 ${textPrimary}`}>Details</h3>
            <dl className="space-y-2">
              {[
                ['Status', STATUS_LABELS[req.status] || req.status],
                ['Priority', req.priority],
                ['Type', req.request_type?.replace(/_/g, ' ')],
                ['Assigned To', req.assigned_to_name || 'Unassigned'],
                ['Due Date', req.due_date ? new Date(req.due_date).toLocaleDateString() : '—', isOverdue],
                ['Created', new Date(req.created_at).toLocaleString()],
                ['Updated', req.updated_at ? new Date(req.updated_at).toLocaleString() : '—'],
                ['Completed', req.completed_at ? new Date(req.completed_at).toLocaleString() : '—'],
              ].map(([label, val, highlight]) => (
                <div key={label} className="flex justify-between text-xs">
                  <dt className={textSecondary}>{label}</dt>
                  <dd className={highlight ? 'text-red-400 font-semibold' : textPrimary}>{val}{highlight ? ' (overdue)' : ''}</dd>
                </div>
              ))}
            </dl>
          </div>

          {/* Attachments */}
          <div className={`p-4 rounded-xl border ${cardBg}`}>
            <h3 className={`text-sm font-semibold mb-3 ${textPrimary} flex items-center gap-2`}>
              <FiPaperclip size={14} /> Attachments ({attachments.length})
            </h3>
            {attachmentsLoading ? (
              <div className="flex items-center justify-center py-4"><div className="spinner" /></div>
            ) : (
            <div className="space-y-2">
              {attachments.map(att => {
                const isImage = att.file_type?.startsWith('image/')
                const isPdf = att.file_type === 'application/pdf'
                const canPreview = isImage || isPdf
                return (
                  <div key={att.id} className={`rounded-lg border ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'} overflow-hidden`}>
                    {isImage && (
                      <div
                        className="w-full h-24 bg-black/20 cursor-pointer group relative"
                        onClick={() => setPreviewAtt(att)}
                      >
                        <img
                          src={previewIntelRequestAttachment(att.id)}
                          alt={att.filename}
                          className="w-full h-full object-contain"
                          loading="lazy"
                        />
                        <div className="absolute inset-0 bg-black/40 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center">
                          <FiMaximize2 size={18} className="text-white" />
                        </div>
                      </div>
                    )}
                    <div className="flex items-center gap-2 p-2">
                      <span className={`flex-1 text-xs truncate ${textSecondary}`}>
                        {isPdf && <FiFileText size={11} className="inline mr-1" />}
                        {isImage && <FiImage size={11} className="inline mr-1" />}
                        {att.filename}
                      </span>
                      {canPreview && (
                        <button onClick={() => setPreviewAtt(att)} className="text-teal-400 hover:text-teal-300" title="Preview">
                          <FiEye size={13} />
                        </button>
                      )}
                      <button onClick={() => handleDownload(att)} className="text-teal-400 hover:text-teal-300" title="Download">
                        <FiDownload size={13} />
                      </button>
                      {(att.uploaded_by_id === user?.analyst_id || user?.is_admin) && (
                        <button
                          onClick={async () => {
                            if (await confirm({ title: 'Delete Attachment', message: `Delete "${att.filename}"?`, severity: 'warning', confirmLabel: 'Delete' }))
                              deleteAttachmentMutation.mutate(att.id)
                          }}
                          className={`${isDarkMode ? 'text-red-400 hover:text-red-300' : 'text-red-500 hover:text-red-400'}`}
                          title="Delete"
                        >
                          <FiTrash2 size={13} />
                        </button>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
            )}
            <label className={`mt-3 flex items-center gap-1 text-xs text-teal-400 hover:text-teal-300 cursor-pointer`}>
              <FiPlus size={12} /> Upload File
              <input type="file" className="hidden" onChange={handleFileUpload} />
            </label>
          </div>

          {/* Context Snapshot */}
          {req.context_snapshot && Object.keys(req.context_snapshot).length > 0 && (
            <div className={`p-4 rounded-xl border ${cardBg}`}>
              <h3 className={`text-sm font-semibold mb-3 ${textPrimary}`}>Context Snapshot</h3>
              <dl className="space-y-1">
                {Object.entries(req.context_snapshot).filter(([, v]) => v).map(([k, v]) => (
                  <div key={k} className="text-xs">
                    <dt className={`${textSecondary} capitalize`}>{k.replace(/_/g, ' ')}</dt>
                    <dd className={`${textPrimary} break-all`}>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}
        </div>
      </div>

      {/* Attachment Preview Modal */}
      {previewAtt && (
        <div className="fixed inset-0 z-[9999] flex items-center justify-center bg-black/80" onClick={() => setPreviewAtt(null)}>
          <div
            className="relative w-full h-full max-w-6xl max-h-[90vh] m-4 flex flex-col"
            onClick={e => e.stopPropagation()}
          >
            {/* Modal header */}
            <div className="flex items-center justify-between px-4 py-3 bg-[#1a1a1a] rounded-t-xl border-b border-[#2a2a2a]">
              <div className="flex items-center gap-3 min-w-0">
                {previewAtt.file_type?.startsWith('image/') ? <FiImage size={16} className="text-teal-400 shrink-0" /> : <FiFileText size={16} className="text-teal-400 shrink-0" />}
                <span className="text-sm text-white font-medium truncate">{previewAtt.filename}</span>
                <span className="text-xs text-gray-500">{previewAtt.file_size ? `${(previewAtt.file_size / 1024).toFixed(1)} KB` : ''}</span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button onClick={() => handleDownload(previewAtt)} className="p-1.5 rounded hover:bg-[#2a2a2a] text-gray-400 hover:text-teal-400 transition-colors" title="Download">
                  <FiDownload size={16} />
                </button>
                <button onClick={() => setPreviewAtt(null)} className="p-1.5 rounded hover:bg-[#2a2a2a] text-gray-400 hover:text-white transition-colors" title="Close">
                  <FiX size={16} />
                </button>
              </div>
            </div>
            {/* Modal body */}
            <div className="flex-1 bg-[#111] rounded-b-xl overflow-hidden flex items-center justify-center">
              {previewAtt.file_type?.startsWith('image/') ? (
                <img
                  src={previewIntelRequestAttachment(previewAtt.id)}
                  alt={previewAtt.filename}
                  className="max-w-full max-h-full object-contain"
                  onError={(e) => { e.target.style.display = 'none'; e.target.parentNode.innerHTML = '<p class="text-gray-500 text-sm">Failed to load image</p>' }}
                />
              ) : previewAtt.file_type === 'application/pdf' ? (
                previewBlobUrl ? (
                  <iframe
                    src={previewBlobUrl}
                    className="w-full h-full border-0"
                    title={previewAtt.filename}
                  />
                ) : (
                  <div className="spinner" />
                )
              ) : (
                <p className="text-gray-500 text-sm">Preview not available for this file type</p>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}


// ============================================================================
// ASSIGN PANEL
// ============================================================================

function AssignPanel({ req, onAssign, onClose }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const [analysts, setAnalysts] = useState([])
  const [selectedId, setSelectedId] = useState('')
  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const { data: analystList = [] } = useQuery({
    queryKey: ['analystProfiles'],
    queryFn: () => getAnalysts(),
  })

  return (
    <div className={`mt-4 p-4 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
      <p className={`text-sm font-semibold mb-2 ${textPrimary}`}>Assign To Analyst</p>
      <select
        value={selectedId}
        onChange={e => setSelectedId(e.target.value)}
        className={`w-full px-3 py-2 rounded-lg border text-sm ${inputCls}`}
      >
        <option value="">Select analyst...</option>
        {analystList.filter(a => a.is_active !== false).map(a => (
          <option key={a.id} value={a.id}>{getAnalystName(a)}</option>
        ))}
      </select>
      <div className="flex gap-2 mt-2">
        <button
          onClick={() => {
            const analyst = analystList.find(a => a.id === parseInt(selectedId))
            if (analyst) {
              onAssign({
                assigned_to_id: analyst.id,
                assigned_to: getAnalystName(analyst),
                assigned_by_id: user?.analyst_id,
                assigned_by: user?.name,
              })
            }
          }}
          disabled={!selectedId}
          className="btn-primary text-xs"
        >Assign</button>
        <button onClick={onClose} className={`text-xs ${textSecondary}`}>Cancel</button>
      </div>
    </div>
  )
}
