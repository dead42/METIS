import { useState, useEffect, useRef, useMemo } from 'react'
import { createPortal } from 'react-dom'
import { useLocation, useParams, useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { 
  FiArrowLeft, FiEdit, FiTrash2, FiMessageSquare, FiPaperclip, 
  FiClock, FiDownload, FiUpload, FiFileText, FiImage, FiX, FiCheck, FiLock, FiUserPlus,
  FiShield, FiLink, FiChevronDown, FiChevronRight, FiChevronUp, FiExternalLink, FiCpu, FiEye, FiTarget, FiShare2,
  FiAlertTriangle, FiCheckCircle, FiZap, FiActivity, FiBarChart2, FiCrosshair
} from 'react-icons/fi'
import api, { 
  getInvestigation, deleteInvestigation, getComments, createComment, deleteComment, updateComment,
  getAttachments, uploadAttachment, downloadAttachment, deleteAttachment, getVisioPages,
  updateInvestigation, getTimeline, respondToAssignment,
  getInvestigationRules, getSuggestedRulesForInvestigation, linkRuleToInvestigation,
  aiAnalyzeImage, getSecurityRule, getInvestigationHuntLinks,
  suggestActors, getDetectionGuidance, getSimilarInvestigations, getMitreIntelSummary,
  saveAttackMap, getInvestigationIpamMatches, createHuntOperation,
  aiExtract
} from '../../api/client'
import { format } from 'date-fns'
import toast from 'react-hot-toast'
import { getAnalystName } from '../../utils/analysts'
import { useConfirm } from '../../hooks/useConfirm'
import IPAMLookup from '../ipam/IPAMLookup'
import ContextualSuggestions from './ContextualSuggestions'
import AIChat from '../ai/AIChat'
import IntelligencePanel from '../ai/IntelligencePanel'
import FieldDraftButton from '../ai/FieldDraftButton'
import AIDisabledOverlay from '../ai/AIDisabledOverlay'
import AIFollowUps from '../ai/AIFollowUps'
import SecurityOnionPanel from './SecurityOnionPanel'
import IntelRequestPanel from '../intel/IntelRequestPanel'
import { InvestigationRuleSuggestionsPanel } from '../security/RuleAIAssistant'
import { useAuth } from '../../contexts/AuthContext'
import { useAIFeature } from '../../contexts/AIFeatureContext'
import StatusHistory from './StatusHistory'
import EvidenceActivity from './EvidenceActivity'
import InvestigationGraphPreview from './InvestigationGraphPreview'
import AttackMapEditor from './AttackMapEditor'
import InvestigationReport from './InvestigationReport'
import { RuleDetailModal } from '../security/DetectionEngineering'
import { LinkRecordToMission } from '../missions/MissionRecordControls'
import { useMissionNavigate } from '../missions/missionScope'

/**
 * Parse IOCs from string input into structured object
 */
const parseIOCs = (iocsString) => {
  if (!iocsString || !iocsString.trim()) return null
  
  try {
    return JSON.parse(iocsString)
  } catch {
    const lines = iocsString.split('\n').map(l => l.trim()).filter(l => l)
    const ipRegex = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/
    const urlRegex = /^https?:\/\//i
    const emailRegex = /^[^\s@]+@[^\s@]+\.[a-zA-Z]{2,}$/
    const domainRegex = /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/
    const hashRegex = /^[a-fA-F0-9]{32,}$/
    
    return {
      ip_addresses: lines.filter(l => ipRegex.test(l)),
      urls: lines.filter(l => urlRegex.test(l)),
      emails: lines.filter(l => emailRegex.test(l)),
      domains: lines.filter(l => !urlRegex.test(l) && !emailRegex.test(l) && domainRegex.test(l)),
      file_hashes: lines.filter(l => hashRegex.test(l)),
      other: lines.filter(l => 
        !ipRegex.test(l) && !urlRegex.test(l) && !emailRegex.test(l) && !domainRegex.test(l) && !hashRegex.test(l)
      )
    }
  }
}

/**
 * Convert IOC object to display string
 */
const iocsToString = (iocs) => {
  if (!iocs || typeof iocs !== 'object') return ''
  
  const allIOCs = [
    ...(iocs.ip_addresses || []),
    ...(iocs.domains || []),
    ...(iocs.urls || []),
    ...(iocs.file_hashes || []),
    ...(iocs.emails || []),
    ...(iocs.other || [])
  ]
  return allIOCs.join('\n')
}

/**
 * Format comment text - detect and format IOC data if present
 */
const formatCommentText = (text) => {
  if (!text) return ''
  
  // Try to detect if the text contains IOC object structure
  try {
    // Check if it looks like a JSON object with IOC fields
    if (text.includes('"ip_addresses"') || text.includes('"domains"') || text.includes('"file_hashes"')) {
      const parsed = JSON.parse(text)
      if (parsed && typeof parsed === 'object') {
        return iocsToString(parsed)
      }
    }
  } catch (e) {
    // Not JSON, return as-is
  }
  
  return text
}

/** Render markdown-like syntax to sanitized HTML */
function renderMarkdown(text) {
  if (!text) return ''
  // Escape HTML first to prevent XSS
  let html = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  // Code blocks ```code```
  html = html.replace(/```([\s\S]*?)```/g, '<pre class="bg-gray-800 text-gray-100 p-2 rounded text-xs my-1 overflow-x-auto">$1</pre>')
  // Inline code `code`
  html = html.replace(/`([^`]+)`/g, '<code class="bg-gray-200 dark:bg-gray-700 text-teal-700 dark:text-teal-300 px-1 rounded text-xs">$1</code>')
  // Bold **text**
  html = html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
  // Italic *text*
  html = html.replace(/\*([^*]+)\*/g, '<em>$1</em>')
  // Links [text](url) - only allow http/https
  html = html.replace(/\[([^\]]+)\]\(((https?:\/\/)[^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer" class="text-teal-600 dark:text-teal-400 hover:underline">$1</a>')
  // @mentions
  html = html.replace(/@(\w+)/g, '<span class="text-teal-600 dark:text-teal-400 font-medium">@$1</span>')
  // Newlines to <br>
  html = html.replace(/\n/g, '<br>')
  return html
}

/**
 * Scrollable text component for long content
 */
function ScrollableText({ text, maxHeight = 200, className = '', html = false }) {
  if (!text) return null
  return (
    <div className="overflow-y-auto rounded" style={{ maxHeight: `${maxHeight}px` }}>
      {html ? (
        <div className={`dark:text-gray-300 text-gray-700 ${className}`} dangerouslySetInnerHTML={{ __html: text }} />
      ) : (
        <p className={`dark:text-gray-300 text-gray-700 whitespace-pre-wrap ${className}`}>{text}</p>
      )}
    </div>
  )
}

/**
 * Scrollable pre/code block for technical content
 */
function ScrollablePre({ text, maxHeight = 200, className = '' }) {
  if (!text) return null
  return (
    <pre className={`bg-gray-100 dark:bg-[#0d0d0d] p-3 rounded text-sm border border-gray-200 dark:border-[#2a2a2a] dark:text-gray-200 text-gray-800 whitespace-pre-wrap overflow-y-auto overflow-x-auto ${className}`} style={{ maxHeight: `${maxHeight}px` }}>
      {text}
    </pre>
  )
}

function EditError({ error }) {
  if (!error) return null
  return <p role="alert" className="text-sm text-red-600 dark:text-red-400">Save failed: {error.response?.data?.detail || error.message || 'Please try again.'} Your changes are still here.</p>
}

function InvestigationView() {
  const { id } = useParams()
  const location = useLocation()
  const navigate = useMissionNavigate()
  const queryClient = useQueryClient()
  const { user } = useAuth()
  const { aiEnabled } = useAIFeature()
  
  const [commentText, setCommentText] = useState('')
  const [commentPastedImages, setCommentPastedImages] = useState([])
  const [pendingCommentImages, setPendingCommentImages] = useState(null)
  const [retryingCommentImages, setRetryingCommentImages] = useState(false)
  const [editingCommentId, setEditingCommentId] = useState(null)
  const [editingCommentText, setEditingCommentText] = useState('')
  const [mitreInput, setMitreInput] = useState('')
  const [uploadFile, setUploadFile] = useState(null)
  const [uploadDescription, setUploadDescription] = useState('')
  const [uploadAnalystId, setUploadAnalystId] = useState('')
  const [uploadCommentId, setUploadCommentId] = useState('')
  const [attachmentPreviews, setAttachmentPreviews] = useState({})
  const [expandedAttachments, setExpandedAttachments] = useState(new Set())
  const [loadingPreviews, setLoadingPreviews] = useState({})
  const [lightboxImage, setLightboxImage] = useState(null) // { url, filename }
  const [pasteActive, setPasteActive] = useState(false)
  const [pasteUploading, setPasteUploading] = useState(false)
  
  // Inline editing states
  const [editingField, setEditingField] = useState(null)
  const [editValues, setEditValues] = useState({})
  const [handoffNote, setHandoffNote] = useState('')
  const [closureNote, setClosureNote] = useState('')
  const [securityOnionCoverage, setSecurityOnionCoverage] = useState({ status: 'not_checked', detail: 'Security Onion case lookup has not completed.' })
  const [tagInput, setTagInput] = useState('')
  
  // Attack map states
  const [showAttackMapEditor, setShowAttackMapEditor] = useState(false)
  const [attackMapExpanded, setAttackMapExpanded] = useState(false)
  const [attackMapEditorKey, setAttackMapEditorKey] = useState(0)
  const [showReport, setShowReport] = useState(false)
  
  // Load analysts
  const { data: analysts = [] } = useQuery({
    queryKey: ['analysts'],
    queryFn: async () => {
      const response = await api.get('/analysts?active_only=true');
      return response.data;
    }
  });
  
  const analystMap = useMemo(() => new Map(analysts.map(a => [a.id, a])), [analysts])
  
  const { data: investigation, isLoading, error, isError } = useQuery({
    queryKey: ['investigation', id],
    queryFn: () => getInvestigation(id),
  })
  
  const { data: comments = [] } = useQuery({
    queryKey: ['comments', id],
    queryFn: () => getComments(id),
  })

  const { data: attachments = [], isLoading: attachmentsLoading, isError: attachmentsError } = useQuery({
    queryKey: ['attachments', id],
    queryFn: () => getAttachments(id),
  })

  useEffect(() => {
    const match = location.hash.match(/^#(comment|attachment)-(\d+)$/)
    if (!match) {
      if (/^#field-(iocs|affected_systems|tags)$/.test(location.hash) && investigation) {
        requestAnimationFrame(() => document.getElementById(location.hash.slice(1))?.scrollIntoView({ block: 'center' }))
      }
      return
    }
    const records = match[1] === 'comment' ? comments : attachments
    if (!records.some(record => String(record.id) === match[2])) return
    requestAnimationFrame(() => document.getElementById(`${match[1]}-${match[2]}`)?.scrollIntoView({ block: 'center' }))
  }, [location.hash, comments, attachments, investigation])

  // T2.7: link-only IPAM matches for this investigation's IOCs
  const { data: ipamMatchData } = useQuery({
    queryKey: ['ipamMatches', id],
    queryFn: () => getInvestigationIpamMatches(id),
    enabled: !!id,
  })
  
  const { data: timelineData, isLoading: timelineLoading, isError: timelineError, refetch: refetchTimeline } = useQuery({
    queryKey: ['timeline', id],
    queryFn: () => getTimeline(id),
    enabled: !!id,
  })
  
  const timeline = timelineData?.events || []
  
  const deleteMutation = useMutation({
    mutationFn: deleteInvestigation,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['investigations'] })
      toast.success('Investigation deleted')
      navigate('/investigations')
    },
    onError: (error) => toast.error(error.message || 'Failed to delete investigation'),
  })
  
  const commentMutation = useMutation({
    mutationFn: createComment,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['comments', id] })
      queryClient.invalidateQueries({ queryKey: ['timeline', id] })
      setCommentText('')
      toast.success('Comment added')
    },
    onError: (error) => toast.error(error.message || 'Failed to add comment'),
  })

  const deleteCommentMutation = useMutation({
    mutationFn: (commentId) => deleteComment(commentId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['comments', id] })
      toast.success('Comment deleted')
    },
    onError: (error) => toast.error(error.message || 'Failed to delete comment'),
  })

  const editCommentMutation = useMutation({
    mutationFn: ({ commentId, text }) => updateComment(commentId, { comment: text }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['comments', id] })
      setEditingCommentId(null)
      setEditingCommentText('')
      toast.success('Comment updated')
    },
    onError: (error) => toast.error(error.message || 'Failed to update comment'),
  })
  
  const uploadMutation = useMutation({
    mutationFn: uploadAttachment,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['attachments', id] })
      setUploadFile(null)
      setUploadDescription('')
      setUploadAnalystId('')
      setUploadCommentId('')
      toast.success('File uploaded')
    },
    onError: (error) => toast.error(error.message || 'Failed to upload file'),
  })

  const deleteAttachmentMutation = useMutation({
    mutationFn: (attachmentId) => deleteAttachment(attachmentId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['attachments', id] })
      toast.success('Attachment deleted')
    },
    onError: (error) => toast.error(error.message || 'Failed to delete attachment'),
  })
  
  const updateMutation = useMutation({
    mutationFn: (updates) => updateInvestigation(updates),
    onSuccess: (saved, variables) => {
      queryClient.invalidateQueries({ queryKey: ['investigation', id] })
      queryClient.invalidateQueries({ queryKey: ['investigations'] })
      queryClient.invalidateQueries({ queryKey: ['timeline', id] })
      queryClient.invalidateQueries({ queryKey: ['comments', id] })
      setEditingField(null)
      setHandoffNote('')
      setClosureNote('')
      toast.success('Investigation updated')
      // The server maps technique IDs it finds in edited text. Say so, so a
      // technique that appears on the case is never a surprise.
      if (!('mitre_techniques' in (variables || {})) && Array.isArray(saved?.mitre_techniques)) {
        const before = new Set(investigation?.mitre_techniques || [])
        const added = saved.mitre_techniques.filter((technique) => !before.has(technique))
        if (added.length) {
          toast(`ATT&CK techniques found in the text and added: ${added.join(', ')}. Remove any that do not apply.`, { duration: 8000 })
        }
      }
    },
    onError: (error) => toast.error(error.message || 'Failed to update investigation'),
  })

  // Set when case text is edited, so IOC extraction can be offered for it.
  const [textChangedSinceExtract, setTextChangedSinceExtract] = useState(false)

  // AI: Extract IOCs from free text
  const [extractPreview, setExtractPreview] = useState(null)
  const [checkedIndicators, setCheckedIndicators] = useState(new Set())
  const extractMutation = useMutation({
    mutationFn: (text) => aiExtract(text),
    onSuccess: (data) => {
      const extracted = data?.extracted || {}
      const total = Object.values(extracted).reduce(
        (n, v) => n + (Array.isArray(v) ? v.length : 0), 0
      )
      if (total === 0) {
        toast('No new indicators found', { icon: 'i' })
        setExtractPreview(null)
        return
      }
      // A3: all indicators are checked by default; the analyst can uncheck
      // any before applying.
      const allKeys = new Set()
      Object.entries(extracted).forEach(([category, values]) => {
        if (Array.isArray(values)) {
          values.forEach((v) => allKeys.add(`${category}::${v}`))
        }
      })
      setCheckedIndicators(allKeys)
      setExtractPreview(extracted)
    },
    onError: (error) => toast.error(error.response?.data?.detail || error.message || 'Extraction failed'),
  })

  const toggleIndicator = (category, value) => {
    const key = `${category}::${value}`
    setCheckedIndicators((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  const runExtractIOCs = () => {
    if (!investigation) return
    const parts = [
      investigation.title, investigation.description,
      investigation.initial_findings, investigation.actions_taken,
      investigation.recommendations, investigation.affected_systems,
    ].filter(Boolean).join('\n\n')
    if (!parts.trim()) {
      toast('No text to extract from', { icon: 'i' })
      return
    }
    setTextChangedSinceExtract(false)
    extractMutation.mutate(parts)
  }

  const mergeExtractedIOCs = () => {
    if (!extractPreview || !investigation) return
    // A3: only apply indicators the analyst left checked.
    const selectedOnly = (category) =>
      (extractPreview[category] || []).filter((v) => checkedIndicators.has(`${category}::${v}`))
    const updates = {}

    // Merge IOCs (deduped via Set)
    let existing = {}
    try {
      existing = investigation.iocs
        ? (typeof investigation.iocs === 'string' ? JSON.parse(investigation.iocs) : investigation.iocs)
        : {}
    } catch { existing = {} }
    const mergeArr = (a, b) => Array.from(new Set([...(a || []), ...(b || [])]))
    const mergedIocs = {
      ip_addresses: mergeArr(existing.ip_addresses, selectedOnly('ip_addresses')),
      domains:      mergeArr(existing.domains,      selectedOnly('domains')),
      urls:         mergeArr(existing.urls,         selectedOnly('urls')),
      file_hashes:  mergeArr(existing.file_hashes,  selectedOnly('file_hashes')),
      emails:       mergeArr(existing.emails,       selectedOnly('emails')),
      other:        existing.other || [],
    }
    updates.iocs = mergedIocs

    const selectedMitre = selectedOnly('mitre_techniques')
    if (selectedMitre.length) {
      updates.mitre_techniques = mergeArr(investigation.mitre_techniques, selectedMitre)
    }
    const selectedTags = selectedOnly('tags')
    if (selectedTags.length) {
      updates.tags = mergeArr(investigation.tags, selectedTags)
    }

    updateMutation.mutate({ id: investigation.id, ...updates }, {
      onSuccess: () => {
        setExtractPreview(null)
        setCheckedIndicators(new Set())
        toast.success('Selected indicators merged')
      },
    })
  }
  
  // Initialize edit values
  useEffect(() => {
    if (investigation && !editingField) {
      setEditValues({
        title: investigation.title || '',
        description: investigation.description || '',
        analyst_id: investigation.analyst_id || null,
        status: investigation.status || 'Open',
        severity: investigation.severity || 'Medium',
        incident_type: investigation.incident_type || '',
        iocs: formatIOCData(investigation.iocs) || '',
        affected_systems: investigation.affected_systems || '',
        initial_findings: investigation.initial_findings || '',
        actions_taken: investigation.actions_taken || '',
        recommendations: investigation.recommendations || '',
        tags: investigation.tags || [],
        mitre_techniques: investigation.mitre_techniques || [],
        investigation_datetime: investigation.investigation_datetime ? investigation.investigation_datetime.slice(0, 16) : '',
        detection_datetime: investigation.detection_datetime ? investigation.detection_datetime.slice(0, 16) : ''
      })
    }
  }, [investigation, editingField])
  
  const confirm = useConfirm()

  const handleDelete = async () => {
    const ok = await confirm({
      title: 'Delete Investigation',
      message: 'Are you sure you want to delete this investigation? This action cannot be undone.',
      severity: 'danger',
      confirmLabel: 'Delete',
      typeToConfirm: 'delete'
    })
    if (ok) deleteMutation.mutate(id)
  }
  
  const formatIOCData = (data) => {
    if (!data) return ''
    if (typeof data === 'string') return data
    return iocsToString(data)
  }
  
  const startEdit = (field) => {
    // Prevent editing if investigation is locked
    if (investigation?.locked_for_editing) {
      toast.error('This investigation is locked for editing. Unlock it first to make changes.')
      return
    }
    updateMutation.reset()
    setEditingField(field)
    if (field === 'tags') setTagInput('')
  }
  
  const cancelEdit = () => {
    updateMutation.reset()
    if (investigation) {
      setEditValues({
        title: investigation.title || '',
        description: investigation.description || '',
        analyst_id: investigation.analyst_id || null,
        status: investigation.status || 'Open',
        severity: investigation.severity || 'Medium',
        incident_type: investigation.incident_type || '',
        iocs: formatIOCData(investigation.iocs) || '',
        affected_systems: investigation.affected_systems || '',
        initial_findings: investigation.initial_findings || '',
        actions_taken: investigation.actions_taken || '',
        recommendations: investigation.recommendations || '',
        tags: investigation.tags || [],
        mitre_techniques: investigation.mitre_techniques || [],
        investigation_datetime: investigation.investigation_datetime ? investigation.investigation_datetime.slice(0, 16) : '',
        detection_datetime: investigation.detection_datetime ? investigation.detection_datetime.slice(0, 16) : ''
      })
    }
    setEditingField(null)
    setTagInput('')
    setHandoffNote('')
    setClosureNote('')
  }
  
  const saveField = () => {
    if (!investigation?.id) {
      toast.error('Investigation ID not found')
      return
    }
    
    if (!editingField) {
      toast.error('No field is being edited')
      return
    }
    
    if (!user) {
      toast.error('You must be logged in to make changes')
      return
    }
    
    // Only send the field being edited
    const updates = {}
    let fieldValue = editValues[editingField]
    
    // Parse IOCs if editing IOCs field (IOCs are stored as Dict)
    if (editingField === 'iocs') {
      fieldValue = fieldValue ? parseIOCs(fieldValue) : null
    }
    
    // Convert empty analyst_id to null (must be int or null, not empty string)
    else if (editingField === 'analyst_id') {
      fieldValue = fieldValue ? parseInt(fieldValue) : null
    }
    
    // Convert empty strings to null for optional text fields
    else if (['description', 'affected_systems', 'initial_findings', 'actions_taken', 'recommendations'].includes(editingField) && fieldValue === '') {
      fieldValue = null
    }

    // Convert datetime-local value to ISO string (add :00 seconds if needed)
    else if (['investigation_datetime', 'detection_datetime'].includes(editingField)) {
      fieldValue = fieldValue ? `${fieldValue}:00` : null
    }
    
    updates[editingField] = fieldValue
    if (editingField === 'analyst_id' && fieldValue && handoffNote.trim()) updates.handoff_note = handoffNote.trim()
    if (editingField === 'status' && closureNote.trim() && ['Closed', 'False Positive', 'Confirmed Detection', 'Resolved'].includes(fieldValue)) {
      updates.closure_note = closureNote.trim()
    }
    
    const editedTextField = ['description', 'affected_systems', 'initial_findings', 'actions_taken', 'recommendations'].includes(editingField)
    updateMutation.mutate({ id: investigation.id, ...updates }, {
      onSuccess: () => { if (editedTextField && fieldValue) setTextChangedSinceExtract(true) },
    })
  }
  
  const handleTagAdd = (e) => {
    if ((e.key === 'Enter' || e.key === ' ' || e.key === ',') && tagInput.trim()) {
      e.preventDefault()
      const newTag = tagInput.trim()
      if (!editValues.tags.includes(newTag)) {
        setEditValues(prev => ({ ...prev, tags: [...prev.tags, newTag] }))
      } else {
        toast('Tag already exists', { icon: '⚠️' })
      }
      setTagInput('')
    }
  }
  
  const removeTag = (tagToRemove) => {
    setEditValues(prev => ({ ...prev, tags: prev.tags.filter(tag => tag !== tagToRemove) }))
  }

  const handleMitreAdd = (e) => {
    if ((e.key === 'Enter' || e.key === ' ' || e.key === ',') && mitreInput.trim()) {
      e.preventDefault()
      const tid = mitreInput.trim().toUpperCase()
      if (!editValues.mitre_techniques.includes(tid)) {
        setEditValues(prev => ({ ...prev, mitre_techniques: [...prev.mitre_techniques, tid] }))
      }
      setMitreInput('')
    }
  }

  const removeMitreTechnique = (tid) => {
    setEditValues(prev => ({ ...prev, mitre_techniques: prev.mitre_techniques.filter(t => t !== tid) }))
  }
  
  const uploadCommentImages = async (commentId, files, description) => {
    setRetryingCommentImages(true)
    try {
      const results = await Promise.allSettled(files.map(file => uploadAttachment({
        investigationId: id,
        file,
        uploaded_by: user.name,
        uploaded_by_id: user.analyst_id,
        comment_id: commentId,
        description,
      })))
      const failed = files.filter((_, index) => results[index].status === 'rejected')
      const failures = results.flatMap((result, index) => result.status === 'rejected'
        ? [{ name: files[index].name, message: result.reason?.response?.data?.detail || result.reason?.message || 'Upload failed' }]
        : [])
      setPendingCommentImages(failed.length ? { commentId, files: failed, description, failures } : null)
      queryClient.invalidateQueries({ queryKey: ['attachments', id] })
      queryClient.invalidateQueries({ queryKey: ['timeline', id] })
      if (failed.length) toast.error(`Comment saved, but ${failed.length} image upload(s) could not be confirmed.`)
      else toast.success('Comment images uploaded')
    } finally {
      setRetryingCommentImages(false)
    }
  }

  const handleAddComment = async (e) => {
    e.preventDefault()
    if (pendingCommentImages || retryingCommentImages) {
      toast.error('Retry or discard the previous comment images first.')
      return
    }
    if (!commentText.trim()) {
      toast.error('Comment cannot be empty')
      return
    }
    
    if (!user) {
      toast.error('You must be logged in to add comments')
      return
    }
    
    try {
      // Add the comment first and wait for it to complete
      const created = await commentMutation.mutateAsync({
        investigationId: id, 
        analyst: user.name,
        analyst_id: user.analyst_id,
        comment_type: 'update',
        text: commentText 
      })
      
      // Upload any pasted images after comment is successfully created
      if (commentPastedImages.length > 0) {
        if (!created?.id) throw new Error('Comment was saved but its ID was not returned; images were not uploaded.')
        const files = commentPastedImages
        setCommentPastedImages([])
        await uploadCommentImages(created.id, files, `Image attached to comment: ${commentText.substring(0, 50)}`)
      }
    } catch (error) {
      toast.error(error.message || 'Failed to add comment')
    }
  }
  
  const handleCommentPaste = (e) => {
    const items = e.clipboardData?.items
    if (!items) return
    
    for (let i = 0; i < items.length; i++) {
      const item = items[i]
      
      // Check if the item is an image
      if (item.type.indexOf('image') !== -1) {
        const blob = item.getAsFile()
        if (blob) {
          const timestamp = new Date().getTime()
          const file = new File([blob], `comment-image-${timestamp}.png`, { type: blob.type })
          setCommentPastedImages(prev => [...prev, file])
          toast.success('Image pasted! It will be uploaded with your comment.')
        }
      }
    }
  }
  
  // File upload size limit (50MB - matches backend)
  const MAX_FILE_SIZE = 50 * 1024 * 1024  // 50MB in bytes
  
  const handleUpload = (e) => {
    e.preventDefault()
    if (uploadFile && uploadAnalystId) {
      // Validate file size before upload
      if (uploadFile.size > MAX_FILE_SIZE) {
        toast.error(`File too large. Maximum size is ${MAX_FILE_SIZE / (1024 * 1024)}MB. Your file is ${(uploadFile.size / (1024 * 1024)).toFixed(2)}MB.`)
        return
      }
      
      const selectedAnalyst = analystMap.get(parseInt(uploadAnalystId))
      const analystName = selectedAnalyst ? getAnalystName(selectedAnalyst) : 'Unknown'
      uploadMutation.mutate({ 
        investigationId: id, 
        file: uploadFile,
        uploaded_by: analystName,
        uploaded_by_id: parseInt(uploadAnalystId),
        comment_id: uploadCommentId ? Number(uploadCommentId) : undefined,
        description: uploadDescription 
      })
    } else if (!uploadAnalystId) {
      toast.error('Please select an analyst')
    }
  }
  
  const handlePaste = async (e) => {
    e.preventDefault()
    
    if (!uploadAnalystId) {
      toast.error('Please select an analyst first')
      return
    }
    
    if (pasteUploading) {
      toast.error('Please wait for the current upload to complete')
      return
    }
    
    const items = e.clipboardData?.items
    if (!items || items.length === 0) {
      toast.error('No content found in clipboard')
      return
    }
    
    setPasteUploading(true)
    const selectedAnalyst = analystMap.get(parseInt(uploadAnalystId))
    const analystName = selectedAnalyst ? getAnalystName(selectedAnalyst) : 'Unknown'
    
    const uploadPromises = []
    
    for (let i = 0; i < items.length; i++) {
      const item = items[i]
      
      // Handle images
      if (item.type.indexOf('image') !== -1) {
        const blob = item.getAsFile()
        if (blob) {
          // Validate file size
          if (blob.size > MAX_FILE_SIZE) {
            toast.error(`Pasted image too large. Maximum size is ${MAX_FILE_SIZE / (1024 * 1024)}MB.`)
            continue
          }
          
          const timestamp = new Date().getTime()
          const file = new File([blob], `pasted-image-${timestamp}.png`, { type: blob.type })
          
          uploadPromises.push(
            uploadMutation.mutateAsync({ 
              investigationId: id, 
              file: file,
              uploaded_by: analystName,
              uploaded_by_id: parseInt(uploadAnalystId),
              comment_id: uploadCommentId ? Number(uploadCommentId) : undefined,
              description: 'Pasted from clipboard'
            }).then(() => {
              toast.success('Image pasted and uploaded successfully')
            }).catch(error => {
              toast.error('Failed to upload pasted image')
            })
          )
        }
      }
      // Handle files
      else if (item.kind === 'file') {
        const file = item.getAsFile()
        if (file) {
          // Validate file size
          if (file.size > MAX_FILE_SIZE) {
            toast.error(`Pasted file "${file.name}" too large. Maximum size is ${MAX_FILE_SIZE / (1024 * 1024)}MB.`)
            continue
          }
          
          uploadPromises.push(
            uploadMutation.mutateAsync({ 
              investigationId: id, 
              file: file,
              uploaded_by: analystName,
              uploaded_by_id: parseInt(uploadAnalystId),
              comment_id: uploadCommentId ? Number(uploadCommentId) : undefined,
              description: 'Pasted from clipboard'
            }).then(() => {
              toast.success(`File "${file.name}" pasted and uploaded successfully`)
            }).catch(error => {
              toast.error(`Failed to upload pasted file "${file.name}"`)
            })
          )
        }
      }
    }
    
    if (uploadPromises.length === 0) {
      toast.error('No valid files or images found in clipboard')
      setPasteUploading(false)
      return
    }
    
    try {
      await Promise.all(uploadPromises)
    } finally {
      setPasteUploading(false)
    }
  }
  
  const handleDownload = async (attachmentId, filename) => {
    try {
      const response = await downloadAttachment(attachmentId)
      const url = window.URL.createObjectURL(response.data)
      const link = document.createElement('a')
      link.href = url
      link.setAttribute('download', filename)
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.URL.revokeObjectURL(url)
      toast.success('File downloaded')
    } catch (error) {
      toast.error(error.message || 'Failed to download file')
    }
  }
  
  // P1: Lazy-load attachment previews via IntersectionObserver instead of loading all at once
  const attachmentObserverRefs = useRef({})
  const observerRef = useRef(null)
  
  useEffect(() => {
    if (!attachments || attachments.length === 0) return
    
    observerRef.current = new IntersectionObserver((entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          const attId = entry.target.dataset.attachmentId
          const att = attachments.find(a => String(a.id) === attId)
          if (att && !attachmentPreviews[att.id] && !loadingPreviews[att.id]) {
            loadAttachmentPreview(att)
          }
          observerRef.current?.unobserve(entry.target)
        }
      })
    }, { rootMargin: '200px' }) // Start loading 200px before visible
    
    // Observe all attachment cards
    Object.values(attachmentObserverRefs.current).forEach(el => {
      if (el) observerRef.current.observe(el)
    })
    
    return () => observerRef.current?.disconnect()
  }, [attachments])
  
  // Eagerly load previews for images attached to comments (they may be off-screen
  // in the Attachments section, so the IntersectionObserver won't trigger for them)
  const loadedCommentPreviewsRef = useRef(new Set())
  useEffect(() => {
    if (!comments || !attachments || attachments.length === 0) return
    const imageExts = ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg', 'tiff', 'ico']
    
    comments.forEach(c => {
      if (!c) return
      const relatedAtts = attachments.filter(att => att.comment_id != null && String(att.comment_id) === String(c.id))
      relatedAtts.forEach(att => {
        const ext = att.filename.split('.').pop().toLowerCase()
        if (imageExts.includes(ext) && !loadedCommentPreviewsRef.current.has(att.id)) {
          loadedCommentPreviewsRef.current.add(att.id)
          // Defer to avoid calling during render cycle
          setTimeout(() => {
            setLoadingPreviews(prev => {
              if (prev[att.id]) return prev // already loading
              return { ...prev, [att.id]: true }
            })
            downloadAttachment(att.id).then(response => {
              const imageUrl = URL.createObjectURL(response.data)
              setAttachmentPreviews(prev => ({ ...prev, [att.id]: { type: 'image', url: imageUrl } }))
            }).catch(err => {
              setAttachmentPreviews(prev => ({ ...prev, [att.id]: { type: 'error', error: err.message } }))
            }).finally(() => {
              setLoadingPreviews(prev => ({ ...prev, [att.id]: false }))
            })
          }, 0)
        }
      })
    })
  }, [comments, attachments])

  // Cleanup URLs on unmount
  const previewsRef = useRef(attachmentPreviews)
  useEffect(() => {
    previewsRef.current = attachmentPreviews
  }, [attachmentPreviews])
  useEffect(() => {
    return () => {
      Object.values(previewsRef.current).forEach(preview => {
        if (preview.type === 'image' && preview.url) {
          URL.revokeObjectURL(preview.url)
        }
      })
    }
  }, [])
  
  const loadAttachmentPreview = async (attachment) => {
    setLoadingPreviews(prev => ({ ...prev, [attachment.id]: true }))
    
    try {
      const response = await downloadAttachment(attachment.id)
      const blob = response.data // Already a Blob with correct MIME type from responseType: 'blob'
      const fileExtension = attachment.filename.split('.').pop().toLowerCase()
      
      const imageTypes = ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg', 'tiff', 'ico']
      const textTypes = ['txt', 'log', 'json', 'xml', 'csv', 'md', 'yaml', 'yml', 'html', 'htm', 'py', 'js', 'ts', 'sh', 'bat', 'ps1', 'eml']
      
      if (fileExtension === 'vsdx') {
        // Render Visio diagrams server-side to SVG
        try {
          const visio = await getVisioPages(attachment.id)
          setAttachmentPreviews(prev => ({
            ...prev,
            [attachment.id]: {
              type: 'visio',
              fileType: fileExtension,
              pages: visio?.pages || [],
              currentPage: 0,
            },
          }))
        } catch (visioErr) {
          setAttachmentPreviews(prev => ({
            ...prev,
            [attachment.id]: {
              type: 'binary',
              fileType: fileExtension,
              error: visioErr?.response?.data?.detail || visioErr?.message || 'Failed to render Visio',
            },
          }))
        }
      } else if (fileExtension === 'vsd') {
        // Legacy binary Visio not supported by the parser
        setAttachmentPreviews(prev => ({ ...prev, [attachment.id]: { type: 'binary', fileType: fileExtension } }))
      } else if (imageTypes.includes(fileExtension)) {
        const imageUrl = URL.createObjectURL(blob)
        setAttachmentPreviews(prev => ({ ...prev, [attachment.id]: { type: 'image', url: imageUrl } }))
      } else if (textTypes.includes(fileExtension)) {
        const text = await blob.text()
        setAttachmentPreviews(prev => ({ ...prev, [attachment.id]: { type: 'text', content: text, fileType: fileExtension } }))
      } else {
        setAttachmentPreviews(prev => ({ ...prev, [attachment.id]: { type: 'binary', fileType: fileExtension } }))
      }
    } catch (error) {
      setAttachmentPreviews(prev => ({ ...prev, [attachment.id]: { type: 'error', error: error.message } }))
    } finally {
      setLoadingPreviews(prev => ({ ...prev, [attachment.id]: false }))
    }
  }
  
  const toggleAttachmentExpansion = (attachmentId) => {
    setExpandedAttachments(prev => {
      const newSet = new Set(prev)
      if (newSet.has(attachmentId)) {
        newSet.delete(attachmentId)
      } else {
        newSet.add(attachmentId)
      }
      return newSet
    })
  }
  
  // Helper to find attachments related to a comment
  const getCommentAttachments = (comment) => {
    if (!attachments || !comment) return []
    
    return attachments.filter(att => att.comment_id != null && String(att.comment_id) === String(comment.id))
  }

  // --- AI Image Analysis inline component ---
  const ImageAnalyzeButton = ({ attachmentId, filename }) => {
    const [analyzing, setAnalyzing] = useState(false)
    const [analysis, setAnalysis] = useState(null)
    const [analysisExpanded, setAnalysisExpanded] = useState(true)

    const handleAnalyze = async () => {
      setAnalyzing(true)
      setAnalysis(null)
      try {
        const result = await aiAnalyzeImage(attachmentId)
        setAnalysis(result)
      } catch (err) {
        const msg = err.response?.data?.detail || err.message || 'Analysis failed'
        toast.error(`AI image analysis failed: ${msg}`)
        setAnalysis({ error: msg })
      } finally {
        setAnalyzing(false)
      }
    }

    return (
      <div className="mt-2">
        {!analysis && !analyzing && (
          <button
            onClick={handleAnalyze}
            disabled={!aiEnabled}
            className={`flex items-center gap-1.5 text-xs transition-colors ${
              !aiEnabled ? 'text-gray-500 opacity-50 cursor-not-allowed' : 'text-purple-400 hover:text-purple-300'
            }`}
            title={!aiEnabled ? 'AI features are disabled by administrator' : 'Analyze this image with AI vision'}
          >
            <FiCpu size={13} />
            <span>{!aiEnabled ? 'AI Off' : 'AI Analyze Image'}</span>
          </button>
        )}
        {analyzing && (
          <div className="flex items-center gap-2 text-xs text-purple-400">
            <div className="animate-spin"><FiCpu size={13} /></div>
            <span>Analyzing {filename}...</span>
          </div>
        )}
        {analysis && !analysis.error && (
          <div className="mt-1 border border-purple-500/20 rounded-lg overflow-hidden">
            <button
              onClick={() => setAnalysisExpanded(!analysisExpanded)}
              className="flex items-center gap-2 w-full px-3 py-1.5 bg-purple-500/10 text-left hover:bg-purple-500/15 transition-colors"
            >
              <FiCpu size={13} className="text-purple-400" />
              <span className="text-xs font-medium text-purple-300 flex-1">AI Image Analysis</span>
              <span className="text-xs dark:text-gray-500 text-gray-400">{analysis.vision_model} • {analysis.image_size_kb} KB</span>
              {analysisExpanded ? <FiChevronDown size={12} className="text-gray-500" /> : <FiChevronRight size={12} className="text-gray-500" />}
            </button>
            {analysisExpanded && (
              <div className="px-3 py-2 text-sm dark:text-gray-300 text-gray-700 whitespace-pre-wrap leading-relaxed dark:bg-[#0a0a0a] bg-gray-50 max-h-64 overflow-y-auto border-t border-purple-500/20">
                {analysis.analysis}
              </div>
            )}
          </div>
        )}
        {analysis && analysis.error && (
          <div className="mt-1 text-xs text-red-400 flex items-center gap-1">
            <span>{analysis.error}</span>
            <button onClick={handleAnalyze} className="underline hover:text-red-300 ml-1">Retry</button>
          </div>
        )}
      </div>
    )
  }
  
  const renderAttachmentPreview = (attachment) => {
    const loading = loadingPreviews[attachment.id]
    const preview = attachmentPreviews[attachment.id]
    
    if (loading) {
      return (
        <div className="mt-3 border-t border-gray-200 dark:border-[#2a2a2a] pt-3">
          <div className="bg-gray-100 dark:bg-gray-800/50 p-4 rounded text-center">
            <div className="loading-spinner mx-auto mb-2"></div>
            <p className="text-sm dark:text-gray-400 text-gray-600">Loading preview...</p>
          </div>
        </div>
      )
    }
    
    if (!preview) return null
    
    if (preview.type === 'error') {
      return (
        <div className="mt-3 border-t border-[#2a2a2a] pt-3">
          <div className="bg-red-900/20 p-4 rounded text-center">
            <p className="text-sm text-red-400">Failed to load preview</p>
          </div>
        </div>
      )
    }
    
    const isExpanded = expandedAttachments.has(attachment.id)
    
    if (preview.type === 'image') {
      return (
        <div className="mt-3 border-t border-[#2a2a2a] pt-3">
          <img src={preview.url} alt={attachment.filename}
            className="max-w-full h-auto rounded-lg max-h-96 object-contain cursor-pointer hover:opacity-80 transition-opacity"
            onClick={() => setLightboxImage({ url: preview.url, filename: attachment.filename })}
            title="Click to enlarge" />
          <ImageAnalyzeButton attachmentId={attachment.id} filename={attachment.filename} />
        </div>
      )
    }
    
    if (preview.type === 'visio') {
      const pages = preview.pages || []
      const idx = Math.min(preview.currentPage || 0, Math.max(0, pages.length - 1))
      const page = pages[idx]
      if (!pages.length || !page) {
        return (
          <div className="mt-3 border-t border-gray-200 dark:border-[#2a2a2a] pt-3">
            <div className="bg-gray-100 dark:bg-gray-800/50 p-4 rounded text-center">
              <p className="text-sm dark:text-gray-300 text-gray-700">Visio file has no renderable pages.</p>
            </div>
          </div>
        )
      }
      const setPage = (newIdx) => {
        setAttachmentPreviews(prev => ({
          ...prev,
          [attachment.id]: { ...prev[attachment.id], currentPage: newIdx },
        }))
      }
      return (
        <div className="mt-3 border-t border-gray-200 dark:border-[#2a2a2a] pt-3">
          {pages.length > 1 && (
            <div className="flex items-center justify-between mb-2 gap-2 flex-wrap">
              <span className="text-xs font-medium dark:text-gray-300 text-gray-700">
                Visio &mdash; Page {idx + 1} of {pages.length}: <span className="text-teal-500">{page.name}</span>
              </span>
              <select
                value={idx}
                onChange={(e) => setPage(parseInt(e.target.value, 10))}
                className="text-xs px-2 py-1 rounded border bg-white dark:bg-[#1a1a1a] dark:border-[#333] dark:text-gray-200"
              >
                {pages.map((p, i) => (
                  <option key={p.index ?? i} value={i}>{i + 1}. {p.name}</option>
                ))}
              </select>
            </div>
          )}
          <div
            className="bg-white dark:bg-[#0d0d0d] border border-gray-200 dark:border-[#333] rounded p-2 overflow-auto max-h-[600px]"
            // eslint-disable-next-line react/no-danger
            dangerouslySetInnerHTML={{ __html: page.svg }}
          />
          <p className="mt-2 text-[10px] text-gray-500 italic">
            Best-effort render of Visio shapes and connectors. For full fidelity, download the file.
          </p>
        </div>
      )
    }
    
    if (preview.type === 'text') {
      return (
        <div className="mt-3 border-t border-gray-200 dark:border-[#2a2a2a] pt-3">
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm font-medium dark:text-gray-300 text-gray-700">
              <FiFileText className="inline mr-1" />
              Content Preview ({preview.fileType.toUpperCase()})
            </span>
            <button onClick={() => toggleAttachmentExpansion(attachment.id)} className="text-xs text-teal-500 hover:text-teal-400">
              {isExpanded ? 'Collapse' : 'Expand'}
            </button>
          </div>
          <pre className={`bg-gray-100 dark:bg-black p-3 rounded text-xs overflow-x-auto dark:text-gray-300 text-gray-700 ${isExpanded ? 'max-h-none' : 'max-h-40'} overflow-y-auto`}>
            {preview.content}
          </pre>
        </div>
      )
    }
    
    if (preview.type === 'binary') {
      const fileType = preview.fileType
      // Determine icon and label based on file type
      let icon = <FiFileText className="mx-auto text-gray-400 mb-2" size={32} />
      let label = `${fileType.toUpperCase()} Document`
      
      if (fileType === 'pdf') {
        icon = <FiFileText className="mx-auto text-red-400 mb-2" size={32} />
        label = 'PDF Document'
      } else if (['xls', 'xlsx'].includes(fileType)) {
        icon = <FiFileText className="mx-auto text-green-500 mb-2" size={32} />
        label = 'Excel Spreadsheet'
      } else if (['doc', 'docx'].includes(fileType)) {
        icon = <FiFileText className="mx-auto text-blue-500 mb-2" size={32} />
        label = 'Word Document'
      } else if (['ppt', 'pptx'].includes(fileType)) {
        icon = <FiFileText className="mx-auto text-orange-500 mb-2" size={32} />
        label = 'PowerPoint Presentation'
      } else if (['zip', 'tar', 'gz', '7z', 'rar'].includes(fileType)) {
        icon = <FiFileText className="mx-auto text-yellow-500 mb-2" size={32} />
        label = `${fileType.toUpperCase()} Archive`
      } else if (['pcap', 'pcapng', 'evtx'].includes(fileType)) {
        icon = <FiFileText className="mx-auto text-purple-400 mb-2" size={32} />
        label = `${fileType.toUpperCase()} Capture/Log`
      } else if (['vsdx', 'vsd'].includes(fileType)) {
        icon = <FiFileText className="mx-auto text-indigo-400 mb-2" size={32} />
        label = `Visio Diagram (.${fileType})`
      }
      
      return (
        <div className="mt-3 border-t border-gray-200 dark:border-[#2a2a2a] pt-3">
          <div className="bg-gray-100 dark:bg-gray-800/50 p-4 rounded text-center">
            {icon}
            <p className="text-sm dark:text-gray-300 text-gray-700 font-medium mb-1">
              {label}
            </p>
            <p className="text-xs dark:text-gray-400 text-gray-600">
              {preview.error
                ? `Preview failed: ${preview.error}`
                : fileType === 'vsd'
                  ? 'Legacy .vsd preview not supported. Please re-save as .vsdx.'
                  : 'Preview not available - Click download button to view'}
            </p>
          </div>
        </div>
      )
    }
    
    return null
  }
  
  if (isLoading) return <div className="flex items-center justify-center h-64"><div className="loading-spinner"></div></div>
  if (isError) return <div className="card text-center"><p className="text-red-600 text-xl mb-2">Error loading investigation</p><p className="text-gray-600 mb-4">{error?.message || 'Unknown error'}</p><button onClick={() => navigate('/investigations')} className="btn-primary">Back to Investigations</button></div>
  if (!investigation) return <div className="card text-center"><p className="text-red-600 text-xl">Investigation not found</p><button onClick={() => navigate('/investigations')} className="btn-primary mt-4">Back to Investigations</button></div>
  
  return (
    <div className="min-h-screen">
      <div className="space-y-6 px-4 py-4">
        <LinkRecordToMission kind="investigations" recordId={id} origin={investigation.origin_mission_id} />
        {new URLSearchParams(location.search).get('pivot') && (
          <div className="rounded border dark:border-teal-700 border-teal-300 p-3 text-sm dark:text-teal-300 text-teal-700">
            Correlation context: {new URLSearchParams(location.search).get('pivot_type')} — {new URLSearchParams(location.search).get('pivot')}
          </div>
        )}
        {/* Lock Status Warning Banners */}
        {(investigation?.locked_for_editing || investigation?.locked_for_deletion) && (
          <div className="space-y-2">
            {investigation?.locked_for_editing && (
              <div className="bg-red-50 dark:bg-red-900/20 border-l-4 border-red-500 p-4 rounded-r-lg flex items-start gap-3">
                <FiLock className="text-red-600 dark:text-red-400 mt-0.5 flex-shrink-0" size={20} />
                <div>
                  <h4 className="text-red-800 dark:text-red-300 font-semibold">Investigation Locked for Editing</h4>
                  <p className="text-red-700 dark:text-red-400 text-sm mt-1">
                    This investigation is locked and cannot be modified. Contact an administrator to unlock it.
                  </p>
                </div>
              </div>
            )}
            {investigation?.locked_for_deletion && (
              <div className="bg-amber-50 dark:bg-amber-900/20 border-l-4 border-amber-500 p-4 rounded-r-lg flex items-start gap-3">
                <FiLock className="text-amber-600 dark:text-amber-400 mt-0.5 flex-shrink-0" size={20} />
                <div>
                  <h4 className="text-amber-800 dark:text-amber-300 font-semibold">Investigation Protected from Deletion</h4>
                  <p className="text-amber-700 dark:text-amber-400 text-sm mt-1">
                    This investigation is protected and cannot be deleted. Contact an administrator to remove protection.
                  </p>
                </div>
              </div>
            )}
          </div>
        )}
        
        {/* Enhanced Header with Visual Hierarchy */}
        <div className="flex items-start justify-between mb-6">
          <div className="flex-1">
            <div className="flex items-center gap-3 mb-2">
              <button onClick={() => navigate('/investigations')} className="btn-secondary text-sm">
                <FiArrowLeft className="inline mr-1" size={14} />Back
              </button>
              
              {/* Status Badge */}
              <span className={`px-3 py-1 rounded-full text-xs font-semibold uppercase tracking-wider ${
                investigation?.status === 'Open' ? 'bg-blue-500/20 text-blue-600 dark:text-blue-400' :
                investigation?.status === 'In Progress' ? 'bg-teal-500/20 text-teal-600 dark:text-teal-400' :
                investigation?.status === 'Resolved' ? 'bg-green-500/20 text-green-600 dark:text-green-400' :
                investigation?.status === 'Confirmed Detection' ? 'bg-green-600/20 text-green-700 dark:text-green-300' :
                investigation?.status === 'False Positive' ? 'bg-orange-500/20 text-orange-600 dark:text-orange-400' :
                investigation?.status === 'Requires Additional Support' ? 'bg-purple-500/20 text-purple-600 dark:text-purple-400' :
                'bg-gray-500/20 text-gray-600 dark:text-gray-400'
              }`}>
                {investigation?.status || 'Unknown'}
              </span>
              
              {/* Severity Badge */}
              <span className={`px-3 py-1 rounded-full text-xs font-semibold uppercase tracking-wider ${
                investigation?.severity === 'Critical' ? 'bg-red-500/20 text-red-600 dark:text-red-400' :
                investigation?.severity === 'High' ? 'bg-orange-500/20 text-orange-600 dark:text-orange-400' :
                investigation?.severity === 'Medium' ? 'bg-yellow-500/20 text-yellow-600 dark:text-yellow-400' :
                'bg-gray-500/20 text-gray-600 dark:text-gray-400'
              }`}>
                {investigation?.severity || 'Unknown'} Priority
              </span>
              
              {/* Lock Status Badges */}
              {investigation?.locked_for_editing && (
                <span className="inline-flex items-center gap-1 px-3 py-1 bg-red-100 dark:bg-red-900/30 text-red-700 dark:text-red-400 rounded-full text-xs font-medium">
                  <FiLock size={12} />
                  Locked
                </span>
              )}
              {investigation?.locked_for_deletion && (
                <span className="inline-flex items-center gap-1 px-3 py-1 bg-amber-100 dark:bg-amber-900/30 text-amber-700 dark:text-amber-400 rounded-full text-xs font-medium">
                  <FiLock size={12} />
                  Protected
                </span>
              )}
            </div>
            
            <h2 className="text-2xl font-bold dark:text-white text-gray-900 mb-1">{investigation.title || `Investigation #${id}`}</h2>
            <p className="text-sm dark:text-gray-400 text-gray-600">
              Investigation #{id} • {investigation?.incident_type || 'Type not specified'} • Created {investigation?.created_at ? format(new Date(investigation.created_at), 'MMM d, yyyy') : 'Unknown'}
              {investigation?.analyst && ` • Assigned to ${investigation.analyst}`}
            </p>
          </div>
          
          {/* Knowledge Graph Mini Preview */}
          <div className="relative w-[240px] h-[180px] rounded-lg border overflow-hidden dark:border-gray-700 border-gray-300 dark:bg-[#1a1a1a] bg-white shadow-lg ml-6">
            <InvestigationGraphPreview 
              investigationId={id} 
              isDarkMode={document.documentElement.classList.contains('dark')}
            />
          </div>
        </div>
        
        {/* Action Bar */}
        <div className="flex flex-wrap items-center gap-3 pb-6 border-b dark:border-gray-700 border-gray-200 mb-6">
          <button 
            onClick={() => navigate(`/investigations/${id}/edit`)} 
            className="btn-primary flex items-center gap-2 text-sm"
            disabled={investigation?.locked_for_editing}
          >
            <FiEdit size={16} />Edit Details
          </button>
          <button 
            onClick={() => navigate(`/investigations/${id}/timeline`)} 
            className="btn-secondary flex items-center gap-2 text-sm"
          >
            <FiClock size={16} />View Timeline
          </button>
          <details className="relative">
            <summary className="btn-secondary cursor-pointer text-sm">More actions</summary>
            <div className="absolute left-0 top-full z-30 mt-1 min-w-[190px] rounded-lg border dark:border-gray-700 border-gray-200 dark:bg-[#1a1a1a] bg-white p-2 shadow-lg">
              <button onClick={() => navigate(`/knowledge-graph?center_type=investigation&center_id=${id}&depth=2`)} className="w-full text-left px-3 py-2 text-sm hover:bg-gray-500/10"><FiShare2 className="inline mr-2" />View in Graph</button>
              <button onClick={() => setShowAttackMapEditor(true)} className="w-full text-left px-3 py-2 text-sm hover:bg-gray-500/10"><FiCrosshair className="inline mr-2" />{investigation?.attack_map ? 'Edit Attack Map' : 'Create Attack Map'}</button>
              <button onClick={() => setShowReport(true)} className="w-full text-left px-3 py-2 text-sm hover:bg-gray-500/10"><FiFileText className="inline mr-2" />Generate Report</button>
            </div>
          </details>
          <button onClick={handleDelete} className="text-red-600 dark:text-red-400 hover:underline text-sm ml-auto flex items-center gap-1"
            disabled={investigation?.locked_for_deletion}
            title={investigation?.locked_for_deletion ? 'Investigation is protected from deletion' : 'Delete investigation'}>
            <FiTrash2 size={16} />Delete
          </button>
        </div>
        
        {/* Attack Map Preview */}
        {investigation?.attack_map && investigation.attack_map.nodes?.length > 0 && (
          <div className="card mb-6">
            <button
              onClick={() => setAttackMapExpanded(!attackMapExpanded)}
              className="w-full flex items-center justify-between"
            >
              <h3 className="text-lg font-bold dark:text-white text-gray-900 flex items-center gap-2">
                <FiCrosshair className="text-teal-500" size={20} />
                Attack Map
                <span className="text-sm font-normal dark:text-gray-400 text-gray-500">({investigation.attack_map.nodes.length} devices, {investigation.attack_map.connections?.length || 0} connections)</span>
              </h3>
              <div className="flex items-center gap-2">
                <span className="text-xs dark:text-gray-400 text-gray-500">{attackMapExpanded ? 'Collapse' : 'Expand'}</span>
                {attackMapExpanded ? <FiChevronUp size={16} className="dark:text-gray-400 text-gray-500" /> : <FiChevronDown size={16} className="dark:text-gray-400 text-gray-500" />}
              </div>
            </button>
            {attackMapExpanded && (
              <div className="mt-4 border dark:border-[#2a2a2a] border-gray-200 rounded-lg overflow-hidden" style={{ height: 500 }}>
                <AttackMapEditor
                  key={`preview-${investigation.attack_map.revision ?? 0}`}
                  readOnly
                  investigationId={id}
                  initialData={investigation.attack_map}
                  comments={comments}
                  techniques={investigation.mitre_techniques || []}
                  onEdit={() => setShowAttackMapEditor(true)}
                />
              </div>
            )}
          </div>
        )}

        {/* Attack Map Editor Modal */}
        {showAttackMapEditor && createPortal(
          <div className="fixed inset-0 z-[9999] bg-black/80 flex flex-col">
            <AttackMapEditor
              key={attackMapEditorKey}
              investigationId={id}
              initialData={investigation?.attack_map || { nodes: [], connections: [] }}
              comments={comments}
              techniques={investigation?.mitre_techniques || []}
              onSave={async (mapData) => {
                // Errors go back to the editor, which reports them and keeps the unsaved state.
                const result = await saveAttackMap(id, mapData)
                queryClient.invalidateQueries({ queryKey: ['investigation', id] })
                return result
              }}
              onReload={async () => {
                await queryClient.cancelQueries({ queryKey: ['investigation', id] })
                const latest = await getInvestigation(id)
                queryClient.setQueryData(['investigation', id], latest)
                setAttackMapEditorKey(k => k + 1)
              }}
              onClose={() => setShowAttackMapEditor(false)}
            />
          </div>,
          document.body
        )}

        {/* Investigation Report Modal */}
        {showReport && (
          <InvestigationReport
            investigation={investigation}
            comments={comments}
            attachments={attachments}
            timeline={timeline}
            attachmentPreviews={attachmentPreviews}
            onClose={() => setShowReport(false)}
          />
        )}

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 space-y-6">
            <section className="card" aria-labelledby="case-overview">
              <h3 id="case-overview" className="font-semibold dark:text-white text-gray-900 text-lg mb-4">Case overview</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                <div>
                  <p className="font-medium dark:text-gray-400 text-gray-600 mb-1">Recorded findings</p>
                  <ScrollableText text={investigation.initial_findings || 'No findings recorded'} maxHeight={120} />
                </div>
                <div>
                  <p className="font-medium dark:text-gray-400 text-gray-600 mb-1">Recorded recommendations</p>
                  <ScrollableText text={investigation.recommendations || 'No recommendations recorded'} maxHeight={120} />
                </div>
              </div>
              <div className="mt-4 pt-3 border-t dark:border-gray-700 border-gray-200 text-sm" aria-live="polite">
                <p className="font-medium dark:text-gray-400 text-gray-600">Source coverage</p>
                <p className="mt-1">Security Onion: {({ matched: 'Matches', checked_no_match: 'Checked, no matches', failed: 'Failed', not_checked: 'Not checked / incomplete' })[securityOnionCoverage.status]}</p>
                <p className="dark:text-gray-400 text-gray-600">{securityOnionCoverage.detail}</p>
              </div>
            </section>
            <div className="card">
              <h3 className="font-semibold mb-6 dark:text-white text-gray-900 text-lg">Investigation Details</h3>
              <div className="space-y-6">
                <div className="group">
                  {editingField === 'title' ? (
                    <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                      <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Title</label>
                      <input
                        type="text"
                        value={editValues.title}
                        onChange={(e) => setEditValues(prev => ({ ...prev, title: e.target.value }))}
                        className="input-field"
                        autoFocus
                      />
                      <div className="flex gap-2">
                        <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                          <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                          <FiX size={14} />Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Title</label>
                        <p className="dark:text-white text-gray-900 text-lg font-medium">{investigation.title}</p>
                      </div>
                      <button onClick={() => startEdit('title')} aria-label="Edit title" title="Edit title" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    </div>
                  )}
                </div>
                <div className="group">
                  {editingField === 'description' ? (
                    <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                      <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Description</label>
                      <textarea
                        value={editValues.description}
                        onChange={(e) => setEditValues(prev => ({ ...prev, description: e.target.value }))}
                        className="textarea-field"
                        rows="4"
                        autoFocus
                      />
                      <div className="flex gap-2">
                        <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                          <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                          <FiX size={14} />Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Description</label>
                        {investigation.description ? (
                          <ScrollableText text={investigation.description} maxHeight={150} />
                        ) : (
                          <span className="text-sm dark:text-gray-400 text-gray-600">No description</span>
                        )}
                      </div>
                      <button onClick={() => startEdit('description')} aria-label="Edit description" title="Edit description" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    </div>
                  )}
                </div>
                <div className="group">
                  {editingField === 'incident_type' ? (
                    <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                      <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Incident Type</label>
                      <select
                        value={editValues.incident_type}
                        onChange={(e) => setEditValues(prev => ({ ...prev, incident_type: e.target.value }))}
                        className="select-field"
                        autoFocus
                      >
                        <option value="">Select type...</option>
                        <option value="Malware">Malware</option>
                        <option value="Phishing">Phishing</option>
                        <option value="Data Breach">Data Breach</option>
                        <option value="Data Exfiltration">Data Exfiltration</option>
                        <option value="Denial of Service">Denial of Service</option>
                        <option value="DDoS">DDoS</option>
                        <option value="Man-in-the-Middle (MitM)">Man-in-the-Middle (MitM)</option>
                        <option value="SQL Injection">SQL Injection</option>
                        <option value="Application Exploit">Application Exploit</option>
                        <option value="Exploit">Exploit</option>
                        <option value="Insider Threat">Insider Threat</option>
                        <option value="Unauthorized Access">Unauthorized Access</option>
                        <option value="Vulnerability">Vulnerability</option>
                        <option value="Password Attack">Password Attack</option>
                        <option value="Ransomware">Ransomware</option>
                        <option value="Command & Control (C2)">Command & Control (C2)</option>
                        <option value="Lateral Movement">Lateral Movement</option>
                        <option value="Privilege Escalation">Privilege Escalation</option>
                        <option value="Reconnaissance">Reconnaissance</option>
                        <option value="Weaponization">Weaponization</option>
                        <option value="Delivery">Delivery</option>
                        <option value="Exploitation">Exploitation</option>
                        <option value="Installation">Installation</option>
                        <option value="Actions on Objectives">Actions on Objectives</option>
                        <option value="Supply Chain">Supply Chain</option>
                        <option value="Social Engineering">Social Engineering</option>
                        <option value="Cryptojacking">Cryptojacking</option>
                        <option value="Intel">Intel</option>
                        <option value="Threat Actor">Threat Actor</option>
                        <option value="General Note">General Note</option>
                        <option value="OTHER">OTHER</option>
                      </select>
                      <div className="flex gap-2">
                        <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                          <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                          <FiX size={14} />Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Incident Type</label>
                        <p className="dark:text-white text-gray-900 font-medium">{investigation.incident_type || 'Not specified'}</p>
                      </div>
                      <button onClick={() => startEdit('incident_type')} aria-label="Edit incident type" title="Edit incident type" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    </div>
                  )}
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="group">
                    {editingField === 'analyst_id' ? (
                      <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Assigned Analyst</label>
                        <select
                          value={editValues.analyst_id || ''}
                          onChange={(e) => setEditValues(prev => ({ ...prev, analyst_id: e.target.value ? parseInt(e.target.value) : null }))}
                          className="select-field"
                          autoFocus
                        >
                          <option value="">Select analyst...</option>
                          {analysts.map(a => <option key={a.id} value={a.id}>{getAnalystName(a)}</option>)}
                        </select>
                        {editValues.analyst_id && String(editValues.analyst_id) !== String(investigation.analyst_id || '') && (
                          <div>
                            <label htmlFor="handoff-note" className="block text-sm mt-2">Handoff note (optional)</label>
                            <textarea id="handoff-note" value={handoffNote} onChange={(e) => setHandoffNote(e.target.value)}
                              className="textarea-field" rows={3} placeholder="Current state, next action, or urgency" />
                          </div>
                        )}
                        <div className="flex gap-2">
                          <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                            <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                          </button>
                          <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                            <FiX size={14} />Cancel
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex-1">
                          <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Assigned Analyst</label>
                          <div className="flex items-center gap-2 flex-wrap">
                            <p className="dark:text-white text-gray-900 font-medium">
                              {analystMap.get(investigation.analyst_id)
                                ? getAnalystName(analystMap.get(investigation.analyst_id))
                                : 'Not assigned'}
                            </p>
                            {investigation.assignment_status && investigation.analyst_id && (
                              <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold ${
                                investigation.assignment_status === 'accepted' 
                                  ? 'bg-green-500/20 text-green-600 dark:text-green-400 border border-green-500/30'
                                  : investigation.assignment_status === 'declined'
                                    ? 'bg-red-500/20 text-red-600 dark:text-red-400 border border-red-500/30'
                                    : 'bg-yellow-500/20 text-yellow-600 dark:text-yellow-400 border border-yellow-500/30'
                              }`}>
                                {investigation.assignment_status === 'accepted' && <FiCheck size={10} />}
                                {investigation.assignment_status === 'declined' && <FiX size={10} />}
                                {investigation.assignment_status === 'pending' && <FiClock size={10} />}
                                {investigation.assignment_status.charAt(0).toUpperCase() + investigation.assignment_status.slice(1)}
                              </span>
                            )}
                          </div>
                          {/* Accept/Decline buttons for the assigned analyst when status is pending */}
                          {investigation.assignment_status === 'pending' && 
                           user && investigation.analyst_id === user.analyst_id && (
                            <div className="flex gap-2 mt-2">
                              <button
                                onClick={async () => {
                                  try {
                                    await respondToAssignment(investigation.id, 'accept')
                                    queryClient.invalidateQueries({ queryKey: ['investigation', id] })
                                    queryClient.invalidateQueries({ queryKey: ['timeline', id] })
                                    toast.success('Assignment accepted')
                                  } catch (err) {
                                    toast.error('Failed to accept assignment')
                                  }
                                }}
                                className="flex items-center gap-1 px-3 py-1.5 bg-green-600 hover:bg-green-700 text-white text-xs font-semibold rounded-lg transition-colors"
                              >
                                <FiCheck size={12} /> Accept
                              </button>
                              <button
                                onClick={async () => {
                                  try {
                                    await respondToAssignment(investigation.id, 'decline')
                                    queryClient.invalidateQueries({ queryKey: ['investigation', id] })
                                    queryClient.invalidateQueries({ queryKey: ['timeline', id] })
                                    toast.success('Assignment declined')
                                  } catch (err) {
                                    toast.error('Failed to decline assignment')
                                  }
                                }}
                                className="flex items-center gap-1 px-3 py-1.5 bg-red-600 hover:bg-red-700 text-white text-xs font-semibold rounded-lg transition-colors"
                              >
                                <FiX size={12} /> Decline
                              </button>
                            </div>
                          )}
                        </div>
                        <button onClick={() => startEdit('analyst_id')} aria-label="Edit analyst" title="Edit analyst" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                          <FiEdit size={16} />
                        </button>
                      </div>
                    )}
                  </div>
                  <div className="group">
                    {editingField === 'status' ? (
                      <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Status</label>
                        <select
                          value={editValues.status}
                          onChange={(e) => setEditValues(prev => ({ ...prev, status: e.target.value }))}
                          className="select-field"
                          autoFocus
                        >
                          <option value="Open">Open</option>
                          <option value="In Progress">In Progress</option>
                          <option value="Closed">Closed</option>
                          <option value="False Positive">False Positive</option>
                          <option value="Confirmed Detection">Confirmed Detection</option>
                          <option value="Requires Additional Support">Requires Additional Support</option>
                        </select>
                        {editValues.status !== investigation.status && ['Closed', 'False Positive', 'Confirmed Detection', 'Resolved'].includes(editValues.status) && (
                          <div className="rounded border dark:border-gray-700 border-gray-200 p-3 text-sm space-y-2">
                            <p className="font-semibold">Closure review</p>
                            <p>Findings: {investigation.initial_findings || 'Not recorded'}</p>
                            <p>Actions: {investigation.actions_taken || 'Not recorded'}</p>
                            <p>Recommendations: {investigation.recommendations || 'Not recorded'}</p>
                            <p>Evidence: {attachments.length} attachment{attachments.length === 1 ? '' : 's'}</p>
                            <label htmlFor="closure-note" className="block">Closure rationale or remaining risk (optional)</label>
                            <textarea id="closure-note" value={closureNote} onChange={(e) => setClosureNote(e.target.value)}
                              className="textarea-field" rows={3} />
                            <button type="button" className="text-teal-600 dark:text-teal-400 hover:underline" onClick={() => setShowReport(true)}>Review report</button>
                          </div>
                        )}
                        <div className="flex gap-2">
                          <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                            <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                          </button>
                          <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                            <FiX size={14} />Cancel
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex-1">
                          <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Status</label>
                          <span className={`badge-status-${investigation.status.toLowerCase().replace(/\s+/g, '-')}`}>{investigation.status}</span>
                        </div>
                        <button onClick={() => startEdit('status')} aria-label="Edit status" title="Edit status" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                          <FiEdit size={16} />
                        </button>
                      </div>
                    )}
                  </div>
                  <div className="group">
                    {editingField === 'severity' ? (
                      <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Severity</label>
                        <select
                          value={editValues.severity}
                          onChange={(e) => setEditValues(prev => ({ ...prev, severity: e.target.value }))}
                          className="select-field"
                          autoFocus
                        >
                          <option value="Low">Low</option>
                          <option value="Medium">Medium</option>
                          <option value="High">High</option>
                          <option value="Critical">Critical</option>
                        </select>
                        <div className="flex gap-2">
                          <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                            <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                          </button>
                          <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                            <FiX size={14} />Cancel
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex-1">
                          <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Severity</label>
                          <span className={`badge-severity-${investigation.severity.toLowerCase()}`}>{investigation.severity}</span>
                        </div>
                        <button onClick={() => startEdit('severity')} aria-label="Edit severity" title="Edit severity" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                          <FiEdit size={16} />
                        </button>
                      </div>
                    )}
                  </div>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="group">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex-1">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Investigation Date & Time <span className="text-xs font-normal dark:text-gray-500 text-gray-400">(local)</span></label>
                        {editingField === 'investigation_datetime' ? (
                          <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                            <input
                              type="datetime-local"
                              value={editValues.investigation_datetime || ''}
                              onChange={(e) => setEditValues(prev => ({ ...prev, investigation_datetime: e.target.value }))}
                              className="input-field text-sm"
                              autoFocus
                            />
                            <div className="flex gap-2">
                              <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                                <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                              </button>
                              <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                                <FiX size={14} />Cancel
                              </button>
                            </div>
                          </div>
                        ) : (
                          <p className="dark:text-gray-200 text-gray-800">
                            {investigation.investigation_datetime 
                              ? new Date(investigation.investigation_datetime).toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
                              : 'Not set'}
                          </p>
                        )}
                      </div>
                      {editingField !== 'investigation_datetime' && (
                        <button onClick={() => { startEdit('investigation_datetime'); setEditValues(prev => ({ ...prev, investigation_datetime: investigation.investigation_datetime ? investigation.investigation_datetime.slice(0, 16) : '' })) }} className="text-teal-500 hover:text-teal-400 opacity-0 group-hover:opacity-100 transition-opacity mt-6">
                          <FiEdit size={16} />
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="group">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex-1">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Detection Date & Time <span className="text-xs font-normal dark:text-gray-500 text-gray-400">(local)</span></label>
                        {editingField === 'detection_datetime' ? (
                          <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                            <input
                              type="datetime-local"
                              value={editValues.detection_datetime || ''}
                              onChange={(e) => setEditValues(prev => ({ ...prev, detection_datetime: e.target.value }))}
                              className="input-field text-sm"
                              autoFocus
                            />
                            <div className="flex gap-2">
                              <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                                <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                              </button>
                              <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                                <FiX size={14} />Cancel
                              </button>
                            </div>
                          </div>
                        ) : (
                          <p className="dark:text-gray-200 text-gray-800">
                            {investigation.detection_datetime 
                              ? new Date(investigation.detection_datetime).toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
                              : 'Not set'}
                          </p>
                        )}
                      </div>
                      {editingField !== 'detection_datetime' && (
                        <button onClick={() => { startEdit('detection_datetime'); setEditValues(prev => ({ ...prev, detection_datetime: investigation.detection_datetime ? investigation.detection_datetime.slice(0, 16) : '' })) }} className="text-teal-500 hover:text-teal-400 opacity-0 group-hover:opacity-100 transition-opacity mt-6">
                          <FiEdit size={16} />
                        </button>
                      )}
                    </div>
                  </div>
                </div>
                <div id="field-tags" className="group scroll-mt-40">
                  {editingField === 'tags' ? (
                    <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                      <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Tags</label>
                      <input
                        type="text"
                        value={tagInput}
                        onChange={(e) => setTagInput(e.target.value)}
                        onKeyDown={handleTagAdd}
                        className="input-field"
                        placeholder="Type tag and press Enter, Space, or Comma"
                        autoFocus
                      />
                      <div className="flex flex-wrap gap-2">
                        {editValues.tags.map((tag, i) => (
                          <span key={i} className="inline-flex items-center px-3 py-1 bg-teal-500/20 text-teal-600 dark:text-teal-400 rounded-full text-sm">
                            #{tag}
                            <button onClick={() => removeTag(tag)} className="ml-2 hover:text-teal-300">
                              <FiX size={14} />
                            </button>
                          </span>
                        ))}
                      </div>
                      <div className="flex gap-2">
                        <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                          <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                          <FiX size={14} />Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-2">Tags</label>
                        <div className="flex flex-wrap gap-2">
                          {investigation.tags && investigation.tags.length > 0 ? (
                            investigation.tags.map((tag, i) => (
                              <span key={i} className="inline-flex items-center px-3 py-1 bg-teal-500/20 text-teal-600 dark:text-teal-400 rounded-full text-sm">#{tag}</span>
                            ))
                          ) : (
                            <span className="text-sm dark:text-gray-400 text-gray-600">No tags</span>
                          )}
                        </div>
                      </div>
                      <button onClick={() => startEdit('tags')} aria-label="Edit tags" title="Edit tags" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    </div>
                  )}
                </div>

                {/* MITRE ATT&CK Techniques */}
                <div className="group">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex-1">
                      <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-2">MITRE ATT&CK Techniques</label>
                      {editingField === 'mitre_techniques' ? (
                        <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                          <div className="flex flex-wrap gap-2 mb-2">
                            {editValues.mitre_techniques.map((tid, i) => (
                              <span key={i} className="inline-flex items-center gap-1 px-2 py-1 bg-purple-500/20 text-purple-600 dark:text-purple-400 rounded-full text-sm font-mono">
                                {tid}
                                <button onClick={() => removeMitreTechnique(tid)} className="hover:text-red-500 transition-colors ml-0.5">
                                  <FiX size={12} />
                                </button>
                              </span>
                            ))}
                          </div>
                          <input
                            type="text"
                            value={mitreInput}
                            onChange={(e) => setMitreInput(e.target.value)}
                            onKeyDown={handleMitreAdd}
                            placeholder="Type technique ID (e.g. T1566) and press Enter"
                            className="input-field text-sm font-mono"
                            autoFocus
                          />
                          <div className="flex gap-2 mt-2">
                            <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                              <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                            </button>
                            <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                              <FiX size={14} />Cancel
                            </button>
                          </div>
                        </div>
                      ) : (
                        <div className="flex flex-wrap gap-2">
                          {investigation.mitre_techniques && investigation.mitre_techniques.length > 0 ? (
                            investigation.mitre_techniques.map((tid, i) => (
                              <a key={i} href={`https://attack.mitre.org/techniques/${tid.replace('.', '/')}/`}
                                 target="_blank" rel="noopener noreferrer"
                                 className="inline-flex items-center px-3 py-1 bg-purple-500/20 text-purple-600 dark:text-purple-400 rounded-full text-sm font-mono hover:bg-purple-500/30 transition-colors">
                                {tid}
                              </a>
                            ))
                          ) : (
                            <span className="text-sm dark:text-gray-400 text-gray-600">No techniques mapped</span>
                          )}
                        </div>
                      )}
                    </div>
                    {editingField !== 'mitre_techniques' && (
                      <button onClick={() => { startEdit('mitre_techniques'); setMitreInput('') }} className="text-teal-500 hover:text-teal-400 opacity-0 group-hover:opacity-100 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    )}
                  </div>
                </div>

                <div id="field-iocs" className="group scroll-mt-40">
                  {editingField === 'iocs' ? (
                    <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                      <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">IOCs (Indicators of Compromise)</label>
                      <textarea
                        value={editValues.iocs}
                        onChange={(e) => setEditValues(prev => ({ ...prev, iocs: e.target.value }))}
                        className="textarea-field font-mono text-sm"
                        rows="6"
                        placeholder="Enter IOCs (IP addresses, domains, hashes, etc.)"
                        autoFocus
                      />
                      <div className="flex gap-2">
                        <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                          <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                          <FiX size={14} />Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <div className="flex items-center justify-between mb-2">
                          <label className="block text-sm font-medium dark:text-gray-400 text-gray-600">IOCs (Indicators of Compromise)</label>
                          <button
                            type="button"
                            onClick={runExtractIOCs}
                            disabled={!aiEnabled || extractMutation.isPending}
                            className={`text-xs px-2 py-0.5 rounded flex items-center gap-1 ${
                              !aiEnabled || extractMutation.isPending
                                ? 'text-gray-500 opacity-50 cursor-not-allowed'
                                : 'text-purple-400 hover:text-purple-300 hover:bg-purple-500/10'
                            }`}
                            title={!aiEnabled ? 'AI features are disabled' : 'Use AI to extract IOCs from the investigation text'}
                          >
                            <FiCpu size={12} />
                            {extractMutation.isPending ? 'Extracting...' : 'AI: Extract IOCs'}
                          </button>
                        </div>
                        {investigation.iocs ? (
                          <ScrollablePre text={formatIOCData(investigation.iocs) || 'No IOCs'} maxHeight={150} />
                        ) : (
                          <span className="text-sm dark:text-gray-400 text-gray-600">No IOCs</span>
                        )}
                        {extractPreview && (
                          <div className="mt-3 border border-purple-500/40 rounded p-3 bg-purple-500/5">
                            <div className="flex items-center justify-between mb-2">
                              <div className="text-xs font-semibold dark:text-purple-300 text-purple-700">
                                AI-extracted indicators (preview) — review and uncheck any you don't want
                              </div>
                              <div className="flex gap-2">
                                <button
                                  type="button"
                                  onClick={mergeExtractedIOCs}
                                  disabled={updateMutation.isPending || checkedIndicators.size === 0}
                                  className="text-xs px-2 py-0.5 rounded bg-purple-500/20 hover:bg-purple-500/30 dark:text-purple-200 text-purple-800 disabled:opacity-40"
                                >
                                  {updateMutation.isPending ? 'Applying...' : `Apply Selected (${checkedIndicators.size})`}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => { setExtractPreview(null); setCheckedIndicators(new Set()) }}
                                  className="text-xs px-2 py-0.5 rounded dark:text-gray-300 text-gray-700 hover:bg-gray-500/10"
                                >
                                  Cancel
                                </button>
                              </div>
                            </div>
                            <div className="space-y-1.5 text-xs">
                              {Object.entries(extractPreview).map(([k, v]) => (
                                Array.isArray(v) && v.length > 0 && (
                                  <div key={k}>
                                    <span className="dark:text-gray-400 text-gray-600 font-medium">{k}:</span>
                                    <div className="flex flex-wrap gap-x-3 gap-y-1 mt-0.5">
                                      {v.map((item) => (
                                        <label key={item} className="flex items-center gap-1.5 font-mono dark:text-gray-200 text-gray-800 break-all cursor-pointer">
                                          <input
                                            type="checkbox"
                                            checked={checkedIndicators.has(`${k}::${item}`)}
                                            onChange={() => toggleIndicator(k, item)}
                                            className="accent-purple-500"
                                          />
                                          {item}
                                        </label>
                                      ))}
                                    </div>
                                  </div>
                                )
                              ))}
                            </div>
                          </div>
                        )}
                        {/* T2.7: IPAM matches for IPs in this investigation's IOCs */}
                        {ipamMatchData && !ipamMatchData.skipped_reason && (
                          (Object.keys(ipamMatchData.matched || {}).length > 0 || (ipamMatchData.unmatched || []).length > 0) && (
                            <div className="mt-3 border dark:border-gray-700 border-gray-300 rounded p-3 bg-gray-50 dark:bg-gray-800/40">
                              <div className="text-xs font-semibold dark:text-gray-300 text-gray-700 mb-2">
                                IPAM Matches
                              </div>
                              {Object.entries(ipamMatchData.matched || {}).map(([ip, rows]) => (
                                <div key={ip} className="text-xs mb-1">
                                  <span className="font-mono dark:text-teal-400 text-teal-600">{ip}</span>
                                  <span className="dark:text-gray-400 text-gray-600"> → </span>
                                  {rows.map((r, i) => (
                                    <span key={r.id} className="dark:text-gray-200 text-gray-800">
                                      {i > 0 && ', '}
                                      <button
                                        type="button"
                                        onClick={() => navigate(`/ipam?focus=${r.id}`)}
                                        className="hover:underline"
                                        title={`${r.network} • ${r.system_name || ''}`}
                                      >
                                        {r.system_name || r.network}
                                      </button>
                                    </span>
                                  ))}
                                </div>
                              ))}
                              {(ipamMatchData.unmatched || []).length > 0 && (
                                <div className="mt-2 pt-2 border-t dark:border-gray-700 border-gray-300">
                                  <div className="text-xs dark:text-amber-400 text-amber-700 mb-1">
                                    Not in IPAM ({ipamMatchData.unmatched.length}):
                                  </div>
                                  <div className="flex flex-wrap gap-1">
                                    {ipamMatchData.unmatched.map(ip => (
                                      <button
                                        key={ip}
                                        type="button"
                                        onClick={() => navigate(`/ipam?prefill_network=${encodeURIComponent(ip)}&source_investigation=${id}`)}
                                        className="text-xs px-2 py-0.5 rounded font-mono bg-amber-100 dark:bg-amber-900/30 dark:text-amber-300 text-amber-800 hover:bg-amber-200 dark:hover:bg-amber-900/50"
                                        title="Promote to IPAM"
                                      >
                                        + {ip}
                                      </button>
                                    ))}
                                  </div>
                                </div>
                              )}
                            </div>
                          )
                        )}
                      </div>
                      <button onClick={() => startEdit('iocs')} aria-label="Edit iocs" title="Edit iocs" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    </div>
                  )}
                </div>
                {/* C1: AI-suggested detection rules grounded in this investigation's IOCs/systems */}
                <div className="mt-2">
                  <InvestigationRuleSuggestionsPanel investigationId={id} />
                </div>
                <div id="field-affected_systems" className="group scroll-mt-40">
                  {editingField === 'affected_systems' ? (
                    <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                      <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Affected Systems</label>
                      <textarea
                        value={editValues.affected_systems}
                        onChange={(e) => setEditValues(prev => ({ ...prev, affected_systems: e.target.value }))}
                        className="textarea-field font-mono text-sm"
                        rows="6"
                        placeholder="Enter affected systems (hostnames, IPs, etc.)"
                        autoFocus
                      />
                      <div className="flex gap-2">
                        <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                          <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                          <FiX size={14} />Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-2">Affected Systems</label>
                        {investigation.affected_systems ? (
                          <ScrollablePre text={investigation.affected_systems} maxHeight={150} />
                        ) : (
                          <span className="text-sm dark:text-gray-400 text-gray-600">No affected systems</span>
                        )}
                      </div>
                      <button onClick={() => startEdit('affected_systems')} aria-label="Edit affected systems" title="Edit affected systems" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    </div>
                  )}
                </div>
                <div className="group">
                  {editingField === 'initial_findings' ? (
                    <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                      <div className="flex items-center">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Initial Findings</label>
                        <FieldDraftButton
                          investigationId={id}
                          fieldName="initial_findings"
                          currentValue={editValues.initial_findings}
                          onAccept={(text) => setEditValues(prev => ({ ...prev, initial_findings: text }))}
                        />
                      </div>
                      <textarea
                        value={editValues.initial_findings}
                        onChange={(e) => setEditValues(prev => ({ ...prev, initial_findings: e.target.value }))}
                        className="textarea-field"
                        rows="4"
                        placeholder="Enter initial findings"
                        autoFocus
                      />
                      <div className="flex gap-2">
                        <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                          <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                          <FiX size={14} />Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <div className="flex items-center mb-2">
                          <label className="block text-sm font-medium dark:text-gray-400 text-gray-600">Initial Findings</label>
                          {!investigation.initial_findings && (
                            <FieldDraftButton
                              investigationId={id}
                              fieldName="initial_findings"
                              onAccept={(text) => {
                                startEdit('initial_findings')
                                setTimeout(() => setEditValues(prev => ({ ...prev, initial_findings: text })), 50)
                              }}
                            />
                          )}
                        </div>
                        {investigation.initial_findings ? (
                          <ScrollableText text={investigation.initial_findings} maxHeight={150} />
                        ) : (
                          <span className="text-sm dark:text-gray-400 text-gray-600">No initial findings</span>
                        )}
                      </div>
                      <button onClick={() => startEdit('initial_findings')} aria-label="Edit initial findings" title="Edit initial findings" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    </div>
                  )}
                </div>
                <div className="group">
                  {editingField === 'actions_taken' ? (
                    <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                      <div className="flex items-center">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Actions Taken</label>
                        <FieldDraftButton
                          investigationId={id}
                          fieldName="actions_taken"
                          currentValue={editValues.actions_taken}
                          onAccept={(text) => setEditValues(prev => ({ ...prev, actions_taken: text }))}
                        />
                      </div>
                      <textarea
                        value={editValues.actions_taken}
                        onChange={(e) => setEditValues(prev => ({ ...prev, actions_taken: e.target.value }))}
                        className="textarea-field"
                        rows="4"
                        placeholder="Enter actions taken"
                        autoFocus
                      />
                      <div className="flex gap-2">
                        <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                          <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                          <FiX size={14} />Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <div className="flex items-center mb-2">
                          <label className="block text-sm font-medium dark:text-gray-400 text-gray-600">Actions Taken</label>
                          {!investigation.actions_taken && (
                            <FieldDraftButton
                              investigationId={id}
                              fieldName="actions_taken"
                              onAccept={(text) => {
                                startEdit('actions_taken')
                                setTimeout(() => setEditValues(prev => ({ ...prev, actions_taken: text })), 50)
                              }}
                            />
                          )}
                        </div>
                        {investigation.actions_taken ? (
                          <ScrollableText text={investigation.actions_taken} maxHeight={150} />
                        ) : (
                          <span className="text-sm dark:text-gray-400 text-gray-600">No actions taken</span>
                        )}
                      </div>
                      <button onClick={() => startEdit('actions_taken')} aria-label="Edit actions taken" title="Edit actions taken" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    </div>
                  )}
                </div>
                <div className="group">
                  {editingField === 'recommendations' ? (
                    <div className="space-y-2">
                      <EditError error={updateMutation.error} />
                      <div className="flex items-center">
                        <label className="block text-sm font-medium dark:text-gray-400 text-gray-600 mb-1">Recommendations</label>
                        <FieldDraftButton
                          investigationId={id}
                          fieldName="recommendations"
                          currentValue={editValues.recommendations}
                          onAccept={(text) => setEditValues(prev => ({ ...prev, recommendations: text }))}
                        />
                      </div>
                      <textarea
                        value={editValues.recommendations}
                        onChange={(e) => setEditValues(prev => ({ ...prev, recommendations: e.target.value }))}
                        className="textarea-field"
                        rows="4"
                        placeholder="Enter recommendations"
                        autoFocus
                      />
                      <div className="flex gap-2">
                        <button onClick={saveField} disabled={updateMutation.isPending} className="btn-primary text-sm flex items-center gap-1">
                          <FiCheck size={14} />{updateMutation.isPending ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={cancelEdit} className="btn-secondary text-sm flex items-center gap-1">
                          <FiX size={14} />Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <div className="flex items-center mb-2">
                          <label className="block text-sm font-medium dark:text-gray-400 text-gray-600">Recommendations</label>
                          {!investigation.recommendations && (
                            <FieldDraftButton
                              investigationId={id}
                              fieldName="recommendations"
                              onAccept={(text) => {
                                startEdit('recommendations')
                                setTimeout(() => setEditValues(prev => ({ ...prev, recommendations: text })), 50)
                              }}
                            />
                          )}
                        </div>
                        {investigation.recommendations ? (
                          <ScrollableText text={investigation.recommendations} maxHeight={150} />
                        ) : (
                          <span className="text-sm dark:text-gray-400 text-gray-600">No recommendations</span>
                        )}
                      </div>
                      <button onClick={() => startEdit('recommendations')} aria-label="Edit recommendations" title="Edit recommendations" className="text-teal-500 hover:text-teal-400 transition-opacity mt-1">
                        <FiEdit size={16} />
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>

            <EvidenceActivity
              events={timeline}
              attachments={attachments}
              attachmentsLoading={attachmentsLoading}
              attachmentsError={attachmentsError}
              isLoading={timelineLoading}
              isError={timelineError}
              onRetry={refetchTimeline}
              onOpenEvent={(eventId) => navigate(`/investigations/${id}/timeline${eventId ? `?event=${encodeURIComponent(eventId)}` : ''}`)}
              onOpenComment={(commentId) => document.getElementById(`comment-${commentId}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' })}
            />
            <StatusHistory investigationId={id} />

            {/* MITRE Intelligence Panel */}
            <MitreIntelligence investigationId={id} />

            {/* Related Detection Rules Section */}
            <RelatedSecurityRules investigationId={id} />

            {/* Linked Hunt Operations Section */}
            <LinkedHuntOperations investigationId={id} />

            {attachments && attachments.length > 0 && (
              <div className="card">
                <h3 className="font-semibold mb-4 dark:text-white text-gray-900 text-lg flex items-center gap-2"><FiPaperclip className="text-teal-500" />Attachments ({attachments.length})</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {attachments.map(att => (
                    <div key={att.id} id={`attachment-${att.id}`}
                      ref={el => { attachmentObserverRefs.current[att.id] = el }}
                      data-attachment-id={att.id}
                      className="bg-gray-50 dark:bg-[#0a0a0a] p-4 rounded border border-gray-200 dark:border-[#2a2a2a] hover:border-teal-500/50 transition-colors">
                      <div className="flex items-start justify-between mb-2">
                        <div className="flex-1 min-w-0">
                          <p className="font-medium dark:text-white text-gray-900 truncate">{att.filename}</p>
                          <p className="text-xs dark:text-gray-400 text-gray-600">
                            {att.uploaded_by} • {att.created_at ? format(new Date(att.created_at), 'MMM d, HH:mm') : 'Unknown date'}
                          </p>
                          {att.description && <p className="text-sm dark:text-gray-300 text-gray-700 mt-1">{att.description}</p>}
                          {att.comment_id != null ? (
                            <button type="button" className="text-xs text-teal-600 dark:text-teal-400 hover:underline mt-1"
                              onClick={() => document.getElementById(`comment-${att.comment_id}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' })}>
                              Open linked comment
                            </button>
                          ) : <p className="text-xs dark:text-gray-400 text-gray-600 mt-1">No explicit comment link</p>}
                        </div>
                        <div className="flex items-center gap-1 ml-2">
                          <button onClick={() => handleDownload(att.id, att.filename)} className="text-teal-500 hover:text-teal-400" title="Download"><FiDownload size={18} /></button>
                          <button
                            onClick={async () => {
                              const ok = await confirm({
                                title: 'Delete Attachment',
                                message: `Delete "${att.filename}"? This cannot be undone.`,
                                severity: 'danger',
                                confirmLabel: 'Delete'
                              })
                              if (ok) deleteAttachmentMutation.mutate(att.id)
                            }}
                            disabled={deleteAttachmentMutation.isPending}
                            className="text-gray-400 hover:text-red-500 transition-colors"
                            title="Delete attachment"
                          >
                            <FiTrash2 size={16} />
                          </button>
                        </div>
                      </div>
                      {renderAttachmentPreview(att)}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
          <div className="space-y-6">
            {/* Intel Support Requests */}
            <IntelRequestPanel investigationId={id} investigation={investigation} />

            {/* Security Onion lookups for this case's indicators (shown only when a source is enabled) */}
            <SecurityOnionPanel investigationId={id} user={user} onCoverageChange={setSecurityOnionCoverage} />
            
            {/* AI follow-up offers: refresh the briefing, extract IOCs, draft a closing summary */}
            {aiEnabled && (
              <AIFollowUps
                investigation={investigation}
                comments={comments}
                attachments={attachments}
                user={user}
                textChanged={textChangedSinceExtract}
                onExtractIOCs={runExtractIOCs}
                extractPending={extractMutation.isPending}
                onDismissExtract={() => setTextChangedSinceExtract(false)}
              />
            )}

            {/* AI Chat Panel */}
            {aiEnabled ? (
              <AIChat investigationId={id} investigation={investigation} />
            ) : (
              <AIDisabledOverlay><AIChat investigationId={id} investigation={investigation} /></AIDisabledOverlay>
            )}
            
            {/* AI Intelligence Briefing */}
            {aiEnabled ? (
              <IntelligencePanel investigationId={id} investigation={investigation} />
            ) : (
              <AIDisabledOverlay><IntelligencePanel investigationId={id} investigation={investigation} /></AIDisabledOverlay>
            )}
            
            <div className="card">
              <div className="card-header flex items-center gap-2">
                <FiMessageSquare size={18} />
                Add Comment {user && <span className="text-sm font-normal text-gray-400">as {user.name}</span>}
              </div>
              <div className="mt-6">
                {pendingCommentImages && (
                  <div role="alert" className="mb-4 rounded border border-amber-500 p-3 text-sm">
                    <p>The comment was saved, but these images could not be confirmed as uploaded:</p>
                    <ul className="list-disc ml-5">
                      {pendingCommentImages.failures.map((failure, index) => <li key={`${failure.name}-${index}`}>{failure.name}: {failure.message}</li>)}
                    </ul>
                    <p>After a connection interruption, check attachments before retrying to avoid duplicates.</p>
                    <div className="flex gap-3 mt-2">
                      <button type="button" className="text-teal-600 dark:text-teal-400 underline" disabled={retryingCommentImages}
                        onClick={() => uploadCommentImages(pendingCommentImages.commentId, pendingCommentImages.files, pendingCommentImages.description)}>
                        {retryingCommentImages ? 'Retrying...' : 'Retry uploads'}
                      </button>
                      <button type="button" className="underline" disabled={retryingCommentImages} onClick={() => setPendingCommentImages(null)}>Discard failed files</button>
                    </div>
                  </div>
                )}
                <form onSubmit={handleAddComment} className="space-y-4">
                  <div>
                    <label className="block text-sm font-medium mb-2">
                      Comment
                    </label>
                    <textarea 
                      value={commentText} 
                      onChange={(e) => setCommentText(e.target.value)} 
                      onPaste={handleCommentPaste}
                      className="textarea-field" 
                      rows="4" 
                      placeholder="Add a comment... (You can paste images here with Ctrl+V)" 
                      required 
                    />
                    
                    {/* Contextual suggestions — all datasources */}
                    <ContextualSuggestions 
                      text={commentText} 
                      onSelect={(suggestionData) => {
                        const separator = commentText && !commentText.endsWith('\n') ? '\n' : ''
                        setCommentText(commentText + separator + suggestionData)
                      }}
                    />
                    
                    {commentPastedImages.length > 0 && (
                      <div className="mt-2 flex items-center gap-2 text-sm text-teal-600 dark:text-teal-400">
                        <FiImage size={16} />
                        <span>{commentPastedImages.length} image{commentPastedImages.length > 1 ? 's' : ''} ready to upload</span>
                        <button 
                          type="button"
                          onClick={() => setCommentPastedImages([])}
                          className="text-xs text-red-500 hover:text-red-400 ml-2"
                        >
                          Clear
                        </button>
                      </div>
                    )}
                  </div>
                  <button 
                    type="submit" 
                    className="btn-primary w-full flex items-center justify-center gap-2" 
                    disabled={!commentText.trim() || !user || commentMutation.isPending || retryingCommentImages || !!pendingCommentImages}
                  >
                    <FiMessageSquare size={18} />
                    Add Comment
                  </button>
                </form>
              </div>
            </div>
            <div className="card">
              <h3 className="font-semibold mb-4 dark:text-white text-gray-900">Comments ({comments.length})</h3>
              <div className="space-y-3 max-h-96 overflow-y-auto">
                {comments.length === 0 ? (
                  <p className="text-sm dark:text-gray-400 text-gray-600 text-center py-4">No comments yet</p>
                ) : (
                  comments.map(c => {
                    const relatedAttachments = getCommentAttachments(c)
                    const imageAttachments = relatedAttachments.filter(att => {
                      const ext = att.filename.split('.').pop().toLowerCase()
                      return ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg'].includes(ext)
                    })
                    
                    return (
                      <div key={c.id} id={`comment-${c.id}`} className="bg-gray-50 dark:bg-[#0a0a0a] p-3 rounded border border-gray-200 dark:border-[#2a2a2a]">
                        <div className="flex items-start justify-between mb-1">
                          <p className="text-sm font-medium dark:text-white text-gray-900">{c.analyst}</p>
                          <div className="flex items-center gap-2">
                            <p className="text-xs dark:text-gray-400 text-gray-600">
                              {c.created_at ? format(new Date(c.created_at), 'MMM d, HH:mm') : 'Unknown date'}
                            </p>
                            {user && (user.analyst_id === c.analyst_id || user.is_admin) && (
                              <div className="flex items-center gap-1">
                                <button
                                  onClick={() => { setEditingCommentId(c.id); setEditingCommentText(c.comment) }}
                                  className="text-gray-400 hover:text-teal-500 transition-colors p-0.5"
                                  title="Edit comment"
                                >
                                  <FiEdit size={12} />
                                </button>
                                <button
                                  onClick={async () => { if (await confirm({ title: 'Delete Comment', message: 'Delete this comment?', severity: 'danger', confirmLabel: 'Delete' })) deleteCommentMutation.mutate(c.id) }}
                                  className="text-gray-400 hover:text-red-500 transition-colors p-0.5"
                                  title="Delete comment"
                                >
                                  <FiTrash2 size={12} />
                                </button>
                              </div>
                            )}
                          </div>
                        </div>
                        {editingCommentId === c.id ? (
                          <div className="mt-2">
                            <textarea
                              value={editingCommentText}
                              onChange={(e) => setEditingCommentText(e.target.value)}
                              className="input-field w-full text-sm"
                              rows={3}
                            />
                            <div className="flex gap-2 mt-2">
                              <button
                                onClick={() => editCommentMutation.mutate({ commentId: c.id, text: editingCommentText })}
                                disabled={editCommentMutation.isPending}
                                className="btn-primary text-xs py-1 px-3"
                              >
                                Save
                              </button>
                              <button
                                onClick={() => { setEditingCommentId(null); setEditingCommentText('') }}
                                className="btn-secondary text-xs py-1 px-3"
                              >
                                Cancel
                              </button>
                            </div>
                          </div>
                        ) : (
                          <ScrollableText text={renderMarkdown(formatCommentText(c.comment))} maxHeight={100} className="text-sm" html />
                        )}
                        {relatedAttachments.length > 0 && (
                          <div className="mt-2 text-xs">
                            <span className="dark:text-gray-400 text-gray-600">Linked evidence: </span>
                            {relatedAttachments.map((att, index) => (
                              <span key={att.id}>
                                {index > 0 && ', '}
                                <button type="button" className="text-teal-600 dark:text-teal-400 hover:underline"
                                  onClick={() => document.getElementById(`attachment-${att.id}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' })}>
                                  {att.filename}
                                </button>
                              </span>
                            ))}
                          </div>
                        )}
                        
                        {/* Display attached images */}
                        {imageAttachments.length > 0 && (
                          <div className="mt-3 pt-3 border-t border-[#2a2a2a]">
                            <div className="flex items-center gap-2 mb-2">
                              <FiImage className="text-teal-500" size={14} />
                              <span className="text-xs font-medium dark:text-gray-400 text-gray-600">
                                {imageAttachments.length} image{imageAttachments.length > 1 ? 's' : ''} attached
                              </span>
                            </div>
                            <div className="grid grid-cols-2 gap-2">
                              {imageAttachments.map(att => {
                                const preview = attachmentPreviews[att.id]
                                return (
                                  <div key={att.id} className="relative group">
                                    {preview?.type === 'image' ? (
                                      <img 
                                        src={preview.url} 
                                        alt={att.filename}
                                        className="w-full h-32 object-cover rounded border border-[#2a2a2a] cursor-pointer hover:opacity-80 transition-opacity"
                                        onClick={() => setLightboxImage({ url: preview.url, filename: att.filename })}
                                      />
                                    ) : loadingPreviews[att.id] ? (
                                      <div className="w-full h-32 bg-gray-100 dark:bg-gray-800/50 rounded flex items-center justify-center">
                                        <div className="loading-spinner"></div>
                                      </div>
                                    ) : (
                                      <div className="w-full h-32 bg-gray-100 dark:bg-gray-800/50 rounded flex items-center justify-center">
                                        <FiImage className="text-gray-500" size={24} />
                                      </div>
                                    )}
                                    <div className="absolute bottom-0 left-0 right-0 bg-black/70 p-1 text-xs text-white truncate opacity-0 group-hover:opacity-100 transition-opacity rounded-b">
                                      {att.filename}
                                    </div>
                                  </div>
                                )
                              })}
                            </div>
                          </div>
                        )}
                      </div>
                    )
                  })
                )}
              </div>
            </div>
            <div className="card">
              <div className="card-header flex items-center gap-2">
                <FiUpload size={18} />
                Upload File
              </div>
              <div className="mt-6">
                <form onSubmit={handleUpload} className="space-y-4">
                  <div>
                    <label className="block text-sm font-medium mb-2">
                      Select Analyst
                    </label>
                    <select 
                      value={uploadAnalystId} 
                      onChange={(e) => setUploadAnalystId(e.target.value)} 
                      className="select-field" 
                      required
                    >
                      <option value="">Select analyst...</option>
                      {analysts.map(a => (
                        <option key={a.id} value={a.id}>
                          {getAnalystName(a)}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-sm font-medium mb-2">
                      Choose File
                    </label>
                    <div className="relative">
                      <input 
                        type="file" 
                        onChange={(e) => setUploadFile(e.target.files[0])} 
                        className="input-field cursor-pointer file:mr-4 file:py-2 file:px-4 file:rounded-md file:border-0 file:text-sm file:font-medium file:bg-teal-50 file:text-teal-700 hover:file:bg-teal-100 dark:file:bg-teal-900/20 dark:file:text-teal-400" 
                        accept=".jpg,.jpeg,.png,.gif,.bmp,.webp,.svg,.tiff,.ico,.pdf,.doc,.docx,.xls,.xlsx,.ppt,.pptx,.txt,.csv,.log,.json,.xml,.md,.yaml,.yml,.html,.htm,.py,.js,.ts,.sh,.bat,.ps1,.zip,.tar,.gz,.7z,.rar,.eml,.msg,.pcap,.pcapng,.evtx"
                        required 
                      />
                    </div>
                  </div>
                  <div>
                    <label className="block text-sm font-medium mb-2">
                      Description (optional)
                    </label>
                    <input 
                      type="text" 
                      value={uploadDescription} 
                      onChange={(e) => setUploadDescription(e.target.value)} 
                      className="input-field" 
                      placeholder="Description (optional)" 
                    />
                  </div>
                  <div>
                    <label htmlFor="attachment-comment" className="block text-sm font-medium mb-2">Link to comment (optional)</label>
                    <select id="attachment-comment" value={uploadCommentId} onChange={(e) => setUploadCommentId(e.target.value)} className="select-field">
                      <option value="">No comment link</option>
                      {comments.map(comment => (
                        <option key={comment.id} value={comment.id}>
                          {comment.analyst || 'Unknown'}: {(comment.comment || '').slice(0, 80)}
                        </option>
                      ))}
                    </select>
                  </div>
                  <button 
                    type="submit" 
                    className="btn-primary w-full flex items-center justify-center gap-2" 
                    disabled={!uploadFile || !uploadAnalystId}
                  >
                    <FiUpload size={18} />
                    Upload
                  </button>
                </form>
                
                {/* Paste Area */}
                <div className="mt-6 border-t border-gray-200 dark:border-[#2a2a2a] pt-6">
                  <label className="block text-sm font-medium mb-2">
                    Or Paste from Clipboard
                  </label>
                  <div
                    contentEditable={!pasteUploading && !!uploadAnalystId}
                    onPaste={handlePaste}
                    onFocus={() => setPasteActive(true)}
                    onBlur={() => setPasteActive(false)}
                    className={`min-h-[120px] border-2 border-dashed rounded-lg p-4 text-center transition-all ${
                      pasteUploading 
                        ? 'border-teal-500 bg-teal-50 dark:bg-teal-900/10 cursor-wait' 
                        : !uploadAnalystId
                        ? 'border-gray-300 dark:border-gray-600 bg-gray-50 dark:bg-gray-800/30 cursor-not-allowed'
                        : pasteActive 
                        ? 'border-teal-500 bg-teal-50 dark:bg-teal-900/10 cursor-text' 
                        : 'border-gray-300 dark:border-gray-600 bg-gray-50 dark:bg-gray-800/30 hover:border-teal-400 cursor-text'
                    }`}
                  >
                    {pasteUploading ? (
                      <div className="flex flex-col items-center justify-center py-4">
                        <div className="loading-spinner mb-3"></div>
                        <p className="text-sm text-teal-600 dark:text-teal-400 font-medium">
                          Uploading...
                        </p>
                      </div>
                    ) : !uploadAnalystId ? (
                      <div className="flex flex-col items-center justify-center py-4">
                        <FiUpload className="text-gray-400 mb-2" size={32} />
                        <p className="text-sm text-gray-500 dark:text-gray-400">
                          Select an analyst first to enable paste
                        </p>
                      </div>
                    ) : (
                      <div className="flex flex-col items-center justify-center py-4">
                        <FiPaperclip className="text-teal-500 mb-2" size={32} />
                        <p className="text-sm text-gray-700 dark:text-gray-300 font-medium mb-1">
                          Click here and paste (Ctrl+V)
                        </p>
                        <p className="text-xs text-gray-500 dark:text-gray-400">
                          Supports images and files from clipboard
                        </p>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Image Lightbox Modal */}
      {lightboxImage && (
        <div className="fixed inset-0 z-[9999] flex items-center justify-center bg-black/80 backdrop-blur-sm"
          onClick={() => setLightboxImage(null)}>
          <div className="relative max-w-[90vw] max-h-[90vh]" onClick={e => e.stopPropagation()}>
            <img src={lightboxImage.url} alt={lightboxImage.filename}
              className="max-w-full max-h-[85vh] object-contain rounded-lg shadow-2xl" />
            <div className="absolute top-3 right-3 flex gap-2">
              <button onClick={() => {
                const a = document.createElement('a')
                a.href = lightboxImage.url
                a.download = lightboxImage.filename
                a.click()
              }} className="p-2 rounded-full bg-black/60 text-white hover:bg-black/80 transition-colors" title="Download">
                <FiDownload size={18} />
              </button>
              <button onClick={() => setLightboxImage(null)}
                className="p-2 rounded-full bg-black/60 text-white hover:bg-black/80 transition-colors" title="Close">
                <FiX size={18} />
              </button>
            </div>
            <p className="text-center text-sm text-white/70 mt-2">{lightboxImage.filename}</p>
          </div>
        </div>
      )}
    </div>
  )
}

// --- MITRE Intelligence Sub-component (A4/A5/A6) ----------------------------

function MitreIntelligence({ investigationId }) {
  const navigate = useNavigate()
  const [expanded, setExpanded] = useState({}) // multi-panel: { actors: true, guidance: false, similar: false }

  // Summary stats — always loaded for header badges
  const { data: summary } = useQuery({
    queryKey: ['mitreSummary', investigationId],
    queryFn: () => getMitreIntelSummary(investigationId),
    staleTime: 60000,
  })

  const { data: actors, isLoading: loadingActors } = useQuery({
    queryKey: ['suggestActors', investigationId],
    queryFn: () => suggestActors(investigationId),
    enabled: !!expanded.actors,
    staleTime: 60000,
  })

  const { data: guidance, isLoading: loadingGuidance } = useQuery({
    queryKey: ['detectionGuidance', investigationId],
    queryFn: () => getDetectionGuidance(investigationId),
    enabled: !!expanded.guidance,
    staleTime: 60000,
  })

  const { data: similar, isLoading: loadingSimilar } = useQuery({
    queryKey: ['similarInvestigations', investigationId],
    queryFn: () => getSimilarInvestigations(investigationId),
    enabled: !!expanded.similar,
    staleTime: 60000,
  })

  const toggle = (key) => setExpanded(prev => ({ ...prev, [key]: !prev[key] }))

  // Coverage health bar color
  const coveragePct = summary?.coverage_percent || 0
  const coverageColor = coveragePct >= 80 ? 'bg-green-500' : coveragePct >= 50 ? 'bg-yellow-500' : coveragePct > 0 ? 'bg-orange-500' : 'bg-red-500'
  const hasData = summary && summary.total_techniques > 0

  return (
    <div className="card">
      <h3 className="font-semibold mb-3 dark:text-white text-gray-900 text-lg flex items-center gap-2">
        <FiCpu className="text-purple-500" />
        MITRE Intelligence
      </h3>

      {/* Coverage Health Bar */}
      {hasData && (
        <div className="mb-4 p-3 rounded-lg dark:bg-[#0a0a0a] bg-gray-50 border dark:border-[#2a2a2a] border-gray-200">
          <div className="flex items-center justify-between mb-1.5">
            <span className="text-xs font-medium dark:text-gray-300 text-gray-600">Detection Coverage</span>
            <span className={`text-xs font-bold ${coveragePct >= 80 ? 'text-green-500' : coveragePct >= 50 ? 'text-yellow-500' : 'text-red-500'}`}>
              {coveragePct}%
            </span>
          </div>
          <div className="w-full h-2 rounded-full dark:bg-[#2a2a2a] bg-gray-200 overflow-hidden">
            <div className={`h-full rounded-full ${coverageColor} transition-all duration-500`}
              style={{ width: `${coveragePct}%` }} />
          </div>
          <div className="flex items-center gap-4 mt-1.5 text-xs dark:text-gray-500 text-gray-400">
            <span className="flex items-center gap-1"><FiCheckCircle size={10} className="text-green-500" /> {summary?.covered || 0} covered</span>
            <span className="flex items-center gap-1"><FiAlertTriangle size={10} className="text-red-500" /> {summary?.gaps || 0} gaps</span>
            <span>{summary?.total_techniques || 0} techniques</span>
          </div>
        </div>
      )}

      <div className="space-y-2">
        {/* ── Suggested Threat Actors ── */}
        <div>
          <button onClick={() => toggle('actors')}
            className="w-full flex items-center justify-between p-3 rounded-lg border dark:border-[#2a2a2a] border-gray-200 dark:bg-[#0a0a0a] bg-gray-50 hover:border-teal-500/50 transition-colors">
            <span className="flex items-center gap-2 font-medium dark:text-white text-gray-900">
              <FiTarget className="text-red-500" size={16} />
              Suggested Threat Actors
              {summary?.actor_matches > 0 && (
                <span className="px-1.5 py-0.5 rounded-full text-xs font-bold bg-red-500/20 text-red-400">{summary.actor_matches}</span>
              )}
            </span>
            <div className="flex items-center gap-2">
              {!expanded.actors && summary?.top_actor && (
                <span className="text-xs dark:text-gray-500 text-gray-400 hidden sm:inline">
                  Top: {summary.top_actor} ({summary.top_actor_pct}%)
                </span>
              )}
              {expanded.actors ? <FiChevronDown size={16} className="dark:text-gray-400" /> : <FiChevronRight size={16} className="dark:text-gray-400" />}
            </div>
          </button>

          {expanded.actors && (
            <div className="mt-2 p-3 rounded-lg dark:bg-[#0a0a0a] bg-gray-50 border dark:border-[#2a2a2a] border-gray-200">
              {loadingActors ? (
                <p className="text-sm dark:text-gray-400 animate-pulse">Analyzing techniques...</p>
              ) : actors?.actors?.length > 0 ? (
                <div className="space-y-2">
                  {actors.actors.map((actor, i) => (
                    <div key={i} className="p-3 rounded-lg dark:bg-[#111] bg-white border dark:border-[#2a2a2a] border-gray-100">
                      <div className="flex items-center justify-between mb-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <div className="w-7 h-7 rounded flex items-center justify-center flex-shrink-0 dark:bg-red-900/30 bg-red-100">
                            <FiTarget size={12} className="text-red-500" />
                          </div>
                          <div className="min-w-0">
                            <span className="font-medium dark:text-white text-gray-900">{actor.group_name}</span>
                            <span className="ml-2 text-xs font-mono dark:text-gray-500 text-gray-400">{actor.group_id}</span>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <button onClick={() => navigate(`/mitre?group=${actor.group_id}`)}
                            className="p-1 rounded dark:hover:bg-[#2a2a2a] hover:bg-gray-100 dark:text-gray-400 text-gray-500"
                            title="View in MITRE ATT&CK">
                            <FiExternalLink size={13} />
                          </button>
                          <button onClick={() => navigate(`/knowledge-graph?search=${encodeURIComponent(actor.group_name)}`)}
                            className="p-1 rounded dark:hover:bg-[#2a2a2a] hover:bg-gray-100 dark:text-gray-400 text-gray-500"
                            title="View in Knowledge Graph">
                            <FiShare2 size={13} />
                          </button>
                        </div>
                      </div>
                      {actor.aliases && <p className="text-xs dark:text-gray-500 text-gray-400 mb-2">aka {actor.aliases}</p>}
                      {/* Overlap bar */}
                      <div className="flex items-center gap-3">
                        <div className="flex-1 h-1.5 rounded-full dark:bg-[#2a2a2a] bg-gray-200 overflow-hidden">
                          <div className={`h-full rounded-full transition-all ${
                            actor.overlap_pct >= 60 ? 'bg-red-500' : actor.overlap_pct >= 30 ? 'bg-orange-500' : 'bg-yellow-500'
                          }`} style={{ width: `${Math.min(actor.overlap_pct, 100)}%` }} />
                        </div>
                        <span className="text-xs font-medium dark:text-gray-300 text-gray-600 whitespace-nowrap">
                          {actor.overlap_count} techniques · {actor.overlap_pct}%
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-sm dark:text-gray-400 text-gray-600">No matching threat actors found. Add MITRE techniques to enable matching.</p>
              )}
            </div>
          )}
        </div>

        {/* ── Detection Coverage ── */}
        <div>
          <button onClick={() => toggle('guidance')}
            className="w-full flex items-center justify-between p-3 rounded-lg border dark:border-[#2a2a2a] border-gray-200 dark:bg-[#0a0a0a] bg-gray-50 hover:border-teal-500/50 transition-colors">
            <span className="flex items-center gap-2 font-medium dark:text-white text-gray-900">
              <FiEye className="text-teal-500" size={16} />
              Detection Coverage
              {summary?.gaps > 0 && (
                <span className="px-1.5 py-0.5 rounded-full text-xs font-bold bg-red-500/20 text-red-400 flex items-center gap-1">
                  <FiAlertTriangle size={10} /> {summary.gaps} gap{summary.gaps !== 1 ? 's' : ''}
                </span>
              )}
              {summary?.gaps === 0 && summary?.covered > 0 && (
                <span className="px-1.5 py-0.5 rounded-full text-xs font-bold bg-green-500/20 text-green-400 flex items-center gap-1">
                  <FiCheckCircle size={10} /> Full
                </span>
              )}
            </span>
            {expanded.guidance ? <FiChevronDown size={16} className="dark:text-gray-400" /> : <FiChevronRight size={16} className="dark:text-gray-400" />}
          </button>

          {expanded.guidance && (
            <div className="mt-2 p-3 rounded-lg dark:bg-[#0a0a0a] bg-gray-50 border dark:border-[#2a2a2a] border-gray-200">
              {loadingGuidance ? (
                <p className="text-sm dark:text-gray-400 animate-pulse">Analyzing coverage...</p>
              ) : guidance?.techniques?.length > 0 ? (
                <div className="space-y-2">
                  {/* Group by status: gaps first, then partial, then covered */}
                  {[...guidance.techniques]
                    .sort((a, b) => {
                      const scoreA = (a.rule_count > 0 ? 1 : 0) + (a.hunt_count > 0 ? 1 : 0)
                      const scoreB = (b.rule_count > 0 ? 1 : 0) + (b.hunt_count > 0 ? 1 : 0)
                      return scoreA - scoreB
                    })
                    .map((t, i) => {
                      const isGap = t.rule_count === 0 && t.hunt_count === 0
                      const isCovered = t.rule_count > 0 && t.hunt_count > 0
                      return (
                        <div key={i} className={`p-2.5 rounded-lg border transition-colors ${
                          isGap
                            ? 'dark:bg-red-950/20 bg-red-50/50 dark:border-red-900/30 border-red-200'
                            : 'dark:bg-[#111] bg-white dark:border-[#2a2a2a] border-gray-100'
                        }`}>
                          <div className="flex items-center justify-between mb-1">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-sm dark:text-purple-400 text-purple-600">{t.attack_id}</span>
                              <span className="text-xs dark:text-gray-400 text-gray-500 truncate max-w-[200px]">{t.name}</span>
                            </div>
                            <span className={`px-2 py-0.5 rounded-full text-xs font-medium flex items-center gap-1 ${
                              isCovered ? 'bg-green-500/20 text-green-500' :
                              !isGap ? 'bg-yellow-500/20 text-yellow-500' :
                              'bg-red-500/20 text-red-500'
                            }`}>
                              {isCovered ? <><FiCheckCircle size={10} /> Covered</> :
                               t.rule_count > 0 ? 'Rules Only' :
                               t.hunt_count > 0 ? 'Hunts Only' :
                               <><FiAlertTriangle size={10} /> Gap</>}
                            </span>
                          </div>
                          <div className="flex items-center justify-between">
                            <p className="text-xs dark:text-gray-500 text-gray-400">
                              {t.rule_count} rule{t.rule_count !== 1 ? 's' : ''}, {t.hunt_count} hunt{t.hunt_count !== 1 ? 's' : ''}
                              {t.tactic_ids?.length > 0 && (
                                <span className="ml-2 dark:text-gray-600 text-gray-300">
                                  · {(Array.isArray(t.tactic_ids) ? t.tactic_ids : []).join(', ')}
                                </span>
                              )}
                            </p>
                            {isGap && (
                              <button
                                onClick={async () => {
                                  try {
                                    const created = await createHuntOperation({
                                      title: `Hunt: ${t.name} (${t.attack_id})`,
                                      mitre_techniques: [t.attack_id],
                                      objective: `Coverage gap identified from investigation ${investigationId}: ${t.attack_id} ${t.name}`,
                                      tags: [`from-investigation-${investigationId}`],
                                    })
                                    if (created?.id) {
                                      toast.success('Hunt created')
                                      navigate(`/hunt-ops/${created.id}?edit=1`)
                                    }
                                  } catch (err) {
                                    toast.error(err?.response?.data?.detail || 'Failed to create hunt')
                                  }
                                }}
                                className="text-xs px-2 py-0.5 rounded dark:bg-teal-900/30 bg-teal-100 dark:text-teal-400 text-teal-700 hover:opacity-80 flex items-center gap-1"
                                title="Create a hunt for this technique gap">
                                <FiCrosshair size={10} /> Hunt
                              </button>
                            )}
                          </div>
                        </div>
                      )
                    })}
                  <div className="mt-2 pt-2 border-t dark:border-[#2a2a2a] border-gray-200 flex items-center gap-4 text-xs dark:text-gray-400">
                    <span>Total: {guidance.techniques.length}</span>
                    <span className="text-green-500">Covered: {guidance.covered}</span>
                    <span className="text-red-500">Gaps: {guidance.gaps}</span>
                    <span className={`ml-auto font-medium ${
                      guidance.coverage_percent >= 80 ? 'text-green-500' : guidance.coverage_percent >= 50 ? 'text-yellow-500' : 'text-red-500'
                    }`}>{guidance.coverage_percent}% coverage</span>
                  </div>
                </div>
              ) : (
                <p className="text-sm dark:text-gray-400 text-gray-600">No techniques mapped to this investigation.</p>
              )}
            </div>
          )}
        </div>

        {/* ── Similar Investigations ── */}
        <div>
          <button onClick={() => toggle('similar')}
            className="w-full flex items-center justify-between p-3 rounded-lg border dark:border-[#2a2a2a] border-gray-200 dark:bg-[#0a0a0a] bg-gray-50 hover:border-teal-500/50 transition-colors">
            <span className="flex items-center gap-2 font-medium dark:text-white text-gray-900">
              <FiLink className="text-blue-500" size={16} />
              Similar Investigations
              {summary?.similar_count > 0 && (
                <span className="px-1.5 py-0.5 rounded-full text-xs font-bold bg-blue-500/20 text-blue-400">{summary.similar_count}</span>
              )}
            </span>
            {expanded.similar ? <FiChevronDown size={16} className="dark:text-gray-400" /> : <FiChevronRight size={16} className="dark:text-gray-400" />}
          </button>

          {expanded.similar && (
            <div className="mt-2 p-3 rounded-lg dark:bg-[#0a0a0a] bg-gray-50 border dark:border-[#2a2a2a] border-gray-200">
              {loadingSimilar ? (
                <p className="text-sm dark:text-gray-400 animate-pulse">Finding similar investigations...</p>
              ) : similar?.similar?.length > 0 ? (
                <div className="space-y-2">
                  {similar.similar.map((inv, i) => {
                    const statusColor = inv.status === 'Resolved' ? 'text-green-500' :
                      inv.status === 'Active' || inv.status === 'In Progress' ? 'text-blue-500' :
                      inv.status === 'Escalated' ? 'text-red-500' : 'dark:text-gray-400 text-gray-500'
                    const sevColor = inv.severity === 'Critical' ? 'bg-red-500/20 text-red-500' :
                      inv.severity === 'High' ? 'bg-orange-500/20 text-orange-500' :
                      inv.severity === 'Medium' ? 'bg-yellow-500/20 text-yellow-600 dark:text-yellow-400' :
                      'bg-blue-500/20 text-blue-500'
                    return (
                      <div key={i}
                        onClick={() => navigate(`/investigations/${inv.investigation_id}`)}
                        className="p-3 rounded-lg dark:bg-[#111] bg-white border dark:border-[#2a2a2a] border-gray-100 cursor-pointer hover:border-teal-500/50 transition-colors group">
                        <div className="flex items-start justify-between gap-3">
                          <div className="flex-1 min-w-0">
                            <p className="font-medium dark:text-white text-gray-900 text-sm group-hover:text-teal-500 transition-colors truncate">
                              {inv.title}
                            </p>
                            <div className="flex items-center gap-2 mt-1">
                              <span className={`text-xs font-medium ${statusColor}`}>{inv.status}</span>
                              <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${sevColor}`}>{inv.severity}</span>
                              {inv.analyst && <span className="text-xs dark:text-gray-500 text-gray-400">· {inv.analyst}</span>}
                            </div>
                          </div>
                          <div className="text-right flex-shrink-0">
                            <span className="px-2 py-0.5 rounded-full text-xs font-bold bg-blue-500/20 text-blue-400">
                              {inv.shared_count} shared
                            </span>
                            <FiChevronRight size={14} className="dark:text-gray-600 text-gray-300 mt-1 ml-auto" />
                          </div>
                        </div>
                        {inv.shared_techniques?.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-2">
                            {inv.shared_techniques.map((tid, j) => (
                              <span key={j} className="text-xs font-mono px-1.5 py-0.5 rounded bg-purple-500/10 text-purple-500">{tid}</span>
                            ))}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              ) : (
                <p className="text-sm dark:text-gray-400 text-gray-600">No similar investigations found.</p>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

// --- Related Detection Rules Sub-component ----------------------------------
import { severityBadgeStyle } from '../common/statusColors'
import { STATUS_COLORS as HUNT_STATUS_COLORS } from '../huntops/constants'

function RelatedSecurityRules({ investigationId }) {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [showSuggested, setShowSuggested] = useState(false)
  const [selectedRule, setSelectedRule] = useState(null)
  const [showRuleDetail, setShowRuleDetail] = useState(false)
  const [loadingRuleId, setLoadingRuleId] = useState(null)

  const { data: linkedRules, isLoading: linkedLoading } = useQuery({
    queryKey: ['investigationRules', investigationId],
    queryFn: () => getInvestigationRules(investigationId),
    staleTime: 30000,
  })

  const { data: suggestedRules, isLoading: suggestedLoading, isFetching: suggestedFetching } = useQuery({
    queryKey: ['suggestedRules', investigationId],
    queryFn: () => getSuggestedRulesForInvestigation(investigationId),
    enabled: showSuggested,
    staleTime: 60000,
  })

  const linkMutation = useMutation({
    mutationFn: ({ ruleId, linkType }) => linkRuleToInvestigation({
      ruleId, investigationId: parseInt(investigationId), linkType: linkType || 'detected_by', notes: 'Auto-linked from suggestion'
    }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['investigationRules', investigationId] })
      queryClient.invalidateQueries({ queryKey: ['suggestedRules', investigationId] })
      toast.success('Rule linked successfully')
    },
    onError: () => toast.error('Failed to link rule'),
  })

  const openRuleDetail = async (ruleId) => {
    setLoadingRuleId(ruleId)
    try {
      const fullRule = await getSecurityRule(ruleId)
      setSelectedRule(fullRule)
      setShowRuleDetail(true)
    } catch (err) {
      toast.error('Failed to load rule details')
    } finally {
      setLoadingRuleId(null)
    }
  }

  const linked = linkedRules || []
  const suggested = (suggestedRules?.suggestions || []).filter(
    s => !linked.some(l => l.rule_id === s.id)
  )
  const totalMatches = suggestedRules?.total || 0

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-4">
        <h3 className="font-semibold dark:text-white text-gray-900 text-lg flex items-center gap-2">
          <FiShield className="text-teal-500" size={20} />
          Related Detection Rules
          {linked.length > 0 && (
            <span className="px-2 py-0.5 rounded-full bg-green-500/20 text-green-400 text-xs font-bold">{linked.length}</span>
          )}
        </h3>
        <div className="flex items-center gap-2">
          {showSuggested && suggested.length > 0 && (
            <span className="text-xs dark:text-gray-500 text-gray-400">
              {suggested.length} of {totalMatches} matches
            </span>
          )}
          <button
            onClick={() => setShowSuggested(!showSuggested)}
            className="text-sm flex items-center gap-1 px-3 py-1.5 rounded-lg bg-teal-500/20 text-teal-500 hover:bg-teal-500/30 transition-colors"
          >
            {showSuggested ? <FiChevronDown size={14} /> : <FiChevronRight size={14} />}
            {showSuggested ? 'Hide Suggestions' : 'Show Auto-Suggestions'}
          </button>
        </div>
      </div>

      {/* Linked Rules */}
      {linkedLoading ? (
        <p className="text-sm dark:text-gray-400 text-gray-500">Loading linked rules...</p>
      ) : linked.length > 0 ? (
        <div className="space-y-1 mb-4">
          {linked.map(rule => (
            <div key={rule.id}
              onClick={() => openRuleDetail(rule.id)}
              className="flex items-center gap-3 p-2 rounded cursor-pointer transition-colors dark:hover:bg-[#1a1a1a] hover:bg-gray-50">
              {loadingRuleId === rule.id ? (
                <span className="inline-block w-3.5 h-3.5 border-2 border-teal-500 border-t-transparent rounded-full animate-spin"></span>
              ) : (
                <FiShield size={14} className="text-green-500" />
              )}
              <span className="px-1.5 py-0.5 rounded text-xs text-white" style={severityBadgeStyle(rule.severity)}>
                {rule.severity}
              </span>
              <span className="text-sm flex-1 truncate dark:text-white text-gray-900">{rule.name}</span>
              <span className="text-xs px-2 py-0.5 rounded dark:bg-[#252525] bg-gray-100 dark:text-gray-300 text-gray-600">{rule.rule_type}</span>
              <span className="text-xs dark:text-gray-500 text-gray-400">{rule.link_type}</span>
              <FiEye size={12} className="text-teal-500" />
            </div>
          ))}
        </div>
      ) : (
        <p className="text-sm dark:text-gray-400 text-gray-500 mb-4">No rules linked to this investigation yet.</p>
      )}

      {/* Auto-Suggested Rules */}
      {showSuggested && (
        <div className="border-t dark:border-[#2a2a2a] border-gray-200 pt-4">
          <h4 className="text-sm font-medium dark:text-gray-400 text-gray-600 mb-3 flex items-center gap-1">
            <FiLink size={14} className="text-teal-500" />
            Auto-Suggested Rules
            <span className="dark:text-gray-600 text-gray-400 font-normal ml-1">(matched by tags, MITRE, content, IOCs & severity)</span>
            {suggestedFetching && <span className="ml-2 inline-block w-3 h-3 border-2 border-teal-500 border-t-transparent rounded-full animate-spin"></span>}
          </h4>
          {suggestedLoading ? (
            <div className="flex items-center gap-2 text-sm dark:text-gray-400 text-gray-500 py-4">
              <span className="inline-block w-4 h-4 border-2 border-teal-500 border-t-transparent rounded-full animate-spin"></span>
              Analyzing investigation content against rule database...
            </div>
          ) : suggested.length > 0 ? (
            <div className="space-y-2">
              {suggested.map(rule => {
                // Score-based confidence color
                const confidence = rule.score >= 30 ? 'high' : rule.score >= 15 ? 'medium' : 'low'
                const confidenceColor = confidence === 'high' ? 'text-green-400' : confidence === 'medium' ? 'text-yellow-400' : 'text-gray-400'
                const confidenceBg = confidence === 'high' ? 'bg-green-500/20' : confidence === 'medium' ? 'bg-yellow-500/20' : 'bg-gray-500/20'
                
                return (
                  <div key={rule.id}
                    className="p-3 rounded-lg dark:bg-[#0a0a0a] bg-gray-50 dark:border dark:border-[#2a2a2a] border border-gray-200">
                    <div className="flex items-center gap-3">
                      <FiShield size={14} className="text-indigo-400 flex-shrink-0" />
                      <span className="px-1.5 py-0.5 rounded text-xs text-white flex-shrink-0" style={severityBadgeStyle(rule.severity)}>
                        {rule.severity}
                      </span>
                      <div className="flex-1 min-w-0">
                        <span className="text-sm dark:text-white text-gray-900 font-medium block truncate">{rule.name}</span>
                        {rule.description && (
                          <span className="text-xs dark:text-gray-500 text-gray-400 block truncate mt-0.5">{rule.description}</span>
                        )}
                      </div>
                      <span className="text-xs px-2 py-0.5 rounded dark:bg-[#252525] bg-gray-100 dark:text-gray-300 text-gray-600 flex-shrink-0">{rule.rule_type}</span>
                      <span className={`text-xs px-2 py-0.5 rounded font-medium flex-shrink-0 ${confidenceBg} ${confidenceColor}`}>
                        {rule.score}pts
                      </span>
                      <button
                        onClick={(e) => { e.stopPropagation(); openRuleDetail(rule.id) }}
                        className="text-xs px-3 py-1.5 rounded bg-gray-500/20 text-gray-300 hover:bg-gray-500/30 transition-colors flex items-center gap-1 flex-shrink-0"
                      >
                        <FiEye size={12} />View
                      </button>
                      <button
                        onClick={() => linkMutation.mutate({ ruleId: rule.id, linkType: 'detected_by' })}
                        disabled={linkMutation.isPending}
                        className="text-xs px-3 py-1.5 rounded bg-teal-500 text-white hover:bg-teal-600 transition-colors flex items-center gap-1 flex-shrink-0"
                      >
                        <FiLink size={12} />Link
                      </button>
                    </div>
                    {/* Match reasons */}
                    {rule.reasons && rule.reasons.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {rule.reasons.map((reason, idx) => (
                          <span key={idx} className="text-xs px-2 py-0.5 rounded-full dark:bg-[#1a1a1a] bg-gray-200 dark:text-gray-400 text-gray-600">
                            {reason}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          ) : (
            <p className="text-sm dark:text-gray-400 text-gray-500">No rule suggestions available. Add more tags, MITRE techniques, or IOCs to improve matches.</p>
          )}
        </div>
      )}

      {/* Rule Detail Modal - rendered via portal to escape card stacking context */}
      {showRuleDetail && selectedRule && createPortal(
        <RuleDetailModal
          rule={selectedRule}
          isOpen={showRuleDetail}
          onClose={() => { setShowRuleDetail(false); setSelectedRule(null) }}
          onEdit={() => {}}
          onRefresh={() => {
            queryClient.invalidateQueries({ queryKey: ['investigationRules', investigationId] })
            queryClient.invalidateQueries({ queryKey: ['suggestedRules', investigationId] })
          }}
        />,
        document.body
      )}
    </div>
  )
}

// --- Linked Hunt Operations Sub-component -----------------------------------

function LinkedHuntOperations({ investigationId }) {
  const navigate = useNavigate()

  const { data: huntLinks, isLoading } = useQuery({
    queryKey: ['investigationHunts', investigationId],
    queryFn: () => getInvestigationHuntLinks(investigationId),
  })

  const hunts = huntLinks || []

  if (isLoading) return null
  if (hunts.length === 0) return null

  const STATUS_COLORS = HUNT_STATUS_COLORS

  return (
    <div className="card">
      <h3 className="font-semibold mb-4 dark:text-white text-gray-900 text-lg flex items-center gap-2">
        <FiTarget className="text-teal-500" />
        Linked Hunt Operations ({hunts.length})
      </h3>
      <div className="space-y-2">
        {hunts.map(hunt => (
          <div key={hunt.id}
            onClick={() => navigate(`/hunt-ops/${hunt.hunt_id}`)}
            className="p-3 rounded-lg border dark:border-[#2a2a2a] border-gray-200 dark:bg-[#0a0a0a] bg-gray-50 cursor-pointer hover:border-teal-500/50 transition-colors">
            <div className="flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2 mb-0.5">
                  <span className={`px-2 py-0.5 rounded text-xs font-medium ${STATUS_COLORS[hunt.hunt_status] || STATUS_COLORS.draft}`}>
                    {hunt.hunt_status?.replace('_', ' ')}
                  </span>
                  {hunt.hunt_priority && (
                    <span className="text-xs dark:text-gray-400 text-gray-500">{hunt.hunt_priority}</span>
                  )}
                  {hunt.link_type && (
                    <span className="text-xs dark:text-gray-500 text-gray-400">{hunt.link_type.replace('_', ' ')}</span>
                  )}
                </div>
                <p className="font-medium dark:text-white text-gray-900">{hunt.hunt_title}</p>
                {hunt.hunt_type && (
                  <p className="text-sm dark:text-gray-400 text-gray-500 line-clamp-1 mt-0.5">{hunt.hunt_type}</p>
                )}
              </div>
              <FiChevronRight className="dark:text-gray-500 text-gray-400 flex-shrink-0" />
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

export default InvestigationView
