import { useState, useEffect, useRef, useCallback } from 'react'
import { useParams, useLocation } from 'react-router-dom'
import { useMissionId, useMissionNavigate, useMissionScope } from '../missions/missionScope'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiSave, FiArrowLeft, FiUpload, FiX, FiFile, FiImage, FiCheckCircle, FiLock, FiUnlock } from 'react-icons/fi'
import api, { getInvestigation, createInvestigation, updateInvestigation, uploadAttachment, autoExtractMitre, linkHuntInvestigation, addHypothesisInvestigation, searchMitreTechniques, getMitreTechniqueMap } from '../../api/client'
import toast from 'react-hot-toast'
import { getAnalystName, getAnalystOptionLabel } from '../../utils/analysts'
import { useConfirm } from '../../hooks/useConfirm'
import ContextualSuggestions from './ContextualSuggestions'
import SimilarInvestigationsAlert from './SimilarInvestigationsAlert'

/**
 * Parse IOCs from string input into structured object
 * @param {string} iocsString - Line-separated IOCs or JSON string
 * @returns {object|null} Structured IOC object or null
 */
const parseIOCs = (iocsString) => {
  if (!iocsString || !iocsString.trim()) return null
  
  try {
    // Try to parse as JSON first
    return JSON.parse(iocsString)
  } catch {
    // Parse as line-separated values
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
 * @param {object} iocs - IOC object from API
 * @returns {string} Line-separated IOC string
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
 * Format last saved time as relative string
 * @param {Date} date - Last saved date
 * @returns {string} Relative time string
 */
const formatLastSaved = (date) => {
  const seconds = Math.floor((new Date() - date) / 1000)
  if (seconds < 10) return 'just now'
  if (seconds < 60) return `${seconds}s ago`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ago`
  const hours = Math.floor(minutes / 60)
  return `${hours}h ago`
}

function MitreTechniquePicker({ selected, onChange, disabled, isEdit, investigationId }) {
  const [query, setQuery] = useState('')
  const [showDropdown, setShowDropdown] = useState(false)
  const [highlightIdx, setHighlightIdx] = useState(-1)
  const dropdownRef = useRef(null)
  const inputRef = useRef(null)

  const { data: techniqueMap = {} } = useQuery({
    queryKey: ['mitre-technique-map'],
    queryFn: () => getMitreTechniqueMap(),
    staleTime: 10 * 60 * 1000,
  })

  const { data: searchResults = [] } = useQuery({
    queryKey: ['mitre-technique-search', query],
    queryFn: () => searchMitreTechniques({ q: query, limit: 15 }),
    enabled: query.length >= 2,
    staleTime: 30000,
  })

  const filtered = searchResults.filter(t => !selected.includes(t.attack_id))

  const addTechnique = (attackId) => {
    if (!selected.includes(attackId)) {
      onChange([...selected, attackId])
    }
    setQuery('')
    setShowDropdown(false)
    setHighlightIdx(-1)
    inputRef.current?.focus()
  }

  const handleKeyDown = (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setHighlightIdx(i => Math.min(i + 1, filtered.length - 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setHighlightIdx(i => Math.max(i - 1, 0))
    } else if (e.key === 'Enter') {
      e.preventDefault()
      if (highlightIdx >= 0 && filtered[highlightIdx]) {
        addTechnique(filtered[highlightIdx].attack_id)
      } else {
        const val = query.replace(/[, ]/g, '').trim().toUpperCase()
        if (val && /^T\d{4}(\.\d{1,3})?$/.test(val) && !selected.includes(val)) {
          onChange([...selected, val])
          setQuery('')
          setShowDropdown(false)
        }
      }
    } else if (e.key === 'Escape') {
      setShowDropdown(false)
    }
  }

  useEffect(() => {
    const handleClickOutside = (e) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target)) {
        setShowDropdown(false)
      }
    }
    document.addEventListener('mousedown', handleClickOutside)
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [])

  return (
    <div className="space-y-2">
      <div className="flex gap-2">
        <div className="relative flex-1" ref={dropdownRef}>
          <input
            ref={inputRef}
            type="text"
            className="input-field w-full"
            disabled={disabled}
            value={query}
            onChange={(e) => { setQuery(e.target.value); setShowDropdown(true); setHighlightIdx(-1) }}
            onFocus={() => query.length >= 2 && setShowDropdown(true)}
            onKeyDown={handleKeyDown}
            placeholder="Search techniques (e.g., T1566, phishing, PowerShell)..."
          />
          {showDropdown && filtered.length > 0 && (
            <div className="absolute z-50 left-0 right-0 mt-1 max-h-60 overflow-y-auto rounded-lg border shadow-xl dark:bg-[#1a1a1a] dark:border-[#333] bg-white border-gray-200">
              {filtered.map((t, i) => (
                <button key={t.attack_id} type="button"
                  onMouseDown={(e) => { e.preventDefault(); addTechnique(t.attack_id) }}
                  className={`w-full text-left px-3 py-2 text-sm flex items-center gap-2 transition-colors ${
                    i === highlightIdx ? 'dark:bg-teal-900/30 bg-teal-50' : 'dark:hover:bg-[#2a2a2a] hover:bg-gray-50'
                  }`}>
                  <span className="font-mono text-teal-500 whitespace-nowrap">{t.attack_id}</span>
                  <span className="dark:text-gray-200 text-gray-800 truncate">{t.name}</span>
                  <div className="flex gap-0.5 ml-auto flex-shrink-0">
                    {(t.tactic_ids || []).slice(0, 3).map(tac => (
                      <span key={tac} className="text-[10px] px-1 py-0.5 rounded dark:bg-[#333] bg-gray-100 dark:text-gray-400 text-gray-500">{tac}</span>
                    ))}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
        {isEdit && investigationId && (
          <button
            type="button"
            onClick={async () => {
              try {
                const result = await autoExtractMitre(investigationId)
                if (result.new_count > 0) {
                  onChange(result.merged)
                  toast.success(`Auto-extracted ${result.new_count} technique(s)`)
                } else {
                  toast.success('No new techniques found in text fields')
                }
              } catch (err) {
                toast.error(err.response?.data?.detail || 'Auto-extract failed')
              }
            }}
            className="px-3 py-2 bg-purple-600 text-white rounded-lg hover:bg-purple-700 text-sm whitespace-nowrap"
          >
            Auto-Extract
          </button>
        )}
      </div>
      <p className="text-xs text-gray-500 dark:text-gray-400">
        Search by ID or name. Use Auto-Extract to scan text fields automatically.
      </p>
      {selected.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {selected.map((tid, index) => {
            const info = techniqueMap[tid]
            return (
              <span key={index}
                className="inline-flex items-center gap-1 px-3 py-1 bg-purple-500/20 text-purple-600 dark:text-purple-400 rounded-full text-sm"
                title={info?.name || tid}>
                <span className="font-mono">{tid}</span>
                {info?.name && <span className="text-xs opacity-70 max-w-[120px] truncate">- {info.name}</span>}
                <button type="button"
                  onClick={() => onChange(selected.filter(t => t !== tid))}
                  className="hover:text-purple-700 dark:hover:text-purple-300 ml-0.5">
                  <FiX size={14} />
                </button>
              </span>
            )
          })}
        </div>
      )}
    </div>
  )
}

function InvestigationForm() {
  const missionId = useMissionId()
  return <ScopedInvestigationForm key={missionId ?? 'global'} />
}

function ScopedInvestigationForm() {
  const { id } = useParams()
  const navigate = useMissionNavigate()
  const location = useLocation()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const isEdit = !!id
  const scope = useMissionScope()
  const originMissionId = isEdit ? null : scope.id
  const originMission = scope.mission
  const draftKey = originMissionId ? `investigation_draft_mission_${originMissionId}` : 'investigation_draft'
  
  // Hunt/hypothesis context passed via navigation state
  const fromHuntId = location.state?.fromHuntId || null
  const fromHypothesisId = location.state?.fromHypothesisId || null
  const hypothesisTitle = location.state?.hypothesisTitle || ''
  const topologyNode = !isEdit ? location.state?.topologyNode : null
  
  const [formData, setFormData] = useState({
    title: '',
    description: '',
    status: 'Open',
    severity: 'Medium',
    incident_type: '',
    analyst: '',
    analyst_id: null,
    affected_systems: '',
    iocs: '',
    initial_findings: '',
    actions_taken: '',
    recommendations: '',
    tags: [],
    mitre_techniques: [],
    investigation_date: '',
    investigation_time: '',
    detection_date: '',
    detection_time: '',
    locked_for_editing: false,
    locked_for_deletion: false,
  })
  
  const [files, setFiles] = useState([])
  const [uploadingFiles, setUploadingFiles] = useState(false)
  const [tagInput, setTagInput] = useState('')
  const [lastSaved, setLastSaved] = useState(null)
  const [isSaving, setIsSaving] = useState(false)
  const [validationErrors, setValidationErrors] = useState({})
  const [isDirty, setIsDirty] = useState(false)
  const autoSaveTimerRef = useRef(null)
  const formDataRef = useRef(formData)
  
  // Warn on browser close/refresh with unsaved changes
  useEffect(() => {
    const handleBeforeUnload = (e) => {
      if (isDirty) {
        e.preventDefault()
        e.returnValue = ''
      }
    }
    window.addEventListener('beforeunload', handleBeforeUnload)
    return () => window.removeEventListener('beforeunload', handleBeforeUnload)
  }, [isDirty])
  
  // Load analysts for dropdown
  const { data: analysts = [] } = useQuery({
    queryKey: ['analysts'],
    queryFn: async () => {
      const response = await api.get('/analysts?active_only=true');
      return response.data;
    }
  });
  
  const { data: investigation, isLoading } = useQuery({
    queryKey: ['investigation', id],
    queryFn: () => getInvestigation(id),
    enabled: isEdit,
  })
  
  // Load draft from localStorage on mount (only for new investigations)
  useEffect(() => {
    if (!isEdit && !topologyNode) {
      const savedDraft = localStorage.getItem(draftKey)
      if (savedDraft) {
        try {
          const draft = JSON.parse(savedDraft)
          // Check if draft is recent (within last 24 hours)
          const draftAge = Date.now() - (draft.timestamp || 0)
          if (draftAge < 24 * 60 * 60 * 1000) {
            setFormData(draft.data)
            toast.success('Draft restored from previous session', { duration: 3000 })
          } else {
            localStorage.removeItem(draftKey)
          }
        } catch (error) {
          localStorage.removeItem(draftKey)
        }
      }
    }
  }, [isEdit, topologyNode, draftKey])

  // Start a new investigation with the selected topology device as analyst-reviewed context.
  useEffect(() => {
    if (!topologyNode?.ip) return
    const deviceName = topologyNode.label && topologyNode.label !== topologyNode.ip
      ? ` (${topologyNode.label})`
      : ''
    const contextLines = [
      `Topology starting point: ${topologyNode.ip}${deviceName}`,
      topologyNode.role ? `Device role: ${topologyNode.role}` : null,
      topologyNode.deviceType ? `IPAM type: ${topologyNode.deviceType}` : null,
      topologyNode.os ? `Operating system: ${topologyNode.os}` : null,
      topologyNode.subnet ? `Subnet: ${topologyNode.subnet}` : null,
      topologyNode.location ? `Location: ${topologyNode.location}` : null,
      topologyNode.vendor ? `Vendor: ${topologyNode.vendor}` : null,
      Number.isFinite(topologyNode.connections) ? `Observed topology connections: ${topologyNode.connections}` : null,
      Number.isFinite(topologyNode.bytes) ? `Observed traffic volume: ${topologyNode.bytes} bytes` : null,
      Number.isFinite(topologyNode.alertCount) ? `Associated alert count: ${topologyNode.alertCount}` : null,
    ].filter(Boolean).join('\n')

    setFormData(prev => ({
      ...prev,
      title: `Investigate network activity involving ${topologyNode.ip}`,
      affected_systems: [...new Set([...(prev.affected_systems || '').split(/\s*[,;\n]\s*/), topologyNode.ip].filter(Boolean))].join('\n'),
      iocs: [...new Set([...(prev.iocs || '').split(/\s*[,;\n]\s*/), topologyNode.ip].filter(Boolean))].join('\n'),
      initial_findings: prev.initial_findings.includes(`Topology starting point: ${topologyNode.ip}`)
        ? prev.initial_findings
        : [prev.initial_findings, contextLines].filter(Boolean).join('\n\n'),
    }))
  }, [topologyNode])
  
  // Pre-fill title from hypothesis context (when creating from a hunt hypothesis)
  useEffect(() => {
    if (!isEdit && hypothesisTitle) {
      setFormData(prev => ({ ...prev, title: prev.title || hypothesisTitle }))
    }
  }, [isEdit, hypothesisTitle])
  
  useEffect(() => {
    if (investigation) {
      // Parse investigation datetime into date and time (use UTC consistently)
      let invDate = '', invTime = ''
      if (investigation.investigation_datetime) {
        const dt = new Date(investigation.investigation_datetime)
        invDate = dt.toISOString().slice(0, 10)
        invTime = dt.toISOString().slice(11, 16)
      }
      
      // Parse detection datetime into date and time (use UTC consistently)
      let detDate = '', detTime = ''
      if (investigation.detection_datetime) {
        const dt = new Date(investigation.detection_datetime)
        detDate = dt.toISOString().slice(0, 10)
        detTime = dt.toISOString().slice(11, 16)
      }
      
      setFormData({
        title: investigation.title,
        description: investigation.description || '',
        status: investigation.status,
        severity: investigation.severity,
        incident_type: investigation.incident_type,
        analyst: investigation.analyst || '',
        analyst_id: investigation.analyst_id,
        affected_systems: investigation.affected_systems || '',
        iocs: iocsToString(investigation.iocs),
        initial_findings: investigation.initial_findings || '',
        actions_taken: investigation.actions_taken || '',
        recommendations: investigation.recommendations || '',
        tags: investigation.tags || [],
        mitre_techniques: investigation.mitre_techniques || [],
        investigation_date: invDate,
        investigation_time: invTime,
        detection_date: detDate,
        detection_time: detTime,
        locked_for_editing: investigation.locked_for_editing || false,
        locked_for_deletion: investigation.locked_for_deletion || false,
      })
    }
  }, [investigation])
  
  // Auto-save draft to localStorage
  const saveDraft = useCallback(() => {
    if (!isEdit && formData.title.trim()) {
      setIsSaving(true)
      const draft = {
        data: formData,
        timestamp: Date.now()
      }
      localStorage.setItem(draftKey, JSON.stringify(draft))
      setLastSaved(new Date())
      setTimeout(() => setIsSaving(false), 500)
    }
  }, [formData, isEdit, draftKey])
  
  // Debounced auto-save effect
  useEffect(() => {
    formDataRef.current = formData
    
    // Clear existing timer
    if (autoSaveTimerRef.current) {
      clearTimeout(autoSaveTimerRef.current)
    }
    
    // Set new timer for auto-save (3 seconds after last change)
    if (!isEdit) {
      autoSaveTimerRef.current = setTimeout(() => {
        saveDraft()
      }, 3000)
    }
    
    // Cleanup
    return () => {
      if (autoSaveTimerRef.current) {
        clearTimeout(autoSaveTimerRef.current)
      }
    }
  }, [formData, isEdit, saveDraft])
  
  // Save draft before page unload
  useEffect(() => {
    const handleBeforeUnload = (e) => {
      if (!isEdit && formData.title.trim()) {
        const draft = {
          data: formDataRef.current,
          timestamp: Date.now()
        }
        localStorage.setItem(draftKey, JSON.stringify(draft))
      }
    }
    
    window.addEventListener('beforeunload', handleBeforeUnload)
    return () => window.removeEventListener('beforeunload', handleBeforeUnload)
  }, [isEdit, formData.title, draftKey])
  
  const createMutation = useMutation({
    mutationFn: createInvestigation,
    onSuccess: async (data) => {
      setIsDirty(false)
      // Clear draft on successful creation
      localStorage.removeItem(draftKey)
      if (originMissionId) queryClient.invalidateQueries({ queryKey: ['mission', originMissionId] })
      queryClient.invalidateQueries({ queryKey: ['investigations'] })
      
      // Upload files if any
      if (files.length > 0 && formData.analyst_id) {
        setUploadingFiles(true)
        try {
          const selectedAnalyst = analysts.find(a => a.id === formData.analyst_id)
          const analystName = selectedAnalyst ? getAnalystName(selectedAnalyst) : 'Unknown'
          
          for (const file of files) {
            await uploadAttachment({
              investigationId: data.id,
              file: file,
              uploaded_by: analystName,
              uploaded_by_id: formData.analyst_id
            })
          }
          toast.success(`Investigation created with ${files.length} file(s)`)
        } catch (error) {
          toast.error('Investigation created but file upload failed')
        } finally {
          setUploadingFiles(false)
        }
      } else {
        toast.success('Investigation created successfully')
      }
      
      // Auto-link to hunt and hypothesis if created from a hypothesis
      if (fromHuntId) {
        try {
          await linkHuntInvestigation(fromHuntId, data.id, 'related')
          if (fromHypothesisId) {
            await addHypothesisInvestigation(fromHuntId, fromHypothesisId, {
              investigation_id: data.id,
              disposition: 'inconclusive'
            })
          }
          queryClient.invalidateQueries({ queryKey: ['huntFull', fromHuntId] })
          toast.success('Investigation linked to hunt')
        } catch (error) {
          toast.error('Investigation created but linking to hunt failed')
        }
      }
      
      navigate(`/investigations/${data.id}`)
    },
    onError: (error) => {
      toast.error(error.message || 'Failed to create investigation')
    },
  })
  
  const updateMutation = useMutation({
    mutationFn: updateInvestigation,
    onSuccess: async (data) => {
      setIsDirty(false)
      queryClient.invalidateQueries({ queryKey: ['investigations'] })
      queryClient.invalidateQueries({ queryKey: ['investigation', id] })
      
      // Upload files if any
      if (files.length > 0 && formData.analyst_id) {
        setUploadingFiles(true)
        try {
          const selectedAnalyst = analysts.find(a => a.id === formData.analyst_id)
          const analystName = selectedAnalyst ? getAnalystName(selectedAnalyst) : 'Unknown'
          
          for (const file of files) {
            await uploadAttachment({
              investigationId: id,
              file: file,
              uploaded_by: analystName,
              uploaded_by_id: formData.analyst_id
            })
          }
          toast.success(`Investigation updated with ${files.length} file(s)`)
        } catch (error) {
          toast.error('Investigation updated but file upload failed')
        } finally {
          setUploadingFiles(false)
        }
      } else {
        toast.success('Investigation updated successfully')
      }
      
      navigate(`/investigations/${id}`)
    },
    onError: (error) => {
      toast.error(error.message || 'Failed to update investigation')
    },
  })
  
  const handleSubmit = (e) => {
    e.preventDefault()
    
    const errors = {}
    if (!formData.title.trim()) {
      errors.title = 'Title is required'
    }
    if (!formData.incident_type.trim()) {
      errors.incident_type = 'Incident Type is required'
    }
    
    if (Object.keys(errors).length > 0) {
      setValidationErrors(errors)
      toast.error(Object.values(errors)[0])
      return
    }
    setValidationErrors({})
    
    // Combine date and time fields into datetime strings (null if empty)
    const investigation_datetime = formData.investigation_date
      ? `${formData.investigation_date}T${formData.investigation_time || '00:00'}:00`
      : null
    
    const detection_datetime = formData.detection_date
      ? `${formData.detection_date}T${formData.detection_time || '00:00'}:00`
      : null
    
    const submissionData = {
      ...formData,
      investigation_datetime,
      detection_datetime,
      iocs: parseIOCs(formData.iocs)
    }
    
    // Remove the separate date/time fields before submission
    delete submissionData.investigation_date
    delete submissionData.investigation_time
    delete submissionData.detection_date
    delete submissionData.detection_time
    
    if (isEdit) {
      updateMutation.mutate({ id, ...submissionData })
    } else {
      if (originMissionId) {
        if (!originMission || !originMission.can_edit || originMission.archived_at || originMission.visibility !== 'shared') {
          toast.error('The selected mission is not available for new investigations')
          return
        }
        submissionData.origin_mission_id = originMission.id
      }
      createMutation.mutate(submissionData)
    }
  }
  
  const handleChange = (e) => {
    const { name, value } = e.target
    setIsDirty(true)
    
    // Handle analyst selection
    if (name === 'analyst_id') {
      const selectedAnalyst = analysts.find(a => a.id === parseInt(value));
      setFormData(prev => ({ 
        ...prev, 
        analyst_id: value ? parseInt(value) : null,
        analyst: selectedAnalyst ? getAnalystName(selectedAnalyst) : ''
      }));
    } else {
      setFormData(prev => ({ ...prev, [name]: value }));
    }
  }
  
  const clearDraft = async () => {
    if (await confirm({ title: 'Clear Draft', message: 'Are you sure you want to clear the saved draft?', severity: 'warning', confirmLabel: 'Clear' })) {
      localStorage.removeItem(draftKey)
      setFormData({
        title: '',
        description: '',
        status: 'Open',
        severity: 'Medium',
        incident_type: '',
        analyst: '',
        analyst_id: null,
        affected_systems: '',
        iocs: '',
        initial_findings: '',
        actions_taken: '',
        recommendations: '',
        tags: [],
        mitre_techniques: [],
        investigation_date: '',
        investigation_time: '',
        detection_date: '',
        detection_time: '',
        locked_for_editing: false,
        locked_for_deletion: false,
      })
      setLastSaved(null)
      toast.success('Draft cleared')
    }
  }
  
  // Handle contextual suggestion selection (IPAM or Detection Rules) - append data to field
  const handleSuggestionSelect = (fieldName) => (formattedData, dataType, originalData) => {
    setFormData(prev => {
      const currentValue = prev[fieldName] || ''
      const separator = currentValue && !currentValue.endsWith('\n') ? '\n' : ''
      
      // Add prefix based on data type
      let insertText = formattedData
      if (dataType === 'rule' && originalData) {
        insertText = `[Security Rule] ${formattedData}`
      } else if (dataType === 'ipam' && originalData) {
        insertText = `[IPAM] ${formattedData}`
      }
      
      return {
        ...prev,
        [fieldName]: currentValue + separator + insertText
      }
    })
    toast.success(`${dataType === 'rule' ? 'Security Rule' : 'IPAM'} info added`, { duration: 2000 })
  }
  
  const handleFileChange = (e) => {
    const selectedFiles = Array.from(e.target.files)
    
    // Validate file sizes (max 50MB per file - matches backend and InvestigationView)
    const maxSize = 50 * 1024 * 1024
    const validFiles = selectedFiles.filter(file => {
      if (file.size > maxSize) {
        toast.error(`${file.name} is too large (max 50MB)`)
        return false
      }
      return true
    })
    
    setFiles(prev => [...prev, ...validFiles])
    e.target.value = '' // Reset input
  }
  
  const removeFile = (index) => {
    setFiles(prev => prev.filter((_, i) => i !== index))
  }
  
  const getFileIcon = (fileName) => {
    const ext = fileName.split('.').pop().toLowerCase()
    const imageExts = ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg']
    return imageExts.includes(ext) ? <FiImage className="text-blue-500" /> : <FiFile className="text-gray-400" />
  }
  
  const handleTagInput = (e) => {
    const value = e.target.value
    
    // Handle Enter, comma, or space as tag separators
    if (e.key === 'Enter' || e.key === ',' || e.key === ' ') {
      e.preventDefault()
      addTag(value.trim())
    }
  }
  
  const handleTagInputChange = (e) => {
    const value = e.target.value
    // Check if comma or space was typed
    if (value.includes(',') || value.includes(' ')) {
      const tag = value.replace(/[, ]/g, '').trim()
      if (tag) {
        addTag(tag)
        setTagInput('')
      }
    } else {
      setTagInput(value)
    }
  }
  
  const addTag = (tag) => {
    if (!tag) return
    
    const normalizedTag = tag.toLowerCase().trim()
    
    if (!formData.tags.includes(normalizedTag)) {
      setIsDirty(true)
      setFormData(prev => ({
        ...prev,
        tags: [...prev.tags, normalizedTag]
      }))
    } else {
      toast('Tag already exists', { icon: '⚠️' })
    }
    setTagInput('')
  }
  
  const removeTag = (tagToRemove) => {
    setFormData(prev => ({
      ...prev,
      tags: prev.tags.filter(tag => tag !== tagToRemove)
    }))
  }
  
  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="loading-spinner"></div>
      </div>
    )
  }
  
  return (
    <div className="min-h-screen px-4 py-4">
      <div>
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-4">
            <button
              onClick={() => navigate(isEdit ? `/investigations/${id}` : '/investigations')}
              className="btn-secondary"
            >
              <FiArrowLeft className="inline mr-2" />
              Back
            </button>
            <h2 className="text-3xl font-bold dark:text-white text-gray-900">
              {isEdit ? 'Edit Investigation' : 'Create Investigation'}
            </h2>
          </div>
          {!isEdit && <p className="text-sm dark:text-gray-300">Saving to: {originMissionId ? (originMission?.name || 'Selected mission') : 'Global Operations'}</p>}
          {!isEdit && originMissionId && !scope.canCreate && (
            <p role="status" className="text-sm">New investigations require edit access to an active shared mission.</p>
          )}
          
          {/* Hunt/hypothesis context banner */}
          {!isEdit && fromHuntId && (
            <div className="mt-2 px-4 py-2 rounded-lg bg-blue-500/10 border border-blue-500/30 text-sm text-blue-400 flex items-center gap-2">
              <FiArrowLeft size={14} />
              <span>This investigation will be linked to Hunt #{fromHuntId}{fromHypothesisId ? ` — Hypothesis: "${hypothesisTitle}"` : ''}</span>
            </div>
          )}
          
          {/* Auto-save indicator */}
          {!isEdit && (
            <div className="flex items-center gap-4">
              {lastSaved && (
                <div className="flex items-center gap-2 text-sm text-gray-600 dark:text-gray-400">
                  <FiCheckCircle className="text-green-500" />
                  <span>
                    {isSaving ? 'Saving...' : `Saved ${formatLastSaved(lastSaved)}`}
                  </span>
                </div>
              )}
              {formData.title && (
                <button
                  type="button"
                  onClick={clearDraft}
                  className="text-sm text-gray-600 dark:text-gray-400 hover:text-red-500 dark:hover:text-red-400"
                >
                  Clear Draft
                </button>
              )}
            </div>
          )}
        </div>
      
      <form onSubmit={handleSubmit} className="space-y-6">
        {/* Lock Controls - Only show in edit mode */}
        {isEdit && (
          <div className="card bg-blue-50 dark:bg-blue-900/20 border-blue-200 dark:border-blue-800">
            <h3 className="text-lg font-bold mb-3 dark:text-white text-gray-900 flex items-center gap-2">
              <FiLock className="text-blue-600 dark:text-blue-400" />
              Investigation Locks
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="flex items-center justify-between p-4 bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700">
                <div className="flex items-center gap-3">
                  {formData.locked_for_editing ? (
                    <FiLock className="text-red-500 text-xl" />
                  ) : (
                    <FiUnlock className="text-green-500 text-xl" />
                  )}
                  <div>
                    <div className="font-medium dark:text-white text-gray-900">Lock for Editing</div>
                    <div className="text-sm text-gray-600 dark:text-gray-400">
                      Prevent changes to this investigation
                    </div>
                  </div>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    checked={formData.locked_for_editing}
                    onChange={(e) => setFormData(prev => ({ ...prev, locked_for_editing: e.target.checked }))}
                    className="sr-only peer"
                  />
                  <div className="w-11 h-6 bg-gray-300 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer dark:bg-gray-700 peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-red-500"></div>
                </label>
              </div>
              
              <div className="flex items-center justify-between p-4 bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700">
                <div className="flex items-center gap-3">
                  {formData.locked_for_deletion ? (
                    <FiLock className="text-red-500 text-xl" />
                  ) : (
                    <FiUnlock className="text-green-500 text-xl" />
                  )}
                  <div>
                    <div className="font-medium dark:text-white text-gray-900">Lock for Deletion</div>
                    <div className="text-sm text-gray-600 dark:text-gray-400">
                      Prevent deletion of this investigation
                    </div>
                  </div>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    checked={formData.locked_for_deletion}
                    onChange={(e) => setFormData(prev => ({ ...prev, locked_for_deletion: e.target.checked }))}
                    className="sr-only peer"
                  />
                  <div className="w-11 h-6 bg-gray-300 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer dark:bg-gray-700 peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-red-500"></div>
                </label>
              </div>
            </div>
            {formData.locked_for_editing && (
              <div className="mt-3 p-3 bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 rounded-lg">
                <p className="text-sm text-yellow-800 dark:text-yellow-300">
                  <strong>Note:</strong> This investigation is locked for editing. Toggle the lock off to make changes to the form fields.
                </p>
              </div>
            )}
          </div>
        )}
        
        {/* Similar Investigations Alert - Real-time detection */}
        <SimilarInvestigationsAlert
          formData={formData}
          excludeId={isEdit ? parseInt(id) : null}
          onViewInvestigation={(invId) => navigate(`/investigations/${invId}`)}
          minScore={0.15}
          debounceMs={1000}
        />
        
        <div className="card">
          <h3 className="text-xl font-bold mb-4 dark:text-white text-gray-900">Basic Information</h3>
          
          <div className="space-y-4">
            <div>
              <label className="block text-sm font-medium mb-1">
                Title <span className="text-red-500">*</span>
              </label>
              <input
                type="text"
                name="title"
                value={formData.title}
                onChange={(e) => { handleChange(e); if (validationErrors.title) setValidationErrors(prev => ({ ...prev, title: undefined })) }}
                className={`input-field ${validationErrors.title ? 'border-red-500 ring-1 ring-red-500' : ''}`}
                disabled={isEdit && formData.locked_for_editing}
                placeholder="Enter investigation title"
                required
              />
              {validationErrors.title && <p className="text-red-500 text-xs mt-1">{validationErrors.title}</p>}
            </div>
            
            <div>
              <label className="block text-sm font-medium mb-1">
                Description
              </label>
              <textarea
                name="description"
                value={formData.description}
                onChange={handleChange}
                className="input-field"
                rows={3}
                maxLength={50000}
                placeholder="Brief description of the investigation"
              />
              <ContextualSuggestions text={formData.description} onSelect={handleSuggestionSelect('description')} />
            </div>
            
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-sm font-medium mb-1">
                  Status
                </label>
                <select
                  name="status"
                  value={formData.status}
                  onChange={handleChange}
                  className="select-field"
                  disabled={isEdit && formData.locked_for_editing}
                >
                  <option value="Open">Open</option>
                  <option value="In Progress">In Progress</option>
                  <option value="Closed">Closed</option>
                  <option value="False Positive">False Positive</option>
                  <option value="Confirmed Detection">Confirmed Detection</option>
                  <option value="Requires Additional Support">Requires Additional Support</option>
                </select>
              </div>
              
              <div>
                <label className="block text-sm font-medium mb-1">
                  Severity
                </label>
                <select
                  name="severity"
                  value={formData.severity}
                  onChange={handleChange}
                  className="select-field"
                  disabled={isEdit && formData.locked_for_editing}
                >
                  <option value="Low">Low</option>
                  <option value="Medium">Medium</option>
                  <option value="High">High</option>
                  <option value="Critical">Critical</option>
                </select>
              </div>
              
              <div>
                <label className="block text-sm font-medium mb-1">
                  Incident Type <span className="text-red-500">*</span>
                </label>
                <select
                  name="incident_type"
                  value={formData.incident_type}
                  onChange={(e) => { handleChange(e); if (validationErrors.incident_type) setValidationErrors(prev => ({ ...prev, incident_type: undefined })) }}
                  className={`select-field ${validationErrors.incident_type ? 'border-red-500 ring-1 ring-red-500' : ''}`}
                  required
                  disabled={isEdit && formData.locked_for_editing}
                >
                  <option value="">Select incident type...</option>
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
                  <option value="Threat Intelligence">Threat Intelligence</option>
                  <option value="Threat Actor">Threat Actor</option>
                  <option value="Threat Hunt">Threat Hunt</option>
                  <option value="Detection Tuning">Detection Tuning</option>
                  <option value="Suspicious Activity">Suspicious Activity</option>
                  <option value="Network Anomaly">Network Anomaly</option>
                  <option value="Template">Template</option>
                  <option value="General Note">General Note</option>
                  <option value="OTHER">OTHER</option>
                </select>
                {validationErrors.incident_type && <p className="text-red-500 text-xs mt-1">{validationErrors.incident_type}</p>}
              </div>
            </div>
            
            <div>
              <label className="block text-sm font-medium mb-1">
                Assigned Analyst <span className="text-red-500">*</span>
              </label>
              <select
                name="analyst_id"
                value={formData.analyst_id || ''}
                onChange={handleChange}
                className="select-field"
                required
                disabled={isEdit && formData.locked_for_editing}
              >
                <option value="">Select an analyst...</option>
                {analysts.map((analyst) => (
                  <option key={analyst.id} value={analyst.id}>
                    {getAnalystOptionLabel(analyst)}
                  </option>
                ))}
              </select>
              {analysts.length === 0 && (
                <p className="text-sm text-yellow-600 dark:text-yellow-400 mt-1">
                  No analysts available. Please create analyst profiles in the Setup page.
                </p>
              )}
            </div>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-3">
                <label className="block text-sm font-medium">
                  Investigation Date & Time
                </label>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="block text-xs text-gray-600 dark:text-gray-400 mb-1">
                      Date
                    </label>
                    <input
                      type="date"
                      name="investigation_date"
                      value={formData.investigation_date}
                      onChange={handleChange}
                      className="input-field"
                      disabled={isEdit && formData.locked_for_editing}
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-gray-600 dark:text-gray-400 mb-1">
                      Time
                    </label>
                    <input
                      type="time"
                      name="investigation_time"
                      value={formData.investigation_time}
                      onChange={handleChange}
                      className="input-field"
                      disabled={isEdit && formData.locked_for_editing}
                    />
                  </div>
                </div>
                <p className="text-xs text-gray-500 dark:text-gray-400">
                  When the investigation began
                </p>
              </div>
              
              <div className="space-y-3">
                <label className="block text-sm font-medium">
                  Detection Date & Time
                </label>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="block text-xs text-gray-600 dark:text-gray-400 mb-1">
                      Date
                    </label>
                    <input
                      type="date"
                      name="detection_date"
                      value={formData.detection_date}
                      onChange={handleChange}
                      className="input-field"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-gray-600 dark:text-gray-400 mb-1">
                      Time
                    </label>
                    <input
                      type="time"
                      name="detection_time"
                      value={formData.detection_time}
                      onChange={handleChange}
                      className="input-field"
                      disabled={isEdit && formData.locked_for_editing}
                    />
                  </div>
                </div>
                <p className="text-xs text-gray-500 dark:text-gray-400">
                  When the incident was first detected
                </p>
              </div>
            </div>
            
            <div>
              <label className="block text-sm font-medium mb-1">
                Tags
              </label>
              <div className="space-y-2">
                <input
                  type="text"
                  value={tagInput}
                  onChange={handleTagInputChange}
                  onKeyDown={handleTagInput}
                  className="input-field"
                  disabled={isEdit && formData.locked_for_editing}
                  placeholder="Type tags and press Enter, Space, or Comma (e.g., phishing, malware, urgent)"
                />
                <p className="text-xs text-gray-500 dark:text-gray-400">
                  Press Enter, Space, or Comma to add tags
                </p>
                
                {formData.tags.length > 0 && (
                  <div className="flex flex-wrap gap-2">
                    {formData.tags.map((tag, index) => (
                      <span
                        key={index}
                        className="inline-flex items-center gap-1 px-3 py-1 bg-teal-500/20 text-teal-600 dark:text-teal-400 rounded-full text-sm"
                      >
                        {tag}
                        <button
                          type="button"
                          onClick={() => removeTag(tag)}
                          className="hover:text-teal-700 dark:hover:text-teal-300"
                        >
                          <FiX size={14} />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* MITRE ATT&CK Techniques */}
            <div>
              <label className="block text-sm font-medium mb-1">
                MITRE ATT&CK Techniques
              </label>
              <MitreTechniquePicker
                selected={formData.mitre_techniques}
                onChange={(techs) => setFormData(prev => ({ ...prev, mitre_techniques: techs }))}
                disabled={isEdit && formData.locked_for_editing}
                isEdit={isEdit}
                investigationId={id}
              />
            </div>

          </div>
        </div>
        
        <div className="card">
          <h3 className="text-xl font-bold mb-4 dark:text-white text-gray-900">Technical Details</h3>
          
          <div className="space-y-4">
            <div>
              <label className="block text-sm font-medium mb-1">
                Affected Systems
              </label>
              <textarea
                name="affected_systems"
                value={formData.affected_systems}
                onChange={handleChange}
                className="input-field"
                rows={2}
                maxLength={50000}
                placeholder="List affected systems, one per line"
              />
              <ContextualSuggestions text={formData.affected_systems} onSelect={handleSuggestionSelect('affected_systems')} />
            </div>
            
            <div>
              <label className="block text-sm font-medium mb-1">
                Indicators of Compromise (IOCs)
              </label>
              <textarea
                name="iocs"
                value={formData.iocs}
                onChange={handleChange}
                className="input-field"
                rows={3}
                maxLength={50000}
                placeholder="IP addresses, file hashes, domains, etc."
              />
              <ContextualSuggestions text={formData.iocs} onSelect={handleSuggestionSelect('iocs')} />
            </div>
            
            <div>
              <label className="block text-sm font-medium mb-1">
                Initial Findings
              </label>
              <textarea
                name="initial_findings"
                value={formData.initial_findings}
                onChange={handleChange}
                className="input-field"
                rows={4}
                maxLength={50000}
                placeholder="Key findings from the investigation"
              />
              <ContextualSuggestions text={formData.initial_findings} onSelect={handleSuggestionSelect('initial_findings')} />
            </div>
            
            <div>
              <label className="block text-sm font-medium mb-1">
                Actions Taken
              </label>
              <textarea
                name="actions_taken"
                value={formData.actions_taken}
                onChange={handleChange}
                className="input-field"
                rows={4}
                maxLength={50000}
                placeholder="Actions taken to remediate the incident"
              />
              <ContextualSuggestions text={formData.actions_taken} onSelect={handleSuggestionSelect('actions_taken')} />
            </div>
            
            <div>
              <label className="block text-sm font-medium mb-1">
                Recommendations
              </label>
              <textarea
                name="recommendations"
                value={formData.recommendations}
                onChange={handleChange}
                className="input-field"
                rows={3}
                maxLength={50000}
                placeholder="Key takeaways and improvements for the future"
              />
              <ContextualSuggestions text={formData.recommendations} onSelect={handleSuggestionSelect('recommendations')} />
            </div>
          </div>
        </div>
        
        <div className="card">
          <h3 className="text-xl font-bold mb-4 dark:text-white text-gray-900">Attachments</h3>
          
          <div className="space-y-4">
            <div>
              <label className="block text-sm font-medium mb-2">
                Screenshots & Files
              </label>
              <div className="flex items-center gap-4">
                <label className="btn-secondary cursor-pointer">
                  <FiUpload className="inline mr-2" />
                  Choose Files
                  <input
                    type="file"
                    multiple
                    onChange={handleFileChange}
                    className="hidden"
                    accept="image/*,.pdf,.doc,.docx,.txt,.log,.pcap,.json,.xml,.csv"
                  />
                </label>
                <span className="text-sm text-gray-500 dark:text-gray-400">
                  Max 10MB per file. Supported: images, PDFs, documents, logs
                </span>
              </div>
            </div>
            
            {files.length > 0 && (
              <div className="space-y-2">
                <p className="text-sm font-medium dark:text-gray-300 text-gray-700">
                  {files.length} file(s) selected:
                </p>
                <div className="space-y-2">
                  {files.map((file, index) => (
                    <div
                      key={index}
                      className="flex items-center justify-between p-3 bg-gray-100 dark:bg-gray-800 rounded-lg"
                    >
                      <div className="flex items-center gap-3">
                        {getFileIcon(file.name)}
                        <div>
                          <p className="text-sm font-medium dark:text-white text-gray-900">
                            {file.name}
                          </p>
                          <p className="text-xs text-gray-500 dark:text-gray-400">
                            {(file.size / 1024).toFixed(1)} KB
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => removeFile(index)}
                        className="text-red-500 hover:text-red-600 p-1"
                        title="Remove file"
                      >
                        <FiX size={20} />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
            
            {files.length > 0 && !formData.analyst_id && (
              <div className="p-3 bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 rounded-lg">
                <p className="text-sm text-yellow-800 dark:text-yellow-200">
                  ⚠️ Please select an analyst before saving. Files will be associated with the selected analyst.
                </p>
              </div>
            )}
          </div>
        </div>
        
        <div className="flex gap-4">
          <button
            type="submit"
            disabled={createMutation.isPending || updateMutation.isPending || uploadingFiles || (!isEdit && !scope.canCreate)}
            className="btn-primary flex items-center gap-2"
          >
            <FiSave />
            {uploadingFiles ? 'Uploading Files...' : createMutation.isPending || updateMutation.isPending ? 'Saving...' : 'Save Investigation'}
          </button>
          <button
            type="button"
            onClick={() => navigate(isEdit ? `/investigations/${id}` : '/investigations')}
            className="btn-secondary"
          >
            Cancel
          </button>
        </div>
      </form>
      </div>
    </div>
  )
}

export default InvestigationForm

