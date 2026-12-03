import { useState, useMemo, useEffect } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiDownload, FiFileText, FiX, FiEye, FiClock, FiUser, FiAlertTriangle, FiBarChart2, FiCalendar, FiCheckSquare, FiSettings, FiChevronLeft, FiChevronRight, FiShield, FiImage, FiEdit3, FiLayers, FiClipboard, FiTarget, FiCrosshair, FiGlobe, FiDatabase, FiBookmark, FiChevronDown } from 'react-icons/fi'
import { BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'
import api from '../../api/client'
import { format, isWithinInterval, parseISO, startOfDay, endOfDay } from 'date-fns'
import toast from 'react-hot-toast'
import { useConfirm } from '../../hooks/useConfirm'
import { useAIFeature } from '../../contexts/AIFeatureContext'
import { SEVERITY_HEX, STATUS_HEX } from '../common/statusColors'

const CHART_COLORS = {
  ...SEVERITY_HEX,
  ...STATUS_HEX,
  Unknown: '#95a5a6',
}

// TLP (Traffic Light Protocol) classification levels
const TLP_LEVELS = [
  { value: 'none', label: 'No Classification', color: 'bg-gray-500', textColor: 'text-gray-700' },
  { value: 'TLP:WHITE', label: 'TLP:WHITE - Unlimited', color: 'bg-white border border-gray-400', textColor: 'text-gray-900' },
  { value: 'TLP:GREEN', label: 'TLP:GREEN - Community', color: 'bg-green-500', textColor: 'text-green-700' },
  { value: 'TLP:AMBER', label: 'TLP:AMBER - Limited', color: 'bg-amber-500', textColor: 'text-amber-700' },
  { value: 'TLP:AMBER+STRICT', label: 'TLP:AMBER+STRICT - Restricted', color: 'bg-teal-500', textColor: 'text-teal-700' },
  { value: 'TLP:RED', label: 'TLP:RED - Personal Only', color: 'bg-red-600', textColor: 'text-red-700' },
]

// Default report sections
const DEFAULT_SECTIONS = {
  // Report Structure
  executiveSummary: true,
  tableOfContents: true,
  analytics: true,
  timeline: true,
  reportContext: true,
  // Investigation Details
  metadata: true,
  description: true,
  iocs: true,
  affectedSystems: true,
  findings: true,
  actions: true,
  recommendations: true,
  // Analyst & Activity
  analystActivity: true,
  comments: true,
  attachments: true,
  linkedRules: true,
  statusHistory: true,
  // Security Context
  mitreAttack: true,
  attackMap: true,
  riskAssessment: true,
  complianceMapping: false,
  // Action & Review
  actionItems: true,
  lessonsLearned: false,
  // Hunt Operations
  huntOperationsSummary: true,
  huntHypotheses: true,
  huntEvidence: true,
  // Intelligence
  threatIntelSummary: true,
  threatActorProfiles: true,
  iocCorrelation: true,
  // Infrastructure & Telemetry
  ipamCoverage: true,
  dataSourceMetrics: false,
  // Comparative Analytics
  comparativeAnalytics: true,
}

// Section labels for UI
const SECTION_LABELS = {
  executiveSummary: { label: 'Executive Summary', category: 'Report Structure', description: 'High-level findings for leadership' },
  tableOfContents: { label: 'Table of Contents', category: 'Report Structure', description: 'Report navigation with page numbers' },
  analytics: { label: 'Analytics Charts', category: 'Report Structure', description: 'Severity, status, and other distributions' },
  timeline: { label: 'Investigation Timeline', category: 'Report Structure', description: 'Visual timeline of all events' },
  reportContext: { label: 'Selection Coverage and Provenance', category: 'Report Structure', description: 'Case metrics, detection feedback, ATT&CK coverage, hunt phase progress, and IOC-matched intel sources' },
  metadata: { label: 'Basic Metadata', category: 'Investigation Details', description: 'ID, status, severity, analyst, dates' },
  description: { label: 'Description', category: 'Investigation Details', description: 'Investigation description text' },
  iocs: { label: 'Indicators of Compromise', category: 'Investigation Details', description: 'IPs, domains, hashes, etc.' },
  affectedSystems: { label: 'Affected Systems', category: 'Investigation Details', description: 'Systems impacted by incident' },
  findings: { label: 'Initial Findings', category: 'Investigation Details', description: 'Early investigation discoveries' },
  actions: { label: 'Actions Taken', category: 'Investigation Details', description: 'Containment and response actions' },
  recommendations: { label: 'Recommendations', category: 'Investigation Details', description: 'Suggested remediation steps' },
  analystActivity: { label: 'Analyst Activity Summary', category: 'Analyst & Activity', description: 'Work performed and response metrics' },
  comments: { label: 'Comments', category: 'Analyst & Activity', description: 'Investigation notes and updates' },
  attachments: { label: 'Attachments', category: 'Analyst & Activity', description: 'Evidence files and screenshots' },
  linkedRules: { label: 'Linked Detection Rules', category: 'Analyst & Activity', description: 'Related detection rules' },
  statusHistory: { label: 'Status History', category: 'Analyst & Activity', description: 'Status change audit trail' },
  mitreAttack: { label: 'MITRE ATT&CK Mapping', category: 'Security Context', description: 'Tactics, techniques, and procedures' },
  attackMap: { label: 'Attack Map', category: 'Security Context', description: 'Network topology and attack path diagram' },
  riskAssessment: { label: 'Standalone Assessment Limitations', category: 'Security Context', description: 'Explains what the export does not verify when there is no Executive Summary' },
  complianceMapping: { label: 'Compliance Assessment Status', category: 'Security Context', description: 'States whether compliance is assessed, not a control attestation' },
  actionItems: { label: 'Suggested Follow-up', category: 'Action & Review', description: 'Suggestions based on case records, not assigned tasks' },
  lessonsLearned: { label: 'Post-incident Review Status', category: 'Action & Review', description: 'States whether documented review findings are available' },
  huntOperationsSummary: { label: 'Hunt Operations Summary', category: 'Hunt Operations', description: 'Linked threat hunts overview and metrics' },
  huntHypotheses: { label: 'Hunt Hypotheses & Verdicts', category: 'Hunt Operations', description: 'Testable hypotheses with confirmation status' },
  huntEvidence: { label: 'Hunt Evidence', category: 'Hunt Operations', description: 'Artifacts and observations from hunts' },
  threatIntelSummary: { label: 'Threat Intelligence Summary', category: 'Intelligence', description: 'Related intel reports and advisories' },
  threatActorProfiles: { label: 'Threat Actor Profiles', category: 'Intelligence', description: 'Attributed adversary dossiers and TTPs' },
  iocCorrelation: { label: 'IOC Cross-Correlation', category: 'Intelligence', description: 'IOC matches across intel and threat actors' },
  ipamCoverage: { label: 'Selected Case IPAM Matches', category: 'Infrastructure & Telemetry', description: 'Inventory matches for hosts referenced by the selected investigations' },
  dataSourceMetrics: { label: 'Global Data Source Appendix', category: 'Infrastructure & Telemetry', description: 'Optional platform-wide source health, not case evidence' },
  comparativeAnalytics: { label: 'Comparative Analytics', category: 'Comparative Analytics', description: 'Cross-investigation trends and patterns' },
}

// Section categories with icons and ordering
const SECTION_CATEGORIES = [
  'Report Structure',
  'Investigation Details',
  'Analyst & Activity',
  'Security Context',
  'Hunt Operations',
  'Intelligence',
  'Infrastructure & Telemetry',
  'Action & Review',
  'Comparative Analytics',
]

const CATEGORY_ICONS = {
  'Report Structure': <FiLayers className="text-teal-500" />,
  'Investigation Details': <FiFileText className="text-blue-500" />,
  'Analyst & Activity': <FiUser className="text-green-500" />,
  'Security Context': <FiShield className="text-purple-500" />,
  'Hunt Operations': <FiCrosshair className="text-orange-500" />,
  'Intelligence': <FiGlobe className="text-red-500" />,
  'Infrastructure & Telemetry': <FiDatabase className="text-cyan-500" />,
  'Action & Review': <FiClipboard className="text-cyan-500" />,
  'Comparative Analytics': <FiBarChart2 className="text-pink-500" />,
}

// Template presets
const REPORT_TEMPLATES = {
  full: { label: 'Full Report', description: 'Detailed case report and supporting evidence', icon: '📋', sections: { ...DEFAULT_SECTIONS } },
  executive: {
    label: 'Executive Brief', description: 'Key findings, limitations, and case metrics', icon: '👔',
    sections: Object.fromEntries(Object.keys(DEFAULT_SECTIONS).map(k => [k, ['executiveSummary', 'riskAssessment', 'analytics'].includes(k)]))
  },
  technical: {
    label: 'Technical Deep-Dive', description: 'All investigation and security details', icon: '🔧',
    sections: Object.fromEntries(Object.keys(DEFAULT_SECTIONS).map(k => [k, DEFAULT_SECTIONS[k] && !['executiveSummary', 'tableOfContents'].includes(k)]))
  },
  huntReport: {
    label: 'Hunt Report', description: 'Hunt operations, evidence, and hypotheses', icon: '🎯',
    sections: Object.fromEntries(Object.keys(DEFAULT_SECTIONS).map(k => [k, ['executiveSummary', 'tableOfContents', 'huntOperationsSummary', 'huntHypotheses', 'huntEvidence', 'mitreAttack', 'threatActorProfiles', 'iocCorrelation', 'analytics', 'reportContext'].includes(k)]))
  },
  intelReport: {
    label: 'Intelligence Report', description: 'Threat intel, actors, and IOC correlation', icon: '🕵️',
    sections: Object.fromEntries(Object.keys(DEFAULT_SECTIONS).map(k => [k, ['executiveSummary', 'tableOfContents', 'threatIntelSummary', 'threatActorProfiles', 'iocCorrelation', 'iocs', 'mitreAttack', 'analytics', 'reportContext'].includes(k)]))
  },
  compliance: {
    label: 'Assessment Brief', description: 'Case history, ATT&CK mappings, and assessment limitations', icon: '📜',
    sections: Object.fromEntries(Object.keys(DEFAULT_SECTIONS).map(k => [k, ['executiveSummary', 'tableOfContents', 'complianceMapping', 'riskAssessment', 'mitreAttack', 'statusHistory', 'actionItems', 'lessonsLearned', 'analytics'].includes(k)]))
  },
  infrastructure: {
    label: 'Infrastructure Review', description: 'IPAM, data sources, and affected systems', icon: '🏗️',
    sections: Object.fromEntries(Object.keys(DEFAULT_SECTIONS).map(k => [k, ['executiveSummary', 'tableOfContents', 'ipamCoverage', 'affectedSystems', 'attackMap', 'analytics'].includes(k)]))
  },
}

// Default branding settings
const DEFAULT_BRANDING = {
  organizationName: '',
  logoBase64: null,
  primaryColor: '#14B8A6',
  footerText: '',
  includeContactInfo: false,
  contactEmail: '',
  contactPhone: '',
}

const PAGE_SIZE_OPTIONS = [10, 25, 50, 100]

function ExportReports() {
  const { aiEnabled, loading: aiLoading } = useAIFeature()
  const [aiBrief, setAiBrief] = useState(null)
  const [isDrafting, setIsDrafting] = useState(false)
  const confirm = useConfirm()
  const [selectedIds, setSelectedIds] = useState(new Set())
  const [previewData, setPreviewData] = useState(null)
  const [showPreview, setShowPreview] = useState(false)
  const [exportFormat, setExportFormat] = useState(() => {
    try { return localStorage.getItem('export_reports_last_format') || 'pdf' } catch { return 'pdf' }
  })
  const [isExporting, setIsExporting] = useState(false)
  const [searchTerm, setSearchTerm] = useState('')
  const [filterSeverity, setFilterSeverity] = useState('all')
  const [filterStatus, setFilterStatus] = useState('all')
  
  // Date range filter
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')
  const [dateColumn, setDateColumn] = useState('created_at')
  
  // Pagination
  const [currentPage, setCurrentPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)
  
  // Classification
  const [classification, setClassification] = useState(() => {
    try { return localStorage.getItem('export_reports_last_classification') || 'none' } catch { return 'none' }
  })
  
  // Section selector — restore the last-used template/custom combo
  const [sections, setSections] = useState(() => {
    try {
      const savedTemplate = localStorage.getItem('export_reports_last_template')
      if (savedTemplate === 'custom') {
        const savedSections = JSON.parse(localStorage.getItem('export_reports_last_sections') || 'null')
        if (savedSections) return { ...DEFAULT_SECTIONS, ...savedSections, dataSourceMetrics: false }
      } else if (savedTemplate && REPORT_TEMPLATES[savedTemplate]) {
        return { ...REPORT_TEMPLATES[savedTemplate].sections, dataSourceMetrics: false }
      }
    } catch { /* fall through to default */ }
    return DEFAULT_SECTIONS
  })
  const [showSectionSelector, setShowSectionSelector] = useState(false)
  const [activeTemplate, setActiveTemplate] = useState(() => {
    try {
      const saved = localStorage.getItem('export_reports_last_template')
      return saved === 'custom' ? null : (saved && REPORT_TEMPLATES[saved] ? saved : 'full')
    } catch { return 'full' }
  })
  
  // Branding settings
  const [branding, setBranding] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem('export_reports_last_branding') || 'null')
      return saved || DEFAULT_BRANDING
    } catch { return DEFAULT_BRANDING }
  })
  const [showBrandingModal, setShowBrandingModal] = useState(false)
  
  // Report metadata
  const [reportTitle, setReportTitle] = useState('')
  const [reportVersion, setReportVersion] = useState(() => {
    try { return localStorage.getItem('export_reports_last_version') || '1.0' } catch { return '1.0' }
  })

  // Persist last-used settings (not reportTitle/selectedIds/filters — those
  // are per-export, not defaults worth remembering) so repeat exports don't
  // require reconfiguring format/classification/template/branding each time.
  useEffect(() => {
    try { localStorage.setItem('export_reports_last_format', exportFormat) } catch { /* storage unavailable */ }
  }, [exportFormat])
  useEffect(() => {
    try { localStorage.setItem('export_reports_last_classification', classification) } catch { /* storage unavailable */ }
  }, [classification])
  useEffect(() => {
    try {
      localStorage.setItem('export_reports_last_template', activeTemplate || 'custom')
      if (!activeTemplate) localStorage.setItem('export_reports_last_sections', JSON.stringify(sections))
    } catch { /* storage unavailable */ }
  }, [activeTemplate, sections])
  useEffect(() => {
    try { localStorage.setItem('export_reports_last_branding', JSON.stringify(branding)) } catch { /* storage unavailable */ }
  }, [branding])
  useEffect(() => {
    try { localStorage.setItem('export_reports_last_version', reportVersion) } catch { /* storage unavailable */ }
  }, [reportVersion])

  // Fetch all investigations
  const { data: investigations = [], isLoading } = useQuery({
    queryKey: ['investigations'],
    queryFn: async () => {
      const response = await api.get('/investigations')
      return response.data
    },
  })

  // Filter investigations with date range
  const filteredInvestigations = useMemo(() => {
    return investigations.filter(inv => {
      const matchesSearch = inv.title.toLowerCase().includes(searchTerm.toLowerCase()) ||
                           inv.description?.toLowerCase().includes(searchTerm.toLowerCase())
      const matchesSeverity = filterSeverity === 'all' || inv.severity?.toLowerCase() === filterSeverity
      const matchesStatus = filterStatus === 'all' || inv.status?.toLowerCase() === filterStatus
      
      // Date range filter
      let matchesDateRange = true
      if (dateFrom || dateTo) {
        const dateField = dateColumn === 'detection_datetime' ? inv.detection_datetime
          : dateColumn === 'investigation_datetime' ? inv.investigation_datetime
          : inv.created_at
        const invDate = dateField ? new Date(dateField) : null
        if (invDate) {
          if (dateFrom && dateTo) {
            matchesDateRange = isWithinInterval(invDate, {
              start: startOfDay(parseISO(dateFrom)),
              end: endOfDay(parseISO(dateTo))
            })
          } else if (dateFrom) {
            matchesDateRange = invDate >= startOfDay(parseISO(dateFrom))
          } else if (dateTo) {
            matchesDateRange = invDate <= endOfDay(parseISO(dateTo))
          }
        } else {
          matchesDateRange = false
        }
      }
      
      return matchesSearch && matchesSeverity && matchesStatus && matchesDateRange
    })
  }, [investigations, searchTerm, filterSeverity, filterStatus, dateFrom, dateTo, dateColumn])

  // Pagination
  const totalPages = Math.ceil(filteredInvestigations.length / pageSize)
  const paginatedInvestigations = useMemo(() => {
    const startIndex = (currentPage - 1) * pageSize
    return filteredInvestigations.slice(startIndex, startIndex + pageSize)
  }, [filteredInvestigations, currentPage, pageSize])

  // Reset to page 1 when filters change
  const handleFilterChange = (setter, value) => {
    setter(value)
    setCurrentPage(1)
  }

  const toggleSelection = (id) => {
    setSelectedIds(prev => {
      const newSet = new Set(prev)
      if (newSet.has(id)) {
        newSet.delete(id)
      } else {
        newSet.add(id)
      }
      return newSet
    })
  }

  const selectAll = () => {
    setSelectedIds(prev => {
      const newSet = new Set(prev)
      filteredInvestigations.forEach(inv => newSet.add(inv.id))
      return newSet
    })
  }

  const selectAllVisible = () => {
    setSelectedIds(prev => {
      const newSet = new Set(prev)
      paginatedInvestigations.forEach(inv => newSet.add(inv.id))
      return newSet
    })
  }

  // Sections that are only relevant for document formats (PDF/DOCX)
  const DOCUMENT_ONLY_SECTIONS = new Set([
    'executiveSummary', 'tableOfContents', 'analytics', 'timeline',
    'analystActivity', 'linkedRules', 'statusHistory',
    'mitreAttack', 'attackMap', 'riskAssessment', 'complianceMapping',
    'actionItems', 'lessonsLearned',
    'huntOperationsSummary', 'huntHypotheses', 'huntEvidence',
    'threatIntelSummary', 'threatActorProfiles', 'iocCorrelation',
    'ipamCoverage', 'comparativeAnalytics',
  ])
  const isDocumentFormat = exportFormat === 'pdf' || exportFormat === 'docx'
  const selectionKey = Array.from(selectedIds).sort((a, b) => a - b).join(',')
  const currentBrief = aiBrief?.selectionKey === selectionKey ? aiBrief : null
  const canDraft = aiEnabled && !aiLoading && isDocumentFormat

  async function draftAiBrief() {
    setAiBrief(null)
    setIsDrafting(true)
    try {
      const { data } = await api.post('/investigations/export/ai-brief', {
        investigation_ids: Array.from(selectedIds),
      })
      setAiBrief({ selectionKey, text: data.draft, approved: false })
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Could not draft the report brief')
    } finally {
      setIsDrafting(false)
    }
  }

  // Fetch linked counts for investigations (hunt/intel badges)
  const { data: linkedCounts = {} } = useQuery({
    queryKey: ['investigation-linked-counts', investigations.map(i => i.id).join(',')],
    queryFn: async () => {
      if (investigations.length === 0) return {}
      const ids = investigations.map(i => i.id)
      try {
        const response = await api.post('/investigations/export/linked-counts', ids)
        return response.data
      } catch { return {} }
    },
    enabled: investigations.length > 0,
    staleTime: 60000,
  })

  const clearSelection = () => {
    setSelectedIds(new Set())
  }

  const handlePreview = async () => {
    const selectedArray = Array.from(selectedIds)
    if (selectedArray.length === 0) {
      toast.error('Please select at least one investigation')
      return
    }

    try {
      const response = await api.post('/investigations/export/preview', selectedArray, {
        params: { report_context: sections.reportContext && exportFormat !== 'csv',
          global_sources: sections.dataSourceMetrics && exportFormat !== 'csv' },
      })
      setPreviewData(response.data)
      setShowPreview(true)
      toast.success('Preview generated')
    } catch (error) {
      toast.error('Failed to generate preview')
    }
  }

  const handleExport = async () => {
    const selectedArray = Array.from(selectedIds)
    if (selectedArray.length === 0) {
      toast.error('Please select at least one investigation')
      return
    }

    // Confirmation for large exports
    if (selectedArray.length > 10) {
      const enabledCount = Object.values(sections).filter(Boolean).length
      const confirmed = await confirm({
        title: 'Confirm large export',
        message: `You are about to export ${selectedArray.length} investigations with ${enabledCount} sections enabled as ${exportFormat.toUpperCase()}. This may take a while for large datasets.`,
        confirmLabel: 'Export',
        severity: 'warning',
      })
      if (!confirmed) return
    }

    setIsExporting(true)
    
    try {
      let endpoint = '/investigations/export/pdf'
      let extension = 'pdf'
      let mimeType = 'application/pdf'
      
      if (exportFormat === 'pdf') {
        endpoint = '/investigations/export/pdf'
        extension = 'pdf'
        mimeType = 'application/pdf'
      } else if (exportFormat === 'docx') {
        endpoint = '/investigations/export/docx'
        extension = 'docx'
        mimeType = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
      } else if (exportFormat === 'xlsx') {
        endpoint = '/investigations/export/xlsx'
        extension = 'xlsx'
        mimeType = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
      } else if (exportFormat === 'csv') {
        endpoint = '/investigations/export/csv'
        extension = 'csv'
        mimeType = 'text/csv'
      }
      
      // Build export options
      const exportOptions = {
        investigation_ids: selectedArray,
        sections: sections,
        classification: classification !== 'none' ? classification : null,
        branding: branding.organizationName || branding.logoBase64 || branding.footerText ? branding : null,
        reportTitle: reportTitle || null,
        reportVersion: reportVersion || '1.0',
        reviewedAiBrief: canDraft && currentBrief?.approved ? currentBrief.text.trim() : null,
      }
      
      const response = await api.post(endpoint, exportOptions, {
        responseType: 'blob'
      })

      const url = window.URL.createObjectURL(new Blob([response.data], { type: mimeType }))
      const link = document.createElement('a')
      link.href = url
      const safeTitle = reportTitle ? reportTitle.replace(/[^a-zA-Z0-9_\- ]/g, '').replace(/\s+/g, '_').slice(0, 60) : 'investigation_report'
      link.setAttribute('download', `${safeTitle}_${format(new Date(), 'yyyyMMdd_HHmm')}.${extension}`)
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.URL.revokeObjectURL(url)

      toast.success(`Report exported successfully as ${extension.toUpperCase()}`)
    } catch (error) {
      let errorMsg = 'Failed to export report'
      if (error.response?.data instanceof Blob) {
        try {
          const text = await error.response.data.text()
          try {
            const parsed = JSON.parse(text)
            errorMsg = parsed.detail || errorMsg
          } catch {
            errorMsg = text.slice(0, 200) || errorMsg
          }
        } catch {}
      } else if (error.response?.data?.detail) {
        errorMsg = error.response.data.detail
      }
      toast.error(errorMsg)
    } finally {
      setIsExporting(false)
    }
  }

  const toggleSection = (key) => {
    setSections(prev => ({
      ...prev,
      [key]: !prev[key]
    }))
  }

  const selectAllSections = () => {
    setSections(Object.fromEntries(Object.keys(SECTION_LABELS).map(k => [k, true])))
    setActiveTemplate(null)
  }

  const clearAllSections = () => {
    setSections(Object.fromEntries(Object.keys(SECTION_LABELS).map(k => [k, false])))
    setActiveTemplate(null)
  }

  const applyTemplate = (templateKey) => {
    const template = REPORT_TEMPLATES[templateKey]
    if (template) {
      setSections({ ...template.sections })
      setActiveTemplate(templateKey)
    }
  }

  const clearDateFilter = () => {
    setDateFrom('')
    setDateTo('')
    setCurrentPage(1)
  }

  const getSeverityColor = (severity) => {
    switch (severity?.toLowerCase()) {
      case 'critical': return 'text-red-600 dark:text-red-400 bg-red-100 dark:bg-red-900/30'
      case 'high': return 'text-orange-600 dark:text-orange-400 bg-orange-100 dark:bg-orange-900/30'
      case 'medium': return 'text-yellow-600 dark:text-yellow-400 bg-yellow-100 dark:bg-yellow-900/30'
      case 'low': return 'text-blue-600 dark:text-blue-400 bg-blue-100 dark:bg-blue-900/30'
      default: return 'text-gray-600 dark:text-gray-400 bg-gray-100 dark:bg-gray-900/30'
    }
  }

  const getStatusColor = (status) => {
    switch (status?.toLowerCase()) {
      case 'closed': return 'text-green-600 dark:text-green-400 bg-green-100 dark:bg-green-900/30'
      case 'in progress': return 'text-blue-600 dark:text-blue-400 bg-blue-100 dark:bg-blue-900/30'
      case 'open': return 'text-yellow-600 dark:text-yellow-400 bg-yellow-100 dark:bg-yellow-900/30'
      default: return 'text-gray-600 dark:text-gray-400 bg-gray-100 dark:bg-gray-900/30'
    }
  }

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="loading-spinner"></div>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="card">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-3xl font-bold dark:text-white text-gray-900 flex items-center gap-3">
                <FiDownload className="text-teal-500" />
                Export Reports
              </h1>
              <p className="dark:text-gray-400 text-gray-600 mt-2">
                Select investigations to export as professional reports in multiple formats
              </p>
            </div>
            <div className="flex items-center gap-3">
              <span className="text-sm dark:text-gray-400 text-gray-600">
                {selectedIds.size} selected
              </span>
              {classification !== 'none' && (
                <span className={`px-2 py-1 rounded text-xs font-bold text-white ${TLP_LEVELS.find(t => t.value === classification)?.color}`}>
                  {classification}
                </span>
              )}
            </div>
          </div>

          {/* Export Progress Bar */}
          {isExporting && (
            <div className="mb-6">
              <div className="flex items-center justify-between mb-2">
                <span className="text-sm font-medium dark:text-gray-300 text-gray-700">Generating report...</span>
              </div>
              <div className="w-full bg-gray-200 dark:bg-gray-700 rounded-full h-3 overflow-hidden">
                <div 
                  className="bg-teal-500 h-3 rounded-full animate-pulse"
                  style={{ width: '100%', animation: 'indeterminate 1.5s ease-in-out infinite' }}
                />
              </div>
              <style>{`@keyframes indeterminate { 0% { transform: translateX(-100%); width: 40%; } 50% { transform: translateX(50%); width: 40%; } 100% { transform: translateX(250%); width: 40%; } }`}</style>
            </div>
          )}

          {/* Export Controls - Row 1 */}
          <div className="grid grid-cols-1 md:grid-cols-5 gap-4 mb-4">
            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                Format
              </label>
              <select
                value={exportFormat}
                onChange={(e) => setExportFormat(e.target.value)}
                className="input-field w-full"
              >
                <option value="pdf">PDF Document</option>
                <option value="docx">Word Document (DOCX)</option>
                <option value="xlsx">Excel Spreadsheet (XLSX)</option>
                <option value="csv">CSV Data File</option>
              </select>
            </div>

            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                <FiShield className="inline mr-1" />
                Classification
              </label>
              <select
                value={classification}
                onChange={(e) => setClassification(e.target.value)}
                className="input-field w-full"
              >
                {TLP_LEVELS.map(level => (
                  <option key={level.value} value={level.value}>{level.label}</option>
                ))}
              </select>
            </div>

            <div className="flex items-end">
              <button
                onClick={() => setShowSectionSelector(true)}
                className="btn-secondary w-full flex items-center justify-center gap-2"
              >
                <FiSettings />
                Sections
              </button>
            </div>

            <div className="flex items-end">
              <button
                onClick={handlePreview}
                disabled={selectedIds.size === 0}
                className="btn-secondary w-full flex items-center justify-center gap-2"
              >
                <FiEye />
                Preview
              </button>
            </div>

            <div className="flex items-end">
              <button
                onClick={handleExport}
                disabled={selectedIds.size === 0 || isExporting}
                className="btn-primary w-full flex items-center justify-center gap-2"
              >
                {isExporting ? (
                  <>
                    <div className="loading-spinner-small"></div>
                    Exporting...
                  </>
                ) : (
                  <>
                    <FiDownload />
                    Export {exportFormat.toUpperCase()}
                  </>
                )}
              </button>
            </div>
          </div>

          {canDraft && (
            <section className="space-y-2 rounded-lg border p-3">
              <h3 className="font-semibold">AI-assisted brief</h3>
              <p className="text-sm">Draft a leadership brief from selected-case counts using the AI provider configured in Admin Settings. Only counts are sent: no case notes, titles, or raw indicators.</p>
              <button type="button" className="btn-secondary"
                disabled={!selectedIds.size || selectedIds.size > 100 || isDrafting} onClick={draftAiBrief}>
                {isDrafting ? 'Drafting...' : currentBrief ? 'Regenerate brief' : 'Draft AI brief'}
              </button>
              {selectedIds.size > 100 && <p className="text-sm">Select at most 100 investigations to draft a brief.</p>}
              {currentBrief && (
                <>
                  <textarea className="input-field w-full" aria-label="AI brief draft" rows={6} maxLength={4000}
                    value={currentBrief.text} onChange={(event) => {
                      setAiBrief({ ...currentBrief, text: event.target.value, approved: false })
                    }} />
                  <label className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={currentBrief.approved} disabled={!currentBrief.text.trim()}
                      onChange={(event) => setAiBrief({ ...currentBrief, approved: event.target.checked })} />
                    I reviewed this brief and want to include it in the export
                  </label>
                </>
              )}
            </section>
          )}

          {/* Export Controls - Row 2: Report Settings */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-4">
            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                <FiEdit3 className="inline mr-1" />
                Report Title (Optional)
              </label>
              <input
                type="text"
                value={reportTitle}
                onChange={(e) => setReportTitle(e.target.value)}
                placeholder="Custom report title..."
                className="input-field w-full"
              />
            </div>

            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                Version
              </label>
              <input
                type="text"
                value={reportVersion}
                onChange={(e) => setReportVersion(e.target.value)}
                placeholder="1.0"
                className="input-field w-full"
              />
            </div>

            <div className="flex items-end">
              <button
                onClick={() => setShowBrandingModal(true)}
                className="btn-secondary w-full flex items-center justify-center gap-2"
              >
                <FiImage />
                Branding
                {branding.organizationName && <span className="text-xs bg-teal-500 text-white px-1.5 py-0.5 rounded">Set</span>}
              </button>
            </div>

            <div className="flex items-end">
              <div className="w-full text-sm dark:text-gray-400 text-gray-600 bg-gray-50 dark:bg-gray-800 rounded-lg p-2 border border-gray-200 dark:border-gray-700">
                <div className="flex items-center justify-between">
                  <span>Sections enabled:</span>
                  <span className="font-semibold text-teal-500">
                    {Object.values(sections).filter(Boolean).length} / {Object.keys(SECTION_LABELS).length}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Bulk Actions */}
          <div className="flex items-center gap-3 mb-6 pb-6 border-b border-gray-200 dark:border-gray-700">
            <span className="text-sm font-medium dark:text-gray-300 text-gray-700">
              Bulk Actions:
            </span>
            <button
              onClick={selectAll}
              disabled={filteredInvestigations.length === 0}
              className="btn-secondary flex items-center gap-2"
            >
              Select All ({filteredInvestigations.length})
            </button>
            <button
              onClick={clearSelection}
              disabled={selectedIds.size === 0}
              className="btn-secondary flex items-center gap-2 text-red-500 hover:text-red-600"
            >
              <FiX />
              Clear
            </button>
            
            {/* Toggle Switch for Select All */}
            <div className="flex items-center gap-2 ml-auto">
              <span className="text-sm dark:text-gray-300 text-gray-700">
                Select Page
              </span>
              <button
                onClick={() => {
                  const allPageSelected = paginatedInvestigations.length > 0 && paginatedInvestigations.every(inv => selectedIds.has(inv.id))
                  if (allPageSelected) {
                    setSelectedIds(prev => {
                      const newSet = new Set(prev)
                      paginatedInvestigations.forEach(inv => newSet.delete(inv.id))
                      return newSet
                    })
                  } else {
                    selectAllVisible()
                  }
                }}
                disabled={paginatedInvestigations.length === 0}
                className={`relative inline-flex h-6 w-11 flex-shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-teal-500 focus:ring-offset-2 ${
                  paginatedInvestigations.length > 0 && paginatedInvestigations.every(inv => selectedIds.has(inv.id))
                    ? 'bg-teal-500' 
                    : 'bg-gray-200 dark:bg-gray-700'
                } ${paginatedInvestigations.length === 0 ? 'opacity-50 cursor-not-allowed' : ''}`}
                role="switch"
                aria-checked={paginatedInvestigations.length > 0 && paginatedInvestigations.every(inv => selectedIds.has(inv.id))}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                    paginatedInvestigations.length > 0 && paginatedInvestigations.every(inv => selectedIds.has(inv.id))
                      ? 'translate-x-5' 
                      : 'translate-x-0'
                  }`}
                />
              </button>
            </div>
          </div>

          {/* Filters */}
          <div className="grid grid-cols-1 md:grid-cols-6 gap-4">
            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                Search
              </label>
              <input
                type="text"
                placeholder="Search by title or description..."
                value={searchTerm}
                onChange={(e) => handleFilterChange(setSearchTerm, e.target.value)}
                className="input-field w-full"
              />
            </div>

            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                Filter by Severity
              </label>
              <select
                value={filterSeverity}
                onChange={(e) => handleFilterChange(setFilterSeverity, e.target.value)}
                className="input-field w-full"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>

            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                Filter by Status
              </label>
              <select
                value={filterStatus}
                onChange={(e) => handleFilterChange(setFilterStatus, e.target.value)}
                className="input-field w-full"
              >
                <option value="all">All Statuses</option>
                <option value="open">Open</option>
                <option value="in progress">In Progress</option>
                <option value="closed">Closed</option>
              </select>
            </div>

            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                <FiCalendar className="inline mr-1" />
                Date Column
              </label>
              <select
                value={dateColumn}
                onChange={(e) => handleFilterChange(setDateColumn, e.target.value)}
                className="input-field w-full"
              >
                <option value="created_at">Created Date</option>
                <option value="detection_datetime">Detection Date</option>
                <option value="investigation_datetime">Investigation Date</option>
              </select>
            </div>

            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                <FiCalendar className="inline mr-1" />
                From Date
              </label>
              <input
                type="date"
                value={dateFrom}
                onChange={(e) => handleFilterChange(setDateFrom, e.target.value)}
                className="input-field w-full"
              />
            </div>

            <div>
              <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                <FiCalendar className="inline mr-1" />
                To Date
              </label>
              <div className="flex gap-2">
                <input
                  type="date"
                  value={dateTo}
                  onChange={(e) => handleFilterChange(setDateTo, e.target.value)}
                  className="input-field flex-1"
                />
                {(dateFrom || dateTo) && (
                  <button
                    onClick={clearDateFilter}
                    className="btn-secondary px-2"
                    title="Clear date filter"
                  >
                    <FiX />
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Quick date presets */}
          <div className="flex flex-wrap gap-2 mt-3">
            {[
              { label: 'Today', days: 0 },
              { label: 'Last 7 days', days: 7 },
              { label: 'Last 30 days', days: 30 },
              { label: 'Last 90 days', days: 90 },
            ].map(({ label, days }) => (
              <button
                key={label}
                onClick={() => {
                  const to = new Date()
                  const from = new Date()
                  from.setDate(from.getDate() - days)
                  handleFilterChange(setDateFrom, from.toISOString().slice(0, 10))
                  handleFilterChange(setDateTo, to.toISOString().slice(0, 10))
                }}
                className="px-3 py-1 text-xs rounded-full border transition-colors dark:border-[#2a2a2a] dark:text-gray-300 dark:hover:bg-[#2a2a2a] border-gray-300 text-gray-600 hover:bg-gray-100"
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Investigation List */}
        <div className="card">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-xl font-semibold dark:text-white text-gray-900">
              Available Investigations ({filteredInvestigations.length})
            </h2>
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-2">
                <span className="text-sm dark:text-gray-400 text-gray-600">Per page:</span>
                <select
                  value={pageSize}
                  onChange={(e) => {
                    setPageSize(Number(e.target.value))
                    setCurrentPage(1)
                  }}
                  className="input-field py-1 px-2 text-sm"
                >
                  {PAGE_SIZE_OPTIONS.map(size => (
                    <option key={size} value={size}>{size}</option>
                  ))}
                </select>
              </div>
            </div>
          </div>

          <div className="space-y-3 max-h-[500px] overflow-y-auto custom-scrollbar">
            {paginatedInvestigations.length === 0 ? (
              <div className="text-center py-12">
                <FiFileText className="mx-auto text-gray-400 mb-3" size={48} />
                <p className="dark:text-gray-400 text-gray-600">No investigations found</p>
              </div>
            ) : (
              paginatedInvestigations.map((inv) => {
                const isSelected = selectedIds.has(inv.id)
                return (
                  <div
                    key={inv.id}
                    className={`p-4 rounded-lg border-2 transition-all cursor-pointer ${
                      isSelected
                        ? 'border-teal-500 bg-teal-50 dark:bg-teal-900/20'
                        : 'border-gray-200 dark:border-gray-700 hover:border-teal-300 dark:hover:border-teal-700'
                    }`}
                    onClick={() => toggleSelection(inv.id)}
                  >
                    <div className="flex items-start gap-4">
                      <div className="flex-1 min-w-0">
                        <div className="flex items-start justify-between gap-3 mb-2">
                          <h3 className="text-lg font-semibold dark:text-white text-gray-900">
                            {inv.title}
                          </h3>
                          <div className="flex items-center gap-3">
                            <span className="text-sm text-gray-500 dark:text-gray-400 whitespace-nowrap">
                              ID: {inv.id}
                            </span>
                            {/* Toggle Switch */}
                            <button
                              onClick={(e) => {
                                e.stopPropagation()
                                toggleSelection(inv.id)
                              }}
                              className={`relative inline-flex h-6 w-11 flex-shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-teal-500 focus:ring-offset-2 ${
                                isSelected ? 'bg-teal-500' : 'bg-gray-200 dark:bg-gray-700'
                              }`}
                              role="switch"
                              aria-checked={isSelected}
                            >
                              <span
                                className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                                  isSelected ? 'translate-x-5' : 'translate-x-0'
                                }`}
                              />
                            </button>
                          </div>
                        </div>

                        <p className="dark:text-gray-400 text-gray-600 text-sm mb-3 line-clamp-2">
                          {inv.description || 'No description'}
                        </p>

                        <div className="flex flex-wrap items-center gap-3 text-sm">
                          <span className={`inline-flex items-center gap-1 px-2 py-1 rounded-full ${getSeverityColor(inv.severity)}`}>
                            <FiAlertTriangle size={14} />
                            {inv.severity}
                          </span>

                          <span className={`inline-flex items-center gap-1 px-2 py-1 rounded-full ${getStatusColor(inv.status)}`}>
                            {inv.status}
                          </span>

                          <span className="inline-flex items-center gap-1 dark:text-gray-400 text-gray-600">
                            <FiUser size={14} />
                            {inv.analyst}
                          </span>

                          <span className="inline-flex items-center gap-1 dark:text-gray-400 text-gray-600">
                            <FiClock size={14} />
                            {inv.created_at ? format(new Date(inv.created_at), 'MMM d, yyyy') : 'N/A'}
                          </span>

                          {linkedCounts[inv.id]?.hunt_count > 0 && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs bg-orange-100 dark:bg-orange-900/30 text-orange-600 dark:text-orange-400">
                              <FiCrosshair size={12} />
                              {linkedCounts[inv.id].hunt_count} hunt{linkedCounts[inv.id].hunt_count > 1 ? 's' : ''}
                            </span>
                          )}

                          {linkedCounts[inv.id]?.intel_count > 0 && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs bg-red-100 dark:bg-red-900/30 text-red-600 dark:text-red-400">
                              <FiGlobe size={12} />
                              {linkedCounts[inv.id].intel_count} intel
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                )
              })
            )}
          </div>

          {/* Pagination Controls */}
          {totalPages > 1 && (
            <div className="flex items-center justify-between mt-4 pt-4 border-t border-gray-200 dark:border-gray-700">
              <div className="text-sm dark:text-gray-400 text-gray-600">
                Showing {((currentPage - 1) * pageSize) + 1} - {Math.min(currentPage * pageSize, filteredInvestigations.length)} of {filteredInvestigations.length}
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setCurrentPage(1)}
                  disabled={currentPage === 1}
                  className="btn-secondary px-2 py-1 text-sm disabled:opacity-50"
                >
                  First
                </button>
                <button
                  onClick={() => setCurrentPage(prev => Math.max(1, prev - 1))}
                  disabled={currentPage === 1}
                  className="btn-secondary px-2 py-1 text-sm disabled:opacity-50"
                >
                  <FiChevronLeft />
                </button>
                <span className="text-sm dark:text-gray-300 text-gray-700 px-3">
                  Page {currentPage} of {totalPages}
                </span>
                <button
                  onClick={() => setCurrentPage(prev => Math.min(totalPages, prev + 1))}
                  disabled={currentPage === totalPages}
                  className="btn-secondary px-2 py-1 text-sm disabled:opacity-50"
                >
                  <FiChevronRight />
                </button>
                <button
                  onClick={() => setCurrentPage(totalPages)}
                  disabled={currentPage === totalPages}
                  className="btn-secondary px-2 py-1 text-sm disabled:opacity-50"
                >
                  Last
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Section Selector Modal - Grouped by Category */}
        {showSectionSelector && (
          <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
            <div className="bg-white dark:bg-[#1a1a1a] rounded-lg shadow-2xl max-w-2xl w-full max-h-[85vh] overflow-hidden flex flex-col">
              <div className="flex items-center justify-between p-6 border-b border-gray-200 dark:border-gray-700">
                <h2 className="text-xl font-bold dark:text-white text-gray-900 flex items-center gap-2">
                  <FiCheckSquare className="text-teal-500" />
                  Report Sections
                  <span className="text-sm font-normal dark:text-gray-400 text-gray-600 ml-2">
                    ({Object.values(sections).filter(Boolean).length} selected)
                  </span>
                </h2>
                <button
                  onClick={() => setShowSectionSelector(false)}
                  className="text-gray-500 hover:text-gray-700 dark:hover:text-gray-300"
                >
                  <FiX size={24} />
                </button>
              </div>

              <div className="flex-1 overflow-y-auto p-6 custom-scrollbar">
                {!isDocumentFormat && (
                  <div className="mb-4 p-3 rounded-lg bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 text-sm text-amber-700 dark:text-amber-400">
                    <FiAlertTriangle className="inline mr-1.5" size={14} />
                    {exportFormat === 'csv'
                      ? 'CSV uses a fixed set of case columns. Choose PDF, DOCX, or XLSX for Selection Coverage and Provenance.'
                      : 'XLSX supports selection coverage and selected data sheets. Narrative sections and the AI brief are only available in PDF/DOCX.'}
                  </div>
                )}

                {/* Template Presets */}
                <div className="mb-6">
                  <h3 className="text-sm font-semibold dark:text-gray-300 text-gray-700 mb-3 flex items-center gap-2">
                    <FiBookmark className="text-teal-500" />
                    Quick Templates
                  </h3>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
                    {Object.entries(REPORT_TEMPLATES).map(([key, tmpl]) => (
                      <button
                        key={key}
                        onClick={() => applyTemplate(key)}
                        className={`text-left p-2.5 rounded-lg border-2 transition-all text-sm ${
                          activeTemplate === key
                            ? 'border-teal-500 bg-teal-50 dark:bg-teal-900/20'
                            : 'border-gray-200 dark:border-gray-700 hover:border-teal-300 dark:hover:border-teal-700'
                        }`}
                      >
                        <div className="flex items-center gap-1.5">
                          <span>{tmpl.icon}</span>
                          <span className="font-medium dark:text-white text-gray-900 text-xs">{tmpl.label}</span>
                        </div>
                        <p className="text-[10px] dark:text-gray-500 text-gray-400 mt-0.5 line-clamp-1">{tmpl.description}</p>
                      </button>
                    ))}
                  </div>
                </div>

                <p className="text-sm dark:text-gray-400 text-gray-600 mb-4">
                  Select which sections to include in the exported report:
                </p>
                
                {/* Group sections by category */}
                {SECTION_CATEGORIES.map(category => {
                  const categorySections = Object.entries(SECTION_LABELS).filter(([_, v]) => v.category === category)
                  if (categorySections.length === 0) return null
                  const enabledInCategory = categorySections.filter(([key]) => sections[key]).length
                  
                  return (
                    <div key={category} className="mb-6">
                      <div className="flex items-center gap-2 mb-3 pb-2 border-b border-gray-200 dark:border-gray-700">
                        {CATEGORY_ICONS[category]}
                        <h3 className="font-semibold dark:text-white text-gray-900">{category}</h3>
                        <span className="text-xs dark:text-gray-500 text-gray-400 ml-1">
                          ({enabledInCategory}/{categorySections.length})
                        </span>
                        <button
                          onClick={() => {
                            const allEnabled = categorySections.every(([key]) => sections[key])
                            const newSections = { ...sections }
                            categorySections.forEach(([key]) => { newSections[key] = !allEnabled })
                            setSections(newSections)
                            setActiveTemplate(null)
                          }}
                          className="ml-auto text-xs text-teal-500 hover:text-teal-600"
                        >
                          {categorySections.every(([key]) => sections[key]) ? 'Disable All' : 'Enable All'}
                        </button>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        {categorySections.map(([key, { label, description }]) => {
                          const isDocOnly = DOCUMENT_ONLY_SECTIONS.has(key)
                          const disabled = (isDocOnly && !isDocumentFormat) ||
                            (['reportContext', 'dataSourceMetrics'].includes(key) && exportFormat === 'csv')
                          return (
                          <label
                            key={key}
                            className={`flex items-start gap-3 p-3 rounded-lg border-2 transition-all ${disabled ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'} ${
                              sections[key] && !disabled
                                ? 'border-teal-500 bg-teal-50 dark:bg-teal-900/20'
                                : 'border-gray-200 dark:border-gray-700 hover:border-teal-300 dark:hover:border-teal-700'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={disabled ? false : (sections[key] || false)}
                              onChange={() => !disabled && toggleSection(key)}
                              disabled={disabled}
                              className="w-5 h-5 mt-0.5 rounded border-gray-300 text-teal-500 focus:ring-teal-500"
                            />
                            <div className="flex-1 min-w-0">
                              <span className="block font-medium dark:text-white text-gray-900">
                                {label}
                                {disabled && <span className="ml-1.5 text-[10px] font-normal text-amber-500">(PDF/DOCX only)</span>}
                              </span>
                              <span className="block text-xs dark:text-gray-400 text-gray-500 mt-0.5">{description}</span>
                            </div>
                          </label>
                        )})}
                      </div>
                    </div>
                  )
                })}
              </div>

              <div className="flex justify-between p-6 border-t border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800/50">
                <div className="flex gap-2">
                  <button onClick={selectAllSections} className="btn-secondary text-sm">
                    Select All
                  </button>
                  <button onClick={clearAllSections} className="btn-secondary text-sm">
                    Clear All
                  </button>
                </div>
                <button
                  onClick={() => setShowSectionSelector(false)}
                  className="btn-primary"
                >
                  Done
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Branding Settings Modal */}
        {showBrandingModal && (
          <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
            <div className="bg-white dark:bg-[#1a1a1a] rounded-lg shadow-2xl max-w-lg w-full max-h-[85vh] overflow-hidden flex flex-col">
              <div className="flex items-center justify-between p-6 border-b border-gray-200 dark:border-gray-700">
                <h2 className="text-xl font-bold dark:text-white text-gray-900 flex items-center gap-2">
                  <FiImage className="text-teal-500" />
                  Report Branding
                </h2>
                <button
                  onClick={() => setShowBrandingModal(false)}
                  className="text-gray-500 hover:text-gray-700 dark:hover:text-gray-300"
                >
                  <FiX size={24} />
                </button>
              </div>

              <div className="flex-1 overflow-y-auto p-6 space-y-4">
                <p className="text-sm dark:text-gray-400 text-gray-600 mb-4">
                  Customize the appearance of your exported reports with organization branding:
                </p>

                <div>
                  <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                    Organization Name
                  </label>
                  <input
                    type="text"
                    value={branding.organizationName}
                    onChange={(e) => setBranding(prev => ({ ...prev, organizationName: e.target.value }))}
                    placeholder="Your Organization Name"
                    className="input-field w-full"
                  />
                </div>

                <div>
                  <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                    Organization Logo
                  </label>
                  <div className="flex items-center gap-4">
                    {branding.logoBase64 ? (
                      <div className="relative">
                        <img
                          src={branding.logoBase64}
                          alt="Logo preview"
                          className="w-20 h-20 object-contain border border-gray-200 dark:border-gray-700 rounded-lg bg-white"
                        />
                        <button
                          onClick={() => setBranding(prev => ({ ...prev, logoBase64: null }))}
                          className="absolute -top-2 -right-2 bg-red-500 text-white rounded-full p-1 hover:bg-red-600"
                        >
                          <FiX size={12} />
                        </button>
                      </div>
                    ) : (
                      <div className="w-20 h-20 border-2 border-dashed border-gray-300 dark:border-gray-600 rounded-lg flex items-center justify-center">
                        <FiImage className="text-gray-400" size={24} />
                      </div>
                    )}
                    <input
                      type="file"
                      accept="image/png,image/jpeg,image/svg+xml"
                      onChange={(e) => {
                        const file = e.target.files?.[0]
                        if (file) {
                          const reader = new FileReader()
                          reader.onload = (ev) => {
                            setBranding(prev => ({ ...prev, logoBase64: ev.target?.result }))
                          }
                          reader.readAsDataURL(file)
                        }
                      }}
                      className="text-sm dark:text-gray-300 text-gray-700"
                    />
                  </div>
                  <p className="text-xs dark:text-gray-500 text-gray-400 mt-1">
                    Recommended: PNG or SVG, max 500x150px
                  </p>
                </div>

                <div>
                  <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                    Primary Color
                  </label>
                  <div className="flex items-center gap-3">
                    <input
                      type="color"
                      value={branding.primaryColor}
                      onChange={(e) => setBranding(prev => ({ ...prev, primaryColor: e.target.value }))}
                      className="w-12 h-10 rounded border border-gray-200 dark:border-gray-700 cursor-pointer"
                    />
                    <input
                      type="text"
                      value={branding.primaryColor}
                      onChange={(e) => setBranding(prev => ({ ...prev, primaryColor: e.target.value }))}
                      className="input-field flex-1"
                      placeholder="#14B8A6"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                    Footer Text (Optional)
                  </label>
                  <input
                    type="text"
                    value={branding.footerText}
                    onChange={(e) => setBranding(prev => ({ ...prev, footerText: e.target.value }))}
                    placeholder="Confidential - Internal Use Only"
                    className="input-field w-full"
                  />
                </div>

                <div className="border-t border-gray-200 dark:border-gray-700 pt-4">
                  <label className="flex items-center gap-3 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={branding.includeContactInfo}
                      onChange={(e) => setBranding(prev => ({ ...prev, includeContactInfo: e.target.checked }))}
                      className="w-5 h-5 rounded border-gray-300 text-teal-500 focus:ring-teal-500"
                    />
                    <span className="dark:text-white text-gray-900 font-medium">Include Contact Information</span>
                  </label>
                </div>

                {branding.includeContactInfo && (
                  <div className="grid grid-cols-2 gap-4 pl-8">
                    <div>
                      <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                        Email
                      </label>
                      <input
                        type="email"
                        value={branding.contactEmail}
                        onChange={(e) => setBranding(prev => ({ ...prev, contactEmail: e.target.value }))}
                        placeholder="security@company.com"
                        className="input-field w-full"
                      />
                    </div>
                    <div>
                      <label className="block text-sm font-medium dark:text-gray-300 text-gray-700 mb-2">
                        Phone
                      </label>
                      <input
                        type="tel"
                        value={branding.contactPhone}
                        onChange={(e) => setBranding(prev => ({ ...prev, contactPhone: e.target.value }))}
                        placeholder="+1 (555) 123-4567"
                        className="input-field w-full"
                      />
                    </div>
                  </div>
                )}
              </div>

              <div className="flex justify-between p-6 border-t border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800/50">
                <button
                  onClick={() => setBranding(DEFAULT_BRANDING)}
                  className="btn-secondary text-sm"
                >
                  Reset to Default
                </button>
                <button
                  onClick={() => setShowBrandingModal(false)}
                  className="btn-primary"
                >
                  Done
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Preview Modal */}
        {showPreview && previewData && (
          <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
            <div className="bg-white dark:bg-[#1a1a1a] rounded-lg shadow-2xl max-w-4xl w-full max-h-[90vh] overflow-hidden flex flex-col">
              <div className="flex items-center justify-between p-6 border-b border-gray-200 dark:border-gray-700">
                <h2 className="text-2xl font-bold dark:text-white text-gray-900 flex items-center gap-2">
                  <FiEye className="text-teal-500" />
                  Export Preview
                </h2>
                <button
                  onClick={() => setShowPreview(false)}
                  className="text-gray-500 hover:text-gray-700 dark:hover:text-gray-300"
                >
                  <FiX size={24} />
                </button>
              </div>

              <div className="flex-1 overflow-y-auto p-6 custom-scrollbar">
                <div className="space-y-6">
                  <div className="bg-teal-50 dark:bg-teal-900/20 p-4 rounded-lg border border-teal-200 dark:border-teal-800">
                    <h3 className="font-semibold dark:text-white text-gray-900 mb-2">
                      Report Summary
                    </h3>
                    <p className="dark:text-gray-300 text-gray-700">
                      <strong>{previewData.investigation_count}</strong> investigation(s) will be included in the export
                    </p>
                  </div>

                  {/* Analytics Charts */}
                  {previewData.analytics && (
                    <div className="space-y-6">
                      <div className="flex items-center gap-2 text-lg font-semibold dark:text-white text-gray-900">
                        <FiBarChart2 className="text-teal-500" />
                        Analytics Overview
                      </div>

                      {/* Severity Distribution */}
                      {previewData.analytics.severity_distribution && previewData.analytics.severity_distribution.length > 0 && (
                        <div className="border border-gray-200 dark:border-gray-700 rounded-lg p-4">
                          <h4 className="font-semibold dark:text-white text-gray-900 mb-4">
                            Severity Distribution
                          </h4>
                          <ResponsiveContainer width="100%" height={250}>
                            <BarChart data={previewData.analytics.severity_distribution}>
                              <CartesianGrid strokeDasharray="3 3" />
                              <XAxis dataKey="name" />
                              <YAxis />
                              <Tooltip />
                              <Bar dataKey="value" fill="#14B8A6">
                                {previewData.analytics.severity_distribution.map((entry, index) => (
                                  <Cell key={`cell-${index}`} fill={CHART_COLORS[entry.name] || '#95a5a6'} />
                                ))}
                              </Bar>
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      )}

                      {/* Status Distribution */}
                      {previewData.analytics.status_distribution && previewData.analytics.status_distribution.length > 0 && (
                        <div className="border border-gray-200 dark:border-gray-700 rounded-lg p-4">
                          <h4 className="font-semibold dark:text-white text-gray-900 mb-4">
                            Status Distribution
                          </h4>
                          <ResponsiveContainer width="100%" height={250}>
                            <PieChart>
                              <Pie
                                data={previewData.analytics.status_distribution}
                                cx="50%"
                                cy="50%"
                                labelLine={false}
                                label={({ name, percent }) => `${name}: ${(percent * 100).toFixed(0)}%`}
                                outerRadius={80}
                                fill="#8884d8"
                                dataKey="value"
                              >
                                {previewData.analytics.status_distribution.map((entry, index) => (
                                  <Cell key={`cell-${index}`} fill={CHART_COLORS[entry.name] || '#95a5a6'} />
                                ))}
                              </Pie>
                              <Tooltip />
                            </PieChart>
                          </ResponsiveContainer>
                        </div>
                      )}

                      {/* Analyst Distribution */}
                      {previewData.analytics.analyst_distribution && previewData.analytics.analyst_distribution.length > 1 && (
                        <div className="border border-gray-200 dark:border-gray-700 rounded-lg p-4">
                          <h4 className="font-semibold dark:text-white text-gray-900 mb-4">
                            Analyst Distribution
                          </h4>
                          <ResponsiveContainer width="100%" height={250}>
                            <BarChart data={previewData.analytics.analyst_distribution}>
                              <CartesianGrid strokeDasharray="3 3" />
                              <XAxis dataKey="name" />
                              <YAxis />
                              <Tooltip />
                              <Bar dataKey="value" fill="#14B8A6" />
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      )}

                      {/* Incident Type Distribution */}
                      {previewData.analytics.incident_type_distribution && previewData.analytics.incident_type_distribution.length > 0 && (
                        <div className="border border-gray-200 dark:border-gray-700 rounded-lg p-4">
                          <h4 className="font-semibold dark:text-white text-gray-900 mb-4">
                            Incident Type Distribution
                          </h4>
                          <ResponsiveContainer width="100%" height={250}>
                            <BarChart data={previewData.analytics.incident_type_distribution} layout="vertical">
                              <CartesianGrid strokeDasharray="3 3" />
                              <XAxis type="number" />
                              <YAxis dataKey="name" type="category" width={150} />
                              <Tooltip />
                              <Bar dataKey="value" fill="#14B8A6" />
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      )}
                    </div>
                  )}

                  {previewData.report_context && (
                    <section className="space-y-2">
                      <h3 className="font-semibold">Selection Coverage and Provenance</h3>
                      <p className="text-sm">
                        {previewData.report_context.linked_detection_rules} linked detection rules · {previewData.report_context.mapped_attack_techniques} mapped ATT&amp;CK techniques · {previewData.report_context.ioc_matched_intelligence_reports} IOC-matched intelligence reports
                      </p>
                      <p className="text-sm">
                        {previewData.report_context.completed_hunt_phases} of {previewData.report_context.total_hunt_phases} phases complete across {previewData.report_context.linked_hunts} linked hunts
                      </p>
                    </section>
                  )}
                  {previewData.investigations && previewData.investigations.map((inv, idx) => (
                    <div key={idx} className="border border-gray-200 dark:border-gray-700 rounded-lg p-4">
                      <h4 className="font-semibold dark:text-white text-gray-900 mb-2">
                        {inv.title}
                      </h4>
                      <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-sm">
                        <div>
                          <span className="dark:text-gray-400 text-gray-600">ID:</span>
                          <span className="ml-2 dark:text-white text-gray-900">{inv.id}</span>
                        </div>
                        <div>
                          <span className="dark:text-gray-400 text-gray-600">Severity:</span>
                          <span className="ml-2 dark:text-white text-gray-900">{inv.severity}</span>
                        </div>
                        <div>
                          <span className="dark:text-gray-400 text-gray-600">Status:</span>
                          <span className="ml-2 dark:text-white text-gray-900">{inv.status}</span>
                        </div>
                        <div>
                          <span className="dark:text-gray-400 text-gray-600">Analyst:</span>
                          <span className="ml-2 dark:text-white text-gray-900">{inv.analyst}</span>
                        </div>
                        <div>
                          <span className="dark:text-gray-400 text-gray-600">Comments:</span>
                          <span className="ml-2 dark:text-white text-gray-900">{inv.comment_count || 0}</span>
                        </div>
                        <div>
                          <span className="dark:text-gray-400 text-gray-600">Attachments:</span>
                          <span className="ml-2 dark:text-white text-gray-900">{inv.attachment_count || 0}</span>
                        </div>
                      </div>
                    </div>
                  ))}

                  {/* Cross-Entity Summary */}
                  {previewData.cross_entity && (
                    <div className="space-y-4">
                      <div className="flex items-center gap-2 text-lg font-semibold dark:text-white text-gray-900">
                        <FiTarget className="text-orange-500" />
                        Cross-Entity Data Preview
                      </div>
                      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                        <div className="border border-gray-200 dark:border-gray-700 rounded-lg p-3 text-center">
                          <div className="text-2xl font-bold text-orange-500">{previewData.cross_entity.hunt_count || 0}</div>
                          <div className="text-xs dark:text-gray-400 text-gray-600">Linked Hunts</div>
                        </div>
                        <div className="border border-gray-200 dark:border-gray-700 rounded-lg p-3 text-center">
                          <div className="text-2xl font-bold text-red-500">{previewData.cross_entity.intel_count || 0}</div>
                          <div className="text-xs dark:text-gray-400 text-gray-600">Intel Reports</div>
                        </div>
                        <div className="border border-gray-200 dark:border-gray-700 rounded-lg p-3 text-center">
                          <div className="text-2xl font-bold text-purple-500">{previewData.cross_entity.actor_count || 0}</div>
                          <div className="text-xs dark:text-gray-400 text-gray-600">Threat Actors</div>
                        </div>
                        <div className="border border-gray-200 dark:border-gray-700 rounded-lg p-3 text-center">
                          <div className="text-2xl font-bold text-cyan-500">{previewData.cross_entity.ioc_matches || 0}</div>
                          <div className="text-xs dark:text-gray-400 text-gray-600">IOC Matches</div>
                        </div>
                      </div>
                      {previewData.cross_entity.ipam_entries != null && isDocumentFormat && sections.ipamCoverage && (
                        <div className="text-sm dark:text-gray-400 text-gray-600">
                          <FiGlobe className="inline mr-1" size={14} />
                          {previewData.cross_entity.ipam_entries} inventory entries matched to selected case IPs
                        </div>
                      )}
                      {previewData.cross_entity.data_sources != null && exportFormat !== 'csv' && sections.dataSourceMetrics && (
                        <div className="text-sm dark:text-gray-400 text-gray-600">
                          <FiDatabase className="inline mr-1" size={14} />
                          Global appendix: {previewData.cross_entity.data_sources} configured data sources, not selected-case evidence
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>

              <div className="p-6 border-t border-gray-200 dark:border-gray-700 flex justify-end gap-3">
                <button
                  onClick={() => setShowPreview(false)}
                  className="btn-secondary"
                >
                  Close
                </button>
                <button
                  onClick={() => {
                    setShowPreview(false)
                    handleExport()
                  }}
                  className="btn-primary flex items-center gap-2"
                >
                  <FiDownload />
                  Export Now
                </button>
              </div>
            </div>
          </div>
        )}
    </div>
  )
}

export default ExportReports

