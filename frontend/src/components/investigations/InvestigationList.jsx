import { useState, useRef, useEffect, useCallback } from 'react'
import { useQuery, useQueryClient, useMutation } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { useMissionId, useMissionNavigate, useMissionScope } from '../missions/missionScope'
import { MissionRecordLabel, WorkListScope } from '../missions/MissionRecordControls'
import { FiSearch, FiEye, FiClock, FiLock, FiUnlock, FiCheckSquare, FiSquare, FiUserPlus, FiGrid, FiList, FiRefreshCw, FiMoreVertical, FiEdit2, FiUser, FiGitMerge, FiArrowRight, FiAlertTriangle, FiLoader, FiCopy, FiDownload, FiX, FiFilter, FiMap } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { getInvestigations, bulkLockInvestigations, mergeInvestigations, validateMerge, duplicateInvestigation, bulkUpdateStatus } from '../../api/client'
import FirstVisitHint from '../common/FirstVisitHint'
import EmptyState from '../common/EmptyState'
import { format } from 'date-fns'
import toast from 'react-hot-toast'

function InvestigationList() {
  const missionId = useMissionId()
  return <ScopedInvestigationList key={missionId ?? 'global'} />
}

function ScopedInvestigationList() {
  const navigate = useMissionNavigate()
  const scope = useMissionScope()
  const [allRecords, setAllRecords] = useState(false)
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const [searchParams] = useSearchParams()
  const [searchTerm, setSearchTerm] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const searchTimerRef = useRef(null)
  const [statusFilter, setStatusFilter] = useState(searchParams.get('status') || 'all')
  const [priorityFilter, setPriorityFilter] = useState(searchParams.get('severity') || 'all')
  const [assignmentFilter, setAssignmentFilter] = useState(searchParams.get('assignment') || 'all')
  const [ownerFilter, setOwnerFilter] = useState(() => localStorage.getItem('investigationOwnerFilter') || 'all')
  const [sortBy, setSortBy] = useState('newest')
  const [startDate, setStartDate] = useState('')
  const [endDate, setEndDate] = useState('')
  const [openMenuId, setOpenMenuId] = useState(null)
  const [bulkStatusValue, setBulkStatusValue] = useState('')

  const handleSearchChange = useCallback((e) => {
    const value = e.target.value
    setSearchInput(value)
    if (searchTimerRef.current) clearTimeout(searchTimerRef.current)
    searchTimerRef.current = setTimeout(() => setSearchTerm(value), 300)
  }, [])

  useEffect(() => {
    return () => { if (searchTimerRef.current) clearTimeout(searchTimerRef.current) }
  }, [])

  useEffect(() => {
    if (!openMenuId) return
    const handleClickOutside = () => setOpenMenuId(null)
    document.addEventListener('click', handleClickOutside)
    return () => document.removeEventListener('click', handleClickOutside)
  }, [openMenuId])
  const [selectedIds, setSelectedIds] = useState([])
  const [showMergeModal, setShowMergeModal] = useState(false)
  const [mergeTarget, setMergeTarget] = useState(null)
  const [mergeSource, setMergeSource] = useState(null)
  const [mergeValidation, setMergeValidation] = useState(null)
  const [validating, setValidating] = useState(false)
  const [duplicateModal, setDuplicateModal] = useState(null) // { inv, title, loading }
  const [viewMode, setViewMode] = useState(() => localStorage.getItem('investigationViewMode') || 'list')
  const [autoRefresh, setAutoRefresh] = useState(() => localStorage.getItem('investigationAutoRefresh') === 'true')

  const handleViewMode = (mode) => {
    setViewMode(mode)
    localStorage.setItem('investigationViewMode', mode)
  }

  const handleAutoRefresh = () => {
    const next = !autoRefresh
    setAutoRefresh(next)
    localStorage.setItem('investigationAutoRefresh', String(next))
    if (next) toast.success('Auto-refresh enabled (every 5 min)')
    else toast('Auto-refresh disabled', { icon: '⏸️' })
  }

  const handleOwnerFilter = (value) => {
    setOwnerFilter(value)
    localStorage.setItem('investigationOwnerFilter', value)
  }

  const hasActiveFilters = statusFilter !== 'all' || priorityFilter !== 'all' || assignmentFilter !== 'all' || ownerFilter !== 'all' || searchInput || startDate || endDate || sortBy !== 'newest'

  const clearFilters = () => {
    setStatusFilter('all')
    setPriorityFilter('all')
    setAssignmentFilter('all')
    handleOwnerFilter('all')
    setSearchInput('')
    setSearchTerm('')
    setStartDate('')
    setEndDate('')
    setSortBy('newest')
  }

  const exportCSV = () => {
    const headers = ['ID', 'Title', 'Status', 'Severity', 'Analyst', 'Created', 'Description', 'Tags']
    const rows = filteredInvestigations.map(inv => [
      inv.id,
      `"${(inv.title || '').replace(/"/g, '""')}"`,
      inv.status || '',
      inv.severity || '',
      inv.analyst || '',
      inv.created_at ? format(new Date(inv.created_at), 'yyyy-MM-dd') : '',
      `"${(inv.description || '').replace(/"/g, '""').substring(0, 200)}"`,
      `"${(inv.tags || []).join(', ')}"`
    ])
    const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
    const blob = new Blob([csv], { type: 'text/csv' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `investigations-${format(new Date(), 'yyyy-MM-dd')}.csv`
    a.click()
    URL.revokeObjectURL(url)
  }
  
  const queryFilters = {}
  if (!allRecords) {
    if (scope.id) queryFilters.mission_id = scope.id
    else queryFilters.global_only = true
  }
  if (statusFilter !== 'all') queryFilters.status = statusFilter
  if (priorityFilter !== 'all') queryFilters.severity = priorityFilter
  if (assignmentFilter !== 'all') queryFilters.assignment_status = assignmentFilter

  const { data: investigations = [], isLoading, isError, dataUpdatedAt } = useQuery({
    queryKey: ['investigations', queryFilters],
    queryFn: () => getInvestigations(queryFilters),
    refetchInterval: autoRefresh ? 5 * 60 * 1000 : false,
  })

  const lockMutation = useMutation({
    mutationFn: bulkLockInvestigations,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['investigations'] })
      setSelectedIds([])
      toast.success('Investigations locked successfully')
    },
    onError: (error) => {
      toast.error(error.message || 'Failed to lock investigations')
    }
  })

  const unlockMutation = useMutation({
    mutationFn: bulkLockInvestigations,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['investigations'] })
      setSelectedIds([])
      toast.success('Investigations unlocked successfully')
    },
    onError: (error) => {
      toast.error(error.message || 'Failed to unlock investigations')
    }
  })

  const mergeMutation = useMutation({
    mutationFn: mergeInvestigations,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['investigations'] })
      setSelectedIds([])
      setShowMergeModal(false)
      setMergeTarget(null)
      setMergeSource(null)
      setMergeValidation(null)
      toast.success(data.message || 'Investigations merged successfully')
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to merge investigations')
    }
  })

  const bulkStatusMutation = useMutation({
    mutationFn: bulkUpdateStatus,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['investigations'] })
      setSelectedIds([])
      setBulkStatusValue('')
      toast.success('Status updated for selected investigations')
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to update status')
    }
  })

  const handleDuplicate = async () => {
    if (!duplicateModal) return
    setDuplicateModal(prev => ({ ...prev, loading: true }))
    try {
      const result = await duplicateInvestigation(duplicateModal.inv.id, duplicateModal.title)
      queryClient.invalidateQueries({ queryKey: ['investigations'] })
      toast.success(`Investigation duplicated as #${result.new_investigation?.id || ''}`)
      setDuplicateModal(null)
      if (result.new_investigation?.id) {
        navigate(`/investigations/${result.new_investigation.id}`)
      }
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Failed to duplicate investigation')
      setDuplicateModal(prev => prev ? { ...prev, loading: false } : null)
    }
  }

  const toggleSelection = (invId) => {
    setSelectedIds(prev => 
      prev.includes(invId) 
        ? prev.filter(id => id !== invId)
        : [...prev, invId]
    )
  }

  const toggleSelectAll = () => {
    if (selectedIds.length === filteredInvestigations.length) {
      setSelectedIds([])
    } else {
      setSelectedIds(filteredInvestigations.map(inv => inv.id))
    }
  }

  const handleLock = () => {
    if (selectedIds.length === 0) {
      toast.error('Please select investigations to lock')
      return
    }
    lockMutation.mutate({
      investigation_ids: selectedIds,
      lock_for_editing: true,
      lock_for_deletion: true
    })
  }

  const handleUnlock = () => {
    if (selectedIds.length === 0) {
      toast.error('Please select investigations to unlock')
      return
    }
    unlockMutation.mutate({
      investigation_ids: selectedIds,
      lock_for_editing: false,
      lock_for_deletion: false
    })
  }
  
  const filteredAndSortedInvestigations = (() => {
    const filtered = investigations.filter(inv => {
      let matchesSearch = true
      if (searchTerm) {
        const tagText = (inv.tags || []).join(' ')
        const text = `${inv.title} ${inv.description || ''} ${inv.analyst || ''} ${tagText} ${inv.id}`.toLowerCase()
        const term = searchTerm.trim()
        
        // Parse boolean search: "exact phrase", OR, -exclude
        const quoted = []
        const stripped = term.replace(/"([^"]+)"/g, (_, phrase) => { quoted.push(phrase.toLowerCase()); return '' })
        const tokens = stripped.split(/\s+/).filter(Boolean)
        
        const excludes = tokens.filter(t => t.startsWith('-') && t.length > 1).map(t => t.slice(1).toLowerCase())
        const includes = tokens.filter(t => !t.startsWith('-'))
        
        if (excludes.some(exc => text.includes(exc))) {
          matchesSearch = false
        } else if (quoted.length > 0 && !quoted.every(phrase => text.includes(phrase))) {
          matchesSearch = false
        } else if (includes.length > 0) {
          const groups = []
          let current = []
          for (const token of includes) {
            if (token.toLowerCase() === 'or') {
              if (current.length) groups.push(current)
              current = []
            } else {
              current.push(token.toLowerCase())
            }
          }
          if (current.length) groups.push(current)
          
          if (groups.length > 1) {
            matchesSearch = groups.some(group => group.every(word => text.includes(word)))
          } else if (groups.length === 1) {
            matchesSearch = groups[0].every(word => text.includes(word))
          }
        }
      }
      
      const matchesOwner = ownerFilter === 'all' || 
        (ownerFilter === 'mine' && user && inv.analyst_id === user.analyst_id)

      let matchesDate = true
      if (startDate || endDate) {
        const created = inv.created_at ? new Date(inv.created_at) : null
        if (created) {
          if (startDate && created < new Date(startDate)) matchesDate = false
          if (endDate && created > new Date(endDate + 'T23:59:59')) matchesDate = false
        } else {
          matchesDate = false
        }
      }
      
      return matchesSearch && matchesOwner && matchesDate
    })

    // Apply sort
    return [...filtered].sort((a, b) => {
      switch (sortBy) {
        case 'oldest': return new Date(a.created_at) - new Date(b.created_at)
        case 'severity-desc': {
          const order = { Critical: 4, High: 3, Medium: 2, Low: 1 }
          return (order[b.severity] || 0) - (order[a.severity] || 0)
        }
        case 'severity-asc': {
          const order = { Critical: 4, High: 3, Medium: 2, Low: 1 }
          return (order[a.severity] || 0) - (order[b.severity] || 0)
        }
        case 'title-asc': return (a.title || '').localeCompare(b.title || '')
        case 'title-desc': return (b.title || '').localeCompare(a.title || '')
        default: return new Date(b.created_at) - new Date(a.created_at) // newest
      }
    })
  })()

  const filteredInvestigations = filteredAndSortedInvestigations

  const PAGE_SIZE = 25
  const [currentPage, setCurrentPage] = useState(1)

  // Reset to page 1 when filters change
  useEffect(() => {
    setCurrentPage(1)
  }, [searchTerm, statusFilter, priorityFilter, assignmentFilter, ownerFilter, sortBy, startDate, endDate])

  const totalPages = Math.ceil(filteredInvestigations.length / PAGE_SIZE)
  const paginatedInvestigations = filteredInvestigations.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)
  
  if (isLoading) {
    return (
      <div className={`min-h-screen flex items-center justify-center ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
        <div className="text-center">
          <div className="spinner mx-auto"></div>
          <p className={`mt-4 ${isDarkMode ? 'text-gray-200' : 'text-gray-600'}`}>Loading investigations...</p>
        </div>
      </div>
    )
  }
  
  return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
      <div className="w-full space-y-6 px-6 py-6">
        <div className="flex items-center justify-between animate-fadeIn">
          <FirstVisitHint id="investigations" message="Search, filter, and manage all investigations. Use checkboxes for bulk lock/unlock actions. Toggle between list and grid views." position="bottom">
          <div>
            <h2 className="section-header">Investigations</h2>
            <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              {filteredInvestigations.length} investigation{filteredInvestigations.length !== 1 ? 's' : ''} found
              {selectedIds.length > 0 && ` • ${selectedIds.length} selected`}
              {autoRefresh && dataUpdatedAt && (
                <span className="ml-2">• Updated {format(new Date(dataUpdatedAt), 'h:mm:ss a')}</span>
              )}
            </p>
          </div>
          </FirstVisitHint>
          <div className="flex items-center gap-3">
            {selectedIds.length > 0 && (
              <div className="flex flex-wrap gap-2 animate-slideInRight items-center">
                <button
                  onClick={handleLock}
                  disabled={lockMutation.isPending}
                  className="btn-secondary flex items-center gap-2 shadow-lg hover:shadow-xl"
                >
                  <FiLock size={16} />
                  Lock Selected
                </button>
                <button
                  onClick={handleUnlock}
                  disabled={unlockMutation.isPending}
                  className="btn-secondary flex items-center gap-2 shadow-lg hover:shadow-xl"
                >
                  <FiUnlock size={16} />
                  Unlock Selected
                </button>
                {/* Bulk status change (F2) */}
                <div className="flex items-center gap-1">
                  <select
                    value={bulkStatusValue}
                    onChange={(e) => setBulkStatusValue(e.target.value)}
                    className="select-field py-1 text-sm"
                  >
                    <option value="">Set Status...</option>
                    <option value="Open">Open</option>
                    <option value="In Progress">In Progress</option>
                    <option value="Closed">Closed</option>
                    <option value="False Positive">False Positive</option>
                    <option value="Confirmed Detection">Confirmed Detection</option>
                    <option value="Requires Additional Support">Requires Additional Support</option>
                  </select>
                  {bulkStatusValue && (
                    <button
                      onClick={() => bulkStatusMutation.mutate({ investigation_ids: selectedIds, status: bulkStatusValue })}
                      disabled={bulkStatusMutation.isPending}
                      className="btn-primary text-sm py-1 px-3"
                    >
                      Apply
                    </button>
                  )}
                </div>
                {selectedIds.length === 2 && user?.is_admin && (
                  <button
                    onClick={async () => {
                      const inv1 = investigations.find(i => i.id === selectedIds[0])
                      const inv2 = investigations.find(i => i.id === selectedIds[1])
                      setMergeTarget(inv1)
                      setMergeSource(inv2)
                      setMergeValidation(null)
                      setShowMergeModal(true)
                      setValidating(true)
                      try {
                        const result = await validateMerge({ target_id: inv1.id, source_id: inv2.id })
                        setMergeValidation(result)
                      } catch (e) {
                        setMergeValidation({ blockers: [e.response?.data?.detail || 'Validation failed'], warnings: [], target: {}, source: {} })
                      } finally {
                        setValidating(false)
                      }
                    }}
                    disabled={mergeMutation.isPending}
                    className="btn-secondary flex items-center gap-2 shadow-lg hover:shadow-xl"
                  >
                    <FiGitMerge size={16} />
                    Merge Selected
                  </button>
                )}
              </div>
            )}
            <button
              onClick={handleAutoRefresh}
              className={`p-2 rounded-lg border transition-colors flex items-center gap-1.5 text-sm ${
                autoRefresh
                  ? 'bg-teal-500 text-white border-teal-500'
                  : isDarkMode
                    ? 'border-gray-700 bg-gray-800 text-gray-400 hover:text-white'
                    : 'border-gray-300 bg-white text-gray-500 hover:text-gray-900'
              }`}
              title={autoRefresh ? 'Auto-refresh ON (every 5 min) — click to disable' : 'Enable auto-refresh (every 5 min)'}
            >
              <FiRefreshCw size={16} className={autoRefresh ? 'animate-spin' : ''} style={autoRefresh ? { animationDuration: '3s' } : {}} />
            </button>
            <div className={`flex items-center rounded-lg border ${isDarkMode ? 'border-gray-700 bg-gray-800' : 'border-gray-300 bg-white'}`}>
              <button
                onClick={() => handleViewMode('list')}
                className={`p-2 rounded-l-lg transition-colors ${
                  viewMode === 'list'
                    ? 'bg-teal-500 text-white'
                    : isDarkMode ? 'text-gray-400 hover:text-white' : 'text-gray-500 hover:text-gray-900'
                }`}
                title="List view"
                aria-label="Switch to list view"
              >
                <FiList size={18} />
              </button>
              <button
                onClick={() => handleViewMode('grid')}
                className={`p-2 rounded-r-lg transition-colors ${
                  viewMode === 'grid'
                    ? 'bg-teal-500 text-white'
                    : isDarkMode ? 'text-gray-400 hover:text-white' : 'text-gray-500 hover:text-gray-900'
                }`}
                title="Grid view"
                aria-label="Switch to grid view"
              >
                <FiGrid size={18} />
              </button>
            </div>
            <button
              onClick={() => navigate('/create')}
              disabled={!scope.canCreate}
              className="btn-primary shadow-lg hover:shadow-glow-teal"
            >
              + New Investigation
            </button>
          </div>
        </div>
      
      <WorkListScope scope={scope} kind="investigations" all={allRecords} setAll={(value) => {
        setSelectedIds([])
        setCurrentPage(1)
        setAllRecords(value)
      }} />
      <div className="card animate-fadeIn" style={{ animationDelay: '0.1s' }}>
        {/* Owner filter toggle */}
        <div className="flex items-center gap-2 mb-4">
          <button
            onClick={() => handleOwnerFilter('all')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ${
              ownerFilter === 'all'
                ? 'bg-teal-500 text-white'
                : isDarkMode
                  ? 'bg-[#1a1a1a] text-gray-400 hover:text-white border border-[#2a2a2a]'
                  : 'bg-white text-gray-600 hover:text-gray-900 border border-gray-300'
            }`}
          >
            View All
          </button>
          <button
            onClick={() => handleOwnerFilter('mine')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ${
              ownerFilter === 'mine'
                ? 'bg-teal-500 text-white'
                : isDarkMode
                  ? 'bg-[#1a1a1a] text-gray-400 hover:text-white border border-[#2a2a2a]'
                  : 'bg-white text-gray-600 hover:text-gray-900 border border-gray-300'
            }`}
          >
            <FiUser size={14} />
            My Investigations
          </button>
          {hasActiveFilters && (
            <button
              onClick={clearFilters}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ml-auto ${
                isDarkMode
                  ? 'bg-[#1a1a1a] text-gray-400 hover:text-red-400 border border-[#2a2a2a]'
                  : 'bg-white text-gray-600 hover:text-red-600 border border-gray-300'
              }`}
            >
              <FiX size={14} />
              Clear Filters
            </button>
          )}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-6 gap-3">
          <div className="md:col-span-2">
            <div className="relative">
              <FiSearch className={`absolute left-3 top-1/2 transform -translate-y-1/2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} />
              <input
                type="text"
                placeholder='Search... (use "quotes", OR, -exclude)'
                title="Boolean search: use quotes for exact phrases, OR for alternatives, - to exclude terms. Searches title, description, analyst, tags, and ID."
                aria-label="Search investigations"
                value={searchInput}
                onChange={handleSearchChange}
                className="input-field pl-10"
              />
            </div>
          </div>
          
          <div>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="select-field"
            >
              <option value="all">All Statuses</option>
              <option value="Open">Open</option>
              <option value="In Progress">In Progress</option>
              <option value="Closed">Closed</option>
              <option value="False Positive">False Positive</option>
              <option value="Confirmed Detection">Confirmed Detection</option>
              <option value="Requires Additional Support">Requires Additional Support</option>
            </select>
          </div>
          
          <div>
            <select
              value={priorityFilter}
              onChange={(e) => setPriorityFilter(e.target.value)}
              className="select-field"
            >
              <option value="all">All Severities</option>
              <option value="Low">Low</option>
              <option value="Medium">Medium</option>
              <option value="High">High</option>
              <option value="Critical">Critical</option>
            </select>
          </div>

          <div>
            <select
              value={assignmentFilter}
              onChange={(e) => setAssignmentFilter(e.target.value)}
              className="select-field"
            >
              <option value="all">All Assignments</option>
              <option value="unassigned">Unassigned</option>
              <option value="pending">Pending</option>
              <option value="accepted">Accepted</option>
              <option value="declined">Declined</option>
            </select>
          </div>

          <div>
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              className="select-field"
            >
              <option value="newest">Newest First</option>
              <option value="oldest">Oldest First</option>
              <option value="severity-desc">Severity: High → Low</option>
              <option value="severity-asc">Severity: Low → High</option>
              <option value="title-asc">Title: A → Z</option>
              <option value="title-desc">Title: Z → A</option>
            </select>
          </div>
        </div>

        {/* Date range filter row */}
        <div className="flex items-center gap-3 mt-3">
          <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Created:</span>
          <input
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            className="input-field py-1 text-sm w-auto"
            title="Filter from date"
          />
          <span className={`text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>–</span>
          <input
            type="date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            className="input-field py-1 text-sm w-auto"
            title="Filter to date"
          />
          <button
            onClick={exportCSV}
            className={`ml-auto inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-colors border ${
              isDarkMode
                ? 'bg-[#1a1a1a] text-gray-400 hover:text-teal-400 border-[#2a2a2a]'
                : 'bg-white text-gray-600 hover:text-teal-600 border-gray-300'
            }`}
            title="Export filtered results as CSV"
          >
            <FiDownload size={14} />
            Export CSV
          </button>
        </div>
        
        {filteredInvestigations.length > 0 && (
          <div className="mt-4 pt-4 border-t border-gray-200 dark:border-gray-700">
            <button
              onClick={toggleSelectAll}
              className="flex items-center gap-2 text-sm text-teal-600 dark:text-teal-400 hover:text-teal-700 dark:hover:text-teal-300 transition-colors"
            >
              {selectedIds.length === filteredInvestigations.length ? (
                <FiCheckSquare size={18} />
              ) : (
                <FiSquare size={18} />
              )}
              {selectedIds.length === filteredInvestigations.length ? 'Deselect All' : 'Select All'}
            </button>
          </div>
        )}
      </div>
      
      {isError ? <p role="alert">Could not load investigations for this view.</p> : filteredInvestigations.length === 0 ? (
        <div className="card animate-fadeIn">
          {investigations.length === 0 ? (
            <EmptyState 
              preset="no-investigations" 
              action={scope.canCreate ? () => navigate('/create') : undefined}
              actionLabel="New Investigation" 
            />
          ) : (
            <EmptyState preset="filtered-empty" />
          )}
        </div>
      ) : viewMode === 'grid' ? (
        /* ===== GRID VIEW ===== */
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 stagger-animation">
          {paginatedInvestigations.map((inv) => (
            <div
              key={inv.id}
              className={`card group/card transition-all duration-300 hover:-translate-y-1 flex flex-col ${
                selectedIds.includes(inv.id)
                  ? 'ring-2 ring-teal-500 shadow-glow-teal'
                  : isDarkMode
                    ? 'hover:shadow-xl hover:border-teal-500/30'
                    : 'hover:shadow-xl hover:border-teal-500/30'
              }`}
            >
              {/* Grid Card Header */}
              <div className="flex items-start justify-between gap-2 mb-3">
                <div className="flex items-center gap-2 min-w-0">
                  <button
                    onClick={(e) => {
                      e.stopPropagation()
                      toggleSelection(inv.id)
                    }}
                    className="flex-shrink-0 text-xl hover:text-teal-500 transition-colors"
                    aria-label={`${selectedIds.includes(inv.id) ? 'Deselect' : 'Select'} investigation: ${inv.title}`}
                  >
                    {selectedIds.includes(inv.id) ? (
                      <FiCheckSquare className="text-teal-500" />
                    ) : (
                      <FiSquare className={isDarkMode ? 'text-gray-400' : 'text-gray-500'} />
                    )}
                  </button>
                  <h3
                    className={`text-base font-bold truncate cursor-pointer hover:text-teal-500 transition-colors ${isDarkMode ? 'text-white' : 'text-gray-900'}`}
                    onClick={() => navigate(`/investigations/${inv.id}`)}
                    title={inv.title}
                  >
                    {inv.title}
                  </h3>
                  <MissionRecordLabel origin={inv.origin_mission_id} missionId={!allRecords ? scope.id : null} />
                </div>
                <div className="flex items-center gap-1 flex-shrink-0">
                  {(inv.locked_for_editing || inv.locked_for_deletion) && (
                    <FiLock size={14} className="text-red-500 dark:text-red-400" title="Locked" />
                  )}
                  <div className="relative">
                    <button
                      onClick={(e) => { e.stopPropagation(); setOpenMenuId(openMenuId === inv.id ? null : inv.id) }}
                      className={`p-1 rounded transition-opacity ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}
                      title="Quick actions"
                      aria-haspopup="true"
                    >
                      <FiMoreVertical size={16} />
                    </button>
                    {openMenuId === inv.id && (
                      <div className={`absolute right-0 top-full mt-1 w-36 rounded-lg shadow-lg border z-20 py-1 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`} role="menu">
                        <button onClick={(e) => { e.stopPropagation(); setOpenMenuId(null); navigate(`/investigations/${inv.id}`) }} className={`w-full flex items-center gap-2 px-3 py-2 text-sm ${isDarkMode ? 'text-gray-300 hover:bg-[#2a2a2a]' : 'text-gray-700 hover:bg-gray-50'}`}>
                          <FiEye size={14} /> View
                        </button>
                        <button onClick={(e) => { e.stopPropagation(); setOpenMenuId(null); navigate(`/investigations/${inv.id}/edit`) }} className={`w-full flex items-center gap-2 px-3 py-2 text-sm ${isDarkMode ? 'text-gray-300 hover:bg-[#2a2a2a]' : 'text-gray-700 hover:bg-gray-50'}`}>
                          <FiEdit2 size={14} /> Edit
                        </button>
                        <button onClick={(e) => { e.stopPropagation(); setOpenMenuId(null); navigate(`/investigations/${inv.id}/timeline`) }} className={`w-full flex items-center gap-2 px-3 py-2 text-sm ${isDarkMode ? 'text-gray-300 hover:bg-[#2a2a2a]' : 'text-gray-700 hover:bg-gray-50'}`}>
                          <FiClock size={14} /> Timeline
                        </button>
                        {!scope.id && <button onClick={(e) => { e.stopPropagation(); setOpenMenuId(null); setDuplicateModal({ inv, title: `${inv.title} (Duplicate)`, loading: false }) }} className={`w-full flex items-center gap-2 px-3 py-2 text-sm ${isDarkMode ? 'text-gray-300 hover:bg-[#2a2a2a]' : 'text-gray-700 hover:bg-gray-50'}`}>
                          <FiCopy size={14} /> Duplicate
                        </button>}
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {/* Badges Row */}
              <div className="flex flex-wrap items-center gap-2 mb-3">
                <span className={`badge ${
                  inv.severity === 'Critical' ? 'badge-severity-critical' :
                  inv.severity === 'High' ? 'badge-severity-high' :
                  inv.severity === 'Medium' ? 'badge-severity-medium' :
                  'badge-severity-low'
                }`}>
                  {inv.severity}
                </span>
                <span className={`badge ${
                  inv.status === 'Open' ? 'badge-status-open' :
                  inv.status === 'In Progress' ? 'badge-status-progress' :
                  inv.status === 'Resolved' ? 'badge-status-resolved' :
                  inv.status === 'Confirmed Detection' ? 'badge-status-confirmed' :
                  inv.status === 'False Positive' ? 'badge-status-false-positive' :
                  inv.status === 'Requires Additional Support' ? 'badge-status-needs-support' :
                  'badge-status-closed'
                }`}>
                  {inv.status}
                </span>
                {inv.assignment_status === 'pending' && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 bg-yellow-500/20 text-yellow-600 dark:text-yellow-400 rounded-md text-xs font-medium animate-pulse">
                    <FiUserPlus size={10} />
                    Pending
                  </span>
                )}
                {inv.assignment_status === 'declined' && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 bg-red-500/20 text-red-600 dark:text-red-400 rounded-md text-xs font-medium">
                    <FiUserPlus size={10} />
                    Declined
                  </span>
                )}
                {inv.attack_map && Object.keys(inv.attack_map).length > 0 && (
                  <span title="Has Attack Map" className="inline-flex items-center gap-1 px-2 py-0.5 bg-purple-500/20 text-purple-500 dark:text-purple-400 rounded-md text-xs font-medium">
                    <FiMap size={10} />
                    Attack Map
                  </span>
                )}
              </div>

              {/* Description */}
              <p className={`text-sm mb-3 line-clamp-2 flex-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
                {(inv.description || 'No description').substring(0, 120)}{(inv.description || '').length > 120 ? '...' : ''}
              </p>

              {/* Tags */}
              {inv.tags && inv.tags.length > 0 && (
                <div className="mb-3 flex flex-wrap gap-1">
                  {inv.tags.slice(0, 3).map((tag, idx) => (
                    <span
                      key={idx}
                      className="inline-flex items-center px-1.5 py-0.5 bg-teal-500/20 text-teal-600 dark:text-teal-400 rounded-full text-xs"
                    >
                      #{tag}
                    </span>
                  ))}
                  {inv.tags.length > 3 && (
                    <span className="text-xs text-gray-500 dark:text-gray-400">
                      +{inv.tags.length - 3}
                    </span>
                  )}
                </div>
              )}

              {/* Footer */}
              <div className={`pt-3 mt-auto border-t ${isDarkMode ? 'border-gray-700' : 'border-gray-200'}`}>
                <div className={`flex items-center justify-between text-xs mb-3 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  <span>{format(new Date(inv.created_at), 'MMM d, yyyy')}</span>
                  <span>{inv.analyst || 'Unknown'}</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={(e) => {
                      e.stopPropagation()
                      navigate(`/investigations/${inv.id}/timeline`)
                    }}
                    className="btn-secondary flex-1 flex items-center justify-center gap-1.5 text-sm py-1.5"
                  >
                    <FiClock size={14} />
                    Timeline
                  </button>
                  <button
                    onClick={(e) => {
                      e.stopPropagation()
                      navigate(`/investigations/${inv.id}`)
                    }}
                    className="btn-primary flex-1 flex items-center justify-center gap-1.5 text-sm py-1.5"
                  >
                    <FiEye size={14} />
                    View
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      ) : (
        /* ===== LIST VIEW ===== */
        <div className="space-y-4 stagger-animation">
          {paginatedInvestigations.map((inv) => (
            <div
              key={inv.id}
              className={`card transition-all duration-300 hover:-translate-y-1 ${
                selectedIds.includes(inv.id) 
                  ? 'ring-2 ring-teal-500 shadow-glow-teal' 
                  : isDarkMode 
                    ? 'hover:shadow-xl hover:border-teal-500/30' 
                    : 'hover:shadow-xl hover:border-teal-500/30'
              }`}
            >
              <div className="flex items-start gap-4">
                {/* Selection Checkbox */}
                <div className="pt-1">
                  <button
                    onClick={(e) => {
                      e.stopPropagation()
                      toggleSelection(inv.id)
                    }}
                    className="text-2xl hover:text-teal-500 transition-colors"
                    aria-label={`${selectedIds.includes(inv.id) ? 'Deselect' : 'Select'} investigation: ${inv.title}`}
                  >
                    {selectedIds.includes(inv.id) ? (
                      <FiCheckSquare className="text-teal-500" />
                    ) : (
                      <FiSquare className={isDarkMode ? 'text-gray-400' : 'text-gray-500'} />
                    )}
                  </button>
                </div>

                {/* Investigation Content */}
                <div 
                  className="flex-1 cursor-pointer"
                  onClick={() => navigate(`/investigations/${inv.id}`)}
                >
                  <div className="flex items-center gap-3 mb-2">
                    <h3 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                      {inv.title}
                    </h3>
                    <MissionRecordLabel origin={inv.origin_mission_id} missionId={!allRecords ? scope.id : null} />
                    <span className={`badge ${
                      inv.severity === 'Critical' ? 'badge-severity-critical' :
                      inv.severity === 'High' ? 'badge-severity-high' :
                      inv.severity === 'Medium' ? 'badge-severity-medium' :
                      'badge-severity-low'
                    }`}>
                      {inv.severity}
                    </span>
                    {(inv.locked_for_editing || inv.locked_for_deletion) && (
                      <span className="inline-flex items-center gap-1 px-2 py-1 bg-red-500/20 text-red-600 dark:text-red-400 rounded-md text-xs font-medium">
                        <FiLock size={12} />
                        Locked
                      </span>
                    )}
                    {inv.assignment_status === 'pending' && (
                      <span className="inline-flex items-center gap-1 px-2 py-1 bg-yellow-500/20 text-yellow-600 dark:text-yellow-400 rounded-md text-xs font-medium animate-pulse">
                        <FiUserPlus size={12} />
                        Pending Assignment
                      </span>
                    )}
                    {inv.assignment_status === 'declined' && (
                      <span className="inline-flex items-center gap-1 px-2 py-1 bg-red-500/20 text-red-600 dark:text-red-400 rounded-md text-xs font-medium">
                        <FiUserPlus size={12} />
                        Declined
                      </span>
                    )}
                    {inv.attack_map && Object.keys(inv.attack_map).length > 0 && (
                      <span title="Has Attack Map" className="inline-flex items-center gap-1 px-2 py-1 bg-purple-500/20 text-purple-500 dark:text-purple-400 rounded-md text-xs font-medium">
                        <FiMap size={12} />
                        Attack Map
                      </span>
                    )}
                  </div>
                  <p className={`mb-3 ${isDarkMode ? 'text-gray-200' : 'text-gray-600'}`}>
                    {(inv.description || '').substring(0, 150)}{(inv.description || '').length > 150 ? '...' : ''}
                  </p>
                  {inv.tags && inv.tags.length > 0 && (
                    <div className="mb-3 flex flex-wrap gap-2">
                      {inv.tags.slice(0, 5).map((tag, idx) => (
                        <span
                          key={idx}
                          className="inline-flex items-center px-2 py-0.5 bg-teal-500/20 text-teal-600 dark:text-teal-400 rounded-full text-xs"
                        >
                          #{tag}
                        </span>
                      ))}
                      {inv.tags.length > 5 && (
                        <span className="text-xs text-gray-500 dark:text-gray-400">
                          +{inv.tags.length - 5} more
                        </span>
                      )}
                    </div>
                  )}
                  <div className={`flex items-center gap-4 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-500'}`}>
                    <span>Created: {format(new Date(inv.created_at), 'MMM d, yyyy')}</span>
                    {inv.closed_at && (
                      <span>Closed: {format(new Date(inv.closed_at), 'MMM d, yyyy')}</span>
                    )}
                    <span>By: {inv.analyst || 'Unknown'}</span>
                  </div>
                </div>
                
                {/* Action Buttons */}
                <div className="flex items-center gap-3">
                  <span className={`badge whitespace-nowrap ${
                    inv.status === 'Open' ? 'badge-status-open' :
                    inv.status === 'In Progress' ? 'badge-status-progress' :
                    inv.status === 'Resolved' ? 'badge-status-resolved' :
                    inv.status === 'Confirmed Detection' ? 'badge-status-confirmed' :
                    inv.status === 'False Positive' ? 'badge-status-false-positive' :
                    inv.status === 'Requires Additional Support' ? 'badge-status-needs-support' :
                    'badge-status-closed'
                  }`}>
                    {inv.status}
                  </span>
                  {!scope.id && <button
                    onClick={(e) => {
                      e.stopPropagation()
                      setDuplicateModal({ inv, title: `${inv.title} (Duplicate)`, loading: false })
                    }}
                    className="btn-secondary flex items-center gap-2"
                    title="Duplicate investigation"
                  >
                    <FiCopy size={16} />
                  </button>}
                  <button
                    onClick={(e) => {
                      e.stopPropagation()
                      navigate(`/investigations/${inv.id}/timeline`)
                    }}
                    className="btn-secondary flex items-center gap-2"
                  >
                    <FiClock size={16} />
                    Timeline
                  </button>
                  <button
                    onClick={(e) => {
                      e.stopPropagation()
                      navigate(`/investigations/${inv.id}`)
                    }}
                    className="btn-primary flex items-center gap-2"
                  >
                    <FiEye size={16} />
                    View
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Pagination */}
      {totalPages > 1 && (
        <div className={`flex items-center justify-between px-4 py-3 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
          <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Showing {Math.min((currentPage - 1) * PAGE_SIZE + 1, filteredInvestigations.length)}–{Math.min(currentPage * PAGE_SIZE, filteredInvestigations.length)} of {filteredInvestigations.length}
          </p>
          <div className="flex items-center gap-1">
            <button
              onClick={() => setCurrentPage(1)}
              disabled={currentPage === 1}
              className={`px-2 py-1 rounded text-sm transition-colors disabled:opacity-40 ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}
            >
              «
            </button>
            <button
              onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
              disabled={currentPage === 1}
              className={`px-3 py-1 rounded text-sm transition-colors disabled:opacity-40 ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}
            >
              ‹ Prev
            </button>
            {Array.from({ length: Math.min(5, totalPages) }, (_, i) => {
              const page = Math.max(1, Math.min(currentPage - 2, totalPages - 4)) + i
              return page <= totalPages ? (
                <button
                  key={page}
                  onClick={() => setCurrentPage(page)}
                  className={`px-3 py-1 rounded text-sm transition-colors ${
                    page === currentPage
                      ? 'bg-teal-500 text-white'
                      : isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-600'
                  }`}
                >
                  {page}
                </button>
              ) : null
            })}
            <button
              onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
              disabled={currentPage === totalPages}
              className={`px-3 py-1 rounded text-sm transition-colors disabled:opacity-40 ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}
            >
              Next ›
            </button>
            <button
              onClick={() => setCurrentPage(totalPages)}
              disabled={currentPage === totalPages}
              className={`px-2 py-1 rounded text-sm transition-colors disabled:opacity-40 ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}
            >
              »
            </button>
          </div>
        </div>
      )}
      </div>

      {/* Merge Confirmation Modal */}
      {showMergeModal && mergeTarget && mergeSource && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
          <div className={`w-full max-w-xl mx-4 rounded-xl border shadow-2xl ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
            <div className={`px-6 py-4 border-b flex items-center gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <FiGitMerge size={20} className="text-teal-400" />
              <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Merge Investigations</h3>
            </div>

            <div className="px-6 py-4 space-y-4 max-h-[70vh] overflow-y-auto">
              <div className={`flex items-center gap-3 p-3 rounded-lg border ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                <div className="flex-1 min-w-0">
                  <div className={`text-xs font-medium uppercase tracking-wider mb-1 ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>
                    Target (keep) {mergeTarget.locked_for_editing && <FiLock className="inline ml-1 text-yellow-400" size={12} title="Locked for editing" />}
                  </div>
                  <div className={`font-medium truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>#{mergeTarget.id} — {mergeTarget.title}</div>
                  <div className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    {mergeTarget.severity} • {mergeTarget.status} • {mergeTarget.analyst}
                  </div>
                </div>
                <FiArrowRight size={20} className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} />
                <div className="flex-1 min-w-0">
                  <div className={`text-xs font-medium uppercase tracking-wider mb-1 ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>
                    Source (absorbed) {mergeSource.locked_for_editing && <FiLock className="inline ml-1 text-yellow-400" size={12} title="Locked for editing" />}
                  </div>
                  <div className={`font-medium truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>#{mergeSource.id} — {mergeSource.title}</div>
                  <div className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    {mergeSource.severity} • {mergeSource.status} • {mergeSource.analyst}
                  </div>
                </div>
              </div>

              <button
                onClick={async () => {
                  const newTarget = mergeSource
                  const newSource = mergeTarget
                  setMergeTarget(newTarget)
                  setMergeSource(newSource)
                  setMergeValidation(null)
                  setValidating(true)
                  try {
                    const result = await validateMerge({ target_id: newTarget.id, source_id: newSource.id })
                    setMergeValidation(result)
                  } catch (e) {
                    setMergeValidation({ blockers: [e.response?.data?.detail || 'Validation failed'], warnings: [], target: {}, source: {} })
                  } finally {
                    setValidating(false)
                  }
                }}
                className={`w-full text-center text-sm py-1.5 rounded border transition-colors ${isDarkMode ? 'border-[#2a2a2a] text-gray-400 hover:text-white hover:border-gray-500' : 'border-gray-200 text-gray-500 hover:text-gray-700 hover:border-gray-400'}`}
              >
                ↕ Swap Target & Source
              </button>

              {/* Validation loading */}
              {validating && (
                <div className={`flex items-center justify-center gap-2 py-3 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  <FiLoader className="animate-spin" size={16} />
                  Validating merge...
                </div>
              )}

              {/* Blockers */}
              {mergeValidation?.blockers?.length > 0 && (
                <div className={`p-3 rounded-lg space-y-1.5 ${isDarkMode ? 'bg-red-900/20 border border-red-800/30' : 'bg-red-50 border border-red-200'}`}>
                  <div className={`text-xs font-semibold uppercase tracking-wider flex items-center gap-1.5 ${isDarkMode ? 'text-red-400' : 'text-red-700'}`}>
                    <FiAlertTriangle size={12} /> Merge Blocked
                  </div>
                  {mergeValidation.blockers.map((b, i) => (
                    <p key={i} className={`text-xs ${isDarkMode ? 'text-red-300' : 'text-red-600'}`}>• {b}</p>
                  ))}
                </div>
              )}

              {/* Warnings */}
              {mergeValidation?.warnings?.length > 0 && (
                <div className={`p-3 rounded-lg space-y-1.5 ${isDarkMode ? 'bg-yellow-900/20 border border-yellow-800/30' : 'bg-yellow-50 border border-yellow-200'}`}>
                  <div className={`text-xs font-semibold uppercase tracking-wider flex items-center gap-1.5 ${isDarkMode ? 'text-yellow-400' : 'text-yellow-700'}`}>
                    <FiAlertTriangle size={12} /> Warnings
                  </div>
                  {mergeValidation.warnings.map((w, i) => (
                    <p key={i} className={`text-xs ${isDarkMode ? 'text-yellow-300' : 'text-yellow-600'}`}>• {w}</p>
                  ))}
                </div>
              )}

              {/* Data preview */}
              {mergeValidation && !validating && (
                <div className={`text-sm space-y-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
                  <p className="font-medium">Data to be merged from source:</p>
                  <div className={`grid grid-cols-2 gap-1.5 text-xs p-3 rounded-lg border ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                    <span>Comments:</span><span className="font-mono">{mergeValidation.source?.comments ?? '—'}</span>
                    <span>Attachments:</span><span className="font-mono">{mergeValidation.source?.attachments ?? '—'}</span>
                    <span>Status history entries:</span><span className="font-mono">{mergeValidation.source?.status_history ?? '—'}</span>
                    <span>IOC categories:</span><span className="font-mono">{mergeValidation.source?.ioc_count ?? '—'}</span>
                    <span>Tags:</span><span className="font-mono">{mergeValidation.source?.tag_count ?? '—'}</span>
                    <span>MITRE techniques:</span><span className="font-mono">{mergeValidation.source?.mitre_count ?? '—'}</span>
                    <span>Linked rules:</span><span className="font-mono">{mergeValidation.source?.rule_links ?? '—'}</span>
                    <span>Linked hunts:</span><span className="font-mono">{mergeValidation.source?.hunt_links ?? '—'}</span>
                    <span>Hypothesis links:</span><span className="font-mono">{mergeValidation.source?.hypothesis_links ?? '—'}</span>
                  </div>
                </div>
              )}

              {/* Static fallback when no validation yet */}
              {!mergeValidation && !validating && (
                <div className={`text-sm space-y-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
                  <p className="font-medium">The following data from the source will be merged:</p>
                  <ul className="list-disc list-inside space-y-0.5 text-xs">
                    <li>All comments and timeline history</li>
                    <li>All attachments and evidence notes</li>
                    <li>Status change history and assignment records</li>
                    <li>IOCs, tags, MITRE techniques, and attack map (deduplicated)</li>
                    <li>Description, findings, actions, and recommendations (appended)</li>
                    <li>Linked rules, hunts, and hypothesis connections</li>
                  </ul>
                </div>
              )}

              <div className={`flex items-start gap-2 p-3 rounded-lg ${isDarkMode ? 'bg-amber-900/20 border border-amber-800/30' : 'bg-amber-50 border border-amber-200'}`}>
                <FiAlertTriangle size={16} className="text-amber-400 mt-0.5 flex-shrink-0" />
                <p className={`text-xs ${isDarkMode ? 'text-amber-300' : 'text-amber-700'}`}>
                  Investigation #{mergeSource.id} will be marked as "Merged" and hidden from the default list. Its data will be transferred to the target investigation.
                </p>
              </div>
            </div>

            <div className={`px-6 py-4 border-t flex justify-end gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <button
                onClick={() => { setShowMergeModal(false); setMergeTarget(null); setMergeSource(null); setMergeValidation(null) }}
                className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${isDarkMode ? 'text-gray-400 hover:text-white hover:bg-[#2a2a2a]' : 'text-gray-600 hover:text-gray-900 hover:bg-gray-100'}`}
              >
                Cancel
              </button>
              <button
                onClick={() => mergeMutation.mutate({ target_id: mergeTarget.id, source_id: mergeSource.id })}
                disabled={mergeMutation.isPending || validating || (mergeValidation?.blockers?.length > 0)}
                className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {mergeMutation.isPending ? 'Merging...' : 'Confirm Merge'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Duplicate Investigation Modal */}
      {duplicateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
          <div className={`w-full max-w-lg mx-4 rounded-xl border shadow-2xl ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
            <div className={`px-6 py-4 border-b flex items-center gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <FiCopy size={20} className="text-teal-400" />
              <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Duplicate Investigation</h3>
            </div>

            <div className="px-6 py-5 space-y-4">
              <div className={`p-3 rounded-lg border ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                <div className={`text-xs font-medium uppercase tracking-wider mb-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Source</div>
                <div className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>#{duplicateModal.inv.id} — {duplicateModal.inv.title}</div>
                <div className={`text-xs mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  {duplicateModal.inv.severity} · {duplicateModal.inv.status} · {duplicateModal.inv.analyst}
                </div>
              </div>

              <div>
                <label className={`block text-sm font-medium mb-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  New Investigation Title
                </label>
                <input
                  type="text"
                  value={duplicateModal.title}
                  onChange={(e) => setDuplicateModal(prev => ({ ...prev, title: e.target.value }))}
                  onKeyDown={(e) => { if (e.key === 'Enter' && duplicateModal.title.trim() && !duplicateModal.loading) handleDuplicate() }}
                  className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#0d0d0d] border-[#333] text-white placeholder-gray-600 focus:border-teal-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400 focus:border-teal-500'} focus:outline-none focus:ring-1 focus:ring-teal-500`}
                  placeholder="Enter title for the duplicate..."
                  autoFocus
                />
              </div>

              <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                All data will be copied: description, findings, IOCs, tags, MITRE techniques, comments, attachments, and evidence notes. The duplicate will be set to <span className="font-medium text-teal-500">Open</span> status.
              </div>
            </div>

            <div className={`px-6 py-4 border-t flex items-center justify-end gap-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <button
                onClick={() => setDuplicateModal(null)}
                disabled={duplicateModal.loading}
                className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-100'} disabled:opacity-50`}
              >
                Cancel
              </button>
              <button
                onClick={handleDuplicate}
                disabled={duplicateModal.loading || !duplicateModal.title.trim()}
                className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2"
              >
                {duplicateModal.loading ? (
                  <><FiLoader size={14} className="animate-spin" /> Duplicating...</>
                ) : (
                  <><FiCopy size={14} /> Duplicate</>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export default InvestigationList
