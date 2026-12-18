import { useState, useEffect, useRef, useMemo, useCallback } from 'react'
import { useMissionId, useMissionNavigate } from '../missions/missionScope'
import toast from 'react-hot-toast'
import { FiSearch, FiX, FiFile, FiAlertCircle, FiHash, FiTag, FiUser, FiMessageSquare, FiPaperclip, FiServer, FiTarget, FiAlertTriangle, FiGlobe, FiShield, FiClock, FiStar, FiTrash2, FiUsers, FiBookOpen, FiCrosshair, FiZap, FiFileText } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import api from '../../api/client'
import { useAppStore } from '../../stores/appStore'
import { buildCorrelationRoute, createWorkspaceEntityFromGlobalSearch } from '../../utils/correlationWorkspace'

// P4: Memoized color lookup maps instead of per-render switch functions
const SEVERITY_COLOR_MAP = {
  critical: 'bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400',
  high: 'bg-teal-100 text-teal-800 dark:bg-teal-900/30 dark:text-teal-400',
  medium: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400',
  low: 'bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-400',
}
const STATUS_COLOR_MAP = {
  open: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400',
  'in progress': 'bg-teal-100 text-teal-800 dark:bg-teal-900/30 dark:text-teal-400',
  closed: 'bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400',
}
const DEFAULT_COLOR = 'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300'

function GlobalSearch() {
  const missionId = useMissionId()
  return <ScopedGlobalSearch key={missionId ?? 'global'} missionId={missionId} />
}

function ScopedGlobalSearch({ missionId }) {
  const { isDarkMode } = useTheme()
  const navigate = useMissionNavigate()
  const [query, setQuery] = useState('')
  const [results, setResults] = useState(null)
  const [isSearching, setIsSearching] = useState(false)
  const [showResults, setShowResults] = useState(false)
  const [showRecent, setShowRecent] = useState(false)
  const [activeFilter, setActiveFilter] = useState('all')
  const [highlightIndex, setHighlightIndex] = useState(-1)
  const searchRef = useRef(null)
  const inputRef = useRef(null)
  const resultsRef = useRef(null)
  
  // Zustand store for recent and saved searches
  const { 
    recentSearches, 
    savedSearches, 
    addRecentSearch, 
    removeRecentSearch,
    addSavedSearch,
    removeSavedSearch,
    clearAllRecentSearches,
    clearAllSavedSearches,
    addCorrelationEntity,
    addPivotContext,
    globalSearchRequest,
    clearGlobalSearchRequest,
  } = useAppStore()

  useEffect(() => {
    if (!globalSearchRequest?.query) return
    setQuery(globalSearchRequest.query)
    setResults(null)
    setActiveFilter('all')
    setShowResults(true)
    setShowRecent(false)
    inputRef.current?.focus()
    clearGlobalSearchRequest()
  }, [globalSearchRequest, clearGlobalSearchRequest])

  const openWorkspaceEntity = useCallback((entity, routeOverride) => {
    const route = routeOverride || entity?.route || buildCorrelationRoute(entity)
    if (!route) return

    if (entity) {
      addCorrelationEntity({ ...entity, route })
    }

    if (query.trim()) {
      addPivotContext({
        label: query.trim(),
        route,
        source: 'global_search',
        token: query.trim(),
      })
      addRecentSearch(query.trim())
    }

    navigate(route)
    setQuery('')
    setResults(null)
    setShowResults(false)
    setShowRecent(false)
  }, [addCorrelationEntity, addPivotContext, addRecentSearch, navigate, query])

  // Close results when clicking outside
  useEffect(() => {
    const handleClickOutside = (event) => {
      if (searchRef.current && !searchRef.current.contains(event.target)) {
        setShowResults(false)
        setShowRecent(false)
      }
    }

    document.addEventListener('mousedown', handleClickOutside)
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [])

  // Build flat list of navigable results for arrow key navigation
  const flatResults = useMemo(() => {
    if (!results || results.error) return []
    const items = []
    const sections = ['investigations', 'iocs', 'systems', 'tags', 'comments', 'attachments', 'rules', 'ipam', 'threat_actors', 'intel_reports', 'hunts', 'intel_requests']
    const filtered = activeFilter === 'all' ? results : { [activeFilter]: results[activeFilter] }
    for (const section of sections) {
      const entries = filtered[section]
      if (!entries?.length) continue
      for (const entry of entries) {
        const entity = createWorkspaceEntityFromGlobalSearch(section, entry, query.trim())
        const navigateTo = entity ? buildCorrelationRoute(entity) : `/investigations/${entry.investigation_id || entry.id}`
        items.push({
          type: section,
          data: entry,
          id: entry.id || entry.value || entry.network || Math.random(),
          investigationId: entry.investigation_id || entry.id,
          navigateTo,
          entity,
        })
      }
    }
    return items
  }, [results, activeFilter, query])

  // Reset highlight when results change
  useEffect(() => { setHighlightIndex(-1) }, [flatResults])

  // Keyboard shortcut (Ctrl/Cmd + K) to focus search + arrow navigation
  useEffect(() => {
    const handleKeyDown = (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key === 'k') {
        event.preventDefault()
        inputRef.current?.focus()
      }
      if (event.key === 'Escape' && showResults) {
        handleClear()
      }
    }

    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [showResults])

  const handleInputKeyDown = useCallback((e) => {
    if (e.key === 'Enter' && (!showResults || flatResults.length === 0) && query.trim().length >= 2) {
      // B7: Save to recent on explicit Enter
      addRecentSearch(query.trim())
    }
    if (!showResults || flatResults.length === 0) return
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setHighlightIndex(prev => prev < flatResults.length - 1 ? prev + 1 : 0)
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setHighlightIndex(prev => prev > 0 ? prev - 1 : flatResults.length - 1)
    } else if (e.key === 'Enter' && highlightIndex >= 0) {
      e.preventDefault()
      const item = flatResults[highlightIndex]
      if (item) {
        openWorkspaceEntity(item.entity, item.navigateTo)
      }
    }
  }, [showResults, flatResults, highlightIndex, openWorkspaceEntity, query, addRecentSearch])

  // B3: Reset filter when user starts a new search
  useEffect(() => { setActiveFilter('all') }, [query])

  // Debounced search with AbortController to prevent race conditions
  useEffect(() => {
    if (!query.trim()) {
      setResults(null)
      setShowResults(false)
      return
    }

    const controller = new AbortController()
    const timer = setTimeout(() => {
      performSearch(query, controller.signal)
    }, 300)

    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [query])

  const performSearch = async (searchQuery, signal) => {
    if (!searchQuery.trim()) return

    setIsSearching(true)
    setShowResults(true)
    setShowRecent(false)

    try {
      const { data } = await api.get('/search/global', {
        params: { q: searchQuery, ...(missionId ? { mission_id: missionId } : {}) }, signal,
      })
      setResults(data)
      // B7: addRecentSearch is called only on explicit Enter/click, not on every debounce
    } catch (error) {
      if (error?.name === 'CanceledError' || error?.code === 'ERR_CANCELED') return
      // Silent error - user will see empty results
      setResults({ error: 'Search failed. Please try again.' })
    } finally {
      setIsSearching(false)
    }
  }

  const handleClear = () => {
    setQuery('')
    setResults(null)
    setShowResults(false)
    setShowRecent(false)
    inputRef.current?.focus()
  }

  const handleFocus = () => {
    if (!query.trim() && (recentSearches.length > 0 || savedSearches.length > 0)) {
      setShowRecent(true)
      setShowResults(false)
    }
  }

  const handleRecentSearchClick = (searchTerm) => {
    setQuery(searchTerm)
    setShowRecent(false)
    performSearch(searchTerm)
  }

  const handleSaveSearch = () => {
    if (query.trim()) {
      addSavedSearch({ query: query.trim(), filter: activeFilter })
      toast.success('Search saved')
    }
  }

  const handleResultEntityClick = (section, entry, fallbackRoute) => {
    const entity = createWorkspaceEntityFromGlobalSearch(section, entry, query.trim())
    openWorkspaceEntity(entity, fallbackRoute || (entity ? buildCorrelationRoute(entity) : undefined))
  }

  const getResultIcon = (type) => {
    switch (type) {
      case 'investigation':
        return <FiFile className="text-teal-500" />
      case 'ioc':
        return <FiAlertCircle className="text-red-500" />
      case 'system':
        return <FiHash className="text-blue-500" />
      case 'tag':
        return <FiTag className="text-purple-500" />
      case 'analyst':
        return <FiUser className="text-pink-500" />
      case 'comment':
        return <FiMessageSquare className="text-green-500" />
      case 'attachment':
        return <FiPaperclip className="text-yellow-500" />
      case 'ipam':
        return <FiServer className="text-cyan-500" />
      case 'rule':
        return <FiShield className="text-teal-500" />
      case 'threat_actor':
        return <FiUsers className="text-rose-500" />
      case 'intel_report':
        return <FiBookOpen className="text-violet-500" />
      case 'hunt':
        return <FiCrosshair className="text-lime-500" />
      case 'external':
        return <FiZap className="text-yellow-500" />
      default:
        return <FiSearch className="text-gray-500" />
    }
  }

  const getSeverityColor = (severity) => SEVERITY_COLOR_MAP[severity?.toLowerCase()] || DEFAULT_COLOR
  const getStatusColor = (status) => STATUS_COLOR_MAP[status?.toLowerCase()] || DEFAULT_COLOR

  const getFilteredResults = () => {
    if (!results || results.error) return null
    if (activeFilter === 'all') return results
    return { [activeFilter]: results[activeFilter] }
  }

  const filteredResults = getFilteredResults()

  const totalResults = results && !results.error ? 
    (results.investigations?.length || 0) + 
    (results.iocs?.length || 0) + 
    (results.systems?.length || 0) + 
    (results.tags?.length || 0) + 
    (results.comments?.length || 0) + 
    (results.attachments?.length || 0) +
    (results.ipam?.length || 0) +
    (results.rules?.length || 0) +
    (results.threat_actors?.length || 0) +
    (results.intel_reports?.length || 0) +
    (results.hunts?.length || 0) +
    (results.external?.length || 0) +
    (results.intel_requests?.length || 0) : 0

  const getFilterCount = (filter) => {
    if (!results || results.error) return 0
    return results[filter]?.length || 0
  }

  // B1: Track running index for keyboard arrow navigation highlight
  let runningIndex = -1
  const getNextIndex = () => ++runningIndex
  const isHighlighted = (idx) => idx === highlightIndex
  const highlightClass = (idx) => isHighlighted(idx)
    ? (isDarkMode ? 'bg-teal-900/30 ring-1 ring-teal-500/50' : 'bg-teal-50 ring-1 ring-teal-500/30')
    : ''

  // Scroll highlighted item into view
  useEffect(() => {
    if (highlightIndex >= 0 && resultsRef.current) {
      const el = resultsRef.current.querySelector(`[data-result-index="${highlightIndex}"]`)
      if (el) el.scrollIntoView({ block: 'nearest' })
    }
  }, [highlightIndex])

  // W5: Derive highlight term from query (first non-operator, non-exclude token)
  const highlightTerm = useMemo(() => {
    if (!query) return ''
    const tokens = query.trim().split(/\s+/)
    for (const t of tokens) {
      if (t.toUpperCase() === 'OR') continue
      if (t.startsWith('-')) continue
      if (t.startsWith('"') && t.endsWith('"') && t.length > 2) return t.slice(1, -1).toLowerCase()
      return t.toLowerCase()
    }
    return query.trim().toLowerCase()
  }, [query])

  // W5: Highlight matching term within a text string
  const highlightText = useCallback((text) => {
    if (!text || !highlightTerm || highlightTerm.length < 2) return text
    const safe = highlightTerm.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const parts = String(text).split(new RegExp(`(${safe})`, 'gi'))
    return parts.map((part, i) =>
      part.toLowerCase() === highlightTerm
        ? <mark key={i} className={`rounded-sm font-medium ${isDarkMode ? 'bg-yellow-700/60 text-yellow-100' : 'bg-yellow-200 text-gray-900'}`}>{part}</mark>
        : part
    )
  }, [highlightTerm, isDarkMode])

  return (
    <div ref={searchRef} className="relative w-full max-w-2xl">
      {/* Search Input */}
      <div className="relative">
        <FiSearch 
          className={`absolute left-3 top-1/2 -translate-y-1/2 ${
            isDarkMode ? 'text-gray-400' : 'text-gray-500'
          }`} 
          size={18} 
        />
        <input
          ref={inputRef}
          type="text"
          value={query}
          onChange={(e) => {
            const val = e.target.value
            setQuery(val)
            // W3: Re-show recent dropdown when query is cleared back to empty
            if (!val.trim() && (recentSearches.length > 0 || savedSearches.length > 0)) {
              setShowResults(false)
              setShowRecent(true)
            }
          }}
          onKeyDown={handleInputKeyDown}
          onFocus={handleFocus}
          placeholder={missionId ? 'Search this workspace...' : 'Search investigations, IOCs, systems, tags, IPAM, comments... (use "quotes", OR, -exclude)'}
          role="combobox"
          aria-expanded={showResults}
          aria-haspopup="listbox"
          aria-activedescendant={highlightIndex >= 0 ? `search-result-${highlightIndex}` : undefined}
          className={`w-full pl-10 pr-24 py-2 rounded-lg border transition-all ${
            isDarkMode 
              ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white placeholder-gray-500 focus:border-teal-500' 
              : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400 focus:border-teal-500'
          } focus:outline-none focus:ring-2 focus:ring-teal-500/20`}
        />
        {/* W6: Ctrl+K shortcut hint */}
        {!query && (
          <span className={`absolute right-3 top-1/2 -translate-y-1/2 text-xs px-1.5 py-0.5 rounded border pointer-events-none hidden sm:flex items-center gap-0.5 ${
            isDarkMode ? 'border-[#3a3a3a] text-gray-500 bg-[#242424]' : 'border-gray-300 text-gray-400 bg-gray-50'
          }`}>
            Ctrl+K
          </span>
        )}
        {query && (
          <button
            onClick={handleClear}
            className={`absolute right-3 top-1/2 -translate-y-1/2 p-1 rounded hover:bg-gray-200 dark:hover:bg-gray-700 transition-colors ${
              isDarkMode ? 'text-gray-400' : 'text-gray-500'
            }`}
          >
            <FiX size={16} />
          </button>
        )}
      </div>

      {/* Recent & Saved Searches Dropdown */}
      {showRecent && !query && (recentSearches.length > 0 || savedSearches.length > 0) && (
        <div 
          className={`absolute top-full mt-2 w-full rounded-lg shadow-2xl border max-h-[400px] overflow-y-auto z-50 ${
            isDarkMode 
              ? 'bg-[#1a1a1a] border-[#2a2a2a]' 
              : 'bg-white border-gray-200'
          }`}
        >
          {/* Saved Searches */}
          {savedSearches.length > 0 && (
            <div className="p-3 border-b border-gray-200 dark:border-gray-700">
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  <FiStar className="text-yellow-500" size={14} />
                  <span className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    Saved Searches
                  </span>
                </div>
                <button
                  onClick={clearAllSavedSearches}
                  className="text-xs text-gray-400 hover:text-red-500 transition-colors"
                  title="Clear all saved searches"
                >
                  Clear all
                </button>
              </div>
              <div className="space-y-1">
                {savedSearches.map((search, idx) => (
                  <div 
                    key={idx}
                    className={`flex items-center justify-between px-3 py-2 rounded-lg cursor-pointer transition-colors ${
                      isDarkMode 
                        ? 'hover:bg-[#2a2a2a]' 
                        : 'hover:bg-gray-100'
                    }`}
                  >
                    <button
                      onClick={() => handleRecentSearchClick(search.query)}
                      className="flex-1 text-left flex items-center gap-2"
                    >
                      <FiSearch size={14} className="text-gray-400" />
                      <span className={isDarkMode ? 'text-gray-200' : 'text-gray-700'}>
                        {search.query}
                      </span>
                      {search.filter !== 'all' && (
                        <span className="text-xs px-2 py-0.5 rounded bg-teal-100 text-teal-700 dark:bg-teal-900/30 dark:text-teal-400">
                          {search.filter}
                        </span>
                      )}
                    </button>
                    <button
                      onClick={(e) => { e.stopPropagation(); removeSavedSearch(idx); }}
                      className="p-1 text-gray-400 hover:text-red-500"
                    >
                      <FiTrash2 size={12} />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Recent Searches */}
          {recentSearches.length > 0 && (
            <div className="p-3">
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  <FiClock className="text-gray-400" size={14} />
                  <span className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    Recent Searches
                  </span>
                </div>
                <button
                  onClick={clearAllRecentSearches}
                  className="text-xs text-gray-400 hover:text-red-500 transition-colors"
                  title="Clear all recent searches"
                >
                  Clear all
                </button>
              </div>
              <div className="space-y-1">
                {recentSearches.map((term, idx) => {
                  const searchText = typeof term === 'string' ? term : term?.query || ''
                  if (!searchText) return null
                  return (
                    <div 
                      key={idx}
                      className={`flex items-center justify-between px-3 py-2 rounded-lg cursor-pointer transition-colors ${
                        isDarkMode 
                          ? 'hover:bg-[#2a2a2a]' 
                          : 'hover:bg-gray-100'
                      }`}
                    >
                      <button
                        onClick={() => handleRecentSearchClick(searchText)}
                        className="flex-1 text-left flex items-center gap-2"
                      >
                        <FiSearch size={14} className="text-gray-400" />
                        <span className={isDarkMode ? 'text-gray-200' : 'text-gray-700'}>
                          {searchText}
                        </span>
                      </button>
                      <button
                        onClick={(e) => { e.stopPropagation(); removeRecentSearch(idx); }}
                        className="p-1 text-gray-400 hover:text-red-500"
                      >
                        <FiX size={12} />
                      </button>
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Search Results Dropdown */}
      {showResults && query && (
        <div 
          ref={resultsRef}
          role="listbox"
          className={`absolute top-full mt-2 w-full rounded-lg shadow-2xl border max-h-[600px] overflow-y-auto z-50 ${
            isDarkMode 
              ? 'bg-[#1a1a1a] border-[#2a2a2a]' 
              : 'bg-white border-gray-200'
          }`}
        >
          {/* Loading State */}
          {isSearching && (
            <div className="p-8 text-center">
              <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-teal-500 mx-auto mb-3"></div>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                Searching...
              </p>
            </div>
          )}

          {/* Error State */}
          {!isSearching && results?.error && (
            <div className="p-8 text-center">
              <FiAlertCircle className="mx-auto mb-3 text-red-500" size={32} />
              <p className="text-red-500">{results.error}</p>
            </div>
          )}

          {/* No Results */}
          {!isSearching && results?.workspace_scope && (
            <p className="px-3 py-2 text-xs text-gray-500" role="status">
              Workspace search covers investigations and assigned sources only. Other categories were not checked.
              {results.workspace_scope.investigations_truncated && ' Only the first 1,000 investigations were checked.'}
              {results.source_status?.external === 'failed' && ' External source search failed.'}
              {results.source_status?.external === 'not_checked' && ' External sources were not checked.'}
              {results.source_status?.external === 'unverified_empty' && ' External source results could not be verified.'}
            </p>
          )}
          {!isSearching && results && !results.error && totalResults === 0 && (
            <div className="p-8 text-center">
              <FiSearch className={`mx-auto mb-3 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} size={32} />
              {query.trim().length < 2
                ? <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    Type at least 2 characters to search
                  </p>
                : <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    No results found for "{query}"
                  </p>
              }
            </div>
          )}

          {/* Results */}
          {!isSearching && results && !results.error && totalResults > 0 && (
            <div className="p-3">
              {/* Header with Filters */}
              <div className={`px-3 py-3 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                <div className="flex items-center justify-between mb-2">
                  <p className={`text-xs font-semibold ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    {totalResults} result{totalResults !== 1 ? 's' : ''} found
                  </p>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={handleSaveSearch}
                      className="flex items-center gap-1 text-xs text-gray-500 hover:text-yellow-500"
                      title="Save this search"
                    >
                      <FiStar size={12} />
                      Save
                    </button>
                    <button
                      onClick={() => setActiveFilter('all')}
                      className="text-xs text-teal-500 hover:text-teal-400"
                    >
                      {activeFilter !== 'all' ? 'Show All' : ''}
                    </button>
                  </div>
                </div>
                <div className="flex flex-wrap gap-1">
                  {[
                    { key: 'all', label: 'All', icon: FiSearch },
                    { key: 'investigations', label: 'Investigations', icon: FiFile },
                    { key: 'iocs', label: 'IOCs', icon: FiAlertCircle },
                    { key: 'systems', label: 'Systems', icon: FiServer },
                    { key: 'ipam', label: 'IPAM', icon: FiTarget },
                    { key: 'threat_actors', label: 'Actors', icon: FiUsers },
                    { key: 'intel_reports', label: 'Intel', icon: FiBookOpen },
                    { key: 'hunts', label: 'Hunts', icon: FiCrosshair },
                    { key: 'intel_requests', label: 'Intel Req', icon: FiFileText },
                    { key: 'external', label: 'External', icon: FiZap },
                    { key: 'rules', label: 'Rules', icon: FiShield },
                    { key: 'comments', label: 'Comments', icon: FiMessageSquare },
                    { key: 'attachments', label: 'Files', icon: FiPaperclip },
                    { key: 'tags', label: 'Tags', icon: FiTag }
                  ].map(({ key, label, icon: Icon }) => {
                    const count = key === 'all' ? totalResults : getFilterCount(key)
                    if (count === 0 && key !== 'all') return null
                    return (
                      <button
                        key={key}
                        onClick={() => setActiveFilter(key)}
                        className={`flex items-center gap-1 px-2 py-1 rounded text-xs font-medium transition-colors ${
                          activeFilter === key
                            ? 'bg-teal-500 text-white'
                            : isDarkMode
                            ? 'bg-gray-800 text-gray-300 hover:bg-gray-700'
                            : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
                        }`}
                      >
                        <Icon size={12} />
                        {label}
                        {key !== 'all' && (
                          <span className={`ml-1 px-1.5 py-0.5 rounded text-xs ${
                            activeFilter === key
                              ? 'bg-white/20'
                              : isDarkMode
                              ? 'bg-gray-700'
                              : 'bg-white'
                          }`}>
                            {count}
                          </span>
                        )}
                      </button>
                    )
                  })}
                </div>
              </div>

              {/* Investigations */}
              {(activeFilter === 'all' || activeFilter === 'investigations') && filteredResults?.investigations && filteredResults.investigations.length > 0 && (
                <div className="mt-3">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiFile size={12} />
                    Investigations ({filteredResults.investigations.length})
                    {filteredResults.investigations.length === 10 && (
                      <span className={`ml-auto text-xs font-normal normal-case ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>top 10</span>
                    )}
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.investigations.map((inv) => (
                      <button
                        key={inv.id}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('investigations', inv, `/investigations/${inv.id}`)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode 
                            ? 'hover:bg-[#2a2a2a]' 
                            : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1">
                            {getResultIcon('investigation')}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className={`font-medium text-sm truncate ${
                              isDarkMode ? 'text-white' : 'text-gray-900'
                            }`}>
                              {highlightText(inv.title)}
                            </p>
                            {inv.description && (
                              <p className={`text-xs mt-0.5 line-clamp-2 ${
                                isDarkMode ? 'text-gray-400' : 'text-gray-600'
                              }`}>
                                {highlightText(inv.description)}
                              </p>
                            )}
                            <div className="flex items-center gap-2 mt-2">
                              <span className={`text-xs px-2 py-0.5 rounded ${getStatusColor(inv.status)}`}>
                                {inv.status}
                              </span>
                              <span className={`text-xs px-2 py-0.5 rounded ${getSeverityColor(inv.severity)}`}>
                                {inv.severity}
                              </span>
                              {inv.incident_type && (
                                <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                                  {inv.incident_type}
                                </span>
                              )}
                            </div>
                            {/* Correlation indicators */}
                            {(inv.ioc_count > 0 || inv.system_count > 0 || inv.comment_count > 0) && (
                              <div className="flex items-center gap-2 mt-2">
                                {inv.ioc_count > 0 && (
                                  <span className={`text-xs flex items-center gap-1 px-2 py-0.5 rounded ${
                                    isDarkMode ? 'bg-amber-900/30 text-amber-400' : 'bg-amber-100 text-amber-700'
                                  }`}>
                                    <FiTarget className="w-3 h-3" />
                                    {inv.ioc_count} IOC{inv.ioc_count !== 1 ? 's' : ''}
                                  </span>
                                )}
                                {inv.system_count > 0 && (
                                  <span className={`text-xs flex items-center gap-1 px-2 py-0.5 rounded ${
                                    isDarkMode ? 'bg-purple-900/30 text-purple-400' : 'bg-purple-100 text-purple-700'
                                  }`}>
                                    <FiServer className="w-3 h-3" />
                                    {inv.system_count} System{inv.system_count !== 1 ? 's' : ''}
                                  </span>
                                )}
                                {inv.comment_count > 0 && (
                                  <span className={`text-xs flex items-center gap-1 px-2 py-0.5 rounded ${
                                    isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-100 text-blue-700'
                                  }`}>
                                    <FiMessageSquare className="w-3 h-3" />
                                    {inv.comment_count}
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* IOCs */}
              {filteredResults.iocs && filteredResults.iocs.length > 0 && (activeFilter === 'all' || activeFilter === 'iocs') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiAlertTriangle className="w-3 h-3" />
                    IOCs ({filteredResults.iocs.length})
                    {filteredResults.iocs.length === 10 && <span className={`ml-auto text-xs font-normal normal-case ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>top 10</span>}
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.iocs.map((ioc, idx) => (
                      <button
                        key={idx}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('iocs', ioc, `/investigations/${ioc.investigation_id}`)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode 
                            ? 'hover:bg-[#2a2a2a]' 
                            : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1">
                            {getResultIcon('ioc')}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className={`font-mono text-xs ${
                              isDarkMode ? 'text-teal-400' : 'text-teal-600'
                            }`}>
                              {highlightText(ioc.value)}
                            </p>
                            <div className="flex items-center gap-2 mt-0.5">
                              <p className={`text-xs ${
                                isDarkMode ? 'text-gray-400' : 'text-gray-600'
                              }`}>
                                in <span className="font-medium">{ioc.investigation_title}</span>
                              </p>
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  navigate(`/knowledge-graph?investigation=${ioc.investigation_id}`);
                                  setShowResults(false);
                                }}
                                className={`text-xs flex items-center gap-1 hover:underline ${
                                  isDarkMode ? 'text-blue-400' : 'text-blue-600'
                                }`}
                              >
                                <FiTarget className="w-3 h-3" />
                                View Graph
                              </button>
                            </div>
                            <span className={`text-xs mt-1 inline-block px-2 py-0.5 rounded ${
                              isDarkMode ? 'bg-red-900/30 text-red-400' : 'bg-red-100 text-red-700'
                            }`}>
                              {ioc.type}
                            </span>
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Affected Systems */}
              {filteredResults.systems && filteredResults.systems.length > 0 && (activeFilter === 'all' || activeFilter === 'systems') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiServer className="w-3 h-3" />
                    Affected Systems ({filteredResults.systems.length})
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.systems.map((sys, idx) => (
                      <button
                        key={idx}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('systems', sys, `/investigations/${sys.investigation_id}`)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode 
                            ? 'hover:bg-[#2a2a2a]' 
                            : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1">
                            {getResultIcon('system')}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className={`font-mono text-sm ${
                              isDarkMode ? 'text-blue-400' : 'text-blue-600'
                            }`}>
                              {sys.value}
                            </p>
                            <div className="flex items-center gap-2 mt-0.5">
                              <p className={`text-xs ${
                                isDarkMode ? 'text-gray-400' : 'text-gray-600'
                              }`}>
                                in <span className="font-medium">{sys.investigation_title}</span>
                              </p>
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  navigate(`/knowledge-graph?investigation=${sys.investigation_id}`);
                                  setShowResults(false);
                                }}
                                className={`text-xs flex items-center gap-1 hover:underline ${
                                  isDarkMode ? 'text-blue-400' : 'text-blue-600'
                                }`}
                              >
                                <FiTarget className="w-3 h-3" />
                                View Graph
                              </button>
                            </div>
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Tags */}
              {filteredResults.tags && filteredResults.tags.length > 0 && (activeFilter === 'all' || activeFilter === 'tags') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiTag className="w-3 h-3" />
                    Tags ({filteredResults.tags.length})
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.tags.map((tag, idx) => (
                      <button
                        key={idx}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('tags', tag, `/investigations/${tag.investigation_id}`)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode 
                            ? 'hover:bg-[#2a2a2a]' 
                            : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1">
                            {getResultIcon('tag')}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className={`text-sm ${
                              isDarkMode ? 'text-purple-400' : 'text-purple-600'
                            }`}>
                              #{tag.value}
                            </p>
                            <p className={`text-xs mt-0.5 ${
                              isDarkMode ? 'text-gray-400' : 'text-gray-600'
                            }`}>
                              in <span className="font-medium">{tag.investigation_title}</span>
                            </p>
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Comments */}
              {filteredResults.comments && filteredResults.comments.length > 0 && (activeFilter === 'all' || activeFilter === 'comments') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiMessageSquare className="w-3 h-3" />
                    Comments ({filteredResults.comments.length})
                    {filteredResults.comments.length === 10 && <span className={`ml-auto text-xs font-normal normal-case ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>top 10</span>}
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.comments.map((comment) => (
                      <button
                        key={comment.id}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('comments', comment, `/investigations/${comment.investigation_id}`)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode 
                            ? 'hover:bg-[#2a2a2a]' 
                            : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1">
                            {getResultIcon('comment')}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className={`text-xs line-clamp-2 ${
                              isDarkMode ? 'text-gray-300' : 'text-gray-700'
                            }`}>
                              "{highlightText(comment.comment)}"
                            </p>
                            <p className={`text-xs mt-1 ${
                              isDarkMode ? 'text-gray-500' : 'text-gray-500'
                            }`}>
                              by {comment.analyst} in <span className="font-medium">{comment.investigation_title}</span>
                            </p>
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Attachments */}
              {filteredResults.attachments && filteredResults.attachments.length > 0 && (activeFilter === 'all' || activeFilter === 'attachments') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiPaperclip className="w-3 h-3" />
                    Attachments ({filteredResults.attachments.length})
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.attachments.map((att) => (
                      <button
                        key={att.id}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('attachments', att, `/investigations/${att.investigation_id}`)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode 
                            ? 'hover:bg-[#2a2a2a]' 
                            : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1">
                            {getResultIcon('attachment')}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className={`text-sm font-medium ${
                              isDarkMode ? 'text-white' : 'text-gray-900'
                            }`}>
                              {att.filename}
                            </p>
                            <p className={`text-xs mt-0.5 ${
                              isDarkMode ? 'text-gray-400' : 'text-gray-600'
                            }`}>
                              in <span className="font-medium">{att.investigation_title}</span>
                            </p>
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Detection Engineering */}
              {filteredResults.rules && filteredResults.rules.length > 0 && (activeFilter === 'all' || activeFilter === 'rules') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiShield className="w-3 h-3" />
                    Detection Rules ({filteredResults.rules.length})
                    {filteredResults.rules.length === 10 && <span className={`ml-auto text-xs font-normal normal-case ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>top 10</span>}
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.rules.map((rule) => (
                      <button
                        key={rule.id}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('rules', rule)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode 
                            ? 'hover:bg-[#2a2a2a]' 
                            : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1">
                            {getResultIcon('rule')}
                          </div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <p className={`text-sm font-medium ${
                                isDarkMode ? 'text-white' : 'text-gray-900'
                              }`}>{highlightText(rule.name)}</p>
                              <span className={`text-xs px-2 py-0.5 rounded ${
                                rule.rule_type === 'elastic' ? 'bg-cyan-500/20 text-cyan-400' :
                                rule.rule_type === 'suricata' ? 'bg-green-500/20 text-green-400' :
                                rule.rule_type === 'sigma' ? 'bg-teal-500/20 text-teal-400' :
                                rule.rule_type === 'yara' ? 'bg-red-500/20 text-red-400' :
                                rule.rule_type === 'splunk' ? 'bg-purple-500/20 text-purple-400' :
                                'bg-gray-500/20 text-gray-400'
                              }`}>
                                {rule.rule_type?.toUpperCase()}
                              </span>
                              {rule.severity && (
                                <span className={`text-xs px-2 py-0.5 rounded ${getSeverityColor(rule.severity)}`}>
                                  {rule.severity}
                                </span>
                              )}
                            </div>
                            {rule.description && (
                              <p className={`text-xs mt-1 line-clamp-2 ${
                                isDarkMode ? 'text-gray-400' : 'text-gray-600'
                              }`}>
                                {rule.description}
                              </p>
                            )}
                            {rule.mitre_techniques && rule.mitre_techniques.length > 0 && (
                              <div className="flex items-center gap-1 mt-1 flex-wrap">
                                {rule.mitre_techniques.slice(0, 3).map(tech => (
                                  <span key={tech} className={`text-xs px-1.5 py-0.5 rounded ${
                                    isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-100 text-blue-800'
                                  }`}>
                                    {tech}
                                  </span>
                                ))}
                                {rule.mitre_techniques.length > 3 && (
                                  <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                                    +{rule.mitre_techniques.length - 3} more
                                  </span>
                                )}
                              </div>
                            )}
                            {rule.matched_fields && rule.matched_fields.length > 0 && (
                              <p className={`text-xs mt-1 ${
                                isDarkMode ? 'text-gray-500' : 'text-gray-500'
                              }`}>
                                Matched: {rule.matched_fields.join(', ')}
                              </p>
                            )}
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* IPAM Entries */}
              {filteredResults.ipam && filteredResults.ipam.length > 0 && (activeFilter === 'all' || activeFilter === 'ipam') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiGlobe className="w-3 h-3" />
                    IPAM ({filteredResults.ipam.length})
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.ipam.map((entry) => (
                      <button
                        key={entry.id}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('ipam', entry)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode 
                            ? 'hover:bg-[#2a2a2a]' 
                            : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1">
                            {getResultIcon('ipam')}
                          </div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <p className={`text-sm font-medium ${
                                isDarkMode ? 'text-white' : 'text-gray-900'
                              }`}>
                                {entry.network}
                              </p>
                              {entry.system_name && (
                                <span className={`text-xs px-2 py-0.5 rounded ${
                                  isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'
                                }`}>
                                  {entry.system_name}
                                </span>
                              )}
                              {entry.vlan && (
                                <span className={`text-xs px-2 py-0.5 rounded ${
                                  isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-100 text-blue-800'
                                }`}>
                                  VLAN {entry.vlan}
                                </span>
                              )}
                            </div>
                            <div className="flex items-center gap-2 mt-1 flex-wrap">
                              {entry.network_location && (
                                <span className={`text-xs px-2 py-0.5 rounded ${
                                  isDarkMode ? 'bg-emerald-900/30 text-emerald-400' : 'bg-emerald-100 text-emerald-700'
                                }`}>
                                  {entry.network_location}
                                </span>
                              )}
                              {entry.device_type && (
                                <span className={`text-xs ${
                                  isDarkMode ? 'text-gray-400' : 'text-gray-600'
                                }`}>
                                  {entry.device_type}
                                </span>
                              )}
                              {entry.os && (
                                <span className={`text-xs ${
                                  isDarkMode ? 'text-gray-500' : 'text-gray-500'
                                }`}>
                                  • {entry.os}
                                </span>
                              )}
                            </div>
                            {entry.match_type === 'subnet' && (
                              <p className={`text-xs mt-1 flex items-center gap-1 ${
                                isDarkMode ? 'text-emerald-400' : 'text-emerald-600'
                              }`}>
                                <FiGlobe className="w-3 h-3" />
                                IP is within subnet {entry.matched_network || entry.network}
                              </p>
                            )}
                            {entry.matched_fields && entry.matched_fields.length > 0 && !entry.match_type && (
                              <p className={`text-xs mt-1 ${
                                isDarkMode ? 'text-gray-500' : 'text-gray-500'
                              }`}>
                                Matched: {entry.matched_fields.join(', ')}
                              </p>
                            )}
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Threat Actors */}
              {filteredResults.threat_actors && filteredResults.threat_actors.length > 0 && (activeFilter === 'all' || activeFilter === 'threat_actors') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiUsers className="w-3 h-3" />
                    Threat Actors ({filteredResults.threat_actors.length})
                    {filteredResults.threat_actors.length === 10 && <span className={`ml-auto text-xs font-normal normal-case ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>top 10</span>}
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.threat_actors.map((actor) => (
                      <button
                        key={actor.id}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('threat_actors', actor)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1"><FiUsers className="text-rose-500" /></div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <p className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{highlightText(actor.name)}</p>
                              {actor.threat_type && <span className={`text-xs px-2 py-0.5 rounded ${isDarkMode ? 'bg-rose-900/30 text-rose-400' : 'bg-rose-100 text-rose-700'}`}>{actor.threat_type}</span>}
                              {actor.confidence_level && <span className={`text-xs px-2 py-0.5 rounded ${isDarkMode ? 'bg-amber-900/30 text-amber-400' : 'bg-amber-100 text-amber-700'}`}>{actor.confidence_level}</span>}
                            </div>
                            {actor.description && <p className={`text-xs mt-1 line-clamp-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{highlightText(actor.description)}</p>}
                            <p className={`text-xs mt-0.5 flex items-center gap-1 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                              <FiTarget className="w-3 h-3" /> Opens in Knowledge Graph
                            </p>
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Intel Reports */}
              {filteredResults.intel_reports && filteredResults.intel_reports.length > 0 && (activeFilter === 'all' || activeFilter === 'intel_reports') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiBookOpen className="w-3 h-3" />
                    Intel Reports ({filteredResults.intel_reports.length})
                    {filteredResults.intel_reports.length === 10 && <span className={`ml-auto text-xs font-normal normal-case ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>top 10</span>}
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.intel_reports.map((report) => (
                      <button
                        key={report.id}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('intel_reports', report)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1"><FiBookOpen className="text-violet-500" /></div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <p className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{highlightText(report.title)}</p>
                              {report.threat_level && <span className={`text-xs px-2 py-0.5 rounded ${getSeverityColor(report.threat_level)}`}>{report.threat_level}</span>}
                              {report.report_type && <span className={`text-xs px-2 py-0.5 rounded ${isDarkMode ? 'bg-violet-900/30 text-violet-400' : 'bg-violet-100 text-violet-700'}`}>{report.report_type}</span>}
                            </div>
                            {report.summary && <p className={`text-xs mt-1 line-clamp-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{highlightText(report.summary)}</p>}
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Hunts */}
              {filteredResults.hunts && filteredResults.hunts.length > 0 && (activeFilter === 'all' || activeFilter === 'hunts') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiCrosshair className="w-3 h-3" />
                    Hunt Operations ({filteredResults.hunts.length})
                    {filteredResults.hunts.length === 10 && <span className={`ml-auto text-xs font-normal normal-case ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>top 10</span>}
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.hunts.map((hunt) => (
                      <button
                        key={hunt.id}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('hunts', hunt)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1"><FiCrosshair className="text-lime-500" /></div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <p className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{highlightText(hunt.name)}</p>
                              {hunt.status && <span className={`text-xs px-2 py-0.5 rounded ${
                                hunt.status === 'active' ? isDarkMode ? 'bg-green-900/30 text-green-400' : 'bg-green-100 text-green-700'
                                : isDarkMode ? 'bg-gray-700 text-gray-300' : 'bg-gray-100 text-gray-600'
                              }`}>{hunt.status}</span>}
                              {hunt.priority && <span className={`text-xs px-2 py-0.5 rounded ${getSeverityColor(hunt.priority)}`}>{hunt.priority}</span>}
                            </div>
                            {hunt.hypothesis && <p className={`text-xs mt-1 line-clamp-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{highlightText(hunt.hypothesis)}</p>}
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* External Data Sources — display-only, no internal route */}
              {filteredResults.external && filteredResults.external.length > 0 && (activeFilter === 'all' || activeFilter === 'external') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiZap className="w-3 h-3" />
                    External Sources ({filteredResults.external.length})
                    {filteredResults.external.length === 10 && <span className={`ml-auto text-xs font-normal normal-case ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>top 10</span>}
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.external.map((ext, idx) => (
                      <div
                        key={idx}
                        className={`w-full text-left px-3 py-2 rounded ${
                          isDarkMode ? 'bg-[#1e1e1e]' : 'bg-gray-50'
                        }`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1"><FiZap className="text-yellow-500" /></div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <p className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                                {ext.title || ext._source?.message?.substring(0, 80) || 'External hit'}
                              </p>
                              {ext._data_source && (
                                <span className={`text-xs px-2 py-0.5 rounded ${isDarkMode ? 'bg-yellow-900/30 text-yellow-400' : 'bg-yellow-100 text-yellow-700'}`}>
                                  {ext._data_source}
                                </span>
                              )}
                            </div>
                            {ext.index && <p className={`text-xs mt-0.5 font-mono ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{ext.index}</p>}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Intel Requests — B1: previously dropped, now rendered */}
              {filteredResults.intel_requests && filteredResults.intel_requests.length > 0 && (activeFilter === 'all' || activeFilter === 'intel_requests') && (
                <div className="mt-4">
                  <h4 className={`px-3 py-1 text-xs font-semibold uppercase flex items-center gap-2 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-600'
                  }`}>
                    <FiFileText className="w-3 h-3" />
                    Intel Requests ({filteredResults.intel_requests.length})
                    {filteredResults.intel_requests.length === 10 && <span className={`ml-auto text-xs font-normal normal-case ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>top 10</span>}
                  </h4>
                  <div className="mt-1 space-y-1">
                    {filteredResults.intel_requests.map((ireq) => (
                      <button
                        key={ireq.id}
                        data-result-index={getNextIndex()}
                        onClick={() => handleResultEntityClick('intel_requests', ireq)}
                        className={`w-full text-left px-3 py-2 rounded transition-colors ${
                          isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'
                        } ${highlightClass(runningIndex)}`}
                      >
                        <div className="flex items-start gap-3">
                          <div className="mt-1"><FiFileText className="text-cyan-500" /></div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <p className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{highlightText(ireq.title)}</p>
                              {ireq.status && <span className={`text-xs px-2 py-0.5 rounded ${getStatusColor(ireq.status)}`}>{ireq.status}</span>}
                              {ireq.priority && <span className={`text-xs px-2 py-0.5 rounded ${getSeverityColor(ireq.priority)}`}>{ireq.priority}</span>}
                              {ireq.request_type && <span className={`text-xs px-2 py-0.5 rounded ${isDarkMode ? 'bg-cyan-900/30 text-cyan-400' : 'bg-cyan-100 text-cyan-700'}`}>{ireq.request_type}</span>}
                            </div>
                            {ireq.description && <p className={`text-xs mt-1 line-clamp-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{highlightText(ireq.description)}</p>}
                            {ireq.requested_by && <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Requested by {ireq.requested_by}</p>}
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export default GlobalSearch
