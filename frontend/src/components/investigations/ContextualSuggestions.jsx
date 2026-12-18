import { useState, useEffect, useRef, useMemo, useCallback } from 'react'
import {
  FiServer, FiShield, FiInfo, FiAlertTriangle, FiHash, FiTarget,
  FiCpu, FiTag, FiX, FiRefreshCw, FiZap, FiClock,
  FiFileText, FiMessageCircle, FiMessageSquare, FiDatabase,
  FiUsers, FiBookOpen, FiCrosshair, FiLink, FiGlobe, FiLock, FiBookmark
} from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getContextualSuggestions } from '../../api/client'
import { useMissionId } from '../missions/missionScope'
import { useAppStore } from '../../stores/appStore'
import { buildCorrelationRoute, createWorkspaceEntityFromSuggestion } from '../../utils/correlationWorkspace'

/* ─── Source configuration ──────────────────────────────────────────────── */

const SOURCES = {
  ipam:           { icon: FiServer,        label: 'IPAM',           dk: 'text-cyan-400',    lt: 'text-cyan-600',    pillDk: 'bg-cyan-900/40 text-cyan-300',     pillLt: 'bg-cyan-100 text-cyan-700' },
  rules:          { icon: FiShield,        label: 'Rules',          dk: 'text-teal-400',    lt: 'text-teal-600',    pillDk: 'bg-teal-900/40 text-teal-300',     pillLt: 'bg-teal-100 text-teal-700' },
  elasticsearch:  { icon: FiZap,           label: 'Elasticsearch',  dk: 'text-yellow-400',  lt: 'text-yellow-600',  pillDk: 'bg-yellow-900/40 text-yellow-300', pillLt: 'bg-yellow-100 text-yellow-700' },
  investigations: { icon: FiFileText,      label: 'Investigations', dk: 'text-indigo-400',  lt: 'text-indigo-600',  pillDk: 'bg-indigo-900/40 text-indigo-300', pillLt: 'bg-indigo-100 text-indigo-700' },
  comments:       { icon: FiMessageCircle, label: 'Comments',       dk: 'text-pink-400',    lt: 'text-pink-600',    pillDk: 'bg-pink-900/40 text-pink-300',     pillLt: 'bg-pink-100 text-pink-700' },
  board:          { icon: FiMessageSquare, label: 'Board',          dk: 'text-orange-400',  lt: 'text-orange-600',  pillDk: 'bg-orange-900/40 text-orange-300', pillLt: 'bg-orange-100 text-orange-700' },
  resources:      { icon: FiDatabase,      label: 'Resources',      dk: 'text-emerald-400', lt: 'text-emerald-600', pillDk: 'bg-emerald-900/40 text-emerald-300',pillLt: 'bg-emerald-100 text-emerald-700' },
  threat_actors:  { icon: FiUsers,         label: 'Threat Actors',  dk: 'text-rose-400',    lt: 'text-rose-600',    pillDk: 'bg-rose-900/40 text-rose-300',     pillLt: 'bg-rose-100 text-rose-700' },
  intel_reports:  { icon: FiBookOpen,      label: 'Intel Reports',  dk: 'text-violet-400',  lt: 'text-violet-600',  pillDk: 'bg-violet-900/40 text-violet-300', pillLt: 'bg-violet-100 text-violet-700' },
  hunts:          { icon: FiCrosshair,     label: 'Hunts',          dk: 'text-lime-400',    lt: 'text-lime-600',    pillDk: 'bg-lime-900/40 text-lime-300',     pillLt: 'bg-lime-100 text-lime-700' },
  linked_rules:   { icon: FiLink,          label: 'Linked Rules',   dk: 'text-teal-400',    lt: 'text-teal-600',    pillDk: 'bg-teal-900/40 text-teal-300',     pillLt: 'bg-teal-100 text-teal-700' },
  linked_investigations: { icon: FiLink,   label: 'Linked Inv.',    dk: 'text-indigo-400',  lt: 'text-indigo-600',  pillDk: 'bg-indigo-900/40 text-indigo-300', pillLt: 'bg-indigo-100 text-indigo-700' },
  linked_hunts:   { icon: FiLink,          label: 'Linked Hunts',   dk: 'text-lime-400',    lt: 'text-lime-600',    pillDk: 'bg-lime-900/40 text-lime-300',     pillLt: 'bg-lime-100 text-lime-700' },
  linked_actors:  { icon: FiLink,          label: 'Linked Actors',  dk: 'text-rose-400',    lt: 'text-rose-600',    pillDk: 'bg-rose-900/40 text-rose-300',     pillLt: 'bg-rose-100 text-rose-700' },
}

const TOKEN_STYLES = {
  domain:      { icon: FiGlobe,         dkPill: 'bg-sky-900/50 text-sky-300 border-sky-700/50',       ltPill: 'bg-sky-50 text-sky-700 border-sky-200',       dkActive: 'ring-sky-500',     ltActive: 'ring-sky-400' },
  hash:        { icon: FiLock,          dkPill: 'bg-slate-900/50 text-slate-300 border-slate-700/50',  ltPill: 'bg-slate-50 text-slate-700 border-slate-200', dkActive: 'ring-slate-500',   ltActive: 'ring-slate-400' },
  ip:          { icon: FiHash,          dkPill: 'bg-cyan-900/50 text-cyan-300 border-cyan-700/50',     ltPill: 'bg-cyan-50 text-cyan-700 border-cyan-200',    dkActive: 'ring-cyan-500',    ltActive: 'ring-cyan-400' },
  mitre:       { icon: FiTarget,        dkPill: 'bg-red-900/50 text-red-300 border-red-700/50',        ltPill: 'bg-red-50 text-red-700 border-red-200',       dkActive: 'ring-red-500',     ltActive: 'ring-red-400' },
  cve:         { icon: FiAlertTriangle, dkPill: 'bg-amber-900/50 text-amber-300 border-amber-700/50',  ltPill: 'bg-amber-50 text-amber-700 border-amber-200', dkActive: 'ring-amber-500',   ltActive: 'ring-amber-400' },
  keyword:     { icon: FiTag,           dkPill: 'bg-yellow-900/50 text-yellow-300 border-yellow-700/50',ltPill: 'bg-yellow-50 text-yellow-700 border-yellow-200',dkActive:'ring-yellow-500',  ltActive: 'ring-yellow-400' },
  hostname:    { icon: FiCpu,           dkPill: 'bg-green-900/50 text-green-300 border-green-700/50',   ltPill: 'bg-green-50 text-green-700 border-green-200',  dkActive: 'ring-green-500',   ltActive: 'ring-green-400' },
  vlan:        { icon: FiServer,        dkPill: 'bg-blue-900/50 text-blue-300 border-blue-700/50',      ltPill: 'bg-blue-50 text-blue-700 border-blue-200',     dkActive: 'ring-blue-500',    ltActive: 'ring-blue-400' },
  device_type: { icon: FiCpu,           dkPill: 'bg-purple-900/50 text-purple-300 border-purple-700/50',ltPill: 'bg-purple-50 text-purple-700 border-purple-200',dkActive:'ring-purple-500',  ltActive: 'ring-purple-400' },
}

const SOURCE_ORDER = ['ipam', 'rules', 'elasticsearch', 'threat_actors', 'intel_reports', 'hunts', 'investigations', 'comments', 'board', 'resources', 'linked_rules', 'linked_investigations', 'linked_hunts', 'linked_actors']

/* ─── Utility helpers ───────────────────────────────────────────────────── */

const getSeverityColor = (sev) => {
  switch (sev?.toString().toLowerCase()) {
    case 'critical': case '4': return 'bg-red-500 text-white'
    case 'high':     case '3': return 'bg-teal-500 text-white'
    case 'medium':   case '2': return 'bg-yellow-500 text-black'
    case 'low':      case '1': return 'bg-blue-500 text-white'
    default: return 'bg-gray-400 text-white'
  }
}

/** Build an array of extracted tokens from the API response */
const buildTokens = (extracted) => {
  if (!extracted) return []
  const t = []
  for (const ip  of (extracted.ips          || [])) t.push({ value: ip,  type: 'ip',          label: ip })
  for (const dm  of (extracted.domains      || [])) t.push({ value: dm,  type: 'domain',      label: dm })
  for (const hs  of (extracted.hashes       || [])) t.push({ value: hs,  type: 'hash',        label: hs.length > 16 ? hs.substring(0, 12) + '...' : hs })
  for (const m   of (extracted.mitre        || [])) t.push({ value: m,   type: 'mitre',       label: m })
  for (const c   of (extracted.cves         || [])) t.push({ value: c,   type: 'cve',         label: c })
  for (const h   of (extracted.hostnames    || [])) t.push({ value: h,   type: 'hostname',    label: h })
  for (const v   of (extracted.vlans        || [])) t.push({ value: v,   type: 'vlan',        label: `VLAN ${v}` })
  for (const k   of (extracted.keywords     || [])) t.push({ value: k,   type: 'keyword',     label: k })
  for (const d   of (extracted.device_types || [])) t.push({ value: d,   type: 'device_type', label: d })
  return t
}

/** Flatten all API result arrays into unified items */
const normalizeResults = (data, tokens, showIPAM, showRules) => {
  const items = []

  const addDB = (sourceKey, dataKey, arr) => {
    for (const m of (arr || [])) {
      items.push({
        source: sourceKey,
        tokens: (m.match_types || []).map(mt => mt.value),
        relevance: m.relevance || 0,
        data: m[dataKey],
        matchTypes: m.match_types || [],
      })
    }
  }

  if (showIPAM)  addDB('ipam',  'entry', data.ipam)
  if (showRules) addDB('rules', 'rule',  data.rules)
  addDB('investigations', 'investigation', data.investigations)
  addDB('comments',       'comment',       data.comments)
  addDB('board',          'thread',        data.board)
  addDB('resources',      'resource',      data.resources)
  addDB('threat_actors',  'actor',         data.threat_actors)
  addDB('intel_reports',  'report',        data.intel_reports)
  addDB('hunts',          'hunt',          data.hunts)

  // Linked items from cross-source enrichment (Pass 2)
  for (const item of (data.linked_rules || [])) {
    items.push({ source: 'linked_rules', tokens: tokens.map(t => t.value).slice(0, 1), relevance: item.relevance || 8, data: item, matchTypes: [{ type: 'link', value: 'linked' }] })
  }
  for (const item of (data.linked_investigations || [])) {
    items.push({ source: 'linked_investigations', tokens: tokens.map(t => t.value).slice(0, 1), relevance: item.relevance || 8, data: item, matchTypes: [{ type: 'link', value: 'linked' }] })
  }
  for (const item of (data.linked_hunts || [])) {
    items.push({ source: 'linked_hunts', tokens: tokens.map(t => t.value).slice(0, 1), relevance: item.relevance || 8, data: item, matchTypes: [{ type: 'link', value: 'linked' }] })
  }
  for (const item of (data.linked_actors || [])) {
    items.push({ source: 'linked_actors', tokens: tokens.map(t => t.value).slice(0, 1), relevance: item.relevance || 8, data: item, matchTypes: [{ type: 'link', value: 'linked' }] })
  }

  // Elasticsearch hits — match back to extracted tokens by content
  for (const hit of (data.elasticsearch || [])) {
    const hitStr = JSON.stringify(hit).toLowerCase()
    const matched = tokens
      .filter(tk => hitStr.includes(tk.value.toLowerCase()))
      .map(tk => tk.value)
    items.push({
      source: 'elasticsearch',
      tokens: matched.length > 0 ? matched : tokens.length > 0 ? [tokens[0].value] : [],
      relevance: hit.score || 5,
      data: hit,
      matchTypes: matched.map(v => {
        const tk = tokens.find(t => t.value === v)
        return { type: tk?.type || 'keyword', value: v }
      }),
    })
  }

  return items
}

/* ─── Format helpers (click-to-insert text) ─────────────────────────────── */

const formatIPAM = (d) => [
  d.network && `IP: ${d.network}`, d.system_name && `System: ${d.system_name}`,
  d.network_location && `Location: ${d.network_location}`, d.vlan && `VLAN: ${d.vlan}`,
  d.device_type && `Type: ${d.device_type}`, d.os && `OS: ${d.os}`,
].filter(Boolean).join(' | ')

const formatRule = (d) => [
  `Rule: ${d.name}`, d.rule_type && `Type: ${d.rule_type}`,
  d.severity && `Severity: ${d.severity}`,
  d.mitre_techniques?.length > 0 && `MITRE: ${d.mitre_techniques.slice(0, 3).join(', ')}`,
].filter(Boolean).join(' | ')

const formatActor = (d) => [
  `Actor: ${d.name}`, d.threat_type && `Type: ${d.threat_type}`,
  d.confidence_level && `Confidence: ${d.confidence_level}`,
  d.origin_country && `Origin: ${d.origin_country}`,
].filter(Boolean).join(' | ')

const formatIntel = (d) => [
  `Intel: ${d.title}`, d.source && `Source: ${d.source}`,
  d.threat_level && `Level: ${d.threat_level}`,
  d.report_type && `Type: ${d.report_type}`,
].filter(Boolean).join(' | ')

const formatHunt = (d) => [
  `Hunt: ${d.name}`, d.status && `Status: ${d.status}`,
  d.priority && `Priority: ${d.priority}`,
  d.hunt_type && `Type: ${d.hunt_type}`,
].filter(Boolean).join(' | ')

const formatLinked = (d) => [
  d.name || d.title || 'Linked item',
  d.link_type && `via: ${d.link_type}`,
].filter(Boolean).join(' | ')

const formatES = (d) => [
  d.title, d.severity && `Severity: ${d.severity}`,
  d.timestamp && `Time: ${d.timestamp}`, d.index && `Index: ${d.index}`,
].filter(Boolean).join(' | ')

const formatInvestigation = (d) => [
  `Investigation: ${d.title}`, d.severity && `Severity: ${d.severity}`,
  d.status && `Status: ${d.status}`, d.incident_type && `Type: ${d.incident_type}`,
  d.analyst && `Analyst: ${d.analyst}`,
].filter(Boolean).join(' | ')

const formatComment = (d) => [
  d.investigation_title && `Investigation: ${d.investigation_title}`,
  d.analyst && `By: ${d.analyst}`, d.comment && d.comment.substring(0, 100),
].filter(Boolean).join(' | ')

const formatBoard = (d) => [
  `Thread: ${d.title}`, d.channel_name && `Channel: ${d.channel_name}`,
  d.author && `By: ${d.author}`,
].filter(Boolean).join(' | ')

const formatResource = (d) => [
  `Resource: ${d.name}`, d.category && `Category: ${d.category}`,
  d.ip_address && `IP: ${d.ip_address}`, d.url && `URL: ${d.url}`,
  d.environment && `Env: ${d.environment}`,
].filter(Boolean).join(' | ')

const FORMATTERS = {
  ipam: formatIPAM, rules: formatRule, elasticsearch: formatES,
  investigations: formatInvestigation, comments: formatComment,
  board: formatBoard, resources: formatResource,
  threat_actors: formatActor, intel_reports: formatIntel, hunts: formatHunt,
  linked_rules: formatLinked, linked_investigations: formatLinked,
  linked_hunts: formatLinked, linked_actors: formatLinked,
}

/* ─── Component ─────────────────────────────────────────────────────────── */

/**
 * ContextualSuggestions — Token-first contextual lookup panel.
 *
 * Extracts indicators (IPs, MITRE, CVEs, hostnames, keywords) from form
 * text and searches all system datasources. Results are grouped by the
 * extracted token that triggered each match, with small source-origin
 * badges so analysts can see at a glance *what* matched *where*.
 */
function ContextualSuggestions({ text, showIPAM = true, showRules = true, onSelect, maxResults = 20 }) {
  const missionId = useMissionId()
  return <ScopedContextualSuggestions key={missionId ?? 'global'} {...{ text, showIPAM, showRules, onSelect, maxResults, missionId }} />
}

function ScopedContextualSuggestions({ text, showIPAM, showRules, onSelect, maxResults, missionId }) {
  const { isDarkMode } = useTheme()
  const addCorrelationEntity = useAppStore((s) => s.addCorrelationEntity)
  const addPivotContext = useAppStore((s) => s.addPivotContext)

  const [apiData, setApiData] = useState(null)
  const [showPopup, setShowPopup] = useState(false)
  const [isSearching, setIsSearching] = useState(false)
  const [searchError, setSearchError] = useState(null)
  const [retryCount, setRetryCount] = useState(0)
  const [activeToken, setActiveToken] = useState('all')
  const [disabledSources, setDisabledSources] = useState(new Set())

  const debounceRef = useRef(null)
  const requestIdRef = useRef(0)
  const abortRef = useRef(null)

  /* ── Debounced server-side search ──────────────────────────────────── */

  useEffect(() => {
    if (debounceRef.current) clearTimeout(debounceRef.current)

    const trimmed = (text || '').trim()
    if (trimmed.length < 3) {
      requestIdRef.current++
      abortRef.current?.abort()
      setIsSearching(false)
      setSearchError(null)
      setApiData(null)
      setShowPopup(false)
      setActiveToken('all')
      return
    }

    const currentId = ++requestIdRef.current
    abortRef.current?.abort()
    setApiData(null)
    setSearchError(null)
    setShowPopup(true)
    setIsSearching(true)

    debounceRef.current = setTimeout(async () => {
      // Cancel any in-flight request
      if (abortRef.current) abortRef.current.abort()
      const controller = new AbortController()
      abortRef.current = controller

      setIsSearching(true)
      const startTime = performance.now()
      if (import.meta.env.DEV) console.debug('[ContextualSuggestions] Searching for:', trimmed.substring(0, 80))
      try {
        const data = await getContextualSuggestions(trimmed, maxResults, controller.signal, missionId)
        if (currentId !== requestIdRef.current) {
          if (import.meta.env.DEV) console.debug('[ContextualSuggestions] Stale request discarded (id:', currentId, ')')
          return
        }
        setApiData(data)

        // Log extracted tokens and result counts per datasource
        const extracted = data.extracted || {}
        const tokenSummary = [
          extracted.ips?.length && `${extracted.ips.length} IP(s)`,
          extracted.domains?.length && `${extracted.domains.length} domain(s)`,
          extracted.hashes?.length && `${extracted.hashes.length} hash(es)`,
          extracted.mitre?.length && `${extracted.mitre.length} MITRE`,
          extracted.cves?.length && `${extracted.cves.length} CVE(s)`,
          extracted.hostnames?.length && `${extracted.hostnames.length} hostname(s)`,
          extracted.vlans?.length && `${extracted.vlans.length} VLAN(s)`,
          extracted.keywords?.length && `${extracted.keywords.length} keyword(s)`,
          extracted.device_types?.length && `${extracted.device_types.length} device type(s)`,
        ].filter(Boolean).join(', ')

        const sourceCounts = SOURCE_ORDER
          .map(k => `${k}:${(data[k] || []).length}`).join(' ')

        const elapsed = Math.round(performance.now() - startTime)
        if (import.meta.env.DEV) console.debug(
          `[ContextualSuggestions] Results in ${elapsed}ms — Extracted: [${tokenSummary || 'none'}] — Hits: ${sourceCounts}`
        )

        setShowPopup(true)
        setActiveToken('all')
      } catch (err) {
        if (currentId !== requestIdRef.current || err.name === 'AbortError' || err.name === 'CanceledError') return
        setSearchError('Contextual lookup failed. Results were not checked.')
        const elapsed = Math.round(performance.now() - startTime)
        if (import.meta.env.DEV) console.error(`[ContextualSuggestions] Search failed after ${elapsed}ms:`, err.message || err)
      } finally {
        if (currentId === requestIdRef.current) setIsSearching(false)
      }
    }, 500)

    return () => {
      requestIdRef.current++
      if (debounceRef.current) clearTimeout(debounceRef.current)
      if (abortRef.current) abortRef.current.abort()
    }
  }, [text, showIPAM, showRules, maxResults, retryCount, missionId])

  /* ── Derived data ──────────────────────────────────────────────────── */

  const tokens = useMemo(() => buildTokens(apiData?.extracted), [apiData])

  const allItems = useMemo(
    () => apiData ? normalizeResults(apiData, tokens, showIPAM, showRules) : [],
    [apiData, tokens, showIPAM, showRules]
  )

  const sourceCounts = useMemo(() => {
    const c = {}
    for (const item of allItems) c[item.source] = (c[item.source] || 0) + 1
    return c
  }, [allItems])

  const tokenCounts = useMemo(() => {
    const c = {}
    for (const tk of tokens) {
      c[tk.value] = allItems.filter(i => i.tokens.includes(tk.value) && !disabledSources.has(i.source)).length
    }
    return c
  }, [tokens, allItems, disabledSources])

  const sections = useMemo(() => {
    const filtered = allItems.filter(i => !disabledSources.has(i.source))
    const tokensToShow = activeToken === 'all' ? tokens : tokens.filter(t => t.value === activeToken)

    const groups = []
    for (const tk of tokensToShow) {
      const items = filtered
        .filter(i => i.tokens.includes(tk.value))
        .sort((a, b) => b.relevance - a.relevance)
      if (items.length > 0) {
        groups.push({ token: tk, items })
      }
    }
    return groups
  }, [allItems, tokens, activeToken, disabledSources])

  const totalCount = allItems.filter(i => !disabledSources.has(i.source)).length

  /* ── Handlers ──────────────────────────────────────────────────────── */

  const handleSelect = useCallback((source, data) => {
    if (onSelect) {
      const fmt = FORMATTERS[source]
      onSelect(fmt ? fmt(data) : '', source, data)
    }
  }, [onSelect])

  const toggleSource = useCallback((src) => {
    setDisabledSources(prev => {
      const next = new Set(prev)
      next.has(src) ? next.delete(src) : next.add(src)
      return next
    })
  }, [])

  const dismiss = useCallback(() => {
    requestIdRef.current++
    if (debounceRef.current) clearTimeout(debounceRef.current)
    abortRef.current?.abort()
    setIsSearching(false)
    setShowPopup(false)
    setSearchError(null)
    setApiData(null)
    setActiveToken('all')
  }, [])

  /* ── Card content renderer ─────────────────────────────────────────── */

  const renderCardBody = (source, d) => {
    switch (source) {
      case 'ipam':
        return (
          <>
            <div className="flex items-center gap-2 flex-wrap">
              <span className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {d.network}
              </span>
              {d.system_name && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-700'}`}>
                  {d.system_name}
                </span>
              )}
              {d.vlan && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-100 text-blue-800'}`}>
                  VLAN {d.vlan}
                </span>
              )}
            </div>
            {(d.device_type || d.os || d.network_location) && (
              <div className={`mt-1 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>
                {[d.device_type, d.os, d.network_location].filter(Boolean).join(' · ')}
              </div>
            )}
          </>
        )

      case 'rules':
        return (
          <>
            <div className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {d.name}
            </div>
            <div className="mt-1 flex items-center gap-1.5 flex-wrap">
              {d.severity && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${getSeverityColor(d.severity)}`}>
                  {d.severity}
                </span>
              )}
              {d.rule_type && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-purple-900/30 text-purple-400' : 'bg-purple-100 text-purple-700'}`}>
                  {d.rule_type}
                </span>
              )}
              {d.status && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${
                  d.status === 'active'
                    ? isDarkMode ? 'bg-green-900/30 text-green-400' : 'bg-green-100 text-green-700'
                    : isDarkMode ? 'bg-gray-800 text-gray-400' : 'bg-gray-100 text-gray-600'
                }`}>
                  {d.status}
                </span>
              )}
            </div>
            {d.mitre_techniques?.length > 0 && (
              <div className="mt-1 flex items-center gap-1 flex-wrap">
                <FiTarget size={10} className={isDarkMode ? 'text-red-400' : 'text-red-600'} />
                {d.mitre_techniques.slice(0, 3).map((t, i) => (
                  <span key={i} className={`text-[10px] px-1 py-0.5 rounded ${isDarkMode ? 'bg-red-900/30 text-red-400' : 'bg-red-100 text-red-700'}`}>
                    {t}
                  </span>
                ))}
                {d.mitre_techniques.length > 3 && (
                  <span className={`text-[10px] ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>+{d.mitre_techniques.length - 3}</span>
                )}
              </div>
            )}
            {d.description && (
              <div className={`mt-1 text-xs line-clamp-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                {d.description.substring(0, 120)}{d.description.length > 120 ? '...' : ''}
              </div>
            )}
          </>
        )

      case 'elasticsearch':
        return (
          <>
            {d.title && (
              <div className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {d.title}
              </div>
            )}
            <div className="mt-1 flex items-center gap-2 flex-wrap">
              {d.severity && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${getSeverityColor(d.severity)}`}>
                  {d.severity}
                </span>
              )}
              {d.source_ip && (
                <span className={`text-xs font-mono ${isDarkMode ? 'text-cyan-400' : 'text-cyan-700'}`}>
                  src: {d.source_ip}
                </span>
              )}
              {d.dest_ip && (
                <span className={`text-xs font-mono ${isDarkMode ? 'text-cyan-400' : 'text-cyan-700'}`}>
                  dst: {d.dest_ip}
                </span>
              )}
              {d.index && (
                <span className={`text-[10px] px-1 py-0.5 rounded font-mono ${isDarkMode ? 'bg-[#2a2a2a] text-gray-500' : 'bg-gray-200 text-gray-500'}`}>
                  {d.index}
                </span>
              )}
            </div>
            {d.timestamp && (
              <div className={`mt-1 text-[10px] flex items-center gap-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                <FiClock size={9} />
                {new Date(d.timestamp).toLocaleString()}
              </div>
            )}
          </>
        )

      case 'investigations':
        return (
          <>
            <div className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {d.title}
            </div>
            <div className="mt-1 flex items-center gap-1.5 flex-wrap">
              {d.severity && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${getSeverityColor(d.severity)}`}>
                  {d.severity}
                </span>
              )}
              {d.status && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${
                  d.status === 'closed'  ? isDarkMode ? 'bg-green-900/30 text-green-400'  : 'bg-green-100 text-green-700'
                  : d.status === 'active' ? isDarkMode ? 'bg-blue-900/30 text-blue-400'   : 'bg-blue-100 text-blue-700'
                  : isDarkMode ? 'bg-gray-800 text-gray-400' : 'bg-gray-100 text-gray-600'
                }`}>
                  {d.status}
                </span>
              )}
              {d.incident_type && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-purple-900/30 text-purple-400' : 'bg-purple-100 text-purple-700'}`}>
                  {d.incident_type}
                </span>
              )}
              {d.analyst && <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{d.analyst}</span>}
            </div>
            {d.description && (
              <div className={`mt-1 text-xs line-clamp-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                {d.description.substring(0, 120)}{d.description.length > 120 ? '...' : ''}
              </div>
            )}
          </>
        )

      case 'comments':
        return (
          <>
            {d.investigation_title && (
              <div className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {d.investigation_title}
              </div>
            )}
            <div className={`mt-1 text-xs line-clamp-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              {d.comment?.substring(0, 150)}{d.comment?.length > 150 ? '...' : ''}
            </div>
            <div className={`mt-1 text-[10px] flex items-center gap-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
              {d.analyst && <span>By {d.analyst}</span>}
              {d.comment_type && (
                <span className={`px-1 py-0.5 rounded ${isDarkMode ? 'bg-pink-900/30 text-pink-400' : 'bg-pink-100 text-pink-700'}`}>
                  {d.comment_type}
                </span>
              )}
              {d.created_at && <><FiClock size={9} /><span>{new Date(d.created_at).toLocaleDateString()}</span></>}
            </div>
          </>
        )


      case 'threat_actors':
        return (
          <>
            <div className="flex items-center gap-2 flex-wrap">
              <span className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {d.name}
              </span>
              {d.threat_type && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-rose-900/30 text-rose-400' : 'bg-rose-100 text-rose-700'}`}>
                  {d.threat_type}
                </span>
              )}
              {d.confidence_level && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-amber-900/30 text-amber-400' : 'bg-amber-100 text-amber-700'}`}>
                  {d.confidence_level}
                </span>
              )}
            </div>
            {(d.origin_country || d.active !== undefined) && (
              <div className={`mt-1 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>
                {[d.origin_country, d.active ? 'Active' : d.active === false ? 'Inactive' : null].filter(Boolean).join(' · ')}
              </div>
            )}
            {d.description && (
              <div className={`mt-1 text-xs line-clamp-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                {d.description.substring(0, 120)}{d.description.length > 120 ? '...' : ''}
              </div>
            )}
          </>
        )

      case 'intel_reports':
        return (
          <>
            <div className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {d.title}
            </div>
            <div className="mt-1 flex items-center gap-1.5 flex-wrap">
              {d.threat_level && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${getSeverityColor(d.threat_level)}`}>
                  {d.threat_level}
                </span>
              )}
              {d.report_type && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-violet-900/30 text-violet-400' : 'bg-violet-100 text-violet-700'}`}>
                  {d.report_type}
                </span>
              )}
              {d.source && (
                <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{d.source}</span>
              )}
            </div>
            {d.summary && (
              <div className={`mt-1 text-xs line-clamp-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                {d.summary.substring(0, 120)}{d.summary.length > 120 ? '...' : ''}
              </div>
            )}
          </>
        )

      case 'hunts':
        return (
          <>
            <div className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {d.name}
            </div>
            <div className="mt-1 flex items-center gap-1.5 flex-wrap">
              {d.status && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${
                  d.status === 'active' ? isDarkMode ? 'bg-green-900/30 text-green-400' : 'bg-green-100 text-green-700'
                  : d.status === 'completed' ? isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-100 text-blue-700'
                  : isDarkMode ? 'bg-gray-800 text-gray-400' : 'bg-gray-100 text-gray-600'
                }`}>
                  {d.status}
                </span>
              )}
              {d.priority && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${getSeverityColor(d.priority)}`}>
                  {d.priority}
                </span>
              )}
              {d.hunt_type && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-lime-900/30 text-lime-400' : 'bg-lime-100 text-lime-700'}`}>
                  {d.hunt_type}
                </span>
              )}
            </div>
            {d.hypothesis && (
              <div className={`mt-1 text-xs line-clamp-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                {d.hypothesis.substring(0, 120)}{d.hypothesis.length > 120 ? '...' : ''}
              </div>
            )}
          </>
        )

      case 'linked_rules':
      case 'linked_investigations':
      case 'linked_hunts':
      case 'linked_actors':
        return (
          <>
            <div className="flex items-center gap-2 flex-wrap">
              <FiLink size={11} className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} />
              <span className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {d.name || d.title || 'Linked item'}
              </span>
              {d.link_type && (
                <span className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-gray-800 text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                  via {d.link_type}
                </span>
              )}
            </div>
            {(d.severity || d.status || d.rule_type || d.threat_type) && (
              <div className="mt-1 flex items-center gap-1.5 flex-wrap">
                {d.severity && <span className={`text-xs px-1.5 py-0.5 rounded ${getSeverityColor(d.severity)}`}>{d.severity}</span>}
                {d.status && <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{d.status}</span>}
              </div>
            )}
          </>
        )
      case 'board':
        return (
          <>
            <div className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {d.title}
            </div>
            <div className="mt-1 flex items-center gap-1.5 flex-wrap">
              {d.channel_name && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-orange-900/30 text-orange-400' : 'bg-orange-100 text-orange-700'}`}>
                  #{d.channel_name}
                </span>
              )}
              {d.author && <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{d.author}</span>}
              {d.created_at && (
                <span className={`text-[10px] flex items-center gap-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                  <FiClock size={9} />{new Date(d.created_at).toLocaleDateString()}
                </span>
              )}
            </div>
            {d.content && (
              <div className={`mt-1 text-xs line-clamp-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                {d.content.substring(0, 120)}{d.content.length > 120 ? '...' : ''}
              </div>
            )}
          </>
        )

      case 'resources':
        return (
          <>
            <div className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {d.name}
            </div>
            <div className="mt-1 flex items-center gap-1.5 flex-wrap">
              {d.category && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-emerald-900/30 text-emerald-400' : 'bg-emerald-100 text-emerald-700'}`}>
                  {d.category}
                </span>
              )}
              {d.ip_address && (
                <span className={`text-xs font-mono ${isDarkMode ? 'text-cyan-400' : 'text-cyan-700'}`}>
                  {d.ip_address}{d.port ? `:${d.port}` : ''}
                </span>
              )}
              {d.environment && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-gray-800 text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                  {d.environment}
                </span>
              )}
            </div>
            {d.description && (
              <div className={`mt-1 text-xs line-clamp-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                {d.description.substring(0, 120)}{d.description.length > 120 ? '...' : ''}
              </div>
            )}
          </>
        )

      default:
        return null
    }
  }

  /* ── Early exit ────────────────────────────────────────────────────── */

  if (!showPopup && !isSearching) return null

  /* ── Render ────────────────────────────────────────────────────────── */

  const showTokenBar = tokens.length > 1
  const activeSources = SOURCE_ORDER.filter(k => (sourceCounts[k] || 0) > 0)

  return (
    <div className={`mt-2 rounded-lg border overflow-hidden ${
      isDarkMode
        ? 'bg-[#1a1a1a] border-[#2a2a2a] shadow-xl'
        : 'bg-white border-gray-200 shadow-lg'
    }`}>

      {/* ── Header ────────────────────────────────────────────────────── */}
      <div className={`px-3 py-2 flex items-center justify-between border-b ${
        isDarkMode ? 'bg-[#0f0f0f] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'
      }`}>
        <div className="flex items-center gap-2">
          {isSearching ? (
            <FiRefreshCw className="text-teal-400 animate-spin" size={14} />
          ) : (
            <FiInfo className={isDarkMode ? 'text-teal-400' : 'text-teal-600'} size={14} />
          )}
          <span className={`text-xs font-semibold ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            Contextual Suggestions
          </span>
          {!isSearching && (
            <span className={`text-xs px-1.5 py-0.5 rounded ${
              isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-200 text-gray-600'
            }`}>
              {totalCount}
            </span>
          )}
        </div>
        <button
          onClick={dismiss}
          className={`p-1 rounded hover:bg-gray-200 dark:hover:bg-gray-700 transition-colors ${
            isDarkMode ? 'text-gray-400' : 'text-gray-500'
          }`}
        >
          <FiX size={14} />
        </button>
      </div>

      {!isSearching && searchError && (
        <p role="alert" className="px-3 py-2 text-xs text-amber-500">
          {searchError}{' '}
          <button type="button" className="underline" onClick={() => setRetryCount(n => n + 1)}>Retry</button>
        </p>
      )}
      {!isSearching && !searchError && totalCount === 0 && (
        <p className="px-3 py-2 text-xs text-gray-500">
          No suggestions returned. Check source statuses below; an unchecked or failed source is not a no-match.
        </p>
      )}
      {!isSearching && !searchError && totalCount > 0 && (
        <p className="px-3 py-2 text-xs text-gray-500">Suggestions are leads; verify their sources and evidence. Other sources may not have been checked.</p>
      )}
      {!isSearching && !searchError && apiData && (
        <p className="px-3 py-2 text-xs text-gray-500">
          {apiData.source_status
            ? Object.entries(apiData.source_status).map(([source, state]) => `${source}: ${({
              matched: 'matches', no_match: 'no matches', checked_no_match: 'no matches',
              failed: 'failed', not_checked: 'not checked', unverified_empty: 'empty; status unverified',
            })[state] || 'status unknown'}`).join(' · ')
            : 'Per-source status unavailable; empty results are not confirmed no-matches.'}
        </p>
      )}
      {/* ── Token pills + Source toggles ──────────────────────────────── */}
      {!isSearching && (showTokenBar || activeSources.length > 1) && (
        <div className={`px-3 py-1.5 flex items-center gap-2 border-b ${
          isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-gray-50/50 border-gray-100'
        }`}>
          {/* Token pills (left side) */}
          {showTokenBar && (
            <div className="flex items-center gap-1 flex-wrap flex-1 min-w-0">
              {/* All pill */}
              <button
                onClick={() => setActiveToken('all')}
                className={`text-[11px] px-2 py-0.5 rounded-full border transition-all font-medium ${
                  activeToken === 'all'
                    ? isDarkMode
                      ? 'bg-teal-900/50 text-teal-300 border-teal-600 ring-1 ring-teal-500'
                      : 'bg-teal-50 text-teal-700 border-teal-300 ring-1 ring-teal-400'
                    : isDarkMode
                      ? 'bg-[#1a1a1a] text-gray-400 border-[#333] hover:border-[#555]'
                      : 'bg-white text-gray-500 border-gray-200 hover:border-gray-300'
                }`}
              >
                All
              </button>

              {tokens.map(tk => {
                const style = TOKEN_STYLES[tk.type] || TOKEN_STYLES.keyword
                const TkIcon = style.icon
                const count = tokenCounts[tk.value] || 0
                const isActive = activeToken === tk.value

                return (
                  <button
                    key={tk.value}
                    onClick={() => setActiveToken(isActive ? 'all' : tk.value)}
                    className={`text-[11px] px-2 py-0.5 rounded-full border transition-all font-medium flex items-center gap-1 max-w-[180px] ${
                      isActive
                        ? isDarkMode
                          ? `${style.dkPill} ring-1 ${style.dkActive}`
                          : `${style.ltPill} ring-1 ${style.ltActive}`
                        : count === 0
                          ? isDarkMode
                            ? 'bg-[#1a1a1a] text-gray-600 border-[#2a2a2a]'
                            : 'bg-gray-50 text-gray-400 border-gray-150'
                          : isDarkMode
                            ? 'bg-[#1a1a1a] text-gray-400 border-[#333] hover:border-[#555]'
                            : 'bg-white text-gray-500 border-gray-200 hover:border-gray-300'
                    }`}
                    title={`${tk.label} — ${count} result${count !== 1 ? 's' : ''}`}
                  >
                    <TkIcon size={10} />
                    <span className="truncate">{tk.label}</span>
                    <span className={`text-[9px] ml-0.5 ${
                      count === 0
                        ? isDarkMode ? 'text-gray-600' : 'text-gray-400'
                        : isDarkMode ? 'text-gray-500' : 'text-gray-400'
                    }`}>
                      {count}
                    </span>
                  </button>
                )
              })}
            </div>
          )}

          {!showTokenBar && <div className="flex-1" />}

          {/* Source toggle icons (right side) */}
          {activeSources.length > 1 && (
            <div className={`flex items-center gap-0.5 pl-2 border-l ${
              isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'
            }`}>
              {activeSources.map(src => {
                const cfg = SOURCES[src]
                const SrcIcon = cfg.icon
                const disabled = disabledSources.has(src)

                return (
                  <button
                    key={src}
                    onClick={() => toggleSource(src)}
                    className={`relative p-1 rounded transition-all ${
                      disabled
                        ? isDarkMode ? 'text-gray-700 hover:text-gray-500' : 'text-gray-300 hover:text-gray-400'
                        : isDarkMode ? `${cfg.dk} hover:bg-[#2a2a2a]` : `${cfg.lt} hover:bg-gray-100`
                    }`}
                    title={`${disabled ? 'Show' : 'Hide'} ${cfg.label} (${sourceCounts[src] || 0})`}
                  >
                    <SrcIcon size={13} />
                    {disabled && (
                      <div className="absolute inset-0 flex items-center justify-center">
                        <div className={`w-[15px] h-[1px] rotate-45 ${isDarkMode ? 'bg-gray-600' : 'bg-gray-400'}`} />
                      </div>
                    )}
                  </button>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* ── Loading state ─────────────────────────────────────────────── */}
      {isSearching && totalCount === 0 && (
        <div className={`px-3 py-4 text-center text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
          Searching all datasources...
        </div>
      )}

      {/* ── Results body ──────────────────────────────────────────────── */}
      <div className="max-h-96 overflow-y-auto">
        {sections.map(({ token, items }) => {
          const style = TOKEN_STYLES[token.type] || TOKEN_STYLES.keyword
          const TkIcon = style.icon

          return (
            <div key={token.value}>
              {/* Token section header */}
              <div className={`px-3 py-1.5 flex items-center gap-2 sticky top-0 z-10 ${
                isDarkMode
                  ? 'bg-[#1a1a1a] border-b border-[#2a2a2a]'
                  : 'bg-gray-50 border-b border-gray-100'
              }`}>
                <span className={`flex items-center gap-1 text-[11px] font-medium px-1.5 py-0.5 rounded border ${
                  isDarkMode ? style.dkPill : style.ltPill
                }`}>
                  <TkIcon size={10} />
                  {token.label}
                </span>
                <span className={`text-[10px] ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  {items.length} hit{items.length !== 1 ? 's' : ''}
                </span>
              </div>

              {/* Result cards */}
              <div className="p-2 space-y-1">
                {items.map((item, idx) => {
                  const srcCfg = SOURCES[item.source]
                  const SrcIcon = srcCfg.icon
                  const workspaceEntity = createWorkspaceEntityFromSuggestion(item.source, item.data, token)

                  return (
                    <div
                      key={`${item.source}-${item.data?.id || idx}-${idx}`}
                      onClick={() => handleSelect(item.source, item.data)}
                      className={`relative p-2 rounded cursor-pointer transition-all group ${
                        isDarkMode
                          ? 'bg-[#0f0f0f] hover:bg-[#1f1f1f] border border-[#2a2a2a]'
                          : 'bg-gray-50 hover:bg-gray-100 border border-gray-100'
                      }`}
                    >
                      {/* Source badge — top right */}
                      <div
                        className={`absolute top-1.5 right-1.5 flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded ${
                          isDarkMode ? srcCfg.pillDk : srcCfg.pillLt
                        }`}
                        title={srcCfg.label}
                      >
                        <SrcIcon size={10} />
                        <span className="font-medium">{srcCfg.label}</span>
                      </div>

                      {/* Source-specific card content */}
                      <div className="pr-24">
                        {renderCardBody(item.source, item.data)}
                      </div>

                      {workspaceEntity && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation()
                            const route = buildCorrelationRoute(workspaceEntity)
                            addCorrelationEntity({ ...workspaceEntity, route })
                            addPivotContext({
                              label: token.label,
                              route,
                              source: 'contextual_suggestions',
                              token: token.value,
                            })
                          }}
                          className={`absolute bottom-1.5 right-1.5 p-1 rounded opacity-0 group-hover:opacity-100 transition-opacity ${
                            isDarkMode ? 'text-gray-400 hover:text-teal-300 hover:bg-teal-500/10' : 'text-gray-500 hover:text-teal-700 hover:bg-teal-50'
                          }`}
                          title="Pin to Correlation Workspace"
                          aria-label="Pin to Correlation Workspace"
                        >
                          <FiBookmark size={12} />
                        </button>
                      )}

                      {/* Click to insert — visible on hover */}
                      <div className={`mt-1 text-[10px] italic opacity-0 group-hover:opacity-100 transition-opacity ${
                        isDarkMode ? 'text-teal-600' : 'text-teal-500'
                      }`}>
                        Click to insert
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
          )
        })}

        {/* No results after filtering */}
        {!isSearching && sections.length === 0 && totalCount > 0 && (
          <div className={`px-3 py-4 text-center text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
            No results for current filters.
            <button
              onClick={() => { setActiveToken('all'); setDisabledSources(new Set()) }}
              className={`ml-1 underline ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}
            >
              Reset
            </button>
          </div>
        )}
      </div>
    </div>
  )
}

export default ContextualSuggestions
