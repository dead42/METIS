import { useState, useRef, useCallback, useEffect, useMemo } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearchParams } from 'react-router-dom'
import ForceGraph3D from 'react-force-graph-3d'
import * as THREE from 'three'
import { FiMaximize2, FiX, FiRotateCw, FiCrosshair, FiSearch, FiFilter, FiCalendar,
  FiExternalLink, FiEye, FiEyeOff, FiPlay, FiPause, FiSkipBack, FiSkipForward,
  FiDownload, FiTarget, FiInfo, FiLink, FiSave, FiTrash2, FiBookmark, FiSliders,
  FiZap, FiChevronRight, FiChevronDown, FiCopy, FiAlertTriangle, FiRefreshCw, FiStar, FiShare2 } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import FirstVisitHint from '../common/FirstVisitHint'
import SectorOverlay from './SectorOverlay'
import { getKnowledgeGraphData, downloadAttachment, getKGShortestPath,
  getKGSavedViews, createKGSavedView, deleteKGSavedView, updateKGSavedView,
  createKGManualLink, deleteKGManualLink, invalidateKnowledgeGraphCache, getKGNeighbors } from '../../api/client'
import { useAppStore } from '../../stores/appStore'
import { buildCorrelationRoute, createWorkspaceEntityFromGraphNode } from '../../utils/correlationWorkspace'
import { useMissionId } from '../missions/missionScope'
import WorkspaceKnowledgeGraph from './WorkspaceKnowledgeGraph'

// LRU Cache for THREE.js objects
class LRUCache {
  constructor(maxSize = 500) { this.maxSize = maxSize; this.cache = new Map() }
  get(key) { if (!this.cache.has(key)) return undefined; const v = this.cache.get(key); this.cache.delete(key); this.cache.set(key, v); return v }
  set(key, value) { if (this.cache.has(key)) this.cache.delete(key); else if (this.cache.size >= this.maxSize) this.cache.delete(this.cache.keys().next().value); this.cache.set(key, value) }
  has(key) { return this.cache.has(key) }
  clear() { this.cache.clear() }
}

// R14: Fixed node colors — resource changed from #14B8A6 to #F472B6 to avoid dup with investigation
const NODE_COLORS = {
  investigation: '#14B8A6', ioc: '#ffd93d', comment: '#00d4aa', attachment: '#4a9eff',
  analyst: '#ec4899', tag: '#a78bfa', system: '#10b981', ipam: '#06B6D4',
  security_rule: '#8B5CF6', resource: '#F472B6', mitre_technique: '#EF4444',
  threat_actor: '#F97316', hunt: '#22D3EE', software: '#84CC16',
  intel_report: '#3B82F6', hunt_hypothesis: '#A855F7', hunt_evidence: '#FBBF24',
  infrastructure: '#DC2626'
}

const NODE_LABELS = {
  investigation: 'Investigation', ioc: 'IOC', comment: 'Comment', attachment: 'Attachment',
  analyst: 'Analyst', tag: 'Tag', system: 'System', ipam: 'IPAM Entry',
  security_rule: 'Security Rule', resource: 'Resource', mitre_technique: 'MITRE Technique',
  threat_actor: 'Threat Actor', hunt: 'Hunt Operation', software: 'Software/Malware',
  intel_report: 'Intel Report', hunt_hypothesis: 'Hypothesis', hunt_evidence: 'Evidence',
  infrastructure: 'Infrastructure'
}

// Distinct, high-contrast palette for campaign clusters (cycled by campaign_id).
const CAMPAIGN_COLORS = [
  '#ef4444', '#3b82f6', '#22c55e', '#f59e0b', '#a855f7', '#ec4899',
  '#06b6d4', '#84cc16', '#f97316', '#8b5cf6', '#14b8a6', '#eab308'
]
const campaignColor = (campaignId) =>
  CAMPAIGN_COLORS[((campaignId || 1) - 1) % CAMPAIGN_COLORS.length]

// Reverse prefix map for parsing node IDs back to entity types
const PREFIX_TO_TYPE = {
  inv: 'investigation', rule: 'security_rule', ta: 'threat_actor',
  hunt: 'hunt', intel: 'intel_report', ipam: 'ipam', ioc: 'ioc',
  mitre: 'mitre_technique', sys: 'system', analyst: 'analyst',
  tag: 'tag', comment: 'comment', attach: 'attachment', res: 'resource',
  sw: 'software', hyp: 'hunt_hypothesis', evid: 'hunt_evidence',
  infra: 'infrastructure'
}

function parseNodeId(nodeId) {
  for (const [prefix, entityType] of Object.entries(PREFIX_TO_TYPE)) {
    if (nodeId.startsWith(prefix + '_')) {
      return { entityType, entityId: nodeId.slice(prefix.length + 1) }
    }
  }
  const idx = nodeId.indexOf('_')
  return idx > 0 ? { entityType: nodeId.slice(0, idx), entityId: nodeId.slice(idx + 1) } : { entityType: 'unknown', entityId: nodeId }
}

function KnowledgeGraph() {
  const missionId = useMissionId()
  return <KnowledgeGraphScope key={missionId || 'global'} missionId={missionId} />
}

function KnowledgeGraphScope({ missionId }) {
  const [showGlobal, setShowGlobal] = useState(false)
  const global = !missionId || showGlobal

  return (
    <section>
      <header className="card mb-3 space-y-2">
        <h1 className="text-xl font-bold">
          Knowledge Graph · {global ? 'Global' : `Workspace #${missionId} · Limited subset`}
        </h1>
        <p className="text-sm">
          {global
            ? 'Global graph — data and relationships are not limited to the selected hunt or mission.'
            : 'Limited subset: only this workspace’s non-Merged investigations and their recorded IOCs. Merged investigations are excluded by the scoped investigation API. Shared IOCs do not prove a relationship between hunts. Other entity types and Global graph tools are not included.'}
        </p>
        {missionId && <button className="btn-secondary" onClick={() => setShowGlobal(!showGlobal)}>
          {global ? 'Return to workspace subset' : 'Show Global graph (outside workspace)'}
        </button>}
      </header>
      {global ? <GlobalKnowledgeGraph /> : <WorkspaceKnowledgeGraph missionId={missionId} />}
    </section>
  )
}

function GlobalKnowledgeGraph() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  const graphRef = useRef()
  const addCorrelationEntity = useAppStore((s) => s.addCorrelationEntity)
  const addPivotContext = useAppStore((s) => s.addPivotContext)

  // URL-driven entity-centric params (R1/R16)
  const centerType = searchParams.get('center_type')
  const centerId = searchParams.get('center_id')
  const investigationFilter = searchParams.get('investigation')
  const initialDepth = parseInt(searchParams.get('depth') || '0', 10)

  // Core state
  const [selectedNode, setSelectedNode] = useState(null)
  const [hoveredNode, setHoveredNode] = useState(null)
  const [highlightNodes, setHighlightNodes] = useState(new Set())
  const [highlightLinks, setHighlightLinks] = useState(new Set())
  const [focusedNode, setFocusedNode] = useState(null)
  const [focusHops, setFocusHops] = useState(2) // R12: multi-hop focus

  // Filters (R13/R21)
  const [dateRange, setDateRange] = useState(99999)
  const [searchQuery, setSearchQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState('all')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [showFilters, setShowFilters] = useState(false)
  const [searchMode, setSearchMode] = useState('filter') // R10: 'filter' or 'highlight'
  const [isFlattened, setIsFlattened] = useState(false)
  const [showAllNodes, setShowAllNodes] = useState(false)
  const [legendMenu, setLegendMenu] = useState(null)
  const [sectorActive, setSectorActive] = useState(false)
  const [sectorVersion, setSectorVersion] = useState(0)
  const sectorDestroyedRef = useRef(new Set())
  const sectorNodeVisible = useCallback((n) => !sectorDestroyedRef.current.has(n.id), [sectorVersion])
  const sectorLinkVisible = useCallback((l) => {
    const s = typeof l.source === 'object' ? l.source.id : l.source
    const t = typeof l.target === 'object' ? l.target.id : l.target
    return !sectorDestroyedRef.current.has(s) && !sectorDestroyedRef.current.has(t)
  }, [sectorVersion])
  const sectorDestroyNode = useCallback((id) => {
    sectorDestroyedRef.current.add(id)
    setSectorVersion(v => v + 1)
  }, [])
  const sectorEnd = useCallback(() => {
    sectorDestroyedRef.current = new Set()
    setSectorActive(false)
    setSectorVersion(v => v + 1)
  }, [])

  useEffect(() => {
    if (!legendMenu) return
    const close = () => setLegendMenu(null)
    window.addEventListener('click', close)
    return () => window.removeEventListener('click', close)
  }, [legendMenu])
  const autoFlattenedRef = useRef(false)
  const [campaignColorMode, setCampaignColorMode] = useState(false) // color nodes by campaign cluster
  const [isMobile, setIsMobile] = useState(() => window.innerWidth < 768)

  // Node type visibility
  const [visibleNodeTypes, setVisibleNodeTypes] = useState(
    Object.fromEntries(Object.keys(NODE_COLORS).map(k => [k, true]))
  )

  // UI panels
  const [showLegend, setShowLegend] = useState(false)
  const [showSavedViews, setShowSavedViews] = useState(false)
  const [showManualLink, setShowManualLink] = useState(false)
  const [showPathFinder, setShowPathFinder] = useState(false)

  // Temporal playback
  const [temporalEnabled, setTemporalEnabled] = useState(false)
  const [temporalPosition, setTemporalPosition] = useState(100)
  const [temporalPlaying, setTemporalPlaying] = useState(false)
  const temporalIntervalRef = useRef(null)

  // Image preview
  const [imagePreview, setImagePreview] = useState(null)
  const [loadingImage, setLoadingImage] = useState(false)

  // Context menu (R7)
  const [contextMenu, setContextMenu] = useState(null)

  // Path finder (R18)
  const [pathFrom, setPathFrom] = useState('')
  const [pathTo, setPathTo] = useState('')
  const [pathResult, setPathResult] = useState(null)

  // Manual link form (R22)
  const [manualLinkForm, setManualLinkForm] = useState({ source: '', target: '', label: '', confidence: 'medium' })

  // Caches
  const nodeObjectCache = useRef(new LRUCache(500))
  const labelTextureCache = useRef(new LRUCache(300))

  // R1: API params with server-side filtering (R13)
  const apiParams = useMemo(() => {
    const p = {}
    if (centerType && centerId) { p.center_type = centerType; p.center_id = centerId; p.depth = initialDepth || 2 }
    if (investigationFilter) { p.center_type = 'investigation'; p.center_id = investigationFilter; p.depth = 2 }
    if (statusFilter !== 'all') p.status_filter = statusFilter
    if (severityFilter !== 'all') p.severity_filter = severityFilter
    if (dateRange < 99999) p.date_days = dateRange
    if (!showAllNodes) p.max_nodes = 1500
    return p
  }, [centerType, centerId, initialDepth, investigationFilter, statusFilter, severityFilter, dateRange, showAllNodes])

  const { data: graphData, isLoading, error, isError } = useQuery({
    queryKey: ['knowledgeGraph', apiParams],
    queryFn: () => getKnowledgeGraphData(apiParams),
    staleTime: 5 * 60 * 1000,
  })

  // R19: Saved views
  const { data: savedViews = [] } = useQuery({
    queryKey: ['kgSavedViews'],
    queryFn: getKGSavedViews,
    staleTime: 60 * 1000,
  })

  const saveViewMutation = useMutation({
    mutationFn: createKGSavedView,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['kgSavedViews'] })
  })

  const deleteViewMutation = useMutation({
    mutationFn: deleteKGSavedView,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['kgSavedViews'] })
  })

  const updateViewMutation = useMutation({
    mutationFn: ({ viewId, updates }) => updateKGSavedView(viewId, updates),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['kgSavedViews'] })
  })

  // R22: Manual links
  const createLinkMutation = useMutation({
    mutationFn: createKGManualLink,
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['knowledgeGraph'] }); setShowManualLink(false) }
  })

  const deleteLinkMutation = useMutation({
    mutationFn: deleteKGManualLink,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['knowledgeGraph'] })
  })

  // R14: Mobile viewport detection — auto-flatten to 2D on small screens
  useEffect(() => {
    const mql = window.matchMedia('(max-width: 767px)')
    const onChange = (e) => setIsMobile(e.matches)
    mql.addEventListener('change', onChange)
    return () => mql.removeEventListener('change', onChange)
  }, [])

  // Auto-flatten when switching to mobile
  useEffect(() => {
    if (isMobile && !isFlattened && graphRef.current && filteredGraphData) {
      filteredGraphData.nodes.forEach(n => { n.fz = 0 })
      graphRef.current.cameraPosition({ x: 0, y: 0, z: 800 }, { x: 0, y: 0, z: 0 }, 1000)
      graphRef.current.d3ReheatSimulation()
      setIsFlattened(true)
    }
  }, [isMobile])

  // Stats from API response (R11)
  const stats = graphData?.stats || {}


  // Client-side filtering (search + node type visibility)
  const filteredGraphData = useMemo(() => {
    if (!graphData) return null
    let filteredNodes = [...graphData.nodes]

    // R10: Search filter or highlight mode
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase()
      if (searchMode === 'filter') {
        filteredNodes = filteredNodes.filter(n => {
          const label = (n.label || '').toLowerCase()
          const desc = (n.description || '').toLowerCase()
          return label.includes(q) || desc.includes(q) || n.id.toLowerCase().includes(q)
        })
      }
      // In highlight mode, keep all nodes but mark matches
    }

    // Node type visibility
    filteredNodes = filteredNodes.filter(n => visibleNodeTypes[n.type] !== false)

    const nodeIds = new Set(filteredNodes.map(n => n.id))
    const filteredLinks = graphData.links.filter(l => {
      const s = typeof l.source === 'object' ? l.source.id : l.source
      const t = typeof l.target === 'object' ? l.target.id : l.target
      return nodeIds.has(s) && nodeIds.has(t)
    })

    return { nodes: filteredNodes, links: filteredLinks }
  }, [graphData, searchQuery, searchMode, visibleNodeTypes])

  // R12: Multi-hop focus
  const focusFilteredData = useMemo(() => {
    if (!focusedNode || !filteredGraphData) return filteredGraphData
    const fid = focusedNode.id
    const reachable = new Set([fid])
    let frontier = new Set([fid])
    for (let hop = 0; hop < focusHops; hop++) {
      const next = new Set()
      filteredGraphData.links.forEach(l => {
        const s = typeof l.source === 'object' ? l.source.id : l.source
        const t = typeof l.target === 'object' ? l.target.id : l.target
        if (frontier.has(s) && !reachable.has(t)) next.add(t)
        if (frontier.has(t) && !reachable.has(s)) next.add(s)
      })
      next.forEach(id => reachable.add(id))
      frontier = next
    }
    const nodes = filteredGraphData.nodes.filter(n => reachable.has(n.id))
    const nids = new Set(nodes.map(n => n.id))
    const links = filteredGraphData.links.filter(l => {
      const s = typeof l.source === 'object' ? l.source.id : l.source
      const t = typeof l.target === 'object' ? l.target.id : l.target
      return nids.has(s) && nids.has(t)
    })
    return { nodes, links }
  }, [focusedNode, focusHops, filteredGraphData])

  const displayGraphData = focusedNode ? focusFilteredData : filteredGraphData

  // Temporal range
  const temporalRange = useMemo(() => {
    if (!graphData) return null
    const inv = graphData.nodes.filter(n => n.type === 'investigation' && n.created_at)
    if (!inv.length) return null
    const dates = inv.map(n => new Date(n.created_at).getTime())
    return { min: Math.min(...dates) - 86400000, max: Math.max(...dates) + 86400000 }
  }, [graphData])

  const temporalGraphData = useMemo(() => {
    if (!temporalEnabled || !temporalRange || !displayGraphData) return displayGraphData
    const cutoff = temporalRange.min + (temporalRange.max - temporalRange.min) * (temporalPosition / 100)
    const vis = displayGraphData.nodes.filter(n => {
      if (n.type !== 'investigation') return true
      if (!n.created_at) return true
      return new Date(n.created_at).getTime() <= cutoff
    })
    const ids = new Set(vis.map(n => n.id))
    const links = displayGraphData.links.filter(l => {
      const s = typeof l.source === 'object' ? l.source.id : l.source
      const t = typeof l.target === 'object' ? l.target.id : l.target
      return ids.has(s) && ids.has(t)
    })
    const conn = new Set()
    links.forEach(l => { conn.add(typeof l.source === 'object' ? l.source.id : l.source); conn.add(typeof l.target === 'object' ? l.target.id : l.target) })
    return { nodes: vis.filter(n => n.type === 'investigation' || conn.has(n.id)), links }
  }, [temporalEnabled, temporalRange, temporalPosition, displayGraphData])

  // Temporal playback
  useEffect(() => {
    if (temporalPlaying) {
      temporalIntervalRef.current = setInterval(() => {
        setTemporalPosition(p => { if (p >= 100) { setTemporalPlaying(false); return 100 } return Math.min(p + 1, 100) })
      }, 200)
    }
    return () => { if (temporalIntervalRef.current) clearInterval(temporalIntervalRef.current) }
  }, [temporalPlaying])

  const temporalDateLabel = useMemo(() => {
    if (!temporalRange) return ''
    return new Date(temporalRange.min + (temporalRange.max - temporalRange.min) * (temporalPosition / 100)).toLocaleDateString()
  }, [temporalRange, temporalPosition])

  // R10: Search highlight set
  const searchHighlightSet = useMemo(() => {
    if (!searchQuery.trim() || searchMode !== 'highlight') return new Set()
    const q = searchQuery.toLowerCase()
    return new Set(
      (graphData?.nodes || []).filter(n =>
        (n.label || '').toLowerCase().includes(q) || (n.description || '').toLowerCase().includes(q)
      ).map(n => n.id)
    )
  }, [graphData, searchQuery, searchMode])

  // R6: Neighbor list for selected node
  const selectedNeighbors = useMemo(() => {
    if (!selectedNode || !filteredGraphData) return []
    const neighbors = []
    const nodeMap = Object.fromEntries(filteredGraphData.nodes.map(n => [n.id, n]))
    filteredGraphData.links.forEach(l => {
      const s = typeof l.source === 'object' ? l.source.id : l.source
      const t = typeof l.target === 'object' ? l.target.id : l.target
      if (s === selectedNode.id && nodeMap[t]) neighbors.push({ node: nodeMap[t], link: l, direction: 'out' })
      if (t === selectedNode.id && nodeMap[s]) neighbors.push({ node: nodeMap[s], link: l, direction: 'in' })
    })
    return neighbors
  }, [selectedNode, filteredGraphData])

  // R5: Single-click = select/inspect, double-click = navigate
  const handleNodeClick = useCallback((node) => {
    setSelectedNode(node)
    setContextMenu(null)
    if (node) {
      const nbrs = new Set([node.id])
      const lks = new Set()
      filteredGraphData?.links.forEach(l => {
        const s = typeof l.source === 'object' ? l.source.id : l.source
        const t = typeof l.target === 'object' ? l.target.id : l.target
        if (s === node.id) { nbrs.add(t); lks.add(l) }
        if (t === node.id) { nbrs.add(s); lks.add(l) }
      })
      setHighlightNodes(nbrs)
      setHighlightLinks(lks)
    } else {
      setHighlightNodes(new Set())
      setHighlightLinks(new Set())
    }
  }, [filteredGraphData])

  // R5: Double-click navigates
  const handleNodeDoubleClick = useCallback((node) => {
    if (node.type === 'investigation') navigate(`/investigations/${node.id.replace('inv_', '')}`)
    else if (node.type === 'security_rule' && node.rule_db_id) navigate(`/rules?highlight=${node.rule_db_id}`)
    else if (node.type === 'resource' && node.url) window.open(node.url, '_blank', 'noopener,noreferrer')
    else if (node.type === 'hunt' && node.db_id) navigate(`/hunt-ops/${node.db_id}`)
    // Only MITRE-synced actors (attack_id / mitre_group_id) have a real profile page;
    // METIS-curated actors with no MITRE cross-reference have no standalone view yet.
    else if (node.type === 'threat_actor' && (node.attack_id || node.mitre_group_id)) navigate(`/mitre?group=${encodeURIComponent(node.attack_id || node.mitre_group_id)}`)
    else if (node.type === 'mitre_technique') navigate(`/mitre?tab=techniques&search=${encodeURIComponent((node.label || '').split(':')[0])}`)
    else if (node.type === 'attachment') {
      const id = node.id.replace('attachment_', '')
      const ext = (node.label || '').split('.').pop()?.toLowerCase()
      if (['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg'].includes(ext)) loadImagePreview(id, node.label)
    }
  }, [navigate])

  const pinNodeToWorkspace = useCallback((node, source = 'knowledge_graph') => {
    const entity = createWorkspaceEntityFromGraphNode(node)
    if (!entity) return

    const route = buildCorrelationRoute(entity)
    addCorrelationEntity({ ...entity, route })
    addPivotContext({
      label: node?.label || entity.label,
      route,
      source,
      token: node?.id || entity.key,
    })
  }, [addCorrelationEntity, addPivotContext])

  // Lazy neighbor expansion: fetch a node's local neighborhood on demand and
  // merge any newly-discovered nodes/links into the cached graph query, so
  // large graphs don't need every relationship loaded up front.
  const handleLoadNeighbors = useCallback(async (node) => {
    try {
      const result = await getKGNeighbors(node.id, 1)
      if (!result?.found) return
      queryClient.setQueryData(['knowledgeGraph', apiParams], (old) => {
        if (!old) return old
        const existingNodeIds = new Set(old.nodes.map(n => n.id))
        const newNodes = result.nodes.filter(n => !existingNodeIds.has(n.id))
        const existingLinkKeys = new Set(old.links.map(l =>
          `${typeof l.source === 'object' ? l.source.id : l.source}|${typeof l.target === 'object' ? l.target.id : l.target}|${l.type}`))
        const newLinks = result.links.filter(l => {
          const s = typeof l.source === 'object' ? l.source.id : l.source
          const t = typeof l.target === 'object' ? l.target.id : l.target
          return !existingLinkKeys.has(`${s}|${t}|${l.type}`)
        })
        if (!newNodes.length && !newLinks.length) return old
        return { ...old, nodes: [...old.nodes, ...newNodes], links: [...old.links, ...newLinks] }
      })
    } catch (e) {
      console.error('Failed to load neighbors', e)
    }
  }, [queryClient, apiParams])

  // R7: Right-click context menu
  const handleNodeRightClick = useCallback((node, event) => {
    event.preventDefault()
    setContextMenu({
      x: event.clientX, y: event.clientY,
      node,
      items: [
        { label: 'Focus on Node', icon: '🎯', action: () => { setFocusedNode(node); setContextMenu(null) } },
        { label: 'Expand (+1 hop)', icon: '🔍', action: () => { setFocusedNode(node); setFocusHops(h => Math.min(h + 1, 4)); setContextMenu(null) } },
        { label: 'Load Neighbors from Server', icon: '📡', action: () => { handleLoadNeighbors(node); setContextMenu(null) } },
        { label: 'Pin to Workspace', icon: '📌', action: () => { pinNodeToWorkspace(node, 'knowledge_graph_menu'); setContextMenu(null) } },
        { label: 'Hide Type: ' + (NODE_LABELS[node.type] || node.type), icon: '👁️', action: () => { setVisibleNodeTypes(p => ({ ...p, [node.type]: false })); setContextMenu(null) } },
        ...(node.type === 'investigation' ? [{ label: 'View Investigation', icon: '📋', action: () => { navigate(`/investigations/${node.id.replace('inv_', '')}`); setContextMenu(null) } }] : []),
        { label: 'Set as Path Start', icon: '🅰️', action: () => { setPathFrom(node.id); setShowPathFinder(true); setContextMenu(null) } },
        { label: 'Set as Path End', icon: '🅱️', action: () => { setPathTo(node.id); setShowPathFinder(true); setContextMenu(null) } },
        { label: 'Copy ID', icon: '📋', action: () => { navigator.clipboard?.writeText(node.id); setContextMenu(null) } },
      ]
    })
  }, [navigate, pinNodeToWorkspace, handleLoadNeighbors])

  // Close context menu on click elsewhere
  useEffect(() => {
    const handler = () => setContextMenu(null)
    window.addEventListener('click', handler)
    return () => window.removeEventListener('click', handler)
  }, [])

  const loadImagePreview = async (id, filename) => {
    setLoadingImage(true)
    setImagePreview({ filename, url: null, error: null })
    try {
      const resp = await downloadAttachment(id)
      const url = URL.createObjectURL(new Blob([resp.data]))
      setImagePreview({ filename, url, error: null })
    } catch { setImagePreview(p => ({ ...p, error: 'Failed to load image' })) }
    finally { setLoadingImage(false) }
  }

  const closeImagePreview = () => { if (imagePreview?.url) URL.revokeObjectURL(imagePreview.url); setImagePreview(null) }

  const handleNodeHover = useCallback((node) => { setHoveredNode(node); document.body.style.cursor = node ? 'pointer' : 'default' }, [])
  const handleFitView = () => graphRef.current?.zoomToFit(400, 100)
  const handleReset = () => graphRef.current?.cameraPosition({ x: 0, y: 0, z: 1000 }, { x: 0, y: 0, z: 0 }, 1000)
  const handleCenter = () => { if (selectedNode && graphRef.current) graphRef.current.cameraPosition({ x: selectedNode.x, y: selectedNode.y, z: selectedNode.z + 200 }, selectedNode, 1000) }

  const handleFlatten = () => {
    if (!graphRef.current || !filteredGraphData) return
    if (!isFlattened) {
      filteredGraphData.nodes.forEach(n => { n.fz = 0 })
      graphRef.current.cameraPosition({ x: 0, y: 0, z: 800 }, { x: 0, y: 0, z: 0 }, 1000)
      graphRef.current.d3ReheatSimulation()
    } else {
      filteredGraphData.nodes.forEach(n => { n.fz = undefined })
      graphRef.current.d3ReheatSimulation()
    }
    setIsFlattened(!isFlattened)
  }

  // Large graphs are unreadable in 3D; flatten once automatically
  useEffect(() => {
    if (autoFlattenedRef.current || isFlattened || !graphRef.current || !filteredGraphData) return
    if (filteredGraphData.nodes.length > 800) {
      autoFlattenedRef.current = true
      handleFlatten()
    }
  }, [filteredGraphData])

  const handleFocusNode = useCallback((node) => {
    if (focusedNode?.id === node?.id) setFocusedNode(null)
    else {
      setFocusedNode(node)
      if (graphRef.current && node) graphRef.current.cameraPosition({ x: node.x + 200, y: node.y + 100, z: node.z + 200 }, { x: node.x, y: node.y, z: node.z }, 1000)
    }
  }, [focusedNode])

  const handleExportPNG = useCallback(() => {
    if (!graphRef.current) return
    const url = graphRef.current.renderer().domElement.toDataURL('image/png')
    const a = document.createElement('a'); a.download = `knowledge-graph-${new Date().toISOString().split('T')[0]}.png`; a.href = url; a.click()
  }, [])

  const handleExportJSON = useCallback(() => {
    if (!filteredGraphData) return
    const data = {
      exportDate: new Date().toISOString(),
      stats: { nodes: filteredGraphData.nodes.length, links: filteredGraphData.links.length },
      nodes: filteredGraphData.nodes.map(n => ({ id: n.id, label: n.label, type: n.type, ...(n.severity && { severity: n.severity }), ...(n.status && { status: n.status }) })),
      links: filteredGraphData.links.map(l => ({ source: typeof l.source === 'object' ? l.source.id : l.source, target: typeof l.target === 'object' ? l.target.id : l.target, type: l.type }))
    }
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a'); a.download = `knowledge-graph-${new Date().toISOString().split('T')[0]}.json`; a.href = url; a.click()
    URL.revokeObjectURL(url)
  }, [filteredGraphData])

  // R19: Save current view
  const handleSaveView = () => {
    const name = prompt('Enter a name for this view:')
    if (!name) return
    saveViewMutation.mutate({
      name,
      center_entity_type: centerType || '',
      center_entity_id: centerId || '',
      depth: initialDepth || 2,
      visible_node_types: visibleNodeTypes,
      filters: { status: statusFilter, severity: severityFilter, date_days: dateRange, search: searchQuery },
      is_shared: false
    })
  }

  const handleLoadView = (view) => {
    const params = new URLSearchParams()
    if (view.center_entity_type) params.set('center_type', view.center_entity_type)
    if (view.center_entity_id) params.set('center_id', view.center_entity_id)
    if (view.depth) params.set('depth', String(view.depth))
    setSearchParams(params)
    if (view.visible_node_types) setVisibleNodeTypes(view.visible_node_types)
    if (view.filters) {
      if (view.filters.status) setStatusFilter(view.filters.status)
      if (view.filters.severity) setSeverityFilter(view.filters.severity)
      if (view.filters.date_days) setDateRange(view.filters.date_days)
      if (view.filters.search) setSearchQuery(view.filters.search)
    }
    setShowSavedViews(false)
  }

  // Auto-load the user's default saved view on first visit (only if no
  // entity-centric params are already present in the URL).
  const defaultViewAppliedRef = useRef(false)
  useEffect(() => {
    if (defaultViewAppliedRef.current) return
    if (centerType || centerId || investigationFilter) { defaultViewAppliedRef.current = true; return }
    const defaultView = savedViews.find(v => v.is_default)
    if (defaultView) {
      defaultViewAppliedRef.current = true
      handleLoadView(defaultView)
    } else if (savedViews.length > 0) {
      defaultViewAppliedRef.current = true
    }
  }, [savedViews, centerType, centerId, investigationFilter])

  // R18: Shortest path
  const handleFindPath = async () => {
    if (!pathFrom || !pathTo) return
    try {
      const result = await getKGShortestPath(pathFrom, pathTo)
      setPathResult(result)
      if (result.found) {
        const pathIds = new Set(result.path_nodes.map(n => n.id))
        setHighlightNodes(pathIds)
        const pathLinkSet = new Set()
        filteredGraphData?.links.forEach(l => {
          const s = typeof l.source === 'object' ? l.source.id : l.source
          const t = typeof l.target === 'object' ? l.target.id : l.target
          if (pathIds.has(s) && pathIds.has(t)) pathLinkSet.add(l)
        })
        setHighlightLinks(pathLinkSet)
      }
    } catch { setPathResult({ found: false, error: 'Failed to find path' }) }
  }

  // R17: Keyboard shortcuts
  useEffect(() => {
    const handler = (e) => {
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') return
      switch (e.key) {
        case 'Escape': setSelectedNode(null); setHighlightNodes(new Set()); setHighlightLinks(new Set()); setFocusedNode(null); setContextMenu(null); break
        case 'f': case 'F': if (selectedNode) handleFocusNode(selectedNode); break
        case 'r': case 'R': handleReset(); break
        case '/': e.preventDefault(); document.querySelector('[data-kg-search]')?.focus(); break
        case 'Delete': if (selectedNode) setVisibleNodeTypes(p => ({ ...p, [selectedNode.type]: false })); break
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [selectedNode, handleFocusNode])

  // Color calculator
  const getNodeColor = useMemo(() => (node) => {
    if (campaignColorMode && node.campaign_id) return campaignColor(node.campaign_id)
    return NODE_COLORS[node.type] || '#6b7280'
  }, [campaignColorMode])

  // Size calculator
  const getNodeSize = useMemo(() => (node) => {
    if (highlightNodes.size > 0 && !highlightNodes.has(node.id)) return 3
    const base = { investigation: 8, ioc: 5, analyst: 7, comment: 4, attachment: 5, tag: 4, system: 6, ipam: 6, security_rule: 6, resource: 5, mitre_technique: 5, threat_actor: 7, hunt: 6, software: 5, intel_report: 6, hunt_hypothesis: 5, hunt_evidence: 5, infrastructure: 5 }
    let s = base[node.type] || 4
    const counts = [node.occurrence_count, node.usage_count, node.affected_count, node.investigation_count].filter(Boolean)
    if (counts.length) s += Math.min(Math.max(...counts) * 0.5, 4)
    // R10: Enlarge search-highlighted nodes
    if (searchHighlightSet.has(node.id)) s += 3
    return s
  }, [highlightNodes, searchHighlightSet])

  // THREE.js node objects
  const nodeThreeObject = useCallback((node) => {
    const cacheKey = `${node.id}-${selectedNode?.id}-${highlightNodes.size}-${isDarkMode}-${searchHighlightSet.size}-${campaignColorMode}`
    if (nodeObjectCache.current.has(cacheKey)) return nodeObjectCache.current.get(cacheKey)
    const group = new THREE.Group()
    const size = getNodeSize(node)
    const color = getNodeColor(node)
    const opacity = highlightNodes.size === 0 || highlightNodes.has(node.id) ? 1 : 0.15

    const mesh = new THREE.Mesh(
      new THREE.SphereGeometry(size, 12, 12),
      new THREE.MeshLambertMaterial({ color, transparent: true, opacity, emissive: color, emissiveIntensity: 0.2 })
    )
    group.add(mesh)

    if (selectedNode?.id === node.id) {
      group.add(new THREE.Mesh(
        new THREE.SphereGeometry(size * 1.5, 12, 12),
        new THREE.MeshBasicMaterial({ color, transparent: true, opacity: 0.2 })
      ))
    }

    // Search highlight ring (R10)
    if (searchHighlightSet.has(node.id)) {
      group.add(new THREE.Mesh(
        new THREE.RingGeometry(size + 2, size + 4, 24),
        new THREE.MeshBasicMaterial({ color: '#FBBF24', transparent: true, opacity: 0.8, side: THREE.DoubleSide })
      ))
    }

    const labelKey = `label_${node.label}_${isDarkMode}`
    let tex = labelTextureCache.current.get(labelKey)
    if (!tex) {
      const c = document.createElement('canvas'); const ctx = c.getContext('2d'); c.width = 256; c.height = 64
      ctx.fillStyle = isDarkMode ? 'rgba(255,255,255,0.9)' : 'rgba(0,0,0,0.9)'
      ctx.font = 'Bold 20px Arial'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'
      ctx.fillText(node.label?.length > 25 ? node.label.substring(0, 25) + '...' : (node.label || ''), 128, 32)
      tex = new THREE.CanvasTexture(c); labelTextureCache.current.set(labelKey, tex)
    }
    const sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: tex, transparent: true, opacity }))
    sprite.scale.set(40, 10, 1); sprite.position.set(0, size + 8, 0)
    group.add(sprite)

    nodeObjectCache.current.set(cacheKey, group)
    return group
  }, [selectedNode, highlightNodes, isDarkMode, getNodeSize, getNodeColor, searchHighlightSet, campaignColorMode])

  useEffect(() => () => { nodeObjectCache.current.clear(); labelTextureCache.current.clear(); document.body.style.cursor = 'default'; if (imagePreview?.url) URL.revokeObjectURL(imagePreview.url) }, [])

  // R25: Link color with confidence
  const linkColor = useCallback((link) => {
    const hl = highlightLinks.size === 0 || highlightLinks.has(link)
    const colors = {
      shared_ioc: 'rgba(255,215,0,', shared_system: 'rgba(239,68,68,', shared_tag: 'rgba(168,85,247,',
      rule_detection: 'rgba(139,92,246,', shared_mitre: 'rgba(239,68,68,', rule_correlation: 'rgba(236,72,153,',
      ipam_connection: 'rgba(6,182,212,', same_vlan: 'rgba(6,182,212,', resource_link: 'rgba(20,184,166,',
      uses_technique: 'rgba(249,115,22,', actor_uses: 'rgba(249,115,22,', hunt_targets: 'rgba(34,211,238,',
      software_uses: 'rgba(132,204,22,', attack_chain: 'rgba(239,68,68,',
      cross_ioc_match: 'rgba(255,215,0,', ioc_actor_match: 'rgba(249,115,22,', ioc_intel_match: 'rgba(59,130,246,',
      manual_link: 'rgba(236,72,153,', hunt_investigation: 'rgba(34,211,238,', hunt_actor: 'rgba(249,115,22,',
      hunt_intel: 'rgba(59,130,246,', hunt_rule: 'rgba(139,92,246,', intel_actor: 'rgba(59,130,246,',
      intel_ioc: 'rgba(255,215,0,', actor_ioc: 'rgba(255,215,0,', actor_infra: 'rgba(220,38,38,',
      actor_relationship: 'rgba(249,115,22,', has_hypothesis: 'rgba(168,85,247,', has_evidence: 'rgba(251,191,36,',
      infra_ipam_match: 'rgba(220,38,38,'
    }
    const base = colors[link.type]
    if (base) return base + (hl ? '0.9)' : '0.25)')
    const def = isDarkMode ? 'rgba(156,163,175,' : 'rgba(107,114,128,'
    return def + (hl ? '0.7)' : '0.3)')
  }, [highlightLinks, isDarkMode])

  // R25: Confidence-based link width
  const linkWidth = useCallback((link) => {
    const hl = highlightLinks.size === 0 || highlightLinks.has(link)
    let base = 1.5
    if (link.confidence === 'high') base = 2.5
    else if (link.confidence === 'low') base = 0.8
    if (['attack_chain', 'cross_ioc_match', 'ioc_actor_match'].includes(link.type)) base = Math.max(base, 3)
    return hl ? base : base * 0.3
  }, [highlightLinks])

  // R15: Show All / Hide All / Solo
  const showAllTypes = () => setVisibleNodeTypes(Object.fromEntries(Object.keys(NODE_COLORS).map(k => [k, true])))
  const hideAllTypes = () => setVisibleNodeTypes(Object.fromEntries(Object.keys(NODE_COLORS).map(k => [k, false])))
  const soloType = (type) => setVisibleNodeTypes(Object.fromEntries(Object.keys(NODE_COLORS).map(k => [k, k === type])))

  // Navigate to graph centered on entity (R16)
  const navigateToEntity = (type, id) => {
    setSearchParams({ center_type: type, center_id: String(id), depth: '2' })
    setFocusedNode(null)
  }

  // Btn style helper
  const btnCls = (active = false) => `px-3 py-1.5 rounded-lg text-sm transition-colors flex items-center gap-1.5 ${
    active ? 'bg-teal-500 hover:bg-teal-600 text-white' :
    isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white border border-[#3a3a3a]' : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
  }`
  const panelCls = `rounded-lg p-4 ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`
  const inputCls = `w-full px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#0a0a0a] border border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-gray-50 border border-gray-300 text-gray-900 placeholder-gray-400'}`
  const selectCls = `w-full px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#0a0a0a] border border-[#3a3a3a] text-white' : 'bg-gray-50 border border-gray-300 text-gray-900'}`

  if (isLoading) return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-gradient-to-br from-blue-900 via-blue-800 to-indigo-900' : 'bg-gradient-to-br from-blue-50 via-indigo-50 to-purple-50'} flex items-center justify-center`}>
      <div className="text-center">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-primary-500 mx-auto"></div>
        <p className={`mt-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Loading knowledge graph...</p>
      </div>
    </div>
  )

  if (isError) return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'} px-4 py-4`}>
      <h2 className={`text-3xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Knowledge Graph</h2>
      <div className="card text-center py-12">
        <p className="text-red-500 text-lg">Error loading graph data</p>
        <p className="dark:text-gray-200 text-gray-600 text-sm mt-2">{error?.message || 'Unknown error'}</p>
      </div>
    </div>
  )

  if (!graphData?.nodes?.length) return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'} px-4 py-4`}>
      <h2 className={`text-3xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Knowledge Graph</h2>
      <div className="card text-center py-12">
        <p className="dark:text-gray-200 text-gray-700 text-lg">No graph data available</p>
        <p className="dark:text-gray-300 text-gray-600 text-sm mt-2">Create some investigations to see the knowledge graph</p>
      </div>
    </div>
  )

  return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
      <div className="px-4 py-4">
        {/* Header */}
        <div className="flex items-center justify-between mb-3">
          <FirstVisitHint id="knowledge-graph" message="Visualize relationships between investigations, IOCs, and systems. Click nodes to explore, use filters to focus, and save custom views." position="bottom">
          <div>
            <h2 className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Knowledge Graph</h2>
            <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
              {filteredGraphData?.nodes.length || 0} nodes &middot; {filteredGraphData?.links.length || 0} links
              {centerType && centerId && <span className="ml-2 text-teal-500">Centered on {centerType} #{centerId}</span>}
              {stats.truncated && (
                <span className="ml-2 text-amber-500">
                  Showing the {stats.total_nodes} most connected of {stats.total_nodes_before_cap} nodes
                  <button onClick={() => setShowAllNodes(true)} className="ml-2 underline">Show all</button>
                </span>
              )}
            </p>
          </div>
          </FirstVisitHint>
          {/* R9: Grouped toolbar */}
          <div className="flex gap-1 flex-wrap items-center">
            {/* Filter group */}
            <div className="flex gap-1 mr-2">
              <button onClick={() => setShowFilters(!showFilters)} className={btnCls(showFilters)}><FiFilter size={14} /> Filters</button>
              <button onClick={() => setShowLegend(!showLegend)} onContextMenu={(e) => { e.preventDefault(); setLegendMenu({ x: e.clientX, y: e.clientY }) }} className={btnCls(showLegend)}><FiInfo size={14} /> Legend</button>
              {legendMenu && (
                <div style={{ position: 'fixed', left: legendMenu.x, top: legendMenu.y, zIndex: 9999 }} className={`rounded-md border shadow-lg py-1 text-sm ${isDarkMode ? 'bg-gray-800 border-gray-600 text-gray-100' : 'bg-white border-gray-300 text-gray-800'}`}>                   <button className={`block w-full text-left px-4 py-1.5 ${isDarkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`} onClick={() => { setLegendMenu(null); setSectorActive(true) }}>Dead42</button>
                </div>
              )}
            </div>
            {/* View group */}
            <div className="flex gap-1 mr-2">
              <button onClick={handleFlatten} className={btnCls(isFlattened)} title={isFlattened ? '3D' : '2D'}>{isFlattened ? '3D' : '2D'}</button>
              <button onClick={() => setCampaignColorMode(v => !v)} className={btnCls(campaignColorMode)} title="Color nodes by campaign cluster"><FiZap size={14} /> Campaigns</button>
              <button onClick={handleFitView} className={btnCls()} title="Fit"><FiMaximize2 size={14} /></button>
              <button onClick={handleReset} className={btnCls()} title="Reset"><FiRotateCw size={14} /></button>
              <button onClick={async () => { await invalidateKnowledgeGraphCache(); queryClient.invalidateQueries({ queryKey: ['knowledgeGraph'] }) }} className={btnCls()} title="Refresh Data"><FiRefreshCw size={14} /></button>
              {selectedNode && <button onClick={handleCenter} className={btnCls()} title="Center"><FiCrosshair size={14} /></button>}
              {selectedNode && <button onClick={() => handleFocusNode(selectedNode)} className={btnCls(focusedNode?.id === selectedNode.id)} title="Focus"><FiTarget size={14} /></button>}
              {focusedNode && <button onClick={() => setFocusedNode(null)} className="px-3 py-1.5 rounded-lg text-sm bg-red-500 hover:bg-red-600 text-white flex items-center gap-1.5"><FiX size={14} /> Unfocus</button>}
            </div>
            {/* Tools group */}
            <div className="flex gap-1 mr-2">
              <button onClick={() => setShowPathFinder(!showPathFinder)} className={btnCls(showPathFinder)} title="Path Finder"><FiZap size={14} /> Path</button>
              <button onClick={() => setShowManualLink(!showManualLink)} className={btnCls(showManualLink)} title="Manual Link"><FiLink size={14} /> Link</button>
              <button onClick={() => setShowSavedViews(!showSavedViews)} className={btnCls(showSavedViews)} title="Saved Views"><FiBookmark size={14} /> Views</button>
              <button onClick={handleSaveView} className={btnCls()} title="Save Current View"><FiSave size={14} /></button>
            </div>
            {/* Export group */}
            <div className="flex gap-1">
              <button onClick={handleExportPNG} className={btnCls()} title="PNG"><FiDownload size={14} /> PNG</button>
              <button onClick={handleExportJSON} className={btnCls()} title="JSON"><FiDownload size={14} /> JSON</button>
            </div>
          </div>
        </div>

        {/* R11: Statistics summary bar */}
        {stats.type_counts && (
          <div className={`mb-3 flex gap-2 flex-wrap`}>
            {Object.entries(stats.type_counts).sort((a, b) => b[1] - a[1]).map(([type, count]) => (
              <div key={type} className={`flex items-center gap-1.5 px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
                <div className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: NODE_COLORS[type] || '#6b7280' }} />
                <span className={isDarkMode ? 'text-gray-300' : 'text-gray-700'}>{NODE_LABELS[type] || type}</span>
                <span className={`font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{count}</span>
              </div>
            ))}
            <div className={`flex items-center gap-1.5 px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-[#1a1a1a] border border-teal-800' : 'bg-teal-50 border border-teal-200'}`}>
              <span className={isDarkMode ? 'text-teal-400' : 'text-teal-700'}>Links</span>
              <span className={`font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{stats.total_links || 0}</span>
            </div>
            {!!stats.campaign_count && (
              <div className={`flex items-center gap-1.5 px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-[#1a1a1a] border border-orange-800' : 'bg-orange-50 border border-orange-200'}`}>
                <span className={isDarkMode ? 'text-orange-400' : 'text-orange-700'}>Campaign Clusters</span>
                <span className={`font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{stats.campaign_count}</span>
              </div>
            )}
          </div>
        )}

        {/* Entity filter banner */}
        {(centerType || investigationFilter) && (
          <div className="mb-3 p-2 rounded-lg bg-teal-500/20 border border-teal-500/30 flex items-center justify-between">
            <span className={`text-sm flex items-center gap-2 ${isDarkMode ? 'text-teal-200' : 'text-teal-800'}`}>
              <FiFilter size={14} />
              {investigationFilter ? `Filtered to Investigation #${investigationFilter}` : `Centered on ${centerType} #${centerId}`}
            </span>
            <button onClick={() => { setSearchParams({}); }} className="text-sm text-teal-500 hover:text-teal-400 underline">Clear</button>
          </div>
        )}

        {/* Focus mode banner */}
        {focusedNode && (
          <div className="mb-3 p-2 rounded-lg bg-purple-500/20 border border-purple-500/30 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <FiTarget className="text-purple-400" />
              <span className={`text-sm ${isDarkMode ? 'text-purple-200' : 'text-purple-800'}`}>
                Focus: {focusedNode.label} ({displayGraphData?.nodes.length || 0} nodes)
              </span>
              {/* R12: Hop slider */}
              <div className="flex items-center gap-2">
                <span className={`text-xs ${isDarkMode ? 'text-purple-300' : 'text-purple-600'}`}>Hops:</span>
                {[1, 2, 3].map(h => (
                  <button key={h} onClick={() => setFocusHops(h)}
                    className={`w-6 h-6 rounded text-xs font-bold ${focusHops === h ? 'bg-purple-500 text-white' : isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}
                  >{h}</button>
                ))}
              </div>
            </div>
            <button onClick={() => setFocusedNode(null)} className="px-2 py-1 rounded bg-purple-500 hover:bg-purple-600 text-white text-xs">Exit</button>
          </div>
        )}

        {/* Filters panel */}
        {showFilters && (
          <div className={`mb-3 ${panelCls}`}>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
              <div>
                <label className={`block text-xs font-semibold mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}><FiSearch className="inline mr-1" />Search</label>
                <input data-kg-search type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search nodes..." className={inputCls} />
              </div>
              {/* R10: Search mode toggle */}
              <div>
                <label className={`block text-xs font-semibold mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Search Mode</label>
                <select value={searchMode} onChange={e => setSearchMode(e.target.value)} className={selectCls}>
                  <option value="filter">Filter (hide non-matches)</option>
                  <option value="highlight">Highlight (glow matches)</option>
                </select>
              </div>
              <div>
                <label className={`block text-xs font-semibold mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}><FiCalendar className="inline mr-1" />Period</label>
                <select value={dateRange} onChange={e => setDateRange(parseInt(e.target.value))} className={selectCls}>
                  <option value={7}>Last 7 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option>
                  <option value={180}>Last 6 months</option><option value={365}>Last year</option><option value={99999}>All time</option>
                </select>
              </div>
              <div>
                <label className={`block text-xs font-semibold mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Status</label>
                <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} className={selectCls}>
                  <option value="all">All</option><option value="Open">Open</option><option value="In Progress">In Progress</option><option value="Closed">Closed</option>
                </select>
              </div>
              <div>
                <label className={`block text-xs font-semibold mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Severity</label>
                <select value={severityFilter} onChange={e => setSeverityFilter(e.target.value)} className={selectCls}>
                  <option value="all">All</option><option value="Low">Low</option><option value="Medium">Medium</option><option value="High">High</option><option value="Critical">Critical</option>
                </select>
              </div>
            </div>
            {(searchQuery || dateRange < 99999 || statusFilter !== 'all' || severityFilter !== 'all') && (
              <div className="mt-2 flex items-center gap-2">
                <span className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Active:</span>
                {searchQuery && <span className="text-xs px-2 py-0.5 bg-teal-500/20 text-teal-600 dark:text-teal-400 rounded">"{searchQuery}"</span>}
                {dateRange < 99999 && <span className="text-xs px-2 py-0.5 bg-blue-500/20 text-blue-600 dark:text-blue-400 rounded">{dateRange}d</span>}
                {statusFilter !== 'all' && <span className="text-xs px-2 py-0.5 bg-green-500/20 text-green-600 dark:text-green-400 rounded">{statusFilter}</span>}
                {severityFilter !== 'all' && <span className="text-xs px-2 py-0.5 bg-red-500/20 text-red-600 dark:text-red-400 rounded">{severityFilter}</span>}
                <button onClick={() => { setSearchQuery(''); setDateRange(99999); setStatusFilter('all'); setSeverityFilter('all') }} className="text-xs text-teal-500 hover:text-teal-400 underline">Clear all</button>
              </div>
            )}
          </div>
        )}

        {/* R18: Path Finder panel */}
        {showPathFinder && (
          <div className={`mb-3 ${panelCls}`}>
            <h3 className={`text-sm font-bold mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Shortest Path Finder</h3>
            <div className="flex gap-2 items-end">
              <div className="flex-1"><label className={`block text-xs mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>From (node ID)</label>
                <input value={pathFrom} onChange={e => setPathFrom(e.target.value)} placeholder="e.g. inv_1" className={inputCls} /></div>
              <div className="flex-1"><label className={`block text-xs mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>To (node ID)</label>
                <input value={pathTo} onChange={e => setPathTo(e.target.value)} placeholder="e.g. ta_2" className={inputCls} /></div>
              <button onClick={handleFindPath} className="px-4 py-2 bg-teal-500 hover:bg-teal-600 text-white rounded-lg text-sm"><FiZap className="inline mr-1" />Find</button>
            </div>
            {pathResult && (
              <div className={`mt-2 text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                {pathResult.found ? <span className="text-green-500">Path found! {pathResult.hops} hop(s): {pathResult.path_nodes.map(n => n.label).join(' → ')}</span>
                  : <span className="text-red-400">No path found between these nodes.</span>}
              </div>
            )}
          </div>
        )}

        {/* R22: Manual Link panel */}
        {showManualLink && (
          <div className={`mb-3 ${panelCls}`}>
            <h3 className={`text-sm font-bold mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Create Manual Link</h3>
            <div className="grid grid-cols-5 gap-2">
              <input value={manualLinkForm.source} onChange={e => setManualLinkForm(p => ({ ...p, source: e.target.value }))} placeholder="Source (e.g. inv_1)" className={inputCls} />
              <input value={manualLinkForm.target} onChange={e => setManualLinkForm(p => ({ ...p, target: e.target.value }))} placeholder="Target (e.g. ta_2)" className={inputCls} />
              <input value={manualLinkForm.label} onChange={e => setManualLinkForm(p => ({ ...p, label: e.target.value }))} placeholder="Label" className={inputCls} />
              <select value={manualLinkForm.confidence} onChange={e => setManualLinkForm(p => ({ ...p, confidence: e.target.value }))} className={selectCls}>
                <option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
              </select>
              <button onClick={() => {
                const src = parseNodeId(manualLinkForm.source); const tgt = parseNodeId(manualLinkForm.target)
                createLinkMutation.mutate({ source_entity_type: src.entityType, source_entity_id: src.entityId, target_entity_type: tgt.entityType, target_entity_id: tgt.entityId, label: manualLinkForm.label, confidence: manualLinkForm.confidence })
              }} className="px-4 py-2 bg-teal-500 hover:bg-teal-600 text-white rounded-lg text-sm"><FiLink className="inline mr-1" />Create</button>
            </div>
          </div>
        )}

        {/* R19: Saved Views panel */}
        {showSavedViews && (
          <div className={`mb-3 ${panelCls}`}>
            <h3 className={`text-sm font-bold mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Saved Views</h3>
            {savedViews.length === 0 ? <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>No saved views. Click Save to create one.</p> : (
              <div className="space-y-1">
                {savedViews.map(v => (
                  <div key={v.id} className={`flex items-center justify-between p-2 rounded ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
                    <button onClick={() => handleLoadView(v)} className={`text-sm font-medium flex items-center gap-1 ${isDarkMode ? 'text-teal-400' : 'text-teal-600'} hover:underline`}>
                      {v.is_default && <FiStar size={12} className="text-yellow-400 fill-current" />}
                      {v.name}
                    </button>
                    <div className="flex items-center gap-2">
                      <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{v.created_by_name}</span>
                      {v.created_by === user?.id && (
                        <>
                          <button
                            onClick={() => updateViewMutation.mutate({ viewId: v.id, updates: { is_shared: !v.is_shared } })}
                            title={v.is_shared ? 'Shared with team — click to make private' : 'Private — click to share with team'}
                            className={v.is_shared ? 'text-teal-400 hover:text-teal-300' : 'text-gray-500 hover:text-gray-400'}
                          ><FiShare2 size={12} /></button>
                          <button
                            onClick={() => updateViewMutation.mutate({ viewId: v.id, updates: { is_default: !v.is_default } })}
                            title={v.is_default ? 'Default view — click to unset' : 'Set as my default view'}
                            className={v.is_default ? 'text-yellow-400 hover:text-yellow-300' : 'text-gray-500 hover:text-gray-400'}
                          ><FiStar size={12} className={v.is_default ? 'fill-current' : ''} /></button>
                          <button onClick={() => deleteViewMutation.mutate(v.id)} className="text-red-400 hover:text-red-500"><FiTrash2 size={12} /></button>
                        </>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* R8: Single legend in sidebar (removed duplicate) */}
        {showLegend && (
          <div className={`mb-3 ${panelCls}`}>
            <div className="flex items-center justify-between mb-2">
              <h3 className={`text-sm font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Node Types</h3>
              <div className="flex gap-1">
                {/* R15: Show All / Hide All */}
                <button onClick={showAllTypes} className="text-xs text-teal-500 hover:text-teal-400">All</button>
                <span className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>|</span>
                <button onClick={hideAllTypes} className="text-xs text-red-400 hover:text-red-300">None</button>
              </div>
            </div>
            <div className="grid grid-cols-3 md:grid-cols-6 gap-2">
              {Object.entries(NODE_COLORS).map(([type, color]) => (
                <button key={type} onClick={() => setVisibleNodeTypes(p => ({ ...p, [type]: !p[type] }))}
                  onDoubleClick={() => soloType(type)}
                  className={`flex items-center gap-1.5 px-2 py-1 rounded text-xs transition-opacity ${!visibleNodeTypes[type] ? 'opacity-30' : ''} ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-100'}`}
                  title={`Click to toggle, double-click to solo`}
                >
                  {visibleNodeTypes[type] ? <FiEye className="w-3 h-3 flex-shrink-0" /> : <FiEyeOff className="w-3 h-3 flex-shrink-0" />}
                  <div className="w-3 h-3 rounded-full flex-shrink-0" style={{ backgroundColor: color }} />
                  <span className={`truncate ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>{NODE_LABELS[type] || type}</span>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Main layout: Graph + Detail panel */}
        <div className={`flex gap-4 ${isMobile ? 'flex-col' : ''}`}>
          {/* Graph canvas */}
          <div className="flex-1 relative rounded-lg overflow-hidden border" style={{
            height: isMobile ? 'calc(100vh - 260px)' : 'calc(100vh - 200px)', minHeight: isMobile ? '350px' : '600px',
            backgroundColor: isDarkMode ? '#1a1a1a' : '#f8fafc',
            borderColor: isDarkMode ? '#2a2a2a' : '#e5e7eb'
          }}>
            {/* P3: Performance warning for large graphs */}
            {filteredGraphData && filteredGraphData.nodes.length > 500 && (
              <div className="absolute top-2 left-2 right-2 z-10 bg-amber-500/90 text-white text-xs px-3 py-1.5 rounded-lg flex items-center gap-2">
                <FiAlertTriangle size={12} />
                <span>{filteredGraphData.nodes.length} nodes — use filters or date range to improve performance</span>
              </div>
            )}
            {filteredGraphData && filteredGraphData.nodes.length > 0 ? (
              <ForceGraph3D
                ref={graphRef}
                nodeVisibility={sectorNodeVisible}
                linkVisibility={sectorLinkVisible}
                graphData={temporalGraphData || filteredGraphData}
                nodeLabel=""
                nodeThreeObject={nodeThreeObject}
                nodeThreeObjectExtend={false}
                linkColor={linkColor}
                linkWidth={linkWidth}
                linkOpacity={0.6}
                linkLabel={l => [l.type?.replace(/_/g, ' '), l.correlation, l.confidence && `Confidence: ${l.confidence}`, l.provenance && `Source: ${l.provenance}`].filter(Boolean).join(' | ')}
                linkDirectionalParticles={l => highlightLinks.has(l) ? 3 : 0}
                linkDirectionalParticleWidth={2}
                linkDirectionalParticleSpeed={0.006}
                backgroundColor={isDarkMode ? '#1a1a1a' : '#f8fafc'}
                onNodeClick={handleNodeClick}
                onNodeHover={handleNodeHover}
                onNodeRightClick={handleNodeRightClick}
                onBackgroundClick={() => { setSelectedNode(null); setContextMenu(null) }}
                onNodeDragEnd={n => { n.fx = n.x; n.fy = n.y; n.fz = n.z }}
                enableNodeDrag={true}
                enableNavigationControls={true}
                showNavInfo={false}
                cooldownTicks={100}
                d3VelocityDecay={0.3}
                d3AlphaDecay={0.01}
                onEngineStop={() => { if (graphRef.current) { try { graphRef.current.d3Force('link')?.distance(120) } catch(e) {} } }}
              />
            ) : (
              <div className="absolute inset-0 flex items-center justify-center">
                <div className="text-center">
                  <p className={`text-lg ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>No nodes match current filters</p>
                  <p className={`text-sm mt-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Try adjusting filter criteria</p>
                </div>
              </div>
            )}
            {sectorActive && <SectorOverlay graphRef={graphRef} destroyedRef={sectorDestroyedRef} onDestroyNode={sectorDestroyNode} onEnd={sectorEnd} />}

            {/* Hover tooltip */}
            {hoveredNode && (
              <div className="absolute top-4 left-4 bg-white dark:bg-gray-800 rounded-lg shadow-2xl p-3 border dark:border-gray-700 pointer-events-none" style={{ maxWidth: '280px' }}>
                <p className="font-bold dark:text-white text-gray-900 text-sm mb-1">{hoveredNode.label}</p>
                <div className="flex items-center gap-2 mb-1">
                  <div className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: getNodeColor(hoveredNode) }} />
                  <p className="text-xs dark:text-gray-400 text-gray-600 capitalize">{NODE_LABELS[hoveredNode.type] || hoveredNode.type}</p>
                </div>
                {hoveredNode.description && <p className="text-xs dark:text-gray-400 text-gray-600">{hoveredNode.description}</p>}
                <p className="text-xs dark:text-gray-500 text-gray-500 mt-1">{hoveredNode.connections || 0} connections</p>
              </div>
            )}

            {/* Controls help */}
            {!isMobile && (
            <div className="absolute bottom-4 left-4 bg-white/90 dark:bg-gray-800/90 rounded-lg shadow-lg p-2 backdrop-blur-sm">
              <div className="text-[10px] dark:text-gray-300 text-gray-700 space-y-0.5">
                <p>Click: Select &middot; Dbl-click: Navigate &middot; Right-click: Menu</p>
                <p>Esc: Clear &middot; F: Focus &middot; R: Reset &middot; /: Search</p>
              </div>
            </div>
            )}

            {/* Temporal bar */}
            <div className={`absolute bottom-4 right-4 rounded-lg shadow-lg p-2 backdrop-blur-sm ${isDarkMode ? 'bg-gray-800/90' : 'bg-white/90'}`} style={{ minWidth: '280px' }}>
              <label className={`flex items-center gap-1.5 text-xs font-semibold cursor-pointer ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                <input type="checkbox" checked={temporalEnabled} onChange={e => { setTemporalEnabled(e.target.checked); if (!e.target.checked) { setTemporalPlaying(false); setTemporalPosition(100) } }} className="rounded" />
                <FiCalendar size={12} /> Timeline
              </label>
              {temporalEnabled && temporalRange && (
                <div className="mt-1 space-y-1">
                  <div className="flex items-center gap-1">
                    <button onClick={() => { setTemporalPosition(0); setTemporalPlaying(false) }} className={`p-0.5 rounded ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`} aria-label="Skip to start"><FiSkipBack size={12} /></button>
                    <button onClick={() => setTemporalPlaying(!temporalPlaying)} className={`p-1 rounded ${temporalPlaying ? 'bg-teal-500 text-white' : isDarkMode ? 'bg-gray-700 text-gray-300' : 'bg-gray-200 text-gray-700'}`} aria-label={temporalPlaying ? 'Pause' : 'Play'}>{temporalPlaying ? <FiPause size={12} /> : <FiPlay size={12} />}</button>
                    <input type="range" min={0} max={100} value={temporalPosition} onChange={e => { setTemporalPosition(parseInt(e.target.value)); setTemporalPlaying(false) }} className="flex-1 accent-teal-500" aria-label="Timeline position" />
                    <button onClick={() => { setTemporalPosition(100); setTemporalPlaying(false) }} className={`p-0.5 rounded ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`} aria-label="Skip to end"><FiSkipForward size={12} /></button>
                  </div>
                  <div className="flex justify-between">
                    <span className={`text-[9px] ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{new Date(temporalRange.min).toLocaleDateString()}</span>
                    <span className={`text-xs font-medium ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>{temporalDateLabel}</span>
                    <span className={`text-[9px] ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{new Date(temporalRange.max).toLocaleDateString()}</span>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* R6: Rich detail panel */}
          {selectedNode && (
            <div className={`${isMobile ? 'w-full' : 'w-80'} ${panelCls} overflow-y-auto`} style={{ maxHeight: isMobile ? '50vh' : 'calc(100vh - 200px)' }}>
              <div className="flex items-center justify-between mb-3">
                <h3 className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Details</h3>
                <button onClick={() => { setSelectedNode(null); setHighlightNodes(new Set()); setHighlightLinks(new Set()) }}
                  className="text-gray-500 hover:text-gray-700 dark:text-gray-300 dark:hover:text-white" aria-label="Close details panel"><FiX size={18} /></button>
              </div>

              <div className="space-y-3">
                {/* Action buttons */}
                <div className="flex gap-1 flex-wrap">
                  {selectedNode.type === 'investigation' && (
                    <button onClick={() => navigate(`/investigations/${selectedNode.id.replace('inv_', '')}`)} className="px-2 py-1 bg-teal-500 hover:bg-teal-600 text-white rounded text-xs flex items-center gap-1"><FiExternalLink size={10} />View</button>
                  )}
                  {selectedNode.type === 'security_rule' && selectedNode.rule_db_id && (
                    <button onClick={() => navigate(`/rules?highlight=${selectedNode.rule_db_id}`)} className="px-2 py-1 bg-violet-500 hover:bg-violet-600 text-white rounded text-xs flex items-center gap-1"><FiExternalLink size={10} />Rule</button>
                  )}
                  {selectedNode.type === 'hunt' && selectedNode.db_id && (
                    <button onClick={() => navigate(`/hunt-ops/${selectedNode.db_id}`)} className="px-2 py-1 bg-cyan-500 hover:bg-cyan-600 text-white rounded text-xs flex items-center gap-1"><FiExternalLink size={10} />Hunt</button>
                  )}
                  <button onClick={() => pinNodeToWorkspace(selectedNode, 'knowledge_graph_detail')} className="px-2 py-1 bg-teal-500 hover:bg-teal-600 text-white rounded text-xs flex items-center gap-1"><FiBookmark size={10} />Pin</button>
                  <button onClick={() => handleFocusNode(selectedNode)} className="px-2 py-1 bg-purple-500 hover:bg-purple-600 text-white rounded text-xs flex items-center gap-1"><FiTarget size={10} />Focus</button>
                  <button onClick={() => { setPathFrom(selectedNode.id); setShowPathFinder(true) }} className="px-2 py-1 bg-yellow-500 hover:bg-yellow-600 text-white rounded text-xs flex items-center gap-1"><FiZap size={10} />Path From</button>
                  <button onClick={() => { navigator.clipboard?.writeText(selectedNode.id) }} className="px-2 py-1 rounded text-xs flex items-center gap-1" style={{ background: isDarkMode ? '#2a2a2a' : '#e5e7eb', color: isDarkMode ? '#fff' : '#374151' }}><FiCopy size={10} />ID</button>
                </div>

                {/* Basic info */}
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <p className="text-[10px] uppercase font-semibold text-gray-400 mb-0.5">Type</p>
                    <div className="flex items-center gap-1">
                      <div className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: getNodeColor(selectedNode) }} />
                      <p className={`text-sm capitalize ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{NODE_LABELS[selectedNode.type] || selectedNode.type}</p>
                    </div>
                  </div>
                  <div>
                    <p className="text-[10px] uppercase font-semibold text-gray-400 mb-0.5">Connections</p>
                    <p className={`text-sm ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{selectedNode.connections || 0}</p>
                  </div>
                </div>

                <div>
                  <p className="text-[10px] uppercase font-semibold text-gray-400 mb-0.5">Label</p>
                  <p className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{selectedNode.label}</p>
                </div>

                {selectedNode.description && (
                  <div>
                    <p className="text-[10px] uppercase font-semibold text-gray-400 mb-0.5">Description</p>
                    <p className={`text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{selectedNode.description}</p>
                  </div>
                )}

                {selectedNode.status && (
                  <div>
                    <p className="text-[10px] uppercase font-semibold text-gray-400 mb-0.5">Status</p>
                    <span className={`px-2 py-0.5 rounded text-xs font-medium ${
                      selectedNode.status === 'Open' ? 'bg-yellow-100 text-yellow-800' :
                      selectedNode.status === 'In Progress' ? 'bg-teal-100 text-teal-800' : 'bg-green-100 text-green-800'
                    }`}>{selectedNode.status}</span>
                  </div>
                )}

                {selectedNode.severity && (
                  <div>
                    <p className="text-[10px] uppercase font-semibold text-gray-400 mb-0.5">Severity</p>
                    <span className={`px-2 py-0.5 rounded text-xs font-medium ${
                      selectedNode.severity === 'Critical' ? 'bg-red-100 text-red-800' :
                      selectedNode.severity === 'High' ? 'bg-orange-100 text-orange-800' :
                      selectedNode.severity === 'Medium' ? 'bg-yellow-100 text-yellow-800' : 'bg-blue-100 text-blue-800'
                    }`}>{selectedNode.severity}</span>
                  </div>
                )}

                {selectedNode.created_at && (
                  <div>
                    <p className="text-[10px] uppercase font-semibold text-gray-400 mb-0.5">Created</p>
                    <p className={`text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{new Date(selectedNode.created_at).toLocaleString()}</p>
                  </div>
                )}

                {selectedNode.mitre_techniques?.length > 0 && (
                  <div>
                    <p className="text-[10px] uppercase font-semibold text-gray-400 mb-0.5">MITRE Techniques</p>
                    <div className="flex flex-wrap gap-1">
                      {selectedNode.mitre_techniques.map((t, i) => (
                        <span key={i} className="px-1.5 py-0.5 bg-red-500/20 text-red-600 dark:text-red-400 rounded text-[10px] font-mono">{t}</span>
                      ))}
                    </div>
                  </div>
                )}

                {/* Correlation metrics */}
                {(selectedNode.occurrence_count > 1 || selectedNode.usage_count > 1 || selectedNode.affected_count > 1 || selectedNode.investigation_count > 1) && (
                  <div className={`p-2 rounded ${isDarkMode ? 'bg-teal-500/10 border border-teal-500/30' : 'bg-teal-50 border border-teal-200'}`}>
                    <p className="text-[10px] font-semibold text-teal-600 dark:text-teal-400 mb-1">Correlation Metrics</p>
                    {selectedNode.occurrence_count > 1 && <p className="text-xs dark:text-gray-300">Found in <b>{selectedNode.occurrence_count}</b> investigations</p>}
                    {selectedNode.usage_count > 1 && <p className="text-xs dark:text-gray-300">Used in <b>{selectedNode.usage_count}</b> investigations</p>}
                    {selectedNode.affected_count > 1 && <p className="text-xs dark:text-gray-300">Affected in <b>{selectedNode.affected_count}</b> investigations</p>}
                    {selectedNode.investigation_count > 1 && <p className="text-xs dark:text-gray-300">Working on <b>{selectedNode.investigation_count}</b> investigations</p>}
                  </div>
                )}

                {/* R6: Neighbor list */}
                {selectedNeighbors.length > 0 && (
                  <div>
                    <p className="text-[10px] uppercase font-semibold text-gray-400 mb-1">Neighbors ({selectedNeighbors.length})</p>
                    <div className="space-y-1 max-h-48 overflow-y-auto">
                      {selectedNeighbors.slice(0, 30).map((nb, i) => (
                        <button key={i} onClick={() => handleNodeClick(nb.node)}
                          className={`w-full flex items-center gap-1.5 px-2 py-1 rounded text-left text-xs ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-100'}`}>
                          <div className="w-2 h-2 rounded-full flex-shrink-0" style={{ backgroundColor: getNodeColor(nb.node) }} />
                          <span className={`truncate ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{nb.node.label}</span>
                          <span className={`text-[9px] ml-auto flex-shrink-0 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{nb.link.type?.replace(/_/g, ' ')}</span>
                        </button>
                      ))}
                      {selectedNeighbors.length > 30 && <p className={`text-xs text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>+{selectedNeighbors.length - 30} more</p>}
                    </div>
                  </div>
                )}

                <div className={`pt-2 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                  <p className="text-[10px] uppercase font-semibold text-gray-400 mb-0.5">Node ID</p>
                  <p className={`text-[10px] font-mono ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{selectedNode.id}</p>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* R7: Context menu */}
      {contextMenu && (
        <div className="fixed z-50 bg-white dark:bg-gray-800 rounded-lg shadow-2xl border dark:border-gray-700 py-1 min-w-[180px]"
          style={{ left: contextMenu.x, top: contextMenu.y }}>
          {contextMenu.items.map((item, i) => (
            <button key={i} onClick={item.action}
              className="w-full px-3 py-1.5 text-left text-sm hover:bg-gray-100 dark:hover:bg-gray-700 dark:text-gray-200 flex items-center gap-2">
              <span>{item.icon}</span> {item.label}
            </button>
          ))}
        </div>
      )}

      {/* Image Preview Modal */}
      {imagePreview && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm" onClick={closeImagePreview}>
          <div className={`relative max-w-5xl max-h-[90vh] ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'} rounded-lg shadow-2xl overflow-hidden`} onClick={e => e.stopPropagation()}>
            <div className={`flex items-center justify-between p-3 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <h3 className={`text-sm font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{imagePreview.filename}</h3>
              <button onClick={closeImagePreview} className="p-1 rounded hover:bg-gray-200 dark:hover:bg-gray-700"><FiX size={18} /></button>
            </div>
            <div className="p-4">
              {loadingImage ? (
                <div className="flex flex-col items-center py-16"><div className="animate-spin rounded-full h-10 w-10 border-b-2 border-teal-500 mb-3"></div><p className="text-sm text-gray-400">Loading...</p></div>
              ) : imagePreview.error ? (
                <p className="text-red-500 text-center py-16">{imagePreview.error}</p>
              ) : imagePreview.url ? (
                <img src={imagePreview.url} alt={imagePreview.filename} className="max-w-full max-h-[70vh] object-contain mx-auto" />
              ) : null}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export default KnowledgeGraph
