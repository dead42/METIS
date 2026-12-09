import { useState, useRef, useCallback, useEffect, useMemo, Fragment } from 'react'
import { createPortal } from 'react-dom'
import { FiSave, FiX, FiPlus, FiTrash2, FiMove, FiTag, FiMaximize2, FiEdit, FiLink, FiCopy, FiClipboard, FiZoomIn, FiZoomOut, FiDownload, FiRotateCcw, FiRotateCw, FiGrid, FiSquare, FiSearch, FiLock, FiUnlock, FiHelpCircle, FiServer, FiRefreshCw, FiExternalLink, FiLayers, FiChevronUp, FiChevronDown, FiTarget } from 'react-icons/fi'
import toast from 'react-hot-toast'
import { useConfirm } from '../../hooks/useConfirm'
import { getIPAMEntries, getIPAMLocations } from '../../api/client'
import AttackMapEvidence from './AttackMapEvidence'
import AttackMapActivity from './AttackMapActivity'
import AttackMapSuggestions from './AttackMapSuggestions'
import AttackMapMinimap from './AttackMapMinimap'

// ============================================================================
// Device icon SVG paths (rendered inline for crisp scaling)
// ============================================================================
const DEVICE_TYPES = {
  router: { label: 'Router', color: '#3b82f6' },
  switch: { label: 'Switch', color: '#8b5cf6' },
  wireless_router: { label: 'Wireless Router', color: '#06b6d4' },
  internet: { label: 'Internet', color: '#10b981' },
  laptop: { label: 'Client Laptop', color: '#6366f1' },
  attacker: { label: 'Attacker', color: '#ef4444' },
  firewall: { label: 'Firewall', color: '#dc2626' },
  ids: { label: 'IDS', color: '#d97706' },
  log_collector: { label: 'Log Collector', color: '#0f766e' },
  mobile: { label: 'Mobile Device', color: '#f59e0b' },
  server: { label: 'Server', color: '#14b8a6' },
  database: { label: 'Database Server', color: '#a855f7' },
  browser: { label: 'Browser', color: '#f97316' },
  identity: { label: 'User Account', color: '#e879f9' },
  identity_provider: { label: 'Identity Provider', color: '#d946ef' },
  cloud: { label: 'Cloud Service', color: '#38bdf8' },
  domain_controller: { label: 'Domain Controller', color: '#a78bfa' },
  email: { label: 'Email', color: '#fbbf24' },
  domain: { label: 'Domain', color: '#2dd4bf' },
  external_ip: { label: 'External IP', color: '#fb7185' },
  system: { label: 'System (type unknown)', color: '#94a3b8' },
  indicator: { label: 'Indicator', color: '#fbbf24' },
}

const DEVICE_TYPE_ENTRIES = Object.entries(DEVICE_TYPES)
  .sort(([, a], [, b]) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base' }))

function DeviceIcon({ type, size = 40 }) {
  const s = size
  const h = s / 2
  const color = DEVICE_TYPES[type]?.color || '#6b7280'

  switch (type) {
    case 'router':
      return (
        <g>
          <circle cx={h} cy={h} r={h - 4} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <line x1={h} y1={8} x2={h} y2={s - 8} stroke={color} strokeWidth={2} />
          <line x1={8} y1={h} x2={s - 8} y2={h} stroke={color} strokeWidth={2} />
          <circle cx={h} cy={8} r={3} fill={color} />
          <circle cx={h} cy={s - 8} r={3} fill={color} />
          <circle cx={8} cy={h} r={3} fill={color} />
          <circle cx={s - 8} cy={h} r={3} fill={color} />
        </g>
      )
    case 'switch':
      return (
        <g>
          <rect x={4} y={h - 8} width={s - 8} height={16} rx={3} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          {[10, 16, 22, 28].map(x => (
            <rect key={x} x={x} y={h - 3} width={3} height={6} rx={1} fill={color} />
          ))}
        </g>
      )
    case 'wireless_router':
      return (
        <g>
          <rect x={8} y={h} width={s - 16} height={h - 6} rx={3} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <path d={`M${h - 10} ${h - 2} Q${h} ${h - 14} ${h + 10} ${h - 2}`} fill="none" stroke={color} strokeWidth={2} />
          <path d={`M${h - 6} ${h - 4} Q${h} ${h - 10} ${h + 6} ${h - 4}`} fill="none" stroke={color} strokeWidth={2} />
          <circle cx={h} cy={h - 1} r={2} fill={color} />
        </g>
      )
    case 'internet':
      return (
        <g>
          <circle cx={h} cy={h} r={h - 4} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <ellipse cx={h} cy={h} rx={h - 4} ry={h / 2.5} fill="none" stroke={color} strokeWidth={1.5} />
          <line x1={4} y1={h} x2={s - 4} y2={h} stroke={color} strokeWidth={1.5} />
          <ellipse cx={h} cy={h} rx={h / 2.5} ry={h - 4} fill="none" stroke={color} strokeWidth={1.5} />
        </g>
      )
    case 'laptop':
      return (
        <g>
          <rect x={6} y={6} width={s - 12} height={h + 2} rx={2} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <rect x={8} y={8} width={s - 16} height={h - 4} rx={1} fill={color} opacity={0.3} />
          <path d={`M4 ${h + 10} L${s - 4} ${h + 10} L${s - 2} ${s - 4} L2 ${s - 4} Z`} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
        </g>
      )
    case 'attacker':
      return (
        <g>
          <circle cx={h} cy={h} r={h - 4} fill="#ef4444" opacity={0.2} stroke="#ef4444" strokeWidth={2} />
          <circle cx={h} cy={h - 4} r={6} fill="none" stroke="#ef4444" strokeWidth={2} />
          <path d={`M${h - 8} ${h + 10} Q${h} ${h + 2} ${h + 8} ${h + 10}`} fill="none" stroke="#ef4444" strokeWidth={2} />
          <text x={h} y={h - 2} textAnchor="middle" fontSize={14} fill="#ef4444">⚠</text>
        </g>
      )
    case 'firewall':
      return (
        <g>
          <rect x={6} y={8} width={s - 12} height={s - 16} rx={4} fill={color} opacity={0.12} stroke={color} strokeWidth={2} />
          <line x1={6} y1={h} x2={s - 6} y2={h} stroke={color} strokeWidth={2} />
          <line x1={h} y1={8} x2={h} y2={s - 8} stroke={color} strokeWidth={2} />
          <line x1={h - 7} y1={8} x2={h - 7} y2={s - 8} stroke={color} strokeWidth={1.2} opacity={0.8} />
          <line x1={h + 7} y1={8} x2={h + 7} y2={s - 8} stroke={color} strokeWidth={1.2} opacity={0.8} />
        </g>
      )
    case 'ids':
      return (
        <g>
          <path d={`M${h} 5 L${s - 7} 10 L${s - 7} ${h + 3} Q${s - 7} ${s - 7} ${h} ${s - 4} Q7 ${s - 7} 7 ${h + 3} L7 10 Z`} fill={color} opacity={0.12} stroke={color} strokeWidth={2} />
          <path d={`M${h - 8} ${h + 2} L${h - 3} ${h + 2} L${h} ${h - 3} L${h + 4} ${h + 8} L${h + 8} ${h + 8}`} fill="none" stroke={color} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />
        </g>
      )
    case 'log_collector':
      return (
        <g>
          <rect x={6} y={6} width={s - 12} height={s - 12} rx={3} fill={color} opacity={0.12} stroke={color} strokeWidth={2} />
          <rect x={10} y={11} width={s - 20} height={3} rx={1.5} fill={color} />
          <rect x={10} y={17} width={s - 14} height={3} rx={1.5} fill={color} opacity={0.9} />
          <rect x={10} y={23} width={s - 18} height={3} rx={1.5} fill={color} opacity={0.8} />
          <rect x={10} y={29} width={s - 16} height={3} rx={1.5} fill={color} opacity={0.7} />
        </g>
      )
    case 'mobile':
      return (
        <g>
          <rect x={h - 8} y={4} width={16} height={s - 8} rx={3} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <rect x={h - 5} y={8} width={10} height={s - 18} rx={1} fill={color} opacity={0.2} />
          <circle cx={h} cy={s - 7} r={2} fill={color} />
        </g>
      )
    case 'server':
      return (
        <g>
          <rect x={6} y={4} width={s - 12} height={10} rx={2} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <rect x={6} y={16} width={s - 12} height={10} rx={2} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <rect x={6} y={28} width={s - 12} height={10} rx={2} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <circle cx={s - 12} cy={9} r={2} fill={color} />
          <circle cx={s - 12} cy={21} r={2} fill={color} />
          <circle cx={s - 12} cy={33} r={2} fill={color} />
        </g>
      )
    case 'database':
      return (
        <g>
          <ellipse cx={h} cy={10} rx={h - 6} ry={6} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <path d={`M${6} 10 L${6} ${s - 10}`} stroke={color} strokeWidth={2} />
          <path d={`M${s - 6} 10 L${s - 6} ${s - 10}`} stroke={color} strokeWidth={2} />
          <ellipse cx={h} cy={s - 10} rx={h - 6} ry={6} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <ellipse cx={h} cy={h} rx={h - 6} ry={4} fill="none" stroke={color} strokeWidth={1.5} opacity={0.5} />
        </g>
      )
    case 'browser':
      return (
        <g>
          <rect x={4} y={4} width={s - 8} height={s - 8} rx={3} fill={color} opacity={0.15} stroke={color} strokeWidth={2} />
          <line x1={4} y1={14} x2={s - 4} y2={14} stroke={color} strokeWidth={1.5} />
          <circle cx={10} cy={9} r={2} fill="#ef4444" />
          <circle cx={16} cy={9} r={2} fill="#f59e0b" />
          <circle cx={22} cy={9} r={2} fill="#10b981" />
          <rect x={8} y={18} width={s - 16} height={s - 28} rx={1} fill={color} opacity={0.1} />
        </g>
      )
    case 'identity':
    case 'identity_provider':
    case 'cloud':
    case 'domain_controller':
    case 'email':
    case 'domain':
    case 'external_ip':
    case 'system':
    case 'indicator':
      return (
        <g>
          <rect x={4} y={4} width={s - 8} height={s - 8} rx={8} fill={color} fillOpacity={0.15} stroke={color} strokeWidth={2} />
          <text x={h} y={h + 4} textAnchor="middle" fontSize={10} fontWeight={700} fill={color}>
            {{ identity: 'USER', identity_provider: 'IDP', cloud: 'CLOUD', domain_controller: 'DC', email: 'MAIL', domain: 'DNS', external_ip: 'IP', system: 'SYS', indicator: 'IOC' }[type]}
          </text>
        </g>
      )
    default:
      return <rect x={4} y={4} width={s - 8} height={s - 8} rx={4} fill="#6b7280" opacity={0.3} stroke="#6b7280" strokeWidth={2} />
  }
}

// ============================================================================
// Arrow Marker Definition (animated dashed line)
// ============================================================================
function ArrowDefs() {
  return (
    <defs>
      {/* Forward arrows (markerEnd) */}
      <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto" markerUnits="strokeWidth">
        <polygon points="0 0, 10 3.5, 0 7" fill="#38bdf8" />
      </marker>
      <marker id="arrowhead-red" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto" markerUnits="strokeWidth">
        <polygon points="0 0, 10 3.5, 0 7" fill="#ef4444" />
      </marker>
      <marker id="arrowhead-green" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto" markerUnits="strokeWidth">
        <polygon points="0 0, 10 3.5, 0 7" fill="#10b981" />
      </marker>
      <marker id="arrowhead-yellow" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto" markerUnits="strokeWidth">
        <polygon points="0 0, 10 3.5, 0 7" fill="#f59e0b" />
      </marker>
      {/* Reverse arrows (markerStart) — refX near 0 so the tip sits at the line start */}
      <marker id="arrowhead-rev" markerWidth="10" markerHeight="7" refX="1" refY="3.5" orient="auto" markerUnits="strokeWidth">
        <polygon points="10 0, 0 3.5, 10 7" fill="#38bdf8" />
      </marker>
      <marker id="arrowhead-red-rev" markerWidth="10" markerHeight="7" refX="1" refY="3.5" orient="auto" markerUnits="strokeWidth">
        <polygon points="10 0, 0 3.5, 10 7" fill="#ef4444" />
      </marker>
      <marker id="arrowhead-green-rev" markerWidth="10" markerHeight="7" refX="1" refY="3.5" orient="auto" markerUnits="strokeWidth">
        <polygon points="10 0, 0 3.5, 10 7" fill="#10b981" />
      </marker>
      <marker id="arrowhead-yellow-rev" markerWidth="10" markerHeight="7" refX="1" refY="3.5" orient="auto" markerUnits="strokeWidth">
        <polygon points="10 0, 0 3.5, 10 7" fill="#f59e0b" />
      </marker>
    </defs>
  )
}

const ARROW_COLORS = [
  { value: 'blue', label: 'Blue', stroke: '#38bdf8', marker: 'arrowhead', markerRev: 'arrowhead-rev' },
  { value: 'red', label: 'Red', stroke: '#ef4444', marker: 'arrowhead-red', markerRev: 'arrowhead-red-rev' },
  { value: 'green', label: 'Green', stroke: '#10b981', marker: 'arrowhead-green', markerRev: 'arrowhead-green-rev' },
  { value: 'yellow', label: 'Yellow', stroke: '#f59e0b', marker: 'arrowhead-yellow', markerRev: 'arrowhead-yellow-rev' },
]

const CONNECTION_PRESETS = [
  { label: 'Lateral Movement', color: 'red' },
  { label: 'C2 Callback', color: 'red' },
  { label: 'Exfiltration', color: 'yellow' },
  { label: 'Initial Access', color: 'green' },
  { label: 'SSH', color: 'blue' },
  { label: 'HTTP/S', color: 'blue' },
  { label: 'RDP', color: 'blue' },
  { label: 'DNS', color: 'green' },
]

const GRID_SIZE = 30
const NODE_SIZE = 40

// ============================================================================
// Zone (group box) configuration
// ============================================================================
const ZONE_COLORS = [
  { value: 'red',    label: 'Red',    stroke: '#ef4444', fill: 'rgba(239, 68, 68, 0.10)' },
  { value: 'blue',   label: 'Blue',   stroke: '#3b82f6', fill: 'rgba(59, 130, 246, 0.10)' },
  { value: 'green',  label: 'Green',  stroke: '#10b981', fill: 'rgba(16, 185, 129, 0.10)' },
  { value: 'yellow', label: 'Yellow', stroke: '#f59e0b', fill: 'rgba(245, 158, 11, 0.10)' },
  { value: 'purple', label: 'Purple', stroke: '#a855f7', fill: 'rgba(168, 85, 247, 0.10)' },
  { value: 'gray',   label: 'Gray',   stroke: '#6b7280', fill: 'rgba(107, 114, 128, 0.12)' },
]
const ZONE_HEADER_H = 22
const ZONE_MIN_W = 80
const ZONE_MIN_H = 60

// ============================================================================
// IPAM device_type → attack-map node type mapping (case-insensitive substring)
// ============================================================================
const IPAM_TYPE_MAP = [
  { match: /firewall/i, type: 'firewall' },
  { match: /switch/i, type: 'switch' },
  { match: /(wireless|wifi|access[-_ ]?point|wap)/i, type: 'wireless_router' },
  { match: /router/i, type: 'router' },
  { match: /(ids|ips|sensor)/i, type: 'ids' },
  { match: /(siem|log|collector|forwarder)/i, type: 'log_collector' },
  { match: /(database|db)/i, type: 'database' },
  { match: /(workstation|laptop|client|desktop|endpoint|pc)/i, type: 'laptop' },
  { match: /(mobile|phone|tablet|ios|android)/i, type: 'mobile' },
  { match: /(server|host|vm|appliance)/i, type: 'server' },
]
function mapIpamTypeToNodeType(deviceType) {
  if (!deviceType) return 'server'
  for (const { match, type } of IPAM_TYPE_MAP) {
    if (match.test(deviceType)) return type
  }
  return 'server'
}

// Color-by-location palette — deterministic hash → color
const LOCATION_COLOR_PALETTE = [
  '#3b82f6', '#10b981', '#f59e0b', '#a855f7', '#ef4444', '#06b6d4',
  '#ec4899', '#84cc16', '#f97316', '#14b8a6', '#6366f1', '#eab308',
]
function colorForLocation(loc) {
  if (!loc) return '#6b7280'
  let h = 0
  for (let i = 0; i < loc.length; i++) h = (h * 31 + loc.charCodeAt(i)) >>> 0
  return LOCATION_COLOR_PALETTE[h % LOCATION_COLOR_PALETTE.length]
}

// Zoom clamp
const ZOOM_MIN_W = 100
const ZOOM_MAX_W = 20000

// ============================================================================
// Main Attack Map Editor
// ============================================================================
export default function AttackMapEditor({ investigationId, initialData, comments = [], techniques = [], onSave, onClose, onReload, onEdit, readOnly = false }) {
  const svgRef = useRef(null)
  const containerRef = useRef(null)
  const dragOffset = useRef({ x: 0, y: 0 })
  const panStart = useRef({ x: 0, y: 0, vx: 0, vy: 0 })
  const panMovedRef = useRef(false)
  const nodesRef = useRef([])
  const connectionsRef = useRef([])
  const zonesRef = useRef([])
  const historyRef = useRef([])
  const futureRef = useRef([])
  const zoneDrawStart = useRef(null)
  const zoneDragRef = useRef(null) // { id, mode: 'move'|'resize', startX, startY, origX, origY, origW, origH }
  const connectStartRef = useRef(null)
  const connectOnceRef = useRef(false)

  const [nodes, setNodes] = useState(initialData?.nodes || [])
  const [connections, setConnections] = useState(initialData?.connections || [])
  const [zones, setZones] = useState(initialData?.zones || [])
  const [dragging, setDragging] = useState(null)
  const [connecting, setConnecting] = useState(null)
  const [selectedNode, setSelectedNode] = useState(null)
  const [selectedConnection, setSelectedConnection] = useState(null)
  const [selectedZone, setSelectedZone] = useState(null)
  const [drawingZone, setDrawingZone] = useState(null) // { x, y, w, h }
  const [mode, setMode] = useState('select')
  const [tagInput, setTagInput] = useState('')
  const [editingTag, setEditingTag] = useState(null)
  const [showPalette, setShowPalette] = useState(false)
  const [sidebarPortal, setSidebarPortal] = useState(null)
  const [showActivity, setShowActivity] = useState(false)
  const [showSuggestions, setShowSuggestions] = useState(false)
  const [connectionColor, setConnectionColor] = useState('blue')
  const [zoneColor, setZoneColor] = useState('red')
  const [connectionLabel, setConnectionLabel] = useState('')
  const [contextMenu, setContextMenu] = useState(null)
  const [inlineEdit, setInlineEdit] = useState(null)
  const [inlineEditValue, setInlineEditValue] = useState('')
  // IPAM integration
  const [showIpamSearch, setShowIpamSearch] = useState(false)
  const [ipamQuery, setIpamQuery] = useState('')
  const [ipamResults, setIpamResults] = useState([])
  const [ipamLoading, setIpamLoading] = useState(false)
  const [ipamSelected, setIpamSelected] = useState(() => new Set())
  const [ipamLocations, setIpamLocations] = useState([])
  const [ipamFilterLocation, setIpamFilterLocation] = useState('')
  const [ipamFilterDeviceType, setIpamFilterDeviceType] = useState('')
  // Hover tooltip
  const [hoverNode, setHoverNode] = useState(null)
  const [connectHoverTarget, setConnectHoverTarget] = useState(null)
  const [hoverPos, setHoverPos] = useState({ x: 0, y: 0 })
  const hoverTimerRef = useRef(null)
  const connectionLabelEditActiveRef = useRef(false)
  const indicatorEditActiveRef = useRef(false)
  // Clear any pending hover timeout on unmount so callbacks don't fire after teardown
  useEffect(() => () => { if (hoverTimerRef.current) { clearTimeout(hoverTimerRef.current); hoverTimerRef.current = null } }, [])
  // Search-in-map (Ctrl+F)
  const [searchOpen, setSearchOpen] = useState(false)
  const [searchQuery, setSearchQuery] = useState('')
  // Shortcuts help overlay
  const [showShortcuts, setShowShortcuts] = useState(false)
  const [showMinimap, setShowMinimap] = useState(true)
  // Color-by-location toggle
  const [colorByLocation, setColorByLocation] = useState(false)
  // Drag tracking (B1/B2 fix — only push history when something actually moved)
  const dragMovedRef = useRef(false)
  const pendingHistoryRef = useRef(false)
  const confirm = useConfirm()

  // New state for zoom/pan, snap, undo/redo, dirty tracking
  const [viewBox, setViewBox] = useState(() => {
    // F13: prefer persisted view if present
    if (initialData?.view && Number.isFinite(initialData.view.w) && initialData.view.w > 0) {
      return { ...initialData.view }
    }
    const n = initialData?.nodes || []
    const z = initialData?.zones || []
    if (n.length === 0 && z.length === 0) return { x: 0, y: 0, w: 1200, h: 800 }
    const pad = 60
    const xs = [
      ...n.map(d => d.x), ...n.map(d => d.x + NODE_SIZE),
      ...z.map(d => d.x), ...z.map(d => d.x + d.w),
    ]
    const ys = [
      ...n.map(d => d.y), ...n.map(d => d.y + NODE_SIZE + 40),
      ...z.map(d => d.y), ...z.map(d => d.y + d.h),
    ]
    return {
      x: Math.min(...xs) - pad,
      y: Math.min(...ys) - pad,
      w: Math.max(Math.max(...xs) - Math.min(...xs) + pad * 2, 600),
      h: Math.max(Math.max(...ys) - Math.min(...ys) + pad * 2, 400),
    }
  })
  const [isPanning, setIsPanning] = useState(false)
  const [snapToGrid, setSnapToGrid] = useState(false)
  const [isDirty, setDirtyState] = useState(false)
  // Counts edits, so a save that finishes after a newer edit does not mark the map as saved.
  const editSeqRef = useRef(0)
  const setDirty = useCallback((value) => {
    if (value) editSeqRef.current += 1
    setDirtyState(value)
  }, [])
  // Revision this editor last loaded or saved; the server refuses a save made from an older one.
  const revisionRef = useRef(Number.isInteger(initialData?.revision) ? initialData.revision : 0)
  // PR B: save status UX
  const [saveState, setSaveState] = useState('idle') // 'idle' | 'saving' | 'saved' | 'error' | 'conflict'
  const [lastSavedAt, setLastSavedAt] = useState(null)
  const [autoSaveEnabled, setAutoSaveEnabled] = useState(true)
  const savingRef = useRef(false)
  const autoSaveTimerRef = useRef(null)
  const [, setSavedTick] = useState(0) // forces re-render so "Saved Xs ago" stays fresh
  const [mousePos, setMousePos] = useState({ x: 0, y: 0 })
  const [canUndo, setCanUndo] = useState(false)
  const [canRedo, setCanRedo] = useState(false)

  const setToolMode = useCallback((nextMode) => {
    setMode(nextMode)
    setConnecting(null)
    setConnectHoverTarget(null)
    connectStartRef.current = null
    connectOnceRef.current = false
  }, [])

  const openWorkspacePanel = useCallback((name) => {
    setShowPalette(name === 'palette')
    setShowIpamSearch(name === 'ipam')
    setShowSuggestions(name === 'suggestions')
    setShowActivity(name === 'activity')
    if (name) {
      setSelectedNode(null)
      setSelectedConnection(null)
      setSelectedZone(null)
    }
  }, [])

  useEffect(() => {
    if (selectedNode || selectedConnection || selectedZone) openWorkspacePanel(null)
  }, [selectedNode, selectedConnection, selectedZone, openWorkspacePanel])

  // Keep refs in sync for history snapshots
  useEffect(() => { nodesRef.current = nodes }, [nodes])
  useEffect(() => { connectionsRef.current = connections }, [connections])
  useEffect(() => { zonesRef.current = zones }, [zones])

  // ── Undo / Redo ──────────────────────────────────────────
  const pushHistory = useCallback(() => {
    historyRef.current = [...historyRef.current.slice(-49), {
      nodes: JSON.parse(JSON.stringify(nodesRef.current)),
      connections: JSON.parse(JSON.stringify(connectionsRef.current)),
      zones: JSON.parse(JSON.stringify(zonesRef.current)),
    }]
    futureRef.current = []
    setCanUndo(true)
    setCanRedo(false)
    setDirty(true)
  }, [])

  // Defer pushHistory until first actual change happens (B1/B2 fix)
  const deferPushHistory = useCallback(() => {
    pendingHistoryRef.current = true
  }, [])
  const flushPendingHistory = useCallback(() => {
    if (pendingHistoryRef.current) {
      pendingHistoryRef.current = false
      pushHistory()
      return true
    }
    return false
  }, [pushHistory])

  const undo = useCallback(() => {
    if (historyRef.current.length === 0) return
    const snapshot = historyRef.current[historyRef.current.length - 1]
    historyRef.current = historyRef.current.slice(0, -1)
    futureRef.current = [...futureRef.current.slice(-49), {
      nodes: JSON.parse(JSON.stringify(nodesRef.current)),
      connections: JSON.parse(JSON.stringify(connectionsRef.current)),
      zones: JSON.parse(JSON.stringify(zonesRef.current)),
    }]
    setNodes(snapshot.nodes)
    setConnections(snapshot.connections)
    setZones(snapshot.zones || [])
    setCanUndo(historyRef.current.length > 0)
    setCanRedo(true)
    setDirty(true)
  }, [])

  const redo = useCallback(() => {
    if (futureRef.current.length === 0) return
    const snapshot = futureRef.current[futureRef.current.length - 1]
    futureRef.current = futureRef.current.slice(0, -1)
    historyRef.current = [...historyRef.current.slice(-49), {
      nodes: JSON.parse(JSON.stringify(nodesRef.current)),
      connections: JSON.parse(JSON.stringify(connectionsRef.current)),
      zones: JSON.parse(JSON.stringify(zonesRef.current)),
    }]
    setNodes(snapshot.nodes)
    setConnections(snapshot.connections)
    setZones(snapshot.zones || [])
    setCanUndo(true)
    setCanRedo(futureRef.current.length > 0)
    setDirty(true)
  }, [])

  // ── Snap helper ──────────────────────────────────────────
  const snap = useCallback((val) => snapToGrid ? Math.round(val / GRID_SIZE) * GRID_SIZE : val, [snapToGrid])

  // ── Zoom / Pan ───────────────────────────────────────────
  const zoomIn = useCallback(() => {
    setViewBox(vb => {
      const newW = Math.max(ZOOM_MIN_W, vb.w * 0.8)
      const newH = vb.h * (newW / vb.w)
      return { x: vb.x + (vb.w - newW) / 2, y: vb.y + (vb.h - newH) / 2, w: newW, h: newH }
    })
  }, [])

  const zoomOut = useCallback(() => {
    setViewBox(vb => {
      const newW = Math.min(ZOOM_MAX_W, vb.w * 1.25)
      const newH = vb.h * (newW / vb.w)
      return { x: vb.x - (newW - vb.w) / 2, y: vb.y - (newH - vb.h) / 2, w: newW, h: newH }
    })
  }, [])

  const fitToView = useCallback(() => {
    const ns = nodesRef.current
    const zs = zonesRef.current
    if (ns.length === 0 && zs.length === 0) { setViewBox({ x: 0, y: 0, w: 1200, h: 800 }); return }
    const pad = 80
    const xs = [
      ...ns.map(n => n.x), ...ns.map(n => n.x + NODE_SIZE),
      ...zs.map(z => z.x), ...zs.map(z => z.x + z.w),
    ]
    const ys = [
      ...ns.map(n => n.y), ...ns.map(n => n.y + NODE_SIZE + 40),
      ...zs.map(z => z.y), ...zs.map(z => z.y + z.h),
    ]
    setViewBox({
      x: Math.min(...xs) - pad,
      y: Math.min(...ys) - pad,
      w: Math.max(Math.max(...xs) - Math.min(...xs) + pad * 2, 400),
      h: Math.max(Math.max(...ys) - Math.min(...ys) + pad * 2, 300),
    })
  }, [])

  const arrangeNodes = useCallback((alignOnly = false) => {
    const movable = nodesRef.current.filter(n => !n.locked)
    if (movable.length < 2) {
      toast('At least two unlocked nodes are needed')
      return
    }
    pushHistory()
    const ordered = [...movable].sort((a, b) => a.y - b.y || a.x - b.x)
    const cols = Math.ceil(Math.sqrt(ordered.length))
    const startX = Math.min(...ordered.map(n => n.x))
    const startY = Math.min(...ordered.map(n => n.y))
    const positions = new Map(ordered.map((n, i) => [n.id, alignOnly
      ? { x: n.x, y: startY }
      : { x: startX + (i % cols) * 170, y: startY + Math.floor(i / cols) * 130 }]))
    setNodes(prev => prev.map(n => positions.has(n.id) ? { ...n, ...positions.get(n.id) } : n))
  }, [pushHistory])

  // Scroll-wheel zoom (needs { passive: false } so we add via ref)
  useEffect(() => {
    const svg = svgRef.current
    if (!svg) return
    const handler = (e) => {
      // Plain scrolling remains available to the surrounding page.
      if (!e.ctrlKey && !e.metaKey) return
      e.preventDefault()
      const factor = e.deltaY > 0 ? 1.1 : 0.9
      const pt = svg.createSVGPoint()
      pt.x = e.clientX
      pt.y = e.clientY
      const svgP = pt.matrixTransform(svg.getScreenCTM().inverse())
      setViewBox(vb => {
        let newW = vb.w * factor
        // B15: clamp
        if (newW < ZOOM_MIN_W) newW = ZOOM_MIN_W
        if (newW > ZOOM_MAX_W) newW = ZOOM_MAX_W
        const realFactor = newW / vb.w
        const newH = vb.h * realFactor
        return {
          x: svgP.x - (svgP.x - vb.x) * realFactor,
          y: svgP.y - (svgP.y - vb.y) * realFactor,
          w: newW,
          h: newH,
        }
      })
    }
    svg.addEventListener('wheel', handler, { passive: false })
    return () => svg.removeEventListener('wheel', handler)
  }, [])

  // ── Coordinate conversion ────────────────────────────────
  const clientToSvg = useCallback((clientX, clientY) => {
    const svg = svgRef.current
    if (!svg) return { x: clientX, y: clientY }
    try {
      const ctm = svg.getScreenCTM()
      if (!ctm) return { x: clientX, y: clientY }
      const pt = svg.createSVGPoint()
      pt.x = clientX
      pt.y = clientY
      const svgP = pt.matrixTransform(ctm.inverse())
      return { x: svgP.x, y: svgP.y }
    } catch {
      return { x: clientX, y: clientY }
    }
  }, [])

  // ── Node CRUD ────────────────────────────────────────────
  const addNode = useCallback((type, atX, atY) => {
    pushHistory()
    const id = `node_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`
    const rawX = atX ?? (100 + Math.random() * 400)
    const rawY = atY ?? (100 + Math.random() * 300)
    setNodes(prev => [...prev, {
      id,
      type,
      x: snap(rawX),
      y: snap(rawY),
      label: DEVICE_TYPES[type].label,
      tags: [],
      description: '',
    }])
    setShowPalette(false)
    setContextMenu(null)
  }, [pushHistory, snap])

  const duplicateNode = useCallback((nodeId) => {
    const source = nodes.find(n => n.id === nodeId)
    if (!source) return
    pushHistory()
    const id = `node_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`
    setNodes(prev => [...prev, {
      ...source,
      id,
      x: snap(source.x + 60),
      y: snap(source.y + 60),
      tags: [...(source.tags || [])],
    }])
    setContextMenu(null)
  }, [nodes, pushHistory, snap])

  const deleteNode = useCallback((nodeId) => {
    if (nodesRef.current.find(n => n.id === nodeId)?.locked) {
      toast('This device is locked. Unlock it before deleting.', { icon: '🔒' })
      return
    }
    pushHistory()
    setNodes(prev => prev.filter(n => n.id !== nodeId))
    setConnections(prev => prev.filter(c => c.from !== nodeId && c.to !== nodeId))
    setSelectedNode(null)
  }, [pushHistory])

  const deleteConnection = useCallback((connId) => {
    pushHistory()
    setConnections(prev => prev.filter(c => c.id !== connId))
    setSelectedConnection(null)
  }, [pushHistory])

  // ── Zone CRUD ──────────────────────────────────────
  const addZone = useCallback((x, y, w, h) => {
    pushHistory()
    const id = `zone_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`
    const zone = {
      id,
      x: snap(x),
      y: snap(y),
      w: Math.max(snap(w), ZONE_MIN_W),
      h: Math.max(snap(h), ZONE_MIN_H),
      label: 'Zone',
      color: zoneColor,
    }
    setZones(prev => [...prev, zone])
    setSelectedZone(id)
    setSelectedNode(null)
    setSelectedConnection(null)
    return id
  }, [pushHistory, snap, zoneColor])

  const deleteZone = useCallback((zoneId) => {
    if (zonesRef.current.find(z => z.id === zoneId)?.locked) {
      toast('This zone is locked. Unlock it before deleting.', { icon: '🔒' })
      return
    }
    pushHistory()
    setZones(prev => prev.filter(z => z.id !== zoneId))
    setSelectedZone(null)
  }, [pushHistory])

  const updateZone = useCallback((zoneId, patch) => {
    setZones(prev => prev.map(z => z.id === zoneId ? { ...z, ...patch } : z))
    setDirty(true)
  }, [])

  // F6: Z-order for zones
  const bringZoneToFront = useCallback((zoneId) => {
    pushHistory()
    setZones(prev => {
      const z = prev.find(x => x.id === zoneId)
      if (!z) return prev
      return [...prev.filter(x => x.id !== zoneId), z]
    })
    setContextMenu(null)
  }, [pushHistory])
  const sendZoneToBack = useCallback((zoneId) => {
    pushHistory()
    setZones(prev => {
      const z = prev.find(x => x.id === zoneId)
      if (!z) return prev
      return [z, ...prev.filter(x => x.id !== zoneId)]
    })
    setContextMenu(null)
  }, [pushHistory])

  // F5: Fit a zone to the nodes currently inside it
  const fitZoneToContents = useCallback((zoneId) => {
    const zone = zonesRef.current.find(z => z.id === zoneId)
    if (!zone) return
    const inside = nodesRef.current.filter(n => {
      const cx = n.x + NODE_SIZE / 2
      const cy = n.y + NODE_SIZE / 2
      return cx >= zone.x && cx <= zone.x + zone.w && cy >= zone.y && cy <= zone.y + zone.h
    })
    if (inside.length === 0) {
      toast('No devices inside this zone', { icon: 'ℹ️' })
      return
    }
    const pad = 16
    const minX = Math.min(...inside.map(n => n.x)) - pad
    const minY = Math.min(...inside.map(n => n.y)) - pad - ZONE_HEADER_H
    const maxX = Math.max(...inside.map(n => n.x + NODE_SIZE)) + pad
    const maxY = Math.max(...inside.map(n => n.y + NODE_SIZE + 18)) + pad
    pushHistory()
    setZones(prev => prev.map(z => z.id === zoneId ? {
      ...z,
      x: snap(minX), y: snap(minY),
      w: Math.max(snap(maxX - minX), ZONE_MIN_W),
      h: Math.max(snap(maxY - minY), ZONE_MIN_H),
    } : z))
    setContextMenu(null)
  }, [pushHistory, snap])

  // F7: Lock toggles
  const toggleNodeLock = useCallback((nodeId) => {
    pushHistory()
    setNodes(prev => prev.map(n => n.id === nodeId ? { ...n, locked: !n.locked } : n))
  }, [pushHistory])
  const toggleZoneLock = useCallback((zoneId) => {
    pushHistory()
    setZones(prev => prev.map(z => z.id === zoneId ? { ...z, locked: !z.locked } : z))
  }, [pushHistory])

  // ── IPAM integration (F1, F2, F3, C.1–C.6) ───────────────
  // Load IPAM locations once when search panel first opens
  useEffect(() => {
    if (!showIpamSearch || ipamLocations.length > 0) return
    let cancelled = false
    getIPAMLocations()
      .then(data => { if (!cancelled) setIpamLocations(Array.isArray(data) ? data : (data?.locations || [])) })
      .catch(() => { /* non-fatal */ })
    return () => { cancelled = true }
  }, [showIpamSearch, ipamLocations.length])

  // Debounced IPAM search
  useEffect(() => {
    if (!showIpamSearch) return
    let cancelled = false
    setIpamLoading(true)
    const t = setTimeout(async () => {
      try {
        const params = { limit: 50, offset: 0 }
        if (ipamQuery.trim()) params.search = ipamQuery.trim()
        if (ipamFilterLocation) params.network_location = ipamFilterLocation
        if (ipamFilterDeviceType) params.device_type = ipamFilterDeviceType
        const data = await getIPAMEntries(params)
        // getIPAMEntries already unwraps `.entries` and returns the array (or raw object fallback)
        const list = Array.isArray(data) ? data : (Array.isArray(data?.entries) ? data.entries : [])
        if (!cancelled) setIpamResults(list)
      } catch (e) {
        if (!cancelled) {
          setIpamResults([])
          toast.error('IPAM search failed')
        }
      } finally {
        if (!cancelled) setIpamLoading(false)
      }
    }, 300)
    return () => { cancelled = true; clearTimeout(t) }
  }, [showIpamSearch, ipamQuery, ipamFilterLocation, ipamFilterDeviceType])

  const buildIpamNodeFromEntry = useCallback((entry) => ({
    id: `node_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    type: mapIpamTypeToNodeType(entry.device_type),
    x: 0, y: 0,
    label: entry.system_name || entry.network || `IPAM #${entry.id}`,
    tags: [],
    description: entry.description || '',
    ipam: {
      id: entry.id,
      network: entry.network,
      network_location: entry.network_location,
      system_name: entry.system_name || null,
      vlan: entry.vlan ?? null,
      interface: entry.interface || null,
      device_type: entry.device_type || null,
      os: entry.os || null,
      description: entry.description || null,
      has_elastic: !!entry.has_elastic,
      has_hx: !!entry.has_hx,
      syncedAt: new Date().toISOString(),
    },
  }), [])

  const addIpamEntries = useCallback((entries) => {
    if (!entries || entries.length === 0) return
    // Filter out entries already present in the map (by ipam.id)
    const existingIds = new Set(nodesRef.current.filter(n => n.ipam?.id).map(n => n.ipam.id))
    const fresh = entries.filter(e => !existingIds.has(e.id))
    const skipped = entries.length - fresh.length
    if (fresh.length === 0) {
      toast(`All ${entries.length} device${entries.length === 1 ? '' : 's'} already on map`, { icon: 'ℹ️' })
      return
    }
    pushHistory()
    // Grid layout starting at viewBox center
    const vb = viewBox
    const cols = Math.ceil(Math.sqrt(fresh.length))
    const cellW = NODE_SIZE + 70
    const cellH = NODE_SIZE + 60
    const startX = vb.x + vb.w / 2 - (cols * cellW) / 2
    const startY = vb.y + vb.h / 2 - (Math.ceil(fresh.length / cols) * cellH) / 2
    const newNodes = fresh.map((e, i) => {
      const node = buildIpamNodeFromEntry(e)
      const col = i % cols
      const row = Math.floor(i / cols)
      node.x = snap(startX + col * cellW)
      node.y = snap(startY + row * cellH)
      return node
    })
    setNodes(prev => [...prev, ...newNodes])
    setIpamSelected(new Set())
    if (skipped > 0) toast.success(`Added ${fresh.length} (skipped ${skipped} already on map)`)
    else toast.success(`Added ${fresh.length} device${fresh.length === 1 ? '' : 's'}`)
  }, [pushHistory, snap, viewBox, buildIpamNodeFromEntry])

  const addCaseCandidates = useCallback((candidates) => {
    const ipamIds = new Set(nodesRef.current.filter(n => n.ipam?.id).map(n => n.ipam.id))
    const indicators = new Set(nodesRef.current.map(n => n.indicator_value || n.ipam?.network).filter(Boolean))
    const fresh = candidates.filter(candidate => {
      if (indicators.has(candidate.value)) return false
      if (candidate.selected_ipam) {
        if (ipamIds.has(candidate.selected_ipam.id)) return false
        ipamIds.add(candidate.selected_ipam.id)
      }
      indicators.add(candidate.value)
      if (candidate.selected_ipam?.network) indicators.add(candidate.selected_ipam.network)
      return true
    })
    if (!fresh.length) {
      toast('The selected items are already on the map.')
      return
    }
    pushHistory()
    const cols = Math.ceil(Math.sqrt(fresh.length))
    const startX = viewBox.x + viewBox.w / 2 - cols * 85
    const startY = viewBox.y + viewBox.h / 2 - Math.ceil(fresh.length / cols) * 65
    const newNodes = fresh.map((candidate, i) => {
      const base = candidate.selected_ipam
        ? buildIpamNodeFromEntry(candidate.selected_ipam)
        : {
            id: `node_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
            type: ({ domain: 'domain', email: 'email', affected_system: 'system' })[candidate.kind] || 'indicator',
            label: candidate.value,
            indicator_value: candidate.value,
            indicator_kind: candidate.kind,
            tags: [],
            description: '',
          }
      return {
        ...base,
        x: snap(startX + (i % cols) * 170),
        y: snap(startY + Math.floor(i / cols) * 130),
        source_refs: [...candidate.citations, ...(candidate.selected_ipam?.citation ? [candidate.selected_ipam.citation] : [])],
      }
    })
    setNodes(prev => [...prev, ...newNodes])
    toast.success(`Added ${fresh.length} case candidate${fresh.length === 1 ? '' : 's'}${fresh.length < candidates.length ? '; existing items were skipped' : ''}.`)
  }, [buildIpamNodeFromEntry, pushHistory, snap, viewBox])

  const refreshNodeFromIpam = useCallback(async (nodeId) => {
    const node = nodesRef.current.find(n => n.id === nodeId)
    if (!node?.ipam?.id) return
    try {
      const data = await getIPAMEntries({ search: node.ipam.network, limit: 5 })
      const list = Array.isArray(data) ? data : (Array.isArray(data?.entries) ? data.entries : [])
      const match = list.find(e => e.id === node.ipam.id)
        || list.find(e => e.network === node.ipam.network && e.network_location === node.ipam.network_location)
      if (!match) {
        toast.error('IPAM entry no longer exists')
        return
      }
      pushHistory()
      setNodes(prev => prev.map(n => n.id === nodeId ? {
        ...n,
        type: mapIpamTypeToNodeType(match.device_type),
        label: match.system_name || match.network || n.label,
        description: match.description || n.description,
        ipam: {
          id: match.id,
          network: match.network,
          network_location: match.network_location,
          system_name: match.system_name || null,
          vlan: match.vlan ?? null,
          interface: match.interface || null,
          device_type: match.device_type || null,
          os: match.os || null,
          description: match.description || null,
          has_elastic: !!match.has_elastic,
          has_hx: !!match.has_hx,
          syncedAt: new Date().toISOString(),
        },
      } : n))
      toast.success('Refreshed from IPAM')
    } catch {
      toast.error('Failed to refresh from IPAM')
    }
  }, [pushHistory])

  const unlinkNodeFromIpam = useCallback((nodeId) => {
    pushHistory()
    setNodes(prev => prev.map(n => {
      if (n.id !== nodeId) return n
      const { ipam, ...rest } = n
      return rest
    }))
    toast('Unlinked from IPAM', { icon: '🔗' })
  }, [pushHistory])

  const searchResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    if (!q) return []
    return nodes.filter(n =>
      [n.label, n.indicator_value, n.ipam?.network, n.ipam?.system_name, ...(n.tags || [])]
        .some(value => typeof value === 'string' && value.toLowerCase().includes(q))
    )
  }, [nodes, searchQuery])

  const focusNode = useCallback((match) => {
    setViewBox(vb => {
      const cx = match.x + NODE_SIZE / 2
      const cy = match.y + NODE_SIZE / 2
      return { x: cx - vb.w / 2, y: cy - vb.h / 2, w: vb.w, h: vb.h }
    })
    setSelectedNode(match.id)
    setSelectedConnection(null)
    setSelectedZone(null)
  }, [])

  // ── Mouse handlers ───────────────────────────────────────
  const handleMouseDown = useCallback((e, node) => {
    if (e.button === 1 || (e.button === 0 && e.altKey)) return
    if (readOnly) return
    e.stopPropagation()
    if (mode === 'connect') {
      if (connecting === node.id) {
        setConnecting(null)
        setConnectHoverTarget(null)
        connectStartRef.current = null
        return
      }
      // Preserve the original source until mouse up on a valid target (enables click A -> click B flow).
      if (connecting) return
      setConnecting(node.id)
      setConnectHoverTarget(null)
      connectStartRef.current = node.id
      // Initialize preview line to source center so it does not flash to (0,0) before first mouse move.
      setMousePos({ x: node.x + NODE_SIZE / 2, y: node.y + NODE_SIZE / 2 })
      return
    }
    if (mode === 'delete') {
      deleteNode(node.id)
      return
    }
    setSelectedNode(node.id)
    setSelectedConnection(null)
    setSelectedZone(null)
    if (node.locked) return
    const svg = svgRef.current
    const pt = svg.createSVGPoint()
    pt.x = e.clientX
    pt.y = e.clientY
    const svgP = pt.matrixTransform(svg.getScreenCTM().inverse())
    dragOffset.current = { x: svgP.x - node.x, y: svgP.y - node.y }
    // Record an undo step only once the device actually moves, so a click is not an edit.
    deferPushHistory()
    dragMovedRef.current = false
    setDragging(node.id)
  }, [mode, readOnly, deleteNode, deferPushHistory, connecting])

  const handleCanvasMouseDown = useCallback((e) => {
    const blank = e.target === svgRef.current || e.target.classList?.contains('bg-grid')
    if (e.button === 1 || (e.button === 0 && e.altKey) || (e.button === 0 && blank && mode === 'select')) {
      e.preventDefault()
      const matrix = svgRef.current?.getScreenCTM()?.inverse()
      if (!matrix) return
      setIsPanning(true)
      panMovedRef.current = false
      panStart.current = { x: e.clientX, y: e.clientY, vx: viewBox.x, vy: viewBox.y, matrix }
      return
    }
    // Zone draw mode: start drawing a zone rectangle on left-click
    if (e.button === 0 && mode === 'zone' && !readOnly) {
      e.preventDefault()
      const p = clientToSvg(e.clientX, e.clientY)
      zoneDrawStart.current = { x: p.x, y: p.y }
      setDrawingZone({ x: p.x, y: p.y, w: 0, h: 0 })
    }
  }, [viewBox, mode, readOnly, clientToSvg])

  const handleMouseMove = useCallback((e) => {
    const svg = svgRef.current
    // Only track mouse for the connecting preview line (perf: avoid re-render every move)
    if (svg && connecting) {
      const pt = svg.createSVGPoint()
      pt.x = e.clientX
      pt.y = e.clientY
      try {
        const svgP = pt.matrixTransform(svg.getScreenCTM().inverse())
        setMousePos({ x: svgP.x, y: svgP.y })
      } catch { /* ignore if getScreenCTM is null during unmount */ }
    }

    if (isPanning) {
      if (!svg) return
      const px = e.clientX - panStart.current.x
      const py = e.clientY - panStart.current.y
      if (Math.abs(px) + Math.abs(py) > 3) panMovedRef.current = true
      const matrix = panStart.current.matrix
      const dx = matrix.a * px + matrix.c * py
      const dy = matrix.b * px + matrix.d * py
      setViewBox(vb => ({ ...vb, x: panStart.current.vx - dx, y: panStart.current.vy - dy }))
      return
    }

    // Zone draw in progress
    if (drawingZone && zoneDrawStart.current && svg) {
      const p = clientToSvg(e.clientX, e.clientY)
      const sx = zoneDrawStart.current.x
      const sy = zoneDrawStart.current.y
      setDrawingZone({
        x: Math.min(sx, p.x),
        y: Math.min(sy, p.y),
        w: Math.abs(p.x - sx),
        h: Math.abs(p.y - sy),
      })
      return
    }

    // Zone move/resize in progress
    if (zoneDragRef.current && svg) {
      const p = clientToSvg(e.clientX, e.clientY)
      const z = zoneDragRef.current
      const dx = p.x - z.startX
      const dy = p.y - z.startY
      // B2: defer history until first actual move
      if (!dragMovedRef.current && (Math.abs(dx) > 0 || Math.abs(dy) > 0)) {
        dragMovedRef.current = true
        flushPendingHistory()
      }
      if (z.mode === 'move') {
        setZones(prev => prev.map(zone =>
          zone.id === z.id ? { ...zone, x: snap(z.origX + dx), y: snap(z.origY + dy) } : zone
        ))
      } else if (z.mode === 'resize') {
        setZones(prev => prev.map(zone =>
          zone.id === z.id ? {
            ...zone,
            w: Math.max(snap(z.origX + z.origW + dx) - z.origX, ZONE_MIN_W),
            h: Math.max(snap(z.origY + z.origH + dy) - z.origY, ZONE_MIN_H),
          } : zone
        ))
      }
      return
    }

    if (!dragging) return
    const pt2 = svg.createSVGPoint()
    pt2.x = e.clientX
    pt2.y = e.clientY
    const svgP2 = pt2.matrixTransform(svg.getScreenCTM().inverse())
    // B1: only push history once we know the user actually moved
    if (!dragMovedRef.current) {
      dragMovedRef.current = true
      flushPendingHistory()
    }
    setNodes(prev => prev.map(n =>
      n.id === dragging ? { ...n, x: snap(svgP2.x - dragOffset.current.x), y: snap(svgP2.y - dragOffset.current.y) } : n
    ))
  }, [dragging, isPanning, snap, viewBox, drawingZone, clientToSvg, flushPendingHistory])

  const handleMouseUp = useCallback((e, targetNodeId) => {
    if (isPanning) {
      setIsPanning(false)
      return
    }
    // Finalize zone draw
    if (drawingZone) {
      const dz = drawingZone
      setDrawingZone(null)
      zoneDrawStart.current = null
      if (dz.w >= 20 && dz.h >= 20) {
        addZone(dz.x, dz.y, dz.w, dz.h)
      }
      return
    }
    // Finalize zone move/resize
    if (zoneDragRef.current) {
      zoneDragRef.current = null
      // B2: clear pending push if no movement happened
      if (!dragMovedRef.current) pendingHistoryRef.current = false
      else setDirty(true)
      dragMovedRef.current = false
      return
    }
    if (connecting && targetNodeId === connecting) {
      if (connectStartRef.current === targetNodeId) {
        connectStartRef.current = null
        return
      }
      toast('Cannot connect a device to itself', { icon: '⚠️' })
      return
    }
    if (connecting && targetNodeId && targetNodeId !== connecting) {
      {
        pushHistory()
        const colorObj = ARROW_COLORS.find(c => c.value === connectionColor) || ARROW_COLORS[0]
        const newId = (typeof crypto !== 'undefined' && crypto.randomUUID)
          ? `conn_${crypto.randomUUID()}`
          : `conn_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
        const fromId = connecting
        setConnections(prev => {
          return [...prev, {
            id: newId,
            from: fromId,
            to: targetNodeId,
            color: colorObj.value,
            label: connectionLabel || '',
            evidence_status: 'unverified',
          }]
        })
        connectStartRef.current = null
        setConnectHoverTarget(null)
        setConnecting(null)
        setConnectionLabel('')
        if (connectOnceRef.current) {
          connectOnceRef.current = false
          setMode('select')
          setSelectedNode(null)
          setSelectedZone(null)
          setSelectedConnection(newId)
        }
      }
      return
    }
    if (connecting && !targetNodeId) {
      connectStartRef.current = null
      return
    }
    // B1: clear pending push if drag never moved
    pendingHistoryRef.current = false
    dragMovedRef.current = false
    setDragging(null)
  }, [connecting, connections, connectionColor, connectionLabel, isPanning, pushHistory, drawingZone, addZone])

  const handleSvgClick = useCallback((e) => {
    if (panMovedRef.current) {
      panMovedRef.current = false
      return
    }
    if (e.target === svgRef.current || (e.target.tagName === 'rect' && e.target.classList.contains('bg-grid'))) {
      setSelectedNode(null)
      setSelectedConnection(null)
      setSelectedZone(null)
    }
    setContextMenu(null)
  }, [])

  useEffect(() => {
    if (!isPanning) return undefined
    const move = e => {
      if (!svgRef.current?.contains(e.target)) handleMouseMove(e)
    }
    const end = () => setIsPanning(false)
    window.addEventListener('mousemove', move)
    window.addEventListener('mouseup', end)
    return () => {
      window.removeEventListener('mousemove', move)
      window.removeEventListener('mouseup', end)
    }
  }, [isPanning, handleMouseMove])

  // Close context menu on any left click
  useEffect(() => {
    if (!contextMenu) return
    const close = () => setContextMenu(null)
    window.addEventListener('click', close)
    return () => window.removeEventListener('click', close)
  }, [contextMenu])

  // Callback ref: measure the context menu and clamp to viewport on mount
  const contextMenuRef = useCallback((el) => {
    if (!el) return
    const menuW = el.offsetWidth
    const menuH = el.offsetHeight
    const vw = window.innerWidth
    const vh = window.innerHeight
    let x = parseFloat(el.style.left) || 0
    let y = parseFloat(el.style.top) || 0
    let changed = false
    if (x + menuW > vw - 8) { x = vw - menuW - 8; changed = true }
    if (y + menuH > vh - 8) { y = vh - menuH - 8; changed = true }
    if (x < 8) { x = 8; changed = true }
    if (y < 8) { y = 8; changed = true }
    if (changed) {
      el.style.left = x + 'px'
      el.style.top = y + 'px'
    }
  }, [])

  // ── Context menu triggers ────────────────────────────────
  const handleCanvasContextMenu = useCallback((e) => {
    if (readOnly) return
    e.preventDefault()
    e.stopPropagation()
    const svgCoords = clientToSvg(e.clientX, e.clientY)
    setContextMenu({
      x: e.clientX, y: e.clientY, type: 'canvas',
      svgX: svgCoords.x - NODE_SIZE / 2, svgY: svgCoords.y - NODE_SIZE / 2,
    })
  }, [readOnly, clientToSvg])

  const handleNodeContextMenu = useCallback((e, node) => {
    if (readOnly) return
    e.preventDefault()
    e.stopPropagation()
    setContextMenu({ x: e.clientX, y: e.clientY, type: 'node', targetId: node.id })
    setSelectedNode(node.id)
    setSelectedConnection(null)
    setSelectedZone(null)
  }, [readOnly])

  const handleConnectionContextMenu = useCallback((e, connId) => {
    if (readOnly) return
    e.preventDefault()
    e.stopPropagation()
    setContextMenu({ x: e.clientX, y: e.clientY, type: 'connection', targetId: connId })
    setSelectedConnection(connId)
    setSelectedNode(null)
    setSelectedZone(null)
  }, [readOnly])

  // ── Node / connection editing ────────────────────────────
  const reverseConnection = useCallback((connId) => {
    const conn = connections.find(c => c.id === connId)
    if (!conn) {
      setContextMenu(null)
      return
    }
    if (conn.evidence_status === 'observed') {
      toast.error('Change the evidence status before reversing an observed connection.')
      return
    }
    pushHistory()
    setConnections(prev => prev.map(c =>
      c.id === connId ? { ...c, from: c.to, to: c.from } : c
    ))
    setContextMenu(null)
  }, [connections, pushHistory])

  const toggleBidirectional = useCallback((connId) => {
    if (connectionsRef.current.find(c => c.id === connId)?.evidence_status === 'observed') {
      toast.error('Change the evidence status before changing the direction of an observed connection.')
      return
    }
    pushHistory()
    setConnections(prev => prev.map(c =>
      c.id === connId ? { ...c, bidirectional: !c.bidirectional } : c
    ))
    setContextMenu(null)
  }, [pushHistory])

  const startInlineRename = useCallback((nodeId) => {
    const node = nodes.find(n => n.id === nodeId)
    if (!node) return
    setInlineEdit({ nodeId, field: 'label' })
    setInlineEditValue(node.label)
    setContextMenu(null)
  }, [nodes])

  const updateNodeLabel = useCallback((nodeId, label) => {
    setNodes(prev => prev.map(n => n.id === nodeId ? { ...n, label } : n))
    setDirty(true)
  }, [])

  const updateNodeDescription = useCallback((nodeId, description) => {
    setNodes(prev => prev.map(n => n.id === nodeId ? { ...n, description } : n))
    setDirty(true)
  }, [])

  const commitInlineEdit = useCallback(() => {
    if (inlineEdit) {
      pushHistory()
      updateNodeLabel(inlineEdit.nodeId, inlineEditValue)
      setInlineEdit(null)
      setInlineEditValue('')
    }
  }, [inlineEdit, inlineEditValue, updateNodeLabel, pushHistory])

  const addTag = useCallback((nodeId) => {
    if (!tagInput.trim()) return
    pushHistory()
    setNodes(prev => prev.map(n =>
      n.id === nodeId ? { ...n, tags: [...(n.tags || []), tagInput.trim()] } : n
    ))
    setTagInput('')
    setEditingTag(null)
  }, [tagInput, pushHistory])

  const removeTag = useCallback((nodeId, tagIndex) => {
    pushHistory()
    setNodes(prev => prev.map(n =>
      n.id === nodeId ? { ...n, tags: n.tags.filter((_, i) => i !== tagIndex) } : n
    ))
  }, [pushHistory])

  // ── Save ─────────────────────────────────────────────────
  const handleSave = useCallback(async () => {
    if (savingRef.current) return
    savingRef.current = true
    setSaveState('saving')
    // F13: persist viewBox
    const seqAtStart = editSeqRef.current
    const mapData = { nodes, connections, zones, view: { ...viewBox }, base_revision: revisionRef.current }
    try {
      const result = await onSave(mapData)
      if (Number.isInteger(result?.revision)) revisionRef.current = result.revision
      setLastSavedAt(Date.now())
      setSaveState('saved')
      if (editSeqRef.current === seqAtStart) setDirtyState(false)
    } catch (err) {
      const conflict = err?.response?.status === 409
      setSaveState(conflict ? 'conflict' : 'error')
      toast.error(err?.response?.data?.detail || (err?.response ? 'Failed to save attack map' : 'Could not reach METIS. The attack map was not saved.'))
      // Leave isDirty=true so the unsaved-changes guard still protects the user
    } finally {
      savingRef.current = false
    }
  }, [nodes, connections, zones, viewBox, onSave])

  // Someone else saved this map first: load their version, discarding local edits.
  const handleReload = useCallback(async () => {
    if (!onReload) return
    const ok = await confirm({
      title: 'Reload the latest attack map?',
      message: 'The map was changed after you opened it. Reloading shows the latest version and discards the changes you made here.',
      severity: 'warning', confirmLabel: 'Reload', cancelLabel: 'Keep my view',
    })
    if (!ok) return
    try {
      await onReload()
    } catch {
      toast.error('Could not reload the attack map. Try again.')
    }
  }, [onReload, confirm])

  // PR B: relative time helper for the status pill
  const fmtAgo = useCallback((ts) => {
    if (!ts) return ''
    const sec = Math.floor((Date.now() - ts) / 1000)
    if (sec < 5) return 'just now'
    if (sec < 60) return `${sec}s ago`
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`
    return `${Math.floor(sec / 3600)}h ago`
  }, [])

  // ── Export to PNG ────────────────────────────────────────
  const exportToPng = useCallback(() => {
    const svg = svgRef.current
    if (!svg) return
    const clone = svg.cloneNode(true)
    const pad = 40
    let minX = 0, minY = 0, expW = 1200, expH = 800
    const ns = nodesRef.current || []
    const zs = zonesRef.current || []
    if (ns.length > 0 || zs.length > 0) {
      const xs = [
        ...ns.map(n => n.x),
        ...ns.map(n => n.x + NODE_SIZE),
        ...zs.map(z => z.x),
        ...zs.map(z => z.x + (z.w || 0)),
      ]
      const ys = [
        ...ns.map(n => n.y),
        ...ns.map(n => n.y + NODE_SIZE + 40),
        ...zs.map(z => z.y),
        ...zs.map(z => z.y + (z.h || 0)),
      ]
      minX = Math.min(...xs) - pad
      minY = Math.min(...ys) - pad
      expW = Math.max(...xs) - minX + pad
      expH = Math.max(...ys) - minY + pad
    }
    clone.setAttribute('viewBox', `${minX} ${minY} ${expW} ${expH}`)
    clone.setAttribute('width', expW * 2)
    clone.setAttribute('height', expH * 2)
    clone.style.backgroundColor = '#0d0d0d'
    const svgData = new XMLSerializer().serializeToString(clone)
    const blob = new Blob([svgData], { type: 'image/svg+xml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const img = new Image()
    img.onload = () => {
      const canvas = document.createElement('canvas')
      canvas.width = expW * 2
      canvas.height = expH * 2
      const ctx = canvas.getContext('2d')
      ctx.fillStyle = '#0d0d0d'
      ctx.fillRect(0, 0, canvas.width, canvas.height)
      ctx.drawImage(img, 0, 0)
      URL.revokeObjectURL(url)
      canvas.toBlob(pngBlob => {
        if (!pngBlob) return
        const a = document.createElement('a')
        a.href = URL.createObjectURL(pngBlob)
        a.download = `attack-map-${investigationId || 'export'}.png`
        a.click()
        URL.revokeObjectURL(a.href)
        toast.success('Attack map exported as PNG')
      }, 'image/png')
    }
    img.src = url
  }, [investigationId])

  // ── Keyboard shortcuts ───────────────────────────────────
  useEffect(() => {
    if (readOnly) return
    const handler = (e) => {
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') return
      if (e.key === 'Delete' || e.key === 'Backspace') {
        if (selectedNode) { deleteNode(selectedNode); e.preventDefault() }
        else if (selectedConnection) { deleteConnection(selectedConnection); e.preventDefault() }
        else if (selectedZone) { deleteZone(selectedZone); e.preventDefault() }
      }
      if (e.key === 'Escape') {
        setConnecting(null)
        setConnectHoverTarget(null)
        connectStartRef.current = null
        setSelectedNode(null)
        setSelectedConnection(null)
        setSelectedZone(null)
        setToolMode('select')
        setContextMenu(null)
        setDrawingZone(null)
        zoneDrawStart.current = null
      }
      if (!e.ctrlKey && !e.metaKey && !e.altKey) {
        const key = e.key.toLowerCase()
        if (key === 's') { e.preventDefault(); setToolMode('select') }
        if (key === 'c') { e.preventDefault(); setToolMode('connect') }
        if (key === 'd') { e.preventDefault(); setToolMode('delete') }
        if (key === 'z') { e.preventDefault(); setToolMode('zone') }
      }
      if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); handleSave() }
      if ((e.ctrlKey || e.metaKey) && e.key === 'z' && !e.shiftKey) { e.preventDefault(); undo() }
      if ((e.ctrlKey || e.metaKey) && (e.key === 'y' || (e.key === 'z' && e.shiftKey))) { e.preventDefault(); redo() }
      if ((e.ctrlKey || e.metaKey) && e.key === 'd') { e.preventDefault(); if (selectedNode) duplicateNode(selectedNode) }
      if ((e.ctrlKey || e.metaKey) && e.key === 'f') { e.preventDefault(); setSearchOpen(true) }
      if (e.key === '?' && !e.ctrlKey && !e.metaKey) { e.preventDefault(); setShowShortcuts(true) }
      if ((e.ctrlKey || e.metaKey) && e.key === 'l' && selectedNode) { e.preventDefault(); toggleNodeLock(selectedNode) }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [readOnly, selectedNode, selectedConnection, selectedZone, deleteNode, deleteConnection, deleteZone, handleSave, undo, redo, duplicateNode, toggleNodeLock, setToolMode])

  // ── Unsaved changes guard ────────────────────────────────
  useEffect(() => {
    if (!isDirty) return
    const handler = (e) => { e.preventDefault(); e.returnValue = '' }
    window.addEventListener('beforeunload', handler)
    return () => window.removeEventListener('beforeunload', handler)
  }, [isDirty])

  // PR B: debounced auto-save. Each edit resets the timer; save fires after 3s of idleness.
  useEffect(() => {
    if (readOnly || !autoSaveEnabled || !isDirty || saveState === 'conflict') return undefined
    if (autoSaveTimerRef.current) clearTimeout(autoSaveTimerRef.current)
    autoSaveTimerRef.current = setTimeout(() => {
      handleSave()
    }, 3000)
    return () => {
      if (autoSaveTimerRef.current) {
        clearTimeout(autoSaveTimerRef.current)
        autoSaveTimerRef.current = null
      }
    }
  }, [isDirty, autoSaveEnabled, readOnly, handleSave, saveState])

  // PR B: keep "Saved Xs ago" label fresh
  useEffect(() => {
    if (saveState !== 'saved' || !lastSavedAt) return undefined
    const id = setInterval(() => setSavedTick(t => t + 1), 15000)
    return () => clearInterval(id)
  }, [saveState, lastSavedAt])

  // ── Connection renderer ──────────────────────────────────
  const renderConnection = (conn) => {
    const fromNode = nodes.find(n => n.id === conn.from)
    const toNode = nodes.find(n => n.id === conn.to)
    if (!fromNode || !toNode) return null

    const h = NODE_SIZE / 2
    const dx = toNode.x - fromNode.x
    const dy = toNode.y - fromNode.y
    const length = Math.hypot(dx, dy) || 1
    const ux = dx / length, uy = dy / length
    const x1 = fromNode.x + h + ux * h
    const y1 = fromNode.y + h + uy * h
    const x2 = toNode.x + h - ux * (h + 8)
    const y2 = toNode.y + h - uy * (h + 8)

    const colorObj = ARROW_COLORS.find(c => c.value === conn.color) || ARROW_COLORS[0]
    const isSelected = selectedConnection === conn.id

    const siblings = connections.filter(c => (c.from === conn.from && c.to === conn.to) || (c.from === conn.to && c.to === conn.from))
    const offset = (siblings.findIndex(c => c.id === conn.id) - (siblings.length - 1) / 2) * 40 * (conn.from < conn.to ? 1 : -1)
    const cx = (x1 + x2) / 2 - uy * offset
    const cy = (y1 + y2) / 2 + ux * offset
    const mx = (x1 + 2 * cx + x2) / 4
    const my = (y1 + 2 * cy + y2) / 4
    const path = `M ${x1} ${y1} Q ${cx} ${cy} ${x2} ${y2}`
    const status = { observed: 'Observed', analyst_assessed: 'Analyst-assessed', unverified: 'Unverified' }[conn.evidence_status] || 'Unverified'
    const caption = `${conn.step ? `${conn.step}. ` : ''}${conn.label || 'Connection'} [${status}]`

    return (
      <g key={conn.id}
        onClick={(e) => { e.stopPropagation(); if (!readOnly) { setSelectedConnection(conn.id); setSelectedNode(null); setSelectedZone(null) } }}
        onContextMenu={(e) => handleConnectionContextMenu(e, conn.id)}
      >
        <path d={path} fill="none" stroke="transparent" strokeWidth={12} style={{ cursor: readOnly ? 'default' : 'pointer' }} />
        <path d={path} fill="none" stroke={colorObj.stroke} strokeWidth={isSelected ? 3 : 2} markerEnd={`url(#${colorObj.marker})`} markerStart={conn.bidirectional ? `url(#${colorObj.markerRev})` : undefined} strokeDasharray={conn.evidence_status === 'observed' ? undefined : conn.evidence_status === 'analyst_assessed' ? '8 4' : '2 4'} style={{ cursor: readOnly ? 'default' : 'pointer', pointerEvents: 'none' }} />
        {caption && (
          <g>
            <rect x={mx - caption.length * 3.5 - 4} y={my - 10} width={caption.length * 7 + 8} height={16} rx={3} fill="rgba(0,0,0,0.7)" />
            <text x={mx} y={my + 1} textAnchor="middle" fontSize={10} fill="#e2e8f0" style={{ pointerEvents: 'none' }}>{caption}</text>
          </g>
        )}
      </g>
    )
  }

  const selectedNodeData = nodes.find(n => n.id === selectedNode)

  return (
    <div className="flex flex-col h-full" tabIndex={-1}>
      {/* Toolbar */}
      {!readOnly && (
        <div className="flex items-center gap-2 p-3 bg-[#111] border-b border-[#2a2a2a] flex-wrap">
          <details className="relative">
            <summary className="cursor-pointer list-none px-3 py-1.5 rounded text-xs font-medium bg-teal-700 text-white">+ Add</summary>
            <div className="absolute z-30 left-0 top-full mt-1 p-1 rounded bg-[#1a1a1a] border border-[#444] shadow-xl flex flex-col gap-1 min-w-[180px]" onClick={e => { if (e.target.closest('button')) e.currentTarget.parentElement.open = false }}>
          <button onClick={() => openWorkspacePanel(showPalette ? null : 'palette')} className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${showPalette ? 'bg-teal-600 text-white' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
            <FiPlus size={13} /> Add Device
          </button>
          <button onClick={() => openWorkspacePanel(showIpamSearch ? null : 'ipam')} title="Search and add devices from IPAM" className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${showIpamSearch ? 'bg-teal-600 text-white' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
            <FiServer size={13} /> From IPAM
          </button>
          <button onClick={() => openWorkspacePanel(showSuggestions ? null : 'suggestions')} className={`px-3 py-1.5 rounded text-xs font-medium ${showSuggestions ? 'bg-teal-600 text-white' : 'bg-[#2a2a2a] text-gray-300'}`}>From case / AI</button>
          <button onClick={() => openWorkspacePanel(showActivity ? null : 'activity')} className={`px-3 py-1.5 rounded text-xs font-medium ${showActivity ? 'bg-teal-600 text-white' : 'bg-[#2a2a2a] text-gray-300'}`}>Security Onion activity</button>
            </div>
          </details>
          <div className="w-px h-6 bg-[#333]" />
          <button onClick={() => setToolMode('select')} className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${mode === 'select' ? 'bg-blue-600 text-white' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
            <FiMove size={13} /> Select
          </button>
          <button onClick={() => setToolMode('connect')} className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${mode === 'connect' ? 'bg-blue-600 text-white' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
            <FiLink size={13} /> Connect
          </button>
          <button onClick={() => setToolMode('delete')} className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${mode === 'delete' ? 'bg-red-600 text-white' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
            <FiTrash2 size={13} /> Delete
          </button>
          <button onClick={() => setToolMode('zone')} title="Draw a labeled zone box around devices" className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${mode === 'zone' ? 'bg-purple-600 text-white' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
            <FiSquare size={13} /> Zone
          </button>
          {mode === 'zone' && (
            <>
              <span className="text-xs text-gray-400">Color:</span>
              <select value={zoneColor} onChange={e => setZoneColor(e.target.value)} className="bg-[#2a2a2a] border border-[#3a3a3a] text-gray-200 rounded px-2 py-1 text-xs">
                {ZONE_COLORS.map(c => <option key={c.value} value={c.value}>{c.label}</option>)}
              </select>
              <span className="text-[10px] text-gray-500">Click & drag on the canvas to draw a zone.</span>
            </>
          )}
          {mode === 'connect' && (
            <>
              <div className="w-px h-6 bg-[#333]" />
              <span className="text-xs text-gray-400">Arrow:</span>
              <select value={connectionColor} onChange={e => setConnectionColor(e.target.value)} className="bg-[#2a2a2a] border border-[#3a3a3a] text-gray-200 rounded px-2 py-1 text-xs">
                {ARROW_COLORS.map(c => <option key={c.value} value={c.value}>{c.label}</option>)}
              </select>
              <input type="text" placeholder="Arrow label..." value={connectionLabel} onChange={e => setConnectionLabel(e.target.value)} className="bg-[#2a2a2a] border border-[#3a3a3a] text-gray-200 rounded px-2 py-1 text-xs w-28" />
              <div className="w-px h-6 bg-[#333]" />
              <span className="text-xs text-gray-400">Presets:</span>
              <div className="flex flex-wrap gap-1">
                {CONNECTION_PRESETS.map(p => (
                  <button key={p.label} onClick={() => { setConnectionColor(p.color); setConnectionLabel(p.label) }} className="px-2 py-0.5 rounded text-[10px] bg-[#2a2a2a] text-gray-400 hover:bg-[#333] hover:text-gray-200 border border-[#3a3a3a]">
                    {p.label}
                  </button>
                ))}
              </div>
              {connecting && (
                <span className="text-[10px] text-cyan-300 bg-cyan-500/10 border border-cyan-500/30 rounded px-2 py-1">
                  From: {nodes.find(n => n.id === connecting)?.label || 'selected node'} → Choose a destination on the map. Press Esc to cancel.
                </span>
              )}
              {!connecting && <span className="text-[10px] text-gray-400">Choose a source node, then a destination.</span>}
            </>
          )}
          <div className="w-px h-6 bg-[#333]" />
          {/* Undo / Redo */}
          <button onClick={undo} disabled={!canUndo} title="Undo (Ctrl+Z)" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333] disabled:opacity-30 disabled:cursor-not-allowed">
            <FiRotateCcw size={13} />
          </button>
          <button onClick={redo} disabled={!canRedo} title="Redo (Ctrl+Y)" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333] disabled:opacity-30 disabled:cursor-not-allowed">
            <FiRotateCw size={13} />
          </button>
          <div className="w-px h-6 bg-[#333]" />
          {/* Zoom / View */}
          <button onClick={zoomIn} title="Zoom In" aria-label="Zoom in" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333]">
            <FiZoomIn size={13} />
          </button>
          <button onClick={zoomOut} title="Zoom Out" aria-label="Zoom out" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333]">
            <FiZoomOut size={13} />
          </button>
          <span className="text-xs text-gray-400" title="Zoom relative to the default canvas width">{Math.round(120000 / viewBox.w)}%</span>
          <button onClick={fitToView} title="Fit map to view" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333] flex items-center gap-1">
            <FiMaximize2 size={13} /> Fit map
          </button>
          <details className="relative">
            <summary className="cursor-pointer list-none px-3 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300">Layout</summary>
            <div className="absolute z-30 left-0 top-full mt-1 p-1 rounded bg-[#1a1a1a] border border-[#444] shadow-xl flex flex-col gap-1 min-w-[180px]" onClick={e => { if (e.target.closest('button')) e.currentTarget.parentElement.open = false }}>
          <button onClick={() => arrangeNodes()} title="Arrange unlocked nodes in a grid" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333]">Arrange</button>
          <button onClick={() => arrangeNodes(true)} title="Align unlocked nodes horizontally" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333]">Align</button>
          <button onClick={() => setSnapToGrid(s => !s)} title="Snap to Grid" className={`px-2 py-1.5 rounded text-xs flex items-center gap-1 ${snapToGrid ? 'bg-blue-600 text-white' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
            <FiGrid size={13} /> Snap to grid {snapToGrid ? 'on' : 'off'}
          </button>
          <button onClick={() => setColorByLocation(v => !v)} title="Color devices by network location" className={`px-2 py-1.5 rounded text-xs flex items-center gap-1 ${colorByLocation ? 'bg-blue-600 text-white' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
            <FiLayers size={13} /> Color by location
          </button>
            </div>
          </details>
          <button onClick={() => setSearchOpen(o => !o)} title="Find in map (Ctrl+F)" className={`px-2 py-1.5 rounded text-xs flex items-center gap-1 ${searchOpen ? 'bg-blue-600 text-white' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
            <FiSearch size={13} /> Find
          </button>
          <button onClick={() => setShowShortcuts(true)} title="Keyboard shortcuts (?)" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333]">
            <FiHelpCircle size={13} />
          </button>
          {/* Right side: export, save, close */}
          <div className="ml-auto flex items-center gap-2">
            {/* PR B: save status pill */}
            {(() => {
              if (saveState === 'saving') {
                return (
                  <span className="px-2 py-1 rounded text-[11px] font-medium bg-blue-500/15 text-blue-300 border border-blue-500/40 flex items-center gap-1.5">
                    <FiRefreshCw size={11} className="animate-spin" /> Saving…
                  </span>
                )
              }
              if (saveState === 'conflict') {
                return (
                  <button
                    onClick={handleReload}
                    title="Someone else saved this map after you opened it. Your changes here were not saved."
                    className="px-2 py-1 rounded text-[11px] font-medium bg-red-500/15 text-red-300 border border-red-500/40 hover:bg-red-500/25"
                  >
                    Changed elsewhere — reload latest
                  </button>
                )
              }
              if (saveState === 'error') {
                return (
                  <button
                    onClick={handleSave}
                    title="Click to retry"
                    className="px-2 py-1 rounded text-[11px] font-medium bg-red-500/15 text-red-300 border border-red-500/40 hover:bg-red-500/25"
                  >
                    Save failed — retry
                  </button>
                )
              }
              if (isDirty) {
                return (
                  <span className="px-2 py-1 rounded text-[11px] font-medium bg-amber-500/15 text-amber-300 border border-amber-500/40">
                    Unsaved changes
                  </span>
                )
              }
              if (lastSavedAt) {
                return (
                  <span className="px-2 py-1 rounded text-[11px] font-medium bg-[#2a2a2a] text-gray-400 border border-[#333]">
                    Saved {fmtAgo(lastSavedAt)}
                  </span>
                )
              }
              return null
            })()}
            {/* PR B: auto-save toggle */}
            <button
              onClick={() => setAutoSaveEnabled(v => !v)}
              title={autoSaveEnabled ? 'Auto-save is on (saves 3s after you stop editing). Click to disable.' : 'Auto-save is off. Click to enable.'}
              className={`px-2 py-1 rounded text-[11px] font-medium border ${autoSaveEnabled ? 'bg-teal-500/15 text-teal-300 border-teal-500/40' : 'bg-[#2a2a2a] text-gray-400 border-[#333] hover:bg-[#333]'}`}
            >
              Auto-save {autoSaveEnabled ? 'on' : 'off'}
            </button>
            <button onClick={exportToPng} title="Export as PNG" className="px-3 py-1.5 rounded text-xs font-medium bg-[#2a2a2a] text-gray-300 hover:bg-[#333] flex items-center gap-1.5">
              <FiDownload size={13} /> Export
            </button>
            <button onClick={handleSave} disabled={saveState === 'saving' || saveState === 'conflict'} className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${isDirty ? 'bg-teal-600 text-white ring-2 ring-teal-400/50' : 'bg-teal-600/60 text-teal-100'} hover:bg-teal-500 disabled:opacity-60 disabled:cursor-not-allowed`}>
              <FiSave size={13} /> Save{isDirty ? ' •' : ''}
            </button>
            <button onClick={async () => {
              if (isDirty) {
                const ok = await confirm({ title: 'Unsaved changes', message: 'You have unsaved changes. Close without saving?', severity: 'warning', confirmLabel: 'Close', cancelLabel: 'Keep editing' })
                if (!ok) return
              }
              onClose()
            }} className="px-3 py-1.5 rounded text-xs font-medium bg-[#2a2a2a] text-gray-300 hover:bg-[#333] flex items-center gap-1.5">
              <FiX size={13} /> Close
            </button>
          </div>
        </div>
      )}

      {/* Read-only toolbar (zoom + export only) */}
      {readOnly && (
        <div className="flex items-center gap-2 p-2 bg-[#111] border-b border-[#2a2a2a]">
          <button onClick={zoomIn} title="Zoom In" aria-label="Zoom in" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333]"><FiZoomIn size={13} /></button>
          <button onClick={zoomOut} title="Zoom Out" aria-label="Zoom out" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333]"><FiZoomOut size={13} /></button>
          <span className="text-xs text-gray-400" title="Zoom relative to the default canvas width">{Math.round(120000 / viewBox.w)}%</span>
          <button onClick={fitToView} title="Fit map to view" className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333] flex items-center gap-1"><FiMaximize2 size={13} /> Fit map</button>
          <button onClick={() => setSearchOpen(o => !o)} className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333] flex items-center gap-1"><FiSearch size={13} /> Find</button>
          <span className="text-[10px] text-gray-400 ml-1">Ctrl + scroll to zoom · Drag empty canvas to pan</span>
          <div className="ml-auto flex items-center gap-2">
            {onEdit && (
              <button onClick={onEdit} className="px-3 py-1.5 rounded text-xs font-medium bg-teal-600 text-white hover:bg-teal-500 flex items-center gap-1.5"><FiEdit size={13} /> Edit</button>
            )}
            <button onClick={exportToPng} title="Export as PNG" className="px-3 py-1.5 rounded text-xs font-medium bg-[#2a2a2a] text-gray-300 hover:bg-[#333] flex items-center gap-1.5"><FiDownload size={13} /> Export</button>
          </div>
        </div>
      )}

      {sidebarPortal && createPortal(<>
      {(showPalette || showIpamSearch || showSuggestions || showActivity) && <div className="flex items-center justify-between p-3 border-b border-[#333] text-sm font-semibold text-gray-200">
        <span>{showPalette ? 'Add device' : showIpamSearch ? 'Add from IPAM' : showSuggestions ? 'Case and AI suggestions' : 'Security Onion activity'}</span>
        <button aria-label="Close panel" onClick={() => openWorkspacePanel(null)} className="p-1 text-gray-400 hover:text-white"><FiX size={15} /></button>
      </div>}
      {showSuggestions && !readOnly && (
        <AttackMapSuggestions investigationId={investigationId} onClose={() => setShowSuggestions(false)} onAdd={addCaseCandidates} />
      )}
      {showActivity && !readOnly && (
        <AttackMapActivity nodes={nodes} onClose={() => setShowActivity(false)} onAdd={observation => {
          pushHistory()
          const id = typeof crypto !== 'undefined' && crypto.randomUUID ? `conn_${crypto.randomUUID()}` : `conn_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
          setConnections(prev => [...prev, { id, color: 'blue', ...observation }])
          toast.success('Observed activity added to the map')
        }} />
      )}
      {/* Device Palette */}
      {showPalette && !readOnly && (
        <div className="flex flex-wrap gap-2 p-3 bg-[#0a0a0a] border-b border-[#2a2a2a]">
          {DEVICE_TYPE_ENTRIES.map(([type, info]) => (
            <button
              key={type}
              onClick={() => addNode(type)}
              className="flex flex-col items-center gap-1 p-2 rounded hover:bg-[#1a1a1a] border border-[#2a2a2a] hover:border-teal-500/50 transition-colors min-w-[72px]"
            >
              <svg width={36} height={36} viewBox="0 0 40 40">
                <DeviceIcon type={type} size={40} />
              </svg>
              <span className="text-[10px] text-gray-400">{info.label}</span>
            </button>
          ))}
        </div>
      )}

      {/* IPAM Search Panel */}
      {showIpamSearch && !readOnly && (
        <div className="bg-[#0a0a0a] border-b border-[#2a2a2a] p-3">
          <div className="flex flex-wrap items-center gap-2 mb-2">
            <div className="relative flex-1 min-w-[200px]">
              <FiSearch className="absolute left-2 top-1/2 -translate-y-1/2 text-gray-500" size={13} />
              <input
                autoFocus
                type="text"
                value={ipamQuery}
                onChange={e => setIpamQuery(e.target.value)}
                placeholder="Search IPAM by IP, hostname, description..."
                className="w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded pl-7 pr-2 py-1.5 text-xs text-gray-200"
              />
            </div>
            <select
              value={ipamFilterLocation}
              onChange={e => setIpamFilterLocation(e.target.value)}
              className="bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1.5 text-xs text-gray-200"
            >
              <option value="">All locations</option>
              {ipamLocations.map(loc => <option key={loc.id || loc.name} value={loc.name}>{loc.name}</option>)}
            </select>
            <select
              value={ipamFilterDeviceType}
              onChange={e => setIpamFilterDeviceType(e.target.value)}
              className="bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1.5 text-xs text-gray-200"
            >
              <option value="">All types</option>
              <option value="server">server</option>
              <option value="router">router</option>
              <option value="switch">switch</option>
              <option value="firewall">firewall</option>
              <option value="workstation">workstation</option>
              <option value="laptop">laptop</option>
              <option value="mobile">mobile</option>
              <option value="database">database</option>
              <option value="ids">IDS/IPS</option>
              <option value="other">other</option>
            </select>
            {ipamSelected.size > 0 && (
              <button
                onClick={() => addIpamEntries(ipamResults.filter(e => ipamSelected.has(e.id)))}
                className="px-3 py-1.5 rounded text-xs font-medium bg-teal-600 text-white hover:bg-teal-500"
              >
                <FiPlus size={11} className="inline mr-1" />Add selected ({ipamSelected.size})
              </button>
            )}
            <button onClick={() => setShowIpamSearch(false)} className="px-2 py-1.5 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333]">
              <FiX size={13} />
            </button>
          </div>
          <div className="rounded border border-[#1f1f1f] divide-y divide-[#1a1a1a]">
            {ipamLoading && <div className="px-3 py-2 text-xs text-gray-500">Searching…</div>}
            {!ipamLoading && ipamResults.length === 0 && (
              <div className="px-3 py-3 text-xs text-gray-500 text-center">No results. Try a different search or filter.</div>
            )}
            {!ipamLoading && ipamResults.map(entry => {
              const checked = ipamSelected.has(entry.id)
              const alreadyOnMap = nodes.some(n => n.ipam?.id === entry.id)
              return (
                <div key={entry.id} className={`flex items-center gap-2 px-2 py-1.5 hover:bg-[#1a1a1a] ${alreadyOnMap ? 'opacity-60' : ''}`}>
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={alreadyOnMap}
                    onChange={e => {
                      setIpamSelected(prev => {
                        const next = new Set(prev)
                        if (e.target.checked) next.add(entry.id); else next.delete(entry.id)
                        return next
                      })
                    }}
                  />
                  <svg width={20} height={20} viewBox="0 0 40 40" className="shrink-0">
                    <DeviceIcon type={mapIpamTypeToNodeType(entry.device_type)} size={40} />
                  </svg>
                  <div className="flex-1 min-w-0 grid grid-cols-2 gap-1 items-center">
                    <div className="truncate text-xs text-gray-200 font-medium" title={entry.system_name || entry.network}>
                      {entry.system_name || <span className="text-gray-500 italic">no hostname</span>}
                    </div>
                    <div className="truncate text-xs text-gray-400" title={entry.network}>{entry.network}</div>
                    <div className="truncate text-[10px] text-gray-500">{entry.network_location}</div>
                    <div className="truncate text-[10px] text-gray-500">{entry.device_type || '—'}</div>
                    <div className="col-span-2 truncate text-[10px] text-gray-500">
                      {entry.has_elastic && <span className="px-1.5 py-0.5 rounded bg-emerald-600/20 text-emerald-400 mr-1">ES</span>}
                      {entry.has_hx && <span className="px-1.5 py-0.5 rounded bg-amber-600/20 text-amber-400">HX</span>}
                    </div>
                  </div>
                  <button
                    disabled={alreadyOnMap}
                    onClick={() => addIpamEntries([entry])}
                    title={alreadyOnMap ? 'Already on map' : 'Add to map'}
                    className="px-2 py-1 rounded text-[11px] bg-teal-600/20 text-teal-300 hover:bg-teal-600/30 disabled:opacity-30 disabled:cursor-not-allowed"
                  >
                    <FiPlus size={11} />
                  </button>
                </div>
              )
            })}
          </div>
        </div>
      )}
      </>, sidebarPortal)}

      {/* Find-in-map bar */}
      {searchOpen && (
        <div className="px-3 py-2 bg-[#0a0a0a] border-b border-[#2a2a2a]">
          <div className="flex items-center gap-2">
          <FiSearch size={13} className="text-gray-500" />
          <input
            autoFocus
            type="text"
            value={searchQuery}
            onChange={e => setSearchQuery(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter' && searchResults[0]) { e.preventDefault(); focusNode(searchResults[0]) }; if (e.key === 'Escape') { setSearchOpen(false); setSearchQuery('') } }}
            placeholder="Find by label, indicator, hostname or tag..."
            className="flex-1 bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1 text-xs text-gray-200"
          />
          <button aria-label="Close search" onClick={() => { setSearchOpen(false); setSearchQuery('') }} className="px-2 py-1 rounded text-xs bg-[#2a2a2a] text-gray-300 hover:bg-[#333]">
            <FiX size={13} />
          </button>
          </div>
          {searchQuery.trim() && <div className="mt-2 max-h-32 overflow-y-auto" aria-live="polite">
            <p className="text-xs text-gray-400 mb-1">{searchResults.length} matching {searchResults.length === 1 ? 'node' : 'nodes'}</p>
            {searchResults.map(node => <button key={node.id} onClick={() => focusNode(node)} className="block w-full text-left px-2 py-1 rounded text-xs text-gray-200 hover:bg-[#333]">
              {node.label || node.id} <span className="text-gray-500">{node.ipam?.network || node.indicator_value || ''}</span>
            </button>)}
          </div>}
        </div>
      )}

      <div className="px-3 py-1 bg-[#111] border-b border-[#2a2a2a] text-[10px] text-gray-400">
        Drag empty canvas to pan · Ctrl + scroll to zoom. Connection legend: solid = observed activity · dashed = analyst-assessed · dotted = unverified. A connection is not proof of an attack.
      </div>
      <div className="flex flex-1 min-h-0 relative" ref={containerRef}>
        {!readOnly && nodes.length === 0 && (
          <div className="absolute left-4 top-4 z-10 rounded border border-teal-700 bg-[#111] p-3 text-xs text-gray-300 max-w-sm">
            <p className="font-semibold text-teal-300">Start your attack map</p>
            <p className="mt-1">Add case suggestions, choose devices from IPAM, or add a node manually. Use Connect to draw relationships, then select an arrow to record its evidence.</p>
            <p className="mt-1 text-gray-400">A map is an analyst view, not proof of an attack path.</p>
          </div>
        )}
        {/* SVG Canvas */}
        <svg
          ref={svgRef}
          className="flex-1 min-w-0 bg-[#0d0d0d]"
          viewBox={`${viewBox.x} ${viewBox.y} ${viewBox.w} ${viewBox.h}`}
          preserveAspectRatio="xMidYMid meet"
          style={{ cursor: isPanning ? 'grabbing' : mode === 'connect' ? 'crosshair' : mode === 'delete' ? 'not-allowed' : mode === 'zone' ? 'crosshair' : 'grab', minHeight: readOnly ? 200 : 500 }}
          onMouseMove={handleMouseMove}
          onMouseDown={handleCanvasMouseDown}
          onMouseUp={(e) => { handleMouseUp(e, null); setIsPanning(false) }}
          onClick={handleSvgClick}
          onContextMenu={handleCanvasContextMenu}
        >
          <ArrowDefs />
          {/* Grid pattern */}
          <defs>
            <pattern id="grid" width="30" height="30" patternUnits="userSpaceOnUse">
              <path d="M 30 0 L 0 0 0 30" fill="none" stroke="#1a1a1a" strokeWidth="0.5" />
            </pattern>
          </defs>
          <rect x={viewBox.x - 5000} y={viewBox.y - 5000} width={viewBox.w + 10000} height={viewBox.h + 10000} fill="url(#grid)" className="bg-grid" />

          {/* Zones (rendered behind connections + nodes) */}
          {zones.map(zone => {
            const colorObj = ZONE_COLORS.find(c => c.value === zone.color) || ZONE_COLORS[0]
            const isSelected = selectedZone === zone.id
            const isInlineEditingLabel = inlineEdit?.zoneId === zone.id
            return (
              <g key={zone.id}>
                {/* Body — click-through so devices inside remain interactive */}
                <rect
                  x={zone.x}
                  y={zone.y}
                  width={zone.w}
                  height={zone.h}
                  rx={6}
                  fill={colorObj.fill}
                  stroke={colorObj.stroke}
                  strokeWidth={isSelected ? 2.5 : 1.5}
                  strokeDasharray={isSelected ? undefined : '6 4'}
                  style={{ pointerEvents: 'none' }}
                />
                {/* Header strip — grabbable for moving the zone, click to select */}
                <g
                  style={{ cursor: readOnly ? 'default' : 'grab' }}
                  onMouseDown={(e) => {
                    if (readOnly) return
                    if (e.button !== 0) return
                    if (zone.locked) {
                      e.stopPropagation()
                      setSelectedZone(zone.id); setSelectedNode(null); setSelectedConnection(null)
                      return
                    }
                    e.stopPropagation()
                    deferPushHistory()
                    dragMovedRef.current = false
                    const p = clientToSvg(e.clientX, e.clientY)
                    zoneDragRef.current = {
                      id: zone.id, mode: 'move',
                      startX: p.x, startY: p.y,
                      origX: zone.x, origY: zone.y,
                      origW: zone.w, origH: zone.h,
                    }
                    setSelectedZone(zone.id)
                    setSelectedNode(null)
                    setSelectedConnection(null)
                  }}
                  onDoubleClick={(e) => {
                    if (readOnly) return
                    e.stopPropagation()
                    setInlineEdit({ zoneId: zone.id, field: 'label' })
                    setInlineEditValue(zone.label || '')
                  }}
                  onClick={(e) => { e.stopPropagation(); if (!readOnly) { setSelectedZone(zone.id); setSelectedNode(null); setSelectedConnection(null) } }}
                  onContextMenu={(e) => {
                    if (readOnly) return
                    e.preventDefault(); e.stopPropagation()
                    setSelectedZone(zone.id); setSelectedNode(null); setSelectedConnection(null)
                    setContextMenu({ x: e.clientX, y: e.clientY, type: 'zone', targetId: zone.id })
                  }}
                >
                  <rect
                    x={zone.x}
                    y={zone.y}
                    width={zone.w}
                    height={ZONE_HEADER_H}
                    rx={6}
                    fill={colorObj.stroke}
                    opacity={isSelected ? 0.55 : 0.35}
                  />
                  {isInlineEditingLabel ? (
                    <foreignObject x={zone.x + 6} y={zone.y + 2} width={zone.w - 12} height={ZONE_HEADER_H - 4}>
                      <input
                        autoFocus
                        type="text"
                        value={inlineEditValue}
                        onChange={e => setInlineEditValue(e.target.value)}
                        onBlur={() => { pushHistory(); updateZone(zone.id, { label: inlineEditValue }); setInlineEdit(null) }}
                        onKeyDown={e => {
                          if (e.key === 'Enter') { pushHistory(); updateZone(zone.id, { label: inlineEditValue }); setInlineEdit(null) }
                          if (e.key === 'Escape') setInlineEdit(null)
                        }}
                        onMouseDown={e => e.stopPropagation()}
                        className="w-full bg-[#1a1a1a] border border-teal-500 rounded px-1 py-0 text-xs text-gray-100 outline-none"
                        style={{ fontSize: 12 }}
                      />
                    </foreignObject>
                  ) : (
                    <text
                      x={zone.x + 8}
                      y={zone.y + ZONE_HEADER_H - 7}
                      fontSize={12}
                      fontWeight={600}
                      fill="#f8fafc"
                      style={{ pointerEvents: 'none', userSelect: 'none' }}
                    >
                      {zone.label || 'Zone'}
                    </text>
                  )}
                </g>
                {/* Resize handle (bottom-right) — only when selected and editable */}
                {isSelected && !readOnly && !zone.locked && (
                  <rect
                    x={zone.x + zone.w - 10}
                    y={zone.y + zone.h - 10}
                    width={10}
                    height={10}
                    fill={colorObj.stroke}
                    style={{ cursor: 'nwse-resize' }}
                    onMouseDown={(e) => {
                      if (e.button !== 0) return
                      if (zone.locked) return
                      e.stopPropagation()
                      deferPushHistory()
                      dragMovedRef.current = false
                      const p = clientToSvg(e.clientX, e.clientY)
                      zoneDragRef.current = {
                        id: zone.id, mode: 'resize',
                        startX: p.x, startY: p.y,
                        origX: zone.x, origY: zone.y,
                        origW: zone.w, origH: zone.h,
                      }
                    }}
                  />
                )}
              </g>
            )
          })}

          {/* Zone being drawn */}
          {drawingZone && (() => {
            const colorObj = ZONE_COLORS.find(c => c.value === zoneColor) || ZONE_COLORS[0]
            return (
              <rect
                x={drawingZone.x}
                y={drawingZone.y}
                width={drawingZone.w}
                height={drawingZone.h}
                rx={6}
                fill={colorObj.fill}
                stroke={colorObj.stroke}
                strokeWidth={2}
                strokeDasharray="4 3"
                style={{ pointerEvents: 'none' }}
              />
            )
          })()}

          {/* Connections */}
          {connections.map(renderConnection)}

          {/* Connecting line preview — B1 fix: follows mouse cursor */}
          {connecting && (() => {
            const srcNode = nodes.find(n => n.id === connecting)
            if (!srcNode) return null
            return (
              <line
                x1={srcNode.x + NODE_SIZE / 2}
                y1={srcNode.y + NODE_SIZE / 2}
                x2={mousePos.x}
                y2={mousePos.y}
                stroke="#38bdf8"
                strokeWidth={1.5}
                strokeDasharray="6 3"
                className="pointer-events-none"
                opacity={0.7}
              />
            )
          })()}

          {/* Nodes */}
          {nodes.map(node => {
            const isSelected = selectedNode === node.id
            const isConnectSource = connecting === node.id
            const isConnectCandidate = Boolean(connecting && connecting !== node.id)
            const isConnectHover = connectHoverTarget === node.id
            const locColor = colorByLocation && node.ipam?.network_location ? colorForLocation(node.ipam.network_location) : null
            return (
              <g
                key={node.id}
                transform={`translate(${node.x}, ${node.y})`}
                onMouseDown={(e) => handleMouseDown(e, node)}
                onMouseUp={(e) => handleMouseUp(e, node.id)}
                onContextMenu={(e) => handleNodeContextMenu(e, node)}
                onMouseEnter={(e) => {
                  if (hoverTimerRef.current) clearTimeout(hoverTimerRef.current)
                  hoverTimerRef.current = setTimeout(() => {
                    setHoverNode(node.id)
                    setHoverPos({ x: e.clientX, y: e.clientY })
                  }, 200)
                  if (connecting && connecting !== node.id) {
                    setConnectHoverTarget(node.id)
                  }
                }}
                onMouseLeave={() => {
                  if (hoverTimerRef.current) clearTimeout(hoverTimerRef.current)
                  hoverTimerRef.current = setTimeout(() => setHoverNode(null), 100)
                  if (connectHoverTarget === node.id) {
                    setConnectHoverTarget(null)
                  }
                }}
                style={{ cursor: node.locked ? 'not-allowed' : (mode === 'connect' ? 'crosshair' : mode === 'delete' ? 'pointer' : 'grab') }}
              >
                {/* Color-by-location backing circle */}
                {locColor && (
                  <circle cx={NODE_SIZE / 2} cy={NODE_SIZE / 2} r={NODE_SIZE / 2 + 4} fill={locColor} opacity={0.18} />
                )}
                {isConnectCandidate && (
                  <circle
                    cx={NODE_SIZE / 2}
                    cy={NODE_SIZE / 2}
                    r={NODE_SIZE / 2 + (isConnectHover ? 7 : 5)}
                    fill="none"
                    stroke={isConnectHover ? '#22d3ee' : '#0891b2'}
                    strokeWidth={isConnectHover ? 2.5 : 1.8}
                    strokeDasharray="4 3"
                    opacity={isConnectHover ? 0.95 : 0.6}
                  />
                )}
                {isConnectSource && (
                  <circle cx={NODE_SIZE / 2} cy={NODE_SIZE / 2} r={NODE_SIZE / 2 + 6} fill="none" stroke="#22d3ee" strokeWidth={2.2} />
                )}
                {/* Selection highlight */}
                {isSelected && (
                  <rect x={-4} y={-4} width={NODE_SIZE + 8} height={NODE_SIZE + 8} rx={6} fill="none" stroke="#38bdf8" strokeWidth={2} strokeDasharray="4 2" />
                )}
                {/* Device icon */}
                <DeviceIcon type={node.type} size={NODE_SIZE} />
                {/* IPAM-link badge */}
                {node.ipam && (
                  <g transform={`translate(${NODE_SIZE - 4}, -4)`}>
                    <circle r={6} fill="#0d9488" stroke="#0f0f0f" strokeWidth={1.5} />
                    <text textAnchor="middle" y={3} fontSize={8} fill="#fff" style={{ pointerEvents: 'none', userSelect: 'none' }}>i</text>
                  </g>
                )}
                {/* Lock badge */}
                {node.locked && (
                  <g transform={`translate(-4, -4)`}>
                    <circle r={6} fill="#374151" stroke="#0f0f0f" strokeWidth={1.5} />
                    <text textAnchor="middle" y={3} fontSize={8} fill="#fff" style={{ pointerEvents: 'none', userSelect: 'none' }}>🔒</text>
                  </g>
                )}
                {/* Label or inline editor */}
                {inlineEdit?.nodeId === node.id ? (
                  <foreignObject x={-30} y={NODE_SIZE + 2} width={NODE_SIZE + 60} height={22}>
                    <input
                      autoFocus
                      type="text"
                      value={inlineEditValue}
                      onChange={e => setInlineEditValue(e.target.value)}
                      onBlur={commitInlineEdit}
                      onKeyDown={e => { if (e.key === 'Enter') commitInlineEdit(); if (e.key === 'Escape') setInlineEdit(null) }}
                      className="w-full bg-[#1a1a1a] border border-teal-500 rounded px-1 py-0 text-xs text-gray-200 text-center outline-none"
                      style={{ fontSize: 11 }}
                    />
                  </foreignObject>
                ) : (
                  <text
                    x={NODE_SIZE / 2}
                    y={NODE_SIZE + 14}
                    textAnchor="middle"
                    fontSize={11}
                    fontWeight={500}
                    fill="#e2e8f0"
                    style={{ pointerEvents: 'none', userSelect: 'none' }}
                  >
                    {node.label}
                  </text>
                )}
                {/* IP under label for IPAM-linked nodes */}
                {node.ipam?.network && (
                  <text
                    x={NODE_SIZE / 2}
                    y={NODE_SIZE + 25}
                    textAnchor="middle"
                    fontSize={9}
                    fill="#94a3b8"
                    style={{ pointerEvents: 'none', userSelect: 'none' }}
                  >
                    {node.ipam.network}
                  </text>
                )}
                {/* Tags */}
                {(node.tags || []).map((tag, i) => (
                  <g key={i} transform={`translate(${NODE_SIZE / 2}, ${NODE_SIZE + (node.ipam?.network ? 38 : 26) + i * 16})`}>
                    <rect x={-tag.length * 3.2 - 6} y={-8} width={tag.length * 6.4 + 12} height={14} rx={7} fill="rgba(20,184,166,0.2)" stroke="#14b8a6" strokeWidth={0.5} />
                    <text textAnchor="middle" y={3} fontSize={9} fill="#5eead4" style={{ pointerEvents: 'none' }}>{tag}</text>
                  </g>
                ))}
              </g>
            )
          })}
        </svg>

        <div className="absolute left-3 bottom-3 z-10 rounded border border-[#444] bg-[#111] p-1 shadow-lg">
          <button type="button" className="text-xs text-gray-300 px-1 py-1" aria-expanded={showMinimap} onClick={() => setShowMinimap(value => !value)}>
            {showMinimap ? 'Hide overview' : 'Show overview'}
          </button>
          {showMinimap && <AttackMapMinimap nodes={nodes} zones={zones} viewBox={viewBox}
            onNavigate={(x, y) => setViewBox(vb => ({ ...vb, x: x - vb.w / 2, y: y - vb.h / 2 }))} />}
        </div>

        {/* Properties Panel */}
        {!readOnly && (selectedNodeData || selectedConnection || selectedZone || showPalette || showIpamSearch || showSuggestions || showActivity) && (
          <aside className="w-80 max-w-[80%] shrink-0 bg-[#111] border-l border-[#2a2a2a] overflow-y-auto" aria-label="Map details">
            <div ref={setSidebarPortal} />
            {(selectedNodeData || selectedConnection || selectedZone) && <div className="p-3">
            <button type="button" aria-label="Close details" onClick={() => { setSelectedNode(null); setSelectedConnection(null); setSelectedZone(null) }} className="float-right p-1 text-gray-400 hover:text-white"><FiX size={15} /></button>
            {selectedNodeData && (
              <>
                <h4 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                  <svg width={20} height={20} viewBox="0 0 40 40"><DeviceIcon type={selectedNodeData.type} size={40} /></svg>
                  Properties
                </h4>
                <div className="space-y-3">
                  <button
                    disabled={nodes.length < 2}
                    onClick={() => {
                      setToolMode('connect')
                      connectOnceRef.current = true
                      setConnecting(selectedNodeData.id)
                      setMousePos({ x: selectedNodeData.x + NODE_SIZE / 2, y: selectedNodeData.y + NODE_SIZE / 2 })
                    }}
                    className="w-full px-2 py-1.5 rounded bg-blue-700 text-white text-xs disabled:opacity-40"
                  >
                    Connect to another node…
                  </button>
                  {connecting === selectedNodeData.id && <p className="text-xs text-cyan-300">Choose a destination on the map, or press Esc to cancel.</p>}
                  <div>
                    <label className="text-xs text-gray-400 block mb-1">Label</label>
                    <input
                      type="text"
                      value={selectedNodeData.label}
                      onChange={e => updateNodeLabel(selectedNodeData.id, e.target.value)}
                      className="w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1.5 text-sm text-gray-200"
                    />
                  </div>
                  <div>
                    <label className="text-xs text-gray-400 block mb-1">Type</label>
                    <p className="text-sm text-gray-300">{DEVICE_TYPES[selectedNodeData.type]?.label}</p>
                  </div>
                  {selectedNodeData.source_refs?.length > 0 && (
                    <p className="text-xs text-gray-400 break-words">Case source: {selectedNodeData.source_refs.join(', ')}</p>
                  )}
                  {!selectedNodeData.ipam && (
                    <div>
                      <label className="text-xs text-gray-400 block mb-1">IP address or domain</label>
                      <input
                        type="text"
                        value={selectedNodeData.indicator_value || ''}
                        maxLength={253}
                        placeholder="Optional indicator"
                        onFocus={() => { indicatorEditActiveRef.current = false }}
                        onBlur={() => { indicatorEditActiveRef.current = false }}
                        onChange={e => {
                          if (!indicatorEditActiveRef.current) {
                            pushHistory()
                            indicatorEditActiveRef.current = true
                          }
                          setNodes(prev => prev.map(n => n.id === selectedNodeData.id ? { ...n, indicator_value: e.target.value } : n))
                          setDirty(true)
                        }}
                        className="w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1.5 text-xs text-gray-200"
                      />
                    </div>
                  )}
                  <div>
                    <label className="text-xs text-gray-400 block mb-1">Description / Notes</label>
                    <textarea
                      value={selectedNodeData.description || ''}
                      onChange={e => updateNodeDescription(selectedNodeData.id, e.target.value)}
                      placeholder="e.g. Compromised via CVE-2024-1234, initial access at 14:32 UTC..."
                      rows={3}
                      className="w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1.5 text-xs text-gray-200 resize-none"
                    />
                  </div>
                  <div>
                    <label className="text-xs text-gray-400 block mb-1 flex items-center gap-1"><FiTag size={11} /> Tags</label>
                    <div className="flex flex-wrap gap-1 mb-2">
                      {(selectedNodeData.tags || []).map((tag, i) => (
                        <span key={i} className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-teal-500/20 text-teal-400 text-xs">
                          {tag}
                          <button onClick={() => removeTag(selectedNodeData.id, i)} className="hover:text-red-400"><FiX size={10} /></button>
                        </span>
                      ))}
                    </div>
                    <div className="flex gap-1">
                      <input
                        type="text"
                        value={tagInput}
                        onChange={e => setTagInput(e.target.value)}
                        onKeyDown={e => e.key === 'Enter' && addTag(selectedNodeData.id)}
                        placeholder="Add tag..."
                        className="flex-1 bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1 text-xs text-gray-200"
                      />
                      <button onClick={() => addTag(selectedNodeData.id)} className="px-2 py-1 rounded bg-teal-600 text-white text-xs">+</button>
                    </div>
                  </div>
                  {selectedNodeData.ipam && (
                    <div className="pt-2 border-t border-[#2a2a2a]">
                      <label className="text-xs text-gray-400 block mb-2 flex items-center gap-1.5">
                        <FiServer size={11} /> IPAM Link
                      </label>
                      <div className="bg-[#1a1a1a] rounded border border-[#2a2a2a] p-2 text-[11px] text-gray-300 space-y-1">
                        <div><span className="text-gray-500">Network:</span> <span className="text-gray-200">{selectedNodeData.ipam.network}</span></div>
                        {selectedNodeData.ipam.system_name && <div><span className="text-gray-500">Hostname:</span> {selectedNodeData.ipam.system_name}</div>}
                        <div><span className="text-gray-500">Location:</span> {selectedNodeData.ipam.network_location}</div>
                        {selectedNodeData.ipam.vlan != null && <div><span className="text-gray-500">VLAN:</span> {selectedNodeData.ipam.vlan}</div>}
                        {selectedNodeData.ipam.interface && <div><span className="text-gray-500">Interface:</span> {selectedNodeData.ipam.interface}</div>}
                        {selectedNodeData.ipam.os && <div><span className="text-gray-500">OS:</span> {selectedNodeData.ipam.os}</div>}
                        <div className="flex gap-1 pt-1">
                          {selectedNodeData.ipam.has_elastic && <span className="px-1.5 py-0.5 rounded bg-emerald-600/20 text-emerald-400 text-[9px]">Elastic</span>}
                          {selectedNodeData.ipam.has_hx && <span className="px-1.5 py-0.5 rounded bg-amber-600/20 text-amber-400 text-[9px]">HX</span>}
                        </div>
                      </div>
                      <div className="grid grid-cols-2 gap-1 mt-2">
                        <button onClick={() => refreshNodeFromIpam(selectedNodeData.id)} className="px-2 py-1.5 rounded bg-[#2a2a2a] text-gray-300 text-[10px] hover:bg-[#333] flex items-center justify-center gap-1">
                          <FiRefreshCw size={10} /> Refresh
                        </button>
                        <a href={`/ipam?ipam_view=list&search=${encodeURIComponent(selectedNodeData.ipam.network)}`} target="_blank" rel="noopener noreferrer" className="px-2 py-1.5 rounded bg-[#2a2a2a] text-gray-300 text-[10px] hover:bg-[#333] flex items-center justify-center gap-1">
                          <FiExternalLink size={10} /> Open
                        </a>
                        <button onClick={() => unlinkNodeFromIpam(selectedNodeData.id)} className="col-span-2 px-2 py-1 rounded bg-[#2a2a2a] text-gray-400 text-[10px] hover:bg-red-500/10 hover:text-red-400">
                          Unlink IPAM
                        </button>
                      </div>
                    </div>
                  )}
                  <div className="pt-2 border-t border-[#2a2a2a] grid grid-cols-2 gap-2">
                    <button onClick={() => toggleNodeLock(selectedNodeData.id)} className={`px-2 py-1.5 rounded text-xs flex items-center justify-center gap-1 ${selectedNodeData.locked ? 'bg-amber-600/20 text-amber-400 hover:bg-amber-600/30' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
                      {selectedNodeData.locked ? <><FiLock size={11} /> Locked</> : <><FiUnlock size={11} /> Lock</>}
                    </button>
                    <button onClick={() => deleteNode(selectedNodeData.id)} className="px-2 py-1.5 rounded bg-red-600/20 text-red-400 text-xs hover:bg-red-600/30 flex items-center justify-center gap-1">
                      <FiTrash2 size={11} /> Remove
                    </button>
                  </div>
                </div>
              </>
            )}
            {selectedConnection && (
              <>
                <h4 className="text-sm font-semibold text-white mb-3">Connection</h4>
                <div className="space-y-3">
                  <div>
                    <label className="text-xs text-gray-400 block mb-1">Color</label>
                    <select
                      value={connections.find(c => c.id === selectedConnection)?.color || 'blue'}
                      onChange={e => { pushHistory(); setConnections(prev => prev.map(c => c.id === selectedConnection ? { ...c, color: e.target.value } : c)) }}
                      className="w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1.5 text-sm text-gray-200"
                    >
                      {ARROW_COLORS.map(c => <option key={c.value} value={c.value}>{c.label}</option>)}
                    </select>
                  </div>
                  <div>
                    <label className="text-xs text-gray-400 block mb-1">Label</label>
                    <input
                      type="text"
                      value={connections.find(c => c.id === selectedConnection)?.label || ''}
                      onFocus={() => { connectionLabelEditActiveRef.current = false }}
                      onBlur={() => { connectionLabelEditActiveRef.current = false }}
                      onChange={e => {
                        if (!connectionLabelEditActiveRef.current) {
                          pushHistory()
                          connectionLabelEditActiveRef.current = true
                        }
                        setConnections(prev => prev.map(c => c.id === selectedConnection ? { ...c, label: e.target.value } : c))
                        setDirty(true)
                      }}
                      className="w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1.5 text-sm text-gray-200"
                      placeholder="e.g. SSH, HTTP, lateral movement..."
                    />
                  </div>
                  <div>
                    <label className="text-xs text-gray-400 block mb-1">Direction</label>
                    <p className="text-xs text-gray-300">
                      {nodes.find(n => n.id === connections.find(c => c.id === selectedConnection)?.from)?.label || '?'}
                      {connections.find(c => c.id === selectedConnection)?.bidirectional ? ' ↔ ' : ' → '}
                      {nodes.find(n => n.id === connections.find(c => c.id === selectedConnection)?.to)?.label || '?'}
                    </p>
                    <div className="flex gap-1 mt-2">
                      <button
                        onClick={() => reverseConnection(selectedConnection)}
                        className="flex-1 px-2 py-1 rounded bg-[#2a2a2a] text-gray-300 text-[10px] hover:bg-[#333] flex items-center justify-center gap-1"
                      >
                        ⇄ Reverse
                      </button>
                      <button
                        onClick={() => toggleBidirectional(selectedConnection)}
                        className={`flex-1 px-2 py-1 rounded text-[10px] flex items-center justify-center gap-1 ${connections.find(c => c.id === selectedConnection)?.bidirectional ? 'bg-blue-600/30 text-blue-400 hover:bg-blue-600/40' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}
                      >
                        ↔ Bidirectional
                      </button>
                    </div>
                  </div>
                  {(() => {
                    const conn = connections.find(c => c.id === selectedConnection)
                    if (!conn) return null
                    return <AttackMapEvidence
                      key={JSON.stringify([conn.id, conn.from, conn.to, nodes.find(n => n.id === conn.from)?.ipam?.network, nodes.find(n => n.id === conn.from)?.indicator_value, nodes.find(n => n.id === conn.to)?.ipam?.network, nodes.find(n => n.id === conn.to)?.indicator_value])}
                      connection={conn}
                      fromNode={nodes.find(n => n.id === conn.from)}
                      toNode={nodes.find(n => n.id === conn.to)}
                      investigationId={investigationId}
                      comments={comments}
                      techniques={techniques.filter(t => typeof t === 'string')}
                      onChange={patch => {
                        pushHistory()
                        setConnections(prev => prev.map(c => c.id === conn.id ? { ...c, ...patch } : c))
                      }}
                    />
                  })()}
                  <div className="pt-2 border-t border-[#2a2a2a]">
                    <button onClick={() => deleteConnection(selectedConnection)} className="w-full px-2 py-1.5 rounded bg-red-600/20 text-red-400 text-xs hover:bg-red-600/30 flex items-center justify-center gap-1">
                      <FiTrash2 size={11} /> Remove Connection
                    </button>
                  </div>
                </div>
              </>
            )}
            {selectedZone && !selectedNodeData && !selectedConnection && (() => {
              const zone = zones.find(z => z.id === selectedZone)
              if (!zone) return null
              return (
                <>
                  <h4 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                    <FiSquare size={14} /> Zone
                  </h4>
                  <div className="space-y-3">
                    <div>
                      <label className="text-xs text-gray-400 block mb-1">Label</label>
                      <input
                        type="text"
                        value={zone.label || ''}
                        onChange={e => updateZone(zone.id, { label: e.target.value })}
                        className="w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1.5 text-sm text-gray-200"
                        placeholder="e.g. DMZ, Internal Network, Attacker..."
                      />
                    </div>
                    <div>
                      <label className="text-xs text-gray-400 block mb-1">Color</label>
                      <div className="flex flex-wrap gap-1.5">
                        {ZONE_COLORS.map(c => (
                          <button
                            key={c.value}
                            onClick={() => { pushHistory(); updateZone(zone.id, { color: c.value }) }}
                            className={`w-7 h-7 rounded border-2 ${zone.color === c.value ? 'border-white' : 'border-transparent'}`}
                            style={{ backgroundColor: c.stroke }}
                            title={c.label}
                          />
                        ))}
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <div>
                        <label className="text-[10px] text-gray-500 block mb-1">Width</label>
                        <input type="number" value={Math.round(zone.w)} min={ZONE_MIN_W}
                          onChange={e => updateZone(zone.id, { w: Math.max(ZONE_MIN_W, parseInt(e.target.value, 10) || ZONE_MIN_W) })}
                          className="w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1 text-xs text-gray-200" />
                      </div>
                      <div>
                        <label className="text-[10px] text-gray-500 block mb-1">Height</label>
                        <input type="number" value={Math.round(zone.h)} min={ZONE_MIN_H}
                          onChange={e => updateZone(zone.id, { h: Math.max(ZONE_MIN_H, parseInt(e.target.value, 10) || ZONE_MIN_H) })}
                          className="w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1 text-xs text-gray-200" />
                      </div>
                    </div>
                    <p className="text-[10px] text-gray-500">
                      Drag the colored header to move. Drag the bottom-right handle to resize. Devices inside the zone remain interactive.
                    </p>
                    <div className="grid grid-cols-2 gap-2">
                      <button onClick={() => fitZoneToContents(zone.id)} title="Resize the zone to wrap currently-contained devices" className="px-2 py-1.5 rounded bg-[#2a2a2a] text-gray-300 text-[10px] hover:bg-[#333] flex items-center justify-center gap-1">
                        <FiTarget size={11} /> Fit to contents
                      </button>
                      <button onClick={() => toggleZoneLock(zone.id)} className={`px-2 py-1.5 rounded text-[10px] flex items-center justify-center gap-1 ${zone.locked ? 'bg-amber-600/20 text-amber-400 hover:bg-amber-600/30' : 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'}`}>
                        {zone.locked ? <><FiLock size={11} /> Locked</> : <><FiUnlock size={11} /> Lock</>}
                      </button>
                      <button onClick={() => bringZoneToFront(zone.id)} className="px-2 py-1.5 rounded bg-[#2a2a2a] text-gray-300 text-[10px] hover:bg-[#333] flex items-center justify-center gap-1">
                        <FiChevronUp size={11} /> To front
                      </button>
                      <button onClick={() => sendZoneToBack(zone.id)} className="px-2 py-1.5 rounded bg-[#2a2a2a] text-gray-300 text-[10px] hover:bg-[#333] flex items-center justify-center gap-1">
                        <FiChevronDown size={11} /> To back
                      </button>
                    </div>
                    <div className="pt-2 border-t border-[#2a2a2a]">
                      <button onClick={() => deleteZone(zone.id)} className="w-full px-2 py-1.5 rounded bg-red-600/20 text-red-400 text-xs hover:bg-red-600/30 flex items-center justify-center gap-1">
                        <FiTrash2 size={11} /> Remove Zone
                      </button>
                    </div>
                  </div>
                </>
              )
            })()}
            </div>}
          </aside>
        )}
      </div>

      {/* Context Menu — portalled to body to avoid parent transform breaking fixed positioning */}
      {contextMenu && createPortal(
        <div
          ref={contextMenuRef}
          className="fixed z-[10000] min-w-[180px] py-1 rounded-lg shadow-2xl border border-[#333] bg-[#1a1a1a] text-gray-200 text-xs max-h-[80vh] overflow-y-auto"
          style={{ left: contextMenu.x, top: contextMenu.y }}
          onClick={e => e.stopPropagation()}
        >
          {contextMenu.type === 'canvas' && (
            <>
              <div className="px-3 py-1.5 text-[10px] text-gray-500 uppercase tracking-wider">Add Device</div>
              {DEVICE_TYPE_ENTRIES.map(([type, info]) => (
                <button
                  key={type}
                  onClick={() => addNode(type, contextMenu.svgX, contextMenu.svgY)}
                  className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2"
                >
                  <svg width={16} height={16} viewBox="0 0 40 40"><DeviceIcon type={type} size={40} /></svg>
                  {info.label}
                </button>
              ))}
              <div className="border-t border-[#2a2a2a] my-1" />
              <button onClick={() => { setToolMode('select'); setContextMenu(null) }} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                <FiMove size={12} /> Select Mode
              </button>
              <button onClick={() => { setToolMode('connect'); setContextMenu(null) }} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                <FiLink size={12} /> Connect Mode
              </button>
              <button onClick={() => { setToolMode('delete'); setContextMenu(null) }} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2 text-red-400">
                <FiTrash2 size={12} /> Delete Mode
              </button>
            </>
          )}

          {contextMenu.type === 'node' && (() => {
            const ctxNode = nodes.find(n => n.id === contextMenu.targetId)
            if (!ctxNode) return null
            const nodeConnections = connections.filter(c => c.from === ctxNode.id || c.to === ctxNode.id)
            return (
              <>
                <div className="px-3 py-1.5 text-[10px] text-gray-500 uppercase tracking-wider flex items-center gap-1.5">
                  <svg width={12} height={12} viewBox="0 0 40 40"><DeviceIcon type={ctxNode.type} size={40} /></svg>
                  {ctxNode.label}
                </div>
                <button onClick={() => startInlineRename(ctxNode.id)} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                  <FiEdit size={12} /> Rename
                </button>
                <button onClick={() => { setEditingTag(ctxNode.id); setSelectedNode(ctxNode.id); setContextMenu(null) }} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                  <FiTag size={12} /> Add Tag
                </button>
                <button onClick={() => {
                  setToolMode('connect')
                  setConnecting(ctxNode.id)
                  setMousePos({ x: ctxNode.x + NODE_SIZE / 2, y: ctxNode.y + NODE_SIZE / 2 })
                  setContextMenu(null)
                }} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                  <FiLink size={12} /> Connect From Here
                </button>
                <button onClick={() => duplicateNode(ctxNode.id)} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                  <FiCopy size={12} /> Duplicate
                </button>
                {nodeConnections.length > 0 && (
                  <>
                    <div className="border-t border-[#2a2a2a] my-1" />
                    <div className="px-3 py-1 text-[10px] text-gray-500">Connections ({nodeConnections.length})</div>
                    {nodeConnections.map(c => {
                      const otherNode = nodes.find(n => n.id === (c.from === ctxNode.id ? c.to : c.from))
                      const direction = c.bidirectional ? '↔' : (c.from === ctxNode.id ? '→' : '←')
                      return (
                        <button key={c.id} onClick={() => { setSelectedConnection(c.id); setSelectedNode(null); setContextMenu(null) }} className="w-full text-left px-3 py-1 hover:bg-[#2a2a2a] flex items-center gap-1.5 text-gray-400">
                          <span className="text-[10px]">{direction}</span> {otherNode?.label || '?'}
                          {c.label && <span className="text-[9px] text-gray-500 ml-auto">({c.label})</span>}
                        </button>
                      )
                    })}
                  </>
                )}
                <div className="border-t border-[#2a2a2a] my-1" />
                <button onClick={() => { toggleNodeLock(ctxNode.id); setContextMenu(null) }} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                  {ctxNode.locked ? <><FiUnlock size={12} /> Unlock</> : <><FiLock size={12} /> Lock</>}
                </button>
                {ctxNode.ipam && (
                  <>
                    <button onClick={() => { refreshNodeFromIpam(ctxNode.id); setContextMenu(null) }} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                      <FiRefreshCw size={12} /> Refresh from IPAM
                    </button>
                    <button onClick={() => { unlinkNodeFromIpam(ctxNode.id); setContextMenu(null) }} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2 text-gray-400">
                      Unlink IPAM
                    </button>
                  </>
                )}
                <button onClick={() => { deleteNode(ctxNode.id); setContextMenu(null) }} className="w-full text-left px-3 py-1.5 hover:bg-red-500/10 flex items-center gap-2 text-red-400">
                  <FiTrash2 size={12} /> Delete Device
                </button>
              </>
            )
          })()}

          {contextMenu.type === 'connection' && (() => {
            const ctxConn = connections.find(c => c.id === contextMenu.targetId)
            if (!ctxConn) return null
            const fromNode = nodes.find(n => n.id === ctxConn.from)
            const toNode = nodes.find(n => n.id === ctxConn.to)
            return (
              <>
                <div className="px-3 py-1.5 text-[10px] text-gray-500 uppercase tracking-wider">
                  {fromNode?.label || '?'} {ctxConn.bidirectional ? '↔' : '→'} {toNode?.label || '?'}
                </div>
                <div className="px-3 py-1.5">
                  <label className="text-[10px] text-gray-500 block mb-1">Label</label>
                  <input
                    type="text"
                    value={ctxConn.label || ''}
                    onFocus={() => { connectionLabelEditActiveRef.current = false }}
                    onChange={e => {
                      if (!connectionLabelEditActiveRef.current) {
                        pushHistory()
                        connectionLabelEditActiveRef.current = true
                      }
                      setConnections(prev => prev.map(c => c.id === ctxConn.id ? { ...c, label: e.target.value } : c))
                      setDirty(true)
                    }}
                    onClick={e => e.stopPropagation()}
                    className="w-full bg-[#111] border border-[#333] rounded px-2 py-1 text-xs text-gray-200"
                    placeholder="e.g. SSH, HTTP..."
                  />
                </div>
                <div className="px-3 py-1">
                  <label className="text-[10px] text-gray-500 block mb-1">Color</label>
                  <div className="flex gap-1">
                    {ARROW_COLORS.map(c => (
                      <button
                        key={c.value}
                        onClick={(e) => { e.stopPropagation(); pushHistory(); setConnections(prev => prev.map(cn => cn.id === ctxConn.id ? { ...cn, color: c.value } : cn)) }}
                        className={`w-6 h-6 rounded-full border-2 ${ctxConn.color === c.value ? 'border-white' : 'border-transparent'}`}
                        style={{ backgroundColor: c.stroke }}
                        title={c.label}
                      />
                    ))}
                  </div>
                </div>
                <div className="border-t border-[#2a2a2a] my-1" />
                <button onClick={() => reverseConnection(ctxConn.id)} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                  ⇄ Reverse Direction
                </button>
                <button onClick={() => toggleBidirectional(ctxConn.id)} className="w-full text-left px-3 py-1.5 hover:bg-[#2a2a2a] flex items-center gap-2">
                  {ctxConn.bidirectional ? '→ Make One-Way' : '↔ Make Bidirectional'}
                </button>
                <button onClick={() => { deleteConnection(ctxConn.id); setContextMenu(null) }} className="w-full text-left px-3 py-1.5 hover:bg-red-500/10 flex items-center gap-2 text-red-400">
                  <FiTrash2 size={12} /> Delete Connection
                </button>
              </>
            )
          })()}
        </div>,
        document.body
      )}

      {/* CSS for animated arrows */}
      <style>{`
        .attack-map-arrow {
          animation: dashFlow 1s linear infinite;
        }
        @keyframes dashFlow {
          to { stroke-dashoffset: -12; }
        }
      `}</style>

      {/* Hover preview tooltip (IPAM-linked nodes get richer card) */}
      {hoverNode && createPortal((() => {
        const n = nodes.find(x => x.id === hoverNode)
        if (!n) return null
        const left = Math.min(window.innerWidth - 320, hoverPos.x + 14)
        const top = Math.min(window.innerHeight - 240, hoverPos.y + 14)
        return (
          <div className="fixed z-[10001] pointer-events-none rounded-lg border border-[#333] bg-[#111] shadow-2xl p-3 text-xs text-gray-200 w-[300px]" style={{ left, top }}>
            <div className="flex items-center gap-2 mb-2">
              <svg width={20} height={20} viewBox="0 0 40 40"><DeviceIcon type={n.type} size={40} /></svg>
              <div className="font-semibold text-sm truncate">{n.label}</div>
            </div>
            {n.ipam ? (
              <div className="space-y-1 text-[11px]">
                <div><span className="text-gray-500">Network:</span> <span className="text-teal-300">{n.ipam.network}</span></div>
                {n.ipam.system_name && <div><span className="text-gray-500">Hostname:</span> {n.ipam.system_name}</div>}
                <div><span className="text-gray-500">Location:</span> {n.ipam.network_location}</div>
                {n.ipam.vlan != null && <div><span className="text-gray-500">VLAN:</span> {n.ipam.vlan}</div>}
                {n.ipam.interface && <div><span className="text-gray-500">Interface:</span> {n.ipam.interface}</div>}
                {n.ipam.os && <div><span className="text-gray-500">OS:</span> {n.ipam.os}</div>}
                {n.ipam.description && <div className="text-gray-400 italic line-clamp-3">{n.ipam.description}</div>}
                <div className="flex gap-1 pt-1">
                  {n.ipam.has_elastic && <span className="px-1.5 py-0.5 rounded bg-emerald-600/20 text-emerald-400 text-[9px]">Elastic</span>}
                  {n.ipam.has_hx && <span className="px-1.5 py-0.5 rounded bg-amber-600/20 text-amber-400 text-[9px]">HX</span>}
                </div>
              </div>
            ) : (
              <div className="text-[11px] text-gray-400">
                {n.description || <span className="italic text-gray-500">No description</span>}
                {(n.tags || []).length > 0 && (
                  <div className="flex gap-1 flex-wrap mt-1.5">
                    {n.tags.map((t, i) => <span key={i} className="px-1.5 py-0.5 rounded bg-teal-600/20 text-teal-300 text-[9px]">{t}</span>)}
                  </div>
                )}
              </div>
            )}
          </div>
        )
      })(), document.body)}

      {/* Keyboard shortcuts modal */}
      {showShortcuts && createPortal(
        <div className="fixed inset-0 z-[10002] bg-black/60 flex items-center justify-center p-4" onClick={() => setShowShortcuts(false)}>
          <div className="bg-[#0f0f0f] border border-[#2a2a2a] rounded-xl shadow-2xl max-w-md w-full p-5" onClick={e => e.stopPropagation()}>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-lg font-semibold text-white flex items-center gap-2"><FiHelpCircle size={18} /> Keyboard Shortcuts</h3>
              <button onClick={() => setShowShortcuts(false)} className="p-1 rounded hover:bg-[#2a2a2a] text-gray-400"><FiX size={16} /></button>
            </div>
            <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs text-gray-300">
              {[
                ['Ctrl+S', 'Save map'],
                ['Ctrl+Z', 'Undo'],
                ['Ctrl+Y / Ctrl+Shift+Z', 'Redo'],
                ['Ctrl+D', 'Duplicate selected'],
                ['Ctrl+F', 'Find in map'],
                ['Ctrl+L', 'Lock/unlock selected'],
                ['Delete', 'Remove selected'],
                ['Escape', 'Cancel / deselect'],
                ['?', 'Show shortcuts'],
                ['Drag empty canvas', 'Pan canvas (Alt / middle drag also works)'],
                ['Ctrl + mouse wheel', 'Zoom'],
                ['Right-click', 'Context menu'],
                ['Drag header', 'Move zone'],
                ['Drag corner', 'Resize zone'],
              ].map(([k, d]) => (
                <Fragment key={k}>
                  <kbd className="px-2 py-0.5 rounded bg-[#1a1a1a] border border-[#2a2a2a] text-teal-300 font-mono text-[10px] text-center">{k}</kbd>
                  <span className="text-gray-400">{d}</span>
                </Fragment>
              ))}
            </div>
          </div>
        </div>,
        document.body
      )}
    </div>
  )
}
