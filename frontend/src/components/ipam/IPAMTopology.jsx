import { useState, useRef, useCallback, useMemo, useEffect, useId } from 'react'
import { useNavigate } from 'react-router-dom'
import ForceGraph2D from 'react-force-graph-2d'
import { forceCollide } from 'd3'
import { FiMaximize2, FiMinimize2, FiRotateCw, FiCrosshair, FiFilter, FiInfo,
         FiDownload, FiSearch, FiX, FiRefreshCw, FiAlertTriangle, FiEye, FiEyeOff,
         FiClock, FiActivity, FiShield, FiGlobe, FiTarget, FiGrid, FiZap,
         FiLayers, FiChevronDown, FiChevronRight, FiDatabase, FiServer,
         FiPlay, FiPause, FiExternalLink, FiCopy, FiFileText,
         FiArrowUp, FiArrowDown, FiUnlock, FiPlus, FiMinus } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAppStore } from '../../stores/appStore'
import { getIPAMTopology, expandIPAMTopology, getLatestTopology, checkTopologyNewData, getTopologySnapshots, createIPAMEntry, updateIPAMEntry, getIPAMLocations, getTopologyExternalPeers, getIPAMTopologyEvents, getIPAMTopologyFileActivity } from '../../api/client'
import toast from 'react-hot-toast'
import { useQueryClient } from '@tanstack/react-query'
import { NETWORK_DEVICE_TYPES, DEVICE_TYPES, OS_TYPES, CRITICALITY_OPTIONS, SECURITY_ZONE_OPTIONS, validateVLAN as sharedValidateVLAN, validateMAC as sharedValidateMAC } from './ipamShared'
import { isIPInSubnet, isValidCIDR, isValidIP } from '../../utils/ipam'
import { findUpdatedSelectedLink, formatEvidenceTimestamp, getAssetObservationFreshness, getLinkObservationFreshness, hasIdentityConflict } from './ipamTopologyEvidence'

// --- Role color & icon config ---
const ROLE_CONFIG = {
  router:       { color: '#3B82F6', ringColor: '#60A5FA', size: 22, label: 'Router' },
  firewall:     { color: '#F59E0B', ringColor: '#FBBF24', size: 22, label: 'Firewall' },
  switch:       { color: '#10B981', ringColor: '#34D399', size: 20, label: 'Switch' },
  access_point: { color: '#A855F7', ringColor: '#C084FC', size: 18, label: 'Access Point' },
  dns_server:   { color: '#06B6D4', ringColor: '#22D3EE', size: 18, label: 'DNS Server' },
  server:       { color: '#14B8A6', ringColor: '#2DD4BF', size: 18, label: 'Server' },
  client:       { color: '#6366F1', ringColor: '#818CF8', size: 14, label: 'Client' },
  printer:      { color: '#EC4899', ringColor: '#F472B6', size: 14, label: 'Printer' },
  peer:         { color: '#8B5CF6', ringColor: '#A78BFA', size: 14, label: 'Peer' },
  external:     { color: '#EF4444', ringColor: '#F87171', size: 26, label: 'External' },
  unknown:      { color: '#6B7280', ringColor: '#9CA3AF', size: 12, label: 'Unknown' },
}

const ROLE_TIER = {
  router: 0, firewall: 0,
  switch: 1, access_point: 1, dns_server: 1,
  server: 2, client: 2, printer: 2, peer: 2, unknown: 2,
  external: 0,
}

const ZONE_COLORS = [
  { fill: 'rgba(59,130,246,0.06)',  stroke: 'rgba(59,130,246,0.25)',  text: 'rgba(59,130,246,0.6)' },
  { fill: 'rgba(16,185,129,0.06)',  stroke: 'rgba(16,185,129,0.25)',  text: 'rgba(16,185,129,0.6)' },
  { fill: 'rgba(245,158,11,0.06)',  stroke: 'rgba(245,158,11,0.25)',  text: 'rgba(245,158,11,0.6)' },
  { fill: 'rgba(168,85,247,0.06)',  stroke: 'rgba(168,85,247,0.25)',  text: 'rgba(168,85,247,0.6)' },
  { fill: 'rgba(236,72,153,0.06)',  stroke: 'rgba(236,72,153,0.25)',  text: 'rgba(236,72,153,0.6)' },
  { fill: 'rgba(6,182,212,0.06)',   stroke: 'rgba(6,182,212,0.25)',   text: 'rgba(6,182,212,0.6)' },
  { fill: 'rgba(99,102,241,0.06)',  stroke: 'rgba(99,102,241,0.25)',  text: 'rgba(99,102,241,0.6)' },
  { fill: 'rgba(239,68,68,0.06)',   stroke: 'rgba(239,68,68,0.25)',   text: 'rgba(239,68,68,0.6)' },
]

const TIME_RANGES = [
  { value: '1h',  label: '1 Hour' },
  { value: '6h',  label: '6 Hours' },
  { value: '24h', label: '24 Hours' },
  { value: '7d',  label: '7 Days' },
  { value: '30d', label: '30 Days' },
  { value: 'custom', label: 'Custom range...' },
]

function formatBytes(bytes) {
  if (!bytes || bytes === 0) return '0 B'
  const k = 1024
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i]
}

function escHtml(s) {
  if (!s) return ''
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

function EvidenceFreshnessBadge({ node, link }) {
  const freshness = node ? getAssetObservationFreshness(node) : getLinkObservationFreshness(link)
  const colors = {
    fresh: 'bg-emerald-500/15 text-emerald-300',
    stale: 'bg-amber-500/15 text-amber-300',
    unknown: 'bg-gray-600/60 text-gray-300',
  }
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 font-medium ${colors[freshness.status]}`} title={freshness.status === 'unknown' ? 'No verified observation time is available' : node ? 'Recorded inventory observation; not a device availability check' : 'Recorded event observation; not proof of physical adjacency'} aria-label={`${node ? 'Asset observation' : 'Link evidence'} freshness: ${freshness.status}`}>
      {freshness.status}
    </span>
  )
}

function IdentityConflictNotice({ node, compact = false }) {
  if (!hasIdentityConflict(node)) return null
  const provenance = Array.isArray(node.identityProvenance) ? node.identityProvenance : []
  return (
    <div className={`rounded border border-amber-500/30 bg-amber-500/10 text-amber-200 ${compact ? 'px-2 py-1' : 'px-2 py-2'}`} role="status">
      <div className="flex items-center gap-1 font-medium"><FiAlertTriangle className="h-3 w-3 flex-shrink-0" />Identity conflict reported by topology data</div>
      <div className="mt-1 text-[10px] text-amber-100/80">IPAM and observed hostname values disagree. Review the recorded evidence before changing inventory.</div>
      {provenance.length > 0 ? provenance.map((item, index) => (
        <div key={`${item.source || 'source'}-${index}`} className="mt-0.5 break-words text-[10px]">
          {item.source || 'Source'}: <span className="font-mono">{item.value || 'Value unavailable'}</span>
        </div>
      )) : <div className="mt-1 text-[10px]">Conflicting values are not available in this response.</div>}
    </div>
  )
}

function drawRoundedRect(ctx, x, y, w, h, radius) {
  ctx.beginPath()
  ctx.moveTo(x + radius, y)
  ctx.lineTo(x + w - radius, y)
  ctx.quadraticCurveTo(x + w, y, x + w, y + radius)
  ctx.lineTo(x + w, y + h - radius)
  ctx.quadraticCurveTo(x + w, y + h, x + w - radius, y + h)
  ctx.lineTo(x + radius, y + h)
  ctx.quadraticCurveTo(x, y + h, x, y + h - radius)
  ctx.lineTo(x, y + radius)
  ctx.quadraticCurveTo(x, y, x + radius, y)
  ctx.closePath()
}

function drawDeviceIcon(ctx, role, x, y, size, color) {
  const s = size * 0.45
  ctx.strokeStyle = color
  ctx.fillStyle = color
  ctx.lineWidth = 1.5
  ctx.lineCap = 'round'
  ctx.lineJoin = 'round'

  switch (role) {
    case 'router': {
      const r = s * 0.7
      ctx.beginPath()
      ctx.arc(x, y, r, 0, Math.PI * 2)
      ctx.stroke()
      ctx.beginPath()
      ctx.moveTo(x - r * 0.95, y); ctx.lineTo(x + r * 0.95, y)
      ctx.moveTo(x, y - r * 0.95); ctx.lineTo(x, y + r * 0.95)
      ctx.stroke()
      const a = r * 0.3
      ctx.beginPath()
      ctx.moveTo(x + r * 0.95, y); ctx.lineTo(x + r * 0.6, y - a); ctx.moveTo(x + r * 0.95, y); ctx.lineTo(x + r * 0.6, y + a)
      ctx.moveTo(x - r * 0.95, y); ctx.lineTo(x - r * 0.6, y - a); ctx.moveTo(x - r * 0.95, y); ctx.lineTo(x - r * 0.6, y + a)
      ctx.moveTo(x, y - r * 0.95); ctx.lineTo(x - a, y - r * 0.6); ctx.moveTo(x, y - r * 0.95); ctx.lineTo(x + a, y - r * 0.6)
      ctx.moveTo(x, y + r * 0.95); ctx.lineTo(x - a, y + r * 0.6); ctx.moveTo(x, y + r * 0.95); ctx.lineTo(x + a, y + r * 0.6)
      ctx.stroke()
      break
    }
    case 'firewall': {
      const w = s * 1.2, h = s * 0.9
      ctx.strokeRect(x - w / 2, y - h / 2, w, h)
      const rows = 3
      for (let i = 1; i < rows; i++) {
        const ly = y - h / 2 + (h / rows) * i
        ctx.beginPath(); ctx.moveTo(x - w / 2, ly); ctx.lineTo(x + w / 2, ly); ctx.stroke()
      }
      for (let i = 0; i < rows; i++) {
        const offset = i % 2 === 0 ? 0 : w / 4
        for (let j = -1; j <= 1; j++) {
          const vx = x + j * (w / 2) + offset
          if (vx > x - w / 2 + 1 && vx < x + w / 2 - 1) {
            ctx.beginPath(); ctx.moveTo(vx, y - h / 2 + (h / rows) * i); ctx.lineTo(vx, y - h / 2 + (h / rows) * (i + 1)); ctx.stroke()
          }
        }
      }
      break
    }
    case 'switch': {
      const w = s * 1.3, h = s * 0.6
      ctx.strokeRect(x - w / 2, y - h / 2, w, h)
      const ports = 4
      for (let i = 0; i < ports; i++) {
        const px = x - w / 2 + w / (ports + 1) * (i + 1)
        ctx.beginPath()
        ctx.arc(px, y, 1.5, 0, Math.PI * 2)
        ctx.fill()
      }
      break
    }
    case 'access_point': {
      ctx.beginPath()
      ctx.moveTo(x, y + s * 0.4); ctx.lineTo(x, y - s * 0.1)
      ctx.stroke()
      ctx.beginPath()
      ctx.moveTo(x - s * 0.25, y + s * 0.4); ctx.lineTo(x + s * 0.25, y + s * 0.4); ctx.lineTo(x, y + s * 0.15); ctx.closePath()
      ctx.stroke()
      for (let i = 1; i <= 3; i++) {
        ctx.beginPath()
        ctx.arc(x, y - s * 0.1, s * 0.2 * i, -Math.PI * 0.8, -Math.PI * 0.2)
        ctx.stroke()
      }
      break
    }
    case 'server':
    case 'dns_server': {
      const w = s * 0.9, h = s * 0.35
      for (let i = 0; i < 3; i++) {
        const sy = y - s * 0.5 + i * (h + 1.5)
        ctx.strokeRect(x - w / 2, sy, w, h)
        ctx.beginPath()
        ctx.arc(x + w / 2 - 4, sy + h / 2, 1.5, 0, Math.PI * 2)
        ctx.fill()
      }
      break
    }
    case 'client': {
      const w = s * 1.0, h = s * 0.7
      ctx.strokeRect(x - w / 2, y - h / 2 - 2, w, h)
      ctx.beginPath()
      ctx.moveTo(x - w * 0.35, y + h * 0.1); ctx.lineTo(x + w * 0.35, y + h * 0.1)
      ctx.stroke()
      ctx.beginPath()
      ctx.moveTo(x, y + h / 2 - 2); ctx.lineTo(x, y + h / 2 + 3)
      ctx.moveTo(x - s * 0.25, y + h / 2 + 3); ctx.lineTo(x + s * 0.25, y + h / 2 + 3)
      ctx.stroke()
      break
    }
    case 'printer': {
      const w = s * 1.0, h = s * 0.5
      ctx.strokeRect(x - w / 2, y - h / 2, w, h)
      const pw = w * 0.7
      ctx.strokeRect(x - pw / 2, y - h / 2 - h * 0.5, pw, h * 0.5)
      ctx.beginPath()
      ctx.moveTo(x - pw / 2, y + h / 2); ctx.lineTo(x - pw / 2, y + h / 2 + 3)
      ctx.lineTo(x + pw / 2, y + h / 2 + 3); ctx.lineTo(x + pw / 2, y + h / 2)
      ctx.stroke()
      break
    }
    case 'external': {
      const r = s * 0.7
      ctx.beginPath()
      ctx.arc(x, y, r, 0, Math.PI * 2)
      ctx.stroke()
      ctx.beginPath()
      ctx.moveTo(x - r, y); ctx.lineTo(x + r, y)
      ctx.stroke()
      ctx.beginPath()
      ctx.ellipse(x, y, r * 0.4, r, 0, 0, Math.PI * 2)
      ctx.stroke()
      ctx.beginPath()
      ctx.moveTo(x - r * 0.85, y - r * 0.4)
      ctx.quadraticCurveTo(x, y - r * 0.55, x + r * 0.85, y - r * 0.4)
      ctx.stroke()
      ctx.beginPath()
      ctx.moveTo(x - r * 0.85, y + r * 0.4)
      ctx.quadraticCurveTo(x, y + r * 0.55, x + r * 0.85, y + r * 0.4)
      ctx.stroke()
      break
    }
    default: {
      ctx.beginPath()
      ctx.arc(x, y, s * 0.5, 0, Math.PI * 2)
      ctx.stroke()
      ctx.beginPath()
      ctx.arc(x, y, 2, 0, Math.PI * 2)
      ctx.fill()
    }
  }
}

// --- Topology IPAM Modal (Add / Update) ---
function TopologyIPAMModal({ mode, node, locations, saving, onSave, onClose }) {
  const isAdd = mode === 'add'
  const [fields, setFields] = useState({
    network: node.ip || '',
    network_location: node.location || '',
    system_name: node.label !== node.ip ? node.label : '',
    device_type: node.deviceType || '',
    os: node.os || '',
    vlan: node.vlan || '',
    description: node.description || '',
    mac_address: node.macAddress || '',
    has_elastic: !!node.hasElastic,
    has_hx: !!node.hasHx,
    has_sysmon: !!node.hasSysmon,
    has_vuln_scan: !!node.hasVulnScan,
    has_ktc: !!node.hasKtc,
    criticality: node.criticality || 'medium',
    security_zone: node.securityZone || 'internal',
  })
  const [validationError, setValidationError] = useState(null)

  const isNetDev = NETWORK_DEVICE_TYPES.has(fields.device_type)

  const handleSave = () => {
    setValidationError(null)
    if (fields.vlan && !sharedValidateVLAN(fields.vlan)) {
      setValidationError('VLAN must be between 1 and 4094')
      return
    }
    if (fields.mac_address && !sharedValidateMAC(fields.mac_address)) {
      setValidationError('Invalid MAC address format (e.g. AA:BB:CC:DD:EE:FF)')
      return
    }
    if (fields.description && fields.description.length > 1000) {
      setValidationError('Description must be under 1000 characters')
      return
    }
    const data = { ...fields }
    if (NETWORK_DEVICE_TYPES.has(data.device_type)) {
      data.has_elastic = false
      data.has_hx = false
      data.has_sysmon = false
    }
    onSave(data)
  }

  const inputCls = 'w-full px-3 py-2 rounded-lg border bg-[#1e1e1e] border-[#3a3a3a] text-white focus:border-teal-500 outline-none transition-colors'
  const labelCls = 'block text-sm font-medium mb-1 text-gray-300'

  return (
    <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-[60] p-4" onClick={e => { if (e.target === e.currentTarget) onClose() }}>
      <div className="w-full max-w-lg rounded-xl shadow-2xl border bg-[#1a1a1a] border-[#2a2a2a] max-h-[85vh] flex flex-col">
        <div className="px-6 py-4 border-b border-[#2a2a2a] flex items-center justify-between">
          <div>
            <h3 className="text-lg font-semibold text-white">{isAdd ? 'Add to IPAM' : 'Update IPAM Entry'}: {node.ip}</h3>
            <p className="text-sm mt-0.5 text-gray-400">
              {isAdd ? 'Create a new IPAM entry from topology data' : 'Update existing IPAM entry with topology data'}
            </p>
          </div>
          <button onClick={onClose} className="text-gray-400 hover:text-white text-xl">&times;</button>
        </div>
        <div className="px-6 py-4 overflow-y-auto space-y-3 flex-1">
          <div>
            <label className={labelCls}>Network / IP{!isAdd && <span className="ml-2 text-[10px] uppercase tracking-wide text-gray-500">(immutable)</span>}</label>
            <input className={`${inputCls} ${!isAdd ? 'opacity-60 cursor-not-allowed' : ''}`} value={fields.network} disabled={!isAdd} onChange={e => setFields(p => ({ ...p, network: e.target.value }))} />
          </div>
          <div>
            <label className={labelCls}>Network Location {isAdd && '*'}{!isAdd && <span className="ml-2 text-[10px] uppercase tracking-wide text-gray-500">(immutable)</span>}</label>
            {locations.length > 0 ? (
              <select className={`${inputCls} ${!isAdd ? 'opacity-60 cursor-not-allowed' : ''}`} disabled={!isAdd} value={fields.network_location} onChange={e => setFields(p => ({ ...p, network_location: e.target.value }))}>
                <option value="">— Select —</option>
                {locations.map(l => <option key={l.id} value={l.name}>{l.name}</option>)}
              </select>
            ) : (
              <input className={`${inputCls} ${!isAdd ? 'opacity-60 cursor-not-allowed' : ''}`} disabled={!isAdd} value={fields.network_location} onChange={e => setFields(p => ({ ...p, network_location: e.target.value }))} placeholder="e.g. HQ-Building-A" />
            )}
            {!isAdd && <p className="text-[10px] text-gray-500 mt-1">To change network or location, delete and re-add the entry from IPAM table.</p>}
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className={labelCls}>System Name</label>
              <input className={inputCls} value={fields.system_name} onChange={e => setFields(p => ({ ...p, system_name: e.target.value }))} />
            </div>
            <div>
              <label className={labelCls}>Device Type</label>
              <select className={inputCls} value={fields.device_type} onChange={e => setFields(p => ({ ...p, device_type: e.target.value }))}>
                <option value="">—</option>
                {DEVICE_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className={labelCls}>OS</label>
              <select className={inputCls} value={fields.os} onChange={e => setFields(p => ({ ...p, os: e.target.value }))}>
                <option value="">—</option>
                {OS_TYPES.map(o => <option key={o} value={o}>{o}</option>)}
              </select>
            </div>
            <div>
              <label className={labelCls}>VLAN</label>
              <input type="number" aria-label="VLAN" className={inputCls} value={fields.vlan} onChange={e => setFields(p => ({ ...p, vlan: e.target.value }))} min={1} max={4094} />
            </div>
          </div>
          <div>
            <label className={labelCls}>MAC Address</label>
            <input aria-label="MAC Address" className={inputCls} value={fields.mac_address} onChange={e => setFields(p => ({ ...p, mac_address: e.target.value }))} placeholder="e.g. AA:BB:CC:DD:EE:FF" />
          </div>
          <div>
            <label className={labelCls}>Description</label>
            <textarea className={`${inputCls} resize-none`} rows={2} value={fields.description} onChange={e => setFields(p => ({ ...p, description: e.target.value }))} />
          </div>
          <div className="flex flex-wrap gap-4">
            {[['has_elastic', 'Elastic'], ['has_hx', 'HX'], ['has_sysmon', 'Sysmon'], ['has_vuln_scan', 'Vuln Scan'], ['has_ktc', 'KTC']].map(([key, label]) => {
              const disabled = isNetDev && ['has_elastic', 'has_hx', 'has_sysmon'].includes(key)
              return (
                <label key={key}
                  title={disabled ? `${label} monitoring is not applicable to network devices (routers/switches/firewalls).` : ''}
                  className={`flex items-center gap-2 text-sm text-gray-300 ${disabled ? 'opacity-40 cursor-not-allowed' : ''}`}>
                  <input type="checkbox" checked={fields[key] && !disabled} disabled={disabled} onChange={e => setFields(p => ({ ...p, [key]: e.target.checked }))} /> {label}
                </label>
              )
            })}
            {isNetDev && <p className="text-[10px] text-amber-400 w-full">Elastic / HX / Sysmon monitoring is unavailable for network devices and will not be saved.</p>}
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className={labelCls}>Criticality</label>
              <select className={inputCls} value={fields.criticality} onChange={e => setFields(p => ({ ...p, criticality: e.target.value }))}>
                {CRITICALITY_OPTIONS.map(c => <option key={c} value={c}>{c.charAt(0).toUpperCase() + c.slice(1)}</option>)}
              </select>
            </div>
            <div>
              <label className={labelCls}>Security Zone</label>
              <select className={inputCls} value={fields.security_zone} onChange={e => setFields(p => ({ ...p, security_zone: e.target.value }))}>
                {SECURITY_ZONE_OPTIONS.map(z => <option key={z} value={z}>{z.charAt(0).toUpperCase() + z.slice(1)}</option>)}
              </select>
            </div>
          </div>
          {node.vendor && (
            <div className="text-xs text-gray-500 flex items-center gap-2 mt-1">
              <span className="text-gray-400">Vendor detected:</span> {node.vendor}
              {node.macVendor && <span>({node.macVendor})</span>}
            </div>
          )}
        </div>
        <div className="px-6 py-4 border-t border-[#2a2a2a] flex justify-end gap-3">
          <button onClick={onClose} className="px-4 py-2 rounded-lg bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white transition-colors">Cancel</button>
          {validationError && <span role="alert" className="text-xs text-red-400 flex-1">{validationError}</span>}
          <button onClick={handleSave} disabled={saving || !fields.network_location}
            className="px-4 py-2 rounded-lg bg-teal-500 hover:bg-teal-600 text-white transition-colors disabled:opacity-50 flex items-center gap-2">
            {saving && <FiRefreshCw className="w-4 h-4 animate-spin" />}
            {isAdd ? 'Add to IPAM' : 'Update Entry'}
          </button>
        </div>
      </div>
    </div>
  )
}

export default function IPAMTopology({ locationFilter, subnetFilter } = {}) {
  const { isDarkMode } = useTheme()
  const navigate = useNavigate()
  const requestGlobalSearch = useAppStore(state => state.requestGlobalSearch)
  const graphRef = useRef()
  const containerRef = useRef(null)
  const hoveredNodeRef = useRef(null)
  const minimapCanvasRef = useRef(null)
  const needsAutoFitRef = useRef(true)
  const diffTimerRef = useRef(null)
  const forcesFitRef = useRef(null)
  const minimapFrameRef = useRef(0)
  const [clipboardFlash, setClipboardFlash] = useState(null)

  const searchForNode = useCallback((node) => {
    if (!node?.ip || node.id === '__external__') {
      toast.error('This topology node does not have a searchable IP address')
      return
    }
    requestGlobalSearch(node.ip)
  }, [requestGlobalSearch])

  const startInvestigationFromNode = useCallback((node) => {
    if (!node?.ip || node.id === '__external__') {
      toast.error('Select a device with an IP address to start an investigation')
      return
    }
    navigate('/create', {
      state: {
        topologyNode: {
          ip: node.ip,
          label: node.label,
          role: node.role,
          deviceType: node.deviceType,
          os: node.os,
          subnet: node.subnet,
          location: node.location,
          vendor: node.vendor,
          connections: node.connections,
          bytes: node.bytes,
          alertCount: node.alertCount,
        },
      },
    })
  }, [navigate])

  const [graphData, setGraphData] = useState({ nodes: [], links: [] })
  const graphDataRef = useRef(graphData)
  const expansionRequestRef = useRef(0)
  const [expansionState, setExpansionState] = useState({ loading: false, message: '', error: '', sources: [], identitySources: [], identityStatus: [], seedId: null })
  const [loading, setLoading] = useState(true)
  const [isRefreshing, setIsRefreshing] = useState(false)
  const [error, setError] = useState(null)
  const [topologyMeta, setTopologyMeta] = useState({})

  const [selectedNode, setSelectedNode] = useState(null)
  const [selectedLink, setSelectedLink] = useState(null)
  const [showTopologyList, setShowTopologyList] = useState(false)
  const topologyListId = useId()
  const detailPanelRef = useRef(null)
  const topologyListRef = useRef(null)
  const topologyListButtonRef = useRef(null)
  const listSelectionRef = useRef(false)
  const [eventPort, setEventPort] = useState('')
  const [eventSearch, setEventSearch] = useState({ loading: false, data: null, error: null })
  const [fileActivity, setFileActivity] = useState({ loading: false, data: null, error: null })
  const [hoveredNodeId, setHoveredNodeId] = useState(null)
  const [isExpanded, setIsExpanded] = useState(false)
  const [showFilters, setShowFilters] = useState(false)
  const [showLegend, setShowLegend] = useState(false)
  const [showHistory, setShowHistory] = useState(false)
  const [searchQuery, setSearchQuery] = useState(() => new URLSearchParams(window.location.search).get('ipam_topology_search') || '')
  const [searchResults, setSearchResults] = useState([])
  const [searchHasMore, setSearchHasMore] = useState(false)
  const [searchIdx, setSearchIdx] = useState(-1)
  const [timeRange, setTimeRange] = useState(() => {
    try {
      const p = new URLSearchParams(window.location.search)
      const v = p.get('ipam_topology_time')
      return v || '7d'
    } catch {
      return '7d'
    }
  })
  const [customStart, setCustomStart] = useState(() => {
    try {
      const p = new URLSearchParams(window.location.search)
      return p.get('ipam_topology_start') || ''
    } catch {
      return ''
    }
  })
  const [customEnd, setCustomEnd] = useState(() => {
    try {
      const p = new URLSearchParams(window.location.search)
      return p.get('ipam_topology_end') || ''
    } catch {
      return ''
    }
  })
  const [appliedCustomRange, setAppliedCustomRange] = useState(() => {
    try {
      const p = new URLSearchParams(window.location.search)
      const start = p.get('ipam_topology_start')
      const end = p.get('ipam_topology_end')
      if (start && end) {
        return { start: new Date(start).toISOString(), end: new Date(end).toISOString() }
      }
      return null
    } catch {
      return null
    }
  }) // { start, end } in ISO once applied
  const [showCustomPicker, setShowCustomPicker] = useState(false)
  const [maxNodes, setMaxNodes] = useState(500)
  const [showAlertOverlay, setShowAlertOverlay] = useState(false)
  const [showUnmonitoredHighlight, setShowUnmonitoredHighlight] = useState(false)
  const [showTraffic, setShowTraffic] = useState(true)
  const [showConnections, setShowConnections] = useState(() => new URLSearchParams(window.location.search).get('ipam_topology_connections') !== '0')
  const [nodeSizeScale, setNodeSizeScale] = useState(1)
  const [labelSizeScale, setLabelSizeScale] = useState(1)
  const [labelMode, setLabelMode] = useState('auto')
  const [spreadLayout, setSpreadLayout] = useState(true)
  const [groupBySubnet, setGroupBySubnet] = useState(true)
  const [isolateNodeId, setIsolateNodeId] = useState(null)
  const [isolateExpansionWindow, setIsolateExpansionWindow] = useState('topology')
  const [focusNodeIds, setFocusNodeIds] = useState(null) // Set<string> for multi-IP focus mode
  const [focusAlerts, setFocusAlerts] = useState(() => new URLSearchParams(window.location.search).get('ipam_topology_alerts') === '1')
  const [identityConflictsOnly, setIdentityConflictsOnly] = useState(() => new URLSearchParams(window.location.search).get('ipam_topology_conflicts') === '1')
  const [freshnessFilter, setFreshnessFilter] = useState(() => {
    const value = new URLSearchParams(window.location.search).get('ipam_topology_freshness')
    return ['fresh', 'stale', 'unknown'].includes(value) ? value : 'all'
  })
  const [visibleRoles, setVisibleRoles] = useState(() => {
    const hidden = new Set((new URLSearchParams(window.location.search).get('ipam_topology_hidden_roles') || '').split(','))
    return Object.fromEntries(Object.keys(ROLE_CONFIG).map(role => [role, !hidden.has(role)]))
  })
  const [contextMenu, setContextMenu] = useState(null)
  const [ipamModal, setIpamModal] = useState(null) // { mode: 'add'|'update', node }
  const [ipamSaving, setIpamSaving] = useState(false)
  const [ipamLocations, setIpamLocations] = useState([])
  const [externalPeersModal, setExternalPeersModal] = useState(null) // { ip, loading, peers, error }
  const queryClient = useQueryClient()
  const invalidateIpamCaches = useCallback(() => {
    // Refresh any cached IPAM list/discovery/dashboard queries elsewhere in the app
    queryClient.invalidateQueries({ predicate: (q) => {
      const k = Array.isArray(q.queryKey) ? q.queryKey[0] : q.queryKey
      return typeof k === 'string' && k.toLowerCase().includes('ipam')
    }})
  }, [queryClient])
  const [collapsedSubnets, setCollapsedSubnets] = useState(new Set())
  const [autoRefresh, setAutoRefresh] = useState(0)
  const autoRefreshRef = useRef(null)
  const [snapshots, setSnapshots] = useState([])
  const [snapshotsLoading, setSnapshotsLoading] = useState(false)
  const [dataSource, setDataSource] = useState(null) // 'cached' | 'live'
  const [pendingLiveData, setPendingLiveData] = useState(null)
  const [diffHighlights, setDiffHighlights] = useState(null) // {added: Set, removed: Set, changed: Set}

  useEffect(() => { graphDataRef.current = graphData }, [graphData])
  useEffect(() => {
    if (showTopologyList) topologyListRef.current?.focus()
  }, [showTopologyList])

  const expandSelectedNode = useCallback(async (targetNode = selectedNode) => {
    const seed = targetNode
    if (!seed?.ip || seed.id === '__external__') return
    const requestId = ++expansionRequestRef.current
    setExpansionState({ loading: true, message: '', error: '', sources: [], identitySources: [], identityStatus: [], seedId: seed.id })
    try {
      const useTopologyWindow = isolateExpansionWindow === 'topology'
      const useTimeFilter = isolateExpansionWindow !== 'all'
      const requestRange = useTopologyWindow ? timeRange : isolateExpansionWindow
      const requestCustomRange = useTopologyWindow ? appliedCustomRange : null
      const result = await expandIPAMTopology({
        seed_ip: seed.ip,
        time_range: requestRange === 'custom' ? '7d' : requestRange,
        start: requestCustomRange?.start || null,
        end: requestCustomRange?.end || null,
        time_filter: useTimeFilter,
        max_neighbors: 50,
      })
      if (requestId !== expansionRequestRef.current) return
      const current = graphDataRef.current
      const nodesById = new Map(current.nodes.map(node => [node.id, node]))
      const addedNodes = []
      for (const incoming of (result.nodes || [])) {
        const existing = nodesById.get(incoming.id)
        if (existing) {
          // An expansion may have revalidated or removed the inventory observation.
          existing.inventoryObservation = incoming.inventoryObservation
          // Keep existing D3/layout/topology state; only fill identity evidence
          // that the existing graph node does not already carry.
          if (incoming.identityEvidence) {
            const identityPatch = {}
            for (const key of ['hostname', 'macAddress', 'dnsHostnames', 'identitySources', 'identityEvidence']) {
              if (incoming[key] != null && (existing[key] == null || (Array.isArray(existing[key]) && existing[key].length === 0))) {
                identityPatch[key] = incoming[key]
              }
            }
            if (incoming.hasDiscovery) identityPatch.hasDiscovery = true
            if (!existing.inIPAM && (!existing.label || existing.label === existing.ip) && incoming.hostname) identityPatch.label = incoming.hostname
            Object.assign(existing, identityPatch)
          }
          continue
        } else {
          const anchor = nodesById.get(seed.id)
          const node = { ...incoming }
          if (Number.isFinite(anchor?.x) && Number.isFinite(anchor?.y)) {
            node.x = anchor.x + (Math.random() - 0.5) * 24
            node.y = anchor.y + (Math.random() - 0.5) * 24
          }
          nodesById.set(node.id, node)
          addedNodes.push(node)
        }
      }
      const linkIds = new Set(current.links.map(link => {
        const source = link.source?.id || link.source
        const target = link.target?.id || link.target
        return `${source}|${target}`
      }))
      const addedLinks = []
      for (const incoming of (result.links || [])) {
        const source = incoming.source?.id || incoming.source
        const target = incoming.target?.id || incoming.target
        const key = `${source}|${target}`
        if (!linkIds.has(key)) {
          addedLinks.push({ ...incoming, source: nodesById.get(source), target: nodesById.get(target) })
          linkIds.add(key)
        }
      }
      const merged = {
        nodes: [...current.nodes, ...addedNodes],
        links: [...current.links, ...addedLinks],
      }
      graphDataRef.current = merged
      setGraphData(merged)
      setSelectedNode(prev => prev?.id === seed.id ? (nodesById.get(seed.id) || prev) : prev)
      const observedNeighborCount = Math.max(0, (result.nodes || []).length - 1)
      const expansionMessage = addedNodes.length === 0 && addedLinks.length === 0
        ? `No new nodes or links were added; ${observedNeighborCount} neighbor${observedNeighborCount === 1 ? '' : 's'} observed (already present or none found)`
        : `${addedNodes.length} new node${addedNodes.length === 1 ? '' : 's'} and ${addedLinks.length} new link${addedLinks.length === 1 ? '' : 's'} added (${observedNeighborCount} neighbor${(result.nodes || []).length === 2 ? '' : 's'} observed)`
      setExpansionState({
        loading: false,
        message: `${expansionMessage}${result.truncated ? ' · capped at 50' : ''}${result.complete ? '' : ' · results may be incomplete'} · ${!useTimeFilter ? 'all available time' : requestCustomRange ? 'custom time window' : requestRange}`,
        error: result.warning || '',
        sources: result.sources || [],
        identitySources: (result.identity_enrichment?.sources || [])
          .map(source => typeof source === 'string' ? source : source.name)
          .filter(Boolean),
        identityStatus: result.identity_enrichment?.sources || [],
        seedId: seed.id,
      })
      if (addedNodes.length || addedLinks.length) graphRef.current?.d3ReheatSimulation()
    } catch (e) {
      if (requestId === expansionRequestRef.current) {
        setExpansionState({ loading: false, message: '', error: e?.response?.data?.detail || e?.message || 'Neighbor expansion failed', sources: [], identitySources: [], identityStatus: [], seedId: seed.id })
      }
    }
  }, [selectedNode, timeRange, appliedCustomRange, isolateExpansionWindow])

  const applyTopologyResult = useCallback((result, source, prevData = null) => {
    // Compute diff highlights when transitioning from cached → live
    if (prevData && prevData.nodes.length > 0) {
      const oldIds = new Set(prevData.nodes.map(n => n.id))
      const newIds = new Set((result.nodes || []).map(n => n.id))
      const added = new Set([...newIds].filter(id => !oldIds.has(id)))
      const removed = new Set([...oldIds].filter(id => !newIds.has(id)))
      const changed = new Set()
      const oldNodesById = new Map(prevData.nodes.map(node => [node.id, node]))
      for (const n of (result.nodes || [])) {
        const old = oldNodesById.get(n.id)
        if (old && (old.connections !== n.connections || old.role !== n.role)) {
          changed.add(n.id)
        }
      }
      if (added.size > 0 || removed.size > 0 || changed.size > 0) {
        setDiffHighlights({ added, removed, changed })
        // Auto-clear diff highlights after 15 seconds
        if (diffTimerRef.current) clearTimeout(diffTimerRef.current)
        diffTimerRef.current = setTimeout(() => setDiffHighlights(null), 15000)
      }
    }
    const nextGraphData = { nodes: result.nodes || [], links: result.links || [] }
    graphDataRef.current = nextGraphData
    setGraphData(nextGraphData)
    // Refresh selectedNode with updated data from the new graph
    const resultNodesById = new Map((result.nodes || []).map(node => [node.id, node]))
    setSelectedNode(prev => {
      if (!prev) return null
      return resultNodesById.get(prev.id) || null
    })
    setSelectedLink(prev => findUpdatedSelectedLink(prev, result.links || []))
    setTopologyMeta({
      nodeCount: result.nodeCount,
      linkCount: result.linkCount,
      timestamp: result.timestamp || result.cached_at || '',
      time_range: result.time_range,
      knownCount: result.knownCount || 0,
      discoveredCount: result.discoveredCount || 0,
      peerCount: result.peerCount || 0,
      externalFiltered: result.externalFiltered || 0,
      ipamSubnets: result.ipamSubnets || 0,
      sourcesQueried: result.sources_queried || [],
      totalHits: result.totalHits || 0,
      ipamOnly: result.ipamOnly || false,
      warning: result.warning || '',
      maxNodes: result.maxNodes || result.max_nodes || null,
      truncated: !!result.truncated,
      diagnostics: result.diagnostics || {},
    })
    setDataSource(source)
    setPendingLiveData(null)
  }, [])

  // Ref for stable access in auto-refresh without resetting interval
  const fetchTopologyRef = useRef(null)
  const searchInputRef = useRef(null)

  // --- Fetch (live scan) ---
  const fetchTopology = useCallback(async (range, { silent = false, customRange = null } = {}) => {
    if (!silent) {
      const isInitial = graphData.nodes.length === 0
      if (isInitial) setLoading(true)
      else setIsRefreshing(true)
    } else {
      setIsRefreshing(true)
    }
    setError(null)
    setIsolateNodeId(null)
    try {
      const opts = { time_range: range, max_nodes: maxNodes }
      if (customRange?.start && customRange?.end) {
        opts.start = customRange.start
        opts.end = customRange.end
      }
      const result = await getIPAMTopology(opts)
      if (result.error) {
        setError(result.error)
        if (graphData.nodes.length === 0) setGraphData({ nodes: [], links: [] })
      } else if (silent && dataSource === 'cached') {
        // Background refresh — compare both node AND link counts to detect changes
        const newNodeCount = (result.nodes || []).length
        const newLinkCount = (result.links || []).length
        const oldNodeCount = graphData.nodes.length
        const oldLinkCount = graphData.links.length
        if (newNodeCount !== oldNodeCount || newLinkCount !== oldLinkCount) {
          setPendingLiveData(result)
        } else {
          applyTopologyResult(result, 'live', graphData)
        }
      } else {
        applyTopologyResult(result, 'live', silent ? graphData : null)
      }
    } catch (e) {
      const msg = e.message || 'Failed to load topology'
      if (!silent || graphData.nodes.length === 0) setError(msg)
      if (graphData.nodes.length === 0) setGraphData({ nodes: [], links: [] })
    } finally {
      setLoading(false)
      setIsRefreshing(false)
    }
  }, [maxNodes, graphData, dataSource, applyTopologyResult])

  useEffect(() => { fetchTopologyRef.current = fetchTopology }, [fetchTopology])

  // Keyboard shortcuts: Ctrl/Cmd+R refresh, Ctrl/Cmd+F focus search,
  // Esc close panels/menus, L toggle legend
  useEffect(() => {
    const onKey = (e) => {
      const tgt = e.target
      const tag = tgt && (tgt.tagName || '').toUpperCase()
      const isTyping = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || tgt?.isContentEditable
      const mod = e.ctrlKey || e.metaKey
      if (mod && (e.key === 'r' || e.key === 'R')) {
        // Allow page refresh fallback if alt is held
        if (e.altKey) return
        e.preventDefault()
        triggerRefresh()
        return
      }
      if (mod && (e.key === 'f' || e.key === 'F')) {
        e.preventDefault()
        searchInputRef.current?.focus()
        searchInputRef.current?.select()
        return
      }
      if (e.key === 'Escape') {
        if (contextMenu) { setContextMenu(null); return }
        if (ipamModal) { setIpamModal(null); return }
        if (externalPeersModal) { setExternalPeersModal(null); return }
        if (selectedNode) {
          setSelectedNode(null)
          if (listSelectionRef.current) topologyListButtonRef.current?.focus()
          listSelectionRef.current = false
          return
        }
        if (selectedLink) {
          setSelectedLink(null)
          if (listSelectionRef.current) topologyListButtonRef.current?.focus()
          listSelectionRef.current = false
          return
        }
        if (showTopologyList) { setShowTopologyList(false); topologyListButtonRef.current?.focus(); return }
        if (showLegend) { setShowLegend(false); return }
        if (showFilters) { setShowFilters(false); return }
        if (showHistory) { setShowHistory(false); return }
        return
      }
      if (!isTyping && (e.key === 'l' || e.key === 'L') && !mod && !e.altKey && !e.shiftKey) {
        setShowLegend(v => !v)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [timeRange, contextMenu, ipamModal, externalPeersModal, selectedNode, selectedLink, showTopologyList, showLegend, showFilters, showHistory])

  // --- Stale-while-revalidate: load cached first, then live scan in background ---
  useEffect(() => {
    let cancelled = false
    const loadWithCache = async () => {
      // Custom range: skip cache lookups (each window is one-off), require both fields
      if (timeRange === 'custom') {
        if (!appliedCustomRange?.start || !appliedCustomRange?.end) {
          // Awaiting user to apply custom dates — don't fetch yet
          setLoading(false)
          return
        }
        needsAutoFitRef.current = true
        if (!cancelled) fetchTopologyRef.current?.(timeRange, { customRange: appliedCustomRange })
        return
      }
      setLoading(true)
      setError(null)
      try {
        const cached = await getLatestTopology(timeRange)
        if (!cancelled && cached && cached.cached && (cached.nodes?.length || 0) > 0) {
          applyTopologyResult(cached, 'cached')
          setLoading(false)
          // Check if new data exists before doing a full scan
          try {
            const check = await checkTopologyNewData(timeRange, cached.cached_at)
            if (!cancelled && check && !check.has_new_data) {
              // No new data since last snapshot — skip scan, mark as live
              setDataSource('live')
              return
            }
          } catch (_) { /* proceed with background scan on check failure */ }
          // Background refresh
          if (!cancelled) fetchTopologyRef.current?.(timeRange, { silent: true })
          return
        }
      } catch (_) { /* ignore cache miss */ }
      // No cache — do a normal live fetch
      if (!cancelled) fetchTopologyRef.current?.(timeRange)
    }
    needsAutoFitRef.current = true
    loadWithCache()
    return () => { cancelled = true }
  }, [timeRange, maxNodes, appliedCustomRange])

  // Stable ref so refresh helpers always see latest custom range without re-binding intervals
  const appliedCustomRangeRef = useRef(null)
  useEffect(() => { appliedCustomRangeRef.current = appliedCustomRange }, [appliedCustomRange])

  // Persist topology time window in URL so deep-links/reloads keep context.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    params.set('ipam_topology_time', timeRange)
    if (timeRange === 'custom' && customStart && customEnd) {
      params.set('ipam_topology_start', customStart)
      params.set('ipam_topology_end', customEnd)
    } else {
      params.delete('ipam_topology_start')
      params.delete('ipam_topology_end')
    }
    const newUrl = `${window.location.pathname}?${params.toString()}${window.location.hash}`
    window.history.replaceState(null, '', newUrl)
  }, [timeRange, customStart, customEnd])

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const hidden = Object.keys(ROLE_CONFIG).filter(role => visibleRoles[role] === false)
    if (hidden.length) params.set('ipam_topology_hidden_roles', hidden.join(','))
    else params.delete('ipam_topology_hidden_roles')
    if (identityConflictsOnly) params.set('ipam_topology_conflicts', '1')
    else params.delete('ipam_topology_conflicts')
    if (freshnessFilter !== 'all') params.set('ipam_topology_freshness', freshnessFilter)
    else params.delete('ipam_topology_freshness')
    if (focusAlerts) params.set('ipam_topology_alerts', '1')
    else params.delete('ipam_topology_alerts')
    if (!showConnections) params.set('ipam_topology_connections', '0')
    else params.delete('ipam_topology_connections')
    if (searchQuery) params.set('ipam_topology_search', searchQuery)
    else params.delete('ipam_topology_search')
    window.history.replaceState(null, '', `${window.location.pathname}?${params.toString()}${window.location.hash}`)
  }, [visibleRoles, identityConflictsOnly, freshnessFilter, focusAlerts, showConnections, searchQuery])

  const triggerRefresh = useCallback((silent = false) => {
    if (timeRange === 'custom') {
      const cr = appliedCustomRangeRef.current
      if (!cr?.start || !cr?.end) return
      fetchTopologyRef.current?.(timeRange, { silent, customRange: cr })
    } else {
      fetchTopologyRef.current?.(timeRange, { silent })
    }
  }, [timeRange])

  // Auto-refresh (uses ref to avoid resetting interval on fetchTopology changes)
  useEffect(() => {
    if (autoRefreshRef.current) clearInterval(autoRefreshRef.current)
    if (autoRefresh > 0) {
      autoRefreshRef.current = setInterval(() => triggerRefresh(false), autoRefresh * 1000)
    }
    return () => { if (autoRefreshRef.current) clearInterval(autoRefreshRef.current) }
  }, [autoRefresh, triggerRefresh])

  // Load IPAM locations for the add/update modal
  useEffect(() => {
    getIPAMLocations().then(data => setIpamLocations(Array.isArray(data) ? data : []))
      .catch(() => setIpamLocations([]))
  }, [])

  // Map IPAM device_type string to a topology role key (mirrors backend map_role logic)
  const mapDeviceTypeToRole = useCallback((deviceType) => {
    if (!deviceType) return 'unknown'
    const dt = deviceType.toLowerCase()
    if (dt.includes('router')) return 'router'
    if (dt.includes('firewall')) return 'firewall'
    if (dt.includes('switch')) return 'switch'
    if (dt.includes('server')) return 'server'
    if (dt.includes('client') || dt.includes('workstation')) return 'client'
    if (dt.includes('printer')) return 'printer'
    if (dt.includes('mobile')) return 'client'
    if (dt.includes('access') && dt.includes('point')) return 'access_point'
    return 'unknown'
  }, [])

  // --- IPAM Add / Update from topology node ---
  const handleAddToIPAM = useCallback(async (formData) => {
    setIpamSaving(true)
    // Declare cleaned outside try so the catch block can reference it
    const cleaned = { ...formData }
    if (cleaned.vlan === '' || cleaned.vlan === null) delete cleaned.vlan
    else cleaned.vlan = parseInt(cleaned.vlan, 10) || undefined
    if (!cleaned.mac_address) delete cleaned.mac_address
    try {
      const res = await createIPAMEntry(cleaned)
      if (res && !res.error) {
        setIpamModal(null)
        toast.success('Added to IPAM')
        invalidateIpamCaches()
        triggerRefresh(true)
      } else {
        setIpamModal(null)
        toast.error(res?.error || 'Failed to create IPAM entry')
      }
    } catch (e) {
      const status = e?.response?.status
      const detail = e?.response?.data?.detail || e?.message
      setIpamModal(null)
      if (status === 409) {
        toast(`${cleaned.network} is already in IPAM`, { icon: 'ℹ️' })
        invalidateIpamCaches()
        triggerRefresh(true)
      } else {
        toast.error(detail || 'Failed to create IPAM entry')
      }
    } finally {
      setIpamSaving(false)
    }
  }, [invalidateIpamCaches, triggerRefresh])

  const handleUpdateIPAM = useCallback(async (entryId, formData, nodeId) => {
    setIpamSaving(true)
    try {
      // Strip fields not accepted by IPAMEntryUpdate and clean empty values
      const { network_location, ...updateFields } = formData
      if (updateFields.vlan === '' || updateFields.vlan === null) delete updateFields.vlan
      else updateFields.vlan = parseInt(updateFields.vlan, 10) || undefined
      if (!updateFields.mac_address) delete updateFields.mac_address
      if (!updateFields.network) delete updateFields.network
      const res = await updateIPAMEntry({ id: entryId, ...updateFields })
      if (res && !res.error) {
        setIpamModal(null)
        toast.success('IPAM entry updated')
        invalidateIpamCaches()
        // Optimistically update the node's role and deviceType in graphData so
        // the canvas icon refreshes immediately without waiting for the full rescan.
        if (nodeId && formData.device_type !== undefined) {
          const newRole = mapDeviceTypeToRole(formData.device_type)
          // react-force-graph-2d retains node objects by id (to preserve d3
          // simulation position). If we hand it a *new* object for the same id it
          // discards our copy and keeps the stale retained one, so the drawn icon
          // never changes until a full reload. We therefore mutate the SAME object
          // reference in place — that is the very object the library holds — and
          // keep its identity stable so the new role is what gets painted.
          setGraphData(prev => {
            const nodes = prev.nodes.map(n => {
              if (n.id !== nodeId) return n
              n.role = newRole
              n.deviceType = formData.device_type
              return n
            })
            return { nodes, links: prev.links }
          })
          setSelectedNode(prev =>
            prev && prev.id === nodeId
              ? { ...prev, role: newRole, deviceType: formData.device_type }
              : prev
          )
          // Force the canvas to repaint immediately with the updated role icon.
          // refresh() re-renders the current frame; d3ReheatSimulation() guarantees
          // at least one tick so the paint definitely happens even when the layout
          // has already cooled to alpha 0.
          requestAnimationFrame(() => {
            graphRef.current?.refresh?.()
            graphRef.current?.d3ReheatSimulation?.()
          })
        }
        triggerRefresh(true)
      } else {
        toast.error(res?.error || 'Failed to update IPAM entry')
      }
    } catch (e) {
      toast.error(e?.response?.data?.detail || e?.message || 'Failed to update IPAM entry')
    } finally {
      setIpamSaving(false)
    }
  }, [invalidateIpamCaches, mapDeviceTypeToRole, triggerRefresh])

  const openExternalPeers = useCallback(async (ip) => {
    setExternalPeersModal({ ip, loading: true, peers: [], error: null })
    try {
      const data = await getTopologyExternalPeers(ip, { time_range: timeRange, limit: 200 })
      setExternalPeersModal({ ip, loading: false, peers: data.peers || [], error: null })
    } catch (e) {
      setExternalPeersModal({ ip, loading: false, peers: [],
        error: e?.response?.data?.detail || e?.message || 'Failed to load external peers' })
    }
  }, [timeRange])

  const loadSelectedLinkEvents = useCallback(async (port = '') => {
    const sourceIp = selectedLink?.source?.ip || selectedLink?.source?.id || selectedLink?.source
    const targetIp = selectedLink?.target?.ip || selectedLink?.target?.id || selectedLink?.target
    if (!sourceIp || !targetIp || selectedLink?.isExternalSummary) return
    setEventSearch({ loading: true, data: null, error: null })
    try {
      const queryRange = timeRange === 'custom' && appliedCustomRange?.start && appliedCustomRange?.end
        ? `${Math.max(1, Math.ceil((Date.now() - new Date(appliedCustomRange.start).getTime()) / 86400000))}d`
        : timeRange === 'custom' ? '7d' : timeRange
      const data = await getIPAMTopologyEvents({ source_ip: sourceIp, target_ip: targetIp,
        time_range: queryRange,
        port: port === '' ? null : Number(port), limit: 50 })
      setEventSearch({ loading: false, data, error: null })
    } catch (e) {
      setEventSearch({ loading: false, data: null,
        error: e?.response?.data?.detail || e?.message || 'Failed to load traffic events' })
    }
  }, [selectedLink, timeRange, appliedCustomRange])

  const loadFileActivity = useCallback(async (ip) => {
    if (!ip) return
    setFileActivity({ loading: true, data: null, error: null })
    try {
      const queryRange = timeRange === 'custom' && appliedCustomRange?.start && appliedCustomRange?.end
        ? `${Math.max(1, Math.ceil((Date.now() - new Date(appliedCustomRange.start).getTime()) / 86400000))}d`
        : timeRange === 'custom' ? '7d' : timeRange
      const data = await getIPAMTopologyFileActivity({ ip,
        time_range: queryRange, limit: 50 })
      setFileActivity({ loading: false, data, error: null })
    } catch (e) {
      setFileActivity({ loading: false, data: null,
        error: e?.response?.data?.detail || e?.message || 'Failed to load file activity' })
    }
  }, [timeRange, appliedCustomRange])

  useEffect(() => {
    setEventSearch({ loading: false, data: null, error: null })
    setEventPort('')
  }, [selectedLink, timeRange, appliedCustomRange])

  useEffect(() => {
    setFileActivity({ loading: false, data: null, error: null })
  }, [selectedNode, timeRange, appliedCustomRange])

  // Fetch snapshots when history panel opens
  useEffect(() => {
    if (showHistory) {
      setSnapshotsLoading(true)
      getTopologySnapshots(30).then(setSnapshots).catch(() => setSnapshots([])).finally(() => setSnapshotsLoading(false))
    }
  }, [showHistory])

  // --- Filtering pipeline ---
  const filteredGraphData = useMemo(() => {
    let nodes = graphData.nodes.filter(n => visibleRoles[n.role] !== false && !collapsedSubnets.has(n.subnet))
    // Apply location/subnet scope filters when rendered inside drill-down views
    if (locationFilter) {
      nodes = nodes.filter(n => n.location === locationFilter)
    }
    if (subnetFilter) {
      nodes = nodes.filter(n => n.subnet === subnetFilter)
    }
    if (identityConflictsOnly) {
      nodes = nodes.filter(hasIdentityConflict)
    }
    if (freshnessFilter !== 'all') {
      nodes = nodes.filter(node => getAssetObservationFreshness(node).status === freshnessFilter)
    }
    const visibleIPs = new Set(nodes.map(n => n.id))
    const visibleLinks = graphData.links.filter(l => visibleIPs.has(l.source?.id || l.source) && visibleIPs.has(l.target?.id || l.target))
    return { nodes, links: visibleLinks }
  }, [graphData, visibleRoles, collapsedSubnets, locationFilter, subnetFilter, identityConflictsOnly, freshnessFilter])

  const alertFilteredData = useMemo(() => {
    if (!focusAlerts) return filteredGraphData
    const alertNodes = new Set(filteredGraphData.nodes.filter(n => n.alertCount > 0).map(n => n.id))
    if (alertNodes.size === 0) return filteredGraphData
    const neighborIPs = new Set(alertNodes)
    filteredGraphData.links.forEach(l => {
      const src = l.source?.id || l.source
      const tgt = l.target?.id || l.target
      if (alertNodes.has(src)) neighborIPs.add(tgt)
      if (alertNodes.has(tgt)) neighborIPs.add(src)
    })
    return {
      nodes: filteredGraphData.nodes.filter(n => neighborIPs.has(n.id)),
      links: filteredGraphData.links.filter(l => neighborIPs.has(l.source?.id || l.source) && neighborIPs.has(l.target?.id || l.target)),
    }
  }, [filteredGraphData, focusAlerts])

  const displayGraphData = useMemo(() => {
    if (isolateNodeId) {
      // Isolation is a deliberate focus override: unrelated role, subnet, or
      // alert-focus filters must not hide observed neighbors of the isolated host.
      const connectedLinks = graphData.links.filter(l => {
        const src = l.source?.id || l.source
        const tgt = l.target?.id || l.target
        return src === isolateNodeId || tgt === isolateNodeId
      })
      const connectedIPs = new Set([isolateNodeId])
      connectedLinks.forEach(l => {
        connectedIPs.add(l.source?.id || l.source)
        connectedIPs.add(l.target?.id || l.target)
      })
      return {
        nodes: graphData.nodes.filter(n => connectedIPs.has(n.id)),
        links: connectedLinks,
      }
    }
    if (focusNodeIds && focusNodeIds.size > 0) {
      // Keep pinned nodes + every node they're 1-hop connected to. Keep all
      // links among the resulting set so pinned↔pinned relationships stay visible.
      const connectedIPs = new Set(focusNodeIds)
      alertFilteredData.links.forEach(l => {
        const src = l.source?.id || l.source
        const tgt = l.target?.id || l.target
        if (focusNodeIds.has(src)) connectedIPs.add(tgt)
        if (focusNodeIds.has(tgt)) connectedIPs.add(src)
      })
      const links = alertFilteredData.links.filter(l => {
        const src = l.source?.id || l.source
        const tgt = l.target?.id || l.target
        return connectedIPs.has(src) && connectedIPs.has(tgt)
      })
      return {
        nodes: alertFilteredData.nodes.filter(n => connectedIPs.has(n.id)),
        links,
      }
    }
    return alertFilteredData
  }, [alertFilteredData, graphData, isolateNodeId, focusNodeIds])

  const evidenceReviewSummary = useMemo(() => {
    const observations = graphData.nodes.reduce((counts, node) => {
      counts[getAssetObservationFreshness(node).status] += 1
      return counts
    }, { fresh: 0, stale: 0, unknown: 0 })
    const links = graphData.links.reduce((counts, link) => {
      counts[getLinkObservationFreshness(link).status] += 1
      return counts
    }, { fresh: 0, stale: 0, unknown: 0 })
    return {
      conflicts: graphData.nodes.filter(hasIdentityConflict).length,
      observations,
      links,
    }
  }, [graphData])

  // --- Subnet groups ---
  const subnetGroups = useMemo(() => {
    const groups = {}
    let idx = 0
    displayGraphData.nodes.forEach(n => {
      const subnet = n.subnet || 'Unknown'
      if (!groups[subnet]) groups[subnet] = { nodes: [], colorIdx: idx++ % ZONE_COLORS.length }
      groups[subnet].nodes.push(n)
    })
    return groups
  }, [displayGraphData])

  const stats = useMemo(() => {
    const counts = {}
    let alertCount = 0, discoveredCount = 0, unmonitoredCount = 0, peerCount = 0
    displayGraphData.nodes.forEach(n => {
      counts[n.role] = (counts[n.role] || 0) + 1
      if (n.alertCount > 0) alertCount++
      if (n.networkStatus === 'discovered') discoveredCount++
      if (n.networkStatus === 'peer') peerCount++
      if (!n.hasElastic && !n.hasHx && n.role !== 'router' && n.role !== 'switch' && n.role !== 'external') unmonitoredCount++
    })
    return { ...counts, _alertDevices: alertCount, _discoveredDevices: discoveredCount, _peerDevices: peerCount, _unmonitoredDevices: unmonitoredCount }
  }, [displayGraphData])

  const nodeCount = displayGraphData.nodes.length
  const disableParticles = nodeCount > 300
  const isLargeGraph = nodeCount > 800

  // --- Search (multi-token: IP / CIDR / hostname / vendor) ---
  // Tokens are split on commas, semicolons, or whitespace. A node matches if
  // ANY token matches. Each token is classified as CIDR, exact IP, or text.
  useEffect(() => {
    if (!searchQuery.trim()) { setSearchResults([]); setSearchHasMore(false); setSearchIdx(-1); return }
    const timer = setTimeout(() => {
      const tokens = searchQuery
        .split(/[\s,;]+/)
        .map(t => t.trim())
        .filter(Boolean)
      if (tokens.length === 0) { setSearchResults([]); setSearchHasMore(false); setSearchIdx(-1); return }

      const classified = tokens.map(t => {
        if (t.includes('/') && isValidCIDR(t)) return { kind: 'cidr', value: t }
        if (isValidIP(t)) return { kind: 'ip', value: t }
        return { kind: 'text', value: t.toLowerCase() }
      })

      const matched = new Set()
      const results = []
      for (const n of displayGraphData.nodes) {
        if (matched.has(n.id)) continue
        const hit = classified.some(tok => {
          if (tok.kind === 'cidr') return n.ip && isIPInSubnet(n.ip, tok.value)
          if (tok.kind === 'ip')   return n.ip === tok.value
          return (
            (n.label && n.label.toLowerCase().includes(tok.value)) ||
            (n.ip && n.ip.toLowerCase().includes(tok.value)) ||
            (n.vendor && n.vendor.toLowerCase().includes(tok.value))
          )
        })
        if (hit) {
          matched.add(n.id)
          results.push(n)
          if (results.length > 100) break
        }
      }
      setSearchHasMore(results.length > 100)
      const visibleResults = results.slice(0, 100)
      setSearchResults(visibleResults)
      setSearchIdx(visibleResults.length > 0 ? 0 : -1)
    }, 200)
    return () => clearTimeout(timer)
  }, [searchQuery, displayGraphData])

  // Focus mode actions (state declared earlier so displayGraphData can read it)
  const focusMatches = useCallback(() => {
    if (searchResults.length < 1) return
    setFocusNodeIds(new Set(searchResults.map(n => n.id)))
    setIsolateNodeId(null)
    setTimeout(() => graphRef.current?.zoomToFit(600, 80), 150)
  }, [searchResults])
  const clearFocus = useCallback(() => {
    setFocusNodeIds(null)
    setTimeout(() => graphRef.current?.zoomToFit(400, 60), 150)
  }, [])

  const navigateSearch = useCallback((dir) => {
    if (searchResults.length === 0) return
    const newIdx = (searchIdx + dir + searchResults.length) % searchResults.length
    setSearchIdx(newIdx)
    const node = searchResults[newIdx]
    if (node && graphRef.current) {
      setSelectedNode(node)
      graphRef.current.centerAt(node.x, node.y, 800)
    }
  }, [searchResults, searchIdx])

  const handleSearchSelect = useCallback((node) => {
    setSelectedNode(node)
    setSearchQuery('')
    setSearchResults([])
    setSearchHasMore(false)
    setSearchIdx(-1)
    if (graphRef.current && node) {
      graphRef.current.centerAt(node.x, node.y, 800)
    }
  }, [])

  // --- Interactions ---
  const handleNodeClick = useCallback((node) => {
    listSelectionRef.current = false
    setSelectedNode(node)
    setSelectedLink(null)
    setContextMenu(null)
    if (graphRef.current && node) {
      graphRef.current.centerAt(node.x, node.y, 800)
    }
  }, [])

  const isolateNode = useCallback((node) => {
    if (!node?.id) return
    setSelectedNode(node)
    setSelectedLink(null)
    setIsolateNodeId(node.id)
  }, [])

  const handleLinkClick = useCallback((link) => {
    listSelectionRef.current = false
    setSelectedLink(link)
    setSelectedNode(null)
    setContextMenu(null)
  }, [])

  const selectFromTopologyList = useCallback((item, isLink) => {
    if (isLink) handleLinkClick(item)
    else handleNodeClick(item)
    listSelectionRef.current = true
    setShowTopologyList(false)
    requestAnimationFrame(() => detailPanelRef.current?.focus())
  }, [handleLinkClick, handleNodeClick])

  const handleNodeHover = useCallback((node) => {
    hoveredNodeRef.current = node
    setHoveredNodeId(node?.id || null)
    document.body.style.cursor = node ? 'pointer' : 'default'
  }, [])

  const handleNodeRightClick = useCallback((node, event) => {
    event.preventDefault()
    setContextMenu({ x: event.clientX, y: event.clientY, node })
  }, [])

  useEffect(() => {
    const close = () => setContextMenu(null)
    window.addEventListener('click', close)
    return () => window.removeEventListener('click', close)
  }, [])

  const toggleIsolateMode = useCallback(() => {
    if (isolateNodeId) setIsolateNodeId(null)
    else if (selectedNode) isolateNode(selectedNode)
  }, [isolateNodeId, isolateNode, selectedNode])

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        if (contextMenu) setContextMenu(null)
        else if (isolateNodeId) setIsolateNodeId(null)
        else if (isExpanded) setIsExpanded(false)
      }
      if (searchResults.length > 0) {
        if (e.key === 'ArrowDown' || (e.key === 'n' && e.ctrlKey)) { e.preventDefault(); navigateSearch(1) }
        if (e.key === 'ArrowUp' || (e.key === 'p' && e.ctrlKey)) { e.preventDefault(); navigateSearch(-1) }
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [isExpanded, isolateNodeId, contextMenu, searchResults, navigateSearch])

  // Camera controls
  const handleFitView = useCallback(() => graphRef.current?.zoomToFit(400, 60), [])
  const handleZoom = useCallback((factor) => {
    const graph = graphRef.current
    if (!graph) return
    const currentZoom = graph.zoom()
    graph.zoom(Math.max(0.05, Math.min(8, currentZoom * factor)), 250)
  }, [])
  const handleReset = useCallback(() => {
    if (graphRef.current) { graphRef.current.centerAt(0, 0, 800); graphRef.current.zoom(1, 800) }
  }, [])
  const handleUnpinAll = useCallback(() => {
    if (!graphData?.nodes) return
    graphData.nodes.forEach(n => { n.fx = undefined; n.fy = undefined })
    graphRef.current?.d3ReheatSimulation()
  }, [graphData])
  const handleCenter = useCallback(() => {
    if (selectedNode && graphRef.current) {
      graphRef.current.centerAt(selectedNode.x, selectedNode.y, 800)
    }
  }, [selectedNode])

  // Isolating changes the graph's data projection, but must not leave the
  // camera at the old full-graph viewport. Wait for the filtered graph to
  // render, then fly the isolated node to the center and correct once the
  // force layout has reacted to the smaller graph.
  useEffect(() => {
    if (!isolateNodeId) return undefined

    let frameId
    let settleTimer
    const centerIsolatedNode = (duration) => {
      const graph = graphRef.current
      const node = graphDataRef.current.nodes.find(item => item.id === isolateNodeId)
      if (!graph || !node || !Number.isFinite(node.x) || !Number.isFinite(node.y)) return false
      graph.centerAt(node.x, node.y, duration)
      return true
    }

    frameId = requestAnimationFrame(() => {
      const graph = graphRef.current
      if (!graph) return
      const currentZoom = graph.zoom()
      graph.zoom(Math.max(1.2, Math.min(8, currentZoom)))
      if (!centerIsolatedNode(700)) {
        // Newly received nodes may not have coordinates until the first D3 tick.
        let attempts = 0
        const retry = () => {
          if (centerIsolatedNode(350) || attempts++ >= 12) return
          frameId = requestAnimationFrame(retry)
        }
        frameId = requestAnimationFrame(retry)
      }
      settleTimer = window.setTimeout(() => centerIsolatedNode(250), 550)
    })

    return () => {
      cancelAnimationFrame(frameId)
      if (settleTimer) window.clearTimeout(settleTimer)
    }
  }, [isolateNodeId])

  // --- Exports ---
  const handleExportPNG = useCallback(() => {
    if (!containerRef.current) return
    const canvas = containerRef.current.querySelector('canvas')
    if (!canvas) return
    const link = document.createElement('a')
    link.download = 'network-topology-' + new Date().toISOString().split('T')[0] + '.png'
    link.href = canvas.toDataURL('image/png')
    link.click()
  }, [])

  const handleExportJSON = useCallback(() => {
    const data = {
      nodes: displayGraphData.nodes.map(n => ({ id: n.id, ip: n.ip, label: n.label, role: n.role, subnet: n.subnet, connections: n.connections, bytes: n.bytes, alertCount: n.alertCount, networkStatus: n.networkStatus })),
      links: displayGraphData.links.map(l => ({ source: l.source?.id || l.source, target: l.target?.id || l.target, bytes: l.bytes, connections: l.connections, protocols: l.protocols })),
      meta: topologyMeta,
      exported: new Date().toISOString(),
    }
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    const link = document.createElement('a')
    link.download = 'network-topology-' + new Date().toISOString().split('T')[0] + '.json'
    link.href = URL.createObjectURL(blob)
    link.click()
    URL.revokeObjectURL(link.href)
  }, [displayGraphData, topologyMeta])

  const handleExportDOT = useCallback(() => {
    // Graphviz DOT export
    const sanitize = (s) => String(s || '').replace(/"/g, '\\"')
    const nodeId = (s) => 'n_' + String(s).replace(/[^A-Za-z0-9_]/g, '_')
    const lines = ['digraph topology {', '  rankdir=LR;', '  node [shape=box, style="rounded,filled", fontname="Helvetica"];']
    for (const n of displayGraphData.nodes) {
      const cfg = ROLE_CONFIG[n.role] || ROLE_CONFIG.unknown
      const label = sanitize(n.label || n.ip || n.id)
      const sub = n.subnet ? '\\n' + sanitize(n.subnet) : ''
      lines.push(`  ${nodeId(n.id)} [label="${label}${sub}", fillcolor="${cfg.color}", fontcolor="white"];`)
    }
    for (const l of displayGraphData.links) {
      const s = nodeId(l.source?.id || l.source)
      const t = nodeId(l.target?.id || l.target)
      const style = l.logical ? 'dashed' : (l.isExternalSummary ? 'dotted' : 'solid')
      lines.push(`  ${s} -> ${t} [style=${style}];`)
    }
    lines.push('}')
    const blob = new Blob([lines.join('\n')], { type: 'text/vnd.graphviz' })
    const link = document.createElement('a')
    link.download = 'network-topology-' + new Date().toISOString().split('T')[0] + '.dot'
    link.href = URL.createObjectURL(blob)
    link.click()
    URL.revokeObjectURL(link.href)
  }, [displayGraphData])

  const handleExportCSV = useCallback(() => {
    // Two CSVs in one ZIP-style: just concatenate as multi-section CSV
    const esc = (v) => {
      const s = String(v ?? '')
      return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s
    }
    const lines = ['# nodes', 'id,ip,label,role,subnet,location,connections,bytes,alertCount,networkStatus,inIPAM,hasDiscovery']
    for (const n of displayGraphData.nodes) {
      lines.push([n.id, n.ip, n.label, n.role, n.subnet, n.location, n.connections, n.bytes, n.alertCount, n.networkStatus, n.inIPAM, n.hasDiscovery].map(esc).join(','))
    }
    lines.push('')
    lines.push('# links', 'source,target,bytes,connections,protocols,ports,logical,isExternalSummary,evidence_type,confidence,evidence_sources')
    for (const l of displayGraphData.links) {
      lines.push([
        l.source?.id || l.source, l.target?.id || l.target, l.bytes, l.connections,
        (l.protocols || []).join('|'), (l.ports || []).join('|'),
        l.logical || false, l.isExternalSummary || false,
        l.evidence_type || '', l.confidence ?? '', (l.evidence_sources || []).join('|'),
      ].map(esc).join(','))
    }
    const blob = new Blob([lines.join('\n')], { type: 'text/csv' })
    const link = document.createElement('a')
    link.download = 'network-topology-' + new Date().toISOString().split('T')[0] + '.csv'
    link.href = URL.createObjectURL(blob)
    link.click()
    URL.revokeObjectURL(link.href)
  }, [displayGraphData])

  // --- Persist layout ---
  const saveLayout = useCallback(() => {
    const positions = {}
    displayGraphData.nodes.forEach(n => {
      if (n.x !== undefined && n.y !== undefined) positions[n.id] = { x: n.x, y: n.y, fx: n.fx, fy: n.fy }
    })
    try { localStorage.setItem('ipam-topology-layout', JSON.stringify(positions)) } catch {}
  }, [displayGraphData])

  const loadLayout = useCallback(() => {
    try {
      const saved = JSON.parse(localStorage.getItem('ipam-topology-layout') || '{}')
      if (Object.keys(saved).length === 0) return
      displayGraphData.nodes.forEach(n => {
        if (saved[n.id]) {
          n.x = saved[n.id].x; n.y = saved[n.id].y
          if (saved[n.id].fx !== undefined) n.fx = saved[n.id].fx
          if (saved[n.id].fy !== undefined) n.fy = saved[n.id].fy
        }
      })
      graphRef.current?.d3ReheatSimulation()
    } catch {}
  }, [displayGraphData])

  // --- Subnet zone drawing (before nodes) ---
  const viewportBoundsRef = useRef(null)
  const onRenderFramePre = useCallback((ctx, globalScale) => {
    // Cache transform-derived viewport bounds in graph coords for use by
    // nodeCanvasObject (cheap viewport culling on large graphs).
    try {
      const m = ctx.getTransform()
      const w = ctx.canvas.width / (window.devicePixelRatio || 1)
      const h = ctx.canvas.height / (window.devicePixelRatio || 1)
      // Inverse-map screen corners to graph coords. Force-graph applies a
      // simple translate+scale, so m.a == m.d == globalScale, m.b == m.c == 0
      const sx = m.a || 1, sy = m.d || 1
      const tx = m.e || 0, ty = m.f || 0
      // Add a margin of one node-radius in graph units
      const margin = 40 / Math.max(0.01, sx)
      viewportBoundsRef.current = {
        x0: (-tx) / sx - margin,
        y0: (-ty) / sy - margin,
        x1: (w - tx) / sx + margin,
        y1: (h - ty) / sy + margin,
      }
    } catch {
      viewportBoundsRef.current = null
    }
    if (!groupBySubnet) return
    Object.entries(subnetGroups).forEach(([subnet, group]) => {
      const { nodes, colorIdx } = group
      if (nodes.length < 2 || collapsedSubnets.has(subnet)) return
      if (nodes.some(n => n.x === undefined || n.y === undefined)) return
      const zoneColor = ZONE_COLORS[colorIdx]
      const padding = 35 / globalScale
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity
      nodes.forEach(n => {
        const cfg = ROLE_CONFIG[n.role] || ROLE_CONFIG.unknown
        const r = cfg.size * nodeSizeScale / 2 + 4
        if (n.x - r < minX) minX = n.x - r
        if (n.x + r > maxX) maxX = n.x + r
        if (n.y - r < minY) minY = n.y - r
        if (n.y + r + 14 > maxY) maxY = n.y + r + 14
      })
      const x = minX - padding, y = minY - padding - 16 / globalScale
      const w = maxX - minX + padding * 2, h = maxY - minY + padding * 2 + 16 / globalScale
      const radius = 8 / globalScale
      drawRoundedRect(ctx, x, y, w, h, radius)
      ctx.fillStyle = zoneColor.fill; ctx.fill()
      ctx.strokeStyle = zoneColor.stroke; ctx.lineWidth = 1.5 / globalScale
      ctx.setLineDash([6 / globalScale, 4 / globalScale]); ctx.stroke(); ctx.setLineDash([])
      const fontSize = Math.max(8, Math.min(11, 14 / globalScale))
      ctx.font = `600 ${fontSize}px Inter, system-ui, sans-serif`
      ctx.fillStyle = zoneColor.text; ctx.textAlign = 'left'; ctx.textBaseline = 'top'
      ctx.fillText(subnet + ' (' + nodes.length + ')', x + 8 / globalScale, y + 4 / globalScale)
    })
  }, [groupBySubnet, subnetGroups, collapsedSubnets, nodeSizeScale])

  // --- Minimap rendering (after nodes, throttled to every 5th frame) ---
  const onRenderFramePost = useCallback((ctx, globalScale) => {
    if (!minimapCanvasRef.current || nodeCount < 10) return
    minimapFrameRef.current = (minimapFrameRef.current + 1) % 5
    if (minimapFrameRef.current !== 0) return
    const miniCtx = minimapCanvasRef.current.getContext('2d')
    if (!miniCtx) return
    const mW = 160, mH = 100
    minimapCanvasRef.current.width = mW; minimapCanvasRef.current.height = mH
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity
    displayGraphData.nodes.forEach(n => {
      if (n.x !== undefined) {
        if (n.x < minX) minX = n.x; if (n.x > maxX) maxX = n.x
        if (n.y < minY) minY = n.y; if (n.y > maxY) maxY = n.y
      }
    })
    if (!isFinite(minX)) return
    const pad = 20
    const scale = Math.min((mW - pad * 2) / ((maxX - minX) || 1), (mH - pad * 2) / ((maxY - minY) || 1))
    miniCtx.clearRect(0, 0, mW, mH)
    miniCtx.fillStyle = 'rgba(15, 23, 42, 0.85)'; miniCtx.fillRect(0, 0, mW, mH)
    miniCtx.strokeStyle = 'rgba(100, 116, 139, 0.4)'; miniCtx.lineWidth = 1; miniCtx.strokeRect(0, 0, mW, mH)
    miniCtx.strokeStyle = 'rgba(100, 116, 139, 0.2)'; miniCtx.lineWidth = 0.5
    const nodesById = new Map(displayGraphData.nodes.map(n => [n.id, n]))
    const resolveNode = endpoint => typeof endpoint === 'object' ? endpoint : nodesById.get(endpoint)
    displayGraphData.links.forEach(l => {
      const src = resolveNode(l.source)
      const tgt = resolveNode(l.target)
      if (src?.x !== undefined && tgt?.x !== undefined) {
        miniCtx.beginPath()
        miniCtx.moveTo(pad + (src.x - minX) * scale, pad + (src.y - minY) * scale)
        miniCtx.lineTo(pad + (tgt.x - minX) * scale, pad + (tgt.y - minY) * scale)
        miniCtx.stroke()
      }
    })
    displayGraphData.nodes.forEach(n => {
      if (n.x === undefined) return
      const cfg = ROLE_CONFIG[n.role] || ROLE_CONFIG.unknown
      miniCtx.beginPath()
      miniCtx.arc(pad + (n.x - minX) * scale, pad + (n.y - minY) * scale, Math.max(1.5, cfg.size * nodeSizeScale * scale * 0.1), 0, Math.PI * 2)
      miniCtx.fillStyle = cfg.color; miniCtx.fill()
    })
    if (graphRef.current && containerRef.current) {
      try {
        const { width: cW, height: cH } = containerRef.current.getBoundingClientRect()
        const topLeft = graphRef.current.screen2GraphCoords(0, 0)
        const bottomRight = graphRef.current.screen2GraphCoords(cW, cH)
        const vx = pad + (topLeft.x - minX) * scale
        const vy = pad + (topLeft.y - minY) * scale
        const vw = (bottomRight.x - topLeft.x) * scale
        const vh = (bottomRight.y - topLeft.y) * scale
        miniCtx.strokeStyle = 'rgba(20, 184, 166, 0.7)'; miniCtx.lineWidth = 1.5
        miniCtx.strokeRect(Math.max(0, vx), Math.max(0, vy), Math.min(vw, mW), Math.min(vh, mH))
      } catch {}
    }
  }, [displayGraphData, nodeCount, nodeSizeScale])

  // --- Canvas Node Renderer ---
  const nodeCanvasObject = useCallback((node, ctx, globalScale) => {
    // Viewport culling: skip rendering nodes outside the visible area
    // (with a small margin). Saves significant work on 500+ node graphs.
    const vb = viewportBoundsRef.current
    if (vb && node.x !== undefined && node.y !== undefined) {
      if (node.x < vb.x0 || node.x > vb.x1 || node.y < vb.y0 || node.y > vb.y1) {
        return
      }
    }
    const cfg = ROLE_CONFIG[node.role] || ROLE_CONFIG.unknown
    let ringColor = cfg.ringColor
    const iconColor = '#FFFFFF'
    const isHovered = hoveredNodeRef.current === node
    const isSelected = selectedNode?.id === node.id

    // External summary node
    if (node.id === '__external__') {
      const externalSize = cfg.size * nodeSizeScale
      const r = externalSize / 2
      if (isSelected || isHovered) {
        ctx.beginPath(); ctx.arc(node.x, node.y, r + 6, 0, Math.PI * 2)
        ctx.fillStyle = isSelected ? 'rgba(239, 68, 68, 0.3)' : 'rgba(239, 68, 68, 0.15)'; ctx.fill()
      }
      ctx.beginPath(); ctx.arc(node.x, node.y, r + 2, 0, Math.PI * 2)
      ctx.strokeStyle = '#F87171'; ctx.lineWidth = 2.5; ctx.setLineDash([3, 3]); ctx.stroke(); ctx.setLineDash([])
      ctx.beginPath(); ctx.arc(node.x, node.y, r, 0, Math.PI * 2)
      ctx.fillStyle = '#7F1D1D'; ctx.fill()
      drawDeviceIcon(ctx, 'external', node.x, node.y, externalSize, iconColor)
      const count = node.externalIpCount || 0
      if (count > 0 && globalScale > 0.4) {
        const badgeX = node.x + r * 0.7, badgeY = node.y - r * 0.7
        const badgeR = Math.max(5, 7 / globalScale)
        ctx.beginPath(); ctx.arc(badgeX, badgeY, badgeR, 0, Math.PI * 2)
        ctx.fillStyle = '#DC2626'; ctx.fill()
        ctx.strokeStyle = '#7F1D1D'; ctx.lineWidth = 1; ctx.stroke()
        ctx.font = `bold ${Math.max(5, 7 / globalScale)}px Inter, system-ui`
        ctx.fillStyle = '#FFF'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'
        ctx.fillText(count > 999 ? '999+' : String(count), badgeX, badgeY)
      }
      if (globalScale > 0.4) {
        ctx.font = `600 ${Math.max(9, Math.min(12, 13 / Math.sqrt(globalScale)))}px Inter, system-ui, sans-serif`
        ctx.textAlign = 'center'; ctx.textBaseline = 'top'; ctx.fillStyle = '#F87171'
        ctx.fillText('External', node.x, node.y + r + 6)
      }
      return
    }

    if (showAlertOverlay && node.alertCount > 0) ringColor = '#DC2626'
    if (showUnmonitoredHighlight && !node.hasElastic && !node.hasHx && node.role !== 'router' && node.role !== 'switch') ringColor = '#EF4444'

    const connBoost = node.connections > 0 ? Math.min(Math.log10(node.connections + 1) * 2, 6) : 0
    const baseSize = (cfg.size + connBoost) * nodeSizeScale
    const r = baseSize / 2

    if (isSelected || isHovered) {
      ctx.beginPath(); ctx.arc(node.x, node.y, r + 5, 0, Math.PI * 2)
      ctx.fillStyle = isSelected ? 'rgba(20, 184, 166, 0.3)' : 'rgba(255, 255, 255, 0.15)'; ctx.fill()
    }

    // Diff highlight glow for newly added / changed nodes
    if (diffHighlights) {
      if (diffHighlights.added.has(node.id)) {
        ctx.beginPath(); ctx.arc(node.x, node.y, r + 8, 0, Math.PI * 2)
        ctx.strokeStyle = 'rgba(34, 197, 94, 0.7)'; ctx.lineWidth = 3; ctx.stroke()
      } else if (diffHighlights.changed.has(node.id)) {
        ctx.beginPath(); ctx.arc(node.x, node.y, r + 8, 0, Math.PI * 2)
        ctx.strokeStyle = 'rgba(250, 204, 21, 0.6)'; ctx.lineWidth = 2.5; ctx.stroke()
      }
    }

    const isDiscovered = node.networkStatus === 'discovered'
    const isPeer = node.networkStatus === 'peer'
    ctx.beginPath(); ctx.arc(node.x, node.y, r + 2, 0, Math.PI * 2)
    ctx.strokeStyle = isPeer ? '#F97316' : ringColor; ctx.lineWidth = (isDiscovered || isPeer) ? 2.0 : 2.5
    if (isDiscovered || isPeer) ctx.setLineDash([4, 3])
    ctx.stroke()
    if (isDiscovered || isPeer) ctx.setLineDash([])

    ctx.beginPath(); ctx.arc(node.x, node.y, r, 0, Math.PI * 2)
    ctx.fillStyle = isDarkMode ? '#1E293B' : '#0F172A'; ctx.fill()

    if (node.alertCount > 0) {
      ctx.beginPath(); ctx.arc(node.x, node.y, r + 6, 0, Math.PI * 2)
      ctx.strokeStyle = 'rgba(220, 38, 38, 0.5)'; ctx.lineWidth = 1.5; ctx.setLineDash([3, 3]); ctx.stroke(); ctx.setLineDash([])
    }

    if (node.hasElastic || node.hasHx) {
      const monColor = node.hasElastic && node.hasHx ? '#10B981' : (node.hasElastic ? '#F59E0B' : '#06B6D4')
      ctx.beginPath(); ctx.arc(node.x, node.y, r + 4, 0, Math.PI * 2)
      ctx.strokeStyle = monColor; ctx.lineWidth = 1.5; ctx.stroke()
    }

    if (node.alertCount > 0) {
      const badgeX = node.x + r * 0.7, badgeY = node.y - r * 0.7
      const badgeR = Math.max(4, 6 / globalScale)
      ctx.beginPath(); ctx.arc(badgeX, badgeY, badgeR, 0, Math.PI * 2)
      ctx.fillStyle = node.alertCount > 10 ? '#DC2626' : node.alertCount > 3 ? '#F97316' : '#FBBF24'; ctx.fill()
      ctx.strokeStyle = isDarkMode ? '#1E293B' : '#0F172A'; ctx.lineWidth = 1; ctx.stroke()
      if (globalScale > 0.6) {
        ctx.font = `bold ${Math.max(5, 7 / globalScale)}px Inter, system-ui`
        ctx.fillStyle = '#FFFFFF'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'
        ctx.fillText(node.alertCount > 99 ? '99+' : String(node.alertCount), badgeX, badgeY)
      }
    }

    if (isDiscovered && globalScale > 0.4) {
      const dbX = node.x - r * 0.7, dbY = node.y + r * 0.5
      const dbR = Math.max(3.5, 5 / globalScale)
      ctx.beginPath(); ctx.arc(dbX, dbY, dbR, 0, Math.PI * 2)
      ctx.fillStyle = '#F59E0B'; ctx.fill()
      ctx.strokeStyle = isDarkMode ? '#1E293B' : '#0F172A'; ctx.lineWidth = 1; ctx.stroke()
      if (globalScale > 0.8) {
        ctx.font = `bold ${Math.max(5, 6 / globalScale)}px Inter, system-ui`
        ctx.fillStyle = '#000'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'
        ctx.fillText('N', dbX, dbY)
      }
    }

    if (node.externalConnections > 0 && globalScale > 0.5) {
      const exX = node.x - r * 0.8, exY = node.y - r * 0.8
      const exR = Math.max(3.5, 5 / globalScale)
      ctx.beginPath(); ctx.arc(exX, exY, exR, 0, Math.PI * 2)
      ctx.fillStyle = '#6366F1'; ctx.fill()
      ctx.strokeStyle = isDarkMode ? '#1E293B' : '#0F172A'; ctx.lineWidth = 1; ctx.stroke()
      if (globalScale > 0.8) {
        ctx.font = `bold ${Math.max(4, 5 / globalScale)}px Inter, system-ui`
        ctx.fillStyle = '#FFF'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'
        ctx.fillText(node.externalConnections > 99 ? '99' : String(node.externalConnections), exX, exY)
      }
    }

    drawDeviceIcon(ctx, node.role, node.x, node.y, baseSize, iconColor)

    // Keep label density controllable while always identifying the active node
    // in the default mode.
    const tier = ROLE_TIER[node.role] ?? 2
    const isHighlighted = isSelected || isHovered
    const showLabel = labelMode === 'all'
      || (labelMode === 'selected' && isHighlighted)
      || (labelMode === 'auto' && (isHighlighted || (tier <= 1 ? globalScale > 0.25 : globalScale > 0.5)))
    if (showLabel) {
      const label = node.label || node.ip
      const maxLen = globalScale > 1.5 ? 32 : 20
      const displayLabel = label.length > maxLen ? label.substring(0, maxLen - 1) + '..' : label
      const fontSize = Math.max(8, Math.min(16, 12 / Math.sqrt(globalScale))) * labelSizeScale
      ctx.font = `${tier <= 1 ? '600' : '500'} ${fontSize}px Inter, system-ui, sans-serif`
      ctx.textAlign = 'center'; ctx.textBaseline = 'top'
      ctx.fillStyle = isDarkMode ? 'rgba(226, 232, 240, 0.9)' : 'rgba(203, 213, 225, 0.9)'
      ctx.fillText(displayLabel, node.x, node.y + r + 6)
    }
  }, [isDarkMode, showAlertOverlay, showUnmonitoredHighlight, selectedNode, diffHighlights, nodeSizeScale, labelMode, labelSizeScale])

  const nodePointerAreaPaint = useCallback((node, color, ctx) => {
    const cfg = ROLE_CONFIG[node.role] || ROLE_CONFIG.unknown
    ctx.beginPath(); ctx.arc(node.x, node.y, cfg.size * nodeSizeScale / 2 + 4, 0, Math.PI * 2)
    ctx.fillStyle = color; ctx.fill()
  }, [nodeSizeScale])

  const getNodeLabel = useCallback((node) => {
    const cfg = ROLE_CONFIG[node.role] || ROLE_CONFIG.unknown
    if (node.id === '__external__') {
      let text = '<b>External Traffic Summary</b>'
      text += '<br/>External IPs: ' + (node.externalIpCount || 0)
      if (node.externalProtocols) text += '<br/>Protocols: ' + escHtml(Array.isArray(node.externalProtocols) ? node.externalProtocols.join(', ') : node.externalProtocols)
      text += '<br/>Total Traffic: ' + formatBytes(node.bytes || 0)
      return text
    }
    let text = '<b>' + escHtml(cfg.label) + '</b>: ' + escHtml(node.label)
    if (node.roleConfidence > 0) text += ' <span style="color:#94A3B8">(' + Math.round(node.roleConfidence * 100) + '%)</span>'
    text += '<br/>IP: ' + escHtml(node.ip)
    if (node.vendor) text += '<br/>Vendor: ' + escHtml(node.vendor)
    if (node.os) text += '<br/>OS: ' + escHtml(node.os)
    if (node.subnet) text += '<br/>Subnet: ' + escHtml(node.subnet)
    text += '<br/>Connections: ' + (node.connections || 0).toLocaleString()
    text += '<br/>Traffic: ' + formatBytes(node.bytes)
    if (node.externalConnections > 0) text += '<br/><span style="color:#818CF8">\u2197 ' + node.externalConnections + ' external</span>'
    if (node.networkStatus === 'discovered') text += '<br/><span style="color:#FBBF24">\u2605 Newly discovered</span>'
    if (node.hasDiscovery && !node.inIPAM) text += '<br/><span style="color:#A5B4FC">\u24D8 Click to view enrichment suggestions</span>'
    if (node.alertCount > 0) text += '<br/><span style="color:#EF4444">\u26A0 ' + node.alertCount + ' alert(s)</span>'
    return text
  }, [])

  const getLinkLabel = useCallback((link) => {
    const src = link.source?.id || link.source
    const tgt = link.target?.id || link.target
    let text = '<b>' + escHtml(src) + '</b> \u2194 <b>' + escHtml(tgt) + '</b>'
    text += '<br/>Traffic: ' + formatBytes(link.bytes || 0)
    if (link.bytes_basis) text += '<br/>Byte metric: ' + escHtml(link.bytes_basis)
    text += '<br/>Connections: ' + (link.connections || 0).toLocaleString()
    if (link.evidence_type) text += '<br/>Evidence: ' + escHtml(link.evidence_type)
    if (typeof link.confidence === 'number') text += '<br/>Confidence: ' + Math.round(link.confidence * 100) + '%'
    if (link.evidence_sources?.length) text += '<br/>Sources: ' + escHtml(link.evidence_sources.join(', '))
    if (link.protocols?.length) text += '<br/>Protocols: ' + escHtml(link.protocols.join(', '))
    if (link.ports?.length) text += '<br/>Ports: ' + escHtml(link.ports.join(', '))
    return text
  }, [])

  const getLinkColor = useCallback((link) => {
    if (!showConnections) return 'rgba(0,0,0,0)'
    if (hoveredNodeId) {
      const source = link.source?.id || link.source
      const target = link.target?.id || link.target
      if (source === hoveredNodeId || target === hoveredNodeId) return 'rgba(52,211,153,0.95)'
      return 'rgba(71,85,105,0.08)'
    }
    if (link.isExternalSummary) return 'rgba(239,68,68,0.35)'
    const bytes = link.bytes || 0
    if (bytes > 100_000_000) return 'rgba(239,68,68,0.85)'
    if (bytes > 10_000_000) return 'rgba(245,158,11,0.78)'
    if (bytes > 1_000_000) return 'rgba(16,185,129,0.72)'
    return isDarkMode ? 'rgba(148,163,184,0.55)' : 'rgba(203,213,225,0.6)'
  }, [isDarkMode, showConnections, hoveredNodeId])

  const getLinkWidth = useCallback((link) => {
    if (!showConnections) return 0
    if (hoveredNodeId) {
      const source = link.source?.id || link.source
      const target = link.target?.id || link.target
      if (source === hoveredNodeId || target === hoveredNodeId) return 3
      return 0.5
    }
    if (link.isExternalSummary) return 1.5
    const bytes = link.bytes || 0
    if (bytes > 100_000_000) return 4
    if (bytes > 10_000_000) return 3
    if (bytes > 1_000_000) return 2.25
    return 1.5
  }, [showConnections, hoveredNodeId])

  const getLinkParticles = useCallback((link) => {
    if (!showTraffic || !showConnections) return 0
    const bytes = link.bytes || 0
    if (bytes > 100_000_000) return 4
    if (bytes > 10_000_000) return 3
    if (bytes > 1_000_000) return 2
    return 1
  }, [showTraffic, showConnections])

  // --- D3 forces (depends on graphData to avoid reheat on filter toggle) ---
  useEffect(() => {
    if (!graphRef.current || graphData.nodes.length === 0) return
    const fg = graphRef.current
    const nc = graphData.nodes.length
    const denseGraph = nc > 300
    const chargeScale = nc < 30 ? 2.5 : nc < 80 ? 1.8 : nc < 200 ? 1.3 : 1.0
    fg.d3Force('charge').strength((node) => {
      const tier = ROLE_TIER[node.role] ?? 2
      const compactBase = tier === 0 ? -800 : tier === 1 ? -500 : -250
      const spreadBase = tier === 0 ? -1800 : tier === 1 ? -1400 : -1000
      return (spreadLayout ? spreadBase : compactBase) * chargeScale
    })
    const linkForce = fg.d3Force('link')
    if (linkForce) {
      linkForce.distance((link) => {
        if (spreadLayout) return denseGraph ? 220 : 190
        const bytes = link.bytes || 0
        const base = bytes > 10_000_000 ? 80 : bytes > 1_000_000 ? 120 : 160
        return base * (nc < 30 ? 1.5 : 1.0)
      }).strength(spreadLayout && denseGraph ? 0.035 : spreadLayout ? 0.12 : 0.4)
    }
    fg.d3Force('collision', forceCollide()
      .radius((node) => {
        const size = ROLE_CONFIG[node.role]?.size || ROLE_CONFIG.unknown.size
        return size * nodeSizeScale / 2 + (spreadLayout ? (denseGraph ? 12 : 8) : 3)
      })
      .strength(spreadLayout ? 0.9 : 0.65)
      .iterations(spreadLayout ? 2 : 1))
    const centerForce = fg.d3Force('center')
    if (centerForce && centerForce.strength) centerForce.strength(spreadLayout ? 0.008 : 0.02)
    fg.d3ReheatSimulation()
    // Auto-fit view only on initial load or data source change
    if (needsAutoFitRef.current) {
      needsAutoFitRef.current = false
      if (forcesFitRef.current) clearTimeout(forcesFitRef.current)
      forcesFitRef.current = setTimeout(() => { if (graphRef.current) graphRef.current.zoomToFit(400, 60) }, 1500)
    }
    return () => { if (forcesFitRef.current) clearTimeout(forcesFitRef.current) }
  }, [graphData, spreadLayout, nodeSizeScale])

  // Cleanup all timer refs on unmount
  useEffect(() => {
    return () => {
      if (diffTimerRef.current) clearTimeout(diffTimerRef.current)
      if (forcesFitRef.current) clearTimeout(forcesFitRef.current)
    }
  }, [])

  // --- Loading / Error / Empty ---
  if (loading && graphData.nodes.length === 0) {
    return (
      <div className={`flex items-center justify-center h-[calc(100vh-280px)] min-h-[400px] rounded-lg ${isDarkMode ? 'bg-gray-900 text-gray-400' : 'bg-slate-800 text-gray-300'}`}>
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-teal-500 mx-auto mb-4"></div>
          <p className="text-sm">Scanning network connections...</p>
          <p className="text-xs text-gray-500 mt-1">Querying all data sources for {TIME_RANGES.find(t => t.value === timeRange)?.label || timeRange} of traffic data</p>
          <p className="text-xs text-gray-600 mt-1">Max nodes: {maxNodes.toLocaleString()} &middot; This may take a moment for large datasets</p>
        </div>
      </div>
    )
  }

  if (error && graphData.nodes.length === 0) {
    return (
      <div className={`flex items-center justify-center h-[calc(100vh-280px)] min-h-[400px] rounded-lg ${isDarkMode ? 'bg-gray-900 text-gray-400' : 'bg-slate-800 text-gray-300'}`}>
        <div className="text-center max-w-md">
          <FiAlertTriangle className="w-12 h-12 text-amber-500 mx-auto mb-4" />
          <p className="text-sm font-medium mb-2">Topology Unavailable</p>
          <p className="text-xs text-gray-500 mb-4">{error}</p>
          <button onClick={() => triggerRefresh()} className="px-4 py-2 bg-teal-600 hover:bg-teal-700 text-white text-sm rounded-lg">Retry</button>
        </div>
      </div>
    )
  }

  if (displayGraphData.nodes.length === 0) {
    return (
      <div className={`flex items-center justify-center h-[calc(100vh-280px)] min-h-[400px] rounded-lg ${isDarkMode ? 'bg-gray-900 text-gray-400' : 'bg-slate-800 text-gray-300'}`}>
        <div className="text-center">
          <FiGlobe className="w-12 h-12 text-gray-600 mx-auto mb-4" />
          <p className="text-sm font-medium mb-2">No Network Data</p>
          <p className="text-xs text-gray-500">No devices found within IPAM-managed networks.</p>
          {topologyMeta.externalFiltered > 0 && (
            <p className="text-xs text-amber-500 mt-2">{topologyMeta.externalFiltered} external IPs were filtered out.</p>
          )}
        </div>
      </div>
    )
  }

  return (
    <div ref={containerRef} className={isExpanded ? 'fixed inset-0 z-50 bg-gray-900 dark:bg-gray-950' : 'relative w-full h-[calc(100vh-280px)] min-h-[400px] rounded-lg overflow-hidden bg-gray-900 dark:bg-gray-950'}>
      {isRefreshing && (
        <div className="absolute inset-0 z-30 bg-black/30 backdrop-blur-[1px] flex items-center justify-center pointer-events-none">
          <div className="bg-gray-800/95 rounded-lg px-6 py-4 flex items-center gap-3">
            <div className="animate-spin rounded-full h-5 w-5 border-b-2 border-teal-500"></div>
            <span className="text-white text-sm">Refreshing topology...</span>
          </div>
        </div>
      )}

      {pendingLiveData && (() => {
        const oldIds = new Set(graphData.nodes.map(n => n.id))
        const newIds = new Set((pendingLiveData.nodes || []).map(n => n.id))
        const addedCount = [...newIds].filter(id => !oldIds.has(id)).length
        const removedCount = [...oldIds].filter(id => !newIds.has(id)).length
        return (
          <div className="absolute top-14 left-1/2 -translate-x-1/2 z-30 bg-teal-900/90 backdrop-blur-sm rounded-lg px-4 py-2 text-white text-xs flex items-center gap-3">
            <FiActivity className="w-4 h-4 text-teal-400 flex-shrink-0" />
            <span>
              New topology data: {(pendingLiveData.nodes || []).length} nodes
              {addedCount > 0 && <span className="text-green-400 ml-1">+{addedCount} new</span>}
              {removedCount > 0 && <span className="text-red-400 ml-1">-{removedCount} gone</span>}
            </span>
            <button onClick={() => applyTopologyResult(pendingLiveData, 'live', graphData)} className="px-2 py-0.5 bg-teal-600 hover:bg-teal-500 rounded text-xs font-medium">Apply</button>
            <button onClick={() => setPendingLiveData(null)} className="text-teal-300 hover:text-white">&times;</button>
          </div>
        )
      })()}

      {dataSource === 'cached' && !isRefreshing && !pendingLiveData && (
        <div className="absolute top-2 right-2 z-20 bg-yellow-900/80 backdrop-blur-sm rounded px-2 py-1 text-yellow-300 text-xs flex items-center gap-1.5">
          <FiDatabase className="w-3 h-3" />
          <span>Cached</span>
        </div>
      )}

      {error && graphData.nodes.length > 0 && (
        <div className="absolute top-14 left-1/2 -translate-x-1/2 z-30 bg-red-900/90 backdrop-blur-sm rounded-lg px-4 py-2 text-white text-xs flex items-center gap-3 max-w-md">
          <FiAlertTriangle className="w-4 h-4 text-red-400 flex-shrink-0" />
          <span className="truncate">{error}</span>
          <button onClick={() => setError(null)} className="ml-1 text-red-300 hover:text-white flex-shrink-0">&times;</button>
        </div>
      )}

      {isolateNodeId && (
        <div className="absolute top-12 left-1/2 -translate-x-1/2 z-20 bg-teal-600/90 backdrop-blur-sm rounded-lg px-4 py-2 text-white text-xs flex items-center gap-2">
          <FiTarget className="w-4 h-4" />
          <span>Isolate Mode: <b>{displayGraphData.nodes.find(n => n.id === isolateNodeId)?.label || isolateNodeId}</b></span>
          <label className="flex items-center gap-1.5 border-l border-white/20 pl-2">
            <span className="text-white/80">Expand time</span>
            <select
              aria-label="Isolated expansion time range"
              value={isolateExpansionWindow}
              onChange={event => setIsolateExpansionWindow(event.target.value)}
              className="bg-teal-800 text-white rounded px-1.5 py-1 focus:outline-none"
            >
              <option value="topology">Topology range ({timeRange === 'custom' ? (appliedCustomRange ? 'custom' : 'custom unset') : timeRange})</option>
              <option value="1h">Last hour</option>
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
              <option value="30d">Last 30 days</option>
              <option value="all">No time limit</option>
            </select>
          </label>
            <button
            onClick={() => {
              const isolatedNode = graphDataRef.current.nodes.find(node => node.id === isolateNodeId)
              if (isolatedNode) {
                setSelectedNode(isolatedNode)
                expandSelectedNode(isolatedNode)
              }
            }}
            disabled={(expansionState.loading && expansionState.seedId === isolateNodeId) || !graphDataRef.current.nodes.find(node => node.id === isolateNodeId)?.ip}
            className="px-2 py-1 bg-cyan-500/80 hover:bg-cyan-400 disabled:opacity-50 rounded text-white"
            title="Expand observed neighbors for the isolated host"
          >{expansionState.loading && expansionState.seedId === isolateNodeId ? 'Expanding…' : 'Expand host'}</button>
          <button onClick={() => setIsolateNodeId(null)} className="ml-2 px-2 py-0.5 bg-white/20 hover:bg-white/30 rounded text-xs">Exit (Esc)</button>
        </div>
      )}

      {focusAlerts && (
        <div className="absolute top-12 left-1/2 -translate-x-1/2 z-20 bg-red-600/90 backdrop-blur-sm rounded-lg px-4 py-2 text-white text-xs flex items-center gap-3">
          <FiAlertTriangle className="w-4 h-4" />
          <span>Alert Focus: {stats._alertDevices || 0} alerted device(s) + neighbors</span>
          <button onClick={() => setFocusAlerts(false)} className="ml-2 px-2 py-0.5 bg-white/20 hover:bg-white/30 rounded text-xs">Exit</button>
        </div>
      )}

      {topologyMeta.ipamOnly && (
        <div className="absolute top-12 left-1/2 -translate-x-1/2 z-20 bg-amber-700/95 backdrop-blur-sm rounded-lg px-4 py-2 text-white text-xs flex items-center gap-3 max-w-[90%]">
          <FiDatabase className="w-4 h-4" />
          <span className="text-center">IPAM inventory only: no traffic data; device-to-device links are not shown.{topologyMeta.warning ? ` ${topologyMeta.warning}` : ''}</span>
        </div>
      )}

      {topologyMeta.truncated && (
        <div className="absolute top-12 right-4 z-20 bg-amber-600/90 backdrop-blur-sm rounded-lg px-3 py-1.5 text-white text-xs flex items-center gap-2 shadow-lg">
          <FiAlertTriangle className="w-3.5 h-3.5" />
          <span>Showing {topologyMeta.nodeCount} of {topologyMeta.diagnostics?.nodeCountBeforeLimit || topologyMeta.nodeCount} nodes (limit {topologyMeta.maxNodes}); some graph data is omitted.</span>
        </div>
      )}
      {topologyMeta.diagnostics?.completeness === 'partial' && !topologyMeta.truncated && (
        <div className="absolute top-12 right-4 z-20 bg-amber-700/95 backdrop-blur-sm rounded-lg px-3 py-1.5 text-white text-xs flex items-center gap-2 shadow-lg">
          <FiAlertTriangle className="w-3.5 h-3.5" />
          <span>Partial results: one or more telemetry sources or query batches failed.</span>
        </div>
      )}

      {searchHasMore && searchQuery && (
        <div className="absolute top-12 left-1/2 -translate-x-1/2 z-20 bg-slate-800/95 backdrop-blur-sm rounded-lg px-3 py-1.5 text-white text-xs shadow-lg">
          Showing first 100 matches. Refine your search to see other matches in the loaded graph.
        </div>
      )}

      <ForceGraph2D
        ref={graphRef}
        graphData={displayGraphData}
        nodeCanvasObject={nodeCanvasObject}
        nodePointerAreaPaint={nodePointerAreaPaint}
        nodeLabel={getNodeLabel}
        onRenderFramePre={onRenderFramePre}
        onRenderFramePost={onRenderFramePost}
        linkColor={getLinkColor}
        linkWidth={getLinkWidth}
        linkLabel={getLinkLabel}
        linkLineDash={link => link.isExternalSummary ? [4, 4] : (link.logical ? [2, 5] : null)}
        linkDirectionalParticles={disableParticles ? () => 0 : getLinkParticles}
        linkDirectionalParticleWidth={2}
        linkDirectionalParticleSpeed={0.004}
        linkDirectionalParticleColor={() => '#10B981'}
        linkDirectionalArrowLength={7}
        linkDirectionalArrowRelPos={0.85}
        linkDirectionalArrowColor={getLinkColor}
        backgroundColor={isDarkMode ? '#0B1120' : '#0f172a'}
        onNodeClick={handleNodeClick}
        onNodeHover={handleNodeHover}
        onNodeRightClick={handleNodeRightClick}
        onNodeDragEnd={(node) => { node.fx = node.x; node.fy = node.y }}
        onLinkClick={handleLinkClick}
        d3AlphaDecay={isLargeGraph ? (spreadLayout ? 0.012 : 0.03) : 0.015}
        d3VelocityDecay={isLargeGraph ? (spreadLayout ? 0.2 : 0.35) : 0.25}
        warmupTicks={isLargeGraph ? (spreadLayout ? 200 : 100) : 200}
        cooldownTicks={isLargeGraph ? (spreadLayout ? 800 : 200) : 400}
        enableNodeDrag={true}
        minZoom={0.05}
        maxZoom={8}
      />

      {showTopologyList && (
        <section ref={topologyListRef} id={topologyListId} tabIndex={-1} aria-label="Visible topology list" className="absolute top-4 bottom-12 left-16 right-4 z-20 flex flex-col rounded-lg bg-gray-800 text-white shadow-xl md:right-auto md:w-[min(48rem,calc(100%-5rem))]">
          <div className="flex items-center justify-between gap-3 border-b border-gray-700 p-3">
            <h2 className="font-semibold">Visible topology</h2>
            <button onClick={() => { setShowTopologyList(false); topologyListButtonRef.current?.focus() }} aria-label="Close visible topology list" className="rounded px-2 py-1 hover:bg-gray-700 focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal-400">Close</button>
          </div>
          <div className="overflow-auto p-3 text-sm">
            <p className="mb-3 text-gray-300">Reflects the current graph filters and focus. Select an item to open its details.</p>
            <div className="mb-4 rounded border border-gray-700 bg-gray-900/50 p-2 text-xs text-gray-300">
              <div className="mb-1 font-medium text-gray-100">Evidence review · current topology response</div>
              <div className="flex flex-wrap gap-x-3 gap-y-1">
                <span className="text-amber-300">{evidenceReviewSummary.conflicts} identity conflict(s)</span>
                <span>{evidenceReviewSummary.observations.stale} stale asset observation(s)</span>
                <span>{evidenceReviewSummary.observations.unknown} device(s) with unknown asset freshness</span>
                <span>{evidenceReviewSummary.links.stale} stale link observation(s)</span>
                <span>{evidenceReviewSummary.links.unknown} link(s) with unknown freshness</span>
              </div>
              <p className="mt-1 text-[10px] text-gray-400">Freshness becomes stale after 90 days. Asset freshness uses a uniquely matched inventory observation, not current availability; NBSTAT is unauthenticated. Link freshness uses returned events within the queried sources and time window; it does not establish physical adjacency.</p>
            </div>
            <table className="w-full text-left">
              <caption className="pb-2 text-left font-semibold">Nodes ({displayGraphData.nodes.length})</caption>
              <thead><tr className="border-b border-gray-600"><th scope="col" className="p-2">Node</th><th scope="col" className="p-2">Role / status</th><th scope="col" className="p-2">Evidence / freshness</th></tr></thead>
              <tbody>
                {displayGraphData.nodes.map(node => (
                  <tr key={node.id} className="border-b border-gray-700 align-top">
                    <td className="p-2">
                      <button onClick={() => selectFromTopologyList(node, false)} aria-label={`Select node ${node.label || node.ip || node.id}${node.ip && node.ip !== node.label ? `, ${node.ip}` : ''}`} aria-pressed={selectedNode?.id === node.id} className="text-left text-teal-300 underline hover:text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal-400">{node.label || node.ip || node.id}</button>
                      {node.ip && node.ip !== node.label && <div className="font-mono text-xs text-gray-300">{node.ip}</div>}
                    </td>
                    <td className="p-2">{(ROLE_CONFIG[node.role] || ROLE_CONFIG.unknown).label}{node.networkStatus && <div className="text-xs text-gray-300">{node.networkStatus}</div>}</td>
                    <td className="p-2 text-xs text-gray-300">
                      {!hasIdentityConflict(node) && node.identityProvenance?.length > 0 ? node.identityProvenance.map((item, index) => <div key={index}>{item.source}: {item.value}</div>) : !hasIdentityConflict(node) && <div>Name evidence not available</div>}
                      <IdentityConflictNotice node={node} compact />
                      <div className="mt-1">Asset observation: <EvidenceFreshnessBadge node={node} /></div>
                      {getAssetObservationFreshness(node).lastObservedAt && <div>Last inventory observation: {formatEvidenceTimestamp(getAssetObservationFreshness(node).lastObservedAt)}</div>}
                      {node.firstSeen && <div>Discovery-record first_seen (provenance unverified): {formatEvidenceTimestamp(node.firstSeen)}</div>}
                      {node.observedAt && <div>Discovery-record observedAt (provenance unverified): {formatEvidenceTimestamp(node.observedAt)}</div>}
                      {node.lastActiveScanAt && <div>Scan timestamp (may include silent scans; not an observation): {formatEvidenceTimestamp(node.lastActiveScanAt)}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {showConnections ? (
              <table className="mt-5 w-full text-left">
                <caption className="pb-2 text-left font-semibold">Links ({displayGraphData.links.length})</caption>
                <thead><tr className="border-b border-gray-600"><th scope="col" className="p-2">Connection</th><th scope="col" className="p-2">Evidence / freshness</th></tr></thead>
                <tbody>
                  {displayGraphData.links.map((link, index) => {
                    const source = link.source?.id || link.source
                    const target = link.target?.id || link.target
                    return (
                      <tr key={index} className="border-b border-gray-700 align-top">
                        <td className="p-2"><button onClick={() => selectFromTopologyList(link, true)} aria-pressed={selectedLink === link} className="text-left text-teal-300 underline hover:text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal-400">{source} → {target}{link.isExternalSummary && ' (external summary)'}</button></td>
                        <td className="p-2 text-xs text-gray-300">
                          <div className="mb-1"><EvidenceFreshnessBadge link={link} /></div>
                          <div>Evidence: {link.evidence_type || 'Not available'}</div>
                          {link.evidence_status && <div>Status: {link.evidence_status}</div>}
                          {!link.evidence_status && link.inferred && <div>Status: inferred</div>}
                          {typeof link.confidence === 'number' && <div>Confidence: {Math.round(link.confidence * 100)}%</div>}
                          {link.evidence_sources?.length > 0 && <div>Sources: {link.evidence_sources.join(', ')}</div>}
                          {getLinkObservationFreshness(link).lastObservedAt
                            ? <div>Latest returned event: {formatEvidenceTimestamp(getLinkObservationFreshness(link).lastObservedAt)}</div>
                            : <div>No trustworthy link-observation provenance is available</div>}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            ) : <p className="mt-5 text-gray-300">Links are hidden. Enable connections to show them here.</p>}
            {showConnections && displayGraphData.links.length === 0 && <p className="mt-2 text-gray-300">No links in the current view.</p>}
          </div>
        </section>
      )}

      {/* Left Toolbar */}
      <div className="absolute top-4 bottom-12 left-4 flex flex-col gap-1 overflow-y-auto overflow-x-hidden custom-scrollbar" style={{ scrollbarWidth: 'none' }}>
        <button ref={topologyListButtonRef} onClick={() => setShowTopologyList(value => !value)} aria-expanded={showTopologyList} aria-controls={showTopologyList ? topologyListId : undefined} aria-label="Visible topology list" className={'p-2 flex-shrink-0 ' + (showTopologyList ? 'bg-teal-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal-400'} title="Visible topology list"><FiFileText className="w-5 h-5" /></button>
        <button onClick={() => handleZoom(1.25)} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0" title="Zoom in" aria-label="Zoom in"><FiPlus className="w-5 h-5" /></button>
        <button onClick={() => handleZoom(0.8)} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0" title="Zoom out" aria-label="Zoom out"><FiMinus className="w-5 h-5" /></button>
        <button onClick={handleFitView} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0" title="Fit to view"><FiMaximize2 className="w-5 h-5" /></button>
        <button onClick={handleReset} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0" title="Reset view"><FiRotateCw className="w-5 h-5" /></button>
        <button onClick={handleCenter} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm disabled:opacity-50 flex-shrink-0" disabled={!selectedNode} title="Center on selected"><FiCrosshair className="w-5 h-5" /></button>
        <button onClick={toggleIsolateMode} className={'p-2 flex-shrink-0 ' + (isolateNodeId ? 'bg-teal-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm disabled:opacity-50'} disabled={!selectedNode && !isolateNodeId} title={isolateNodeId ? 'Exit Isolate (Esc)' : 'Isolate node'}><FiTarget className="w-5 h-5" /></button>
        <button onClick={() => setFocusAlerts(!focusAlerts)} className={'p-2 flex-shrink-0 ' + (focusAlerts ? 'bg-red-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm'} title="Focus alerted devices"><FiAlertTriangle className="w-5 h-5" /></button>
        <button onClick={() => setShowConnections(prev => !prev)} className={'p-2 flex-shrink-0 ' + (showConnections ? 'bg-gray-800/80' : 'bg-amber-600') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm'} title={showConnections ? 'Hide connections' : 'Show connections'}>{showConnections ? <FiEye className="w-5 h-5" /> : <FiEyeOff className="w-5 h-5" />}</button>
        <button onClick={() => setGroupBySubnet(prev => !prev)} className={'p-2 flex-shrink-0 ' + (groupBySubnet ? 'bg-teal-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm'} title={groupBySubnet ? 'Hide subnet zones' : 'Show subnet zones'}><FiGrid className="w-5 h-5" /></button>
        <button onClick={() => setSpreadLayout(value => !value)} className={'p-2 flex-shrink-0 ' + (spreadLayout ? 'bg-teal-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm'} title={spreadLayout ? 'Dense-graph spacing is on; click for compact layout' : 'Enable analyst spacing for dense graphs'}><FiZap className="w-5 h-5" /></button>
        <button onClick={handleUnpinAll} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0" title="Unpin all nodes (release dragged positions)"><FiUnlock className="w-5 h-5" /></button>
        <div className="h-px bg-gray-600 my-0.5 flex-shrink-0"></div>
        <button onClick={handleExportPNG} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0" title="Export PNG"><FiDownload className="w-5 h-5" /></button>
        <button onClick={handleExportJSON} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0" title="Export JSON"><FiFileText className="w-5 h-5" /></button>
        <button onClick={handleExportCSV} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0 text-[10px] font-bold" title="Export CSV (nodes + links)">CSV</button>
        <button onClick={handleExportDOT} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0 text-[10px] font-bold" title="Export Graphviz DOT">DOT</button>
        <button onClick={() => setIsExpanded(prev => !prev)} className={'p-2 flex-shrink-0 ' + (isExpanded ? 'bg-teal-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm'} title={isExpanded ? 'Exit Fullscreen (Esc)' : 'Fullscreen'}>{isExpanded ? <FiMinimize2 className="w-5 h-5" /> : <FiMaximize2 className="w-5 h-5" />}</button>
        <div className="h-px bg-gray-600 my-0.5 flex-shrink-0"></div>
        <button onClick={() => triggerRefresh()} disabled={isRefreshing} className={'p-2 flex-shrink-0 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm' + (isRefreshing ? ' opacity-50' : '')} title="Refresh"><FiRefreshCw className={'w-5 h-5' + (isRefreshing ? ' animate-spin' : '')} /></button>
        <button onClick={() => setAutoRefresh(prev => prev > 0 ? 0 : 60)} className={'p-2 flex-shrink-0 ' + (autoRefresh > 0 ? 'bg-green-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm'} title={autoRefresh > 0 ? `Auto-refresh ON (${autoRefresh}s)` : 'Auto-refresh (60s)'}>{autoRefresh > 0 ? <FiPause className="w-5 h-5" /> : <FiPlay className="w-5 h-5" />}</button>
        <div className="h-px bg-gray-600 my-0.5 flex-shrink-0"></div>
        <button onClick={saveLayout} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0" title="Save layout"><FiLayers className="w-5 h-5" /></button>
        <button onClick={loadLayout} className="p-2 bg-gray-800/80 hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm flex-shrink-0" title="Load layout"><FiDatabase className="w-5 h-5" /></button>
      </div>

      {/* Right Toolbar */}
      <div className="absolute top-4 right-4 flex flex-col gap-2">
        <button onClick={() => { setShowFilters(!showFilters); setShowHistory(false) }} className={'p-2 ' + (showFilters ? 'bg-teal-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm'} title="Filters"><FiFilter className="w-5 h-5" /></button>
        <button onClick={() => setShowLegend(!showLegend)} className={'p-2 ' + (showLegend ? 'bg-teal-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm'} title="Legend"><FiInfo className="w-5 h-5" /></button>
        <button onClick={() => { setShowHistory(!showHistory); setShowFilters(false) }} className={'p-2 ' + (showHistory ? 'bg-teal-600' : 'bg-gray-800/80') + ' hover:bg-gray-700 text-white rounded-lg backdrop-blur-sm'} title="Snapshot History"><FiClock className="w-5 h-5" /></button>
      </div>

      {/* Top Center: Search + Time Range */}
      <div className="absolute top-4 left-1/2 -translate-x-1/2 flex items-center gap-3">
        {!topologyMeta.ipamOnly && (
        <div className="relative flex flex-col items-end">
          <div className="flex items-center bg-gray-800/90 backdrop-blur-sm rounded-lg overflow-hidden">
            <FiClock className="w-4 h-4 text-gray-400 ml-3" />
            <select
              value={timeRange}
              onChange={e => {
                const v = e.target.value
                setTimeRange(v)
                if (v === 'custom') {
                  // Pre-fill picker: last 24h ending now (local time, datetime-local format)
                  if (!customStart || !customEnd) {
                    const now = new Date()
                    const past = new Date(now.getTime() - 24 * 3600 * 1000)
                    const toLocal = d => {
                      const pad = n => String(n).padStart(2, '0')
                      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
                    }
                    setCustomStart(toLocal(past))
                    setCustomEnd(toLocal(now))
                  }
                  setShowCustomPicker(true)
                } else {
                  setShowCustomPicker(false)
                  setAppliedCustomRange(null)
                }
              }}
              className="bg-transparent text-white text-sm px-2 py-2 focus:outline-none cursor-pointer appearance-none pr-6"
            >
              {TIME_RANGES.map(t => <option key={t.value} value={t.value} className="bg-gray-800">{t.label}</option>)}
            </select>
            {timeRange === 'custom' && (
              <button
                onClick={() => setShowCustomPicker(v => !v)}
                className="px-2 py-2 text-[11px] text-teal-300 hover:text-white border-l border-gray-700"
                title="Edit custom range"
              >
                {appliedCustomRange ? 'Edit' : 'Set'}
              </button>
            )}
          </div>
          {timeRange === 'custom' && appliedCustomRange && !showCustomPicker && (
            <div className="mt-1 text-[10px] text-gray-300 bg-gray-800/80 px-2 py-0.5 rounded">
              {new Date(appliedCustomRange.start).toLocaleString()} &rarr; {new Date(appliedCustomRange.end).toLocaleString()}
            </div>
          )}
          {timeRange === 'custom' && showCustomPicker && (
            <div className="absolute top-full right-0 mt-2 bg-gray-800/95 backdrop-blur-sm rounded-lg shadow-2xl border border-gray-700 p-3 z-30 w-72">
              <div className="text-xs font-semibold text-gray-200 mb-2">Custom time range</div>
              <label className="block text-[10px] uppercase tracking-wide text-gray-400 mb-1">From</label>
              <input
                type="datetime-local"
                value={customStart}
                onChange={e => setCustomStart(e.target.value)}
                className="w-full bg-gray-900 text-white text-xs rounded px-2 py-1.5 mb-2 border border-gray-700 focus:border-teal-500 focus:outline-none"
              />
              <label className="block text-[10px] uppercase tracking-wide text-gray-400 mb-1">To</label>
              <input
                type="datetime-local"
                value={customEnd}
                onChange={e => setCustomEnd(e.target.value)}
                className="w-full bg-gray-900 text-white text-xs rounded px-2 py-1.5 mb-3 border border-gray-700 focus:border-teal-500 focus:outline-none"
              />
              <div className="flex items-center gap-1 mb-3 flex-wrap">
                {[
                  { label: 'Last hour', ms: 3600 * 1000 },
                  { label: 'Last 24h', ms: 24 * 3600 * 1000 },
                  { label: 'Last 7d', ms: 7 * 24 * 3600 * 1000 },
                  { label: 'Last 30d', ms: 30 * 24 * 3600 * 1000 },
                ].map(p => (
                  <button
                    key={p.label}
                    onClick={() => {
                      const now = new Date()
                      const past = new Date(now.getTime() - p.ms)
                      const pad = n => String(n).padStart(2, '0')
                      const toLocal = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
                      setCustomStart(toLocal(past))
                      setCustomEnd(toLocal(now))
                    }}
                    className="text-[10px] px-2 py-0.5 rounded bg-gray-700 hover:bg-gray-600 text-gray-200"
                  >{p.label}</button>
                ))}
              </div>
              <div className="flex items-center justify-between gap-2">
                <button
                  onClick={() => setShowCustomPicker(false)}
                  className="text-xs px-2 py-1 text-gray-300 hover:text-white"
                >Cancel</button>
                <button
                  onClick={() => {
                    if (!customStart || !customEnd) { toast.error('Pick both start and end'); return }
                    const startDt = new Date(customStart)
                    const endDt = new Date(customEnd)
                    if (isNaN(startDt) || isNaN(endDt)) { toast.error('Invalid date(s)'); return }
                    if (endDt <= startDt) { toast.error('End must be after start'); return }
                    if ((endDt - startDt) / 1000 > 366 * 24 * 3600) { toast.error('Window cannot exceed 366 days'); return }
                    setAppliedCustomRange({ start: startDt.toISOString(), end: endDt.toISOString() })
                    setShowCustomPicker(false)
                  }}
                  className="text-xs px-3 py-1 bg-teal-600 hover:bg-teal-500 text-white rounded"
                >Apply</button>
              </div>
            </div>
          )}
        </div>
        )}
        <div className="flex flex-col items-center">
          <div className="flex items-center bg-gray-800/90 backdrop-blur-sm rounded-lg overflow-hidden">
            <FiSearch className="w-4 h-4 text-gray-400 ml-3" />
            <input ref={searchInputRef} type="text" value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder="IPs, CIDRs, hostnames (comma/space sep)" title={'Examples:\n  10.10.10.5\n  10.10.10.5, 192.168.1.10\n  10.10.10.0/24\n  router, 10.0.0.0/8'} className="bg-transparent text-white text-sm px-3 py-2 w-64 focus:outline-none placeholder-gray-500" />
            {searchResults.length > 0 && (
              <div className="flex items-center gap-1 mr-1">
                <span className="text-[10px] text-gray-400">{searchIdx + 1}/{searchResults.length}</span>
                <button onClick={() => navigateSearch(-1)} className="p-1 text-gray-400 hover:text-white" title="Previous (Ctrl+P)"><FiArrowUp className="w-3 h-3" /></button>
                <button onClick={() => navigateSearch(1)} className="p-1 text-gray-400 hover:text-white" title="Next (Ctrl+N)"><FiArrowDown className="w-3 h-3" /></button>
              </div>
            )}
            {searchQuery && <button onClick={() => { setSearchQuery(''); setSearchResults([]); setSearchHasMore(false); setSearchIdx(-1) }} className="p-2 text-gray-400 hover:text-white"><FiX className="w-4 h-4" /></button>}
          </div>
          {(searchResults.length > 1 || focusNodeIds) && (
            <div className="mt-1 w-72 flex items-center justify-between gap-2 bg-gray-800/95 backdrop-blur-sm rounded-lg px-2 py-1.5">
              {searchResults.length > 1 && !focusNodeIds && (
                <button
                  onClick={focusMatches}
                  className="flex-1 text-xs px-2 py-1 rounded bg-teal-600/80 hover:bg-teal-600 text-white flex items-center justify-center gap-1"
                  title="Show only these matches plus their direct connections"
                >
                  <FiCrosshair className="w-3 h-3" /> Focus {searchResults.length} matches + neighbors
                </button>
              )}
              {focusNodeIds && (
                <button
                  onClick={clearFocus}
                  className="flex-1 text-xs px-2 py-1 rounded bg-amber-600/80 hover:bg-amber-600 text-white flex items-center justify-center gap-1"
                  title="Return to full topology"
                >
                  <FiX className="w-3 h-3" /> Clear focus ({focusNodeIds.size} pinned)
                </button>
              )}
            </div>
          )}
          {searchResults.length > 0 && (
            <div className="mt-1 w-72 bg-gray-800/95 backdrop-blur-sm rounded-lg overflow-hidden max-h-48 overflow-y-auto">
              {searchResults.map((node, i) => (
                <button key={node.id} onClick={() => handleSearchSelect(node)} className={`w-full px-3 py-2 text-left text-sm text-white hover:bg-gray-700 flex items-center gap-2 ${i === searchIdx ? 'bg-teal-900/40' : ''}`}>
                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: (ROLE_CONFIG[node.role] || ROLE_CONFIG.unknown).color }}></span>
                  <span className="truncate">{node.label}</span>
                  {node.networkStatus === 'discovered' && <span className="px-1 py-0 bg-amber-500/20 text-amber-400 rounded text-[9px]">NEW</span>}
                  <span className="text-gray-500 text-xs ml-auto">{node.ip}</span>
                </button>
              ))}
            </div>
          )}
          {searchQuery && searchResults.length === 0 && (
            <div className="mt-1 w-72 bg-gray-800/95 backdrop-blur-sm rounded-lg px-3 py-2 text-xs text-gray-400">
              No matches in the currently displayed graph.
            </div>
          )}
        </div>
      </div>

      {/* Filters Panel */}
      {showFilters && (
        <div className="absolute top-16 right-4 w-72 bg-gray-800/95 backdrop-blur-sm rounded-lg p-4 text-white text-sm max-h-[600px] overflow-y-auto z-20">
          <h3 className="font-semibold mb-3 text-teal-400">Topology Options</h3>
          <div className="mb-3">
            <h4 className="font-medium text-xs text-gray-400 mb-2">View Controls</h4>
            <label className="flex items-center gap-2 mb-2 cursor-pointer">
              <input type="checkbox" checked={showConnections} onChange={e => setShowConnections(e.target.checked)} className="rounded border-gray-600 text-teal-500" />
              <FiEye className="w-3 h-3 text-slate-400" /><span className="text-xs">Show connections</span>
            </label>
            <label className="flex items-center gap-2 mb-2 cursor-pointer">
              <input type="checkbox" checked={groupBySubnet} onChange={e => setGroupBySubnet(e.target.checked)} className="rounded border-gray-600 text-teal-500" />
              <FiGrid className="w-3 h-3 text-blue-400" /><span className="text-xs">Group by subnet (zones)</span>
            </label>
            <label className="flex items-center gap-2 mb-2 cursor-pointer">
              <input type="checkbox" checked={showTraffic} onChange={e => setShowTraffic(e.target.checked)} className="rounded border-gray-600 text-teal-500" />
              <FiActivity className="w-3 h-3 text-green-400" /><span className="text-xs">Traffic flow animation</span>
            </label>
            <label className="flex items-center gap-2 mb-2 cursor-pointer">
              <input type="checkbox" checked={spreadLayout} onChange={e => setSpreadLayout(e.target.checked)} className="rounded border-gray-600 text-teal-500" />
              <FiZap className="w-3 h-3 text-teal-400" /><span className="text-xs">Analyst spacing (reduce node overlap)</span>
            </label>
            <div className="mb-3">
              <label htmlFor="topology-label-mode" className="block text-xs text-gray-400 mb-1">Node labels</label>
              <select id="topology-label-mode" value={labelMode} onChange={e => setLabelMode(e.target.value)} className="w-full bg-gray-700 text-white text-xs rounded px-2 py-1.5">
                <option value="auto">Auto (selected + infrastructure)</option>
                <option value="selected">Selected / hovered only</option>
                <option value="all">All labels</option>
                <option value="off">Off</option>
              </select>
            </div>
            <div className="mb-2">
              <div className="flex items-center justify-between mb-1"><label htmlFor="topology-node-size" className="text-xs text-gray-400">Node size</label><span className="text-xs text-teal-400 font-mono">{Math.round(nodeSizeScale * 100)}%</span></div>
              <input id="topology-node-size" type="range" min="0.7" max="1.6" step="0.1" value={nodeSizeScale} onChange={e => setNodeSizeScale(Number(e.target.value))} className="w-full h-1 bg-gray-600 rounded-lg appearance-none cursor-pointer accent-teal-500" />
              <div className="flex justify-between text-[9px] text-gray-500 mt-0.5"><span>Smaller</span><span>Larger</span></div>
            </div>
            <div className="mb-2">
              <div className="flex items-center justify-between mb-1"><label htmlFor="topology-label-size" className="text-xs text-gray-400">Label size</label><span className="text-xs text-teal-400 font-mono">{Math.round(labelSizeScale * 100)}%</span></div>
              <input id="topology-label-size" type="range" min="0.8" max="1.6" step="0.1" value={labelSizeScale} onChange={e => setLabelSizeScale(Number(e.target.value))} className="w-full h-1 bg-gray-600 rounded-lg appearance-none cursor-pointer accent-teal-500" />
              <div className="flex justify-between text-[9px] text-gray-500 mt-0.5"><span>Smaller</span><span>Larger</span></div>
            </div>
          </div>
          <div className="border-t border-gray-600 my-3 pt-3">
            <h4 className="font-medium text-xs text-gray-400 mb-2">Query Settings</h4>
            <div className="mb-2">
              <div className="flex items-center justify-between mb-1"><span className="text-xs text-gray-400">Max Nodes</span><span className="text-xs text-teal-400 font-mono">{maxNodes.toLocaleString()}</span></div>
              <input type="range" min="100" max="2000" step="100" value={maxNodes} onChange={e => setMaxNodes(Number(e.target.value))} className="w-full h-1 bg-gray-600 rounded-lg appearance-none cursor-pointer accent-teal-500" />
              <div className="flex justify-between text-[9px] text-gray-500 mt-0.5"><span>100</span><span>1000</span><span>2000</span></div>
            </div>
            <div className="mb-2">
              <div className="flex items-center justify-between mb-1"><span className="text-xs text-gray-400">Auto-refresh</span><span className="text-xs text-teal-400 font-mono">{autoRefresh > 0 ? `${autoRefresh}s` : 'Off'}</span></div>
              <select value={autoRefresh} onChange={e => setAutoRefresh(Number(e.target.value))} className="w-full bg-gray-700 text-white text-xs rounded px-2 py-1">
                <option value={0}>Off</option>
                <option value={30}>30 seconds</option>
                <option value={60}>1 minute</option>
                <option value={300}>5 minutes</option>
              </select>
            </div>
          </div>
          <div className="border-t border-gray-600 my-3 pt-3">
            <h4 className="font-medium text-xs text-gray-400 mb-2">Overlays</h4>
            <label className="flex items-center gap-2 mb-2 cursor-pointer">
              <input type="checkbox" checked={identityConflictsOnly} onChange={e => setIdentityConflictsOnly(e.target.checked)} className="rounded border-gray-600 text-amber-500" />
              <FiAlertTriangle className="w-3 h-3 text-amber-400" /><span className="text-xs">Only API-reported identity conflicts</span>
            </label>
            <label htmlFor="topology-asset-freshness" className="mb-1 block text-xs text-gray-400">Asset observation freshness</label>
            <select id="topology-asset-freshness" value={freshnessFilter} onChange={e => setFreshnessFilter(e.target.value)} className="mb-2 w-full rounded bg-gray-700 px-2 py-1 text-xs text-white">
              <option value="all">All asset observations</option>
              <option value="fresh">Fresh (within 90 days)</option>
              <option value="stale">Stale (90 days or older)</option>
              <option value="unknown">Unknown</option>
            </select>
            <label className="flex items-center gap-2 mb-2 cursor-pointer">
              <input type="checkbox" checked={showAlertOverlay} onChange={e => setShowAlertOverlay(e.target.checked)} className="rounded border-gray-600 text-red-500" />
              <FiAlertTriangle className="w-3 h-3 text-red-400" /><span className="text-xs">Highlight alerted devices</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={showUnmonitoredHighlight} onChange={e => setShowUnmonitoredHighlight(e.target.checked)} className="rounded border-gray-600 text-amber-500" />
              <FiShield className="w-3 h-3 text-amber-400" /><span className="text-xs">Highlight unmonitored (red)</span>
            </label>
          </div>
          <div className="border-t border-gray-600 my-3 pt-3">
            <h4 className="font-medium text-xs text-gray-400 mb-2">Show/Hide Device Types</h4>
            <div className="space-y-2">
              {Object.entries(ROLE_CONFIG).map(([role, cfg]) => (
                <label key={role} className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={visibleRoles[role] !== false} onChange={e => setVisibleRoles(prev => ({ ...prev, [role]: e.target.checked }))} className="rounded border-gray-600 text-teal-500" />
                  <span className="w-3 h-3 rounded-full" style={{ backgroundColor: cfg.color }}></span>
                  <span className="text-xs">{cfg.label}</span>
                  <span className="text-xs text-gray-500 ml-auto">{stats[role] || 0}</span>
                </label>
              ))}
            </div>
          </div>
          {Object.keys(subnetGroups).length > 0 && (
            <div className="border-t border-gray-600 my-3 pt-3">
              <h4 className="font-medium text-xs text-gray-400 mb-2">Subnet Zones ({Object.keys(subnetGroups).length})</h4>
              <div className="space-y-1 max-h-40 overflow-y-auto">
                {Object.entries(subnetGroups).map(([subnet, group]) => (
                  <button key={subnet} onClick={() => setCollapsedSubnets(prev => { const next = new Set(prev); next.has(subnet) ? next.delete(subnet) : next.add(subnet); return next })} className="w-full flex items-center gap-2 text-xs hover:bg-gray-700/50 rounded px-1 py-0.5">
                    {collapsedSubnets.has(subnet) ? <FiChevronRight className="w-3 h-3 text-gray-500" /> : <FiChevronDown className="w-3 h-3 text-gray-500" />}
                    <span className="w-2 h-2 rounded-full" style={{ backgroundColor: ZONE_COLORS[group.colorIdx].stroke.replace(/[0-9.]+\)/, '0.8)') }}></span>
                    <span className="text-gray-300 truncate flex-1 text-left">{subnet}</span>
                    <span className="text-gray-500">{group.nodes.length}</span>
                  </button>
                ))}
              </div>
            </div>
          )}
          {topologyMeta.sourcesQueried && topologyMeta.sourcesQueried.length > 0 && (
            <div className="border-t border-gray-600 my-3 pt-3">
              <h4 className="font-medium text-xs text-gray-400 mb-2"><FiDatabase className="w-3 h-3 inline mr-1" />Data Sources ({topologyMeta.sourcesQueried.length})</h4>
              <div className="space-y-1.5">
                {topologyMeta.sourcesQueried.map((src, i) => (
                  <div key={i} className="text-xs">
                    <div className="flex items-center gap-1.5">
                      <FiServer className="w-3 h-3 text-teal-400 flex-shrink-0" />
                      <span className="text-gray-300 truncate flex-1">{src.name}</span>
                      {src.error ? <span className="text-red-400 text-[9px]">ERR</span> : <span className="text-green-400 text-[9px]">OK</span>}
                    </div>
                    <div className="ml-4.5 text-[10px] text-gray-500">{src.index_count} indices &middot; {(src.hits || 0).toLocaleString()}{src.hits_relation === 'gte' ? '+' : ''} events{src.hits_relation === 'gte' ? ' (lower bound)' : ''} &middot; {src.buckets || 0} IPs</div>
                    {!!src.partial_failures && <div className="ml-4.5 text-[10px] text-amber-300">{src.partial_failures} query batch(es) failed; source results are incomplete.</div>}
                    {src.error && <div className="ml-4.5 text-[10px] text-red-400 truncate" title={src.error}>{src.error}</div>}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Snapshot History Panel */}
      {showHistory && (
        <div className="absolute top-16 right-4 w-72 bg-gray-800/95 backdrop-blur-sm rounded-lg p-4 text-white text-sm max-h-[500px] overflow-y-auto z-20">
          <h3 className="font-semibold mb-3 text-teal-400">Snapshot History</h3>
          {snapshotsLoading ? (
            <div className="flex items-center gap-2 text-gray-400 text-xs">
              <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-teal-500"></div>
              <span>Loading snapshots...</span>
            </div>
          ) : snapshots.length === 0 ? (
            <p className="text-xs text-gray-500">No snapshots saved yet. Snapshots are auto-saved on each topology scan.</p>
          ) : (
            <div className="space-y-2">
              {snapshots.map(snap => (
                <div key={snap.id} className="bg-gray-700/50 rounded-lg p-2.5 text-xs">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-gray-300 font-medium">Scan #{snap.id}</span>
                    <span className="text-gray-500">{snap.time_range}</span>
                  </div>
                  <div className="text-gray-400">{snap.node_count} nodes &middot; {snap.link_count} links</div>
                  <div className="text-gray-500 flex gap-2">
                    <span className="text-green-400">{snap.known_count} known</span>
                    <span className="text-amber-400">{snap.discovered_count} discovered</span>
                  </div>
                  <div className="text-gray-500 mt-0.5">
                    {snap.scanned_by && <span>by {snap.scanned_by} &middot; </span>}
                    {new Date(snap.created_at).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Legend Panel */}
      {showLegend && (
        <div className="absolute bottom-4 left-4 bg-gray-800/95 backdrop-blur-sm rounded-lg p-4 text-white text-sm max-w-xs z-20">
          <h3 className="font-semibold mb-3 text-teal-400">Legend</h3>
          <div className="mb-3">
            <h4 className="text-xs text-gray-400 mb-2">Device Roles</h4>
            <div className="grid grid-cols-2 gap-1">
              {Object.entries(ROLE_CONFIG).map(([role, cfg]) => (
                <div key={role} className="flex items-center gap-2"><span className="w-3 h-3 rounded-full" style={{ backgroundColor: cfg.color }}></span><span className="text-xs">{cfg.label}</span></div>
              ))}
            </div>
          </div>
          <div className="mb-3">
            <h4 className="text-xs text-gray-400 mb-2">Traffic Volume</h4>
            <div className="space-y-1">
              <div className="flex items-center gap-2"><span className="w-4 h-0.5 bg-red-500"></span><span className="text-xs">&gt; 100 MB</span></div>
              <div className="flex items-center gap-2"><span className="w-4 h-0.5 bg-amber-500"></span><span className="text-xs">&gt; 10 MB</span></div>
              <div className="flex items-center gap-2"><span className="w-4 h-0.5 bg-green-500"></span><span className="text-xs">&gt; 1 MB</span></div>
              <div className="flex items-center gap-2"><span className="w-4 h-0.5 bg-gray-500"></span><span className="text-xs">&lt; 1 MB</span></div>
            </div>
          </div>
          <div className="mb-3">
            <h4 className="text-xs text-gray-400 mb-2">Monitoring</h4>
            <div className="space-y-1">
              <div className="flex items-center gap-2"><span className="w-3 h-3 rounded-full border-2 border-amber-500"></span><span className="text-xs">Elastic</span></div>
              <div className="flex items-center gap-2"><span className="w-3 h-3 rounded-full border-2 border-cyan-500"></span><span className="text-xs">HX</span></div>
              <div className="flex items-center gap-2"><span className="w-3 h-3 rounded-full border-2 border-green-500"></span><span className="text-xs">Both</span></div>
            </div>
          </div>
          <div className="mb-3">
            <h4 className="text-xs text-gray-400 mb-2">Network Status</h4>
            <div className="space-y-1">
              <div className="flex items-center gap-2"><span className="w-3 h-3 rounded-full border-2 border-green-400"></span><span className="text-xs">Known (IPAM) — solid ring</span></div>
              <div className="flex items-center gap-2"><span className="w-3 h-3 rounded-full border-2 border-dashed border-amber-400"></span><span className="text-xs">Discovered — dashed ring + N</span></div>
              <div className="flex items-center gap-2"><span className="w-3 h-3 rounded-full border-2 border-dashed border-orange-400"></span><span className="text-xs">RFC1918 Peer — private, not in IPAM</span></div>
            </div>
          </div>
          <div className="mb-3">
            <h4 className="text-xs text-gray-400 mb-2">Flow Direction</h4>
            <div className="text-xs text-gray-300">&rarr; Arrows show traffic direction</div>
          </div>
          <div className="mb-3">
            <h4 className="text-xs text-gray-400 mb-2">Edge Types</h4>
            <div className="space-y-1">
              <div className="flex items-center gap-2"><span className="w-6 h-0.5 bg-gray-300"></span><span className="text-xs">Observed traffic</span></div>
              <div className="flex items-center gap-2"><svg width="24" height="6"><line x1="0" y1="3" x2="24" y2="3" stroke="#94a3b8" strokeWidth="1.5" strokeDasharray="2 5"/></svg><span className="text-xs">Logical (synthesized to gateway)</span></div>
              <div className="flex items-center gap-2"><svg width="24" height="6"><line x1="0" y1="3" x2="24" y2="3" stroke="#ef4444" strokeWidth="1.5" strokeDasharray="4 4"/></svg><span className="text-xs">External summary</span></div>
            </div>
          </div>
          <div className="mb-3">
            <h4 className="text-xs text-gray-400 mb-2">Keyboard Shortcuts</h4>
            <div className="space-y-1 text-xs text-gray-300">
              <div><kbd className="px-1 bg-gray-700 rounded">Ctrl/⌘+R</kbd> Refresh topology</div>
              <div><kbd className="px-1 bg-gray-700 rounded">Ctrl/⌘+F</kbd> Focus search</div>
              <div><kbd className="px-1 bg-gray-700 rounded">Esc</kbd> Close panel/menu</div>
              <div><kbd className="px-1 bg-gray-700 rounded">L</kbd> Toggle legend</div>
            </div>
          </div>
          <div>
            <h4 className="text-xs text-gray-400 mb-2">Indicators</h4>
            <div className="space-y-1">
              <div className="flex items-center gap-2"><span className="w-3 h-3 rounded-full bg-red-500 text-white text-[7px] flex items-center justify-center font-bold">!</span><span className="text-xs">Alert badge</span></div>
              <div className="flex items-center gap-2"><span className="w-3 h-3 rounded-full bg-indigo-500 text-white text-[7px] flex items-center justify-center font-bold">#</span><span className="text-xs">External connections</span></div>
              <div className="flex items-center gap-2"><span className="w-3 h-3 rounded-full bg-amber-500 text-black text-[7px] flex items-center justify-center font-bold">N</span><span className="text-xs">Newly discovered</span></div>
              <div className="flex items-center gap-2"><span className="w-4 h-3 border border-dashed border-blue-400 rounded-sm"></span><span className="text-xs">Subnet zone</span></div>
            </div>
          </div>
        </div>
      )}

      {/* Clipboard Flash */}
      {clipboardFlash && (
        <div className="fixed top-4 right-4 z-50 px-3 py-1.5 bg-teal-600 text-white text-xs rounded-lg shadow-lg animate-pulse">{clipboardFlash}</div>
      )}

      {/* Context Menu */}
      {contextMenu && (
        <div className="fixed z-50 bg-gray-800/95 backdrop-blur-sm rounded-lg py-1 text-white text-sm min-w-[180px] shadow-xl border border-gray-700" style={{ left: contextMenu.x, top: contextMenu.y }}>
          <button onClick={() => { navigator.clipboard.writeText(contextMenu.node.ip).then(() => { setClipboardFlash('IP copied!'); setTimeout(() => setClipboardFlash(null), 1500) }).catch(() => {}); setContextMenu(null) }} className="w-full px-4 py-2 text-left hover:bg-gray-700 flex items-center gap-2 text-xs"><FiCopy className="w-3 h-3" /> Copy IP Address</button>
          <button onClick={() => { isolateNode(contextMenu.node); setContextMenu(null) }} className="w-full px-4 py-2 text-left hover:bg-gray-700 flex items-center gap-2 text-xs"><FiTarget className="w-3 h-3" /> Isolate Node</button>
              <button onClick={() => { searchForNode(contextMenu.node); setContextMenu(null) }} className="w-full px-4 py-2 text-left hover:bg-gray-700 flex items-center gap-2 text-xs"><FiSearch className="w-3 h-3" /> Search This IP</button>
          {contextMenu.node.id !== '__external__' && (
            <>
              <div className="h-px bg-gray-600 my-1"></div>
              <button onClick={() => { const n = contextMenu.node; if (n.fx !== undefined) { n.fx = undefined; n.fy = undefined } else { n.fx = n.x; n.fy = n.y }; graphRef.current?.d3ReheatSimulation(); setContextMenu(null) }} className="w-full px-4 py-2 text-left hover:bg-gray-700 flex items-center gap-2 text-xs"><FiCrosshair className="w-3 h-3" /> {contextMenu.node.fx !== undefined ? 'Unpin Position' : 'Pin Position'}</button>
              <button onClick={() => { searchForNode(contextMenu.node); setContextMenu(null) }} className="w-full px-4 py-2 text-left hover:bg-gray-700 flex items-center gap-2 text-xs"><FiExternalLink className="w-3 h-3" /> Search METIS for this IP</button>
            </>
          )}
        </div>
      )}

      {/* Selected Link Detail Panel */}
      {selectedLink && !selectedNode && (
        <div ref={detailPanelRef} role="region" tabIndex={-1} aria-label="Connection details" className="absolute bottom-4 right-4 w-80 bg-gray-800/95 backdrop-blur-sm rounded-lg p-4 text-white max-h-[400px] overflow-y-auto z-20">
          <div className="flex items-center justify-between mb-3">
            <h3 className="font-semibold text-teal-400 text-sm">Connection Details</h3>
            <button onClick={() => { setSelectedLink(null); if (listSelectionRef.current) topologyListButtonRef.current?.focus(); listSelectionRef.current = false }} aria-label="Close connection details" className="text-gray-400 hover:text-white text-xl leading-none">&times;</button>
          </div>
          <div className="space-y-2 text-sm">
            <div className="flex justify-between"><span className="text-gray-400">Source:</span><span className="font-mono text-xs">{selectedLink.source?.ip || selectedLink.source?.id || selectedLink.source}</span></div>
            <div className="flex justify-between"><span className="text-gray-400">Target:</span><span className="font-mono text-xs">{selectedLink.target?.ip || selectedLink.target?.id || selectedLink.target}</span></div>
            <div className="border-t border-gray-700 pt-2 mt-2">
              <div className="flex justify-between"><span className="text-gray-400">Traffic:</span><span>{formatBytes(selectedLink.bytes || 0)}</span></div>
              <div className="flex justify-between"><span className="text-gray-400">Connections:</span><span>{(selectedLink.connections || 0).toLocaleString()}</span></div>
              {selectedLink.evidence_type && <div className="flex justify-between"><span className="text-gray-400">Evidence:</span><span className="capitalize">{selectedLink.evidence_type.replace(/_/g, ' ')}</span></div>}
              {selectedLink.evidence_status && <div className="flex justify-between"><span className="text-gray-400">Evidence status:</span><span>{selectedLink.evidence_status}</span></div>}
              {typeof selectedLink.confidence === 'number' && <div className="flex justify-between"><span className="text-gray-400">Confidence:</span><span>{Math.round(selectedLink.confidence * 100)}%</span></div>}
              <div className="border-t border-gray-700 pt-2 mt-2">
                <div className="flex items-center justify-between gap-2"><span className="text-gray-400">Link freshness:</span><EvidenceFreshnessBadge link={selectedLink} /></div>
                <div className="mt-1 text-xs text-gray-300">Latest returned event: {formatEvidenceTimestamp(getLinkObservationFreshness(selectedLink).lastObservedAt) || 'unavailable; provenance unverified'}</div>
              </div>
            </div>
            {selectedLink.evidence_sources?.length > 0 && (
              <div className="border-t border-gray-700 pt-2 mt-2">
                <span className="text-gray-400 text-xs">Evidence Sources:</span>
                <div className="flex flex-wrap gap-1 mt-1">{selectedLink.evidence_sources.map((src) => <span key={src} className="px-1.5 py-0.5 bg-violet-500/20 text-violet-300 rounded text-xs">{src}</span>)}</div>
              </div>
            )}
            {selectedLink.protocols?.length > 0 && (
              <div className="border-t border-gray-700 pt-2 mt-2">
                <span className="text-gray-400 text-xs">Protocols:</span>
                <div className="flex flex-wrap gap-1 mt-1">{selectedLink.protocols.map(p => <span key={p} className="px-1.5 py-0.5 bg-teal-500/20 text-teal-400 rounded text-xs">{p}</span>)}</div>
              </div>
            )}
            {selectedLink.ports?.length > 0 && (
              <div className="mt-1">
                <span className="text-gray-400 text-xs">Ports:</span>
                <div className="flex flex-wrap gap-1 mt-1">{selectedLink.ports.map(p => <span key={p} className="px-1.5 py-0.5 bg-blue-500/20 text-blue-400 rounded text-xs font-mono">{p}</span>)}</div>
              </div>
            )}
            {!selectedLink.isExternalSummary && (
              <div className="border-t border-gray-700 pt-3 mt-2 space-y-2">
                <div className="flex gap-2">
                  <input type="number" min="1" max="65535" value={eventPort}
                    onChange={e => setEventPort(e.target.value)} placeholder="Any port"
                    className="min-w-0 flex-1 bg-gray-700 rounded px-2 py-1 text-xs text-white" />
                  <button onClick={() => loadSelectedLinkEvents(eventPort)}
                    className="px-2 py-1 rounded bg-teal-600/40 hover:bg-teal-600/60 text-teal-300 text-xs">
                    Search events
                  </button>
                </div>
                {selectedLink.ports?.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {selectedLink.ports.map(p => <button key={p} onClick={() => { setEventPort(String(p)); loadSelectedLinkEvents(p) }}
                      className="px-1.5 py-0.5 bg-blue-500/20 hover:bg-blue-500/40 text-blue-300 rounded text-[10px] font-mono">Search {p}</button>)}
                  </div>
                )}
                {eventSearch.loading && <p className="text-xs text-gray-400">Searching event metadata…</p>}
                {eventSearch.error && <p className="text-xs text-red-300">{eventSearch.error}</p>}
                {eventSearch.data && (
                  <div className="space-y-1">
                    <p className="text-[10px] text-gray-400">
                      {eventSearch.data.supported ? `${eventSearch.data.events?.length || 0} event(s) returned` : 'No supported connection-event schema detected'}
                      {eventSearch.data.events?.some(event => event.source) ? ` · ${[...new Set(eventSearch.data.events.map(event => event.source))].join(', ')}` : ''}
                    </p>
                    {eventSearch.data.events?.map((event, i) => (
                      <div key={`${event.source}-${event.event_id || i}`} className="rounded bg-gray-700/70 p-2 text-[10px] space-y-0.5">
                        <div className="text-gray-300">{event.timestamp ? new Date(event.timestamp).toLocaleString() : 'Time unavailable'} · {event.source}</div>
                        <div className="font-mono text-gray-400">{event.source_ip}:{event.source_port ?? '?'} → {event.destination_ip}:{event.destination_port ?? '?'}</div>
                        <div className="text-gray-500">{event.protocol || 'Protocol unavailable'}{event.bytes != null ? ` · ${formatBytes(Number(event.bytes) || 0)}` : ''}</div>
                      </div>
                    ))}
                    {eventSearch.data.sources?.filter(source => source.status !== 'supported').map(source => (
                      <p key={source.name} className="text-[10px] text-amber-300">{source.name}: {source.status === 'error' ? 'query failed' : 'no supported connection index/schema'}</p>
                    ))}
                  </div>
                )}
              </div>
            )}
            {selectedLink.isExternalSummary && (
              <div className="border-t border-gray-700 pt-2 mt-2"><p className="text-xs text-gray-500">Aggregated link to/from external (non-IPAM) addresses.</p></div>
            )}
            <div className="border-t border-gray-700 pt-3 mt-2 flex gap-2">
              <button onClick={() => { const node = displayGraphData.nodes.find(n => n.id === (selectedLink.source?.id || selectedLink.source)); if (node) handleNodeClick(node) }} className="flex-1 px-3 py-1.5 bg-teal-600/30 hover:bg-teal-600/50 text-teal-400 text-xs rounded-lg">View Source</button>
              <button onClick={() => { const node = displayGraphData.nodes.find(n => n.id === (selectedLink.target?.id || selectedLink.target)); if (node) handleNodeClick(node) }} className="flex-1 px-3 py-1.5 bg-teal-600/30 hover:bg-teal-600/50 text-teal-400 text-xs rounded-lg">View Target</button>
            </div>
          </div>
        </div>
      )}

      {/* Selected Node Detail Panel */}
      {selectedNode && (
        <div ref={detailPanelRef} role="region" tabIndex={-1} aria-label="Node details" className="absolute bottom-4 right-4 w-80 bg-gray-800/95 backdrop-blur-sm rounded-lg p-4 text-white max-h-[500px] overflow-y-auto z-20">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded-full" style={{ backgroundColor: (ROLE_CONFIG[selectedNode.role] || ROLE_CONFIG.unknown).color }}></span>
              <h3 className="font-semibold text-teal-400">{selectedNode.id === '__external__' ? 'External Traffic' : (ROLE_CONFIG[selectedNode.role] || ROLE_CONFIG.unknown).label}</h3>
              {selectedNode.roleConfidence > 0 && selectedNode.id !== '__external__' && <span className="text-xs text-gray-500">{Math.round(selectedNode.roleConfidence * 100)}%</span>}
            </div>
            <button onClick={() => { setSelectedNode(null); if (listSelectionRef.current) topologyListButtonRef.current?.focus(); listSelectionRef.current = false }} aria-label="Close node details" className="text-gray-400 hover:text-white text-xl leading-none">&times;</button>
          </div>
          {selectedNode.ip && selectedNode.id !== '__external__' && (
            <div className="mb-3 border-t border-gray-700 pt-3">
              <button onClick={() => loadFileActivity(selectedNode.ip)} className="w-full px-3 py-1.5 bg-violet-600/30 hover:bg-violet-600/50 text-violet-300 text-xs rounded-lg">
                Search file-activity metadata
              </button>
              {fileActivity.loading && <p className="text-xs text-gray-400 mt-2">Searching file metadata…</p>}
              {fileActivity.error && <p className="text-xs text-red-300 mt-2">{fileActivity.error}</p>}
              {fileActivity.data && (
                <div className="mt-2 space-y-1">
                  <p className="text-[10px] text-gray-400">{fileActivity.data.supported ? `${fileActivity.data.events?.length || 0} metadata event(s)` : 'No supported file-activity source/schema detected'} · metadata only; no file contents</p>
                  {fileActivity.data.events?.map((event, i) => (
                    <div key={`${event.source}-${event.event_id || i}`} className="rounded bg-gray-700/70 p-2 text-[10px]">
                      <div className="text-gray-300">{event.filename || 'Unnamed file'}{event.mime_type ? ` · ${event.mime_type}` : ''}</div>
                      <div className="text-gray-500">{event.timestamp ? new Date(event.timestamp).toLocaleString() : 'Time unavailable'} · {event.source}{event.size != null ? ` · ${formatBytes(Number(event.size) || 0)}` : ''}</div>
                      {Object.entries(event.hashes || {}).map(([algorithm, hash]) => <div key={algorithm} className="break-all font-mono text-gray-500">{algorithm}: {hash}</div>)}
                    </div>
                  ))}
                  {fileActivity.data.sources?.filter(source => source.status !== 'supported').map(source => <p key={source.name} className="text-[10px] text-amber-300">{source.name}: {source.status === 'error' ? 'query failed' : 'no supported file-activity index/schema'}</p>)}
                </div>
              )}
            </div>
          )}
          {selectedNode.id === '__external__' ? (
            <div className="space-y-2 text-sm">
              <div className="flex justify-between"><span className="text-gray-400">External IPs:</span><span className="font-semibold">{selectedNode.externalIpCount || 0}</span></div>
              <div className="flex justify-between"><span className="text-gray-400">Total Traffic:</span><span>{formatBytes(selectedNode.bytes || 0)}</span></div>
              {selectedNode.externalProtocols && (
                <div className="mt-1"><span className="text-gray-400 text-xs">Protocols:</span>
                  <div className="flex flex-wrap gap-1 mt-1">{(Array.isArray(selectedNode.externalProtocols) ? selectedNode.externalProtocols : []).map(p => <span key={p} className="px-1.5 py-0.5 bg-red-500/20 text-red-400 rounded text-xs">{p}</span>)}</div>
                </div>
              )}
              {Array.isArray(selectedNode.externalPorts) && selectedNode.externalPorts.length > 0 && (
                <div className="mt-1"><span className="text-gray-400 text-xs">Dest Ports:</span>
                  <div className="flex flex-wrap gap-1 mt-1">{selectedNode.externalPorts.slice(0, 20).map(p => <span key={p} className="px-1.5 py-0.5 bg-red-500/10 text-red-300 rounded text-xs font-mono">{p}</span>)}{selectedNode.externalPorts.length > 20 && <span className="text-gray-500 text-xs">+{selectedNode.externalPorts.length - 20} more</span>}</div>
                </div>
              )}
              <div className="border-t border-gray-700 pt-2 mt-2"><p className="text-xs text-gray-500">Summarizes all external (non-IPAM) traffic.</p></div>
            </div>
          ) : (
          <div className="space-y-2 text-sm">
            {selectedNode.riskScore !== undefined && (
              <div className="border-t border-gray-700 pt-2 mt-2">
                <div className="flex justify-between items-center"><span className="text-gray-400">Heuristic risk indicator:</span><span className="font-semibold">{selectedNode.riskScore}/100</span></div>
                <p className="mt-1 text-[10px] text-gray-500">Contextual prioritization from inventory criticality, alert, external-traffic, and beacon signals; not a finding or confirmed compromise.</p>
              </div>
            )}
            <div className="flex justify-between items-center"><span className="text-gray-400">Vulnerability scan coverage:</span><span className="text-xs">{selectedNode.hasVulnScan ? 'Recorded in IPAM' : 'Not recorded'}</span></div>
            <p className="-mt-1 text-[10px] text-gray-500">Coverage status only; this view does not report vulnerability findings.</p>
            {selectedNode.firstSeen && <div className="flex justify-between items-center"><span className="text-gray-400">Discovery-record first_seen (unverified):</span><span className="text-xs">{formatEvidenceTimestamp(selectedNode.firstSeen)}</span></div>}
            <div className="border-t border-gray-700 pt-2 mt-2">
              <div className="flex items-center justify-between gap-2"><span className="text-gray-400">Asset observation freshness:</span><EvidenceFreshnessBadge node={selectedNode} /></div>
              {getAssetObservationFreshness(selectedNode).lastObservedAt && <div className="mt-1 text-xs text-gray-300">Last inventory observation: {formatEvidenceTimestamp(getAssetObservationFreshness(selectedNode).lastObservedAt)}</div>}
              <div className="mt-1 text-xs text-gray-400">Not an availability check. NBSTAT is unauthenticated.</div>
              <div className="mt-1 text-xs text-gray-300">Discovery-record observedAt (unverified): {formatEvidenceTimestamp(selectedNode.observedAt) || 'not provided; provenance unverified'}</div>
              <div className="mt-1 text-xs text-gray-400">Scan timestamp (may include silent scans; not an observation): {formatEvidenceTimestamp(selectedNode.lastActiveScanAt) || 'not recorded'}</div>
            </div>
            {!hasIdentityConflict(selectedNode) && selectedNode.identityProvenance?.length > 0 && <div className="mt-1"><span className="text-gray-400 text-xs">Name evidence:</span>{selectedNode.identityProvenance.map((item, i) => <div key={`${item.source}-${i}`} className="text-[10px] text-gray-300">{item.source}: <span className="font-mono">{item.value}</span></div>)}</div>}
            <IdentityConflictNotice node={selectedNode} />
            {selectedNode.networkStatus === 'discovered' && <div className="rounded bg-indigo-500/10 px-2 py-1 text-[10px] text-indigo-300">Discovered identity is enrichment evidence, not an automatically verified asset.</div>}
            <div className="flex justify-between"><span className="text-gray-400">IP:</span><span className="font-mono">{selectedNode.ip}</span></div>
            {selectedNode.label !== selectedNode.ip && <div className="flex justify-between"><span className="text-gray-400">Name:</span><span className="font-mono text-right max-w-[180px] truncate">{selectedNode.label}</span></div>}
            {selectedNode.vendor && <div className="flex justify-between"><span className="text-gray-400">Vendor:</span><span className="text-right max-w-[180px] truncate">{selectedNode.vendor}</span></div>}
            {selectedNode.os && <div className="flex justify-between"><span className="text-gray-400">OS:</span><span className="text-right max-w-[180px] truncate">{selectedNode.os}</span></div>}
            {selectedNode.deviceType && <div className="flex justify-between"><span className="text-gray-400">IPAM Type:</span><span>{selectedNode.deviceType}</span></div>}
            {selectedNode.macAddress && (
              <div className="flex justify-between items-center">
                <span className="text-gray-400">MAC:</span>
                <span className="font-mono text-xs cursor-pointer hover:text-teal-400" title="Click to copy" onClick={() => { navigator.clipboard.writeText(selectedNode.macAddress).then(() => { setClipboardFlash('MAC copied!'); setTimeout(() => setClipboardFlash(null), 1500) }).catch(() => {}) }}>{selectedNode.macAddress}</span>
              </div>
            )}
            {selectedNode.macVendor && <div className="flex justify-between"><span className="text-gray-400">MAC Vendor:</span><span className="text-right max-w-[180px] truncate text-xs">{selectedNode.macVendor}</span></div>}
            {selectedNode.macAnomalies && selectedNode.macAnomalies.length > 0 && (
              <div className="mt-1">
                {selectedNode.macAnomalies.map((a, i) => <div key={i} className="px-2 py-1 bg-orange-500/15 text-orange-400 rounded text-xs mt-1">{a}</div>)}
              </div>
            )}
            <div className="border-t border-gray-700 pt-2 mt-2">
              {selectedNode.subnet && <div className="flex justify-between"><span className="text-gray-400">Subnet:</span><span className="font-mono">{selectedNode.subnet}</span></div>}
              {selectedNode.location && <div className="flex justify-between"><span className="text-gray-400">Location:</span><span>{selectedNode.location}</span></div>}
              {selectedNode.vlan && <div className="flex justify-between"><span className="text-gray-400">VLAN:</span><span>{selectedNode.vlan}</span></div>}
            </div>
            <div className="border-t border-gray-700 pt-2 mt-2">
              <div className="flex justify-between"><span className="text-gray-400">Connections:</span><span>{(selectedNode.connections || 0).toLocaleString()}</span></div>
              <div className="flex justify-between"><span className="text-gray-400">Traffic:</span><span>{formatBytes(selectedNode.bytes)}</span></div>
              {selectedNode.uniqueDests > 0 && <div className="flex justify-between"><span className="text-gray-400">Unique Dests:</span><span>{selectedNode.uniqueDests}</span></div>}
              {selectedNode.listenPorts && selectedNode.listenPorts.length > 0 && (
                <div className="mt-1"><span className="text-gray-400 text-xs">Listening Ports:</span>
                  <div className="flex flex-wrap gap-1 mt-1">{selectedNode.listenPorts.map(p => <span key={p} className="px-1.5 py-0.5 bg-teal-500/20 text-teal-400 rounded text-xs font-mono">{p}</span>)}</div>
                </div>
              )}
            </div>
            {(selectedNode.tlsSni || selectedNode.dnsHostnames) && (
              <div className="border-t border-gray-700 pt-2 mt-2">
                {selectedNode.dnsHostnames && selectedNode.dnsHostnames.length > 0 && (
                  <div className="mb-1"><span className="text-gray-400 text-xs">DNS Hostnames:</span>
                    <div className="flex flex-wrap gap-1 mt-1">{selectedNode.dnsHostnames.slice(0, 5).map(h => <span key={h} className="px-1.5 py-0.5 bg-blue-500/15 text-blue-400 rounded text-xs font-mono truncate max-w-[200px]">{h}</span>)}</div>
                  </div>
                )}
                {selectedNode.tlsSni && selectedNode.tlsSni.length > 0 && (
                  <div className="mb-1"><span className="text-gray-400 text-xs">TLS SNI:</span>
                    <div className="flex flex-wrap gap-1 mt-1">{selectedNode.tlsSni.slice(0, 5).map(s => <span key={s} className="px-1.5 py-0.5 bg-purple-500/15 text-purple-400 rounded text-xs font-mono truncate max-w-[200px]">{s}</span>)}</div>
                  </div>
                )}
              </div>
            )}
            <div className="border-t border-gray-700 pt-2 mt-2 flex justify-between items-center">
              <span className="text-gray-400">Monitoring:</span>
              <div className="flex gap-1">
                {selectedNode.hasElastic && <span className="px-1.5 py-0.5 bg-amber-500/20 text-amber-400 rounded text-xs">Elastic</span>}
                {selectedNode.hasHx && <span className="px-1.5 py-0.5 bg-cyan-500/20 text-cyan-400 rounded text-xs">HX</span>}
                {!selectedNode.hasElastic && !selectedNode.hasHx && <span className="text-gray-500 text-xs">None</span>}
              </div>
            </div>
            {selectedNode.alertCount > 0 && (
              <div className="flex justify-between items-center"><span className="text-gray-400">Alerts:</span><span className="px-2 py-0.5 bg-red-500/20 text-red-400 rounded text-xs font-semibold">{selectedNode.alertCount} alert(s)</span></div>
            )}
            <div className="border-t border-gray-700 pt-2 mt-2 flex justify-between items-center">
              <span className="text-gray-400">Network Status:</span>
              {selectedNode.networkStatus === 'known' ? <span className="px-2 py-0.5 bg-green-500/20 text-green-400 rounded text-xs">Known (IPAM)</span>
               : selectedNode.networkStatus === 'discovered' ? <span className="px-2 py-0.5 bg-amber-500/20 text-amber-400 rounded text-xs">Newly Discovered</span>
               : selectedNode.networkStatus === 'peer' ? <span className="px-2 py-0.5 bg-orange-500/20 text-orange-400 rounded text-xs">RFC1918 Peer</span>
               : <span className="px-2 py-0.5 bg-gray-500/20 text-gray-400 rounded text-xs">Unknown</span>}
            </div>
            {selectedNode.externalConnections > 0 && (
              <div className="flex justify-between items-center"><span className="text-gray-400">External:</span>
                <div className="text-right flex items-center gap-2">
                  <span className="px-2 py-0.5 bg-indigo-500/20 text-indigo-400 rounded text-xs font-semibold">{selectedNode.externalConnections} IPs</span>
                  {selectedNode.externalBytes > 0 && <span className="text-gray-500 text-xs">({formatBytes(selectedNode.externalBytes)})</span>}
                  <button onClick={() => openExternalPeers(selectedNode.ip)}
                    className="px-2 py-0.5 bg-indigo-600/30 hover:bg-indigo-600/50 text-indigo-300 rounded text-xs flex items-center gap-1"
                    title="Show external IPs this device communicates with">
                    <FiExternalLink className="w-3 h-3" /> View
                  </button>
                </div>
              </div>
            )}
            <div className="border-t border-gray-700 pt-3 mt-2 flex gap-2">
              <button onClick={expandSelectedNode} disabled={(expansionState.loading && expansionState.seedId === selectedNode.id) || !selectedNode.ip || selectedNode.id === '__external__'} title="Fetch one bounded hop of observed traffic neighbors; DNS and DHCP enrich identity only" className="flex-1 px-3 py-1.5 bg-cyan-600/30 hover:bg-cyan-600/50 text-cyan-300 text-xs rounded-lg flex items-center justify-center gap-1 disabled:opacity-40"><FiPlus className="w-3 h-3" /> {expansionState.loading && expansionState.seedId === selectedNode.id ? 'Expanding…' : 'Expand neighbors'}</button>
            </div>
            {expansionState.seedId === selectedNode.id && (expansionState.message || expansionState.error) && (
              <div className="mt-2 rounded bg-gray-700/70 px-2 py-1.5 text-[10px] text-gray-300">
                {expansionState.message && <div>{expansionState.message}</div>}
                {expansionState.error && <div className="text-amber-300">{expansionState.error}</div>}
                <div className="mt-1 text-gray-400">Links are observed connection traffic. DNS/DHCP add identity context only; they do not create edges.</div>
                {expansionState.sources?.length > 0 && <div className="mt-1 space-y-0.5">
                  {expansionState.sources.map((source, index) => <div key={`${source.name}-${index}`} className={source.status === 'supported' ? 'text-emerald-300' : 'text-amber-300'}>
                    {source.name}: {source.status}{source.error ? ` — ${source.error}` : ''}
                  </div>)}
                </div>}
                {expansionState.identitySources?.length > 0 && <div className="mt-1 text-cyan-200">Identity evidence: {expansionState.identitySources.join(', ')}</div>}
                {expansionState.identityStatus?.length > 0 && <div className="mt-1 space-y-0.5">
                  {expansionState.identityStatus.map((source, index) => typeof source === 'string' ? null : (
                    <div key={`${source.name || 'identity-source'}-${index}`} className={source.status === 'supported' ? 'text-cyan-200' : 'text-amber-300'}>
                      {source.name || 'Identity source'}: {source.status || 'status unavailable'}{source.error ? ` — ${source.error}` : ''}
                    </div>
                  ))}
                </div>}
              </div>
            )}
            {(selectedNode.hostname || selectedNode.macAddress || selectedNode.dnsHostnames?.length) && <div className="mt-2 rounded border border-cyan-700/50 bg-cyan-950/20 px-2 py-2 text-[10px]">
              <div className="mb-1 font-semibold text-cyan-200">Identity enrichment</div>
              {selectedNode.hostname && <div className="text-gray-300">Hostname: {selectedNode.hostname}</div>}
              {selectedNode.macAddress && <div className="text-gray-300">MAC: {selectedNode.macAddress}</div>}
              {selectedNode.dnsHostnames?.length > 0 && <div className="text-gray-300">DNS names: {selectedNode.dnsHostnames.slice(0, 4).join(', ')}</div>}
              {selectedNode.identitySources?.length > 0 && <div className="mt-1 text-cyan-300">Source: {selectedNode.identitySources.join(', ')}</div>}
              <div className="mt-1 text-gray-500">Observed identity context, not proof of device ownership.</div>
            </div>}
            <div className="border-t border-gray-700 pt-3 mt-2 flex gap-2">
              <button onClick={() => isolateNode(selectedNode)} className="flex-1 px-3 py-1.5 bg-teal-600/30 hover:bg-teal-600/50 text-teal-400 text-xs rounded-lg flex items-center justify-center gap-1"><FiTarget className="w-3 h-3" /> Isolate</button>
              <button onClick={() => searchForNode(selectedNode)} disabled={!selectedNode.ip || selectedNode.id === '__external__'} title="Search METIS for this IP" className="flex-1 px-3 py-1.5 bg-blue-600/30 hover:bg-blue-600/50 text-blue-400 text-xs rounded-lg flex items-center justify-center gap-1 disabled:opacity-40"><FiSearch className="w-3 h-3" /> Search</button>
              <button onClick={() => startInvestigationFromNode(selectedNode)} disabled={!selectedNode.ip || selectedNode.id === '__external__'} title="Start a new investigation using this node as context" className="flex-1 px-3 py-1.5 bg-purple-600/30 hover:bg-purple-600/50 text-purple-400 text-xs rounded-lg flex items-center justify-center gap-1 disabled:opacity-40"><FiExternalLink className="w-3 h-3" /> Investigate</button>
            </div>
            {selectedNode.networkStatus === 'known' ? (
              <button onClick={() => setIpamModal({ mode: 'update', node: selectedNode })} className="w-full mt-2 px-3 py-1.5 bg-green-600/30 hover:bg-green-600/50 text-green-400 text-xs rounded-lg flex items-center justify-center gap-1"><FiServer className="w-3 h-3" /> Update IPAM Entry</button>
            ) : (
              <button onClick={() => setIpamModal({ mode: 'add', node: selectedNode })} className="w-full mt-2 px-3 py-1.5 bg-amber-600/30 hover:bg-amber-600/50 text-amber-400 text-xs rounded-lg flex items-center justify-center gap-1"><FiServer className="w-3 h-3" /> Add to IPAM</button>
            )}
            {selectedNode.hasDiscovery && (
              <button
                onClick={() => window.open(`/ipam?ipam_view=discovery&discovery_search=${encodeURIComponent(selectedNode.ip)}`, '_blank')}
                className="w-full mt-2 px-3 py-1.5 bg-indigo-600/30 hover:bg-indigo-600/50 text-indigo-300 text-xs rounded-lg flex items-center justify-center gap-1"
                title="Open IPAM Discovery and review enrichment suggestions for this IP">
                <FiEye className="w-3 h-3" /> View Enrichment Suggestions
              </button>
            )}
          </div>
          )}
        </div>
      )}

      {/* Minimap */}
      {nodeCount >= 10 && (
        <canvas ref={minimapCanvasRef} className="absolute bottom-14 left-4 rounded-lg pointer-events-none z-10" width={160} height={100} style={{ opacity: 0.8 }} />
      )}

      {/* Stats Bar */}
      <div className="absolute bottom-4 left-1/2 -translate-x-1/2 bg-gray-800/80 backdrop-blur-sm rounded-lg px-4 py-2 text-white text-xs flex gap-4 items-center flex-wrap justify-center max-w-[90%]">
        {Object.entries(ROLE_CONFIG).map(([role, cfg]) => {
          const count = stats[role]
          if (!count) return null
          return (
            <button key={role} onClick={() => setVisibleRoles(prev => ({ ...prev, [role]: !(prev[role] !== false) }))} className="flex items-center gap-1 hover:opacity-75" title={`Toggle ${cfg.label}`}>
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: cfg.color, opacity: visibleRoles[role] !== false ? 1 : 0.3 }}></span>
              <span className="text-gray-400">{cfg.label}:</span>
              <span className="font-semibold">{count}</span>
            </button>
          )
        })}
        <div className="h-3 w-px bg-gray-600"></div>
        <div className="flex items-center gap-1"><span className="text-gray-400">Links:</span><span className="font-semibold">{displayGraphData.links.length.toLocaleString()}</span></div>
        {stats._alertDevices > 0 && (
          <button onClick={() => setFocusAlerts(!focusAlerts)} className="flex items-center gap-1 hover:opacity-75" title="Focus alerted devices">
            <FiAlertTriangle className="w-3 h-3 text-red-400" /><span className="text-red-400">{stats._alertDevices} alerted</span>
          </button>
        )}
        {stats._discoveredDevices > 0 && <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-amber-500"></span><span className="text-amber-400">{stats._discoveredDevices} discovered</span></div>}
        {stats._peerDevices > 0 && <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-orange-500"></span><span className="text-orange-400">{stats._peerDevices} peers</span></div>}
        {stats._unmonitoredDevices > 0 && (
          <button onClick={() => setShowUnmonitoredHighlight(!showUnmonitoredHighlight)} className="flex items-center gap-1 hover:opacity-75" title="Highlight unmonitored">
            <FiShield className="w-3 h-3 text-amber-400" /><span className="text-amber-400">{stats._unmonitoredDevices} unmonitored</span>
          </button>
        )}
        {topologyMeta.externalFiltered > 0 && <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-gray-500"></span><span className="text-gray-400">Ext:</span><span className="font-semibold">{topologyMeta.externalFiltered}</span></div>}
        {Object.keys(subnetGroups).length > 0 && (<><div className="h-3 w-px bg-gray-600"></div><div className="flex items-center gap-1"><span className="text-gray-400">Subnets:</span><span className="font-semibold">{Object.keys(subnetGroups).length}</span></div></>)}
        {topologyMeta.sourcesQueried?.length > 0 && (
          <><div className="h-3 w-px bg-gray-600"></div>
          <div className="flex items-center gap-1" title={topologyMeta.sourcesQueried.map(s => `${s.name}${s.error ? ' (ERR)' : ''}`).join(', ')}>
            <FiDatabase className="w-3 h-3 text-teal-400" /><span className="text-gray-400">Sources:</span><span className="font-semibold">{topologyMeta.sourcesQueried.filter(s => !s.error).length}/{topologyMeta.sourcesQueried.length}</span>
          </div></>
        )}
        {autoRefresh > 0 && (<><div className="h-3 w-px bg-gray-600"></div><div className="flex items-center gap-1 text-green-400"><FiRefreshCw className="w-3 h-3" /><span>{autoRefresh}s</span></div></>)}
      </div>

      {/* View Mode Indicator */}
      <div className="absolute top-4 left-20 bg-gray-800/90 backdrop-blur-sm rounded-lg px-3 py-1.5 text-white text-xs flex items-center gap-2">
        <FiActivity className="w-4 h-4 text-teal-400" />
        <span>{topologyMeta.ipamOnly ? 'IPAM Network Map' : 'IPAM Network Topology'}</span>
        {topologyMeta.sourcesQueried?.length > 0 && (
          <span className="text-gray-500 ml-1"><FiDatabase className="w-3 h-3 inline mr-0.5" />{topologyMeta.sourcesQueried.length} source{topologyMeta.sourcesQueried.length > 1 ? 's' : ''}{topologyMeta.sourcesQueried.some(s => s.error) && <span className="text-amber-400 ml-1">(partial)</span>}</span>
        )}
        {topologyMeta.totalHits > 0 && <span className="text-gray-500">&middot; {topologyMeta.totalHits.toLocaleString()}{topologyMeta.sourcesQueried?.some(source => source.hits_relation === 'gte') ? '+' : ''} events{topologyMeta.sourcesQueried?.some(source => source.hits_relation === 'gte') ? ' (lower bound)' : ''}</span>}
        {topologyMeta.diagnostics?.totalMs !== undefined && <span className="text-gray-500" title={JSON.stringify(topologyMeta.diagnostics.stageTimings || {})}>&middot; {topologyMeta.diagnostics.totalMs} ms</span>}
        {(disableParticles || isLargeGraph) && <span className="text-amber-400 ml-1" title={isLargeGraph ? 'Performance mode' : 'Particles disabled (>300)'}><FiZap className="w-3 h-3 inline" /> {isLargeGraph ? 'Perf' : 'Lite'}</span>}
        {topologyMeta.timestamp && <span className="text-gray-500 ml-1">{new Date(topologyMeta.timestamp).toLocaleTimeString()}</span>}
      </div>

      {/* IPAM Add / Update Modal */}
      {ipamModal && (
        <TopologyIPAMModal
          mode={ipamModal.mode}
          node={ipamModal.node}
          locations={ipamLocations}
          saving={ipamSaving}
          onSave={(data) => {
            if (ipamModal.mode === 'add') handleAddToIPAM(data)
            else handleUpdateIPAM(ipamModal.node.ipamEntryId, data, ipamModal.node.id)
          }}
          onClose={() => setIpamModal(null)}
        />
      )}

      {/* External Peers Drill-down Modal */}
      {externalPeersModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60" onClick={() => setExternalPeersModal(null)}>
          <div className="bg-[#1a1a1a] border border-[#2a2a2a] rounded-lg shadow-2xl w-[720px] max-w-[95vw] max-h-[80vh] flex flex-col" onClick={e => e.stopPropagation()}>
            <div className="px-4 py-3 border-b border-[#2a2a2a] flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <FiGlobe className="w-4 h-4 text-indigo-400" />
                  External peers for <span className="font-mono text-indigo-300">{externalPeersModal.ip}</span>
                </h3>
                <p className="text-xs text-gray-500 mt-0.5">Public IPs this device communicated with in the last {timeRange}</p>
              </div>
              <button onClick={() => setExternalPeersModal(null)} className="text-gray-400 hover:text-white text-xl leading-none">&times;</button>
            </div>
            <div className="flex-1 overflow-auto">
              {externalPeersModal.loading ? (
                <div className="p-8 text-center text-gray-400 text-sm flex items-center justify-center gap-2">
                  <FiRefreshCw className="w-4 h-4 animate-spin" /> Querying Elasticsearch...
                </div>
              ) : externalPeersModal.error ? (
                <div className="p-6 text-center text-red-400 text-sm">{externalPeersModal.error}</div>
              ) : externalPeersModal.peers.length === 0 ? (
                <div className="p-8 text-center text-gray-500 text-sm">No external peers found in the selected time range.</div>
              ) : (
                <table className="w-full text-xs">
                  <thead className="sticky top-0 bg-[#1a1a1a] border-b border-[#2a2a2a]">
                    <tr className="text-gray-400 text-left">
                      <th className="px-3 py-2 font-medium">External IP</th>
                      <th className="px-3 py-2 font-medium text-right">Bytes</th>
                      <th className="px-3 py-2 font-medium text-right">Conns</th>
                      <th className="px-3 py-2 font-medium">Ports</th>
                      <th className="px-3 py-2 font-medium">Protocols</th>
                      <th className="px-3 py-2"></th>
                    </tr>
                  </thead>
                  <tbody>
                    {externalPeersModal.peers.map(p => (
                      <tr key={p.ip} className="border-b border-[#2a2a2a]/50 hover:bg-[#2a2a2a]/40">
                        <td className="px-3 py-1.5 font-mono text-teal-300">{p.ip}</td>
                        <td className="px-3 py-1.5 text-right text-gray-300">{formatBytes(p.bytes || 0)}</td>
                        <td className="px-3 py-1.5 text-right text-gray-300">{(p.connections || 0).toLocaleString()}</td>
                        <td className="px-3 py-1.5">
                          <div className="flex flex-wrap gap-1">
                            {(p.ports || []).slice(0, 6).map(port => (
                              <span key={port} className="px-1.5 py-0.5 bg-red-500/10 text-red-300 rounded text-[10px] font-mono">{port}</span>
                            ))}
                          </div>
                        </td>
                        <td className="px-3 py-1.5">
                          <div className="flex flex-wrap gap-1">
                            {(p.protocols || []).map(proto => (
                              <span key={proto} className="px-1.5 py-0.5 bg-indigo-500/15 text-indigo-300 rounded text-[10px]">{proto}</span>
                            ))}
                          </div>
                        </td>
                        <td className="px-3 py-1.5 text-right">
                          <button onClick={() => startInvestigationFromNode({ ip: p.ip, label: p.ip, role: 'external', connections: p.connections })}
                            className="px-2 py-0.5 bg-purple-600/20 hover:bg-purple-600/40 text-purple-300 rounded text-[10px] flex items-center gap-1 ml-auto"
                            title="Investigate this IP">
                            <FiExternalLink className="w-3 h-3" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
            <div className="px-4 py-2 border-t border-[#2a2a2a] flex items-center justify-between text-xs text-gray-500">
              <span>{externalPeersModal.peers.length} peer{externalPeersModal.peers.length === 1 ? '' : 's'}</span>
              <button onClick={() => setExternalPeersModal(null)}
                className="px-3 py-1 bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300 rounded">Close</button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
