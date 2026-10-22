import { useEffect, useRef, useState } from 'react'
import ForceGraph2D from 'react-force-graph-2d'
import { FiActivity, FiAlertTriangle, FiBox, FiDatabase, FiExternalLink, FiInfo, FiLayers, FiRefreshCw, FiServer, FiSidebar, FiX } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getIPAMPairDetail, getIPAMTopologyLayer, getTopologyExternalPeers } from '../../api/client'

const LAYERS = [
  { id: 'l1', label: 'L1 Physical' },
  { id: 'l2', label: 'L2 Switching' },
  { id: 'l3', label: 'L3 Routing' },
  { id: 'l4', label: 'L4 Services' },
  { id: 'l7', label: 'L7 Applications' },
]

const LAYER_GUIDANCE = {
  l1: {
    description: 'Physical adjacency from discovered device links and documented interface evidence.',
    enrichment: 'Run an active scan with SNMP topology discovery or pull managed-device configuration to enrich this layer.',
  },
  l2: {
    description: 'Switching relationships and interface context derived from current network inventory evidence.',
    enrichment: 'Run an active scan with SNMP topology discovery to collect interface, FDB, and VLAN evidence for this layer.',
  },
  l3: {
    description: 'Routing and subnet relationships projected from IPAM and collected route evidence.',
    enrichment: 'Run an active scan with SNMP topology discovery or pull managed-device configuration to enrich routing evidence.',
  },
  l4: {
    description: 'Observed service relationships and session evidence between current IPAM entities.',
    enrichment: 'Ingest Zeek connection data or run an active scan to enrich observed service relationships.',
  },
  l7: {
    description: 'Application relationships correlated from observed services and supporting network evidence.',
    enrichment: 'Ingest Zeek connection data, run an active scan, or pull managed-device configuration to enrich application correlations.',
  },
}

// Theme-aware topology palette. Colors derive from the canonical mockup
// semantics (mockups/ipam_layered_topology_mockup.html) but are tuned per theme
// so graph strokes and labels meet WCAG contrast on both the dark (#0f0f0f) and
// light (#f8fafc) canvas backgrounds. IPAM-10.
const TOPOLOGY_THEME = {
  dark: {
    background: '#0f0f0f',
    nodeLabel: '#d1d5db',
    unresolvedLabel: '#fca5a5',
    linkLabel: '#cbd5e1',
    nodeFallback: '#9ca3af',
    node: {
      ipam_entry: '#2dd4bf',
      subnet: '#60a5fa',
      observed_service: '#fbbf24',
      scanned_service: '#fb923c',
      unresolved_neighbor: '#f87171',
    },
    link: {
      observed: '#2dd4bf',
      inferred: '#fbbf24',
      unresolved: '#f87171',
      routed: '#a78bfa',
      application: '#22d3ee',
      external: '#fbbf24',
    },
  },
  light: {
    background: '#f8fafc',
    nodeLabel: '#1f2937',
    unresolvedLabel: '#b91c1c',
    linkLabel: '#334155',
    nodeFallback: '#4b5563',
    node: {
      ipam_entry: '#0f766e',
      subnet: '#1d4ed8',
      observed_service: '#b45309',
      scanned_service: '#c2410c',
      unresolved_neighbor: '#b91c1c',
    },
    link: {
      observed: '#0f766e',
      inferred: '#b45309',
      unresolved: '#b91c1c',
      routed: '#6d28d9',
      application: '#0e7490',
      external: '#b45309',
    },
  },
}

function topologyPalette(isDarkMode) {
  const base = isDarkMode ? TOPOLOGY_THEME.dark : TOPOLOGY_THEME.light
  return { ...base, isDarkMode }
}

// VLAN color-coding for the L2 switching layer, mirroring the mockup's VLAN
// legend (VLAN 10 = Servers/blue, 20 = Clients/violet, 30 = Mgmt/green). Any
// other VLAN id is assigned a stable hue from the rotating palette so distinct
// segments stay visually separable without inventing meaning. IPAM-Lab L2.
const VLAN_PALETTE = {
  dark: ['#60a5fa', '#a78bfa', '#34d399', '#f472b6', '#fbbf24', '#22d3ee', '#f87171'],
  light: ['#1d4ed8', '#6d28d9', '#047857', '#be185d', '#b45309', '#0e7490', '#b91c1c'],
}

// Resolve the dominant VLAN id from a link's vlan_context (shared VLANs first),
// returning a stable color from the theme palette, or null when no VLAN context
// exists so the caller falls back to the standard inferred/observed styling.
function vlanColor(link, isDarkMode) {
  const context = Array.isArray(link?.vlan_context) ? link.vlan_context : []
  const vlan = context.find(value => value !== null && value !== undefined && value !== '')
  if (vlan === undefined) return null
  const numeric = Number(vlan)
  const palette = isDarkMode ? VLAN_PALETTE.dark : VLAN_PALETTE.light
  const index = Number.isFinite(numeric) ? Math.abs(Math.trunc(numeric)) % palette.length : 0
  return palette[index]
}

// Device-type accent colors mirror the canonical mockup
// (mockups/ipam_layered_topology_mockup.html device-symbol classes). The backend
// emits `device_type` on ipam_entry / unresolved_neighbor nodes; we key off it to
// render per-type glyphs. Dark values match the mockup; light values are tuned
// for WCAG contrast on the #f8fafc canvas.
const DEVICE_ACCENTS = {
  dark: {
    router: '#60a5fa',
    switch: '#2dd4bf',
    server: '#818cf8',
    client: '#94a3b8',
    firewall: '#fb7185',
    'access point': '#fbbf24',
    printer: '#c4b5fd',
    'mobile device': '#4ade80',
  },
  light: {
    router: '#1d4ed8',
    switch: '#0f766e',
    server: '#4338ca',
    client: '#475569',
    firewall: '#be123c',
    'access point': '#b45309',
    printer: '#6d28d9',
    'mobile device': '#15803d',
  },
}

// Normalizes free-form device_type values ("Access Point", "AP", "Mobile Device",
// "wap", etc.) into one of the canonical glyph keys used for icon rendering.
function deviceIconKey(deviceType) {
  const value = String(deviceType || '').trim().toLowerCase()
  if (!value) return null
  if (value.includes('router') || value.includes('gateway')) return 'router'
  if (value.includes('switch')) return 'switch'
  if (value.includes('firewall') || value.includes('fw')) return 'firewall'
  if (value.includes('access point') || value === 'ap' || value.includes('wireless') || value.includes('wap')) return 'access point'
  if (value.includes('printer')) return 'printer'
  if (value.includes('mobile') || value.includes('phone') || value.includes('tablet')) return 'mobile device'
  if (value.includes('server') || value.includes('host') || value.includes('hypervisor') || value.includes('esxi')) return 'server'
  if (value.includes('client') || value.includes('workstation') || value.includes('desktop') || value.includes('laptop') || value.includes('pc')) return 'client'
  return null
}

function deviceAccent(deviceType, isDarkMode) {
  const key = deviceIconKey(deviceType)
  const accents = isDarkMode ? DEVICE_ACCENTS.dark : DEVICE_ACCENTS.light
  return key ? accents[key] : null
}

const DEVICE_KEY_ITEMS = [
  { key: 'router', label: 'Router' },
  { key: 'switch', label: 'Switch' },
  { key: 'server', label: 'Server' },
  { key: 'client', label: 'Client' },
  { key: 'firewall', label: 'Firewall' },
  { key: 'access point', label: 'Access Point' },
  { key: 'printer', label: 'Printer' },
  { key: 'mobile device', label: 'Mobile Device' },
]

// Draws a self-contained vector glyph for a device type onto the canvas, centered
// at the current transform origin, scaled to fit within `radius`. Keeping the icons
// as canvas paths (rather than the mockup's CDN icon font) avoids a network
// dependency inside the built/served container and works identically offline.
function drawDeviceGlyph(context, key, radius, color) {
  const s = radius * 0.95
  context.save()
  context.strokeStyle = color
  context.fillStyle = color
  context.lineWidth = Math.max(0.6, radius * 0.14)
  context.lineJoin = 'round'
  context.lineCap = 'round'
  const rect = (x, y, w, h) => { context.beginPath(); context.rect(x, y, w, h); context.stroke() }
  switch (key) {
    case 'router': {
      context.beginPath(); context.arc(0, 0, s * 0.7, 0, 2 * Math.PI); context.stroke()
      const a = s * 0.55
      ;[[-a, -a], [a, -a], [a, a], [-a, a]].forEach(([dx, dy]) => {
        context.beginPath(); context.moveTo(0, 0); context.lineTo(dx, dy)
        context.moveTo(dx, dy); context.lineTo(dx * 0.6, dy - Math.sign(dy) * s * 0.28)
        context.lineTo(dx * 1.05, dy - Math.sign(dy) * s * 0.05); context.stroke()
      })
      break
    }
    case 'switch': {
      rect(-s * 0.85, -s * 0.45, s * 1.7, s * 0.9)
      for (let i = -2; i <= 2; i++) {
        context.beginPath(); context.moveTo(i * s * 0.32, s * 0.45); context.lineTo(i * s * 0.32, s * 0.75); context.stroke()
      }
      break
    }
    case 'server': {
      rect(-s * 0.6, -s * 0.85, s * 1.2, s * 1.7)
      ;[-0.42, 0, 0.42].forEach(f => { context.beginPath(); context.moveTo(-s * 0.6, f * s); context.lineTo(s * 0.6, f * s); context.stroke() })
      ;[-0.63, -0.21, 0.21].forEach(f => { context.beginPath(); context.arc(-s * 0.38, f * s + s * 0.2, s * 0.07, 0, 2 * Math.PI); context.fill() })
      break
    }
    case 'client': {
      rect(-s * 0.8, -s * 0.7, s * 1.6, s * 1.05)
      context.beginPath(); context.moveTo(-s * 0.45, s * 0.75); context.lineTo(s * 0.45, s * 0.75); context.stroke()
      context.beginPath(); context.moveTo(0, s * 0.35); context.lineTo(0, s * 0.75); context.stroke()
      break
    }
    case 'firewall': {
      const bh = s * 0.34
      for (let row = 0; row < 3; row++) {
        const y = -s * 0.55 + row * bh
        const offset = row % 2 === 0 ? 0 : s * 0.28
        for (let x = -s * 0.85 + offset; x < s * 0.85; x += s * 0.56) {
          context.beginPath(); context.rect(x, y, s * 0.5, bh * 0.82); context.stroke()
        }
      }
      break
    }
    case 'access point': {
      context.beginPath(); context.arc(0, s * 0.35, s * 0.22, 0, 2 * Math.PI); context.fill()
      ;[0.45, 0.75, 1.05].forEach(r => {
        context.beginPath(); context.arc(0, s * 0.35, s * r, Math.PI * 1.15, Math.PI * 1.85); context.stroke()
      })
      break
    }
    case 'printer': {
      rect(-s * 0.75, -s * 0.15, s * 1.5, s * 0.7)
      context.beginPath(); context.rect(-s * 0.5, -s * 0.7, s, s * 0.55); context.stroke()
      context.beginPath(); context.rect(-s * 0.45, s * 0.2, s * 0.9, s * 0.5); context.stroke()
      break
    }
    case 'mobile device': {
      context.beginPath(); context.moveTo(-s * 0.45, -s * 0.85)
      context.arcTo(s * 0.55, -s * 0.85, s * 0.55, -s * 0.6, s * 0.14)
      context.lineTo(s * 0.55, s * 0.7)
      context.arcTo(s * 0.55, s * 0.85, s * 0.35, s * 0.85, s * 0.14)
      context.lineTo(-s * 0.35, s * 0.85)
      context.arcTo(-s * 0.55, s * 0.85, -s * 0.55, s * 0.6, s * 0.14)
      context.lineTo(-s * 0.55, -s * 0.6)
      context.arcTo(-s * 0.55, -s * 0.85, -s * 0.45, -s * 0.85, s * 0.14)
      context.closePath(); context.stroke()
      context.beginPath(); context.arc(0, s * 0.62, s * 0.09, 0, 2 * Math.PI); context.fill()
      break
    }
    default:
      context.beginPath(); context.arc(0, 0, s * 0.6, 0, 2 * Math.PI); context.stroke()
  }
  context.restore()
}

const EMPTY_GRAPH = { nodes: [], links: [], meta: {} }

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function graphId(value) {
  if (typeof value === 'string' || typeof value === 'number') return String(value)
  if (isRecord(value) && (typeof value.id === 'string' || typeof value.id === 'number')) return String(value.id)
  return null
}

function displayText(value) {
  return typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? String(value) : ''
}

function nodeIp(node, nodesById) {
  if (!node) return ''
  const ownNetwork = String(node.network || '')
  if (ownNetwork && !ownNetwork.includes('/')) return ownNetwork

  const entryIds = Array.isArray(node.ipam_entry_ids) ? node.ipam_entry_ids : []
  const addresses = new Set(entryIds.flatMap(entryId => {
    const entryNode = nodesById.get(`entry:${entryId}`)
    const network = String(entryNode?.network || '')
    return network && !network.includes('/') ? [network] : []
  }))
  return addresses.size === 1 ? [...addresses][0] : ''
}

function normalizeGraph(result) {
  const rawNodes = Array.isArray(result?.nodes) ? result.nodes : []
  const nodes = rawNodes.flatMap(node => {
    if (!isRecord(node)) return []
    const id = graphId(node.id)
    return id ? [{ ...node, id, label: displayText(node.label) || id, kind: displayText(node.kind) }] : []
  })
  const nodeIds = new Set(nodes.map(node => node.id))
  const rawLinks = Array.isArray(result?.links) ? result.links : []
  const links = rawLinks.flatMap(link => {
    if (!isRecord(link)) return []
    const source = graphId(link.source)
    const target = graphId(link.target)
    if (!source || !target || !nodeIds.has(source) || !nodeIds.has(target)) return []
    return [{
      ...link,
      source,
      target,
      label: displayText(link.label),
      evidence_status: displayText(link.evidence_status),
      evidence_type: displayText(link.evidence_type),
      inferred: Boolean(link.inferred),
    }]
  })
  const rawMeta = isRecord(result?.meta) ? result.meta : {}

  return {
    nodes,
    links,
    meta: {
      ...rawMeta,
      empty_state: displayText(rawMeta.empty_state),
      evidence_status: displayText(rawMeta.evidence_status),
      message: displayText(rawMeta.message),
    },
  }
}

function isAbortError(error) {
  return error?.name === 'AbortError' || error?.name === 'CanceledError' || error?.code === 'ERR_CANCELED'
}

function valuesOf(value) {
  if (Array.isArray(value)) return value.filter(Boolean)
  if (value && typeof value === 'object') return Object.values(value).flatMap(valuesOf)
  return value ? [value] : []
}

function interfaceLabels(link) {
  const labels = valuesOf(link?.interface_labels)
  if (labels.length) return labels
  return [link?.src_interface, link?.dst_interface, link?.source_interface, link?.target_interface].filter(Boolean)
}

function interfaceLabelText(link) {
  const labels = interfaceLabels(link)
  return labels.length ? labels.join(' <-> ') : ''
}

function evidenceSummary(graph) {
  const links = graph.links || []
  const nodes = graph.nodes || []
  const evidenceTypes = [...new Set([
    ...valuesOf(graph.meta?.evidence_types),
    ...links.flatMap(link => valuesOf(link.evidence_type)),
    ...nodes.flatMap(node => valuesOf(node.evidence_type)),
  ])].map(String)
  const evidenceSources = [...new Set([
    ...valuesOf(graph.meta?.evidence_sources),
    ...links.flatMap(link => valuesOf(link.source_evidence || link.evidence_sources)),
    ...nodes.flatMap(node => valuesOf(node.source_evidence || node.evidence_sources)),
  ])].map(String)
  const inferredCount = links.filter(link => link.inferred || link.evidence_status === 'inferred' || link.evidence_type === 'fdb_inferred').length

  return {
    evidenceSources,
    evidenceTypes,
    inferredCount,
    observedCount: Math.max(links.length - inferredCount, 0),
  }
}

// Inline SVG twins of the canvas device glyphs (drawDeviceGlyph). Used in the
// detail-panel "IPAM Device Icons" key so the legend matches what is drawn on the
// graph. viewBox is centered at 0,0 spanning -12..12.
const DEVICE_GLYPH_PATHS = {
  router: <g fill="none"><circle cx="0" cy="0" r="6.5" /><path d="M0 0 L-6 -6 M-6 -6 L-3 -6 M-6 -6 L-6 -3" /><path d="M0 0 L6 -6 M6 -6 L3 -6 M6 -6 L6 -3" /><path d="M0 0 L6 6 M6 6 L3 6 M6 6 L6 3" /><path d="M0 0 L-6 6 M-6 6 L-3 6 M-6 6 L-6 3" /></g>,
  switch: <g fill="none"><rect x="-8" y="-4" width="16" height="8" rx="1" /><path d="M-6 4 v3 M-2 4 v3 M2 4 v3 M6 4 v3" /></g>,
  server: <g><rect x="-6" y="-8" width="12" height="16" rx="1" fill="none" /><path d="M-6 -2.7 h12 M-6 2.7 h12" fill="none" /><circle cx="-3.5" cy="-5" r="0.9" /><circle cx="-3.5" cy="0.4" r="0.9" /><circle cx="-3.5" cy="5.4" r="0.9" /></g>,
  client: <g fill="none"><rect x="-8" y="-7" width="16" height="10.5" rx="1" /><path d="M-4.5 7.5 h9 M0 3.5 v4" /></g>,
  firewall: <g fill="none"><rect x="-8.5" y="-5.5" width="5" height="3.2" /><rect x="-2.5" y="-5.5" width="5" height="3.2" /><rect x="3.5" y="-5.5" width="5" height="3.2" /><rect x="-5.5" y="-1.5" width="5" height="3.2" /><rect x="0.5" y="-1.5" width="5" height="3.2" /><rect x="-8.5" y="2.5" width="5" height="3.2" /><rect x="-2.5" y="2.5" width="5" height="3.2" /><rect x="3.5" y="2.5" width="5" height="3.2" /></g>,
  'access point': <g fill="none"><circle cx="0" cy="4" r="2.4" fill="currentColor" /><path d="M-5.4 4 a5.4 5.4 0 0 1 10.8 0" transform="rotate(180 0 4)" /><path d="M-9 4 a9 9 0 0 1 18 0" transform="rotate(180 0 4)" /></g>,
  printer: <g fill="none"><rect x="-6" y="-8.4" width="12" height="6.6" /><rect x="-9" y="-1.8" width="18" height="8.4" rx="1" /><rect x="-5.4" y="2.4" width="10.8" height="6" /></g>,
  'mobile device': <g fill="none"><rect x="-5.5" y="-8.5" width="11" height="17" rx="2" /><circle cx="0" cy="6" r="1" fill="currentColor" /></g>,
}

function DeviceGlyphSvg({ deviceKey, className }) {
  return <svg viewBox="-12 -12 24 24" className={className} width="20" height="18" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" aria-hidden="true">{DEVICE_GLYPH_PATHS[deviceKey]}</svg>
}

function DetailValue({ label, value }) {
  if (value === undefined || value === null || value === '' || (Array.isArray(value) && value.length === 0)) return null
  return <div className="py-1.5 border-b border-gray-200 dark:border-[#2a2a2a] last:border-0">
    <div className="text-[11px] uppercase tracking-wide text-gray-500">{label}</div>
    <div className="mt-0.5 break-words text-xs text-gray-800 dark:text-gray-200">{Array.isArray(value) ? value.join(', ') : String(value)}</div>
  </div>
}

// Human-readable byte count for traffic drilldowns. Mirrors the mockup's compact
// KB/MB/GB rendering; returns '0 B' for zero/absent values so the sheet never
// shows a bare number without a unit.
function formatBytes(value) {
  const bytes = Number(value)
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let index = 0
  let amount = bytes
  while (amount >= 1024 && index < units.length - 1) {
    amount /= 1024
    index += 1
  }
  return `${amount >= 100 || index === 0 ? Math.round(amount) : amount.toFixed(1)} ${units[index]}`
}

// Read-only drilldown side-sheet for L4 traffic pairs and observed peers. Both
// reuse existing backend endpoints (/pair-detail, /external-peers). No writes,
// no fabricated data — empty results render an honest empty state.
function DrilldownSheet({ drilldown, loading, error, onClose, panelClass, mutedClass, isDarkMode }) {
  const data = drilldown.data
  const rowClass = isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'
  return <div className="fixed inset-0 z-40 flex justify-end" role="dialog" aria-modal="true" aria-label={drilldown.title}>
    <button type="button" aria-label="Close drilldown" onClick={onClose} className="absolute inset-0 bg-black/40" />
    <div className={`relative z-10 flex h-full w-full max-w-md flex-col border-l shadow-xl ${panelClass}`}>
      <div className={`flex items-start justify-between gap-3 border-b p-4 ${rowClass}`}>
        <div className="min-w-0">
          <div className="flex items-center gap-2 text-sm font-semibold">{drilldown.kind === 'peers' ? <FiExternalLink className="text-teal-500" /> : <FiActivity className="text-teal-500" />}{drilldown.title}</div>
          {drilldown.subtitle && <p className={`mt-0.5 truncate text-xs ${mutedClass}`}>{drilldown.subtitle}</p>}
        </div>
        <button type="button" onClick={onClose} aria-label="Close" className={`shrink-0 rounded p-1.5 ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-100'}`}><FiX size={16} /></button>
      </div>
      <div className="flex-1 overflow-y-auto p-4">
        {loading ? <div className={`flex h-40 items-center justify-center text-sm ${mutedClass}`}><FiRefreshCw className="mr-2 animate-spin" /> Loading…</div>
          : error ? <div className="flex h-40 items-center justify-center px-4 text-center text-sm text-red-500">{error}</div>
            : !data ? <div className={`flex h-40 items-center justify-center text-sm ${mutedClass}`}>No detail available.</div>
              : data.error ? <div className={`flex h-40 items-center justify-center px-4 text-center text-sm ${mutedClass}`}>{displayText(data.error)}</div>
                : drilldown.kind === 'pair' ? <PairDetailBody data={data} rowClass={rowClass} mutedClass={mutedClass} />
                  : <PeersBody data={data} rowClass={rowClass} mutedClass={mutedClass} />}
      </div>
    </div>
  </div>
}

function PairDetailBody({ data, rowClass, mutedClass }) {
  const services = Array.isArray(data.services) ? data.services : []
  const ports = Array.isArray(data.ports) ? data.ports : []
  const protocols = Array.isArray(data.protocols) ? data.protocols : []
  const sources = Array.isArray(data.sources) ? data.sources : []
  return <div className="space-y-4 text-xs">
    <div className="grid grid-cols-2 gap-2">
      <div className={`rounded border p-2 ${rowClass}`}><div className="text-[10px] uppercase tracking-wide text-gray-500">Connections</div><div className="mt-0.5 text-sm font-semibold text-gray-800 dark:text-gray-200">{Number(data.total_connections || 0).toLocaleString()}</div></div>
      <div className={`rounded border p-2 ${rowClass}`}><div className="text-[10px] uppercase tracking-wide text-gray-500">Volume</div><div className="mt-0.5 text-sm font-semibold text-gray-800 dark:text-gray-200">{formatBytes(data.total_bytes)}</div></div>
    </div>
    <DetailValue label="First seen" value={data.first_seen} />
    <DetailValue label="Last seen" value={data.last_seen} />
    <DetailValue label="Protocols" value={protocols.map(p => p.name)} />
    {services.length > 0 && <div>
      <div className="mb-1 text-[11px] uppercase tracking-wide text-gray-500">Services</div>
      <div className="space-y-1">{services.map(s => <div key={s.name} className={`flex items-center justify-between border-b py-1 ${rowClass}`}><span className="text-gray-700 dark:text-gray-300">{s.name}</span><span className="font-semibold text-gray-800 dark:text-gray-200">{s.count}</span></div>)}</div>
    </div>}
    {ports.length > 0 && <div>
      <div className="mb-1 text-[11px] uppercase tracking-wide text-gray-500">Ports</div>
      <div className="space-y-1">{ports.map(p => <div key={p.port} className={`flex items-center justify-between border-b py-1 ${rowClass}`}><span className="text-gray-700 dark:text-gray-300">{p.port}</span><span className="font-semibold text-gray-800 dark:text-gray-200">{p.count}</span></div>)}</div>
    </div>}
    {sources.length > 0 && <DetailValue label="Data sources" value={sources.map(s => `${s.source} (${s.connections})`)} />}
    {(data.total_connections || 0) === 0 && <div className={`flex items-center justify-center rounded border border-dashed py-6 text-center ${rowClass} ${mutedClass}`}>No observed flows between this pair in the selected window.</div>}
  </div>
}

function PeersBody({ data, rowClass, mutedClass }) {
  const peers = Array.isArray(data.peers) ? data.peers : []
  return <div className="space-y-3 text-xs">
    <div className={`text-[11px] ${mutedClass}`}>{peers.length} external peer{peers.length === 1 ? '' : 's'} observed{data.time_range ? ` · ${data.time_range}` : ''}</div>
    {peers.length === 0 ? <div className={`flex items-center justify-center rounded border border-dashed py-6 text-center ${rowClass} ${mutedClass}`}>No external peers observed in the selected window.</div>
      : <div className="space-y-2">{peers.map(peer => <div key={peer.ip} className={`rounded border p-2 ${rowClass}`}>
        <div className="flex items-center justify-between gap-2">
          <span className="font-semibold text-gray-800 dark:text-gray-200">{peer.ip}</span>
          <span className={mutedClass}>{formatBytes(peer.bytes)}</span>
        </div>
        <div className={`mt-1 flex flex-wrap gap-x-3 gap-y-0.5 ${mutedClass}`}>
          {peer.connections !== undefined && <span>{Number(peer.connections).toLocaleString()} conns</span>}
          {Array.isArray(peer.ports) && peer.ports.length > 0 && <span>ports {peer.ports.join(', ')}</span>}
          {Array.isArray(peer.protocols) && peer.protocols.length > 0 && <span>{peer.protocols.join(', ')}</span>}
          {peer.country && <span>{peer.country}</span>}
          {peer.asnOrg && <span className="truncate">AS{peer.asn ? ` ${peer.asn}` : ''} {peer.asnOrg}</span>}
        </div>
      </div>)}</div>}
  </div>
}

export default function IPAMTopologyLab() {
  const { isDarkMode } = useTheme()
  const graphRef = useRef()
  const graphContainerRef = useRef(null)
  const requestIdRef = useRef(0)
  const requestControllerRef = useRef(null)
  const layerTabRefs = useRef(new Map())
  const [layer, setLayer] = useState('l1')
  const [graph, setGraph] = useState(EMPTY_GRAPH)
  const [selected, setSelected] = useState(null)
  const [selectedType, setSelectedType] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  // Explicit canvas dimensions measured from the container. ForceGraph2D otherwise
  // sizes its <canvas> to whatever width it measured at mount, which can exceed the
  // grid column and bleed over the Evidence Detail panel. Feeding it the observed
  // width/height keeps the canvas exactly inside its column.
  const [graphSize, setGraphSize] = useState({ width: 0, height: 520 })
  // Visualization-first chrome toggles. The side panel and inline legend both eat
  // horizontal/vertical canvas space; collapsing them hands that space back to the
  // graph without losing any functionality (details still open on node/link click).
  const [panelOpen, setPanelOpen] = useState(true)
  const [legendOpen, setLegendOpen] = useState(false)
  // Drilldown side-sheet state. `drilldown.kind` is 'pair' (L4 edge → per-pair
  // traffic detail) or 'peers' (external / scanned_service node → observed peers).
  // Both reuse existing read-only backend endpoints; null means the sheet is closed.
  const [drilldown, setDrilldown] = useState(null)
  const [drilldownLoading, setDrilldownLoading] = useState(false)
  const [drilldownError, setDrilldownError] = useState('')
  const drilldownRequestRef = useRef(0)
  const loadLayer = async (requestedLayer = layer) => {
    requestControllerRef.current?.abort()
    const controller = new AbortController()
    requestControllerRef.current = controller
    const requestId = ++requestIdRef.current
    setLoading(true)
    setError('')
    setSelected(null)
    try {
      const result = await getIPAMTopologyLayer(requestedLayer, { signal: controller.signal })
      if (controller.signal.aborted || requestId !== requestIdRef.current) return
      setGraph(normalizeGraph(result))
      window.setTimeout(() => {
        if (!controller.signal.aborted && requestId === requestIdRef.current) graphRef.current?.zoomToFit(450, 50)
      }, 0)
    } catch (requestError) {
      if (controller.signal.aborted || requestId !== requestIdRef.current || isAbortError(requestError)) return
      setGraph(EMPTY_GRAPH)
      setError(displayText(requestError.response?.data?.detail) || 'Unable to load this topology layer.')
    } finally {
      if (!controller.signal.aborted && requestId === requestIdRef.current) setLoading(false)
    }
  }

  useEffect(() => {
    loadLayer(layer)
    return () => requestControllerRef.current?.abort()
  }, [layer])

  // Re-frame and re-center whenever the graph container changes size. The initial
  // canvas measurement can lag the layout, which is what strands the diagram at
  // the bottom on first paint; observing the container guarantees a correct fit
  // once the real height is known, and keeps the graph centered on window resize.
  useEffect(() => {
    const element = graphContainerRef.current
    if (!element || typeof ResizeObserver === 'undefined') return undefined
    const observer = new ResizeObserver(entries => {
      const entry = entries[0]
      if (entry) {
        const { width, height } = entry.contentRect
        setGraphSize(prev => (Math.round(prev.width) === Math.round(width) && Math.round(prev.height) === Math.round(height))
          ? prev
          : { width, height })
      }
      if (graphRef.current) fitAndCenter()
    })
    observer.observe(element)
    return () => observer.disconnect()
  }, [graph, loading, error])

  const selectNode = node => {
    setSelected(node)
    setSelectedType('node')
    setPanelOpen(true)
    // Scanned-service exposures and application-layer hosts expose a "drill into
    // peers" affordance in the mockup; open the observed-peers sheet on click.
    if (node?.kind === 'scanned_service' || (layer === 'l7' && nodeIp(node, new Map(graph.nodes.map(item => [item.id, item]))))) {
      openExternalPeers(node)
    }
  }

  const selectLink = link => {
    setSelected(link)
    setSelectedType('link')
    setPanelOpen(true)
    // L4 traffic edges drill into the per-pair traffic detail, matching the mockup.
    if (isTrafficLink(link)) {
      openPairDetail(link)
    }
  }

  // Resolve a plain IP for a graph node. ipam_entry / subnet nodes carry `network`
  // (plain IP for hosts); scanned_service nodes have no IP of their own, so we fall
  // back to the first host entry they were observed on via nodeById.
  // Open the per-pair traffic drilldown for an L4 traffic edge. Resolves both
  // endpoint IPs from the graph nodes and calls the existing read-only
  // /ipam/topology/pair-detail endpoint. IPAM-Lab L4 interaction wiring.
  const openPairDetail = link => {
    const nodeById = new Map(graph.nodes.map(node => [node.id, node]))
    const sourceIp = nodeIp(nodeById.get(graphId(link?.source)), nodeById)
    const targetIp = nodeIp(nodeById.get(graphId(link?.target)), nodeById)
    if (!sourceIp || !targetIp) {
      drilldownRequestRef.current += 1
      setDrilldownLoading(false)
      setDrilldownError('This edge is missing endpoint IPs, so per-pair traffic cannot be resolved.')
      setDrilldown({ kind: 'pair', title: 'Traffic pair', subtitle: displayText(link?.label), data: null })
      return
    }
    const requestId = ++drilldownRequestRef.current
    setDrilldown({ kind: 'pair', title: 'Traffic pair', subtitle: `${sourceIp} ↔ ${targetIp}`, data: null })
    setDrilldownError('')
    setDrilldownLoading(true)
    getIPAMPairDetail({ source_ip: sourceIp, target_ip: targetIp, time_range: '7d' })
      .then(data => {
        if (requestId !== drilldownRequestRef.current) return
        setDrilldown(prev => (prev && prev.kind === 'pair' ? { ...prev, data } : prev))
      })
      .catch(requestError => {
        if (requestId !== drilldownRequestRef.current) return
        setDrilldownError(displayText(requestError.response?.data?.detail) || 'Unable to load per-pair traffic detail.')
      })
      .finally(() => {
        if (requestId === drilldownRequestRef.current) setDrilldownLoading(false)
      })
  }

  // Open the observed-peers drilldown for a node's IP using the existing read-only
  // /ipam/topology/external-peers endpoint. Used for scanned_service and host nodes
  // on the application layer where "drill into peers" is the mockup affordance.
  const openExternalPeers = node => {
    const ip = nodeIp(node, new Map(graph.nodes.map(item => [item.id, item])))
    if (!ip) {
      drilldownRequestRef.current += 1
      setDrilldownLoading(false)
      setDrilldownError('This node has no resolvable IP, so observed peers cannot be listed.')
      setDrilldown({ kind: 'peers', title: 'Observed peers', subtitle: displayText(node?.label), data: null })
      return
    }
    const requestId = ++drilldownRequestRef.current
    setDrilldown({ kind: 'peers', title: 'Observed peers', subtitle: ip, data: null })
    setDrilldownError('')
    setDrilldownLoading(true)
    getTopologyExternalPeers(ip, { time_range: '7d' })
      .then(data => {
        if (requestId !== drilldownRequestRef.current) return
        setDrilldown(prev => (prev && prev.kind === 'peers' ? { ...prev, data } : prev))
      })
      .catch(requestError => {
        if (requestId !== drilldownRequestRef.current) return
        setDrilldownError(displayText(requestError.response?.data?.detail) || 'Unable to load observed peers.')
      })
      .finally(() => {
        if (requestId === drilldownRequestRef.current) setDrilldownLoading(false)
      })
  }

  const closeDrilldown = () => {
    drilldownRequestRef.current += 1
    setDrilldown(null)
    setDrilldownError('')
    setDrilldownLoading(false)
  }

  // Once the force simulation settles, freeze every node at its resting position
  // by fixing fx/fy. This gives the mockup's stable, preset-like layout and stops
  // the graph from re-simulating (twitching) on re-render, theme changes, or
  // resize. loadLayer() clears these pins for the next layer's fresh layout.
  const pinNodes = () => {
    graph.nodes.forEach(node => {
      if (node.x !== undefined && node.y !== undefined) {
        node.fx = node.x
        node.fy = node.y
      }
    })
    fitAndCenter()
  }

  // Frame the diagram then anchor the viewport on the node centroid. zoomToFit
  // alone occasionally leaves sparse graphs pushed to the bottom or one edge when
  // the canvas is still being measured (its computed height lags the layout), so
  // we always re-center on the centroid after the fit/clamp settles. Also invoked
  // by the ResizeObserver so the graph re-centers once the container reports its
  // real height and on every subsequent resize.
  const fitAndCenter = () => {
    const api = graphRef.current
    if (!api) return
    const placed = graph.nodes.filter(node => node.x !== undefined && node.y !== undefined)
    const centroid = () => {
      if (!placed.length) return null
      return {
        x: placed.reduce((sum, node) => sum + node.x, 0) / placed.length,
        y: placed.reduce((sum, node) => sum + node.y, 0) / placed.length,
      }
    }
    api.zoomToFit(400, 60)
    window.setTimeout(() => {
      // Sparse layers would otherwise fit to a huge zoom and render comically large
      // icons; clamp so a 1–2 node graph stays proportionate, then re-center.
      if (api.zoom() > 2.4) api.zoom(2.4, 250)
      const center = centroid()
      if (center) api.centerAt(center.x, center.y, 250)
    }, 300)
  }

  const handleLayerTabKeyDown = (event, currentIndex) => {
    let nextIndex
    if (event.key === 'ArrowLeft') nextIndex = (currentIndex - 1 + LAYERS.length) % LAYERS.length
    else if (event.key === 'ArrowRight') nextIndex = (currentIndex + 1) % LAYERS.length
    else if (event.key === 'Home') nextIndex = 0
    else if (event.key === 'End') nextIndex = LAYERS.length - 1
    else return

    event.preventDefault()
    const nextLayer = LAYERS[nextIndex]
    setLayer(nextLayer.id)
    layerTabRefs.current.get(nextLayer.id)?.focus()
  }

  const panelClass = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const mutedClass = isDarkMode ? 'text-gray-400' : 'text-gray-600'
  const palette = topologyPalette(isDarkMode)
  const layerInfo = LAYER_GUIDANCE[layer]
  const summary = evidenceSummary(graph)
  const nodeById = new Map(graph.nodes.map(node => [node.id, node]))
  const intake = evidenceIntake(graph)
  const scanOnlyExposure = graph.meta.evidence_status === 'scan_derived_exposure'
  const tickerSources = [...new Set([...summary.evidenceTypes, ...summary.evidenceSources])]

  return <div className="flex flex-col gap-3">
    <div className={`flex flex-wrap items-center gap-x-3 gap-y-2 border rounded-lg px-3 py-2 ${panelClass}`}>
      <div className="flex items-center gap-2">
        <div className="flex h-7 w-7 items-center justify-center rounded bg-teal-500/15 text-teal-500"><FiLayers size={16} /></div>
        <h2 className="text-sm font-semibold">Topology Lab</h2>
        <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-600 dark:text-amber-300">In Development</span>
      </div>
      <div className="flex flex-1 flex-wrap items-center gap-1 border-l pl-3 dark:border-[#2a2a2a] border-gray-200" role="tablist" aria-label="Topology layers">
        {LAYERS.map((item, index) => <button key={item.id} ref={element => { if (element) layerTabRefs.current.set(item.id, element); else layerTabRefs.current.delete(item.id) }} id={`topology-layer-tab-${item.id}`} type="button" role="tab" aria-selected={layer === item.id} aria-controls="topology-layer-panel" tabIndex={layer === item.id ? 0 : -1} onClick={() => setLayer(item.id)} onKeyDown={event => handleLayerTabKeyDown(event, index)} className={`rounded px-2.5 py-1.5 text-xs font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 focus-visible:ring-offset-1 ${isDarkMode ? 'focus-visible:ring-offset-[#1a1a1a]' : 'focus-visible:ring-offset-white'} ${layer === item.id ? 'bg-teal-500 text-white' : isDarkMode ? 'text-gray-300 hover:bg-[#2a2a2a]' : 'text-gray-700 hover:bg-gray-100'}`}>{item.label}</button>)}
      </div>
      <div className="relative flex items-center gap-1.5">
        <button type="button" onClick={() => setLegendOpen(open => !open)} aria-expanded={legendOpen} aria-controls="topology-legend-popover" className={`flex items-center gap-1.5 rounded border px-2 py-1.5 text-xs font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 ${isDarkMode ? 'border-[#3a3a3a] text-gray-300 hover:bg-[#2a2a2a]' : 'border-gray-300 text-gray-700 hover:bg-gray-100'}`}><FiInfo /> Legend</button>
        {legendOpen && <div id="topology-legend-popover" className={`absolute right-0 top-full z-20 mt-1 w-64 rounded-lg border p-3 shadow-lg ${panelClass}`}>
          <div className="mb-2 flex items-center justify-between"><span className="text-[11px] font-semibold uppercase tracking-wide text-gray-500">Legend</span><button type="button" onClick={() => setLegendOpen(false)} aria-label="Close legend" className={mutedClass}><FiX size={14} /></button></div>
          <div className="flex flex-col gap-1.5 text-xs" role="list" aria-label="Topology legend">
            <span role="listitem" className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-full bg-teal-600 dark:bg-teal-400" aria-hidden="true" /> IPAM entry</span>
            <span role="listitem" className="flex items-center gap-1.5"><i className="h-2.5 w-5 rounded-full border border-blue-600 bg-blue-500/15 dark:border-blue-400" aria-hidden="true" /> Subnet</span>
            <span role="listitem" className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded border border-orange-600 bg-orange-500/30 dark:border-orange-400" aria-hidden="true" /> Service / application</span>
            <span role="listitem" className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-full border border-red-600 bg-red-500/30 dark:border-red-400" aria-hidden="true" /> Unresolved neighbor</span>
            <span role="listitem" className="flex items-center gap-1.5"><FiActivity className="text-teal-600 dark:text-teal-400" aria-hidden="true" /> Observed / inventory (solid)</span>
            <span role="listitem" className="flex items-center gap-1.5"><FiAlertTriangle className="text-amber-600 dark:text-amber-400" aria-hidden="true" /> Inferred (dashed)</span>
            {layer === 'l3' && <span role="listitem" className="flex items-center gap-1.5"><i className="h-0.5 w-5 border-t-2 border-dashed border-violet-600 dark:border-violet-400" aria-hidden="true" /> Routed path (dashed)</span>}
            {layer === 'l2' && <span role="listitem" className="flex items-center gap-1.5"><i className="h-0.5 w-5 border-t-2 border-dashed border-blue-500" aria-hidden="true" /> VLAN-colored adjacency</span>}
          </div>
        </div>}
        <button type="button" onClick={() => setPanelOpen(open => !open)} aria-pressed={panelOpen} title={panelOpen ? 'Hide detail panel' : 'Show detail panel'} className={`flex items-center gap-1.5 rounded border px-2 py-1.5 text-xs font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 ${isDarkMode ? 'border-[#3a3a3a] text-gray-300 hover:bg-[#2a2a2a]' : 'border-gray-300 text-gray-700 hover:bg-gray-100'}`}><FiSidebar /><span className="hidden sm:inline">{panelOpen ? 'Hide panel' : 'Show panel'}</span></button>
        <button onClick={() => loadLayer(layer)} disabled={loading} className="btn-secondary flex items-center gap-2 text-xs"><FiRefreshCw className={loading ? 'animate-spin' : ''} /> Refresh</button>
      </div>
    </div>

    <div className={`grid items-stretch gap-4 ${panelOpen ? 'xl:grid-cols-[1fr_280px]' : 'grid-cols-1'}`}>
      <section id="topology-layer-panel" role="tabpanel" aria-labelledby={`topology-layer-tab-${layer}`} className={`flex min-w-0 flex-col border rounded-lg ${panelClass}`}>
        <div className={`flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <p className={`min-w-0 text-xs ${mutedClass}`}>{layerInfo.description}</p>
          <span className={`shrink-0 text-xs ${mutedClass}`}>{graph.meta.evidence_status === 'inferred' ? 'Evidence status: inferred' : 'Evidence status: observed or inventory'}</span>
        </div>
        {loading ? <div className={`flex h-[calc(100vh-13rem)] min-h-[520px] items-center justify-center text-sm ${mutedClass}`}><FiRefreshCw className="mr-2 animate-spin" /> Loading layer...</div>
          : error ? <div className="flex h-[calc(100vh-13rem)] min-h-[520px] items-center justify-center px-6 text-center text-sm text-red-500">{error}</div>
            : graph.nodes.length === 0 ? <div className={`flex h-[calc(100vh-13rem)] min-h-[520px] flex-col items-center justify-center px-6 text-center ${mutedClass}`}><FiDatabase size={26} className="mb-3 text-teal-500" /><p className="text-sm font-medium">No evidence for this layer yet</p><p className="mt-1 max-w-md text-xs">{graph.meta.empty_state || layerInfo.enrichment}</p></div>
                : <div ref={graphContainerRef} className="h-[calc(100vh-13rem)] min-h-[520px] overflow-hidden" role="img" aria-label={graphAriaLabel(graph, layer, LAYERS)}><ForceGraph2D ref={graphRef} graphData={graph} width={graphSize.width || undefined} height={graphSize.height || 520} backgroundColor={palette.background} nodeLabel={node => [node.label, confidenceText(node.confidence)].filter(Boolean).join(' | ')} nodeColor={node => palette.node[node.kind] || palette.nodeFallback} nodeRelSize={5} nodeCanvasObject={(node, context, globalScale) => drawNode(node, context, globalScale, palette)} nodeCanvasObjectMode={() => 'replace'} linkCanvasObject={(link, context, globalScale) => drawLink(link, context, globalScale, nodeById, palette)} linkCanvasObjectMode={() => 'replace'} linkWidth={graphLinkWidth} linkDirectionalParticles={link => link.inferred ? 0 : 1} linkDirectionalParticleWidth={1.5} linkLabel={link => [link.label, interfaceLabelText(link), confidenceText(link.confidence)].filter(Boolean).join(' | ')} cooldownTime={2500} cooldownTicks={120} d3AlphaDecay={0.05} d3VelocityDecay={0.4} warmupTicks={40} onEngineStop={pinNodes} onNodeClick={selectNode} onLinkClick={selectLink} /></div>}
              {!loading && !error && <div className={`border-t px-3 py-2 text-xs ${isDarkMode ? 'border-[#2a2a2a] text-gray-400' : 'border-gray-200 text-gray-600'}`}><span>{graph.meta.message}</span>{scanOnlyExposure && <span className="ml-2 font-medium text-amber-600 dark:text-amber-300">Scan-only exposure; traffic evidence is unavailable.</span>}{tickerSources.length > 0 && <span className="ml-2">· Evidence: {tickerSources.join(' · ')}</span>}</div>}
      </section>

      {panelOpen && <aside className={`border rounded-lg p-4 ${panelClass}`}>
        <div className="mb-3 flex items-center gap-2 text-sm font-semibold">{selectedType === 'link' ? <FiActivity className="text-teal-500" /> : <FiServer className="text-teal-500" />}{selected ? (selectedType === 'link' ? 'Evidence Detail' : 'Node Detail') : 'Evidence Detail'}</div>
        {selected ? <div>
          <DetailValue label="Label" value={selected.label} />
          {selectedType === 'node' && deviceIconKey(selected.device_type) && <div className="py-1.5 border-b border-gray-200 dark:border-[#2a2a2a]">
            <div className="text-[11px] uppercase tracking-wide text-gray-500">Device type</div>
            <div className="mt-0.5 flex items-center gap-2 text-xs text-gray-800 dark:text-gray-200"><span style={{ color: deviceAccent(selected.device_type, isDarkMode) || 'currentColor' }}><DeviceGlyphSvg deviceKey={deviceIconKey(selected.device_type)} /></span>{selected.device_type}</div>
          </div>}
          <DetailValue label="Source" value={selected.source_evidence || selected.source} />
          <DetailValue label="Evidence type" value={selected.evidence_type} />
          <DetailValue label="Confidence" value={selected.confidence !== undefined ? `${Math.round(selected.confidence * 100)}%` : null} />
          <DetailValue label="First seen" value={selected.first_seen} />
          <DetailValue label="Last seen" value={selected.last_seen} />
          <DetailValue label="IPAM entry IDs" value={selected.ipam_entry_ids} />
          <DetailValue label="Interface labels" value={interfaceLabels(selected)} />
          <DetailValue label="VLAN context" value={selected.vlan_context} />
          <DetailValue label="Protocols" value={selected.protocols} />
          <DetailValue label="Services" value={selected.services} />
          {selected.inferred && <div className="mt-3 flex gap-2 rounded border border-amber-500/30 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-200"><FiAlertTriangle className="mt-0.5 shrink-0" /> This is an inferred preview projection, not a confirmed dependency.</div>}
        </div> : <div>
          <div className={`border-b pb-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
            <div className="text-[11px] uppercase tracking-wide text-gray-500">{LAYERS.find(item => item.id === layer)?.label} summary</div>
            <DetailValue label="Nodes" value={graph.nodes.length} />
            <DetailValue label="Links" value={graph.links.length} />
            <DetailValue label="Observed / inventory" value={summary.observedCount} />
            <DetailValue label="Inferred" value={summary.inferredCount} />
            <DetailValue label="Evidence types" value={summary.evidenceTypes} />
            <DetailValue label="Evidence sources" value={summary.evidenceSources} />
            <DetailValue label="Evidence intake" value={intake.map(item => `${item.label}: ${item.count}`)} />
          </div>
          <div className="py-3">
            <div className="mb-2 text-[11px] uppercase tracking-wide text-gray-500">Layer pivot</div>
            <div className="flex flex-wrap gap-1.5">
              {LAYERS.map(item => <button key={item.id} type="button" onClick={() => setLayer(item.id)} disabled={layer === item.id || loading} title={`Load ${item.label}`} aria-label={`Load ${item.label}`} className={`rounded border px-2 py-1 text-[11px] font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 focus-visible:ring-offset-1 ${isDarkMode ? 'focus-visible:ring-offset-[#1a1a1a]' : 'focus-visible:ring-offset-white'} ${layer === item.id ? 'cursor-default border-teal-500 bg-teal-500/15 text-teal-700 dark:text-teal-300' : isDarkMode ? 'border-[#3a3a3a] text-gray-300 hover:bg-[#2a2a2a]' : 'border-gray-300 text-gray-700 hover:bg-gray-100'} disabled:opacity-60`}>{item.id.toUpperCase()}</button>)}
            </div>
          </div>
          <div className="border-t pt-3 dark:border-[#2a2a2a]">
            <div className="mb-2 text-[11px] uppercase tracking-wide text-gray-500">Evidence &amp; intake</div>
            {intake.length ? <div className="space-y-1.5">{intake.map(item => { const bucket = item.bucket && INTAKE_BUCKET_STYLE[item.bucket] ? item.bucket : intakeBucket(item.label); return <div key={item.label} className={`flex items-center justify-between gap-3 border-l-[3px] py-1 pl-2 text-xs ${INTAKE_BUCKET_STYLE[bucket]}`}><span className="truncate text-gray-600 dark:text-gray-400">{item.label}</span><span className="font-semibold text-gray-800 dark:text-gray-200">{item.count}</span></div> })}</div> : <div className={`text-xs ${mutedClass}`}>No evidence source metadata reported.</div>}
          </div>
          <div className="border-t pt-3 dark:border-[#2a2a2a]">
            <div className="mb-2 text-[11px] uppercase tracking-wide text-gray-500">IPAM device icons</div>
            <div className="grid grid-cols-2 gap-x-3 gap-y-1.5">
              {DEVICE_KEY_ITEMS.map(item => <span key={item.key} className="flex items-center gap-2 text-[11px] text-gray-600 dark:text-gray-400"><span style={{ color: deviceAccent(item.label, isDarkMode) || 'currentColor' }}><DeviceGlyphSvg deviceKey={item.key} /></span>{item.label}</span>)}
            </div>
          </div>
          <div className={`mt-3 flex min-h-20 flex-col items-center justify-center text-center text-xs ${mutedClass}`}><FiBox size={22} className="mb-2 text-gray-400" />Select a node or connection to inspect its source, confidence, timestamps, and IPAM references.</div>
        </div>}
      </aside>}
    </div>
    {drilldown && <DrilldownSheet drilldown={drilldown} loading={drilldownLoading} error={drilldownError} onClose={closeDrilldown} panelClass={panelClass} mutedClass={mutedClass} isDarkMode={isDarkMode} />}
  </div>
}

function confidenceText(value) {
  if (value === undefined || value === null || value === '') return ''
  const numeric = Number(value)
  return Number.isFinite(numeric) ? `confidence ${Math.round(numeric * 100)}%` : `confidence ${value}`
}

// Text alternative describing the force-graph canvas for assistive technology.
// The canvas itself is not screen-reader navigable, so we summarize the layer,
// counts, and evidence split; per-item detail remains available in the side panel.
function graphAriaLabel(graph, layer, layers) {
  const label = layers.find(item => item.id === layer)?.label || layer
  const summary = evidenceSummary(graph)
  return `${label} topology graph: ${graph.nodes.length} nodes, ${graph.links.length} connections `
    + `(${summary.observedCount} observed or inventory, ${summary.inferredCount} inferred). `
    + `Select a node or connection to inspect its evidence in the detail panel.`
}

function linkVolume(link) {
  const value = Number(link?.bytes ?? link?.volume ?? link?.weight)
  return Number.isFinite(value) && value > 0 ? value : 0
}

function graphLinkWidth(link) {
  const volume = linkVolume(link)
  if (!volume) return link.inferred ? 1.5 : 2
  return Math.min(6, 1.5 + Math.log10(volume + 1))
}

function isRoutedLink(link) {
  const evidenceType = String(link?.evidence_type || '').toLowerCase()
  const layer = String(link?.link_layer || link?.layer || '').toLowerCase()
  return evidenceType === 'routing' || layer === 'l3' || layer === 'routing' || layer === 'logical'
}

function isApplicationLink(link) {
  const evidenceType = String(link?.evidence_type || '').toLowerCase()
  const layer = String(link?.link_layer || link?.layer || '').toLowerCase()
  return layer === 'l7' || evidenceType.includes('application') || evidenceType.includes('service') || evidenceType === 'scan_observed'
}

// A concrete host-to-host observed-flow edge (L4 traffic projection). These carry
// flow volume and reference two ipam_entry endpoints, so a per-pair drilldown via
// /ipam/topology/pair-detail is meaningful. Scan-exposure edges (target is a
// scanned_service node) are excluded — they have no peer pair.
function isTrafficLink(link) {
  const evidenceType = String(link?.evidence_type || '').toLowerCase()
  if (evidenceType === 'scan_observed') return false
  const source = String(graphId(link?.source) || '')
  const target = String(graphId(link?.target) || '')
  if (!source.startsWith('entry:') || !target.startsWith('entry:')) return false
  return evidenceType.includes('traffic') || evidenceType.includes('flow')
    || link?.bytes !== undefined || link?.connections !== undefined
}

function isExternalLink(link, nodeById) {
  const target = nodeById.get(graphId(link?.target))
  return Boolean(link?.external || link?.is_external || target?.external || target?.kind === 'scanned_service')
}

function linkStyle(link, nodeById, palette) {
  const colors = palette.link
  const source = nodeById.get(graphId(link?.source))
  const target = nodeById.get(graphId(link?.target))
  const unresolved = link?.unresolved || link?.kind === 'unresolved_neighbor'
    || source?.kind === 'unresolved_neighbor' || target?.kind === 'unresolved_neighbor'
  if (unresolved) return { color: colors.unresolved, dashed: true, arrow: false }
  if (isRoutedLink(link)) return { color: colors.routed, dashed: true, arrow: true }
  if (isApplicationLink(link)) {
    const external = isExternalLink(link, nodeById)
    return { color: external ? colors.external : colors.application, dashed: Boolean(link.inferred || external), arrow: true }
  }
  // L2 switching adjacency: tint by VLAN so distinct segments read apart, matching
  // the mockup's VLAN legend. Falls back to the standard inferred/observed styling
  // when the link carries no VLAN context.
  if (String(link?.evidence_type || '').toLowerCase() === 'l2_physical_adjacency') {
    const vlan = vlanColor(link, palette.isDarkMode)
    if (vlan) return { color: vlan, dashed: true, arrow: false }
  }
  return { color: link.inferred ? colors.inferred : colors.observed, dashed: Boolean(link.dashed || link.inferred), arrow: false }
}

function drawNode(node, context, globalScale, palette) {
  const kind = node.kind || 'ipam_entry'
  const isHost = kind === 'ipam_entry' || kind === 'unresolved_neighbor'
  const accent = isHost ? deviceAccent(node.device_type, palette.isDarkMode) : null
  const color = accent || palette.node[kind] || palette.nodeFallback
  const iconKey = isHost ? deviceIconKey(node.device_type) : null
  const size = kind === 'subnet' ? 34 : kind === 'scanned_service' || kind === 'observed_service' ? 10 : iconKey ? 11 : 7
  const label = node.label || node.id
  const fontSize = Math.max(8, 12 / globalScale)
  context.save()
  context.translate(node.x, node.y)
  context.lineWidth = 1.5 / globalScale
  context.strokeStyle = color
  context.fillStyle = kind === 'subnet' ? withAlpha(palette.node.subnet, 0.14) : withAlpha(color, 0.22)

  if (kind === 'subnet') {
    context.beginPath()
    context.ellipse(0, 0, size * 1.8, size, 0, 0, 2 * Math.PI)
    context.fill()
    context.stroke()
  } else if (kind === 'scanned_service' || kind === 'observed_service') {
    context.beginPath()
    context.roundRect(-size, -size, size * 2, size * 2, 3 / globalScale)
    context.fill()
    context.stroke()
  } else if (iconKey) {
    // Device-typed host: rounded chassis tinted by the device accent with a
    // vector glyph inside, matching the mockup's per-type node symbols.
    const half = size
    context.beginPath()
    context.roundRect(-half, -half, half * 2, half * 2, half * 0.35)
    context.fill()
    context.stroke()
    if (kind === 'unresolved_neighbor') {
      context.beginPath()
      context.arc(0, 0, size + 5 / globalScale, 0, 2 * Math.PI)
      context.strokeStyle = withAlpha(palette.node.unresolved_neighbor, 0.67)
      context.setLineDash([3 / globalScale, 2 / globalScale])
      context.stroke()
      context.setLineDash([])
      context.strokeStyle = color
    }
    // Draw the glyph in node-space coordinates; radius is in the same units as
    // `size` so it scales with zoom exactly like the chassis around it.
    drawDeviceGlyph(context, iconKey, size * 0.72, color)
  } else {
    context.beginPath()
    context.arc(0, 0, size, 0, 2 * Math.PI)
    context.fill()
    context.stroke()
    if (kind === 'unresolved_neighbor') {
      context.beginPath()
      context.arc(0, 0, size + 5 / globalScale, 0, 2 * Math.PI)
      context.strokeStyle = withAlpha(palette.node.unresolved_neighbor, 0.67)
      context.setLineDash([3 / globalScale, 2 / globalScale])
      context.stroke()
      context.setLineDash([])
    }
  }

  context.font = `${fontSize}px sans-serif`
  context.textAlign = 'center'
  context.textBaseline = kind === 'subnet' || kind.includes('service') ? 'middle' : 'top'
  context.fillStyle = kind === 'unresolved_neighbor' ? palette.unresolvedLabel : palette.nodeLabel
  const labelY = kind === 'subnet' || kind.includes('service') ? 0 : size + 4 / globalScale
  context.fillText(label, 0, labelY)
  context.restore()
}

// Applies an alpha channel to a #rrggbb hex color, returning an rgba() string so
// fills stay legible on both light and dark canvas backgrounds.
function withAlpha(hex, alpha) {
  const match = /^#?([0-9a-f]{6})$/i.exec(String(hex || ''))
  if (!match) return hex
  const value = parseInt(match[1], 16)
  const r = (value >> 16) & 255
  const g = (value >> 8) & 255
  const b = value & 255
  return `rgba(${r}, ${g}, ${b}, ${alpha})`
}

function drawLink(link, context, globalScale, nodeById, palette) {
  const source = link.source
  const target = link.target
  if (!source || !target || source.x === undefined || target.x === undefined) return
  const style = linkStyle(link, nodeById, palette)
  const width = graphLinkWidth(link)
  const label = [link.label, interfaceLabelText(link), confidenceText(link.confidence)].filter(Boolean).join(' | ')
  const midpointX = (source.x + target.x) / 2
  const midpointY = (source.y + target.y) / 2
  const angle = Math.atan2(target.y - source.y, target.x - source.x)
  const arrowLength = 7 / globalScale

  context.save()
  context.beginPath()
  context.moveTo(source.x, source.y)
  context.lineTo(target.x, target.y)
  context.strokeStyle = style.color
  context.lineWidth = width
  context.setLineDash(style.dashed ? [7 / globalScale, 5 / globalScale] : [])
  context.stroke()
  context.setLineDash([])
  if (style.arrow) {
    context.translate(target.x, target.y)
    context.rotate(angle)
    context.beginPath()
    context.moveTo(0, 0)
    context.lineTo(-arrowLength, arrowLength / 2)
    context.lineTo(-arrowLength, -arrowLength / 2)
    context.closePath()
    context.fillStyle = style.color
    context.fill()
  }
  if (label && globalScale > 0.65) {
    context.setTransform(1, 0, 0, 1, 0, 0)
    context.font = `${Math.max(8, 10 / globalScale)}px sans-serif`
    context.textAlign = 'center'
    context.textBaseline = 'bottom'
    context.fillStyle = palette.linkLabel
    context.fillText(label, midpointX, midpointY - 3 / globalScale)
  }
  context.restore()
}

function evidenceIntake(graph) {
  const configured = graph.meta?.evidence_breakdown
  if (Array.isArray(configured)) {
    return configured.flatMap(item => {
      if (!isRecord(item) || item.count === undefined) return []
      return [{ label: displayText(item.label) || displayText(item.source) || 'Evidence', count: item.count, bucket: displayText(item.bucket) || undefined }]
    })
  }
  if (isRecord(configured)) {
    return Object.entries(configured).flatMap(([source, count]) => typeof count === 'number' ? [{ label: source, count }] : [])
  }
  const counts = new Map()
  const entities = [...(graph.nodes || []), ...(graph.links || [])]
  entities.forEach(entity => {
    const sources = valuesOf(entity.source_evidence || entity.evidence_sources || entity.provenance || entity.evidence_type)
    ;[...new Set(sources.map(String))].forEach(source => counts.set(source, (counts.get(source) || 0) + 1))
  })
  return [...counts.entries()].sort((left, right) => right[1] - left[1]).map(([label, count]) => ({ label, count }))
}

// Maps an evidence-source label to one of the mockup's intake buckets, which
// drive the color-coded left border in the "Evidence & Intake" card:
//   import (blue) · discovery (amber) · scan (cyan) · config (teal) · other (gray)
function intakeBucket(label) {
  const value = String(label || '').toLowerCase()
  if (value.includes('import') || value.includes('excel') || value.includes('csv') || value.includes('ipam') || value.includes('inventory') || value.includes('manual')) return 'import'
  if (value.includes('candidate') || value.includes('passive') || value.includes('discovery') || value.includes('lldp') || value.includes('cdp')) return 'discovery'
  if (value.includes('scan') || value.includes('snmp') || value.includes('probe') || value.includes('zeek') || value.includes('traffic') || value.includes('observed')) return 'scan'
  if (value.includes('config') || value.includes('managed') || value.includes('routing') || value.includes('subnet')) return 'config'
  return 'other'
}

const INTAKE_BUCKET_STYLE = {
  import: 'border-blue-500',
  discovery: 'border-amber-500',
  scan: 'border-cyan-500',
  config: 'border-teal-500',
  other: 'border-gray-500',
}