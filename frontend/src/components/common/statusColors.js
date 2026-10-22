// Shared severity color palette used for inline `style={{ backgroundColor }}`
// pills across CorrelationHub, InvestigationView, Dashboard, etc.
// Keys are capitalized for direct lookup; helper handles case variance.

export const SEVERITY_HEX = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#3b82f6',
  Informational: '#6b7280',
}

const SEVERITY_FALLBACK = '#6b7280'

const normalize = (sev) => {
  if (sev == null) return ''
  const s = String(sev)
  if (!s) return ''
  return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase()
}

export function getSeverityHex(sev) {
  return SEVERITY_HEX[normalize(sev)] || SEVERITY_FALLBACK
}

export function severityBadgeStyle(sev) {
  return { backgroundColor: getSeverityHex(sev) }
}

// Tailwind background-class equivalents of SEVERITY_HEX, for consumers that
// render solid badges/dots via className instead of inline style. Previously
// NotificationToast.jsx had its own getSeverityColor() mapping "high" to teal
// instead of orange — same severity, different color depending on screen.
export const SEVERITY_TAILWIND_BG = {
  Critical: 'bg-red-500',
  High: 'bg-orange-500',
  Medium: 'bg-yellow-500',
  Low: 'bg-blue-500',
  Informational: 'bg-gray-500',
}

export function getSeverityTailwindBg(sev) {
  return SEVERITY_TAILWIND_BG[normalize(sev)] || 'bg-gray-500'
}

// Shared investigation-status color palette. Previously duplicated with
// conflicting values across Dashboard.jsx, ExportReports.jsx and
// StatusHistory.jsx (e.g. "In Progress" rendered orange, blue, and yellow on
// different screens) — consolidated here as the single source of truth.
export const STATUS_HEX = {
  Open: '#eab308',
  'In Progress': '#3b82f6',
  Closed: '#22c55e',
  'False Positive': '#6b7280',
  'Confirmed Detection': '#ef4444',
  'Requires Additional Support': '#8b5cf6',
}

// Tailwind background-class equivalents of STATUS_HEX, for consumers that
// render solid badges/dots via className instead of inline style.
export const STATUS_TAILWIND_BG = {
  Open: 'bg-yellow-500',
  'In Progress': 'bg-blue-500',
  Closed: 'bg-green-500',
  'False Positive': 'bg-gray-500',
  'Confirmed Detection': 'bg-red-500',
  'Requires Additional Support': 'bg-purple-500',
}

const STATUS_FALLBACK = '#6b7280'

export function getStatusHex(status) {
  return STATUS_HEX[status] || STATUS_FALLBACK
}

export function statusBadgeStyle(status) {
  return { backgroundColor: getStatusHex(status) }
}
