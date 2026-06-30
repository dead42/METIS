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
