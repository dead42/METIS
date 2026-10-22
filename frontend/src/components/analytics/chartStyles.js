export const COLORS = ['#14B8A6', '#4a9eff', '#00d4aa', '#ffd93d', '#ff4757', '#8b5cf6', '#10b981']

// NOTE: severity colors live in ../common/statusColors.js (SEVERITY_HEX) — the
// single canonical source. Import from there instead of duplicating here.

export const STATUS_COLORS = {
  active: '#10b981',
  testing: '#ffd93d',
  disabled: '#6b7280',
  deprecated: '#ff4757'
}

export const ASSIGNMENT_COLORS = {
  accepted: '#10b981',
  pending: '#f59e0b',
  declined: '#ef4444',
  unassigned: '#6b7280',
  reassigned: '#8b5cf6'
}

export const tooltipStyle = (isDarkMode) => ({
  backgroundColor: isDarkMode ? '#1a1a1a' : '#fff',
  border: `1px solid ${isDarkMode ? '#2a2a2a' : '#e5e7eb'}`,
  borderRadius: '8px',
  color: isDarkMode ? '#fff' : '#000'
})
