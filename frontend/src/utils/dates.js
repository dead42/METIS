/**
 * Date formatting utilities
 * Centralised date formatting to replace inline new Date(...).toLocaleString() calls.
 */

/**
 * Format a date value to a locale date string (e.g. "1/15/2025")
 * @param {string|Date|null} value - ISO string, Date object, or null
 * @param {object} options - Intl.DateTimeFormat options
 * @returns {string} Formatted date or empty string
 */
export const formatDate = (value, options = {}) => {
  if (!value) return ''
  try {
    const date = value instanceof Date ? value : new Date(value)
    if (isNaN(date.getTime())) return ''
    return date.toLocaleDateString(undefined, options)
  } catch {
    return ''
  }
}

/**
 * Format a date value to a locale date+time string (e.g. "1/15/2025, 2:30:00 PM")
 * @param {string|Date|null} value - ISO string, Date object, or null
 * @param {object} options - Intl.DateTimeFormat options
 * @returns {string} Formatted date+time or empty string
 */
export const formatDateTime = (value, options = {}) => {
  if (!value) return ''
  try {
    const date = value instanceof Date ? value : new Date(value)
    if (isNaN(date.getTime())) return ''
    return date.toLocaleString(undefined, options)
  } catch {
    return ''
  }
}

/**
 * Format a date as relative time (e.g. "2 hours ago", "3 days ago")
 * @param {string|Date|null} value - ISO string, Date object, or null
 * @returns {string} Relative time string or empty string
 */
export const formatRelativeTime = (value) => {
  if (!value) return ''
  try {
    const date = value instanceof Date ? value : new Date(value)
    if (isNaN(date.getTime())) return ''
    const now = new Date()
    const diffMs = now - date
    const diffSecs = Math.floor(diffMs / 1000)
    const diffMins = Math.floor(diffSecs / 60)
    const diffHours = Math.floor(diffMins / 60)
    const diffDays = Math.floor(diffHours / 24)

    if (diffSecs < 60) return 'just now'
    if (diffMins < 60) return `${diffMins}m ago`
    if (diffHours < 24) return `${diffHours}h ago`
    if (diffDays < 30) return `${diffDays}d ago`
    return formatDate(value)
  } catch {
    return ''
  }
}

/**
 * Parse an ISO date string, handling the 'Z' suffix edge case for Python ISO output
 * @param {string} value - Date string
 * @returns {Date|null} Date object or null
 */
export const parseISODate = (value) => {
  if (!value) return null
  try {
    const date = new Date(value)
    return isNaN(date.getTime()) ? null : date
  } catch {
    return null
  }
}
