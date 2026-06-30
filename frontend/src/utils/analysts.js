/**
 * Safely format an analyst's full name from first/last name fields.
 * Handles null, undefined, and empty string values gracefully.
 * 
 * @param {object|null} analyst - Analyst object with first_name/last_name
 * @param {string} fallback - Fallback text when name cannot be determined
 * @returns {string} Formatted name or fallback
 */
export function getAnalystName(analyst, fallback = 'Unknown') {
  if (!analyst) return fallback
  const first = analyst.first_name || ''
  const last = analyst.last_name || ''
  const name = `${first} ${last}`.trim()
  return name || fallback
}

/**
 * Safely format an analyst's display name with team info for dropdowns.
 * 
 * @param {object|null} analyst - Analyst object
 * @returns {string} Formatted "First Last - Team" string
 */
export function getAnalystOptionLabel(analyst) {
  if (!analyst) return 'Unknown'
  const name = getAnalystName(analyst)
  const team = analyst.team_name || ''
  return team ? `${name} - ${team}` : name
}

/**
 * Safely format a mention-style name (underscore-separated).
 * 
 * @param {object|null} analyst - Analyst object
 * @returns {string} "First_Last" format for @mentions
 */
export function getAnalystMentionName(analyst) {
  if (!analyst) return 'Unknown'
  const first = analyst.first_name || 'Unknown'
  const last = analyst.last_name || ''
  return last ? `${first}_${last}` : first
}
