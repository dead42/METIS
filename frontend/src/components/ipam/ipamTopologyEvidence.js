const STALE_AFTER_MS = 90 * 24 * 60 * 60 * 1000

function observationFreshness(lastObservedAt, basis, now) {
  if (lastObservedAt == null) return { status: 'unknown', basis: 'missing' }
  const parts = typeof lastObservedAt === 'string' &&
    /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.exec(lastObservedAt)
  if (!parts) {
    return { status: 'unknown', basis: 'invalid' }
  }
  const [, yearText, monthText, dayText, hourText, minuteText, secondText] = parts
  const [year, month, day, hour, minute, second] = [yearText, monthText, dayText, hourText, minuteText, secondText].map(Number)
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
  const daysInMonth = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  if (month < 1 || month > 12 || day < 1 || day > daysInMonth[month - 1] ||
      hour > 23 || minute > 59 || second > 59) return { status: 'unknown', basis: 'invalid' }
  const timestamp = Date.parse(lastObservedAt)
  if (!Number.isFinite(timestamp) || !Number.isFinite(now) || timestamp > now) {
    return { status: 'unknown', basis: 'invalid' }
  }
  return {
    status: now - timestamp >= STALE_AFTER_MS ? 'stale' : 'fresh',
    basis,
    lastObservedAt,
  }
}

export function getAssetObservationFreshness(node, now = Date.now()) {
  const observation = node?.inventoryObservation
  if (node?.inIPAM !== true || !Number.isInteger(node.ipamEntryId) ||
      observation?.entryId !== node.ipamEntryId ||
      observation?.provenance !== 'ipam_inventory_observation') {
    return { status: 'unknown', basis: 'unverified' }
  }
  return observationFreshness(observation.lastObservedAt, 'inventory', now)
}

export function getLinkObservationFreshness(link, now = Date.now()) {
  const observation = link?.linkObservation
  if (observation?.provenance !== 'elasticsearch_event') {
    return { status: 'unknown', basis: 'unverified' }
  }
  return observationFreshness(observation.lastObservedAt, 'event', now)
}

export function findUpdatedSelectedLink(previous, links) {
  if (!previous) return null
  const source = previous.source?.id || previous.source
  const target = previous.target?.id || previous.target
  const matches = links.filter(link =>
    (link.source?.id || link.source) === source &&
    (link.target?.id || link.target) === target &&
    link.evidence_type === previous.evidence_type
  )
  return matches.length === 1 ? matches[0] : null
}

export function formatEvidenceTimestamp(value) {
  if (value === null || value === undefined || value === '') return null
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : 'Time unavailable'
}

export function hasIdentityConflict(node) {
  return node?.identityNameDiscrepancy === true
}
