export function getSecurityOnionCoverage({ investigationId, statusLoading, statusError, status, isFetching, error, data }) {
  if (!investigationId || statusLoading || isFetching) return { status: 'not_checked', detail: 'Security Onion case lookup has not completed.' }
  if (statusError || error || status?.reachable === false) return { status: 'failed', detail: 'Security Onion case lookup failed.' }
  if (!status?.configured) return { status: 'not_checked', detail: 'Security Onion is not configured.' }
  if (!data || data.skipped_reason === 'no_indicators') return { status: 'not_checked', detail: 'No searchable case indicators.' }

  const issues = []
  if (!data.indicators_omitted || !data.provenance || typeof data.provenance.aggregations_truncated_or_approximate !== 'boolean') {
    issues.push('coverage metadata is missing')
  } else {
    if (Object.values(data.indicators_omitted).some(Boolean)) issues.push('some indicators were omitted')
    if (data.provenance.aggregations_truncated_or_approximate) issues.push('aggregations are truncated or approximate')
  }
  if (data.alerts) {
    if (typeof data.alerts.records_truncated !== 'boolean' || typeof data.alerts.provenance?.aggregations_truncated_or_approximate !== 'boolean') {
      issues.push('alert coverage metadata is missing')
    } else {
      if (data.alerts.records_truncated) issues.push('alert records are truncated')
      if (data.alerts.provenance.aggregations_truncated_or_approximate) issues.push('alert aggregations are truncated or approximate')
    }
  }
  const matched = data.alerts?.total > 0 || data.hosts?.some(h => h.zeek_events > 0) || data.domains?.some(d => d.dns_queries > 0)
  const scope = 'Only searched indicators and the recorded window are covered; sensor visibility is limited.'
  if (matched) return {
    status: 'matched',
    detail: issues.length
      ? `Security Onion returned matching case activity, but coverage is incomplete: ${issues.join('; ')}. ${scope}`
      : `Security Onion returned matching case activity. ${scope}`,
  }
  if (issues.length) return { status: 'not_checked', detail: `Case coverage is incomplete or cannot be verified: ${issues.join('; ')}. ${scope}` }
  return { status: 'checked_no_match', detail: `No matches for the searched indicators. ${scope}` }
}
