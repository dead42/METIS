const entryID = value => Number.isSafeInteger(value) && value > 0 && value <= 2147483647
const recordID = value => Number.isSafeInteger(value) && value > 0
const same = (left, right) => String(left) === String(right)
const fail = message => { throw new Error(message) }

export function discoveryError(error) {
  const detail = error?.response?.data?.detail
  const message = typeof detail === 'string' ? detail
    : detail != null ? JSON.stringify(detail) : error?.message || 'Request failed.'
  return `${error?.response?.status ? `HTTP ${error.response.status}: ` : ''}${message}`
}

export function canCollectWorkspace(user, scope, missionId) {
  return Boolean(user && user.is_active !== false && same(scope.id, missionId) && scope.mission &&
    scope.canCreate && (user.is_admin || user.can_manage_ipam_discovery ||
      user.ipam_discovery_permissions?.includes('ipam_discovery_scan')))
}

export function selectedWorkspaceIds(entries, missionId) {
  if (!entryID(Number(missionId)) || !Array.isArray(entries) || !entries.length || entries.length > 100 ||
      entries.some(entry => !entryID(entry.id) || !same(entry.origin_mission_id, missionId)) ||
      new Set(entries.map(entry => entry.id)).size !== entries.length) {
    fail('Select 1–100 distinct native workspace entries. Linked and Global assets cannot be used.')
  }
  return entries.map(entry => entry.id)
}

export function scanPorts(value) {
  const parts = value.trim().split(',')
  const ports = parts.map(part => /^\d+$/.test(part.trim()) ? Number(part.trim()) : NaN)
  if (!ports.length || ports.length > 16 || ports.some(port => !Number.isInteger(port) || port < 1 || port > 65535) ||
      new Set(ports).size !== ports.length) fail('Enter 1–16 distinct TCP ports (1–65535), separated by commas.')
  return ports
}

export function assignedDiscoverySources(data) {
  if (!data || !Array.isArray(data.source_ids) || !data.source_ids.every(entryID) ||
      new Set(data.source_ids).size !== data.source_ids.length || !Array.isArray(data.sources) ||
      data.sources.some(source => !entryID(source.id) || typeof source.name !== 'string' ||
        typeof source.enabled !== 'boolean' || typeof source.source_type !== 'string') ||
      new Set(data.sources.map(source => source.id)).size !== data.sources.length) {
    fail('The server did not return workspace source assignments.')
  }
  return data.sources.filter(source => data.source_ids.includes(source.id) &&
    source.enabled && source.source_type === 'elasticsearch')
}

function scopedRecord(row, missionId) {
  if (!row || !recordID(row.id) || !same(row.origin_mission_id, missionId)) {
    fail('The server did not return workspace-scoped discovery records.')
  }
  return row
}

function history(data, missionId) {
  if (!data || !Array.isArray(data.items) ||
      (data.next_before_id != null && !recordID(data.next_before_id))) fail('Invalid workspace history response.')
  data.items.forEach(row => scopedRecord(row, missionId))
  return data
}

function validEvidence(evidence) {
  return evidence == null || (typeof evidence.method === 'string' && typeof evidence.provenance === 'string' &&
    Array.isArray(evidence.ports) && evidence.ports.every(port => port &&
      Number.isInteger(port.port) && ['open', 'closed', 'unknown'].includes(port.status)))
}

function detail(data, missionId, id, passive) {
  scopedRecord(data, missionId)
  const rows = passive ? data.observations : data.targets
  if (!same(data.id, id) || !Array.isArray(rows) || (passive && !entryID(data.source_id))) {
    fail('Invalid workspace result response.')
  }
  rows.forEach(row => {
    scopedRecord(row, missionId)
    if (passive ? !same(row.run_id, id) || row.source_id !== data.source_id
      : !same(row.job_id, id) || !entryID(row.ipam_entry_id)) fail('Result provenance does not match this workspace record.')
  })
  if (new Set(rows.map(row => row.id)).size !== rows.length) fail('Duplicate workspace result IDs.')
  if (passive) {
    if (!Array.isArray(data.scope_entries) || data.scope_entries.some(entry =>
      !entry || !entryID(entry.entry_id) || typeof entry.network !== 'string') ||
      !Array.isArray(data.scope_networks) || data.scope_networks.some(network => typeof network !== 'string') ||
      !['partial', 'complete'].includes(data.completeness) || typeof data.time_range !== 'string' ||
      !data.diagnostics || !Number.isInteger(data.diagnostics.truncation_count) || !Number.isInteger(data.diagnostics.skipped_field_count) ||
      rows.some(row => typeof row.ip_address !== 'string' || !Number.isInteger(row.times_seen))) {
      fail('Invalid workspace passive observation response.')
    }
  } else if (typeof data.status !== 'string' || rows.some(row =>
    typeof row.ip_address !== 'string' || typeof row.status !== 'string' || !Array.isArray(row.ports) ||
    row.ports.some(port => !Number.isInteger(port) || port < 1 || port > 65535) ||
    !validEvidence(row.evidence))) {
    fail('Invalid workspace scan evidence response.')
  }
  return data
}

export function workspaceDiscoveryApi(api, missionId) {
  if (!entryID(Number(missionId))) fail('A valid workspace is required.')
  const base = `/ipam/workspaces/${Number(missionId)}`
  return {
    async sources(signal) {
      return assignedDiscoverySources((await api.get(`/missions/${Number(missionId)}/data-sources`, { signal })).data)
    },
    async history(passive, beforeId, signal) {
      return history((await api.get(`${base}/${passive ? 'discovery/runs' : 'scans'}`, {
        params: { limit: 25, ...(beforeId == null ? {} : { before_id: beforeId }) }, signal,
      })).data, missionId)
    },
    async detail(passive, id, signal) {
      if (!recordID(id)) fail('Invalid workspace record ID.')
      return detail((await api.get(`${base}/${passive ? 'discovery/runs' : 'scans'}/${id}`, { signal })).data, missionId, id, passive)
    },
    async createScan(entries, portsText) {
      const entry_ids = selectedWorkspaceIds(entries, missionId)
      if (entries.some(entry => entry.do_not_scan || !entry.network || entry.network.includes('/'))) {
        fail('Active scans require individual IP addresses without CIDR notation and no do-not-scan entries.')
      }
      const ports = scanPorts(portsText)
      const { data } = await api.post(`${base}/scans`, { entry_ids, ports })
      if (!data || !same(data.mission_id, missionId) || !recordID(data.job_id) || data.status !== 'queued') {
        fail('Scan creation returned an unverified response. Check history; do not repeat this write.')
      }
      return data
    },
    async collect(jobId, targetId) {
      if (!recordID(jobId) || !recordID(targetId)) fail('Invalid workspace target ID.')
      const { data } = await api.post(`${base}/scans/${jobId}/targets/${targetId}/collect`, { timeout: 1.0 })
      if (!data || !same(data.mission_id, missionId) || data.job_id !== jobId ||
          data.target_id !== targetId || !data.evidence || typeof data.evidence !== 'object') {
        fail('Collection returned an unverified response. Check results; do not repeat this write.')
      }
      return data
    },
    async passive(entries, sourceId, timeRange, sources) {
      const scope_entry_ids = selectedWorkspaceIds(entries, missionId)
      if (!entryID(sourceId) || !sources.some(source => source.id === sourceId) ||
          !['1h', '3h', '6h', '12h', '1d', '3d', '7d', '14d', '30d', '24h', '48h', '72h'].includes(timeRange)) {
        fail('Choose an explicitly assigned, enabled Elasticsearch source and a supported time range.')
      }
      const { data } = await api.post(`${base}/discovery/runs`, { source_id: sourceId, scope_entry_ids, time_range: timeRange })
      if (!data || !same(data.mission_id, missionId) || data.source_id !== sourceId || !recordID(data.run_id)) {
        fail('Discovery returned an unverified response. Check history; do not repeat this write.')
      }
      return data
    },
  }
}
