import axios from 'axios'

const api = axios.create({
  baseURL: '/api',
  timeout: 60000, // 60 seconds default
  maxContentLength: 50 * 1024 * 1024, // 50MB
  maxBodyLength: 100 * 1024 * 1024, // 100MB
  withCredentials: true, // Send cookies with requests
  headers: {
    'Content-Type': 'application/json',
  },
  // Tell axios to read the CSRF cookie and echo it in this header on every
  // request. Backend enforces double-submit on state-changing /api/* calls.
  xsrfCookieName: 'csrf_token',
  xsrfHeaderName: 'X-CSRF-Token',
})

// Request interceptor for logging in development
api.interceptors.request.use(
  (config) => {
    if (import.meta.env.DEV) {
      // Redact sensitive fields before logging
      const safeData = config.data instanceof FormData ? '[FormData]' : 
        config.data ? { ...config.data, password: config.data.password ? '***' : undefined, api_key: config.data.api_key ? '***' : undefined, auth_token: config.data.auth_token ? '***' : undefined } : config.params
      console.log(`[API Request] ${config.method?.toUpperCase()} ${config.url}`, safeData)
    }
    return config
  },
  (error) => {
    if (import.meta.env.DEV) {
      console.error('[API Request Error]', error)
    }
    return Promise.reject(error)
  }
)

// Response interceptor for error handling and auth redirect

// FastAPI returns 422 `detail` as an array of objects. Call sites render
// `detail` directly, and a non-string React child unmounts the whole app.
const formatErrorDetail = (detail) => {
  if (detail == null || typeof detail === 'string') return detail
  const describe = (item) => {
    if (typeof item === 'string') return item
    if (!item || typeof item !== 'object') return String(item)
    const field = Array.isArray(item.loc)
      ? item.loc.filter((part) => part !== 'body' && part !== 'query').join('.')
      : ''
    const message = String(item.msg || item.message || '').replace(/^Value error,\s*/, '')
    if (!message) return field || JSON.stringify(item)
    return field ? `${field}: ${message}` : message
  }
  if (Array.isArray(detail)) {
    const parts = detail.map(describe).filter(Boolean)
    return parts.length ? parts.join('; ') : 'Request validation failed'
  }
  return describe(detail)
}
api.interceptors.response.use(
  (response) => {
    if (import.meta.env.DEV) {
      console.log(`[API Response] ${response.config.method?.toUpperCase()} ${response.config.url}`, response.data)
    }
    return response
  },
  async (error) => {
    const detail = error.response?.data?.detail
    if (detail != null && typeof detail !== 'string') {
      error.response.data.detail = formatErrorDetail(detail)
    }

    if (import.meta.env.DEV) {
      const message = error.response?.data?.detail || error.response?.data?.message || error.message || 'An error occurred'
      console.error('[API Error]', message, error)
    }

    // Handle 401 Unauthorized - but ONLY log out if the session is *actually* invalid.
    // A spurious 401 on a single endpoint shouldn't kill the user's session if
    // /auth/me still confirms they're authenticated. This avoids the "click a
    // button, get logged out" UX bug when one endpoint hiccups.
    if (error.response?.status === 401) {
      const url = error.config?.url || ''
      const isAuthEndpoint = url.includes('/auth/login') || url.includes('/auth/me') || url.includes('/auth/logout')
      const alreadyVerified = error.config?.__authVerified
      if (!isAuthEndpoint && !alreadyVerified) {
        try {
          // Mark so we don't recurse if /auth/me itself 401s (handled below)
          const me = await api.get('/auth/me', { __authVerified: true })
          if (me?.status === 200) {
            // Session is still good. Don't log the user out — just propagate
            // the original error so the calling component can show a toast.
            return Promise.reject(error)
          }
        } catch (verifyErr) {
          // /auth/me also failed — session really is gone, fall through to logout.
        }
        window.dispatchEvent(new CustomEvent('auth:unauthorized'))
      }
    }

    // Preserve the original axios error so callers can access error.response.data.detail
    return Promise.reject(error)
  }
)

export const getMission = async (id) => {
  const { data } = await api.get(`/missions/${id}`)
  return data
}

// Investigations
export const getInvestigations = async (filters = {}) => {
  if (filters && (Array.isArray(filters.queryKey) || filters.signal || filters.client)) {
    filters = {}
  }
  const { data } = await api.get('/investigations', { params: filters })
  return data
}

export const getInvestigation = async (id) => {
  const { data } = await api.get(`/investigations/${id}`)
  return data
}

// T2.7: link-only Inv→IPAM matches
export const getInvestigationIpamMatches = async (id) => {
  const { data } = await api.get(`/investigations/${id}/ipam-matches`)
  return data
}

export const createInvestigation = async (investigation, missionId = null) => {
  const { data } = await api.post('/investigations', investigation, {
    params: missionId ? { mission_id: missionId } : {},
  })
  return data
}

export const duplicateInvestigation = async (id, title) => {
  const { data } = await api.post(`/investigations/${id}/clone`, { title })
  return data
}

export const updateInvestigation = async ({ id, ...updates }) => {
  const { data } = await api.put(`/investigations/${id}`, updates)
  return data
}

export const saveAttackMap = async (investigationId, attackMap) => {
  const { data } = await api.put(`/investigations/${investigationId}/attack-map`, attackMap)
  return data
}

export const getAttackMapCandidates = async investigationId => {
  const { data } = await api.get(`/investigations/${investigationId}/attack-map/candidates`)
  return data
}

export const getAttackMapAISuggestions = async investigationId => {
  const { data } = await api.post(`/investigations/${investigationId}/attack-map/ai-suggestions`, {})
  return data
}

export const deleteInvestigation = async (id) => {
  const { data } = await api.delete(`/investigations/${id}`)
  return data
}

export const mergeInvestigations = async ({ target_id, source_id }) => {
  const { data } = await api.post('/investigations/merge', { target_id, source_id })
  return data
}

export const validateMerge = async ({ target_id, source_id }) => {
  const { data } = await api.post('/investigations/merge/validate', { target_id, source_id })
  return data
}

export const respondToAssignment = async (investigationId, action) => {
  const { data } = await api.post(`/investigations/${investigationId}/assignment-response`, { action })
  return data
}

export const bulkLockInvestigations = async ({ investigation_ids, lock_for_editing, lock_for_deletion }) => {
  const { data } = await api.post('/investigations/bulk-lock', {
    investigation_ids,
    lock_for_editing,
    lock_for_deletion
  })
  return data
}

export const bulkUpdateStatus = async ({ investigation_ids, status }) => {
  const { data } = await api.post('/investigations/bulk-status', {
    investigation_ids,
    status
  })
  return data
}

// Comments
export const getComments = async (investigationId) => {
  const { data } = await api.get(`/investigations/${investigationId}/comments`)
  return data
}

export const createComment = async ({ investigationId, analyst, analyst_id, comment_type = 'update', text }) => {
  const { data } = await api.post(`/investigations/${investigationId}/comments`, {
    analyst,
    analyst_id,
    comment_type,
    comment: text
  })
  return data
}

// Attachments
export const getAttachments = async (investigationId) => {
  const { data } = await api.get(`/investigations/${investigationId}/attachments`)
  return data
}

export const uploadAttachment = async ({ investigationId, file, description, uploaded_by = 'System User', uploaded_by_id, comment_id }) => {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('uploaded_by', uploaded_by)
  if (uploaded_by_id) formData.append('uploaded_by_id', uploaded_by_id)
  if (comment_id != null) formData.append('comment_id', comment_id)
  if (description) formData.append('description', description)
  
  const { data } = await api.post(`/investigations/${investigationId}/attachments`, formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

export const downloadAttachment = async (attachmentId) => {
  const response = await api.get(`/attachments/${attachmentId}/download`, {
    responseType: 'blob',
  })
  return response
}

export const deleteAttachment = async (attachmentId) => {
  const { data } = await api.delete(`/attachments/${attachmentId}`)
  return data
}

export const getVisioPages = async (attachmentId) => {
  const { data } = await api.get(`/attachments/${attachmentId}/visio-svg`)
  return data
}

// Timeline
export const getTimeline = async (investigationId) => {
  const { data } = await api.get(`/investigations/${investigationId}/timeline`)
  return data
}

export const reorderTimeline = async (investigationId, events) => {
  const { data } = await api.post(`/investigations/${investigationId}/timeline/reorder`, {
    events
  })
  return data
}

export const updateComment = async (commentId, updates) => {
  const { data } = await api.put(`/comments/${commentId}`, updates)
  return data
}

export const deleteComment = async (commentId) => {
  const { data } = await api.delete(`/comments/${commentId}`)
  return data
}

export const updateAttachment = async (attachmentId, updates) => {
  const { data } = await api.put(`/attachments/${attachmentId}`, updates)
  return data
}

export const exportTimeline = async (investigationId, format = 'csv') => {
  const response = await api.get(`/investigations/${investigationId}/timeline/export`, {
    params: { format },
    responseType: format === 'csv' ? 'blob' : 'json'
  })
  return response
}

// Analytics
export const getAnalyticsSummary = async (days = 30) => {
  const { data } = await api.get('/analytics/summary', { params: { days } })
  return data
}

export const getDashboardSummary = async () => {
  const { data } = await api.get('/dashboard/summary')
  return data
}

export const getKnowledgeGraphData = async (params = {}) => {
  if (params && (Array.isArray(params.queryKey) || params.signal || params.client)) {
    params = {}
  }
  const { data } = await api.get('/knowledge-graph', { params })
  return data
}

export const invalidateKnowledgeGraphCache = async () => {
  const { data } = await api.post('/knowledge-graph/invalidate')
  return data
}

export const getKGShortestPath = async (fromId, toId) => {
  const { data } = await api.get('/knowledge-graph/path', { params: { from_id: fromId, to_id: toId } })
  return data
}

export const getKGSavedViews = async () => {
  const { data } = await api.get('/knowledge-graph/views')
  return data
}

export const createKGSavedView = async (viewData) => {
  const { data } = await api.post('/knowledge-graph/views', viewData)
  return data
}

export const deleteKGSavedView = async (viewId) => {
  const { data } = await api.delete(`/knowledge-graph/views/${viewId}`)
  return data
}

export const updateKGSavedView = async (viewId, updates) => {
  const { data } = await api.patch(`/knowledge-graph/views/${viewId}`, updates)
  return data
}

export const getKGNeighbors = async (nodeId, depth = 1) => {
  const { data } = await api.get('/knowledge-graph/neighbors', { params: { node_id: nodeId, depth } })
  return data
}

export const getKGManualLinks = async () => {
  const { data } = await api.get('/knowledge-graph/manual-links')
  return data
}

export const createKGManualLink = async (linkData) => {
  const { data } = await api.post('/knowledge-graph/manual-links', linkData)
  return data
}

export const deleteKGManualLink = async (linkId) => {
  const { data } = await api.delete(`/knowledge-graph/manual-links/${linkId}`)
  return data
}

// Analyst Profiles
export const getAnalysts = async (activeOnly = true) => {
  const { data } = await api.get('/analysts', { params: { active_only: activeOnly } })
  return data
}

export const getOnlineUsers = async () => {
  const { data } = await api.get('/admin/online-users')
  return data
}

// IPAM Operations
export const getIPAMDashboardSummary = async (params = {}, signal) => {
  const { data } = await api.get('/ipam/inventory/dashboard/summary', { params, signal })
  return data
}

export const getFlatIPAMInventory = async (params, signal) => {
  const { data } = await api.get('/ipam/inventory', { params, signal })
  return data
}

export const getGroupedIPAMInventory = async (params, signal) => {
  const { data } = await api.get('/ipam/inventory/grouped', { params, signal })
  return data
}

export const exportGroupedIPAMInventory = async (params, signal) =>
  api.get('/ipam/inventory/grouped/export', { params, signal, responseType: 'blob' })

export const clearIPAMField = async (id, field, expectedValue) => {
  const { data } = await api.post(`/ipam/inventory/${id}/clear-field`, { field, expected_value: expectedValue })
  return data
}

export const getFlatIPAMEntry = async (id, signal) => {
  const { data } = await api.get(`/ipam/inventory/${id}`, { signal })
  return data
}

export const getIPAMEntries = async (params = {}) => {
  // params can include: limit, offset, search, network_location, vlan, device_type, os_filter, sort_by, sort_order
  // React Query passes a QueryFunctionContext when this function is used
  // directly as queryFn. Only accept explicit API query parameters here.
  if (params && (Array.isArray(params.queryKey) || params.signal || params.client)) {
    params = {}
  }
  const { data } = await api.get('/ipam', { params })
  // Return entries array directly for backward compatibility (frontend does client-side filtering)
  // The full response also includes total, limit, offset if pagination is used
  return data.entries || data
}

export const getNetworkLocations = async () => {
  const { data } = await api.get('/ipam/locations')
  return data
}

// IPAM Location CRUD
export const getIPAMLocations = async () => {
  const { data } = await api.get('/ipam/locations/all')
  return data
}

export const createIPAMLocation = async (location) => {
  const { data } = await api.post('/ipam/locations', location)
  return data
}

export const updateIPAMLocation = async ({ id, ...updates }) => {
  const { data } = await api.put(`/ipam/locations/${id}`, updates)
  return data
}

export const deleteIPAMLocation = async (id) => {
  const { data } = await api.delete(`/ipam/locations/${id}`)
  return data
}

export const createIPAMEntry = async (entry) => {
  const { data } = await api.post('/ipam', entry)
  return data
}

export const updateIPAMEntry = async ({ id, ...updates }) => {
  const { data } = await api.put(`/ipam/${id}`, updates)
  return data
}

export const appendIPAMComment = async (entryId, comment) => {
  const { data } = await api.post(`/ipam/${entryId}/comments`, comment)
  return data
}

export const deleteIPAMEntry = async (id) => {
  const { data } = await api.delete(`/ipam/${id}`)
  return data
}

export const bulkDeleteIPAMEntries = async (ids) => {
  const { data } = await api.post('/ipam/bulk-delete', { ids })
  return data
}

export const expandIPAMSubnet = async (entry) => {
  const { data } = await api.post('/ipam/expand-subnet', entry)
  return data
}

export const deleteIPAMSubnet = async ({ entry_id, network, network_location }) => {
  const { data } = await api.post('/ipam/delete-subnet', { entry_id, network, network_location })
  return data
}

export const lookupIPInIPAM = async (ip) => {
  const { data } = await api.get(`/ipam/lookup-ip?ip=${encodeURIComponent(ip)}`)
  return data
}

export const lookupMACInIPAM = async (mac) => {
  const { data } = await api.get(`/ipam/lookup-mac?mac=${encodeURIComponent(mac)}`)
  return data
}

export const getIPAMMacVendor = async (mac, signal) => {
  const { data } = await api.get('/ipam/mac-vendor', {
    params: { mac },
    signal,
  })
  return data
}

export const getFirmwareDriftReport = async () => {
  const { data } = await api.get('/ipam/firmware-drift')
  return data
}

export const lookupIPsInIPAM = async (ips) => {
  const { data } = await api.post('/ipam/lookup-ips', { ips })
  return data
}

export const searchIPInDataSources = async (ip, timeRange = '7d') => {
  const { data } = await api.post('/ipam/ip-datasource-search', { ip, time_range: timeRange })
  return data
}

export const getContextualSuggestions = async (text, maxResults = 10, signal, missionId = null) => {
  const { data } = await api.get('/contextual-suggestions', {
    params: { text, max_results: maxResults, ...(missionId ? { mission_id: missionId } : {}) },
    signal,
  })
  return data
}

export const importIPAMExcel = async ({ file, network_location, apply = false, mode = 'insert_only' }) => {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('network_location', network_location)
  formData.append('mode', mode)
  // backend expects apply or dry_run as form fields
  if (apply) formData.append('apply', 'true')
  else formData.append('dry_run', 'true')

  const { data } = await api.post('/ipam/import', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

export const exportIPAMExcel = async (filters = {}) => {
  // Strip 'all' / empty values so backend uses unfiltered defaults
  const params = {}
  if (filters.search) params.search = filters.search
  if (filters.network_location && filters.network_location !== 'all') params.network_location = filters.network_location
  if (filters.vlan && filters.vlan !== 'all' && filters.vlan !== 'none') params.vlan = filters.vlan
  if (filters.device_type && filters.device_type !== 'all') params.device_type = filters.device_type
  if (filters.os_filter && filters.os_filter !== 'all') params.os_filter = filters.os_filter
  if (typeof filters.missing_owner === 'boolean') params.missing_owner = filters.missing_owner
  if (typeof filters.missing_location === 'boolean') params.missing_location = filters.missing_location
  if (filters.freshness_status && filters.freshness_status !== 'all') params.freshness_status = filters.freshness_status
  const response = await api.get('/ipam/export', {
    params,
    responseType: 'blob',
  })
  return response
}

// B2: IPAM statistics
export const getIPAMStats = async () => {
  const { data } = await api.get('/ipam/stats')
  return data
}

// A4: IPAM import history
export const getIPAMImportHistory = async (limit = 50) => {
  const { data } = await api.get('/ipam/import-history', { params: { limit } })
  return data.history || []
}

// B3: Quick-add paste entries
export const quickAddIPAMEntries = async (payload) => {
  const { data } = await api.post('/ipam/quick-add', payload)
  return data
}

// B4: Export with format param (CSV, JSON, XLSX)
export const exportIPAMEntries = async (filters = {}, format = 'xlsx') => {
  const params = { format }
  if (filters.search) params.search = filters.search
  if (filters.network_location && filters.network_location !== 'all') params.network_location = filters.network_location
  if (filters.vlan && filters.vlan !== 'all' && filters.vlan !== 'none') params.vlan = filters.vlan
  if (filters.device_type && filters.device_type !== 'all') params.device_type = filters.device_type
  if (filters.os_filter && filters.os_filter !== 'all') params.os_filter = filters.os_filter
  const response = await api.get('/ipam/export', { params, responseType: 'blob' })
  return response
}

// E2: Clone an IPAM entry
export const cloneIPAMEntry = async (id) => {
  const { data } = await api.post(`/ipam/${id}/clone`)
  return data
}

export const downloadIPAMTemplate = async ({ format = 'xlsx' } = {}) => {
  const response = await api.get('/ipam/import-template', {
    params: { format },
    responseType: 'blob',
  })
  return response
}

export const getAllDeviceInterfaces = async () => {
  const { data } = await api.get('/ipam/all-interfaces')
  return data
}

export const getDeviceInterfaces = async (entryId) => {
  const { data } = await api.get(`/ipam/${entryId}/interfaces`)
  return data
}

export const createDeviceInterface = async ({ entryId, ...iface }) => {
  const { data } = await api.post(`/ipam/${entryId}/interfaces`, iface)
  return data
}

export const updateDeviceInterface = async ({ ifaceId, ...updates }) => {
  const { data } = await api.put(`/ipam/interfaces/${ifaceId}`, updates)
  return data
}

export const deleteDeviceInterface = async (ifaceId) => {
  const { data } = await api.delete(`/ipam/interfaces/${ifaceId}`)
  return data
}

export const bulkUpdateIPAMEntries = async (updates, fillEmptyOnly = false) => {
  // updates should be an array of { id, changes: { field: value, ... } }
  const { data } = await api.post('/ipam/bulk-update', { updates, fill_empty_only: fillEmptyOnly })
  return data
}

// IPAM Discovery Operations
export const runIPAMDiscoveryScan = async ({ time_range = '7d', max_enrich = 100, scan_level = 'balanced' } = {}) => {
  // Enriches up to 500 IPs, each querying every enabled data source, so it outlasts the 60s default.
  const { data } = await api.post('/ipam/discovery/scan', { time_range, max_enrich, scan_level }, { timeout: 300000 })
  return data
}

export const ingestIPAMDhcpLeases = async ({ time_range = '7d', fill_hostnames = true } = {}) => {
  const { data } = await api.post('/ipam/dhcp/ingest', { time_range, fill_hostnames }, { timeout: 180000 })
  return data
}

export const listIPAMScanProfiles = async (enabled_only = false) => {
  const { data } = await api.get('/ipam/scans/profiles', { params: { enabled_only } })
  return data
}

export const createIPAMScanProfile = async (profile) => {
  const { data } = await api.post('/ipam/scans/profiles', profile)
  return data
}

export const getIPAMScanProfile = async (profileId) => {
  const { data } = await api.get(`/ipam/scans/profiles/${profileId}`)
  return data
}

export const updateIPAMScanProfile = async ({ profileId, ...updates }) => {
  const { data } = await api.put(`/ipam/scans/profiles/${profileId}`, updates)
  return data
}

export const deleteIPAMScanProfile = async (profileId) => {
  const { data } = await api.delete(`/ipam/scans/profiles/${profileId}`)
  return data
}

export const toggleIPAMScanProfile = async ({ profileId, enabled }) => {
  const endpoint = enabled ? `/ipam/scans/profiles/${profileId}/enable` : `/ipam/scans/profiles/${profileId}/disable`
  const { data } = await api.post(endpoint)
  return data
}

export const duplicateIPAMScanProfile = async (profileId) => {
  const { data } = await api.post(`/ipam/scans/profiles/${profileId}/duplicate`)
  return data
}

export const runIPAMActiveScan = async (payload) => {
  const sanitized = { ...payload }
  if (sanitized.include_device_ids && Array.isArray(sanitized.include_device_ids)) {
    sanitized.include_device_ids = sanitized.include_device_ids.filter(id => id !== null && id !== undefined && String(id).trim() !== '')
  }
  const { data } = await api.post('/ipam/scans/run', sanitized)
  return data
}

export const getIPAMScanJob = async (jobId) => {
  const { data } = await api.get(`/ipam/scans/jobs/${jobId}`)
  return data
}

export const cancelIPAMScanJob = async (jobId) => {
  const { data } = await api.post(`/ipam/scans/jobs/${jobId}/cancel`)
  return data
}

export const rerunIPAMScanJob = async (jobId) => {
  const { data } = await api.post(`/ipam/scans/jobs/${jobId}/rerun`)
  return data
}

export const getIPAMScanJobs = async ({ limit = 50, offset = 0, profile_id = null, status = null } = {}) => {
  const params = { limit, offset }
  if (profile_id !== null && profile_id !== undefined) params.profile_id = profile_id
  if (status) params.status = status
  const { data } = await api.get('/ipam/scans/jobs', { params })
  return data
}

export const getIPAMScanJobsCount = async ({ profile_id = null, status = null } = {}) => {
  const params = {}
  if (profile_id !== null && profile_id !== undefined) params.profile_id = profile_id
  if (status) params.status = status
  const { data } = await api.get('/ipam/scans/jobs-count', { params })
  return data
}

export const getIPAMScanJobResults = async (jobId, limit = 500) => {
  const { data } = await api.get(`/ipam/scans/jobs/${jobId}/results`, { params: { limit } })
  return data
}

export const getIPAMScanResultsQueue = async ({ review_status = null, limit = 100, ipam_entry_id = null } = {}) => {
  const params = { limit }
  if (review_status) params.review_status = review_status
  if (ipam_entry_id !== null && ipam_entry_id !== undefined) params.ipam_entry_id = ipam_entry_id
  const { data } = await api.get('/ipam/scans/results', { params })
  return data
}

export const approveIPAMScanResult = async (input) => {
  const { resultId, fields } = typeof input === 'object' ? input : { resultId: input }
  const { data } = await api.post(`/ipam/scans/results/${resultId}/approve`, { fields })
  return data
}

export const rejectIPAMScanResult = async (resultId) => {
  const { data } = await api.post(`/ipam/scans/results/${resultId}/reject`)
  return data
}

// Approve/reject many pending scan results in a single round-trip. Returns
// { succeeded, failed, succeeded_count, failed_count } so callers can surface
// partial failures.
export const batchReviewIPAMScanResults = async ({ resultIds, action }) => {
  const { data } = await api.post('/ipam/scans/results/batch-review', {
    result_ids: resultIds,
    action,
  })
  return data
}

export const promoteIPAMScanResult = async ({ resultId, ...payload }) => {
  const { data } = await api.post(`/ipam/scans/results/${resultId}/promote`, payload)
  return data
}

// IPAM credential vault — secrets are write-only, never returned by the API.
export const listIPAMCredentials = async () => {
  const { data } = await api.get('/ipam/credentials')
  return data
}

export const createIPAMCredential = async (payload) => {
  const { data } = await api.post('/ipam/credentials', payload)
  return data
}

export const updateIPAMCredential = async ({ credentialId, ...payload }) => {
  const { data } = await api.put(`/ipam/credentials/${credentialId}`, payload)
  return data
}

export const deleteIPAMCredential = async (credentialId) => {
  const { data } = await api.delete(`/ipam/credentials/${credentialId}`)
  return data
}

export const getIPAMCredentialDevices = async (credentialId) => {
  const { data } = await api.get(`/ipam/credentials/${credentialId}/devices`)
  return data
}

// IPAM managed devices — config pull targets
export const listIPAMDeviceCandidates = async (status = 'new') => {
  const { data } = await api.get('/ipam/device-candidates', { params: { status } })
  return data
}

export const dismissIPAMDeviceCandidate = async (candidateId) => {
  const { data } = await api.post(`/ipam/device-candidates/${candidateId}/dismiss`)
  return data
}

export const listIPAMDeviceSubnetSuggestions = async (status = 'pending') => {
  const { data } = await api.get('/ipam/device-subnet-suggestions', { params: { status } })
  return data
}

export const reviewIPAMDeviceSubnetSuggestion = async ({ suggestionId, action, target_subnet_id }) => {
  const { data } = await api.post(`/ipam/device-subnet-suggestions/${suggestionId}/${action}`, target_subnet_id ? { target_subnet_id } : {})
  return data
}

export const listIPAMManagedDevices = async () => {
  const { data } = await api.get('/ipam/managed-devices')
  return data
}

export const listIPAMDevicePlatforms = async () => {
  const { data } = await api.get('/ipam/managed-devices/platforms')
  return data
}

export const createIPAMManagedDevice = async (payload) => {
  const { data } = await api.post('/ipam/managed-devices', payload)
  return data
}

export const updateIPAMManagedDevice = async ({ deviceId, ...payload }) => {
  const { data } = await api.put(`/ipam/managed-devices/${deviceId}`, payload)
  return data
}

export const deleteIPAMManagedDevice = async (deviceId) => {
  const { data } = await api.delete(`/ipam/managed-devices/${deviceId}`)
  return data
}

export const testIPAMManagedDevice = async (deviceId) => {
  const { data } = await api.post(`/ipam/managed-devices/${deviceId}/test`)
  return data
}

export const pullIPAMManagedDevice = async (deviceId) => {
  // Config pull opens a real session and runs several commands.
  const { data } = await api.post(`/ipam/managed-devices/${deviceId}/pull`, {}, { timeout: 180000 })
  return data
}

export const getIPAMManagedDeviceSnapshots = async (deviceId) => {
  const { data } = await api.get(`/ipam/managed-devices/${deviceId}/snapshots`)
  return data
}

export const diffIPAMManagedDeviceSnapshots = async ({ snapshotId, compareTo }) => {
  const { data } = await api.get(`/ipam/managed-devices/snapshots/${snapshotId}/diff`, {
    params: { compare_to: compareTo },
  })
  return data
}

export const getIPAMDiscoveries = async (params = {}) => {
  const { data } = await api.get('/ipam/discovery', { params })
  return data
}

export const getIPAMDiscoveryStats = async () => {
  const { data } = await api.get('/ipam/discovery/stats')
  return data
}

export const acceptIPAMDiscovery = async ({ id, ...overrides }) => {
  const { data } = await api.post(`/ipam/discovery/${id}/accept`, overrides)
  return data
}

export const dismissIPAMDiscovery = async (id, reason = null) => {
  const { data } = await api.post(`/ipam/discovery/${id}/dismiss`, { reason })
  return data
}

export const bulkAcceptIPAMDiscoveries = async ({ ids, network_location, review_versions }) => {
  const { data } = await api.post('/ipam/discovery/bulk-accept', { ids, network_location, review_versions })
  return data
}

export const bulkDismissIPAMDiscoveries = async (ids) => {
  const { data } = await api.post('/ipam/discovery/bulk-dismiss', { ids })
  return data
}

export const clearIPAMDiscoveries = async (status = 'dismissed') => {
  const { data } = await api.delete(`/ipam/discovery/clear?status=${status}`)
  return data
}

export const reEnrichIPAMDiscovery = async (id, time_range = '7d') => {
  const { data } = await api.post(`/ipam/discovery/${id}/re-enrich`, { time_range })
  return data
}

export const aiClassifyIPAMDiscovery = async (id) => {
  const { data } = await api.post(`/ipam/discovery/${id}/ai-classify`, {})
  return data
}

export const exportIPAMDiscoveriesCSV = async (status = null) => {
  const params = status ? { status } : {}
  const response = await api.get('/ipam/discovery/export', { params, responseType: 'blob' })
  return response.data
}

export const getIPAMTopology = async ({ time_range = '7d', max_nodes = 500, timeout = 120, start = null, end = null, scan_level = 'balanced' } = {}) => {
  const params = { time_range, max_nodes, timeout, scan_level }
  if (start && end) { params.start = start; params.end = end }
  const { data } = await api.get('/ipam/topology', {
    params,
    timeout: (timeout + 30) * 1000,
  })
  return data
}

export const expandIPAMTopology = async ({ seed_ip, time_range = '7d', max_neighbors = 50, start = null, end = null, time_filter = true } = {}) => {
  const params = { seed_ip, time_range, max_neighbors, time_filter }
  if (start && end) { params.start = start; params.end = end }
  const { data } = await api.get('/ipam/topology/expand', { params, timeout: 45000 })
  return data
}

export const getIPAMTopologyLayer = async (layer, { time_range = '7d', ...config } = {}) => {
  const { data } = await api.get('/ipam/topology/layers', {
    ...config,
    params: { ...config.params, layer, time_range },
  })
  return data
}

export const getLatestTopology = async (timeRange) => {
  const { data } = await api.get('/ipam/topology/latest', { params: { time_range: timeRange } })
  return data
}

export const getIPAMPairDetail = async ({ source_ip, target_ip, time_range = '7d' }) => {
  const { data } = await api.get('/ipam/topology/pair-detail', {
    params: { source_ip, target_ip, time_range },
    timeout: 90000,
  })
  return data
}

export const getIPAMTopologyEvents = async ({ source_ip, target_ip, time_range = '7d', port = null, limit = 50 }) => {
  const params = { source_ip, target_ip, time_range, limit }
  if (port !== null && port !== undefined && port !== '') params.port = port
  const { data } = await api.get('/ipam/topology/events', { params, timeout: 30000 })
  return data
}

export const getIPAMTopologyFileActivity = async ({ ip, time_range = '7d', limit = 50 }) => {
  const { data } = await api.get('/ipam/topology/file-activity', {
    params: { ip, time_range, limit }, timeout: 30000,
  })
  return data
}

export const checkTopologyNewData = async (timeRange, since) => {
  const { data } = await api.get('/ipam/topology/has-new-data', { params: { time_range: timeRange, since } })
  return data
}

export const getTopologyExternalPeers = async (ip, { time_range = '7d', limit = 200 } = {}) => {
  const { data } = await api.get('/ipam/topology/external-peers', {
    params: { ip, time_range, limit },
  })
  return data
}

export const getIPAMMacAddresses = async (limit = 500) => {
  const { data } = await api.get('/ipam/mac-addresses', { params: { limit } })
  return data
}

export const getTopologySnapshots = async (limit = 20) => {
  const { data } = await api.get('/ipam/topology/snapshots', { params: { limit } })
  return data
}

export const getTopologySnapshot = async (snapshotId) => {
  const { data } = await api.get(`/ipam/topology/snapshots/${snapshotId}`)
  return data
}

export const compareTopologySnapshots = async (snapshotId1, snapshotId2) => {
  const { data } = await api.post('/ipam/topology/snapshots/compare', {
    snapshot_id_1: snapshotId1,
    snapshot_id_2: snapshotId2,
  })
  return data
}

// Database Operations
export const getDatabaseHealth = async () => {
  const { data } = await api.get('/database/health')
  return data
}

export const exportDatabase = async () => {
  // Verify authentication/admin access before triggering download
  await api.get('/database/health')
  // Use native browser download instead of XHR blob to handle large database dumps
  // (XHR cannot reliably buffer 100MB+ decompressed gzip responses)
  const a = document.createElement('a')
  a.href = '/api/database/export'
  a.download = '' // Server provides filename via Content-Disposition header
  a.style.display = 'none'
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
}

export const previewBackup = async (file) => {
  const formData = new FormData()
  formData.append('file', file)
  const { data } = await api.post('/database/preview', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 900000, // 15 minutes for large backup files
  })
  return data
}

export const importDatabase = async (file, mode = 'replace', mergeUsersByEmail = false, allowMissingBackup = false) => {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('mode', mode)
  formData.append('merge_users_by_email', mergeUsersByEmail.toString())
  formData.append('allow_missing_backup', allowMissingBackup.toString())
  const { data } = await api.post('/database/import', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 1800000, // 30 minutes for large database imports
  })
  return data
}

export const remoteImportDatabase = async ({ remoteUrl, email, password, mode = 'merge', mergeUsersByEmail = false, verifyTls = true, allowPrivateRemoteImport = false, allowMissingBackup = false, selectedCategories = null, dryRun = false }) => {
  const payload = {
    remote_url: remoteUrl,
    email,
    password,
    mode,
    merge_users_by_email: mergeUsersByEmail,
    verify_tls: verifyTls,
    allow_private_remote_import: allowPrivateRemoteImport,
    allow_missing_backup: allowMissingBackup,
    dry_run: dryRun,
  }
  if (selectedCategories && selectedCategories.length > 0) {
    payload.selected_categories = selectedCategories
  }
  const { data } = await api.post('/database/remote-import', payload, {
    timeout: 1800000, // 30 minutes
  })
  return data
}

export const testRemoteConnection = async ({ remoteUrl, email, password, verifyTls = true }) => {
  const { data } = await api.post('/database/remote-test', {
    remote_url: remoteUrl,
    email,
    password,
    verify_tls: verifyTls,
  }, {
    timeout: 20000,
  })
  return data
}

export const getImportCategories = async () => {
  const { data } = await api.get('/database/import-categories')
  return data
}

export const getImportHistory = async () => {
  const { data } = await api.get('/database/import-history')
  return data
}

export const getImportProgress = async () => {
  const { data } = await api.get('/database/import/progress', {
    timeout: 5000, // Short timeout for polling
  })
  return data
}

export const clearDatabase = async ({ email, password }) => {
  const formData = new FormData()
  formData.append('email', email)
  formData.append('password', password)
  const { data } = await api.post('/database/clear', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

// Admin - Session Settings
export const getGlobalSessionTimeout = async () => {
  const { data } = await api.get('/admin/global-session-timeout')
  return data
}

export const setGlobalSessionTimeout = async (timeoutMs) => {
  const { data } = await api.put('/admin/global-session-timeout', { timeout: timeoutMs })
  return data
}

export const getActiveSessions = async () => {
  const { data } = await api.get('/admin/active-sessions')
  return data
}

export const forceKillSession = async (sessionId) => {
  const { data } = await api.delete(`/admin/active-sessions/${sessionId}`)
  return data
}

// Admin - IPAM Discovery Permission Configuration
export const getIPAMDiscoveryPermissionConfig = async () => {
  const { data } = await api.get('/admin/ipam/discovery-permissions')
  return data
}

export const setIPAMDiscoveryPermissionConfig = async ({ role_permissions, team_permissions, user_permissions }) => {
  const { data } = await api.put('/admin/ipam/discovery-permissions', {
    role_permissions,
    team_permissions,
    user_permissions,
  })
  return data
}

// Admin - User Management
export const getPendingRegistrations = async () => {
  const { data } = await api.get('/auth/pending-registrations')
  return data
}

export const approveRegistration = async (id) => {
  const { data } = await api.post(`/auth/approve-registration/${id}`)
  return data
}

export const rejectRegistration = async (id, reason = null) => {
  const formData = new FormData()
  if (reason) {
    formData.append('reason', reason)
  }
  const { data } = await api.post(`/auth/reject-registration/${id}`, formData)
  return data
}

export const deactivateAnalyst = async (id, reason = null) => {
  const params = new URLSearchParams()
  if (reason) params.append('reason', reason)
  const { data } = await api.delete(`/analysts/${id}?${params.toString()}`)
  return data
}

export const hardDeleteAnalyst = async (id, { reason = null, transferToAnalystId = null } = {}) => {
  const params = new URLSearchParams()
  params.append('hard_delete', 'true')
  if (reason) params.append('reason', reason)
  if (transferToAnalystId) params.append('transfer_to_analyst_id', transferToAnalystId)
  const { data } = await api.delete(`/analysts/${id}?${params.toString()}`)
  return data
}

export const getAnalystInvestigationCount = async (id) => {
  const { data } = await api.get(`/analysts/${id}/investigation-count`)
  return data.count
}

export const getAnalystActionHistory = async (id) => {
  const { data } = await api.get(`/analysts/${id}/action-history`)
  return data.actions
}

// Detection Engineering
export const getSecurityRule = async (id) => {
  const { data } = await api.get(`/rules/${id}`)
  return data
}

export const getSecurityRulesAnalytics = async () => {
  const { data } = await api.get('/rules/analytics')
  return data
}

export const linkRuleToInvestigation = async ({ ruleId, investigationId, linkType, notes }) => {
  const { data } = await api.post(`/rules/${ruleId}/investigations`, {
    investigation_id: investigationId,
    link_type: linkType,
    notes
  })
  return data
}

export const deleteRuleCorrelation = async (correlationId) => {
  const { data } = await api.delete(`/rule-correlations/${correlationId}`)
  return data
}

export const getInvestigationRules = async (investigationId) => {
  const { data } = await api.get(`/investigations/${investigationId}/rules`)
  return data
}

// Rule Repository API
export const getRuleRepositories = async () => {
  const { data } = await api.get('/rule-repositories')
  return data
}

export const createRuleRepository = async (repoData) => {
  const { data } = await api.post('/rule-repositories', repoData)
  return data
}

export const updateRuleRepository = async (repoId, repoData) => {
  const { data } = await api.put(`/rule-repositories/${repoId}`, repoData)
  return data
}

export const deleteRuleRepository = async (repoId, deleteRules = false) => {
  const { data } = await api.delete(`/rule-repositories/${repoId}`, { params: { delete_rules: deleteRules } })
  return data
}

export const syncRuleRepository = async (repoId) => {
  const { data } = await api.post(`/rule-repositories/${repoId}/sync`)
  return data
}

export const getSyncHistory = async (repoId, limit = 20) => {
  const { data } = await api.get(`/rule-repositories/${repoId}/sync-history`, { params: { limit } })
  return data
}

export const bulkDeleteRules = async (ruleIds) => {
  const { data } = await api.post('/rules/bulk-delete', { rule_ids: ruleIds })
  return data
}

export const deleteAllRules = async (filters = {}) => {
  const { data } = await api.post('/rules/delete-all', { ...filters, confirm: true })
  return data
}

// Rule Duplicate Detection
export const getRuleDuplicates = async (threshold = 0.85, limit = 100) => {
  const { data } = await api.get('/rules/duplicates', { params: { threshold, limit } })
  return data
}

export const mergeRuleDuplicates = async (keepId, removeIds) => {
  const { data } = await api.post('/rules/merge-duplicates', { keep_id: keepId, remove_ids: removeIds })
  return data
}

export const previewRepositoryRules = async (url, branch = 'main', pathFilter = '', ruleType = null, authToken = null, repoType = 'github') => {
  const body = { url, branch, repo_type: repoType }
  if (pathFilter) body.path_filter = pathFilter
  if (ruleType) body.rule_type = ruleType
  if (authToken) body.auth_token = authToken
  
  const { data } = await api.post('/rule-repositories/preview', body)
  return data
}

// ─── Correlation & Visualization APIs ────────────────────────────────────────

export const getIOCCorrelations = async () => {
  const { data } = await api.get('/correlations/iocs')
  return data
}

export const getCampaignClusters = async () => {
  const { data } = await api.get('/correlations/campaigns')
  return data
}

export const getAssetRiskDashboard = async () => {
  const { data } = await api.get('/correlations/assets')
  return data
}

export const getCorrelationAnalytics = async () => {
  const { data } = await api.get('/correlations/analytics')
  return data
}

export const getMitreHeatmap = async () => {
  const { data } = await api.get('/correlations/mitre-heatmap')
  return data
}

export const getRuleEffectiveness = async () => {
  const { data } = await api.get('/correlations/rule-effectiveness')
  return data
}

export const getCorrelationReport = async (params = {}) => {
  const { data } = await api.get('/correlations/report', { params })
  return data
}

export const exportCorrelationReport = async (params = {}) => {
  const response = await api.get('/correlations/report/export', {
    params,
    responseType: 'blob'
  })
  return response
}

export const getSuggestedRulesForInvestigation = async (investigationId) => {
  const { data } = await api.get(`/investigations/${investigationId}/suggested-rules`)
  return data
}

// --- Elasticsearch Admin API ---

export const getElasticsearchConfig = async () => {
  const { data } = await api.get('/admin/elasticsearch')
  return data
}

export const saveElasticsearchConfig = async (config) => {
  const { data } = await api.post('/admin/elasticsearch', config)
  return data
}

export const deleteElasticsearchConfig = async () => {
  const { data } = await api.delete('/admin/elasticsearch')
  return data
}

export const testElasticsearchConnection = async (config) => {
  const { data } = await api.post('/admin/elasticsearch/test', config)
  return data
}

// --- External Data Sources Admin API ---

export const listDataSources = async (enabledOnly = false) => {
  const { data } = await api.get('/admin/data-sources', { params: { enabled_only: enabledOnly } })
  return data
}

export const getDataSource = async (sourceId) => {
  const { data } = await api.get(`/admin/data-sources/${sourceId}`)
  return data
}

export const createDataSource = async (sourceData) => {
  const { data } = await api.post('/admin/data-sources', sourceData)
  return data
}

export const updateDataSource = async (sourceId, sourceData) => {
  const { data } = await api.put(`/admin/data-sources/${sourceId}`, sourceData)
  return data
}

export const deleteDataSource = async (sourceId) => {
  const { data } = await api.delete(`/admin/data-sources/${sourceId}`)
  return data
}

export const testDataSource = async (sourceId, config) => {
  const { data } = await api.post(`/admin/data-sources/${sourceId}/test`, config)
  return data
}

export const testDataSourceAdhoc = async (config) => {
  const { data } = await api.post('/admin/data-sources/test', config)
  return data
}

export const discoverDataSourceSchema = async (sourceId) => {
  const { data } = await api.post(`/admin/data-sources/${sourceId}/discover`)
  return data
}

export const previewDataSource = async (sourceId, query) => {
  const { data } = await api.post(`/admin/data-sources/${sourceId}/preview`, { query })
  return data
}

export const testAllDataSources = async () => {
  const { data } = await api.post('/admin/data-sources/test-all')
  return data
}

export const listTrustedDataSourceTargets = async () => {
  const { data } = await api.get('/admin/data-source-trusted-targets')
  return data
}

export const evaluateDataSourceTarget = async (host) => {
  const { data } = await api.post('/admin/data-sources/trusted-targets/evaluate', { host })
  return data
}

export const createTrustedDataSourceTarget = async (target) => {
  const { data } = await api.post('/admin/data-source-trusted-targets', target)
  return data
}

export const updateTrustedDataSourceTarget = async (targetId, target) => {
  const { data } = await api.put(`/admin/data-source-trusted-targets/${targetId}`, target)
  return data
}

export const deleteTrustedDataSourceTarget = async (targetId) => {
  const { data } = await api.delete(`/admin/data-source-trusted-targets/${targetId}`)
  return data
}

// --- INTEL SUPPORT REQUESTS ---

export const listIntelRequests = async (filters = {}) => {
  const params = new URLSearchParams()
  Object.entries(filters).forEach(([k, v]) => { if (v) params.append(k, v) })
  const { data } = await api.get(`/intel-requests?${params}`)
  return data
}

export const getIntelRequest = async (id) => {
  const { data } = await api.get(`/intel-requests/${id}`)
  return data
}

export const createIntelRequest = async (payload) => {
  const { data } = await api.post('/intel-requests', payload)
  return data
}

export const updateIntelRequest = async (id, payload) => {
  const { data } = await api.put(`/intel-requests/${id}`, payload)
  return data
}

export const deleteIntelRequest = async (id) => {
  const { data } = await api.delete(`/intel-requests/${id}`)
  return data
}

export const getIntelRequestStats = async ({ missionId } = {}) => {
  const { data } = await api.get('/intel-requests/stats', { params: missionId ? { mission_id: missionId } : {} })
  return data
}

export const getIntelRequestComments = async (requestId) => {
  const { data } = await api.get(`/intel-requests/${requestId}/comments`)
  return data
}

export const addIntelRequestComment = async (requestId, payload) => {
  const { data } = await api.post(`/intel-requests/${requestId}/comments`, payload)
  return data
}

export const getIntelRequestAttachments = async (requestId) => {
  const { data } = await api.get(`/intel-requests/${requestId}/attachments`)
  return data
}

export const uploadIntelRequestAttachment = async (requestId, file, description) => {
  const formData = new FormData()
  formData.append('file', file)
  if (description) formData.append('description', description)
  const { data } = await api.post(`/intel-requests/${requestId}/attachments`, formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

export const downloadIntelRequestAttachment = async (attachmentId) => {
  const response = await api.get(`/intel-request-attachments/${attachmentId}/download`, {
    responseType: 'blob',
  })
  return response
}

export const previewIntelRequestAttachmentBlob = async (attachmentId) => {
  const response = await api.get(`/intel-request-attachments/${attachmentId}/preview`, {
    responseType: 'blob',
  })
  return response
}

export const previewIntelRequestAttachment = (attachmentId) => {
  return `${api.defaults.baseURL}/intel-request-attachments/${attachmentId}/preview`
}

export const deleteIntelRequestComment = async (commentId) => {
  const { data } = await api.delete(`/intel-request-comments/${commentId}`)
  return data
}

export const deleteIntelRequestAttachment = async (attachmentId) => {
  const { data } = await api.delete(`/intel-request-attachments/${attachmentId}`)
  return data
}

export const getInvestigationIntelRequests = async (investigationId, missionId) => {
  const { data } = await api.get(`/investigations/${investigationId}/intel-requests`, {
    params: missionId ? { mission_id: missionId } : {},
  })
  return data
}

// --- METIS AI (LLM) API ---

export const getAIEnabled = async () => {
  const { data } = await api.get('/ai/enabled')
  return data
}

export const setAIEnabled = async (enabled) => {
  const { data } = await api.put('/ai/enabled', { ai_enabled: enabled })
  return data
}

export const getAIHealth = async () => {
  const { data } = await api.get('/ai/health')
  return data
}

export const getAIModels = async () => {
  const { data } = await api.get('/ai/models')
  return data
}

export const getAIProviderConfig = async () => {
  const { data } = await api.get('/ai/provider')
  return data
}

export const switchAIProvider = async ({ provider, apiKey = '', baseUrl = '', model = '' }) => {
  const formData = new FormData()
  formData.append('provider', provider)
  if (apiKey) formData.append('api_key', apiKey)
  if (baseUrl) formData.append('base_url', baseUrl)
  if (model) formData.append('model', model)
  const { data } = await api.post('/ai/provider', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

export const testAIProvider = async ({ provider, apiKey = '', baseUrl = '', model = '' }) => {
  const formData = new FormData()
  formData.append('provider', provider)
  if (apiKey) formData.append('api_key', apiKey)
  if (baseUrl) formData.append('base_url', baseUrl)
  if (model) formData.append('model', model)
  const { data } = await api.post('/ai/provider/test', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 30000, // 30s for test
  })
  return data
}

const aiMissionParams = (missionId) => missionId ? { mission_id: missionId } : {}

const aiMissionUrl = (url, missionId) => {
  if (!missionId) return url
  const [path, hash = ''] = url.split('#', 2)
  const separator = path.includes('?') ? '&' : '?'
  return `${path}${separator}mission_id=${encodeURIComponent(missionId)}${hash ? `#${hash}` : ''}`
}

export const aiInvestigationChat = async (investigationId, message, conversationHistory = [], model = null, confirmation = null, missionId = null) => {
  const url = investigationId ? `/investigations/${investigationId}/ai/chat` : '/ai/chat'
  const { data } = await api.post(url, {
    message,
    conversation_history: conversationHistory,
    model,
    ...(confirmation ? { resume_state: confirmation.resumeState, approved: confirmation.approved } : {}),
  }, { timeout: 180000, params: aiMissionParams(missionId) }) // 3 min
  return data
}

// Executive Summary — AI-generated leadership report
export const generateExecutiveSummary = async (days = 1, model = '') => {
  const formData = new FormData()
  formData.append('days', days.toString())
  if (model) formData.append('model', model)
  const { data } = await api.post('/ai/executive-summary', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 180000, // 3 min — AI summarization can be slow
  })
  return data
}

// B4 — stored executive summary digests + recurring schedule config
export const getExecutiveSummaryHistory = async (limit = 20, offset = 0) => {
  const { data } = await api.get('/ai/executive-summary/history', { params: { limit, offset } })
  return data
}

export const getExecutiveSummaryDigestSchedule = async () => {
  const { data } = await api.get('/ai/executive-summary/schedule')
  return data
}

export const setExecutiveSummaryDigestSchedule = async ({ enabled, frequency, days }) => {
  const { data } = await api.put('/ai/executive-summary/schedule', { enabled, frequency, days })
  return data
}

// B2 — "Find Related Investigations" campaign-clustering panel (direct tool call, no LLM)
export const getAICampaignClusters = async () => {
  const { data } = await api.get('/dashboard/ai/campaign-clusters')
  return data
}

// B3 — "Analyze for C2 Beaconing" panel (direct tool call, no LLM)
export const getBeaconingCandidates = async ({ ipAddress = '', timeRange = '7d', minConfidence = 0.5, limit = 25 } = {}) => {
  const { data } = await api.get('/dashboard/ai/beaconing-candidates', {
    params: {
      ip_address: ipAddress || undefined,
      time_range: timeRange,
      min_confidence: minConfidence,
      limit,
    },
  })
  return data
}

/**
 * Streaming AI chat — returns an EventSource-like interface.
 * Events: tool_call, tool_result, token, done, error
 * Pass an AbortSignal to cancel the stream on unmount / new send.
 */
export const aiChatStream = async (url, { message, conversationHistory = [], model = null, signal = null, confirmation = null, missionId = null }, onEvent) => {
  // fetch() bypasses axios, so we must echo the CSRF cookie into the header ourselves.
  const csrf = document.cookie
    .split('; ')
    .find(c => c.startsWith('csrf_token='))
    ?.split('=')[1]
  const headers = { 'Content-Type': 'application/json' }
  if (csrf) headers['X-CSRF-Token'] = decodeURIComponent(csrf)

  const resp = await fetch(`/api${aiMissionUrl(url, missionId)}`, {
    method: 'POST',
    headers,
    credentials: 'include',
    signal,
    body: JSON.stringify({
      message,
      conversation_history: conversationHistory,
      model,
      ...(confirmation ? { resume_state: confirmation.resumeState, approved: confirmation.approved } : {}),
    }),
  })

  if (!resp.ok) {
    // Handle 401 same as axios interceptor
    if (resp.status === 401) {
      window.dispatchEvent(new CustomEvent('auth:unauthorized'))
    }
    const err = await resp.json().catch(() => ({ detail: resp.statusText }))
    const failure = new Error(typeof err.detail === 'string' && err.detail ? err.detail : `HTTP ${resp.status}`)
    failure.status = resp.status
    throw failure
  }

  const reader = resp.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''

  while (true) {
    const { value, done } = await reader.read()
    if (done) break

    buffer += decoder.decode(value, { stream: true })
    const lines = buffer.split('\n')
    buffer = lines.pop() || '' // keep incomplete line in buffer

    let eventType = null
    for (const line of lines) {
      if (line.startsWith('event: ')) {
        eventType = line.slice(7).trim()
      } else if (line.startsWith('data: ') && eventType) {
        try {
          const data = JSON.parse(line.slice(6))
          onEvent(eventType, data)
        } catch { /* skip malformed */ }
        eventType = null
      }
    }
  }
}

// One place that turns an AI request failure into text the user can act on.
export const describeAIError = (err) => {
  const status = err?.response?.status ?? err?.status
  const rawDetail = err?.response?.data?.detail ?? (err?.status ? err?.message : null)
  const detail = typeof rawDetail === 'string' && rawDetail && !/^HTTP \d+$/.test(rawDetail) ? rawDetail : null
  if (status === 429) return detail || 'AI rate limit reached. Wait a few minutes before sending another request.'
  if (status === 503) return detail || 'AI is not available right now. An administrator can check Admin Settings → AI Assistant.'
  if (status === 504 || err?.code === 'ECONNABORTED') return detail || 'The AI provider took too long to respond. Try again, or ask a narrower question.'
  if (status === 403) return detail || 'You do not have permission to use this AI feature.'
  if (status === 401) return 'Your session has expired. Sign in again.'
  if (!status && (err?.message === 'Network Error' || err?.name === 'TypeError')) {
    return 'Could not reach METIS. Check your connection and try again.'
  }
  return detail || 'The AI request failed. Try again.'
}

// Ask for a refreshed triage briefing; it is generated in the background and
// posted to the case as a new AI comment.
export const refreshAITriage = async (investigationId, missionId = null) => {
  const { data } = await api.post(`/investigations/${investigationId}/ai/triage`, undefined, { params: aiMissionParams(missionId) })
  return data
}

// Draft a closing summary for review. Nothing is saved by this call.
export const aiDraftClosingSummary = async (investigationId, missionId = null) => {
  const { data } = await api.post(`/investigations/${investigationId}/ai/closing-summary`, {}, { timeout: 180000, params: aiMissionParams(missionId) })
  return data
}

export const getAIJobs = async (limit = 25) => {
  const { data } = await api.get('/ai/jobs', { params: { limit } })
  return data
}

export const getRuleTuningCandidates = async () => {
  const { data } = await api.get('/rule-tuning-candidates')
  return data
}

// --- Security Onion (read-only lookups; no AI required) ---

export const getSecurityOnionSources = async () => {
  const { data } = await api.get('/security-onion/sources')
  return data
}

export const getSecurityOnionStatus = async (sourceId) => {
  const { data } = await api.get('/security-onion/status', { params: { source_id: sourceId } })
  return data
}

export const getInvestigationSecurityOnion = async (investigationId, timeRange = '7d', sourceId) => {
  const { data } = await api.get(`/investigations/${investigationId}/security-onion`, { params: { time_range: timeRange, source_id: sourceId } })
  return data
}

export const getSecurityOnionHost = async (ip, timeRange = '7d', sourceId) => {
  const { data } = await api.get('/security-onion/host', { params: { ip, time_range: timeRange, source_id: sourceId } })
  return data
}

export const getSecurityOnionDomain = async (name, timeRange = '7d', sourceId) => {
  const { data } = await api.get('/security-onion/domain', { params: { name, time_range: timeRange, source_id: sourceId } })
  return data
}

export const getSecurityOnionConnections = async (ipA, ipB, timeRange = '7d', sourceId) => {
  const { data } = await api.get('/security-onion/connections', { params: { ip_a: ipA, ip_b: ipB, time_range: timeRange, source_id: sourceId } })
  return data
}

// --- Editable AI prompts (admin) ---

export const getAIPrompts = async () => {
  const { data } = await api.get('/ai/prompts')
  return data
}

export const testAIPrompt = async (key, text) => {
  const { data } = await api.post(`/ai/prompts/${key}/test`, { text }, { timeout: 180000 })
  return data
}

export const saveAIPrompt = async (key, text) => {
  const { data } = await api.put(`/ai/prompts/${key}`, { text })
  return data
}

export const resetAIPrompt = async (key) => {
  const { data } = await api.post(`/ai/prompts/${key}/reset`)
  return data
}

export const getAIPromptVersions = async (key) => {
  const { data } = await api.get(`/ai/prompts/${key}/versions`)
  return data
}

export const aiGlobalChat = async (message, conversationHistory = [], model = null, confirmation = null, missionId = null) => {
  const { data } = await api.post('/ai/chat', {
    message,
    conversation_history: conversationHistory,
    model,
    ...(confirmation ? { resume_state: confirmation.resumeState, approved: confirmation.approved } : {}),
  }, { timeout: 180000, params: aiMissionParams(missionId) })
  return data
}

export const aiInvestigationBriefing = async (investigationId, model = null, missionId = null) => {
  const { data } = await api.post(
    `/investigations/${investigationId}/ai/briefing`,
    {},
    { timeout: 300000, params: { ...(model ? { model } : {}), ...aiMissionParams(missionId) } } // 5 min — briefings do many tool calls
  )
  return data
}

export const aiFieldDraft = async (investigationId, fieldName, model = null, feedback = null, missionId = null) => {
  const { data } = await api.post(
    `/investigations/${investigationId}/ai/field-draft`,
    { field_name: fieldName, model, feedback },
    { timeout: 180000, params: aiMissionParams(missionId) }
  )
  return data
}

export const getInvestigationAIChatHistory = async (investigationId, limit = 50, offset = 0, missionId = null) => {
  const { data } = await api.get(`/investigations/${investigationId}/ai/chat/history`, {
    params: { limit, offset, ...aiMissionParams(missionId) },
  })
  return data
}

export const getGlobalAIChatHistory = async (limit = 50, offset = 0, missionId = null) => {
  const { data } = await api.get('/ai/chat/history', { params: { limit, offset, ...aiMissionParams(missionId) } })
  return data
}

/**
 * Generic SSE reader for form-encoded POST endpoints (briefing/stream,
 * executive-summary/stream). Events: status, done, error.
 */
export const aiSSEFormPost = async (url, formFields = {}, onEvent, signal = null, missionId = null) => {
  const csrf = document.cookie
    .split('; ')
    .find(c => c.startsWith('csrf_token='))
    ?.split('=')[1]
  const formData = new FormData()
  Object.entries(formFields).forEach(([k, v]) => {
    if (v !== null && v !== undefined) formData.append(k, v)
  })
  const headers = {}
  if (csrf) headers['X-CSRF-Token'] = decodeURIComponent(csrf)

  const resp = await fetch(`/api${aiMissionUrl(url, missionId)}`, {
    method: 'POST',
    headers,
    credentials: 'include',
    signal,
    body: formData,
  })

  if (!resp.ok) {
    if (resp.status === 401) {
      window.dispatchEvent(new CustomEvent('auth:unauthorized'))
    }
    const err = await resp.json().catch(() => ({ detail: resp.statusText }))
    throw new Error(err.detail || `HTTP ${resp.status}`)
  }

  const reader = resp.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''

  while (true) {
    const { value, done } = await reader.read()
    if (done) break

    buffer += decoder.decode(value, { stream: true })
    const lines = buffer.split('\n')
    buffer = lines.pop() || ''

    let eventType = null
    for (const line of lines) {
      if (line.startsWith('event: ')) {
        eventType = line.slice(7).trim()
      } else if (line.startsWith('data: ') && eventType) {
        try {
          const data = JSON.parse(line.slice(6))
          onEvent(eventType, data)
        } catch { /* skip malformed */ }
        eventType = null
      }
    }
  }
}

export const aiAnalyzeImage = async (attachmentId, question = null) => {
  const { data } = await api.post(
    `/attachments/${attachmentId}/ai/analyze`,
    { question },
    { timeout: 120000 } // 2 min — vision models can be slow
  )
  return data
}

export const aiExtract = async (text, model = null) => {
  const { data } = await api.post(
    '/ai/extract',
    { text, model },
    { timeout: 120000 }
  )
  return data
}

// Detection Engineering AI Assistant
export const aiExplainRule = async ({ rule_id, rule_content, rule_type, rule_name, severity, description, model }) => {
  const { data } = await api.post('/ai/rules/explain', {
    rule_id, rule_content, rule_type, rule_name, severity, description, model
  }, { timeout: 180000 })
  return data
}

export const aiGenerateRule = async ({ prompt, rule_type, model, feedback, scan_level, target_asset_count }) => {
  const { data } = await api.post('/ai/rules/generate', {
    prompt, rule_type, model, feedback, scan_level, target_asset_count
  }, { timeout: 180000 })
  return data
}

// D8: AI-suggested rule targeting a specific MITRE technique (e.g. from a coverage gap)
export const aiSuggestRuleForTechnique = async ({ technique_id, rule_type, model }) => {
  const { data } = await api.post('/ai/rules/suggest-for-technique', {
    technique_id, rule_type, model
  }, { timeout: 180000 })
  return data
}

export const aiValidateRule = async ({ rule_content, rule_type, model }) => {
  const { data } = await api.post('/ai/rules/validate', {
    rule_content, rule_type, model
  }, { timeout: 180000 })
  return data
}

export const aiAutoMitre = async ({ rule_content, rule_type, rule_name, description, model }) => {
  const { data } = await api.post('/ai/rules/auto-mitre', {
    rule_content, rule_type, rule_name, description, model
  }, { timeout: 120000 })
  return data
}

export const aiRuleChat = async ({ message, history, rule_context, model }) => {
  const { data } = await api.post('/ai/rules/chat', {
    message, history, rule_context, model
  }, { timeout: 180000 })
  return data
}

// C1: investigation-context-aware detection rule suggestions
export const aiSuggestRulesForInvestigation = async (investigationId, { rule_type, model } = {}) => {
  const { data } = await api.post(`/investigations/${investigationId}/ai/rules/suggest`, {
    rule_type, model
  }, { timeout: 180000 })
  return data
}

// D2: rule test-simulation (deterministic YARA/Suricata, AI-simulated dry run otherwise)
export const testRuleSimulation = async ({ rule_id, rule_content, rule_type, sample_logs, model }) => {
  const { data } = await api.post('/rules/test-simulation', {
    rule_id, rule_content, rule_type, sample_logs, model
  }, { timeout: 180000 })
  return data
}

// D3: real false-positive feedback tracking
export const addRuleFeedback = async (ruleId, { event_type, investigation_id, analyst, notes }) => {
  const { data } = await api.post(`/rules/${ruleId}/feedback`, {
    event_type, investigation_id, analyst, notes
  })
  return data
}

export const getRuleFpStats = async (ruleId) => {
  const { data } = await api.get(`/rules/${ruleId}/fp-stats`)
  return data
}

// D4: AI-assisted rule tuning from past FP feedback
export const aiTuneRule = async (ruleId, { model } = {}) => {
  const { data } = await api.post(`/ai/rules/${ruleId}/tune`, { model }, { timeout: 180000 })
  return data
}

// D5: bulk rule quality audit — re-runs syntax validation across the whole repository
export const getBulkRuleAudit = async (limit) => {
  const { data } = await api.get('/rules/audit/bulk', { params: limit ? { limit } : {}, timeout: 60000 })
  return data
}

// ============================================================================
// HUNT OPS — Threat Actors
// ============================================================================

export const getThreatActors = async (params = {}) => {
  const { data } = await api.get('/threat-actors', { params })
  return data
}

export const getThreatActor = async (id) => {
  const { data } = await api.get(`/threat-actors/${id}`)
  return data
}

export const createThreatActor = async (actor) => {
  const { data } = await api.post('/threat-actors', actor)
  return data
}

export const updateThreatActor = async (id, actor) => {
  const { data } = await api.put(`/threat-actors/${id}`, actor)
  return data
}

export const deleteThreatActor = async (id) => {
  const { data } = await api.delete(`/threat-actors/${id}`)
  return data
}

export const getActorIOCs = async (actorId) => {
  const { data } = await api.get(`/threat-actors/${actorId}/iocs`)
  return data
}

export const addActorIOC = async (actorId, ioc) => {
  const { data } = await api.post(`/threat-actors/${actorId}/iocs`, ioc)
  return data
}

export const deleteActorIOC = async (actorId, iocId) => {
  const { data } = await api.delete(`/threat-actors/${actorId}/iocs/${iocId}`)
  return data
}

export const getActorInfra = async (actorId) => {
  const { data } = await api.get(`/threat-actors/${actorId}/infrastructure`)
  return data
}

export const addActorInfra = async (actorId, infra) => {
  const { data } = await api.post(`/threat-actors/${actorId}/infrastructure`, infra)
  return data
}

export const deleteActorInfra = async (actorId, infraId) => {
  const { data } = await api.delete(`/threat-actors/${actorId}/infrastructure/${infraId}`)
  return data
}

export const getActorTTPs = async (actorId) => {
  const { data } = await api.get(`/threat-actors/${actorId}/ttps`)
  return data
}

export const addActorTTP = async (actorId, ttp) => {
  const { data } = await api.post(`/threat-actors/${actorId}/ttps`, ttp)
  return data
}

export const deleteActorTTP = async (actorId, ttpId) => {
  const { data } = await api.delete(`/threat-actors/${actorId}/ttps/${ttpId}`)
  return data
}

export const getActorRelationships = async (actorId) => {
  const { data } = await api.get(`/threat-actors/${actorId}/relationships`)
  return data
}

export const addActorRelationship = async (actorId, rel) => {
  const { data } = await api.post(`/threat-actors/${actorId}/relationships`, rel)
  return data
}

export const deleteActorRelationship = async (actorId, relId) => {
  const { data } = await api.delete(`/threat-actors/${actorId}/relationships/${relId}`)
  return data
}

export const getActorTimeline = async (actorId) => {
  const { data } = await api.get(`/threat-actors/${actorId}/timeline`)
  return data
}

export const addActorTimelineEvent = async (actorId, event) => {
  const { data } = await api.post(`/threat-actors/${actorId}/timeline`, event)
  return data
}

export const deleteActorTimelineEvent = async (actorId, eventId) => {
  const { data } = await api.delete(`/threat-actors/${actorId}/timeline/${eventId}`)
  return data
}

export const getActorComments = async (actorId) => {
  const { data } = await api.get(`/threat-actors/${actorId}/comments`)
  return data
}

export const addActorComment = async (actorId, content) => {
  const { data } = await api.post(`/threat-actors/${actorId}/comments`, { content })
  return data
}

// ============================================================================
// HUNT OPS — Intel Reports
// ============================================================================

export const getIntelReports = async (params = {}) => {
  const { data } = await api.get('/intel-reports', { params })
  return data
}

export const getIntelReport = async (id) => {
  const { data } = await api.get(`/intel-reports/${id}`)
  return data
}

export const createIntelReport = async (report) => {
  const { data } = await api.post('/intel-reports', report)
  return data
}

export const updateIntelReport = async (id, report) => {
  const { data } = await api.put(`/intel-reports/${id}`, report)
  return data
}

export const deleteIntelReport = async (id) => {
  const { data } = await api.delete(`/intel-reports/${id}`)
  return data
}

export const getIntelReportIOCs = async (reportId) => {
  const { data } = await api.get(`/intel-reports/${reportId}/iocs`)
  return data
}

export const addIntelReportIOC = async (reportId, ioc) => {
  const { data } = await api.post(`/intel-reports/${reportId}/iocs`, ioc)
  return data
}

export const deleteIntelReportIOC = async (reportId, iocId) => {
  const { data } = await api.delete(`/intel-reports/${reportId}/iocs/${iocId}`)
  return data
}

export const linkIntelReportActor = async (reportId, actorId) => {
  const { data } = await api.post(`/intel-reports/${reportId}/actors/${actorId}`)
  return data
}

export const getIntelReportActors = async (reportId) => {
  const { data } = await api.get(`/intel-reports/${reportId}/actors`)
  return data
}

export const unlinkIntelReportActor = async (reportId, actorId) => {
  const { data } = await api.delete(`/intel-reports/${reportId}/actors/${actorId}`)
  return data
}

// ============================================================================
// HUNT OPS — Hunt Operations
// ============================================================================

export const getHuntOperations = async (params = {}) => {
  const { data } = await api.get('/hunt-operations', { params })
  return data
}

export const getHuntOperation = async (id) => {
  const { data } = await api.get(`/hunt-operations/${id}`)
  return data
}

export const getHuntOperationFull = async (id) => {
  const { data } = await api.get(`/hunt-operations/${id}/full`)
  return data
}

export const getHuntAnalytics = async (id) => {
  const { data } = await api.get(`/hunt-operations/${id}/analytics`)
  return data
}

export const createHuntOperation = async (hunt) => {
  const { data } = await api.post('/hunt-operations', hunt)
  return data
}

export const generateHuntPlanDraft = async (intake) => {
  const { data } = await api.post('/hunt-operations/ai-draft', intake)
  return data
}

export const updateHuntOperation = async (id, hunt) => {
  const { data } = await api.put(`/hunt-operations/${id}`, hunt)
  return data
}

export const deleteHuntOperation = async (id) => {
  const { data } = await api.delete(`/hunt-operations/${id}`)
  return data
}

export const cloneHuntOperation = async (id) => {
  const { data } = await api.post(`/hunt-operations/${id}/clone`)
  return data
}

// Hunt team members
export const addHuntTeamMember = async (huntId, member) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/team`, member)
  return data
}

export const getHuntTeamMembers = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/team`)
  return data
}

export const updateHuntTeamMember = async (huntId, memberId, member) => {
  const { data } = await api.put(`/hunt-operations/${huntId}/team/${memberId}`, member)
  return data
}

export const deleteHuntTeamMember = async (huntId, memberId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/team/${memberId}`)
  return data
}

export const transferHuntOwnership = async (huntId, newOwnerId) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/transfer-ownership`, { new_owner_id: newOwnerId })
  return data
}

// Hunt actor & intel links
export const linkHuntActor = async (huntId, actorId, role = 'primary') => {
  const { data } = await api.post(`/hunt-operations/${huntId}/actors/${actorId}?role=${role}`)
  return data
}

export const getHuntActors = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/actors`)
  return data
}

export const unlinkHuntActor = async (huntId, actorId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/actors/${actorId}`)
  return data
}

export const importMitreGroupToHunt = async (huntId, attackId) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/import-mitre-group`, { attack_id: attackId })
  return data
}

export const linkHuntIntel = async (huntId, reportId, relevance) => {
  const params = relevance ? `?relevance=${relevance}` : ''
  const { data } = await api.post(`/hunt-operations/${huntId}/intel/${reportId}${params}`)
  return data
}

export const getHuntIntel = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/intel`)
  return data
}

export const unlinkHuntIntel = async (huntId, reportId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/intel/${reportId}`)
  return data
}

// Hunt phases
export const createHuntPhase = async (huntId, phase) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/phases`, phase)
  return data
}

export const getHuntPhases = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/phases`)
  return data
}

export const updateHuntPhase = async (huntId, phaseId, phase) => {
  const { data } = await api.put(`/hunt-operations/${huntId}/phases/${phaseId}`, phase)
  return data
}

export const reorderHuntPhases = async (huntId, phaseIds) => {
  const { data } = await api.put(`/hunt-operations/${huntId}/phases/reorder`, { phase_ids: phaseIds })
  return data
}

export const deleteHuntPhase = async (huntId, phaseId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/phases/${phaseId}`)
  return data
}

// Hunt phase sub-tasks (Bundle B)
export const listPhaseSubtasks = async (huntId, phaseId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/phases/${phaseId}/subtasks`)
  return data
}

export const createPhaseSubtask = async (huntId, phaseId, payload) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/phases/${phaseId}/subtasks`, payload)
  return data
}

export const updatePhaseSubtask = async (huntId, phaseId, subtaskId, payload) => {
  const { data } = await api.put(`/hunt-operations/${huntId}/phases/${phaseId}/subtasks/${subtaskId}`, payload)
  return data
}

export const deletePhaseSubtask = async (huntId, phaseId, subtaskId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/phases/${phaseId}/subtasks/${subtaskId}`)
  return data
}

export const reorderPhaseSubtasks = async (huntId, phaseId, subtaskIds) => {
  const { data } = await api.put(`/hunt-operations/${huntId}/phases/${phaseId}/subtasks/reorder`, { subtask_ids: subtaskIds })
  return data
}

// Hunt hypotheses
export const createHuntHypothesis = async (huntId, hyp) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/hypotheses`, hyp)
  return data
}

export const getHuntHypotheses = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/hypotheses`)
  return data
}

export const updateHuntHypothesis = async (huntId, hypId, hyp) => {
  const { data } = await api.put(`/hunt-operations/${huntId}/hypotheses/${hypId}`, hyp)
  return data
}

export const deleteHuntHypothesis = async (huntId, hypId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/hypotheses/${hypId}`)
  return data
}

// Hunt automated collection (Security Onion)
export const getHuntCollectionScope = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/collection-scope`)
  return data
}

export const getHuntCollectionReadiness = async (huntId, timeRange = '7d', sourceId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/collection-readiness`, { params: { time_range: timeRange, source_id: sourceId } })
  return data
}

export const collectHuntDetectionResult = async (huntId, detId, body) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/detections/${detId}/collect`, body)
  return data
}

export const collectHuntHypothesisResults = async (huntId, hypId, body) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/hypotheses/${hypId}/collect`, body)
  return data
}

export const collectedResultToEvidence = async (huntId, detId, resultId) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/detections/${detId}/results/${resultId}/to-evidence`)
  return data
}

// Hypothesis detections
export const addHypothesisDetection = async (huntId, hypId, det) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/hypotheses/${hypId}/detections`, det)
  return data
}

export const getHypothesisDetections = async (huntId, hypId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/hypotheses/${hypId}/detections`)
  return data
}

export const deleteHypothesisDetection = async (huntId, hypId, detId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/hypotheses/${hypId}/detections/${detId}`)
  return data
}

export const addDetectionResult = async (huntId, detId, result) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/detections/${detId}/results`, result)
  return data
}

// Hunt evidence
export const addHuntEvidence = async (huntId, evidence) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/evidence`, evidence)
  return data
}

export const getHuntEvidence = async (huntId, phaseId) => {
  const params = phaseId ? { phase_id: phaseId } : {}
  const { data } = await api.get(`/hunt-operations/${huntId}/evidence`, { params })
  return data
}

export const updateHuntEvidence = async (huntId, evId, evidence) => {
  const { data } = await api.put(`/hunt-operations/${huntId}/evidence/${evId}`, evidence)
  return data
}

export const deleteHuntEvidence = async (huntId, evId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/evidence/${evId}`)
  return data
}

// Hunt comments
export const addHuntComment = async (huntId, content) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/comments`, { content })
  return data
}

export const getHuntComments = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/comments`)
  return data
}

// Hunt investigation & rule links
export const linkHuntInvestigation = async (huntId, invId, linkType = 'related') => {
  const { data } = await api.post(`/hunt-operations/${huntId}/investigations/${invId}`, { link_type: linkType })
  return data
}

export const getHuntInvestigations = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/investigations`)
  return data
}

export const unlinkHuntInvestigation = async (huntId, invId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/investigations/${invId}`)
  return data
}

export const linkHuntRule = async (huntId, ruleId, linkType = 'related') => {
  const { data } = await api.post(`/hunt-operations/${huntId}/rules/${ruleId}`, { link_type: linkType })
  return data
}

export const getHuntRules = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/rules`)
  return data
}

export const unlinkHuntRule = async (huntId, ruleId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/rules/${ruleId}`)
  return data
}

// Hunt IPAM Links
export const linkHuntIPAM = async (huntId, body) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/ipam`, body)
  return data
}

export const getHuntIPAMLinks = async (huntId, phaseId = null) => {
  const params = phaseId ? { phase_id: phaseId } : {}
  const { data } = await api.get(`/hunt-operations/${huntId}/ipam`, { params })
  return data
}

export const unlinkHuntIPAM = async (huntId, linkId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/ipam/${linkId}`)
  return data
}

export const getHuntIPAMSuggestions = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/ipam/suggestions`)
  return data
}

// Hypothesis Investigation Evidence (prove/disprove)
export const addHypothesisInvestigation = async (huntId, hypId, body) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/hypotheses/${hypId}/investigations`, body)
  return data
}

export const getHypothesisInvestigations = async (huntId, hypId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/hypotheses/${hypId}/investigations`)
  return data
}

export const updateHypothesisInvestigation = async (huntId, hypId, linkId, body) => {
  const { data } = await api.put(`/hunt-operations/${huntId}/hypotheses/${hypId}/investigations/${linkId}`, body)
  return data
}

export const deleteHypothesisInvestigation = async (huntId, hypId, linkId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/hypotheses/${hypId}/investigations/${linkId}`)
  return data
}

// Investigation Suggestions for Hunt
export const getInvestigationSuggestions = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/investigations/suggestions`)
  return data
}

// Hunt Comment Edit/Delete
export const updateHuntComment = async (huntId, commentId, content) => {
  const { data } = await api.put(`/hunt-operations/${huntId}/comments/${commentId}`, { content })
  return data
}

export const deleteHuntComment = async (huntId, commentId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/comments/${commentId}`)
  return data
}

// Hunt Attachments
export const uploadHuntAttachment = async (huntId, formData) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/attachments`, formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

export const getHuntAttachments = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/attachments`)
  return data
}

export const downloadHuntAttachment = async (huntId, attId) => {
  const response = await api.get(`/hunt-operations/${huntId}/attachments/${attId}`, { responseType: 'blob' })
  return response
}

export const deleteHuntAttachment = async (huntId, attId) => {
  const { data } = await api.delete(`/hunt-operations/${huntId}/attachments/${attId}`)
  return data
}

// Security Rules Search (for linking rules from Hunt Ops)
export const getSecurityRules = async (params = {}) => {
  const { data } = await api.get('/rules', { params })
  return data
}

// Investigation Hunt Links (two-way)
export const getInvestigationHuntLinks = async (investigationId) => {
  const { data } = await api.get(`/investigations/${investigationId}/hunts`)
  return data
}

// Hunt Status History
export const getHuntStatusHistory = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/status-history`)
  return data
}

// F1: Convert hunt to investigation
export const convertHuntToInvestigation = async (huntId) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/convert-to-investigation`)
  return data
}

// F2: Save hunt as template (clone with _template tag)
export const saveHuntAsTemplate = async (huntId, templateName) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/clone`, { title: templateName })
  // Tag the clone as a template
  if (data?.id) {
    await api.put(`/hunt-operations/${data.id}`, { tags: ['_template'] })
  }
  return data
}

export const getHuntTemplates = async () => {
  const { data } = await api.get('/hunt-operations', { params: { tags: '_template', limit: 100 } })
  return data
}

// Use a template: clone it, strip _template tag, return new hunt
export const useHuntTemplate = async (templateId, templateTitle, originMissionId) => {
  const cleanTitle = (templateTitle || '').replace(/^\[Template\]\s*/i, '').trim() || 'New Hunt'
  const { data } = await api.post(`/hunt-operations/${templateId}/clone`, { title: cleanTitle },
    { params: { origin_mission_id: originMissionId } })
  if (!data?.id) throw new Error('Clone failed')
  const newTags = (data.tags || []).filter(t => t !== '_template' && t !== '_system_reference')
  await api.put(`/hunt-operations/${data.id}`, { tags: newTags })
  return data
}

// User-defined hypothesis library
export const getHypothesisLibraryEntries = async () => {
  const { data } = await api.get('/hunt-hypothesis-library')
  return data
}

export const createHypothesisLibraryEntry = async (entry) => {
  const { data } = await api.post('/hunt-hypothesis-library', entry)
  return data
}

export const updateHypothesisLibraryEntry = async (id, entry) => {
  const { data } = await api.put(`/hunt-hypothesis-library/${id}`, entry)
  return data
}

export const deleteHypothesisLibraryEntry = async (id) => {
  const { data } = await api.delete(`/hunt-hypothesis-library/${id}`)
  return data
}

export const getIocCrossReferences = async (huntId, iocValue) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/ioc-cross-reference`, { params: { ioc_value: iocValue } })
  return data
}

// Intel Report Attachments
export const uploadIntelAttachment = async (reportId, formData) => {
  const { data } = await api.post(`/intel-reports/${reportId}/attachments`, formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

export const getIntelAttachments = async (reportId) => {
  const { data } = await api.get(`/intel-reports/${reportId}/attachments`)
  return data
}

export const downloadIntelAttachment = async (attachmentId) => {
  const response = await api.get(`/intel-attachments/${attachmentId}/download`, { responseType: 'blob' })
  return response
}

export const deleteIntelAttachment = async (attachmentId) => {
  const { data } = await api.delete(`/intel-attachments/${attachmentId}`)
  return data
}

export const previewIntelAttachment = async (attachmentId) => {
  const response = await api.get(`/intel-attachments/${attachmentId}/preview`, { responseType: 'blob' })
  return response
}

// Intel Report Comments
export const getIntelReportComments = async (reportId) => {
  const { data } = await api.get(`/intel-reports/${reportId}/comments`)
  return data
}

export const addIntelReportComment = async (reportId, content) => {
  const { data } = await api.post(`/intel-reports/${reportId}/comments`, { content })
  return data
}

export const updateIntelReportComment = async (commentId, content) => {
  const { data } = await api.put(`/intel-comments/${commentId}`, { content })
  return data
}

export const deleteIntelReportComment = async (commentId) => {
  const { data } = await api.delete(`/intel-comments/${commentId}`)
  return data
}

// Bulk IOC Import
export const bulkImportIOCs = async (huntId, reportId, formData) => {
  const { data } = await api.post(`/hunt-operations/${huntId}/intel/${reportId}/bulk-iocs`, formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

// ===== MITRE ATT&CK Knowledge Base =====

export const getMitreStatus = async () => {
  const { data } = await api.get('/mitre/status')
  return data
}

export const getMitreSyncHistory = async (limit = 20) => {
  const { data } = await api.get(`/mitre/sync-history?limit=${limit}`)
  return data
}

export const syncMitreData = async (domains = ['enterprise-attack']) => {
  const { data } = await api.post('/mitre/sync', { domains })
  return data
}

export const uploadMitreBundle = async (formData) => {
  const { data } = await api.post('/mitre/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 120000,
  })
  return data
}

export const scanMitreDirectory = async (path, domains = null) => {
  const { data } = await api.post('/mitre/scan-directory', { path, domains })
  return data
}

export const importMitreDirectory = async (path, domains = null) => {
  const { data } = await api.post('/mitre/import-directory', { path, domains }, { timeout: 300000 })
  return data
}

export const getMitreTechniqueMap = async (domain = null) => {
  const params = domain ? `?domain=${domain}` : ''
  const { data } = await api.get(`/mitre/technique-map${params}`)
  return data
}

export const searchMitreTechniques = async (params = {}) => {
  const searchParams = new URLSearchParams()
  if (params.q) searchParams.set('q', params.q)
  if (params.domain) searchParams.set('domain', params.domain)
  if (params.tactic) searchParams.set('tactic', params.tactic)
  if (params.platform) searchParams.set('platform', params.platform)
  if (params.include_sub !== undefined) searchParams.set('include_sub', params.include_sub)
  if (params.limit) searchParams.set('limit', params.limit)
  const { data } = await api.get(`/mitre/techniques?${searchParams}`)
  return data
}

export const getMitreTechnique = async (attackId) => {
  const { data } = await api.get(`/mitre/techniques/${attackId}`)
  return data
}

export const getMitreTechniqueGroups = async (attackId) => {
  const { data } = await api.get(`/mitre/techniques/${attackId}/groups`)
  return data
}

export const getMitreTechniqueSoftware = async (attackId) => {
  const { data } = await api.get(`/mitre/techniques/${attackId}/software`)
  return data
}

export const getMitreTechniqueMitigations = async (attackId) => {
  const { data } = await api.get(`/mitre/techniques/${attackId}/mitigations`)
  return data
}

export const getMitreTactics = async (domain) => {
  const params = domain ? `?domain=${domain}` : ''
  const { data } = await api.get(`/mitre/tactics${params}`)
  return data
}

export const searchMitreGroups = async (params = {}) => {
  const searchParams = new URLSearchParams()
  if (params.q) searchParams.set('q', params.q)
  if (params.domain) searchParams.set('domain', params.domain)
  if (params.limit) searchParams.set('limit', params.limit)
  const { data } = await api.get(`/mitre/groups?${searchParams}`)
  return data
}

export const getMitreGroupProfile = async (attackId) => {
  const { data } = await api.get(`/mitre/groups/${attackId}`)
  return data
}

export const getMitreGroupCoverage = async (attackId) => {
  const { data } = await api.get(`/mitre/groups/${attackId}/coverage`)
  return data
}

export const searchMitreSoftware = async (params = {}) => {
  const searchParams = new URLSearchParams()
  if (params.q) searchParams.set('q', params.q)
  if (params.domain) searchParams.set('domain', params.domain)
  if (params.software_type) searchParams.set('software_type', params.software_type)
  if (params.limit) searchParams.set('limit', params.limit)
  const { data } = await api.get(`/mitre/software?${searchParams}`)
  return data
}

export const getMitreCampaigns = async (domain, limit) => {
  const params = new URLSearchParams()
  if (domain) params.set('domain', domain)
  if (limit) params.set('limit', limit)
  const { data } = await api.get(`/mitre/campaigns?${params}`)
  return data
}

export const getMitreMitigations = async (domain, limit) => {
  const params = new URLSearchParams()
  if (domain) params.set('domain', domain)
  if (limit) params.set('limit', limit)
  const { data } = await api.get(`/mitre/mitigations?${params}`)
  return data
}

// =====================================================================
// MITRE AUTOMATION API FUNCTIONS (A2-A6, B1-B6, C1-C5, D3)
// =====================================================================

// A2: Auto-extract MITRE techniques from investigation text
export const autoExtractMitre = async (investigationId) => {
  const { data } = await api.post(`/investigations/${investigationId}/auto-extract-mitre`)
  return data
}

// A4: Suggest threat actors for investigation
export const suggestActors = async (investigationId) => {
  const { data } = await api.get(`/investigations/${investigationId}/suggest-actors`)
  return data
}

// A5: Detection guidance for investigation
export const getDetectionGuidance = async (investigationId) => {
  const { data } = await api.get(`/investigations/${investigationId}/detection-guidance`)
  return data
}

// A6: Similar investigations
export const getSimilarInvestigations = async (investigationId, limit = 10) => {
  const { data } = await api.get(`/investigations/${investigationId}/similar?limit=${limit}`)
  return data
}

// MITRE Intelligence summary stats
export const getMitreIntelSummary = async (investigationId) => {
  const { data } = await api.get(`/investigations/${investigationId}/mitre-summary`)
  return data
}

// B1: Auto-generate hunt hypotheses
export const autoGenerateHypotheses = async (techniques) => {
  const { data } = await api.post('/hunt-operations/auto-hypotheses', { techniques })
  return data
}

// B2: Auto-populate data sources
export const autoPopulateDataSources = async (techniques) => {
  const { data } = await api.post('/hunt-operations/auto-datasources', { techniques })
  return data
}

// B3: Suggest rules for hunt
export const suggestRulesForHunt = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/suggest-rules`)
  return data
}

// B4: Hunt coverage gaps
export const getHuntCoverageGaps = async (huntId) => {
  const { data } = await api.get(`/hunt-operations/${huntId}/coverage-gaps`)
  return data
}

// B5: Software for techniques
export const getSoftwareForTechniques = async (techniques) => {
  const { data } = await api.post('/hunt-operations/software-for-techniques', { techniques })
  return data
}

// B6: Hunt overlap check
export const checkHuntOverlap = async (techniques, excludeHuntId = null) => {
  const { data } = await api.post('/hunt-operations/check-overlap', { techniques, exclude_hunt_id: excludeHuntId })
  return data
}

// C1: Bulk auto-MITRE for rules
export const bulkAutoMitre = async (ruleIds = null) => {
  const { data } = await api.post('/rules/bulk-auto-mitre', ruleIds ? { rule_ids: ruleIds } : {})
  return data
}

// C2: Full MITRE coverage report
export const getMitreCoverageReport = async (domain) => {
  const params = domain ? `?domain=${domain}` : ''
  const { data } = await api.get(`/mitre/coverage-report${params}`)
  return data
}

// MITRE Navigator export
export const getMitreNavigatorExport = async (domain) => {
  const params = domain ? `?domain=${domain}` : ''
  const { data } = await api.get(`/mitre/navigator-export${params}`)
  return data
}

// Bulk auto-map unmapped rules
export const bulkAutoMapRules = async () => {
  const { data } = await api.post('/mitre/bulk-auto-map-rules')
  return data
}

// Technique pivot (cross-entity view)
export const getMitreTechniquePivot = async (attackId) => {
  const { data } = await api.get(`/mitre/technique-pivot/${attackId}`)
  return data
}

// C5: Rule investigation feedback
export const getRuleInvestigationFeedback = async (ruleId) => {
  const { data } = await api.get(`/rules/${ruleId}/investigation-feedback`)
  return data
}

// D3: Threat actor watchlist
export const addToWatchlist = async (groupAttackId, groupName, notes = '') => {
  const { data } = await api.post('/mitre/watchlist', { group_attack_id: groupAttackId, group_name: groupName, notes })
  return data
}

export const removeFromWatchlist = async (groupAttackId) => {
  const { data } = await api.delete(`/mitre/watchlist/${groupAttackId}`)
  return data
}

export const getWatchlist = async () => {
  const { data } = await api.get('/mitre/watchlist')
  return data
}

export const getWatchlistAlerts = async () => {
  const { data } = await api.get('/mitre/watchlist/alerts')
  return data
}

// ================================================================
// INSTANT MESSAGING / CHAT
// ================================================================

export const chatGetConversations = async () => {
  const { data } = await api.get('/chat/conversations')
  return data
}

export const chatCreateChannel = async (name, icon = 'hash') => {
  const { data } = await api.post('/chat/conversations/channel', { name, icon })
  return data
}

export const chatCreateDM = async (otherUserId) => {
  const { data } = await api.post('/chat/conversations/dm', { other_user_id: otherUserId })
  return data
}

export const chatGetMessages = async (conversationId, beforeId = null) => {
  const params = beforeId ? { before: beforeId } : {}
  const { data } = await api.get(`/chat/conversations/${conversationId}/messages`, { params })
  return data
}

export const chatSendMessage = async (conversationId, content) => {
  const { data } = await api.post(`/chat/conversations/${conversationId}/messages`, { content })
  return data
}

export const chatUploadFile = async (conversationId, file, caption = '', { onProgress } = {}) => {
  const formData = new FormData()
  formData.append('file', file)
  if (caption) formData.append('caption', caption)
  const { data } = await api.post(`/chat/conversations/${conversationId}/upload`, formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    onUploadProgress: (e) => {
      if (onProgress && e.total) onProgress(Math.min(100, Math.round((e.loaded / e.total) * 100)))
    },
  })
  return data
}

export const chatDownloadFile = async (messageId) => {
  const response = await api.get(`/chat/messages/${messageId}/download`, { responseType: 'blob' })
  return response
}

export const chatEditMessage = async (messageId, content) => {
  const { data } = await api.put(`/chat/messages/${messageId}`, { content })
  return data
}

export const chatDeleteMessage = async (messageId) => {
  const { data } = await api.delete(`/chat/messages/${messageId}`)
  return data
}

export const chatMarkRead = async (conversationId) => {
  const { data } = await api.put(`/chat/conversations/${conversationId}/read`)
  return data
}

export const chatToggleMute = async (conversationId) => {
  const { data } = await api.put(`/chat/conversations/${conversationId}/mute`)
  return data
}

export const chatGetParticipants = async (conversationId) => {
  const { data } = await api.get(`/chat/conversations/${conversationId}/participants`)
  return data
}

export const chatJoinChannel = async (conversationId) => {
  const { data } = await api.post(`/chat/conversations/${conversationId}/join`)
  return data
}

export const chatLeaveChannel = async (conversationId) => {
  const { data } = await api.delete(`/chat/conversations/${conversationId}/leave`)
  return data
}

export const chatGetUnread = async () => {
  const { data } = await api.get('/chat/unread')
  return data
}

export const chatGetUsers = async () => {
  const { data } = await api.get('/chat/users')
  return data
}

export const chatSendTyping = async (conversationId) => {
  await api.post(`/chat/conversations/${conversationId}/typing`)
}

// Reactions
export const chatToggleReaction = async (messageId, emoji) => {
  const { data } = await api.post(`/chat/messages/${messageId}/reactions`, { emoji })
  return data
}

// Search
export const chatSearch = async (q, limit = 50) => {
  const { data } = await api.get('/chat/search', { params: { q, limit } })
  return data
}

// Chat feature toggle (admin)
export const getChatEnabled = async () => {
  const { data } = await api.get('/chat/enabled')
  return data
}

export const setChatEnabled = async (enabled) => {
  const { data } = await api.put('/chat/enabled', { chat_enabled: enabled })
  return data
}

export default api
