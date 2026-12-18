export async function fetchWebhookHealth(getPage) {
  const items = []
  let afterId = 0
  for (let page = 0; page < 100; page++) {
    const data = await getPage(new URLSearchParams({ kind: 'webhook', limit: '100', after_id: String(afterId) }))
    if (!Array.isArray(data?.items)) throw new Error('Invalid delivery health response')
    items.push(...data.items)
    if (data.next_after_id == null) return items
    if (!Number.isSafeInteger(data.next_after_id) || data.next_after_id <= afterId) {
      throw new Error('Invalid delivery health page cursor')
    }
    afterId = data.next_after_id
  }
  throw new Error('Delivery health exceeds the page limit')
}

export function formatHealthTime(value) {
  if (!value) return 'Unknown'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? 'Unknown' : date.toLocaleString()
}

export async function fetchIntegrationHealthPage(get, kind, afterId) {
  const { data } = await get('/admin/integration-health', {
    params: { kind, limit: 50, after_id: afterId },
  })
  if (!Array.isArray(data?.items) || !Object.hasOwn(data, 'next_after_id') || (data.next_after_id != null &&
      (!Number.isSafeInteger(data.next_after_id) || data.next_after_id <= afterId))) {
    throw new Error('Invalid integration health response')
  }
  return data
}

export function consumerDescription(consumer) {
  const name = consumer?.consumer || consumer?.capability || 'Unknown consumer'
  const relation = consumer?.relationship || 'unknown relationship'
  return `${name.replaceAll('_', ' ')} (${relation})`
}

export function schedulePayload(form) {
  const interval = Number(form.interval_seconds)
  const timeout = Number(form.timeout_seconds)
  if (!Number.isInteger(interval) || interval < 300 || interval > 86400) throw new Error('Interval must be 300–86400 seconds.')
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 10) throw new Error('Timeout must be 1–10 seconds.')
  if (!Array.isArray(form.selections) || form.selections.length > 10) throw new Error('Select at most 10 sources.')
  const ids = new Set()
  const selections = form.selections.map(selection => {
    const raw = String(selection.source_id).trim()
    const id = Number(raw)
    if (!/^[1-9]\d*$/.test(raw) || !Number.isSafeInteger(id) || ids.has(id)) throw new Error('Source IDs must be distinct positive integers.')
    ids.add(id)
    const index = (selection.index || '').trim()
    const field = (selection.field || '').trim()
    if (Boolean(index) !== Boolean(field)) throw new Error('Provide both index and field, or leave both blank.')
    if (index && ![index, field].every(value => /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$/.test(value))) {
      throw new Error('Index and field must be exact names without wildcards.')
    }

    return { source_id: id, index: index || null, field: field || null }
  })
  if (form.enabled && selections.length === 0) throw new Error('Select at least one source to enable the schedule.')
  return { enabled: form.enabled === true, interval_seconds: interval, timeout_seconds: timeout, selections }
}

export function scheduleDraft(schedule) {
  return {
    enabled: schedule.enabled === true,
    interval_seconds: String(schedule.interval_seconds),
    timeout_seconds: String(schedule.timeout_seconds),
    selections: schedule.selections.map(item => ({
      source_id: String(item.source_id), index: item.index || '', field: item.field || '',
    })),
  }
}

export function scheduleConfigKey(schedule) {
  return JSON.stringify(scheduleDraft(schedule))
}

export function scheduleRefreshDecision(baseline, draft, incoming) {
  if (incoming === baseline) return 'unchanged'
  return draft === baseline || draft === incoming ? 'sync' : 'conflict'
}

export function scheduleAlerts(schedule, now = Date.now()) {
  if (!schedule?.enabled) return []
  const alerts = []
  if (schedule.status === 'partial') alerts.push({ sourceId: null, message: 'The last scheduled run was partial.' })
  if (['running', 'interrupted', 'recovery_required'].includes(schedule.status)) {
    alerts.push({ sourceId: null, message: 'A scheduled run is active or requires recovery.' })
  }
  const interval = Number(schedule.interval_seconds)
  const maxAge = (Number.isFinite(interval) && interval >= 300 ? interval * 2 + 300 : 2100) * 1000
  for (const selection of schedule.selections || []) {
    const sourceId = selection.source_id
    const result = schedule.results?.[String(sourceId)]
    if (!result) {
      const next = Date.parse(schedule.next_run_at)
      if (Number.isFinite(next) && now > next + 300000) alerts.push({ sourceId, message: 'Scheduled observation is overdue.' })
      continue
    }
    if (result.health === 'failed') alerts.push({ sourceId, message: 'Connection check failed; review the target and credentials.' })
    if (result.health === 'unknown') alerts.push({ sourceId, message: 'Connection health could not be determined.' })
    const checked = Date.parse(result.last_checked_at)
    if (!Number.isFinite(checked) || checked > now || now - checked > maxAge) {
      alerts.push({ sourceId, message: 'The latest scheduled observation is stale or unavailable.' })
    }
    if (result.schema_check?.status === 'changed') alerts.push({ sourceId, message: 'The selected field mapping changed from its baseline.' })
    if (result.schema_check?.status === 'unknown') alerts.push({ sourceId, message: 'The selected field mapping could not be checked.' })
  }
  return alerts
}
