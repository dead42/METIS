export async function fetchAuditExport(get, category, action) {
  const params = {}
  if (category) params.category = category
  if (action) params.action = action
  const response = await get('/admin/audit-log/export', {
    params,
    responseType: 'blob',
    timeout: 900000,
  })
  if (!(response.data instanceof Blob) || /json|html/i.test(response.data.type)) {
    throw new Error('The server returned an invalid audit export.')
  }
  return response.data
}

export async function auditExportError(error) {
  let detail = error.response?.data
  if (detail instanceof Blob) {
    try { detail = JSON.parse(await detail.text()) } catch { detail = null }
  }

  return (typeof detail?.detail === 'string' && detail.detail) ||
    (error.response?.status ? `Server returned HTTP ${error.response.status}.` : error.message) ||
    'Failed to export audit log.'
}

export function auditWriteWarning(health) {
  if (!health || (health.status !== 'degraded' && !(health.failure_count > 0))) return null
  const count = Number.isSafeInteger(health.failure_count) && health.failure_count > 0 ? health.failure_count : null
  return count ? `${count} audit write failure${count === 1 ? '' : 's'} observed.` : 'Audit write failures observed.'
}
