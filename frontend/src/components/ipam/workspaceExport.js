import { discoveryError } from './workspaceDiscovery.js'

const types = {
  csv: 'text/csv',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
}

export async function workspaceIPAMExport(api, missionId, format, search = '', signal) {
  const id = Number(missionId)
  if (!Number.isInteger(id) || id <= 0 || id > 2147483647) throw new Error('A valid workspace is required for export.')
  if (!Object.hasOwn(types, format)) throw new Error('Choose CSV or XLSX for workspace export.')
  if (typeof search !== 'string' || search.length > 200) throw new Error('Workspace export search must be 200 characters or fewer. Narrow the current search before exporting.')
  const response = await api.get(`/ipam/workspaces/${id}/export`, {
    params: { format, ...(search ? { search } : {}) }, responseType: 'blob', signal,
  })
  const blob = response.data
  const contentType = response.headers?.get?.('content-type') || response.headers?.['content-type'] || blob?.type || ''
  if (!blob || typeof blob.size !== 'number' || typeof blob.slice !== 'function' || blob.size === 0 ||
      contentType.split(';')[0].trim().toLowerCase() !== types[format]) {
    throw new Error('The server did not return the requested workspace export file. Nothing was downloaded.')
  }
  return blob
}

export async function workspaceExportError(error) {
  let data = error?.response?.data
  if (data && typeof data.text === 'function') {
    try {
      const body = await data.text()
      try { data = JSON.parse(body) } catch {
        data = data.type?.startsWith('text/plain') ? { detail: body.slice(0, 1000) } : null
      }
    } catch { data = null }
  }
  return discoveryError(error?.response ? { ...error, message: error.message, response: { ...error.response, data } } : error)
}

export function downloadWorkspaceExport(blob, missionId, format) {
  const link = document.createElement('a')
  const url = window.URL.createObjectURL(blob)
  try {
    link.href = url
    link.download = `ipam-workspace-${Number(missionId)}.${format}`
    document.body.appendChild(link)
    link.click()
  } finally {
    link.remove()
    window.setTimeout(() => window.URL.revokeObjectURL(url), 0)
  }
}
