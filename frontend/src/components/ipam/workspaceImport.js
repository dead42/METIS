import { discoveryError } from './workspaceDiscovery.js'

export const workspaceImportLimit = 8 * 1024 * 1024
const count = value => Number.isSafeInteger(value) && value >= 0
const issues = rows => Array.isArray(rows) && rows.every(row => row && typeof row.sheet === 'string' &&
  Number.isInteger(row.row) && row.row > 0 && typeof row.message === 'string')

export function canImportWorkspace(user, scope, missionId) {
  const id = Number(missionId)
  return Boolean(Number.isInteger(id) && id > 0 && id <= 2147483647 &&
    user?.is_admin && user.is_active !== false && scope.mission && scope.canCreate &&
    String(scope.id) === String(missionId) && scope.mission.visibility === 'shared' && !scope.mission.archived_at)
}

export function validateWorkspaceImportFile(file) {
  if (!file || typeof file.name !== 'string' || !/\.(csv|tsv|txt|xlsx)$/i.test(file.name)) {
    throw new Error('Choose a CSV, TSV, TXT (comma-separated), or XLSX file.')
  }
  if (!Number.isSafeInteger(file.size) || file.size <= 0 || file.size > workspaceImportLimit) {
    throw new Error('Choose a nonempty import file no larger than 8 MB.')
  }
  return file
}

export function validateWorkspaceImportResult(data, apply) {
  if (!data || data.mode !== (apply ? 'apply' : 'dry_run') || !issues(data.errors) ||
      !count(data.created) || !count(data.interfaces_imported) ||
      (!apply && (data.created !== 0 || data.interfaces_imported !== 0)) ||
      (apply && data.errors.length)) {
    throw new Error('The server did not confirm the requested workspace import operation.')
  }
  if (!data.errors.length && ['total_rows', 'interfaces_total', 'skipped', 'would_create', 'would_import_interfaces']
    .some(field => !count(data[field]))) throw new Error('The server returned an incomplete workspace import summary.')
  return data
}

export function workspaceImportError(error) {
  let detail = error?.response?.data?.detail
  if (typeof detail === 'string') {
    try { detail = JSON.parse(detail) } catch { /* Plain API errors have no row diagnostics. */ }
  }
  const rows = issues(detail?.errors) ? detail.errors : []
  return { text: rows.length
    ? `${error?.response?.status ? `HTTP ${error.response.status}: ` : ''}Workspace import rejected with ${rows.length} row errors.`
    : discoveryError(error), rows }
}

export async function uploadWorkspaceImport(api, missionId, file, apply, signal) {
  const id = Number(missionId)
  if (!Number.isInteger(id) || id <= 0 || id > 2147483647) throw new Error('A valid workspace is required for import.')
  validateWorkspaceImportFile(file)
  if (typeof apply !== 'boolean') throw new Error('Choose an explicit preview or apply operation.')
  const body = new FormData()
  body.append('file', file)
  body.append('apply', String(apply))
  body.append('mode', 'insert_only')
  const { data } = await api.post(`/ipam/workspaces/${id}/import`, body, {
    headers: { 'Content-Type': undefined }, ...(signal ? { signal } : {}),
  })
  return validateWorkspaceImportResult(data, apply)
}
