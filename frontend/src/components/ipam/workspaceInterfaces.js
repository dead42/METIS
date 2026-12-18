const entryID = value => Number.isInteger(value) && value > 0 && value <= 2147483647
const interfaceID = value => Number.isInteger(value) && value !== 0 && Math.abs(value) <= 2147483647
const same = (left, right) => String(left) === String(right)
const fields = { interface_name: 100, sub_interface: 50, ip_address: 50, subnet_mask: 20, description: 200 }
const fail = message => { throw new Error(message) }

export function nativeInterfaceParent(entry, missionId) {
  return Boolean(entryID(Number(missionId)) && entry && entryID(entry.id) && same(entry.origin_mission_id, missionId))
}

export function canManageWorkspaceInterfaces(scope, entry, missionId) {
  return Boolean(nativeInterfaceParent(entry, missionId) && scope.mission && same(scope.id, missionId) &&
    scope.canCreate && scope.mission.visibility === 'shared' && !scope.mission.archived_at)
}

export function validateWorkspaceInterfaces(rows, missionId, entryId) {
  if (!Array.isArray(rows) || rows.some(row => !row || !interfaceID(row.id) ||
      row.parent_entry_id !== entryId || !same(row.origin_mission_id, missionId) ||
      typeof row.interface_name !== 'string' ||
      Object.keys(fields).some(key => row[key] != null && typeof row[key] !== 'string') ||
      ['admin_status', 'oper_status', 'mac_address'].some(key => row[key] != null && typeof row[key] !== 'string') ||
      (row.vlan != null && !Number.isInteger(row.vlan))) ||
      new Set(rows.map(row => row.id)).size !== rows.length) {
    fail('The server did not return valid interfaces for this native workspace entry.')
  }
  return rows
}

export function interfaceDraft(row = {}) {
  return Object.fromEntries([...Object.keys(fields), 'vlan', 'admin_status'].map(key =>
    [key, row[key] == null ? key === 'admin_status' && row.id == null ? 'up' : '' : String(row[key])]))
}

export function interfaceRevision(row) {
  return JSON.stringify([row.id, row.parent_entry_id, row.origin_mission_id, interfaceDraft(row)])
}

export function interfacePayload(form, original = null) {
  const body = {}
  const previous = original && interfaceDraft(original)
  for (const [key, maxLength] of Object.entries(fields)) {
    const value = String(form[key] ?? '').trim()
    if (original && value === previous[key]) continue
    if (original?.id < 0 && key === 'sub_interface') {
      if (value) fail('Collected interfaces do not support sub-interfaces.')
      continue
    }
    if ((key === 'interface_name' && !value) || value.length > maxLength) {
      fail(`${key.replaceAll('_', ' ')} ${!value ? 'is required' : `must be ${maxLength} characters or fewer`}.`)
    }
    if (!original && !value && key !== 'interface_name') continue
    body[key] = value
  }
  const vlanText = String(form.vlan ?? '').trim()
  if (!original || vlanText !== previous.vlan) {
    if (!vlanText) {
      if (original?.vlan != null) fail('This API cannot clear an existing VLAN. Keep it or enter a VLAN from 1 to 4094.')
    } else {
      const vlan = /^\d+$/.test(vlanText) ? Number(vlanText) : NaN
      if (!Number.isInteger(vlan) || vlan < 1 || vlan > 4094) fail('VLAN must be an integer from 1 to 4094.')
      body.vlan = vlan
    }
  }
  if (!original || form.admin_status !== previous.admin_status) {
    if (!['up', 'down', 'shutdown'].includes(form.admin_status)) fail('Choose an admin status: up, down or shutdown.')
    body.admin_status = form.admin_status
  }
  if (original && !Object.keys(body).length) fail('No interface changes to save.')
  return body
}

export function workspaceInterfaceApi(api, missionId, entry) {
  if (!nativeInterfaceParent(entry, missionId)) fail('Interfaces require a native workspace inventory entry.')
  const base = `/ipam/workspaces/${Number(missionId)}`
  const validateRow = row => {
    validateWorkspaceInterfaces([row], missionId, entry.id)
    return row.id
  }
  return {
    async list(signal) {
      return validateWorkspaceInterfaces((await api.get(`${base}/${entry.id}/interfaces`, { signal })).data, missionId, entry.id)
    },
    async create(body) {
      const { data } = await api.post(`${base}/${entry.id}/interfaces`, body)
      if (!data || !entryID(data.id) || data.message !== 'Interface created') fail('Unverified interface creation response; check the interface list before any further work.')
      return data
    },
    async update(row, body) {
      const id = validateRow(row)
      if (id < 0 && Object.hasOwn(body, 'sub_interface')) fail('Collected interfaces do not support sub-interfaces.')
      const { data } = await api.put(`${base}/interfaces/${id}`, body)
      if (data?.message !== 'Interface updated') fail('Unverified interface update response; check the interface list before any further work.')
      return data
    },
    async delete(row) {
      const id = validateRow(row)
      const { data } = await api.delete(`${base}/interfaces/${id}`)
      if (data?.message !== 'Interface deleted') fail('Unverified interface deletion response; check the interface list before any further work.')
      return data
    },
  }
}
