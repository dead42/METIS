export function ipamScopeParams(missionId, params = {}) {
  return missionId ? { ...params, mission_id: Number(missionId) } : { ...params }
}

export function ipamCreatePayload(data, missionId) {
  return { ...data, origin_mission_id: missionId ? Number(missionId) : null }
}

export function validateIPAMScope(data, missionId) {
  if (!data || !Array.isArray(data.entries) ||
      (missionId && data.entries.some(entry => String(entry.origin_mission_id) !== String(missionId)))) {
    throw new Error('The server did not return workspace-scoped inventory.')
  }
  return data
}

export function validateIPAMDetail(entry, missionId) {
  if (!entry || (missionId && String(entry.origin_mission_id) !== String(missionId))) {
    throw new Error('The server did not return a workspace-scoped entry.')
  }
  return entry
}

export function ipamOrigin(entry) {
  if (!Object.hasOwn(entry, 'origin_mission_id')) return 'Unknown'
  return entry.origin_mission_id == null ? 'Global Operations' : `Mission #${entry.origin_mission_id}`
}

export function workspaceIPAMApi(api) {
  return {
    async list(missionId, params, signal) {
      const { data } = await api.get('/ipam', { params: ipamScopeParams(missionId, params), signal })
      return validateIPAMScope(data, missionId)
    },
    async detail(id, missionId, signal) {
      const { data } = await api.get(`/ipam/entries/${id}`, { params: ipamScopeParams(missionId), signal })
      return validateIPAMDetail(data, missionId)
    },
    async create(data, missionId) {
      const { data: result } = await api.post('/ipam', ipamCreatePayload(data, missionId))
      validateIPAMDetail(result, missionId)
      if (!missionId && result.origin_mission_id != null) {
        throw new Error('The server did not create a Global Operations entry.')
      }
      return result
    },
    async update(id, data, missionId) {
      if (!missionId) throw new Error('A workspace is required to edit this entry.')
      const { data: result } = await api.put(`/ipam/${id}`, data, { params: ipamScopeParams(missionId) })
      return validateIPAMDetail(result, missionId)
    },
  }
}
