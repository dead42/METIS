import test from 'node:test'
import assert from 'node:assert/strict'
import { ipamOrigin, workspaceIPAMApi } from './ipamWorkspace.js'

test('workspace requests use the scoped list and detail contract and preserve creation origin', async () => {
  const calls = []
  const api = workspaceIPAMApi({
    async get(url, config) {
      calls.push({ url, ...config })
      return { data: url === '/ipam' ? { entries: [{ id: 8, origin_mission_id: 17 }], total: 1 } : { id: 8, origin_mission_id: 17 } }
    },
    async post(url, body) {
      calls.push({ url, body })
      return { data: { id: 8, origin_mission_id: 17 } }
    },
  })
  const signal = new AbortController().signal
  await api.list('17', { limit: 50, offset: 50, search: 'host' }, signal)
  await api.detail(8, '17', signal)
  await api.create({ network: '192.0.2.1', origin_mission_id: 99 }, '17')
  assert.deepEqual(calls, [
    { url: '/ipam', params: { limit: 50, offset: 50, search: 'host', mission_id: 17 }, signal },
    { url: '/ipam/entries/8', params: { mission_id: 17 }, signal },
    { url: '/ipam', body: { network: '192.0.2.1', origin_mission_id: 17 } },
  ])
})

test('global reads omit mission scope and display provenance without inventing an origin', async () => {
  const calls = []
  const api = workspaceIPAMApi({ get: async (url, config) => {
    calls.push({ url, params: config.params })
    return { data: url === '/ipam' ? { entries: [], total: 0 } : { id: 3 } }
  } })
  await api.list(null, { limit: 50 })
  await api.detail(3, null)
  assert.deepEqual(calls, [{ url: '/ipam', params: { limit: 50 } }, { url: '/ipam/entries/3', params: {} }])
  assert.equal(ipamOrigin({ origin_mission_id: null }), 'Global Operations')
  assert.equal(ipamOrigin({ origin_mission_id: 7 }), 'Mission #7')
  assert.equal(ipamOrigin({}), 'Unknown')
})

test('global creation sends a null origin and rejects a different workspace origin', async () => {
  const bodies = []
  let origin = null
  const api = workspaceIPAMApi({ post: async (_url, body) => {
    bodies.push(body)
    return { data: { id: 2, origin_mission_id: origin } }
  } })
  await api.create({ network: '192.0.2.1', origin_mission_id: 8 }, null)
  assert.equal(bodies[0].origin_mission_id, null)
  origin = 8
  await assert.rejects(api.create({ network: '192.0.2.1' }, null), /Global Operations/)
})

test('workspace edits carry the selected context and reject mismatched responses', async () => {
  const calls = []
  let origin = 7
  const api = workspaceIPAMApi({ put: async (url, body, config) => {
    calls.push({ url, body, params: config.params })
    return { data: { id: 8, origin_mission_id: origin } }
  } })
  await api.update(8, { system_name: 'sensor' }, '7')
  assert.deepEqual(calls, [{ url: '/ipam/8', body: { system_name: 'sensor' }, params: { mission_id: 7 } }])
  origin = 8
  await assert.rejects(api.update(8, { system_name: 'sensor' }, '7'), /workspace-scoped entry/)
  await assert.rejects(api.update(8, {}, null), /workspace is required/)
  assert.equal(calls.length, 2)
})

test('scope mismatch or unsupported response fails closed instead of displaying global entries', async () => {
  let response = { entries: [{ id: 1, origin_mission_id: null }], total: 1 }
  const api = workspaceIPAMApi({ get: async () => ({ data: response }) })
  await assert.rejects(api.list('7', {}), /workspace-scoped inventory/)
  response = { id: 1, origin_mission_id: 8 }
  await assert.rejects(api.detail(1, '7'), /workspace-scoped entry/)
  response = [{ id: 1 }]
  await assert.rejects(api.list('7', {}), /workspace-scoped inventory/)
  response = { entries: [{ id: 1 }], total: 1 }
  await assert.rejects(api.list('7', {}), /workspace-scoped inventory/)
})
