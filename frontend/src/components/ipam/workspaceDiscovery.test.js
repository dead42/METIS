import test from 'node:test'
import assert from 'node:assert/strict'
import { assignedDiscoverySources, canCollectWorkspace, discoveryError, scanPorts, selectedWorkspaceIds, workspaceDiscoveryApi } from './workspaceDiscovery.js'

const entries = [{ id: 4, network: '192.0.2.4', origin_mission_id: 7 }]

test('discovery rejects implicit, duplicate, foreign and oversized inventory selections and invalid ports', () => {
  for (const selection of [[], [entries[0], entries[0]], [{ ...entries[0], origin_mission_id: null }],
    [{ ...entries[0], id: '4' }], Array.from({ length: 101 }, (_, index) => ({ ...entries[0], id: index + 1 }))]) {
    assert.throws(() => selectedWorkspaceIds(selection, 7), /Select 1–100/)
  }
  assert.deepEqual(selectedWorkspaceIds(entries, '7'), [4])
  assert.deepEqual(scanPorts('22, 443,65535'), [22, 443, 65535])
  for (const value of ['', '22,22', '0', '65536', '1e2', '22-80', '80,', Array.from({ length: 17 }, (_, i) => i + 1).join(',')]) {
    assert.throws(() => scanPorts(value), /distinct TCP ports/)
  }
})

test('collection requires discovery permission and active shared workspace editing', () => {
  const scope = { id: '7', mission: {}, canCreate: true }
  const user = { ipam_discovery_permissions: ['ipam_discovery_scan'] }
  assert.equal(canCollectWorkspace(user, scope, 7), true)
  for (const [actor, workspace, mission] of [
    [null, scope, 7], [{}, scope, 7], [user, { ...scope, canCreate: false }, 7],
    [{ ...user, is_active: false }, scope, 7], [user, scope, 8], [user, { ...scope, mission: null }, 7],
  ]) assert.equal(canCollectWorkspace(actor, workspace, mission), false)
  assert.equal(canCollectWorkspace({ is_admin: true }, scope, 7), true)
})

test('only assigned enabled Elasticsearch sources are offered; empty assignments never mean Global', () => {
  const sources = [
    { id: 1, name: 'Allowed', source_type: 'elasticsearch', enabled: true },
    { id: 2, name: 'Unassigned', source_type: 'elasticsearch', enabled: true },
    { id: 3, name: 'Disabled', source_type: 'elasticsearch', enabled: false },
    { id: 4, name: 'Other', source_type: 'splunk', enabled: true },
  ]
  assert.deepEqual(assignedDiscoverySources({ source_ids: [1, 3, 4], sources }).map(row => row.id), [1])
  assert.deepEqual(assignedDiscoverySources({ source_ids: [], sources }), [])
  assert.throws(() => assignedDiscoverySources({ sources }), /assignments/)
})

test('scoped contracts preserve cursors, IDs and error details and reject unverified provenance', async () => {
  const calls = []
  let response = { items: [{ id: 20, origin_mission_id: 7 }], next_before_id: 20 }
  const api = workspaceDiscoveryApi({
    get: async (...args) => { calls.push(args); return { data: response } },
    post: async (...args) => { calls.push(args); return { data: response } },
  }, 7)
  await api.history(false, 40)
  assert.deepEqual(calls.pop(), ['/ipam/workspaces/7/scans', { params: { limit: 25, before_id: 40 }, signal: undefined }])
  response = { items: [{ id: 20, origin_mission_id: 8 }], next_before_id: null }
  await assert.rejects(api.history(false, null), /workspace-scoped/)
  response = { id: 20, origin_mission_id: 7, targets: [{ id: 30, origin_mission_id: 7, job_id: 99, ipam_entry_id: 4 }] }
  await assert.rejects(api.detail(false, 20), /provenance/)
  response = { id: 20, origin_mission_id: 7, source_id: 1, observations: [{ id: 30, origin_mission_id: 7, run_id: 20, source_id: 2 }] }
  await assert.rejects(api.detail(true, 20), /provenance/)
  response = { id: 20, origin_mission_id: 7, source_id: 1, scope_entries: {}, observations: [] }
  await assert.rejects(api.detail(true, 20), /Invalid workspace passive/)
  response = { id: 20, origin_mission_id: 7, status: 'queued', targets: [{ id: 30, origin_mission_id: 7, job_id: 20, ipam_entry_id: 4, ports: '443' }] }
  await assert.rejects(api.detail(false, 20), /Invalid workspace scan/)
  const before = calls.length
  await assert.rejects(api.createScan([{ ...entries[0], network: '192.0.2.0/24' }], '443'), /individual IP/)
  await assert.rejects(api.createScan([{ ...entries[0], do_not_scan: true }], '443'), /do-not-scan/)
  await assert.rejects(api.passive(entries, 2, '7d', [{ id: 1 }]), /assigned/)
  assert.equal(calls.length, before)
  response = { mission_id: 8, job_id: 20, status: 'queued' }
  await assert.rejects(api.createScan(entries, '443'), /unverified/)
  response = { mission_id: 7, source_id: 1, run_id: 21 }
  await api.passive(entries, 1, '24h', [{ id: 1 }])
  assert.deepEqual(calls.pop(), ['/ipam/workspaces/7/discovery/runs', { source_id: 1, scope_entry_ids: [4], time_range: '24h' }])
  assert.equal(discoveryError({ response: { status: 503, data: { detail: 'Workspace scan persistence is not installed' } } }),
    'HTTP 503: Workspace scan persistence is not installed')
})
