import test from 'node:test'
import assert from 'node:assert/strict'
import { canManageWorkspaceInterfaces, interfaceDraft, interfacePayload, validateWorkspaceInterfaces, workspaceInterfaceApi } from './workspaceInterfaces.js'

const parent = { id: 4, network: '192.0.2.4', origin_mission_id: 7 }
const row = { id: 3, parent_entry_id: 4, origin_mission_id: 7, interface_name: 'Ethernet1', description: 'Old', vlan: 10 }
const scope = { id: '7', canCreate: true, mission: { visibility: 'shared' } }

test('interface management requires a verified native parent and active shared workspace editing, not discovery scan permission', () => {
  assert.equal(canManageWorkspaceInterfaces(scope, parent, 7), true)
  for (const [workspace, entry, mission] of [
    [{ ...scope, canCreate: false }, parent, 7], [{ ...scope, id: '8' }, parent, 7],
    [{ ...scope, mission: { visibility: 'shared', archived_at: '2026-12-17' } }, parent, 7],
    [{ ...scope, mission: { visibility: 'private' } }, parent, 7],
    [scope, { ...parent, origin_mission_id: null }, 7], [scope, { ...parent, origin_mission_id: 8 }, 7],
    [scope, parent, null],
  ]) assert.equal(canManageWorkspaceInterfaces(workspace, entry, mission), false)
})

test('interface projections reject foreign origins/parents, malformed or duplicate IDs while preserving signed collected IDs', () => {
  assert.deepEqual(validateWorkspaceInterfaces([row, { ...row, id: -3 }], '7', 4).map(item => item.id), [3, -3])
  for (const data of [{}, [row, row], [{ ...row, origin_mission_id: null }],
    [{ ...row, origin_mission_id: 8 }], [{ ...row, parent_entry_id: 5 }],
    [{ ...row, id: 0 }], [{ ...row, id: -2147483648 }], [{ ...row, id: '3' }],
    [{ ...row, interface_name: {} }], [{ ...row, vlan: '10' }]]) {
    assert.throws(() => validateWorkspaceInterfaces(data, 7, 4), /valid interfaces/)
  }
})

test('forms send only changed supported fields, clear text explicitly and disclose unsupported VLAN clearing', () => {
  const form = interfaceDraft(row)
  assert.throws(() => interfacePayload(form, row), /No interface changes/)
  assert.deepEqual(interfacePayload({ ...form, description: '' }, row), { description: '' })
  assert.deepEqual(interfacePayload({ ...form, sub_interface: '20' }, row), { sub_interface: '20' })
  assert.deepEqual(interfacePayload({ ...form, vlan: '4094', admin_status: 'shutdown' }, row), { vlan: 4094, admin_status: 'shutdown' })
  assert.throws(() => interfacePayload({ ...form, vlan: '' }, row), /cannot clear an existing VLAN/)
  for (const vlan of ['0', '4095', '1e2', '1.5', 'bad']) {
    assert.throws(() => interfacePayload({ ...form, vlan }, row), /VLAN must be an integer/)
  }
  const enriched = { ...row, id: -3 }
  assert.throws(() => interfacePayload({ ...interfaceDraft(enriched), sub_interface: '10' }, enriched), /do not support/)
  assert.deepEqual(interfacePayload({ ...interfaceDraft(enriched), description: 'Reviewed' }, enriched), { description: 'Reviewed' })
  const create = { ...interfaceDraft(), interface_name: '  Ethernet2  ', origin_mission_id: 99, parent_entry_id: 99, oper_status: 'up' }
  assert.deepEqual(interfacePayload(create), { interface_name: 'Ethernet2', admin_status: 'up' })
  assert.throws(() => interfacePayload({ ...create, interface_name: '   ' }), /required/)
  assert.throws(() => interfacePayload({ ...create, interface_name: 'x'.repeat(101) }), /100 characters/)
})

test('interface CRUD uses only workspace routes and retains negative IDs, with no silent fallback or response acceptance', async () => {
  const calls = []
  let response = [row]
  const request = async (...args) => { calls.push(args); return { data: response } }
  const service = workspaceInterfaceApi({ get: request, post: request, put: request, delete: request }, '7', parent)
  await service.list()
  assert.deepEqual(calls.pop(), ['/ipam/workspaces/7/4/interfaces', { signal: undefined }])
  response = { id: 5, message: 'Interface created' }
  await service.create({ interface_name: 'Ethernet2', admin_status: 'up' })
  assert.deepEqual(calls.pop(), ['/ipam/workspaces/7/4/interfaces', { interface_name: 'Ethernet2', admin_status: 'up' }])
  response = { message: 'Interface updated' }
  await service.update({ ...row, id: -3 }, { description: '' })
  assert.deepEqual(calls.pop(), ['/ipam/workspaces/7/interfaces/-3', { description: '' }])
  response = { message: 'Interface deleted' }
  await service.delete({ ...row, id: -3 })
  assert.deepEqual(calls.pop(), ['/ipam/workspaces/7/interfaces/-3'])
  const before = calls.length
  await assert.rejects(service.delete({ ...row, parent_entry_id: 5 }), /valid interfaces/)
  await assert.rejects(service.update({ ...row, id: -3 }, { sub_interface: '10' }), /do not support/)
  await assert.rejects(service.update({ ...row, id: -3 }, { sub_interface: '' }), /do not support/)
  await assert.rejects(service.update({ ...row, id: -3 }, { sub_interface: null }), /do not support/)
  assert.equal(calls.length, before)
  assert.throws(() => workspaceInterfaceApi({}, 7, { ...parent, origin_mission_id: null }), /native workspace/)
  response = { success: true }
  await assert.rejects(service.update(row, { description: 'changed' }), /Unverified interface update/)
  await assert.rejects(service.delete(row), /Unverified interface deletion/)
  response = { id: -5, message: 'Interface created' }
  await assert.rejects(service.create({ interface_name: 'Ethernet2' }), /Unverified interface creation/)
})
