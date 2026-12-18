import test from 'node:test'
import assert from 'node:assert/strict'
import { canImportWorkspace, uploadWorkspaceImport, validateWorkspaceImportFile, validateWorkspaceImportResult, workspaceImportError, workspaceImportLimit } from './workspaceImport.js'

const summary = { errors: [], total_rows: 2, interfaces_total: 1, created: 0, interfaces_imported: 0,
  skipped: 1, would_create: 1, would_import_interfaces: 1 }
const scope = { id: '7', canCreate: true, mission: { visibility: 'shared' } }
const user = { is_admin: true }

test('workspace import is restricted to active administrators editing an active shared workspace', () => {
  assert.equal(canImportWorkspace(user, scope, 7), true)
  for (const [actor, workspace, missionId] of [
    [{}, scope, 7], [null, scope, 7], [{ ...user, is_active: false }, scope, 7],
    [user, { ...scope, canCreate: false }, 7], [user, scope, 8],
    [user, { ...scope, mission: { visibility: 'private' } }, 7],
    [user, { ...scope, mission: { visibility: 'shared', archived_at: '2026-12-17' } }, 7],
  ]) assert.equal(canImportWorkspace(actor, workspace, missionId), false)
})

test('file guards enforce supported extensions and an 8 MB nonempty limit before upload', () => {
  for (const file of [null, { name: 'data.xls', size: 10 }, { name: 'data.csv', size: 0 },
    { name: 'data.csv', size: workspaceImportLimit + 1 }]) assert.throws(() => validateWorkspaceImportFile(file))
  for (const name of ['data.CSV', 'data.tsv', 'data.txt', 'data.xlsx']) {
    assert.equal(validateWorkspaceImportFile({ name, size: workspaceImportLimit }).name, name)
  }
})

test('preview and apply reupload the same file with explicit scoped multipart insert-only contracts', async () => {
  const calls = []
  const file = new File(['Network,Network Location,Origin Mission ID\n192.0.2.1,Lab,7\n'], 'inventory.csv')
  const api = { post: async (...args) => {
    calls.push(args)
    const apply = args[1].get('apply') === 'true'
    return { data: { ...summary, mode: apply ? 'apply' : 'dry_run', created: apply ? 1 : 0, interfaces_imported: apply ? 1 : 0 } }
  } }
  const controller = new AbortController()
  await uploadWorkspaceImport(api, '7', file, false, controller.signal)
  await uploadWorkspaceImport(api, 7, file, true)
  for (const [index, call] of calls.entries()) {
    assert.equal(call[0], '/ipam/workspaces/7/import')
    assert.equal(call[1].get('mode'), 'insert_only')
    assert.equal(call[1].get('apply'), String(Boolean(index)))
    assert.equal(call[1].get('file').name, file.name)
    assert.equal(await call[1].get('file').text(), await file.text())
    assert.notEqual(call[2].headers['Content-Type'], 'application/json')
  }
  assert.equal(calls[0][2].signal, controller.signal)
  await assert.rejects(uploadWorkspaceImport(api, null, file, true), /valid workspace/)
  assert.equal(calls.length, 2)
})

test('preview errors remain inspectable and unverified apply responses cannot be treated as success', () => {
  const errors = [{ sheet: 'entries', row: 2, message: 'Origin Mission ID must equal the selected workspace' }]
  assert.deepEqual(validateWorkspaceImportResult({ mode: 'dry_run', errors, created: 0, interfaces_imported: 0 }, false).errors, errors)
  for (const response of [{ ...summary, mode: 'dry_run' }, { ...summary, mode: 'apply', errors },
    { ...summary, mode: 'apply', created: undefined }, { mode: 'apply', errors: [], created: 1, interfaces_imported: 0 }]) {
    assert.throws(() => validateWorkspaceImportResult(response, true))
  }
  for (const detail of [{ errors, mode: 'rejected' }, JSON.stringify({ errors, mode: 'rejected' })]) {
    assert.deepEqual(workspaceImportError({ response: { status: 422, data: { detail } } }).rows, errors)
  }
})
