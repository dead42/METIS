import test from 'node:test'
import assert from 'node:assert/strict'
import { workspaceExportError, workspaceIPAMExport } from './workspaceExport.js'

test('workspace downloads use only the selected mission and current search, not inventory pagination or Global exports', async () => {
  const calls = []
  const controller = new AbortController()
  const blobs = { csv: new Blob(['Network\r\n192.0.2.1'], { type: 'text/csv' }),
    xlsx: new Blob(['PK workbook'], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }) }
  const api = { get: async (...args) => { calls.push(args); return { data: blobs[args[1].params.format] } } }
  assert.equal(await workspaceIPAMExport(api, '7', 'csv', 'sensor & 192.0.2', controller.signal), blobs.csv)
  assert.deepEqual(calls.pop(), ['/ipam/workspaces/7/export', {
    params: { format: 'csv', search: 'sensor & 192.0.2' }, responseType: 'blob', signal: controller.signal,
  }])
  assert.equal(await workspaceIPAMExport(api, 7, 'xlsx'), blobs.xlsx)
  assert.deepEqual(calls.pop(), ['/ipam/workspaces/7/export', { params: { format: 'xlsx' }, responseType: 'blob', signal: undefined }])
  for (const [id, format, search] of [[null, 'csv', ''], [0, 'xlsx', ''], ['7/8', 'csv', ''], [7, 'pdf', ''], [7, 'csv', 'x'.repeat(201)]]) {
    await assert.rejects(workspaceIPAMExport(api, id, format, search))
  }
  assert.equal(calls.length, 0)
})

test('exports reject empty, JSON, HTML or mismatched-format success responses instead of downloading them', async () => {
  for (const blob of [
    new Blob([], { type: 'text/csv' }), new Blob(['{"detail":"unavailable"}'], { type: 'application/json' }),
    new Blob(['<html>login</html>'], { type: 'text/html' }), new Blob(['workbook'], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }),
  ]) {
    await assert.rejects(workspaceIPAMExport({ get: async () => ({ data: blob }) }, 7, 'csv'), /did not return the requested workspace export/)
  }
})

test('blob errors preserve API status and detail, including validation and export-size failures', async () => {
  for (const [status, detail] of [[403, 'Not a workspace member'], [413, 'Workspace export exceeds 50000 entries; narrow the filters'],
    [503, 'IPAM scope schema is not installed'], [422, [{ loc: ['query', 'search'], msg: 'Too long' }]]]) {
    const error = { message: 'Request failed', response: {
      status, data: new Blob([JSON.stringify({ detail })], { type: 'application/json' }),
    } }
    const result = await workspaceExportError(error)
    assert.ok(result.includes(`HTTP ${status}: `))
    assert.ok(result.includes(typeof detail === 'string' ? detail : 'Too long'))
  }
  assert.equal(await workspaceExportError(new Error('Network Error')), 'Network Error')
  assert.equal(await workspaceExportError({ response: { status: 500, data: new Blob(['Internal Server Error'], { type: 'text/plain' }) } }),
    'HTTP 500: Internal Server Error')
})
