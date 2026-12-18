import test from 'node:test'
import assert from 'node:assert/strict'
import { workListScopeFilters } from './workListScope.js'

test('global work lists include records from all workspaces', () => {
  assert.deepEqual(workListScopeFilters(null, false), {})
})

test('workspace lists default to the selected workspace', () => {
  assert.deepEqual(workListScopeFilters('12', false), { mission_id: '12' })
})

test('workspace lists can explicitly expand to all accessible records', () => {
  assert.deepEqual(workListScopeFilters('12', true), {})
})
