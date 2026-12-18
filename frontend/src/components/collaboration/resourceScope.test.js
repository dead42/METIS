import { test } from 'node:test'
import assert from 'node:assert/strict'
import { resourceCreatePayload, resourceScopeParams } from './resourceScope.js'

test('resource requests use workspace context without leaking it to global requests', () => {
  assert.deepEqual(resourceScopeParams('7'), { mission_id: '7' })
  assert.deepEqual(resourceScopeParams(null), {})
  assert.deepEqual(resourceCreatePayload({ name: 'synthetic', origin_mission_id: 9 }, '7'),
    { name: 'synthetic', origin_mission_id: 7 })
  assert.deepEqual(resourceCreatePayload({ name: 'synthetic' }, null),
    { name: 'synthetic', origin_mission_id: null })
})
