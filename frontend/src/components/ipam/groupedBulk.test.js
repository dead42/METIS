import test from 'node:test'
import assert from 'node:assert/strict'
import { executeGroupedDeletes, executeGroupedUpdates } from './groupedBulk.js'

test('multi-field updates batch and retain skipped, failed and unprocessed IDs', async () => {
  const ids = Array.from({ length: 501 }, (_, i) => i + 1)
  let calls = 0
  const result = await executeGroupedUpdates(ids, { description: 'reviewed', has_hx: false }, true,
    async (updates, fillEmpty) => {
      calls++
      assert.equal(fillEmpty, true)
      assert.equal(updates.length, 500)
      assert.deepEqual(updates[0].changes, { description: 'reviewed', has_hx: false })
      return { success: updates.slice(0, 498).map(item => item.id),
        skipped: [499], failed: [{ id: 500, error: 'Update failed' }] }
    })
  assert.equal(calls, 1)
  assert.equal(result.succeeded.size, 498)
  assert.deepEqual([...result.skipped], [499])
  assert.match(result.failure, /remain selected/)
})

test('ambiguous and contradictory update outcomes retain the whole batch', async () => {
  for (const response of [
    { success: [1], skipped: [], failed: [] },
    { success: [1], skipped: [1], failed: [{ id: 2, error: 'Denied' }] },
    { success: [1, 3], failed: [] },
  ]) {
    const result = await executeGroupedUpdates([1, 2], { description: 'x' }, false, async () => response)
    assert.equal(result.succeeded.size, 0)
    assert.match(result.failure, /Ambiguous/)
  }
})

test('delete stops after an ambiguous or denied batch and retains it', async () => {
  const ids = Array.from({ length: 1001 }, (_, i) => i + 1)
  let calls = 0
  const result = await executeGroupedDeletes(ids, async batch => {
    calls++
    if (calls === 1) return { deleted: batch.length, failed: 0 }
    throw Object.assign(new Error('Conflict'), { response: { data: { detail: 'Selection changed' } } })
  })
  assert.equal(calls, 2)
  assert.equal(result.succeeded.size, 1000)
  assert.equal(result.succeeded.has(1001), false)
  assert.match(result.failure, /Selection changed/)
  const ambiguous = await executeGroupedDeletes([1], async () => ({ deleted: 1, failed: 1 }))
  assert.equal(ambiguous.succeeded.size, 0)
  assert.match(ambiguous.failure, /Ambiguous/)
})
