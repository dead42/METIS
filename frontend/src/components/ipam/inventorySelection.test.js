import test from 'node:test'
import assert from 'node:assert/strict'
import { collectMatchingIds, executeInventoryBatches, executeInventoryUpdates, openInventoryDetail, pageEntryIds, removeDeletedInventoryId, saveInventoryField, togglePageSelection } from './inventorySelection.js'

test('individual deletion removes only that ID, including off-page selections', () => {
  const selected = new Set([1, 2, 300])
  const remaining = removeDeletedInventoryId(selected, { id: 300 })
  assert.deepEqual([...remaining], [1, 2])
  assert.deepEqual([...selected], [1, 2, 300])
  assert.equal(removeDeletedInventoryId(remaining, { id: 999 }), remaining)
  assert.equal(removeDeletedInventoryId(remaining, null), remaining)
})

test('a subnet conflict between matching-ID pages never returns partial selection', async () => {
  const previous = new Set([999])
  const expected = { expected_network: '10.0.0.0/24', expected_location: 'A', expected_subnet_version: '10' }
  await assert.rejects(collectMatchingIds(previous, expected, async params => {
    assert.equal(params.expected_subnet_version, '10')
    assert.equal(params.expected_network, '10.0.0.0/24')
    assert.equal(params.expected_location, 'A')
    if (params.ids_after === 0) return { ids: Array.from({ length: 200 }, (_, i) => i + 1), ids_until: 201 }
    const error = new Error('Subnet changed')
    error.response = { status: 409 }
    throw error
  }), error => error.response?.status === 409)
  assert.deepEqual([...previous], [999])
})

test('inline clearing uses explicit clear instead of an ignored null update', async () => {
  const calls = []
  const update = async data => calls.push(['update', data])
  const clear = async (id, field, expected) => calls.push(['clear', id, field, expected])
  await saveInventoryField(7, 'system_name', null, 'original', update, clear)
  await saveInventoryField(7, 'vlan', null, 0, update, clear)
  await saveInventoryField(7, 'has_elastic', false, true, update, clear)
  await saveInventoryField(7, 'vlan', 0, null, update, clear)
  assert.deepEqual(calls, [
    ['clear', 7, 'system_name', 'original'],
    ['clear', 7, 'vlan', 0],
    ['update', { id: 7, has_elastic: false }],
    ['update', { id: 7, vlan: 0 }],
  ])
})

test('off-page fill-empty sends all IDs and retains unconfirmed IDs after a partial result', async () => {
  const updates = Array.from({ length: 501 }, (_, i) => ({ id: i + 1, changes: { description: 'new' } }))
  const calls = []
  const result = await executeInventoryUpdates(updates, true, async (batch, fill) => {
    calls.push({ batch, fill })
    return { success: batch.slice(0, 498).map(item => item.id),
      skipped: [499], failed: [{ id: 500 }] }
  })
  assert.equal(calls.length, 1)
  assert.equal(calls[0].fill, true)
  assert.equal(result.success.size, 498)
  assert.equal(result.skipped.has(499), true)
  assert.equal(result.success.has(500), false)
  assert.equal(result.success.has(501), false)
  assert.match(result.failure, /remain selected/)
})

test('fill-empty displays the reason a conflicting type change was rejected', async () => {
  const result = await executeInventoryUpdates([{ id: 9, changes: { device_type: 'Router' } }], true,
    async () => ({ success: [], failed: [{ id: 9, error: 'Endpoint-agent coverage is enabled' }] }))
  assert.match(result.failure, /Endpoint-agent coverage is enabled/)
  assert.equal(result.success.has(9), false)
})

test('matching selection keeps prior IDs and uses a fixed high-water mark', async () => {
  const calls = []
  const result = await collectMatchingIds(new Set([999]), { location: 'A' }, async params => {
    calls.push(params)
    return params.ids_after === 0
      ? { ids: Array.from({ length: 200 }, (_, i) => i + 1), ids_until: 210 }
      : { ids: [201, 202], ids_until: 210 }
  })
  assert.equal(result.size, 203)
  assert.equal(result.has(999), true)
  assert.equal(calls[1].ids_after, 200)
  assert.equal(calls[1].ids_until, 210)
  assert.equal(calls[1].location, 'A')
})

test('malformed or drifting ID pages do not return a partial selection', async () => {
  const previous = new Set([999])
  await assert.rejects(collectMatchingIds(previous, {}, async params =>
    params.ids_after === 0
      ? { ids: Array.from({ length: 200 }, (_, i) => i + 1), ids_until: 201 }
      : { ids: [201], ids_until: 202 }), /Invalid inventory ID page/)
  await assert.rejects(collectMatchingIds(previous, {}, async () =>
    ({ ids: [2, 1], ids_until: 2 })), /Invalid inventory ID page/)
  assert.deepEqual([...previous], [999])
})

test('page selection includes subnet and interface children only once', () => {
  const ids = pageEntryIds([
    { id: 1, children: [{ id: 2 }], deviceInterfaces: [{ interfaceChildren: [{ id: 3 }, { id: 2 }] }] },
    { id: 4 },
  ])
  assert.deepEqual([...ids], [1, 2, 3, 4])
})

test('toggling a page preserves selections outside it', () => {
  const page = new Set([1, 2, 3])
  const selected = togglePageSelection(new Set([2, 9]), page)
  assert.deepEqual([...selected].sort(), [1, 2, 3, 9])
  assert.deepEqual([...togglePageSelection(selected, page)], [9])
  assert.deepEqual([...togglePageSelection(new Set([9]), new Set())], [9])
})

test('bulk update batches preserve failed and unprocessed IDs', async () => {
  const ids = Array.from({ length: 510 }, (_, i) => i + 1)
  let calls = 0
  const result = await executeInventoryBatches(ids, 'update', 'description', 'new', {
    update: async batch => {
      calls++
      assert.equal(batch.length, 500)
      assert.deepEqual(batch[0], { id: 1, changes: { description: 'new' } })
      return { success: batch.slice(0, 499).map(item => item.id), failed: [{ id: 500 }] }
    },
  })
  assert.equal(calls, 1)
  assert.equal(result.succeeded.size, 499)
  assert.equal(result.succeeded.has(500), false)
  assert.equal(result.succeeded.has(501), false)
  assert.match(result.failure, /failed/)
})

test('ambiguous delete response retains the whole batch for review', async () => {
  const result = await executeInventoryBatches([1, 2], 'delete', '', '', {
    delete: async () => ({ deleted: 1 }),
  })
  assert.equal(result.succeeded.size, 0)
  assert.match(result.failure, /remain selected/)
})

test('opening a detail fetches only the requested full entry', async () => {
  const controller = new AbortController()
  const entry = { id: 1, network: '10.0.0.1', comments: [{ comment: 'full detail' }] }
  let opened
  await openInventoryDetail(1, controller.signal, async (id, signal) => {
    assert.equal(id, 1)
    assert.equal(signal, controller.signal)
    return entry
  }, value => { opened = value })
  assert.equal(opened, entry)
})

test('cancelled or failed detail requests never open a panel', async () => {
  const controller = new AbortController()
  let opens = 0
  await openInventoryDetail(1, controller.signal, async () => {
    controller.abort()
    return { id: 1 }
  }, () => { opens++ })
  await assert.rejects(openInventoryDetail(2, new AbortController().signal, async () => {
    throw new Error('not found')
  }, () => { opens++ }), /not found/)
  assert.equal(opens, 0)
})
