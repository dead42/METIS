import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { boardInvalidationKeys, invalidateBoardQueries } from './messageBoardCache.js'

test('Board invalidations include Global and normalized workspace query scopes', async () => {
  const keys = boardInvalidationKeys({
    families: ['board-thread', 'board-subscription', 'board-bookmark', 'board-threads'],
    missionIds: [null, 11, '11'],
    threadId: 42,
  })

  assert.deepEqual(keys, [
    ['board-thread', null, 42],
    ['board-thread', '11', 42],
    ['board-subscription', null, 42],
    ['board-subscription', '11', 42],
    ['board-bookmark', null, 42],
    ['board-bookmark', '11', 42],
    ['board-threads', null],
    ['board-threads', '11'],
  ])
})

test('Board query invalidator forwards scoped keys to React Query', async () => {
  const invalidated = []
  const queryClient = {
    invalidateQueries: async ({ queryKey }) => {
      invalidated.push(queryKey)
    },
  }

  await invalidateBoardQueries(queryClient, {
    families: ['board-unread', 'board-channels', 'board-global-search'],
    missionIds: ['7', 7],
    threadId: 9,
  })

  assert.deepEqual(invalidated, [
    ['board-unread', '7'],
    ['board-channels', '7'],
    ['board-global-search', '7'],
  ])
})

test('Board collection changes can invalidate all detail caches within each scope', () => {
  assert.deepEqual(boardInvalidationKeys({
    families: ['board-thread', 'board-subscription', 'board-bookmark'],
    missionIds: [null, 14],
  }), [
    ['board-thread', null],
    ['board-thread', '14'],
    ['board-subscription', null],
    ['board-subscription', '14'],
    ['board-bookmark', null],
    ['board-bookmark', '14'],
  ])
})

test('Message Board mutations route cache invalidation through the scoped helper', async () => {
  const source = await readFile(new URL('./MessageBoard.jsx', import.meta.url), 'utf8')

  assert.doesNotMatch(source, /queryClient\.invalidateQueries\(/)
  assert.match(source, /missionIds: \[missionId, threadScopeId\]/)
  assert.match(source, /missionIds: \[viewMissionId, missionId\]/)
  assert.match(source, /invalidateThreadQueries\(\['board-subscription'\]\)/)
  assert.match(source, /invalidateThreadQueries\(\['board-bookmark', 'board-threads', 'board-global-search'\]\)/)
})
