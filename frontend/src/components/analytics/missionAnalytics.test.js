import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import {
  summarizeMissionInvestigations,
  summarizeMissionIntelStats,
} from './missionAnalytics.js'

test('mission investigation summary counts the full scoped response without dropping unfamiliar statuses', () => {
  assert.deepEqual(summarizeMissionInvestigations([
    { status: 'Open' },
    { status: 'in progress' },
    { status: 'Closed' },
    { status: 'Awaiting Review' },
    {},
  ]), {
    total: 5,
    open: 1,
    inProgress: 1,
    closed: 1,
    other: 2,
  })
})

test('mission investigation summary accepts a complete empty response and rejects non-list payloads', () => {
  assert.deepEqual(summarizeMissionInvestigations([]), {
    total: 0,
    open: 0,
    inProgress: 0,
    closed: 0,
    other: 0,
  })
  assert.throws(() => summarizeMissionInvestigations({ items: [] }), /complete list/)
  assert.throws(() => summarizeMissionInvestigations([null]), /invalid record/)
})

test('workspace investigation totals disclose the API default exclusion of Merged records', async () => {
  const component = await readFile(new URL('./MissionAnalyticsSummary.jsx', import.meta.url), 'utf8')
  assert.match(component, /Non-merged investigations in this workspace/)
  assert.match(component, /investigations API excludes Merged records by default/)
  assert.match(component, /Total \(excluding Merged\)/)
})

test('mission Intel Request summary requires every field and returns exact counts', () => {
  assert.deepEqual(summarizeMissionIntelStats({
    total: 8,
    submitted: 2,
    assigned: 1,
    in_progress: 1,
    completed: 3,
    critical_open: 1,
  }), {
    total: 8,
    open: 4,
    completed: 3,
    criticalOpen: 1,
  })

  assert.throws(() => summarizeMissionIntelStats({
    total: 8,
    submitted: 2,
    assigned: 1,
    in_progress: 1,
    completed: 3,
  }), /critical-open/)
})

test('mission Intel Request summary rejects malformed and inconsistent partial statistics', () => {
  assert.throws(() => summarizeMissionIntelStats(null), /not returned/)
  assert.throws(() => summarizeMissionIntelStats({
    total: 0,
    submitted: '',
    assigned: 0,
    in_progress: 0,
    completed: 0,
    critical_open: 0,
  }), /submitted/)
  assert.throws(() => summarizeMissionIntelStats({
    total: 1.5,
    submitted: 0,
    assigned: 0,
    in_progress: 0,
    completed: 0,
    critical_open: 0,
  }), /total/)
  assert.throws(() => summarizeMissionIntelStats({
    total: 2,
    submitted: 1,
    assigned: 1,
    in_progress: 1,
    completed: 0,
    critical_open: 0,
  }), /inconsistent/)
})
