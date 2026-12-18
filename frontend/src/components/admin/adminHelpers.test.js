import { test } from 'node:test'
import assert from 'node:assert/strict'
import { auditExportError, auditWriteWarning, fetchAuditExport } from './auditExport.js'
import { deliveryList, fetchDeliveryAttempts, migrateWebhookSecrets, queuedDeliveryIds, resumeWebhookDeliveries, webhookEventOptions, webhookPayload } from './webhookForm.js'
import { consumerDescription, fetchIntegrationHealthPage, fetchWebhookHealth, formatHealthTime, scheduleAlerts, scheduleConfigKey, schedulePayload, scheduleRefreshDecision } from './integrationHealth.js'
import { makeIntegrityForm, integrityResultMatches, replaceBackupOverride } from './backupIntegrity.js'
import { remoteTransportWarning } from './remoteImport.js'
import { previewSource, sourcePayload, sourceTestStatus, testSourceDraft } from './dataSourceHelpers.js'

test('data source draft tests use saved-source context without persisting form state', async () => {
  const form = {
    source_type: 'postgresql',
    connection_config: { host: 'db.example', has_password: true, auth_type: 'basic' },
    query_config: { schemas: ['public', ''], search_tables: [{ table: 'events', text_columns: [' message', ''], ip_columns: ['src'], timestamp_column: '' }] },
  }
  const calls = []
  const saved = async (...args) => { calls.push(['saved', ...args]); return { ok: true } }
  const adhoc = async (...args) => { calls.push(['adhoc', ...args]); return { ok: true } }
  await testSourceDraft(form, 17, saved, adhoc)
  await testSourceDraft(form, 'new', saved, adhoc)
  await testSourceDraft(form, 17, saved, adhoc, true)
  assert.equal(calls[0][0], 'saved')
  assert.equal(calls[0][1], 17)
  assert.equal(calls[1][0], 'adhoc')
  assert.deepEqual(calls[2], ['saved', 17, {}])
  assert.deepEqual(calls[0][2].query_config.search_tables[0].text_columns, ['message'])
  assert.deepEqual(form.query_config.search_tables[0].text_columns, [' message', ''])
  assert.throws(() => sourcePayload({ ...form, query_config: { search_tables: [{ table: 'events' }] } }), /at least one/)
  assert.throws(() => sourcePayload({ ...form, query_config: { search_tables: [{ table: 'public.events', ip_columns: ['src'] }] } }), /simple table/)
})

test('data source test status distinguishes fresh, stale, and untested observations', () => {
  const now = Date.parse('2026-12-15T12:00:00Z')
  assert.equal(sourceTestStatus({}, now).label, 'Untested')
  assert.equal(sourceTestStatus({ last_test_status: 'success', last_tested_at: '2026-12-15T11:00:00Z' }, now).kind, 'success')
  assert.equal(sourceTestStatus({ last_test_status: 'failed: Timed out', last_tested_at: '2026-12-15T11:00:00Z' }, now).detail, 'Timed out')
  assert.equal(sourceTestStatus({ last_test_status: 'success', last_tested_at: '2026-12-13T11:00:00Z' }, now).label, 'Stale test')
  assert.equal(sourceTestStatus({ last_test_status: 'success', last_tested_at: null }, now).label, 'Stale test')
})

test('scheduled source alerts disclose partial runs, stale checks and changed mappings', () => {
  const now = Date.parse('2026-12-15T12:00:00Z')
  const schedule = {
    enabled: true, interval_seconds: 900, status: 'partial',
    selections: [{ source_id: 1 }, { source_id: 2 }],
    results: {
      1: { health: 'failed', last_checked_at: '2026-12-15T11:00:00Z', schema_check: { status: 'changed' } },
      2: { health: 'unknown', last_checked_at: '2026-12-15T11:55:00Z', schema_check: { status: 'unknown' } },
    },
  }
  const messages = scheduleAlerts(schedule, now).map(alert => alert.message)
  assert.ok(messages.some(message => message.includes('partial')))
  assert.ok(messages.some(message => message.includes('credentials')))
  assert.ok(messages.some(message => message.includes('stale')))
  assert.ok(messages.some(message => message.includes('changed')))
  assert.ok(messages.some(message => message.includes('could not be checked')))
  assert.deepEqual(scheduleAlerts({ ...schedule, enabled: false }, now), [])
})

test('source preview sends a bounded query and rejects invalid responses', async () => {
  const calls = []
  assert.deepEqual(await previewSource(4, '  192.0.2.1  ', async (...args) => {
    calls.push(args)
    return { status: 'limited', count: 1000 }
  }), { status: 'limited', count: 1000 })
  assert.deepEqual(calls, [[4, '192.0.2.1']])
  await assert.rejects(() => previewSource(4, ' ', async () => ({})), /1–200/)
  await assert.rejects(() => previewSource(4, 'test', async () => ({ status: 'ok', count: 1001 })), /Invalid/)
  await assert.rejects(() => previewSource(4, 'test', async () => { throw new Error('unavailable') }), /unavailable/)
})

test('audit export requests one snapshot with filters as a blob', async () => {
  const blob = new Blob(['header\n'], { type: 'text/csv' })
  const calls = []
  assert.equal(await fetchAuditExport(async (url, config) => {
    calls.push({ url, config })
    return { data: blob }
  }, 'auth', 'login'), blob)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, '/admin/audit-log/export')
  assert.deepEqual(calls[0].config.params, { category: 'auth', action: 'login' })
  assert.equal(calls[0].config.responseType, 'blob')
  await assert.rejects(() => fetchAuditExport(async () => ({ data: new Blob(['error'], { type: 'application/json' }) })), /invalid/)
  await assert.rejects(() => fetchAuditExport(async () => { throw new Error('network failure') }), /network failure/)
})

test('audit export displays JSON blob errors and HTTP failures', async () => {
  const data = new Blob([JSON.stringify({ detail: 'Export unavailable' })], { type: 'application/json' })
  assert.equal(await auditExportError({ response: { status: 500, data } }), 'Export unavailable')
  assert.equal(await auditExportError({ response: { status: 503, data: new Blob(['bad']) } }), 'Server returned HTTP 503.')
})

test('audit write warning is shown only when failures are reported', () => {
  assert.equal(auditWriteWarning({ status: 'no_failures_observed', failure_count: 0 }), null)
  assert.equal(auditWriteWarning(undefined), null)
  assert.equal(auditWriteWarning({ status: 'degraded', failure_count: 2 }), '2 audit write failures observed.')
  assert.equal(auditWriteWarning({ status: 'degraded' }), 'Audit write failures observed.')
})

test('webhook updates only send a replacement secret when provided', () => {
  const form = { name: 'Hook', secret: '', events: ['status_changed'] }
  assert.deepEqual(webhookPayload(form, true), { name: 'Hook', events: ['status_changed'] })
  assert.equal(webhookPayload({ ...form, secret: 'new' }, true).secret, 'new')
  assert.equal(webhookPayload(form, false).secret, '')
})

test('webhook event choices include emitted events and preserve legacy selections', () => {
  const choices = webhookEventOptions([])
  for (const id of ['investigation_merged', 'intel_request_created', 'intel_request_completed']) {
    assert.ok(choices.some(event => event.id === id))
  }
  assert.ok(!choices.some(event => event.id === 'analyst_assigned'))
  const legacy = webhookEventOptions(['analyst_assigned']).find(event => event.id === 'analyst_assigned')
  assert.match(legacy.label, /legacy \/ unsupported/)
  assert.deepEqual(webhookPayload({ events: ['analyst_assigned'], secret: '' }, true).events, ['analyst_assigned'])
})

test('secret migration processes pages sequentially and reports progress without secrets', async () => {
  const requests = []
  const progress = []
  const result = await migrateWebhookSecrets(async payload => {
    requests.push(payload)
    return requests.length === 1 ? { migrated: 25, next_after_id: 38 } : { migrated: 2, next_after_id: null }
  }, count => progress.push(count))
  assert.deepEqual(requests, [{ after_id: 0, limit: 25 }, { after_id: 38, limit: 25 }])
  assert.deepEqual(progress, [25, 27])
  assert.deepEqual(result, { migrated: 27, interrupted: false })
})

test('secret migration stops on bad pages, failures, or leaving the page', async () => {
  await assert.rejects(() => migrateWebhookSecrets(async () => ({ migrated: 1, next_after_id: 0 }), () => {}), /Invalid/)
  await assert.rejects(() => migrateWebhookSecrets(async () => { throw new Error('unavailable') }, () => {}), /unavailable/)
  let requests = 0
  const result = await migrateWebhookSecrets(async () => { requests++; return { migrated: 1, next_after_id: 1 } }, () => {}, () => requests === 0)
  assert.equal(requests, 1)
  assert.deepEqual(result, { migrated: 1, interrupted: true })
})

test('webhook delivery results require real queued IDs and valid history metadata', () => {
  assert.deepEqual(queuedDeliveryIds({ delivery_ids: [4, 5], status: 'queued' }), [4, 5])
  assert.throws(() => queuedDeliveryIds({ delivery_ids: [4], status: 'failed' }), /Invalid/)
  assert.throws(() => queuedDeliveryIds({ delivery_ids: [] }), /Invalid/)
  assert.throws(() => queuedDeliveryIds({ success: true }), /Invalid/)
  const history = [{ id: 4, state: 'pending', attempt_count: 0 }]
  assert.equal(deliveryList(history), history)
  assert.throws(() => deliveryList({ deliveries: history }), /Invalid/)
})

test('attempt details load only the requested delivery and reject errors or invalid data', async () => {
  const calls = []
  const attempts = [{ attempt_number: 1, outcome: 'http_error', status_code: 503 }]
  assert.equal(await fetchDeliveryAttempts(async url => { calls.push(url); return { data: attempts } }, 7, 42), attempts)
  assert.deepEqual(calls, ['/webhooks/7/deliveries/42/attempts'])
  await assert.rejects(() => fetchDeliveryAttempts(async () => ({ data: [{}] }), 7, 42), /Invalid/)
  await assert.rejects(() => fetchDeliveryAttempts(async () => { throw new Error('unavailable') }, 7, 42), /unavailable/)
})

test('resume requests only the selected webhook and propagates errors', async () => {
  const calls = []
  await resumeWebhookDeliveries(async (...args) => calls.push(args), 17)
  assert.deepEqual(calls, [['/webhooks/17/resume']])
  await assert.rejects(() => resumeWebhookDeliveries(async () => { throw new Error('unavailable') }, 17), /unavailable/)
})

test('webhook health follows cursor pages and rejects invalid cursors', async () => {
  const cursors = []
  const items = await fetchWebhookHealth(async params => {
    cursors.push(params.get('after_id'))
    return cursors.length === 1
      ? { items: [{ id: 2 }], next_after_id: 2 }
      : { items: [{ id: 5 }], next_after_id: null }
  })

  assert.deepEqual(cursors, ['0', '2'])
  assert.deepEqual(items.map(item => item.id), [2, 5])
  await assert.rejects(() => fetchWebhookHealth(async () => ({ items: [], next_after_id: 0 })), /cursor/)
  assert.equal(formatHealthTime(null), 'Unknown')
  assert.equal(formatHealthTime('not a date'), 'Unknown')
})

test('integration health requests a bounded source page and rejects invalid cursors', async () => {
  const calls = []
  const data = { items: [{ id: 8, health: 'unknown' }], next_after_id: 8 }
  assert.deepEqual(await fetchIntegrationHealthPage(async (url, config) => {
    calls.push({ url, config })
    return { data }
  }, 'rule_repository', 2), data)
  assert.deepEqual(calls, [{ url: '/admin/integration-health', config: { params: { kind: 'rule_repository', limit: 50, after_id: 2 } } }])
  await assert.rejects(() => fetchIntegrationHealthPage(async () => ({ data: { items: [], next_after_id: 2 } }), 'webhook', 2), /Invalid/)
  await assert.rejects(() => fetchIntegrationHealthPage(async () => ({ data: { items: [] } }), 'webhook', 0), /Invalid/)
  await assert.rejects(() => fetchIntegrationHealthPage(async () => { throw new Error('unavailable') }, 'data_source', 0), /unavailable/)
})

test('linked consumer labels distinguish configured and observed relationships', () => {
  assert.equal(consumerDescription({ capability: 'ai_tools', relationship: 'configured' }), 'ai tools (configured)')
  assert.equal(consumerDescription({ consumer: 'ipam_passive_collection', relationship: 'observed' }), 'ipam passive collection (observed)')
  assert.equal(consumerDescription(null), 'Unknown consumer (unknown relationship)')
})

test('schedule opt-in sends only validated fields and strips server metadata', () => {
  const form = { enabled: true, interval_seconds: '900', timeout_seconds: '5', selections: [
    { source_id: '12', index: 'logs-2026', field: 'source.ip', created_at: 'ignored' },
    { source_id: 13, index: '', field: '' },
  ] }
  assert.deepEqual(schedulePayload(form), { enabled: true, interval_seconds: 900, timeout_seconds: 5, selections: [
    { source_id: 12, index: 'logs-2026', field: 'source.ip' }, { source_id: 13, index: null, field: null },
  ] })
  assert.deepEqual(schedulePayload({ ...form, enabled: false, selections: [] }).selections, [])
  assert.throws(() => schedulePayload({ ...form, selections: [] }), /at least one/)
  assert.throws(() => schedulePayload({ ...form, selections: Array(11).fill(form.selections[0]) }), /at most 10/)
  assert.throws(() => schedulePayload({ ...form, selections: [form.selections[0], form.selections[0]] }), /distinct/)
  assert.throws(() => schedulePayload({ ...form, selections: [{ source_id: '1', index: 'a', field: '' }] }), /both index and field/)
  assert.throws(() => schedulePayload({ ...form, selections: [{ source_id: '1', index: '*', field: 'x' }] }), /wildcards/)
  assert.throws(() => schedulePayload({ ...form, interval_seconds: 299 }), /Interval/)
  assert.throws(() => schedulePayload({ ...form, timeout_seconds: 11 }), /Timeout/)
})

test('schedule refresh preserves edits on status-only updates and detects conflicting configuration', () => {
  const config = { enabled: false, interval_seconds: 900, timeout_seconds: 5, selections: [{ source_id: 3, index: null, field: null }] }
  const baseline = scheduleConfigKey(config)
  const edited = scheduleConfigKey({ ...config, interval_seconds: 1200 })
  const changed = scheduleConfigKey({ ...config, timeout_seconds: 8 })
  assert.equal(scheduleConfigKey({ ...config, status: 'running', results: { 3: {} } }), baseline)
  assert.equal(scheduleRefreshDecision(baseline, edited, baseline), 'unchanged')
  assert.equal(scheduleRefreshDecision(baseline, baseline, changed), 'sync')
  assert.equal(scheduleRefreshDecision(baseline, edited, changed), 'conflict')
  assert.equal(scheduleRefreshDecision(baseline, edited, edited), 'sync')
})

test('integrity check sends manifest fields and requires matching server measurements', () => {
  const hash = 'a'.repeat(64)
  const form = makeIntegrityForm(new Blob(['abc']), ` ${hash.toUpperCase()} `, '3')
  assert.equal(form.get('expected_sha256'), hash.toUpperCase())
  assert.equal(form.get('expected_size'), '3')
  assert.equal(form.get('file').size, 3)
  assert.equal(integrityResultMatches({ sha256: hash, size_bytes: 3 }, hash.toUpperCase(), '3'), true)
  assert.equal(integrityResultMatches({ sha256: hash, size_bytes: 4 }, hash, '3'), false)
  assert.equal(integrityResultMatches({}, hash, '3'), false)
  assert.throws(() => makeIntegrityForm(null, hash, '3'), /file/)
  assert.throws(() => makeIntegrityForm(new Blob(), 'invalid', '3'), /SHA-256/)
  assert.throws(() => makeIntegrityForm(new Blob(), hash, '0'), /size/)
})

test('missing-backup override requires an explicit replace-mode opt-in', () => {
  assert.equal(replaceBackupOverride('replace', true), true)
  assert.equal(replaceBackupOverride('merge', true), false)
  assert.equal(replaceBackupOverride('replace', false), false)
  assert.equal(replaceBackupOverride('replace', 'true'), false)
})

test('remote import warns about plaintext HTTP and unverified HTTPS', () => {
  assert.match(remoteTransportWarning('http://example.test', false), /credentials and data unencrypted/)
  assert.match(remoteTransportWarning('http://example.test', true), /rejects HTTP/)
  assert.match(remoteTransportWarning('https://example.test', false), /impersonating server/)
  assert.equal(remoteTransportWarning('https://example.test', true), '')
})
