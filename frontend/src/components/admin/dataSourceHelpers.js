export function sourcePayload(form) {
  const query = { ...form.query_config }
  if (form.source_type === 'postgresql') {
    query.schemas = (query.schemas || []).map(value => value.trim()).filter(Boolean)
    query.search_tables = (query.search_tables || []).map(table => ({
      ...table,
      table: (table.table || '').trim(),
      text_columns: (table.text_columns || []).map(value => value.trim()).filter(Boolean),
      ip_columns: (table.ip_columns || []).map(value => value.trim()).filter(Boolean),
      timestamp_column: (table.timestamp_column || '').trim() || null,
    }))
    if (query.search_tables.length > 5 || query.search_tables.some(table =>
      !table.table || (!table.text_columns.length && !table.ip_columns.length))) {
      throw new Error('Configure up to five tables, each with a name and at least one text or IP column.')
    }
    const identifier = /^[a-zA-Z_][a-zA-Z0-9_]*$/
    if (query.search_tables.some(table =>
      table.text_columns.length > 20 || table.ip_columns.length > 20 ||
      ![table.table, ...table.text_columns, ...table.ip_columns, ...(table.timestamp_column ? [table.timestamp_column] : [])].every(value => identifier.test(value)))) {
      throw new Error('Use simple table and column names, with at most 20 text and 20 IP columns per table.')
    }
  } else if (Array.isArray(query.field_mapping?.ip_fields)) {
    query.field_mapping = {
      ...query.field_mapping,
      ip_fields: (query.field_mapping.ip_fields || []).map(value => value.trim()).filter(Boolean),
    }
  }
  return { ...form, query_config: query }
}

export async function testSourceDraft(form, editingId, testSaved, testAdhoc, savedUnchanged = false) {
  if (editingId !== 'new' && savedUnchanged) return testSaved(editingId, {})
  const payload = sourcePayload(form)
  const config = {
    connection_config: payload.connection_config,
    source_type: payload.source_type,
    query_config: payload.query_config,
  }
  return editingId === 'new' ? testAdhoc(config) : testSaved(editingId, config)
}

export function sourceTestStatus(source, now = Date.now()) {
  const status = source.last_test_status
  if (!status || status === 'untested') return { label: 'Untested', kind: 'unknown' }
  const testedAt = Date.parse(source.last_tested_at)
  if (!Number.isFinite(testedAt) || testedAt > now || now - testedAt > 24 * 60 * 60 * 1000) {
    return { label: 'Stale test', kind: 'unknown' }
  }

  return status === 'success'
    ? { label: 'Last test succeeded', kind: 'success' }
    : { label: 'Last test failed', kind: 'failure', detail: status.replace(/^failed:\s*/i, '') }
}

export async function previewSource(sourceId, query, request) {
  const value = query.trim()
  if (!value || value.length > 200) throw new Error('Enter a search term or IP address (1–200 characters).')
  const result = await request(sourceId, value)
  if (!['ok', 'limited'].includes(result?.status) || !Number.isInteger(result.count) || result.count < 0 || result.count > 1000) {
    throw new Error('Invalid preview response.')
  }
  return result
}
