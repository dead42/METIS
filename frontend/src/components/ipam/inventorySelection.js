export function pageEntryIds(entries) {
  const ids = new Set()
  for (const entry of entries) {
    ids.add(entry.id)
    for (const child of entry.children || []) ids.add(child.id)
    for (const iface of entry.deviceInterfaces || []) {
      for (const child of iface.interfaceChildren || []) ids.add(child.id)
    }
  }
  return ids
}

export function togglePageSelection(selected, pageIds) {
  const next = new Set(selected)
  const remove = pageIds.size > 0 && [...pageIds].every(id => next.has(id))
  for (const id of pageIds) {
    if (remove) next.delete(id)
    else next.add(id)
  }
  return next
}

export function removeDeletedInventoryId(selected, deletedEntry) {
  if (!deletedEntry || !selected.has(deletedEntry.id)) return selected
  const next = new Set(selected)
  next.delete(deletedEntry.id)
  return next
}

export async function collectMatchingIds(selected, filters, fetchPage) {
  const ids = new Set(selected)
  let after = 0
  let until
  while (true) {
    const result = await fetchPage({ ...filters, limit: 200, ids_after: after, ids_until: until })
    if (!result || !Array.isArray(result.ids) || result.ids.length > 200 ||
        !Number.isSafeInteger(result.ids_until) || result.ids_until < 0 ||
        (until !== undefined && result.ids_until !== until) ||
        result.ids.some((id, index) => !Number.isSafeInteger(id) || id <= (index ? result.ids[index - 1] : after) || id > result.ids_until)) {
      throw new Error('Invalid inventory ID page; selection was not changed')
    }
    until = result.ids_until
    for (const id of result.ids) ids.add(id)
    if (result.ids.length < 200) return ids
    const lastId = result.ids[result.ids.length - 1]
    if (lastId <= after) throw new Error('Inventory ID pagination did not advance')
    after = lastId
  }
}

export async function openInventoryDetail(id, signal, fetchEntry, onOpen) {
  const entry = await fetchEntry(id, signal)
  if (!signal.aborted) onOpen(entry)
}

export function saveInventoryField(id, field, value, expectedValue, update, clear) {
  return value === null ? clear(id, field, expectedValue) : update({ id, [field]: value })
}

export async function executeInventoryUpdates(updates, fillEmptyOnly, send) {
  const success = new Set()
  const skipped = new Set()
  let failure = ''
  try {
    for (let i = 0; i < updates.length; i += 500) {
      const batch = updates.slice(i, i + 500)
      const result = await send(batch, fillEmptyOnly)
      const requested = new Set(batch.map(item => item.id))
      for (const id of result.success || []) if (requested.has(id)) success.add(id)
      for (const id of result.skipped || []) if (requested.has(id)) skipped.add(id)
      if (result.failed?.length || batch.some(item => !success.has(item.id) && !skipped.has(item.id))) {
        const reason = result.failed?.find(item => requested.has(item.id) && typeof item.error === 'string')?.error
        failure = `Some entries failed or returned an ambiguous result; they remain selected.${reason ? ` ${reason}` : ''}`
        break
      }
    }
  } catch (err) {
    failure = `Request failed; unconfirmed entries remain selected. ${err.response?.data?.detail || err.message}`
  }
  return { success, skipped, failure }
}

export async function executeInventoryBatches(ids, operation, field, value, api) {
  const succeeded = new Set()
  let failure = ''
  try {
    const batchSize = operation === 'delete' ? 1000 : 500
    for (let i = 0; i < ids.length; i += batchSize) {
      const batch = ids.slice(i, i + batchSize)
      if (operation === 'delete') {
        const result = await api.delete(batch)
        if (result.deleted !== batch.length) {
          failure = `A delete batch reported ${result.deleted} of ${batch.length} deleted; its IDs remain selected for review.`
          break
        }
        batch.forEach(id => succeeded.add(id))
      } else {
        const result = await api.update(batch.map(id => ({ id, changes: { [field]: value } })))
        for (const id of result.success || []) succeeded.add(id)
        if (result.failed?.length || (result.success || []).length !== batch.length) {
          failure = `${result.failed?.length || 'Some'} updates failed; unsuccessful and unprocessed IDs remain selected.`
          break
        }
      }
    }
  } catch (err) {
    failure = `Request failed; the current batch and unprocessed IDs remain selected for review. ${err.response?.data?.detail || err.message}`
  }
  return { succeeded, failure }
}
