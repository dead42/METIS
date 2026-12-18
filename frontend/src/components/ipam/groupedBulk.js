function requestError(error) {
  const detail = error?.response?.data?.detail
  return typeof detail === 'string' ? detail : (error?.message || 'Unknown error')
}

export async function executeGroupedUpdates(ids, changes, fillEmpty, send) {
  const succeeded = new Set()
  const skipped = new Set()
  let failure = ''
  for (let offset = 0; offset < ids.length; offset += 500) {
    const batch = ids.slice(offset, offset + 500)
    let response
    try {
      response = await send(batch.map(id => ({ id, changes })), fillEmpty)
    } catch (error) {
      failure = `Request failed; current and unprocessed entries remain selected for review. The current batch may have been applied; check before retrying. ${requestError(error)}`
      break
    }
    const success = response?.success
    const skip = response?.skipped ?? []
    const failed = response?.failed
    const requested = new Set(batch)
    const outcomes = new Set()
    const valid = Array.isArray(success) && Array.isArray(skip) && Array.isArray(failed) &&
      [...success, ...skip, ...failed.map(item => item?.id)].every(id => {
        if (!requested.has(id) || outcomes.has(id)) return false
        outcomes.add(id)
        return true
      }) && outcomes.size === batch.length
    if (!valid) {
      failure = 'Ambiguous update response; current and unprocessed entries remain selected. The current batch may have been applied; check before retrying.'
      break
    }
    success.forEach(id => succeeded.add(id))
    skip.forEach(id => skipped.add(id))
    if (failed.length) {
      const reason = failed.find(item => typeof item.error === 'string')?.error
      failure = `Some updates failed; failed, skipped and unprocessed entries remain selected.${reason ? ` ${reason}` : ''}`
      break
    }
  }
  return { succeeded, skipped, failure }
}

export async function executeGroupedDeletes(ids, send) {
  const succeeded = new Set()
  let failure = ''
  for (let offset = 0; offset < ids.length; offset += 1000) {
    const batch = ids.slice(offset, offset + 1000)
    let response
    try {
      response = await send(batch)
    } catch (error) {
      failure = `Delete request failed; current and unprocessed entries remain selected for review. The current batch may have been deleted; check before retrying. ${requestError(error)}`
      break
    }
    if (response?.deleted !== batch.length || response?.failed !== 0) {
      failure = 'Ambiguous delete response; current and unprocessed entries remain selected. The current batch may have been deleted; check before retrying.'
      break
    }
    batch.forEach(id => succeeded.add(id))
  }
  return { succeeded, failure }
}
