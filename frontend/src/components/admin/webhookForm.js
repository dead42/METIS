export const WEBHOOK_EVENT_TYPES = [
  { id: 'investigation_created', label: 'Investigation Created' },
  { id: 'investigation_merged', label: 'Investigation Merged' },
  { id: 'status_changed', label: 'Status Changed' },
  { id: 'comment_added', label: 'Comment Added' },
  { id: 'intel_request_created', label: 'Intel Request Created' },
  { id: 'intel_request_completed', label: 'Intel Request Completed' },
]

export function webhookEventOptions(selected) {
  const known = new Set(WEBHOOK_EVENT_TYPES.map(event => event.id))
  return [...WEBHOOK_EVENT_TYPES, ...[...new Set(selected)].filter(id => !known.has(id)).map(id => ({
    id, label: `${id} (legacy / unsupported)`,
  }))]
}

export function webhookPayload(form, editing) {
  const { secret, ...fields } = form
  return secret || !editing ? { ...fields, secret } : fields
}

export async function migrateWebhookSecrets(postPage, onProgress, shouldContinue = () => true) {
  let afterId = 0
  let total = 0
  for (let page = 0; page < 1000; page++) {
    if (!shouldContinue()) return { migrated: total, interrupted: true }
    const data = await postPage({ after_id: afterId, limit: 25 })
    if (!Number.isSafeInteger(data?.migrated) || data.migrated < 0 || data.migrated > 25 ||
        !Object.hasOwn(data, 'next_after_id') || (data.next_after_id != null &&
        (!Number.isSafeInteger(data.next_after_id) || data.next_after_id <= afterId))) {
      throw new Error('Invalid migration response')
    }
    total += data.migrated
    onProgress(total)
    if (data.next_after_id == null) return { migrated: total, interrupted: false }
    afterId = data.next_after_id
  }
  throw new Error('Migration page limit reached')
}

export function queuedDeliveryIds(data) {
  const ids = Array.isArray(data) ? data : data?.delivery_ids
  if ((!Array.isArray(data) && data?.status !== 'queued') || !Array.isArray(ids) ||
      ids.length === 0 || ids.some(id => !Number.isSafeInteger(id) || id <= 0)) {
    throw new Error('Invalid queued delivery response')
  }
  return ids
}

export function deliveryList(data) {
  if (!Array.isArray(data) || data.some(item => !Number.isSafeInteger(item?.id) || item.id <= 0)) {
    throw new Error('Invalid delivery history response')
  }
  return data
}

export async function fetchDeliveryAttempts(get, webhookId, deliveryId) {
  const { data } = await get(`/webhooks/${webhookId}/deliveries/${deliveryId}/attempts`)
  if (!Array.isArray(data) || data.some(item => !Number.isSafeInteger(item?.attempt_number) || item.attempt_number <= 0)) {
    throw new Error('Invalid delivery attempts response')
  }
  return data
}

export async function resumeWebhookDeliveries(post, webhookId) {
  await post(`/webhooks/${webhookId}/resume`)
}
