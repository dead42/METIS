import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api from '../../api/client'
import { useConfirm } from '../../hooks/useConfirm'
import { useTheme } from '../../contexts/ThemeContext'
import { formatHealthTime } from './integrationHealth'
import { deliveryList, fetchDeliveryAttempts, queuedDeliveryIds, resumeWebhookDeliveries } from './webhookForm'

function DeliveryAttempts({ webhookId, deliveryId, button }) {
  const [expanded, setExpanded] = useState(false)
  const query = useQuery({
    queryKey: ['webhook-delivery-attempts', webhookId, deliveryId],
    queryFn: () => fetchDeliveryAttempts(url => api.get(url), webhookId, deliveryId),
    enabled: expanded,
  })

  return (
    <div className="mt-2">
      <button type="button" className={button} aria-expanded={expanded} aria-label={`${expanded ? 'Hide' : 'View'} attempts for delivery ${deliveryId}`} onClick={() => setExpanded(current => !current)}>
        {expanded ? 'Hide attempts' : 'View attempts'}
      </button>
      {expanded && <div className="mt-2">
        {query.isLoading ? <p role="status">Loading attempts...</p> : query.isError ? (
          <p role="alert" className="text-red-500">Could not load delivery attempts. <button className="underline" onClick={() => query.refetch()}>Retry</button></p>
        ) : query.data.length === 0 ? <p>No attempts recorded.</p> : (
          <ol className="space-y-2">
            {query.data.map(attempt => <li key={attempt.attempt_number}>
              <p>Attempt {attempt.attempt_number} · Outcome: {attempt.outcome || 'Unknown'} · HTTP status: {Number.isInteger(attempt.status_code) ? attempt.status_code : 'Unknown'}</p>
              <p>Started: {formatHealthTime(attempt.started_at)} · Finished: {formatHealthTime(attempt.finished_at)}</p>
            </li>)}
          </ol>
        )}
        {!query.isError && <button type="button" className="underline mt-2" onClick={() => query.refetch()} disabled={query.isFetching}>Refresh attempts</button>}
      </div>}
    </div>
  )
}

export default function WebhookDeliveries({ webhook, deliveryPaused }) {
  const { isDarkMode } = useTheme()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [expanded, setExpanded] = useState(false)
  const [testMessage, setTestMessage] = useState('')
  const [testError, setTestError] = useState(false)
  const [resumeMessage, setResumeMessage] = useState('')
  const [resumeError, setResumeError] = useState(false)
  const query = useQuery({
    queryKey: ['webhook-deliveries', webhook.id],
    queryFn: async () => deliveryList((await api.get(`/webhooks/${webhook.id}/deliveries`)).data),
    enabled: expanded,
  })
  const test = useMutation({
    mutationFn: async () => queuedDeliveryIds((await api.post(`/webhooks/${webhook.id}/test`)).data),
    onSuccess: ids => {
      setTestError(false)
      setTestMessage(`Test queued (delivery ${ids.join(', ')}). Queued does not mean delivered.`)
      setExpanded(true)
      queryClient.invalidateQueries({ queryKey: ['webhook-deliveries', webhook.id] })
    },
    onError: () => {
      setTestError(true)
      setTestMessage('Could not confirm the test was queued. It may still have been queued; check delivery history before retrying.')
    },
  })
  const resume = useMutation({
    mutationFn: () => resumeWebhookDeliveries(url => api.post(url), webhook.id),
    onSuccess: () => {
      setResumeError(false)
      setResumeMessage('Failure count cleared. Enabled status is unchanged; failed deliveries were not requeued.')
      queryClient.invalidateQueries({ queryKey: ['webhooks'] })
      queryClient.invalidateQueries({ queryKey: ['webhook-delivery-health'] })
      queryClient.invalidateQueries({ queryKey: ['integration-health'] })
    },
    onError: () => {
      setResumeError(true)
      setResumeMessage('Could not confirm the failure count was cleared. Refresh webhook status before retrying.')
    },
  })
  const muted = isDarkMode ? 'text-gray-400' : 'text-gray-600'
  const button = `rounded border px-3 py-1.5 text-sm disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 ${isDarkMode ? 'border-gray-700 text-gray-300 hover:bg-gray-800' : 'border-gray-300 text-gray-700 hover:bg-gray-100'}`

  const queueTest = async () => {
    if (test.isPending) return
    const accepted = await confirm({
      title: 'Queue webhook test',
      message: `Queue a test HTTP delivery to "${webhook.name}"? This contacts the configured external endpoint.`,
      severity: 'warning',
      confirmLabel: 'Queue test',
    })
    if (accepted) { setTestMessage(''); test.mutate() }
  }
  const resumeDeliveries = async () => {
    if (resume.isPending) return
    const accepted = await confirm({
      title: 'Resume webhook deliveries',
      message: `Clear the failure count for "${webhook.name}"? This does not enable a disabled webhook or requeue failed deliveries.`,
      severity: 'warning',
      confirmLabel: 'Clear failure count',
    })
    if (accepted) { setResumeMessage(''); resume.mutate() }
  }

  return (
    <div className={`mt-4 pt-3 border-t ${isDarkMode ? 'border-gray-800' : 'border-gray-200'}`}>
      <div className="flex flex-wrap gap-2">
        <button type="button" className={button} disabled={test.isPending} onClick={queueTest}>{test.isPending ? 'Queueing test...' : 'Queue test delivery'}</button>
        <button type="button" className={button} aria-expanded={expanded} onClick={() => setExpanded(current => !current)}>{expanded ? 'Hide delivery history' : 'View delivery history'}</button>
        {deliveryPaused === true && <button type="button" className={button} disabled={resume.isPending} onClick={resumeDeliveries}>{resume.isPending ? 'Clearing failure count...' : 'Resume deliveries'}</button>}
      </div>
      {deliveryPaused === true && <p className={`mt-2 text-sm ${muted}`}>Resume clears the failure count only. It does not enable this webhook or requeue failed deliveries.</p>}
      {resumeMessage && <p role={resumeError ? 'alert' : 'status'} className={`mt-2 text-sm ${resumeError ? 'text-red-500' : muted}`}>{resumeMessage}</p>}
      {testMessage && <p role={testError ? 'alert' : 'status'} className={`mt-2 text-sm ${testError ? 'text-red-500' : muted}`}>{testMessage}</p>}
      {expanded && <div className={`mt-3 text-sm ${muted}`}>
        <div className="flex items-center justify-between gap-2">
          <h4 className="font-semibold">Recent deliveries</h4>
          <button type="button" className={button} onClick={() => query.refetch()} disabled={query.isFetching}>Refresh</button>
        </div>
        {query.isLoading ? <p className="mt-2" role="status">Loading delivery history...</p> : query.isError ? (
          <p role="alert" className="mt-2 text-red-500">Could not load delivery history. <button className="underline" onClick={() => query.refetch()}>Retry</button></p>
        ) : query.data.length === 0 ? <p className="mt-2">No deliveries recorded.</p> : (
          <ul className="mt-2 space-y-3">
            {query.data.map(delivery => <li key={delivery.id} className={`rounded border p-3 ${isDarkMode ? 'border-gray-700' : 'border-gray-200'}`}>
              <p>Delivery {delivery.id} · {delivery.is_test === true ? 'Test' : delivery.is_test === false ? 'Event' : 'Type unknown'} · Status: {delivery.state || 'unknown'}</p>
              <p>Attempts: {Number.isSafeInteger(delivery.attempt_count) ? delivery.attempt_count : 'Unknown'}</p>
              <p>Created: {formatHealthTime(delivery.created_at)} · Finished: {formatHealthTime(delivery.finished_at)} · Next attempt: {formatHealthTime(delivery.next_attempt_at)}</p>
              <DeliveryAttempts webhookId={webhook.id} deliveryId={delivery.id} button={button} />
            </li>)}
          </ul>
        )}
      </div>}
    </div>
  )
}
