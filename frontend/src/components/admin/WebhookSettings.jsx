import { useState, useRef, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiPlus, FiTrash2, FiEdit2, FiCheck, FiX, FiActivity, FiAlertCircle } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useConfirm } from '../../hooks/useConfirm'
import EmptyState from '../common/EmptyState'
import api from '../../api/client'
import toast from 'react-hot-toast'
import { migrateWebhookSecrets, WEBHOOK_EVENT_TYPES, webhookEventOptions, webhookPayload } from './webhookForm'
import { fetchWebhookHealth, formatHealthTime } from './integrationHealth'
import WebhookDeliveries from './WebhookDeliveries'

export default function WebhookSettings() {
  const { isDarkMode } = useTheme()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [showForm, setShowForm] = useState(false)
  const [editingId, setEditingId] = useState(null)
  const [form, setForm] = useState({ name: '', url: '', secret: '', events: [] })
  const [migration, setMigration] = useState({ running: false, count: 0, message: '', error: false })
  const migrating = useRef(false)
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  const { data: webhooks = [], isLoading, isError, refetch } = useQuery({
    queryKey: ['webhooks'],
    queryFn: async () => { const { data } = await api.get('/webhooks'); return data.map(({ secret, ...webhook }) => webhook) },
  })
  const healthQuery = useQuery({
    queryKey: ['webhook-delivery-health'],
    queryFn: () => fetchWebhookHealth(async params => (await api.get(`/admin/integration-health?${params}`)).data),
  })
  const healthById = new Map((healthQuery.data || []).map(item => [item.id, item]))
  const refreshWebhooks = () => {
    queryClient.invalidateQueries({ queryKey: ['webhooks'] })
    queryClient.invalidateQueries({ queryKey: ['webhook-delivery-health'] })
  }

  const createMutation = useMutation({
    mutationFn: async (data) => { const { data: result } = await api.post('/webhooks', data); return result },
    onSuccess: () => { refreshWebhooks(); setShowForm(false); resetForm(); toast.success('Webhook created') },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to create webhook'),
  })

  const updateMutation = useMutation({
    mutationFn: async ({ id, ...data }) => { const { data: result } = await api.put(`/webhooks/${id}`, data); return result },
    onSuccess: () => { refreshWebhooks(); setEditingId(null); setShowForm(false); resetForm(); toast.success('Webhook updated') },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to update webhook'),
  })

  const deleteMutation = useMutation({
    mutationFn: async (id) => { await api.delete(`/webhooks/${id}`) },
    onSuccess: () => { refreshWebhooks(); toast.success('Webhook deleted') },
    onError: () => toast.error('Failed to delete webhook'),
  })

  const toggleMutation = useMutation({
    mutationFn: async ({ id, is_active }) => { const { data } = await api.put(`/webhooks/${id}`, { is_active }); return data },
    onSuccess: refreshWebhooks,
    onError: () => toast.error('Failed to update webhook status'),
  })

  const resetForm = () => setForm({ name: '', url: '', secret: '', events: [] })

  const toggleEvent = (eventId) => {
    setForm(prev => ({
      ...prev,
      events: prev.events.includes(eventId) ? prev.events.filter(e => e !== eventId) : [...prev.events, eventId]
    }))
  }

  const handleSubmit = (e) => {
    e.preventDefault()
    if (!form.name || !form.url || form.events.length === 0) {
      toast.error('Name, URL, and at least one event are required')
      return
    }
    if (editingId) {
      updateMutation.mutate({ id: editingId, ...webhookPayload(form, true) })
    } else {
      createMutation.mutate(form)
    }
  }

  const startEdit = (wh) => {
    setEditingId(wh.id)
    setForm({ name: wh.name, url: wh.url, secret: '', events: wh.events || [] })
    setShowForm(true)
  }

  const handleMigrateSecrets = async () => {
    if (migrating.current) return
    migrating.current = true
    setMigration({ running: true, count: 0, message: '', error: false })
    try {
      const ok = await confirm({
        title: 'Encrypt legacy webhook secrets',
        message: 'Encrypt legacy webhook secrets using the configured encryption key? Each completed batch is audited. Keep this section open until the migration completes.',
        severity: 'warning',
        confirmLabel: 'Encrypt secrets',
      })
      if (!ok || !mounted.current) return
      const result = await migrateWebhookSecrets(
        async payload => (await api.post('/webhooks/migrate-secrets', payload)).data,
        count => { if (mounted.current) setMigration({ running: true, count, message: '', error: false }) },
        () => mounted.current,
      )
      if (mounted.current && !result.interrupted) {
        setMigration({ running: false, count: result.migrated, message: 'Migration complete.', error: false })
        refreshWebhooks()
      }
    } catch {
      if (mounted.current) setMigration(previous => ({
        ...previous, running: false, error: true,
        message: 'Migration failed or could not be verified. Some batches may already have completed; retry to scan again.',
      }))
    } finally {
      migrating.current = false
      if (mounted.current) setMigration(previous => ({ ...previous, running: false }))
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-4 items-center justify-between">
        <div>
          <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Webhook Integrations</h2>
          <p className={`text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>
            Send HTTP POST notifications to external services when events occur
          </p>
        </div>
        {!showForm && (
          <button onClick={() => { resetForm(); setEditingId(null); setShowForm(true) }}
            className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 flex items-center gap-2">
            <FiPlus size={16} /> Add Webhook
          </button>
        )}
      </div>

      <section className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`} aria-labelledby="webhook-secret-migration">
        <h3 id="webhook-secret-migration" className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Encrypt legacy webhook secrets</h3>
        <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Requires the configured encryption key. Each batch is audited. Keep this section open; leaving stops after the current batch.</p>
        <button type="button" onClick={handleMigrateSecrets} disabled={migration.running} className="mt-3 rounded-lg px-3 py-2 bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500">
          {migration.running ? 'Encrypting...' : 'Encrypt legacy secrets'}
        </button>
        {(migration.running || migration.message) && <p role={migration.error ? 'alert' : 'status'} className={`mt-2 text-sm ${migration.error ? (isDarkMode ? 'text-red-400' : 'text-red-700') : (isDarkMode ? 'text-gray-300' : 'text-gray-700')}`}>{migration.count} secrets migrated. {migration.message}</p>}
      </section>

      {showForm && (
        <form onSubmit={handleSubmit}
          className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
            <div>
              <label htmlFor="webhook-name" className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Name</label>
              <input id="webhook-name" required type="text" value={form.name} onChange={e => setForm(p => ({ ...p, name: e.target.value }))}
                className="input-field w-full" placeholder="e.g. Slack Notifications" />
            </div>
            <div>
              <label htmlFor="webhook-url" className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>URL</label>
              <input id="webhook-url" required type="url" value={form.url} onChange={e => setForm(p => ({ ...p, url: e.target.value }))}
                className="input-field w-full" placeholder="https://hooks.example.com/webhook" />
            </div>
          </div>
          <div className="mb-4">
            <label htmlFor="webhook-secret" className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Secret (optional, for HMAC signature)</label>
            <input id="webhook-secret" type="password" autoComplete="new-password" value={form.secret} onChange={e => setForm(p => ({ ...p, secret: e.target.value }))}
              className="input-field w-full" placeholder="Shared secret for signature verification" />
            {editingId && <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Leave blank to keep the current secret; enter a value to replace it.</p>}
          </div>
          <div className="mb-4">
            <fieldset>
            <legend className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Events</legend>
            <div className="flex flex-wrap gap-2">
              {webhookEventOptions([...form.events, ...(webhooks.find(wh => wh.id === editingId)?.events || [])]).map(evt => (
                <button key={evt.id} type="button" aria-pressed={form.events.includes(evt.id)} onClick={() => toggleEvent(evt.id)}
                  className={`px-3 py-1.5 rounded-lg text-sm transition-colors ${
                    form.events.includes(evt.id)
                      ? 'bg-teal-500 text-white'
                      : isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:bg-[#333]' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'
                  }`}>
                  {evt.label}
                </button>
              ))}
            </div>
            </fieldset>
          </div>
          <div className="flex gap-2">
            <button type="submit" disabled={createMutation.isPending || updateMutation.isPending}
              className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 flex items-center gap-2">
              <FiCheck size={16} /> {editingId ? 'Update' : 'Create'}
            </button>
            <button type="button" onClick={() => { setShowForm(false); setEditingId(null); resetForm() }}
              className={`px-4 py-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {healthQuery.isLoading && <p className={isDarkMode ? 'text-gray-400' : 'text-gray-600'}>Loading delivery health...</p>}
      {healthQuery.isError && <p role="alert" className="text-sm text-red-500">Delivery health is unavailable. <button className="underline" onClick={() => healthQuery.refetch()}>Retry</button></p>}
      {isLoading ? <p className={isDarkMode ? 'text-gray-300' : 'text-gray-600'}>Loading webhooks...</p> : isError ? (
        <div role="alert" className="text-red-500">Could not load webhooks. <button className="underline" onClick={() => refetch()}>Retry</button></div>
      ) : webhooks.length === 0 ? (
        <EmptyState
          icon={FiActivity}
          title="No webhooks configured"
          description="Add a webhook to receive event notifications from the platform."
        />
      ) : (
        <div className="space-y-3">
          {webhooks.map(wh => {
            const health = healthById.get(wh.id)
            return (
            <div key={wh.id}
              className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-3">
                  <button role="switch" aria-checked={Boolean(wh.is_active)} aria-label={`${wh.name} enabled`} disabled={toggleMutation.isPending} onClick={() => toggleMutation.mutate({ id: wh.id, is_active: !wh.is_active })}
                    className={`w-10 h-5 rounded-full transition-colors relative ${wh.is_active ? 'bg-teal-500' : isDarkMode ? 'bg-gray-700' : 'bg-gray-300'}`}>
                    <span className={`absolute top-0.5 w-4 h-4 rounded-full bg-white transition-transform ${wh.is_active ? 'left-5' : 'left-0.5'}`} />
                  </button>
                  <span className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{wh.name}</span>
                  {wh.failure_count > 0 && (
                    <span className="flex items-center gap-1 text-xs text-red-400" title={`${wh.failure_count} consecutive failures`}>
                      <FiAlertCircle size={12} /> {wh.failure_count} failures
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-1">
                  <button aria-label={`Edit ${wh.name}`} onClick={() => startEdit(wh)}
                    className={`p-1.5 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500' : 'hover:bg-gray-100 text-gray-400'}`}>
                    <FiEdit2 size={14} />
                  </button>
                  <button aria-label={`Delete ${wh.name}`} onClick={async () => {
                    const ok = await confirm({
                      title: 'Delete Webhook',
                      message: `Delete webhook "${wh.name}"? This cannot be undone.`,
                      severity: 'danger',
                      confirmLabel: 'Delete',
                    })
                    if (ok) deleteMutation.mutate(wh.id)
                  }}
                    className="p-1.5 rounded hover:bg-red-500/10 text-gray-500 hover:text-red-400">
                    <FiTrash2 size={14} />
                  </button>
                </div>
              </div>
              <p className={`text-xs font-mono truncate mb-2 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{wh.url}</p>
              {typeof wh.has_secret === 'boolean' && <p className={`text-xs mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Signing secret: {wh.has_secret ? 'configured' : 'not configured'}</p>}
              {!healthQuery.isLoading && !healthQuery.isError && (
                <div className={`text-xs mb-2 space-y-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  <p>Delivery health: {health?.health || 'unknown'}{health?.delivery_paused ? ' — paused after consecutive failures' : ''}</p>
                  <p>Last success: {formatHealthTime(health?.last_success_at)} · Last failure: {formatHealthTime(health?.last_failure_at)}</p>
                  {health?.last_failure_kind && <p>Last failure: {health.last_failure_kind}{health.last_failure_status != null ? ` (HTTP ${health.last_failure_status})` : ''}</p>}
                </div>
              )}
              <div className="flex flex-wrap gap-1.5">
                {(wh.events || []).map(evt => (
                  <span key={evt} className={`text-xs px-2 py-0.5 rounded ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                    {WEBHOOK_EVENT_TYPES.find(e => e.id === evt)?.label || `${evt} (legacy / unsupported)`}
                  </span>
                ))}
              </div>
              <WebhookDeliveries webhook={wh} deliveryPaused={health?.delivery_paused ?? wh.delivery_paused} />
            </div>
          )})}
        </div>
      )}
    </div>
  )
}
