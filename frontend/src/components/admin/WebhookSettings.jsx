import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiPlus, FiTrash2, FiEdit2, FiCheck, FiX, FiActivity, FiAlertCircle } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useConfirm } from '../../hooks/useConfirm'
import EmptyState from '../common/EmptyState'
import api from '../../api/client'
import toast from 'react-hot-toast'

const EVENT_TYPES = [
  { id: 'investigation_created', label: 'Investigation Created' },
  { id: 'status_changed', label: 'Status Changed' },
  { id: 'comment_added', label: 'Comment Added' },
  { id: 'analyst_assigned', label: 'Analyst Assigned' },
]

export default function WebhookSettings() {
  const { isDarkMode } = useTheme()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [showForm, setShowForm] = useState(false)
  const [editingId, setEditingId] = useState(null)
  const [form, setForm] = useState({ name: '', url: '', secret: '', events: [] })

  const { data: webhooks = [] } = useQuery({
    queryKey: ['webhooks'],
    queryFn: async () => { const { data } = await api.get('/webhooks'); return data },
  })

  const createMutation = useMutation({
    mutationFn: async (data) => { const { data: result } = await api.post('/webhooks', data); return result },
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['webhooks'] }); setShowForm(false); resetForm(); toast.success('Webhook created') },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to create webhook'),
  })

  const updateMutation = useMutation({
    mutationFn: async ({ id, ...data }) => { const { data: result } = await api.put(`/webhooks/${id}`, data); return result },
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['webhooks'] }); setEditingId(null); resetForm(); toast.success('Webhook updated') },
    onError: (err) => toast.error(err.response?.data?.detail || 'Failed to update webhook'),
  })

  const deleteMutation = useMutation({
    mutationFn: async (id) => { await api.delete(`/webhooks/${id}`) },
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['webhooks'] }); toast.success('Webhook deleted') },
    onError: () => toast.error('Failed to delete webhook'),
  })

  const toggleMutation = useMutation({
    mutationFn: async ({ id, is_active }) => { const { data } = await api.put(`/webhooks/${id}`, { is_active }); return data },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['webhooks'] }),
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
      updateMutation.mutate({ id: editingId, ...form })
    } else {
      createMutation.mutate(form)
    }
  }

  const startEdit = (wh) => {
    setEditingId(wh.id)
    setForm({ name: wh.name, url: wh.url, secret: wh.secret || '', events: wh.events || [] })
    setShowForm(true)
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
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

      {showForm && (
        <form onSubmit={handleSubmit}
          className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Name</label>
              <input type="text" value={form.name} onChange={e => setForm(p => ({ ...p, name: e.target.value }))}
                className="input-field w-full" placeholder="e.g. Slack Notifications" />
            </div>
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>URL</label>
              <input type="url" value={form.url} onChange={e => setForm(p => ({ ...p, url: e.target.value }))}
                className="input-field w-full" placeholder="https://hooks.example.com/webhook" />
            </div>
          </div>
          <div className="mb-4">
            <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Secret (optional, for HMAC signature)</label>
            <input type="text" value={form.secret} onChange={e => setForm(p => ({ ...p, secret: e.target.value }))}
              className="input-field w-full" placeholder="Shared secret for signature verification" />
          </div>
          <div className="mb-4">
            <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Events</label>
            <div className="flex flex-wrap gap-2">
              {EVENT_TYPES.map(evt => (
                <button key={evt.id} type="button" onClick={() => toggleEvent(evt.id)}
                  className={`px-3 py-1.5 rounded-lg text-sm transition-colors ${
                    form.events.includes(evt.id)
                      ? 'bg-teal-500 text-white'
                      : isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:bg-[#333]' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'
                  }`}>
                  {evt.label}
                </button>
              ))}
            </div>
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

      {webhooks.length === 0 ? (
        <EmptyState
          icon={FiActivity}
          title="No webhooks configured"
          description="Add a webhook to receive event notifications from the platform."
        />
      ) : (
        <div className="space-y-3">
          {webhooks.map(wh => (
            <div key={wh.id}
              className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-3">
                  <button onClick={() => toggleMutation.mutate({ id: wh.id, is_active: !wh.is_active })}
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
                  <button onClick={() => startEdit(wh)}
                    className={`p-1.5 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500' : 'hover:bg-gray-100 text-gray-400'}`}>
                    <FiEdit2 size={14} />
                  </button>
                  <button onClick={async () => {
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
              <div className="flex flex-wrap gap-1.5">
                {(wh.events || []).map(evt => (
                  <span key={evt} className={`text-xs px-2 py-0.5 rounded ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                    {EVENT_TYPES.find(e => e.id === evt)?.label || evt}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
