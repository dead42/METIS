import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { FiShield, FiTarget, FiActivity, FiAlertTriangle, FiDatabase } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { createIntelRequest } from '../../api/client'
import { useMissionScope } from '../missions/missionScope'
import Modal from '../common/Modal'
import toast from 'react-hot-toast'

const REQUEST_TYPES = [
  { value: 'threat_intel', label: 'Threat Intel', icon: FiShield, desc: 'Request threat intelligence research or context' },
  { value: 'attribution', label: 'Attribution', icon: FiTarget, desc: 'Help identifying threat actors or campaigns' },
  { value: 'ttp_analysis', label: 'TTP Analysis', icon: FiActivity, desc: 'Analysis of tactics, techniques, and procedures' },
  { value: 'malware_analysis', label: 'Malware Analysis', icon: FiAlertTriangle, desc: 'Malware reverse engineering or behavior analysis' },
  { value: 'ioc_enrichment', label: 'IOC Enrichment', icon: FiDatabase, desc: 'Enrich indicators with additional context' },
]

export default function IntelRequestForm({ investigationId, investigation, onClose, onSuccess }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const scope = useMissionScope()

  const [form, setForm] = useState({
    title: '',
    request_type: 'threat_intel',
    priority: 'medium',
    description: '',
    due_date: '',
  })

  const inputCls = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200 focus:ring-teal-500' : 'bg-white border-gray-300 text-gray-900 focus:ring-teal-500'
  const textLabel = isDarkMode ? 'text-gray-300' : 'text-gray-700'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const createMutation = useMutation({
    mutationFn: createIntelRequest,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['intelRequests'] })
      queryClient.invalidateQueries({ queryKey: ['intelRequestStats'] })
      queryClient.invalidateQueries({ queryKey: ['investigationIntelRequests', investigationId] })
      toast.success('Intel request created')
      onSuccess?.(data)
      onClose()
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to create request'),
  })

  const today = new Date().toISOString().split('T')[0]

  const [errors, setErrors] = useState({})

  const validate = () => {
    const errs = {}
    if (!form.title.trim()) errs.title = 'Title is required'
    else if (form.title.trim().length > 500) errs.title = 'Title must be under 500 characters'
    if (form.description && form.description.length > 50000) errs.description = 'Description too long (max 50,000 characters)'
    if (form.due_date && form.due_date < today) errs.due_date = 'Due date cannot be in the past'
    setErrors(errs)
    return Object.keys(errs).length === 0
  }

  const handleSubmit = (e) => {
    e.preventDefault()
    if (!validate()) return
    if (!scope.canCreate || scope.error) return

    createMutation.mutate({
      investigation_id: investigationId,
      origin_mission_id: scope.id ? Number(scope.id) : null,
      title: form.title.trim(),
      request_type: form.request_type,
      priority: form.priority,
      description: form.description.trim() || null,
      due_date: form.due_date || null,
      requested_by: user?.name,
      requested_by_id: user?.analyst_id,
      context_snapshot: investigation ? {
        investigation_title: investigation.title,
        investigation_status: investigation.status,
        investigation_severity: investigation.severity,
        iocs: investigation.iocs,
      } : {},
    })
  }

  return (
    <Modal isOpen={true} onClose={onClose} title="New Intel Support Request" size="2xl" bodyClassName="p-6">
      <form onSubmit={handleSubmit} className="space-y-5">
          <p className={`text-xs ${textSecondary}`}>
            {scope.id ? (scope.mission ? `Create in ${scope.mission.name}` : 'Loading workspace…') : 'Create in Global Operations'}
          </p>
          {scope.id && !scope.canCreate && <p role="alert" className="text-xs text-red-500">An active shared workspace and edit access are required to create a request here.</p>}
          {/* Title */}
          <div>
            <label className={`block text-sm font-medium mb-1 ${textLabel}`}>Title *</label>
            <input
              value={form.title}
              onChange={e => { setForm({ ...form, title: e.target.value }); if (errors.title) setErrors(prev => ({ ...prev, title: undefined })) }}
              placeholder="Brief description of what intelligence support is needed"
              className={`w-full px-3 py-2.5 rounded-lg border text-sm ${inputCls} ${errors.title ? 'border-red-500 ring-1 ring-red-500/30' : ''}`}
              maxLength={500}
              autoFocus
            />
            {errors.title && <p className="text-xs text-red-500 mt-1">{errors.title}</p>}
          </div>

          {/* Request Type */}
          <div>
            <label className={`block text-sm font-medium mb-2 ${textLabel}`}>Request Type</label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {REQUEST_TYPES.map(t => {
                const Icon = t.icon
                const active = form.request_type === t.value
                return (
                  <button
                    key={t.value}
                    type="button"
                    onClick={() => setForm({ ...form, request_type: t.value })}
                    className={`flex items-start gap-3 p-3 rounded-lg border text-left transition-all ${
                      active
                        ? 'border-teal-500 bg-teal-500/10 ring-1 ring-teal-500/30'
                        : isDarkMode ? 'border-[#2a2a2a] hover:border-[#3a3a3a]' : 'border-gray-200 hover:border-gray-300'
                    }`}
                  >
                    <Icon size={16} className={active ? 'text-teal-400 mt-0.5' : `${textSecondary} mt-0.5`} />
                    <div>
                      <p className={`text-sm font-medium ${active ? 'text-teal-400' : textPrimary}`}>{t.label}</p>
                      <p className={`text-xs ${textSecondary}`}>{t.desc}</p>
                    </div>
                  </button>
                )
              })}
            </div>
          </div>

          {/* Priority + Due Date row */}
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className={`block text-sm font-medium mb-1 ${textLabel}`}>Priority</label>
              <select
                value={form.priority}
                onChange={e => setForm({ ...form, priority: e.target.value })}
                className={`w-full px-3 py-2.5 rounded-lg border text-sm ${inputCls}`}
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <div>
              <label className={`block text-sm font-medium mb-1 ${textLabel}`}>Due Date (optional)</label>
              <input
                type="date"
                value={form.due_date}
                min={today}
                onChange={e => { setForm({ ...form, due_date: e.target.value }); if (errors.due_date) setErrors(prev => ({ ...prev, due_date: undefined })) }}
                className={`w-full px-3 py-2.5 rounded-lg border text-sm ${inputCls} ${errors.due_date ? 'border-red-500 ring-1 ring-red-500/30' : ''}`}
              />
              {errors.due_date && <p className="text-xs text-red-500 mt-1">{errors.due_date}</p>}
            </div>
          </div>

          {/* Description */}
          <div>
            <label className={`block text-sm font-medium mb-1 ${textLabel}`}>Description</label>
            <textarea
              value={form.description}
              onChange={e => { setForm({ ...form, description: e.target.value }); if (errors.description) setErrors(prev => ({ ...prev, description: undefined })) }}
              placeholder="Provide context: What do you need? What have you found so far? Any specific questions?"
              className={`w-full px-3 py-2.5 rounded-lg border text-sm ${inputCls} resize-none ${errors.description ? 'border-red-500 ring-1 ring-red-500/30' : ''}`}
              rows={5}
              maxLength={50000}
            />
            {errors.description && <p className="text-xs text-red-500 mt-1">{errors.description}</p>}
          </div>

          {/* Investigation context hint */}
          {investigation && (
            <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#111]' : 'bg-gray-50'}`}>
              <p className={`text-xs ${textSecondary}`}>
                This request will be linked to investigation <strong className={textPrimary}>"{investigation.title}"</strong> and
                a context snapshot will be automatically attached.
              </p>
            </div>
          )}

          {/* Actions */}
          <div className="flex justify-end gap-3 pt-2">
            <button type="button" onClick={onClose} className={`px-4 py-2 rounded-lg text-sm ${textSecondary} hover:underline`}>
              Cancel
            </button>
            <button
              type="submit"
              disabled={!form.title.trim() || createMutation.isPending || !scope.canCreate || Boolean(scope.error)}
              className="btn-primary text-sm disabled:opacity-50"
            >
              {createMutation.isPending ? 'Creating...' : 'Submit Request'}
            </button>
          </div>
        </form>
    </Modal>
  )
}
