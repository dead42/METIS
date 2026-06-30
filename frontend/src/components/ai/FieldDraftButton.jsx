import { useState } from 'react'
import { FiZap, FiRefreshCw, FiCheck, FiX, FiCpu } from 'react-icons/fi'
import { aiFieldDraft } from '../../api/client'
import toast from 'react-hot-toast'
import { useAIFeature } from '../../contexts/AIFeatureContext'

// Strip AI thinking tags from response
const stripThinkingTags = (text) => {
  if (!text) return ''
  return text.replace(/<think>[\s\S]*?<\/think>/gi, '').replace(/<\/?think>/gi, '').trim()
}

/**
 * FieldDraftButton — AI-generated draft for investigation fields.
 * 
 * Shows a sparkle button next to empty or editable fields. When clicked,
 * it calls the AI to generate content based on investigation context and
 * all available data sources.
 * 
 * Props:
 * - investigationId: number
 * - fieldName: 'initial_findings' | 'actions_taken' | 'recommendations'
 * - onAccept: (text) => void — called when user accepts the draft
 * - disabled: boolean — disable when field is not being edited
 */
export default function FieldDraftButton({ investigationId, fieldName, onAccept, disabled = false }) {
  const { aiEnabled } = useAIFeature()
  const [loading, setLoading] = useState(false)
  const [draft, setDraft] = useState(null)
  const [error, setError] = useState(null)

  const fieldLabels = {
    initial_findings: 'Initial Findings',
    actions_taken: 'Actions Taken',
    recommendations: 'Recommendations',
  }

  const generateDraft = async (e) => {
    e.preventDefault()
    e.stopPropagation()
    setLoading(true)
    setError(null)
    setDraft(null)

    try {
      const result = await aiFieldDraft(investigationId, fieldName)
      setDraft(result)
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || 'Failed to generate draft'
      setError(msg)
      toast.error(`AI draft failed: ${msg}`)
    } finally {
      setLoading(false)
    }
  }

  const acceptDraft = (e) => {
    e.preventDefault()
    e.stopPropagation()
    if (draft?.response && onAccept) {
      onAccept(stripThinkingTags(draft.response))
      toast.success(`AI draft applied to ${fieldLabels[fieldName]}`)
    }
    setDraft(null)
  }

  const rejectDraft = (e) => {
    e.preventDefault()
    e.stopPropagation()
    setDraft(null)
  }

  // Loading state — spinning icon
  if (loading) {
    return (
      <span className="inline-flex items-center gap-1 text-xs text-purple-400 ml-2">
        <FiRefreshCw size={12} className="animate-spin" />
        <span>Drafting...</span>
      </span>
    )
  }

  // Draft preview state — show accept/reject
  if (draft) {
    return (
      <div className="mt-2 border border-purple-500/30 rounded-lg overflow-hidden">
        <div className="flex items-center justify-between px-3 py-1.5 bg-purple-500/10 border-b border-purple-500/20">
          <span className="text-xs font-medium text-purple-300 flex items-center gap-1">
            <FiZap size={12} />
            AI Draft — {fieldLabels[fieldName]}
          </span>
          <div className="flex items-center gap-1">
            <span className="text-xs dark:text-gray-500 text-gray-400 mr-2">
              {(draft.duration_ms / 1000).toFixed(1)}s • {draft.tool_calls?.length || 0} queries
            </span>
            <button
              onClick={acceptDraft}
              className="text-green-400 hover:text-green-300 p-1 rounded hover:bg-green-500/10 transition-colors"
              title="Accept and apply draft"
            >
              <FiCheck size={14} />
            </button>
            <button
              onClick={rejectDraft}
              className="text-red-400 hover:text-red-300 p-1 rounded hover:bg-red-500/10 transition-colors"
              title="Discard draft"
            >
              <FiX size={14} />
            </button>
          </div>
        </div>
        <div className="p-3 text-sm dark:text-gray-300 text-gray-700 whitespace-pre-wrap max-h-64 overflow-y-auto dark:bg-[#0a0a0a] bg-gray-50 leading-relaxed">
          {stripThinkingTags(draft.response)}
        </div>
      </div>
    )
  }

  // Error state
  if (error) {
    return (
      <span className="inline-flex items-center gap-1 text-xs text-red-400 ml-2 cursor-pointer hover:text-red-300" onClick={generateDraft}>
        <FiZap size={12} />
        <span>Retry draft</span>
      </span>
    )
  }

  // Default: show the draft button
  return (
    <button
      onClick={generateDraft}
      disabled={disabled || !aiEnabled}
      className={`inline-flex items-center gap-1 text-xs ml-2 transition-colors ${
        !aiEnabled
          ? 'text-gray-500 cursor-not-allowed opacity-50'
          : 'text-purple-400 hover:text-purple-300 disabled:text-gray-600 disabled:cursor-not-allowed'
      }`}
      title={!aiEnabled ? 'AI features are disabled by administrator' : `AI-generate ${fieldLabels[fieldName]} from investigation data`}
    >
      {!aiEnabled ? <FiCpu size={12} /> : <FiZap size={12} />}
      <span>{!aiEnabled ? 'AI Off' : 'AI Draft'}</span>
    </button>
  )
}
