import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiMessageSquare, FiToggleLeft, FiToggleRight, FiAlertTriangle, FiHash, FiUsers } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getChatEnabled, setChatEnabled } from '../../api/client'
import toast from 'react-hot-toast'

export default function ChatSettings() {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [showConfirm, setShowConfirm] = useState(false)
  const [pendingValue, setPendingValue] = useState(null)

  const { data, isLoading } = useQuery({
    queryKey: ['chat-enabled'],
    queryFn: getChatEnabled,
  })

  const chatEnabled = data?.chat_enabled ?? true

  const mutation = useMutation({
    mutationFn: (enabled) => setChatEnabled(enabled),
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['chat-enabled'] })
      toast.success(result.message || `Chat ${result.chat_enabled ? 'enabled' : 'disabled'}`)
      setShowConfirm(false)
      setPendingValue(null)
    },
    onError: (err) => {
      toast.error(err?.response?.data?.detail || 'Failed to update chat setting')
      setShowConfirm(false)
      setPendingValue(null)
    },
  })

  const handleToggle = () => {
    const newValue = !chatEnabled
    if (!newValue) {
      // Disabling — show confirmation
      setPendingValue(false)
      setShowConfirm(true)
    } else {
      mutation.mutate(true)
    }
  }

  const confirmDisable = () => {
    mutation.mutate(false)
  }

  const cardBg = isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'
  const border = isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'
  const text = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-600'
  const textMuted = isDarkMode ? 'text-gray-500' : 'text-gray-400'
  const bgSubtle = isDarkMode ? 'bg-[#111]' : 'bg-gray-50'

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-12">
        <div className="animate-spin w-6 h-6 border-2 border-teal-500 border-t-transparent rounded-full" />
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className={`text-lg font-semibold ${text}`}>Chat & Messaging</h2>
        <p className={`text-sm ${textSecondary} mt-1`}>
          Control the instant messaging feature for all users on the platform.
        </p>
      </div>

      {/* Main toggle card */}
      <div className={`rounded-xl border ${border} ${cardBg} p-5`}>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${chatEnabled ? 'bg-teal-500/10' : 'bg-red-500/10'}`}>
              <FiMessageSquare className={chatEnabled ? 'text-teal-500' : 'text-red-400'} size={20} />
            </div>
            <div>
              <h3 className={`text-sm font-semibold ${text}`}>Chat Feature</h3>
              <p className={`text-xs ${textSecondary}`}>
                {chatEnabled ? 'Chat is visible and available to all users' : 'Chat is hidden from all users'}
              </p>
            </div>
          </div>
          <button
            onClick={handleToggle}
            disabled={mutation.isPending}
            className="flex items-center gap-2 transition-colors"
            title={chatEnabled ? 'Disable chat' : 'Enable chat'}
          >
            {chatEnabled ? (
              <FiToggleRight className="text-teal-500" size={36} />
            ) : (
              <FiToggleLeft className={textMuted} size={36} />
            )}
          </button>
        </div>

        {/* Status indicator */}
        <div className={`mt-4 flex items-center gap-2 px-3 py-2 rounded-lg ${bgSubtle}`}>
          <span className={`w-2.5 h-2.5 rounded-full ${chatEnabled ? 'bg-green-500' : 'bg-red-500'}`} />
          <span className={`text-xs font-medium ${textSecondary}`}>
            Status: {chatEnabled ? 'Enabled — Chat panel, channels, and direct messages are active' : 'Disabled — Chat panel is hidden from all users'}
          </span>
        </div>
      </div>

      {/* Info card */}
      <div className={`rounded-xl border ${border} ${cardBg} p-5`}>
        <h3 className={`text-sm font-semibold ${text} mb-3`}>What this controls</h3>
        <div className="space-y-3">
          <div className="flex items-start gap-3">
            <FiMessageSquare className={textMuted} size={16} style={{ marginTop: 2 }} />
            <div>
              <p className={`text-sm ${text}`}>Chat Panel</p>
              <p className={`text-xs ${textSecondary}`}>The chat button and slide-out panel will be completely hidden when disabled.</p>
            </div>
          </div>
          <div className="flex items-start gap-3">
            <FiHash className={textMuted} size={16} style={{ marginTop: 2 }} />
            <div>
              <p className={`text-sm ${text}`}>Channels</p>
              <p className={`text-xs ${textSecondary}`}>Team channels (General, Incidents, Threat Intel, and custom) will be inaccessible.</p>
            </div>
          </div>
          <div className="flex items-start gap-3">
            <FiUsers className={textMuted} size={16} style={{ marginTop: 2 }} />
            <div>
              <p className={`text-sm ${text}`}>Direct Messages</p>
              <p className={`text-xs ${textSecondary}`}>All private conversations between users will be hidden. Messages are preserved and will reappear when re-enabled.</p>
            </div>
          </div>
        </div>
      </div>

      {/* Confirmation dialog */}
      {showConfirm && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/50" onClick={() => setShowConfirm(false)}>
          <div className={`${cardBg} rounded-xl border ${border} p-6 max-w-md mx-4 shadow-2xl`} onClick={e => e.stopPropagation()}>
            <div className="flex items-center gap-3 mb-4">
              <div className="w-10 h-10 rounded-full bg-amber-500/10 flex items-center justify-center">
                <FiAlertTriangle className="text-amber-500" size={20} />
              </div>
              <div>
                <h3 className={`text-sm font-semibold ${text}`}>Disable Chat Feature?</h3>
                <p className={`text-xs ${textSecondary}`}>This will affect all users immediately</p>
              </div>
            </div>
            <p className={`text-sm ${textSecondary} mb-4`}>
              Disabling chat will hide the chat panel from all users. Existing messages and channels will be preserved and will reappear when the feature is re-enabled.
            </p>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => { setShowConfirm(false); setPendingValue(null) }}
                className={`px-4 py-2 text-sm rounded-lg border ${border} ${textSecondary} hover:opacity-80`}
              >
                Cancel
              </button>
              <button
                onClick={confirmDisable}
                disabled={mutation.isPending}
                className="px-4 py-2 text-sm rounded-lg bg-red-500 text-white hover:bg-red-600 disabled:opacity-50"
              >
                {mutation.isPending ? 'Disabling...' : 'Disable Chat'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
