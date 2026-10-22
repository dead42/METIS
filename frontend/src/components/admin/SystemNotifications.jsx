import { useState } from 'react'
import { FiBell, FiSend, FiClock, FiUser, FiExternalLink, FiRefreshCw, FiInbox } from 'react-icons/fi'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import api from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'

export default function SystemNotifications() {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  
  // Form state
  const [title, setTitle] = useState('')
  const [message, setMessage] = useState('')
  const [link, setLink] = useState('')

  // Fetch notification history
  const { data: historyData, isLoading: historyLoading } = useQuery({
    queryKey: ['system-notifications-history'],
    queryFn: async () => {
      const response = await api.get('/admin/notifications/history', { params: { limit: 20 } })
      return response.data
    },
    refetchInterval: 30000
  })

  // Send notification mutation
  const sendMutation = useMutation({
    mutationFn: async (payload) => {
      const response = await api.post('/admin/notifications/broadcast', payload)
      return response.data
    },
    onSuccess: (data) => {
      toast.success(`Notification sent to ${data.recipients || 'all'} users`)
      setTitle('')
      setMessage('')
      setLink('')
      queryClient.invalidateQueries({ queryKey: ['system-notifications-history'] })
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to send notification')
    }
  })

  const handleSend = () => {
    if (!title.trim() || !message.trim()) {
      toast.error('Please enter both title and message')
      return
    }
    
    sendMutation.mutate({
      title: title.trim(),
      message: message.trim(),
      link: link.trim() || null
    })
  }

  const formatDate = (dateStr) => {
    if (!dateStr) return ''
    const date = new Date(dateStr)
    return date.toLocaleString()
  }

  // System messages from server history endpoint (already filtered to system_message type)
  const systemMessages = historyData?.notifications || []

  return (
    <div className="w-full">
      <div className="mb-6">
        <h2 className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          System Notifications
        </h2>
        <p className={`mt-1 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          Send announcements and alerts to all users in the system
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Send Notification Form */}
        <div className={`rounded-lg p-6 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <div className="flex items-center gap-3 mb-4">
            <div className="p-3 bg-yellow-500/10 rounded-lg">
              <FiBell className="text-yellow-500" size={24} />
            </div>
            <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Send System Notification
            </h3>
          </div>

          <p className={`mb-4 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Send a notification to all active users. This will appear in their notification inbox and as a real-time alert if they're online.
          </p>

          <div className="space-y-4">
            <div>
              <label className={`block text-sm font-medium mb-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Title <span className="text-red-500">*</span>
              </label>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="System Maintenance Notice"
                maxLength={100}
                className={`w-full px-3 py-2.5 rounded-lg border text-sm ${
                  isDarkMode 
                    ? 'bg-[#0a0a0a] border-[#333] text-white placeholder-gray-500' 
                    : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                } focus:ring-2 focus:ring-yellow-500 focus:border-transparent`}
              />
            </div>

            <div>
              <label className={`block text-sm font-medium mb-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Message <span className="text-red-500">*</span>
              </label>
              <textarea
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder="The system will undergo scheduled maintenance on Saturday from 2:00 AM to 4:00 AM EST. Please save your work before this time."
                rows={4}
                maxLength={500}
                className={`w-full px-3 py-2.5 rounded-lg border text-sm ${
                  isDarkMode 
                    ? 'bg-[#0a0a0a] border-[#333] text-white placeholder-gray-500' 
                    : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                } focus:ring-2 focus:ring-yellow-500 focus:border-transparent resize-none`}
              />
              <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                {message.length}/500 characters
              </p>
            </div>

            <div>
              <label className={`block text-sm font-medium mb-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Link (optional)
              </label>
              <input
                type="text"
                value={link}
                onChange={(e) => setLink(e.target.value)}
                placeholder="/investigations or https://status.example.com"
                className={`w-full px-3 py-2.5 rounded-lg border text-sm ${
                  isDarkMode 
                    ? 'bg-[#0a0a0a] border-[#333] text-white placeholder-gray-500' 
                    : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                } focus:ring-2 focus:ring-yellow-500 focus:border-transparent`}
              />
              <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                Add a link for users to view more details
              </p>
            </div>

            <button
              onClick={handleSend}
              disabled={sendMutation.isPending || !title.trim() || !message.trim()}
              className="w-full px-4 py-3 bg-yellow-500 hover:bg-yellow-600 disabled:bg-gray-500 disabled:cursor-not-allowed text-white rounded-lg transition-colors flex items-center justify-center gap-2 font-semibold"
            >
              <FiSend size={18} />
              {sendMutation.isPending ? 'Sending...' : 'Send to All Users'}
            </button>
          </div>
        </div>

        {/* Notification History */}
        <div className={`rounded-lg p-6 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <div className="p-3 bg-blue-500/10 rounded-lg">
                <FiInbox className="text-blue-500" size={24} />
              </div>
              <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Recent Notifications
              </h3>
            </div>
            <button
              onClick={() => queryClient.invalidateQueries({ queryKey: ['system-notifications-history'] })}
              className={`p-2 rounded-lg transition-colors ${
                isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-100'
              }`}
              title="Refresh"
            >
              <FiRefreshCw size={16} className={historyLoading ? 'animate-spin' : ''} />
            </button>
          </div>

          <div className="space-y-3 max-h-[450px] overflow-y-auto custom-scrollbar">
            {historyLoading && (
              <div className="flex items-center justify-center py-8">
                <FiRefreshCw className="animate-spin text-gray-400" size={24} />
              </div>
            )}

            {!historyLoading && systemMessages.length === 0 && (
              <div className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                <FiBell size={32} className="mx-auto mb-2 opacity-50" />
                <p className="text-sm">No system notifications sent yet</p>
              </div>
            )}

            {!historyLoading && systemMessages.map((notif) => (
              <div
                key={notif.id}
                className={`p-4 rounded-lg ${
                  isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'
                }`}
              >
                <div className="flex items-start justify-between mb-2">
                  <h4 className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    {notif.title}
                  </h4>
                  <div className="flex items-center gap-1 text-xs text-gray-500">
                    <FiClock size={12} />
                    {formatDate(notif.created_at)}
                  </div>
                </div>
                
                <p className={`text-sm mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  {notif.message}
                </p>

                {notif.link && (
                  <div className="flex items-center gap-1 text-xs text-blue-500">
                    <FiExternalLink size={12} />
                    <span className="truncate">{notif.link}</span>
                  </div>
                )}

                {notif.data?.sender_name && (
                  <div className="flex items-center gap-1 text-xs text-gray-500 mt-2">
                    <FiUser size={12} />
                    <span>Sent by {notif.data.sender_name}</span>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
