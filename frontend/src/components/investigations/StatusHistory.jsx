import { useQuery } from '@tanstack/react-query'
import { format } from 'date-fns'
import { FiClock, FiUser } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import api from '../../api/client'

const STATUS_COLORS = {
  'Open': 'bg-blue-500',
  'In Progress': 'bg-yellow-500',
  'Closed': 'bg-green-500',
  'False Positive': 'bg-gray-500',
  'Confirmed Detection': 'bg-red-500',
  'Requires Additional Support': 'bg-purple-500'
}

export default function StatusHistory({ investigationId }) {
  const { isDarkMode } = useTheme()
  const { data: history = [], isLoading, error } = useQuery({
    queryKey: ['statusHistory', investigationId],
    queryFn: async () => {
      const response = await api.get(`/investigations/${investigationId}/status-history`)
      return response.data
    },
    enabled: !!investigationId,
  })

  if (isLoading) {
    return (
      <div className="card">
        <div className="animate-pulse">
          <div className="h-6 bg-gray-200 dark:bg-gray-700 rounded w-1/3 mb-4"></div>
          <div className="space-y-3">
            <div className="h-12 bg-gray-200 dark:bg-gray-700 rounded"></div>
            <div className="h-12 bg-gray-200 dark:bg-gray-700 rounded"></div>
          </div>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="card">
        <div className="text-red-400 text-sm">
          Failed to load status history: {error.message}
        </div>
      </div>
    )
  }

  if (history.length === 0) {
    return (
      <div className="card">
        <h3 className={`font-semibold mb-4 text-lg flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          <FiClock className="text-teal-500" />
          Status History
        </h3>
        <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>No status changes recorded</p>
      </div>
    )
  }

  return (
    <div className="card">
      <h3 className={`font-semibold mb-4 text-lg flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
        <FiClock className="text-teal-500" />
        Status History ({history.length})
      </h3>
      
      <div className="space-y-3">
        {history.map((entry, index) => (
          <div 
            key={entry.id || index}
            className={`flex items-start gap-3 p-3 rounded-lg border transition-colors ${
              isDarkMode 
                ? 'bg-[#1a1a1a] border-[#2a2a2a] hover:border-teal-500/30' 
                : 'bg-gray-50 border-gray-200 hover:border-teal-500/30'
            }`}
          >
            {/* Status indicator dot */}
            <div className="flex-shrink-0 mt-1">
              <div className={`w-3 h-3 rounded-full ${STATUS_COLORS[entry.new_status] || 'bg-gray-500'}`} aria-hidden="true"></div>
            </div>
            
            {/* Content */}
            <div className="flex-1 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <div className="flex-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{entry.old_status || 'Created'}</span>
                    <span className={isDarkMode ? 'text-gray-500' : 'text-gray-400'}>→</span>
                    <span className={`px-2 py-0.5 rounded text-xs font-semibold text-white ${STATUS_COLORS[entry.new_status] || 'bg-gray-500'}`}>
                      {entry.new_status}
                    </span>
                  </div>
                  
                  {entry.changed_by && (
                    <div className={`flex items-center gap-1.5 mt-1 text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                      <FiUser size={12} />
                      <span>{entry.changed_by}</span>
                    </div>
                  )}
                </div>
                
                <div className={`text-xs whitespace-nowrap ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  {entry.changed_at ? format(new Date(entry.changed_at), 'MMM d, yyyy HH:mm') : 'Unknown date'}
                </div>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
