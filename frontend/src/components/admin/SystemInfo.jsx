import { useQuery } from '@tanstack/react-query'
import { FiServer, FiCpu, FiUsers, FiDatabase, FiGlobe, FiCode, FiClock } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import api from '../../api/client'

export default function SystemInfo() {
  const { isDarkMode } = useTheme()

  const { data: systemInfo, isLoading } = useQuery({
    queryKey: ['system-info'],
    queryFn: async () => {
      const res = await api.get('/admin/system-info')
      return res.data
    },
  })

  const { data: healthData } = useQuery({
    queryKey: ['databaseHealth'],
    queryFn: async () => {
      const res = await api.get('/database/health')
      return res.data
    },
  })

  if (isLoading) {
    return (
      <div className="text-center py-12">
        <div className="spinner mx-auto mb-4"></div>
        <p className={isDarkMode ? 'text-gray-300' : 'text-gray-600'}>Loading system info...</p>
      </div>
    )
  }

  const infoCards = [
    {
      icon: FiCode,
      color: 'teal',
      label: 'Application Version',
      value: systemInfo?.version || 'N/A',
    },
    {
      icon: FiServer,
      color: 'blue',
      label: 'API Framework',
      value: systemInfo?.api_framework || 'N/A',
    },
    {
      icon: FiDatabase,
      color: 'purple',
      label: 'Database Engine',
      value: systemInfo?.database || 'N/A',
    },
    {
      icon: FiCpu,
      color: 'green',
      label: 'Python Version',
      value: systemInfo?.python_version?.split(' ')[0] || 'N/A',
    },
    {
      icon: FiGlobe,
      color: 'blue',
      label: 'Platform',
      value: systemInfo?.platform || 'N/A',
    },
    {
      icon: FiServer,
      color: 'gray',
      label: 'Hostname',
      value: systemInfo?.hostname || 'N/A',
    },
    {
      icon: FiUsers,
      color: 'teal',
      label: 'Active Sessions',
      value: systemInfo?.active_sessions?.toString() || '0',
    },
    {
      icon: FiClock,
      color: 'green',
      label: 'Database Size',
      value: healthData?.database_size_pretty || 'N/A',
    },
  ]

  const getColorClasses = (color) => {
    const colors = {
      blue: 'bg-blue-500/10 text-blue-500',
      green: 'bg-green-500/10 text-green-500',
      red: 'bg-red-500/10 text-red-500',
      teal: 'bg-teal-500/10 text-teal-500',
      purple: 'bg-purple-500/10 text-purple-500',
      gray: 'bg-gray-500/10 text-gray-500',
    }
    return colors[color] || colors.gray
  }

  return (
    <div className="space-y-6">
      {/* System Info Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {infoCards.map((card, i) => {
          const Icon = card.icon
          return (
            <div
              key={i}
              className={`p-5 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}
            >
              <div className="flex items-center gap-3 mb-3">
                <div className={`p-2 rounded-lg ${getColorClasses(card.color)}`}>
                  <Icon size={18} />
                </div>
                <span className={`text-xs font-medium uppercase tracking-wider ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  {card.label}
                </span>
              </div>
              <p className={`text-sm font-semibold break-all ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {card.value}
              </p>
            </div>
          )
        })}
      </div>

      {/* Version History */}
      {systemInfo?.release_notes?.length > 0 && (
        <div className={`p-5 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
          <h3 className={`text-sm font-semibold mb-4 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            Version History
          </h3>
          <div className="space-y-4 max-h-96 overflow-y-auto">
            {systemInfo.release_notes.map((release) => (
              <div key={release.version}>
                <p className={`text-sm font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  v{release.version}
                  <span className={`ml-2 font-normal ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{release.date}</span>
                  {release.version === systemInfo.version && (
                    <span className="ml-2 text-[10px] px-1.5 py-0.5 rounded-full bg-teal-500/15 text-teal-500">Installed</span>
                  )}
                </p>
                <ul className={`mt-1 ml-4 list-disc text-sm space-y-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  {(release.highlights || []).map((highlight, index) => <li key={index}>{highlight}</li>)}
                </ul>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Full Python Version */}
      {systemInfo?.python_version && (
        <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
          <h3 className={`text-sm font-semibold mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            Runtime Details
          </h3>
          <pre className={`text-xs font-mono p-3 rounded ${isDarkMode ? 'bg-[#0a0a0a] text-gray-400' : 'bg-gray-50 text-gray-600'}`}>
            {systemInfo.python_version}
          </pre>
        </div>
      )}

      {/* Database Health Summary */}
      {healthData && (
        <div className={`p-5 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
          <h3 className={`text-sm font-semibold mb-4 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            Database Health
          </h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div>
              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Status</p>
              <p className={`text-sm font-bold capitalize ${
                healthData.status === 'healthy' ? 'text-green-500' : 'text-yellow-500'
              }`}>
                {healthData.status || 'Unknown'}
              </p>
            </div>
            <div>
              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Tables</p>
              <p className={`text-sm font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.table_count || 0}
              </p>
            </div>
            <div>
              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Total Rows</p>
              <p className={`text-sm font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.total_rows?.toLocaleString() || 0}
              </p>
            </div>
            <div>
              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Connections</p>
              <p className={`text-sm font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.connection_count || 0}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
