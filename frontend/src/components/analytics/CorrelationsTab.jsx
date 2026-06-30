import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'
import { useNavigate } from 'react-router-dom'
import { useTheme } from '../../contexts/ThemeContext'
import { FiTarget, FiServer, FiLink } from 'react-icons/fi'
import { tooltipStyle } from './chartStyles'

function CorrelationsTab({ correlationData, correlationsLoading }) {
  const { isDarkMode } = useTheme()
  const navigate = useNavigate()

  if (correlationsLoading) {
    return (
      <div className="text-center py-12">
        <div className="spinner mb-4" />
        <p className={isDarkMode ? 'text-gray-400' : 'text-gray-500'}>Loading correlation data...</p>
      </div>
    )
  }

  if (!correlationData) {
    return <p className={`text-center py-12 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No correlation data available</p>
  }

  return (
    <div className="space-y-6">
      {/* Correlation Summary */}
      <div className="grid grid-cols-4 gap-4">
        {[
          { label: 'Unique IOCs', value: correlationData.total_unique_iocs || 0, color: isDarkMode ? 'text-white' : 'text-gray-900' },
          { label: 'Shared IOCs', value: correlationData.total_shared_iocs || 0, color: 'text-teal-500' },
          { label: 'Top Targeted Systems', value: (correlationData.top_targeted_systems || []).length, color: isDarkMode ? 'text-white' : 'text-gray-900' },
          { label: 'Tag Pairs', value: (correlationData.tag_cooccurrence || []).length, color: 'text-purple-500' },
        ].map(item => (
          <div key={item.label} className={`p-4 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
            <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{item.label}</p>
            <p className={`text-2xl font-bold ${item.color}`}>{item.value}</p>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-2 gap-6">
        {/* Top Shared IOCs Chart */}
        <div className={`p-6 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-lg font-semibold mb-4 flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            <FiTarget className="text-teal-500" size={18} />Top Shared IOCs
          </h3>
          {(correlationData.top_shared_iocs || []).length > 0 ? (
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={(correlationData.top_shared_iocs || []).slice(0, 8).map(i => ({
                name: i.value.length > 18 ? i.value.substring(0, 18) + '...' : i.value,
                count: i.count, type: i.type
              }))} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis type="number" tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 12 }} />
                <YAxis type="category" dataKey="name" width={140} tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 10 }} />
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
                <Bar dataKey="count" fill="#f97316" radius={[0, 4, 4, 0]} name="Investigations" />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <p className={`text-center py-8 text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No shared IOCs found</p>
          )}
        </div>

        {/* Most Targeted Systems Chart */}
        <div className={`p-6 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h3 className={`text-lg font-semibold mb-4 flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            <FiServer className="text-blue-500" size={18} />Most Targeted Systems
          </h3>
          {(correlationData.top_targeted_systems || []).length > 0 ? (
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={(correlationData.top_targeted_systems || []).slice(0, 8).map(s => ({
                name: s.system.length > 15 ? s.system.substring(0, 15) + '...' : s.system,
                count: s.count
              }))} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis type="number" tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 12 }} />
                <YAxis type="category" dataKey="name" width={120} tick={{ fill: isDarkMode ? '#9ca3af' : '#6b7280', fontSize: 11 }} />
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
                <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} name="Investigations" />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <p className={`text-center py-8 text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No system data</p>
          )}
        </div>
      </div>

      {/* Tag Co-occurrence */}
      <div className={`p-6 rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
        <h3 className={`text-lg font-semibold mb-4 flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          <FiLink className="text-purple-500" size={18} />Tag Co-occurrence
        </h3>
        {(correlationData.tag_cooccurrence || []).length > 0 ? (
          <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
            {(correlationData.tag_cooccurrence || []).map((pair, i) => (
              <div key={i} className={`flex items-center gap-2 p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                <span className="px-2 py-0.5 bg-teal-500/20 text-teal-500 rounded-full text-xs">#{pair.tag1}</span>
                <FiLink size={12} className={isDarkMode ? 'text-gray-600' : 'text-gray-300'} />
                <span className="px-2 py-0.5 bg-teal-500/20 text-teal-500 rounded-full text-xs">#{pair.tag2}</span>
                <span className={`text-xs ml-auto font-bold ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{pair.count}×</span>
              </div>
            ))}
          </div>
        ) : (
          <p className={`text-center py-8 text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No co-occurring tags found</p>
        )}
      </div>

      {/* B9 FIX: use button + navigate instead of <a href> */}
      <div className={`text-center p-4 rounded-lg border-2 border-dashed ${isDarkMode ? 'border-[#333] text-gray-400' : 'border-gray-200 text-gray-500'}`}>
        <p className="text-sm">For the full correlation experience including IOC pivoting, campaign clustering, MITRE heatmap, and more, visit the</p>
        <button onClick={() => navigate('/correlations')} className="text-teal-500 hover:text-teal-400 font-medium text-sm">
          Correlation Hub →
        </button>
      </div>
    </div>
  )
}

export default CorrelationsTab
