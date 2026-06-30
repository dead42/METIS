import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, AreaChart, Area } from 'recharts'
import { useTheme } from '../../contexts/ThemeContext'
import { FiLink, FiClock } from 'react-icons/fi'
import { COLORS, tooltipStyle } from './chartStyles'

function DetectionTab({ rulesData }) {
  const { isDarkMode } = useTheme()

  if (!rulesData) return null

  return (
    <div className="space-y-6">
      {/* Rules Key Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
        {[
          { label: 'Total Rules', value: rulesData.totalRules, color: isDarkMode ? 'text-white' : 'text-gray-900' },
          { label: 'Active Rules', value: rulesData.activeCount, color: 'text-green-500' },
          { label: 'Testing', value: rulesData.testingCount, color: 'text-yellow-500' },
          { label: 'Disabled', value: rulesData.disabledCount, color: 'text-gray-500' },
          { label: 'MITRE Techniques', value: rulesData.mitreData.length, color: 'text-purple-500' },
        ].map(item => (
          <div key={item.label} className="stat-card">
            <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{item.label}</p>
            <p className={`text-3xl font-bold ${item.color}`}>{item.value}</p>
          </div>
        ))}
      </div>

      {/* Charts Grid Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {rulesData.typeData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Rule Type Distribution</h3>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie data={rulesData.typeData} cx="50%" cy="50%" labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={100} fill="#8884d8" dataKey="value">
                  {rulesData.typeData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}

        {rulesData.severityData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Severity Distribution</h3>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={rulesData.severityData}>
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis dataKey="name" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
                <YAxis stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
                <Bar dataKey="value">
                  {rulesData.severityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* Charts Grid Row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {rulesData.statusData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Status Distribution</h3>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie data={rulesData.statusData} cx="50%" cy="50%" labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={100} fill="#8884d8" dataKey="value">
                  {rulesData.statusData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}

        {rulesData.sourceData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Rule Sources</h3>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={rulesData.sourceData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis type="number" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
                <YAxis dataKey="name" type="category" width={120} stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
                <Bar dataKey="value" fill="#8b5cf6" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* Top MITRE Techniques */}
      {rulesData.mitreData.length > 0 && (
        <div className="card">
          <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Top MITRE ATT&CK Techniques</h3>
          <ResponsiveContainer width="100%" height={350}>
            <BarChart data={rulesData.mitreData}>
              <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
              <XAxis dataKey="name" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} angle={-45} textAnchor="end" height={100} />
              <YAxis stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
              <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              <Bar dataKey="count" fill="#14B8A6" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Rules Creation Trend */}
      {rulesData.monthlyData.length > 0 && (
        <div className="card">
          <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Rules Created Over Time (Last 12 Months)</h3>
          <ResponsiveContainer width="100%" height={300}>
            <AreaChart data={rulesData.monthlyData}>
              <defs>
                <linearGradient id="colorRules" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#14B8A6" stopOpacity={0.8}/>
                  <stop offset="95%" stopColor="#14B8A6" stopOpacity={0}/>
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
              <XAxis dataKey="month" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
              <YAxis stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
              <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              <Area type="monotone" dataKey="count" stroke="#14B8A6" fillOpacity={1} fill="url(#colorRules)" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Author Performance and Most Linked Rules */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {rulesData.authorData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Top Rule Authors</h3>
            <p className={`text-sm mb-6 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Number of rules created by each analyst</p>
            <ResponsiveContainer width="100%" height={Math.max(200, rulesData.authorData.length * 40)}>
              <BarChart data={rulesData.authorData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis type="number" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
                <YAxis dataKey="name" type="category" width={120} stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
                <Bar dataKey="count" fill="#10b981" name="Rules Created" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}

        {rulesData.mostLinked.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              <FiLink className="inline mr-2" />Most Linked to Investigations
            </h3>
            <p className={`text-sm mb-4 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Rules with the most investigation connections</p>
            <div className="space-y-3">
              {rulesData.mostLinked.slice(0, 8).map((rule, idx) => (
                <div key={rule.id} className={`flex items-center justify-between p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                  <div className="flex items-center gap-3">
                    <span className={`text-sm font-bold ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>#{idx + 1}</span>
                    <div>
                      <p className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{rule.name}</p>
                      <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{rule.rule_type}</p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <FiLink className={isDarkMode ? 'text-gray-400' : 'text-gray-500'} size={14} />
                    <span className={`font-bold ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>{rule.link_count}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Recent Activity */}
      {rulesData.recentActivity.length > 0 && (
        <div className="card">
          <h3 className={`text-xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            <FiClock className="inline mr-2" />Recent Rule Activity
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className={`border-b ${isDarkMode ? 'border-gray-700' : 'border-gray-200'}`}>
                  {['Name', 'Type', 'Status', 'Last Updated'].map(h => (
                    <th key={h} className={`text-left py-3 px-4 font-semibold ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rulesData.recentActivity.map((rule) => (
                  <tr key={rule.id} className={`border-b ${isDarkMode ? 'border-gray-800 hover:bg-gray-900' : 'border-gray-100 hover:bg-gray-50'}`}>
                    <td className={`py-3 px-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{rule.name}</td>
                    <td className={`py-3 px-4 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <span className="px-2 py-1 rounded-full text-xs bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-400">{rule.rule_type}</span>
                    </td>
                    <td className="py-3 px-4">
                      <span className={`px-2 py-1 rounded-full text-xs ${
                        rule.status === 'active' ? 'bg-green-100 dark:bg-green-900/30 text-green-700 dark:text-green-400' :
                        rule.status === 'testing' ? 'bg-yellow-100 dark:bg-yellow-900/30 text-yellow-700 dark:text-yellow-400' :
                        rule.status === 'disabled' ? 'bg-gray-100 dark:bg-gray-900/30 text-gray-700 dark:text-gray-400' :
                        'bg-red-100 dark:bg-red-900/30 text-red-700 dark:text-red-400'
                      }`}>{rule.status}</span>
                    </td>
                    <td className={`py-3 px-4 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                      {rule.updated_at
                        ? new Date(rule.updated_at).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
                        : new Date(rule.created_at).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
                      }
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}

export default DetectionTab
