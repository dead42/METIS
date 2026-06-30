import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'
import { useTheme } from '../../contexts/ThemeContext'
import { FiUserPlus, FiExternalLink, FiFileText } from 'react-icons/fi'
import { COLORS, tooltipStyle } from './chartStyles'

const STATUS_MAP = { Open: 'Open', 'In Progress': 'In Progress', Closed: 'Closed' }
const ASSIGNMENT_MAP = { Unassigned: 'unassigned', Pending: 'pending', Accepted: 'accepted', Declined: 'declined' }

function ClickableCard({ onClick, children, className = '' }) {
  const { isDarkMode } = useTheme()
  return (
    <div
      onClick={onClick}
      className={`stat-card group transition-all duration-200 ${onClick ? 'cursor-pointer hover:scale-[1.02] hover:shadow-lg' : ''} ${
        onClick && isDarkMode ? 'hover:border-teal-500/40' : onClick ? 'hover:border-teal-500/60' : ''
      } ${className}`}
    >
      {children}
      {onClick && (
        <div className={`flex items-center gap-1 mt-2 text-xs ${isDarkMode ? 'text-gray-500 group-hover:text-teal-400' : 'text-gray-400 group-hover:text-teal-600'} transition-colors`}>
          <FiExternalLink size={11} />
          <span>Click to view</span>
        </div>
      )}
    </div>
  )
}

function OverviewTab({ statisticsData, assignmentData, ipamAnalytics, rulesData, intelStats, onNavigate, dateRange }) {
  const { isDarkMode } = useTheme()

  const handleStatusClick = (status) => {
    if (onNavigate) onNavigate(`/investigations?status=${encodeURIComponent(status)}`)
  }

  const handleAssignmentClick = (assignment) => {
    if (onNavigate) onNavigate(`/investigations?assignment=${encodeURIComponent(assignment)}`)
  }

  const handlePieClick = (data) => {
    const status = data?.name
    if (status && STATUS_MAP[status] && onNavigate) {
      onNavigate(`/investigations?status=${encodeURIComponent(STATUS_MAP[status])}`)
    }
  }

  return (
    <div className="space-y-6">
      {/* Investigation Overview */}
      <div>
        <h3 className={`text-lg font-semibold mb-1 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          Investigation Overview
        </h3>
        <p className={`text-xs mb-4 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Last {dateRange} days</p>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
          <ClickableCard onClick={() => onNavigate('/investigations')}>
            <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Total Investigations</p>
            <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{statisticsData.totalCount}</p>
          </ClickableCard>
          <ClickableCard onClick={() => handleStatusClick('Open')}>
            <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Open Investigations</p>
            <p className="text-3xl font-bold text-blue-500">{statisticsData.openCount}</p>
          </ClickableCard>
          <ClickableCard onClick={() => handleStatusClick('In Progress')}>
            <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>In Progress</p>
            <p className="text-3xl font-bold text-yellow-500">{statisticsData.inProgressCount}</p>
          </ClickableCard>
          <ClickableCard onClick={() => handleStatusClick('Closed')}>
            <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Closed Investigations</p>
            <p className="text-3xl font-bold text-green-500">{statisticsData.closedCount}</p>
          </ClickableCard>
          <ClickableCard>
            <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Avg. Resolution</p>
            <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {statisticsData.avgResolutionTime > 0 ? `${statisticsData.avgResolutionTime.toFixed(1)}d` : 'N/A'}
            </p>
          </ClickableCard>
        </div>
      </div>

      {/* Assignment Overview */}
      {assignmentData && (
        <div>
          <h3 className={`text-lg font-semibold mb-4 flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            <FiUserPlus size={18} className="text-blue-500" />
            Assignment Overview
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
            {[
              { label: 'Unassigned', value: assignmentData.unassigned, color: 'text-gray-500', key: 'unassigned' },
              { label: 'Pending', value: assignmentData.pending, color: 'text-yellow-500', key: 'pending' },
              { label: 'Accepted', value: assignmentData.accepted, color: 'text-green-500', key: 'accepted' },
              { label: 'Declined', value: assignmentData.declined, color: 'text-red-500', key: 'declined' },
              { label: 'Reassigned', value: assignmentData.reassigned, color: 'text-purple-500', key: null },
            ].map(item => (
              <ClickableCard key={item.label} onClick={item.key ? () => handleAssignmentClick(item.key) : undefined}>
                <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{item.label}</p>
                <p className={`text-3xl font-bold ${item.color}`}>{item.value}</p>
              </ClickableCard>
            ))}
          </div>
        </div>
      )}

      {/* Intel Support Requests Overview */}
      {intelStats && intelStats.total > 0 && (
        <div>
          <h3 className={`text-lg font-semibold mb-4 flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            <FiFileText size={18} className="text-teal-500" />
            Intel Support Requests
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <ClickableCard onClick={() => onNavigate('/intel-requests')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Total Requests</p>
              <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{intelStats.total}</p>
            </ClickableCard>
            <ClickableCard onClick={() => onNavigate('/intel-requests')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Open</p>
              <p className="text-3xl font-bold text-blue-500">{(intelStats.submitted || 0) + (intelStats.assigned || 0) + (intelStats.in_progress || 0)}</p>
            </ClickableCard>
            <ClickableCard onClick={() => onNavigate('/intel-requests')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Completed</p>
              <p className="text-3xl font-bold text-green-500">{intelStats.completed || 0}</p>
            </ClickableCard>
            <ClickableCard onClick={() => onNavigate('/intel-requests')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Critical Open</p>
              <p className="text-3xl font-bold text-red-500">{intelStats.critical_open || 0}</p>
            </ClickableCard>
          </div>
        </div>
      )}

      {/* IPAM Overview */}
      {ipamAnalytics && (
        <div>
          <h3 className={`text-lg font-semibold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>IPAM Overview</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <ClickableCard onClick={() => onNavigate('/ipam')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Total Entries</p>
              <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{ipamAnalytics.totalEntries}</p>
            </ClickableCard>
            <ClickableCard onClick={() => onNavigate('/ipam')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Subnets</p>
              <p className="text-3xl font-bold text-blue-500">{ipamAnalytics.subnetsCount}</p>
            </ClickableCard>
            <ClickableCard onClick={() => onNavigate('/ipam')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Individual IPs</p>
              <p className="text-3xl font-bold text-purple-500">{ipamAnalytics.individualIPsCount}</p>
            </ClickableCard>
            <ClickableCard>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Documentation</p>
              <p className="text-3xl font-bold text-green-500">{ipamAnalytics.documentationRate}%</p>
            </ClickableCard>
          </div>
        </div>
      )}

      {/* Detection Engineering Overview */}
      {rulesData && (
        <div>
          <h3 className={`text-lg font-semibold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Detection Engineering Overview</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <ClickableCard onClick={() => onNavigate('/rules')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Total Rules</p>
              <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{rulesData.totalRules}</p>
            </ClickableCard>
            <ClickableCard onClick={() => onNavigate('/rules')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Active Rules</p>
              <p className="text-3xl font-bold text-green-500">{rulesData.activeCount}</p>
            </ClickableCard>
            <ClickableCard onClick={() => onNavigate('/rules')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Testing Rules</p>
              <p className="text-3xl font-bold text-yellow-500">{rulesData.testingCount}</p>
            </ClickableCard>
            <ClickableCard onClick={() => onNavigate('/rules')}>
              <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Rule Types</p>
              <p className="text-3xl font-bold text-purple-500">{rulesData.typeData.length}</p>
            </ClickableCard>
          </div>
        </div>
      )}

      {/* Quick Insights Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="card">
          <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Investigation Status</h3>
          {statisticsData.statusData.length > 0 ? (
            <ResponsiveContainer width="100%" height={250}>
              <PieChart>
                <Pie data={statisticsData.statusData} cx="50%" cy="50%" labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={80} fill="#8884d8" dataKey="value"
                  onClick={handlePieClick} className="cursor-pointer">
                  {statisticsData.statusData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} className="cursor-pointer" />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <p className={`text-center py-12 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>No data available</p>
          )}
        </div>

        {rulesData && rulesData.typeData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Rule Types</h3>
            <ResponsiveContainer width="100%" height={250}>
              <PieChart>
                <Pie data={rulesData.typeData} cx="50%" cy="50%" labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={80} fill="#8884d8" dataKey="value">
                  {rulesData.typeData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {ipamAnalytics && ipamAnalytics.deviceTypeData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Device Types</h3>
            <ResponsiveContainer width="100%" height={250}>
              <PieChart>
                <Pie data={ipamAnalytics.deviceTypeData} cx="50%" cy="50%" labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={80} fill="#8884d8" dataKey="value">
                  {ipamAnalytics.deviceTypeData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}

        {rulesData && rulesData.severityData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Rule Severity</h3>
            <ResponsiveContainer width="100%" height={250}>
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
    </div>
  )
}

export default OverviewTab
