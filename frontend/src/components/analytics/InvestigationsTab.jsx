import { PieChart, Pie, Cell, BarChart, Bar, LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer, AreaChart, Area } from 'recharts'
import { useTheme } from '../../contexts/ThemeContext'
import { FiTrendingUp, FiTrendingDown, FiUserPlus, FiUserCheck, FiUserX, FiRefreshCw, FiUser, FiExternalLink } from 'react-icons/fi'
import { COLORS, ASSIGNMENT_COLORS, tooltipStyle } from './chartStyles'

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

function InvestigationsTab({ statisticsData, assignmentData, analystData, dateRange, onNavigate }) {
  const { isDarkMode } = useTheme()

  const handleStatusClick = (status) => {
    if (onNavigate) onNavigate(`/investigations?status=${encodeURIComponent(status)}`)
  }

  const handleAssignmentClick = (assignment) => {
    if (onNavigate) onNavigate(`/investigations?assignment=${encodeURIComponent(assignment)}`)
  }

  const handleStatusPieClick = (data) => {
    const status = data?.name
    if (status && STATUS_MAP[status] && onNavigate) {
      onNavigate(`/investigations?status=${encodeURIComponent(STATUS_MAP[status])}`)
    }
  }

  const handleAssignmentPieClick = (data) => {
    const name = data?.name
    if (name && ASSIGNMENT_MAP[name] && onNavigate) {
      onNavigate(`/investigations?assignment=${encodeURIComponent(ASSIGNMENT_MAP[name])}`)
    }
  }

  const handleSeverityBarClick = (data) => {
    const severity = data?.name
    if (severity && onNavigate) {
      onNavigate(`/investigations?severity=${encodeURIComponent(severity)}`)
    }
  }

  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
        <ClickableCard onClick={() => onNavigate('/investigations')}>
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Total (Last {dateRange}d)
          </p>
          <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            {statisticsData.totalCount}
          </p>
          {statisticsData.trend !== 0 && (
            <div className={`flex items-center gap-1 mt-2 text-sm ${statisticsData.trend > 0 ? 'text-red-500' : 'text-green-500'}`}>
              {statisticsData.trend > 0 ? <FiTrendingUp size={14} /> : <FiTrendingDown size={14} />}
              <span>{Math.abs(statisticsData.trend).toFixed(1)}% vs prev period</span>
            </div>
          )}
        </ClickableCard>

        <ClickableCard onClick={() => handleStatusClick('Open')}>
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Open</p>
          <p className="text-3xl font-bold text-blue-500">{statisticsData.openCount}</p>
        </ClickableCard>

        <ClickableCard onClick={() => handleStatusClick('In Progress')}>
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>In Progress</p>
          <p className="text-3xl font-bold text-yellow-500">{statisticsData.inProgressCount}</p>
        </ClickableCard>

        <ClickableCard onClick={() => handleStatusClick('Closed')}>
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Closed</p>
          <p className="text-3xl font-bold text-green-500">{statisticsData.closedCount}</p>
        </ClickableCard>

        <ClickableCard>
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>MTTR</p>
          <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            {statisticsData.avgResolutionTime > 0 ? `${statisticsData.avgResolutionTime.toFixed(1)}d` : 'N/A'}
          </p>
        </ClickableCard>
      </div>

      {/* Assignment Metrics */}
      {assignmentData && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
            {[
              { label: 'Unassigned', value: assignmentData.unassigned, icon: FiUser, color: 'text-gray-500', key: 'unassigned' },
              { label: 'Pending', value: assignmentData.pending, icon: FiUserPlus, color: 'text-yellow-500', key: 'pending' },
              { label: 'Accepted', value: assignmentData.accepted, icon: FiUserCheck, color: 'text-green-500', key: 'accepted' },
              { label: 'Declined', value: assignmentData.declined, icon: FiUserX, color: 'text-red-500', key: 'declined' },
              { label: 'Reassigned', value: assignmentData.reassigned, icon: FiRefreshCw, color: 'text-purple-500', key: null },
            ].map(item => {
              const Icon = item.icon
              return (
                <ClickableCard key={item.label} onClick={item.key ? () => handleAssignmentClick(item.key) : undefined}>
                  <div className="flex items-center gap-2 mb-2">
                    <Icon size={14} className={item.color} />
                    <p className={`text-sm font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{item.label}</p>
                  </div>
                  <p className={`text-2xl font-bold ${item.color}`}>{item.value}</p>
                </ClickableCard>
              )
            })}
          </div>

          {/* Assignment Charts */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {assignmentData.statusDistribution.length > 0 && (
              <div className="card">
                <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  Assignment Status Distribution
                </h3>
                <ResponsiveContainer width="100%" height={300}>
                  <PieChart>
                    <Pie data={assignmentData.statusDistribution} cx="50%" cy="50%" labelLine={false}
                      label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                      outerRadius={100} fill="#8884d8" dataKey="value"
                      onClick={handleAssignmentPieClick} className="cursor-pointer">
                      {assignmentData.statusDistribution.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.color} className="cursor-pointer" />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            )}

            <div className="card">
              <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Assignment Summary
              </h3>
              <div className="space-y-4">
                <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                  <div className="flex justify-between items-center">
                    <span className={`font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Acceptance Rate</span>
                    <span className="text-green-500 font-bold text-xl">
                      {assignmentData.totalTracked > 0
                        ? ((assignmentData.accepted / assignmentData.totalTracked) * 100).toFixed(1)
                        : 0}%
                    </span>
                  </div>
                </div>
                <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                  <div className="flex justify-between items-center">
                    <span className={`font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Decline Rate</span>
                    <span className="text-red-500 font-bold text-xl">
                      {assignmentData.totalTracked > 0
                        ? ((assignmentData.declined / assignmentData.totalTracked) * 100).toFixed(1)
                        : 0}%
                    </span>
                  </div>
                </div>
                <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                  <div className="flex justify-between items-center">
                    <span className={`font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Reassignment Rate</span>
                    <span className="text-purple-500 font-bold text-xl">
                      {/* B1 FIX: proper parentheses for denominator */}
                      {((assignmentData.reassigned / ((assignmentData.accepted + assignmentData.pending + assignmentData.declined) || 1)) * 100).toFixed(1)}%
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Status Distribution */}
        {statisticsData.statusData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Status Distribution
            </h3>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie data={statisticsData.statusData} cx="50%" cy="50%" labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={100} fill="#8884d8" dataKey="value"
                  onClick={handleStatusPieClick} className="cursor-pointer">
                  {statisticsData.statusData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} className="cursor-pointer" />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}

        {/* Severity Distribution */}
        {statisticsData.priorityData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Severity Distribution
            </h3>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={statisticsData.priorityData}>
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis dataKey="name" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
                <YAxis stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
                <Bar dataKey="value" onClick={handleSeverityBarClick} className="cursor-pointer">
                  {statisticsData.priorityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} className="cursor-pointer" />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* Investigation Timeline */}
      {statisticsData.timelineData.length > 0 && (
        <div className="card">
          <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Investigation Timeline (Last {dateRange} Days)
          </h3>
          <ResponsiveContainer width="100%" height={350}>
            <AreaChart data={statisticsData.timelineData}>
              <defs>
                <linearGradient id="colorCount" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#14B8A6" stopOpacity={0.8}/>
                  <stop offset="95%" stopColor="#14B8A6" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="colorClosed" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#10b981" stopOpacity={0.8}/>
                  <stop offset="95%" stopColor="#10b981" stopOpacity={0}/>
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
              <XAxis dataKey="date" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} angle={-45} textAnchor="end" height={80} />
              <YAxis stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
              <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              <Legend />
              <Area type="monotone" dataKey="count" stroke="#14B8A6" fillOpacity={1} fill="url(#colorCount)" name="Created" />
              <Area type="monotone" dataKey="closed" stroke="#10b981" fillOpacity={1} fill="url(#colorClosed)" name="Closed" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Analyst Performance */}
      {analystData.length > 0 && (
        <div className="card">
          <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Analyst Performance
          </h3>
          <ResponsiveContainer width="100%" height={Math.max(200, analystData.length * 40)}>
            <BarChart data={analystData} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
              <XAxis type="number" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
              <YAxis dataKey="name" type="category" width={120} stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
              <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              <Bar dataKey="count" fill="#14B8A6" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Incident Type Breakdown */}
      {statisticsData.incidentTypeData.length > 0 && (
        <div className="card">
          <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Incident Type Breakdown
          </h3>
          <ResponsiveContainer width="100%" height={Math.max(250, statisticsData.incidentTypeData.length * 35)}>
            <BarChart data={statisticsData.incidentTypeData} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
              <XAxis type="number" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
              <YAxis dataKey="name" type="category" width={150} stroke={isDarkMode ? '#9ca3af' : '#6b7280'}
                angle={-45} textAnchor="end" height={100} />
              <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              <Bar dataKey="count" fill="#4a9eff" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}

export default InvestigationsTab
