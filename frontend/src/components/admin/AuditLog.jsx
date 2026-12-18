import { useState, useCallback } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiActivity, FiUser, FiShield, FiDatabase, FiLogIn, FiUserPlus, FiUserCheck, FiUserX, FiKey, FiChevronLeft, FiChevronRight, FiFilter, FiClock, FiInfo, FiDownload } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { formatDistanceToNow, format } from 'date-fns'
import toast from 'react-hot-toast'
import api from '../../api/client'
import { auditExportError, auditWriteWarning, fetchAuditExport } from './auditExport'

const ACTION_CONFIG = {
  login: { icon: FiLogIn, color: 'blue', label: 'Login' },
  logout: { icon: FiLogIn, color: 'gray', label: 'Logout' },
  create_user: { icon: FiUserPlus, color: 'green', label: 'User Created' },
  approve_registration: { icon: FiUserCheck, color: 'green', label: 'Registration Approved' },
  reject_registration: { icon: FiUserX, color: 'red', label: 'Registration Rejected' },
  reset_password: { icon: FiKey, color: 'teal', label: 'Password Reset' },
  deactivate_user: { icon: FiUserX, color: 'red', label: 'User Deactivated' },
  activate_user: { icon: FiUserCheck, color: 'green', label: 'User Activated' },
  update_user: { icon: FiUser, color: 'blue', label: 'User Updated' },
  export_database: { icon: FiDatabase, color: 'purple', label: 'Database Exported' },
  import_database: { icon: FiDatabase, color: 'purple', label: 'Database Imported' },
  clear_database: { icon: FiDatabase, color: 'red', label: 'Database Cleared' },
}

const CATEGORY_OPTIONS = [
  { value: '', label: 'All Categories' },
  { value: 'auth', label: 'Authentication' },
  { value: 'user_management', label: 'User Management' },
  { value: 'database', label: 'Database' },
  { value: 'system', label: 'System' },
]

export default function AuditLog() {
  const { isDarkMode } = useTheme()
  const [page, setPage] = useState(0)
  const [categoryFilter, setCategoryFilter] = useState('')
  const pageSize = 25

  // Fetch audit logs
  const { data: logData, isLoading, isError, refetch } = useQuery({
    queryKey: ['audit-logs', page, categoryFilter],
    queryFn: async () => {
      const params = new URLSearchParams({
        limit: pageSize.toString(),
        offset: (page * pageSize).toString(),
      })
      if (categoryFilter) params.append('category', categoryFilter)
      const res = await api.get(`/admin/audit-log?${params}`)
      return res.data
    },
    keepPreviousData: true,
  })

  // Fetch audit stats
  const { data: stats } = useQuery({
    queryKey: ['audit-log-stats'],
    queryFn: async () => {
      const res = await api.get('/admin/audit-log/stats')
      return res.data
    },
    refetchInterval: 30000,
  })

  const logs = logData?.logs || []
  const total = logData?.total || 0
  const totalPages = Math.ceil(total / pageSize)
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState('')
  const writeWarning = auditWriteWarning(stats?.write_health)

  const handleExportCSV = useCallback(async () => {
    setExporting(true)
    setExportError('')
    try {
      const blob = await fetchAuditExport((url, config) => api.get(url, config), categoryFilter)
      const url = URL.createObjectURL(blob)
      try {
        const a = document.createElement('a')
        a.href = url
        a.download = `audit-log-${format(new Date(), 'yyyy-MM-dd')}.csv`
        a.click()
      } finally {
        URL.revokeObjectURL(url)
      }
    } catch (err) {
      const message = await auditExportError(err)
      setExportError(message)
      toast.error(`Failed to export audit log: ${message}`)
    } finally {
      setExporting(false)
    }
  }, [categoryFilter])

  const getActionConfig = (action) => {
    return ACTION_CONFIG[action] || { icon: FiActivity, color: 'gray', label: action }
  }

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
      {writeWarning && (
        <div role="alert" className={`p-4 rounded-lg border ${isDarkMode ? 'bg-red-500/10 border-red-500/30 text-red-300' : 'bg-red-50 border-red-200 text-red-800'}`}>
          <p className="font-semibold">{writeWarning} Audit records may be missing.</p>
          <p className="text-sm mt-1">This is limited to the responding server process, not all processes. The count resets when that process restarts.</p>
          {stats.write_health.last_failure_at && !Number.isNaN(new Date(stats.write_health.last_failure_at).getTime()) && (
            <p className="text-sm mt-1">Last failure: {new Date(stats.write_health.last_failure_at).toLocaleString()}</p>
          )}
        </div>
      )}
      {/* Stats Cards */}
      {stats && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className={`p-5 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
            <div className="flex items-center gap-3 mb-2">
              <div className="p-2 bg-blue-500/10 rounded-lg">
                <FiActivity className="text-blue-500" size={20} />
              </div>
              <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Total Events</span>
            </div>
            <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {stats.total?.toLocaleString() || 0}
            </p>
          </div>

          <div className={`p-5 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
            <div className="flex items-center gap-3 mb-2">
              <div className="p-2 bg-green-500/10 rounded-lg">
                <FiClock className="text-green-500" size={20} />
              </div>
              <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Last 24 Hours</span>
            </div>
            <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {stats.last_24h || 0}
            </p>
          </div>

          <div className={`p-5 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
            <div className="flex items-center gap-3 mb-2">
              <div className="p-2 bg-teal-500/10 rounded-lg">
                <FiShield className="text-teal-500" size={20} />
              </div>
              <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Categories</span>
            </div>
            <div className="flex flex-wrap gap-2 mt-1">
              {stats.by_category?.slice(0, 4).map((cat) => (
                <span
                  key={cat.category}
                  className={`text-xs px-2 py-1 rounded-full ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-700'}`}
                >
                  {cat.category}: {cat.count}
                </span>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className={`flex items-center justify-between gap-4 p-4 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        <div className="flex items-center gap-3">
          <FiFilter className={isDarkMode ? 'text-gray-400' : 'text-gray-500'} size={18} />
          <select
            aria-label="Filter audit log by category"
            value={categoryFilter}
            onChange={(e) => { setCategoryFilter(e.target.value); setPage(0); }}
            className={`px-3 py-2 rounded-lg border text-sm ${
              isDarkMode
                ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white'
                : 'bg-white border-gray-200 text-gray-900'
            } focus:outline-none focus:ring-2 focus:ring-teal-500`}
          >
            {CATEGORY_OPTIONS.map(opt => (
              <option key={opt.value} value={opt.value}>{opt.label}</option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-3">
          <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
            {total} event{total !== 1 ? 's' : ''} found
          </span>
          <button
            aria-label="Previous audit log page"
            onClick={handleExportCSV}
            disabled={exporting || total === 0}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-colors disabled:opacity-40 ${
              isDarkMode
                ? 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333] border border-[#3a3a3a]'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200 border border-gray-300'
            }`}
          >
            <FiDownload size={14} />
            {exporting ? 'Exporting...' : 'Export CSV'}
          </button>
        </div>
      </div>

      {exportError && <p role="alert" className="text-sm text-red-500">Failed to export audit log: {exportError}</p>}

      {/* Log Entries */}
      <div className={`rounded-lg overflow-hidden ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        {isLoading ? (
          <div className="text-center py-12">
            <div className="spinner mx-auto mb-4"></div>
            <p className={isDarkMode ? 'text-gray-300' : 'text-gray-600'}>Loading audit log...</p>
          </div>
        ) : isError ? (
          <div role="alert" className="p-6 text-red-500">Could not load audit log. <button className="underline" onClick={() => refetch()}>Retry</button></div>
        ) : logs.length === 0 ? (
          <div className="text-center py-12">
            <FiInfo className={`mx-auto h-12 w-12 mb-4 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} />
            <p className={`text-lg font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
              No audit log entries yet
            </p>
            <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
              Admin actions will be recorded here automatically
            </p>
          </div>
        ) : (
          <div className="divide-y divide-gray-200 dark:divide-gray-800">
            {logs.map((log) => {
              const config = getActionConfig(log.action)
              const Icon = config.icon
              return (
                <div
                  key={log.id}
                  className={`px-5 py-4 flex items-start gap-4 hover:${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'} transition-colors`}
                >
                  {/* Action Icon */}
                  <div className={`p-2 rounded-lg flex-shrink-0 ${getColorClasses(config.color)}`}>
                    <Icon size={18} />
                  </div>

                  {/* Main Content */}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <span className={`font-medium text-sm ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                        {config.label}
                      </span>
                      <span className={`text-xs px-2 py-0.5 rounded-full ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                        {log.category}
                      </span>
                    </div>

                    <p className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
                      {log.actor_name && (
                        <span className="font-medium">{log.actor_name}</span>
                      )}
                      {log.actor_email && (
                        <span className={`${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}> ({log.actor_email})</span>
                      )}
                      {log.target_name && (
                        <>
                          {' → '}
                          <span className="font-medium">{log.target_name}</span>
                        </>
                      )}
                    </p>

                    {/* Details */}
                    {log.details && Object.keys(log.details).length > 0 && (
                      <div className="flex flex-wrap gap-2 mt-1">
                        {Object.entries(log.details).map(([key, value]) => (
                          <span
                            key={key}
                            className={`text-xs px-2 py-0.5 rounded ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-500'}`}
                          >
                            {key}: {String(value)}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Timestamp */}
                  <div className="flex-shrink-0 text-right">
                    <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                      {formatDistanceToNow(new Date(log.created_at), { addSuffix: true })}
                    </p>
                    <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-600' : 'text-gray-300'}`}>
                      {format(new Date(log.created_at), 'MMM d, HH:mm')}
                    </p>
                  </div>
                </div>
              )
            })}
          </div>
        )}

        {/* Pagination */}
        {totalPages > 1 && (
          <div className={`flex items-center justify-between px-5 py-3 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
            <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              Page {page + 1} of {totalPages}
            </p>
            <div className="flex gap-2">
              <button
                aria-label="Next audit log page"
                onClick={() => setPage(p => Math.max(0, p - 1))}
                disabled={page === 0}
                className={`p-2 rounded-lg transition-colors disabled:opacity-40 ${
                  isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-600'
                }`}
              >
                <FiChevronLeft size={18} />
              </button>
              <button
                onClick={() => setPage(p => Math.min(totalPages - 1, p + 1))}
                disabled={page >= totalPages - 1}
                className={`p-2 rounded-lg transition-colors disabled:opacity-40 ${
                  isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-600'
                }`}
              >
                <FiChevronRight size={18} />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Info Box */}
      <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-blue-500/10 border border-blue-500/20' : 'bg-blue-50 border border-blue-200'}`}>
        <p className={`text-sm ${isDarkMode ? 'text-blue-400' : 'text-blue-700'}`}>
          <strong>Audit Log:</strong> All administrative actions are automatically recorded including user management, authentication events, and database operations. Logs are retained indefinitely for compliance and security review.
        </p>
      </div>
    </div>
  )
}
