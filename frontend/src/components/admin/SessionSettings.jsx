import { useState, useEffect, useCallback } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiClock, FiUsers, FiAlertTriangle, FiCheck, FiRefreshCw, FiXCircle, FiMonitor, FiTrash2 } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { getGlobalSessionTimeout, setGlobalSessionTimeout, getActiveSessions, forceKillSession } from '../../api/client'
import toast from 'react-hot-toast'

const TIMEOUT_PRESETS = [
  { value: 300000, label: '5 minutes' },
  { value: 900000, label: '15 minutes' },
  { value: 1800000, label: '30 minutes' },
  { value: 3600000, label: '1 hour' },
  { value: 7200000, label: '2 hours' },
  { value: 14400000, label: '4 hours' },
  { value: 28800000, label: '8 hours' },
  { value: 43200000, label: '12 hours' },
  { value: 86400000, label: '24 hours' },
]

function formatDuration(ms) {
  if (!ms) return '30 minutes'
  const minutes = Math.floor(ms / 60000)
  if (minutes < 60) return minutes + ' minute' + (minutes !== 1 ? 's' : '')
  const hours = Math.floor(minutes / 60)
  const remainMinutes = minutes % 60
  if (remainMinutes === 0) return hours + ' hour' + (hours !== 1 ? 's' : '')
  return hours + 'h ' + remainMinutes + 'm'
}

export default function SessionSettings() {
  const { isDarkMode } = useTheme()
  const { user, checkAuth } = useAuth()
  const queryClient = useQueryClient()
  const [selectedTimeout, setSelectedTimeout] = useState(1800000)
  const [customMinutes, setCustomMinutes] = useState('')
  const [useCustom, setUseCustom] = useState(false)
  const [showConfirm, setShowConfirm] = useState(false)
  const [sessions, setSessions] = useState([])
  const [sessionsLoading, setSessionsLoading] = useState(false)
  const [showSessions, setShowSessions] = useState(false)

  const { data: timeoutInfo, isLoading } = useQuery({
    queryKey: ['global-session-timeout'],
    queryFn: getGlobalSessionTimeout,
    enabled: user?.is_admin === true,
  })

  // Initialize selected value from server
  useEffect(() => {
    if (timeoutInfo) {
      if (timeoutInfo.all_same && timeoutInfo.current_timeout) {
        const preset = TIMEOUT_PRESETS.find(p => p.value === timeoutInfo.current_timeout)
        if (preset) {
          setSelectedTimeout(timeoutInfo.current_timeout)
          setUseCustom(false)
        } else {
          setCustomMinutes(Math.floor(timeoutInfo.current_timeout / 60000).toString())
          setUseCustom(true)
        }
      } else if (!timeoutInfo.all_same) {
        setSelectedTimeout(timeoutInfo.avg_timeout || 1800000)
      }
    }
  }, [timeoutInfo])

  const applyMutation = useMutation({
    mutationFn: setGlobalSessionTimeout,
    onSuccess: (data) => {
      toast.success('Session timeout updated for ' + data.users_updated + ' user' + (data.users_updated !== 1 ? 's' : ''))
      queryClient.invalidateQueries({ queryKey: ['global-session-timeout'] })
      queryClient.invalidateQueries({ queryKey: ['analysts'] })
      setShowConfirm(false)
      checkAuth()
    },
    onError: (error) => {
      toast.error(error?.response?.data?.detail || error?.message || 'Failed to update timeout')
      setShowConfirm(false)
    }
  })

  const getEffectiveTimeout = useCallback(() => {
    if (useCustom) {
      const mins = parseInt(customMinutes)
      if (isNaN(mins) || mins < 1 || mins > 1440) return null
      return mins * 60000
    }
    return selectedTimeout
  }, [useCustom, customMinutes, selectedTimeout])

  const handleApply = () => {
    const timeout = getEffectiveTimeout()
    if (!timeout) {
      toast.error('Please enter a valid timeout (1 - 1440 minutes)')
      return
    }
    setShowConfirm(true)
  }

  const handleConfirm = () => {
    const timeout = getEffectiveTimeout()
    if (timeout) applyMutation.mutate(timeout)
  }

  const handleResetDefault = () => {
    setSelectedTimeout(1800000)
    setUseCustom(false)
    setCustomMinutes('')
  }

  const handleLoadSessions = async () => {
    setShowSessions(true)
    setSessionsLoading(true)
    try {
      const data = await getActiveSessions()
      setSessions(data.sessions || [])
    } catch {
      toast.error('Failed to load sessions')
      setSessions([])
    } finally {
      setSessionsLoading(false)
    }
  }

  const handleKillSession = async (sessionId, analystName) => {
    try {
      await forceKillSession(sessionId)
      toast.success(`Session for ${analystName} terminated`)
      setSessions(prev => prev.filter(s => s.id !== sessionId))
    } catch {
      toast.error('Failed to terminate session')
    }
  }

  const formatIdleTime = (seconds) => {
    if (!seconds || seconds < 60) return 'Just now'
    if (seconds < 3600) return Math.floor(seconds / 60) + 'm ago'
    if (seconds < 86400) return Math.floor(seconds / 3600) + 'h ago'
    return Math.floor(seconds / 86400) + 'd ago'
  }

  const currentTimeoutLabel = timeoutInfo?.all_same
    ? formatDuration(timeoutInfo.current_timeout)
    : 'Mixed (' + formatDuration(timeoutInfo?.min_timeout) + ' - ' + formatDuration(timeoutInfo?.max_timeout) + ')'

  const newTimeoutMs = getEffectiveTimeout()
  const isChanged = newTimeoutMs && (!timeoutInfo?.all_same || newTimeoutMs !== timeoutInfo?.current_timeout)
  const isDecrease = isChanged && timeoutInfo?.current_timeout && newTimeoutMs < timeoutInfo.current_timeout

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className={'rounded-lg p-6 ' + (isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200')}>
        <div className="flex items-start gap-4">
          <div className="p-3 bg-teal-500/10 rounded-lg">
            <FiClock className="text-teal-500" size={24} />
          </div>
          <div className="flex-1">
            <h2 className={'text-lg font-semibold mb-1 ' + (isDarkMode ? 'text-white' : 'text-gray-900')}>
              Session Timeout Settings
            </h2>
            <p className={'text-sm ' + (isDarkMode ? 'text-gray-400' : 'text-gray-600')}>
              Configure the automatic logout timeout for all users. Users will be logged out after this period of inactivity.
            </p>
          </div>
        </div>
      </div>

      {/* Current Status */}
      <div className={'rounded-lg p-6 ' + (isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200')}>
        <h3 className={'text-sm font-semibold mb-4 ' + (isDarkMode ? 'text-gray-300' : 'text-gray-700')}>
          Current Status
        </h3>
        {isLoading ? (
          <div className="flex items-center gap-2 text-gray-500">
            <FiRefreshCw className="animate-spin" size={16} />
            <span className="text-sm">Loading...</span>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className={'p-4 rounded-lg ' + (isDarkMode ? 'bg-[#111]' : 'bg-gray-50')}>
              <div className={'text-xs font-medium mb-1 ' + (isDarkMode ? 'text-gray-500' : 'text-gray-500')}>
                Current Timeout
              </div>
              <div className={'text-lg font-semibold ' + (isDarkMode ? 'text-white' : 'text-gray-900')}>
                {currentTimeoutLabel}
              </div>
              {!timeoutInfo?.all_same && (
                <div className="flex items-center gap-1 mt-1">
                  <FiAlertTriangle className="text-amber-500" size={12} />
                  <span className={'text-xs ' + (isDarkMode ? 'text-amber-400' : 'text-amber-600')}>
                    Users have different timeout values
                  </span>
                </div>
              )}
            </div>
            <div className={'p-4 rounded-lg ' + (isDarkMode ? 'bg-[#111]' : 'bg-gray-50')}>
              <div className={'text-xs font-medium mb-1 ' + (isDarkMode ? 'text-gray-500' : 'text-gray-500')}>
                Active Users
              </div>
              <div className="flex items-center gap-2">
                <FiUsers className={'text-teal-500'} size={18} />
                <span className={'text-lg font-semibold ' + (isDarkMode ? 'text-white' : 'text-gray-900')}>
                  {timeoutInfo?.total_users || 0}
                </span>
              </div>
            </div>
            <div className={'p-4 rounded-lg ' + (isDarkMode ? 'bg-[#111]' : 'bg-gray-50')}>
              <div className={'text-xs font-medium mb-1 ' + (isDarkMode ? 'text-gray-500' : 'text-gray-500')}>
                Status
              </div>
              <div className="flex items-center gap-2">
                {timeoutInfo?.all_same ? (
                  <>
                    <FiCheck className="text-green-500" size={18} />
                    <span className={'text-sm font-medium ' + (isDarkMode ? 'text-green-400' : 'text-green-600')}>
                      All users synchronized
                    </span>
                  </>
                ) : (
                  <>
                    <FiAlertTriangle className="text-amber-500" size={18} />
                    <span className={'text-sm font-medium ' + (isDarkMode ? 'text-amber-400' : 'text-amber-600')}>
                      {timeoutInfo?.distinct_values || 'Multiple'} different values
                    </span>
                  </>
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Set Timeout */}
      <div className={'rounded-lg p-6 ' + (isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200')}>
        <div className="flex items-center justify-between mb-4">
          <h3 className={'text-sm font-semibold ' + (isDarkMode ? 'text-gray-300' : 'text-gray-700')}>
            Set Timeout for All Users
          </h3>
          {(useCustom || selectedTimeout !== 1800000) && (
            <button
              onClick={handleResetDefault}
              className={'text-xs flex items-center gap-1 ' + (isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600')}
            >
              <FiRefreshCw size={12} />
              Reset to 30 min default
            </button>
          )}
        </div>

        {/* Preset buttons */}
        <div className="mb-4">
          <label className={'block text-xs font-medium mb-2 ' + (isDarkMode ? 'text-gray-400' : 'text-gray-600')}>
            Quick Presets
          </label>
          <div className="flex flex-wrap gap-2">
            {TIMEOUT_PRESETS.map((preset) => {
              const isActive = !useCustom && selectedTimeout === preset.value
              return (
                <button
                  key={preset.value}
                  onClick={() => { setSelectedTimeout(preset.value); setUseCustom(false) }}
                  className={
                    'px-3 py-2 text-sm rounded-lg border transition-colors ' +
                    (isActive
                      ? 'bg-teal-500 text-white border-teal-500'
                      : isDarkMode
                        ? 'bg-[#111] text-gray-300 border-[#2a2a2a] hover:border-teal-500/50'
                        : 'bg-gray-50 text-gray-700 border-gray-200 hover:border-teal-500/50'
                    )
                  }
                >
                  {preset.label}
                </button>
              )
            })}
          </div>
        </div>

        {/* Custom input */}
        <div className="mb-6">
          <label className={'block text-xs font-medium mb-2 ' + (isDarkMode ? 'text-gray-400' : 'text-gray-600')}>
            Or set a custom value (in minutes)
          </label>
          <div className="flex items-center gap-3">
            <input
              type="number"
              min="1"
              max="1440"
              value={useCustom ? customMinutes : ''}
              onChange={(e) => { setCustomMinutes(e.target.value); setUseCustom(true) }}
              onFocus={() => setUseCustom(true)}
              placeholder="e.g. 45"
              className={
                'w-32 px-3 py-2 text-sm rounded-lg border focus:outline-none focus:ring-2 focus:ring-teal-500/50 ' +
                (isDarkMode
                  ? 'bg-[#111] text-white border-[#2a2a2a] placeholder-gray-600'
                  : 'bg-white text-gray-900 border-gray-300 placeholder-gray-400'
                )
              }
            />
            <span className={'text-sm ' + (isDarkMode ? 'text-gray-500' : 'text-gray-500')}>
              minutes (1 - 1440)
            </span>
          </div>
        </div>

        {/* Preview */}
        {isChanged && newTimeoutMs && (
          <div className={'p-3 rounded-lg mb-4 text-sm flex items-start gap-2 ' + (isDarkMode ? 'bg-teal-500/10 text-teal-400' : 'bg-teal-50 text-teal-700')}>
            <FiClock className="flex-shrink-0 mt-0.5" size={14} />
            <div>
              <span>
                {timeoutInfo?.all_same && timeoutInfo?.current_timeout
                  ? <>{formatDuration(timeoutInfo.current_timeout)} → <strong>{formatDuration(newTimeoutMs)}</strong></>
                  : <>New timeout: <strong>{formatDuration(newTimeoutMs)}</strong></>
                }
                {' '}for {timeoutInfo?.total_users || 'all'} active user{(timeoutInfo?.total_users || 0) !== 1 ? 's' : ''}
              </span>
              {isDecrease && (
                <div className={'text-xs mt-1 ' + (isDarkMode ? 'text-amber-400' : 'text-amber-600')}>
                  <FiAlertTriangle className="inline mr-1" size={11} />
                  Shorter timeout — users idle longer than {formatDuration(newTimeoutMs)} may be logged out
                </div>
              )}
            </div>
          </div>
        )}

        {/* Apply button */}
        <button
          onClick={handleApply}
          disabled={!isChanged || !newTimeoutMs || applyMutation.isLoading}
          className={
            'px-6 py-2.5 text-sm font-medium rounded-lg transition-colors ' +
            (isChanged && newTimeoutMs
              ? 'bg-teal-500 text-white hover:bg-teal-600'
              : isDarkMode
                ? 'bg-[#2a2a2a] text-gray-600 cursor-not-allowed'
                : 'bg-gray-200 text-gray-400 cursor-not-allowed'
            )
          }
        >
          {applyMutation.isLoading ? 'Applying...' : 'Apply to All Users'}
        </button>
      </div>

      {/* Active Sessions */}
      <div className={'rounded-lg p-6 ' + (isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200')}>
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-3">
            <FiMonitor className="text-teal-500" size={20} />
            <h3 className={'text-sm font-semibold ' + (isDarkMode ? 'text-gray-300' : 'text-gray-700')}>
              Active Sessions
            </h3>
          </div>
          <button
            onClick={handleLoadSessions}
            disabled={sessionsLoading}
            className={'text-sm flex items-center gap-1.5 px-3 py-1.5 rounded-lg border transition-colors ' +
              (isDarkMode ? 'border-[#2a2a2a] text-gray-400 hover:border-teal-500/50 hover:text-teal-400' : 'border-gray-200 text-gray-600 hover:border-teal-500/50 hover:text-teal-600')
            }
          >
            <FiRefreshCw size={14} className={sessionsLoading ? 'animate-spin' : ''} />
            {showSessions ? 'Refresh' : 'Load Sessions'}
          </button>
        </div>

        {showSessions && (
          <>
            {sessionsLoading ? (
              <div className="flex items-center justify-center py-8 text-gray-500">
                <FiRefreshCw className="animate-spin mr-2" size={16} />
                <span className="text-sm">Loading sessions...</span>
              </div>
            ) : sessions.length === 0 ? (
              <p className={'text-sm text-center py-6 ' + (isDarkMode ? 'text-gray-500' : 'text-gray-400')}>
                No active sessions found
              </p>
            ) : (
              <div className="space-y-2 max-h-80 overflow-y-auto">
                {sessions.map((sess) => (
                  <div key={sess.id} className={
                    'flex items-center justify-between p-3 rounded-lg ' +
                    (isDarkMode ? 'bg-[#111] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-100')
                  }>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={'text-sm font-medium truncate ' + (isDarkMode ? 'text-white' : 'text-gray-900')}>
                          {sess.analyst_name}
                        </span>
                        {sess.is_admin && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-400">Admin</span>
                        )}
                      </div>
                      <div className={'text-xs mt-0.5 ' + (isDarkMode ? 'text-gray-500' : 'text-gray-400')}>
                        {sess.email} · Last active: {formatIdleTime(sess.idle_seconds)}
                        {sess.inactivity_timeout && (
                          <> · Timeout: {formatDuration(sess.inactivity_timeout)}</>
                        )}
                      </div>
                    </div>
                    <button
                      onClick={() => handleKillSession(sess.id, sess.analyst_name)}
                      className={'p-2 rounded-lg transition-colors ' +
                        (isDarkMode ? 'text-gray-600 hover:text-red-400 hover:bg-red-500/10' : 'text-gray-400 hover:text-red-500 hover:bg-red-50')
                      }
                      title="Terminate session"
                    >
                      <FiXCircle size={16} />
                    </button>
                  </div>
                ))}
              </div>
            )}
            <div className={'text-xs mt-3 ' + (isDarkMode ? 'text-gray-600' : 'text-gray-400')}>
              {sessions.length} active session{sessions.length !== 1 ? 's' : ''}
            </div>
          </>
        )}
      </div>

      {/* Info */}
      <div className={'rounded-lg p-4 text-sm ' + (isDarkMode ? 'bg-blue-500/10 border border-blue-500/20 text-blue-300' : 'bg-blue-50 border border-blue-200 text-blue-700')}>
        <p className="font-medium mb-1">How it works</p>
        <ul className="list-disc ml-4 space-y-1 text-xs opacity-80">
          <li>This sets the inactivity timeout for all active users at once.</li>
          <li>Users will see a warning before being logged out, with a countdown.</li>
          <li>Any mouse, keyboard, or scroll activity resets the timer.</li>
          <li>Timeout is enforced both client-side (warning + logout) and server-side (session expiry).</li>
          <li>Individual users can still adjust their own timeout from the warning dialog.</li>
          <li>Changes take effect on the next page load or activity check for each user.</li>
        </ul>
      </div>

      {/* Confirmation Modal */}
      {showConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm">
          <div className={'w-full max-w-md rounded-xl p-6 shadow-2xl ' + (isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white')}>
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2 bg-amber-500/10 rounded-lg">
                <FiAlertTriangle className="text-amber-500" size={20} />
              </div>
              <h3 className={'text-lg font-semibold ' + (isDarkMode ? 'text-white' : 'text-gray-900')}>
                Confirm Timeout Change
              </h3>
            </div>
            <p className={'text-sm mb-2 ' + (isDarkMode ? 'text-gray-400' : 'text-gray-600')}>
              This will set the session timeout to <strong className={isDarkMode ? 'text-white' : 'text-gray-900'}>{formatDuration(newTimeoutMs)}</strong> for
              all <strong className={isDarkMode ? 'text-white' : 'text-gray-900'}>{timeoutInfo?.total_users || 0}</strong> active users.
            </p>
            {timeoutInfo?.all_same && timeoutInfo?.current_timeout && (
              <p className={'text-sm mb-2 ' + (isDarkMode ? 'text-gray-500' : 'text-gray-500')}>
                Current: {formatDuration(timeoutInfo.current_timeout)} → New: {formatDuration(newTimeoutMs)}
              </p>
            )}
            {isDecrease && (
              <div className={'text-sm p-2 rounded-lg mb-3 flex items-start gap-2 ' +
                (isDarkMode ? 'bg-amber-500/10 text-amber-400' : 'bg-amber-50 text-amber-700')}>
                <FiAlertTriangle className="flex-shrink-0 mt-0.5" size={14} />
                <span>This is shorter than the current timeout. Users who have been idle longer than {formatDuration(newTimeoutMs)} may be logged out on their next activity.</span>
              </div>
            )}
            <p className={'text-xs mb-4 ' + (isDarkMode ? 'text-gray-600' : 'text-gray-400')}>
              Users who are currently active will get the new timeout on their next activity check.
            </p>
            <div className="flex justify-end gap-3">
              <button
                onClick={() => setShowConfirm(false)}
                className={'px-4 py-2 text-sm rounded-lg ' + (isDarkMode ? 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]' : 'bg-gray-100 text-gray-700 hover:bg-gray-200')}
              >
                Cancel
              </button>
              <button
                onClick={handleConfirm}
                disabled={applyMutation.isLoading}
                className="px-4 py-2 text-sm rounded-lg bg-teal-500 text-white hover:bg-teal-600"
              >
                {applyMutation.isLoading ? 'Applying...' : 'Confirm'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
