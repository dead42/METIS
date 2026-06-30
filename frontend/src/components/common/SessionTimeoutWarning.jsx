import { useState, useEffect, useCallback, memo, useRef } from 'react'
import { FiClock, FiRefreshCw, FiSettings } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'

/**
 * SessionTimeoutWarning - Displays a warning modal before auto-logout due to inactivity.
 * This component is DISPLAY-ONLY for the countdown — the actual logout is handled by AuthContext.
 */
const SessionTimeoutWarning = memo(function SessionTimeoutWarning() {
  const { isDarkMode } = useTheme()
  const { user, logout, showInactivityWarning, dismissInactivityWarning, updateInactivityTimeout } = useAuth()
  const [countdown, setCountdown] = useState(60)
  const [totalWarningSeconds, setTotalWarningSeconds] = useState(60)
  const [showSettings, setShowSettings] = useState(false)
  const [selectedTimeout, setSelectedTimeout] = useState(30)
  const warningStartRef = useRef(null)

  // Calculate and run countdown based on user's timeout setting
  useEffect(() => {
    if (!showInactivityWarning || !user) {
      warningStartRef.current = null
      return
    }
    
    const timeout = user.inactivity_timeout || 1800000
    // Warning duration: 10% of timeout, capped at 60 seconds — matches AuthContext
    const warningSeconds = Math.min(60, Math.floor(timeout * 0.1 / 1000))
    setTotalWarningSeconds(warningSeconds)
    setCountdown(warningSeconds)
    warningStartRef.current = Date.now()
    
    const interval = setInterval(() => {
      if (!warningStartRef.current) return
      const elapsed = Math.floor((Date.now() - warningStartRef.current) / 1000)
      const remaining = Math.max(0, warningSeconds - elapsed)
      setCountdown(remaining)
      // Don't trigger logout here — AuthContext handles that
    }, 1000)
    
    return () => clearInterval(interval)
  }, [showInactivityWarning, user])

  // Initialize selected timeout from user settings
  useEffect(() => {
    if (user?.inactivity_timeout) {
      setSelectedTimeout(Math.floor(user.inactivity_timeout / 60000))
    }
  }, [user?.inactivity_timeout])

  const handleStaySignedIn = useCallback(() => {
    dismissInactivityWarning()
    setShowSettings(false)
  }, [dismissInactivityWarning])

  const handleLogout = useCallback(() => {
    logout()
  }, [logout])

  const handleTimeoutChange = useCallback(async () => {
    const timeoutMs = selectedTimeout * 60000
    const result = await updateInactivityTimeout(timeoutMs)
    if (result.success) {
      setShowSettings(false)
      dismissInactivityWarning()
    }
  }, [selectedTimeout, updateInactivityTimeout, dismissInactivityWarning])

  const formatTime = (seconds) => {
    const mins = Math.floor(seconds / 60)
    const secs = seconds % 60
    if (mins > 0) return `${mins}:${secs.toString().padStart(2, '0')}`
    return `${secs}s`
  }

  const timeoutPresets = [
    { value: 5, label: '5 minutes' },
    { value: 15, label: '15 minutes' },
    { value: 30, label: '30 minutes' },
    { value: 60, label: '1 hour' },
    { value: 120, label: '2 hours' },
    { value: 240, label: '4 hours' },
    { value: 480, label: '8 hours' },
    { value: 1440, label: '24 hours' },
  ]

  if (!showInactivityWarning) return null

  // Progress ring percentage (for visual urgency)
  const progress = totalWarningSeconds > 0 ? countdown / totalWarningSeconds : 0
  const isUrgent = countdown <= 10

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-black/50 backdrop-blur-sm">
      <div className={`
        w-full max-w-md rounded-xl shadow-2xl
        ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}
      `}>
        <div className="p-6 text-center">
          {/* Countdown ring */}
          <div className="mx-auto w-20 h-20 relative mb-4">
            <svg className="w-20 h-20 -rotate-90" viewBox="0 0 80 80">
              <circle cx="40" cy="40" r="34" fill="none" strokeWidth="4"
                className={isDarkMode ? 'stroke-[#2a2a2a]' : 'stroke-gray-200'} />
              <circle cx="40" cy="40" r="34" fill="none" strokeWidth="4"
                strokeLinecap="round"
                className={`transition-all duration-1000 ${isUrgent ? 'stroke-red-500' : 'stroke-yellow-500'}`}
                strokeDasharray={`${2 * Math.PI * 34}`}
                strokeDashoffset={`${2 * Math.PI * 34 * (1 - progress)}`} />
            </svg>
            <div className="absolute inset-0 flex items-center justify-center">
              <span className={`font-mono text-lg font-bold ${isUrgent ? 'text-red-500' : isDarkMode ? 'text-yellow-400' : 'text-yellow-600'}`}>
                {formatTime(countdown)}
              </span>
            </div>
          </div>

          {/* Title */}
          <h3 className={`text-lg font-semibold mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Inactivity Warning
          </h3>

          {/* Message */}
          <p className={`text-sm mb-6 ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
            You will be logged out due to inactivity. Move your mouse or press any key to stay signed in.
          </p>

          {/* Settings toggle */}
          {showSettings ? (
            <div className={`p-4 rounded-lg mb-4 text-left ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-50'}`}>
              <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Auto-logout after inactivity:
              </label>
              <select
                value={selectedTimeout}
                onChange={(e) => setSelectedTimeout(parseInt(e.target.value))}
                className={`w-full px-3 py-2 rounded-lg border ${
                  isDarkMode 
                    ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white' 
                    : 'bg-white border-gray-300 text-gray-900'
                }`}
              >
                {timeoutPresets.map(preset => (
                  <option key={preset.value} value={preset.value}>
                    {preset.label}
                  </option>
                ))}
              </select>
              <div className="flex gap-2 mt-3">
                <button
                  onClick={() => setShowSettings(false)}
                  className={`flex-1 px-3 py-2 rounded-lg text-sm ${
                    isDarkMode ? 'bg-[#1a1a1a] text-gray-300' : 'bg-white text-gray-600'
                  }`}
                >
                  Cancel
                </button>
                <button
                  onClick={handleTimeoutChange}
                  className="flex-1 px-3 py-2 rounded-lg text-sm bg-teal-500 text-white hover:bg-teal-600"
                >
                  Save
                </button>
              </div>
            </div>
          ) : (
            <button
              onClick={() => setShowSettings(true)}
              className={`inline-flex items-center gap-1 text-xs mb-4 ${
                isDarkMode ? 'text-gray-400 hover:text-gray-300' : 'text-gray-500 hover:text-gray-700'
              }`}
            >
              <FiSettings size={12} />
              Change timeout setting
            </button>
          )}

          {/* Actions */}
          <div className="flex gap-3">
            <button
              onClick={handleLogout}
              className={`
                flex-1 px-4 py-2.5 rounded-lg font-medium text-sm transition-colors
                ${isDarkMode 
                  ? 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333] border border-[#3a3a3a]' 
                  : 'bg-gray-100 text-gray-700 hover:bg-gray-200 border border-gray-300'}
              `}
            >
              Sign Out
            </button>
            <button
              onClick={handleStaySignedIn}
              className="flex-1 px-4 py-2.5 rounded-lg font-medium text-sm bg-teal-500 text-white hover:bg-teal-600 transition-colors flex items-center justify-center gap-2"
            >
              <FiRefreshCw size={16} />
              Stay Signed In
            </button>
          </div>
        </div>
      </div>
    </div>
  )
})

export default SessionTimeoutWarning
