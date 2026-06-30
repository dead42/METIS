import { useState, useEffect } from 'react'
import { FiX, FiInfo } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'

const DISMISSED_KEY = 'metis-dismissed-hints'

function getDismissed() {
  try {
    return JSON.parse(localStorage.getItem(DISMISSED_KEY) || '{}')
  } catch {
    return {}
  }
}

function setDismissed(id) {
  const current = getDismissed()
  current[id] = true
  localStorage.setItem(DISMISSED_KEY, JSON.stringify(current))
}

export default function FirstVisitHint({ id, message, position = 'bottom', children }) {
  const { isDarkMode } = useTheme()
  const [visible, setVisible] = useState(false)

  useEffect(() => {
    const dismissed = getDismissed()
    if (!dismissed[id]) {
      const timer = setTimeout(() => setVisible(true), 800)
      return () => clearTimeout(timer)
    }
  }, [id])

  const dismiss = () => {
    setVisible(false)
    setDismissed(id)
  }

  const positionClasses = {
    top: 'bottom-full mb-2 left-1/2 -translate-x-1/2',
    bottom: 'top-full mt-2 left-1/2 -translate-x-1/2',
    left: 'right-full mr-2 top-1/2 -translate-y-1/2',
    right: 'left-full ml-2 top-1/2 -translate-y-1/2',
  }

  const arrowClasses = {
    top: 'top-full left-1/2 -translate-x-1/2 border-t-teal-600 border-l-transparent border-r-transparent border-b-transparent',
    bottom: 'bottom-full left-1/2 -translate-x-1/2 border-b-teal-600 border-l-transparent border-r-transparent border-t-transparent',
    left: 'left-full top-1/2 -translate-y-1/2 border-l-teal-600 border-t-transparent border-b-transparent border-r-transparent',
    right: 'right-full top-1/2 -translate-y-1/2 border-r-teal-600 border-t-transparent border-b-transparent border-l-transparent',
  }

  return (
    <div className="relative inline-block">
      {children}
      {visible && (
        <div className={`absolute z-50 ${positionClasses[position]} animate-fade-in`}>
          <div className={`relative bg-teal-600 text-white rounded-lg shadow-lg px-3 py-2 text-xs max-w-xs whitespace-normal`}>
            <div className="flex items-start gap-2">
              <FiInfo size={14} className="flex-shrink-0 mt-0.5" />
              <span className="flex-1">{message}</span>
              <button onClick={dismiss} className="flex-shrink-0 hover:text-teal-200 transition-colors" aria-label="Dismiss hint">
                <FiX size={12} />
              </button>
            </div>
            {/* Arrow */}
            <div className={`absolute w-0 h-0 border-[6px] ${arrowClasses[position]}`} />
          </div>
        </div>
      )}
    </div>
  )
}

export function resetAllHints() {
  localStorage.removeItem(DISMISSED_KEY)
}
