import { FiCpu } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'

/**
 * AIDisabledOverlay — wraps AI components when AI features are globally disabled.
 * Shows a greyed-out overlay with an "AI Unavailable" badge.
 * 
 * Usage:
 *   <AIDisabledOverlay>
 *     <AIChat ... />
 *   </AIDisabledOverlay>
 * 
 * Or for inline elements like buttons:
 *   <AIDisabledOverlay inline label="AI Draft">
 *     <button>Draft</button>
 *   </AIDisabledOverlay>
 */
export default function AIDisabledOverlay({ children, inline = false, label = 'AI Unavailable', className = '' }) {
  const { isDarkMode } = useTheme()

  if (inline) {
    return (
      <div className={`relative inline-flex ${className}`}>
        <div className="opacity-40 pointer-events-none select-none" aria-disabled="true">
          {children}
        </div>
        <div
          className={`absolute inset-0 flex items-center justify-center z-10`}
          title={label}
        >
          <span className={`text-[10px] font-medium px-1.5 py-0.5 rounded-full flex items-center gap-1 ${
            isDarkMode ? 'bg-gray-700/90 text-gray-400' : 'bg-gray-200/90 text-gray-500'
          }`}>
            <FiCpu size={10} />
            Off
          </span>
        </div>
      </div>
    )
  }

  return (
    <div className={`relative ${className}`}>
      <div className="opacity-30 pointer-events-none select-none blur-[1px]" aria-disabled="true">
        {children}
      </div>
      <div className={`absolute inset-0 flex items-center justify-center z-10 rounded-lg ${
        isDarkMode ? 'bg-[#111]/60' : 'bg-gray-100/60'
      }`}>
        <div className={`flex flex-col items-center gap-2 p-4 rounded-xl ${
          isDarkMode ? 'bg-[#1a1a1a]/95 border border-[#2a2a2a]' : 'bg-white/95 border border-gray-200 shadow-sm'
        }`}>
          <FiCpu className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} size={24} />
          <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
            {label}
          </span>
          <span className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
            Disabled by administrator
          </span>
        </div>
      </div>
    </div>
  )
}
