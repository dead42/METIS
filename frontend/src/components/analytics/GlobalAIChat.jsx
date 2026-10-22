import { FiX, FiCpu } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import AIChat from '../ai/AIChat'

// B1: global (non-investigation-scoped) METIS AI chat, presented as a
// collapsible slide-over so it doesn't dominate the Dashboard layout.
// Reuses AIChat.jsx's existing chat/streaming/confirmation/history logic —
// omitting investigationId puts it in global-scope mode.
export default function GlobalAIChat({ isOpen, onClose }) {
  const { isDarkMode } = useTheme()
  const bg = isDarkMode ? 'bg-[#0a0a0a]' : 'bg-white'
  const border = isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'
  const heading = isDarkMode ? 'text-white' : 'text-gray-900'
  const muted = isDarkMode ? 'text-gray-500' : 'text-gray-500'

  return (
    <>
      {/* Backdrop */}
      <div
        className={`fixed inset-0 z-50 transition-opacity duration-300 ${
          isOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'
        }`}
        style={{ backgroundColor: 'rgba(0,0,0,0.5)', backdropFilter: 'blur(2px)' }}
        onClick={onClose}
      />

      {/* Flyout Panel */}
      <div
        className={`fixed top-0 right-0 h-full z-50 flex flex-col border-l ${border} ${bg} shadow-2xl transition-transform duration-300 ease-in-out ${
          isOpen ? 'translate-x-0' : 'translate-x-full'
        }`}
        style={{ width: 'min(480px, 92vw)' }}
      >
        <div className={`flex items-center justify-between px-5 py-4 border-b ${border}`}>
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-teal-500/10">
              <FiCpu className="text-teal-500" size={20} />
            </div>
            <div>
              <h2 className={`text-lg font-bold ${heading}`}>METIS AI Assistant</h2>
              <p className={`text-xs ${muted}`}>Cross-investigation questions and hunting</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-500 hover:text-gray-300' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-600'}`}
          >
            <FiX size={20} />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4">
          {isOpen && <AIChat defaultExpanded />}
        </div>
      </div>
    </>
  )
}
