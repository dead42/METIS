import { useState, useEffect, useRef } from 'react'
import { FiAlertTriangle, FiInfo, FiAlertCircle, FiX } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'

const SEVERITY_CONFIG = {
  info: {
    icon: FiInfo,
    iconColor: 'text-blue-500',
    buttonClass: 'bg-blue-600 hover:bg-blue-700 text-white',
    borderColor: 'border-blue-500',
  },
  warning: {
    icon: FiAlertTriangle,
    iconColor: 'text-yellow-500',
    buttonClass: 'bg-yellow-600 hover:bg-yellow-700 text-white',
    borderColor: 'border-yellow-500',
  },
  danger: {
    icon: FiAlertCircle,
    iconColor: 'text-red-500',
    buttonClass: 'bg-red-600 hover:bg-red-700 text-white',
    borderColor: 'border-red-500',
  },
}

export default function ConfirmDialog({
  isOpen,
  onConfirm,
  onCancel,
  title = 'Confirm Action',
  message = 'Are you sure?',
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  severity = 'warning',
  typeToConfirm = null, // if set, user must type this string to confirm
  loading = false,
}) {
  const { isDarkMode } = useTheme()
  const [typedValue, setTypedValue] = useState('')
  const inputRef = useRef(null)
  const dialogRef = useRef(null)
  const config = SEVERITY_CONFIG[severity] || SEVERITY_CONFIG.warning
  const Icon = config.icon

  const canConfirm = typeToConfirm ? typedValue === typeToConfirm : true

  useEffect(() => {
    if (isOpen) {
      setTypedValue('')
      // Focus trap
      const timer = setTimeout(() => {
        if (typeToConfirm && inputRef.current) inputRef.current.focus()
        else dialogRef.current?.focus()
      }, 50)
      return () => clearTimeout(timer)
    }
  }, [isOpen, typeToConfirm])

  useEffect(() => {
    if (!isOpen) return
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') onCancel()
      // Trap focus within dialog
      if (e.key === 'Tab' && dialogRef.current) {
        const focusable = dialogRef.current.querySelectorAll('button, input, [tabindex]:not([tabindex="-1"])')
        if (focusable.length === 0) return
        const first = focusable[0]
        const last = focusable[focusable.length - 1]
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault()
          last.focus()
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault()
          first.focus()
        }
      }
    }
    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [isOpen, onCancel])

  if (!isOpen) return null

  return (
    <div className="fixed inset-0 z-[9999] flex items-center justify-center" role="dialog" aria-modal="true" aria-labelledby="confirm-title">
      {/* Backdrop */}
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={onCancel} />
      
      {/* Dialog */}
      <div
        ref={dialogRef}
        tabIndex={-1}
        className={`relative w-full max-w-md mx-4 rounded-xl shadow-2xl border-t-4 ${config.borderColor} ${
          isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
        } p-6 animate-fade-in`}
      >
        <button
          onClick={onCancel}
          className={`absolute top-3 right-3 p-1 rounded-lg transition-colors ${
            isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'
          }`}
          aria-label="Close dialog"
        >
          <FiX size={18} />
        </button>

        <div className="flex items-start gap-4">
          <div className={`flex-shrink-0 w-12 h-12 rounded-full flex items-center justify-center ${
            severity === 'danger' ? 'bg-red-500/10' : severity === 'warning' ? 'bg-yellow-500/10' : 'bg-blue-500/10'
          }`}>
            <Icon size={24} className={config.iconColor} />
          </div>
          <div className="flex-1 min-w-0">
            <h3 id="confirm-title" className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {title}
            </h3>
            <p className={`mt-2 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
              {message}
            </p>

            {typeToConfirm && (
              <div className="mt-4">
                <p className={`text-xs mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  Type <span className="font-mono font-bold text-red-500">{typeToConfirm}</span> to confirm:
                </p>
                <input
                  ref={inputRef}
                  type="text"
                  value={typedValue}
                  onChange={(e) => setTypedValue(e.target.value)}
                  className={`w-full px-3 py-2 rounded-lg border text-sm font-mono ${
                    isDarkMode
                      ? 'bg-[#111] border-[#2a2a2a] text-white focus:border-red-500'
                      : 'bg-gray-50 border-gray-300 text-gray-900 focus:border-red-500'
                  } focus:outline-none focus:ring-2 focus:ring-red-500/20`}
                  placeholder={typeToConfirm}
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
            )}
          </div>
        </div>

        <div className="flex justify-end gap-3 mt-6">
          <button
            onClick={onCancel}
            disabled={loading}
            className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
              isDarkMode
                ? 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
            }`}
          >
            {cancelLabel}
          </button>
          <button
            onClick={onConfirm}
            disabled={!canConfirm || loading}
            className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${config.buttonClass} ${
              (!canConfirm || loading) ? 'opacity-50 cursor-not-allowed' : ''
            }`}
          >
            {loading ? (
              <span className="flex items-center gap-2">
                <span className="animate-spin rounded-full h-4 w-4 border-2 border-white border-t-transparent" />
                Processing...
              </span>
            ) : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
