import { useEffect, useRef } from 'react'
import { FiX } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'

const SIZE_CLASSES = {
  sm: 'max-w-sm',
  md: 'max-w-md',
  lg: 'max-w-lg',
  xl: 'max-w-xl',
  '2xl': 'max-w-2xl',
  '3xl': 'max-w-3xl',
}

const FOCUSABLE = 'button:not([disabled]),[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])'

/**
 * Shared modal shell — backdrop, Escape, focus trap, dark-mode, a11y.
 * Use this instead of hand-rolling `fixed inset-0` modals.
 *
 *   <Modal isOpen={open} onClose={close} title="Edit thing" size="md">
 *     <form>...</form>
 *   </Modal>
 */
export default function Modal({
  isOpen,
  onClose,
  title,
  subtitle,
  children,
  size = 'md',
  closeOnBackdrop = true,
  closeOnEscape = true,
  showClose = true,
  hideHeader = false,
  bodyClassName = 'px-6 py-5',
  panelClassName = '',
}) {
  const { isDarkMode } = useTheme()
  const panelRef = useRef(null)
  const prevFocusRef = useRef(null)
  const titleIdRef = useRef(`modal-title-${Math.random().toString(36).slice(2, 9)}`)

  // Initial focus on open, restore on close
  useEffect(() => {
    if (!isOpen) return
    prevFocusRef.current = document.activeElement
    const t = setTimeout(() => {
      const panel = panelRef.current
      if (!panel) return
      const auto = panel.querySelector('[autofocus]')
      const focusable = panel.querySelectorAll(FOCUSABLE)
      const target = auto || focusable[0] || panel
      try { target.focus() } catch { /* ignore */ }
    }, 30)
    return () => {
      clearTimeout(t)
      const prev = prevFocusRef.current
      if (prev && typeof prev.focus === 'function') {
        try { prev.focus() } catch { /* ignore */ }
      }
    }
  }, [isOpen])

  // Escape + Tab trap
  useEffect(() => {
    if (!isOpen) return
    const handler = (e) => {
      if (e.key === 'Escape' && closeOnEscape) {
        e.stopPropagation()
        onClose?.()
        return
      }
      if (e.key === 'Tab' && panelRef.current) {
        const focusable = [...panelRef.current.querySelectorAll(FOCUSABLE)]
        if (!focusable.length) return
        const first = focusable[0]
        const last = focusable[focusable.length - 1]
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault(); last.focus()
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault(); first.focus()
        }
      }
    }
    document.addEventListener('keydown', handler)
    return () => document.removeEventListener('keydown', handler)
  }, [isOpen, onClose, closeOnEscape])

  // Lock body scroll while open
  useEffect(() => {
    if (!isOpen) return
    const prev = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => { document.body.style.overflow = prev }
  }, [isOpen])

  if (!isOpen) return null

  const sizeClass = SIZE_CLASSES[size] || SIZE_CLASSES.md

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50 backdrop-blur-sm"
      onClick={closeOnBackdrop ? (e) => { if (e.target === e.currentTarget) onClose?.() } : undefined}
      role="dialog"
      aria-modal="true"
      aria-labelledby={title ? titleIdRef.current : undefined}
    >
      <div
        ref={panelRef}
        tabIndex={-1}
        className={`w-full ${sizeClass} max-h-[90vh] overflow-y-auto rounded-xl border shadow-2xl outline-none surface-modal border-default ${panelClassName}`}
      >
        {!hideHeader && (title || showClose) && (
          <div className="flex items-start justify-between gap-3 px-6 pt-5 pb-3">
            <div className="min-w-0">
              {title && (
                <h3 id={titleIdRef.current} className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{title}</h3>
              )}
              {subtitle && (
                <div className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{subtitle}</div>
              )}
            </div>
            {showClose && (
              <button
                type="button"
                onClick={onClose}
                className={`flex-shrink-0 p-1 rounded transition-colors ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-500 hover:bg-gray-100'}`}
                aria-label="Close dialog"
              >
                <FiX size={18} />
              </button>
            )}
          </div>
        )}
        <div className={bodyClassName}>{children}</div>
      </div>
    </div>
  )
}
