import { useState, useEffect, useCallback } from 'react'
import ConfirmDialog from '../components/common/ConfirmDialog'

let globalResolve = null
let globalState = { isOpen: false, props: {} }
let listeners = new Set()

function notify() {
  listeners.forEach(fn => fn({ ...globalState }))
}

/**
 * Hook to show the global confirm dialog imperatively.
 * Usage:
 *   const confirm = useConfirm()
 *   const ok = await confirm({ title: '...', message: '...', severity: 'danger' })
 *   if (ok) { ... }
 */
export function useConfirm() {
  return useCallback((props = {}) => {
    return new Promise((resolve) => {
      // If a previous confirm is still open, resolve it as cancelled before
      // replacing it. Otherwise its promise would hang forever.
      if (globalResolve) {
        try { globalResolve(false) } catch { /* ignore */ }
      }
      globalResolve = resolve
      globalState = {
        isOpen: true,
        props: {
          title: props.title || 'Confirm',
          message: props.message || 'Are you sure?',
          severity: props.severity || 'warning',
          confirmLabel: props.confirmLabel || 'Confirm',
          cancelLabel: props.cancelLabel || 'Cancel',
          typeToConfirm: props.typeToConfirm || null,
        }
      }
      notify()
    })
  }, [])
}

/**
 * Mount this once at the app root to render the confirm dialog.
 */
export function ConfirmDialogProvider() {
  const [state, setState] = useState({ isOpen: false, props: {} })

  useEffect(() => {
    const listener = (newState) => setState(newState)
    listeners.add(listener)
    return () => { listeners.delete(listener) }
  }, [])

  const handleConfirm = useCallback(() => {
    if (globalResolve) globalResolve(true)
    globalResolve = null
    globalState = { isOpen: false, props: {} }
    notify()
  }, [])

  const handleCancel = useCallback(() => {
    if (globalResolve) globalResolve(false)
    globalResolve = null
    globalState = { isOpen: false, props: {} }
    notify()
  }, [])

  return (
    <ConfirmDialog
      isOpen={state.isOpen}
      onConfirm={handleConfirm}
      onCancel={handleCancel}
      {...state.props}
    />
  )
}
