// Single entry point for automation-driven alerts (e.g. "3 rules now exceed
// the false-positive threshold", "Auto-scan found 12 new devices"). Built on
// react-hot-toast (the most consistently-adopted notification primitive in
// the app) so automation code has one obvious place to raise a notification
// instead of choosing between toast/NotificationToast/SystemAlertPopup ad hoc.
//
// For rare, must-acknowledge system-wide alerts, keep using the backend
// `/notifications/system-alerts` + SystemAlertPopup path. For per-user
// real-time feed items (assignments, mentions, thread replies), keep using
// NotificationToast's SSE feed. This helper is for everything else.
import toast from 'react-hot-toast'
import { SEVERITY_HEX } from '../components/common/statusColors'

const SEVERITY_ICON = {
  Critical: '🔴',
  High: '🟠',
  Medium: '🟡',
  Low: '🔵',
  Informational: '⚪',
}

/**
 * Raise a consistently-styled, severity-colored automation notification.
 *   notifyAutomation({ severity: 'High', title: 'Rule tuning needed', message: '3 rules exceed FP threshold' })
 */
export function notifyAutomation({ severity = 'Informational', title, message, duration = 6000 }) {
  const color = SEVERITY_HEX[severity] || SEVERITY_HEX.Informational
  const icon = SEVERITY_ICON[severity] || SEVERITY_ICON.Informational
  const text = title ? `${title}${message ? ` — ${message}` : ''}` : (message || '')
  toast(text, {
    icon,
    duration,
    style: { borderLeft: `4px solid ${color}` },
  })
}
