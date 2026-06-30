import { useState, useEffect, useCallback, useRef } from 'react'
import { FiAlertTriangle, FiCheckCircle, FiExternalLink, FiUser, FiClock } from 'react-icons/fi'
import api from '../../api/client'

/**
 * SystemAlertPopup — Full-screen modal overlay for system notifications.
 * Displays in bright yellow/gold with a glowing effect.
 * Users MUST click "Acknowledge" to dismiss each alert.
 * Polls for unacknowledged system alerts on mount and periodically.
 * Also listens for real-time SSE events pushed into a queue.
 */
export default function SystemAlertPopup() {
  const [alerts, setAlerts] = useState([])
  const [acknowledging, setAcknowledging] = useState(false)
  const sseQueueRef = useRef([])
  const ackBtnRef = useRef(null)

  // Fetch unacknowledged system alerts from backend
  const fetchAlerts = useCallback(async () => {
    try {
      const response = await api.get('/notifications/system-alerts')
      const serverAlerts = response.data?.alerts || []
      
      // Merge with any SSE-pushed alerts not yet in the list
      setAlerts(prev => {
        const existingIds = new Set(serverAlerts.map(a => a.id))
        const sseOnly = prev.filter(a => a._fromSSE && !existingIds.has(a.id))
        return [...serverAlerts, ...sseOnly]
      })
    } catch {
      // Silently fail — will retry on next poll
    }
  }, [])

  // Initial fetch + poll every 30 seconds
  useEffect(() => {
    fetchAlerts()
    const interval = setInterval(fetchAlerts, 30000)
    return () => clearInterval(interval)
  }, [fetchAlerts])

  // Listen for SSE system_message events via a custom DOM event
  useEffect(() => {
    const handler = (e) => {
      const data = e.detail
      if (data && data.type === 'system_message' && data.requires_acknowledgement) {
        // Add a temporary alert — it will be replaced by the server version on next poll
        const tempAlert = {
          id: `sse-${Date.now()}`,
          title: data.title,
          message: data.message,
          data: { sender_name: data.sender_name },
          link: data.link,
          created_at: new Date().toISOString(),
          _fromSSE: true
        }
        setAlerts(prev => [tempAlert, ...prev])
        // Also re-fetch to get the real DB ID for acknowledgement
        setTimeout(fetchAlerts, 1500)
      }
    }
    
    window.addEventListener('system-alert', handler)
    return () => window.removeEventListener('system-alert', handler)
  }, [fetchAlerts])

  const handleAcknowledge = async (alert) => {
    setAcknowledging(true)
    try {
      // SSE-only alerts just get removed from state; real ones get acknowledged via API
      if (!String(alert.id).startsWith('sse-')) {
        await api.put(`/notifications/${alert.id}/acknowledge`)
      }
      setAlerts(prev => prev.filter(a => a.id !== alert.id))
    } catch {
      // Force remove from UI even on error
      setAlerts(prev => prev.filter(a => a.id !== alert.id))
    } finally {
      setAcknowledging(false)
    }
  }

  const formatDate = (dateStr) => {
    if (!dateStr) return ''
    const d = new Date(dateStr)
    return d.toLocaleString()
  }

  // Show the first (most recent) unacknowledged alert
  const currentAlert = alerts.length > 0 ? alerts[0] : null

  // Auto-focus acknowledge button when alert appears
  useEffect(() => {
    if (currentAlert && ackBtnRef.current) {
      ackBtnRef.current.focus()
    }
  }, [currentAlert])

  if (!currentAlert) return null

  const senderName = currentAlert.data?.sender_name || 'System Administrator'

  return (
    <div 
      className="fixed inset-0 z-[99999] flex items-center justify-center"
      style={{ backgroundColor: 'rgba(0, 0, 0, 0.85)' }}
      role="alertdialog"
      aria-modal="true"
      aria-label="System Alert"
    >
      {/* Animated glow background */}
      <div className="absolute inset-0 pointer-events-none overflow-hidden">
        <div className="system-alert-glow-pulse" />
      </div>

      {/* Alert card */}
      <div 
        className="relative w-full max-w-2xl mx-4 rounded-2xl overflow-hidden system-alert-card"
        style={{
          boxShadow: '0 0 60px rgba(255, 193, 7, 0.4), 0 0 120px rgba(255, 193, 7, 0.2), 0 25px 50px -12px rgba(0, 0, 0, 0.5)',
          border: '2px solid rgba(255, 193, 7, 0.6)',
          animation: 'systemAlertEnter 0.4s ease-out'
        }}
      >
        {/* Glowing gold header */}
        <div 
          className="px-8 py-6 flex items-center gap-4"
          style={{
            background: 'linear-gradient(135deg, #f59e0b 0%, #d97706 50%, #b45309 100%)',
            borderBottom: '1px solid rgba(255, 255, 255, 0.2)'
          }}
        >
          <div 
            className="p-3 rounded-full flex-shrink-0"
            style={{
              background: 'rgba(255, 255, 255, 0.2)',
              boxShadow: '0 0 20px rgba(255, 255, 255, 0.3)',
              animation: 'alertIconPulse 2s ease-in-out infinite'
            }}
          >
            <FiAlertTriangle size={32} className="text-white" strokeWidth={2.5} />
          </div>
          <div className="flex-1 min-w-0">
            <h2 className="text-2xl font-bold text-white tracking-tight" style={{ textShadow: '0 2px 4px rgba(0,0,0,0.3)' }}>
              System Alert
            </h2>
            <p className="text-amber-100 text-sm mt-0.5 opacity-90">
              Important notification from your administrator
            </p>
          </div>
          {alerts.length > 1 && (
            <div 
              className="px-3 py-1.5 rounded-full text-sm font-bold text-amber-900 flex-shrink-0"
              style={{ background: 'rgba(255, 255, 255, 0.3)' }}
            >
              {alerts.length} pending
            </div>
          )}
        </div>

        {/* Body */}
        <div 
          className="px-8 py-8"
          style={{ background: 'linear-gradient(180deg, #1c1a14 0%, #141210 100%)' }}
        >
          {/* Title */}
          <h3 
            className="text-xl font-bold mb-4"
            style={{ 
              color: '#fbbf24',
              textShadow: '0 0 10px rgba(251, 191, 36, 0.3)'
            }}
          >
            {currentAlert.title || 'System Notification'}
          </h3>

          {/* Message */}
          <div 
            className="rounded-xl p-5 mb-6"
            style={{
              background: 'rgba(251, 191, 36, 0.06)',
              border: '1px solid rgba(251, 191, 36, 0.15)'
            }}
          >
            <p className="text-gray-200 text-base leading-relaxed whitespace-pre-wrap">
              {currentAlert.message}
            </p>
          </div>

          {/* Link */}
          {currentAlert.link && (
            <a
              href={currentAlert.link}
              target={currentAlert.link.startsWith('http') ? '_blank' : '_self'}
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium mb-6 transition-all hover:brightness-110"
              style={{
                background: 'rgba(251, 191, 36, 0.1)',
                color: '#fbbf24',
                border: '1px solid rgba(251, 191, 36, 0.2)'
              }}
            >
              <FiExternalLink size={14} />
              {currentAlert.link}
            </a>
          )}

          {/* Metadata */}
          <div className="flex items-center gap-6 text-sm text-gray-400 mb-8">
            <div className="flex items-center gap-2">
              <FiUser size={14} className="text-amber-500/60" />
              <span>{senderName}</span>
            </div>
            <div className="flex items-center gap-2">
              <FiClock size={14} className="text-amber-500/60" />
              <span>{formatDate(currentAlert.created_at)}</span>
            </div>
          </div>

          {/* Acknowledge button */}
          <button
            ref={ackBtnRef}
            onClick={() => handleAcknowledge(currentAlert)}
            disabled={acknowledging}
            className="w-full py-4 rounded-xl text-lg font-bold transition-all duration-200 flex items-center justify-center gap-3 group"
            style={{
              background: acknowledging 
                ? 'rgba(107, 114, 128, 0.3)' 
                : 'linear-gradient(135deg, #f59e0b 0%, #d97706 100%)',
              color: acknowledging ? '#9ca3af' : '#000',
              boxShadow: acknowledging 
                ? 'none' 
                : '0 0 30px rgba(245, 158, 11, 0.3), 0 4px 15px rgba(0, 0, 0, 0.3)',
              cursor: acknowledging ? 'wait' : 'pointer',
              letterSpacing: '0.025em'
            }}
            onMouseEnter={(e) => {
              if (!acknowledging) {
                e.target.style.boxShadow = '0 0 50px rgba(245, 158, 11, 0.5), 0 4px 20px rgba(0, 0, 0, 0.4)'
                e.target.style.transform = 'translateY(-1px)'
              }
            }}
            onMouseLeave={(e) => {
              if (!acknowledging) {
                e.target.style.boxShadow = '0 0 30px rgba(245, 158, 11, 0.3), 0 4px 15px rgba(0, 0, 0, 0.3)'
                e.target.style.transform = 'translateY(0)'
              }
            }}
          >
            <FiCheckCircle size={22} className="group-hover:scale-110 transition-transform" />
            {acknowledging ? 'Acknowledging...' : 'I Acknowledge This Message'}
          </button>
        </div>
      </div>

      {/* CSS animations */}
      <style>{`
        @keyframes systemAlertEnter {
          0% {
            opacity: 0;
            transform: scale(0.9) translateY(20px);
          }
          100% {
            opacity: 1;
            transform: scale(1) translateY(0);
          }
        }
        
        @keyframes alertIconPulse {
          0%, 100% {
            box-shadow: 0 0 20px rgba(255, 255, 255, 0.3);
          }
          50% {
            box-shadow: 0 0 40px rgba(255, 255, 255, 0.5), 0 0 60px rgba(255, 193, 7, 0.3);
          }
        }
        
        .system-alert-glow-pulse {
          position: absolute;
          top: 50%;
          left: 50%;
          width: 600px;
          height: 600px;
          transform: translate(-50%, -50%);
          border-radius: 50%;
          background: radial-gradient(circle, rgba(255, 193, 7, 0.15) 0%, transparent 70%);
          animation: glowPulse 3s ease-in-out infinite;
        }
        
        @keyframes glowPulse {
          0%, 100% {
            opacity: 0.5;
            transform: translate(-50%, -50%) scale(1);
          }
          50% {
            opacity: 1;
            transform: translate(-50%, -50%) scale(1.2);
          }
        }
        
        .system-alert-card {
          animation: systemAlertEnter 0.4s ease-out, cardGlow 3s ease-in-out infinite;
        }
        
        @keyframes cardGlow {
          0%, 100% {
            box-shadow: 0 0 60px rgba(255, 193, 7, 0.4), 0 0 120px rgba(255, 193, 7, 0.2), 0 25px 50px -12px rgba(0, 0, 0, 0.5);
          }
          50% {
            box-shadow: 0 0 80px rgba(255, 193, 7, 0.6), 0 0 160px rgba(255, 193, 7, 0.3), 0 25px 50px -12px rgba(0, 0, 0, 0.5);
          }
        }
      `}</style>
    </div>
  )
}
