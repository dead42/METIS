import { useState, useEffect, useRef, useCallback, useMemo } from 'react'
import { FiX, FiChevronDown, FiChevronUp, FiBell, FiSettings, FiUserPlus, FiCheck, FiXCircle, FiMessageSquare, FiGlobe, FiExternalLink, FiRefreshCw, FiShield, FiActivity, FiDatabase, FiMonitor, FiAlertTriangle, FiSearch, FiBook, FiTool, FiFilter } from 'react-icons/fi'
import { useNavigate } from 'react-router-dom'
import { respondToAssignment } from '../../api/client'
import api from '../../api/client'

// Category icons for quick links (mirrors ResourceDirectory)
const CATEGORY_ICONS = {
  'SIEM': FiActivity,
  'EDR/XDR': FiShield,
  'Network Security': FiGlobe,
  'Threat Intelligence': FiAlertTriangle,
  'Vulnerability Management': FiSearch,
  'Log Management': FiDatabase,
  'Forensics': FiMonitor,
  'Ticketing': FiBook,
  'Documentation': FiBook,
  'Other': FiTool
}

/**
 * Notification Toast Component
 * Displays real-time notifications for new investigations and assignment requests
 * Features: auto-minimize after 3 seconds, expandable, closeable, preference toggle, accept/decline assignments
 */
function NotificationToast() {
  const [notifications, setNotifications] = useState([])
  const [minimizedNotifications, setMinimizedNotifications] = useState([])
  const [showSettings, setShowSettings] = useState(false)
  const [activeTab, setActiveTab] = useState('notifications') // 'notifications' | 'inbox' | 'quicklinks'
  const [resources, setResources] = useState([])
  const [resourcesLoading, setResourcesLoading] = useState(false)
  const [resourcesFetched, setResourcesFetched] = useState(false)
  const [notificationsEnabled, setNotificationsEnabled] = useState(
    localStorage.getItem('notifications_enabled') !== 'false'
  )
  const [respondingTo, setRespondingTo] = useState(null)
  
  // Inbox state
  const [unreadCount, setUnreadCount] = useState(0)
  const [inboxNotifications, setInboxNotifications] = useState([])
  const [inboxLoading, setInboxLoading] = useState(false)
  const [inboxTotal, setInboxTotal] = useState(0)
  const [inboxSearch, setInboxSearch] = useState('')
  const [inboxFilter, setInboxFilter] = useState('all') // 'all', 'unread', type-specific
  
  // Derived: available notification types for the filter dropdown
  const inboxTypes = useMemo(() => {
    const types = new Set(inboxNotifications.map(n => n.notification_type).filter(Boolean))
    return Array.from(types).sort()
  }, [inboxNotifications])

  // Derived: filtered notifications
  const filteredInbox = useMemo(() => {
    let list = inboxNotifications
    if (inboxFilter === 'unread') {
      list = list.filter(n => !n.is_read)
    } else if (inboxFilter && inboxFilter !== 'all') {
      list = list.filter(n => n.notification_type === inboxFilter)
    }
    if (inboxSearch.trim()) {
      const q = inboxSearch.trim().toLowerCase()
      list = list.filter(n =>
        (n.title && n.title.toLowerCase().includes(q)) ||
        (n.message && n.message.toLowerCase().includes(q))
      )
    }
    return list
  }, [inboxNotifications, inboxFilter, inboxSearch])

  const eventSourceRef = useRef(null)
  const settingsPanelRef = useRef(null)
  const navigate = useNavigate()

  // Draggable position state
  const [position, setPosition] = useState(() => {
    try {
      const saved = localStorage.getItem('notification_gear_position')
      if (saved) return JSON.parse(saved)
    } catch { /* use default */ }
    return { bottom: 16, right: 16 }
  })
  const [isDragging, setIsDragging] = useState(false)
  const dragRef = useRef(null)
  const dragStartRef = useRef({ mouseX: 0, mouseY: 0, startBottom: 0, startRight: 0 })
  const wasDraggedRef = useRef(false)

  // Close panel on click-outside
  useEffect(() => {
    if (!showSettings) return
    const handleClickOutside = (e) => {
      if (settingsPanelRef.current && !settingsPanelRef.current.contains(e.target)) {
        setShowSettings(false)
      }
    }
    // Use setTimeout to avoid the same click that opened it from immediately closing it
    const timer = setTimeout(() => {
      document.addEventListener('mousedown', handleClickOutside)
    }, 0)
    return () => {
      clearTimeout(timer)
      document.removeEventListener('mousedown', handleClickOutside)
    }
  }, [showSettings])

  // Fetch resources when Quick Links tab is opened
  const fetchResources = useCallback(async () => {
    if (resourcesLoading) return
    setResourcesLoading(true)
    try {
      const response = await api.get('/resources', { params: { active_only: true } })
      setResources(response.data?.resources || [])
      setResourcesFetched(true)
    } catch (err) {
      if (import.meta.env.DEV) console.warn('Failed to fetch resources:', err)
    } finally {
      setResourcesLoading(false)
    }
  }, [resourcesLoading])

  // Fetch unread notification count
  const fetchUnreadCount = useCallback(async () => {
    try {
      const response = await api.get('/notifications/unread-count')
      setUnreadCount(response.data?.count || 0)
    } catch (err) {
      if (import.meta.env.DEV) console.warn('Failed to fetch unread count:', err)
    }
  }, [])

  // Fetch inbox notifications
  const fetchInbox = useCallback(async (refresh = false) => {
    if (inboxLoading && !refresh) return
    setInboxLoading(true)
    try {
      const response = await api.get('/notifications', { params: { limit: 50 } })
      setInboxNotifications(response.data?.notifications || [])
      setInboxTotal(response.data?.total || 0)
    } catch (err) {
      if (import.meta.env.DEV) console.warn('Failed to fetch inbox:', err)
    } finally {
      setInboxLoading(false)
    }
  }, [inboxLoading])

  // Mark notification as read
  const markAsRead = useCallback(async (notificationId) => {
    try {
      await api.put(`/notifications/${notificationId}/read`)
      setInboxNotifications(prev => 
        prev.map(n => n.id === notificationId ? { ...n, is_read: true, read_at: new Date().toISOString() } : n)
      )
      setUnreadCount(prev => Math.max(0, prev - 1))
    } catch (err) {
      if (import.meta.env.DEV) console.warn('Failed to mark notification as read:', err)
    }
  }, [])

  // Mark all notifications as read
  const markAllAsRead = useCallback(async () => {
    try {
      await api.put('/notifications/read-all')
      setInboxNotifications(prev => 
        prev.map(n => ({ ...n, is_read: true, read_at: new Date().toISOString() }))
      )
      setUnreadCount(0)
    } catch (err) {
      if (import.meta.env.DEV) console.warn('Failed to mark all as read:', err)
    }
  }, [])

  // Poll for unread count periodically
  useEffect(() => {
    fetchUnreadCount()
    const interval = setInterval(fetchUnreadCount, 60000) // Update every minute
    return () => clearInterval(interval)
  }, [fetchUnreadCount])

  // Build resource URL from its fields
  const buildResourceUrl = (resource) => {
    if (resource.url) return resource.url
    if (resource.ip_address) {
      const proto = resource.protocol || 'https'
      const port = resource.port
      const portSuffix = port && !((proto === 'https' && port === 443) || (proto === 'http' && port === 80))
        ? `:${port}` : ''
      return `${proto}://${resource.ip_address}${portSuffix}`
    }
    return null
  }

  // Group resources by category
  const groupedResources = resources.reduce((acc, r) => {
    const cat = r.category || 'Other'
    if (!acc[cat]) acc[cat] = []
    acc[cat].push(r)
    return acc
  }, {})

  // Drag handlers
  const handleDragStart = useCallback((e) => {
    // Only initiate drag on the gear button itself, not on settings panel children
    if (e.target.closest('.notification-settings-panel')) return
    e.preventDefault()
    const clientX = e.touches ? e.touches[0].clientX : e.clientX
    const clientY = e.touches ? e.touches[0].clientY : e.clientY
    dragStartRef.current = { mouseX: clientX, mouseY: clientY, startBottom: position.bottom, startRight: position.right }
    wasDraggedRef.current = false
    setIsDragging(true)
  }, [position])

  useEffect(() => {
    if (!isDragging) return
    const handleMove = (e) => {
      const clientX = e.touches ? e.touches[0].clientX : e.clientX
      const clientY = e.touches ? e.touches[0].clientY : e.clientY
      const { mouseX, mouseY, startBottom, startRight } = dragStartRef.current
      const deltaX = mouseX - clientX
      const deltaY = mouseY - clientY
      if (Math.abs(deltaX) > 3 || Math.abs(deltaY) > 3) wasDraggedRef.current = true
      const newRight = Math.max(0, Math.min(window.innerWidth - 60, startRight + deltaX))
      const newBottom = Math.max(0, Math.min(window.innerHeight - 60, startBottom + deltaY))
      setPosition({ bottom: newBottom, right: newRight })
    }
    const handleUp = () => {
      setIsDragging(false)
      setPosition(prev => {
        try { localStorage.setItem('notification_gear_position', JSON.stringify(prev)) } catch { /* ignore */ }
        return prev
      })
    }
    window.addEventListener('mousemove', handleMove)
    window.addEventListener('mouseup', handleUp)
    window.addEventListener('touchmove', handleMove, { passive: false })
    window.addEventListener('touchend', handleUp)
    return () => {
      window.removeEventListener('mousemove', handleMove)
      window.removeEventListener('mouseup', handleUp)
      window.removeEventListener('touchmove', handleMove)
      window.removeEventListener('touchend', handleUp)
    }
  }, [isDragging])

  // Initialize SSE connection
  useEffect(() => {
    if (!notificationsEnabled) return

    let reconnectTimer = null

    const connectSSE = () => {
      try {
        // Close existing connection before creating a new one
        if (eventSourceRef.current) {
          eventSourceRef.current.close()
          eventSourceRef.current = null
        }

        if (import.meta.env.DEV) console.log('[SSE] Connecting to notification stream...')
        const eventSource = new EventSource('/api/notifications/stream', { withCredentials: true })
        eventSourceRef.current = eventSource

        eventSource.onopen = () => {
          if (import.meta.env.DEV) console.log('[SSE] Connection established')
        }

        eventSource.onmessage = (event) => {
          try {
            if (import.meta.env.DEV) console.log('[SSE] Received message:', event.data)
            const data = JSON.parse(event.data)
            
            if (data.type === 'investigation_created') {
              const notification = {
                id: `inv-${data.id}-${Date.now()}`,
                notificationType: 'investigation_created',
                investigationId: data.id,
                title: data.title,
                analyst: data.analyst,
                severity: data.severity,
                timestamp: new Date(data.timestamp),
                minimized: false
              }
              
              setNotifications(prev => [...prev, notification])
              
              // Auto-minimize after 3 seconds
              setTimeout(() => {
                setNotifications(prev => 
                  prev.map(n => n.id === notification.id ? { ...n, minimized: true } : n)
                )
                setMinimizedNotifications(prev => [...prev, notification.id])
              }, 3000)
            }
            
            else if (data.type === 'analyst_assigned') {
              const notification = {
                id: `assign-${data.investigation_id}-${Date.now()}`,
                notificationType: 'analyst_assigned',
                investigationId: data.investigation_id,
                title: data.title,
                severity: data.severity,
                assignedBy: data.assigned_by,
                assignedTo: data.assigned_to,
                link: data.link || `/investigations/${data.investigation_id}`,
                timestamp: new Date(data.timestamp),
                minimized: false,
                responded: false,
                responseAction: null
              }
              
              setNotifications(prev => [...prev, notification])
              // Assignment notifications stay expanded (no auto-minimize)
            }
            
            else if (data.type === 'thread_created') {
              const notification = {
                id: `thread-${data.thread_id}-${Date.now()}`,
                notificationType: 'thread_created',
                threadId: data.thread_id,
                channelId: data.channel_id,
                title: data.title,
                channelName: data.channel_name,
                authorName: data.author_name,
                timestamp: new Date(data.timestamp),
                minimized: false
              }
              
              setNotifications(prev => [...prev, notification])
              
              // Auto-minimize after 3 seconds
              setTimeout(() => {
                setNotifications(prev => 
                  prev.map(n => n.id === notification.id ? { ...n, minimized: true } : n)
                )
                setMinimizedNotifications(prev => [...prev, notification.id])
              }, 3000)
            }
            
            else if (data.type === 'assignment_response') {
              const notification = {
                id: `resp-${data.investigation_id}-${Date.now()}`,
                notificationType: 'assignment_response',
                investigationId: data.investigation_id,
                title: data.title,
                analystName: data.analyst_name,
                action: data.action,
                link: data.link || `/investigations/${data.investigation_id}`,
                timestamp: new Date(data.timestamp),
                minimized: false
              }
              
              setNotifications(prev => [...prev, notification])
              
              // Auto-minimize after 4 seconds
              setTimeout(() => {
                setNotifications(prev => 
                  prev.map(n => n.id === notification.id ? { ...n, minimized: true } : n)
                )
                setMinimizedNotifications(prev => [...prev, notification.id])
              }, 4000)
            }
            
            else if (data.type === 'rule_created') {
              const notification = {
                id: `rule-${data.rule_id || Date.now()}-${Date.now()}`,
                notificationType: 'rule_created',
                ruleId: data.rule_id,
                ruleName: data.rule_name,
                createdBy: data.created_by,
                timestamp: new Date(data.timestamp || Date.now()),
                minimized: false
              }
              
              setNotifications(prev => [...prev, notification])
              
              // Auto-minimize after 3 seconds
              setTimeout(() => {
                setNotifications(prev => 
                  prev.map(n => n.id === notification.id ? { ...n, minimized: true } : n)
                )
                setMinimizedNotifications(prev => [...prev, notification.id])
              }, 3000)
            }
            
            else if (data.type === 'assignment_updated') {
              const notification = {
                id: `assign-update-${data.investigation_id}-${Date.now()}`,
                notificationType: 'assignment_updated',
                investigationId: data.investigation_id,
                title: data.title,
                newStatus: data.status || data.new_status,
                timestamp: new Date(data.timestamp || Date.now()),
                minimized: false
              }
              
              setNotifications(prev => [...prev, notification])
              
              // Auto-minimize after 3 seconds
              setTimeout(() => {
                setNotifications(prev => 
                  prev.map(n => n.id === notification.id ? { ...n, minimized: true } : n)
                )
                setMinimizedNotifications(prev => [...prev, notification.id])
              }, 3000)
            }
            
            else if (data.type === 'system_message') {
              // Dispatch event for the SystemAlertPopup full-screen overlay
              window.dispatchEvent(new CustomEvent('system-alert', { detail: data }))
              
              // Also add to toast system as a minimized notification for reference
              const notification = {
                id: `system-${Date.now()}`,
                notificationType: 'system_message',
                title: data.title || 'System Notification',
                message: data.message,
                senderName: data.sender_name,
                link: data.link,
                timestamp: new Date(data.timestamp || Date.now()),
                minimized: true  // Start minimized since the popup handles the alert
              }
              
              setNotifications(prev => [...prev, notification])
              setMinimizedNotifications(prev => [...prev, notification.id])
            }
            
            else if (data.type === 'comment_added') {
              const notification = {
                id: `comment-${data.comment_id || Date.now()}-${Date.now()}`,
                notificationType: 'comment_added',
                investigationId: data.investigation_id,
                investigationTitle: data.investigation_title,
                author: data.author,
                timestamp: new Date(data.timestamp || Date.now()),
                minimized: false
              }
              
              setNotifications(prev => [...prev, notification])
              
              // Auto-minimize after 3 seconds
              setTimeout(() => {
                setNotifications(prev => 
                  prev.map(n => n.id === notification.id ? { ...n, minimized: true } : n)
                )
                setMinimizedNotifications(prev => [...prev, notification.id])
              }, 3000)
            }
            
            else if (data.type === 'mention') {
              const notification = {
                id: `mention-${Date.now()}`,
                notificationType: 'mention',
                author: data.author,
                context: data.context,
                link: data.link,
                timestamp: new Date(data.timestamp || Date.now()),
                minimized: false
              }
              
              setNotifications(prev => [...prev, notification])
              
              // Auto-minimize after 4 seconds
              setTimeout(() => {
                setNotifications(prev => 
                  prev.map(n => n.id === notification.id ? { ...n, minimized: true } : n)
                )
                setMinimizedNotifications(prev => [...prev, notification.id])
              }, 4000)
            }
            
            else if (data.type === 'status_changed') {
              const notification = {
                id: `status-${data.investigation_id}-${Date.now()}`,
                notificationType: 'status_changed',
                investigationId: data.investigation_id,
                title: data.title,
                newStatus: data.new_status,
                changedBy: data.changed_by,
                timestamp: new Date(data.timestamp || Date.now()),
                minimized: false
              }
              
              setNotifications(prev => [...prev, notification])
              
              // Auto-minimize after 3 seconds
              setTimeout(() => {
                setNotifications(prev => 
                  prev.map(n => n.id === notification.id ? { ...n, minimized: true } : n)
                )
                setMinimizedNotifications(prev => [...prev, notification.id])
              }, 3000)
            }
            
            // Forward chat events to ChatPanel via window events (not notification toasts)
            if (data.type === 'chat_message' || data.type === 'chat_typing') {
              window.dispatchEvent(new CustomEvent('chat-event', { detail: data }))
              // Don't increment notification unread for chat events
              return
            }

            // Increment unread count for any received notification
            if (data.type) {
              setUnreadCount(prev => prev + 1)
            }
          } catch (err) {
            if (import.meta.env.DEV) console.warn('[SSE] Error parsing message:', err)
          }
        }

        eventSource.onerror = (error) => {
          if (import.meta.env.DEV) console.warn('[SSE] Connection error, reconnecting in 5s...', error)
          eventSource.close()
          eventSourceRef.current = null
          
          // Reconnect after 5 seconds
          reconnectTimer = setTimeout(() => {
            if (notificationsEnabled) {
              connectSSE()
            }
          }, 5000)
        }
      } catch (error) {
        if (import.meta.env.DEV) console.error('[SSE] Failed to connect:', error)
      }
    }

    connectSSE()

    return () => {
      if (reconnectTimer) clearTimeout(reconnectTimer)
      if (eventSourceRef.current) {
        eventSourceRef.current.close()
        eventSourceRef.current = null
      }
    }
  }, [notificationsEnabled])

  const handleClose = (id) => {
    setNotifications(prev => prev.filter(n => n.id !== id))
    setMinimizedNotifications(prev => prev.filter(nId => nId !== id))
  }

  const handleExpand = (id) => {
    setNotifications(prev =>
      prev.map(n => n.id === id ? { ...n, minimized: false } : n)
    )
    setMinimizedNotifications(prev => prev.filter(nId => nId !== id))
  }

  const handleMinimize = (id) => {
    setNotifications(prev =>
      prev.map(n => n.id === id ? { ...n, minimized: true } : n)
    )
    setMinimizedNotifications(prev => [...prev, id])
  }

  const handleNavigate = (investigationId) => {
    navigate(`/investigations/${investigationId}`)
  }

  const handleAssignmentResponse = async (notificationId, investigationId, action) => {
    setRespondingTo(notificationId)
    try {
      await respondToAssignment(investigationId, action)
      // Update notification to show response was recorded
      setNotifications(prev =>
        prev.map(n => n.id === notificationId 
          ? { ...n, responded: true, responseAction: action }
          : n
        )
      )
      // Auto-close after 3 seconds
      setTimeout(() => {
        handleClose(notificationId)
      }, 3000)
    } catch (err) {
      // Show error state briefly
      setNotifications(prev =>
        prev.map(n => n.id === notificationId 
          ? { ...n, responseError: true }
          : n
        )
      )
    } finally {
      setRespondingTo(null)
    }
  }

  const toggleNotifications = () => {
    const newValue = !notificationsEnabled
    setNotificationsEnabled(newValue)
    localStorage.setItem('notifications_enabled', newValue.toString())
    
    if (!newValue) {
      // Close SSE connection and clear notifications
      if (eventSourceRef.current) {
        eventSourceRef.current.close()
      }
      setNotifications([])
      setMinimizedNotifications([])
    }
  }

  const getSeverityColor = (severity) => {
    switch (severity?.toLowerCase()) {
      case 'critical':
        return 'bg-red-500'
      case 'high':
        return 'bg-teal-500'
      case 'medium':
        return 'bg-yellow-500'
      case 'low':
        return 'bg-blue-500'
      default:
        return 'bg-gray-500'
    }
  }

  const getMinimizedLabel = (notification) => {
    switch (notification.notificationType) {
      case 'investigation_created':
        return 'New Investigation'
      case 'thread_created':
        return 'New Thread'
      case 'analyst_assigned':
        return notification.responded 
          ? `Assignment ${notification.responseAction === 'accept' ? 'Accepted' : 'Declined'}`
          : 'Assignment Request'
      case 'assignment_response':
        return `Assignment ${notification.action}`
      case 'rule_created':
        return 'New Detection Rule'
      case 'assignment_updated':
        return 'Assignment Updated'
      case 'system_message':
        return 'System Message'
      case 'comment_added':
        return 'New Comment'
      case 'mention':
        return 'You Were Mentioned'
      case 'status_changed':
        return 'Status Changed'
      default:
        return 'Notification'
    }
  }

  const getMinimizedIcon = (notification) => {
    switch (notification.notificationType) {
      case 'thread_created':
        return <FiMessageSquare className="text-green-500 flex-shrink-0" size={16} />
      case 'analyst_assigned':
        return <FiUserPlus className="text-blue-500 flex-shrink-0" size={16} />
      case 'assignment_response':
        return notification.action === 'accepted' 
          ? <FiCheck className="text-green-500 flex-shrink-0" size={16} />
          : <FiXCircle className="text-red-500 flex-shrink-0" size={16} />
      case 'rule_created':
        return <FiShield className="text-purple-500 flex-shrink-0" size={16} />
      case 'assignment_updated':
        return <FiRefreshCw className="text-blue-500 flex-shrink-0" size={16} />
      case 'system_message':
        return <FiAlertTriangle className="text-yellow-500 flex-shrink-0" size={16} />
      case 'comment_added':
        return <FiMessageSquare className="text-cyan-500 flex-shrink-0" size={16} />
      case 'mention':
        return <FiUserPlus className="text-orange-500 flex-shrink-0" size={16} />
      case 'status_changed':
        return <FiRefreshCw className="text-green-500 flex-shrink-0" size={16} />
      default:
        return <FiBell className="text-teal-500 flex-shrink-0" size={16} />
    }
  }

  const renderExpandedNotification = (notification) => {
    switch (notification.notificationType) {
      case 'investigation_created':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <FiBell className="text-teal-500" size={20} />
                <h4 className="font-semibold dark:text-white text-gray-900">New Investigation Created</h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <div>
                <p className="text-sm text-gray-600 dark:text-gray-400">Title</p>
                <p className="font-medium dark:text-white text-gray-900">{notification.title}</p>
              </div>
              <div className="flex items-center gap-4">
                <div>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Analyst</p>
                  <p className="text-sm font-medium dark:text-white text-gray-900">{notification.analyst}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Severity</p>
                  <span className={`inline-block px-2 py-1 rounded text-white text-xs font-medium ${getSeverityColor(notification.severity)}`}>
                    {notification.severity}
                  </span>
                </div>
              </div>
              <div className="pt-2">
                <button onClick={() => handleNavigate(notification.investigationId)} className="w-full btn-primary text-sm py-2">
                  View Investigation
                </button>
              </div>
            </div>
          </div>
        )

      case 'thread_created':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <FiMessageSquare className="text-green-500" size={20} />
                <h4 className="font-semibold dark:text-white text-gray-900">New Thread Posted</h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <div>
                <p className="text-sm text-gray-600 dark:text-gray-400">Title</p>
                <p className="font-medium dark:text-white text-gray-900">{notification.title}</p>
              </div>
              <div className="flex items-center gap-4">
                <div>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Channel</p>
                  <span className="inline-block px-2 py-1 rounded bg-blue-500 text-white text-xs font-medium">#{notification.channelName}</span>
                </div>
                <div>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Author</p>
                  <p className="text-sm font-medium dark:text-white text-gray-900">{notification.authorName}</p>
                </div>
              </div>
              <div className="pt-2">
                <button onClick={() => {
                  const params = new URLSearchParams()
                  if (notification.channelId) params.set('channel', notification.channelId)
                  if (notification.threadId) params.set('thread', notification.threadId)
                  navigate(`/message-board${params.toString() ? '?' + params.toString() : ''}`)
                }} className="w-full btn-primary text-sm py-2">
                  View Thread
                </button>
              </div>
            </div>
          </div>
        )

      case 'analyst_assigned':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <FiUserPlus className="text-blue-500" size={20} />
                <h4 className="font-semibold dark:text-white text-gray-900">
                  {notification.responded ? 'Assignment Response Sent' : 'Investigation Assignment'}
                </h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            
            <div className="space-y-2">
              <div>
                <p className="text-sm text-gray-600 dark:text-gray-400">Investigation</p>
                <p className="font-medium dark:text-white text-gray-900">{notification.title}</p>
              </div>
              <div className="flex items-center gap-4">
                <div>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Assigned By</p>
                  <p className="text-sm font-medium dark:text-white text-gray-900">{notification.assignedBy}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Severity</p>
                  <span className={`inline-block px-2 py-1 rounded text-white text-xs font-medium ${getSeverityColor(notification.severity)}`}>
                    {notification.severity}
                  </span>
                </div>
              </div>

              {notification.responded ? (
                <div className={`pt-2 p-3 rounded-lg text-center ${
                  notification.responseAction === 'accept' 
                    ? 'bg-green-500/20 border border-green-500/30' 
                    : 'bg-red-500/20 border border-red-500/30'
                }`}>
                  <p className={`text-sm font-semibold ${
                    notification.responseAction === 'accept' ? 'text-green-400' : 'text-red-400'
                  }`}>
                    {notification.responseAction === 'accept' ? '✅ Assignment Accepted' : '❌ Assignment Declined'}
                  </p>
                </div>
              ) : notification.responseError ? (
                <div className="pt-2 p-3 rounded-lg text-center bg-red-500/20 border border-red-500/30">
                  <p className="text-sm font-semibold text-red-400">Failed to respond. Try again.</p>
                  <div className="flex gap-2 mt-2">
                    <button
                      onClick={() => handleAssignmentResponse(notification.id, notification.investigationId, 'accept')}
                      className="flex-1 bg-green-600 hover:bg-green-700 text-white text-sm py-2 px-3 rounded-lg flex items-center justify-center gap-1 transition-colors"
                    >
                      <FiCheck size={14} /> Accept
                    </button>
                    <button
                      onClick={() => handleAssignmentResponse(notification.id, notification.investigationId, 'decline')}
                      className="flex-1 bg-red-600 hover:bg-red-700 text-white text-sm py-2 px-3 rounded-lg flex items-center justify-center gap-1 transition-colors"
                    >
                      <FiXCircle size={14} /> Decline
                    </button>
                  </div>
                </div>
              ) : (
                <div className="pt-2 flex gap-2">
                  <button
                    onClick={() => handleAssignmentResponse(notification.id, notification.investigationId, 'accept')}
                    disabled={respondingTo === notification.id}
                    className="flex-1 bg-green-600 hover:bg-green-700 disabled:opacity-50 text-white text-sm py-2 px-3 rounded-lg flex items-center justify-center gap-1 transition-colors"
                  >
                    <FiCheck size={14} />
                    {respondingTo === notification.id ? 'Responding...' : 'Accept'}
                  </button>
                  <button
                    onClick={() => handleAssignmentResponse(notification.id, notification.investigationId, 'decline')}
                    disabled={respondingTo === notification.id}
                    className="flex-1 bg-red-600 hover:bg-red-700 disabled:opacity-50 text-white text-sm py-2 px-3 rounded-lg flex items-center justify-center gap-1 transition-colors"
                  >
                    <FiXCircle size={14} />
                    {respondingTo === notification.id ? '...' : 'Decline'}
                  </button>
                </div>
              )}

              <div className="pt-1">
                <button onClick={() => handleNavigate(notification.investigationId)} className="w-full btn-secondary text-sm py-1.5">
                  View Investigation
                </button>
              </div>
            </div>
          </div>
        )

      case 'assignment_response':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                {notification.action === 'accepted' 
                  ? <FiCheck className="text-green-500" size={20} />
                  : <FiXCircle className="text-red-500" size={20} />
                }
                <h4 className="font-semibold dark:text-white text-gray-900">Assignment {notification.action}</h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <p className="text-sm dark:text-gray-300 text-gray-700">
                <span className="font-medium">{notification.analystName}</span> {notification.action} the assignment for
              </p>
              <p className="font-medium dark:text-white text-gray-900">{notification.title}</p>
              <div className="pt-2">
                <button onClick={() => handleNavigate(notification.investigationId)} className="w-full btn-secondary text-sm py-2">
                  View Investigation
                </button>
              </div>
            </div>
          </div>
        )

      case 'rule_created':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <FiShield className="text-purple-500" size={20} />
                <h4 className="font-semibold dark:text-white text-gray-900">New Detection Rule</h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <p className="text-sm dark:text-gray-300 text-gray-700">
                A new detection rule has been created:
              </p>
              <p className="font-medium dark:text-white text-gray-900">{notification.ruleName || 'Unnamed Rule'}</p>
              {notification.createdBy && (
                <p className="text-xs text-gray-500 dark:text-gray-400">Created by {notification.createdBy}</p>
              )}
            </div>
          </div>
        )

      case 'assignment_updated':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <FiRefreshCw className="text-blue-500" size={20} />
                <h4 className="font-semibold dark:text-white text-gray-900">Assignment Updated</h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <p className="text-sm dark:text-gray-300 text-gray-700">
                Your assignment status has been updated to:
              </p>
              <span className="inline-block px-2 py-1 rounded bg-blue-500 text-white text-xs font-medium">
                {notification.newStatus}
              </span>
              {notification.title && (
                <p className="font-medium dark:text-white text-gray-900">{notification.title}</p>
              )}
              {notification.investigationId && (
                <div className="pt-2">
                  <button onClick={() => handleNavigate(notification.investigationId)} className="w-full btn-secondary text-sm py-2">
                    View Investigation
                  </button>
                </div>
              )}
            </div>
          </div>
        )

      case 'system_message':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <FiAlertTriangle className="text-yellow-500" size={20} />
                <h4 className="font-semibold dark:text-white text-gray-900">{notification.title || 'System Notification'}</h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <p className="text-sm dark:text-gray-300 text-gray-700">{notification.message}</p>
              {notification.senderName && (
                <p className="text-xs text-gray-500 dark:text-gray-400">From: {notification.senderName}</p>
              )}
              {notification.link && (
                <div className="pt-2">
                  <button onClick={() => window.open(notification.link, '_blank')} className="w-full btn-secondary text-sm py-2 flex items-center justify-center gap-2">
                    <FiExternalLink size={14} />
                    View Details
                  </button>
                </div>
              )}
            </div>
          </div>
        )

      case 'comment_added':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <FiMessageSquare className="text-cyan-500" size={20} />
                <h4 className="font-semibold dark:text-white text-gray-900">New Comment</h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <p className="text-sm dark:text-gray-300 text-gray-700">
                <span className="font-medium">{notification.author}</span> commented on:
              </p>
              <p className="font-medium dark:text-white text-gray-900">{notification.investigationTitle}</p>
              {notification.investigationId && (
                <div className="pt-2">
                  <button onClick={() => handleNavigate(notification.investigationId)} className="w-full btn-secondary text-sm py-2">
                    View Investigation
                  </button>
                </div>
              )}
            </div>
          </div>
        )

      case 'mention':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <FiUserPlus className="text-orange-500" size={20} />
                <h4 className="font-semibold dark:text-white text-gray-900">You Were Mentioned</h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <p className="text-sm dark:text-gray-300 text-gray-700">
                <span className="font-medium">{notification.author}</span> mentioned you in {notification.context}
              </p>
              {notification.link && (
                <div className="pt-2">
                  <button onClick={() => navigate(notification.link)} className="w-full btn-secondary text-sm py-2">
                    View Context
                  </button>
                </div>
              )}
            </div>
          </div>
        )

      case 'status_changed':
        return (
          <div className="p-4">
            <div className="flex items-start justify-between mb-3">
              <div className="flex items-center gap-2">
                <FiRefreshCw className="text-green-500" size={20} />
                <h4 className="font-semibold dark:text-white text-gray-900">Status Changed</h4>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleMinimize(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Minimize">
                  <FiChevronDown size={18} />
                </button>
                <button onClick={() => handleClose(notification.id)} className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200" title="Close">
                  <FiX size={18} />
                </button>
              </div>
            </div>
            <div className="space-y-2">
              <p className="font-medium dark:text-white text-gray-900">{notification.title}</p>
              <div className="flex items-center gap-2">
                <span className="text-sm text-gray-600 dark:text-gray-400">New status:</span>
                <span className="inline-block px-2 py-1 rounded bg-green-500 text-white text-xs font-medium">
                  {notification.newStatus}
                </span>
              </div>
              {notification.changedBy && (
                <p className="text-xs text-gray-500 dark:text-gray-400">Changed by {notification.changedBy}</p>
              )}
              {notification.investigationId && (
                <div className="pt-2">
                  <button onClick={() => handleNavigate(notification.investigationId)} className="w-full btn-secondary text-sm py-2">
                    View Investigation
                  </button>
                </div>
              )}
            </div>
          </div>
        )

      default:
        return null
    }
  }

  return (
    <>
      {/* Settings Button - Draggable, fixed position */}
      <div
        ref={(el) => { dragRef.current = el; settingsPanelRef.current = el }}
        className="fixed z-50 flex flex-col items-end gap-2"
        style={{ bottom: `${position.bottom}px`, right: `${position.right}px`, userSelect: isDragging ? 'none' : 'auto' }}
      >
        {/* Notifications Toggle Settings - Draggable Gear */}
        <button
          onMouseDown={handleDragStart}
          onTouchStart={handleDragStart}
          onClick={(e) => { if (!wasDraggedRef.current) setShowSettings(!showSettings) }}
          className={`relative bg-gray-800 dark:bg-gray-700 text-white p-3 rounded-full shadow-lg hover:bg-gray-700 dark:hover:bg-gray-600 transition-colors ${
            isDragging ? 'cursor-grabbing scale-110' : 'cursor-grab'
          }`}
          title="Notification Settings (drag to reposition)"
        >
          <FiSettings size={20} />
          {unreadCount > 0 && (
            <span className="absolute -top-1 -right-1 bg-red-500 text-white text-[10px] font-bold rounded-full min-w-[18px] h-[18px] flex items-center justify-center px-1">
              {unreadCount > 99 ? '99+' : unreadCount}
            </span>
          )}
        </button>

        {/* Settings Panel */}
        {showSettings && (
          <div className="notification-settings-panel bg-white dark:bg-gray-800 rounded-lg shadow-xl mb-2 border border-gray-200 dark:border-gray-700 w-80">
            {/* Tab Bar */}
            <div className="flex border-b border-gray-200 dark:border-gray-700">
              <button
                onClick={() => setActiveTab('notifications')}
                className={`flex-1 flex items-center justify-center gap-1 px-2 py-2.5 text-xs font-semibold transition-colors ${
                  activeTab === 'notifications'
                    ? 'text-teal-500 border-b-2 border-teal-500'
                    : 'text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200'
                }`}
              >
                <FiBell size={14} />
                Settings
              </button>
              <button
                onClick={() => { setActiveTab('inbox'); fetchInbox(true) }}
                className={`relative flex-1 flex items-center justify-center gap-1 px-2 py-2.5 text-xs font-semibold transition-colors ${
                  activeTab === 'inbox'
                    ? 'text-teal-500 border-b-2 border-teal-500'
                    : 'text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200'
                }`}
              >
                <FiBell size={14} />
                Inbox
                {unreadCount > 0 && (
                  <span className="ml-1 bg-red-500 text-white text-[10px] font-bold rounded-full min-w-[16px] h-[16px] flex items-center justify-center px-1">
                    {unreadCount > 99 ? '99+' : unreadCount}
                  </span>
                )}
              </button>
              <button
                onClick={() => { setActiveTab('quicklinks'); if (!resourcesFetched) fetchResources() }}
                className={`flex-1 flex items-center justify-center gap-1 px-2 py-2.5 text-xs font-semibold transition-colors ${
                  activeTab === 'quicklinks'
                    ? 'text-teal-500 border-b-2 border-teal-500'
                    : 'text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200'
                }`}
              >
                <FiGlobe size={14} />
                Links
              </button>
              <button onClick={() => setShowSettings(false)} className="px-2 py-2.5 text-gray-400 hover:text-gray-600 dark:hover:text-gray-200 transition-colors">
                <FiX size={14} />
              </button>
            </div>

            {/* Notifications Tab */}
            {activeTab === 'notifications' && (
              <div className="p-4">
                <label className="flex items-center justify-between cursor-pointer">
                  <span className="text-sm dark:text-gray-300 text-gray-700">Real-time alerts</span>
                  <div className="relative inline-flex items-center">
                    <input
                      type="checkbox"
                      checked={notificationsEnabled}
                      onChange={toggleNotifications}
                      className="sr-only peer"
                    />
                    <div className="w-11 h-6 bg-gray-300 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-blue-300 dark:peer-focus:ring-blue-800 rounded-full peer dark:bg-gray-700 peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-gray-600 peer-checked:bg-teal-500"></div>
                  </div>
                </label>
                <p className="text-xs text-gray-500 dark:text-gray-400 mt-2">
                  {notificationsEnabled 
                    ? 'You will receive alerts for new investigations and assignment requests'
                    : 'Notifications are disabled'
                  }
                </p>
              </div>
            )}

            {/* Inbox Tab */}
            {activeTab === 'inbox' && (
              <div className="max-h-96 overflow-y-auto custom-scrollbar">
                {/* Header with mark all read */}
                {inboxNotifications.length > 0 && unreadCount > 0 && (
                  <div className="flex items-center justify-between px-3 py-2 border-b border-gray-200 dark:border-gray-700">
                    <span className="text-xs text-gray-500 dark:text-gray-400">
                      {unreadCount} unread of {inboxTotal} total
                    </span>
                    <button
                      onClick={markAllAsRead}
                      className="text-xs text-teal-500 hover:text-teal-600 font-medium"
                    >
                      Mark all read
                    </button>
                  </div>
                )}

                {/* Search & Filter bar */}
                {inboxNotifications.length > 0 && (
                  <div className="px-3 py-2 border-b border-gray-200 dark:border-gray-700 space-y-1.5">
                    <div className="relative">
                      <FiSearch size={12} className="absolute left-2 top-1/2 -translate-y-1/2 text-gray-400" />
                      <input
                        type="text"
                        value={inboxSearch}
                        onChange={(e) => setInboxSearch(e.target.value)}
                        placeholder="Search notifications..."
                        className="w-full pl-7 pr-2 py-1.5 text-xs rounded border border-gray-200 dark:border-gray-600 bg-white dark:bg-gray-700 text-gray-900 dark:text-white placeholder-gray-400 focus:outline-none focus:ring-1 focus:ring-teal-500"
                      />
                    </div>
                    <div className="flex items-center gap-1.5">
                      <FiFilter size={10} className="text-gray-400 flex-shrink-0" />
                      <select
                        value={inboxFilter}
                        onChange={(e) => setInboxFilter(e.target.value)}
                        className="flex-1 text-[11px] py-1 px-1.5 rounded border border-gray-200 dark:border-gray-600 bg-white dark:bg-gray-700 text-gray-700 dark:text-gray-300 focus:outline-none focus:ring-1 focus:ring-teal-500"
                      >
                        <option value="all">All notifications</option>
                        <option value="unread">Unread only</option>
                        {inboxTypes.map(t => (
                          <option key={t} value={t}>{t.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())}</option>
                        ))}
                      </select>
                      {(inboxSearch || inboxFilter !== 'all') && (
                        <button
                          onClick={() => { setInboxSearch(''); setInboxFilter('all') }}
                          className="text-[10px] text-gray-400 hover:text-gray-600 dark:hover:text-gray-300"
                          title="Clear filters"
                        >
                          <FiX size={12} />
                        </button>
                      )}
                    </div>
                  </div>
                )}

                {inboxLoading && (
                  <div className="flex items-center justify-center py-6 gap-2 text-gray-400">
                    <FiRefreshCw size={14} className="animate-spin" />
                    <span className="text-xs">Loading notifications...</span>
                  </div>
                )}

                {!inboxLoading && inboxNotifications.length === 0 && (
                  <div className="py-6 text-center">
                    <FiBell size={24} className="mx-auto text-gray-400 mb-2" />
                    <p className="text-xs text-gray-500 dark:text-gray-400">No notifications yet</p>
                    <p className="text-[10px] text-gray-400 dark:text-gray-500 mt-1">Notifications will appear here</p>
                  </div>
                )}

                {!inboxLoading && inboxNotifications.length > 0 && filteredInbox.length === 0 && (
                  <div className="py-6 text-center">
                    <FiSearch size={20} className="mx-auto text-gray-400 mb-2" />
                    <p className="text-xs text-gray-500 dark:text-gray-400">No matching notifications</p>
                    <button
                      onClick={() => { setInboxSearch(''); setInboxFilter('all') }}
                      className="text-[11px] text-teal-500 hover:text-teal-600 mt-1"
                    >
                      Clear filters
                    </button>
                  </div>
                )}

                {!inboxLoading && filteredInbox.map((notif) => (
                  <div
                    key={notif.id}
                    className={`px-3 py-2.5 border-b border-gray-100 dark:border-gray-700 hover:bg-gray-50 dark:hover:bg-gray-700/50 cursor-pointer transition-colors ${
                      !notif.is_read ? 'bg-blue-50/50 dark:bg-blue-900/20' : ''
                    }`}
                    onClick={() => {
                      if (!notif.is_read) markAsRead(notif.id)
                      if (notif.link) {
                        navigate(notif.link)
                      } else if (notif.data?.thread_id && notif.data?.channel_id) {
                        navigate(`/message-board?channel=${notif.data.channel_id}&thread=${notif.data.thread_id}`)
                      } else if (notif.data?.investigationId || notif.data?.investigation_id) {
                        navigate(`/investigations/${notif.data.investigationId || notif.data.investigation_id}`)
                      }
                      setShowSettings(false)
                    }}
                  >
                    <div className="flex items-start gap-2">
                      <div className="flex-shrink-0 mt-0.5">
                        {!notif.is_read && (
                          <span className="w-2 h-2 bg-blue-500 rounded-full block" aria-hidden="true"></span>
                        )}
                      </div>
                      <div className="flex-1 min-w-0">
                        <p className={`text-sm font-medium truncate ${notif.is_read ? 'text-gray-600 dark:text-gray-400' : 'text-gray-900 dark:text-white'}`}>
                          {notif.title}
                        </p>
                        {notif.message && (
                          <p className="text-xs text-gray-500 dark:text-gray-400 truncate mt-0.5">
                            {notif.message}
                          </p>
                        )}
                        <div className="flex items-center gap-2 mt-1">
                          <p className="text-[10px] text-gray-400 dark:text-gray-500">
                            {new Date(notif.created_at).toLocaleString()}
                          </p>
                          {notif.notification_type && (
                            <span className="text-[9px] px-1.5 py-0.5 rounded-full bg-gray-100 dark:bg-gray-700 text-gray-500 dark:text-gray-400">
                              {notif.notification_type.replace(/_/g, ' ')}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Quick Links Tab */}
            {activeTab === 'quicklinks' && (
              <div className="max-h-80 overflow-y-auto custom-scrollbar">
                {resourcesLoading && (
                  <div className="flex items-center justify-center py-6 gap-2 text-gray-400">
                    <FiRefreshCw size={14} className="animate-spin" />
                    <span className="text-xs">Loading resources...</span>
                  </div>
                )}

                {!resourcesLoading && resources.length === 0 && (
                  <div className="py-6 text-center">
                    <FiGlobe size={24} className="mx-auto text-gray-400 mb-2" />
                    <p className="text-xs text-gray-500 dark:text-gray-400">No resources added yet</p>
                    <p className="text-[10px] text-gray-400 dark:text-gray-500 mt-1">Add resources from the Resources page</p>
                  </div>
                )}

                {!resourcesLoading && Object.keys(groupedResources).sort().map(category => {
                  const CatIcon = CATEGORY_ICONS[category] || FiTool
                  return (
                    <div key={category}>
                      <div className="px-3 py-1.5 bg-gray-50 dark:bg-gray-900/50 border-b border-gray-100 dark:border-gray-700/50 flex items-center gap-1.5">
                        <CatIcon size={12} className="text-teal-500" />
                        <span className="text-[10px] font-bold uppercase tracking-wider text-gray-500 dark:text-gray-400">{category}</span>
                        <span className="text-[10px] text-gray-400 dark:text-gray-500">({groupedResources[category].length})</span>
                      </div>
                      {groupedResources[category].map(resource => {
                        const href = buildResourceUrl(resource)
                        return (
                          <a
                            key={resource.id}
                            href={href || '#'}
                            target="_blank"
                            rel="noopener noreferrer"
                            className={`flex items-center gap-2 px-3 py-2 border-b border-gray-100 dark:border-gray-700/30 transition-colors ${
                              href
                                ? 'hover:bg-blue-50 dark:hover:bg-blue-900/20 cursor-pointer'
                                : 'opacity-50 cursor-default'
                            }`}
                            onClick={(e) => { if (!href) e.preventDefault() }}
                          >
                            <div className="flex-1 min-w-0">
                              <div className="text-sm font-medium dark:text-white text-gray-900 truncate">{resource.name}</div>
                              {resource.ip_address && (
                                <div className="text-[10px] text-gray-400 dark:text-gray-500 font-mono truncate">{resource.ip_address}{resource.port ? `:${resource.port}` : ''}</div>
                              )}
                            </div>
                            {href && <FiExternalLink size={12} className="text-gray-400 flex-shrink-0" />}
                          </a>
                        )
                      })}
                    </div>
                  )
                })}

                {/* Refresh button */}
                {!resourcesLoading && resources.length > 0 && (
                  <div className="p-2 border-t border-gray-100 dark:border-gray-700/50">
                    <button
                      onClick={fetchResources}
                      className="w-full flex items-center justify-center gap-1.5 py-1.5 text-[10px] text-gray-400 hover:text-gray-600 dark:hover:text-gray-300 transition-colors rounded hover:bg-gray-50 dark:hover:bg-gray-700/30"
                    >
                      <FiRefreshCw size={10} />
                      Refresh
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Notification Toasts */}
        <div className="flex flex-col gap-2 max-h-[80vh] overflow-y-auto">
          {notifications.map(notification => (
            <div
              key={notification.id}
              className={`bg-white dark:bg-gray-800 rounded-lg shadow-xl border transition-all duration-300 ${
                notification.notificationType === 'analyst_assigned' && !notification.responded
                  ? 'border-blue-500/50 ring-1 ring-blue-500/30'
                  : 'border-gray-200 dark:border-gray-700'
              } ${notification.minimized ? 'w-64' : 'w-96'}`}
            >
              {notification.minimized ? (
                /* Minimized View */
                <div className="p-3 flex items-center justify-between">
                  <div className="flex items-center gap-2 flex-1 min-w-0">
                    {getMinimizedIcon(notification)}
                    <span className="text-sm font-medium dark:text-white text-gray-900 truncate">
                      {getMinimizedLabel(notification)}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleExpand(notification.id)}
                      className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
                      title="Expand"
                    >
                      <FiChevronUp size={18} />
                    </button>
                    <button
                      onClick={() => handleClose(notification.id)}
                      className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
                      title="Close"
                    >
                      <FiX size={18} />
                    </button>
                  </div>
                </div>
              ) : (
                renderExpandedNotification(notification)
              )}
            </div>
          ))}
        </div>
      </div>
    </>
  )
}

export default NotificationToast
