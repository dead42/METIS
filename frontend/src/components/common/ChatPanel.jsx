import { useState, useEffect, useRef, useCallback, memo } from 'react'
import { FiMessageSquare, FiX, FiSend, FiPaperclip, FiImage, FiArrowLeft, FiHash,
         FiPlus, FiUsers, FiSearch, FiChevronDown, FiEdit2, FiTrash2, FiDownload,
         FiVolume2, FiVolumeX, FiMoreVertical, FiFile, FiCheck, FiSmile } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import {
  chatGetConversations, chatCreateChannel, chatCreateDM,
  chatGetMessages, chatSendMessage, chatUploadFile,
  chatMarkRead, chatToggleMute, chatGetUsers,
  chatEditMessage, chatDeleteMessage, chatSendTyping, chatGetUnread,
  chatToggleReaction, chatSearch
} from '../../api/client'
import toast from 'react-hot-toast'

const STATUS_COLORS = { online: '#22c55e', idle: '#eab308', offline: '#6b7280' }
const STATUS_ICONS = { online: '🟢', idle: '🟡', offline: '⚪' }

function timeAgo(dateStr) {
  if (!dateStr) return ''
  const d = new Date(dateStr)
  const now = new Date()
  const diff = Math.floor((now - d) / 1000)
  if (diff < 60) return 'now'
  if (diff < 3600) return Math.floor(diff / 60) + 'm'
  if (diff < 86400) return Math.floor(diff / 3600) + 'h'
  return Math.floor(diff / 86400) + 'd'
}

function formatFileSize(bytes) {
  if (!bytes) return ''
  if (bytes < 1024) return bytes + ' B'
  if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB'
  return (bytes / 1048576).toFixed(1) + ' MB'
}

function formatTime(dateStr) {
  if (!dateStr) return ''
  const d = new Date(dateStr)
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

function formatDateSep(dateStr) {
  const d = new Date(dateStr)
  const today = new Date()
  if (d.toDateString() === today.toDateString()) return 'Today'
  const yesterday = new Date(today)
  yesterday.setDate(today.getDate() - 1)
  if (d.toDateString() === yesterday.toDateString()) return 'Yesterday'
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' })
}

const REACTION_EMOJIS = ['👍', '👎', '✅', '❤️', '😄', '🎉', '🚨', '👀']

// Render message content with @mentions highlighted as pills.
// Recognizes both `@"Display Name"` and `@token` (alphanumeric/._-) sequences.
function renderMessageContent(content, isDarkMode) {
  if (!content) return null
  const parts = []
  const re = /@"([^"\n]+)"|@([A-Za-z0-9._-]+)/g
  let lastIdx = 0
  let m
  let key = 0
  while ((m = re.exec(content)) !== null) {
    if (m.index > lastIdx) parts.push(content.slice(lastIdx, m.index))
    const label = m[1] || m[2]
    parts.push(
      <span
        key={`mn-${key++}`}
        className={`inline-flex items-center px-1.5 py-0.5 rounded font-medium text-[12px] ${
          isDarkMode ? 'bg-teal-500/20 text-teal-300' : 'bg-teal-100 text-teal-700'
        }`}
      >
        @{label}
      </span>
    )
    lastIdx = m.index + m[0].length
  }
  if (lastIdx < content.length) parts.push(content.slice(lastIdx))
  return parts
}

const ChatPanel = memo(function ChatPanel() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()

  // Panel state
  const [isOpen, setIsOpen] = useState(() => {
    try { return localStorage.getItem('chat-panel-open') === 'true' } catch { return false }
  })
  const [panelWidth] = useState(380)

  // View state
  const [view, setView] = useState('list') // 'list' | 'conversation' | 'new-dm' | 'new-channel'
  const [conversations, setConversations] = useState([])
  const [activeConversation, setActiveConversation] = useState(null)
  const [messages, setMessages] = useState([])
  const [messageInput, setMessageInput] = useState('')
  const [totalUnread, setTotalUnread] = useState(0)
  const [loading, setLoading] = useState(false)
  const [messagesLoading, setMessagesLoading] = useState(false)
  const [users, setUsers] = useState([])
  const [userSearch, setUserSearch] = useState('')
  const [newChannelName, setNewChannelName] = useState('')
  const [typingUsers, setTypingUsers] = useState({})
  const [editingMessage, setEditingMessage] = useState(null)
  const [editContent, setEditContent] = useState('')
  const [contextMenu, setContextMenu] = useState(null)
  const [pendingFile, setPendingFile] = useState(null)
  const [fileCaption, setFileCaption] = useState('')
  const [uploading, setUploading] = useState(false)
  const [uploadProgress, setUploadProgress] = useState(0)
  const [hasMore, setHasMore] = useState(true)
  const [searchQuery, setSearchQuery] = useState('')
  const [searchResults, setSearchResults] = useState([])
  const [searchLoading, setSearchLoading] = useState(false)
  const [reactionPickerFor, setReactionPickerFor] = useState(null)
  const [soundEnabled, setSoundEnabled] = useState(() => {
    try { return localStorage.getItem('chat-sound-enabled') !== 'false' } catch { return true }
  })

  const messagesEndRef = useRef(null)
  const messagesContainerRef = useRef(null)
  const fileInputRef = useRef(null)
  const imageInputRef = useRef(null)
  const typingTimeoutRef = useRef(null)
  const lastTypingSentRef = useRef(0)
  const inputRef = useRef(null)
  const audioCtxRef = useRef(null)
  const lastSoundAtRef = useRef(0)

  // Persist sound preference
  useEffect(() => {
    try { localStorage.setItem('chat-sound-enabled', soundEnabled ? 'true' : 'false') } catch {}
  }, [soundEnabled])

  // Play a short tone using Web Audio API. kind: 'send' | 'receive'
  const playChatSound = useCallback((kind) => {
    if (!soundEnabled) return
    // Throttle so a burst of incoming messages doesn't blast the user
    const now = Date.now()
    if (now - lastSoundAtRef.current < 250) return
    lastSoundAtRef.current = now
    try {
      const Ctx = window.AudioContext || window.webkitAudioContext
      if (!Ctx) return
      if (!audioCtxRef.current) audioCtxRef.current = new Ctx()
      const ctx = audioCtxRef.current
      if (ctx.state === 'suspended') ctx.resume().catch(() => {})

      const osc = ctx.createOscillator()
      const gain = ctx.createGain()
      osc.connect(gain)
      gain.connect(ctx.destination)
      osc.type = 'sine'

      const t0 = ctx.currentTime
      if (kind === 'send') {
        // Light upward chirp
        osc.frequency.setValueAtTime(520, t0)
        osc.frequency.exponentialRampToValueAtTime(780, t0 + 0.09)
        gain.gain.setValueAtTime(0.0001, t0)
        gain.gain.exponentialRampToValueAtTime(0.18, t0 + 0.01)
        gain.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.14)
        osc.start(t0)
        osc.stop(t0 + 0.16)
      } else {
        // Two-note receive ping
        osc.frequency.setValueAtTime(660, t0)
        osc.frequency.setValueAtTime(880, t0 + 0.09)
        gain.gain.setValueAtTime(0.0001, t0)
        gain.gain.exponentialRampToValueAtTime(0.22, t0 + 0.01)
        gain.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.22)
        osc.start(t0)
        osc.stop(t0 + 0.24)
      }
    } catch { /* ignore */ }
  }, [soundEnabled])

  const bg = isDarkMode ? 'bg-[#0f0f0f]' : 'bg-white'
  const bgCard = isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'
  const border = isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'
  const text = isDarkMode ? 'text-white' : 'text-gray-900'
  const textMuted = isDarkMode ? 'text-gray-500' : 'text-gray-400'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-600'
  const hoverBg = isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'

  // Persist open state + set CSS variable for content push
  useEffect(() => {
    try { localStorage.setItem('chat-panel-open', isOpen ? 'true' : 'false') } catch {}
    document.documentElement.style.setProperty('--chat-panel-width', isOpen ? `${panelWidth}px` : '0px')
    return () => document.documentElement.style.setProperty('--chat-panel-width', '0px')
  }, [isOpen, panelWidth])

  // Load conversations when panel opens
  useEffect(() => {
    if (isOpen && user) {
      loadConversations()
    }
  }, [isOpen, user])

  // Poll unread count every 30s when panel is closed
  useEffect(() => {
    if (!user) return
    const fetchUnread = async () => {
      try {
        const data = await chatGetUnread()
        setTotalUnread(data.unread || 0)
      } catch {}
    }
    fetchUnread()
    const interval = setInterval(fetchUnread, 30000)
    return () => clearInterval(interval)
  }, [user])

  // Listen for SSE chat events
  useEffect(() => {
    const handleChatEvent = (e) => {
      const data = e.detail
      if (data.type === 'chat_message') {
        const msg = data.message
        // Play receive sound (skip our own echoed messages and muted conversations)
        const conv = conversations.find(c => c.id === data.conversation_id)
        const isOwnMsg = msg?.sender_id === user?.id
        if (!isOwnMsg && !conv?.is_muted) {
          playChatSound('receive')
        }
        // If this conversation is open, add the message
        if (activeConversation && data.conversation_id === activeConversation.id) {
          setMessages(prev => [...prev, msg])
          // Mark as read since we're looking at it
          chatMarkRead(data.conversation_id).catch(() => {})
          setTimeout(() => scrollToBottom(), 50)
        } else {
          // Increment unread
          setTotalUnread(prev => prev + 1)
        }
        // Update conversation list preview
        setConversations(prev => prev.map(c =>
          c.id === data.conversation_id
            ? { ...c, last_message_preview: msg.content || msg.file_name || 'Attachment',
                last_message_sender: msg.sender_name, last_message_at: msg.created_at,
                unread_count: activeConversation?.id === data.conversation_id ? 0 : (c.unread_count || 0) + 1 }
            : c
        ).sort((a, b) => new Date(b.last_message_at || 0) - new Date(a.last_message_at || 0)))
      }
      if (data.type === 'chat_message_edited') {
        if (activeConversation && data.conversation_id === activeConversation.id) {
          setMessages(prev => prev.map(m => m.id === data.message_id
            ? { ...m, content: data.content, edited_at: new Date().toISOString() }
            : m))
        }
      }
      if (data.type === 'chat_message_deleted') {
        if (activeConversation && data.conversation_id === activeConversation.id) {
          setMessages(prev => prev.map(m => m.id === data.message_id
            ? { ...m, deleted_at: new Date().toISOString(), content: null, file_name: null, reactions: [] }
            : m))
        }
      }
      if (data.type === 'chat_reaction') {
        if (activeConversation && data.conversation_id === activeConversation.id) {
          setMessages(prev => prev.map(m => m.id === data.message_id
            ? { ...m, reactions: data.reactions || [] }
            : m))
        }
      }
      if (data.type === 'chat_typing') {
        // Ignore our own typing echo
        if (data.user_id === user?.id) return
        setTypingUsers(prev => ({ ...prev, [data.conversation_id]: { name: data.user_name, at: Date.now() } }))
        // Clear after 4s
        setTimeout(() => {
          setTypingUsers(prev => {
            const entry = prev[data.conversation_id]
            if (entry && Date.now() - entry.at >= 3500) {
              const next = { ...prev }
              delete next[data.conversation_id]
              return next
            }
            return prev
          })
        }, 4000)
      }
    }
    window.addEventListener('chat-event', handleChatEvent)
    return () => window.removeEventListener('chat-event', handleChatEvent)
  }, [activeConversation, user, conversations, playChatSound])

  // Handle paste for screenshots
  useEffect(() => {
    if (!isOpen || view !== 'conversation') return
    const handlePaste = (e) => {
      const items = e.clipboardData?.items
      if (!items) return
      for (const item of items) {
        if (item.type.startsWith('image/')) {
          e.preventDefault()
          const file = item.getAsFile()
          if (file) {
            const named = new File([file], `screenshot-${Date.now()}.png`, { type: file.type })
            setPendingFile(named)
          }
          return
        }
      }
    }
    window.addEventListener('paste', handlePaste)
    return () => window.removeEventListener('paste', handlePaste)
  }, [isOpen, view])

  const scrollToBottom = useCallback(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [])

  const loadConversations = async () => {
    setLoading(true)
    try {
      const data = await chatGetConversations()
      setConversations(data.conversations || [])
      // Compute total unread
      const total = (data.conversations || []).reduce((sum, c) => sum + (c.unread_count || 0), 0)
      setTotalUnread(total)
    } catch {
      toast.error('Failed to load conversations')
    } finally {
      setLoading(false)
    }
  }

  const openConversation = async (conv) => {
    setActiveConversation(conv)
    setView('conversation')
    setMessagesLoading(true)
    setMessages([])
    setHasMore(true)
    try {
      const data = await chatGetMessages(conv.id)
      setMessages(data.messages || [])
      setHasMore((data.messages || []).length >= 50)
      // Mark as read
      await chatMarkRead(conv.id)
      setConversations(prev => prev.map(c => c.id === conv.id ? { ...c, unread_count: 0 } : c))
      setTotalUnread(prev => Math.max(0, prev - (conv.unread_count || 0)))
      setTimeout(() => scrollToBottom(), 100)
    } catch {
      toast.error('Failed to load messages')
    } finally {
      setMessagesLoading(false)
    }
  }

  const loadMoreMessages = async () => {
    if (!hasMore || messagesLoading || messages.length === 0) return
    const firstMsg = messages[0]
    setMessagesLoading(true)
    try {
      const data = await chatGetMessages(activeConversation.id, firstMsg.id)
      const older = data.messages || []
      if (older.length < 50) setHasMore(false)
      setMessages(prev => [...older, ...prev])
    } catch {} finally { setMessagesLoading(false) }
  }

  const handleSend = async () => {
    const content = messageInput.trim()
    if (!content || !activeConversation) return
    setMessageInput('')
    // Clear our own typing indicator immediately on send
    setTypingUsers(prev => {
      if (!prev[activeConversation.id]) return prev
      const next = { ...prev }; delete next[activeConversation.id]; return next
    })
    lastTypingSentRef.current = 0
    try {
      const msg = await chatSendMessage(activeConversation.id, content)
      setMessages(prev => [...prev, msg])
      playChatSound('send')
      // Update conversation list
      setConversations(prev => prev.map(c =>
        c.id === activeConversation.id
          ? { ...c, last_message_preview: content, last_message_sender: msg.sender_name, last_message_at: msg.created_at }
          : c
      ).sort((a, b) => new Date(b.last_message_at || 0) - new Date(a.last_message_at || 0)))
      setTimeout(() => scrollToBottom(), 50)
    } catch {
      toast.error('Failed to send message')
      setMessageInput(content) // Restore on failure
    }
  }

  const handleFileSelect = (e) => {
    const file = e.target.files?.[0]
    if (file) setPendingFile(file)
    e.target.value = ''
  }

  const handleFileUpload = async () => {
    if (!pendingFile || !activeConversation) return
    setUploading(true)
    setUploadProgress(0)
    try {
      const msg = await chatUploadFile(activeConversation.id, pendingFile, fileCaption, {
        onProgress: (pct) => setUploadProgress(pct),
      })
      setMessages(prev => [...prev, msg])
      playChatSound('send')
      setPendingFile(null)
      setFileCaption('')
      setTimeout(() => scrollToBottom(), 50)
    } catch {
      toast.error('Failed to upload file')
    } finally {
      setUploading(false)
      setUploadProgress(0)
    }
  }

  const handleToggleReaction = async (messageId, emoji) => {
    try {
      const res = await chatToggleReaction(messageId, emoji)
      setMessages(prev => prev.map(m => m.id === messageId ? { ...m, reactions: res.reactions || [] } : m))
    } catch { /* silent */ }
    setReactionPickerFor(null)
  }

  const handleSearch = async (q) => {
    setSearchQuery(q)
    if (!q || q.trim().length < 2) { setSearchResults([]); return }
    setSearchLoading(true)
    try {
      const data = await chatSearch(q.trim())
      setSearchResults(data.results || [])
    } catch {
      setSearchResults([])
    } finally {
      setSearchLoading(false)
    }
  }

  const openSearchResult = async (result) => {
    let conv = conversations.find(c => c.id === result.conversation_id)
    if (!conv) {
      await loadConversations()
      conv = conversations.find(c => c.id === result.conversation_id)
    }
    if (conv) {
      openConversation(conv)
      setSearchQuery('')
      setSearchResults([])
    }
  }

  const handleDownload = async (msg) => {
    try {
      const response = await fetch(`/api/chat/messages/${msg.id}/download`, { credentials: 'include' })
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = msg.file_name || 'download'
      a.click()
      URL.revokeObjectURL(url)
    } catch {
      toast.error('Download failed')
    }
  }

  const handleTyping = () => {
    if (!activeConversation) return
    const now = Date.now()
    if (now - lastTypingSentRef.current < 3000) return
    lastTypingSentRef.current = now
    chatSendTyping(activeConversation.id).catch(() => {})
  }

  const handleEditMsg = async (msgId) => {
    if (!editContent.trim()) return
    try {
      await chatEditMessage(msgId, editContent.trim())
      setMessages(prev => prev.map(m => m.id === msgId ? { ...m, content: editContent.trim(), edited_at: new Date().toISOString() } : m))
      setEditingMessage(null)
      setEditContent('')
    } catch { toast.error('Failed to edit') }
  }

  const handleDeleteMsg = async (msgId) => {
    try {
      await chatDeleteMessage(msgId)
      setMessages(prev => prev.map(m => m.id === msgId ? { ...m, deleted_at: new Date().toISOString(), content: null } : m))
    } catch { toast.error('Failed to delete') }
    setContextMenu(null)
  }

  const handleNewDM = async (otherUserId) => {
    try {
      const result = await chatCreateDM(otherUserId)
      await loadConversations()
      const conv = conversations.find(c => c.id === result.id) || { id: result.id, type: 'direct', display_name: users.find(u => u.id === otherUserId)?.name || 'DM' }
      openConversation(conv)
    } catch { toast.error('Failed to create DM') }
  }

  const handleCreateChannel = async () => {
    if (!newChannelName.trim()) return
    try {
      const result = await chatCreateChannel(newChannelName.trim())
      setNewChannelName('')
      await loadConversations()
      openConversation({ id: result.id, type: 'channel', display_name: result.name })
    } catch { toast.error('Failed to create channel') }
  }

  const handleToggleMute = async () => {
    if (!activeConversation) return
    try {
      const result = await chatToggleMute(activeConversation.id)
      setActiveConversation(prev => ({ ...prev, is_muted: result.is_muted }))
      setConversations(prev => prev.map(c => c.id === activeConversation.id ? { ...c, is_muted: result.is_muted } : c))
      toast.success(result.is_muted ? 'Muted' : 'Unmuted')
    } catch {}
  }

  const loadUsers = async () => {
    try {
      const data = await chatGetUsers()
      setUsers(data.users || [])
    } catch {}
  }

  const openNewDM = () => {
    loadUsers()
    setView('new-dm')
    setUserSearch('')
  }

  const goBack = () => {
    setView('list')
    setActiveConversation(null)
    setMessages([])
    setContextMenu(null)
    setEditingMessage(null)
    setPendingFile(null)
    loadConversations()
  }

  const typingText = activeConversation && typingUsers[activeConversation.id]
    ? `${typingUsers[activeConversation.id].name} is typing...`
    : null

  const filteredUsers = users.filter(u =>
    u.id !== user?.id && (
      u.name.toLowerCase().includes(userSearch.toLowerCase()) ||
      u.email.toLowerCase().includes(userSearch.toLowerCase())
    )
  )

  // Sort filtered users: online first, then idle, then offline
  const sortedFilteredUsers = [...filteredUsers].sort((a, b) => {
    const order = { online: 0, idle: 1, offline: 2 }
    return (order[a.status] ?? 2) - (order[b.status] ?? 2)
  })
  const onlineUsers = sortedFilteredUsers.filter(u => u.status === 'online' || u.status === 'idle')
  const offlineUsers = sortedFilteredUsers.filter(u => u.status === 'offline' || (!u.status))

  if (!user) return null

  // Floating button when closed
  if (!isOpen) {
    return (
      <button
        onClick={() => setIsOpen(true)}
        className="fixed top-4 right-6 z-50 p-2.5 rounded-full bg-teal-500 text-white shadow-lg hover:bg-teal-600 transition-all hover:scale-105"
        title="Open Chat"
      >
        <FiMessageSquare size={18} />
        {totalUnread > 0 && (
          <span className="absolute -top-1 -right-1 min-w-[20px] h-5 flex items-center justify-center text-[11px] font-bold bg-red-500 text-white rounded-full px-1">
            {totalUnread > 99 ? '99+' : totalUnread}
          </span>
        )}
      </button>
    )
  }

  return (
    <div
      className={`fixed top-0 right-0 h-full z-50 flex flex-col border-l shadow-2xl ${bg} ${border}`}
      style={{ width: panelWidth }}
    >
      {/* === CONVERSATION LIST VIEW === */}
      {view === 'list' && (
        <>
          {/* Header */}
          <div className={`flex items-center justify-between px-4 py-3 border-b ${border}`}>
            <div className="flex items-center gap-2">
              <FiMessageSquare className="text-teal-500" size={20} />
              <h2 className={`text-base font-semibold ${text}`}>Chat</h2>
              {totalUnread > 0 && (
                <span className="min-w-[20px] h-5 flex items-center justify-center text-[11px] font-bold bg-teal-500 text-white rounded-full px-1">
                  {totalUnread}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1">
              <button
                onClick={() => setSoundEnabled(s => !s)}
                className={`p-1.5 rounded-lg ${hoverBg} ${textSecondary}`}
                title={soundEnabled ? 'Mute chat sounds' : 'Enable chat sounds'}
              >
                {soundEnabled ? <FiVolume2 size={16} /> : <FiVolumeX size={16} />}
              </button>
              <button onClick={openNewDM} className={`p-1.5 rounded-lg ${hoverBg} ${textSecondary}`} title="New message">
                <FiPlus size={18} />
              </button>
              <button onClick={() => setIsOpen(false)} className={`p-1.5 rounded-lg ${hoverBg} ${textSecondary}`} title="Close chat">
                <FiX size={18} />
              </button>
            </div>
          </div>

          {/* Search */}
          <div className={`px-3 py-2 border-b ${border}`}>
            <div className="relative">
              <FiSearch size={14} className={`absolute left-3 top-1/2 -translate-y-1/2 ${textMuted}`} />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => handleSearch(e.target.value)}
                placeholder="Search messages..."
                className={`w-full pl-9 pr-8 py-1.5 text-sm rounded-lg border ${border} ${bgCard} ${text} focus:outline-none focus:ring-1 focus:ring-teal-500/50`}
              />
              {searchQuery && (
                <button
                  onClick={() => { setSearchQuery(''); setSearchResults([]) }}
                  className={`absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded ${textMuted} ${hoverBg}`}
                  title="Clear search"
                ><FiX size={12} /></button>
              )}
            </div>
          </div>

          {/* Conversations or Search Results */}
          <div className="flex-1 overflow-y-auto">
            {searchQuery && searchQuery.trim().length >= 2 ? (
              searchLoading ? (
                <div className={`text-center py-8 ${textMuted} text-sm`}>Searching...</div>
              ) : searchResults.length === 0 ? (
                <div className={`text-center py-8 ${textMuted} text-sm`}>No results found</div>
              ) : (
                <div>
                  <div className={`px-3 pt-2 pb-1 text-[11px] uppercase tracking-wider ${textMuted}`}>
                    {searchResults.length} result{searchResults.length === 1 ? '' : 's'}
                  </div>
                  {searchResults.map(r => (
                    <button
                      key={r.id}
                      onClick={() => openSearchResult(r)}
                      className={`w-full flex flex-col gap-0.5 px-3 py-2 text-left transition-colors ${hoverBg} border-b ${border}`}
                    >
                      <div className="flex items-center justify-between">
                        <span className={`text-xs font-semibold ${text}`}>{r.conversation_label || 'Conversation'}</span>
                        <span className={`text-[10px] ${textMuted}`}>{timeAgo(r.created_at)}</span>
                      </div>
                      <div className={`text-xs ${textMuted}`}>
                        <span className={textSecondary}>{r.sender_name?.split(' ')[0]}: </span>
                        {r.content?.length > 100 ? r.content.slice(0, 100) + '…' : r.content}
                      </div>
                    </button>
                  ))}
                </div>
              )
            ) : loading ? (
              <div className={`flex items-center justify-center py-12 ${textMuted}`}>
                <span className="text-sm">Loading...</span>
              </div>
            ) : conversations.length === 0 ? (
              <div className={`text-center py-12 ${textMuted}`}>
                <FiMessageSquare size={32} className="mx-auto mb-2 opacity-30" />
                <p className="text-sm">No conversations yet</p>
                <button onClick={openNewDM} className="text-teal-500 text-sm mt-1 hover:underline">Start a conversation</button>
              </div>
            ) : (
              <>
                {/* Channels section */}
                {conversations.filter(c => c.type === 'channel').length > 0 && (
                  <div className="px-3 pt-3 pb-1">
                    <div className="flex items-center justify-between mb-1">
                      <span className={`text-[11px] font-semibold uppercase tracking-wider ${textMuted}`}>Channels</span>
                      <button
                        onClick={() => { setView('new-channel'); setNewChannelName('') }}
                        className={`p-0.5 rounded ${hoverBg} ${textMuted}`}
                        title="New channel"
                      >
                        <FiPlus size={14} />
                      </button>
                    </div>
                  </div>
                )}
                {conversations.filter(c => c.type === 'channel').map(conv => (
                  <button
                    key={conv.id}
                    onClick={() => openConversation(conv)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 text-left transition-colors ${hoverBg}`}
                  >
                    <div className="w-8 h-8 rounded-lg bg-teal-500/10 flex items-center justify-center flex-shrink-0">
                      <FiHash className="text-teal-500" size={16} />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center justify-between">
                        <span className={`text-sm font-medium truncate ${text}`}>{conv.display_name || conv.name}</span>
                        <span className={`text-[10px] flex-shrink-0 ${textMuted}`}>{timeAgo(conv.last_message_at)}</span>
                      </div>
                      {conv.last_message_preview && (
                        <p className={`text-xs truncate mt-0.5 ${textMuted}`}>
                          {conv.last_message_sender && <span className={textSecondary}>{conv.last_message_sender.split(' ')[0]}: </span>}
                          {conv.last_message_preview}
                        </p>
                      )}
                    </div>
                    {(conv.unread_count || 0) > 0 && !conv.is_muted && (
                      <span className="min-w-[20px] h-5 flex items-center justify-center text-[11px] font-bold bg-teal-500 text-white rounded-full px-1 flex-shrink-0">
                        {conv.unread_count}
                      </span>
                    )}
                    {conv.is_muted && <FiVolumeX size={12} className={textMuted} />}
                  </button>
                ))}

                {/* DMs section — always shown */}
                <div className="px-3 pt-3 pb-1">
                  <div className="flex items-center justify-between mb-1">
                    <span className={`text-[11px] font-semibold uppercase tracking-wider ${textMuted}`}>Direct Messages</span>
                    <button onClick={openNewDM} className={`p-0.5 rounded ${hoverBg} ${textMuted} hover:text-teal-500`} title="New direct message">
                      <FiPlus size={14} />
                    </button>
                  </div>
                </div>
                {conversations.filter(c => c.type === 'direct').length === 0 ? (
                  <button
                    onClick={openNewDM}
                    className={`w-full flex items-center gap-3 px-4 py-3 text-left ${hoverBg}`}
                  >
                    <div className="w-8 h-8 rounded-full bg-teal-500/10 flex items-center justify-center flex-shrink-0">
                      <FiUsers className="text-teal-500" size={14} />
                    </div>
                    <div>
                      <div className={`text-sm font-medium text-teal-500`}>Send a direct message</div>
                      <div className={`text-xs ${textMuted}`}>Click to message a team member</div>
                    </div>
                  </button>
                ) : (
                  conversations.filter(c => c.type === 'direct').map(conv => (
                  <button
                    key={conv.id}
                    onClick={() => openConversation(conv)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 text-left transition-colors ${hoverBg}`}
                  >
                    <div className="w-8 h-8 rounded-full bg-gradient-to-br from-teal-500/20 to-blue-500/20 flex items-center justify-center flex-shrink-0 text-sm font-semibold text-teal-400">
                      {(conv.display_name || '?')[0]}
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center justify-between">
                        <span className={`text-sm font-medium truncate ${text}`}>{conv.display_name}</span>
                        <span className={`text-[10px] flex-shrink-0 ${textMuted}`}>{timeAgo(conv.last_message_at)}</span>
                      </div>
                      {conv.last_message_preview && (
                        <p className={`text-xs truncate mt-0.5 ${textMuted}`}>{conv.last_message_preview}</p>
                      )}
                    </div>
                    {(conv.unread_count || 0) > 0 && !conv.is_muted && (
                      <span className="min-w-[20px] h-5 flex items-center justify-center text-[11px] font-bold bg-teal-500 text-white rounded-full px-1 flex-shrink-0">
                        {conv.unread_count}
                      </span>
                    )}
                  </button>
                ))
                )}
              </>
            )}
          </div>
        </>
      )}

      {/* === NEW DM VIEW === */}
      {view === 'new-dm' && (
        <>
          <div className={`flex items-center gap-2 px-4 py-3 border-b ${border}`}>
            <button onClick={goBack} className={`p-1.5 rounded-lg ${hoverBg} ${textSecondary}`}><FiArrowLeft size={18} /></button>
            <h2 className={`text-sm font-semibold ${text}`}>New Direct Message</h2>
          </div>
          <div className={`px-3 py-2 border-b ${border}`}>
            <p className={`text-xs ${textMuted} mb-2`}>Select a user to start a private conversation</p>
            <div className="relative">
              <FiSearch size={14} className={`absolute left-3 top-1/2 -translate-y-1/2 ${textMuted}`} />
              <input
                type="text"
                value={userSearch}
                onChange={(e) => setUserSearch(e.target.value)}
                placeholder="Search by name or email..."
                autoFocus
                className={`w-full pl-9 pr-3 py-2 text-sm rounded-lg border ${border} ${bg} ${text} focus:outline-none focus:ring-1 focus:ring-teal-500/50`}
              />
            </div>
          </div>
          <div className="flex-1 overflow-y-auto">
            {sortedFilteredUsers.length === 0 && (
              <div className={`text-center py-8 ${textMuted}`}>
                <FiUsers size={24} className="mx-auto mb-2 opacity-30" />
                <p className="text-sm">{userSearch ? 'No users matching search' : 'No other users found'}</p>
              </div>
            )}
            {onlineUsers.length > 0 && (
              <div className="px-3 pt-3 pb-1">
                <span className={`text-[11px] font-semibold uppercase tracking-wider ${textMuted}`}>
                  Online — {onlineUsers.length}
                </span>
              </div>
            )}
            {onlineUsers.map(u => (
              <button
                key={u.id}
                onClick={() => handleNewDM(u.id)}
                className={`w-full flex items-center gap-3 px-4 py-2.5 text-left ${hoverBg}`}
              >
                <div className="relative">
                  <div className="w-8 h-8 rounded-full bg-gradient-to-br from-teal-500/20 to-blue-500/20 flex items-center justify-center text-sm font-semibold text-teal-400">
                    {u.name[0]}
                  </div>
                  <span className="absolute -bottom-0.5 -right-0.5 w-3 h-3 rounded-full border-2"
                    style={{ borderColor: isDarkMode ? '#0f0f0f' : '#fff', backgroundColor: STATUS_COLORS[u.status] || STATUS_COLORS.offline }} />
                </div>
                <div className="flex-1 min-w-0">
                  <div className={`text-sm font-medium ${text}`}>{u.name}</div>
                  <div className={`text-xs ${textMuted}`}>{u.email}</div>
                </div>
                <span className={`text-[10px] px-1.5 py-0.5 rounded-full font-medium ${u.status === 'online' ? 'bg-green-500/10 text-green-500' : 'bg-yellow-500/10 text-yellow-500'}`}>
                  {u.status === 'online' ? 'Online' : 'Idle'}
                </span>
              </button>
            ))}
            {offlineUsers.length > 0 && (
              <div className="px-3 pt-3 pb-1">
                <span className={`text-[11px] font-semibold uppercase tracking-wider ${textMuted}`}>
                  Offline — {offlineUsers.length}
                </span>
              </div>
            )}
            {offlineUsers.map(u => (
              <button
                key={u.id}
                onClick={() => handleNewDM(u.id)}
                className={`w-full flex items-center gap-3 px-4 py-2.5 text-left ${hoverBg}`}
              >
                <div className="relative">
                  <div className="w-8 h-8 rounded-full bg-gradient-to-br from-teal-500/20 to-blue-500/20 flex items-center justify-center text-sm font-semibold text-teal-400 opacity-50">
                    {u.name[0]}
                  </div>
                  <span className="absolute -bottom-0.5 -right-0.5 w-3 h-3 rounded-full border-2"
                    style={{ borderColor: isDarkMode ? '#0f0f0f' : '#fff', backgroundColor: STATUS_COLORS.offline }} />
                </div>
                <div className="flex-1 min-w-0">
                  <div className={`text-sm font-medium ${text} opacity-60`}>{u.name}</div>
                  <div className={`text-xs ${textMuted}`}>{u.email}</div>
                </div>
              </button>
            ))}
          </div>
        </>
      )}

      {/* === NEW CHANNEL VIEW === */}
      {view === 'new-channel' && (
        <>
          <div className={`flex items-center gap-2 px-4 py-3 border-b ${border}`}>
            <button onClick={goBack} className={`p-1.5 rounded-lg ${hoverBg} ${textSecondary}`}><FiArrowLeft size={18} /></button>
            <h2 className={`text-sm font-semibold ${text}`}>New Channel</h2>
          </div>
          <div className="p-4 space-y-3">
            <input
              type="text"
              value={newChannelName}
              onChange={(e) => setNewChannelName(e.target.value)}
              placeholder="Channel name..."
              autoFocus
              maxLength={100}
              className={`w-full px-3 py-2 text-sm rounded-lg border ${border} ${bg} ${text} focus:outline-none focus:ring-1 focus:ring-teal-500/50`}
            />
            <button
              onClick={handleCreateChannel}
              disabled={!newChannelName.trim()}
              className="w-full px-4 py-2 text-sm rounded-lg bg-teal-500 text-white hover:bg-teal-600 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Create Channel
            </button>
          </div>
        </>
      )}

      {/* === CONVERSATION VIEW === */}
      {view === 'conversation' && activeConversation && (
        <>
          {/* Conversation header */}
          <div className={`flex items-center justify-between px-3 py-2.5 border-b ${border}`}>
            <div className="flex items-center gap-2 min-w-0">
              <button onClick={goBack} className={`p-1 rounded-lg ${hoverBg} ${textSecondary} flex-shrink-0`}>
                <FiArrowLeft size={18} />
              </button>
              {activeConversation.type === 'channel' ? (
                <FiHash className="text-teal-500 flex-shrink-0" size={18} />
              ) : (
                <div className="w-7 h-7 rounded-full bg-gradient-to-br from-teal-500/20 to-blue-500/20 flex items-center justify-center text-xs font-semibold text-teal-400 flex-shrink-0">
                  {(activeConversation.display_name || '?')[0]}
                </div>
              )}
              <div className="min-w-0">
                <div className={`text-sm font-semibold truncate ${text}`}>{activeConversation.display_name || activeConversation.name}</div>
                {typingText && <div className="text-[11px] text-teal-400 truncate">{typingText}</div>}
              </div>
            </div>
            <div className="flex items-center gap-0.5 flex-shrink-0">
              <button onClick={handleToggleMute} className={`p-1.5 rounded-lg ${hoverBg} ${textMuted}`}
                title={activeConversation.is_muted ? 'Unmute' : 'Mute'}>
                {activeConversation.is_muted ? <FiVolumeX size={15} /> : <FiVolume2 size={15} />}
              </button>
            </div>
          </div>

          {/* Messages */}
          <div
            ref={messagesContainerRef}
            className="flex-1 overflow-y-auto px-3 py-2 space-y-0.5"
            onClick={() => setContextMenu(null)}
          >
            {hasMore && messages.length > 0 && (
              <button onClick={loadMoreMessages} className={`w-full text-center py-2 text-xs ${textMuted} ${hoverBg} rounded`}>
                {messagesLoading ? 'Loading...' : 'Load older messages'}
              </button>
            )}
            {messagesLoading && messages.length === 0 && (
              <div className={`flex items-center justify-center py-12 ${textMuted}`}><span className="text-sm">Loading messages...</span></div>
            )}
            {!messagesLoading && messages.length === 0 && (
              <div className={`text-center py-12 ${textMuted}`}>
                <FiMessageSquare size={28} className="mx-auto mb-2 opacity-20" />
                <p className="text-sm">No messages yet. Say hello!</p>
              </div>
            )}
            {messages.map((msg, idx) => {
              const isOwn = msg.sender_id === user?.id
              const prevMsg = messages[idx - 1]
              const showDateSep = !prevMsg || formatDateSep(msg.created_at) !== formatDateSep(prevMsg?.created_at)
              const showSender = !prevMsg || prevMsg.sender_id !== msg.sender_id || showDateSep ||
                (new Date(msg.created_at) - new Date(prevMsg.created_at)) > 300000
              const isDeleted = msg.deleted_at

              return (
                <div key={msg.id}>
                  {showDateSep && (
                    <div className="flex items-center gap-2 my-3">
                      <div className={`flex-1 h-px ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} />
                      <span className={`text-[10px] font-medium ${textMuted}`}>{formatDateSep(msg.created_at)}</span>
                      <div className={`flex-1 h-px ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} />
                    </div>
                  )}
                  <div
                    className={`group relative py-1 px-2 rounded-lg ${hoverBg} transition-colors`}
                    onContextMenu={(e) => {
                      if (isOwn && !isDeleted) {
                        e.preventDefault()
                        setContextMenu({ msgId: msg.id, x: e.clientX, y: e.clientY, content: msg.content })
                      }
                    }}
                  >
                    {showSender && !isDeleted && (
                      <div className="flex items-center gap-2 mt-1">
                        <span className={`text-xs font-semibold ${isOwn ? 'text-teal-400' : (isDarkMode ? 'text-blue-400' : 'text-blue-600')}`}>
                          {isOwn ? 'You' : msg.sender_name}
                        </span>
                        <span className={`text-[10px] ${textMuted}`}>{formatTime(msg.created_at)}</span>
                        {msg.edited_at && <span className={`text-[10px] ${textMuted}`}>(edited)</span>}
                      </div>
                    )}
                    {isDeleted ? (
                      <p className={`text-xs italic ${textMuted}`}>Message deleted</p>
                    ) : editingMessage === msg.id ? (
                      <div className="flex items-center gap-2 mt-1">
                        <input
                          value={editContent}
                          onChange={(e) => setEditContent(e.target.value)}
                          onKeyDown={(e) => { if (e.key === 'Enter') handleEditMsg(msg.id); if (e.key === 'Escape') setEditingMessage(null) }}
                          autoFocus
                          className={`flex-1 px-2 py-1 text-sm rounded border ${border} ${bg} ${text} focus:outline-none focus:ring-1 focus:ring-teal-500/50`}
                        />
                        <button onClick={() => handleEditMsg(msg.id)} className="text-teal-500"><FiCheck size={16} /></button>
                        <button onClick={() => setEditingMessage(null)} className={textMuted}><FiX size={16} /></button>
                      </div>
                    ) : (
                      <>
                        {/* Text content (only when no attachment, otherwise rendered inside the file card) */}
                        {msg.content && msg.message_type === 'text' && (
                          <p className={`text-sm ${text} break-words whitespace-pre-wrap`}>
                            {renderMessageContent(msg.content, isDarkMode)}
                          </p>
                        )}
                        {/* File/image attachment */}
                        {(msg.message_type === 'image' || msg.message_type === 'file') && msg.file_name && (
                          <div className={`mt-1 inline-flex flex-col gap-1 px-3 py-2 rounded-lg border ${border} ${bgCard} max-w-full`}>
                            {msg.message_type === 'image' ? (
                              <div className="space-y-1">
                                <img
                                  src={`/api/chat/messages/${msg.id}/download`}
                                  alt={msg.file_name}
                                  className="max-w-[240px] max-h-[200px] rounded-md cursor-pointer object-cover"
                                  onClick={() => window.open(`/api/chat/messages/${msg.id}/download`, '_blank')}
                                  loading="lazy"
                                />
                                <div className="flex items-center gap-2">
                                  <span className={`text-[11px] truncate ${textMuted}`}>{msg.file_name}</span>
                                  <span className={`text-[10px] ${textMuted}`}>{formatFileSize(msg.file_size)}</span>
                                </div>
                              </div>
                            ) : (
                              <div className="flex items-center gap-2">
                                <FiFile size={16} className="text-teal-500 flex-shrink-0" />
                                <div className="min-w-0">
                                  <div className={`text-sm truncate ${text}`}>{msg.file_name}</div>
                                  <div className={`text-[10px] ${textMuted}`}>{formatFileSize(msg.file_size)}</div>
                                </div>
                                <button onClick={() => handleDownload(msg)} className="p-1 rounded hover:bg-teal-500/10 text-teal-500 flex-shrink-0">
                                  <FiDownload size={14} />
                                </button>
                              </div>
                            )}
                            {msg.content && (
                              <p className={`text-xs ${text} break-words whitespace-pre-wrap mt-0.5`}>
                                {renderMessageContent(msg.content, isDarkMode)}
                              </p>
                            )}
                          </div>
                        )}
                        {/* Reactions row */}
                        {Array.isArray(msg.reactions) && msg.reactions.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-1">
                            {msg.reactions.map(r => {
                              const youReacted = Array.isArray(r.user_ids) && r.user_ids.includes(user?.id)
                              return (
                                <button
                                  key={r.emoji}
                                  onClick={() => handleToggleReaction(msg.id, r.emoji)}
                                  className={`inline-flex items-center gap-1 px-1.5 py-0.5 text-[11px] rounded-full border transition-colors ${
                                    youReacted
                                      ? (isDarkMode ? 'bg-teal-500/20 border-teal-500/40 text-teal-200' : 'bg-teal-100 border-teal-300 text-teal-700')
                                      : (isDarkMode ? 'bg-[#1a1a1a] border-[#333] text-gray-300 hover:bg-[#2a2a2a]' : 'bg-white border-gray-200 text-gray-600 hover:bg-gray-50')
                                  }`}
                                  title={youReacted ? 'Remove your reaction' : 'Add reaction'}
                                >
                                  <span>{r.emoji}</span>
                                  <span>{r.count}</span>
                                </button>
                              )
                            })}
                          </div>
                        )}
                      </>
                    )}
                    {/* Hover actions */}
                    {!isDeleted && editingMessage !== msg.id && (
                      <div className="absolute right-1 top-0 hidden group-hover:flex items-center gap-0.5">
                        <div className="relative">
                          <button
                            onClick={() => setReactionPickerFor(reactionPickerFor === msg.id ? null : msg.id)}
                            className={`p-1 rounded ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#333]' : 'bg-gray-100 hover:bg-gray-200'} ${textMuted}`}
                            title="Add reaction"
                          ><FiSmile size={12} /></button>
                          {reactionPickerFor === msg.id && (
                            <div className={`absolute right-0 top-6 z-30 flex items-center gap-0.5 p-1 rounded-lg shadow-lg border ${border} ${bgCard}`}>
                              {REACTION_EMOJIS.map(em => (
                                <button
                                  key={em}
                                  onClick={() => handleToggleReaction(msg.id, em)}
                                  className={`w-7 h-7 flex items-center justify-center text-base rounded ${hoverBg}`}
                                >{em}</button>
                              ))}
                            </div>
                          )}
                        </div>
                        {isOwn && msg.message_type === 'text' && (
                          <button
                            onClick={() => { setEditingMessage(msg.id); setEditContent(msg.content || '') }}
                            className={`p-1 rounded ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#333]' : 'bg-gray-100 hover:bg-gray-200'} ${textMuted}`}
                            title="Edit"
                          ><FiEdit2 size={12} /></button>
                        )}
                        {(isOwn || user?.is_admin) && (
                          <button
                            onClick={() => handleDeleteMsg(msg.id)}
                            className={`p-1 rounded ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-red-500/20' : 'bg-gray-100 hover:bg-red-50'} ${textMuted} hover:text-red-400`}
                            title={isOwn ? 'Delete' : 'Delete (admin)'}
                          ><FiTrash2 size={12} /></button>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              )
            })}
            <div ref={messagesEndRef} />
          </div>

          {/* File preview */}
          {pendingFile && (
            <div className={`px-3 py-2 border-t ${border} ${bgCard}`}>
              <div className="flex items-center gap-2">
                {pendingFile.type?.startsWith('image/') && (
                  <img
                    src={URL.createObjectURL(pendingFile)}
                    alt="preview"
                    className="w-16 h-16 rounded-lg object-cover"
                  />
                )}
                <div className="flex-1 min-w-0">
                  <div className={`text-sm truncate ${text}`}>{pendingFile.name}</div>
                  <div className={`text-[10px] ${textMuted}`}>{formatFileSize(pendingFile.size)}</div>
                  <input
                    value={fileCaption}
                    onChange={(e) => setFileCaption(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') handleFileUpload() }}
                    placeholder="Add a caption..."
                    className={`mt-1 w-full px-2 py-1 text-xs rounded border ${border} ${bg} ${text} focus:outline-none`}
                  />
                </div>
                <div className="flex flex-col gap-1 flex-shrink-0">
                  <button onClick={handleFileUpload} disabled={uploading} className="p-1.5 rounded-lg bg-teal-500 text-white hover:bg-teal-600 disabled:opacity-50">
                    {uploading ? <FiChevronDown size={14} className="animate-bounce" /> : <FiSend size={14} />}
                  </button>
                  <button onClick={() => { setPendingFile(null); setFileCaption('') }} disabled={uploading} className={`p-1.5 rounded-lg ${textMuted} ${hoverBg} disabled:opacity-50`}>
                    <FiX size={14} />
                  </button>
                </div>
              </div>
              {uploading && (
                <div className="mt-2">
                  <div className={`h-1.5 rounded-full overflow-hidden ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}>
                    <div
                      className="h-full bg-teal-500 transition-all duration-150"
                      style={{ width: `${uploadProgress}%` }}
                    />
                  </div>
                  <div className={`text-[10px] mt-0.5 text-right ${textMuted}`}>{uploadProgress}%</div>
                </div>
              )}
            </div>
          )}

          {/* Input */}
          <div className={`px-3 py-2 border-t ${border}`}>
            <div className={`flex items-end gap-2 rounded-lg border ${border} ${bgCard} p-1.5`}>
              <div className="flex items-center gap-0.5 flex-shrink-0">
                <button onClick={() => fileInputRef.current?.click()} className={`p-1.5 rounded ${hoverBg} ${textMuted}`} title="Attach file">
                  <FiPaperclip size={16} />
                </button>
                <button onClick={() => imageInputRef.current?.click()} className={`p-1.5 rounded ${hoverBg} ${textMuted}`} title="Share image">
                  <FiImage size={16} />
                </button>
              </div>
              <textarea
                ref={inputRef}
                value={messageInput}
                onChange={(e) => { setMessageInput(e.target.value); handleTyping() }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); handleSend() }
                }}
                placeholder="Type a message..."
                rows={1}
                className={`flex-1 text-sm resize-none bg-transparent ${text} placeholder:${textMuted} focus:outline-none max-h-20`}
                style={{ minHeight: '24px' }}
              />
              <button
                onClick={handleSend}
                disabled={!messageInput.trim()}
                className="p-1.5 rounded-lg bg-teal-500 text-white hover:bg-teal-600 disabled:opacity-30 disabled:cursor-not-allowed flex-shrink-0"
              >
                <FiSend size={16} />
              </button>
            </div>
            <input ref={fileInputRef} type="file" className="hidden" onChange={handleFileSelect} />
            <input ref={imageInputRef} type="file" accept="image/*" className="hidden" onChange={handleFileSelect} />
          </div>
        </>
      )}

      {/* Context menu */}
      {contextMenu && (
        <div
          className={`fixed z-[60] rounded-lg shadow-xl border ${border} ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'} py-1`}
          style={{ left: Math.min(contextMenu.x, window.innerWidth - 160), top: Math.min(contextMenu.y, window.innerHeight - 80) }}
        >
          <button
            onClick={() => { setEditingMessage(contextMenu.msgId); setEditContent(contextMenu.content || ''); setContextMenu(null) }}
            className={`flex items-center gap-2 w-full px-3 py-1.5 text-sm ${text} ${hoverBg}`}
          >
            <FiEdit2 size={14} /> Edit
          </button>
          <button
            onClick={() => handleDeleteMsg(contextMenu.msgId)}
            className={`flex items-center gap-2 w-full px-3 py-1.5 text-sm text-red-400 ${hoverBg}`}
          >
            <FiTrash2 size={14} /> Delete
          </button>
        </div>
      )}
    </div>
  )
})

export default ChatPanel
