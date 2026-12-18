import { useState, useEffect, useRef, useCallback, useMemo } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import {
  FiMessageSquare, FiPlus, FiSearch, FiHash, FiSend, FiEdit2, FiTrash2,
  FiChevronLeft, FiBookmark, FiCheckCircle, FiClock, FiUser, FiCornerDownRight,
  FiMoreVertical, FiAlertCircle, FiTarget, FiTool, FiFolder, FiX,
  FiMessageCircle, FiSmile, FiStar, FiBell, FiBellOff, FiPaperclip, FiDownload,
  FiTag, FiGlobe, FiFilter, FiChevronDown, FiCheckSquare
} from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getAnalystName, getAnalystMentionName } from '../../utils/analysts'
import { useAuth } from '../../contexts/AuthContext'
import { useConfirm } from '../../hooks/useConfirm'
import toast from 'react-hot-toast'
import api from '../../api/client'
import { invalidateBoardQueries } from './messageBoardCache.js'

function boardApiUrl(path, missionId) {
  if (!missionId) return path
  const [pathname, query = ''] = path.split('?')
  const params = new URLSearchParams(query)
  params.set('mission_id', String(missionId))
  return `${pathname}?${params.toString()}`
}

// Common emoji reactions
const EMOJI_OPTIONS = ['👍', '👎', '❤️', '🎉', '😄', '😢', '🔥', '👀', '🚀', '💯']

// Extended emoji grid for expanded picker (F6)
const EMOJI_GRID = [
  ['👍','👎','❤️','🎉','😄','😢','🔥','👀','🚀','💯'],
  ['🙌','🤝','💪','🧠','👏','✅','❌','⚠️','🔍','📌'],
  ['🐛','🔧','🛠️','📊','📝','🔒','🌐','💡','⭐','🎯'],
  ['😎','🤔','😮','🙄','😬','🤦','🤷','😤','🥳','😴'],
]

// Strip markdown syntax for plain-text preview (B6)
function stripMarkdown(text) {
  if (!text) return ''
  return text
    .replace(/```[\s\S]*?```/g, '[code]')
    .replace(/`[^`]+`/g, '[code]')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/@(\w+)/g, '@$1')
}

// TAG_COLORS for thread tag pills (F4)
const TAG_COLORS = ['#14B8A6','#3b82f6','#8b5cf6','#ef4444','#f59e0b','#10b981','#ec4899','#f97316']
function tagColor(tag) {
  let h = 0
  for (let i = 0; i < tag.length; i++) h = tag.charCodeAt(i) + ((h << 5) - h)
  return TAG_COLORS[Math.abs(h) % TAG_COLORS.length]
}

// Format file size for attachment display (F3)
function formatFileSize(bytes) {
  if (!bytes) return ''
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

// Format date for time separators
function formatDateSeparator(dateStr) {
  const date = new Date(dateStr)
  const today = new Date()
  const yesterday = new Date(today)
  yesterday.setDate(yesterday.getDate() - 1)
  
  if (date.toDateString() === today.toDateString()) return 'Today'
  if (date.toDateString() === yesterday.toDateString()) return 'Yesterday'
  return date.toLocaleDateString('en-US', { weekday: 'long', month: 'short', day: 'numeric' })
}

// Simple markdown-like rendering (bold, italic, code, links)
function renderContent(text) {
  if (!text) return ''
  // Escape HTML
  let html = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  // Code blocks ```code```
  html = html.replace(/```([\s\S]*?)```/g, '<pre class="bg-gray-800 text-gray-100 p-2 rounded text-xs my-1 overflow-x-auto">$1</pre>')
  // Inline code `code`
  html = html.replace(/`([^`]+)`/g, '<code class="bg-gray-700 text-teal-300 px-1 rounded text-xs">$1</code>')
  // Bold **text**
  html = html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
  // Italic *text*
  html = html.replace(/\*([^*]+)\*/g, '<em>$1</em>')
  // Links [text](url) - validate URL scheme to prevent javascript: injection
  html = html.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (match, text, url) => {
    if (/^https?:\/\/|^mailto:/i.test(url)) {
      return `<a href="${url}" target="_blank" rel="noopener" class="text-teal-400 hover:underline">${text}</a>`
    }
    return text
  })
  // @mentions
  html = html.replace(/@(\w+)/g, '<span class="text-teal-400 font-medium">@$1</span>')
  return html
}

// Channel icon mapping
const CHANNEL_ICONS = {
  general: FiMessageSquare,
  threat: FiAlertCircle,
  ioc: FiTarget,
  tools: FiTool,
  cases: FiFolder,
}

function getChannelIcon(icon) {
  const Icon = CHANNEL_ICONS[icon] || FiHash
  return Icon
}

function timeAgo(dateStr) {
  if (!dateStr) return ''
  const now = new Date()
  const date = new Date(dateStr)
  const secs = Math.floor((now - date) / 1000)
  if (secs < 60) return 'just now'
  const mins = Math.floor(secs / 60)
  if (mins < 60) return `${mins}m ago`
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return `${hrs}h ago`
  const days = Math.floor(hrs / 24)
  if (days < 30) return `${days}d ago`
  return date.toLocaleDateString()
}

function getInitials(firstName, lastName) {
  return `${(firstName || '')[0] || ''}${(lastName || '')[0] || ''}`.toUpperCase() || '?'
}

// Avatar color from name
function avatarColor(name) {
  const colors = ['#ef4444','#f59e0b','#10b981','#3b82f6','#8b5cf6','#ec4899','#06b6d4','#f97316']
  let hash = 0
  for (let i = 0; i < (name || '').length; i++) hash = name.charCodeAt(i) + ((hash << 5) - hash)
  return colors[Math.abs(hash) % colors.length]
}

// Icon options for channel picker
const ICON_OPTIONS = [
  { key: 'general', label: 'Chat', Icon: FiMessageSquare },
  { key: 'threat', label: 'Alert', Icon: FiAlertCircle },
  { key: 'ioc', label: 'Target', Icon: FiTarget },
  { key: 'tools', label: 'Tools', Icon: FiTool },
  { key: 'cases', label: 'Folder', Icon: FiFolder },
  { key: 'hash', label: 'Hash', Icon: FiHash },
]

// ============================================================================
// CHANNEL LIST SIDEBAR
// ============================================================================
function ChannelList({ channels, activeChannelId, onSelectChannel, onCreateChannel, onEditChannel, onDeleteChannel, isDarkMode, isAdmin, unreadCounts, missionId, missions, onScopeChange }) {
  const confirm = useConfirm()
  const [showCreate, setShowCreate] = useState(false)
  const [newName, setNewName] = useState('')
  const [newDesc, setNewDesc] = useState('')
  const [newIcon, setNewIcon] = useState('general')
  const [newColor, setNewColor] = useState('#14B8A6')  // B5: color picker in create form
  const [editingChannel, setEditingChannel] = useState(null)
  const [editName, setEditName] = useState('')
  const [editDesc, setEditDesc] = useState('')
  const [editIcon, setEditIcon] = useState('general')
  const [contextMenu, setContextMenu] = useState(null)
  const contextMenuRef = useRef(null)

  // Close context menu on outside click
  useEffect(() => {
    const handler = (e) => {
      if (contextMenuRef.current && !contextMenuRef.current.contains(e.target)) {
        setContextMenu(null)
      }
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  const handleCreate = () => {
    if (!newName.trim()) return
    onCreateChannel({ name: newName.trim(), description: newDesc.trim() || null, icon: newIcon, color: newColor })
    setNewName('')
    setNewDesc('')
    setNewIcon('general')
    setNewColor('#14B8A6')
    setShowCreate(false)
  }

  const handleStartEdit = (ch) => {
    setEditingChannel(ch.id)
    setEditName(ch.name)
    setEditDesc(ch.description || '')
    setEditIcon(ch.icon || 'general')
    setEditColor(ch.color || '#14B8A6')
    setContextMenu(null)
  }

  const [editColor, setEditColor] = useState('#14B8A6')

  const COLOR_OPTIONS = ['#14B8A6','#ef4444','#f59e0b','#10b981','#3b82f6','#8b5cf6','#ec4899','#06b6d4']

  const handleSaveEdit = () => {
    if (!editName.trim()) return
    onEditChannel(editingChannel, { name: editName.trim(), description: editDesc.trim() || null, icon: editIcon, color: editColor })
    setEditingChannel(null)
  }

  const handleDelete = async (ch) => {
    setContextMenu(null)
    if (await confirm({ title: 'Delete Channel', message: `Delete channel #${ch.name}? All threads and replies in this channel will be permanently removed.`, severity: 'danger', confirmLabel: 'Delete', typeToConfirm: ch.name })) {
      onDeleteChannel(ch.id)
    }
  }

  return (
    <div className={`w-56 lg:w-64 flex-shrink-0 flex flex-col ${isDarkMode ? 'bg-transparent border-r border-[#1a1a1a]/50' : 'bg-transparent border-r border-gray-200/50'}`}>
      <div className={`p-4 ${isDarkMode ? 'border-b border-[#30363d]/50' : 'border-b border-gray-200/50'}`}>
        <div className="flex items-center justify-between mb-1">
          <h2 className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Channels</h2>
          {isAdmin && (
            <button
              onClick={() => setShowCreate(!showCreate)}
              className="p-1.5 rounded-lg text-teal-400 hover:bg-teal-500/10 transition-colors"
              title="New Channel"
            >
              <FiPlus size={18} />
            </button>
          )}
        </div>
        <label className={`block mt-2 text-[10px] uppercase tracking-wider ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
          Board scope
          <select
            value={missionId || ''}
            onChange={event => onScopeChange(event.target.value)}
            className={`mt-1 w-full rounded-lg px-2 py-1.5 text-xs normal-case tracking-normal outline-none ${isDarkMode ? 'bg-[#161b22] text-gray-200 border border-[#30363d]' : 'bg-white text-gray-700 border border-gray-200'}`}
          >
            <option value="">Global · available to all</option>
            {(missions || []).filter(mission => mission.workspace_hunt_id).map(mission => (
              <option key={mission.id} value={mission.id}>
                {mission.name}{mission.archived_at ? ' · archived' : ''}
              </option>
            ))}
          </select>
        </label>
        <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
          {channels?.length || 0} channels
        </p>
      </div>

      {/* Create channel form */}
      {showCreate && (
        <div className={`p-3 border-b ${isDarkMode ? 'border-[#30363d]/50 bg-[#0f1419]' : 'border-gray-200/50 bg-white'}`}>
          <input
            type="text"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="Channel name"
            maxLength={50}
            className={`w-full px-3 py-2 rounded-lg text-sm mb-2 ${isDarkMode ? 'bg-[#0d1117] border-[#30363d]/50 text-white' : 'bg-gray-100 border-gray-300/50 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
            onKeyDown={(e) => e.key === 'Enter' && handleCreate()}
            autoFocus
          />
          <input
            type="text"
            value={newDesc}
            onChange={(e) => setNewDesc(e.target.value)}
            placeholder="Description (optional)"
            maxLength={200}
            className={`w-full px-3 py-2 rounded-lg text-sm mb-2 ${isDarkMode ? 'bg-[#0d1117] border-[#30363d]/50 text-white' : 'bg-gray-100 border-gray-300/50 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
          />
          {/* Icon picker */}
          <div className="mb-2">
            <p className={`text-xs mb-1.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Icon</p>
            <div className="flex flex-wrap gap-1.5">
              {ICON_OPTIONS.map(opt => {
                const OptIcon = opt.Icon
                return (
                  <button
                    key={opt.key}
                    type="button"
                    onClick={() => setNewIcon(opt.key)}
                    className={`p-1.5 rounded-lg transition-colors ${newIcon === opt.key
                      ? 'bg-teal-500 text-white'
                      : isDarkMode ? 'bg-[#0d1117] text-gray-400 hover:text-gray-200' : 'bg-gray-100 text-gray-600 hover:text-gray-900'
                    }`}
                    title={opt.label}
                  >
                    <OptIcon size={16} />
                  </button>
                )
              })}
            </div>
          </div>
          {/* B5: Color picker in create form */}
          <div className="mb-2">
            <p className={`text-xs mb-1.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Color</p>
            <div className="flex flex-wrap gap-1.5">
              {COLOR_OPTIONS.map(c => (
                <button
                  key={c}
                  type="button"
                  onClick={() => setNewColor(c)}
                  className={`w-5 h-5 rounded-full border-2 transition-colors ${newColor === c ? 'border-white scale-110' : 'border-transparent'}`}
                  style={{ backgroundColor: c }}
                />
              ))}
            </div>
          </div>
          <div className="flex gap-2">
            <button onClick={handleCreate} className="flex-1 px-3 py-1.5 bg-teal-500 text-white rounded-lg text-sm hover:bg-teal-600">Create</button>
            <button onClick={() => { setShowCreate(false); setNewIcon('general'); setNewColor('#14B8A6') }} className={`px-3 py-1.5 rounded-lg text-sm ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>Cancel</button>
          </div>
        </div>
      )}

      {/* Channel list */}
      <div className="flex-1 overflow-y-auto py-2">
        {channels?.map(ch => {
          const Icon = getChannelIcon(ch.icon)
          const isActive = ch.id === activeChannelId
          const isEditing = editingChannel === ch.id

          if (isEditing) {
            return (
              <div key={ch.id} className={`px-3 py-2 ${isDarkMode ? 'bg-[#0f1419]' : 'bg-white'}`}>
                <input
                  type="text"
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  className={`w-full px-2 py-1.5 rounded text-sm mb-1.5 ${isDarkMode ? 'bg-[#0d1117] border-[#30363d]/50 text-white' : 'bg-gray-100 border-gray-300/50 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
                  autoFocus
                  onKeyDown={(e) => e.key === 'Enter' && handleSaveEdit()}
                />
                <input
                  type="text"
                  value={editDesc}
                  onChange={(e) => setEditDesc(e.target.value)}
                  placeholder="Description"
                  className={`w-full px-2 py-1.5 rounded text-sm mb-1.5 ${isDarkMode ? 'bg-[#0d1117] border-[#30363d]/50 text-white' : 'bg-gray-100 border-gray-300/50 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
                />
                <div className="flex flex-wrap gap-1 mb-1.5">
                  {ICON_OPTIONS.map(opt => {
                    const OptIcon = opt.Icon
                    return (
                      <button
                        key={opt.key}
                        type="button"
                        onClick={() => setEditIcon(opt.key)}
                        className={`p-1 rounded transition-colors ${editIcon === opt.key
                          ? 'bg-teal-500 text-white'
                          : isDarkMode ? 'bg-[#0d1117] text-gray-400 hover:text-gray-200' : 'bg-gray-100 text-gray-600 hover:text-gray-900'
                        }`}
                        title={opt.label}
                      >
                        <OptIcon size={14} />
                      </button>
                    )
                  })}
                </div>
                <div className="flex flex-wrap gap-1.5 mb-1.5">
                  {COLOR_OPTIONS.map(c => (
                    <button
                      key={c}
                      type="button"
                      onClick={() => setEditColor(c)}
                      className={`w-5 h-5 rounded-full border-2 transition-colors ${editColor === c ? 'border-white scale-110' : 'border-transparent'}`}
                      style={{ backgroundColor: c }}
                      title={c}
                    />
                  ))}
                </div>
                <div className="flex gap-1.5">
                  <button onClick={handleSaveEdit} className="flex-1 px-2 py-1 bg-teal-500 text-white rounded text-xs hover:bg-teal-600">Save</button>
                  <button onClick={() => setEditingChannel(null)} className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}>Cancel</button>
                </div>
              </div>
            )
          }

          return (
            <div key={ch.id} className="relative group">
              <button
                onClick={() => onSelectChannel(ch)}
                className={`w-full flex items-center gap-3 px-4 py-2.5 text-left transition-all ${
                  isActive
                    ? isDarkMode
                      ? 'bg-teal-500/15 border-r-2 border-teal-500'
                      : 'bg-teal-50 border-r-2 border-teal-500'
                    : isDarkMode
                      ? 'text-gray-400 hover:bg-[#1c2128] hover:text-gray-200'
                      : 'text-gray-600 hover:bg-gray-100 hover:text-gray-900'
                }`}
              >
                <Icon size={18} style={{ color: ch.color || (isActive ? '#f97316' : undefined) }} className="flex-shrink-0" />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className={`text-sm font-medium truncate ${isActive ? (isDarkMode ? 'text-teal-400' : 'text-teal-600') : ''}`}>{ch.name}</span>
                    {unreadCounts?.[ch.id] > 0 && (
                      <span className="flex-shrink-0 min-w-[18px] h-[18px] px-1 flex items-center justify-center bg-red-500 text-white text-xs font-bold rounded-full">
                        {unreadCounts[ch.id] > 99 ? '99+' : unreadCounts[ch.id]}
                      </span>
                    )}
                  </div>
                  <div className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                    {ch.thread_count > 0
                      ? `${ch.thread_count} thread${ch.thread_count !== 1 ? 's' : ''}`
                      : 'No threads'}
                    {ch.origin_mission_id != null && ` · Workspace #${ch.origin_mission_id}`}
                  </div>
                </div>
              </button>

              {/* Context menu trigger (admin only, non-default channels) */}
              {isAdmin && !ch.is_default && (
                <button
                  onClick={(e) => { e.stopPropagation(); setContextMenu(contextMenu === ch.id ? null : ch.id) }}
                  className={`absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded opacity-0 group-hover:opacity-100 transition-opacity ${
                    isDarkMode ? 'hover:bg-[#30363d] text-gray-500 hover:text-gray-300' : 'hover:bg-gray-200 text-gray-400 hover:text-gray-700'
                  }`}
                  title="Channel options"
                >
                  <FiMoreVertical size={14} />
                </button>
              )}

              {/* Context menu dropdown */}
              {contextMenu === ch.id && (
                <div
                  ref={contextMenuRef}
                  className={`absolute right-2 top-full z-50 mt-1 rounded-lg shadow-xl border py-1 min-w-[120px] ${
                    isDarkMode ? 'bg-[#1c2128] border-[#30363d]' : 'bg-white border-gray-200'
                  }`}
                >
                  <button
                    onClick={() => handleStartEdit(ch)}
                    className={`w-full flex items-center gap-2 px-3 py-2 text-sm transition-colors ${
                      isDarkMode ? 'text-gray-300 hover:bg-[#30363d]' : 'text-gray-700 hover:bg-gray-100'
                    }`}
                  >
                    <FiEdit2 size={14} /> Edit
                  </button>
                  <button
                    onClick={() => handleDelete(ch)}
                    className="w-full flex items-center gap-2 px-3 py-2 text-sm text-red-400 hover:bg-red-500/10 transition-colors"
                  >
                    <FiTrash2 size={14} /> Delete
                  </button>
                </div>
              )}
            </div>
          )
        })}
        {/* W6: Empty state when no channels exist */}
        {(!channels || channels.length === 0) && !showCreate && (
          <div className={`flex flex-col items-center justify-center py-8 px-4 text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
            <FiHash size={32} className="mb-3 opacity-40" />
            <p className="text-sm font-medium mb-1">No channels yet</p>
            {isAdmin
              ? <p className="text-xs">Create your first channel to get started</p>
              : <p className="text-xs">Ask an admin to create a channel</p>
            }
          </div>
        )}
      </div>
    </div>
  )
}

// ============================================================================
// THREAD LIST VIEW
// ============================================================================
function ThreadList({ channel, threads, totalThreads, onSelectThread, onNewThread, onLoadMore, isDarkMode,
  search, setSearch, sortBy, setSortBy, onMarkAllRead, globalSearch, setGlobalSearch, searchScope, setSearchScope }) {

  // W4: Group threads with pinned section first, then by date
  const groupedThreads = useMemo(() => {
    if (!threads?.length) return []
    const pinned = threads.filter(t => t.is_pinned)
    const normal = threads.filter(t => !t.is_pinned)

    const groups = []
    if (pinned.length > 0) {
      groups.push({ type: 'section', label: 'Pinned' })
      pinned.forEach(t => groups.push({ type: 'thread', thread: t }))
    }
    if (normal.length > 0) {
      if (pinned.length > 0) groups.push({ type: 'section', label: 'Discussions' })
      let currentDate = null
      normal.forEach(thread => {
        const threadDate = formatDateSeparator(thread.last_activity_at || thread.created_at)
        if (threadDate !== currentDate) {
          groups.push({ type: 'separator', date: threadDate })
          currentDate = threadDate
        }
        groups.push({ type: 'thread', thread })
      })
    }
    return groups
  }, [threads])

  return (
    <div className="flex-1 flex flex-col min-w-0">
      {/* Header */}
      <div className={`p-4 ${isDarkMode ? 'border-b border-[#30363d]/50' : 'border-b border-gray-200/50'}`}>
        <div className="flex items-center justify-between mb-3">
          <div>
            <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {searchScope === 'global' ? 'Global Search' : `# ${channel?.name || 'Select a Channel'}`}
            </h2>
            {searchScope === 'channel' && channel?.description && (
              <p className={`text-sm mt-0.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                {channel.description}
              </p>
            )}
          </div>
          <div className="flex items-center gap-2">
            {/* W5: Mark all read */}
            {channel && searchScope === 'channel' && (
              <button
                onClick={onMarkAllRead}
                title="Mark all as read"
                className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#30363d] text-gray-400 hover:text-gray-200' : 'hover:bg-gray-100 text-gray-500 hover:text-gray-700'}`}
              >
                <FiCheckSquare size={16} />
              </button>
            )}
            {/* F1: Sort dropdown */}
            {searchScope === 'channel' && (
              <div className="relative group">
                <button className={`flex items-center gap-1 px-2 py-1.5 rounded-lg text-xs transition-colors ${isDarkMode ? 'hover:bg-[#30363d] text-gray-400 hover:text-gray-200' : 'hover:bg-gray-100 text-gray-500 hover:text-gray-700'}`}>
                  <FiFilter size={13} />
                  <span className="capitalize">{sortBy === 'newest' ? 'Newest' : sortBy === 'oldest' ? 'Oldest' : 'Most Replies'}</span>
                  <FiChevronDown size={12} />
                </button>
                <div className={`absolute right-0 top-full mt-1 w-40 rounded-lg shadow-xl border py-1 z-50 hidden group-hover:block ${isDarkMode ? 'bg-[#1c2128] border-[#30363d]' : 'bg-white border-gray-200'}`}>
                  {[['newest','Newest First'],['oldest','Oldest First'],['replies','Most Replies']].map(([val, label]) => (
                    <button key={val} onClick={() => setSortBy(val)}
                      className={`w-full text-left px-3 py-2 text-sm flex items-center gap-2 ${sortBy === val ? 'text-teal-400' : isDarkMode ? 'text-gray-300 hover:bg-[#30363d]' : 'text-gray-700 hover:bg-gray-100'}`}>
                      {sortBy === val && <FiCheckCircle size={12} />}
                      {sortBy !== val && <span className="w-3" />}
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            )}
            <button
              onClick={onNewThread}
              disabled={!channel || searchScope === 'global'}
              className="flex items-center gap-2 px-3 py-2 bg-teal-500 text-white rounded-lg text-sm font-medium hover:bg-teal-600 transition-colors shadow-sm disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <FiPlus size={16} />
              New Thread
            </button>
          </div>
        </div>

        {/* F5: Search with scope toggle */}
        <div className="flex gap-2">
          <div className="relative flex-1">
            <FiSearch className={`absolute left-3 top-1/2 -translate-y-1/2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} size={16} />
            <input
              type="text"
              value={searchScope === 'global' ? globalSearch : search}
              onChange={e => searchScope === 'global' ? setGlobalSearch(e.target.value) : setSearch(e.target.value)}
              placeholder={searchScope === 'global' ? 'Search all channels...' : 'Search threads...'}
              className={`w-full pl-10 pr-4 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#1c2128] border-[#30363d]/50 text-white placeholder-gray-600' : 'bg-gray-100 border-gray-200/50 text-gray-900 placeholder-gray-500'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
            />
          </div>
          <button
            onClick={() => setSearchScope(s => s === 'channel' ? 'global' : 'channel')}
            title={searchScope === 'global' ? 'Search this channel' : 'Search all channels'}
            className={`px-2.5 rounded-lg transition-colors ${searchScope === 'global'
              ? 'bg-teal-500 text-white'
              : isDarkMode ? 'bg-[#1c2128] border border-[#30363d]/50 text-gray-400 hover:text-gray-200' : 'bg-gray-100 border border-gray-200/50 text-gray-500 hover:text-gray-700'}`}
          >
            <FiGlobe size={16} />
          </button>
        </div>
      </div>

      {/* Thread list */}
      <div className="flex-1 overflow-y-auto">
        {threads?.length === 0 ? (
          <div className={`flex flex-col items-center justify-center py-16 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
            <FiMessageSquare size={48} className="mb-4 opacity-30" />
            <p className="text-lg font-medium mb-1">No threads yet</p>
            <p className="text-sm">Start a new discussion in this channel</p>
          </div>
        ) : (
          groupedThreads.map((item, idx) => {
            if (item.type === 'section') {
              return (
                <div key={`sec-${idx}`} className={`px-4 py-1.5 ${isDarkMode ? 'bg-[#0d1117]' : 'bg-gray-50'}`}>
                  <span className={`text-xs font-semibold uppercase tracking-wider ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{item.label}</span>
                </div>
              )
            }
            if (item.type === 'separator') {
              return (
                <div key={`sep-${idx}`} className={`flex items-center gap-3 px-4 py-2 ${isDarkMode ? 'bg-[#0d1117]' : 'bg-gray-50'}`}>
                  <div className={`flex-1 h-px ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} />
                  <span className={`text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{item.date}</span>
                  <div className={`flex-1 h-px ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`} />
                </div>
              )
            }
            const thread = item.thread
            const preview = stripMarkdown(thread.content)
            // W3: Resolved threads get muted styling
            const isResolved = thread.is_resolved
            return (
              <button
                key={thread.id}
                onClick={() => onSelectThread(thread)}
                className={`w-full text-left p-4 border-b transition-colors ${isResolved ? 'opacity-50' : ''} ${
                  isDarkMode
                    ? 'border-[#1a1a1a] hover:bg-[#1c2128]'
                    : 'border-gray-100 hover:bg-gray-50'
                }`}
              >
                <div className="flex items-start gap-3">
                  {/* Author avatar */}
                  <div
                    className="w-10 h-10 rounded-full flex items-center justify-center text-white text-sm font-bold flex-shrink-0"
                    style={{ backgroundColor: avatarColor(thread.author_name) }}
                  >
                    {getInitials(thread.first_name, thread.last_name)}
                  </div>

                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      {thread.is_pinned && <FiBookmark size={14} className="text-teal-400 flex-shrink-0" />}
                      {thread.is_resolved && <FiCheckCircle size={14} className="text-green-400 flex-shrink-0" />}
                      {thread.is_bookmarked && <FiStar size={13} className="text-yellow-400 flex-shrink-0" />}
                      <h3 className={`text-sm font-semibold truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                        {thread.title}
                      </h3>
                    </div>
                    {/* B6: Strip markdown in preview */}
                    <p className={`text-sm truncate mb-1.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                      {preview?.substring(0, 140)}
                      {(preview?.length || 0) > 140 ? '...' : ''}
                    </p>
                    {/* F4: Tag pills */}
                    {thread.tags?.length > 0 && (
                      <div className="flex flex-wrap gap-1 mb-1.5">
                        {thread.tags.map(tag => (
                          <span key={tag} className="px-1.5 py-0.5 rounded text-xs font-medium text-white" style={{ backgroundColor: tagColor(tag) }}>
                            {tag}
                          </span>
                        ))}
                      </div>
                    )}
                    <div className={`flex items-center gap-3 text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                      {searchScope === 'global' && (
                        <span className={`px-1.5 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#1c2128] text-teal-400' : 'bg-teal-50 text-teal-600'}`}>#{thread.channel_name}</span>
                      )}
                      {thread.origin_mission_id != null && (
                        <span className={`px-1.5 py-0.5 rounded text-xs ${isDarkMode ? 'bg-[#1c2128] text-indigo-300' : 'bg-indigo-50 text-indigo-600'}`}>
                          Workspace #{thread.origin_mission_id}
                        </span>
                      )}
                      <span className="font-medium">{thread.author_name}</span>
                      <span className="flex items-center gap-1">
                        <FiClock size={12} />
                        {timeAgo(thread.last_activity_at || thread.created_at)}
                      </span>
                      <span className="flex items-center gap-1">
                        <FiMessageCircle size={12} />
                        {thread.reply_count || 0} repl{thread.reply_count === 1 ? 'y' : 'ies'}
                      </span>
                    </div>
                  </div>
                </div>
              </button>
            )
          })
        )}
        {totalThreads > 0 && (
          <div className={`p-3 text-center text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
            Showing {threads?.length} of {totalThreads} thread{totalThreads !== 1 ? 's' : ''}
            {threads?.length < totalThreads && (
              <button
                onClick={onLoadMore}
                className="ml-2 text-teal-400 hover:text-teal-300 font-medium"
              >
                Load More
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  )
}

// ============================================================================
// THREAD DETAIL VIEW (with replies)
// ============================================================================
function ThreadDetail({ threadId, onBack, isDarkMode, user, missionId }) {
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [replyContent, setReplyContent] = useState('')
  const [replyingToId, setReplyingToId] = useState(null)
  const [editingReplyId, setEditingReplyId] = useState(null)
  const [editContent, setEditContent] = useState('')
  const [editingThread, setEditingThread] = useState(false)
  const [editThreadTitle, setEditThreadTitle] = useState('')
  const [editThreadContent, setEditThreadContent] = useState('')
  const [editThreadTags, setEditThreadTags] = useState([])
  const [newTagInput, setNewTagInput] = useState('')
  const [showMenu, setShowMenu] = useState(null)
  const [showEmojiPicker, setShowEmojiPicker] = useState(null) // 'thread' or reply id
  const [expandedEmoji, setExpandedEmoji] = useState(false) // F6
  const repliesEndRef = useRef(null)
  const menuRef = useRef(null)
  const emojiPickerRef = useRef(null)
  const replyFileInputRef = useRef(null)  // F3: file input for replies

  // @mention state
  const [mentionQuery, setMentionQuery] = useState('')
  const [showMentionDropdown, setShowMentionDropdown] = useState(false)
  const [mentionIndex, setMentionIndex] = useState(0)
  const [cursorPosition, setCursorPosition] = useState(0)
  const replyTextareaRef = useRef(null)

  // F3: pending attachment files for reply
  const [pendingReplyFiles, setPendingReplyFiles] = useState([])

  // Fetch analysts for @mention suggestions
  const { data: analysts = [] } = useQuery({
    queryKey: ['analysts'],
    queryFn: async () => {
      const { data } = await api.get('/analysts')
      return data
    },
    staleTime: 60000,
  })

  // Filter analysts based on mention query
  const filteredAnalysts = useMemo(() => {
    if (!mentionQuery) return analysts.slice(0, 5)
    const q = mentionQuery.toLowerCase()
    return analysts.filter(a =>
      a.first_name?.toLowerCase().includes(q) || 
      a.last_name?.toLowerCase().includes(q) ||
      getAnalystName(a, '').toLowerCase().includes(q)
    ).slice(0, 5)
  }, [analysts, mentionQuery])

  // Handle mention selection
  const insertMention = useCallback((analyst) => {
    const textarea = replyTextareaRef.current
    if (!textarea) return
    
    const text = replyContent
    // Find the @ symbol position before cursor
    const beforeCursor = text.slice(0, cursorPosition)
    const atIndex = beforeCursor.lastIndexOf('@')
    
    if (atIndex !== -1) {
      const mentionName = getAnalystMentionName(analyst)
      const newText = text.slice(0, atIndex) + '@' + mentionName + ' ' + text.slice(cursorPosition)
      setReplyContent(newText)
      setShowMentionDropdown(false)
      setMentionQuery('')
      // Focus back to textarea
      setTimeout(() => {
        textarea.focus()
        const newPos = atIndex + mentionName.length + 2
        textarea.setSelectionRange(newPos, newPos)
      }, 0)
    }
  }, [replyContent, cursorPosition])

  // Handle textarea changes for mention detection
  const handleReplyChange = useCallback((e) => {
    const value = e.target.value
    const pos = e.target.selectionStart
    setReplyContent(value)
    setCursorPosition(pos)
    
    // Detect @mention
    const beforeCursor = value.slice(0, pos)
    const match = beforeCursor.match(/@(\w*)$/)
    
    if (match) {
      setMentionQuery(match[1])
      setShowMentionDropdown(true)
      setMentionIndex(0)
    } else {
      setShowMentionDropdown(false)
      setMentionQuery('')
    }
  }, [])

  // Handle keyboard navigation in mention dropdown — B2: include replyContent/replyMutation in deps to avoid stale closure
  const handleReplyKeyDown = useCallback((e) => {
    if (showMentionDropdown && filteredAnalysts.length > 0) {
      if (e.key === 'ArrowDown') {
        e.preventDefault()
        setMentionIndex(i => (i + 1) % filteredAnalysts.length)
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setMentionIndex(i => (i - 1 + filteredAnalysts.length) % filteredAnalysts.length)
      } else if (e.key === 'Enter' || e.key === 'Tab') {
        e.preventDefault()
        insertMention(filteredAnalysts[mentionIndex])
      } else if (e.key === 'Escape') {
        setShowMentionDropdown(false)
      }
    } else if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      if (replyContent.trim()) replyMutation.mutate(replyContent.trim())
    }
  }, [showMentionDropdown, filteredAnalysts, mentionIndex, insertMention, replyContent])

  const { data: thread, isLoading } = useQuery({
    queryKey: ['board-thread', missionId, threadId],
    queryFn: async () => {
      const { data } = await api.get(boardApiUrl(`/board/threads/${threadId}`, missionId))
      return data
    },
    refetchInterval: 15000,
  })
  // Global is a read-across-origins view. Mutations must retain the origin of
  // the selected item rather than silently becoming Global writes.
  const threadScopeId = thread?.origin_mission_id ?? missionId
  const invalidateThreadQueries = useCallback((families) => invalidateBoardQueries(queryClient, {
    families,
    missionIds: [missionId, threadScopeId],
    threadId,
  }), [queryClient, missionId, threadScopeId, threadId])

  // Reaction mutations
  const addReactionMutation = useMutation({
    mutationFn: async ({ emoji, threadId: tid, replyId }) => {
      const { data } = await api.post(boardApiUrl('/board/reactions', threadScopeId), { emoji, thread_id: tid, reply_id: replyId })
      return data
    },
    onSuccess: () => {
      invalidateThreadQueries(['board-thread'])
      setShowEmojiPicker(null)
    }
  })

  const removeReactionMutation = useMutation({
    mutationFn: async ({ emoji, threadId: tid, replyId }) => {
      await api.delete(boardApiUrl('/board/reactions', threadScopeId), { data: { emoji, thread_id: tid, reply_id: replyId } })
    },
    onSuccess: () => {
      invalidateThreadQueries(['board-thread'])
    }
  })

  // B1: Fix reaction highlight — use analyst_id not id
  const toggleReaction = (emoji, isThread = false, replyId = null) => {
    const reactions = isThread ? thread?.reactions : thread?.replies?.find(r => r.id === replyId)?.reactions
    const existing = reactions?.find(r => r.emoji === emoji && r.user_ids?.includes(user?.analyst_id))
    if (existing) {
      removeReactionMutation.mutate({ emoji, threadId: isThread ? threadId : null, replyId })
    } else {
      addReactionMutation.mutate({ emoji, threadId: isThread ? threadId : null, replyId })
    }
  }

  // Mark thread as read when viewing
  useEffect(() => {
    if (threadId && thread) {
      api.post(boardApiUrl(`/board/threads/${threadId}/read`, threadScopeId)).catch(() => {})
      invalidateThreadQueries(['board-unread'])
    }
  }, [threadId, thread?.origin_mission_id, missionId, invalidateThreadQueries])

  // W1: Subscription status and mutations
  const { data: subData } = useQuery({
    queryKey: ['board-subscription', missionId, threadId],
    queryFn: async () => {
      const { data } = await api.get(boardApiUrl(`/board/threads/${threadId}/subscription`, missionId))
      return data
    },
  })

  const subscribeMutation = useMutation({
    mutationFn: async () => {
      const { data } = await api.post(boardApiUrl(`/board/threads/${threadId}/subscribe`, threadScopeId), { notify_browser: true })
      return data
    },
    onSuccess: () => {
      invalidateThreadQueries(['board-subscription'])
      toast.success('Subscribed to thread')
    }
  })

  const unsubscribeMutation = useMutation({
    mutationFn: async () => {
      await api.delete(boardApiUrl(`/board/threads/${threadId}/subscribe`, threadScopeId))
    },
    onSuccess: () => {
      invalidateThreadQueries(['board-subscription'])
      toast.success('Unsubscribed from thread')
    }
  })

  // F2: Bookmark mutations
  const { data: bookmarkData } = useQuery({
    queryKey: ['board-bookmark', missionId, threadId],
    queryFn: async () => {
      const { data } = await api.get(boardApiUrl(`/board/threads/${threadId}/bookmark`, missionId))
      return data
    },
  })

  const bookmarkMutation = useMutation({
    mutationFn: async () => {
      if (bookmarkData?.bookmarked) {
        await api.delete(boardApiUrl(`/board/threads/${threadId}/bookmark`, threadScopeId))
      } else {
        await api.post(boardApiUrl(`/board/threads/${threadId}/bookmark`, threadScopeId))
      }
    },
    onSuccess: () => {
      invalidateThreadQueries(['board-bookmark', 'board-threads', 'board-global-search'])
      toast.success(bookmarkData?.bookmarked ? 'Bookmark removed' : 'Thread bookmarked')
    }
  })

  // F4: Tag update mutation
  const updateTagsMutation = useMutation({
    mutationFn: async (tags) => {
      await api.put(boardApiUrl(`/board/threads/${threadId}/tags`, threadScopeId), { tags })
    },
    onSuccess: () => {
      invalidateThreadQueries(['board-thread', 'board-threads', 'board-global-search'])
      toast.success('Tags updated')
    }
  })

  const replyMutation = useMutation({
    mutationFn: async (content) => {
      const payload = { thread_id: threadId, content }
      if (replyingToId) payload.parent_reply_id = replyingToId
      const { data } = await api.post(boardApiUrl('/board/replies', threadScopeId), payload)
      return data
    },
    onSuccess: async (reply) => {
      setReplyContent('')
      setReplyingToId(null)
      // F3: Upload any pending reply attachments
      if (pendingReplyFiles.length > 0) {
        for (const file of pendingReplyFiles) {
          const fd = new FormData()
          fd.append('file', file)
          await api.post(boardApiUrl(`/board/replies/${reply.id}/attachments`, threadScopeId), fd, { headers: { 'Content-Type': 'multipart/form-data' } }).catch(() => {})
        }
        setPendingReplyFiles([])
      }
      invalidateThreadQueries([
        'board-thread', 'board-threads', 'board-global-search', 'board-unread', 'board-channels',
      ])
      toast.success('Reply posted')
      setTimeout(() => repliesEndRef.current?.scrollIntoView({ behavior: 'smooth' }), 200)
    },
    onError: () => toast.error('Failed to post reply')
  })

  // F3: Attachment delete mutation
  const deleteAttachmentMutation = useMutation({
    mutationFn: async (attachmentId) => {
      await api.delete(boardApiUrl(`/board/attachments/${attachmentId}`, threadScopeId))
    },
    onSuccess: () => {
      invalidateThreadQueries(['board-thread'])
      toast.success('Attachment deleted')
    }
  })

  const deleteReplyMutation = useMutation({
    mutationFn: async (replyId) => {
      await api.delete(boardApiUrl(`/board/replies/${replyId}`, threadScopeId))
    },
    onSuccess: () => {
      invalidateThreadQueries([
        'board-thread', 'board-threads', 'board-global-search', 'board-unread', 'board-channels',
      ])
      toast.success('Reply deleted')
    },
    onError: () => toast.error('Failed to delete reply')
  })

  const updateReplyMutation = useMutation({
    mutationFn: async ({ replyId, content }) => {
      const { data } = await api.put(boardApiUrl(`/board/replies/${replyId}`, threadScopeId), { content })
      return data
    },
    onSuccess: () => {
      setEditingReplyId(null)
      setEditContent('')
      invalidateThreadQueries(['board-thread'])
      toast.success('Reply updated')
    },
    onError: () => toast.error('Failed to update reply')
  })

  const togglePinMutation = useMutation({
    mutationFn: async () => {
      const { data } = await api.put(boardApiUrl(`/board/threads/${threadId}`, threadScopeId), { is_pinned: !thread?.is_pinned })
      return data
    },
    onSuccess: () => {
      invalidateThreadQueries(['board-thread', 'board-threads', 'board-global-search'])
      toast.success(thread?.is_pinned ? 'Thread unpinned' : 'Thread pinned')
    }
  })

  const toggleResolvedMutation = useMutation({
    mutationFn: async () => {
      const { data } = await api.put(boardApiUrl(`/board/threads/${threadId}`, threadScopeId), { is_resolved: !thread?.is_resolved })
      return data
    },
    onSuccess: () => {
      invalidateThreadQueries(['board-thread', 'board-threads', 'board-global-search'])
      toast.success(thread?.is_resolved ? 'Thread reopened' : 'Thread marked as resolved')
    }
  })

  const deleteThreadMutation = useMutation({
    mutationFn: async () => {
      await api.delete(boardApiUrl(`/board/threads/${threadId}`, threadScopeId))
    },
    onSuccess: () => {
      invalidateThreadQueries([
        'board-thread', 'board-threads', 'board-channels', 'board-unread', 'board-global-search',
        'board-subscription', 'board-bookmark',
      ])
      toast.success('Thread deleted')
      onBack()
    },
    onError: () => toast.error('Failed to delete thread')
  })

  const updateThreadMutation = useMutation({
    mutationFn: async ({ title, content }) => {
      const { data } = await api.put(boardApiUrl(`/board/threads/${threadId}`, threadScopeId), { title, content })
      return data
    },
    onSuccess: () => {
      setEditingThread(false)
      invalidateThreadQueries(['board-thread', 'board-threads', 'board-global-search'])
      toast.success('Thread updated')
    },
    onError: () => toast.error('Failed to update thread')
  })

  const handleSubmitReply = (e) => {
    e.preventDefault()
    if (!replyContent.trim()) return
    replyMutation.mutate(replyContent.trim())
  }

  // Close menu and emoji picker on outside click
  useEffect(() => {
    const handleClick = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) setShowMenu(null)
      if (showEmojiPicker !== null && emojiPickerRef.current && !emojiPickerRef.current.contains(e.target)) setShowEmojiPicker(null)
    }
    document.addEventListener('mousedown', handleClick)
    return () => document.removeEventListener('mousedown', handleClick)
  }, [showEmojiPicker])

  if (isLoading) {
    return (
      <div className="flex-1 flex items-center justify-center">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-teal-500"></div>
      </div>
    )
  }

  if (!thread) {
    return (
      <div className="flex-1 flex items-center justify-center">
        <p className={isDarkMode ? 'text-gray-500' : 'text-gray-500'}>Thread not found</p>
      </div>
    )
  }

  const isAuthor = thread.author_id === user?.analyst_id
  const canModify = isAuthor || user?.is_admin
  const isSubscribed = subData?.subscribed ?? false
  const isBookmarked = bookmarkData?.bookmarked ?? false

  return (
    <div className="flex-1 flex flex-col min-w-0">
      {/* Header */}
      <div className={`p-4 ${isDarkMode ? 'border-b border-[#30363d]/50' : 'border-b border-gray-200/50'}`}>
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#30363d] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}
          >
            <FiChevronLeft size={20} />
          </button>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2">
              {thread.is_pinned && <FiBookmark size={14} className="text-teal-400" />}
              {thread.is_resolved && <FiCheckCircle size={14} className="text-green-400" />}
              <h2 className={`text-lg font-bold truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {thread.title}
              </h2>
            </div>
            <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
              in #{thread.channel_name} &middot; {thread.replies?.length || 0} replies
            </p>
            {/* F4: Tag pills in header */}
            {thread.tags?.length > 0 && (
              <div className="flex flex-wrap gap-1 mt-1">
                {thread.tags.map(tag => (
                  <span key={tag} className="px-1.5 py-0.5 rounded text-xs font-medium text-white" style={{ backgroundColor: tagColor(tag) }}>{tag}</span>
                ))}
              </div>
            )}
          </div>

          {/* W1: Subscribe / F2: Bookmark buttons */}
          <button
            onClick={() => isSubscribed ? unsubscribeMutation.mutate() : subscribeMutation.mutate()}
            title={isSubscribed ? 'Unsubscribe' : 'Subscribe to notifications'}
            className={`p-2 rounded-lg transition-colors ${isSubscribed ? 'text-teal-400 bg-teal-500/10' : isDarkMode ? 'hover:bg-[#30363d] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}
          >
            {isSubscribed ? <FiBell size={16} /> : <FiBellOff size={16} />}
          </button>
          <button
            onClick={() => bookmarkMutation.mutate()}
            title={isBookmarked ? 'Remove bookmark' : 'Bookmark thread'}
            className={`p-2 rounded-lg transition-colors ${isBookmarked ? 'text-yellow-400 bg-yellow-500/10' : isDarkMode ? 'hover:bg-[#30363d] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}
          >
            <FiStar size={16} />
          </button>

          {/* Thread actions */}
          {canModify && (
            <div className="relative" ref={menuRef}>
              <button
                onClick={() => setShowMenu(showMenu === 'thread' ? null : 'thread')}
                className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#30363d] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}
              >
                <FiMoreVertical size={18} />
              </button>
              {showMenu === 'thread' && (
                <div className={`absolute right-0 top-full mt-1 w-48 rounded-lg shadow-xl border z-50 ${isDarkMode ? 'bg-[#1c2128] border-[#30363d]' : 'bg-white border-gray-200'}`}>
                  <button
                    onClick={() => { togglePinMutation.mutate(); setShowMenu(null) }}
                    className={`w-full flex items-center gap-2 px-4 py-2.5 text-sm ${isDarkMode ? 'text-gray-300 hover:bg-[#30363d]' : 'text-gray-700 hover:bg-gray-50'}`}
                  >
                    <FiBookmark size={14} />
                    {thread.is_pinned ? 'Unpin Thread' : 'Pin Thread'}
                  </button>
                  <button
                    onClick={() => { toggleResolvedMutation.mutate(); setShowMenu(null) }}
                    className={`w-full flex items-center gap-2 px-4 py-2.5 text-sm ${isDarkMode ? 'text-gray-300 hover:bg-[#30363d]' : 'text-gray-700 hover:bg-gray-50'}`}
                  >
                    <FiCheckCircle size={14} />
                    {thread.is_resolved ? 'Reopen Thread' : 'Mark Resolved'}
                  </button>                  {isAuthor && (
                    <button
                      onClick={() => {
                        setEditingThread(true)
                        setEditThreadTitle(thread.title)
                        setEditThreadContent(thread.content)
                        setEditThreadTags(thread.tags || [])
                        setNewTagInput('')
                        setShowMenu(null)
                      }}
                      className={`w-full flex items-center gap-2 px-4 py-2.5 text-sm ${isDarkMode ? 'text-gray-300 hover:bg-[#30363d]' : 'text-gray-700 hover:bg-gray-50'}`}
                    >
                      <FiEdit2 size={14} />
                      Edit Thread
                    </button>
                  )}                  <button
                    onClick={async () => { if (await confirm({ title: 'Delete Thread', message: 'Delete this thread and all its replies?', severity: 'danger', confirmLabel: 'Delete' })) { deleteThreadMutation.mutate(); setShowMenu(null) } else { setShowMenu(null) } }}
                    className="w-full flex items-center gap-2 px-4 py-2.5 text-sm text-red-400 hover:bg-red-500/10"
                  >
                    <FiTrash2 size={14} />
                    Delete Thread
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Thread content + replies scrollable area */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* Original post */}
        <div className={`rounded-xl p-4 ${isDarkMode ? 'bg-[#161b22]' : 'bg-gray-50/50'}`}>
          <div className="flex items-center gap-3 mb-3">
            <div
              className="w-10 h-10 rounded-full flex items-center justify-center text-white text-sm font-bold"
              style={{ backgroundColor: avatarColor(thread.author_name) }}
            >
              {getInitials(thread.first_name, thread.last_name)}
            </div>
            <div>
              <div className={`text-sm font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {thread.author_name}
              </div>
              <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                {new Date(thread.created_at).toLocaleString()}
                {thread.updated_at && thread.updated_at !== thread.created_at && ' (edited)'}
              </div>
            </div>
          </div>
          {editingThread ? (
            <div className="space-y-3">
              <div>
                <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Title</label>
                <input
                  type="text"
                  value={editThreadTitle}
                  onChange={e => setEditThreadTitle(e.target.value)}
                  maxLength={200}
                  className={`w-full px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'bg-[#0d1117] border-[#30363d]/50 text-white' : 'bg-white border-gray-200/50 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
                  autoFocus
                />
              </div>
              <textarea
                value={editThreadContent}
                onChange={e => setEditThreadContent(e.target.value)}
                maxLength={10000}
                rows={6}
                className={`w-full px-3 py-2 rounded-lg text-sm resize-none ${isDarkMode ? 'bg-[#0d1117] border-[#30363d]/50 text-white' : 'bg-white border-gray-200/50 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
              />
              {/* F4: Tag editor in thread edit */}
              <div>
                <label className={`block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Tags</label>
                <div className="flex flex-wrap gap-1 mb-1.5">
                  {editThreadTags.map(tag => (
                    <span key={tag} className="flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium text-white" style={{ backgroundColor: tagColor(tag) }}>
                      {tag}
                      <button onClick={() => setEditThreadTags(t => t.filter(x => x !== tag))} className="hover:opacity-70"><FiX size={10} /></button>
                    </span>
                  ))}
                </div>
                <div className="flex gap-1">
                  <input
                    type="text"
                    value={newTagInput}
                    onChange={e => setNewTagInput(e.target.value.slice(0, 50))}
                    onKeyDown={e => {
                      if ((e.key === 'Enter' || e.key === ',') && newTagInput.trim() && editThreadTags.length < 10) {
                        e.preventDefault()
                        const t = newTagInput.trim()
                        if (!editThreadTags.includes(t)) setEditThreadTags(prev => [...prev, t])
                        setNewTagInput('')
                      }
                    }}
                    placeholder="Add tag, press Enter"
                    className={`flex-1 px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-[#0d1117] border-[#30363d]/50 text-white' : 'bg-gray-50 border-gray-200/50 text-gray-900'} border focus:ring-1 focus:ring-teal-500 focus:border-transparent`}
                  />
                  <button
                    onClick={() => {
                      const t = newTagInput.trim()
                      if (t && editThreadTags.length < 10 && !editThreadTags.includes(t)) setEditThreadTags(prev => [...prev, t])
                      setNewTagInput('')
                    }}
                    className="px-2 py-1 bg-teal-500 text-white rounded text-xs hover:bg-teal-600"
                  >
                    <FiPlus size={12} />
                  </button>
                </div>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={() => {
                    updateThreadMutation.mutate({ title: editThreadTitle.trim(), content: editThreadContent.trim() })
                    if (JSON.stringify(editThreadTags) !== JSON.stringify(thread.tags || [])) {
                      updateTagsMutation.mutate(editThreadTags)
                    }
                  }}
                  disabled={!editThreadTitle.trim() || !editThreadContent.trim()}
                  className="px-3 py-1.5 bg-teal-500 text-white rounded-lg text-sm hover:bg-teal-600 disabled:opacity-50"
                >
                  Save
                </button>
                <button
                  onClick={() => setEditingThread(false)}
                  className={`px-3 py-1.5 rounded-lg text-sm ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <>
              <div
                className={`text-sm whitespace-pre-wrap leading-relaxed ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}
                dangerouslySetInnerHTML={{ __html: renderContent(thread.content) }}
              />
              {/* F3: Thread attachments display */}
              {thread.attachments?.length > 0 && (
                <div className={`mt-3 flex flex-wrap gap-2`}>
                  {thread.attachments.map(att => (
                    <div key={att.id} className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs ${isDarkMode ? 'bg-[#0d1117] text-gray-300' : 'bg-gray-100 text-gray-700'}`}>
                      <FiPaperclip size={12} className="text-teal-400" />
                      <span className="truncate max-w-[150px]">{att.file_name}</span>
                      <span className={`${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{formatFileSize(att.file_size)}</span>
                      <a href={boardApiUrl(`/api/board/attachments/${att.id}`, threadScopeId)} download={att.file_name} className="text-teal-400 hover:text-teal-300">
                        <FiDownload size={12} />
                      </a>
                      {(isAuthor || user?.is_admin) && (
                        <button onClick={() => deleteAttachmentMutation.mutate(att.id)} className="text-red-400 hover:text-red-300">
                          <FiX size={12} />
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
              {/* Thread Reactions — B1: use analyst_id */}
              <div className="mt-3 flex flex-wrap items-center gap-2">
                {thread.reactions?.map(r => (
                  <button
                    key={r.emoji}
                    onClick={() => toggleReaction(r.emoji, true)}
                    className={`flex items-center gap-1 px-2 py-1 rounded-full text-xs transition-colors ${
                      r.user_ids?.includes(user?.analyst_id)
                        ? 'bg-teal-500/20 border border-teal-500 text-teal-400'
                        : isDarkMode ? 'bg-[#2a2a2a] border border-[#3d444d] text-gray-300 hover:border-gray-500' : 'bg-gray-100 border border-gray-200 text-gray-600 hover:border-gray-400'
                    }`}
                    title={r.user_names?.join(', ')}
                  >
                    <span>{r.emoji}</span>
                    <span className="font-medium">{r.count}</span>
                  </button>
                ))}
                <div className="relative" ref={showEmojiPicker === 'thread' ? emojiPickerRef : undefined}>
                  <button
                    onClick={() => { setShowEmojiPicker(showEmojiPicker === 'thread' ? null : 'thread'); setExpandedEmoji(false) }}
                    className={`p-1.5 rounded-full transition-colors ${isDarkMode ? 'hover:bg-[#30363d] text-gray-500 hover:text-gray-300' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-600'}`}
                    title="Add reaction"
                  >
                    <FiSmile size={16} />
                  </button>
                  {showEmojiPicker === 'thread' && (
                    <div className={`absolute left-0 top-full mt-1 z-50 p-2 rounded-lg shadow-xl border ${isDarkMode ? 'bg-[#1c2128] border-[#30363d]' : 'bg-white border-gray-200'}`}>
                      {/* F6: Compact row by default, expand to grid */}
                      {!expandedEmoji ? (
                        <div className="flex items-center gap-1">
                          {EMOJI_OPTIONS.slice(0, 8).map(emoji => (
                            <button key={emoji} onClick={() => toggleReaction(emoji, true)} className="p-1.5 text-lg hover:bg-teal-500/20 rounded transition-colors">{emoji}</button>
                          ))}
                          <button onClick={() => setExpandedEmoji(true)} className={`p-1.5 text-xs rounded transition-colors ${isDarkMode ? 'text-gray-400 hover:bg-[#30363d]' : 'text-gray-500 hover:bg-gray-100'}`}>more</button>
                        </div>
                      ) : (
                        <div className="w-64">
                          {EMOJI_GRID.map((row, ri) => (
                            <div key={ri} className="flex gap-0.5 mb-0.5">
                              {row.map(emoji => (
                                <button key={emoji} onClick={() => toggleReaction(emoji, true)} className="p-1.5 text-lg hover:bg-teal-500/20 rounded transition-colors flex-1 text-center">{emoji}</button>
                              ))}
                            </div>
                          ))}
                          <button onClick={() => setExpandedEmoji(false)} className={`w-full mt-1 text-xs py-1 rounded ${isDarkMode ? 'text-gray-400 hover:bg-[#30363d]' : 'text-gray-500 hover:bg-gray-100'}`}>less</button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>

        {/* Replies */}
        {(() => {
          // Build nested reply tree from flat list
          const replies = thread.replies || []
          const replyMap = new Map()
          const rootReplies = []
          replies.forEach(r => replyMap.set(r.id, { ...r, children: [] }))
          replies.forEach(r => {
            const node = replyMap.get(r.id)
            if (r.parent_reply_id && replyMap.has(r.parent_reply_id)) {
              replyMap.get(r.parent_reply_id).children.push(node)
            } else {
              rootReplies.push(node)
            }
          })

          const renderReply = (reply, depth = 0) => {
          const isReplyAuthor = reply.author_id === user?.analyst_id
          const canModifyReply = isReplyAuthor || user?.is_admin
          return (
            <div key={reply.id}>
            <div className="flex items-start gap-3" style={{ paddingLeft: `${(depth + 1) * 16}px` }}>
              <FiCornerDownRight size={16} className={`mt-3 flex-shrink-0 ${isDarkMode ? 'text-gray-700' : 'text-gray-300'}`} />
              <div className={`flex-1 rounded-xl p-4 ${isDarkMode ? 'bg-[#0f1419]' : 'bg-white/50'}`}>
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <div
                      className="w-8 h-8 rounded-full flex items-center justify-center text-white text-xs font-bold"
                      style={{ backgroundColor: avatarColor(reply.author_name) }}
                    >
                      {getInitials(reply.first_name, reply.last_name)}
                    </div>
                    <div>
                      <span className={`text-sm font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                        {reply.author_name}
                      </span>
                      <span className={`text-xs ml-2 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                        {timeAgo(reply.created_at)}
                        {reply.updated_at && reply.updated_at !== reply.created_at && ' (edited)'}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    {depth < 3 && (
                      <button
                        onClick={() => { setReplyingToId(reply.id); replyTextareaRef.current?.focus() }}
                        className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#30363d] text-gray-600' : 'hover:bg-gray-100 text-gray-400'}`}
                        title="Reply"
                      >
                        <FiCornerDownRight size={14} />
                      </button>
                    )}
                    {canModifyReply && editingReplyId !== reply.id && (
                      <>
                      <button
                        onClick={() => { setEditingReplyId(reply.id); setEditContent(reply.content) }}
                        className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#30363d] text-gray-600' : 'hover:bg-gray-100 text-gray-400'}`}
                        title="Edit"
                      >
                        <FiEdit2 size={14} />
                      </button>
                      <button
                        onClick={async () => { if (await confirm({ title: 'Delete Reply', message: 'Delete this reply?', severity: 'warning', confirmLabel: 'Delete' })) deleteReplyMutation.mutate(reply.id) }}
                        className="p-1 rounded hover:bg-red-500/10 text-gray-600 hover:text-red-400"
                        title="Delete"
                      >
                        <FiTrash2 size={14} />
                      </button>
                      </>
                    )}
                  </div>
                </div>
                {editingReplyId === reply.id ? (
                  <div>
                    <textarea
                      value={editContent}
                      onChange={e => setEditContent(e.target.value)}
                      className={`w-full p-3 rounded-lg text-sm resize-none ${isDarkMode ? 'bg-[#0d1117] border-[#30363d]/50 text-white' : 'bg-gray-50 border-gray-200/50 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
                      rows={3}
                      autoFocus
                    />
                    <div className="flex gap-2 mt-2">
                      <button
                        onClick={() => updateReplyMutation.mutate({ replyId: reply.id, content: editContent })}
                        className="px-3 py-1.5 bg-teal-500 text-white rounded-lg text-sm hover:bg-teal-600"
                        disabled={!editContent.trim()}
                      >
                        Save
                      </button>
                      <button
                        onClick={() => setEditingReplyId(null)}
                        className={`px-3 py-1.5 rounded-lg text-sm ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <div
                      className={`text-sm whitespace-pre-wrap leading-relaxed ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}
                      dangerouslySetInnerHTML={{ __html: renderContent(reply.content) }}
                    />
                    {/* F3: Reply attachments */}
                    {reply.attachments?.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {reply.attachments.map(att => (
                          <div key={att.id} className={`flex items-center gap-1.5 px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-[#161b22] text-gray-300' : 'bg-gray-100 text-gray-700'}`}>
                            <FiPaperclip size={11} className="text-teal-400" />
                            <span className="truncate max-w-[120px]">{att.file_name}</span>
                            <a href={boardApiUrl(`/api/board/attachments/${att.id}`, threadScopeId)} download={att.file_name} className="text-teal-400 hover:text-teal-300"><FiDownload size={11} /></a>
                            {(reply.author_id === user?.analyst_id || user?.is_admin) && (
                              <button onClick={() => deleteAttachmentMutation.mutate(att.id)} className="text-red-400 hover:text-red-300"><FiX size={11} /></button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                    {/* Reply Reactions — B1: use analyst_id */}
                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      {reply.reactions?.map(r => (
                        <button
                          key={r.emoji}
                          onClick={() => toggleReaction(r.emoji, false, reply.id)}
                          className={`flex items-center gap-1 px-1.5 py-0.5 rounded-full text-xs transition-colors ${
                            r.user_ids?.includes(user?.analyst_id)
                              ? 'bg-teal-500/20 border border-teal-500 text-teal-400'
                              : isDarkMode ? 'bg-[#2a2a2a] border border-[#3d444d] text-gray-300 hover:border-gray-500' : 'bg-gray-100 border border-gray-200 text-gray-600 hover:border-gray-400'
                          }`}
                          title={r.user_names?.join(', ')}
                        >
                          <span>{r.emoji}</span>
                          <span className="font-medium">{r.count}</span>
                        </button>
                      ))}
                      <div className="relative" ref={showEmojiPicker === reply.id ? emojiPickerRef : undefined}>
                        <button
                          onClick={() => { setShowEmojiPicker(showEmojiPicker === reply.id ? null : reply.id); setExpandedEmoji(false) }}
                          className={`p-1 rounded-full transition-colors ${isDarkMode ? 'hover:bg-[#30363d] text-gray-600 hover:text-gray-400' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-600'}`}
                          title="Add reaction"
                        >
                          <FiSmile size={14} />
                        </button>
                        {showEmojiPicker === reply.id && (
                          <div className={`absolute left-0 bottom-full mb-1 z-50 p-2 rounded-lg shadow-xl border ${isDarkMode ? 'bg-[#1c2128] border-[#30363d]' : 'bg-white border-gray-200'}`}>
                            {!expandedEmoji ? (
                              <div className="flex items-center gap-1">
                                {EMOJI_OPTIONS.slice(0, 8).map(emoji => (
                                  <button key={emoji} onClick={() => toggleReaction(emoji, false, reply.id)} className="p-1 text-base hover:bg-teal-500/20 rounded transition-colors">{emoji}</button>
                                ))}
                                <button onClick={() => setExpandedEmoji(true)} className={`p-1 text-xs rounded ${isDarkMode ? 'text-gray-400 hover:bg-[#30363d]' : 'text-gray-500 hover:bg-gray-100'}`}>more</button>
                              </div>
                            ) : (
                              <div className="w-64">
                                {EMOJI_GRID.map((row, ri) => (
                                  <div key={ri} className="flex gap-0.5 mb-0.5">
                                    {row.map(emoji => (
                                      <button key={emoji} onClick={() => toggleReaction(emoji, false, reply.id)} className="p-1 text-base hover:bg-teal-500/20 rounded transition-colors flex-1 text-center">{emoji}</button>
                                    ))}
                                  </div>
                                ))}
                                <button onClick={() => setExpandedEmoji(false)} className={`w-full mt-1 text-xs py-0.5 rounded ${isDarkMode ? 'text-gray-400 hover:bg-[#30363d]' : 'text-gray-500 hover:bg-gray-100'}`}>less</button>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  </>
                )}
              </div>
            </div>
            {reply.children?.map(child => renderReply(child, Math.min(depth + 1, 3)))}
            </div>
          )
          }
          return rootReplies.map(r => renderReply(r, 0))
        })()}
        <div ref={repliesEndRef} />
      </div>

      {/* Reply input */}
      <form onSubmit={handleSubmitReply} className={`p-4 border-t ${isDarkMode ? 'border-[#30363d]' : 'border-gray-200'}`}>
        {replyingToId && (() => {
          const parentReply = thread?.replies?.find(r => r.id === replyingToId)
          return (
            <div className={`flex items-center gap-2 mb-2 px-2 py-1.5 rounded-lg text-xs ${isDarkMode ? 'bg-[#1c2128] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>
              <FiCornerDownRight size={12} />
              <span>Replying to <strong className={isDarkMode ? 'text-white' : 'text-gray-900'}>{parentReply?.author_name || 'reply'}</strong></span>
              <button type="button" onClick={() => setReplyingToId(null)} className="ml-auto p-0.5 hover:text-red-400"><FiX size={12} /></button>
            </div>
          )
        })()}
        {/* F3: Pending attachment pills for reply */}
        {pendingReplyFiles.length > 0 && (
          <div className="flex flex-wrap gap-1.5 mb-2">
            {pendingReplyFiles.map((f, i) => (
              <div key={i} className={`flex items-center gap-1 px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-[#1c2128] text-gray-300' : 'bg-gray-100 text-gray-700'}`}>
                <FiPaperclip size={11} className="text-teal-400" />
                <span className="truncate max-w-[120px]">{f.name}</span>
                <button type="button" onClick={() => setPendingReplyFiles(files => files.filter((_, j) => j !== i))} className="text-gray-500 hover:text-red-400"><FiX size={10} /></button>
              </div>
            ))}
          </div>
        )}
        <div className="flex gap-2 items-end relative">
          <div className="flex-1 relative">
            <textarea
              ref={replyTextareaRef}
              value={replyContent}
              onChange={handleReplyChange}
              onKeyDown={handleReplyKeyDown}
              placeholder={replyingToId ? "Write a nested reply..." : "Write a reply... (Shift+Enter for new line, @ to mention)"}
              maxLength={5000}
              rows={2}
              className={`w-full px-4 py-2.5 rounded-xl text-sm resize-none ${isDarkMode ? 'bg-[#1c2128] border-[#30363d]/50 text-white placeholder-gray-600' : 'bg-gray-100 border-gray-200/50 text-gray-900 placeholder-gray-500'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
            />
            {/* W2: Character counter */}
            <span className={`absolute bottom-2 right-3 text-xs ${replyContent.length > 4800 ? 'text-red-400' : isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
              {replyContent.length}/5000
            </span>
            {/* Mention dropdown */}
            {showMentionDropdown && filteredAnalysts.length > 0 && (
              <div className={`absolute bottom-full left-0 mb-1 w-64 rounded-lg shadow-xl border overflow-hidden z-50 ${isDarkMode ? 'bg-[#1c2128] border-[#30363d]' : 'bg-white border-gray-200'}`}>
                <div className={`px-3 py-1.5 text-xs font-medium ${isDarkMode ? 'text-gray-500 border-b border-[#30363d]' : 'text-gray-400 border-b border-gray-100'}`}>
                  Mention someone
                </div>
                {filteredAnalysts.map((analyst, idx) => (
                  <button
                    key={analyst.id}
                    type="button"
                    onClick={() => insertMention(analyst)}
                    className={`w-full flex items-center gap-2 px-3 py-2 text-left text-sm transition-colors ${
                      idx === mentionIndex
                        ? 'bg-teal-500 text-white'
                        : isDarkMode ? 'text-gray-300 hover:bg-[#30363d]' : 'text-gray-700 hover:bg-gray-100'
                    }`}
                  >
                    <FiUser size={14} />
                    <span className="font-medium">{getAnalystName(analyst)}</span>
                    <span className={`text-xs ${idx === mentionIndex ? 'text-teal-100' : isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                      {analyst.team_name}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
          {/* F3: Hidden file input for reply attachments */}
          <input
            ref={replyFileInputRef}
            type="file"
            multiple
            accept="*/*"
            className="hidden"
            onChange={e => {
              const files = Array.from(e.target.files || []).filter(f => f.size <= 10 * 1024 * 1024)
              setPendingReplyFiles(prev => [...prev, ...files])
              e.target.value = ''
            }}
          />
          <button
            type="button"
            onClick={() => replyFileInputRef.current?.click()}
            title="Attach file (max 10MB)"
            className={`p-2.5 rounded-xl transition-colors ${isDarkMode ? 'hover:bg-[#30363d] text-gray-400' : 'hover:bg-gray-200 text-gray-500'}`}
          >
            <FiPaperclip size={18} />
          </button>
          <button
            type="submit"
            disabled={!replyContent.trim() || replyMutation.isLoading}
            className="px-4 py-2.5 bg-teal-500 text-white rounded-xl hover:bg-teal-600 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <FiSend size={18} />
          </button>
        </div>
      </form>
    </div>
  )
}

// ============================================================================
// NEW THREAD MODAL
// ============================================================================
function NewThreadModal({ channelId, channelName, onClose, isDarkMode, missionId, viewMissionId }) {
  const queryClient = useQueryClient()
  const [title, setTitle] = useState('')
  const [content, setContent] = useState('')
  // F4: Tag state
  const [tags, setTags] = useState([])
  const [tagInput, setTagInput] = useState('')
  // F3: Attachment state
  const [pendingFiles, setPendingFiles] = useState([])
  const fileInputRef = useRef(null)

  // @mention state
  const [mentionQuery, setMentionQuery] = useState('')
  const [showMentionDropdown, setShowMentionDropdown] = useState(false)
  const [mentionIndex, setMentionIndex] = useState(0)
  const [cursorPosition, setCursorPosition] = useState(0)
  const contentTextareaRef = useRef(null)

  // Fetch analysts for @mention suggestions
  const { data: analysts = [] } = useQuery({
    queryKey: ['analysts'],
    queryFn: async () => {
      const { data } = await api.get('/analysts')
      return data
    },
    staleTime: 60000,
  })

  // Filter analysts based on mention query
  const filteredAnalysts = useMemo(() => {
    if (!mentionQuery) return analysts.slice(0, 5)
    const q = mentionQuery.toLowerCase()
    return analysts.filter(a =>
      a.first_name?.toLowerCase().includes(q) ||
      a.last_name?.toLowerCase().includes(q) ||
      getAnalystName(a, '').toLowerCase().includes(q)
    ).slice(0, 5)
  }, [analysts, mentionQuery])

  // Handle mention selection
  const insertMention = useCallback((analyst) => {
    const textarea = contentTextareaRef.current
    if (!textarea) return

    const text = content
    const beforeCursor = text.slice(0, cursorPosition)
    const atIndex = beforeCursor.lastIndexOf('@')

    if (atIndex !== -1) {
      const mentionName = getAnalystMentionName(analyst)
      const newText = text.slice(0, atIndex) + '@' + mentionName + ' ' + text.slice(cursorPosition)
      setContent(newText)
      setShowMentionDropdown(false)
      setMentionQuery('')
      setTimeout(() => {
        textarea.focus()
        const newPos = atIndex + mentionName.length + 2
        textarea.setSelectionRange(newPos, newPos)
      }, 0)
    }
  }, [content, cursorPosition])

  // Handle textarea changes for mention detection
  const handleContentChange = useCallback((e) => {
    const value = e.target.value
    const pos = e.target.selectionStart
    setContent(value)
    setCursorPosition(pos)

    const beforeCursor = value.slice(0, pos)
    const match = beforeCursor.match(/@(\w*)$/)

    if (match) {
      setMentionQuery(match[1])
      setShowMentionDropdown(true)
      setMentionIndex(0)
    } else {
      setShowMentionDropdown(false)
      setMentionQuery('')
    }
  }, [])

  // Handle keyboard navigation in mention dropdown
  const handleContentKeyDown = useCallback((e) => {
    if (showMentionDropdown && filteredAnalysts.length > 0) {
      if (e.key === 'ArrowDown') {
        e.preventDefault()
        setMentionIndex(i => (i + 1) % filteredAnalysts.length)
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setMentionIndex(i => (i - 1 + filteredAnalysts.length) % filteredAnalysts.length)
      } else if (e.key === 'Enter' || e.key === 'Tab') {
        e.preventDefault()
        insertMention(filteredAnalysts[mentionIndex])
      } else if (e.key === 'Escape') {
        setShowMentionDropdown(false)
      }
    }
  }, [showMentionDropdown, filteredAnalysts, mentionIndex, insertMention])

  // Close on Escape key
  useEffect(() => {
    const handleKeyDown = (e) => { if (e.key === 'Escape' && !showMentionDropdown) onClose() }
    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [onClose, showMentionDropdown])

  const createMutation = useMutation({
    mutationFn: async (payload) => {
      // F3: If files attached, use FormData
      if (payload._files?.length > 0) {
        const fd = new FormData()
        fd.append('channel_id', payload.channel_id)
        fd.append('title', payload.title)
        fd.append('content', payload.content)
        if (payload.tags?.length) fd.append('tags', JSON.stringify(payload.tags))
        // create thread first, then upload attachments
        const { data: thread } = await api.post(boardApiUrl('/board/threads', missionId), {
          channel_id: payload.channel_id, title: payload.title, content: payload.content,
          tags: payload.tags, mission_id: missionId ? Number(missionId) : null,
        })
        for (const file of payload._files) {
          const ffd = new FormData()
          ffd.append('file', file)
          await api.post(boardApiUrl(`/board/threads/${thread.id}/attachments`, missionId), ffd, { headers: { 'Content-Type': 'multipart/form-data' } }).catch(() => {})
        }
        return thread
      }
      const { data: result } = await api.post(boardApiUrl('/board/threads', missionId), {
        ...payload, mission_id: missionId ? Number(missionId) : null,
      })
      return result
    },
    onSuccess: () => {
      invalidateBoardQueries(queryClient, {
        families: ['board-threads', 'board-channels', 'board-global-search'],
        missionIds: [viewMissionId, missionId],
      })
      toast.success('Thread created')
      onClose()
    },
    onError: () => toast.error('Failed to create thread')
  })

  const handleSubmit = (e) => {
    e.preventDefault()
    if (!title.trim() || !content.trim()) return
    createMutation.mutate({ channel_id: channelId, title: title.trim(), content: content.trim(), tags, _files: pendingFiles })
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm">
      <div className={`w-full max-w-2xl mx-4 rounded-2xl shadow-2xl ${isDarkMode ? 'bg-[#161b22] border border-[#30363d]' : 'bg-white'}`}>
        <div className={`flex items-center justify-between p-4 border-b ${isDarkMode ? 'border-[#30363d]' : 'border-gray-200'}`}>
          <h3 className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            New Thread in #{channelName}
          </h3>
          <button onClick={onClose} className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-[#30363d] text-gray-400' : 'hover:bg-gray-100 text-gray-600'}`}>
            <FiX size={20} />
          </button>
        </div>
        <form onSubmit={handleSubmit} className="p-4 space-y-4">
          <div>
            <label className={`block text-sm font-medium mb-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Title</label>
            <input
              type="text"
              value={title}
              onChange={e => setTitle(e.target.value)}
              placeholder="What's on your mind?"
              maxLength={200}
              className={`w-full px-4 py-2.5 rounded-xl text-sm ${isDarkMode ? 'bg-[#0d1117] border-[#30363d] text-white' : 'bg-gray-50 border-gray-200 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
              autoFocus
            />
            <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{title.length}/200</p>
          </div>
          <div className="relative">
            <label className={`block text-sm font-medium mb-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Content</label>
            <textarea
              ref={contentTextareaRef}
              value={content}
              onChange={handleContentChange}
              onKeyDown={handleContentKeyDown}
              placeholder="Share details, ask questions, or start a discussion... (@ to mention)"
              rows={8}
              maxLength={10000}
              className={`w-full px-4 py-3 rounded-xl text-sm resize-none ${isDarkMode ? 'bg-[#0d1117] border-[#30363d] text-white' : 'bg-gray-50 border-gray-200 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
            />
            {/* B3: Mention dropdown — use bottom-full mb-1 to open above textarea */}
            {showMentionDropdown && filteredAnalysts.length > 0 && (
              <div className={`absolute left-0 bottom-full mb-1 w-64 rounded-lg shadow-xl border overflow-hidden z-50 ${isDarkMode ? 'bg-[#1c2128] border-[#30363d]' : 'bg-white border-gray-200'}`}>
                <div className={`px-3 py-1.5 text-xs font-medium ${isDarkMode ? 'text-gray-500 border-b border-[#30363d]' : 'text-gray-400 border-b border-gray-100'}`}>
                  Mention someone
                </div>
                {filteredAnalysts.map((analyst, idx) => (
                  <button
                    key={analyst.id}
                    type="button"
                    onClick={() => insertMention(analyst)}
                    className={`w-full flex items-center gap-2 px-3 py-2 text-left text-sm transition-colors ${
                      idx === mentionIndex
                        ? 'bg-teal-500 text-white'
                        : isDarkMode ? 'text-gray-300 hover:bg-[#30363d]' : 'text-gray-700 hover:bg-gray-100'
                    }`}
                  >
                    <FiUser size={14} />
                    <span className="font-medium">{getAnalystName(analyst)}</span>
                    <span className={`text-xs ${idx === mentionIndex ? 'text-teal-100' : isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                      {analyst.team_name}
                    </span>
                  </button>
                ))}
              </div>
            )}
            <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{content.length}/10000</p>
          </div>
          {/* F4: Tag input */}
          <div>
            <label className={`block text-sm font-medium mb-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Tags <span className={`font-normal text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>(optional, max 10)</span></label>
            <div className="flex flex-wrap gap-1.5 mb-2">
              {tags.map(tag => (
                <span key={tag} className="flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium text-white" style={{ backgroundColor: tagColor(tag) }}>
                  {tag}
                  <button type="button" onClick={() => setTags(t => t.filter(x => x !== tag))} className="hover:opacity-70"><FiX size={10} /></button>
                </span>
              ))}
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                value={tagInput}
                onChange={e => setTagInput(e.target.value.slice(0, 50))}
                onKeyDown={e => {
                  if ((e.key === 'Enter' || e.key === ',') && tagInput.trim() && tags.length < 10) {
                    e.preventDefault()
                    const t = tagInput.trim()
                    if (!tags.includes(t)) setTags(prev => [...prev, t])
                    setTagInput('')
                  }
                }}
                placeholder="Type tag and press Enter"
                className={`flex-1 px-3 py-2 rounded-xl text-sm ${isDarkMode ? 'bg-[#0d1117] border-[#30363d] text-white' : 'bg-gray-50 border-gray-200 text-gray-900'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
              />
              <button
                type="button"
                onClick={() => {
                  const t = tagInput.trim()
                  if (t && tags.length < 10 && !tags.includes(t)) setTags(prev => [...prev, t])
                  setTagInput('')
                }}
                className="px-3 py-2 bg-teal-500 text-white rounded-xl text-sm hover:bg-teal-600"
              >
                <FiPlus size={16} />
              </button>
            </div>
          </div>
          {/* F3: File attachments */}
          <div>
            <label className={`block text-sm font-medium mb-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Attachments <span className={`font-normal text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>(max 10MB each)</span></label>
            <input ref={fileInputRef} type="file" multiple accept="*/*" className="hidden" onChange={e => {
              const files = Array.from(e.target.files || []).filter(f => f.size <= 10 * 1024 * 1024)
              setPendingFiles(prev => [...prev, ...files])
              e.target.value = ''
            }} />
            {pendingFiles.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mb-2">
                {pendingFiles.map((f, i) => (
                  <div key={i} className={`flex items-center gap-1.5 px-2 py-1 rounded text-xs ${isDarkMode ? 'bg-[#0d1117] text-gray-300' : 'bg-gray-100 text-gray-700'}`}>
                    <FiPaperclip size={11} className="text-teal-400" />
                    <span className="truncate max-w-[140px]">{f.name}</span>
                    <span className={`${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{formatFileSize(f.size)}</span>
                    <button type="button" onClick={() => setPendingFiles(files => files.filter((_, j) => j !== i))} className="text-gray-500 hover:text-red-400"><FiX size={10} /></button>
                  </div>
                ))}
              </div>
            )}
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className={`flex items-center gap-2 px-3 py-2 rounded-xl text-sm border-2 border-dashed transition-colors ${isDarkMode ? 'border-[#30363d] text-gray-400 hover:border-teal-500 hover:text-teal-400' : 'border-gray-200 text-gray-400 hover:border-teal-400 hover:text-teal-600'}`}
            >
              <FiPaperclip size={14} />
              Attach files
            </button>
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className={`px-4 py-2.5 rounded-xl text-sm font-medium ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300 hover:bg-[#333]' : 'bg-gray-200 text-gray-700 hover:bg-gray-300'}`}
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!title.trim() || !content.trim() || createMutation.isLoading}
              className="px-6 py-2.5 bg-teal-500 text-white rounded-xl text-sm font-medium hover:bg-teal-600 transition-colors disabled:opacity-50"
            >
              {createMutation.isLoading ? 'Posting...' : 'Post Thread'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

// ============================================================================
// MAIN MESSAGE BOARD COMPONENT
// ============================================================================
export default function MessageBoard() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const invalidateBoardScopes = (families, missionIds) => invalidateBoardQueries(queryClient, {
    families,
    missionIds,
  })
  const [searchParams, setSearchParams] = useSearchParams()
  // Workspace navigation uses `mission`; board notifications use `mission_id`.
  const missionId = searchParams.get('mission') || searchParams.get('mission_id')
  const [activeChannel, setActiveChannel] = useState(null)
  const [activeThreadId, setActiveThreadId] = useState(null)
  const [showNewThread, setShowNewThread] = useState(false)
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [threadLimit, setThreadLimit] = useState(50)
  // F1: Sort order
  const [sortBy, setSortBy] = useState('newest')
  // F5: Global search scope
  const [globalSearch, setGlobalSearch] = useState('')
  const [searchScope, setSearchScope] = useState('channel') // 'channel' | 'global'

  // Track if we've processed URL params (to avoid re-processing)
  const urlParamsProcessedRef = useRef(false)
  const previousMissionIdRef = useRef(missionId)

  useEffect(() => {
    if (previousMissionIdRef.current === missionId) return
    previousMissionIdRef.current = missionId
    urlParamsProcessedRef.current = false
    setActiveChannel(null)
    setActiveThreadId(null)
  }, [missionId])

  // Debounce search
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search), 300)
    return () => clearTimeout(t)
  }, [search])

  // B4: Reset threadLimit when search changes
  useEffect(() => {
    setThreadLimit(50)
  }, [debouncedSearch])

  // Fetch channels
  const { data: channels } = useQuery({
    queryKey: ['board-channels', missionId],
    queryFn: async () => {
      const { data } = await api.get(boardApiUrl('/board/channels', missionId))
      return data
    },
    enabled: !missionId || Number(missionId) > 0,
    refetchInterval: 30000,
  })

  const { data: boardWorkspaces = [] } = useQuery({
    queryKey: ['board-workspaces'],
    queryFn: async () => {
      const { data } = await api.get('/missions')
      return data
    },
    staleTime: 30000,
  })

  // Fetch unread counts for badges
  const { data: unreadData } = useQuery({
    queryKey: ['board-unread', missionId],
    queryFn: async () => {
      const { data } = await api.get(boardApiUrl('/board/unread', missionId))
      // Group by channel
      const counts = {}
      data?.threads?.forEach(t => {
        counts[t.channel_id] = (counts[t.channel_id] || 0) + 1
      })
      return counts
    },
    refetchInterval: 30000,
  })

  // Handle URL params for deep linking to specific channel/thread
  useEffect(() => {
    if (!channels?.length || urlParamsProcessedRef.current) return
    
    const channelParam = searchParams.get('channel')
    const threadParam = searchParams.get('thread')
    
    if (channelParam) {
      const channelId = parseInt(channelParam, 10)
      const targetChannel = channels.find(c => c.id === channelId)
      if (targetChannel) {
        setActiveChannel(targetChannel)
        if (threadParam) {
          const threadId = parseInt(threadParam, 10)
          setActiveThreadId(threadId)
        }
        urlParamsProcessedRef.current = true
        // Clear URL params after processing
        setSearchParams(missionId ? { mission: missionId } : {}, { replace: true })
        return
      }
    }
    
    // Auto-select first channel if no params
    if (!activeChannel) {
      setActiveChannel(channels[0])
    }
    urlParamsProcessedRef.current = true
  }, [channels, searchParams, setSearchParams, activeChannel, missionId])

  // Fetch threads for active channel
  const { data: threadsData } = useQuery({
    queryKey: ['board-threads', missionId, activeChannel?.id, debouncedSearch, threadLimit, sortBy],
    queryFn: async () => {
      const params = new URLSearchParams({ limit: String(threadLimit), sort_by: sortBy })
      if (debouncedSearch) params.set('search', debouncedSearch)
      const { data } = await api.get(boardApiUrl(`/board/channels/${activeChannel.id}/threads?${params}`, missionId))
      return data
    },
    enabled: !!activeChannel?.id && searchScope === 'channel',
    keepPreviousData: true,
    refetchInterval: 15000,
  })

  // F5: Global search query
  const { data: globalSearchData } = useQuery({
    queryKey: ['board-global-search', missionId, globalSearch],
    queryFn: async () => {
      const { data } = await api.get(boardApiUrl(`/board/search?q=${encodeURIComponent(globalSearch)}&limit=50`, missionId))
      return data
    },
    enabled: searchScope === 'global' && globalSearch.length >= 2,
    keepPreviousData: true,
  })

  const createChannelMutation = useMutation({
    mutationFn: async (data) => {
      const { data: result } = await api.post('/board/channels', {
        ...data, mission_id: missionId ? Number(missionId) : null,
      })
      return result
    },
    onSuccess: (channel) => {
      invalidateBoardScopes(['board-channels'], [missionId, channel.origin_mission_id])
      setActiveChannel(channel)
      toast.success(`Channel #${channel.name} created`)
    },
    onError: () => toast.error('Failed to create channel')
  })

  const editChannelMutation = useMutation({
    mutationFn: async ({ id, data }) => {
      const channelScopeId = channels?.find(channel => channel.id === id)?.origin_mission_id ?? missionId
      const { data: result } = await api.put(boardApiUrl(`/board/channels/${id}`, channelScopeId), data)
      return result
    },
    onSuccess: (channel) => {
      invalidateBoardScopes(
        [
          'board-channels', 'board-global-search',
          'board-thread', 'board-subscription', 'board-bookmark',
        ],
        [missionId, channel.origin_mission_id]
      )
      if (activeChannel?.id === channel.id) {
        setActiveChannel(prev => ({ ...prev, ...channel }))
      }
      toast.success(`Channel #${channel.name} updated`)
    },
    onError: () => toast.error('Failed to update channel')
  })

  const deleteChannelMutation = useMutation({
    mutationFn: async (id) => {
      const channelScopeId = channels?.find(channel => channel.id === id)?.origin_mission_id ?? missionId
      await api.delete(boardApiUrl(`/board/channels/${id}`, channelScopeId))
      return { id, channelScopeId }
    },
    onSuccess: ({ id: deletedId, channelScopeId }) => {
      invalidateBoardScopes(
        [
          'board-channels', 'board-threads', 'board-global-search',
          'board-thread', 'board-subscription', 'board-bookmark',
        ],
        [missionId, channelScopeId]
      )
      if (activeChannel?.id === deletedId) {
        const remaining = channels?.filter(c => c.id !== deletedId)
        setActiveChannel(remaining?.[0] || null)
      }
      toast.success('Channel deleted')
    },
    onError: () => toast.error('Failed to delete channel')
  })

  const handleSelectChannel = useCallback((channel) => {
    setActiveChannel(channel)
    setActiveThreadId(null)
    setSearch('')
    setGlobalSearch('')
    setSearchScope('channel')
    setThreadLimit(50)
  }, [])

  const handleScopeChange = useCallback((nextMissionId) => {
    setActiveChannel(null)
    setActiveThreadId(null)
    setSearch('')
    setGlobalSearch('')
    setSearchScope('channel')
    urlParamsProcessedRef.current = false
    setSearchParams(nextMissionId ? { mission: nextMissionId } : {})
  }, [setSearchParams])

  // W5: Mark all channel threads read
  const markAllReadMutation = useMutation({
    mutationFn: async () => {
      if (!activeChannel?.id) return
      const channelScopeId = activeChannel.origin_mission_id ?? missionId
      await api.post(boardApiUrl(`/board/channels/${activeChannel.id}/read-all`, channelScopeId))
    },
    onSuccess: () => {
      invalidateBoardScopes(
        ['board-unread'],
        [missionId, activeChannel?.origin_mission_id]
      )
      toast.success('All threads marked as read')
    }
  })

  // Determine thread list source: global search or channel
  const threads = searchScope === 'global'
    ? (globalSearchData?.threads || globalSearchData || [])
    : (threadsData?.threads || [])
  const totalThreads = searchScope === 'global'
    ? (globalSearchData?.total || globalSearchData?.length || 0)
    : (threadsData?.total || 0)

  return (
    <div className={`h-full flex overflow-hidden ${isDarkMode ? 'bg-transparent' : 'bg-transparent'}`}>
      {/* LEFT: Channel sidebar */}
      <ChannelList
        channels={channels}
        activeChannelId={activeChannel?.id}
        onSelectChannel={handleSelectChannel}
        onCreateChannel={(data) => createChannelMutation.mutate(data)}
        onEditChannel={(id, data) => editChannelMutation.mutate({ id, data })}
        onDeleteChannel={(id) => deleteChannelMutation.mutate(id)}
        isDarkMode={isDarkMode}
        isAdmin={user?.is_admin}
        unreadCounts={unreadData}
        missionId={missionId}
        missions={boardWorkspaces}
        onScopeChange={handleScopeChange}
      />

      {/* RIGHT: Thread list or Thread detail */}
      {activeThreadId ? (
        <ThreadDetail
          threadId={activeThreadId}
          onBack={() => setActiveThreadId(null)}
          isDarkMode={isDarkMode}
          user={user}
          missionId={missionId}
        />
      ) : (
        <ThreadList
          channel={activeChannel}
          threads={threads}
          totalThreads={totalThreads}
          onSelectThread={(thread) => setActiveThreadId(thread.id)}
          onNewThread={() => setShowNewThread(true)}
          onLoadMore={() => setThreadLimit(prev => prev + 50)}
          isDarkMode={isDarkMode}
          search={search}
          setSearch={setSearch}
          sortBy={sortBy}
          setSortBy={setSortBy}
          onMarkAllRead={() => markAllReadMutation.mutate()}
          globalSearch={globalSearch}
          setGlobalSearch={setGlobalSearch}
          searchScope={searchScope}
          setSearchScope={setSearchScope}
        />
      )}

      {/* New Thread Modal */}
      {showNewThread && activeChannel && (
        <NewThreadModal
          channelId={activeChannel.id}
          channelName={activeChannel.name}
          onClose={() => setShowNewThread(false)}
          isDarkMode={isDarkMode}
          missionId={activeChannel.origin_mission_id ?? missionId}
          viewMissionId={missionId}
        />
      )}
    </div>
  )
}
