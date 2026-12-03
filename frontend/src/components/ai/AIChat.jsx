import { useState, useRef, useEffect, useCallback} from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  FiSend, FiCpu, FiLoader, FiChevronDown, FiChevronUp,
  FiTool, FiMessageSquare, FiAlertCircle, FiClock, FiZap,
  FiDatabase, FiSearch, FiShield, FiGlobe, FiX, FiMaximize2, FiMinimize2,
  FiImage, FiActivity, FiList, FiCheck, FiXCircle, FiEdit3
} from 'react-icons/fi'
import toast from 'react-hot-toast'
import { aiInvestigationChat, aiChatStream, describeAIError, getAIHealth, getInvestigationAIChatHistory, getGlobalAIChatHistory } from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'

// ─── Tool icons by tool name ───
const TOOL_ICONS = {
  search_investigations: FiSearch,
  get_investigation_details: FiDatabase,
  search_ipam: FiGlobe,
  search_rules: FiShield,
  discover_es_indices: FiList,
  search_es_ip: FiActivity,
  search_es_index: FiZap,
  get_related_data: FiSearch,
  get_investigation_comments: FiMessageSquare,
  get_investigation_timeline: FiClock,
  get_mitre_coverage: FiShield,
  get_analytics_summary: FiDatabase,
  list_investigation_images: FiImage,
  analyze_image: FiImage,
}

// ─── Format markdown-lite (bold, code, links, lists) ───
function formatMessage(text) {
  if (!text) return ''
  
  // Strip out <think>...</think> tags (AI reasoning that shouldn't be shown)
  let cleanedText = text.replace(/<think>[\s\S]*?<\/think>/gi, '').trim()
  cleanedText = cleanedText.replace(/<\/?think>/gi, '').trim()
  
  // Split into lines for list handling
  const lines = cleanedText.split('\n')
  const formatted = []
  let inCodeBlock = false

  for (let i = 0; i < lines.length; i++) {
    let line = lines[i]

    // Code blocks
    if (line.trim().startsWith('```')) {
      inCodeBlock = !inCodeBlock
      if (inCodeBlock) {
        formatted.push('<pre class="bg-black/30 rounded p-2 my-1 text-xs overflow-x-auto"><code>')
      } else {
        formatted.push('</code></pre>')
      }
      continue
    }
    if (inCodeBlock) {
      formatted.push(escapeHtml(line) + '\n')
      continue
    }

    // Headers
    if (line.startsWith('### ')) {
      formatted.push(`<h4 class="font-semibold mt-3 mb-1 text-sm">${escapeHtml(line.slice(4))}</h4>`)
      continue
    }
    if (line.startsWith('## ')) {
      formatted.push(`<h3 class="font-bold mt-3 mb-1">${escapeHtml(line.slice(3))}</h3>`)
      continue
    }

    // Bullet lists
    if (line.match(/^\s*[-*]\s/)) {
      line = line.replace(/^\s*[-*]\s/, '')
      line = inlineFormat(line)
      formatted.push(`<li class="ml-4 list-disc text-sm leading-relaxed">${line}</li>`)
      continue
    }

    // Numbered lists
    if (line.match(/^\s*\d+\.\s/)) {
      line = line.replace(/^\s*\d+\.\s/, '')
      line = inlineFormat(line)
      formatted.push(`<li class="ml-4 list-decimal text-sm leading-relaxed">${line}</li>`)
      continue
    }

    // Empty lines
    if (!line.trim()) {
      formatted.push('<br/>')
      continue
    }

    // Regular paragraph
    formatted.push(`<p class="text-sm leading-relaxed mb-1">${inlineFormat(line)}</p>`)
  }

  if (inCodeBlock) formatted.push('</code></pre>')
  return formatted.join('')
}

function escapeHtml(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

function inlineFormat(text) {
  let s = escapeHtml(text)
  // Bold: **text**
  s = s.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
  // Inline code: `text`
  s = s.replace(/`([^`]+)`/g, '<code class="bg-black/20 px-1 rounded text-xs">$1</code>')
  // Investigation references: #123
  s = s.replace(/#(\d+)/g, '<span class="text-teal-400 font-medium">#$1</span>')
  return s
}

// ─── Tool call badge component ───
function ToolCallBadge({ tool, isDarkMode }) {
  const [expanded, setExpanded] = useState(false)
  const Icon = TOOL_ICONS[tool.tool] || FiTool
  const label = tool.tool.replace(/_/g, ' ').replace(/^(get|search)\s/, '')

  return (
    <div className={`text-xs rounded-md border ${isDarkMode ? 'border-[#2a2a2a] bg-[#0a0a0a]' : 'border-gray-200 bg-gray-50'}`}>
      <button
        onClick={() => setExpanded(!expanded)}
        className={`flex items-center gap-1.5 w-full px-2 py-1 text-left ${isDarkMode ? 'text-gray-400 hover:text-gray-300' : 'text-gray-500 hover:text-gray-700'}`}
      >
        <Icon size={12} className="text-teal-500 flex-shrink-0" />
        <span className="truncate flex-1">{label}</span>
        {expanded ? <FiChevronUp size={10} /> : <FiChevronDown size={10} />}
      </button>
      {expanded && (
        <div className={`px-2 py-1 border-t text-[10px] font-mono break-all ${isDarkMode ? 'border-[#2a2a2a] text-gray-500' : 'border-gray-200 text-gray-400'}`}>
          <div className="mb-0.5 text-teal-500/70">Args: {JSON.stringify(tool.arguments)}</div>
          <div className="text-gray-500">{tool.result_preview}</div>
        </div>
      )}
    </div>
  )
}


// ─── Write-tool confirmation card (E1) ───
function ConfirmationCard({ msg, onDecide, isDarkMode, disabled }) {
  const muted = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  return (
    <div className={`max-w-[95%] rounded-lg border p-3 space-y-2 ${isDarkMode ? 'bg-amber-500/5 border-amber-500/30' : 'bg-amber-50 border-amber-300'}`}>
      <div className="flex items-center gap-1.5">
        <FiEdit3 className="text-amber-500 flex-shrink-0" size={14} />
        <span className={`text-xs font-semibold ${isDarkMode ? 'text-amber-400' : 'text-amber-700'}`}>AI wants to:</span>
      </div>
      <ul className="space-y-1">
        {msg.pendingActions.map((action, i) => (
          <li key={i} className={`text-sm ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>{action.description}</li>
        ))}
      </ul>
      {msg.decided ? (
        <p className={`text-xs ${muted}`}>
          {msg.decided === 'approved' ? 'Approved — executing…' : 'Denied — no changes were made.'}
        </p>
      ) : (
        <div className="flex items-center gap-2 pt-1">
          <button
            type="button"
            onClick={() => onDecide(true)}
            disabled={disabled}
            className="flex items-center gap-1 text-xs px-3 py-1.5 rounded-md bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 hover:bg-emerald-500/25 transition-colors disabled:opacity-50"
          >
            <FiCheck size={12} /> Approve
          </button>
          <button
            type="button"
            onClick={() => onDecide(false)}
            disabled={disabled}
            className="flex items-center gap-1 text-xs px-3 py-1.5 rounded-md bg-red-500/15 text-red-400 border border-red-500/30 hover:bg-red-500/25 transition-colors disabled:opacity-50"
          >
            <FiXCircle size={12} /> Deny
          </button>
        </div>
      )}
    </div>
  )
}


export default function AIChat({ investigationId, investigation, defaultExpanded = false }) {
  const { isDarkMode } = useTheme()
  const [messages, setMessages] = useState([])
  const [input, setInput] = useState('')
  const [isExpanded, setIsExpanded] = useState(defaultExpanded)
  const [useStreaming, setUseStreaming] = useState(true)
  const [isStreaming, setIsStreaming] = useState(false)
  const messagesEndRef = useRef(null)
  const inputRef = useRef(null)
  const streamAbortRef = useRef(null)

  // Abort any in-flight stream when the component unmounts so the SSE
  // reader stops calling setMessages on a dead component.
  useEffect(() => {
    return () => {
      if (streamAbortRef.current) {
        try { streamAbortRef.current.abort() } catch { /* ignore */ }
      }
    }
  }, [])

  // A5: load persisted chat history on mount / when the investigation scope
  // changes, so a page reload doesn't lose the conversation.
  useEffect(() => {
    let cancelled = false
    const load = async () => {
      try {
        const res = investigationId
          ? await getInvestigationAIChatHistory(investigationId)
          : await getGlobalAIChatHistory()
        if (cancelled) return
        const history = (res.messages || [])
          .filter((m) => m.role === 'user' || m.role === 'assistant')
          .map((m) => ({
            role: m.role,
            content: m.content || '',
            tool_calls: m.tool_calls || [],
          }))
        if (history.length) setMessages(history)
      } catch {
        // Best-effort — history is a convenience, not required for chat to work.
      }
    }
    load()
    return () => { cancelled = true }
  }, [investigationId])


  // ─── Check AI availability ───
  const { data: aiHealth, isLoading: healthLoading } = useQuery({
    queryKey: ['ai-health'],
    queryFn: getAIHealth,
    staleTime: 60000,
    retry: 1,
  })

  const isAvailable = aiHealth?.status === 'connected' && aiHealth?.model_count > 0

  // ─── Non-streaming chat mutation (fallback) ───
  const chatMutation = useMutation({
    mutationFn: ({ message, history, confirmation }) =>
      aiInvestigationChat(investigationId, message, history, null, confirmation),
    onSuccess: (result) => {
      if (result.requires_confirmation) {
        setMessages((prev) => [
          ...prev,
          {
            role: 'confirmation',
            pendingActions: result.pending_actions || [],
            resumeState: result.resume_state,
          },
        ])
        return
      }
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: result.response,
          tool_calls: result.tool_calls || [],
          model: result.model,
          duration_ms: result.duration_ms,
        },
      ])
    },
    onError: (err) => {
      const detail = describeAIError(err)
      setMessages((prev) => [
        ...prev,
        { role: 'error', content: detail },
      ])
      toast.error(detail)
    },
  })

  // ─── Streaming chat handler ───
  const handleStreamingChat = useCallback(async (text, history, confirmation = null) => {
    setIsStreaming(true)

    // Cancel any previous in-flight stream before starting a new one.
    if (streamAbortRef.current) {
      try { streamAbortRef.current.abort() } catch { /* ignore */ }
    }
    const controller = new AbortController()
    streamAbortRef.current = controller
    let reachedTerminalEvent = false

    // Keep whatever text already arrived, mark it incomplete, and show why.
    const endWithError = (message) => {
      setMessages((prev) => {
        const last = prev[prev.length - 1]
        if (last?.role === 'assistant' && last.isStreaming) {
          const kept = last.content
            ? [{ ...last, isStreaming: false, interrupted: true }]
            : []
          return [...prev.slice(0, -1), ...kept, { role: 'error', content: message }]
        }
        return [...prev, { role: 'error', content: message }]
      })
      toast.error(message)
    }

    // Add placeholder assistant message that we'll update incrementally
    const assistantIdx = messages.length + 1 // +1 for user message just added
    setMessages((prev) => [
      ...prev,
      { role: 'assistant', content: '', tool_calls: [], isStreaming: true },
    ])

    try {
      const url = investigationId
        ? `/investigations/${investigationId}/ai/chat/stream`
        : '/ai/chat/stream'

      await aiChatStream(
        url,
        { message: text, conversationHistory: history, signal: controller.signal, confirmation },
        (eventType, data) => {
          switch (eventType) {
            case 'token':
              setMessages((prev) => {
                const updated = [...prev]
                const last = updated[updated.length - 1]
                if (last?.role === 'assistant') {
                  updated[updated.length - 1] = {
                    ...last,
                    content: last.content + (data.content || ''),
                  }
                }
                return updated
              })
              break

            case 'tool_call':
              setMessages((prev) => {
                const updated = [...prev]
                const last = updated[updated.length - 1]
                if (last?.role === 'assistant') {
                  updated[updated.length - 1] = {
                    ...last,
                    tool_calls: [...(last.tool_calls || []), {
                      tool: data.tool,
                      arguments: data.arguments,
                      result_preview: 'Running...',
                    }],
                  }
                }
                return updated
              })
              break

            case 'tool_result':
              setMessages((prev) => {
                const updated = [...prev]
                const last = updated[updated.length - 1]
                if (last?.role === 'assistant') {
                  const tcs = [...(last.tool_calls || [])]
                  const idx = tcs.findIndex(tc => tc.tool === data.tool && tc.result_preview === 'Running...')
                  if (idx >= 0) {
                    tcs[idx] = { ...tcs[idx], result_preview: data.preview }
                  }
                  updated[updated.length - 1] = { ...last, tool_calls: tcs }
                }
                return updated
              })
              break

            case 'confirmation_required':
              reachedTerminalEvent = true
              // E1: replace the in-progress assistant placeholder with a
              // confirmation prompt — nothing has been written yet.
              setMessages((prev) => [
                ...prev.slice(0, -1),
                {
                  role: 'confirmation',
                  pendingActions: data.pending_actions || [],
                  resumeState: data.resume_state,
                },
              ])
              break

            case 'done':
              reachedTerminalEvent = true
              setMessages((prev) => {
                const updated = [...prev]
                const last = updated[updated.length - 1]
                if (last?.role === 'assistant') {
                  updated[updated.length - 1] = {
                    ...last,
                    isStreaming: false,
                    model: data.model,
                    duration_ms: data.duration_ms,
                    tool_calls: data.tool_calls || last.tool_calls || [],
                  }
                }
                return updated
              })
              break

            case 'error':
              reachedTerminalEvent = true
              endWithError(confirmation
                ? `${data.error} Ask again to get a fresh confirmation request.`
                : data.error)
              break
          }
        },
      )
      // The stream closed without done, error, or a confirmation request.
      if (!reachedTerminalEvent && !controller.signal.aborted) {
        endWithError('The AI response was cut off before it finished. Any text shown is incomplete.')
      }
    } catch (err) {
      // Aborted streams (component unmounted, new send started, Stop pressed) are silent.
      if (err?.name === 'AbortError' || controller.signal.aborted) {
        return
      }
      endWithError(describeAIError(err))
    } finally {
      // Only flip global streaming state if this controller is still the active one.
      if (streamAbortRef.current === controller) {
        streamAbortRef.current = null
        setIsStreaming(false)
      }
    }
  }, [investigationId, messages.length])

  // ─── E1: analyst responding to a write-tool confirmation prompt ───
  const handleConfirmation = useCallback((msgIndex, approved) => {
    setMessages((prev) => {
      const target = prev[msgIndex]
      if (!target || target.role !== 'confirmation' || target.decided) return prev
      const updated = [...prev]
      updated[msgIndex] = { ...target, decided: approved ? 'approved' : 'denied' }
      return updated
    })

    const target = messages[msgIndex]
    if (!target || target.role !== 'confirmation') return
    const confirmation = { resumeState: target.resumeState, approved }

    if (useStreaming) {
      handleStreamingChat(null, [], confirmation)
    } else {
      chatMutation.mutate({ message: null, history: [], confirmation })
    }
  }, [messages, useStreaming, handleStreamingChat, chatMutation])

  // Stop an in-flight streamed answer and keep the text received so far.
  const handleStop = useCallback(() => {
    if (!streamAbortRef.current) return
    try { streamAbortRef.current.abort() } catch { /* ignore */ }
    streamAbortRef.current = null
    setIsStreaming(false)
    setMessages((prev) => {
      const last = prev[prev.length - 1]
      if (last?.role !== 'assistant' || !last.isStreaming) return prev
      return last.content
        ? [...prev.slice(0, -1), { ...last, isStreaming: false, interrupted: true }]
        : prev.slice(0, -1)
    })
  }, [])

  const isBusy = chatMutation.isPending || isStreaming

  // Auto-scroll to bottom on new messages
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages, isBusy])

  // Focus input when expanded
  useEffect(() => {
    if (isExpanded) inputRef.current?.focus()
  }, [isExpanded])

  const handleSend = useCallback(
    (e) => {
      e?.preventDefault()
      const text = input.trim()
      if (!text || chatMutation.isPending || isStreaming) return

      // Add user message
      setMessages((prev) => [...prev, { role: 'user', content: text }])
      setInput('')

      // Build conversation history for context
      const history = messages
        .filter((m) => m.role === 'user' || m.role === 'assistant')
        .map((m) => ({ role: m.role, content: m.content }))

      if (useStreaming) {
        handleStreamingChat(text, history)
      } else {
        chatMutation.mutate({ message: text, history })
      }
    },
    [input, messages, chatMutation, isStreaming, useStreaming, handleStreamingChat],
  )

  // ─── Suggested starter prompts ───
  const starterPrompts = [
    'Summarize this investigation',
    'What do we know about the IOCs?',
    'Are there related investigations?',
    'What detection rules are relevant?',
    'Search logs for related activity',
  ]

  // ─── Styles ───
  const card = isDarkMode
    ? 'bg-[#111] border border-[#2a2a2a] rounded-lg'
    : 'bg-white border border-gray-200 rounded-lg shadow-sm'
  const muted = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const heading = isDarkMode ? 'text-white' : 'text-gray-900'

  // ─── Collapsed state ───
  if (!isExpanded) {
    return (
      <button
        onClick={() => setIsExpanded(true)}
        className={`w-full ${card} p-3 flex items-center gap-3 hover:border-teal-500/50 transition-colors group`}
      >
        <div className="p-2 bg-teal-500/10 rounded-lg group-hover:bg-teal-500/20 transition-colors">
          <FiCpu className="text-teal-500" size={18} />
        </div>
        <div className="flex-1 text-left">
          <p className={`text-sm font-semibold ${heading}`}>METIS AI Assistant</p>
          <p className={`text-xs ${muted}`}>
            {healthLoading ? 'Checking...' : isAvailable ? 'Ask questions about this investigation' : 'External AI provider unavailable'}
          </p>
        </div>
        <FiMaximize2 className={`${muted} group-hover:text-teal-500 transition-colors`} size={16} />
      </button>
    )
  }

  // ─── Expanded chat panel ───
  return (
    <div className={`${card} flex flex-col`} style={{ maxHeight: '600px' }}>
      {/* Header */}
      <div className={`flex items-center justify-between px-4 py-3 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <div className="flex items-center gap-2">
          <FiCpu className="text-teal-500" size={18} />
          <span className={`text-sm font-semibold ${heading}`}>METIS AI</span>
          {isAvailable && (
            <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 font-medium">
              Online
            </span>
          )}
        </div>
        <div className="flex items-center gap-1">
          {messages.length > 0 && (
            <button
              onClick={() => setMessages([])}
              className={`p-1.5 rounded transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-500 hover:text-gray-300' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-600'}`}
              title="Clear chat"
            >
              <FiX size={14} />
            </button>
          )}
          <button
            onClick={() => setIsExpanded(false)}
            className={`p-1.5 rounded transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-500 hover:text-gray-300' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-600'}`}
            title="Collapse"
          >
            <FiMinimize2 size={14} />
          </button>
        </div>
      </div>

      {/* Messages area */}
      <div className="flex-1 overflow-y-auto px-4 py-3 space-y-3" style={{ minHeight: '200px', maxHeight: '400px' }}>
        {!isAvailable && !healthLoading && (
          <div className={`flex items-start gap-2 p-3 rounded-lg ${isDarkMode ? 'bg-amber-500/5 border border-amber-500/20' : 'bg-amber-50 border border-amber-200'}`}>
            <FiAlertCircle className="text-amber-500 flex-shrink-0 mt-0.5" size={16} />
            <div className="text-xs">
              <p className={`font-medium ${isDarkMode ? 'text-amber-400' : 'text-amber-700'}`}>AI Not Available</p>
              <p className={muted}>
                No external AI provider is connected or configured.
                Go to <strong>Admin Settings → AI</strong> to configure.
              </p>
            </div>
          </div>
        )}

        {messages.length === 0 && isAvailable && (
          <div className="space-y-3">
            <p className={`text-xs ${muted} text-center`}>
              Ask METIS AI about this investigation. It can query your data sources to provide grounded answers.
            </p>
            <div className="flex flex-wrap gap-1.5 justify-center">
              {starterPrompts.map((prompt) => (
                <button
                  key={prompt}
                  onClick={() => {
                    setInput(prompt)
                    inputRef.current?.focus()
                  }}
                  className={`text-xs px-2.5 py-1.5 rounded-full transition-colors ${
                    isDarkMode
                      ? 'bg-[#1a1a1a] text-gray-400 hover:text-teal-400 hover:bg-teal-500/10 border border-[#2a2a2a]'
                      : 'bg-gray-100 text-gray-600 hover:text-teal-600 hover:bg-teal-50 border border-gray-200'
                  }`}
                >
                  {prompt}
                </button>
              ))}
            </div>
          </div>
        )}

        {messages.map((msg, idx) => (
          <div key={idx} className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
            {msg.role === 'user' ? (
              <div className="max-w-[85%] px-3 py-2 rounded-lg bg-teal-500/10 border border-teal-500/20">
                <p className={`text-sm ${isDarkMode ? 'text-teal-100' : 'text-teal-900'}`}>{msg.content}</p>
              </div>
            ) : msg.role === 'error' ? (
              <div className="max-w-[85%] px-3 py-2 rounded-lg bg-red-500/10 border border-red-500/20">
                <div className="flex items-center gap-1.5 mb-1">
                  <FiAlertCircle className="text-red-500" size={12} />
                  <span className="text-xs font-medium text-red-400">Error</span>
                </div>
                <p className="text-sm text-red-300">{msg.content}</p>
              </div>
            ) : msg.role === 'confirmation' ? (
              <ConfirmationCard
                msg={msg}
                isDarkMode={isDarkMode}
                disabled={isBusy || !!msg.decided}
                onDecide={(approved) => handleConfirmation(idx, approved)}
              />
            ) : (
              <div className="max-w-[95%] space-y-2">
                {/* Tool calls */}
                {msg.tool_calls?.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {msg.tool_calls.map((tc, tci) => (
                      <ToolCallBadge key={tci} tool={tc} isDarkMode={isDarkMode} />
                    ))}
                  </div>
                )}
                {/* Response */}
                <div className={`px-3 py-2 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                  <div
                    className={`prose prose-sm max-w-none ${isDarkMode ? 'prose-invert text-gray-300' : 'text-gray-700'}`}
                    dangerouslySetInnerHTML={{ __html: formatMessage(msg.content) }}
                  />
                </div>
                {/* Meta */}
                {msg.interrupted && (
                  <p className="text-[11px] px-1 text-amber-500">Incomplete answer: the response stopped before it finished.</p>
                )}
                {(msg.model || msg.duration_ms) && (
                  <div className={`flex items-center gap-3 text-[10px] px-1 ${muted}`}>
                    {msg.model && <span>{msg.model}</span>}
                    {msg.duration_ms && <span>{(msg.duration_ms / 1000).toFixed(1)}s</span>}
                    {msg.tool_calls?.length > 0 && (
                      <span>{msg.tool_calls.length} tool{msg.tool_calls.length !== 1 ? 's' : ''} used</span>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        ))}

        {/* Loading indicator (non-streaming mode only) */}
        {chatMutation.isPending && !isStreaming && (
          <div className="flex items-start gap-2">
            <div className={`px-3 py-2 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
              <div className="flex items-center gap-2">
                <FiLoader className="text-teal-500 animate-spin" size={14} />
                <span className={`text-sm ${muted}`}>Querying data sources and reasoning...</span>
              </div>
            </div>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      {/* Input */}
      <div className={`border-t px-3 py-2.5 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <form onSubmit={handleSend} className="flex items-center gap-2">
          <input
            ref={inputRef}
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={isAvailable ? 'Ask about this investigation...' : 'AI not available'}
            disabled={!isAvailable || isBusy}
            className={`flex-1 text-sm px-3 py-2 rounded-lg border outline-none transition-colors ${
              isDarkMode
                ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white placeholder-gray-600 focus:border-teal-500/50'
                : 'bg-gray-50 border-gray-200 text-gray-900 placeholder-gray-400 focus:border-teal-500'
            } disabled:opacity-50`}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault()
                handleSend()
              }
            }}
          />
          {isStreaming ? (
            <button
              type="button"
              onClick={handleStop}
              className="px-3 py-2 rounded-lg bg-red-500/90 hover:bg-red-600 text-white text-xs font-semibold transition-colors"
              title="Stop this answer"
              aria-label="Stop this answer"
            >
              Stop
            </button>
          ) : (
            <button
              type="submit"
              disabled={!input.trim() || !isAvailable || isBusy}
              className="p-2 rounded-lg bg-teal-500 hover:bg-teal-600 disabled:bg-gray-600 disabled:cursor-not-allowed text-white transition-colors"
              aria-label="Send message"
            >
              {isBusy ? (
                <FiLoader className="animate-spin" size={16} />
              ) : (
                <FiSend size={16} />
              )}
            </button>
          )}
        </form>
      </div>
    </div>
  )
}
