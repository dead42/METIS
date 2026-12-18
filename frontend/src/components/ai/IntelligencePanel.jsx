import { useState, useCallback, useEffect, useRef } from 'react'
import { FiZap, FiSearch, FiDatabase, FiAlertTriangle, FiChevronDown, FiChevronRight, FiRefreshCw, FiCpu, FiClock } from 'react-icons/fi'
import { aiInvestigationBriefing, aiSSEFormPost, describeAIError } from '../../api/client'
import toast from 'react-hot-toast'
import { useMissionId } from '../missions/missionScope'

/**
 * IntelligencePanel — AI-powered intelligence briefing for an investigation.
 * 
 * Shows a "Generate Briefing" button that triggers the AI to gather data from
 * all available sources (ES indices, IPAM, related investigations, rules) and
 * produce a structured intelligence report.
 */
export default function IntelligencePanel({ investigationId, investigation }) {
  const missionId = useMissionId()
  return <ScopedIntelligencePanel key={`${missionId || 'global'}:${investigationId}`}
    missionId={missionId} investigationId={investigationId} investigation={investigation} />
}

function ScopedIntelligencePanel({ missionId, investigationId }) {
  const [briefing, setBriefing] = useState(null)
  const [loading, setLoading] = useState(false)
  const [expanded, setExpanded] = useState(true)
  const [toolCallsExpanded, setToolCallsExpanded] = useState(false)
  const [error, setError] = useState(null)
  const [progress, setProgress] = useState([])
  const abortRef = useRef(null)

  // Stop a running briefing when the panel goes away.
  useEffect(() => () => {
    if (abortRef.current) abortRef.current.abort()
  }, [])

  const generateBriefing = useCallback(async () => {
    setLoading(true)
    setError(null)
    setBriefing(null)
    setProgress([])
    if (abortRef.current) abortRef.current.abort()
    const controller = new AbortController()
    abortRef.current = controller

    try {
      let finalResult = null
      await aiSSEFormPost(
        `/investigations/${investigationId}/ai/briefing/stream`,
        {},
        (eventType, data) => {
          if (controller.signal.aborted) return
          if (eventType === 'status') {
            setProgress(prev => [...prev, data.message])
          } else if (eventType === 'done') {
            finalResult = data
          } else if (eventType === 'error') {
            throw new Error(data.error || 'Briefing failed')
          }
        },
        controller.signal,
        missionId,
      )
      if (controller.signal.aborted) return
      if (finalResult) {
        setBriefing(finalResult)
      } else {
        // Fallback to the non-streaming endpoint if the stream produced no result
        const result = await aiInvestigationBriefing(investigationId, null, missionId)
        if (!controller.signal.aborted) setBriefing(result)
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return
      const msg = describeAIError(err)
      setError(msg)
      toast.error(msg)
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }, [investigationId, missionId])


  // Parse briefing sections from markdown-like response
  const parseSections = (text) => {
    if (!text) return []
    
    // Strip out <think>...</think> tags (AI reasoning that shouldn't be shown)
    let cleanedText = text.replace(/<think>[\s\S]*?<\/think>/gi, '').trim()
    
    // Also strip any remaining standalone tags
    cleanedText = cleanedText.replace(/<\/?think>/gi, '').trim()
    
    const sections = []
    const lines = cleanedText.split('\n')
    let currentSection = null

    for (const line of lines) {
      // Detect section headers (** bold ** or ## heading)
      const boldMatch = line.match(/^\*\*(.+?)\*\*:?\s*$/) || line.match(/^##\s*(.+)$/)
      const dashHeaderMatch = line.match(/^-\s*\*\*(.+?)\*\*:?\s*(.*)$/)

      if (boldMatch) {
        if (currentSection) sections.push(currentSection)
        currentSection = { title: boldMatch[1].trim(), content: [] }
      } else if (dashHeaderMatch && !currentSection) {
        // Handle "- **Section**: content" at top level
        if (currentSection) sections.push(currentSection)
        currentSection = { title: dashHeaderMatch[1].trim(), content: [dashHeaderMatch[2] || ''] }
      } else if (currentSection) {
        currentSection.content.push(line)
      } else {
        // Content before any section header
        if (!sections.length && !currentSection) {
          currentSection = { title: 'Overview', content: [line] }
        }
      }
    }
    if (currentSection) sections.push(currentSection)
    return sections
  }

  // Get icon for section type
  const getSectionIcon = (title) => {
    const t = title.toLowerCase()
    if (t.includes('asset') || t.includes('ipam')) return <FiDatabase className="text-blue-400" size={14} />
    if (t.includes('elasticsearch') || t.includes('evidence') || t.includes('log')) return <FiSearch className="text-teal-400" size={14} />
    if (t.includes('related') || t.includes('investigation')) return <FiZap className="text-purple-400" size={14} />
    if (t.includes('detection') || t.includes('rule') || t.includes('coverage')) return <FiAlertTriangle className="text-amber-400" size={14} />
    if (t.includes('also') || t.includes('suggest') || t.includes('recommend')) return <FiZap className="text-orange-400" size={14} />
    if (t.includes('summary') || t.includes('overview')) return <FiCpu className="text-cyan-400" size={14} />
    return <FiSearch className="text-gray-400" size={14} />
  }

  return (
    <div className="card">
      <div 
        className="flex items-center justify-between cursor-pointer"
        onClick={() => setExpanded(!expanded)}
      >
        <div className="flex items-center gap-2">
          <FiCpu className="text-purple-400" size={18} />
          <h3 className="font-semibold dark:text-white text-gray-900">Intelligence Briefing</h3>
        </div>
        <div className="flex items-center gap-2">
          {briefing && (
            <span className="text-xs dark:text-gray-400 text-gray-500 flex items-center gap-1">
              <FiClock size={12} />
              {(briefing.duration_ms / 1000).toFixed(1)}s
            </span>
          )}
          {expanded ? <FiChevronDown size={16} className="dark:text-gray-400 text-gray-500" /> : <FiChevronRight size={16} className="dark:text-gray-400 text-gray-500" />}
        </div>
      </div>

      {expanded && (
        <div className="mt-4">
          {/* Generate / Refresh button */}
          {!briefing && !loading && (
            <div className="text-center py-6">
              <p className="text-sm dark:text-gray-400 text-gray-500 mb-3">
                Generate a comprehensive AI intelligence briefing that queries all available data sources
                — Elasticsearch indices, IPAM, related investigations, and detection rules.
              </p>
              <button
                onClick={generateBriefing}
                className="btn-primary flex items-center gap-2 mx-auto"
              >
                <FiZap size={16} />
                Generate Intelligence Briefing
              </button>
            </div>
          )}

          {/* Loading state */}
          {loading && (
            <div className="text-center py-8">
              <div className="inline-flex flex-col items-start gap-2 px-4 py-3 bg-purple-500/10 border border-purple-500/20 rounded-lg text-left">
                <div className="flex items-center gap-3">
                  <div className="animate-spin">
                    <FiRefreshCw size={18} className="text-purple-400" />
                  </div>
                  <div>
                    <p className="text-sm font-medium dark:text-white text-gray-900">Gathering intelligence...</p>
                    <p className="text-xs dark:text-gray-400 text-gray-500">Querying ES indices, IPAM, rules, and related investigations</p>
                  </div>
                </div>
                {progress.length > 0 && (
                  <ul className="mt-1 space-y-0.5 pl-8">
                    {progress.map((msg, i) => (
                      <li key={i} className={`text-xs ${i === progress.length - 1 ? 'text-purple-300 font-medium' : 'dark:text-gray-500 text-gray-400'}`}>
                        {i === progress.length - 1 ? '→ ' : '✓ '}{msg}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}

          {/* Error state */}
          {error && !loading && (
            <div className="bg-red-500/10 border border-red-500/20 rounded-lg p-3 mb-3">
              <p className="text-sm text-red-400">{error}</p>
              <button
                onClick={generateBriefing}
                className="text-xs text-red-300 hover:text-red-200 mt-2 underline"
              >
                Try again
              </button>
            </div>
          )}

          {/* Briefing content */}
          {briefing && !loading && (
            <div className="space-y-3">
              {/* Model/duration caption + Refresh button */}
              <div className="flex items-center justify-between">
                <span className="text-xs dark:text-gray-500 text-gray-400">
                  Generated by {briefing.model} · {(briefing.duration_ms / 1000).toFixed(1)}s
                </span>
                <button
                  onClick={generateBriefing}
                  className="text-xs dark:text-gray-400 text-gray-500 hover:text-teal-400 flex items-center gap-1 transition-colors"
                >
                  <FiRefreshCw size={12} />
                  Refresh
                </button>
              </div>

              {/* Parsed sections */}
              {(() => {
                const sections = parseSections(briefing.response)
                if (sections.length === 0) {
                  // Fallback: render as plain text
                  return (
                    <div className="text-sm dark:text-gray-300 text-gray-700 whitespace-pre-wrap leading-relaxed">
                      {briefing.response}
                    </div>
                  )
                }
                return sections.map((section, idx) => (
                  <BriefingSection
                    key={idx}
                    title={section.title}
                    icon={getSectionIcon(section.title)}
                    content={section.content.join('\n').trim()}
                  />
                ))
              })()}

              {/* Tool calls summary */}
              {briefing.tool_calls && briefing.tool_calls.length > 0 && (
                <div className="mt-4 border-t border-[#2a2a2a] pt-3">
                  <button
                    onClick={() => setToolCallsExpanded(!toolCallsExpanded)}
                    className="flex items-center gap-2 text-xs dark:text-gray-500 text-gray-400 hover:text-gray-300 transition-colors w-full"
                  >
                    {toolCallsExpanded ? <FiChevronDown size={12} /> : <FiChevronRight size={12} />}
                    <FiDatabase size={12} />
                    {briefing.tool_calls.length} data source queries • {briefing.model}
                  </button>
                  {toolCallsExpanded && (
                    <div className="mt-2 space-y-1">
                      {briefing.tool_calls.map((tc, i) => (
                        <div key={i} className="text-xs font-mono dark:bg-[#0a0a0a] bg-gray-100 dark:text-gray-400 text-gray-600 p-2 rounded border dark:border-[#1a1a1a] border-gray-200">
                          <span className="text-teal-400">{tc.tool}</span>
                          <span className="dark:text-gray-600 text-gray-400">(</span>
                          {Object.entries(tc.arguments || {}).map(([k, v], j) => (
                            <span key={k}>
                              {j > 0 && ', '}
                              <span className="dark:text-gray-500 text-gray-500">{k}=</span>
                              <span className="text-amber-400">"{String(v).slice(0, 50)}"</span>
                            </span>
                          ))}
                          <span className="dark:text-gray-600 text-gray-400">)</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}


/**
 * Collapsible briefing section
 */
function BriefingSection({ title, icon, content }) {
  const [expanded, setExpanded] = useState(true)

  if (!content) return null

  return (
    <div className="dark:bg-[#0d0d0d] bg-gray-50 rounded-lg border dark:border-[#1a1a1a] border-gray-200 overflow-hidden">
      <button
        onClick={() => setExpanded(!expanded)}
        className="flex items-center gap-2 w-full px-3 py-2 hover:bg-gray-100 dark:hover:bg-[#151515] transition-colors text-left"
      >
        {icon}
        <span className="text-sm font-medium dark:text-gray-200 text-gray-800 flex-1">{title}</span>
        {expanded ? <FiChevronDown size={14} className="dark:text-gray-500 text-gray-400" /> : <FiChevronRight size={14} className="dark:text-gray-500 text-gray-400" />}
      </button>
      {expanded && (
        <div className="px-3 pb-3 text-sm dark:text-gray-300 text-gray-700 leading-relaxed whitespace-pre-wrap border-t dark:border-[#1a1a1a] border-gray-200">
          <div className="mt-2">
            <FormattedContent text={content} />
          </div>
        </div>
      )}
    </div>
  )
}


/**
 * Simple markdown-like formatting for briefing content
 */
function FormattedContent({ text }) {
  if (!text) return null

  // Process the text line by line for basic formatting
  const lines = text.split('\n')
  const elements = []

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    
    // Bullet points
    if (line.match(/^\s*[-•]\s/)) {
      elements.push(
        <div key={i} className="flex gap-2 ml-2 my-0.5">
          <span className="text-teal-400 mt-0.5 flex-shrink-0">•</span>
          <span>{formatInline(line.replace(/^\s*[-•]\s/, ''))}</span>
        </div>
      )
    }
    // Numbered items
    else if (line.match(/^\s*\d+\.\s/)) {
      const num = line.match(/^\s*(\d+)\./)[1]
      elements.push(
        <div key={i} className="flex gap-2 ml-2 my-0.5">
          <span className="text-teal-400 mt-0.5 flex-shrink-0 text-xs font-mono w-4 text-right">{num}.</span>
          <span>{formatInline(line.replace(/^\s*\d+\.\s/, ''))}</span>
        </div>
      )
    }
    // Sub-headers (bolded lines)
    else if (line.match(/^\*\*(.+)\*\*/)) {
      elements.push(
        <p key={i} className="font-semibold dark:text-gray-200 text-gray-800 mt-2 mb-1">
          {formatInline(line)}
        </p>
      )
    }
    // Empty lines
    else if (!line.trim()) {
      elements.push(<div key={i} className="h-1" />)
    }
    // Regular text
    else {
      elements.push(
        <p key={i} className="my-0.5">{formatInline(line)}</p>
      )
    }
  }

  return <>{elements}</>
}


/**
 * Format inline markdown: **bold**, *italic*, `code`, highlight IPs/IOCs
 */
function formatInline(text) {
  if (!text) return text

  const parts = []
  let remaining = text
  let key = 0

  while (remaining) {
    // Bold
    const boldMatch = remaining.match(/\*\*(.+?)\*\*/)
    // Code
    const codeMatch = remaining.match(/`(.+?)`/)
    // IP addresses
    const ipMatch = remaining.match(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/)

    // Find earliest match
    const matches = [
      boldMatch && { type: 'bold', match: boldMatch },
      codeMatch && { type: 'code', match: codeMatch },
      ipMatch && { type: 'ip', match: ipMatch },
    ].filter(Boolean).sort((a, b) => a.match.index - b.match.index)

    if (matches.length === 0) {
      parts.push(remaining)
      break
    }

    const first = matches[0]
    const before = remaining.slice(0, first.match.index)
    if (before) parts.push(before)

    if (first.type === 'bold') {
      parts.push(<strong key={key++} className="dark:text-white text-gray-900">{first.match[1]}</strong>)
    } else if (first.type === 'code') {
      parts.push(<code key={key++} className="px-1 py-0.5 bg-[#1a1a1a] dark:bg-[#0a0a0a] border border-[#2a2a2a] rounded text-xs text-teal-300">{first.match[1]}</code>)
    } else if (first.type === 'ip') {
      parts.push(<span key={key++} className="text-amber-400 font-mono text-xs">{first.match[1]}</span>)
    }

    remaining = remaining.slice(first.match.index + first.match[0].length)
  }

  return <>{parts}</>
}
