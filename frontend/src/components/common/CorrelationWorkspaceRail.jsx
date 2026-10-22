import { FiBookmark, FiChevronRight, FiChevronLeft, FiX, FiTrash2, FiExternalLink, FiLink2, FiCopy, FiCheck } from 'react-icons/fi'
import { useNavigate } from 'react-router-dom'
import { useState } from 'react'
import { useTheme } from '../../contexts/ThemeContext'
import { useAppStore } from '../../stores/appStore'
import { buildCorrelationRoute } from '../../utils/correlationWorkspace'

const TYPE_COLORS = {
  investigation: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
  ioc: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  system: 'bg-blue-500/15 text-blue-300 border-blue-500/30',
  tag: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  comment: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  attachment: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
  rule: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
  ipam: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  threat_actor: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  intel_report: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  hunt: 'bg-lime-500/15 text-lime-300 border-lime-500/30',
  intel_request: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30',
}

function friendlyType(type) {
  return String(type || 'entity').replace(/_/g, ' ')
}

export default function CorrelationWorkspaceRail() {
  const navigate = useNavigate()
  const { isDarkMode } = useTheme()

  const railOpen = useAppStore((s) => s.correlationRailOpen)
  const toggleRail = useAppStore((s) => s.toggleCorrelationRail)
  const entities = useAppStore((s) => s.correlationEntities)
  const removeEntity = useAppStore((s) => s.removeCorrelationEntity)
  const clearEntities = useAppStore((s) => s.clearCorrelationEntities)

  const pivotContext = useAppStore((s) => s.pivotContext)
  const removePivot = useAppStore((s) => s.removePivotContext)
  const clearPivot = useAppStore((s) => s.clearPivotContext)

  const workspaceNotes = useAppStore((s) => s.workspaceNotes)
  const setWorkspaceNotes = useAppStore((s) => s.setWorkspaceNotes)
  const [copied, setCopied] = useState(false)

  const panelBg = isDarkMode ? 'bg-[#101010] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const chipBase = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-gray-300' : 'bg-gray-50 border-gray-200 text-gray-700'

  const openEntity = (entity) => {
    const route = entity.route || buildCorrelationRoute(entity)
    navigate(route)
  }

  const copyWorkspaceSummary = () => {
    const lines = []
    lines.push(`Correlation Workspace Summary — ${new Date().toLocaleString()}`)
    if (workspaceNotes.trim()) {
      lines.push('', 'Notes:', workspaceNotes.trim())
    }
    if (pivotContext.length) {
      lines.push('', 'Pivot Trail:', ...pivotContext.map((c) => `  - ${c.label}`))
    }
    if (entities.length) {
      lines.push('', `Pinned Entities (${entities.length}):`,
        ...entities.map((e) => `  - [${friendlyType(e.type)}] ${e.label}${e.subtitle ? ` (${e.subtitle})` : ''}`))
    }
    navigator.clipboard.writeText(lines.join('\n')).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    }).catch(() => {})
  }

  const rightOffset = 'var(--chat-panel-width, 0px)'

  if (!railOpen) {
    return (
      <div className="fixed top-24 z-40" style={{ right: rightOffset }}>
        <button
          onClick={toggleRail}
          className={`h-12 w-10 rounded-l-lg border border-r-0 shadow-md flex items-center justify-center ${panelBg}`}
          title="Open Correlation Workspace"
          aria-label="Open Correlation Workspace"
        >
          <FiChevronLeft size={16} className={isDarkMode ? 'text-gray-300' : 'text-gray-700'} />
        </button>
      </div>
    )
  }

  return (
    <aside
      className={`fixed top-16 bottom-0 w-80 border-l z-40 flex flex-col ${panelBg}`}
      style={{ right: rightOffset }}
      aria-label="Correlation Workspace"
    >
      <div className={`px-3 py-2 border-b flex items-center justify-between ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <div className="flex items-center gap-2">
          <FiBookmark size={15} className={isDarkMode ? 'text-teal-300' : 'text-teal-600'} />
          <h3 className={`text-sm font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Correlation Workspace</h3>
        </div>
        <div className="flex items-center gap-1">
          <button
            onClick={copyWorkspaceSummary}
            className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#1d1d1d] text-gray-300' : 'hover:bg-gray-100 text-gray-700'}`}
            title="Copy workspace summary (notes, pivots, pinned entities) for a handoff"
            aria-label="Copy workspace summary"
          >
            {copied ? <FiCheck size={14} className="text-green-400" /> : <FiCopy size={14} />}
          </button>
          <button
            onClick={toggleRail}
            className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#1d1d1d] text-gray-300' : 'hover:bg-gray-100 text-gray-700'}`}
            title="Collapse Workspace"
            aria-label="Collapse Workspace"
          >
            <FiChevronRight size={16} />
          </button>
        </div>
      </div>

      <div className={`px-3 py-2 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <p className={`text-xs font-medium mb-1.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Notes</p>
        <textarea
          value={workspaceNotes}
          onChange={(e) => setWorkspaceNotes(e.target.value)}
          placeholder="Working notes for this session (persists across pages)..."
          rows={2}
          className={`w-full px-2 py-1.5 rounded border text-xs resize-none ${isDarkMode ? 'bg-[#151515] border-[#242424] text-gray-200 placeholder-gray-600' : 'bg-gray-50 border-gray-200 text-gray-800 placeholder-gray-400'}`}
        />
      </div>

      <div className={`px-3 py-2 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <div className="flex items-center justify-between mb-1.5">
          <p className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Pivot Trail</p>
          {pivotContext.length > 0 && (
            <button
              onClick={clearPivot}
              className={`text-[11px] ${isDarkMode ? 'text-gray-500 hover:text-red-400' : 'text-gray-500 hover:text-red-600'}`}
            >
              Clear
            </button>
          )}
        </div>
        {pivotContext.length === 0 ? (
          <p className={`text-[11px] ${isDarkMode ? 'text-gray-600' : 'text-gray-500'}`}>No pivot context yet.</p>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {pivotContext.slice(0, 6).map((chip, idx) => (
              <div key={`${chip.route}-${idx}`} className={`max-w-full px-2 py-1 rounded border text-[11px] flex items-center gap-1 ${chipBase}`}>
                <button className="truncate text-left hover:underline" onClick={() => navigate(chip.route)} title={chip.label}>{chip.label}</button>
                <button onClick={() => removePivot(idx)} className="opacity-70 hover:opacity-100" aria-label="Remove pivot chip">
                  <FiX size={10} />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="px-3 py-2 flex items-center justify-between">
        <p className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Pinned Entities ({entities.length})</p>
        {entities.length > 0 && (
          <button
            onClick={clearEntities}
            className={`text-[11px] flex items-center gap-1 ${isDarkMode ? 'text-gray-500 hover:text-red-400' : 'text-gray-500 hover:text-red-600'}`}
          >
            <FiTrash2 size={11} />
            Clear
          </button>
        )}
      </div>

      <div className="flex-1 overflow-y-auto px-2 pb-3">
        {entities.length === 0 ? (
          <div className={`mx-1 mt-2 p-3 rounded border text-xs ${isDarkMode ? 'bg-[#151515] border-[#242424] text-gray-500' : 'bg-gray-50 border-gray-200 text-gray-500'}`}>
            Pin entities from search, graph, or contextual suggestions to keep correlation context while you pivot.
          </div>
        ) : (
          <div className="space-y-2">
            {entities.map((entity) => {
              const colorClass = TYPE_COLORS[entity.type] || (isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-gray-300' : 'bg-gray-50 border-gray-200 text-gray-700')
              return (
                <div key={entity.key} className={`mx-1 p-2 rounded border ${isDarkMode ? 'bg-[#131313] border-[#262626]' : 'bg-white border-gray-200'}`}>
                  <div className="flex items-start gap-2">
                    <span className={`mt-0.5 px-1.5 py-0.5 rounded border text-[10px] font-medium ${colorClass}`}>{friendlyType(entity.type)}</span>
                    <div className="flex-1 min-w-0">
                      <p className={`text-xs font-medium truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`} title={entity.label}>{entity.label}</p>
                      {entity.subtitle ? (
                        <p className={`text-[11px] truncate ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`} title={entity.subtitle}>{entity.subtitle}</p>
                      ) : null}
                    </div>
                  </div>
                  <div className="mt-2 flex items-center gap-1.5">
                    <button
                      onClick={() => openEntity(entity)}
                      className={`px-2 py-1 rounded text-[11px] flex items-center gap-1 ${isDarkMode ? 'bg-teal-500/20 text-teal-300 hover:bg-teal-500/30' : 'bg-teal-100 text-teal-700 hover:bg-teal-200'}`}
                    >
                      <FiExternalLink size={10} />
                      Open
                    </button>
                    <button
                      onClick={() => {
                        const route = entity.route || buildCorrelationRoute(entity)
                        navigate(`${route}${route.includes('?') ? '&' : '?'}from=workspace`)
                      }}
                      className={`px-2 py-1 rounded text-[11px] flex items-center gap-1 ${isDarkMode ? 'bg-[#1f1f1f] text-gray-300 hover:bg-[#272727]' : 'bg-gray-100 text-gray-700 hover:bg-gray-200'}`}
                    >
                      <FiLink2 size={10} />
                      Pivot
                    </button>
                    <button
                      onClick={() => removeEntity(entity.key)}
                      className={`ml-auto p-1 rounded ${isDarkMode ? 'text-gray-500 hover:text-red-400 hover:bg-red-500/10' : 'text-gray-500 hover:text-red-600 hover:bg-red-50'}`}
                      aria-label="Remove pinned entity"
                    >
                      <FiX size={12} />
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </aside>
  )
}
