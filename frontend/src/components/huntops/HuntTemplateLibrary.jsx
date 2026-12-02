import { useState, useMemo } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { useMissionNavigate, useMissionScope, withMission } from '../missions/missionScope'
import {
  FiBookmark, FiSearch, FiCrosshair, FiLayers, FiActivity,
  FiDatabase, FiCalendar, FiRefreshCw, FiEye, FiEdit2,
  FiAlertTriangle, FiX, FiCopy
} from 'react-icons/fi'
import { toast } from 'react-hot-toast'
import { useTheme } from '../../contexts/ThemeContext'
import { getHuntTemplates, useHuntTemplate } from '../../api/client'

const PRIORITY_COLORS = {
  critical: 'bg-red-500/20 text-red-400',
  high:     'bg-orange-500/20 text-orange-400',
  medium:   'bg-yellow-500/20 text-yellow-400',
  low:      'bg-blue-500/20 text-blue-400',
}

const HUNT_TYPE_LABELS = {
  hypothesis:    'Hypothesis',
  intelligence:  'Intelligence',
  situational:   'Situational',
  baseline:      'Baseline',
  model_assisted:'Model Assisted',
  custom:        'Custom',
}

function Badge({ children, colorClass }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium ${colorClass}`}>
      {children}
    </span>
  )
}

export default function HuntTemplateLibrary() {
  const { isDarkMode } = useTheme()
  const navigate = useMissionNavigate()
  const scope = useMissionScope()
  const queryClient = useQueryClient()

  const [search, setSearch] = useState('')
  const [priorityFilter, setPriorityFilter] = useState('')
  const [typeFilter, setTypeFilter] = useState('')

  const bg        = isDarkMode ? 'bg-[#0f0f0f]'             : 'bg-gray-50'
  const cardBg    = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary   = isDarkMode ? 'text-white'    : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const inputBg   = isDarkMode ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'

  const { data, isLoading, isError } = useQuery({
    queryKey: ['huntTemplates'],
    queryFn: getHuntTemplates,
    staleTime: 30000,
  })

  const allTemplates = data?.items || []

  const templates = useMemo(() => {
    let list = allTemplates
    if (search.trim()) {
      const q = search.toLowerCase()
      list = list.filter(t =>
        t.title?.toLowerCase().includes(q) ||
        t.hypothesis?.toLowerCase().includes(q) ||
        t.objective?.toLowerCase().includes(q) ||
        t.mission?.toLowerCase().includes(q)
      )
    }
    if (priorityFilter) list = list.filter(t => t.priority === priorityFilter)
    if (typeFilter)     list = list.filter(t => t.hunt_type === typeFilter)
    return list
  }, [allTemplates, search, priorityFilter, typeFilter])

  const useMutation_ = useMutation({
    mutationFn: ({ id, title }) => useHuntTemplate(id, title, scope.mission?.id),
    onSuccess: (newHunt) => {
      queryClient.invalidateQueries({ queryKey: ['huntOperations'] })
      if (scope.id) queryClient.invalidateQueries({ queryKey: ['mission', scope.id] })
      toast.success('Hunt created from template!')
      if (newHunt?.id) navigate(`/hunt-ops/${newHunt.id}?edit=1`)
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to create hunt from template'),
  })

  const displayTitle = (title) =>
    (title || '').replace(/^\[Template\]\s*/i, '').trim() || 'Untitled Template'

  const hasFilters = search || priorityFilter || typeFilter
  const clearFilters = () => { setSearch(''); setPriorityFilter(''); setTypeFilter('') }

  return (
    <div className={`space-y-6 ${bg} min-h-screen -mx-6 -my-6 px-6 py-6`}>
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <div className={`flex items-center gap-2 text-sm ${textSecondary} mb-1`}>
            <Link to={withMission('/hunt-ops', scope.id)} className="hover:text-teal-500 transition-colors">Hunt Ops</Link>
            <span>/</span>
            <span className={textPrimary}>Template Library</span>
          </div>
          <h1 className={`text-2xl font-bold flex items-center gap-2 ${textPrimary}`}>
            <FiBookmark size={22} className="text-yellow-400" />
            Template Library
          </h1>
          <p className={`text-sm mt-1 ${textSecondary}`}>
            Reusable hunt blueprints — select one to start a new hunt operation pre-populated with phases and hypotheses.
          </p>
          <p className={`text-sm ${textSecondary}`}>New hunts save to: {scope.mission?.name ?? (scope.id ? 'Selected mission' : 'Global Operations')}</p>
          {scope.id && !scope.canCreate && <p className={`text-sm ${textSecondary}`}>New hunts require edit access to an active shared mission.</p>}
        </div>
        <Link
          to={withMission('/hunt-ops', scope.id)}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg border text-sm transition-all ${
            isDarkMode
              ? 'bg-[#2a2a2a] border-[#3a3a3a] text-gray-300 hover:text-white'
              : 'bg-white border-gray-300 text-gray-600 hover:text-gray-900'
          }`}
        >
          <FiCrosshair size={15} />
          Back to Hunt Ops
        </Link>
      </div>

      {/* Filters */}
      <div className={`p-4 rounded-xl border ${cardBg} flex flex-wrap gap-3 items-center`}>
        <div className="relative flex-1 min-w-[220px]">
          <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={15} />
          <input
            type="text"
            placeholder="Search templates…"
            value={search}
            onChange={e => setSearch(e.target.value)}
            className={`w-full pl-9 pr-4 py-2 rounded-lg border ${inputBg} focus:ring-2 focus:ring-yellow-500/50 focus:border-transparent text-sm`}
          />
        </div>
        <select
          value={priorityFilter}
          onChange={e => setPriorityFilter(e.target.value)}
          className={`px-3 py-2 rounded-lg border text-sm ${inputBg}`}
        >
          <option value="">All Priorities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          value={typeFilter}
          onChange={e => setTypeFilter(e.target.value)}
          className={`px-3 py-2 rounded-lg border text-sm ${inputBg}`}
        >
          <option value="">All Types</option>
          <option value="hypothesis">Hypothesis</option>
          <option value="intelligence">Intelligence</option>
          <option value="situational">Situational</option>
          <option value="baseline">Baseline</option>
          <option value="model_assisted">Model Assisted</option>
          <option value="custom">Custom</option>
        </select>
        {hasFilters && (
          <button
            onClick={clearFilters}
            className={`flex items-center gap-1 px-3 py-2 rounded-lg text-sm border transition-all ${
              isDarkMode ? 'border-[#3a3a3a] text-gray-400 hover:text-gray-200' : 'border-gray-300 text-gray-500 hover:text-gray-700'
            }`}
          >
            <FiX size={14} /> Clear
          </button>
        )}
        <span className={`ml-auto text-sm ${textSecondary}`}>
          {templates.length} {templates.length === 1 ? 'template' : 'templates'}
          {allTemplates.length !== templates.length && ` of ${allTemplates.length}`}
        </span>
      </div>

      {/* Content */}
      {isLoading ? (
        <div className="flex items-center justify-center py-24">
          <div className="spinner" />
        </div>
      ) : isError ? (
        <div className={`flex flex-col items-center justify-center py-24 ${textSecondary}`}>
          <FiAlertTriangle size={40} className="mb-3 text-red-400 opacity-60" />
          <p className="font-medium">Failed to load templates</p>
        </div>
      ) : templates.length === 0 ? (
        <div className={`flex flex-col items-center justify-center py-24 ${textSecondary}`}>
          <FiBookmark size={48} className="mb-4 opacity-20" />
          <p className="text-lg font-medium">
            {hasFilters ? 'No templates match your filters' : 'No templates yet'}
          </p>
          <p className="text-sm mt-1">
            {hasFilters
              ? 'Try adjusting your search or filters'
              : 'Save an existing hunt as a template using "Save as Template" from any hunt\'s overview tab'}
          </p>
          {hasFilters && (
            <button onClick={clearFilters} className="mt-4 text-teal-500 hover:text-teal-400 text-sm flex items-center gap-1">
              <FiX size={14} /> Clear filters
            </button>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
          {templates.map(template => {
            const title = displayTitle(template.title)
            const isPending = useMutation_.isPending && useMutation_.variables?.id === template.id
            const borderColor =
              template.priority === 'critical' ? 'border-l-red-500' :
              template.priority === 'high'     ? 'border-l-orange-500' :
              template.priority === 'medium'   ? 'border-l-yellow-500' : 'border-l-blue-400'

            return (
              <div key={template.id} className={`flex flex-col p-5 rounded-xl border border-l-4 ${borderColor} ${cardBg} hover:shadow-lg transition-all`}>
                {/* Title row */}
                <div className="flex items-start justify-between gap-2 mb-2">
                  <h3 className={`font-semibold text-base leading-snug ${textPrimary} line-clamp-2`}>
                    {title}
                  </h3>
                  <Badge colorClass={isDarkMode ? 'bg-yellow-500/15 text-yellow-400' : 'bg-yellow-100 text-yellow-700'}>
                    Template
                  </Badge>
                </div>

                {/* Description */}
                {(template.hypothesis || template.mission || template.objective) && (
                  <p className={`text-sm ${textSecondary} line-clamp-3 mb-3`}>
                    {template.hypothesis || template.mission || template.objective}
                  </p>
                )}

                {/* Priority + type badges */}
                <div className="flex flex-wrap gap-1.5 mb-3">
                  <Badge colorClass={PRIORITY_COLORS[template.priority] || PRIORITY_COLORS.medium}>
                    {template.priority}
                  </Badge>
                  {template.hunt_type && (
                    <Badge colorClass={isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-600'}>
                      {HUNT_TYPE_LABELS[template.hunt_type] || template.hunt_type}
                    </Badge>
                  )}
                  {template.tlp && (
                    <Badge colorClass={isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-500'}>
                      {template.tlp?.toUpperCase().startsWith('TLP:') ? template.tlp.toUpperCase() : `TLP:${template.tlp?.toUpperCase()}`}
                    </Badge>
                  )}
                </div>

                {/* Stats row */}
                <div className={`flex items-center gap-4 text-xs ${textSecondary} pb-3 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
                  <span title="Phases"><FiLayers size={12} className="inline mr-1" />{template.phase_count || 0} phases</span>
                  {(template.hypothesis_count || 0) > 0 && (
                    <span title="Hypotheses"><FiActivity size={12} className="inline mr-1" />{template.hypothesis_count} hypotheses</span>
                  )}
                  {(template.evidence_count || 0) > 0 && (
                    <span title="Evidence"><FiDatabase size={12} className="inline mr-1" />{template.evidence_count} evidence</span>
                  )}
                  {template.created_at && (
                    <span className="ml-auto" title="Created">
                      <FiCalendar size={11} className="inline mr-1" />
                      {new Date(template.created_at).toLocaleDateString()}
                    </span>
                  )}
                </div>

                {/* Actions */}
                <div className="flex items-center gap-2 mt-3">
                  <button
                    onClick={() => useMutation_.mutate({ id: template.id, title: template.title })}
                    disabled={useMutation_.isPending || !scope.canCreate}
                    className={`flex-1 flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                      isDarkMode
                        ? 'bg-yellow-500/20 hover:bg-yellow-500/30 text-yellow-300 border border-yellow-500/30'
                        : 'bg-yellow-50 hover:bg-yellow-100 text-yellow-800 border border-yellow-200'
                    } disabled:opacity-50`}
                  >
                    {isPending
                      ? <><FiRefreshCw size={14} className="animate-spin" /> Creating…</>
                      : <><FiCopy size={14} /> Use Template</>}
                  </button>
                  <Link
                    to={withMission(`/hunt-ops/${template.id}?edit=1`, scope.id)}
                    className={`p-2 rounded-lg border transition-all ${
                      isDarkMode
                        ? 'border-[#3a3a3a] text-gray-400 hover:text-teal-400 hover:border-teal-500/40'
                        : 'border-gray-200 text-gray-400 hover:text-teal-600 hover:border-teal-300'
                    }`}
                    title="Edit template"
                  >
                    <FiEdit2 size={15} />
                  </Link>
                  <Link
                    to={withMission(`/hunt-ops/${template.id}`, scope.id)}
                    className={`p-2 rounded-lg border transition-all ${
                      isDarkMode
                        ? 'border-[#3a3a3a] text-gray-400 hover:text-gray-200 hover:border-[#4a4a4a]'
                        : 'border-gray-200 text-gray-400 hover:text-gray-700 hover:border-gray-300'
                    }`}
                    title="Preview template"
                  >
                    <FiEye size={15} />
                  </Link>
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
