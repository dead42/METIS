import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FiShield, FiRefreshCw, FiChevronDown, FiChevronRight, FiPaperclip } from 'react-icons/fi'
import toast from 'react-hot-toast'
import {
  getSecurityOnionSources, getSecurityOnionStatus, getInvestigationSecurityOnion, getSecurityOnionHost, getSecurityOnionDomain, createComment,
} from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { getSecurityOnionCoverage } from './securityOnionCoverage'

const TIME_RANGES = [
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
]

const detail = (err) => err?.response?.data?.detail || err?.message || 'Security Onion lookup failed'
const list = (rows, unit) => (rows || []).map((row) => `${row.key} (${row.count}${unit ? ` ${unit}` : ''})`).join(', ') || 'none'

/**
 * SecurityOnionPanel shows what the Security Onion grid has recorded for the
 * IPs and domains on a case. It is read-only and does not use AI. Anything
 * shown here is a lead until an analyst reviews and attaches it to the case.
 * onCoverageChange?.({ status, detail }) reports only this case's Security
 * Onion summary: matched, checked_no_match, failed, or not_checked.
 */
export default function SecurityOnionPanel({ investigationId, user, onCoverageChange }) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [timeRange, setTimeRange] = useState('7d')
  const [sourceId, setSourceId] = useState('')
  const [openIndicator, setOpenIndicator] = useState(null)
  const [draft, setDraft] = useState(null)
  const callbackRef = useRef(onCoverageChange)
  callbackRef.current = onCoverageChange

  const { data: sourceData, error: sourcesError, isLoading: sourcesLoading } = useQuery({
    queryKey: ['security-onion-sources'],
    queryFn: getSecurityOnionSources,
    staleTime: 5 * 60 * 1000,
    retry: false,
  })
  const sources = sourceData?.sources || []
  useEffect(() => {
    if (!sourceData) return
    if (sourceId && !sources.some(source => String(source.source_id) === sourceId)) {
      setSourceId('')
      setOpenIndicator(null)
      setDraft(null)
    } else if (!sourceId && sources.length === 1) {
      setSourceId(String(sources[0].source_id))
    }
  }, [sourceData, sourceId])
  const selectedSource = sources.find(source => String(source.source_id) === sourceId)
  const { data: status, error: statusError, isLoading: statusLoading } = useQuery({
    queryKey: ['security-onion-status', sourceId],
    queryFn: () => getSecurityOnionStatus(sourceId),
    enabled: !!selectedSource,
    staleTime: 5 * 60 * 1000,
    retry: false,
  })
  const enabled = !!selectedSource && !!status?.configured && status.reachable !== false && !!investigationId

  const { data, isLoading, isFetching, error, refetch } = useQuery({
    queryKey: ['security-onion-case', investigationId, sourceId, timeRange],
    queryFn: () => getInvestigationSecurityOnion(investigationId, timeRange, sourceId),
    enabled,
    staleTime: 60 * 1000,
    retry: false,
  })

  const { data: pivot, isFetching: pivotLoading, error: pivotError } = useQuery({
    queryKey: ['security-onion-pivot', sourceId, openIndicator?.kind, openIndicator?.value, timeRange],
    queryFn: () => (openIndicator.kind === 'ip'
      ? getSecurityOnionHost(openIndicator.value, timeRange, sourceId)
      : getSecurityOnionDomain(openIndicator.value, timeRange, sourceId)),
    enabled: enabled && !!openIndicator,
    staleTime: 60 * 1000,
    retry: false,
  })

  useEffect(() => {
    let coverage
    if (sourcesLoading) coverage = { status: 'not_checked', detail: 'Security Onion sources are loading.' }
    else if (sourcesError) coverage = { status: 'failed', detail: 'Security Onion sources could not be loaded.' }
    else if (!selectedSource && sources.length) coverage = { status: 'not_checked', detail: 'Select a Security Onion source to check this case.' }
    else {
      coverage = getSecurityOnionCoverage({ investigationId, statusLoading, statusError, status, isFetching, error, data })
      if (selectedSource) coverage = { ...coverage, detail: `${selectedSource.source_name} (source ${selectedSource.source_id}): ${coverage.detail}` }
    }
    callbackRef.current?.(coverage)
  }, [investigationId, sourcesLoading, sourcesError, selectedSource, sources.length, statusLoading, statusError, status, isFetching, error, data])

  const attachMutation = useMutation({
    mutationFn: (text) => createComment({
      investigationId, analyst: user?.name, analyst_id: user?.analyst_id, comment_type: 'finding', text,
    }),
    onSuccess: () => {
      setDraft(null)
      queryClient.invalidateQueries({ queryKey: ['comments', String(investigationId)] })
      queryClient.invalidateQueries({ queryKey: ['comments', investigationId] })
      queryClient.invalidateQueries({ queryKey: ['timeline', String(investigationId)] })
      toast.success('Attached to the case as a finding')
    },
    onError: (err) => toast.error(detail(err)),
  })

  // The panel does not exist for deployments without a Security Onion source.
  if (sourcesError) return <p role="alert" className="text-amber-500">Security Onion sources could not be loaded.</p>
  if (!sources.length) return null

  const provenance = (p) => p
    ? `Source: Security Onion ${p.source_name} (ID ${p.source_id}); collection run ${p.collection_run_id}; indices ${[].concat(p.index).join(', ')}; indicators ${JSON.stringify(p.indicators)}; window [${p.window.start}, ${p.window.end}) UTC; retrieved ${p.retrieved_at}; aggregation results may be limited or approximate: ${p.aggregations_truncated_or_approximate ? 'yes' : 'no reported omissions'}.`
    : 'Collection provenance unavailable; do not treat this summary as reproducible.'

  const attachAlerts = () => {
    const alerts = data.alerts
    setDraft({ text: [
      `Security Onion alerts involving this case's addresses: ${alerts.total}.`,
      `Top rules: ${list(alerts.top_rules)}.`,
      `Severity: ${list(alerts.by_severity)}.`,
      `Addresses searched: ${data.indicators.ip.join(', ')}.`,
      `Displayed alerts: ${alerts.returned_count ?? alerts.alerts.length} of ${alerts.total}; records truncated: ${alerts.records_truncated ? 'yes' : 'no'}.`,
      `Omitted indicators: ${JSON.stringify(data.indicators_omitted ?? 'unknown')}.`,
    ].join('\n'), provenance: alerts.provenance })
  }

  const attachPivot = () => {
    const lines = openIndicator.kind === 'ip'
      ? [
          `Security Onion Zeek activity for ${pivot.ip}: ${pivot.total_events} events.`,
          `Log types: ${list(pivot.log_types)}.`,
          `Contacted: ${list(pivot.contacted, 'connections')}.`,
          `Destination ports: ${list(pivot.destination_ports)}.`,
          `Contacted by: ${list(pivot.contacted_by, 'connections')}.`,
          `DNS queries: ${list(pivot.dns_queries)}.`,
          `First seen ${pivot.first_seen || 'n/a'}, last seen ${pivot.last_seen || 'n/a'}.`,
        ]
      : [
          `Security Onion DNS activity for ${pivot.domain}: ${pivot.total_queries} queries.`,
          `Queried by: ${list(pivot.queried_by, 'queries')}.`,
          `First seen ${pivot.first_seen || 'n/a'}, last seen ${pivot.last_seen || 'n/a'}.`,
        ]
    setDraft({ text: lines.join('\n'), provenance: pivot.provenance })
  }

  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const heading = isDarkMode ? 'text-white' : 'text-gray-900'
  const muted = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const rowBg = isDarkMode ? 'bg-[#111] hover:bg-[#222]' : 'bg-gray-50 hover:bg-gray-100'
  const attachButton = 'flex items-center gap-1 text-xs text-teal-500 hover:text-teal-400 disabled:opacity-50'
  const indicators = [
    ...(data?.hosts || []).map((h) => ({ kind: 'ip', value: h.ip, count: h.zeek_events, unit: 'Zeek events' })),
    ...(data?.domains || []).map((d) => ({ kind: 'domain', value: d.domain, count: d.dns_queries, unit: 'DNS queries' })),
  ]

  return (
    <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
      <div className="flex items-center justify-between gap-2 px-4 py-3 border-b border-inherit">
        <h3 className={`text-sm font-semibold ${heading} flex items-center gap-2`}>
          <FiShield size={14} className="text-teal-400" />
          Security Onion
        </h3>
        <div className="flex items-center gap-2">
          <select
            value={sourceId}
            onChange={(e) => { setSourceId(e.target.value); setOpenIndicator(null); setDraft(null) }}
            aria-label="Security Onion source"
            className={`text-xs rounded px-2 py-1 border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a] text-gray-300' : 'bg-white border-gray-200 text-gray-700'}`}
          >
            <option value="">Select source</option>
            {sources.map(source => <option key={source.source_id} value={source.source_id}>{source.source_name} (#{source.source_id})</option>)}
          </select>
          <select
            value={timeRange}
            onChange={(e) => setTimeRange(e.target.value)}
            aria-label="Security Onion time range"
            className={`text-xs rounded px-2 py-1 border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a] text-gray-300' : 'bg-white border-gray-200 text-gray-700'}`}
          >
            {TIME_RANGES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
          </select>
          <button type="button" disabled={!enabled} onClick={() => refetch()} className={muted} aria-label="Refresh Security Onion data" title="Refresh">
            <FiRefreshCw size={14} className={isFetching ? 'animate-spin' : ''} />
          </button>
        </div>
      </div>

      <div className="p-4 space-y-3 text-sm">
        {!selectedSource && <p className={muted}>Select a Security Onion source to check this case.</p>}
        {statusError && <p role="alert" className="text-amber-500">Security Onion status could not be checked.</p>}
        {status?.reachable === false && (
          <p className="text-amber-500">{status.message || 'Security Onion could not be reached.'}</p>
        )}
        {isLoading && <p className={muted}>Checking Security Onion...</p>}
        {error && <p className="text-amber-500">{detail(error)}</p>}
        {data?.provenance && (
          <div className={`text-xs space-y-1 ${muted}`}>
            <p>{provenance(data.provenance)}</p>
            <p>Indicators searched: {JSON.stringify(data.indicators)}. Omitted by cap: {JSON.stringify(data.indicators_omitted ?? 'unknown')}.</p>
            <p>Alert summaries and activity counts are limited to the recorded sensors and window. Top lists may omit values.</p>
            {data.alerts && <p>Alert records shown: {data.alerts.returned_count} of {data.alerts.total}{data.alerts.records_truncated ? ' (truncated)' : ''}.</p>}
          </div>
        )}

        {data?.skipped_reason === 'no_indicators' && (
          <p className={muted}>
            This case has no IP addresses or domains to look up. Add them to the IOCs or affected systems.
          </p>
        )}

        {data?.alerts && (
          <div>
            <div className="flex items-center justify-between mb-1">
              <p className={`font-medium ${heading}`}>
                Alerts involving this case&apos;s addresses: {data.alerts.total}
              </p>
              {data.alerts.total > 0 && (
                <button type="button" className={attachButton} disabled={attachMutation.isPending || !data.alerts.provenance?.collection_run_id} onClick={attachAlerts}>
                  <FiPaperclip size={12} /> Attach as finding
                </button>
              )}
            </div>
            {data.alerts.total === 0 ? (
              <p className={muted}>No matching alerts in this time range.</p>
            ) : (
              <>
                <ul className={`space-y-0.5 ${muted}`}>
                  {data.alerts.top_rules.slice(0, 5).map((rule) => (
                    <li key={rule.key} className="flex justify-between gap-3">
                      <span className="truncate" title={rule.key}>{rule.key}</span>
                      <span className={heading}>{rule.count}</span>
                    </li>
                  ))}
                </ul>
                <div className="mt-2 space-y-1 max-h-48 overflow-y-auto">
                  {data.alerts.alerts.map((alert) => (
                    <div key={alert.id} className={`px-2 py-1.5 rounded text-xs ${isDarkMode ? 'bg-[#111]' : 'bg-gray-50'}`}>
                      <p className={`truncate ${heading}`} title={alert.rule_name}>{alert.rule_name}</p>
                      <p className={muted}>
                        {alert.timestamp ? new Date(alert.timestamp).toLocaleString() : ''} · {alert.source_ip} → {alert.destination_ip}
                        {alert.severity ? ` · ${alert.severity}` : ''}
                      </p>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        )}

        {indicators.length > 0 && (
          <div>
            <p className={`font-medium mb-1 ${heading}`}>Network activity by indicator</p>
            <div className="space-y-1">
              {indicators.map((item) => {
                const isOpen = openIndicator?.value === item.value
                return (
                  <div key={`${item.kind}:${item.value}`}>
                    <button
                      type="button"
                      onClick={() => setOpenIndicator(isOpen ? null : { kind: item.kind, value: item.value })}
                      aria-expanded={isOpen}
                      className={`w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded text-left ${rowBg}`}
                    >
                      <span className={`flex items-center gap-1 font-mono text-xs ${heading}`}>
                        {isOpen ? <FiChevronDown size={12} /> : <FiChevronRight size={12} />}{item.value}
                      </span>
                      <span className={`text-xs ${item.count ? muted : 'text-gray-500'}`}>
                        {item.count ? `${item.count} ${item.unit}` : 'No matching data'}
                      </span>
                    </button>
                    {isOpen && (
                      <div className={`mt-1 ml-4 text-xs space-y-0.5 ${muted}`}>
                        {pivotLoading && <p>Loading...</p>}
                        {pivotError && <p className="text-amber-500">{detail(pivotError)}</p>}
                        {pivot && !pivotLoading && !pivotError && <p>{provenance(pivot.provenance)}</p>}
                        {pivot && !pivotLoading && item.kind === 'ip' && pivot.ip === item.value && (
                          <>
                            <p>Log types: {list(pivot.log_types)}</p>
                            <p>Contacted: {list(pivot.contacted)}</p>
                            <p>Destination ports: {list(pivot.destination_ports)}</p>
                            <p>Contacted by: {list(pivot.contacted_by)}</p>
                            <p>DNS queries: {list(pivot.dns_queries)}</p>
                            <p>First seen {pivot.first_seen || 'n/a'} · last seen {pivot.last_seen || 'n/a'}</p>
                          </>
                        )}
                        {pivot && !pivotLoading && item.kind === 'domain' && pivot.domain === item.value && (
                          <>
                            <p>Queried by: {list(pivot.queried_by)}</p>
                            <p>First seen {pivot.first_seen || 'n/a'} · last seen {pivot.last_seen || 'n/a'}</p>
                          </>
                        )}
                        {pivot && !pivotLoading && !pivotError && (
                          <button type="button" className={attachButton} disabled={attachMutation.isPending || !pivot.provenance?.collection_run_id} onClick={attachPivot}>
                            <FiPaperclip size={12} /> Attach as finding
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          </div>
        )}

        <p className={`text-[11px] ${muted}`}>
          Read-only view of what the grid recorded. No matching data is not proof of no activity: it covers only this time range and what the sensors saw.
        </p>
        {draft !== null && (
          <div className="space-y-2">
            <label htmlFor="so-finding-draft" className={heading}>Review and edit this finding before attaching</label>
            <textarea id="so-finding-draft" className="w-full min-h-40 p-2 text-gray-900" value={draft.text} onChange={(e) => setDraft({ ...draft, text: e.target.value })} />
            <p className={muted}>{provenance(draft.provenance)}</p>
            <div className="flex gap-3">
              <button type="button" className={attachButton} disabled={attachMutation.isPending || !draft.text.trim() || !draft.provenance?.collection_run_id} onClick={() => attachMutation.mutate(`${draft.text}\n${provenance(draft.provenance)}`)}>Confirm reviewed finding</button>
              <button type="button" className={muted} onClick={() => setDraft(null)}>Cancel</button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
