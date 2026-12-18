import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import api from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { consumerDescription, fetchIntegrationHealthPage, formatHealthTime } from './integrationHealth'
import IntegrationHealthSchedule from './IntegrationHealthSchedule'

const SOURCES = [
  { value: 'data_source', label: 'Data sources' },
  { value: 'webhook', label: 'Webhooks' },
  { value: 'rule_repository', label: 'Rule repositories' },
]

function valueOrUnknown(value) {
  return typeof value === 'string' && value.trim() ? value.replaceAll('_', ' ') : 'Unknown'
}

export default function IntegrationHealth() {
  const { isDarkMode } = useTheme()
  const [kind, setKind] = useState('data_source')
  const [cursors, setCursors] = useState([0])
  const [page, setPage] = useState(0)
  const query = useQuery({
    queryKey: ['integration-health', kind, cursors[page]],
    queryFn: () => fetchIntegrationHealthPage((url, config) => api.get(url, config), kind, cursors[page]),
  })
  const text = isDarkMode ? 'text-gray-300' : 'text-gray-700'
  const card = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const muted = isDarkMode ? 'text-gray-400' : 'text-gray-600'
  const next = query.data?.next_after_id

  return (
    <section className={`space-y-4 ${text}`} aria-labelledby="integration-health-heading">
      <div>
        <h2 id="integration-health-heading" className={`text-xl font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Integration Health</h2>
        <p className={`text-sm mt-1 ${muted}`}>Recorded observations only. Opening or refreshing this page does not initiate a network probe. Unknown means no reliable observation is available.</p>
      </div>
      <IntegrationHealthSchedule />
      <label className="block text-sm font-medium">
        Source
        <select value={kind} onChange={event => { setKind(event.target.value); setCursors([0]); setPage(0) }}
          className={`block mt-1 rounded-lg border px-3 py-2 ${isDarkMode ? 'bg-[#111] border-gray-700 text-white' : 'bg-white border-gray-300 text-gray-900'}`}>
          {SOURCES.map(source => <option key={source.value} value={source.value}>{source.label}</option>)}
        </select>
      </label>
      {query.isLoading ? <p role="status">Loading integration health...</p> : query.isError ? (
        <p role="alert" className="text-red-500">Could not load integration health. <button className="underline" onClick={() => query.refetch()}>Retry</button></p>
      ) : (
        <>
          {query.data.items.length === 0 ? <p>No {SOURCES.find(source => source.value === kind)?.label.toLowerCase()} found.</p> : (
            <ul className="space-y-3">
              {query.data.items.map(item => (
                <li key={item.id} className={`rounded-lg border p-4 ${card}`}>
                  <h3 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{item.name || 'Integration'} <span className="text-sm font-normal">(ID {item.id})</span></h3>
                  <p className={`text-sm mt-1 ${muted}`}>Source: {SOURCES.find(source => source.value === item.source)?.label || valueOrUnknown(item.source)} · Type: {valueOrUnknown(item.type)} · {item.enabled === true ? 'Enabled' : item.enabled === false ? 'Disabled' : 'Enabled status unknown'}</p>
                  <dl className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-sm mt-3">
                    <div><dt className="font-medium">Health</dt><dd className="capitalize">{valueOrUnknown(item.health)}</dd></div>
                    <div><dt className="font-medium">Freshness</dt><dd className="capitalize">{valueOrUnknown(item.freshness)}</dd></div>
                    <div><dt className="font-medium">Last checked</dt><dd>{formatHealthTime(item.last_checked_at)}</dd></div>
                    <div><dt className="font-medium">Last success</dt><dd>{formatHealthTime(item.last_success_at)}</dd></div>
                    <div><dt className="font-medium">Last failure</dt><dd>{formatHealthTime(item.last_failure_at)}</dd></div>
                    {item.source === 'webhook' && <div><dt className="font-medium">Delivery</dt><dd>{item.delivery_paused === true ? 'Paused after consecutive failures' : item.delivery_paused === false ? 'Not paused by failures' : 'Unknown'}</dd></div>}
                    {item.source === 'data_source' && <div><dt className="font-medium">Periodic check</dt><dd>{item.periodic_check ? `${valueOrUnknown(item.periodic_check.health)} · ${formatHealthTime(item.periodic_check.last_checked_at)}` : 'Unknown / no observation'}</dd></div>}
                  </dl>
                  <div className="text-sm mt-3">
                    <p className="font-medium">Linked consumers</p>
                    {!Array.isArray(item.linked_consumers) ? <p>Unknown</p> : item.linked_consumers.length === 0 ? <p>None reported</p> : (
                      <ul className="list-disc ml-5">
                        {item.linked_consumers.map((consumer, index) => <li key={`${consumer.consumer || consumer.capability || 'unknown'}-${index}`}>
                          {consumerDescription(consumer)}{consumer.health ? ` · health: ${valueOrUnknown(consumer.health)}` : ''}{consumer.freshness ? ` · freshness: ${valueOrUnknown(consumer.freshness)}` : ''}
                        </li>)}
                      </ul>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
          <div className="flex items-center gap-3 text-sm">
            <button disabled={page === 0} onClick={() => setPage(current => current - 1)} className="rounded border px-3 py-2 disabled:opacity-40">Previous</button>
            <span>Page {page + 1}</span>
            <button disabled={next == null} onClick={() => { setCursors(current => [...current.slice(0, page + 1), next]); setPage(current => current + 1) }} className="rounded border px-3 py-2 disabled:opacity-40">Next</button>
          </div>
        </>
      )}
    </section>
  )
}
