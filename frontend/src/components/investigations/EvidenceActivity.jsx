import { useState } from 'react'
import { format } from 'date-fns'
import { FiClock, FiPaperclip } from 'react-icons/fi'

const filters = [
  ['all', 'All activity'],
  ['attachment', 'Evidence'],
  ['finding', 'Findings'],
  ['comment', 'Comments & updates'],
  ['change', 'Case changes'],
]

function matchesFilter(event, filter) {
  if (filter === 'all') return true
  if (filter === 'attachment') return event.type === 'attachment'
  if (filter === 'finding') return event.type === 'comment' && event.comment_type === 'finding'
  if (filter === 'comment') return event.type === 'comment' && event.comment_type !== 'finding' && event.comment_type !== 'status_change'
  return event.type === 'creation' || event.type === 'assignment' || event.comment_type === 'status_change'
}

export default function EvidenceActivity({ events, attachments, attachmentsLoading, attachmentsError, isLoading, isError, onRetry, onOpenEvent, onOpenComment }) {
  const [filter, setFilter] = useState('all')
  const visibleEvents = events.filter(event => matchesFilter(event, filter))
  const linkedComments = new Map(attachments.filter(a => a.comment_id != null).map(a => [String(a.id), a.comment_id]))

  return (
    <section className="card" aria-labelledby="evidence-activity-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 id="evidence-activity-heading" className="text-lg font-bold dark:text-white text-gray-900 flex items-center gap-2">
            <FiClock className="text-teal-500" /> Evidence &amp; Activity
          </h3>
          <p className="text-sm dark:text-gray-400 text-gray-600 mt-1">Review evidence, findings and case changes together.</p>
        </div>
        <button type="button" onClick={() => onOpenEvent()} className="btn-secondary text-sm">Full timeline</button>
      </div>
      <div className="flex flex-wrap gap-2 mt-4" aria-label="Filter evidence and activity">
        {filters.map(([value, label]) => (
          <button key={value} type="button" aria-pressed={filter === value} onClick={() => setFilter(value)}
            className={`px-3 py-1 rounded text-sm border ${filter === value ? 'bg-teal-600 text-white border-teal-600' : 'dark:border-gray-700 border-gray-300 dark:text-gray-300 text-gray-700'}`}>
            {label}
          </button>
        ))}
      </div>
      {isLoading ? <p className="text-sm mt-4">Loading activity...</p> : isError ? (
        <div role="alert" className="mt-4 text-sm text-red-500">Activity could not be loaded. <button className="underline" onClick={onRetry}>Retry</button></div>
      ) : visibleEvents.length === 0 ? (
        <p className="text-sm dark:text-gray-400 text-gray-600 mt-4">No activity in this category.</p>
      ) : (
        <ul className="mt-4 divide-y dark:divide-gray-700 divide-gray-200">
          {visibleEvents.map(event => (
            <li key={event.id} className="py-3 flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <button type="button" onClick={() => onOpenEvent(event.id)} className="font-medium text-left text-teal-600 dark:text-teal-400 hover:underline">
                  {event.type === 'attachment' && <FiPaperclip className="inline mr-1" />}
                  {event.title || 'Activity'}
                </button>
                <p className="text-xs dark:text-gray-400 text-gray-600 mt-1">
                  {event.timestamp ? format(new Date(event.timestamp), 'MMM d, yyyy HH:mm') : 'Time unavailable'}
                  {event.analyst ? ` • ${event.analyst}` : ''}
                </p>
                {event.type === 'attachment' && (
                  attachmentsLoading
                    ? <p className="text-xs">Loading attachment details...</p>
                    : attachmentsError
                      ? <p className="text-xs text-red-500">Attachment details unavailable</p>
                      : linkedComments.has(String(event.attachment_id))
                    ? <button type="button" onClick={() => onOpenComment(linkedComments.get(String(event.attachment_id)))} className="text-xs text-teal-600 dark:text-teal-400 hover:underline">Open linked comment</button>
                    : <p className="text-xs dark:text-gray-400 text-gray-600">No explicit comment link</p>
                )}
              </div>
              <span className="text-xs dark:text-gray-400 text-gray-600">{event.comment_type?.replaceAll('_', ' ') || event.type}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
