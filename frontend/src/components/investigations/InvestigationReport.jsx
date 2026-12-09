import { useState, useCallback, useRef, useMemo, useEffect } from 'react'
import { createPortal } from 'react-dom'
import { DndContext, closestCenter, KeyboardSensor, PointerSensor, useSensor, useSensors } from '@dnd-kit/core'
import { arrayMove, SortableContext, sortableKeyboardCoordinates, verticalListSortingStrategy, useSortable } from '@dnd-kit/sortable'
import { CSS } from '@dnd-kit/utilities'
import { FiX, FiDownload, FiMove, FiEye, FiEyeOff, FiFileText, FiLoader, FiImage } from 'react-icons/fi'
import { format } from 'date-fns'
import { useTheme } from '../../contexts/ThemeContext'
import { downloadAttachment, getVisioPages } from '../../api/client'

const IMAGE_EXTENSIONS = ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg', 'tiff', 'ico']

function isImageAttachment(att) {
  const ext = (att.filename || '').split('.').pop()?.toLowerCase()
  if (IMAGE_EXTENSIONS.includes(ext)) return true
  if (att.file_type?.startsWith('image/')) return true
  return false
}

function isVisioAttachment(att) {
  const ext = (att.filename || '').split('.').pop()?.toLowerCase()
  return ext === 'vsdx'
}

// Rasterize an SVG string to a PNG data URL using the browser canvas API.
async function svgStringToPngDataUrl(svgString, maxDim = 1600) {
  return new Promise((resolve, reject) => {
    try {
      const svgBlob = new Blob([svgString], { type: 'image/svg+xml;charset=utf-8' })
      const url = URL.createObjectURL(svgBlob)
      const img = new Image()
      img.onload = () => {
        try {
          let w = img.naturalWidth || 800
          let h = img.naturalHeight || 600
          const scale = Math.min(1, maxDim / Math.max(w, h))
          w = Math.max(1, Math.round(w * scale))
          h = Math.max(1, Math.round(h * scale))
          const canvas = document.createElement('canvas')
          canvas.width = w
          canvas.height = h
          const ctx = canvas.getContext('2d')
          ctx.fillStyle = '#ffffff'
          ctx.fillRect(0, 0, w, h)
          ctx.drawImage(img, 0, 0, w, h)
          URL.revokeObjectURL(url)
          resolve(canvas.toDataURL('image/png'))
        } catch (err) {
          URL.revokeObjectURL(url)
          reject(err)
        }
      }
      img.onerror = (e) => {
        URL.revokeObjectURL(url)
        reject(e)
      }
      img.src = url
    } catch (err) {
      reject(err)
    }
  })
}

/* ─── Sortable Section Wrapper ─── */
function SortableSection({ id, children, title, visible, onToggle, isDarkMode }) {
  const { attributes, listeners, setNodeRef, transform, transition, isDragging } = useSortable({ id })
  const style = { transform: CSS.Transform.toString(transform), transition, opacity: isDragging ? 0.5 : 1, zIndex: isDragging ? 50 : 'auto' }

  return (
    <div ref={setNodeRef} style={style} className={`rounded-lg border mb-2 ${isDragging ? 'shadow-xl' : ''} ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-gray-50'}`}>
      <div className={`flex items-center gap-2 px-3 py-2 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <button {...attributes} {...listeners} className={`cursor-grab active:cursor-grabbing p-1 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500' : 'hover:bg-gray-200 text-gray-400'}`} title="Drag to reorder">
          <FiMove size={14} />
        </button>
        <span className={`text-xs font-semibold uppercase tracking-wider flex-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{title}</span>
        <button onClick={() => onToggle(id)} className={`p-1 rounded ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-200'}`} title={visible ? 'Hide section' : 'Show section'}>
          {visible ? <FiEye size={13} className="text-teal-500" /> : <FiEyeOff size={13} className={isDarkMode ? 'text-gray-600' : 'text-gray-400'} />}
        </button>
      </div>
      {visible && <div className="px-4 py-3">{children}</div>}
    </div>
  )
}

/* ─── Section Renderers ─── */
function renderOverview(inv) {
  return (
    <table className="w-full text-xs">
      <tbody>
        {[
          ['Title', inv.title],
          ['ID', `INV-${inv.id}`],
          ['Incident Type', inv.incident_type],
          ['Severity', inv.severity],
          ['Status', inv.status],
          ['Analyst', inv.analyst],
          ['Created', inv.created_at ? format(new Date(inv.created_at), 'MMM d, yyyy HH:mm') : '—'],
          ['Updated', inv.updated_at ? format(new Date(inv.updated_at), 'MMM d, yyyy HH:mm') : '—'],
          ['Investigation Date', inv.investigation_datetime ? format(new Date(inv.investigation_datetime), 'MMM d, yyyy HH:mm') : '—'],
          ['Detection Date', inv.detection_datetime ? format(new Date(inv.detection_datetime), 'MMM d, yyyy HH:mm') : '—'],
          ['Affected Systems', inv.affected_systems || '—'],
          ['Assignment', inv.assignment_status || 'Unassigned'],
        ].map(([label, val]) => (
          <tr key={label} className="border-b border-gray-200 dark:border-[#2a2a2a]">
            <td className="py-1.5 pr-4 font-semibold text-gray-500 dark:text-gray-500 w-40">{label}</td>
            <td className="py-1.5 text-gray-800 dark:text-gray-200">{val}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function renderTextSection(text) {
  if (!text) return <p className="text-xs text-gray-400 italic">None provided.</p>
  return <div className="text-xs text-gray-700 dark:text-gray-300 whitespace-pre-wrap leading-relaxed">{text}</div>
}

function renderIOCs(iocs) {
  if (!iocs || typeof iocs !== 'object' || Object.keys(iocs).length === 0) return <p className="text-xs text-gray-400 italic">No IOCs.</p>
  return (
    <div className="space-y-2">
      {Object.entries(iocs).map(([type, values]) => (
        <div key={type}>
          <div className="text-[10px] font-bold uppercase text-gray-500 dark:text-gray-500 mb-0.5">{type}</div>
          <div className="flex flex-wrap gap-1">
            {(Array.isArray(values) ? values : [values]).map((v, i) => (
              <span key={i} className="inline-block px-1.5 py-0.5 rounded text-[10px] font-mono bg-red-500/10 text-red-600 dark:text-red-400">{v}</span>
            ))}
          </div>
        </div>
      ))}
    </div>
  )
}

function renderTags(tags) {
  if (!tags?.length) return <p className="text-xs text-gray-400 italic">No tags.</p>
  return (
    <div className="flex flex-wrap gap-1">
      {tags.map((t, i) => <span key={i} className="inline-block px-2 py-0.5 rounded-full text-[10px] bg-teal-500/15 text-teal-600 dark:text-teal-400 font-medium">#{t}</span>)}
    </div>
  )
}

function renderMitre(techniques) {
  if (!techniques?.length) return <p className="text-xs text-gray-400 italic">No MITRE techniques.</p>
  return (
    <div className="flex flex-wrap gap-1">
      {techniques.map((t, i) => <span key={i} className="inline-block px-1.5 py-0.5 rounded text-[10px] font-mono bg-purple-500/10 text-purple-600 dark:text-purple-400">{typeof t === 'string' ? t : t.technique_id || t.id || JSON.stringify(t)}</span>)}
    </div>
  )
}

function renderComments(comments, attachments, imagePreviews) {
  if (!comments?.length) return <p className="text-xs text-gray-400 italic">No comments.</p>

  // Link comment images: attachments whose description matches and timestamp within 5s
  const getCommentImages = (comment) => {
    if (!attachments?.length) return []
    const commentTime = comment.created_at ? new Date(comment.created_at).getTime() : 0
    return attachments.filter(att => {
      if (!isImageAttachment(att)) return false
      if (!att.description?.includes('Image attached to comment:')) return false
      const attTime = att.created_at ? new Date(att.created_at).getTime() : 0
      return Math.abs(attTime - commentTime) < 5000
    })
  }

  return (
    <div className="space-y-3">
      {comments.map((c, i) => {
        const images = getCommentImages(c)
        return (
          <div key={i} className="border-l-2 border-teal-500/40 pl-3">
            <div className="flex items-center gap-2 mb-0.5">
              <span className="text-[10px] font-semibold text-gray-600 dark:text-gray-400">{c.analyst || 'System'}</span>
              <span className="text-[10px] text-gray-400 dark:text-gray-600">{c.created_at ? format(new Date(c.created_at), 'MMM d, yyyy HH:mm') : ''}</span>
              {c.comment_type && c.comment_type !== 'general' && <span className="text-[9px] px-1 rounded bg-gray-200 dark:bg-[#2a2a2a] text-gray-500">{c.comment_type}</span>}
            </div>
            <div className="text-xs text-gray-700 dark:text-gray-300 whitespace-pre-wrap">{c.comment}</div>
            {images.length > 0 && (
              <div className="flex flex-wrap gap-2 mt-2">
                {images.map(att => {
                  const preview = imagePreviews[att.id]
                  return preview ? (
                    <img key={att.id} src={preview} alt={att.filename}
                      className="max-w-[280px] max-h-48 rounded border border-gray-200 dark:border-[#333] object-contain" />
                  ) : (
                    <div key={att.id} className="w-24 h-16 rounded bg-gray-100 dark:bg-[#1a1a1a] flex items-center justify-center">
                      <FiImage size={14} className="text-gray-400" />
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}

function renderAttachments(attachments, imagePreviews, visioPreviews = {}) {
  if (!attachments?.length) return <p className="text-xs text-gray-400 italic">No attachments.</p>

  const imageAtts = attachments.filter(a => isImageAttachment(a))
  const visioAtts = attachments.filter(a => isVisioAttachment(a))
  const otherAtts = attachments.filter(a => !isImageAttachment(a) && !isVisioAttachment(a))

  return (
    <div className="space-y-3">
      {/* Image gallery */}
      {imageAtts.length > 0 && (
        <div>
          <div className="text-[10px] font-bold uppercase text-gray-500 dark:text-gray-500 mb-2 flex items-center gap-1.5">
            <FiImage size={11} /> Images ({imageAtts.length})
          </div>
          <div className="grid grid-cols-2 gap-3">
            {imageAtts.map(a => {
              const preview = imagePreviews[a.id]
              return (
                <div key={a.id} className="space-y-1">
                  {preview ? (
                    <img src={preview} alt={a.filename}
                      className="w-full max-h-52 rounded border border-gray-200 dark:border-[#333] object-contain bg-gray-50 dark:bg-[#0d0d0d]" />
                  ) : (
                    <div className="w-full h-32 rounded border border-gray-200 dark:border-[#333] bg-gray-50 dark:bg-[#0d0d0d] flex items-center justify-center">
                      <FiImage size={20} className="text-gray-300" />
                    </div>
                  )}
                  <div className="text-[10px] text-gray-500 truncate">{a.filename}</div>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Non-image attachments table */}
      {otherAtts.length > 0 && (
        <table className="w-full text-xs">
          <thead>
            <tr className="text-left text-[10px] font-semibold uppercase text-gray-500 dark:text-gray-500">
              <th className="py-1 pr-3">Filename</th>
              <th className="py-1 pr-3">Type</th>
              <th className="py-1 pr-3">Size</th>
              <th className="py-1 pr-3">Uploaded By</th>
              <th className="py-1">Date</th>
            </tr>
          </thead>
          <tbody>
            {otherAtts.map((a, i) => (
              <tr key={i} className="border-t border-gray-200 dark:border-[#2a2a2a]">
                <td className="py-1 pr-3 font-mono text-gray-700 dark:text-gray-300">{a.filename}</td>
                <td className="py-1 pr-3 text-gray-500">{a.file_type || '—'}</td>
                <td className="py-1 pr-3 text-gray-500">{a.file_size ? `${(a.file_size / 1024).toFixed(1)} KB` : '—'}</td>
                <td className="py-1 pr-3 text-gray-500">{a.uploaded_by || '—'}</td>
                <td className="py-1 text-gray-500">{a.created_at ? format(new Date(a.created_at), 'MMM d, yyyy') : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {/* Visio diagrams */}
      {visioAtts.length > 0 && (
        <div>
          <div className="text-[10px] font-bold uppercase text-gray-500 dark:text-gray-500 mb-2">
            Visio Diagrams ({visioAtts.length})
          </div>
          <div className="space-y-3">
            {visioAtts.map(a => {
              const v = visioPreviews?.[a.id]
              const pages = v?.pages || []
              return (
                <div key={a.id}>
                  <div className="text-[10px] text-gray-500 truncate mb-1">{a.filename}</div>
                  {pages.length === 0 ? (
                    <div className="text-[10px] text-gray-400 italic">Rendering Visio…</div>
                  ) : (
                    <div className="space-y-2">
                      {pages.map((p, i) => (
                        <div key={i} className="border border-gray-200 dark:border-[#333] rounded bg-white dark:bg-[#0d0d0d] p-2">
                          {pages.length > 1 && (
                            <div className="text-[10px] font-semibold text-gray-600 dark:text-gray-400 mb-1">
                              Page {i + 1} — {p.name}
                            </div>
                          )}
                          <div
                            className="overflow-auto max-h-72"
                            // eslint-disable-next-line react/no-danger
                            dangerouslySetInnerHTML={{ __html: p.svg }}
                          />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}

function renderTimeline(timeline) {
  if (!timeline?.length) return <p className="text-xs text-gray-400 italic">No timeline events.</p>
  return (
    <div className="space-y-1.5">
      {timeline.slice(0, 50).map((e, i) => (
        <div key={i} className="flex items-start gap-3 text-xs">
          <span className="shrink-0 w-2 h-2 rounded-full mt-1 bg-teal-500" />
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2">
              <span className="font-medium text-gray-700 dark:text-gray-300">{e.event_type || e.type || 'Event'}</span>
              <span className="text-[10px] text-gray-400">{e.created_at ? format(new Date(e.created_at), 'MMM d, HH:mm') : ''}</span>
              {e.analyst && <span className="text-[10px] text-gray-500">{e.analyst}</span>}
            </div>
            {(e.content || e.comment || e.filename) && (
              <div className="text-gray-500 dark:text-gray-400 truncate mt-0.5">{e.content || e.comment || e.filename}</div>
            )}
          </div>
        </div>
      ))}
      {timeline.length > 50 && <div className="text-[10px] text-gray-400 text-center">+{timeline.length - 50} more events</div>}
    </div>
  )
}

function renderStatusHistory(inv) {
  // Status history comes from timeline or dedicated section
  return (
    <table className="w-full text-xs">
      <tbody>
        <tr className="border-b border-gray-200 dark:border-[#2a2a2a]">
          <td className="py-1 pr-4 font-semibold text-gray-500 w-40">Current Status</td>
          <td className="py-1 text-gray-800 dark:text-gray-200">{inv.status}</td>
        </tr>
        {inv.status_changed_at && (
          <tr className="border-b border-gray-200 dark:border-[#2a2a2a]">
            <td className="py-1 pr-4 font-semibold text-gray-500 w-40">Last Changed</td>
            <td className="py-1 text-gray-800 dark:text-gray-200">{format(new Date(inv.status_changed_at), 'MMM d, yyyy HH:mm')} by {inv.status_changed_by || 'Unknown'}</td>
          </tr>
        )}
      </tbody>
    </table>
  )
}

// Device icon SVGs (copied from AttackMapEditor, simplified)
const typedIcon = (color, label) => (
  <g><rect x="4" y="4" width="32" height="32" rx="8" fill={color} fillOpacity="0.15" stroke={color} strokeWidth="2" /><text x="20" y="24" textAnchor="middle" fontSize="10" fontWeight="700" fill={color}>{label}</text></g>
)
const DEVICE_ICONS = {
  router: (color) => (<g><circle cx="20" cy="20" r="16" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><line x1="20" y1="8" x2="20" y2="32" stroke={color} strokeWidth="2" /><line x1="8" y1="20" x2="32" y2="20" stroke={color} strokeWidth="2" /><circle cx="20" cy="8" r="3" fill={color} /><circle cx="20" cy="32" r="3" fill={color} /><circle cx="8" cy="20" r="3" fill={color} /><circle cx="32" cy="20" r="3" fill={color} /></g>),
  switch: (color) => (<g><rect x="4" y="12" width="32" height="16" rx="3" fill={color} opacity="0.15" stroke={color} strokeWidth="2" />{[10, 16, 22, 28].map(x => (<rect key={x} x={x} y={17} width="3" height="6" rx="1" fill={color} />))}</g>),
  wireless_router: (color) => (<g><rect x="8" y="20" width="24" height="14" rx="3" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><path d="M10 18 Q20 6 30 18" fill="none" stroke={color} strokeWidth="2" /><path d="M14 16 Q20 10 26 16" fill="none" stroke={color} strokeWidth="2" /><circle cx="20" cy="19" r="2" fill={color} /></g>),
  internet: (color) => (<g><circle cx="20" cy="20" r="16" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><ellipse cx="20" cy="20" rx="16" ry="8" fill="none" stroke={color} strokeWidth="1.5" /><line x1="4" y1="20" x2="36" y2="20" stroke={color} strokeWidth="1.5" /><ellipse cx="20" cy="20" rx="8" ry="16" fill="none" stroke={color} strokeWidth="1.5" /></g>),
  laptop: (color) => (<g><rect x="6" y="6" width="28" height="16" rx="2" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><rect x="8" y="8" width="24" height="12" rx="1" fill={color} opacity="0.3" /><path d="M4 30 L36 30 L38 36 L2 36 Z" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /></g>),
  attacker: (color) => (<g><circle cx="20" cy="20" r="16" fill="#ef4444" opacity="0.2" stroke="#ef4444" strokeWidth="2" /><circle cx="20" cy="16" r="6" fill="none" stroke="#ef4444" strokeWidth="2" /><path d="M12 30 Q20 22 28 30" fill="none" stroke="#ef4444" strokeWidth="2" /><text x="20" y="18" textAnchor="middle" fontSize="14" fill="#ef4444">⚠</text></g>),
  firewall: (color) => (<g><rect x="6" y="8" width="28" height="24" rx="4" fill={color} opacity="0.12" stroke={color} strokeWidth="2" /><line x1="6" y1="20" x2="34" y2="20" stroke={color} strokeWidth="2" /><line x1="20" y1="8" x2="20" y2="32" stroke={color} strokeWidth="2" /><line x1="13" y1="8" x2="13" y2="32" stroke={color} strokeWidth="1.2" opacity="0.8" /><line x1="27" y1="8" x2="27" y2="32" stroke={color} strokeWidth="1.2" opacity="0.8" /></g>),
  ids: (color) => (<g><path d="M20 5 L33 10 L33 23 Q33 33 20 36 Q7 33 7 23 L7 10 Z" fill={color} opacity="0.12" stroke={color} strokeWidth="2" /><path d="M12 22 L17 22 L20 17 L24 28 L28 28" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></g>),
  log_collector: (color) => (<g><rect x="6" y="6" width="28" height="28" rx="3" fill={color} opacity="0.12" stroke={color} strokeWidth="2" /><rect x="10" y="11" width="20" height="3" rx="1.5" fill={color} /><rect x="10" y="17" width="24" height="3" rx="1.5" fill={color} opacity="0.9" /><rect x="10" y="23" width="18" height="3" rx="1.5" fill={color} opacity="0.8" /><rect x="10" y="29" width="22" height="3" rx="1.5" fill={color} opacity="0.7" /></g>),
  mobile: (color) => (<g><rect x="12" y="4" width="16" height="32" rx="3" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><rect x="15" y="8" width="10" height="24" rx="1" fill={color} opacity="0.2" /><circle cx="20" cy="33" r="2" fill={color} /></g>),
  server: (color) => (<g><rect x="6" y="4" width="28" height="10" rx="2" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><rect x="6" y="16" width="28" height="10" rx="2" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><rect x="6" y="28" width="28" height="10" rx="2" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><circle cx="26" cy="9" r="2" fill={color} /><circle cx="26" cy="21" r="2" fill={color} /><circle cx="26" cy="33" r="2" fill={color} /></g>),
  database: (color) => (<g><ellipse cx="20" cy="10" rx="14" ry="6" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><path d="M6 10 L6 30" stroke={color} strokeWidth="2" /><path d="M34 10 L34 30" stroke={color} strokeWidth="2" /><ellipse cx="20" cy="30" rx="14" ry="6" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><ellipse cx="20" cy="20" rx="14" ry="4" fill="none" stroke={color} strokeWidth="1.5" opacity="0.5" /></g>),
  browser: (color) => (<g><rect x="4" y="4" width="32" height="32" rx="3" fill={color} opacity="0.15" stroke={color} strokeWidth="2" /><line x1="4" y1="14" x2="36" y2="14" stroke={color} strokeWidth="1.5" /><circle cx="10" cy="9" r="2" fill="#ef4444" /><circle cx="16" cy="9" r="2" fill="#f59e0b" /><circle cx="22" cy="9" r="2" fill="#10b981" /><rect x="8" y="18" width="24" height="12" rx="1" fill={color} opacity="0.1" /></g>),
  identity: color => typedIcon(color, 'USER'),
  identity_provider: color => typedIcon(color, 'IDP'),
  cloud: color => typedIcon(color, 'CLOUD'),
  domain_controller: color => typedIcon(color, 'DC'),
  email: color => typedIcon(color, 'MAIL'),
  domain: color => typedIcon(color, 'DNS'),
  external_ip: color => typedIcon(color, 'IP'),
  system: color => typedIcon(color, 'SYS'),
  indicator: color => typedIcon(color, 'IOC'),
}
const DEVICE_COLORS = {
  router: '#3b82f6', switch: '#8b5cf6', wireless_router: '#06b6d4', internet: '#10b981', laptop: '#6366f1', attacker: '#ef4444', firewall: '#dc2626', ids: '#d97706', log_collector: '#0f766e', mobile: '#f59e0b', server: '#14b8a6', database: '#a855f7', browser: '#f97316',
  identity: '#e879f9', identity_provider: '#d946ef', cloud: '#38bdf8', domain_controller: '#a78bfa', email: '#fbbf24', domain: '#2dd4bf', external_ip: '#fb7185',
  system: '#94a3b8', indicator: '#fbbf24',
}

// Zone color palette (mirror of AttackMapEditor ZONE_COLORS)
const ZONE_PALETTE = {
  blue:   { fill: 'rgba(59,130,246,0.08)',  stroke: '#3b82f6', header: 'rgba(59,130,246,0.85)',  hexFill: 'rgba(59,130,246,0.10)', hexHeader: 'rgba(59,130,246,0.95)' },
  green:  { fill: 'rgba(34,197,94,0.08)',   stroke: '#22c55e', header: 'rgba(34,197,94,0.85)',   hexFill: 'rgba(34,197,94,0.10)',  hexHeader: 'rgba(34,197,94,0.95)' },
  amber:  { fill: 'rgba(245,158,11,0.08)',  stroke: '#f59e0b', header: 'rgba(245,158,11,0.85)',  hexFill: 'rgba(245,158,11,0.10)', hexHeader: 'rgba(245,158,11,0.95)' },
  yellow: { fill: 'rgba(245,158,11,0.08)',  stroke: '#f59e0b', header: 'rgba(245,158,11,0.85)',  hexFill: 'rgba(245,158,11,0.10)', hexHeader: 'rgba(245,158,11,0.95)' },
  gray:   { fill: 'rgba(107,114,128,0.08)', stroke: '#6b7280', header: 'rgba(107,114,128,0.85)', hexFill: 'rgba(107,114,128,0.10)', hexHeader: 'rgba(107,114,128,0.95)' },
  red:    { fill: 'rgba(239,68,68,0.08)',   stroke: '#ef4444', header: 'rgba(239,68,68,0.85)',   hexFill: 'rgba(239,68,68,0.10)',  hexHeader: 'rgba(239,68,68,0.95)' },
  purple: { fill: 'rgba(168,85,247,0.08)',  stroke: '#a855f7', header: 'rgba(168,85,247,0.85)',  hexFill: 'rgba(168,85,247,0.10)', hexHeader: 'rgba(168,85,247,0.95)' },
  teal:   { fill: 'rgba(20,184,166,0.08)',  stroke: '#14b8a6', header: 'rgba(20,184,166,0.85)',  hexFill: 'rgba(20,184,166,0.10)', hexHeader: 'rgba(20,184,166,0.95)' },
}
const zonePal = (z) => ZONE_PALETTE[z?.color] || ZONE_PALETTE.blue

const EVIDENCE_STATUSES = new Set(['observed', 'analyst_assessed', 'unverified'])
const attackMapNodeDetail = node => node.ipam?.network || node.indicator_value || node.ip || ''

function attackMapConnectionRows(nodes = [], connections = []) {
  const nodeLabels = Object.fromEntries(nodes.map(node => [
    node.id,
    node.label || node.name || node.type || node.id || '?',
  ]))
  const display = (value) => {
    if (value == null) return ''
    if (Array.isArray(value)) return value.map(display).filter(Boolean).join('; ')
    if (typeof value === 'object') {
      const start = value.start ?? value.from
      const end = value.end ?? value.to
      if (start != null || end != null) return [display(start), display(end)].filter(Boolean).join(' – ')
      return Object.entries(value).map(([key, item]) => item == null ? '' : `${key}: ${display(item)}`).filter(Boolean).join('; ')
    }
    return String(value)
  }
  return connections.map(connection => {
    const provenance = connection.provenance && typeof connection.provenance === 'object' ? connection.provenance : {}
    const status = EVIDENCE_STATUSES.has(connection.evidence_status) ? connection.evidence_status : 'unverified'
    return {
      from: nodeLabels[connection.from] || '?',
      to: nodeLabels[connection.to] || '?',
      direction: connection.bidirectional === true ? '↔' : '→',
      label: display(connection.label),
      evidence_status: status,
      step: Number.isInteger(connection.step) && connection.step > 0 ? String(connection.step) : '',
      timestamp: display(connection.timestamp),
      technique: display(connection.technique),
      evidence: [connection.evidence_comment_id ? `Finding #${connection.evidence_comment_id}` : '', display(connection.evidence)].filter(Boolean).join('; '),
      source: display(connection.source || provenance.source),
      time_range: display(connection.time_range || provenance.time_range),
    }
  })
}

function renderAttackMap(attackMap) {
  if (!attackMap?.nodes?.length) return <p className="text-xs text-gray-400 italic">No attack map.</p>
  // Layout: use node x/y, scale to fit preview
  const nodes = attackMap.nodes
  const connections = attackMap.connections || []
  const zones = attackMap.zones || []
  const allXs = [...nodes.map(n => n.x), ...zones.map(z => z.x), ...zones.map(z => z.x + (z.w || 0))]
  const allYs = [...nodes.map(n => n.y), ...zones.map(z => z.y), ...zones.map(z => z.y + (z.h || 0))]
  const minX = Math.min(...allXs)
  const minY = Math.min(...allYs)
  const maxX = Math.max(...allXs)
  const maxY = Math.max(...allYs)
  const pad = 40
  const width = Math.max(320, maxX - minX + pad * 2)
  const height = Math.max(220, maxY - minY + pad * 2)
  const nodeSize = 40

  // Map node ids for quick lookup
  const nodeById = Object.fromEntries(nodes.map(n => [n.id, n]))

  return (
    <div className="space-y-2">
      <div className="text-xs text-gray-600 dark:text-gray-400">{nodes.length} nodes, {connections.length} connections{zones.length ? `, ${zones.length} zones` : ''}</div>
      <div className="overflow-x-auto rounded border border-gray-200 dark:border-[#2a2a2a] bg-white dark:bg-[#181818] p-2" style={{ maxWidth: 600 }}>
        <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} style={{ background: 'none' }}>
          <defs>
            <marker id="report-arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto-start-reverse" markerUnits="strokeWidth">
              <polygon points="0 0, 10 3.5, 0 7" fill="#38bdf8" />
            </marker>
          </defs>
          {/* Zones (behind everything) */}
          {zones.map(z => {
            const pal = zonePal(z)
            const zx = z.x - minX + pad
            const zy = z.y - minY + pad
            return (
              <g key={z.id}>
                <rect x={zx} y={zy} width={z.w} height={z.h} rx={6} fill={pal.fill} stroke={pal.stroke} strokeWidth={1.5} strokeDasharray="4 3" />
                <rect x={zx} y={zy} width={z.w} height={20} rx={6} fill={pal.header} />
                <text x={zx + 8} y={zy + 14} fontSize={11} fontWeight={600} fill="#fff">{z.label || 'Zone'}</text>
              </g>
            )
          })}
          {/* Connections */}
          {connections.map((c, i) => {
            const from = nodeById[c.from]
            const to = nodeById[c.to]
            if (!from || !to) return null
            const color = DEVICE_COLORS[from.type] || '#38bdf8'
            const evidenceStatus = EVIDENCE_STATUSES.has(c.evidence_status) ? c.evidence_status : 'unverified'
            const dx = to.x - from.x, dy = to.y - from.y
            const length = Math.hypot(dx, dy) || 1
            const ux = dx / length, uy = dy / length
            return (
              <g key={c.id || i}>
                <line
                  x1={from.x - minX + pad + ux * 21} y1={from.y - minY + pad + uy * 21}
                  x2={to.x - minX + pad - ux * 21} y2={to.y - minY + pad - uy * 21}
                  stroke={color} strokeWidth={2}
                  strokeDasharray={evidenceStatus === 'unverified' ? '3 3' : evidenceStatus === 'analyst_assessed' ? '7 3' : undefined}
                  markerEnd="url(#report-arrowhead)" markerStart={c.bidirectional ? 'url(#report-arrowhead)' : undefined} opacity={0.8}
                />
                {c.label && (
                  <text
                    x={(from.x + to.x) / 2 - minX + pad}
                    y={(from.y + to.y) / 2 - minY + pad - 5}
                    textAnchor="middle" fontSize={10} fill="#374151"
                    paintOrder="stroke" stroke="white" strokeWidth={3} strokeLinejoin="round"
                  >{c.label}</text>
                )}
              </g>
            )
          })}
          {/* Nodes */}
          {nodes.map((n, i) => {
            const color = DEVICE_COLORS[n.type] || '#38bdf8'
            return (
              <g key={n.id} transform={`translate(${n.x - minX + pad},${n.y - minY + pad})`}>
                <circle cx={0} cy={0} r={nodeSize/2} fill={color} opacity={0.08} />
                <g transform="translate(-20,-20)">{DEVICE_ICONS[n.type]?.(color) || DEVICE_ICONS['router'](color)}</g>
                <text x={0} y={nodeSize/2 + 16} textAnchor="middle" fontSize={12} fill="#444" style={{ fontWeight: 600 }}>{n.label || n.name || n.id}</text>
                {attackMapNodeDetail(n) && <text x={0} y={nodeSize/2 + 30} textAnchor="middle" fontSize={10} fill="#888">{attackMapNodeDetail(n)}</text>}
              </g>
            )
          })}
        </svg>
      </div>
      <p className="text-[10px] text-gray-500 dark:text-gray-400">
        Connections show recorded relationships and map direction; evidence status is reported separately and does not by itself establish an attack path.
      </p>
      {connections.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-[10px] border-collapse">
            <thead>
              <tr className="text-left text-gray-500 dark:text-gray-400">
                {['From / Direction / To', 'Label', 'Evidence status', 'Step / Timestamp', 'Technique', 'Evidence / Provenance'].map(header => (
                  <th key={header} className="p-1 border-b border-gray-200 dark:border-[#333]">{header}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {attackMapConnectionRows(nodes, connections).map((row, i) => (
                <tr key={connections[i].id || i} className="align-top text-gray-700 dark:text-gray-300">
                  <td className="p-1 border-b border-gray-100 dark:border-[#292929]">{row.from} {row.direction} {row.to}</td>
                  <td className="p-1 border-b border-gray-100 dark:border-[#292929]">{row.label || '—'}</td>
                  <td className="p-1 border-b border-gray-100 dark:border-[#292929]">{row.evidence_status}</td>
                  <td className="p-1 border-b border-gray-100 dark:border-[#292929]">{[row.step, row.timestamp].filter(Boolean).join(' / ') || '—'}</td>
                  <td className="p-1 border-b border-gray-100 dark:border-[#292929]">{row.technique || '—'}</td>
                  <td className="p-1 border-b border-gray-100 dark:border-[#292929]">
                    {[row.evidence, row.source, row.time_range].filter(Boolean).join('; ') || '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

/* ─── Default section order ─── */
const DEFAULT_SECTIONS = [
  { id: 'overview', title: 'Investigation Overview', visible: true },
  { id: 'description', title: 'Description', visible: true },
  { id: 'initial_findings', title: 'Initial Findings', visible: true },
  { id: 'actions_taken', title: 'Actions Taken', visible: true },
  { id: 'recommendations', title: 'Recommendations', visible: true },
  { id: 'evidence_notes', title: 'Evidence Notes', visible: true },
  { id: 'iocs', title: 'Indicators of Compromise', visible: true },
  { id: 'tags', title: 'Tags', visible: true },
  { id: 'mitre', title: 'MITRE ATT&CK Techniques', visible: true },
  { id: 'status_history', title: 'Status History', visible: true },
  { id: 'comments', title: 'Comments / Timeline Notes', visible: true },
  { id: 'attachments', title: 'Attachments', visible: true },
  { id: 'timeline', title: 'Activity Timeline', visible: true },
  { id: 'attack_map', title: 'Attack Map', visible: true },
]

/* ─── PDF generation ─── */
async function generatePDF(investigation, comments, attachments, timeline, sections, imageDataMap, visioPreviews) {
  const { jsPDF } = await import('jspdf')
  await import('jspdf-autotable')

  const doc = new jsPDF('p', 'mm', 'a4')
  const pageW = doc.internal.pageSize.getWidth()
  const margin = 15
  const contentW = pageW - margin * 2
  let y = margin

  const addPage = () => { doc.addPage(); y = margin }
  const checkPage = (needed = 20) => { if (y + needed > doc.internal.pageSize.getHeight() - margin) addPage() }

  const drawText = (text, x, yy, opts = {}) => {
    const { fontSize = 9, fontStyle = 'normal', color = [60, 60, 60], maxWidth = contentW } = opts
    doc.setFontSize(fontSize)
    doc.setFont('helvetica', fontStyle)
    doc.setTextColor(...color)
    const lines = doc.splitTextToSize(text || '', maxWidth)
    lines.forEach(line => {
      checkPage(5)
      doc.text(line, x, y)
      y += fontSize * 0.45
    })
    y += 2
  }

  const drawSectionTitle = (title) => {
    checkPage(15)
    y += 3
    doc.setDrawColor(0, 180, 160)
    doc.setLineWidth(0.5)
    doc.line(margin, y, margin + contentW, y)
    y += 5
    doc.setFontSize(12)
    doc.setFont('helvetica', 'bold')
    doc.setTextColor(0, 150, 136)
    doc.text(title, margin, y)
    y += 7
  }

  const addImageToPDF = (imgData, maxW = contentW, maxH = 80) => {
    try {
      // For base64 data URLs, we can get dimensions from the image
      // Use conservative default aspect ratio and scale to fit
      let imgW = maxW
      let imgH = maxH
      // Scale to fit within bounds while maintaining aspect ratio
      // jsPDF can figure dimensions from data URI
      const props = doc.getImageProperties(imgData)
      const ratio = props.width / props.height
      imgW = Math.min(maxW, props.width * 0.264583) // px to mm approx
      imgH = imgW / ratio
      if (imgH > maxH) {
        imgH = maxH
        imgW = imgH * ratio
      }
      if (imgW > maxW) {
        imgW = maxW
        imgH = imgW / ratio
      }
      checkPage(imgH + 8)
      const format = String(imgData || '').includes('image/png') ? 'PNG' : 'JPEG'
      doc.addImage(imgData, format, margin, y, imgW, imgH)
      y += imgH + 4
    } catch (e) {
      // If image fails to embed, just note it
      drawText('[Image could not be embedded]', margin, y, { fontSize: 8, color: [150, 150, 150] })
    }
  }

  const renderAttackMapToDataUrl = (attackMap) => {
    if (!attackMap?.nodes?.length) return null

    const nodes = attackMap.nodes
    const links = attackMap.connections || []
    const zones = attackMap.zones || []
    const allXs = [...nodes.map(n => Number(n.x) || 0), ...zones.map(z => Number(z.x) || 0), ...zones.map(z => (Number(z.x) || 0) + (Number(z.w) || 0))]
    const allYs = [...nodes.map(n => Number(n.y) || 0), ...zones.map(z => Number(z.y) || 0), ...zones.map(z => (Number(z.y) || 0) + (Number(z.h) || 0))]
    const minX = Math.min(...allXs)
    const minY = Math.min(...allYs)
    const maxX = Math.max(...allXs)
    const maxY = Math.max(...allYs)

    const pad = 50
    const baseW = Math.max(700, (maxX - minX) + pad * 2)
    const baseH = Math.max(420, (maxY - minY) + pad * 2)

    const canvas = document.createElement('canvas')
    canvas.width = Math.round(baseW)
    canvas.height = Math.round(baseH)
    const ctx = canvas.getContext('2d')
    if (!ctx) return null

    // Background
    ctx.fillStyle = '#ffffff'
    ctx.fillRect(0, 0, canvas.width, canvas.height)

    const nodeMap = Object.fromEntries(nodes.map(n => [n.id, n]))
    const nx = (n) => (Number(n.x) || 0) - minX + pad
    const ny = (n) => (Number(n.y) || 0) - minY + pad

    // Zones (behind everything)
    zones.forEach(z => {
      const pal = zonePal(z)
      const zx = (Number(z.x) || 0) - minX + pad
      const zy = (Number(z.y) || 0) - minY + pad
      const zw = Number(z.w) || 0
      const zh = Number(z.h) || 0
      ctx.fillStyle = pal.hexFill
      ctx.fillRect(zx, zy, zw, zh)
      ctx.strokeStyle = pal.stroke
      ctx.lineWidth = 1.5
      ctx.setLineDash([5, 4])
      ctx.strokeRect(zx, zy, zw, zh)
      ctx.setLineDash([])
      // Header strip
      ctx.fillStyle = pal.hexHeader
      ctx.fillRect(zx, zy, zw, 22)
      ctx.fillStyle = '#ffffff'
      ctx.font = 'bold 12px sans-serif'
      ctx.textBaseline = 'middle'
      ctx.fillText(String(z.label || 'Zone'), zx + 8, zy + 11)
      ctx.textBaseline = 'alphabetic'
    })

    // Connections with arrowheads
    ctx.lineWidth = 2
    links.forEach(link => {
      const from = nodeMap[link.from]
      const to = nodeMap[link.to]
      if (!from || !to) return
      const dx = nx(to) - nx(from), dy = ny(to) - ny(from)
      const length = Math.hypot(dx, dy) || 1
      const ux = dx / length, uy = dy / length
      const x1 = nx(from) + ux * 21
      const y1 = ny(from) + uy * 21
      const x2 = nx(to) - ux * 21
      const y2 = ny(to) - uy * 21
      const stroke = DEVICE_COLORS[from.type] || '#38bdf8'
      const evidenceStatus = EVIDENCE_STATUSES.has(link.evidence_status) ? link.evidence_status : 'unverified'

      ctx.strokeStyle = stroke
      ctx.setLineDash(evidenceStatus === 'unverified' ? [4, 4] : evidenceStatus === 'analyst_assessed' ? [8, 4] : [])
      ctx.beginPath()
      ctx.moveTo(x1, y1)
      ctx.lineTo(x2, y2)
      ctx.stroke()
      ctx.setLineDash([])

      const drawArrowhead = (tipX, tipY, otherX, otherY) => {
        const angle = Math.atan2(tipY - otherY, tipX - otherX)
        const ah = 9
        ctx.fillStyle = stroke
        ctx.beginPath()
        ctx.moveTo(tipX, tipY)
        ctx.lineTo(tipX - ah * Math.cos(angle - Math.PI / 7), tipY - ah * Math.sin(angle - Math.PI / 7))
        ctx.lineTo(tipX - ah * Math.cos(angle + Math.PI / 7), tipY - ah * Math.sin(angle + Math.PI / 7))
        ctx.closePath()
        ctx.fill()
      }
      drawArrowhead(x2, y2, x1, y1)
      if (link.bidirectional === true) drawArrowhead(x1, y1, x2, y2)

      if (link.label) {
        const mx = (x1 + x2) / 2
        const my = (y1 + y2) / 2
        ctx.font = '12px sans-serif'
        ctx.fillStyle = '#374151'
        ctx.textAlign = 'left'
        ctx.textBaseline = 'alphabetic'
        ctx.fillText(String(link.label), mx + 4, my - 4)
      }
    })

    // Nodes
    nodes.forEach(node => {
      const x = nx(node)
      const y = ny(node)
      const color = DEVICE_COLORS[node.type] || '#38bdf8'

      ctx.beginPath()
      ctx.fillStyle = `${color}20`
      ctx.arc(x, y, 26, 0, Math.PI * 2)
      ctx.fill()

      ctx.beginPath()
      ctx.fillStyle = '#ffffff'
      ctx.strokeStyle = color
      ctx.lineWidth = 2
      ctx.arc(x, y, 18, 0, Math.PI * 2)
      ctx.fill()
      ctx.stroke()

      // Node type glyph
      const typeGlyph = node.type === 'attacker'
        ? 'A'
        : node.type === 'server'
          ? 'S'
          : node.type === 'database'
            ? 'DB'
            : node.type === 'router'
              ? 'R'
              : node.type === 'switch'
                ? 'SW'
                : node.type === 'firewall'
                  ? 'FW'
                  : node.type === 'ids'
                    ? 'IDS'
                    : node.type === 'log_collector'
                      ? 'LOG'
                      : node.type === 'laptop'
                        ? 'L'
                        : node.type === 'mobile'
                          ? 'M'
                          : node.type === 'internet'
                            ? 'NET'
                            : node.type === 'browser'
                              ? 'B'
                              : 'N'
      ctx.font = 'bold 10px sans-serif'
      ctx.fillStyle = color
      ctx.textAlign = 'center'
      ctx.textBaseline = 'middle'
      ctx.fillText(typeGlyph, x, y)

      ctx.font = 'bold 12px sans-serif'
      ctx.fillStyle = '#111827'
      ctx.textAlign = 'center'
      ctx.textBaseline = 'alphabetic'
      ctx.fillText(String(node.label || node.name || node.id || ''), x, y + 34)

      const detail = attackMapNodeDetail(node) || node.description
      if (detail) {
        ctx.font = '10px sans-serif'
        ctx.fillStyle = '#6b7280'
        ctx.fillText(String(detail).slice(0, 40), x, y + 48)
      }
    })

    return canvas.toDataURL('image/png')
  }

  // Title page header
  doc.setFillColor(20, 25, 35)
  doc.rect(0, 0, pageW, 45, 'F')
  doc.setFontSize(22)
  doc.setFont('helvetica', 'bold')
  doc.setTextColor(255, 255, 255)
  doc.text('Investigation Report', margin, 22)
  doc.setFontSize(11)
  doc.setFont('helvetica', 'normal')
  doc.setTextColor(0, 200, 180)
  doc.text(`INV-${investigation.id}: ${investigation.title}`, margin, 32)
  doc.setFontSize(8)
  doc.setTextColor(160, 160, 160)
  doc.text(`Generated ${format(new Date(), 'MMMM d, yyyy HH:mm')} · ${investigation.severity} · ${investigation.status}`, margin, 40)
  y = 55

  const visibleSections = sections.filter(s => s.visible)

  for (const section of visibleSections) {
    switch (section.id) {
      case 'overview': {
        drawSectionTitle('Investigation Overview')
        const rows = [
          ['Title', investigation.title],
          ['ID', `INV-${investigation.id}`],
          ['Incident Type', investigation.incident_type || '—'],
          ['Severity', investigation.severity],
          ['Status', investigation.status],
          ['Analyst', investigation.analyst || '—'],
          ['Created', investigation.created_at ? format(new Date(investigation.created_at), 'MMM d, yyyy HH:mm') : '—'],
          ['Affected Systems', investigation.affected_systems || '—'],
          ['Assignment', investigation.assignment_status || 'Unassigned'],
        ]
        doc.autoTable({
          startY: y,
          head: [],
          body: rows,
          margin: { left: margin, right: margin },
          theme: 'plain',
          styles: { fontSize: 9, cellPadding: 2, textColor: [80, 80, 80] },
          columnStyles: { 0: { fontStyle: 'bold', cellWidth: 45, textColor: [100, 100, 100] } },
        })
        y = doc.lastAutoTable.finalY + 5
        break
      }
      case 'description':
        drawSectionTitle('Description')
        drawText(investigation.description || 'None provided.', margin, y)
        break
      case 'initial_findings':
        drawSectionTitle('Initial Findings')
        drawText(investigation.initial_findings || 'None provided.', margin, y)
        break
      case 'actions_taken':
        drawSectionTitle('Actions Taken')
        drawText(investigation.actions_taken || 'None provided.', margin, y)
        break
      case 'recommendations':
        drawSectionTitle('Recommendations')
        drawText(investigation.recommendations || 'None provided.', margin, y)
        break
      case 'evidence_notes':
        drawSectionTitle('Evidence Notes')
        drawText(investigation.evidence_notes || 'None provided.', margin, y)
        break
      case 'iocs': {
        drawSectionTitle('Indicators of Compromise')
        const iocs = typeof investigation.iocs === 'string' ? JSON.parse(investigation.iocs || '{}') : (investigation.iocs || {})
        if (Object.keys(iocs).length === 0) {
          drawText('No IOCs.', margin, y)
        } else {
          const iocRows = []
          Object.entries(iocs).forEach(([type, values]) => {
            const vals = Array.isArray(values) ? values : [values]
            vals.forEach(v => iocRows.push([type, String(v)]))
          })
          doc.autoTable({
            startY: y,
            head: [['Type', 'Value']],
            body: iocRows,
            margin: { left: margin, right: margin },
            theme: 'striped',
            headStyles: { fillColor: [0, 150, 136], fontSize: 9 },
            styles: { fontSize: 8, cellPadding: 2 },
          })
          y = doc.lastAutoTable.finalY + 5
        }
        break
      }
      case 'tags':
        drawSectionTitle('Tags')
        drawText((investigation.tags || []).map(t => `#${t}`).join('  ') || 'No tags.', margin, y)
        break
      case 'mitre':
        drawSectionTitle('MITRE ATT&CK Techniques')
        drawText((investigation.mitre_techniques || []).map(t => typeof t === 'string' ? t : t.technique_id || t.id || JSON.stringify(t)).join(', ') || 'None.', margin, y)
        break
      case 'status_history':
        drawSectionTitle('Status History')
        drawText(`Current: ${investigation.status}${investigation.status_changed_at ? ` (changed ${format(new Date(investigation.status_changed_at), 'MMM d, yyyy HH:mm')} by ${investigation.status_changed_by || 'Unknown'})` : ''}`, margin, y)
        break
      case 'comments': {
        drawSectionTitle('Comments / Timeline Notes')
        if (!comments?.length) {
          drawText('No comments.', margin, y)
        } else {
          comments.forEach(c => {
            checkPage(15)
            drawText(`${c.analyst || 'System'} — ${c.created_at ? format(new Date(c.created_at), 'MMM d, yyyy HH:mm') : ''}${c.comment_type && c.comment_type !== 'general' ? ` [${c.comment_type}]` : ''}`, margin, y, { fontSize: 8, fontStyle: 'bold', color: [100, 100, 100] })
            drawText(c.comment || '', margin + 3, y, { fontSize: 8 })
            // Find and embed comment images
            const commentTime = c.created_at ? new Date(c.created_at).getTime() : 0
            if (attachments?.length) {
              attachments.filter(att => {
                if (!isImageAttachment(att)) return false
                if (!att.description?.includes('Image attached to comment:')) return false
                const attTime = att.created_at ? new Date(att.created_at).getTime() : 0
                return Math.abs(attTime - commentTime) < 5000
              }).forEach(att => {
                const imgData = imageDataMap[att.id]
                if (imgData) {
                  addImageToPDF(imgData, contentW * 0.6, 60)
                }
              })
            }
            y += 2
          })
        }
        break
      }
      case 'attachments': {
        drawSectionTitle('Attachments')
        if (!attachments?.length) {
          drawText('No attachments.', margin, y)
        } else {
          // Embed image attachments
          const imageAtts = attachments.filter(a => isImageAttachment(a))
          const visioAtts = attachments.filter(a => isVisioAttachment(a))
          const otherAtts = attachments.filter(a => !isImageAttachment(a) && !isVisioAttachment(a))

          if (imageAtts.length > 0) {
            drawText(`Images (${imageAtts.length}):`, margin, y, { fontSize: 9, fontStyle: 'bold', color: [100, 100, 100] })
            for (const att of imageAtts) {
              const imgData = imageDataMap[att.id]
              if (imgData) {
                drawText(att.filename, margin, y, { fontSize: 7, color: [130, 130, 130] })
                addImageToPDF(imgData, contentW * 0.7, 70)
              } else {
                drawText(`${att.filename} [image not available]`, margin, y, { fontSize: 8, color: [150, 150, 150] })
              }
            }
            y += 3
          }

          if (otherAtts.length > 0) {
            const attRows = otherAtts.map(a => [
              a.filename,
              a.file_type || '—',
              a.file_size ? `${(a.file_size / 1024).toFixed(1)} KB` : '—',
              a.uploaded_by || '—',
              a.created_at ? format(new Date(a.created_at), 'MMM d, yyyy') : '—',
            ])
            doc.autoTable({
              startY: y,
              head: [['Filename', 'Type', 'Size', 'Uploaded By', 'Date']],
              body: attRows,
              margin: { left: margin, right: margin },
              theme: 'striped',
              headStyles: { fillColor: [0, 150, 136], fontSize: 8 },
              styles: { fontSize: 7, cellPadding: 2 },
            })
            y = doc.lastAutoTable.finalY + 5
          }

          if (visioAtts.length > 0) {
            drawText(`Visio Diagrams (${visioAtts.length}):`, margin, y, { fontSize: 9, fontStyle: 'bold', color: [100, 100, 100] })
            for (const att of visioAtts) {
              const v = visioPreviews?.[att.id]
              const pages = v?.pages || []
              if (!pages.length) {
                drawText(`${att.filename} [Visio not rendered]`, margin, y, { fontSize: 8, color: [150, 150, 150] })
                continue
              }
              drawText(att.filename, margin, y, { fontSize: 8, color: [130, 130, 130] })
              pages.forEach((p, i) => {
                if (!p?.pngDataUrl) return
                const label = pages.length > 1 ? `Page ${i + 1} — ${p.name}` : (p.name || 'Page 1')
                drawText(label, margin, y, { fontSize: 7, color: [150, 150, 150] })
                addImageToPDF(p.pngDataUrl, contentW, 110)
              })
            }
            y += 3
          }
        }
        break
      }
      case 'timeline': {
        drawSectionTitle('Activity Timeline')
        if (!timeline?.length) {
          drawText('No timeline events.', margin, y)
        } else {
          const tlRows = timeline.slice(0, 50).map(e => [
            e.created_at ? format(new Date(e.created_at), 'MMM d HH:mm') : '—',
            e.event_type || e.type || 'Event',
            e.analyst || '—',
            (e.content || e.comment || e.filename || '').substring(0, 80),
          ])
          doc.autoTable({
            startY: y,
            head: [['Time', 'Type', 'Analyst', 'Content']],
            body: tlRows,
            margin: { left: margin, right: margin },
            theme: 'striped',
            headStyles: { fillColor: [0, 150, 136], fontSize: 8 },
            styles: { fontSize: 7, cellPadding: 2 },
            columnStyles: { 3: { cellWidth: 80 } },
          })
          y = doc.lastAutoTable.finalY + 5
        }
        break
      }
      case 'attack_map': {
        drawSectionTitle('Attack Map')
        const am = investigation.attack_map
        if (!am?.nodes?.length) {
          drawText('No attack map.', margin, y)
        } else {
          drawText(`${am.nodes.length} nodes, ${am.connections?.length || 0} connections`, margin, y)
          const attackMapImage = renderAttackMapToDataUrl(am)
          if (attackMapImage) {
            addImageToPDF(attackMapImage, contentW, 120)
          } else {
            // Fallback table if canvas rendering fails
            const mapRows = am.nodes.map(n => [n.label || n.name || n.id, n.type || '—', attackMapNodeDetail(n) || n.description || '—'])
            doc.autoTable({
              startY: y,
              head: [['Node', 'Type', 'Details']],
              body: mapRows,
              margin: { left: margin, right: margin },
              theme: 'striped',
              headStyles: { fillColor: [0, 150, 136], fontSize: 8 },
              styles: { fontSize: 7, cellPadding: 2 },
            })
            y = doc.lastAutoTable.finalY + 5
          }
          drawText(
            'Connections show recorded relationships and map direction; evidence status is reported separately and does not by itself establish an attack path.',
            margin, y, { fontSize: 7, color: [100, 100, 100] },
          )
          const connectionRows = attackMapConnectionRows(am.nodes || [], am.connections || [])
          if (connectionRows.length) {
            doc.autoTable({
              startY: y,
              head: [['From / Direction / To', 'Label', 'Evidence status', 'Step / Timestamp', 'Technique', 'Evidence / Provenance']],
              body: connectionRows.map(row => [
                `${row.from} ${row.direction} ${row.to}`,
                row.label || '—',
                row.evidence_status,
                [row.step, row.timestamp].filter(Boolean).join(' / ') || '—',
                row.technique || '—',
                [row.evidence, row.source, row.time_range].filter(Boolean).join('; ') || '—',
              ]),
              margin: { left: margin, right: margin },
              theme: 'striped',
              headStyles: { fillColor: [0, 100, 120], fontSize: 6 },
              styles: { fontSize: 6, cellPadding: 1.5, overflow: 'linebreak' },
              columnStyles: { 0: { cellWidth: 34 }, 1: { cellWidth: 23 }, 2: { cellWidth: 23 }, 3: { cellWidth: 30 }, 4: { cellWidth: 25 }, 5: { cellWidth: 'auto' } },
            })
            y = doc.lastAutoTable.finalY + 5
          }
        }
        break
      }
    }
  }

  // Footer on all pages
  const pageCount = doc.internal.getNumberOfPages()
  for (let i = 1; i <= pageCount; i++) {
    doc.setPage(i)
    doc.setFontSize(7)
    doc.setTextColor(150, 150, 150)
    doc.text(`Page ${i} of ${pageCount}`, pageW / 2, doc.internal.pageSize.getHeight() - 8, { align: 'center' })
    doc.text(`INV-${investigation.id} · ${investigation.title}`, margin, doc.internal.pageSize.getHeight() - 8)
  }

  doc.save(`INV-${investigation.id}_Report_${format(new Date(), 'yyyy-MM-dd')}.pdf`)
}

/* ─── Main Component ─── */
export default function InvestigationReport({ investigation, comments, attachments, timeline, attachmentPreviews: parentPreviews, onClose }) {
  const { isDarkMode } = useTheme()
  const [imagePreviews, setImagePreviews] = useState({}) // attId -> blob URL
  const [imageDataURLs, setImageDataURLs] = useState({}) // attId -> base64 data URL (for PDF)
  const [visioPreviews, setVisioPreviews] = useState({}) // attId -> { pages: [{name, svg, pngDataUrl}] }
  const ownBlobUrls = useRef([]) // blob URLs created by this component (to revoke on unmount)
  const [sections, setSections] = useState(() => {
    // Hide sections that have no data
    return DEFAULT_SECTIONS.map(s => {
      let hasData = true
      switch (s.id) {
        case 'initial_findings': hasData = !!investigation?.initial_findings; break
        case 'actions_taken': hasData = !!investigation?.actions_taken; break
        case 'recommendations': hasData = !!investigation?.recommendations; break
        case 'evidence_notes': hasData = !!investigation?.evidence_notes; break
        case 'attack_map': hasData = !!investigation?.attack_map?.nodes?.length; break
      }
      return { ...s, visible: hasData }
    })
  })
  const [exporting, setExporting] = useState(false)

  // Load all image attachment previews and convert to base64 data URLs for PDF
  useEffect(() => {
    if (!attachments?.length) return
    const imageAtts = attachments.filter(a => isImageAttachment(a))
    if (!imageAtts.length) return

    let cancelled = false

    const loadImages = async () => {
      const previews = {}
      const dataURLs = {}

      for (const att of imageAtts) {
        if (cancelled) break
        try {
          // Use parent's blob URL if available, otherwise fetch
          let blobUrl = parentPreviews?.[att.id]?.url
          if (!blobUrl) {
            const res = await downloadAttachment(att.id)
            const blob = new Blob([res.data], { type: res.headers?.['content-type'] || att.file_type || 'image/png' })
            blobUrl = URL.createObjectURL(blob)
            ownBlobUrls.current.push(blobUrl)
          }
          previews[att.id] = blobUrl

          // Convert to base64 data URL for PDF embedding
          const resp = await fetch(blobUrl)
          const blob = await resp.blob()
          const dataUrl = await new Promise((resolve, reject) => {
            const reader = new FileReader()
            reader.onloadend = () => resolve(reader.result)
            reader.onerror = reject
            reader.readAsDataURL(blob)
          })
          dataURLs[att.id] = dataUrl
        } catch (err) {
          console.warn(`Failed to load image for attachment ${att.id}:`, err)
        }
      }

      if (!cancelled) {
        setImagePreviews(previews)
        setImageDataURLs(dataURLs)
      }
    }

    loadImages()

    return () => {
      cancelled = true
      ownBlobUrls.current.forEach(url => URL.revokeObjectURL(url))
      ownBlobUrls.current = []
    }
  }, [attachments, parentPreviews])

  // Load Visio (.vsdx) attachments: fetch SVG pages and rasterize to PNG for the PDF
  useEffect(() => {
    if (!attachments?.length) return
    const visioAtts = attachments.filter(a => isVisioAttachment(a))
    if (!visioAtts.length) return

    let cancelled = false

    const loadVisio = async () => {
      const collected = {}
      for (const att of visioAtts) {
        if (cancelled) break
        try {
          const data = await getVisioPages(att.id)
          const pages = []
          for (const p of (data?.pages || [])) {
            let pngDataUrl = null
            try {
              pngDataUrl = await svgStringToPngDataUrl(p.svg)
            } catch (rasterErr) {
              console.warn(`Failed to rasterize Visio page for attachment ${att.id}:`, rasterErr)
            }
            pages.push({ name: p.name, svg: p.svg, pngDataUrl })
          }
          collected[att.id] = { pages }
        } catch (err) {
          console.warn(`Failed to load Visio for attachment ${att.id}:`, err)
        }
      }
      if (!cancelled) setVisioPreviews(collected)
    }

    loadVisio()

    return () => {
      cancelled = true
    }
  }, [attachments])

  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 5 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates })
  )

  const handleDragEnd = useCallback((event) => {
    const { active, over } = event
    if (active.id !== over?.id) {
      setSections(prev => {
        const oldIdx = prev.findIndex(s => s.id === active.id)
        const newIdx = prev.findIndex(s => s.id === over.id)
        return arrayMove(prev, oldIdx, newIdx)
      })
    }
  }, [])

  const toggleVisibility = useCallback((id) => {
    setSections(prev => prev.map(s => s.id === id ? { ...s, visible: !s.visible } : s))
  }, [])

  const handleExport = useCallback(async () => {
    setExporting(true)
    try {
      await generatePDF(investigation, comments, attachments, timeline, sections, imageDataURLs, visioPreviews)
    } catch (err) {
      console.error('PDF export failed:', err)
    } finally {
      setExporting(false)
    }
  }, [investigation, comments, attachments, timeline, sections, imageDataURLs, visioPreviews])

  const getSectionContent = (sectionId) => {
    switch (sectionId) {
      case 'overview': return renderOverview(investigation)
      case 'description': return renderTextSection(investigation?.description)
      case 'initial_findings': return renderTextSection(investigation?.initial_findings)
      case 'actions_taken': return renderTextSection(investigation?.actions_taken)
      case 'recommendations': return renderTextSection(investigation?.recommendations)
      case 'evidence_notes': return renderTextSection(investigation?.evidence_notes)
      case 'iocs': return renderIOCs(typeof investigation?.iocs === 'string' ? JSON.parse(investigation.iocs || '{}') : investigation?.iocs)
      case 'tags': return renderTags(investigation?.tags)
      case 'mitre': return renderMitre(investigation?.mitre_techniques)
      case 'status_history': return renderStatusHistory(investigation)
      case 'comments': return renderComments(comments, attachments, imagePreviews)
      case 'attachments': return renderAttachments(attachments, imagePreviews, visioPreviews)
      case 'timeline': return renderTimeline(timeline)
      case 'attack_map': return renderAttackMap(investigation?.attack_map)
      default: return null
    }
  }

  return createPortal(
    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/70 backdrop-blur-sm" onClick={onClose}>
      <div
        className={`w-full max-w-4xl mx-4 max-h-[92vh] flex flex-col rounded-xl border shadow-2xl ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}
        onClick={e => e.stopPropagation()}
      >
        {/* Header */}
        <div className={`shrink-0 px-6 py-4 border-b flex items-center justify-between ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div className="flex items-center gap-3">
            <FiFileText size={20} className="text-teal-500" />
            <div>
              <h2 className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Investigation Report</h2>
              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>INV-{investigation?.id} · Drag sections to reorder · Toggle visibility with eye icon</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={handleExport}
              disabled={exporting}
              className="flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 transition-colors disabled:opacity-50"
            >
              {exporting ? <FiLoader size={14} className="animate-spin" /> : <FiDownload size={14} />}
              {exporting ? 'Generating...' : 'Export PDF'}
            </button>
            <button onClick={onClose} className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}>
              <FiX size={18} />
            </button>
          </div>
        </div>

        {/* Report Preview — scrollable */}
        <div className="flex-1 overflow-y-auto px-6 py-4">
          {/* Title banner */}
          <div className={`rounded-lg p-4 mb-4 ${isDarkMode ? 'bg-[#0a0f1a]' : 'bg-gray-900'}`}>
            <h1 className="text-xl font-bold text-white mb-1">Investigation Report</h1>
            <p className="text-sm text-teal-400">INV-{investigation?.id}: {investigation?.title}</p>
            <p className="text-xs text-gray-400 mt-1">Generated {format(new Date(), 'MMMM d, yyyy HH:mm')} · {investigation?.severity} · {investigation?.status}</p>
          </div>

          {/* Draggable sections */}
          <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={handleDragEnd}>
            <SortableContext items={sections.map(s => s.id)} strategy={verticalListSortingStrategy}>
              {sections.map(section => (
                <SortableSection
                  key={section.id}
                  id={section.id}
                  title={section.title}
                  visible={section.visible}
                  onToggle={toggleVisibility}
                  isDarkMode={isDarkMode}
                >
                  {getSectionContent(section.id)}
                </SortableSection>
              ))}
            </SortableContext>
          </DndContext>
        </div>
      </div>
    </div>,
    document.body
  )
}
