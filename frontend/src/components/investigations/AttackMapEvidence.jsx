import { useRef, useState } from 'react'
import { getSecurityOnionConnections } from '../../api/client'
import { mappedIp } from './attackMapIp'

const fieldClass = 'w-full bg-[#1a1a1a] border border-[#2a2a2a] rounded px-2 py-1.5 text-xs text-gray-200'

export default function AttackMapEvidence({ connection, fromNode, toNode, comments, techniques, investigationId, onChange }) {
  const [range, setRange] = useState('7d')
  const [lookup, setLookup] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const requestId = useRef(0)
  const fromIp = mappedIp(fromNode)
  const toIp = mappedIp(toNode)
  const findings = comments.filter(c => c.comment_type === 'finding')

  const findConnections = async () => {
    const request = ++requestId.current
    setLoading(true)
    setError('')
    setLookup(null)
    try {
      const result = await getSecurityOnionConnections(fromIp, toIp, range)
      if (request === requestId.current) setLookup({ ...result, sourceName: result.source_name || 'Security Onion' })
    } catch (err) {
      if (request === requestId.current) setError(err?.response?.data?.detail || 'Security Onion lookup failed. Check the addresses and data source.')
    } finally {
      if (request === requestId.current) setLoading(false)
    }
  }

  return (
    <div className="space-y-3 pt-2 border-t border-[#2a2a2a]">
      <h5 className="text-xs font-semibold text-gray-200">Evidence and attack step</h5>
      <label className="block text-xs text-gray-400">Evidence status
        <select className={`${fieldClass} mt-1`} value={connection.evidence_status || 'unverified'} onChange={e => onChange({ evidence_status: e.target.value })}>
          <option value="unverified">Unverified</option>
          <option value="analyst_assessed">Analyst-assessed</option>
          <option value="observed">Observed activity</option>
        </select>
      </label>
      <p className="text-[10px] text-gray-500">Observed traffic does not by itself prove malicious activity or an attack path.</p>
      <label className="block text-xs text-gray-400">Step number
        <input className={`${fieldClass} mt-1`} type="number" min="1" max="99999" value={connection.step ?? ''} onChange={e => onChange({ step: e.target.value ? Number(e.target.value) : null })} />
      </label>
      <label className="block text-xs text-gray-400">Timestamp (ISO 8601, include timezone)
        <input className={`${fieldClass} mt-1`} placeholder="2026-12-09T15:00:00Z" value={connection.timestamp || ''} maxLength={40} onChange={e => onChange({ timestamp: e.target.value })} />
      </label>
      <label className="block text-xs text-gray-400">ATT&amp;CK technique
        <select className={`${fieldClass} mt-1`} value={connection.technique || ''} onChange={e => onChange({ technique: e.target.value })}>
          <option value="">None</option>
          {connection.technique && !techniques.includes(connection.technique) && <option value={connection.technique}>{connection.technique} (not currently mapped)</option>}
          {techniques.map(t => <option key={t} value={t}>{t}</option>)}
        </select>
      </label>
      <label className="block text-xs text-gray-400">Finding
        <select className={`${fieldClass} mt-1`} value={connection.evidence_comment_id ?? ''} onChange={e => {
          const finding = findings.find(c => String(c.id) === e.target.value)
          onChange({ evidence_comment_id: finding?.id ?? null })
        }}>
          <option value="">None</option>
          {connection.evidence_comment_id && !findings.some(c => c.id === connection.evidence_comment_id) && <option value={connection.evidence_comment_id}>Finding #{connection.evidence_comment_id} (unavailable)</option>}
          {findings.map(c => <option key={c.id} value={c.id}>#{c.id} — {(c.comment || '').slice(0, 80)}</option>)}
        </select>
      </label>
      {connection.evidence_comment_id && (
        <a className="text-xs text-teal-400" href={`/investigations/${investigationId}#comment-${connection.evidence_comment_id}`} target="_blank" rel="noopener noreferrer">Open finding</a>
      )}
      <label className="block text-xs text-gray-400">Evidence reference / notes
        <textarea className={`${fieldClass} mt-1`} rows={3} maxLength={1000} value={connection.evidence || ''} onChange={e => onChange({ evidence: e.target.value })} />
      </label>
      <div className="pt-2 border-t border-[#2a2a2a]">
        <h5 className="text-xs font-semibold text-gray-200">Security Onion activity</h5>
        <p className="text-[10px] text-gray-500 mt-1">Search the two mapped IP addresses. Review an observation before attaching it to this connection.</p>
        <p className="text-[10px] text-gray-400 mt-1 break-all">{fromIp || 'Source IP missing'} → {toIp || 'Destination IP missing'}</p>
        <div className="flex gap-1 mt-2">
          <select className={fieldClass} value={range} onChange={e => { requestId.current += 1; setRange(e.target.value); setLookup(null); setLoading(false); setError('') }}>
            <option value="1h">Last hour</option><option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option><option value="30d">Last 30 days</option>
          </select>
          <button type="button" className="px-2 rounded bg-teal-600 text-white text-xs disabled:opacity-40" disabled={loading || !fromIp || !toIp || fromIp === toIp} onClick={findConnections}>{loading ? 'Searching…' : 'Look up'}</button>
        </div>
        {error && <p role="alert" className="text-xs text-red-400 mt-2">{error}</p>}
        {lookup && <div className="mt-2 space-y-2">
          <p className="text-[10px] text-gray-400">{lookup.sourceName} · {range} · {lookup.total} matching records</p>
          {lookup.connections.length === 0 && <p className="text-xs text-gray-400">No matching records in this range.</p>}
          {lookup.connections.map((item, index) => {
            const forward = item.source_ip === fromIp && item.destination_ip === toIp
            return <div key={`${item.timestamp}-${item.community_id}-${index}`} className="p-2 bg-[#1a1a1a] rounded text-[10px] text-gray-300">
              <div>{item.timestamp || 'Time unavailable'}</div>
              <div className="break-all">{item.source_ip}:{item.source_port ?? '?'} → {item.destination_ip}:{item.destination_port ?? '?'} {item.transport || ''}</div>
              {item.community_id && <div className="break-all">Community ID: {item.community_id}</div>}
              <button type="button" disabled={!forward} className="mt-1 text-teal-400 disabled:text-gray-500" title={!forward ? 'This observation is in the reverse direction' : 'Attach this observation'} onClick={() => onChange({
                evidence_status: 'observed',
                bidirectional: false,
                timestamp: item.timestamp || '',
                evidence: `${lookup.sourceName}; ${range}; ${item.source_ip}:${item.source_port ?? '?'} → ${item.destination_ip}:${item.destination_port ?? '?'}${item.transport ? ` ${item.transport}` : ''}${item.community_id ? `; community ID ${item.community_id}` : ''}`,
                evidence_comment_id: null,
                source: lookup.sourceName,
                time_range: range,
              })}>Use this observation</button>
              {!forward && <span className="ml-1 text-gray-500">Reverse direction</span>}
            </div>
          })}
        </div>}
      </div>
    </div>
  )
}
