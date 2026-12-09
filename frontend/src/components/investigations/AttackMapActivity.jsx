import { useEffect, useRef, useState } from 'react'
import { getSecurityOnionConnections } from '../../api/client'
import { mappedIp as ipOf } from './attackMapIp'

export default function AttackMapActivity({ nodes, onAdd, onClose }) {
  const candidates = nodes.filter(node => ipOf(node))
  const [first, setFirst] = useState('')
  const [second, setSecond] = useState('')
  const [range, setRange] = useState('7d')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const requestId = useRef(0)
  const a = candidates.find(node => node.id === first)
  const b = candidates.find(node => node.id === second)
  const firstIp = ipOf(a)
  const secondIp = ipOf(b)

  useEffect(() => {
    requestId.current += 1
    setResult(null)
    setError('')
    setLoading(false)
  }, [first, second, firstIp, secondIp])

  const search = async () => {
    const request = ++requestId.current
    setLoading(true)
    setError('')
    setResult(null)
    try {
      const data = await getSecurityOnionConnections(ipOf(a), ipOf(b), range)
      if (request === requestId.current) setResult(data)
    } catch (err) {
      if (request === requestId.current) setError(err?.response?.data?.detail || 'Security Onion lookup failed.')
    } finally {
      if (request === requestId.current) setLoading(false)
    }
  }
  const change = setter => event => {
    requestId.current += 1
    setter(event.target.value)
    setResult(null)
    setError('')
    setLoading(false)
  }
  const input = 'bg-[#1a1a1a] border border-[#333] text-gray-200 rounded px-2 py-1 text-xs'

  return (
    <div className="p-3 bg-[#111] border-b border-[#333] max-h-[35vh] overflow-y-auto text-xs text-gray-300">
      <div className="flex flex-wrap gap-2 items-center">
        <strong>Security Onion activity</strong>
        <select aria-label="First mapped IP" className={input} value={first} onChange={change(setFirst)}>
          <option value="">Select first mapped IP</option>
          {candidates.map(n => <option key={n.id} value={n.id}>{n.label} — {ipOf(n)}</option>)}
        </select>
        <select aria-label="Second mapped IP" className={input} value={second} onChange={change(setSecond)}>
          <option value="">Select second mapped IP</option>
          {candidates.map(n => <option key={n.id} value={n.id}>{n.label} — {ipOf(n)}</option>)}
        </select>
        <select aria-label="Time range" className={input} value={range} onChange={change(setRange)}>
          <option value="1h">Last hour</option><option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option><option value="30d">Last 30 days</option>
        </select>
        <button className="px-2 py-1 bg-teal-700 rounded disabled:opacity-40" disabled={!a || !b || first === second || ipOf(a) === ipOf(b) || loading} onClick={search}>{loading ? 'Searching…' : 'Find activity'}</button>
        <button className="ml-auto px-2 py-1 rounded bg-[#333]" onClick={onClose}>Close</button>
      </div>
      <p className="mt-2 text-gray-400">Choose an observation to add. Traffic alone does not prove malicious activity or an attack path.</p>
      {candidates.length < 2 && <p className="mt-2 text-amber-400">Add at least two mapped IP addresses first.</p>}
      {error && <p role="alert" className="mt-2 text-red-400">{error}</p>}
      {result && <div className="mt-2 space-y-2">
        <p>{result.source_name || 'Security Onion'} · {result.time_range} · {result.total} matching records</p>
        {result.connections.length === 0 && <p>No matching activity in this time range.</p>}
        {result.connections.map((item, index) => {
          const forward = item.source_ip === ipOf(a) && item.destination_ip === ipOf(b)
          const reverse = item.source_ip === ipOf(b) && item.destination_ip === ipOf(a)
          return <div key={`${item.timestamp}-${item.community_id}-${index}`} className="p-2 bg-[#1a1a1a] rounded flex gap-2 items-center flex-wrap">
            <span>{item.timestamp || 'Time unavailable'} · {item.source_ip}:{item.source_port ?? '?'} → {item.destination_ip}:{item.destination_port ?? '?'} {item.transport || ''}</span>
            {item.community_id && <span>Community ID: {item.community_id}</span>}
            <button disabled={!forward && !reverse} className="ml-auto text-teal-400 disabled:text-gray-500" onClick={() => onAdd({
              from: forward ? a.id : b.id,
              to: forward ? b.id : a.id,
              label: `${item.transport || 'Network'}${item.destination_port ? `/${item.destination_port}` : ''}`,
              evidence_status: 'observed',
              timestamp: item.timestamp || '',
              source: result.source_name || 'Security Onion',
              time_range: result.time_range,
              evidence: `${item.source_ip}:${item.source_port ?? '?'} → ${item.destination_ip}:${item.destination_port ?? '?'}${item.community_id ? `; community ID ${item.community_id}` : ''}`,
            })}>Add observation</button>
          </div>
        })}
      </div>}
    </div>
  )
}
