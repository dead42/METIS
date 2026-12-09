import { useState } from 'react'
import { getAttackMapCandidates, getAttackMapAISuggestions } from '../../api/client'
import { useAIFeature } from '../../contexts/AIFeatureContext'

export default function AttackMapSuggestions({ investigationId, onAdd, onClose }) {
  const { aiReady, statusMessage } = useAIFeature()
  const [data, setData] = useState(null)
  const [mode, setMode] = useState('case')
  const [selected, setSelected] = useState({})
  const [links, setLinks] = useState({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const load = async kind => {
    setBusy(true)
    setError('')
    setData(null)
    setSelected({})
    setLinks({})
    setMode(kind)
    try {
      const response = kind === 'ai'
        ? await getAttackMapAISuggestions(investigationId)
        : await getAttackMapCandidates(investigationId)
      setData(response)
    } catch (err) {
      setError(err?.response?.data?.detail || 'Could not load attack map suggestions.')
    } finally {
      setBusy(false)
    }
  }
  const candidates = mode === 'ai' ? data?.draft?.candidates || [] : data?.candidates || []
  const selectedCandidates = candidates.filter(candidate => selected[candidate.id]).map(candidate => ({
    ...candidate,
    selected_ipam: candidate.ipam_matches?.find(entry => String(entry.id) === links[candidate.id]) || null,
  }))
  const evidence = new Map((data?.evidence || []).map(item => [item.id, item.text]))

  return (
    <div className="p-3 bg-[#111] border-b border-[#333] text-xs text-gray-300 max-h-[40vh] overflow-y-auto">
      <div className="flex flex-wrap gap-2 items-center">
        <strong>Start from case evidence</strong>
        <button disabled={busy} onClick={() => load('case')} className="px-2 py-1 bg-teal-700 rounded disabled:opacity-40">Review case candidates</button>
        <button disabled={busy || !aiReady} title={aiReady ? 'Send case evidence to the configured AI provider' : statusMessage} onClick={() => load('ai')} className="px-2 py-1 bg-indigo-700 rounded disabled:opacity-40">AI draft and gaps</button>
        <button onClick={onClose} className="ml-auto px-2 py-1 rounded bg-[#333]">Close</button>
      </div>
      <p className="mt-2 text-gray-400">Choose what to add. Suggestions are leads, not verified devices or attack paths; no connections are created automatically.</p>
      <p className="mt-1 text-gray-500">The optional AI action sends case fields and recent findings to the configured provider for review.</p>
      {busy && <p className="mt-2">Loading suggestions…</p>}
      {error && <p role="alert" className="mt-2 text-red-400">{error}</p>}
      {data && <>
        {data.truncated && <p className="mt-2 text-amber-400">Some case or inventory data was omitted due to size limits. Review the case directly.</p>}
        {mode === 'ai' && <p className="mt-2 text-indigo-300">AI draft using {data.model}. Check each citation and select items explicitly.</p>}
        {candidates.length === 0 && <p className="mt-2">No candidate nodes were found.</p>}
        <div className="space-y-2 mt-2">
          {candidates.map(candidate => <div key={candidate.id} className="p-2 rounded border border-[#333]">
            <label className="flex gap-2 items-start">
              <input type="checkbox" checked={!!selected[candidate.id]} onChange={e => setSelected(prev => ({ ...prev, [candidate.id]: e.target.checked }))} />
              <span><strong>{candidate.value}</strong> <span className="text-gray-500">({candidate.kind})</span></span>
            </label>
            <p className="mt-1 ml-5 text-gray-400">Case source: {candidate.citations.join(', ')}</p>
            {candidate.ipam_matches?.length > 0 && <label className="block ml-5 mt-1 text-gray-400">Optional IPAM link:
              <select value={links[candidate.id] || ''} onChange={e => setLinks(prev => ({ ...prev, [candidate.id]: e.target.value }))} className="ml-1 bg-[#222] rounded p-1 text-gray-200">
                <option value="">Do not link</option>
                {candidate.ipam_matches.map(entry => <option key={entry.id} value={entry.id}>#{entry.id} {entry.system_name || entry.network} · {entry.network_location || 'location unknown'}</option>)}
              </select>
            </label>}
          </div>)}
        </div>
        {selectedCandidates.length > 0 && <button className="mt-2 px-3 py-1 bg-teal-700 rounded" onClick={() => {
          onAdd(selectedCandidates)
          setSelected({})
        }}>Add selected ({selectedCandidates.length})</button>}
        {mode === 'ai' && data.gaps?.length > 0 && <div className="mt-3">
          <strong>Questions for analyst review</strong>
          {data.gaps.map((gap, index) => <div key={`${gap.kind}-${index}`} className="mt-2 border-l-2 border-indigo-500 pl-2">
            <p>{gap.question}</p>
            {gap.citations.map(ref => <p key={ref} className="text-gray-400 mt-1">
              {ref.startsWith('finding:') ? <a target="_blank" rel="noopener noreferrer" className="text-teal-400" href={`/investigations/${investigationId}#comment-${ref.slice(8)}`}>{ref}</a> : ref}
              {evidence.get(ref) ? `: ${evidence.get(ref)}` : ''}
            </p>)}
          </div>)}
        </div>}
      </>}
    </div>
  )
}
