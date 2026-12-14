import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api from '../../api/client'

export default function IPAMPassiveHealth() {
  const queryClient = useQueryClient()
  const [staleMinutes, setStaleMinutes] = useState('')
  const health = useQuery({
    queryKey: ['ipam-passive-health'],
    queryFn: async () => (await api.get('/admin/ipam/passive-schedule/health')).data,
    refetchInterval: 30000,
  })
  useEffect(() => {
    if (health.data) setStaleMinutes(health.data.stale_after_minutes)
  }, [health.data?.stale_after_minutes])
  const save = useMutation({
    mutationFn: async () => api.put('/admin/ipam/passive-schedule/health', { stale_after_minutes: Number(staleMinutes) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['ipam-passive-health'] }),
  })

  return (
    <section className="rounded-xl border p-5 space-y-4">
      <h3 className="text-lg font-semibold">Passive collection health</h3>
      <p>Health is based on reported scheduled-run outcomes. Unknown outcomes are not treated as success. Alerts go to administrator inboxes.</p>
      {health.isLoading ? <p>Loading collection health…</p> : health.isError ? <p role="alert">Could not load collection health.</p> : (
        <>
          <form className="flex flex-wrap items-end gap-3" onSubmit={(event) => { event.preventDefault(); save.mutate() }}>
            <label>Stale after (minutes)
              <input className="block text-black" type="number" min="15" max="525600" step="1" required
                value={staleMinutes} onChange={(event) => setStaleMinutes(event.target.value)} />
            </label>
            <button type="submit" className="rounded bg-teal-600 px-3 py-2 text-white disabled:opacity-50" disabled={save.isPending}>Save threshold</button>
          </form>
          {save.isError && <p role="alert">Could not save the stale threshold.</p>}
          {save.isSuccess && <p role="status">Threshold saved.</p>}
          {!health.data.enabled && <p>Scheduled discovery is disabled; stale alerts are inactive.</p>}
          {health.data.sources.length === 0 ? <p>No source health observations recorded.</p> : (
            <ul className="space-y-3">
              {health.data.sources.map((source) => (
                <li key={source.source_id} className="rounded border p-3">
                  <div className="font-medium">
                    {source.source_name || `Source ${source.source_id}`} — {source.active ? (source.stale ? 'Stale' : 'Active') : 'Inactive'}
                  </div>
                  <div>Last outcome: {source.last_outcome} · Last attempt: {source.last_attempt_at || 'Not recorded'}</div>
                  <div>Last success: {source.last_success_at || 'Never recorded'} · Last failure: {source.last_failure_at || 'Never recorded'}</div>
                  {!source.identity_verified && <div>Source identity could not be verified; outcomes remain unknown.</div>}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  )
}
