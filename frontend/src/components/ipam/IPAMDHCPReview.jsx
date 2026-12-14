import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api from '../../api/client'
import { useConfirm } from '../../hooks/useConfirm'
import { canApplyDhcpReview, selectedIdentityConflict, unselectedIdentityConflict } from './dhcpReviewDecision'

const PAGE_SIZE = 25

export default function IPAMDHCPReview() {
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const [open, setOpen] = useState(false)
  const [status, setStatus] = useState('pending')
  const [page, setPage] = useState(0)
  const [selectedId, setSelectedId] = useState(null)
  const [fields, setFields] = useState([])
  const [note, setNote] = useState('')
  const [confirmReplacement, setConfirmReplacement] = useState(false)
  const reviews = useQuery({
    queryKey: ['ipam-dhcp-reviews', status, page],
    queryFn: async () => (await api.get('/admin/ipam/dhcp-reviews', { params: { status, limit: PAGE_SIZE, offset: page * PAGE_SIZE } })).data,
    enabled: open,
  })
  const detail = useQuery({
    queryKey: ['ipam-dhcp-review', selectedId],
    queryFn: async () => (await api.get(`/admin/ipam/dhcp-reviews/${selectedId}`)).data,
    enabled: open && selectedId !== null,
    retry: false,
  })
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['ipam-dhcp-reviews'] })
    queryClient.invalidateQueries({ queryKey: ['ipam-dhcp-review', selectedId] })
    queryClient.invalidateQueries({ queryKey: ['ipam'] })
  }
  const decision = useMutation({
    mutationFn: async (body) => (await api.post(`/admin/ipam/dhcp-reviews/${selectedId}/decision`, body)).data,
    onSuccess: () => { setSelectedId(null); setFields([]); setNote(''); setConfirmReplacement(false); refresh() },
    onError: (error) => {
      if (error.response?.status === 409) { setFields([]); setConfirmReplacement(false); refresh() }
    },
  })
  const remove = useMutation({
    mutationFn: async (id) => api.delete(`/admin/ipam/dhcp-reviews/${id}`),
    onSuccess: () => { setSelectedId(null); refresh() },
    onError: () => refresh(),
  })
  const selectReview = (id) => { setSelectedId(id); setFields([]); setNote(''); setConfirmReplacement(false); decision.reset(); remove.reset() }
  const review = detail.data?.review
  const current = detail.data?.current
  const evidence = review?.evidence || {}
  const entry = current?.locations?.length === 1 && current?.entries?.length === 1 && !current.inventory_truncated
    ? current.entries[0] : null
  const conflicts = current?.identity_conflicts
  const selectedConflict = selectedIdentityConflict(fields, conflicts)
  const unselectedConflict = unselectedIdentityConflict(fields, conflicts)
  const canApply = canApplyDhcpReview({
    entry, note, fields, conflicts, confirmed: confirmReplacement, pending: decision.isPending,
  })

  const submit = async (action) => {
    if (!review || !note.trim()) return
    if (action === 'apply') {
      if (!canApply) return
      const approved = await confirm({
        title: selectedConflict ? 'Replace the inventory identity?' : 'Apply DHCP evidence?',
        message: selectedConflict
          ? 'This replaces the selected conflicting inventory identity with the observed values. Verify the current and observed values and your review note before proceeding. Previous freshness may be cleared.'
          : 'Apply the selected observed identity fields to this inventory entry?',
        severity: selectedConflict ? 'danger' : 'warning',
        confirmLabel: selectedConflict ? 'Replace identity' : 'Apply',
      })
      if (!approved) return
    }
    const body = { action, version: review.version, note: note.trim() }
    if (action === 'apply') {
      Object.assign(body, {
        entry_id: entry.id, network_location: current.locations[0],
        expected_mac: entry.mac_address, expected_hostname: entry.system_name, fields,
        confirm_identity_replacement: selectedConflict && confirmReplacement,
      })
    }
    decision.mutate(body)
  }

  return (
    <section className="rounded-lg border p-3 text-sm space-y-3">
      <button type="button" className="font-semibold underline" aria-expanded={open} onClick={() => setOpen(!open)}>
        DHCP review queue
      </button>
      {open && (
        <>
          <p>Review saved observations against current inventory. Conflicting identity values require explicit administrator confirmation.</p>
          <label>Status{' '}
            <select className="text-black" value={status} onChange={(event) => {
              setStatus(event.target.value); setPage(0); selectReview(null)
            }}>
              <option value="pending">Pending</option><option value="applied">Applied</option><option value="dismissed">Dismissed</option>
            </select>
          </label>
          {reviews.isLoading ? <p>Loading reviews…</p> : reviews.isError ? <p role="alert">Could not load DHCP reviews.</p> : (
            <>
              {reviews.data.reviews.length === 0 ? <p>No reviews in this status.</p> :
                <ul className="space-y-1">
                  {reviews.data.reviews.map((item) => (
                    <li key={item.id}>
                      <button type="button" className="underline" onClick={() => selectReview(item.id)}>
                        #{item.id} · {item.evidence?.ip || 'Unknown IP'} · {item.reason?.replace(/_/g, ' ')}
                      </button>
                    </li>
                  ))}
                </ul>}
              <div className="flex items-center gap-3">
                <button type="button" className="underline disabled:opacity-50" disabled={page === 0} onClick={() => { setPage(page - 1); selectReview(null) }}>Previous</button>
                <span>Page {page + 1} · {reviews.data.total} total</span>
                <button type="button" className="underline disabled:opacity-50" disabled={(page + 1) * PAGE_SIZE >= reviews.data.total} onClick={() => { setPage(page + 1); selectReview(null) }}>Next</button>
              </div>
            </>
          )}
          {selectedId !== null && (detail.isLoading ? <p>Loading review…</p> : detail.isError ? <p role="alert">Could not load review. Refresh the list and retry.</p> : review && (
            <div className="rounded border p-3 space-y-2">
              <h4 className="font-semibold">Review #{review.id}: {review.reason?.replace(/_/g, ' ')}</h4>
              <p>Source: {evidence.source || `Source ${evidence.historical_source_id ?? 'unknown'}`} · Observed: {evidence.observed_at || 'not recorded'}</p>
              <p>Observed IP: {evidence.ip || 'not recorded'} · MAC: {evidence.mac || 'not recorded'} · Hostname: {evidence.hostname || 'not recorded'}</p>
              <p>Lease state: {evidence.lease_state || 'unverified'} · Message evidence: {evidence.dhcp_message_evidence ? JSON.stringify(evidence.dhcp_message_evidence) : 'not recorded'}</p>
              <p>Address field: {evidence.ip_evidence_field || 'not recorded'} · MAC field: {evidence.mac_evidence_field || 'not recorded'}</p>
              <p>Current mapped locations: {current.locations.length ? current.locations.join(', ') : 'none'}</p>
              {entry ? (
                <p>Current inventory #{entry.id}: {entry.network} · MAC: {entry.mac_address || '(empty)'} · Hostname: {entry.system_name || '(empty)'}</p>
              ) : <p>Apply requires exactly one current mapped location and one matching inventory entry.</p>}
              {current.inventory_truncated && <p role="alert">Inventory matches were truncated; applying is unavailable.</p>}
              {(conflicts?.mac_address || conflicts?.system_name) && <p role="alert">The observed identity conflicts with inventory. Verify the address reassignment before replacing any conflicting value.</p>}
              {entry && (!conflicts || typeof conflicts.mac_address !== 'boolean' || typeof conflicts.system_name !== 'boolean') && <p role="alert">Identity conflicts could not be verified; applying is unavailable.</p>}
              {review.status === 'pending' ? (
                <>
                  <label className="block">Review note
                    <textarea className="block w-full text-black" value={note} maxLength={2000}
                      onChange={(event) => setNote(event.target.value)} />
                  </label>
                  <div className="flex flex-wrap gap-4">
                    <label><input type="checkbox" checked={fields.includes('mac_address')}
                      disabled={!entry || !evidence.mac || evidence.invalid_mac}
                      onChange={(event) => { setConfirmReplacement(false); setFields(event.target.checked ? [...fields, 'mac_address'] : fields.filter(field => field !== 'mac_address')) }} /> Apply observed MAC</label>
                    <label><input type="checkbox" checked={fields.includes('system_name')}
                      disabled={!entry || !String(evidence.hostname || '').trim()}
                      onChange={(event) => { setConfirmReplacement(false); setFields(event.target.checked ? [...fields, 'system_name'] : fields.filter(field => field !== 'system_name')) }} /> Apply observed hostname</label>
                  </div>
                  {unselectedConflict && <p role="alert">Select every conflicting identity field or dismiss the review; applying only part of conflicting evidence can mix devices.</p>}
                  {selectedConflict && <label className="block"><input type="checkbox" checked={confirmReplacement}
                    onChange={(event) => setConfirmReplacement(event.target.checked)} /> I verified this address has a new identity and authorize replacing the selected conflicting values.</label>}
                  <div className="flex gap-3">
                    <button type="button" className="underline disabled:opacity-50" disabled={!canApply} onClick={() => submit('apply')}>Apply selected</button>
                    <button type="button" className="underline disabled:opacity-50" disabled={!note.trim() || decision.isPending} onClick={() => submit('dismiss')}>Dismiss</button>
                  </div>
                </>
              ) : (
                <>
                  <p>Reviewed by {review.reviewer_name || 'unknown'}: {review.review_note || 'No note'}</p>
                  <button type="button" className="underline disabled:opacity-50" disabled={remove.isPending} onClick={async () => {
                    if (await confirm({ title: 'Delete resolved DHCP review?', message: 'This removes the resolved queue record; its audit history remains.', severity: 'danger', confirmLabel: 'Delete' })) remove.mutate(review.id)
                  }}>Delete resolved review</button>
                </>
              )}
              {decision.isError && <p role="alert">{decision.error.response?.status === 409 ? 'Review or inventory changed. Recheck the refreshed evidence before retrying.' : (typeof decision.error.response?.data?.detail === 'string' ? decision.error.response.data.detail : 'Could not save review decision.')}</p>}
              {remove.isError && <p role="alert">Could not delete the resolved review.</p>}
            </div>
          ))}
        </>
      )}
    </section>
  )
}
