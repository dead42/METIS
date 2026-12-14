import assert from 'node:assert/strict'
import test from 'node:test'
import { findUpdatedSelectedLink, formatEvidenceTimestamp, getAssetObservationFreshness, getLinkObservationFreshness, hasIdentityConflict } from './ipamTopologyEvidence.js'

const now = Date.parse('2026-12-11T12:00:00Z')

test('freshness stays unknown without an explicitly linked inventory observation', () => {
  const unknown = { status: 'unknown', basis: 'unverified' }
  assert.deepEqual(getAssetObservationFreshness({}, now), unknown)
  assert.deepEqual(getAssetObservationFreshness({ evidenceSources: ['active_scan'], observedAt: '2026-12-10T12:00:00Z' }, now), unknown)
  assert.deepEqual(getAssetObservationFreshness({
    source: 'ipam',
    evidence_type: 'ipam_inventory',
    provenance: 'ipam_inventory',
    first_seen: '2026-01-01T00:00:00Z',
    last_seen: '2026-12-11T12:00:00Z',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-12-11T12:00:00Z',
  }, now), unknown)
  const observation = { entryId: 2, provenance: 'ipam_inventory_observation', lastObservedAt: '2026-12-10T12:00:00Z' }
  assert.deepEqual(getAssetObservationFreshness({ inIPAM: true, ipamEntryId: 1, inventoryObservation: observation }, now), unknown)
  assert.deepEqual(getAssetObservationFreshness({ inIPAM: false, ipamEntryId: 2, inventoryObservation: observation }, now), unknown)
  assert.deepEqual(getAssetObservationFreshness({ inIPAM: true, ipamEntryId: 2, inventoryObservation: { ...observation, provenance: 'discovery' } }, now), unknown)
})

test('linked observations use the 90-day boundary and reject unsafe timestamps', () => {
  const node = timestamp => ({ inIPAM: true, ipamEntryId: 1, inventoryObservation: {
    entryId: 1, provenance: 'ipam_inventory_observation', lastObservedAt: timestamp,
  } })
  const exactlyNinetyDays = new Date(now - 90 * 24 * 60 * 60 * 1000).toISOString()
  assert.equal(getAssetObservationFreshness(node(exactlyNinetyDays), now).status, 'stale')
  assert.equal(getAssetObservationFreshness(node('2026-12-10T12:00:00Z'), now).status, 'fresh')
  assert.equal(getAssetObservationFreshness(node(null), now).status, 'unknown')
  assert.equal(getAssetObservationFreshness(node('2026-12-10T12:00:00'), now).status, 'unknown')
  assert.equal(getAssetObservationFreshness(node('2026-12-12T12:00:00Z'), now).status, 'unknown')
  assert.equal(getAssetObservationFreshness(node('invalid'), now).status, 'unknown')
  assert.equal(formatEvidenceTimestamp('not-a-date'), 'Time unavailable')
  assert.equal(formatEvidenceTimestamp(null), null)
})

test('identity conflict is shown only when the API reports a discrepancy', () => {
  assert.equal(hasIdentityConflict({ identityNameDiscrepancy: true }), true)
  assert.equal(hasIdentityConflict({ identityNameDiscrepancy: false }), false)
  assert.equal(hasIdentityConflict({ identityProvenance: [{ value: 'host-a' }] }), false)
})

test('links require explicit event timestamp provenance', () => {
  assert.equal(getLinkObservationFreshness({ last_seen: '2026-12-10T12:00:00Z' }, now).status, 'unknown')
  assert.equal(getLinkObservationFreshness({ linkObservation: { provenance: 'snapshot', lastObservedAt: '2026-12-10T12:00:00Z' } }, now).status, 'unknown')
  assert.equal(getLinkObservationFreshness({ linkObservation: { provenance: 'elasticsearch_event', lastObservedAt: '2026-12-10T12:00:00Z' } }, now).status, 'fresh')
  assert.equal(getLinkObservationFreshness({ linkObservation: { provenance: 'elasticsearch_event', lastObservedAt: '2026-09-12T12:00:00Z' } }, now).status, 'stale')
  assert.equal(getLinkObservationFreshness({ linkObservation: { provenance: 'elasticsearch_event', lastObservedAt: '2026-12-12T12:00:00Z' } }, now).status, 'unknown')
  assert.equal(getLinkObservationFreshness({ linkObservation: { provenance: 'elasticsearch_event', lastObservedAt: '2026-02-30T12:00:00Z' } }, now).status, 'unknown')
})

test('refresh replaces selected link with current evidence or clears ambiguous selections', () => {
  const previous = { source: { id: 'a' }, target: { id: 'b' }, evidence_type: 'traffic' }
  const current = { source: 'a', target: 'b', evidence_type: 'traffic', linkObservation: { lastObservedAt: '2026-12-10T12:00:00Z' } }
  assert.equal(findUpdatedSelectedLink(previous, [current]), current)
  assert.equal(findUpdatedSelectedLink(previous, []), null)
  assert.equal(findUpdatedSelectedLink(previous, [current, { ...current }]), null)
  assert.equal(findUpdatedSelectedLink(previous, [{ ...current, evidence_type: 'lldp' }]), null)
})
