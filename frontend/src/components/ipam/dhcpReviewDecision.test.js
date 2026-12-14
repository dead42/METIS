import test from 'node:test'
import assert from 'node:assert/strict'
import { canApplyDhcpReview, selectedIdentityConflict } from './dhcpReviewDecision.js'

test('conflicting identity replacement requires explicit confirmation', () => {
  const input = {
    entry: { id: 1 }, note: 'Verified address reassignment', fields: ['mac_address'],
    conflicts: { mac_address: true, system_name: false }, confirmed: false, pending: false,
  }
  assert.equal(selectedIdentityConflict(input.fields, input.conflicts), true)
  assert.equal(canApplyDhcpReview(input), false)
  assert.equal(canApplyDhcpReview({ ...input, confirmed: true }), true)
  assert.equal(canApplyDhcpReview({ ...input, fields: ['system_name'], confirmed: true }), false)
  assert.equal(canApplyDhcpReview({ ...input, fields: ['system_name'], conflicts: { mac_address: false, system_name: false } }), true)
  assert.equal(canApplyDhcpReview({ ...input, conflicts: undefined, confirmed: true }), false)
  assert.equal(canApplyDhcpReview({ ...input, confirmed: true, note: '  ' }), false)
  assert.equal(canApplyDhcpReview({ ...input, confirmed: true, pending: true }), false)
})
