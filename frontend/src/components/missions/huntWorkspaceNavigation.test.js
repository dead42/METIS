import test from 'node:test'
import assert from 'node:assert/strict'
import { confirmHuntWorkspaceExit } from './huntWorkspaceNavigation.js'

test('workspace changes do not prompt when the hunt has no unsaved edits', () => {
  let prompted = false
  assert.equal(confirmHuntWorkspaceExit(false, () => { prompted = true; return false }), true)
  assert.equal(prompted, false)
})

test('unsaved hunt edits require explicit confirmation before changing workspaces', () => {
  let message
  assert.equal(confirmHuntWorkspaceExit(true, (value) => { message = value; return false }), false)
  assert.match(message, /unsaved changes/)
  assert.equal(confirmHuntWorkspaceExit(true, () => true), true)
})
