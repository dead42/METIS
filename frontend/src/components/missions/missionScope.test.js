import test from 'node:test'
import assert from 'node:assert/strict'
import { globalWorkspaceTarget, missionIdFromLocation, withMission } from './missionScopeUrls.js'

test('mission routes resolve context from their path while scoped work routes use the URL', () => {
  assert.equal(missionIdFromLocation('/missions/42', '?mission=9'), '42')
  assert.equal(missionIdFromLocation('/hunt-ops/7', '?mission=9'), '9')
  assert.equal(missionIdFromLocation('/hunt-ops/7', ''), null)
})

test('scoped tabs keep independent workspace context in their URLs', () => {
  assert.equal(missionIdFromLocation('/hunt-ops', '?mission=12'), '12')
  assert.equal(missionIdFromLocation('/hunt-ops', '?mission=34'), '34')
  assert.equal(missionIdFromLocation('/hunt-ops', ''), null)
})

test('withMission replaces or removes only workspace context and preserves other URL state', () => {
  assert.equal(withMission('/hunt-ops?status=active&mission=12#evidence', '34'),
    '/hunt-ops?status=active&mission=34#evidence')
  assert.equal(withMission('/hunt-ops?status=active&mission=12#evidence', null),
    '/hunt-ops?status=active#evidence')
})

test('returning Global from a workspace overview or hunt dossier opens the global hunt list', () => {
  assert.equal(globalWorkspaceTarget('/missions', ''), '/hunt-ops')
  assert.equal(globalWorkspaceTarget('/missions/12', '?tab=hunts'), '/hunt-ops')
  assert.equal(globalWorkspaceTarget('/hunt-ops/7', '?mission=12&edit=1'), '/hunt-ops')
})

test('returning Global elsewhere preserves the current route and unrelated URL state', () => {
  assert.equal(globalWorkspaceTarget('/hunt-ops', '?mission=12&status=active', '#results'),
    '/hunt-ops?status=active#results')
})
