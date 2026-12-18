import test from 'node:test'
import assert from 'node:assert/strict'
import { createElement as h, act } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Link, useLocation, useNavigate } from 'react-router-dom'
import { JSDOM } from 'jsdom'
import { WorkspaceNavigationBoundary } from './WorkspaceNavigationBoundary.js'
import { useMissionId, useMissionNavigate } from './missionScope.js'
import { globalWorkspaceTarget } from './missionScopeUrls.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

function Probe({ controls }) {
  const navigate = useNavigate()
  const missionNavigate = useMissionNavigate()
  const location = useLocation()
  controls.navigate = navigate
  controls.missionNavigate = missionNavigate
  controls.location = location
  controls.missionId = useMissionId()
  return h(Link, { to: '/rules?highlight=8#rule', id: 'plain-link' }, 'Rule')
}

async function mount(url) {
  const dom = new JSDOM('<div id="root"></div>', { url })
  globalThis.window = dom.window
  globalThis.document = dom.window.document
  const controls = {}
  const root = createRoot(dom.window.document.getElementById('root'))
  await act(async () => root.render(h(BrowserRouter, { window: dom.window },
    h(WorkspaceNavigationBoundary, null, h(Probe, { controls })))))
  return {
    dom, controls,
    async close() {
      await act(async () => root.unmount())
      dom.window.close()
    },
  }
}

test('real plain Link hrefs and clicks retain workspace context', async () => {
  const tab = await mount('https://metis.test/hunt-ops/7?mission=12')
  try {
    const link = tab.dom.window.document.getElementById('plain-link')
    assert.equal(link.getAttribute('href'), '/rules?highlight=8&mission=12#rule')
    await act(async () => link.dispatchEvent(new tab.dom.window.MouseEvent('click', {
      bubbles: true, cancelable: true, button: 0,
    })))
    assert.equal(tab.controls.location.pathname, '/rules')
    assert.equal(tab.controls.location.search, '?highlight=8&mission=12')
    assert.equal(tab.controls.location.hash, '#rule')
    assert.equal(tab.controls.missionId, '12')
  } finally { await tab.close() }
})

test('real useNavigate push, replace and useMissionNavigate retain scope and state', async () => {
  const tab = await mount('https://metis.test/missions/12')
  try {
    await act(async () => tab.controls.navigate('/knowledge-graph?center_id=7', {
      state: { source: 'hunt' },
    }))
    assert.equal(tab.controls.location.search, '?center_id=7&mission=12')
    assert.deepEqual(tab.controls.location.state, { source: 'hunt' })
    const length = tab.dom.window.history.length
    await act(async () => tab.controls.navigate({ pathname: '/ipam', search: '?focus=9' }, { replace: true }))
    assert.equal(tab.controls.location.search, '?focus=9&mission=12')
    assert.equal(tab.dom.window.history.length, length)
    await act(async () => tab.controls.missionNavigate('/investigations/5?edit=1'))
    assert.equal(tab.controls.location.pathname, '/investigations/5')
    assert.equal(tab.controls.location.search, '?edit=1&mission=12')
  } finally { await tab.close() }
})

test('explicit workspace changes and Global are not overridden by context inheritance', async () => {
  const tab = await mount('https://metis.test/hunt-ops/7?mission=12')
  try {
    await act(async () => tab.controls.navigate('/hunt-ops/8?mission=34'))
    assert.equal(tab.controls.missionId, '34')
    const { pathname, search, hash } = tab.controls.location
    await act(async () => tab.controls.navigate(globalWorkspaceTarget(pathname, search, hash), {
      state: { workspaceScope: 'global' },
    }))
    assert.equal(tab.controls.location.pathname, '/hunt-ops')
    assert.equal(tab.controls.missionId, null)
    await act(async () => tab.controls.navigate('/investigations'))
    assert.equal(tab.controls.location.search, '')
  } finally { await tab.close() }
})

test('separate browser histories and direct routes do not share workspace state', async () => {
  const first = await mount('https://metis.test/investigations?mission=12')
  const second = await mount('https://metis.test/investigations?mission=34')
  const global = await mount('https://metis.test/investigations')
  try {
    await act(async () => first.controls.navigate('/rules'))
    await act(async () => second.controls.navigate('/ipam'))
    await act(async () => global.controls.navigate('/rules'))
    assert.equal(first.controls.location.search, '?mission=12')
    assert.equal(second.controls.location.search, '?mission=34')
    assert.equal(global.controls.location.search, '')
    const copied = await mount(first.dom.window.location.href)
    try { assert.equal(copied.controls.missionId, '12') } finally { await copied.close() }
  } finally {
    await first.close()
    await second.close()
    await global.close()
  }
})
