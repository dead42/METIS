const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

test('direct hunt entry resolves once, preserves its editor on query navigation, and explicitly returns Global', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/hunt-ops/7?edit=1' })
  const previous = { window: global.window, document: global.document }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h, useState } = React
  const { createRoot } = require('react-dom/client')
  const { BrowserRouter, Routes, Route, useNavigate, useLocation } = require('react-router-dom')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const result = await esbuild.build({
    stdin: {
      contents: `
        import HuntOps from './src/components/huntops/HuntOps.jsx'
        import { MissionSwitcher } from './src/components/missions/MissionWorkspace.jsx'
        import { WorkspaceNavigationBoundary } from './src/components/missions/WorkspaceNavigationBoundary.js'
        import { HuntWorkspaceNavigationContext } from './src/components/missions/HuntWorkspaceNavigationContext.js'
        import { ConfirmDialogProvider } from './src/hooks/useConfirm.jsx'
        import api from './src/api/client.js'
        module.exports = { HuntOps, MissionSwitcher, WorkspaceNavigationBoundary, HuntWorkspaceNavigationContext, ConfirmDialogProvider, api }
      `,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    jsx: 'automatic', write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
    plugins: [{
      name: 'isolated-user-contexts',
      setup(build) {
        build.onResolve({ filter: /contexts\/(?:AuthContext|ThemeContext|AIFeatureContext)$/ },
          (args) => ({ path: args.path, namespace: 'test-context' }))
        build.onLoad({ filter: /.*/, namespace: 'test-context' }, () => ({
          contents: `
            export const useAuth = () => ({ user: { id: 1, is_admin: true } })
            export const useTheme = () => ({ isDarkMode: false })
            export const useAIFeature = () => ({ aiEnabled: false })
          `,
        }))
      },
    }],
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  const { HuntOps, MissionSwitcher, WorkspaceNavigationBoundary, HuntWorkspaceNavigationContext, ConfirmDialogProvider, api } = bundled.exports
  const hunt = {
    id: 7, title: 'Hunt Seven', status: 'draft', priority: 'medium', user_role: 'creator',
    tags: [], phases: [], hypotheses: [], actors: [], intel: [],
    team_members: [{ id: 21, analyst_id: 2, analyst_name: 'Team Analyst', role: 'analyst' }],
  }
  const mission = { id: 12, name: 'Hunt Seven', workspace_hunt_id: 7, visibility: 'shared', can_edit: true }
  let resolutions = 0
  const removals = []
  api.defaults.adapter = async (config) => {
    let data = []
    if (config.method === 'delete') removals.push(config.url)
    if (config.url === '/missions/hunts/7/workspace') {
      resolutions++
      data = { hunt_id: 7, mission_id: 12 }
    } else if (config.url === '/missions') data = [mission]
    else if (config.url === '/hunt-operations') data = { items: [hunt], total: 1 }
    else if (config.url === '/hunt-operations/7/full') data = hunt
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({
    defaultOptions: {
      queries: { retry: false, staleTime: Infinity, gcTime: Infinity },
      mutations: { gcTime: Infinity },
    },
  })
  client.setQueryData(['huntFull', 7], hunt)
  const controls = {}
  function Harness() {
    const [hasUnsavedChanges, setHasUnsavedChanges] = useState(false)
    controls.navigate = useNavigate()
    controls.location = useLocation()
    return h(HuntWorkspaceNavigationContext.Provider, { value: { hasUnsavedChanges, setHasUnsavedChanges } },
      h(MissionSwitcher),
      h(ConfirmDialogProvider),
      h(Routes, null,
        h(Route, { path: '/hunt-ops/:id', element: h(HuntOps) }),
        h(Route, { path: '/hunt-ops', element: h('p', null, 'Global hunt list') })))
  }
  const root = createRoot(dom.window.document.getElementById('root'))
  async function settle(predicate) {
    for (let attempt = 0; attempt < 50; attempt++) {
      if (predicate()) return
      await act(async () => new Promise((resolve) => setTimeout(resolve, 10)))
    }
    assert.ok(predicate(), dom.window.document.body.textContent.slice(0, 1000))
  }
  try {
    await act(async () => root.render(h(QueryClientProvider, { client },
      h(BrowserRouter, { window: dom.window },
        h(WorkspaceNavigationBoundary, null, h(Harness))))))
    await settle(() => dom.window.document.querySelector('input[placeholder="Title"]'))
    assert.equal(controls.location.search, '?edit=1&mission=12')
    assert.equal(resolutions, 1)
    const input = dom.window.document.querySelector('input[placeholder="Title"]')
    await act(async () => {
      Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value').set.call(input, 'Unsaved hunt title')
      input.dispatchEvent(new dom.window.Event('input', { bubbles: true }))
    })
    await act(async () => controls.navigate('?edit=1&view=details'))
    assert.equal(controls.location.search, '?edit=1&view=details&mission=12')
    assert.equal(dom.window.document.querySelector('input[placeholder="Title"]'), input)
    assert.equal(input.value, 'Unsaved hunt title')
    assert.equal(resolutions, 1)

    dom.window.confirm = () => { throw new Error('Membership removal must use the application confirmation dialog') }
    const member = [...dom.window.document.querySelectorAll('p')].find((item) => item.textContent === 'Team Analyst')
    const remove = member.parentElement.parentElement.querySelector('button')
    await act(async () => remove.click())
    let dialog = dom.window.document.querySelector('[role="dialog"]')
    assert.match(dialog.textContent, /Remove Team Member/)
    assert.deepEqual(removals, [])
    await act(async () => [...dialog.querySelectorAll('button')].find((button) => button.textContent === 'Cancel').click())
    assert.deepEqual(removals, [])
    await act(async () => remove.click())
    dialog = dom.window.document.querySelector('[role="dialog"]')
    await act(async () => [...dialog.querySelectorAll('button')].find((button) => button.textContent === 'Remove').click())
    await settle(() => removals.length === 1)
    assert.deepEqual(removals, ['/hunt-operations/7/team/21'])

    let prompts = 0
    dom.window.confirm = () => { prompts++; return false }
    const select = dom.window.document.getElementById('metis-workspace')
    await act(async () => {
      select.value = 'global'
      select.dispatchEvent(new dom.window.Event('change', { bubbles: true }))
    })
    assert.equal(prompts, 1)
    assert.equal(controls.location.pathname, '/hunt-ops/7')
    assert.equal(input.value, 'Unsaved hunt title')
    dom.window.confirm = () => true
    await act(async () => {
      select.value = 'global'
      select.dispatchEvent(new dom.window.Event('change', { bubbles: true }))
    })
    assert.equal(controls.location.pathname, '/hunt-ops')
    assert.equal(controls.location.search, '')
  } finally {
    await act(async () => root.unmount())
    client.clear()
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
  }
})
