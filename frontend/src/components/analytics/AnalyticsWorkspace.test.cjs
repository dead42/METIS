const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

let componentsPromise

function loadComponents() {
  if (!componentsPromise) {
    componentsPromise = esbuild.build({
      stdin: {
        contents: `
          import Analytics from './src/components/analytics/Analytics.jsx'
          import { MissionSwitcher } from './src/components/missions/MissionWorkspace.jsx'
          import { HuntWorkspaceNavigationContext } from './src/components/missions/HuntWorkspaceNavigationContext.js'
          import { calls } from './src/api/client'
          module.exports = { Analytics, MissionSwitcher, HuntWorkspaceNavigationContext, calls }
        `,
        resolveDir: path.resolve(__dirname, '../../..'),
        loader: 'jsx',
      },
      bundle: true,
      platform: 'node',
      format: 'cjs',
      external: ['react', 'react-router-dom'],
      packages: 'external',
      jsx: 'automatic',
      write: false,
      define: { 'import.meta.env.DEV': 'false' },
      logLevel: 'silent',
      plugins: [{
        name: 'analytics-runtime-fixtures',
        setup(build) {
          build.onResolve({ filter: /api\/client$/ }, () => ({
            path: 'api-client',
            namespace: 'analytics-fixture',
          }))
          build.onLoad({ filter: /.*/, namespace: 'analytics-fixture' }, (args) => {
            if (args.path === 'api-client') {
              return {
                loader: 'js',
                contents: `
              export const calls = []
              const rows = [{ status: 'Open', severity: 'High', created_at: new Date().toISOString() }]
              export const getInvestigations = async (arg) => {
                const filters = arg?.queryKey ? {} : (arg || {})
                const scoped = Boolean(filters.mission_id)
                calls.push({ type: scoped ? 'workspaceInvestigations' : 'globalInvestigations', missionId: filters.mission_id || null })
                return rows
              }
              export const getAnalyticsSummary = async (days) => {
                calls.push({ type: 'globalSummary', days })
                return {}
              }
              export const getIPAMEntries = async () => {
                calls.push({ type: 'globalIpam' })
                return []
              }
              export const getSecurityRulesAnalytics = async () => {
                calls.push({ type: 'globalRules' })
                return {}
              }
              export const getCorrelationAnalytics = async () => {
                calls.push({ type: 'globalCorrelations' })
                return {}
              }
              export const getMitreTechniqueMap = async () => ({})
              export const getIntelRequestStats = async ({ missionId } = {}) => {
                calls.push({ type: missionId ? 'workspaceIntel' : 'globalIntel', missionId: missionId || null })
                return { total: 0, submitted: 0, assigned: 0, in_progress: 0, completed: 0, critical_open: 0 }
              }
              export const createHuntOperation = async () => ({})
              export const getAnalysts = async () => []
              export const getHuntOperations = async () => ({ items: [], total: 0 })
              export const getMission = async (id) => ({ id })
              const api = { post: async () => ({ data: {} }) }
              export default api
            `,
              }
            }
            if (args.path === 'mission-scope') {
              return {
                loader: 'js',
                contents: `
                  import { useLocation } from 'react-router-dom'
                  export function useMissionId() {
                    return new URLSearchParams(useLocation().search).get('mission')
                  }
                  export function useMissions() {
                    return { data: [
                      { id: 12, name: 'Hunt Twelve', workspace_hunt_id: 7, visibility: 'shared' },
                      { id: 34, name: 'Hunt Thirty Four', workspace_hunt_id: 8, visibility: 'shared' },
                    ] }
                  }
                  export function withMission(path, id) { return path + '?mission=' + id }
                  export function globalWorkspaceTarget(path) { return path }
                `,
              }
            }
          })
          build.onResolve({ filter: /(?:missions\/)?missionScope$/ }, () => ({
            path: 'mission-scope',
            namespace: 'analytics-fixture',
          }))
          build.onResolve({ filter: /contexts\/(?:ThemeContext|AuthContext)$/ }, (args) => ({
            path: args.path,
            namespace: 'analytics-context',
          }))
          build.onLoad({ filter: /.*/, namespace: 'analytics-context' }, (args) => ({
            loader: 'js',
            contents: args.path.endsWith('ThemeContext')
              ? 'export const useTheme = () => ({ isDarkMode: false })'
              : 'export const useAuth = () => ({ user: { id: 1 } })',
          }))
          build.onResolve({ filter: /(?:MissionRecordControls|MissionIPAM|HuntWorkspaceNavigationContext|huntWorkspaceNavigation)$/ }, (args) => ({
            path: args.path,
            namespace: 'analytics-mission-fixture',
          }))
          build.onLoad({ filter: /.*/, namespace: 'analytics-mission-fixture' }, (args) => {
            if (args.path.endsWith('HuntWorkspaceNavigationContext')) {
              return {
                loader: 'js',
                contents: "import { createContext } from 'react'; export const HuntWorkspaceNavigationContext = createContext({ hasUnsavedChanges: false })",
              }
            }
            if (args.path.endsWith('huntWorkspaceNavigation')) {
              return { loader: 'js', contents: 'export const confirmHuntWorkspaceExit = () => true' }
            }
            return {
              loader: 'js',
              contents: 'export const MissionReferencePicker = () => null; export const MissionObservations = () => null',
            }
          })
        },
      }],
    }).then((result) => {
      const bundled = { exports: {} }
      new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
      return bundled.exports
    })
  }
  return componentsPromise
}

async function mount(url) {
  const dom = new JSDOM('<div id="root"></div>', { url })
  const previous = {
    window: global.window,
    document: global.document,
    actEnvironment: global.IS_REACT_ACT_ENVIRONMENT,
    resizeObserver: global.ResizeObserver,
  }
  class TestResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  global.ResizeObserver = TestResizeObserver
  dom.window.ResizeObserver = TestResizeObserver
  const React = require('react')
  const { act, createElement: h, Fragment } = React
  const { createRoot } = require('react-dom/client')
  const { BrowserRouter, useLocation, useNavigate } = require('react-router-dom')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const { Analytics, MissionSwitcher, HuntWorkspaceNavigationContext } = await loadComponents()
  const controls = {}
  function Harness() {
    controls.navigate = useNavigate()
    controls.location = useLocation()
    return h(HuntWorkspaceNavigationContext.Provider, { value: { hasUnsavedChanges: false } },
      h(Fragment, null, h(MissionSwitcher), h(Analytics)))
  }
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity, gcTime: Infinity } },
  })
  const root = createRoot(dom.window.document.getElementById('root'))
  await act(async () => root.render(h(QueryClientProvider, { client },
    h(BrowserRouter, { window: dom.window }, h(Harness)))))
  return {
    dom,
    client,
    controls,
    async close() {
      await act(async () => root.unmount())
      client.clear()
      dom.window.close()
      global.window = previous.window
      global.document = previous.document
      if (previous.resizeObserver === undefined) delete global.ResizeObserver
      else global.ResizeObserver = previous.resizeObserver
      if (previous.actEnvironment === undefined) delete global.IS_REACT_ACT_ENVIRONMENT
      else global.IS_REACT_ACT_ENVIRONMENT = previous.actEnvironment
    },
  }
}

async function settle(dom, predicate) {
  const { act } = require('react')
  for (let attempt = 0; attempt < 80; attempt++) {
    if (predicate()) return
    await act(async () => new Promise((resolve) => setTimeout(resolve, 10)))
  }
  assert.ok(predicate(), dom.window.document.body.textContent.slice(0, 1200))
}

function apiCalls() {
  return loadComponents().then(({ calls }) => calls)
}

test('workspace Analytics loads only its summary until Global panels are requested and resets on workspace changes', async () => {
  const calls = await apiCalls()
  calls.length = 0
  const tab = await mount('https://metis.test/analytics?mission=12')
  const { act } = require('react')
  try {
    await settle(tab.dom, () =>
      calls.some(({ type, missionId }) => type === 'workspaceInvestigations' && missionId === '12') &&
      calls.some(({ type, missionId }) => type === 'workspaceIntel' && missionId === '12'),
    )
    let text = tab.dom.window.document.body.textContent
    assert.match(text, /Hunt Workspace Summary/)
    assert.match(text, /Non-merged investigations in this workspace/)
    assert.match(text, /Analytics defaults to this workspace summary; Global panels load only when selected/)
    assert.equal(tab.dom.window.document.getElementById('global-analytics-panels'), null)
    assert.equal(calls.some(({ type }) => type.startsWith('global')), false)

    const showButton = [...tab.dom.window.document.querySelectorAll('button')]
      .find((button) => button.textContent.includes('Show Global Panels'))
    assert.ok(showButton)
    await act(async () => showButton.click())
    await settle(tab.dom, () =>
      tab.dom.window.document.getElementById('global-analytics-panels') &&
      calls.some(({ type }) => type === 'globalSummary') &&
      calls.some(({ type }) => type === 'globalInvestigations'),
    )
    assert.match(tab.dom.window.document.body.textContent, /These existing panels include all accessible data/)
    assert.match(tab.dom.window.document.body.textContent, /Export Global CSV/)

    const globalCallCount = calls.filter(({ type }) => type.startsWith('global')).length
    await act(async () => tab.controls.navigate('/analytics?mission=34'))
    await settle(tab.dom, () =>
      tab.dom.window.document.body.textContent.includes('Mission #34') &&
      [...tab.dom.window.document.querySelectorAll('button')]
        .some((button) => button.textContent.includes('Show Global Panels')),
    )
    text = tab.dom.window.document.body.textContent
    assert.equal(tab.dom.window.document.getElementById('global-analytics-panels'), null)
    assert.match(text, /Analytics defaults to this workspace summary; Global panels load only when selected/)
    assert.equal(calls.filter(({ type }) => type.startsWith('global')).length, globalCallCount)
  } finally {
    await tab.close()
  }
})

test('Global Analytics remains the default without a selected workspace', async () => {
  const calls = await apiCalls()
  calls.length = 0
  const tab = await mount('https://metis.test/analytics')
  try {
    await settle(tab.dom, () =>
      calls.some(({ type }) => type === 'globalSummary') &&
      calls.some(({ type }) => type === 'globalInvestigations') &&
      tab.dom.window.document.body.textContent.includes('Export CSV'),
    )
    const text = tab.dom.window.document.body.textContent
    assert.equal(text.includes('Hunt Workspace Summary'), false)
    assert.ok(tab.dom.window.document.getElementById('global-analytics-panels'))
    assert.equal(text.includes('Show Global Panels'), false)
  } finally {
    await tab.close()
  }
})
