const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

test('workspace matches paginate, preserve provenance, and only link explicitly with edit rights', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/correlations?mission=1' })
  const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { BrowserRouter, useNavigate } = require('react-router-dom')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const result = await esbuild.build({
    stdin: {
      contents: `import CorrelationHub from './src/components/security/CorrelationHub.jsx'
        import { MissionSwitcher } from './src/components/missions/MissionWorkspace.jsx'
        import api from './src/api/client.js'
        module.exports = { CorrelationHub, MissionSwitcher, api }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    jsx: 'automatic', write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
    plugins: [{
      name: 'contexts',
      setup(build) {
        build.onResolve({ filter: /contexts\/(?:AuthContext|ThemeContext|AIFeatureContext)$/ },
          args => ({ path: args.path, namespace: 'context' }))
        build.onLoad({ filter: /.*/, namespace: 'context' }, () => ({
          contents: `export const useAuth = () => ({ user: { id: 1 } })
            export const useTheme = () => ({ isDarkMode: false })
            export const useAIFeature = () => ({ aiEnabled: false })`,
        }))
      },
    }],
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  const { CorrelationHub, MissionSwitcher, api } = bundled.exports
  const calls = []
  let releaseFirst
  let fail = false
  let linkFail = false
  const match = (source, origin_mission, origin_hunt) => ({
    ioc_type: 'domains', ioc_value: 'Example.TEST',
    investigation: { id: 21, title: 'Local case' },
    source: { id: source, title: `Outside ${source}`, origin_mission, origin_hunt },
  })
  api.defaults.adapter = async config => {
    calls.push({ method: config.method, url: config.url, params: config.params })
    let data
    if (config.method === 'put') {
      if (linkFail) throw new Error('Rejected')
      data = { ok: true }
    } else if (config.url === '/missions') {
      data = Array.from({ length: 7 }, (_, index) => ({ id: index + 1, name: `Mission ${index + 1}`, visibility: 'shared' }))
    } else if (config.url === '/hunt-operations') {
      data = { items: [], total: 0 }
    } else if (config.url.startsWith('/missions/')) {
      const id = Number(config.url.split('/').pop())
      if (id === 7) throw new Error('Permission lookup failed')
      data = { id, can_edit: id !== 3, archived_at: id === 4 ? '2026-01-01' : null, investigations: [] }
    } else if (config.url === '/correlations/iocs/cross-workspace') {
      const { mission_id, offset, limit } = config.params
      if (mission_id === '1') data = await new Promise(resolve => { releaseFirst = resolve })
      else if (fail) throw new Error('Unavailable')
      else if (mission_id === '5') data = { mission_id: 999, offset, limit, has_more: false, matches: [] }
      else if (mission_id === '6') data = { mission_id: 6, offset, limit, has_more: false, matches: [] }
      else data = {
        mission_id: Number(mission_id), offset, limit, has_more: offset === 0,
        matches: offset === 0
          ? [match(30, null, null), match(31, { id: 7, name: 'Source mission' }, { id: 8, title: 'Source hunt' })]
          : [match(32, null, null)],
      }
    } else if (config.url === '/correlations/iocs') data = { iocs: [] }
    else throw new Error(`Unexpected call ${config.url}`)
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { gcTime: Infinity } } })
  let navigate
  function Harness() { navigate = useNavigate(); return h(React.Fragment, null, h(MissionSwitcher), h(CorrelationHub)) }
  const root = createRoot(dom.window.document.getElementById('root'))
  const text = () => dom.window.document.body.textContent
  async function settle(predicate) {
    for (let i = 0; i < 100 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    assert.ok(predicate(), text())
  }
  async function click(label) {
    const button = [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === label)
    assert.ok(button, label)
    assert.equal(button.disabled, false, label)
    await act(async () => button.click())
  }
  try {
    await act(async () => root.render(h(QueryClientProvider, { client }, h(BrowserRouter, { window: dom.window }, h(Harness)))))
    await settle(() => Boolean(releaseFirst))
    assert.match(text(), /Loading cross-workspace matches/)
    assert.equal(calls.some(call => call.method === 'put'), false)
    await act(async () => navigate('/correlations?mission=2'))
    await settle(() => text().includes('Outside 30') && text().includes('Link investigation to workspace'))
    await settle(() => text().includes('Workspace overview'))
    assert.match(text(), /Correlation Hub · Workspace #2/)
    assert.doesNotMatch(text(), /This page shows global data/)
    await act(async () => releaseFirst({ mission_id: 1, limit: 50, offset: 0, has_more: false, matches: [match(99, null, null)] }))
    assert.doesNotMatch(text(), /Outside 99/)
    assert.match(text(), /exact, case-sensitive/)
    assert.match(text(), /Example\.TEST/)
    assert.match(text(), /Origin mission: Global or unavailable/)
    assert.match(text(), /Origin hunt: Global or unavailable/)
    assert.match(text(), /Origin mission: Source mission \(#7\)/)
    assert.match(text(), /Origin hunt: Source hunt \(#8\)/)
    assert.equal([...dom.window.document.querySelectorAll('a')].find(item => item.textContent.includes('Local case')).getAttribute('href'), '/investigations/21?mission=2')
    assert.equal(calls.some(call => call.url === '/correlations/iocs'), false)
    await click('Next')
    await settle(() => text().includes('Outside 32'))
    assert.deepEqual(calls.filter(call => call.url.endsWith('cross-workspace')).at(-1).params, { mission_id: '2', limit: 50, offset: 50 })
    linkFail = true
    await click('Link investigation to workspace')
    await settle(() => text().includes('Could not link investigation'))
    linkFail = false
    await click('Link investigation to workspace')
    await settle(() => text().includes('Investigation #32 linked'))
    assert.ok(calls.some(call => call.method === 'put' && call.url === '/missions/2/references/investigations/32'))
    await click('Previous')
    await settle(() => text().includes('Outside 30'))
    fail = true
    await act(async () => navigate('/correlations?mission=3'))
    await settle(() => text().includes('Could not load cross-workspace matches'))
    assert.doesNotMatch(text(), /Outside 30/)
    fail = false
    await click('Retry')
    await settle(() => text().includes('Outside 30'))
    assert.doesNotMatch(text(), /Link investigation to workspace/)
    await act(async () => navigate('/correlations?mission=4'))
    await settle(() => text().includes('Outside 30'))
    await settle(() => client.getQueryState(['mission', '4'])?.fetchStatus === 'idle')
    assert.doesNotMatch(text(), /Link investigation to workspace/)
    await act(async () => navigate('/correlations?mission=5'))
    await settle(() => text().includes('Could not load cross-workspace matches'))
    await act(async () => navigate('/correlations?mission=6'))
    await settle(() => text().includes('No cross-workspace matches on this page'))
    assert.equal([...dom.window.document.querySelectorAll('button')].find(item => item.textContent === 'Next').disabled, true)
    await act(async () => navigate('/correlations?mission=7'))
    await settle(() => text().includes('Could not load workspace permissions'))
    await settle(() => text().includes('Outside 30'))
    assert.doesNotMatch(text(), /Link investigation to workspace/)
    await click('Show Global correlations (outside workspace)')
    await settle(() => calls.some(call => call.url === '/correlations/iocs'))
    assert.match(text(), /Correlation Hub · Global/)
    assert.match(text(), /Global correlations are not limited/)
    assert.doesNotMatch(text(), /This page shows global data/)
    await click('Return to workspace correlations')
    await settle(() => text().includes('Outside 30'))
    assert.match(text(), /Correlation Hub · Workspace #7/)
    assert.doesNotMatch(text(), /This page shows global data/)
    await act(async () => navigate('/analytics?mission=2'))
    await settle(() => text().includes('Analytics defaults to this workspace summary'))
    await act(async () => navigate('/correlations'))
    await settle(() => text().includes('IOC Pivot'))
    assert.doesNotMatch(text(), /Cross-workspace IOC matches/)
  } finally {
    await act(async () => root.unmount())
    client.clear()
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
    global.IS_REACT_ACT_ENVIRONMENT = previous.act
  }
})
