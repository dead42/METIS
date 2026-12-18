const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

test('follow-ups use selected workspace and executive summary remains explicitly global', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/investigations/5?mission=7' })
  const previous = { window: global.window, document: global.document, fetch: global.fetch, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { BrowserRouter, useNavigate } = require('react-router-dom')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const bundled = await esbuild.build({
    stdin: {
      contents: `import AIFollowUps from './src/components/ai/AIFollowUps.jsx'
        import ExecutiveSummary from './src/components/ExecutiveSummary.jsx'
        import api from './src/api/client.js'
        module.exports = { AIFollowUps, ExecutiveSummary, api }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    jsx: 'automatic', write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
    plugins: [{
      name: 'stub-ui',
      setup(build) {
        build.onResolve({ filter: /contexts\/ThemeContext$/ }, args => ({ path: args.path, namespace: 'theme' }))
        build.onLoad({ filter: /.*/, namespace: 'theme' }, () => ({ contents: 'export const useTheme = () => ({isDarkMode:false})' }))
        build.onResolve({ filter: /^react-markdown$/ }, args => ({ path: args.path, namespace: 'markdown' }))
        build.onLoad({ filter: /.*/, namespace: 'markdown' }, () => ({ contents: 'export default function Markdown({children}) { return children }' }))
      },
    }],
  })
  const moduleObject = { exports: {} }
  new Function('require', 'module', 'exports', bundled.outputFiles[0].text)(require, moduleObject, moduleObject.exports)
  const { AIFollowUps, ExecutiveSummary, api } = moduleObject.exports
  const calls = []
  const pending = {}
  api.defaults.adapter = async config => {
    calls.push(config)
    let data = {}
    if (config.url.endsWith('/triage') || config.url.endsWith('/closing-summary')) {
      if (config.params.mission_id === '7') {
        data = await new Promise(resolve => { pending[config.url.split('/').at(-1)] = resolve })
      } else if (config.url.endsWith('/closing-summary')) {
        data = { draft: `draft ${config.params.mission_id || 'global'}` }
      }
    } else if (config.url === '/ai/executive-summary') {
      data = { summary: 'global result', time_range: '24 Hours', duration_ms: 100, model: 'test' }
    }
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const fetchCalls = []
  global.fetch = async (url, options) => {
    fetchCalls.push({ url, options })
    throw new Error('Streaming unavailable')
  }
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { gcTime: Infinity } } })
  let navigate
  let screen = 'followup'
  function Harness() {
    navigate = useNavigate()
    return screen === 'followup'
      ? h(AIFollowUps, { investigation: { id: 5, status: 'Closed', origin_mission_id: 99 }, user: { name: 'Analyst' } })
      : h(ExecutiveSummary, { isOpen: true, onClose: () => {} })
  }
  const root = createRoot(dom.window.document.getElementById('root'))
  const render = () => root.render(h(QueryClientProvider, { client: queryClient }, h(BrowserRouter, { window: dom.window }, h(Harness))))
  const text = () => dom.window.document.body.textContent
  const settle = async predicate => {
    for (let i = 0; i < 100 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 5)))
    assert.ok(predicate(), text())
  }
  const click = async label => {
    const button = [...dom.window.document.querySelectorAll('button')].find(item => item.textContent.trim() === label)
    assert.ok(button, label)
    assert.equal(button.disabled, false)
    await act(async () => button.click())
  }
  try {
    await act(async () => render())
    await click('Generate briefing')
    await click('Draft closing summary')
    await settle(() => pending.triage && pending['closing-summary'])
    assert.equal(calls.find(c => c.url.endsWith('/triage')).params.mission_id, '7')
    assert.equal(calls.find(c => c.url.endsWith('/closing-summary')).params.mission_id, '7')
    await act(async () => navigate('/investigations/5?mission=8'))
    await act(async () => {
      pending.triage({})
      pending['closing-summary']({ draft: 'stale draft' })
    })
    assert.doesNotMatch(text(), /stale draft/)
    assert.match(text(), /Generate briefing/)
    await click('Generate briefing')
    await click('Draft closing summary')
    await settle(() => dom.window.document.querySelector('textarea')?.value === 'draft 8')
    assert.equal(calls.filter(c => c.url.endsWith('/triage')).at(-1).params.mission_id, '8')
    assert.equal(calls.filter(c => c.url.endsWith('/closing-summary')).at(-1).params.mission_id, '8')
    await act(async () => navigate('/investigations/5'))
    assert.equal(dom.window.document.querySelector('textarea'), null)
    await click('Generate briefing')
    await click('Draft closing summary')
    await settle(() => dom.window.document.querySelector('textarea')?.value === 'draft global')
    assert.deepEqual(calls.filter(c => c.url.endsWith('/triage')).at(-1).params, {})
    assert.deepEqual(calls.filter(c => c.url.endsWith('/closing-summary')).at(-1).params, {})

    screen = 'summary'
    await act(async () => { render(); navigate('/?mission=12') })
    assert.match(text(), /Global AI-generated leadership report — not limited to the selected workspace/)
    const range = [...dom.window.document.querySelectorAll('button')].find(item => item.textContent.includes('24 Hours'))
    assert.ok(range)
    await act(async () => range.click())
    await settle(() => text().includes('global result'))
    assert.equal(fetchCalls[0].url, '/api/ai/executive-summary/stream')
    assert.equal(calls.find(c => c.url === '/ai/executive-summary').params, undefined)
    assert.match(text(), /Global AI-generated leadership report — not limited to the selected workspace/)
  } finally {
    await act(async () => root.unmount())
    queryClient.clear()
    dom.window.close()
    Object.assign(global, { window: previous.window, document: previous.document, fetch: previous.fetch, IS_REACT_ACT_ENVIRONMENT: previous.act })
  }
})
