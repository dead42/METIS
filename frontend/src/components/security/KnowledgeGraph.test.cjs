const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

test('workspace subset isolates missions, discloses Merged exclusion, and labels modes without a conflicting banner', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/knowledge-graph?mission=1' })
  const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  dom.window.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} })
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { BrowserRouter, useNavigate } = require('react-router-dom')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const result = await esbuild.build({
    stdin: {
      contents: `import KnowledgeGraph from './src/components/security/KnowledgeGraph.jsx'
        import { MissionSwitcher } from './src/components/missions/MissionWorkspace.jsx'
        import api from './src/api/client.js'
        module.exports = { KnowledgeGraph, MissionSwitcher, api }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    jsx: 'automatic', write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
    plugins: [{
      name: 'isolated-contexts-and-renderer',
      setup(build) {
        build.onResolve({ filter: /contexts\/(?:AuthContext|ThemeContext|AIFeatureContext)$/ },
          args => ({ path: args.path, namespace: 'test-context' }))
        build.onLoad({ filter: /.*/, namespace: 'test-context' }, () => ({
          contents: `export const useAuth = () => ({ user: { id: 1 } })
            export const useTheme = () => ({ isDarkMode: false })
            export const useAIFeature = () => ({ aiEnabled: false })`,
        }))
        build.onResolve({ filter: /^react-force-graph-3d$/ },
          args => ({ path: args.path, namespace: 'test-graph' }))
        build.onResolve({ filter: /^react$/, namespace: 'test-graph' },
          () => ({ path: 'react', external: true }))
        build.onLoad({ filter: /.*/, namespace: 'test-graph' }, () => ({
          contents: `import React from 'react'
            export default React.forwardRef(({ graphData, onNodeClick }, ref) => {
              if (graphData.nodes[0]) graphData.nodes[0].x = 42
              if (graphData.links[0]) graphData.links[0].source = graphData.nodes[0]
              return React.createElement('div', { 'data-testid': 'graph' },
                graphData.nodes.map(n => React.createElement('button',
                  { key: n.id, onClick: () => onNodeClick(n) }, n.label)))
            })`,
        }))
      },
    }],
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  const { KnowledgeGraph, MissionSwitcher, api } = bundled.exports
  const calls = []
  let releaseFirst
  let response = [{ id: 2, title: 'Mission two', iocs: { domains: ['two.test'] } }]
  let fail = false
  api.defaults.adapter = async config => {
    calls.push({ url: config.url, params: config.params })
    let data
    if (config.url === '/investigations') {
      if (config.params.mission_id === '1') data = await new Promise(resolve => { releaseFirst = resolve })
      else if (fail) throw new Error('Unavailable')
      else data = response
    } else if (config.url === '/knowledge-graph') data = { nodes: [], links: [] }
    else if (config.url === '/knowledge-graph/views') data = []
    else throw new Error(`Unexpected API call: ${config.url}`)
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({ defaultOptions: {
    queries: { retry: false, staleTime: Infinity, gcTime: Infinity }, mutations: { gcTime: Infinity },
  } })
  client.setQueryData(['missions'], [1, 2, 3].map(id => ({ id, name: `Mission ${id}`, visibility: 'shared' })))
  client.setQueryData(['workspace-hunt-options'], [])
  let navigate
  function Harness() {
    navigate = useNavigate()
    return h(React.Fragment, null, h(MissionSwitcher), h(KnowledgeGraph))
  }
  const root = createRoot(dom.window.document.getElementById('root'))
  const text = () => dom.window.document.body.textContent
  const graphText = () => dom.window.document.querySelector('[data-testid="graph"]')?.textContent
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) {
      await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    }
    assert.ok(predicate(), text())
  }
  async function click(label) {
    const button = [...dom.window.document.querySelectorAll('button')].find(button => button.textContent === label)
    assert.ok(button, label)
    await act(async () => button.click())
  }
  try {
    await act(async () => root.render(h(QueryClientProvider, { client },
      h(BrowserRouter, { window: dom.window }, h(Harness)))))
    await settle(() => Boolean(releaseFirst))
    assert.match(text(), /Loading workspace investigations/)
    assert.match(text(), /Merged investigations are excluded by the scoped investigation API/)
    assert.doesNotMatch(text(), /This page shows global data/)
    assert.deepEqual(calls, [{ url: '/investigations', params: { mission_id: '1' } }])

    await act(async () => navigate('/knowledge-graph?mission=2&center_type=hunt&center_id=99'))
    await settle(() => graphText()?.includes('Mission two'))
    await act(async () => releaseFirst([{ id: 1, title: 'Late mission one', iocs: { domains: ['one.test'] } }]))
    assert.doesNotMatch(text(), /Late mission one|one\.test/)
    assert.match(text(), /Limited subset/)
    assert.match(text(), /1 non-Merged scoped investigations/)
    assert.doesNotMatch(text(), /This page shows global data/)
    assert.deepEqual(calls.map(call => call.url), ['/investigations', '/investigations'])
    assert.deepEqual(calls[1].params, { mission_id: '2' })
    const cached = client.getQueryData(['workspaceKnowledgeGraph', '2'])
    assert.equal(cached.nodes[0].x, undefined, 'renderer must not mutate mission cache')
    assert.equal(cached.links[0].source, 'inv_2')
    assert.equal(client.getQueryData(['knowledgeGraph', {}]), undefined)
    await click('Mission two')
    assert.ok(dom.window.document.querySelector('a[href="/investigations/2?mission=2"]'))

    fail = true
    await click('Refresh workspace subset')
    await settle(() => text().includes('Could not load workspace graph'))
    assert.match(text(), /Merged investigations are excluded/)
    assert.doesNotMatch(text(), /This page shows global data/)
    assert.equal(graphText(), undefined)
    assert.ok(!calls.some(call => call.url.startsWith('/knowledge-graph')))
    fail = false
    response = { items: [], total: 20 }
    await click('Refresh workspace subset')
    await settle(() => client.getQueryState(['workspaceKnowledgeGraph', '2']).fetchStatus === 'idle')
    assert.match(text(), /Could not load workspace graph/)
    response = []
    await click('Refresh workspace subset')
    await settle(() => text().includes('subset is empty'))
    assert.match(text(), /No non-Merged investigations in this workspace/)
    assert.doesNotMatch(text(), /No investigations in this workspace|This page shows global data/)

    await click('Show Global graph (outside workspace)')
    await settle(() => text().includes('No graph data available'))
    assert.match(text(), /Knowledge Graph · Global/)
    assert.match(text(), /not limited to the selected hunt or mission/)
    assert.doesNotMatch(text(), /Merged investigations are excluded|This page shows global data/)
    const globalCall = calls.find(call => call.url === '/knowledge-graph')
    assert.equal(globalCall.params.center_type, 'hunt')
    assert.equal(globalCall.params.center_id, '99')
    assert.ok(calls.some(call => call.url === '/knowledge-graph/views'))
    await click('Return to workspace subset')
    await settle(() => text().includes('subset is empty'))
    assert.match(text(), /Merged investigations are excluded/)
    assert.doesNotMatch(text(), /This page shows global data/)
    await click('Show Global graph (outside workspace)')
    await act(async () => navigate('/knowledge-graph?mission=3'))
    await settle(() => text().includes('subset is empty'))
    assert.match(text(), /Workspace #3 · Limited subset/)
    assert.doesNotMatch(text(), /Knowledge Graph · Global/)

    const scopedCalls = calls.filter(call => call.url === '/investigations').length
    await act(async () => navigate('/knowledge-graph'))
    await settle(() => text().includes('No graph data available'))
    assert.match(text(), /Knowledge Graph · Global/)
    assert.equal(calls.filter(call => call.url === '/investigations').length, scopedCalls)
    await act(async () => navigate('/analytics?mission=3'))
    assert.match(text(), /Analytics defaults to this workspace summary/, 'analytics describes its scoped default')
  } finally {
    await act(async () => root.unmount())
    client.clear()
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
    global.IS_REACT_ACT_ENVIRONMENT = previous.act
  }
})
