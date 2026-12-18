const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

test('search and suggestions follow the selected workspace and discard old results', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/investigations?mission=7' })
  const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { BrowserRouter, useNavigate } = require('react-router-dom')
  const result = await esbuild.build({
    stdin: {
      contents: `import Search from './src/components/common/GlobalSearch.jsx'
        import Suggestions from './src/components/investigations/ContextualSuggestions.jsx'
        import api from './src/api/client.js'
        module.exports = { Search, Suggestions, api }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    jsx: 'automatic', write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
    plugins: [{
      name: 'theme',
      setup(build) {
        build.onResolve({ filter: /contexts\/ThemeContext$/ }, args => ({ path: args.path, namespace: 'stub' }))
        build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
          contents: 'export const useTheme = () => ({isDarkMode:false})',
        }))
      },
    }],
  })
  const bundle = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundle, bundle.exports)
  const { Search, Suggestions, api } = bundle.exports
  const calls = []
  api.defaults.adapter = async config => {
    calls.push(config)
    if (config.params.mission_id === '7') {
      const data = await new Promise(resolve => { config.release = resolve })
      return { data, status: 200, statusText: 'OK', headers: {}, config }
    }
    const data = config.url === '/contextual-suggestions'
      ? { extracted: {}, investigations: [], source_status: { ipam: 'not_checked' } }
      : { investigations: [], workspace_scope: { investigations_truncated: true } }
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  let navigate
  let screen = 'search'
  function Harness() {
    navigate = useNavigate()
    return screen === 'search' ? h(Search) : h(Suggestions, { text: 'synthetic host' })
  }
  const root = createRoot(dom.window.document.getElementById('root'))
  const settle = async predicate => {
    for (let i = 0; i < 250 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 5)))
    assert.ok(predicate())
  }
  const setSearch = async () => {
    const input = dom.window.document.querySelector('input')
    await act(async () => {
      Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value').set.call(input, 'synthetic')
      input.dispatchEvent(new dom.window.Event('input', { bubbles: true }))
    })
  }
  try {
    await act(async () => root.render(h(BrowserRouter, { window: dom.window }, h(Harness))))
    await setSearch()
    await settle(() => calls.some(call => call.url === '/search/global' && call.release))
    const old = calls.find(call => call.url === '/search/global')
    await act(async () => navigate('/investigations?mission=8'))
    assert.equal(old.signal.aborted, true)
    await act(async () => old.release({ investigations: [{ id: 1, title: 'old workspace result' }] }))
    assert.doesNotMatch(dom.window.document.body.textContent, /old workspace result/)
    await setSearch()
    await settle(() => calls.some(call => call.url === '/search/global' && call.params.mission_id === '8'))
    await settle(() => dom.window.document.body.textContent.includes('Other categories were not checked'))
    assert.match(dom.window.document.body.textContent, /first 1,000 investigations/)
    screen = 'suggestions'
    await act(async () => root.render(h(BrowserRouter, { window: dom.window }, h(Harness))))
    await settle(() => calls.some(call => call.url === '/contextual-suggestions' && call.params.mission_id === '8'))
    await settle(() => dom.window.document.body.textContent.includes('not checked'))
    await act(async () => navigate('/investigations'))
    await settle(() => calls.some(call => call.url === '/contextual-suggestions' && !call.params.mission_id))
  } finally {
    await act(async () => root.unmount())
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
    global.IS_REACT_ACT_ENVIRONMENT = previous.act
  }
})
