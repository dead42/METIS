const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

test('AI requests follow the URL workspace and discard responses from previous contexts', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/investigations/5?mission=7' })
  const previous = { window: global.window, document: global.document, fetch: global.fetch, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  dom.window.HTMLElement.prototype.scrollIntoView = () => {}
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { BrowserRouter, useNavigate } = require('react-router-dom')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const result = await esbuild.build({
    stdin: {
      contents: `import AIChat from './src/components/ai/AIChat.jsx'
        import IntelligencePanel from './src/components/ai/IntelligencePanel.jsx'
        import FieldDraftButton from './src/components/ai/FieldDraftButton.jsx'
        import api, * as client from './src/api/client.js'
        module.exports = { AIChat, IntelligencePanel, FieldDraftButton, api, client }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    jsx: 'automatic', write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
    plugins: [{
      name: 'test-ui',
      setup(build) {
        build.onResolve({ filter: /contexts\/(?:ThemeContext|AIFeatureContext)$/ }, args => ({ path: args.path, namespace: 'stub' }))
        build.onResolve({ filter: /AIMarkdown$/ }, args => ({ path: args.path, namespace: 'markdown' }))
        build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
          contents: 'export const useTheme = () => ({isDarkMode:false}); export const useAIFeature = () => ({aiEnabled:true})',
        }))
        build.onLoad({ filter: /.*/, namespace: 'markdown' }, () => ({
          contents: 'export default function AIMarkdown({text}) { return text }',
        }))
      },
    }],
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  const { AIChat, IntelligencePanel, FieldDraftButton, api, client } = bundled.exports
  const calls = []
  const streams = []
  const delayed = {}
  api.defaults.adapter = async config => {
    calls.push(config)
    let data = {}
    if (config.url === '/ai/health') data = { status: 'connected', model_count: 1 }
    else if (config.url.endsWith('/history')) {
      if (config.params.mission_id === '7') data = await new Promise(resolve => { delayed.history = resolve })
      else data = { messages: [] }
    } else if (config.url.endsWith('/field-draft')) {
      if (config.params.mission_id === '8') data = await new Promise(resolve => { delayed.draft = resolve })
      else data = { response: 'draft', duration_ms: 1 }
    } else if (config.url.endsWith('/briefing')) {
      if (config.params.mission_id === '10') data = await new Promise(resolve => { delayed.briefing = resolve })
      else data = { response: 'Fallback briefing', duration_ms: 1 }
    }
    else if (config.url.endsWith('/chat')) data = { response: 'reply' }
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  global.fetch = async (url, options) => {
    const stream = { url, options }
    streams.push(stream)
    return { ok: true, body: { getReader: () => ({
      read: () => new Promise(resolve => { stream.release = resolve }),
    }) } }
  }
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { gcTime: Infinity } } })
  let navigate
  let screen = 'chat'
  function Harness() {
    navigate = useNavigate()
    if (screen === 'chat') return h(AIChat, { investigationId: 5, investigation: { origin_mission_id: 99 }, defaultExpanded: true })
    if (screen === 'global-chat') return h(AIChat, { defaultExpanded: true })
    if (screen === 'briefing') return h(IntelligencePanel, { investigationId: 5 })
    return h(FieldDraftButton, { investigationId: 5, fieldName: 'initial_findings', onAccept: () => {} })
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
    await act(async () => button.click())
  }
  const sse = (stream, event, data) => stream.release({ value: new TextEncoder().encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`), done: false })
  try {
    await act(async () => render())
    await settle(() => delayed.history && text().includes('Online'))
    assert.equal(calls.find(c => c.url.endsWith('/history')).params.mission_id, '7')
    await click('Summarize this investigation')
    await act(async () => dom.window.document.querySelector('form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true })))
    await settle(() => streams[0]?.release)
    assert.equal(streams[0].url, '/api/investigations/5/ai/chat/stream?mission_id=7')
    await act(async () => navigate('/investigations/5?mission=8'))
    assert.equal(streams[0].options.signal.aborted, true)
    await act(async () => {
      delayed.history({ messages: [{ role: 'assistant', content: 'old history' }] })
      sse(streams[0], 'token', { content: 'old stream' })
    })
    assert.doesNotMatch(text(), /old history|old stream/)

    await settle(() => calls.some(c => c.url.endsWith('/history') && c.params.mission_id === '8'))
    await click('Summarize this investigation')
    await act(async () => dom.window.document.querySelector('form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true })))
    await settle(() => streams[1]?.release)
    await act(async () => sse(streams[1], 'confirmation_required', { pending_actions: [{ description: 'Add tag' }], resume_state: 'signed' }))
    await settle(() => text().includes('Approve'))
    await act(async () => streams[1].release({ done: true }))
    await click('Approve')
    await settle(() => streams[2]?.release)
    assert.equal(streams[2].url, '/api/investigations/5/ai/chat/stream?mission_id=8')
    assert.equal(JSON.parse(streams[2].options.body).resume_state, 'signed')
    assert.equal(JSON.parse(streams[2].options.body).approved, true)
    await act(async () => sse(streams[2], 'error', { error: 'Response unavailable.' }))
    await settle(() => text().includes('Check the affected records before retrying.'))
    assert.doesNotMatch(text(), /Ask again to get a fresh confirmation/)
    await act(async () => streams[2].release({ done: true }))

    screen = 'briefing'
    await act(async () => render())
    await click('Generate Intelligence Briefing')
    await settle(() => streams[3]?.release)
    assert.equal(streams[3].url, '/api/investigations/5/ai/briefing/stream?mission_id=8')
    await act(async () => streams[3].release({ done: true }))
    await settle(() => text().includes('Fallback briefing'))
    assert.equal(calls.find(c => c.url.endsWith('/briefing')).params.mission_id, '8')

    await act(async () => navigate('/investigations/5?mission=10'))
    await click('Generate Intelligence Briefing')
    await settle(() => streams[4]?.release)
    await act(async () => streams[4].release({ done: true }))
    await settle(() => delayed.briefing)
    await act(async () => navigate('/investigations/5?mission=8'))
    await act(async () => delayed.briefing({ response: 'old briefing', duration_ms: 1 }))
    assert.doesNotMatch(text(), /old briefing/)

    screen = 'draft'
    await act(async () => render())
    await click('AI Draft')
    await settle(() => delayed.draft)
    assert.equal(calls.find(c => c.url.endsWith('/field-draft')).params.mission_id, '8')
    await act(async () => navigate('/investigations/5'))
    await act(async () => delayed.draft({ response: 'old draft', duration_ms: 1 }))
    assert.doesNotMatch(text(), /old draft/)

    await client.aiInvestigationChat(null, 'hello', [], null, { resumeState: 'token', approved: false }, null)
    const globalChat = calls.find(c => c.url === '/ai/chat')
    assert.deepEqual(globalChat.params, {})
    assert.equal(JSON.parse(globalChat.data).resume_state, 'token')
    await client.aiInvestigationChat(5, 'hello', [], null, null, '11')
    assert.equal(calls.filter(c => c.url.endsWith('/chat')).at(-1).params.mission_id, '11')
    await client.aiGlobalChat('hello', [], null, null, '11')
    assert.equal(calls.filter(c => c.url === '/ai/chat').at(-1).params.mission_id, '11')
    await client.aiFieldDraft(5, 'initial_findings', null, 'shorter')
    const globalDraft = calls.filter(c => c.url.endsWith('/field-draft')).at(-1)
    assert.deepEqual(globalDraft.params, {})
    assert.equal(JSON.parse(globalDraft.data).feedback, 'shorter')
    await client.aiInvestigationBriefing(5, 'model one', '42')
    const briefing = calls.filter(c => c.url.endsWith('/briefing')).at(-1)
    assert.deepEqual(briefing.params, { model: 'model one', mission_id: '42' })
    const globalStream = client.aiChatStream('/ai/chat/stream', { message: 'hello' }, () => {})
    await settle(() => streams[5]?.release)
    assert.equal(streams[5].url, '/api/ai/chat/stream')
    streams[5].release({ done: true })
    await globalStream
    await client.getGlobalAIChatHistory(50, 0, '42')
    assert.equal(calls.filter(c => c.url === '/ai/chat/history').at(-1).params.mission_id, '42')
    screen = 'global-chat'
    await act(async () => { render(); navigate('/missions/12') })
    await settle(() => text().includes('Online'))
    await click('Summarize this investigation')
    await act(async () => dom.window.document.querySelector('form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true })))
    await settle(() => streams[6]?.release)
    assert.equal(streams[6].url, '/api/ai/chat/stream?mission_id=12')
    await act(async () => navigate('/investigations'))
    assert.equal(streams[6].options.signal.aborted, true)
    await click('Summarize this investigation')
    await act(async () => dom.window.document.querySelector('form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true })))
    await settle(() => streams[7]?.release)
    assert.equal(streams[7].url, '/api/ai/chat/stream')
    const queryStream = client.aiSSEFormPost('/investigations/5/ai/briefing/stream?model=x', {}, () => {}, null, '12')
    await settle(() => streams[8]?.release)
    assert.equal(streams[8].url, '/api/investigations/5/ai/briefing/stream?model=x&mission_id=12')
    streams[8].release({ done: true })
    await queryStream
  } finally {
    await act(async () => root.unmount())
    queryClient.clear()
    dom.window.close()
    Object.assign(global, { window: previous.window, document: previous.document, fetch: previous.fetch, IS_REACT_ACT_ENVIRONMENT: previous.act })
  }
})
