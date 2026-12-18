const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

test('workspace inventory reads, creates, edits, and excludes global actions', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/ipam?mission=7' })
  const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { MemoryRouter } = require('react-router-dom')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const result = await esbuild.build({
    stdin: {
      contents: `import Inventory from './src/components/ipam/IPAMWorkspaceInventory.jsx'
        import api from './src/api/client.js'
        module.exports = { Inventory, api }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external', jsx: 'automatic',
    write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  const { Inventory, api } = bundled.exports
  const calls = []
  api.defaults.adapter = async config => {
    calls.push({ method: config.method, url: config.url, params: config.params, body: config.data && JSON.parse(config.data) })
    let data
    if (config.url === '/missions/7') data = { id: 7, name: 'Test', can_edit: true, visibility: 'shared' }
    else if (config.method === 'post') data = { id: 2, origin_mission_id: 7 }
    else if (config.method === 'put') data = { id: 1, network: '192.0.2.1', network_location: 'Lab', system_name: 'sensor', origin_mission_id: 7 }
    else if (config.url === '/ipam/entries/1') data = { id: 1, network: '192.0.2.1', network_location: 'Lab', origin_mission_id: 7 }
    else if (config.url === '/ipam/workspaces/7/1/interfaces') data = []
    else if (config.url === '/ipam') data = config.params.mission_id
      ? { entries: [{ id: 1, network: '192.0.2.1', network_location: 'Lab', origin_mission_id: 7 }], total: 1 }
      : { entries: [
        { id: 1, network: '192.0.2.1', network_location: 'Lab', origin_mission_id: 7 },
        { id: 3, network: '192.0.2.3', network_location: 'Lab', origin_mission_id: null },
      ], total: 2 }
    else throw new Error(`Unexpected request ${config.url}`)
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { gcTime: Infinity } } })
  const root = createRoot(dom.window.document.getElementById('root'))
  const render = missionId => h(QueryClientProvider, { client },
    h(MemoryRouter, { initialEntries: ['/ipam?mission=7&ipam_entry=1'] }, h(Inventory, { missionId })))
  const text = () => dom.window.document.body.textContent
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    assert.ok(predicate(), text())
  }
  const button = name => [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === name)
  try {
    await act(async () => root.render(render('7')))
    await settle(() => text().includes('192.0.2.1'))
    assert.equal(calls.find(call => call.url === '/ipam').params.mission_id, 7)
    assert.match(text(), /Mission #7/)
    for (const action of ['Delete', 'Edit', 'Discovery', 'Topology', 'Import', 'Export']) assert.equal(button(action), undefined)
    await settle(() => text().includes('Origin: Mission #7'))
    assert.equal(calls.find(call => call.url === '/ipam/entries/1').params.mission_id, 7)
    await act(async () => button('Edit entry').click())
    const editName = dom.window.document.querySelector('input[aria-label="Edit System name"]')
    await act(async () => {
      Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value').set.call(editName, 'sensor')
      editName.dispatchEvent(new dom.window.Event('input', { bubbles: true }))
    })
    await act(async () => button('Save changes').click())
    await settle(() => text().includes('Entry updated in this workspace.'))
    const edit = calls.find(call => call.method === 'put')
    assert.equal(edit.url, '/ipam/1')
    assert.equal(edit.params.mission_id, 7)
    assert.equal(edit.body.system_name, 'sensor')
    for (const [label, value] of [['IP address or CIDR', '192.0.2.2'], ['Location', 'Lab']]) {
      const input = dom.window.document.querySelector(`input[aria-label="${label}"]`)
      await act(async () => {
        Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value').set.call(input, value)
        input.dispatchEvent(new dom.window.Event('input', { bubbles: true }))
      })
    }
    await act(async () => button('Create entry').click())
    await settle(() => calls.some(call => call.method === 'post'))
    assert.equal(calls.find(call => call.method === 'post').body.origin_mission_id, 7)
    assert.equal(calls.find(call => call.method === 'post').body.network, '192.0.2.2')
    assert.ok(calls.every(call => ['get', 'post', 'put'].includes(call.method)))
    await act(async () => client.setQueryData(['mission', '7'], { id: 7, name: 'Test', can_edit: true, visibility: 'shared', archived_at: '2026-01-01' }))
    await settle(() => text().includes('requires edit access'))
    assert.equal(button('Create entry'), undefined)
    assert.equal(button('Edit entry'), undefined)
    await act(async () => root.render(h(QueryClientProvider, { client },
      h(MemoryRouter, { initialEntries: ['/ipam?mission=7'] }, h(Inventory, { key: 'all', missionId: null })))))
    await settle(() => text().includes('192.0.2.3'))
    assert.match(text(), /Global Operations/)
    assert.match(text(), /Mission #7/)
    assert.equal(button('Create entry'), undefined)
    assert.equal(button('Edit entry'), undefined)
    assert.equal(calls.filter(call => call.url === '/ipam').at(-1).params.mission_id, undefined)
  } finally {
    await act(async () => root.unmount())
    client.clear()
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
    global.IS_REACT_ACT_ENVIRONMENT = previous.act
  }
})
