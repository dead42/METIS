const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

const parent = { id: 4, network: '192.0.2.4', origin_mission_id: 7, network_location: 'Lab' }
let bundle
async function setup({ missionId = '7', canEdit = true, status = null, wrongType = false, deferred = false } = {}) {
  bundle ||= await esbuild.build({
    stdin: {
      contents: `import Inventory from './src/components/ipam/IPAMWorkspaceInventory.jsx'
        import api from './src/api/client.js'
        module.exports = { Inventory, api }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external', jsx: 'automatic',
    write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })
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
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', bundle.outputFiles[0].text)(require, bundled, bundled.exports)
  const { Inventory, api } = bundled.exports
  const calls = []
  const downloads = []
  const urls = []
  const revoked = []
  dom.window.URL.createObjectURL = blob => { urls.push(blob); return `blob:workspace-${urls.length}` }
  dom.window.URL.revokeObjectURL = url => revoked.push(url)
  dom.window.HTMLAnchorElement.prototype.click = function () { downloads.push({ href: this.href, filename: this.download }) }
  let failure = status
  let completeExport
  api.defaults.adapter = async config => {
    calls.push({ method: config.method, url: config.url, params: config.params, signal: config.signal, responseType: config.responseType })
    let data
    if (config.url === '/missions/7') data = { id: 7, name: 'Hunt', can_edit: canEdit, visibility: 'shared' }
    else if (config.url === '/ipam') data = { entries: [parent], total: 51 }
    else if (config.url === '/ipam/entries/4') data = parent
    else if (config.url === '/ipam/workspaces/7/4/interfaces') data = []
    else if (config.url === '/ipam/workspaces/7/export') {
      if (deferred) await new Promise(resolve => { completeExport = resolve })
      if (failure) throw Object.assign(new Error('Request failed'), {
        config, response: { status: failure, data: new Blob([JSON.stringify({ detail: 'Original workspace export error; narrow the filters' })], { type: 'application/json' }) },
      })
      data = new Blob(['export bytes'], { type: wrongType ? 'text/html' : config.params.format === 'csv' ? 'text/csv'
        : 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' })
    } else throw new Error(`Unexpected request ${config.method} ${config.url}`)
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } })
  const root = createRoot(dom.window.document.getElementById('root'))
  const text = () => dom.window.document.body.textContent
  const button = name => [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === name)
  const render = id => h(QueryClientProvider, { client },
    h(MemoryRouter, { initialEntries: ['/ipam?mission=7'] }, h(Inventory, { missionId: id })))
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    assert.ok(predicate(), text())
  }
  const click = async name => {
    assert.ok(button(name), `Missing button ${name}`)
    await act(async () => button(name).click())
  }
  const search = async value => {
    const input = [...dom.window.document.querySelectorAll('input')].find(field =>
      field.closest('label')?.textContent.includes('Search inventory'))
    await act(async () => {
      Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value').set.call(input, value)
      input.dispatchEvent(new dom.window.Event('input', { bubbles: true }))
    })
  }
  await act(async () => root.render(render(missionId)))
  await settle(() => text().includes('192.0.2.4'))
  return {
    calls, downloads, urls, revoked, dom, client, text, button, click, search, settle, act,
    setFailure(value) { failure = value },
    exportCalls: () => calls.filter(call => call.url.endsWith('/export')),
    async switchGlobal() { await act(async () => root.render(render(null))) },
    async finishExport() { await act(async () => completeExport()) },
    async close() {
      await act(async () => root.unmount())
      client.clear()
      dom.window.close()
      global.window = previous.window
      global.document = previous.document
      global.IS_REACT_ACT_ENVIRONMENT = previous.act
    },
  }
}

test('explicit CSV/XLSX exports keep search, inventory page and open detail intact and download only the workspace route', async () => {
  const ui = await setup()
  try {
    assert.match(ui.text(), /Workspace export only/)
    assert.match(ui.text(), /Export is read-only/)
    assert.match(ui.text(), /all matching pages/)
    assert.equal(ui.exportCalls().length, 0)
    await ui.search('sensor & 192.0.2')
    await ui.settle(() => ui.button('Next') && !ui.button('Next').disabled)
    await ui.click('Next')
    await ui.settle(() => ui.text().includes('Page 2') && !ui.text().includes('Loading inventory'))
    await ui.click('Open')
    await ui.settle(() => ui.text().includes('Origin: Mission #7'))
    for (const format of ['csv', 'xlsx']) {
      await ui.click(`Export workspace ${format.toUpperCase()}`)
      await ui.settle(() => ui.downloads.some(item => item.filename.endsWith(`.${format}`)))
      assert.deepEqual(ui.exportCalls().at(-1).params, { format, search: 'sensor & 192.0.2' })
      assert.equal(ui.exportCalls().at(-1).responseType, 'blob')
      assert.equal(ui.exportCalls().at(-1).method, 'get')
      assert.match(ui.text(), /Page 2/)
      assert.match(ui.text(), /Origin: Mission #7/)
      assert.equal([...ui.dom.window.document.querySelectorAll('input')].find(field =>
        field.closest('label')?.textContent.includes('Search inventory')).value, 'sensor & 192.0.2')
    }
    await ui.settle(() => ui.revoked.length === 2)
    assert.deepEqual(ui.downloads.map(item => item.filename), ['ipam-workspace-7.csv', 'ipam-workspace-7.xlsx'])
    assert.equal(ui.dom.window.document.querySelectorAll('a[download]').length, 0)
    assert.equal(ui.exportCalls().length, 2)
    assert.ok(ui.calls.every(call => !/^\/ipam\/export/.test(call.url)))
  } finally { await ui.close() }
})

test('authorized read-only workspace users may export, while Global inventory gets no workspace export controls', async () => {
  const ui = await setup({ canEdit: false })
  try {
    assert.equal(ui.button('Create entry'), undefined)
    assert.equal(ui.button('Export workspace CSV').disabled, false)
    await ui.click('Export workspace CSV')
    await ui.settle(() => ui.downloads.length === 1)
    assert.deepEqual(ui.exportCalls()[0].params, { format: 'csv' })
    await ui.switchGlobal()
    await ui.settle(() => ui.text().includes('Global inventory'))
    assert.equal(ui.button('Export workspace CSV'), undefined)
    assert.equal(ui.button('Export workspace XLSX'), undefined)
    assert.equal(ui.exportCalls().length, 1)
  } finally { await ui.close() }
})

test('blob errors remain visible, never download or fall back globally, and permit an explicit new export', async () => {
  for (const status of [403, 413, 503]) {
    const ui = await setup({ status })
    try {
      await ui.click('Export workspace CSV')
      await ui.settle(() => ui.text().includes(`HTTP ${status}: Original workspace export error; narrow the filters`))
      assert.match(ui.text(), /No Global fallback/)
      assert.equal(ui.exportCalls().length, 1)
      assert.equal(ui.downloads.length, 0)
      ui.setFailure(null)
      await ui.click('Export workspace XLSX')
      await ui.settle(() => ui.downloads.length === 1)
      assert.equal(ui.exportCalls().length, 2)
      assert.equal(ui.downloads[0].filename, 'ipam-workspace-7.xlsx')
      assert.ok(ui.calls.every(call => !/^\/ipam\/export/.test(call.url)))
    } finally { await ui.close() }
  }
})

test('a successful HTML response is not mistaken for a downloadable spreadsheet', async () => {
  const ui = await setup({ wrongType: true })
  try {
    await ui.click('Export workspace CSV')
    await ui.settle(() => ui.text().includes('did not return the requested workspace export file'))
    assert.equal(ui.downloads.length, 0)
    assert.equal(ui.exportCalls().length, 1)
  } finally { await ui.close() }
})

test('switching search or leaving the workspace aborts an in-flight export without a stale download', async () => {
  for (const changeSearch of [true, false]) {
    const ui = await setup({ deferred: true })
    try {
      await ui.act(async () => { ui.button('Export workspace CSV').click(); ui.button('Export workspace CSV').click() })
      await ui.settle(() => ui.exportCalls().length === 1)
      const request = ui.exportCalls()[0]
      assert.equal(ui.button('Export workspace XLSX').disabled, true)
      if (changeSearch) await ui.search('another context')
      else await ui.switchGlobal()
      assert.equal(request.signal.aborted, true)
      await ui.finishExport()
      assert.equal(ui.downloads.length, 0)
      assert.equal(ui.exportCalls().length, 1)
    } finally { await ui.close() }
  }
})
