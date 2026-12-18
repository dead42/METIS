const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

const parent = { id: 4, network: '192.0.2.4', origin_mission_id: 7, network_location: 'Lab' }
const workspace = { id: 7, name: 'Hunt', can_edit: true, visibility: 'shared' }
const manual = { id: 3, parent_entry_id: 4, origin_mission_id: 7, interface_name: 'Ethernet1', sub_interface: '10', vlan: 10, description: 'Manual note', admin_status: 'up' }
const collected = { id: -5, parent_entry_id: 4, origin_mission_id: 7, interface_name: 'Ethernet2', description: 'Collected note', admin_status: 'up', oper_status: 'down', mac_address: '00:11:22:33:44:55' }
let bundle

async function setup({ mission = workspace, missionId = '7', detailOrigin = 7, readError = null, writeError = null, foreignRow = false } = {}) {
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
  let rows = [{ ...manual }, { ...collected }]
  let listError = readError
  let currentWriteError = writeError
  api.defaults.adapter = async config => {
    const body = config.data && JSON.parse(config.data)
    calls.push({ method: config.method, url: config.url, body, params: config.params })
    const fail = (status, detail) => { throw Object.assign(new Error(detail), { config, response: { status, data: { detail } } }) }
    let data
    if (config.method !== 'get' && currentWriteError) {
      if (currentWriteError === 'network') throw Object.assign(new Error('Network Error'), { config })
      fail(currentWriteError, 'Original interface write error')
    }
    if (config.url === '/missions/7') data = mission
    else if (config.url === '/ipam') data = { entries: [parent], total: 1 }
    else if (config.url === '/ipam/entries/4') data = { ...parent, origin_mission_id: detailOrigin }
    else if (config.url === '/ipam/workspaces/7/4/interfaces' && config.method === 'get') {
      if (listError) fail(listError, 'Workspace interface persistence unavailable')
      data = rows.map(row => ({ ...row, ...(foreignRow ? { origin_mission_id: 8 } : {}) }))
    } else if (config.url === '/ipam/workspaces/7/4/interfaces' && config.method === 'post') {
      rows = [...rows, { ...body, id: 6, parent_entry_id: 4, origin_mission_id: 7 }]
      data = { id: 6, message: 'Interface created' }
    } else if (config.url.startsWith('/ipam/workspaces/7/interfaces/')) {
      const id = Number(config.url.split('/').at(-1))
      assert.ok(rows.some(row => row.id === id), 'signed interface ID must match')
      if (config.method === 'put') {
        rows = rows.map(row => row.id === id ? { ...row, ...body } : row)
        data = { message: 'Interface updated' }
      } else if (config.method === 'delete') {
        rows = rows.filter(row => row.id !== id)
        data = { message: 'Interface deleted' }
      }
    } else throw new Error(`Unexpected request ${config.method} ${config.url}`)
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { retry: 3, gcTime: Infinity } } })
  const root = createRoot(dom.window.document.getElementById('root'))
  const text = () => dom.window.document.body.textContent
  const button = name => [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === name)
  const render = key => h(QueryClientProvider, { client },
    h(MemoryRouter, { initialEntries: ['/ipam?mission=7'] }, h(Inventory, { key, missionId })))
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    assert.ok(predicate(), text())
  }
  const click = async name => {
    assert.ok(button(name), `Missing button ${name}`)
    await act(async () => button(name).click())
  }
  async function input(label, value) {
    const field = dom.window.document.querySelector(`input[aria-label="${label}"]`)
    assert.ok(field, `Missing input ${label}`)
    await act(async () => {
      Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value').set.call(field, value)
      field.dispatchEvent(new dom.window.Event('input', { bubbles: true }))
    })
  }
  await act(async () => root.render(render('initial')))
  await settle(() => button('Open'))
  await click('Open')
  await settle(() => text().includes('Origin:') || text().includes('Could not load entry'))
  if (missionId && detailOrigin === 7) await settle(() => !text().includes('Loading workspace interfaces'))
  return {
    dom, client, calls, text, button, click, input, settle, act,
    writes: () => calls.filter(call => call.method !== 'get'),
    setReadError(status) { listError = status },
    setWriteError(status) { currentWriteError = status },
    changeRows(fn) { rows = fn(rows) },
    async remount() {
      await act(async () => root.render(render('remount')))
      await settle(() => button('Open'))
      await click('Open')
      await settle(() => text().includes('Workspace interfaces'))
    },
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

test('native inventory details support deliberate create/update/delete with signed IDs and visible provenance', async () => {
  const ui = await setup()
  try {
    assert.match(ui.text(), /Manual · workspace #7/)
    assert.match(ui.text(), /Collected \/ enriched · workspace #7/)
    assert.match(ui.text(), /00:11:22:33:44:55/)
    assert.equal(ui.writes().length, 0)
    await ui.click('Create workspace interface')
    await ui.input('Interface name', 'Ethernet3')
    await ui.input('Interface VLAN', '4095')
    await ui.click('Create interface')
    assert.match(ui.text(), /VLAN must be an integer from 1 to 4094/)
    assert.equal(ui.writes().length, 0)
    await ui.input('Interface VLAN', '20')
    await ui.click('Create interface')
    await ui.settle(() => ui.button('Edit interface #6') && !ui.button('Edit interface #6').disabled)
    assert.deepEqual(ui.writes()[0], {
      method: 'post', url: '/ipam/workspaces/7/4/interfaces', body: { interface_name: 'Ethernet3', vlan: 20, admin_status: 'up' }, params: undefined,
    })
    await ui.click('Edit interface #3')
    await ui.input('Interface VLAN', '')
    await ui.click('Save interface changes')
    assert.match(ui.text(), /cannot clear an existing VLAN/)
    assert.equal(ui.writes().length, 1)
    await ui.input('Interface VLAN', '10')
    await ui.input('Interface description', '')
    assert.equal(ui.dom.window.document.querySelector('input[aria-label="Sub-interface"]').disabled, false)
    await ui.input('Sub-interface', '20')
    await ui.click('Save interface changes')
    await ui.settle(() => ui.text().includes('Update interface #3: saved') && !ui.button('Edit interface #3').disabled)
    assert.equal(ui.writes()[1].url, '/ipam/workspaces/7/interfaces/3')
    assert.deepEqual(ui.writes()[1].body, { sub_interface: '20', description: '' })
    await ui.click('Edit interface #-5')
    assert.equal(ui.dom.window.document.querySelector('input[aria-label="Sub-interface"]').disabled, true)
    await ui.input('Interface description', 'Reviewed')
    await ui.click('Save interface changes')
    await ui.settle(() => ui.text().includes('Update interface #-5: saved') && !ui.button('Edit interface #-5').disabled)
    assert.equal(ui.writes()[2].url, '/ipam/workspaces/7/interfaces/-5')
    assert.deepEqual(ui.writes()[2].body, { description: 'Reviewed' })
    await ui.click('Delete interface #-5')
    assert.ok(ui.dom.window.document.querySelector('[role="alertdialog"]'))
    assert.equal(ui.writes().length, 3)
    await ui.click('Cancel interface deletion')
    assert.equal(ui.writes().length, 3)
    await ui.click('Delete interface #-5')
    await ui.act(async () => { ui.button('Confirm interface deletion').click(); ui.button('Confirm interface deletion').click() })
    await ui.settle(() => !ui.button('Edit interface #-5'))
    assert.equal(ui.writes().length, 4)
    assert.equal(ui.writes()[3].method, 'delete')
    assert.equal(ui.writes()[3].url, '/ipam/workspaces/7/interfaces/-5')
    assert.ok(ui.calls.every(call => ['/ipam', '/ipam/entries/4', '/missions/7'].includes(call.url) ||
      call.url.startsWith('/ipam/workspaces/7/')))
  } finally { await ui.close() }
})

test('read-only, private and archived workspaces expose interface provenance but never enable changes', async () => {
  for (const mission of [{ ...workspace, can_edit: false }, { ...workspace, visibility: 'private' },
    { ...workspace, archived_at: '2026-12-17' }]) {
    const ui = await setup({ mission })
    try {
      assert.match(ui.text(), /Interface changes require edit access/)
      assert.equal(ui.button('Create workspace interface'), undefined)
      assert.equal(ui.button('Edit interface #3').disabled, true)
      assert.equal(ui.button('Delete interface #-5').disabled, true)
      assert.equal(ui.writes().length, 0)
    } finally { await ui.close() }
  }
})

test('foreign parent/projection, Global view and unavailable schema never enable or fall back to Global interface writes', async () => {
  for (const options of [{ detailOrigin: 8 }, { foreignRow: true }, { missionId: null }, { readError: 503 }]) {
    const ui = await setup(options)
    try {
      if (options.detailOrigin) assert.match(ui.text(), /Could not load entry/)
      if (options.foreignRow) assert.match(ui.text(), /did not return valid interfaces/)
      if (options.readError) {
        assert.match(ui.text(), /HTTP 503: Workspace interface persistence unavailable/)
        assert.match(ui.text(), /schema migrations may still be pending/)
        assert.doesNotMatch(ui.text(), /No interfaces recorded/)
      }
      if (!options.readError && !options.foreignRow) {
        assert.equal(ui.calls.filter(call => call.url.includes('/interfaces')).length, 0)
      }
      assert.ok(!ui.button('Create workspace interface') || ui.button('Create workspace interface').disabled)
      assert.equal(ui.writes().length, 0)
      assert.ok(ui.calls.every(call => !/^\/ipam\/interfaces/.test(call.url)))
    } finally { await ui.close() }
  }
})

test('uncertain interface writes retain drafts on refresh and preserve errors and locks across navigation', async () => {
  const ui = await setup({ writeError: 'network' })
  try {
    await ui.click('Edit interface #-5')
    await ui.input('Interface description', 'Keep this draft')
    await ui.act(async () => { ui.button('Save interface changes').click(); ui.button('Save interface changes').click() })
    await ui.settle(() => ui.text().includes('Network Error'))
    assert.equal(ui.dom.window.document.querySelector('input[aria-label="Interface description"]').value, 'Keep this draft')
    assert.equal(ui.button('Save interface changes').disabled, true)
    await ui.click('Refresh workspace interfaces')
    await ui.settle(() => !ui.button('Refresh workspace interfaces').disabled)
    assert.match(ui.text(), /Network Error/)
    assert.equal(ui.button('Save interface changes').disabled, true)
    await ui.remount()
    assert.match(ui.text(), /Network Error/)
    assert.equal(ui.button('Edit interface #-5').disabled, true)
    assert.equal(ui.button('Delete interface #-5').disabled, true)
    assert.equal(ui.writes().length, 1)
  } finally { await ui.close() }
})

test('received duplicate conflicts retain editable create and rename drafts and permit only explicit resubmission', async () => {
  for (const creating of [true, false]) {
    const ui = await setup({ writeError: 409 })
    try {
      await ui.click(creating ? 'Create workspace interface' : 'Edit interface #3')
      await ui.input('Interface name', 'Duplicate')
      await ui.input('Interface description', 'Retain this note')
      const submit = creating ? 'Create interface' : 'Save interface changes'
      await ui.click(submit)
      await ui.settle(() => ui.text().includes('HTTP 409: Original interface write error'))
      assert.match(ui.text(), /Confirmed conflict: no changes were saved/)
      assert.doesNotMatch(ui.text(), /Outcome may be uncertain|remains locked/)
      const name = ui.dom.window.document.querySelector('input[aria-label="Interface name"]')
      assert.equal(name.value, 'Duplicate')
      assert.equal(name.disabled, false)
      assert.equal(ui.dom.window.document.querySelector('input[aria-label="Interface description"]').value, 'Retain this note')
      assert.equal(ui.button(submit).disabled, false)
      await ui.click('Refresh workspace interfaces')
      await ui.settle(() => !ui.button('Refresh workspace interfaces').disabled)
      assert.equal(ui.writes().length, 1)
      assert.equal(name.value, 'Duplicate')
      ui.setWriteError(null)
      await ui.input('Interface name', 'Corrected')
      assert.equal(ui.writes().length, 1)
      await ui.click(submit)
      await ui.settle(() => ui.text().includes(creating ? 'Create interface: saved' : 'Update interface #3: saved'))
      assert.equal(ui.writes().length, 2)
      assert.equal(ui.writes()[1].method, creating ? 'post' : 'put')
      assert.equal(ui.writes()[1].url, creating ? '/ipam/workspaces/7/4/interfaces' : '/ipam/workspaces/7/interfaces/3')
      assert.equal(ui.writes()[1].body.interface_name, 'Corrected')
      assert.equal(ui.writes()[1].body.description, 'Retain this note')
      assert.match(ui.text(), /HTTP 409: Original interface write error/)
    } finally { await ui.close() }
  }
})

test('received 5xx failures keep creates and renames locked even after correcting their drafts', async () => {
  for (const [status, creating] of [[500, true], [503, false]]) {
    const ui = await setup({ writeError: status })
    try {
      await ui.click(creating ? 'Create workspace interface' : 'Edit interface #3')
      await ui.input('Interface name', 'Uncertain')
      const submit = creating ? 'Create interface' : 'Save interface changes'
      await ui.click(submit)
      await ui.settle(() => ui.text().includes(`HTTP ${status}: Original interface write error`))
      assert.match(ui.text(), /Outcome may be uncertain/)
      ui.setWriteError(null)
      await ui.input('Interface name', 'Corrected')
      assert.equal(ui.button(submit).disabled, true)
      await ui.click('Refresh workspace interfaces')
      await ui.settle(() => !ui.button('Refresh workspace interfaces').disabled)
      await ui.click(submit)
      assert.equal(ui.button(submit).disabled, true)
      assert.equal(ui.writes().length, 1)
      assert.match(ui.text(), /remains locked for this app session/)
    } finally { await ui.close() }
  }
})

test('refresh retains unsaved edits and prevents overwriting a changed interface or using a stale failed read', async () => {
  const ui = await setup()
  try {
    await ui.click('Edit interface #3')
    await ui.input('Interface description', 'My draft')
    ui.changeRows(rows => rows.map(row => row.id === 3 ? { ...row, description: 'Someone else edited this' } : row))
    await ui.click('Refresh workspace interfaces')
    await ui.settle(() => ui.text().includes('changed or disappeared'))
    assert.equal(ui.dom.window.document.querySelector('input[aria-label="Interface description"]').value, 'My draft')
    assert.equal(ui.button('Save interface changes').disabled, true)
    await ui.click('Save interface changes')
    assert.equal(ui.writes().length, 0)
    await ui.click('Cancel interface editing')
    ui.setReadError(403)
    await ui.click('Refresh workspace interfaces')
    await ui.settle(() => ui.text().includes('HTTP 403: Workspace interface persistence unavailable'))
    assert.match(ui.text(), /last successful interface list/)
    assert.equal(ui.button('Edit interface #3').disabled, true)
    assert.equal(ui.button('Create workspace interface').disabled, true)
    assert.equal(ui.writes().length, 0)
  } finally { await ui.close() }
})

test('permission revocation disables an already-open edit or deletion confirmation without submitting', async () => {
  for (const action of ['Edit interface #3', 'Delete interface #-5']) {
    const ui = await setup()
    try {
      await ui.click(action)
      if (action.startsWith('Edit')) await ui.input('Interface description', 'Unsaved change')
      await ui.act(async () => ui.client.setQueryData(['mission', '7'], { ...workspace, can_edit: false }))
      const submit = action.startsWith('Edit') ? 'Save interface changes' : 'Confirm interface deletion'
      await ui.settle(() => ui.button(submit)?.disabled)
      await ui.click(submit)
      assert.equal(ui.writes().length, 0)
    } finally { await ui.close() }
  }
})
