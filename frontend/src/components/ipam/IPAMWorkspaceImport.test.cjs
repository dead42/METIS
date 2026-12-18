const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

const summary = { errors: [], total_rows: 2, interfaces_total: 1, created: 0, interfaces_imported: 0,
  skipped: 1, would_create: 1, would_import_interfaces: 1 }
const rowError = { sheet: 'entries', row: 3, message: 'Origin Mission ID must equal the selected workspace' }
let bundle
async function setup({ user = { id: 1, is_admin: true }, missionId = '7', canEdit = true, archived = false, applyFailure = null, deferApply = false } = {}) {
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
  const previous = { window: global.window, document: global.document, formData: global.FormData, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.FormData = dom.window.FormData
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
  let errors = []
  let previewFailure = null
  let completeApply
  api.defaults.adapter = async config => {
    const importing = config.url === '/ipam/workspaces/7/import'
    const apply = importing && config.data.get('apply') === 'true'
    calls.push({ method: config.method, url: config.url, body: importing ? config.data : undefined, apply })
    let data
    const fail = (status, detail) => { throw Object.assign(new Error('Request failed'), { config, response: { status, data: { detail } } }) }
    if (importing) {
      if (apply && deferApply) await new Promise(resolve => { completeApply = resolve })
      if (apply && applyFailure) {
        if (applyFailure === 'network') throw Object.assign(new Error('Network Error'), { config })
        fail(applyFailure, applyFailure === 422 ? { mode: 'rejected', errors: [rowError], created: 0, interfaces_imported: 0 } : 'Original import apply failure')
      }
      if (!apply && previewFailure) fail(previewFailure, 'Workspace import persistence is not installed')
      data = apply ? { ...summary, mode: 'apply', created: 1, interfaces_imported: 1 } : errors.length
        ? { mode: 'dry_run', errors, created: 0, interfaces_imported: 0 } : { ...summary, mode: 'dry_run' }
    } else if (config.url === '/missions/7') data = { id: 7, name: 'Hunt', can_edit: canEdit, visibility: 'shared', ...(archived ? { archived_at: '2026-12-17' } : {}) }
    else if (config.url === '/ipam') data = { entries: [{ id: 4, network: '192.0.2.4', origin_mission_id: 7 }], total: 1 }
    else if (config.url === '/missions/7/data-sources') data = { source_ids: [], sources: [], revision: '1' }
    else if (config.url.endsWith('/scans') || config.url.endsWith('/discovery/runs')) data = { items: [], next_before_id: null }
    else throw new Error(`Unexpected request ${config.method} ${config.url}`)
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { retry: 3, gcTime: Infinity } } })
  const root = createRoot(dom.window.document.getElementById('root'))
  const text = () => dom.window.document.body.textContent
  const button = name => [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === name)
  const render = key => h(QueryClientProvider, { client }, h(MemoryRouter, { initialEntries: ['/ipam?mission=7'] },
    h(Inventory, { key, missionId, discoveryUser: user })))
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    assert.ok(predicate(), text())
  }
  const click = async name => {
    assert.ok(button(name), `Missing button ${name}`)
    await act(async () => button(name).click())
  }
  async function choose(name = 'inventory.csv') {
    const input = dom.window.document.querySelector('input[aria-label="Workspace import file"]')
    const file = new dom.window.File(['Network,Network Location,Origin Mission ID\n192.0.2.1,Lab,7\n'], name)
    await act(async () => {
      Object.defineProperty(input, 'files', { configurable: true, value: [file] })
      input.dispatchEvent(new dom.window.Event('change', { bubbles: true }))
    })
    return file
  }
  const confirm = async () => {
    const label = [...dom.window.document.querySelectorAll('label')].find(item => item.textContent.includes('I reviewed this file'))
    await act(async () => label.querySelector('input').click())
  }
  await act(async () => root.render(render('initial')))
  await settle(() => text().includes('192.0.2.4'))
  return {
    dom, client, calls, text, button, click, choose, confirm, settle, act,
    imports: () => calls.filter(call => call.url.endsWith('/import')),
    setErrors(value) { errors = value },
    setPreviewFailure(value) { previewFailure = value },
    async remount() {
      await act(async () => root.render(render('remount')))
      await settle(() => text().includes('Workspace insert-only import'))
    },
    async finishApply() { await act(async () => completeApply()) },
    async close() {
      await act(async () => root.unmount())
      client.clear()
      dom.window.close()
      global.window = previous.window
      global.document = previous.document
      global.FormData = previous.formData
      global.IS_REACT_ACT_ENVIRONMENT = previous.act
    },
  }
}

const previewButton = 'Run workspace dry-run preview'
const applyButton = 'Apply workspace insert-only import'

test('import requires file selection, a clean dry-run and explicit confirmation before reuploading the same file for apply', async () => {
  const ui = await setup()
  try {
    assert.equal(ui.imports().length, 0)
    assert.equal(ui.button(applyButton).disabled, true)
    assert.match(ui.text(), /Ownership and comments are unsupported for new entries/)
    assert.match(ui.text(), /First Observed At, Last Observed At and Freshness Status are ignored/)
    assert.match(ui.text(), /Interfaces cannot target entries first created by this same file/)
    assert.match(ui.text(), /signed negative Interface ID and unchanged values/)
    const file = await ui.choose()
    assert.equal(ui.imports().length, 0)
    await ui.click(previewButton)
    await ui.settle(() => ui.text().includes('Would create: 1 entries and 1 interfaces'))
    assert.equal(ui.imports().length, 1)
    assert.equal(ui.imports()[0].body.get('mode'), 'insert_only')
    assert.equal(ui.imports()[0].body.get('apply'), 'false')
    assert.equal(ui.button(applyButton).disabled, true)
    await ui.confirm()
    await ui.act(async () => { ui.button(applyButton).click(); ui.button(applyButton).click() })
    await ui.settle(() => ui.text().includes('Import applied: 1 entries and 1 manual interfaces created; 1 existing rows skipped'))
    assert.equal(ui.imports().length, 2)
    assert.equal(ui.imports()[1].body.get('apply'), 'true')
    assert.equal(ui.imports()[0].body.get('file'), file)
    assert.equal(ui.imports()[1].body.get('file'), file)
    assert.equal(ui.button(applyButton).disabled, true)
    assert.ok(ui.calls.filter(call => call.url === '/ipam').length >= 2)
    assert.ok(ui.calls.every(call => !/^\/ipam\/import/.test(call.url)))
  } finally { await ui.close() }
})

test('preview row errors and file changes invalidate apply, without losing row diagnostics or using Global routes', async () => {
  const ui = await setup()
  try {
    await ui.choose('bad.xls')
    assert.match(ui.text(), /Choose a CSV/)
    assert.equal(ui.imports().length, 0)
    await ui.choose()
    ui.setErrors([rowError])
    await ui.click(previewButton)
    await ui.settle(() => ui.text().includes('entries, row 3: Origin Mission ID must equal'))
    assert.equal(ui.button(applyButton).disabled, true)
    ui.setErrors([])
    await ui.click(previewButton)
    await ui.settle(() => ui.text().includes('Would create:'))
    await ui.confirm()
    await ui.choose('replacement.xlsx')
    assert.equal(ui.button(applyButton).disabled, true)
    assert.doesNotMatch(ui.text(), /Would create:/)
    assert.equal(ui.imports().filter(call => call.apply).length, 0)
    ui.setPreviewFailure(503)
    await ui.click(previewButton)
    await ui.settle(() => ui.text().includes('HTTP 503: Workspace import persistence is not installed'))
    assert.equal(ui.button(applyButton).disabled, true)
    assert.match(ui.text(), /No Global fallback/)
  } finally { await ui.close() }
})

test('apply revalidation rejection exposes row errors and requires a fresh explicit preview', async () => {
  const ui = await setup({ applyFailure: 422 })
  try {
    await ui.choose()
    await ui.click(previewButton)
    await ui.settle(() => ui.text().includes('Would create:'))
    await ui.confirm()
    await ui.click(applyButton)
    await ui.settle(() => ui.text().includes('entries, row 3: Origin Mission ID must equal'))
    assert.match(ui.text(), /fresh dry-run preview/)
    assert.equal(ui.button(applyButton).disabled, true)
    assert.equal(ui.imports().length, 2)
    await ui.click(previewButton)
    await ui.settle(() => ui.text().includes('Would create:'))
    assert.equal(ui.button(applyButton).disabled, true)
    assert.equal(ui.imports().length, 3)
    await ui.remount()
    assert.match(ui.text(), /entries, row 3: Origin Mission ID must equal/)
    assert.match(ui.text(), /Apply failed for inventory.csv/)
  } finally { await ui.close() }
})

test('uncertain transport or 5xx apply failures remain locked across fresh previews and component navigation', async () => {
  for (const applyFailure of ['network', 500]) {
    const ui = await setup({ applyFailure })
    try {
      await ui.choose()
      await ui.click(previewButton)
      await ui.settle(() => ui.text().includes('Would create:'))
      await ui.confirm()
      await ui.click(applyButton)
      await ui.settle(() => ui.text().includes('Outcome may be uncertain'))
      await ui.click('Refresh workspace inventory')
      assert.equal(ui.button(applyButton).disabled, true)
      await ui.choose('new.csv')
      await ui.click(previewButton)
      await ui.settle(() => ui.text().includes('Would create:'))
      assert.equal(ui.button(applyButton).disabled, true)
      await ui.remount()
      assert.match(ui.text(), /Outcome may be uncertain/)
      assert.equal(ui.button(applyButton).disabled, true)
      assert.equal(ui.imports().filter(call => call.apply).length, 1)
    } finally { await ui.close() }
  }
})

test('non-admin, read-only and archived workspaces cannot preview/apply, and Global has no workspace import panel', async () => {
  for (const options of [{ user: { id: 1 } }, { canEdit: false }, { archived: true }, { missionId: null }]) {
    const ui = await setup(options)
    try {
      if (options.missionId === null) assert.equal(ui.button(previewButton), undefined)
      else {
        assert.match(ui.text(), /active administrator with edit access/)
        assert.equal(ui.button(previewButton).disabled, true)
        assert.equal(ui.button(applyButton).disabled, true)
      }
      assert.equal(ui.imports().length, 0)
    } finally { await ui.close() }
  }
})

test('an in-flight apply is never resent on navigation, and its final outcome remains visible in the workspace journal', async () => {
  const ui = await setup({ deferApply: true })
  try {
    await ui.choose()
    await ui.click(previewButton)
    await ui.settle(() => ui.text().includes('Would create:'))
    await ui.confirm()
    await ui.click(applyButton)
    await ui.settle(() => ui.imports().some(call => call.apply))
    await ui.remount()
    assert.match(ui.text(), /An apply is pending or uncertain/)
    await ui.finishApply()
    await ui.settle(() => ui.text().includes('Import applied:'))
    assert.doesNotMatch(ui.text(), /An apply is pending or uncertain/)
    assert.equal(ui.imports().filter(call => call.apply).length, 1)
  } finally { await ui.close() }
})
