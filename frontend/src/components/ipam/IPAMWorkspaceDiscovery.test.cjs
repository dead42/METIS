const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

const mission = { id: 7, name: 'Hunt', can_edit: true, visibility: 'shared' }
const user = { id: 1, ipam_discovery_permissions: ['ipam_discovery_scan'] }
const entry = { id: 4, network: '192.0.2.4', origin_mission_id: 7, network_location: 'Lab' }
const job = { id: 10, origin_mission_id: 7, created_by: 1, status: 'queued', created_at: '2026-12-17T10:00:00Z' }
const target = { id: 11, job_id: 10, origin_mission_id: 7, ipam_entry_id: 4, ip_address: '192.0.2.4', ports: [22, 80, 443], status: 'pending', evidence: null }
const run = {
  id: 12, origin_mission_id: 7, source_id: 2, collected_by: 1, time_range: '7d',
  scope_entries: [{ entry_id: 4, network: '192.0.2.4/32' }], scope_networks: ['192.0.2.4/32'],
  completeness: 'partial', diagnostics: { truncation_count: 1, skipped_field_count: 2 }, collected_at: '2026-12-17T10:10:00Z',
}
const sourceSettings = {
  source_ids: [2, 3, 4], sources: [
    { id: 1, name: 'Global unassigned', source_type: 'elasticsearch', enabled: true },
    { id: 2, name: 'Hunt source', source_type: 'elasticsearch', enabled: true },
    { id: 3, name: 'Disabled source', source_type: 'elasticsearch', enabled: false },
    { id: 4, name: 'Other adapter', source_type: 'splunk', enabled: true },
  ],
}
let bundle
async function setup({ actor = user, workspace = mission, unavailable = false, failWrite = null, scanPages = null } = {}) {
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
  let created = false
  let collected = false
  let passive = false
  let settings = sourceSettings
  api.defaults.adapter = async config => {
    const body = config.data && JSON.parse(config.data)
    calls.push({ method: config.method, url: config.url, body, params: config.params })
    const reject = (status, detail) => { throw Object.assign(new Error(detail), { config, response: { status, data: { detail } } }) }
    let data
    if (config.method === 'post' && failWrite && (failWrite !== 'target' || config.url.endsWith('/collect'))) {
      if (failWrite === 'network') throw Object.assign(new Error('Network Error'), { config })
      reject(typeof failWrite === 'number' ? failWrite : 500, 'Original write error')
    }
    if (config.url === '/missions/7') data = workspace
    else if (config.url === '/missions/7/data-sources') data = settings
    else if (config.url === '/ipam') data = { entries: [entry], total: 1 }
    else if (unavailable && config.url.startsWith('/ipam/workspaces/')) reject(503, 'Workspace persistence is not installed')
    else if (config.url === '/ipam/workspaces/7/scans' && config.method === 'post') {
      created = true
      data = { mission_id: 7, job_id: 10, status: 'queued' }
    } else if (config.url === '/ipam/workspaces/7/scans') data = scanPages
      ? config.params.before_id ? { items: [{ ...job, id: 8 }], next_before_id: null } : { items: [job], next_before_id: 10 }
      : { items: created ? [job] : [], next_before_id: null }
    else if (config.url === '/ipam/workspaces/7/scans/10') data = {
      ...job, status: collected ? 'completed' : 'queued', targets: [{
        ...target, status: collected ? 'collected' : 'pending',
        evidence: collected ? { method: 'tcp_connect', provenance: 'workspace_active_scan', ports: [{ port: 443, status: 'unknown' }] } : null,
      }],
    }
    else if (config.url === '/ipam/workspaces/7/scans/10/targets/11/collect') {
      collected = true
      data = { mission_id: 7, job_id: 10, target_id: 11, evidence: { method: 'tcp_connect', provenance: 'workspace_active_scan' } }
    } else if (config.url === '/ipam/workspaces/7/discovery/runs' && config.method === 'post') {
      passive = true
      data = { mission_id: 7, run_id: 12, source_id: 2, completeness: 'partial', observation_count: 1, diagnostics: run.diagnostics }
    } else if (config.url === '/ipam/workspaces/7/discovery/runs') data = { items: passive ? [run] : [], next_before_id: null }
    else if (config.url === '/ipam/workspaces/7/discovery/runs/12') data = {
      ...run, observations: [{ id: 13, run_id: 12, origin_mission_id: 7, source_id: 2, ip_address: '192.0.2.4', times_seen: 5 }],
    }
    else throw new Error(`Unexpected request ${config.method} ${config.url}`)
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { retry: 3, gcTime: Infinity } } })
  const root = createRoot(dom.window.document.getElementById('root'))
  const text = () => dom.window.document.body.textContent
  const button = name => [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === name)
  const render = (key = 'inventory') => h(QueryClientProvider, { client },
    h(MemoryRouter, { initialEntries: ['/ipam?mission=7'] }, h(Inventory, { key, missionId: '7', discoveryUser: actor })))
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    assert.ok(predicate(), text())
  }
  const click = async name => {
    assert.ok(button(name), `Missing button ${name}`)
    await act(async () => button(name).click())
  }
  const selectEntry = async () => {
    await settle(() => Boolean(dom.window.document.querySelector('input[type="checkbox"]')))
    await act(async () => dom.window.document.querySelector('input[type="checkbox"]').click())
  }
  await act(async () => root.render(render()))
  await settle(() => text().includes('192.0.2.4') && !text().includes('Loading scan history') && !text().includes('Loading passive history'))
  return {
    dom, client, calls, text, button, click, selectEntry, settle, act,
    setSettings(value) { settings = value },
    async remount() { await act(async () => root.render(render('remounted'))) },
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

test('native inventory selection queues only explicit IDs; target collection is separate and passive results retain provenance', async () => {
  const ui = await setup()
  try {
    await ui.settle(() => ui.text().includes('Hunt source'))
    assert.equal(ui.calls.filter(call => call.method === 'post').length, 0)
    assert.equal(ui.button('Create scan job').disabled, true)
    const sourceOptions = [...ui.dom.window.document.querySelectorAll('select')][0].textContent
    assert.match(sourceOptions, /Hunt source/)
    assert.doesNotMatch(sourceOptions, /Global unassigned|Disabled source|Other adapter/)
    await ui.selectEntry()
    await ui.click('Create scan job')
    await ui.settle(() => ui.button('Open scan #10'))
    const writes = () => ui.calls.filter(call => call.method === 'post')
    assert.deepEqual(writes().map(call => call.body), [{ entry_ids: [4], ports: [22, 80, 443] }])
    await ui.click('Open scan #10')
    await ui.settle(() => ui.button('Collect target #11'))
    assert.equal(writes().length, 1)
    await ui.act(async () => { ui.button('Collect target #11').click(); ui.button('Collect target #11').click() })
    await ui.settle(() => ui.text().includes('workspace_active_scan'))
    assert.equal(writes().length, 2)
    assert.equal(writes()[1].url, '/ipam/workspaces/7/scans/10/targets/11/collect')
    assert.deepEqual(writes()[1].body, { timeout: 1 })
    assert.match(ui.text(), /unknown/)
    assert.equal(ui.button('Collect target #11').disabled, true)
    const source = ui.dom.window.document.querySelector('select')
    await ui.act(async () => {
      source.value = '2'
      source.dispatchEvent(new ui.dom.window.Event('change', { bubbles: true }))
    })
    await ui.click('Collect passive observations')
    await ui.settle(() => ui.button('Open passive #12'))
    assert.deepEqual(writes()[2].body, { source_id: 2, scope_entry_ids: [4], time_range: '7d' })
    await ui.click('Open passive #12')
    await ui.settle(() => ui.text().includes('Completeness: partial'))
    assert.match(ui.text(), /Truncations: 1.*Skipped fields: 2/)
    assert.match(ui.text(), /#4 \(192\.0\.2\.4\/32\)/)
    assert.match(ui.text(), /source #2/)
    ui.setSettings({ sources: sourceSettings.sources, source_ids: [] })
    await ui.click('Refresh assigned sources')
    await ui.settle(() => ui.text().includes('No assigned, enabled Elasticsearch sources'))
    assert.equal(ui.button('Collect passive observations').disabled, true)
    assert.match(ui.text(), /Completeness: partial/)
    assert.equal(writes().length, 3)
    assert.ok(ui.calls.every(call => ['/missions/7', '/missions/7/data-sources', '/ipam'].includes(call.url) ||
      call.url.startsWith('/ipam/workspaces/7/')))
    const search = [...ui.dom.window.document.querySelectorAll('input')].find(input =>
      input.closest('label')?.textContent.includes('Search inventory'))
    await ui.act(async () => {
      Object.getOwnPropertyDescriptor(ui.dom.window.HTMLInputElement.prototype, 'value').set.call(search, 'sensor')
      search.dispatchEvent(new ui.dom.window.Event('input', { bubbles: true }))
    })
    await ui.settle(() => ui.text().includes('Selected entries (0/100)'))
    assert.equal(ui.button('Create scan job').disabled, true)
    assert.equal(writes().length, 3)
  } finally { await ui.close() }
})

test('uncertain writes are not retried, errors and action locks survive read refresh and component remount', async () => {
  const ui = await setup({ failWrite: 'network' })
  try {
    await ui.selectEntry()
    await ui.settle(() => !ui.button('Create scan job').disabled)
    await ui.act(async () => { ui.button('Create scan job').click(); ui.button('Create scan job').click() })
    await ui.settle(() => ui.text().includes('Outcome may be uncertain'))
    await ui.click('Refresh scan history')
    await ui.settle(() => !ui.button('Refresh scan history').disabled)
    assert.match(ui.text(), /Network Error/)
    assert.equal(ui.button('Create scan job').disabled, true)
    await ui.remount()
    await ui.selectEntry()
    assert.match(ui.text(), /Network Error/)
    assert.equal(ui.button('Create scan job').disabled, true)
    assert.equal(ui.calls.filter(call => call.method === 'post').length, 1)
  } finally { await ui.close() }
})

test('pending schema reports unavailable rather than an empty success or Global fallback', async () => {
  const ui = await setup({ unavailable: true })
  try {
    await ui.selectEntry()
    await ui.settle(() => ui.text().includes('HTTP 503: Workspace persistence is not installed'))
    assert.match(ui.text(), /schema migrations may still be pending/)
    assert.doesNotMatch(ui.text(), /No scan history on this page|No passive history on this page/)
    assert.equal(ui.button('Create scan job').disabled, true)
    assert.equal(ui.button('Collect passive observations').disabled, true)
    const count = ui.calls.filter(call => call.url.includes('/workspaces/')).length
    await ui.act(async () => {
      ui.dom.window.dispatchEvent(new ui.dom.window.Event('focus'))
      ui.dom.window.dispatchEvent(new ui.dom.window.Event('online'))
      await new Promise(resolve => setTimeout(resolve, 30))
    })

    assert.equal(ui.calls.filter(call => call.url.includes('/workspaces/')).length, count)
    assert.equal(ui.calls.filter(call => call.method === 'post').length, 0)
  } finally { await ui.close() }
})

test('a failed target collection preserves the server error and cannot repeat after read-only reconciliation', async () => {
  const ui = await setup({ failWrite: 'target' })
  try {
    await ui.selectEntry()
    await ui.settle(() => !ui.button('Create scan job').disabled)
    await ui.click('Create scan job')
    await ui.settle(() => ui.button('Open scan #10'))
    await ui.click('Open scan #10')
    await ui.settle(() => ui.button('Collect target #11'))
    await ui.click('Collect target #11')
    await ui.settle(() => ui.text().includes('HTTP 500: Original write error'))
    await ui.click('Refresh scan results')
    await ui.settle(() => !ui.button('Refresh scan results').disabled)
    assert.equal(ui.button('Collect target #11').disabled, true)
    await ui.click('Collect target #11')
    assert.equal(ui.calls.filter(call => call.url.endsWith('/collect')).length, 1)
    assert.match(ui.text(), /HTTP 500: Original write error/)
  } finally { await ui.close() }
})

test('history pagination sends the explicit cursor and newer navigation returns to the first scoped page', async () => {
  const ui = await setup({ scanPages: true })
  try {
    await ui.settle(() => ui.button('Open scan #10'))
    await ui.click('Older scan history')
    await ui.settle(() => ui.button('Open scan #8'))
    const calls = () => ui.calls.filter(call => call.url === '/ipam/workspaces/7/scans')
    assert.deepEqual(calls().at(-1).params, { limit: 25, before_id: 10 })
    assert.equal(ui.button('Older scan history').disabled, true)
    await ui.click('Newer scan history')
    await ui.settle(() => ui.button('Open scan #10'))
    assert.equal(ui.button('Newer scan history').disabled, true)
    assert.equal(ui.calls.filter(call => call.method === 'post').length, 0)
  } finally { await ui.close() }
})

test('viewers, missing scan permission, and archived workspaces have read-only history and disabled collection', async () => {
  for (const options of [{ actor: {} }, { workspace: { ...mission, can_edit: false } },
    { workspace: { ...mission, archived_at: '2026-12-17' } }]) {
    const ui = await setup(options)
    try {
      assert.match(ui.text(), /Collection requires discovery scan permission/)
      assert.equal(ui.dom.window.document.querySelector('input[type="checkbox"]').disabled, true)
      assert.equal(ui.button('Create scan job').disabled, true)
      assert.equal(ui.button('Collect passive observations').disabled, true)
      assert.equal(ui.calls.filter(call => call.url.endsWith('/data-sources')).length, 0)
      assert.ok(ui.calls.some(call => call.url === '/ipam/workspaces/7/scans'))
      assert.ok(ui.calls.some(call => call.url === '/ipam/workspaces/7/discovery/runs'))
      assert.equal(ui.calls.filter(call => call.method === 'post').length, 0)
    } finally { await ui.close() }
  }
})
