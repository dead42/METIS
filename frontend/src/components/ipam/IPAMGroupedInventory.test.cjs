const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

test('grouped inventory renders bounded root and descendant controls', () => {
  const source = `
    import React from 'react'
    import { renderToStaticMarkup } from 'react-dom/server'
    import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
    import Grouped from './src/components/ipam/IPAMGroupedInventory.jsx'
    const client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity } } })
    const params = { sort_by: 'network', sort_order: 'asc', column_filters: '{}', limit: 50, offset: 0 }
    client.setQueryData(['ipam-grouped', params], {
      total_entries: 4, total_groups: 2,
      groups: [
        { id: 1, network: '10.0.0.0/24', network_location: 'A', device_type: 'Router', child_count: 2, interface_count: 1 },
        { id: 2, network: '10.0.0.5', network_location: 'A', origin_mission_id: 7, device_type: 'Router', child_count: 0, interface_count: 0 },
      ],
    })

    module.exports = renderToStaticMarkup(React.createElement(QueryClientProvider, { client },
      React.createElement(Grouped, { active: true, user: { is_admin: true }, onOpenEntry() {} })))
  `
  const result = esbuild.buildSync({
    stdin: { contents: source, resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx' },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  for (const text of ['10.0.0.0/24', 'Hosts (2)', 'Interfaces (1)',
    'Select all entries on this page, including grouped children', 'Fill empty fields only', 'not a shared snapshot', 'Mission #7']) {
    assert.ok(bundled.exports.includes(text), text)
  }
  const document = new JSDOM(bundled.exports).window.document
  const missionRow = [...document.querySelectorAll('tr')].find(row => row.textContent.includes('Mission #7'))
  assert.equal(missionRow.querySelector('a').getAttribute('href'), '/ipam?ipam_entry=2&mission=7')
  assert.ok([...missionRow.querySelectorAll('a')].some(item => item.textContent === 'Open workspace'))
  assert.ok([...missionRow.querySelectorAll('button')].some(item => item.textContent === 'Open Global details'))
  assert.ok([...missionRow.querySelectorAll('button')].some(item => item.textContent === 'Delete' && !item.disabled))
  assert.ok(missionRow.textContent.includes('Interfaces (0)'))
  assert.match(document.body.textContent, /Export includes accessible origins/)
  assert.equal([...document.querySelectorAll('button')].find(button => button.textContent === 'Export matching entries to Excel').disabled, false)
})

test('workspace-origin rows expose read-only Global details without opening the workspace', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/ipam' })
  const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const result = await esbuild.build({
    stdin: { contents: `import Grouped from './src/components/ipam/IPAMGroupedInventory.jsx'
      import api from './src/api/client.js'; module.exports = { Grouped, api }`,
    resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx' },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  bundled.exports.api.defaults.adapter = async config => ({
    data: config.url === '/ipam/inventory/42'
      ? { id: 42, network: '192.0.2.42', description: 'Globally readable' }
      : config.params.ids_after !== undefined ? { ids: [42], ids_until: 42 }
        : { total_entries: 1, total_groups: 1, groups: [
          { id: 42, network: '192.0.2.42', origin_mission_id: 7, child_count: 0, interface_count: 0 },
        ] },
    status: 200, statusText: 'OK', headers: {}, config,
  })
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity, staleTime: Infinity } } })
  client.setQueryData(['ipam-grouped', { sort_by: 'network', sort_order: 'asc', column_filters: '{}', limit: 50, offset: 0 }],
    { total_entries: 1, total_groups: 1, groups: [
      { id: 42, network: '192.0.2.42', origin_mission_id: 7, child_count: 0, interface_count: 0 },
    ] })
  const root = createRoot(dom.window.document.getElementById('root'))
  try {
    await act(async () => {
      root.render(h(QueryClientProvider, { client },
        h(bundled.exports.Grouped, { active: true, user: { is_admin: false }, onOpenEntry() { throw new Error('opened edit panel') } })))
      await new Promise(resolve => setTimeout(resolve, 30))
    })
    const button = [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === 'Open Global details')
    assert.ok(button)
    await act(async () => { button.click(); await new Promise(resolve => setTimeout(resolve, 20)) })
    const dialog = dom.window.document.querySelector('[aria-label="Global IPAM entry details"]')
    assert.ok(dialog)
    assert.match(dialog.textContent, /Mission #7/)
    assert.match(dialog.textContent, /Globally readable/)
    assert.match(dialog.textContent, /Read-only/)
  } finally {
    await act(async () => root.unmount())
    client.clear()
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
    global.IS_REACT_ACT_ENVIRONMENT = previous.act
  }
})

test('grouped selection and cross-origin bulk updates preserve unconfirmed IDs', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/ipam' })
  const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const result = await esbuild.build({
    stdin: { contents: `import Grouped from './src/components/ipam/IPAMGroupedInventory.jsx'
      import api from './src/api/client.js'; module.exports = { Grouped, api }`,
    resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx' },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })

  const testBulkUpdate = async () => {
    const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/ipam' })
    const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT,
      storage: Object.getOwnPropertyDescriptor(global, 'localStorage') }
    global.window = dom.window
    global.document = dom.window.document
    Object.defineProperty(global, 'localStorage', { configurable: true, writable: true, value: dom.window.localStorage })
    global.IS_REACT_ACT_ENVIRONMENT = true
    const React = require('react')
    const { act, createElement: h } = React
    const { createRoot } = require('react-dom/client')
    const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
    const result = await esbuild.build({
      stdin: { contents: `import Grouped from './src/components/ipam/IPAMGroupedInventory.jsx'
        import { ConfirmDialogProvider } from './src/hooks/useConfirm.jsx'
        import { ThemeProvider } from './src/contexts/ThemeContext.jsx'
        import api from './src/api/client.js'
        module.exports = { Grouped, ConfirmDialogProvider, ThemeProvider, api }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx' },
      bundle: true, platform: 'node', format: 'cjs', packages: 'external', jsx: 'automatic',
      write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
    })
    const bundled = { exports: {} }
    new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
    const { Grouped, ConfirmDialogProvider, ThemeProvider, api } = bundled.exports
    const calls = []
    api.defaults.adapter = async config => {
      let data
      if (config.method === 'delete') {
        throw Object.assign(new Error('Forbidden'), { response: { data: { detail: 'Workspace is read-only' } } })
      } else if (config.method === 'post') {
        if (config.url === '/ipam/bulk-delete') {
          throw Object.assign(new Error('Conflict'), { response: { data: { detail: 'Selection changed' } } })
        }
        calls.push(JSON.parse(config.data))
        data = { success: [1], skipped: [2], failed: [{ id: 3, error: 'Update failed' }] }
      } else if (config.params.ids_after !== undefined) data = { ids: [1, 2, 3], ids_until: 3 }
      else data = { total_entries: 3, total_groups: 3, groups: [
        { id: 1, network: '192.0.2.1', child_count: 0 },
        { id: 2, network: '192.0.2.2', child_count: 0, origin_mission_id: 7 },
        { id: 3, network: '192.0.2.3', child_count: 0, origin_mission_id: 8 },
      ] }
      return { data, status: 200, statusText: 'OK', headers: {}, config }
    }
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } })
    const root = createRoot(dom.window.document.getElementById('root'))
    function Wrapper({ isAdmin = true }) {
      const [selected, setSelected] = React.useState(new Set([1, 2, 3]))
      return h(ThemeProvider, null, h(QueryClientProvider, { client },
        h(Grouped, { active: true, user: { is_admin: isAdmin }, selected, onSelectionChange: setSelected, onOpenEntry() {} }),
        h(ConfirmDialogProvider)))
    }
    const text = () => dom.window.document.body.textContent
    const button = name => [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === name)
    async function settle(predicate) {
      for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
      assert.ok(predicate(), text())
    }
    try {
      await act(async () => root.render(h(Wrapper)))
      await settle(() => text().includes('192.0.2.1'))
      const value = () => dom.window.document.querySelector('[aria-label="Bulk edit value"]')
      const changeInput = async (element, value, type) => act(async () => {
        Object.getOwnPropertyDescriptor(type.prototype, 'value').set.call(element, value)
        element.dispatchEvent(new dom.window.Event(type === dom.window.HTMLSelectElement ? 'change' : 'input', { bubbles: true }))
      })
      await changeInput(value(), 'checked', dom.window.HTMLInputElement)
      await changeInput(dom.window.document.querySelector('[aria-label="Bulk edit field"]'), 'vlan', dom.window.HTMLSelectElement)
      await changeInput(value(), '4095', dom.window.HTMLInputElement)
      await act(async () => button('Update selected').click())
      assert.match(text(), /VLAN must be between 1 and 4094/)
      assert.equal(calls.length, 0)
      await changeInput(value(), '12', dom.window.HTMLInputElement)
      await act(async () => [...dom.window.document.querySelectorAll('label')]
        .find(label => label.textContent.includes('Fill empty fields only')).querySelector('input').click())
      await act(async () => button('Update selected').click())
      assert.match(text(), /including off-page and workspace-origin selections/)
      await act(async () => button('Update').click())
      await settle(() => text().includes('1 entries updated; 1 skipped'))
      assert.deepEqual(calls[0], { updates: [1, 2, 3].map(id =>
        ({ id, changes: { description: 'checked', vlan: 12 } })), fill_empty_only: true })
      assert.match(text(), /2 selected across pages/)
      assert.match(text(), /failed, skipped and unprocessed entries remain selected/)
      await act(async () => button('Delete selected').click())
      const dialog = dom.window.document.querySelector('[role="dialog"]')
      await act(async () => [...dialog.querySelectorAll('button')].find(item => item.textContent === 'Delete').click())
      await settle(() => text().includes('Selection changed'))
      assert.match(text(), /2 selected across pages/)
      const workspaceRow = [...dom.window.document.querySelectorAll('tr')].find(row => row.textContent.includes('192.0.2.2'))
      await act(async () => [...workspaceRow.querySelectorAll('button')].find(item => item.textContent === 'Delete').click())
      assert.match(text(), /Delete 192.0.2.2 \(Mission #7\)/)
      const rowDialog = dom.window.document.querySelector('[role="dialog"]')
      await act(async () => [...rowDialog.querySelectorAll('button')].find(item => item.textContent === 'Delete').click())
      await settle(() => text().includes('Workspace is read-only'))
      assert.match(text(), /2 selected across pages/)
      await act(async () => root.render(h(Wrapper, { isAdmin: false })))
      assert.equal(button('Delete selected'), undefined)
    } finally {
      await act(async () => root.unmount())
      client.clear()
      dom.window.close()
      global.window = previous.window
      global.document = previous.document
      if (previous.storage) Object.defineProperty(global, 'localStorage', previous.storage)
      else delete global.localStorage
      global.IS_REACT_ACT_ENVIRONMENT = previous.act
    }
  }
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  const calls = []
  bundled.exports.api.defaults.adapter = async config => {
    calls.push(config.params)
    const params = config.params
    let data
    if (params.ids_after !== undefined) {
      const all = params.group_ids ? Array.from({ length: 201 }, (_, i) => i + 1) : [999]
      const until = params.ids_until ?? all.at(-1)
      data = { ids: all.filter(id => id > params.ids_after && id <= until).slice(0, 200), ids_until: until }
    } else data = { total_entries: 202, total_groups: 1,
      groups: [{ id: 1, network: '10.0.0.0/24', child_count: 200, interface_count: 0 }] }
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } })
  const root = createRoot(dom.window.document.getElementById('root'))
  const pageCheckbox = () => dom.window.document.querySelector('input[aria-label="Select all entries on this page, including grouped children"]')
  const text = () => dom.window.document.body.textContent
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    assert.ok(predicate(), text())
  }
  try {
    await act(async () => root.render(h(QueryClientProvider, { client },
      h(bundled.exports.Grouped, { active: true, user: { is_admin: true }, onOpenEntry() {} }))))
    await settle(() => pageCheckbox() && !pageCheckbox().disabled)
    assert.equal(calls.filter(params => params.group_ids).length, 2)
    await act(async () => [...dom.window.document.querySelectorAll('button')]
      .find(button => button.textContent === 'Add all matching to selection').click())
    await settle(() => text().includes('1 selected across pages'))
    await act(async () => pageCheckbox().click())
    assert.match(text(), /202 selected across pages/)
    await act(async () => pageCheckbox().click())
    assert.match(text(), /1 selected across pages/)
  } finally {
    await act(async () => root.unmount())
    client.clear()
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
    global.IS_REACT_ACT_ENVIRONMENT = previous.act
  }
  await testBulkUpdate()
})

test('grouped export downloads matching filters and is unavailable while pending', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/ipam' })
  const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const result = await esbuild.build({
    stdin: { contents: `import Grouped from './src/components/ipam/IPAMGroupedInventory.jsx'
      import api from './src/api/client.js'; module.exports = { Grouped, api }`,
    resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx' },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  let release
  const pending = new Promise(resolve => { release = resolve })
  const calls = []
  bundled.exports.api.defaults.adapter = async config => {
    if (config.url === '/ipam/inventory/grouped/export') {
      calls.push(config)
      await pending
      return { data: new Blob(['workbook']), status: 200, headers: {}, config }
    }
    return { data: { total_entries: 0, total_groups: 0, groups: [] }, status: 200, headers: {}, config }
  }
  const downloads = []
  dom.window.URL.createObjectURL = blob => { downloads.push(blob); return 'blob:export' }
  dom.window.URL.revokeObjectURL = url => downloads.push(url)
  dom.window.HTMLAnchorElement.prototype.click = function () { downloads.push(this.download) }
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } })
  const root = createRoot(dom.window.document.getElementById('root'))
  const render = (active, search, debouncedSearch) => h(QueryClientProvider, { client },
    h(bundled.exports.Grouped, { active, user: { is_admin: false },
      filters: { search, network_location: 'A' }, debouncedSearch, onOpenEntry() {} }))
  const button = () => [...dom.window.document.querySelectorAll('button')]
    .find(item => item.textContent === 'Export matching entries to Excel')
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    assert.ok(predicate())
  }
  try {
    await act(async () => root.render(render(true, 'host', 'host')))
    await settle(() => button() && !button().disabled)
    await act(async () => button().click())
    assert.equal(button().disabled, true)
    assert.deepEqual(calls[0].params, { search: 'host', network_location: 'A',
      sort_by: 'network', sort_order: 'asc', column_filters: '{}' })
    assert.equal(calls[0].responseType, 'blob')
    await act(async () => release())
    await settle(() => downloads.length === 3)
    assert.equal(downloads[1], 'ipam_export.xlsx')
    assert.equal(downloads[2], 'blob:export')
    await act(async () => root.render(render(true, 'host more', 'host')))
    assert.equal(button().disabled, true)
    await act(async () => root.render(render(false, 'host', 'host')))
    assert.equal(button().disabled, true)
  } finally {
    release()
    await act(async () => root.unmount())
    client.clear()
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
    global.IS_REACT_ACT_ENVIRONMENT = previous.act
  }
})

test('workspace interfaces use persisted-origin authorization and preserve failed edits', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/ipam' })
  const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
  const result = await esbuild.build({
    stdin: { contents: `import Grouped from './src/components/ipam/IPAMGroupedInventory.jsx'
      import api from './src/api/client.js'; module.exports = { Grouped, api }`,
    resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx' },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  const writes = []
  bundled.exports.api.defaults.adapter = async config => {
    let data
    if (config.method === 'put') {
      writes.push({ url: config.url, body: JSON.parse(config.data) })
      throw Object.assign(new Error('Forbidden'), { response: { data: { detail: 'Workspace is read-only' } } })
    }
    if (config.params?.list_interfaces) {
      data = { total: 2, interfaces: [{ id: -10, parent_entry_id: 5, interface_name: 'eth0',
        vlan: 42, description: 'old', child_count: 0 }, { id: 20, parent_entry_id: 5,
        interface_name: 'eth1', vlan: 30, child_count: 0 }] }
    } else data = { total_entries: 1, total_groups: 1, groups: [
      { id: 5, network: '192.0.2.1', device_type: 'Router', origin_mission_id: 7, interface_count: 2, child_count: 0 },
    ] }
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } })
  const root = createRoot(dom.window.document.getElementById('root'))
  const text = () => dom.window.document.body.textContent
  const button = name => [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === name)
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 10)))
    assert.ok(predicate(), text())
  }
  const change = async (label, value) => act(async () => {
    const input = dom.window.document.querySelector(`[aria-label="${label}"]`)
    Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value').set.call(input, value)
    input.dispatchEvent(new dom.window.Event('input', { bubbles: true }))
  })
  try {
    await act(async () => root.render(h(QueryClientProvider, { client },
      h(bundled.exports.Grouped, { active: true, user: { is_admin: false }, onOpenEntry() {} }))))
    await settle(() => button('Interfaces (2)'))
    await act(async () => button('Interfaces (2)').click())
    await settle(() => button('Edit interface'))
    await act(async () => button('Edit interface').click())
    assert.equal(dom.window.document.querySelector('[aria-label="sub_interface"]'), null)
    await change('vlan', '')
    await act(async () => button('Save interface').click())
    await settle(() => text().includes('Workspace is read-only'))
    assert.deepEqual(writes[0], { url: '/ipam/interfaces/-10', body: { vlan: null } })
    await change('vlan', '42')
    await change('description', '')
    await act(async () => button('Save interface').click())
    await settle(() => text().includes('Workspace is read-only'))
    assert.equal(writes[1].url, '/ipam/interfaces/-10')
    assert.equal(writes[1].body.description, '')
    assert.equal('vlan' in writes[1].body, false)
    assert.equal('sub_interface' in writes[1].body, false)
    assert.ok(button('Save interface'))
    await act(async () => button('Cancel').click())
    await act(async () => [...dom.window.document.querySelectorAll('button')]
      .filter(item => item.textContent === 'Edit interface')[1].click())
    assert.ok(dom.window.document.querySelector('[aria-label="sub_interface"]'))
    await change('vlan', '')
    await act(async () => button('Save interface').click())
    await settle(() => writes.length === 3)
    assert.deepEqual(writes[2], { url: '/ipam/interfaces/20', body: { vlan: null } })
    await act(async () => dom.window.document.querySelector('[aria-label="Edit description for 192.0.2.1"]').click())
    await change('Edit description', 'case update')
    await act(async () => dom.window.document.querySelector('[aria-label="Edit description"]').dispatchEvent(
      new dom.window.FocusEvent('focusout', { bubbles: true })))
    await settle(() => writes.length === 4)
    assert.deepEqual(writes[3], { url: '/ipam/5', body: { description: 'case update' } })
    assert.match(text(), /Workspace is read-only/)
  } finally {
    await act(async () => root.unmount())
    client.clear()
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
    global.IS_REACT_ACT_ENVIRONMENT = previous.act
  }
})
