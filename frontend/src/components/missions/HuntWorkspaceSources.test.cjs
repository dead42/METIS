const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

test('workspace source selection preserves drafts, enforces rights, and isolates delayed saves', async () => {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/' })
  const previous = { window: global.window, document: global.document }
  global.window = dom.window
  global.document = dom.window.document
  global.IS_REACT_ACT_ENVIRONMENT = true
  const React = require('react')
  const { act, createElement: h } = React
  const { createRoot } = require('react-dom/client')
  const result = await esbuild.build({
    stdin: {
      contents: `import Sources from './src/components/missions/HuntWorkspaceSources.jsx'
        import api from './src/api/client.js'
        module.exports = { Sources, api }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    jsx: 'automatic', write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })

  await (async () => {
    const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/' })
    const previous = { window: global.window, document: global.document }
    global.window = dom.window
    global.document = dom.window.document
    global.IS_REACT_ACT_ENVIRONMENT = true
    const React = require('react')
    const { act, createElement: h } = React
    const { createRoot } = require('react-dom/client')
    const { MemoryRouter, Routes, Route } = require('react-router-dom')
    const { QueryClient, QueryClientProvider } = require('@tanstack/react-query')
    const result = await esbuild.build({
      stdin: {
        contents: `import Workspace from './src/components/missions/MissionWorkspace.jsx'
          import api from './src/api/client.js'
          module.exports = { Workspace, api }`,
        resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx',
      },
      bundle: true, platform: 'node', format: 'cjs', packages: 'external',
      jsx: 'automatic', write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
      plugins: [{
        name: 'auth-stub',
        setup(build) {
          build.onResolve({ filter: /contexts\/AuthContext$/ }, () => ({ path: 'auth', namespace: 'stub' }))
          build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
            contents: 'export const useAuth = () => ({ user: { id: 1 } })',
          }))
        },
      }],
    })
    const bundled = { exports: {} }
    new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
    const { Workspace, api } = bundled.exports
    const requests = []
    api.defaults.adapter = async (config) => {
      requests.push(config.url)
      return { data: { source_ids: [], sources: [], revision: '1' }, status: 200, statusText: 'OK', headers: {}, config }
    }
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity, gcTime: Infinity } } })
    const base = { name: 'Test', kind: 'threat_hunt', owner_id: 2, visibility: 'shared',
      workspace_hunt_id: 7, can_edit: false, investigations: [], hunts: [], assets: [], observations: [], member_ids: [] }
    const cases = [
      { ...base },
      { ...base, workspace_hunt_id: null },
      { ...base, visibility: 'restricted' },
      { ...base, archived_at: '2026-01-01' },
    ]
    cases.forEach((mission, index) => client.setQueryData(['mission', String(index + 1)], { ...mission, id: index + 1 }))
    const root = createRoot(dom.window.document.getElementById('root'))
    try {
      for (let i = 1; i <= cases.length; i++) {
        await act(async () => root.render(h(QueryClientProvider, { client },
          h(MemoryRouter, { key: i, initialEntries: [`/missions/${i}`] },
            h(Routes, null, h(Route, { path: '/missions/:missionId', element: h(Workspace) }))))))
        await act(async () => new Promise((resolve) => setTimeout(resolve, 10)))
        assert.equal(dom.window.document.body.textContent.includes('Workspace data sources'), i === 1)
      }
      assert.deepEqual(requests, ['/missions/1/data-sources'])
    } finally {
      await act(async () => root.unmount())
      client.clear()
      dom.window.close()
      global.window = previous.window
      global.document = previous.document
    }
  })()
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  const { Sources, api } = bundled.exports
  const sources = [
    { id: 1, name: 'Alpha', source_type: 'elastic', enabled: true },
    { id: 2, name: 'Beta', source_type: 'postgres', enabled: true },
    { id: 3, name: 'Offline', source_type: 'elastic', enabled: false },
  ]
  const saved = { 10: [1, 3, 99], 20: [2] }
  const revisions = { 10: '100', 20: '200' }
  const puts = []
  let failLoad = true
  let failSave = true
  let conflictSave = false
  let releaseSave
  api.defaults.adapter = async (config) => {
    const id = Number(config.url.match(/missions\/(\d+)\//)[1])
    if (config.method === 'get' && failLoad) { failLoad = false; throw new Error('offline') }
    if (config.method === 'put') {
      const body = JSON.parse(config.data)
      puts.push([id, body])
      if (failSave) { failSave = false; throw new Error('offline') }
      if (conflictSave) {
        conflictSave = false
        const error = new Error('conflict')
        error.response = { status: 409 }
        throw error
      }
      await new Promise((resolve) => { releaseSave = resolve })
      saved[id] = body.source_ids
      revisions[id] = String(BigInt(revisions[id]) + 1n)
    }
    return { data: { source_ids: saved[id], revision: revisions[id], ...(config.method === 'get' ? { sources } : {}) },
      status: 200, statusText: 'OK', headers: {}, config }
  }
  const root = createRoot(dom.window.document.getElementById('root'))
  const render = (id, canEdit = true) => act(async () => root.render(h(Sources, { key: id, missionId: id, canEdit })))
  const text = () => dom.window.document.body.textContent
  const button = (label) => [...dom.window.document.querySelectorAll('button')].find((item) => item.textContent === label)
  const check = (name) => [...dom.window.document.querySelectorAll('label')].find((item) => item.textContent.includes(name)).querySelector('input')
  async function settle(predicate) {
    for (let n = 0; n < 100 && !predicate(); n++) await act(async () => new Promise((resolve) => setTimeout(resolve, 5)))
    assert.ok(predicate(), text())
  }
  try {
    await render(10)
    await settle(() => text().includes('Could not load'))
    await act(async () => button('Retry loading').click())
    await settle(() => text().includes('Alpha'))
    assert.match(text(), /Disabled or unselected sources are unavailable/)
    assert.match(text(), /99/)
    assert.match(text(), /backend rejects nonexistent sources/)
    assert.equal(check('Offline').checked, true)
    await act(async () => check('Offline').click())
    assert.equal(check('Offline').disabled, true)
    await act(async () => check('Beta').click())
    assert.match(text(), /Unsaved changes/)
    assert.equal(button('Save data sources').disabled, true)
    await act(async () => button('Remove missing source #99').click())
    await render(20)
    await settle(() => text().includes('Alpha'))
    assert.equal(check('Beta').checked, true)
    await render(10)
    await settle(() => text().includes('Alpha'))
    assert.equal(check('Beta').checked, true)
    assert.equal(check('Offline').checked, false)
    await act(async () => button('Save data sources').click())
    await settle(() => text().includes('Could not save'))
    assert.deepEqual(puts[0], [10, { source_ids: [1, 2], expected_source_ids: [1, 3, 99], expected_revision: '100' }])
    assert.equal(check('Beta').checked, true)
    await act(async () => button('Save data sources').click())
    await settle(() => Boolean(releaseSave))
    await render(20, false)
    await settle(() => text().includes('Alpha'))
    assert.equal(check('Alpha').disabled, true)
    assert.equal(button('Save data sources'), undefined)
    await act(async () => releaseSave())
    await render(10)
    await settle(() => text().includes('Alpha'))
    assert.equal(check('Beta').checked, true)
    assert.doesNotMatch(text(), /Unsaved changes/)

    await act(async () => check('Alpha').click())
    saved[10] = [1]
    revisions[10] = '102'
    conflictSave = true
    await act(async () => button('Save data sources').click())
    await settle(() => text().includes('saved selection changed'))
    assert.deepEqual(puts[2], [10, { source_ids: [2], expected_source_ids: [1, 2], expected_revision: '101' }])
    assert.equal(check('Alpha').checked, false)
    assert.equal(check('Beta').checked, true)
    assert.equal(button('Save data sources').disabled, true)
    assert.doesNotMatch(text(), /Could not save workspace/)
    await render(20)
    await settle(() => text().includes('Alpha'))
    await render(10)
    await settle(() => text().includes('saved selection changed'))
    assert.equal(check('Beta').checked, true)
    failLoad = true
    await act(async () => button('Reload latest selection').click())
    await settle(() => text().includes('Could not reload'))
    assert.equal(check('Beta').checked, true)
    await act(async () => button('Reload latest selection').click())
    await settle(() => text().includes('Latest selection loaded'))
    assert.match(text(), /Saved source IDs: 1/)
    assert.equal(check('Beta').checked, true)
    assert.equal(check('Alpha').checked, false)
    assert.equal(button('Save data sources').disabled, false)
    releaseSave = null
    await act(async () => button('Save data sources').click())
    await settle(() => puts.length === 4 && Boolean(releaseSave))
    assert.deepEqual(puts[3], [10, { source_ids: [2], expected_source_ids: [1], expected_revision: '102' }])
    await act(async () => releaseSave())
    await settle(() => !text().includes('Saving…'))

    await act(async () => check('Alpha').click())
    await render(20)
    saved[10] = [1, 2]
    revisions[10] = '104'
    await render(10)
    await settle(() => text().includes('saved selection changed'))
    assert.equal(button('Save data sources').disabled, true)
    await act(async () => button('Discard changes').click())
    await settle(() => text().includes('Alpha') && !text().includes('saved selection changed'))
    assert.equal(check('Alpha').checked, true)
    assert.equal(check('Beta').checked, true)
  } finally {
    await act(async () => root.unmount())
    dom.window.close()
    global.window = previous.window
    global.document = previous.document
  }
})
