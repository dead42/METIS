const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')
const { JSDOM } = require('jsdom')

async function setup({ revision = '9007199254740993' } = {}) {
  const dom = new JSDOM('<div id="root"></div>', { url: 'https://metis.test/' })
  const previous = { window: global.window, document: global.document, act: global.IS_REACT_ACT_ENVIRONMENT }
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
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  const { Sources, api } = bundled.exports
  const saved = { 10: [1], 20: [] }
  const revisions = { 10: revision, 20: '7' }
  const puts = []
  api.defaults.adapter = async config => {
    const id = Number(config.url.match(/missions\/(\d+)\//)[1])
    let data
    if (config.method === 'put') {
      const body = JSON.parse(config.data)
      puts.push({ id, body })
      if (body.expected_revision !== revisions[id]) {
        throw Object.assign(new Error('Stale revision'), { response: { status: 409 }, config })
      }
      saved[id] = [...body.source_ids]
      revisions[id] = String(BigInt(revisions[id]) + 1n)
      data = { source_ids: saved[id], revision: revisions[id] }
    } else data = {
      source_ids: saved[id], revision: revisions[id],
      sources: [1, 2].map(sourceId => ({ id: sourceId, name: `Source ${sourceId}`, source_type: 'elasticsearch', enabled: true })),
    }
    return { data, status: 200, statusText: 'OK', headers: {}, config }
  }
  const root = createRoot(dom.window.document.getElementById('root'))
  const text = () => dom.window.document.body.textContent
  const button = name => [...dom.window.document.querySelectorAll('button')].find(item => item.textContent === name)
  const check = id => [...dom.window.document.querySelectorAll('label')].find(item => item.textContent.includes(`Source ${id}`))?.querySelector('input')
  const render = id => act(async () => root.render(h(Sources, { key: id, missionId: id, userId: 1, canEdit: true })))
  const click = name => act(async () => button(name).click())
  const toggle = id => act(async () => check(id).click())
  async function settle(predicate) {
    for (let i = 0; i < 80 && !predicate(); i++) await act(async () => new Promise(resolve => setTimeout(resolve, 5)))
    assert.ok(predicate(), text())
  }
  await render(10)
  await settle(() => check(1) || text().includes('Could not load'))
  return {
    puts, revisions, text, button, check, render, click, toggle, settle,
    async close() {
      await act(async () => root.unmount())
      dom.window.close()
      global.window = previous.window
      global.document = previous.document
      global.IS_REACT_ACT_ENVIRONMENT = previous.act
    },
  }
}

test('source saves retain exact revision strings and use each successful PUT revision as the next baseline', async () => {
  const ui = await setup()
  try {
    await ui.toggle(2)
    await ui.click('Save data sources')
    await ui.settle(() => ui.puts.length === 1 && !ui.text().includes('Saving…'))
    assert.deepEqual(ui.puts[0].body, { source_ids: [1, 2], expected_source_ids: [1], expected_revision: '9007199254740993' })
    assert.ok(ui.check(1) && ui.check(2), 'PUT responses without a catalog must retain the loaded sources')
    await ui.toggle(1)
    await ui.click('Save data sources')
    await ui.settle(() => ui.puts.length === 2 && !ui.text().includes('Saving…'))
    assert.deepEqual(ui.puts[1].body, { source_ids: [2], expected_source_ids: [1, 2], expected_revision: '9007199254740994' })
  } finally { await ui.close() }
})

test('stale-revision 409 retains the draft across navigation and reload rebases it before an explicit save', async () => {
  const ui = await setup()
  try {
    await ui.toggle(2)
    ui.revisions[10] = '9007199254740994'
    await ui.click('Save data sources')
    await ui.settle(() => ui.text().includes('revision is stale'))
    assert.equal(ui.check(2).checked, true)
    assert.equal(ui.button('Save data sources').disabled, true)
    await ui.render(20)
    await ui.settle(() => ui.check(1))
    await ui.render(10)
    await ui.settle(() => ui.text().includes('revision is stale'))
    assert.equal(ui.check(2).checked, true)
    await ui.click('Reload latest selection')
    await ui.settle(() => ui.text().includes('Latest selection loaded'))
    assert.equal(ui.check(2).checked, true)
    assert.equal(ui.puts.length, 1)
    await ui.click('Save data sources')
    await ui.settle(() => ui.puts.length === 2 && !ui.text().includes('Saving…'))
    assert.equal(ui.puts[1].body.expected_revision, '9007199254740994')
    assert.deepEqual(ui.puts[1].body.expected_source_ids, [1])
    assert.deepEqual(ui.puts[1].body.source_ids, [1, 2])
  } finally { await ui.close() }
})

test('draft navigation detects revision-only changes even when saved source IDs are unchanged', async () => {
  const ui = await setup()
  try {
    await ui.toggle(2)
    await ui.render(20)
    await ui.settle(() => ui.check(1))
    ui.revisions[10] = '9007199254740994'
    await ui.render(10)
    await ui.settle(() => ui.text().includes('revision is stale'))
    assert.equal(ui.check(2).checked, true)
    assert.equal(ui.button('Save data sources').disabled, true)
    assert.equal(ui.puts.length, 0)
    await ui.click('Discard changes')
    await ui.settle(() => ui.check(1) && !ui.text().includes('revision is stale'))
    assert.equal(ui.check(2).checked, false)
    await ui.toggle(2)
    await ui.click('Save data sources')
    await ui.settle(() => ui.puts.length === 1 && !ui.text().includes('Saving…'))
    assert.equal(ui.puts[0].body.expected_revision, '9007199254740994')
  } finally { await ui.close() }
})

test('missing or non-string loaded revisions fail closed instead of submitting an unversioned save', async () => {
  for (const revision of ['', 123]) {
    const ui = await setup({ revision })
    try {
      assert.match(ui.text(), /Could not load workspace data sources/)
      assert.equal(ui.button('Save data sources'), undefined)
      assert.equal(ui.puts.length, 0)
    } finally { await ui.close() }
  }
})
