const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const esbuild = require('esbuild')
const React = require('react')
const { renderToStaticMarkup } = require('react-dom/server')

test('Global renders existing IPAM tools while mission routes remain separate', () => {
  const source = fs.readFileSync(require.resolve('./IPAM.jsx'), 'utf8')
  const start = source.indexOf('export default function IPAM()')
  const end = source.indexOf('\nfunction GlobalIPAM()', start)
  assert.ok(start >= 0 && end > start)
  const wrapper = source.slice(start, end).replace('export default function', 'function')
  const code = esbuild.transformSync(`${wrapper}\nreturn IPAM`, { loader: 'jsx' }).code
  let missionId = null
  let search = ''
  const component = label => props => React.createElement('span', null, `${label}:${props.missionId ?? ''}`)
  const IPAM = new Function('React', 'useMissionId', 'useSearchParams', 'MissionIPAM',
    'MissionInventoryLink', 'IPAMWorkspaceInventory', 'GlobalIPAM', 'useAuth', code)(
    React, () => missionId, () => [new URLSearchParams(search)],
    component('assets'), component('back'), component('inventory'), component('global-tools'), () => ({ user: null }))

  const render = () => renderToStaticMarkup(React.createElement(IPAM))
  assert.match(render(), /global-tools/)
  assert.doesNotMatch(render(), /inventory:/)
  missionId = '7'
  assert.match(render(), /assets:/)
  assert.match(render(), /inventory:7/)
  assert.doesNotMatch(render(), /global-tools/)
  search = '?inventory=1'
  assert.match(render(), /read-only from this mission/)
  assert.match(render(), /inventory:/)
  assert.doesNotMatch(render(), /global-tools/)
})

test('a failed apply surfaces partial commits, refreshes inventory, and prevents blind retry', async () => {
  const source = fs.readFileSync(require.resolve('./IPAM.jsx'), 'utf8')
  const start = source.indexOf('  const applyImport = async () => {')
  const end = source.indexOf('\n  const validateIP =', start)
  assert.ok(start >= 0 && end > start)
  const code = esbuild.transformSync(`${source.slice(start, end)}\nreturn applyImport`, { loader: 'jsx' }).code
  const response = { detail: 'Entry changes committed; interface commit is unknown.', entry_commit_status: 'committed' }
  const invalidated = []
  let result, file, message
  const apply = new Function(
    'lastUploadedFile', 'savedImportLocation', 'applyingImport', 'setApplyingImport',
    'importIPAMExcel', 'importMode', 'queryClient', 'setImportResult', 'setLastUploadedFile', 'toast', code,
  )(
    {}, 'Lab', false, () => {}, async () => { throw { message: 'Request failed', response: { data: response } } },
    'upsert', { invalidateQueries: ({ queryKey }) => invalidated.push(queryKey[0]) },
    value => { result = value }, value => { file = value }, { error: value => { message = value } },
  )
  await apply()
  assert.equal(result.mode, 'error')
  assert.equal(result.entry_commit_status, 'committed')
  assert.match(result.detail, /Entry changes committed.*Inspect inventory before retrying/)
  assert.equal(message, result.detail)
  assert.equal(file, null)
  assert.deepEqual(invalidated, ['ipam', 'ipam-grouped', 'networkLocations'])
})

test('interface failures after the preview limit remain available after apply', () => {
  const source = fs.readFileSync(require.resolve('./IPAM.jsx'), 'utf8').replace(/\r\n/g, '\n')
  const start = source.indexOf('          {/* Interface Preview (Sheet 2) */}')
  const end = source.indexOf('\n        </div>\n      )}', start)
  assert.ok(start >= 0 && end > start)
  const code = esbuild.transformSync(`function render(importResult) { return <>${source.slice(start, end)}</> }\nreturn render`,
    { loader: 'jsx' }).code
  const render = new Function('React', code)(React)
  const rows = Array.from({ length: 31 }, (_, i) => ({
    parent_network: '192.0.2.1', interface_name: `eth${i}`, parent_matched: i !== 30,
    source_row: i + 4, sub_interface: i === 30 ? '.100' : null,
    parent_error: i === 30 ? 'Interface could not be imported' : null,
  }))
  const html = renderToStaticMarkup(render({ mode: 'apply', interface_preview: rows }))
  assert.match(html, /Show additional interface errors/)
  assert.match(html, /Sheet row 34:.*eth30\.100.*Interface could not be imported/)
  assert.doesNotMatch(html, /will still be imported/)
})
