const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')

function render(source) {
  const result = esbuild.buildSync({
    stdin: { contents: source, resolveDir: path.resolve(__dirname, '../../..'), loader: 'jsx' },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external', jsx: 'automatic',
    write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })
  const bundled = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundled, bundled.exports)
  return bundled.exports
}

test('subnet pagination is outside navigation buttons and remains available on an empty later page', () => {
  const markup = render(`
    import React from 'react'
    import { renderToStaticMarkup } from 'react-dom/server'
    import Detail from './src/components/ipam/IPAMLocationDetail.jsx'
    const base = { selectedLocation: 'A', selectedData: { entries: 2 }, selectedDbLocation: null,
      locationOverview: { devCount: 0, subCount: 2, covPct: 0, critCount: 0,
        originCounts: {}, originTotal: 0, dominantOrigin: 'legacy', standaloneCount: 0 },
      isDarkMode: true, subnetPage: 1, subnetTotal: 50, pageSize: 50, onSubnetPageChange() {} }
    const row = id => ({ subnet: { id, network: '10.0.' + id + '.0/24' }, childCount: 0, coveredCount: 0, covPct: 0 })
    module.exports = [
      renderToStaticMarkup(React.createElement(Detail, { ...base, subnetTotal: 100, subnetDetails: [row(1), row(2)] })),
      renderToStaticMarkup(React.createElement(Detail, { ...base, subnetDetails: [] })),
    ]
  `)
  let depth = 0
  for (const tag of markup[0].matchAll(/<\/?button\b[^>]*>/g)) {
    if (tag[0].startsWith('</')) depth--
    else { assert.equal(depth, 0, 'buttons must not be nested'); depth++ }
  }
  assert.equal(depth, 0)
  assert.equal((markup[0].match(/Previous subnets/g) || []).length, 1)
  assert.match(markup[1], />Previous subnets<\/button>/)
})

test('subnet drilldown exposes all-matching and page-only selection', () => {
  const markup = render(`
    import React from 'react'
    import { renderToStaticMarkup } from 'react-dom/server'
    import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
    import { ThemeProvider } from './src/contexts/ThemeContext.jsx'
    import Subnet from './src/components/ipam/IPAMSubnetView.jsx'
    const client = new QueryClient({ defaultOptions: { queries: { retryOnMount: false } } })
    const key = ['ipam', 'explorer', 'subnet', 1, '10.0.0.0/24', 'A', '10', '', 'network', 'asc', 0, 0, 0, 0]
    client.setQueryData(key, {
      entries: [{ id: 2, network: '10.0.0.1' }], total: 70, interface_total: 0, interfaces: [],
      overview: { total: 70, covered: 0, types: {}, os: {}, types_total: 0, os_total: 0 },
    })
    const component = subnet => renderToStaticMarkup(React.createElement(QueryClientProvider, { client },
      React.createElement(ThemeProvider, null, React.createElement(Subnet, {
        location: 'A', subnet, onNavigate() {}, onEditEntry() {},
      }))))
    const valid = component({ id: 1, network: '10.0.0.0/24', subnet_version: '10' })
    const missing = component({ id: 1, network: '10.0.0.0/24' })
    client.getQueryCache().find({ queryKey: key }).setState({
      status: 'error', fetchStatus: 'idle', data: undefined,
      error: { response: { status: 409 } }, errorUpdatedAt: Date.now(),
    })
    const conflict = component({ id: 1, network: '10.0.0.0/24', subnet_version: '10' })
    module.exports = [valid, missing, conflict]
  `)
  assert.match(markup[0], /Add all matching devices to selection/)
  assert.match(markup[0], /Select devices on this page/)
  assert.match(markup[1], /Subnet changed or was deleted/)
  assert.doesNotMatch(markup[1], /Add all matching devices to selection/)
  assert.match(markup[2], /Return to the dashboard and reopen it/)
  assert.doesNotMatch(markup[2], /Add all matching devices to selection/)
})
