const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')

test('grouped inventory renders bounded root and descendant controls', () => {
  const source = `
    import React from 'react'
    import { renderToStaticMarkup } from 'react-dom/server'
    import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
    import Grouped from './src/components/ipam/IPAMGroupedInventory.jsx'
    const client = new QueryClient()
    const params = { sort_by: 'network', sort_order: 'asc', column_filters: '{}', limit: 50, offset: 0 }
    client.setQueryData(['ipam-grouped', params], {
      total_entries: 3, total_groups: 1,
      groups: [{ id: 1, network: '10.0.0.0/24', network_location: 'A', device_type: 'Router', child_count: 2, interface_count: 1 }],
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
    'Select root rows on this page', 'Fill empty fields only', 'not a shared snapshot']) {
    assert.ok(bundled.exports.includes(text), text)
  }
})
