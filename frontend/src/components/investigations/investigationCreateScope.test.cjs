const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const esbuild = require('esbuild')

test('investigation creation sends selected hunt context, not legacy mission origin', async () => {
  const result = await esbuild.build({
    stdin: {
      contents: `import api, { createInvestigation } from './src/api/client.js'
        import { creationWorkspaceId } from './src/components/investigations/investigationCreateScope.js'
        module.exports = { api, createInvestigation, creationWorkspaceId }`,
      resolveDir: path.resolve(__dirname, '../../..'), loader: 'js',
    },
    bundle: true, platform: 'node', format: 'cjs', packages: 'external',
    write: false, define: { 'import.meta.env.DEV': 'false' }, logLevel: 'silent',
  })
  const bundle = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(require, bundle, bundle.exports)
  const { api, createInvestigation, creationWorkspaceId } = bundle.exports
  const calls = []
  api.defaults.adapter = async config => {
    calls.push({ params: config.params, body: JSON.parse(config.data) })
    return { data: { id: 1 }, status: 200, statusText: 'OK', headers: {}, config }
  }
  const payload = { title: 'Synthetic', origin_mission_id: 7 }
  await createInvestigation(payload, creationWorkspaceId({ id: 7, workspace_hunt_id: 2 }))
  await createInvestigation(payload, creationWorkspaceId({ id: 7, workspace_hunt_id: null }))
  await createInvestigation({ title: 'Global' }, creationWorkspaceId(null))
  assert.deepEqual(calls, [
    { params: { mission_id: 7 }, body: payload },
    { params: {}, body: payload },
    { params: {}, body: { title: 'Global' } },
  ])
})
