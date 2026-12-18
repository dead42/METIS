import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { ESLint } from 'eslint'

const eslint = new ESLint({
  overrideConfigFile: fileURLToPath(new URL('../../../eslint.config.js', import.meta.url)),
})

for (const [file, regress] of [
  ['./missionScope.js', (source) => source.replace(
    'import { missionIdFromLocation, withMission }',
    'import { missionIdFromLocation }',
  )],
  ['../../App.jsx', (source) => source.replace(
    'setHasUnsavedChanges: setHasUnsavedHuntChanges',
    'setHasUnsavedChanges',
  )],
  ['../huntops/HuntOps.jsx', (source) => source.replace(
    /(function OverviewTab[\s\S]*?)  const confirm = useConfirm\(\)\r?\n/,
    '$1',
  )],
]) {
  test(`binding check catches the previous runtime regression in ${file}`, async () => {
    const url = new URL(file, import.meta.url)
    const source = await readFile(url, 'utf8')
    const options = { filePath: fileURLToPath(url) }
    const [current] = await eslint.lintText(source, options)
    assert.equal(current.errorCount, 0)
    const broken = regress(source)
    assert.notEqual(broken, source)
    const [regression] = await eslint.lintText(broken, options)
    assert.ok(regression.messages.some(({ ruleId }) => ruleId === 'no-undef'))
  })
}
