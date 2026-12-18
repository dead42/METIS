import test from 'node:test'
import assert from 'node:assert/strict'
import { buildWorkspaceKnowledgeGraph } from './knowledgeGraphSubset.js'

test('subset derives only recorded IOC edges from the supplied scoped investigations', () => {
  const graph = buildWorkspaceKnowledgeGraph([
    { id: 1, title: 'First', iocs: { domains: ['shared.test', 'shared.test', ''], other: ['shared.test'] },
      tags: ['external'], threat_actor: 'Not an entity', hunt_id: 99 },
    { id: 2, title: 'Second', iocs: JSON.stringify({ domains: ['shared.test'] }) },
    { id: 3, title: 'No IOCs' },
  ])
  assert.equal(graph.nodes.length, 5)
  assert.equal(graph.links.length, 3)
  assert.equal(graph.investigationCount, 3)
  assert.equal(graph.truncated, false)
  assert.equal(graph.links[0].target, graph.links[2].target)
  assert.notEqual(graph.links[0].target, graph.links[1].target)
  const byId = new Map(graph.nodes.map(node => [node.id, node]))
  for (const link of graph.links) {
    assert.equal(byId.get(link.source).type, 'investigation')
    assert.equal(byId.get(link.target).type, 'ioc')
  }
  assert.ok(graph.nodes.every(node => ['investigation', 'ioc'].includes(node.type)))
})

test('empty scope succeeds; malformed records and partial responses fail closed', () => {
  assert.deepEqual(buildWorkspaceKnowledgeGraph([]), {
    nodes: [], links: [], truncated: false, investigationCount: 0,
  })
  for (const payload of [null, { items: [], total: 10 }, [null], [{ id: undefined }],
    [{ id: 1, iocs: '{' }], [{ id: 1, iocs: [] }], [{ id: 1, iocs: { domains: 'bad' } }],
    [{ id: 1, iocs: { domains: [{}] } }]]) {
    assert.throws(() => buildWorkspaceKnowledgeGraph(payload))
  }
})

test('display caps are explicit and never produce dangling or inferred links', () => {
  const graph = buildWorkspaceKnowledgeGraph([{
    id: 1, iocs: { other: Array.from({ length: 1600 }, (_, i) => `ioc-${i}`) },
  }])
  assert.equal(graph.truncated, true)
  assert.equal(graph.nodes.length, 1500)
  assert.equal(graph.links.length, 1499)
  const ids = new Set(graph.nodes.map(node => node.id))
  assert.ok(graph.links.every(link => ids.has(link.source) && ids.has(link.target)))
  const linkLimited = buildWorkspaceKnowledgeGraph(Array.from({ length: 4 }, (_, i) => ({
    id: i + 1, iocs: { other: Array.from({ length: 1000 }, (_, n) => `shared-${n}`) },
  })))
  assert.equal(linkLimited.links.length, 3000)
  assert.equal(linkLimited.truncated, true)
})
