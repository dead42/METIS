const MAX_NODES = 1500
const MAX_LINKS = 3000

function readIOCs(raw) {
  if (raw == null || raw === '') return {}
  const iocs = typeof raw === 'string' ? JSON.parse(raw) : raw
  if (!iocs || typeof iocs !== 'object' || Array.isArray(iocs) ||
      Object.values(iocs).some(values => !Array.isArray(values) ||
        values.some(value => typeof value !== 'string'))) {
    throw new Error('Workspace IOC data is invalid; the subset could not be loaded.')
  }
  return iocs
}

export function buildWorkspaceKnowledgeGraph(investigations) {
  if (!Array.isArray(investigations)) {
    throw new Error('Workspace investigations did not return a complete list.')
  }

  const nodes = new Map()
  const links = []
  let truncated = false
  const addNode = node => {
    if (nodes.has(node.id)) return true
    if (nodes.size >= MAX_NODES) { truncated = true; return false }
    nodes.set(node.id, node)
    return true
  }

  for (const investigation of investigations) {
    if (!investigation || !/^[1-9]\d*$/.test(String(investigation.id))) {
      throw new Error('Workspace investigations contain an invalid record.')
    }
    const source = `inv_${investigation.id}`
    const iocs = readIOCs(investigation.iocs)
    const included = addNode({
      id: source, type: 'investigation', investigationId: investigation.id,
      label: investigation.title || `Investigation #${investigation.id}`,
    })
    const seen = new Set()
    for (const [category, values] of Object.entries(iocs)) {
      for (const rawValue of values) {
        const value = rawValue.trim()
        if (!value) continue
        // Exact category/value identity only; no entity matching or inferred edges.
        const target = `ioc_${JSON.stringify([category, value])}`
        if (seen.has(target)) continue
        seen.add(target)
        if (!included || links.length >= MAX_LINKS) { truncated = true; continue }
        if (!addNode({ id: target, type: 'ioc', category, label: value })) continue
        links.push({ source, target, label: 'Recorded IOC' })
      }
    }
  }

  return { nodes: [...nodes.values()], links, truncated, investigationCount: investigations.length }
}
