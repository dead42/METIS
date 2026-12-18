import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import ForceGraph3D from 'react-force-graph-3d'
import { getInvestigations } from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { withMission } from '../missions/missionScopeUrls'
import { buildWorkspaceKnowledgeGraph } from './knowledgeGraphSubset'

export default function WorkspaceKnowledgeGraph({ missionId }) {
  const { isDarkMode } = useTheme()
  const container = useRef(null)
  const [width, setWidth] = useState(800)
  const [selectedNode, setSelectedNode] = useState(null)
  const query = useQuery({
    queryKey: ['workspaceKnowledgeGraph', String(missionId)],
    queryFn: async () => buildWorkspaceKnowledgeGraph(await getInvestigations({ mission_id: missionId })),
    enabled: Boolean(missionId),
    staleTime: 0,
    retry: false,
  })

  useEffect(() => {
    const element = container.current
    if (!element) return
    const resize = () => setWidth(element.clientWidth || 800)
    resize()
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(resize)
    observer?.observe(element)
    window.addEventListener('resize', resize)
    return () => {
      observer?.disconnect()
      window.removeEventListener('resize', resize)
    }
  }, [])

  // ForceGraph mutates nodes/links; never pass React Query's cached data to it.
  const [renderData, setRenderData] = useState(null)
  useEffect(() => {
    setSelectedNode(null)
    setRenderData(query.data ? {
      nodes: query.data.nodes.map(node => ({ ...node })),
      links: query.data.links.map(link => ({ ...link })),
    } : null)
  }, [query.data])

  return <section ref={container} className="card space-y-3" aria-label="Workspace knowledge graph subset">
    <button className="btn-secondary" disabled={query.isFetching} onClick={() => query.refetch()}>
      Refresh workspace subset
    </button>
    {query.isFetching ? <p role="status">Loading workspace investigations and IOCs…</p>
      : query.isError ? <p role="alert">Could not load workspace graph. No Global data is substituted. Retry with Refresh workspace subset.</p>
        : query.data && <>
          <p>{query.data.investigationCount} non-Merged scoped investigations · {query.data.nodes.length} displayed nodes · {query.data.links.length} recorded IOC links</p>
          {query.data.truncated && <p role="status">Display limited to 1,500 nodes and 3,000 links. Some scoped records are omitted; this is not the complete workspace graph.</p>}
          {!query.data.nodes.length ? <p>No non-Merged investigations in this workspace. The limited subset is empty.</p>
            : renderData && <>
              <p className="text-sm">Teal: investigation · Yellow: IOC. Select a node for details. Links only mean an IOC was recorded on an investigation.</p>
              <ForceGraph3D
                graphData={renderData}
                width={width}
                height={480}
                backgroundColor={isDarkMode ? '#0a0a0a' : '#f9fafb'}
                nodeColor={node => node.type === 'investigation' ? '#14B8A6' : '#ffd93d'}
                nodeLabel={node => {
                  const label = document.createElement('span')
                  label.textContent = node.label
                  return label
                }}
                onNodeClick={setSelectedNode}
                linkColor={() => isDarkMode ? '#9ca3af' : '#4b5563'}
              />
              {selectedNode && <div>
                <p>{selectedNode.type === 'ioc' ? `IOC (${selectedNode.category})` : 'Investigation'}: {selectedNode.label}</p>
                {selectedNode.type === 'investigation' && <Link className="underline"
                  to={withMission(`/investigations/${selectedNode.investigationId}`, missionId)}>View investigation</Link>}
              </div>}
            </>}
        </>}
  </section>
}
