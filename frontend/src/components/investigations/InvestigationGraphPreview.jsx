import { useEffect, useRef, useMemo, useCallback, memo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import ForceGraph2D from 'react-force-graph-2d'
import { FiExternalLink, FiAlertCircle, FiMessageSquare, FiPaperclip, FiUser, FiTag, FiServer, FiHash } from 'react-icons/fi'
import { getKnowledgeGraphData } from '../../api/client'

const InvestigationGraphPreview = memo(function InvestigationGraphPreview({ investigationId, isDarkMode }) {
  const navigate = useNavigate()
  const graphRef = useRef()

  const { data: fullGraphData, isLoading } = useQuery({
    queryKey: ['knowledgeGraph'],
    queryFn: getKnowledgeGraphData,
  })

  // Filter graph data to only show nodes connected to this investigation
  const filteredGraphData = useMemo(() => {
    if (!fullGraphData || !investigationId) return { nodes: [], links: [] }

    // Backend uses "inv_{id}" format for investigation nodes
    const investigationNode = fullGraphData.nodes.find(
      n => n.type === 'investigation' && n.id === `inv_${investigationId}`
    )

    // Always show at least the investigation node itself
    if (!investigationNode) return { nodes: [], links: [] }

    // Start with the investigation node
    const connectedNodeIds = new Set([investigationNode.id])
    const relevantLinks = []

    // Find all nodes directly connected to this investigation
    fullGraphData.links.forEach(link => {
      if (link.source === investigationNode.id || link.target === investigationNode.id ||
          link.source.id === investigationNode.id || link.target.id === investigationNode.id) {
        relevantLinks.push(link)
        const sourceId = typeof link.source === 'object' ? link.source.id : link.source
        const targetId = typeof link.target === 'object' ? link.target.id : link.target
        connectedNodeIds.add(sourceId)
        connectedNodeIds.add(targetId)
      }
    })

    // Get all connected nodes (including the investigation itself)
    const connectedNodes = fullGraphData.nodes.filter(n => connectedNodeIds.has(n.id))

    return {
      nodes: connectedNodes,
      links: relevantLinks
    }
  }, [fullGraphData, investigationId])

  // Auto-fit graph when data changes
  useEffect(() => {
    if (graphRef.current && filteredGraphData.nodes.length > 0) {
      setTimeout(() => {
        graphRef.current?.zoomToFit(400, 30)
      }, 100)
    }
  }, [filteredGraphData])

  const getNodeColor = (node) => {
    switch (node.type) {
      case 'investigation':
        return '#ef4444' // red - central node
      case 'ioc':
        return '#f59e0b' // amber - threats
      case 'system':
        return '#8b5cf6' // purple - infrastructure
      case 'comment':
        return '#10b981' // green - collaboration
      case 'attachment':
        return '#06b6d4' // cyan - evidence
      case 'tag':
        return '#ec4899' // pink - categorization
      case 'analyst':
        return '#3b82f6' // blue - people
      default:
        return '#6b7280' // gray
    }
  }

  const getNodeIcon = (node) => {
    switch (node.type) {
      case 'investigation': return FiAlertCircle
      case 'ioc': return FiHash
      case 'system': return FiServer
      case 'comment': return FiMessageSquare
      case 'attachment': return FiPaperclip
      case 'tag': return FiTag
      case 'analyst': return FiUser
      default: return null
    }
  }

  const nodeCanvasObject = (node, ctx, globalScale) => {
    const label = node.label || ''
    const fontSize = 10 / globalScale
    const nodeRadius = node.type === 'investigation' ? 8 : 5
    
    // Draw node circle
    ctx.beginPath()
    ctx.arc(node.x, node.y, nodeRadius, 0, 2 * Math.PI)
    ctx.fillStyle = getNodeColor(node)
    ctx.fill()
    
    // Add border for investigation node
    if (node.type === 'investigation') {
      ctx.strokeStyle = isDarkMode ? '#ffffff' : '#000000'
      ctx.lineWidth = 2 / globalScale
      ctx.stroke()
    }
    
    // Draw label for better readability
    if (globalScale > 1.5) {
      ctx.font = `${fontSize}px Sans-Serif`
      ctx.textAlign = 'center'
      ctx.textBaseline = 'top'
      ctx.fillStyle = isDarkMode ? '#ffffff' : '#000000'
      ctx.fillText(label.length > 20 ? label.substring(0, 20) + '...' : label, node.x, node.y + nodeRadius + 2)
    }
  }

  const handleNodeClick = useCallback(() => {
    navigate(`/knowledge-graph?investigation=${investigationId}`)
  }, [navigate, investigationId])

  // Show loading state
  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="flex flex-col items-center gap-2">
          <div className="animate-spin rounded-full h-6 w-6 border-2 border-teal-500 border-t-transparent"></div>
          <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
            Loading...
          </p>
        </div>
      </div>
    )
  }

  // Show message if investigation not found in graph
  if (filteredGraphData.nodes.length === 0) {
    return (
      <div className="flex items-center justify-center h-full">
        <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
          Not in graph
        </p>
      </div>
    )
  }

  // Count node types for summary
  const nodeCounts = filteredGraphData.nodes.reduce((acc, node) => {
    acc[node.type] = (acc[node.type] || 0) + 1
    return acc
  }, {})

  return (
    <div 
      className="relative w-full h-full cursor-pointer group"
      onClick={handleNodeClick}
      title="Click to view full interactive graph"
    >
      <ForceGraph2D
        ref={graphRef}
        graphData={filteredGraphData}
        width={240}
        height={180}
        nodeLabel={(node) => `${node.type}: ${node.label}`}
        nodeColor={getNodeColor}
        nodeRelSize={4}
        nodeVal={node => node.type === 'investigation' ? 12 : 6}
        nodeCanvasObject={nodeCanvasObject}
        linkColor={() => isDarkMode ? '#4b5563' : '#9ca3af'}
        linkWidth={1.5}
        linkDirectionalParticles={3}
        linkDirectionalParticleWidth={2}
        linkDirectionalParticleSpeed={0.006}
        linkDirectionalParticleColor={() => isDarkMode ? '#6b7280' : '#d1d5db'}
        backgroundColor={isDarkMode ? '#0a0a0a' : '#f9fafb'}
        enableNodeDrag={false}
        enableZoomInteraction={false}
        enablePanInteraction={false}
        cooldownTicks={100}
        d3VelocityDecay={0.3}
        onEngineStop={() => graphRef.current?.zoomToFit(400, 30)}
      />
      
      {/* Hover overlay with action */}
      <div className="absolute inset-0 bg-black/0 group-hover:bg-black/60 transition-all duration-200 flex items-center justify-center opacity-0 group-hover:opacity-100 pointer-events-none">
        <div className="flex flex-col items-center gap-2">
          <div className="flex items-center gap-2 px-4 py-2 bg-teal-500 text-white rounded-lg shadow-lg">
            <FiExternalLink size={16} />
            <span className="font-medium text-sm">View Full Graph</span>
          </div>
          <p className="text-white text-xs">Click to explore relationships</p>
        </div>
      </div>

      {/* Node type summary - bottom left */}
      <div className="absolute bottom-2 left-2 pointer-events-none">
        <div className={`px-2 py-1.5 rounded-md text-xs ${
          isDarkMode ? 'bg-gray-900/90 border border-gray-700' : 'bg-white/90 border border-gray-200'
        } backdrop-blur-sm`}>
          <div className="flex flex-wrap gap-x-3 gap-y-1">
            {Object.entries(nodeCounts).map(([type, count]) => {
              const Icon = getNodeIcon({ type })
              return (
                <div key={type} className="flex items-center gap-1">
                  {Icon && <Icon size={10} style={{ color: getNodeColor({ type }) }} />}
                  <span className={`${isDarkMode ? 'text-gray-300' : 'text-gray-700'} font-medium`}>
                    {count}
                  </span>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      {/* Quick stats - top right */}
      <div className="absolute top-2 right-2 pointer-events-none">
        <div className={`px-2 py-1 rounded-md text-xs font-medium ${
          isDarkMode ? 'bg-teal-500/20 text-teal-400 border border-teal-500/30' : 'bg-teal-50 text-teal-600 border border-teal-200'
        }`}>
          {filteredGraphData.nodes.length} nodes
        </div>
      </div>
    </div>
  )
})

export default InvestigationGraphPreview
