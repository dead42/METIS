import { useMemo, useRef, useState } from 'react'

const NODE_SIZE = 40
const ZONE_COLORS = {
  red: '#ef4444',
  blue: '#3b82f6',
  green: '#10b981',
  yellow: '#f59e0b',
  purple: '#a855f7',
  gray: '#6b7280',
}

/**
 * nodes: [{ id, x, y }], zones: [{ id, x, y, w, h, color }],
 * viewBox: { x, y, w, h }; onNavigate receives the desired viewport center.
 */
export default function AttackMapMinimap({ nodes = [], zones = [], viewBox, onNavigate, className = '' }) {
  const svgRef = useRef(null)
  const dragRef = useRef(null)
  const [dragBounds, setDragBounds] = useState(null)
  const viewport = viewBox && [viewBox.x, viewBox.y, viewBox.w, viewBox.h].every(Number.isFinite)
    && viewBox.w > 0 && viewBox.h > 0 ? viewBox : { x: 0, y: 0, w: 1200, h: 800 }
  const validNodes = nodes.filter(node => node && Number.isFinite(node.x) && Number.isFinite(node.y))
  const validZones = zones.filter(zone => zone && [zone.x, zone.y, zone.w, zone.h].every(Number.isFinite)
    && zone.w > 0 && zone.h > 0)

  const bounds = useMemo(() => {
    let minX = viewport.x
    let minY = viewport.y
    let maxX = viewport.x + viewport.w
    let maxY = viewport.y + viewport.h
    for (const node of validNodes) {
      minX = Math.min(minX, node.x)
      minY = Math.min(minY, node.y)
      maxX = Math.max(maxX, node.x + NODE_SIZE)
      maxY = Math.max(maxY, node.y + NODE_SIZE + 40)
    }
    for (const zone of validZones) {
      minX = Math.min(minX, zone.x)
      minY = Math.min(minY, zone.y)
      maxX = Math.max(maxX, zone.x + zone.w)
      maxY = Math.max(maxY, zone.y + zone.h)
    }
    const pad = Math.max(40, Math.max(maxX - minX, maxY - minY) * 0.05)
    return { x: minX - pad, y: minY - pad, w: maxX - minX + pad * 2, h: maxY - minY + pad * 2 }
  }, [viewport.x, viewport.y, viewport.w, viewport.h, nodes, zones])
  const overview = dragBounds || bounds

  const navigatePointer = (event) => {
    const svg = svgRef.current
    const matrix = svg?.getScreenCTM()
    if (!matrix) return
    let mapped
    try {
      const point = svg.createSVGPoint()
      point.x = event.clientX
      point.y = event.clientY
      mapped = point.matrixTransform(matrix.inverse())
    } catch {
      // The SVG may be detached or have a non-invertible transform.
      return
    }
    if (Number.isFinite(mapped.x) && Number.isFinite(mapped.y)) onNavigate(mapped.x, mapped.y)
  }

  const endDrag = (event) => {
    if (dragRef.current !== event.pointerId) return
    dragRef.current = null
    setDragBounds(null)
  }

  const handleKeyDown = (event) => {
    const directions = {
      ArrowLeft: [-1, 0],
      ArrowRight: [1, 0],
      ArrowUp: [0, -1],
      ArrowDown: [0, 1],
    }
    const direction = directions[event.key]
    if (!direction) return
    event.preventDefault()
    const step = event.shiftKey ? 0.5 : 0.1
    onNavigate(
      viewport.x + viewport.w / 2 + direction[0] * viewport.w * step,
      viewport.y + viewport.h / 2 + direction[1] * viewport.h * step,
    )
  }

  return (
    <svg
      ref={svgRef}
      className={className}
      width={220}
      height={140}
      viewBox={`${overview.x} ${overview.y} ${overview.w} ${overview.h}`}
      preserveAspectRatio="xMidYMid meet"
      role="application"
      aria-label="Attack map minimap. Click or drag to navigate; use arrow keys to pan, or Shift and arrow keys for larger steps."
      tabIndex={0}
      style={{ display: 'block', flexShrink: 0, touchAction: 'none', cursor: 'crosshair', background: '#171717' }}
      onPointerDown={event => {
        if (event.button !== 0 || dragRef.current !== null) return
        event.preventDefault()
        event.currentTarget.focus()
        dragRef.current = event.pointerId
        setDragBounds(bounds)
        event.currentTarget.setPointerCapture(event.pointerId)
        navigatePointer(event)
      }}
      onPointerMove={event => {
        if (dragRef.current === event.pointerId) navigatePointer(event)
      }}
      onPointerUp={endDrag}
      onPointerCancel={endDrag}
      onLostPointerCapture={endDrag}
      onKeyDown={handleKeyDown}
    >
      {validZones.map((zone, index) => (
        <rect
          key={zone.id ?? index}
          x={zone.x}
          y={zone.y}
          width={zone.w}
          height={zone.h}
          fill={ZONE_COLORS[zone.color] || ZONE_COLORS.gray}
          fillOpacity={0.18}
          stroke={ZONE_COLORS[zone.color] || ZONE_COLORS.gray}
          vectorEffect="non-scaling-stroke"
        />
      ))}
      {validNodes.map((node, index) => (
        <rect
          key={node.id ?? index}
          x={node.x}
          y={node.y}
          width={NODE_SIZE}
          height={NODE_SIZE}
          fill="#cbd5e1"
        />
      ))}
      <rect
        x={viewport.x}
        y={viewport.y}
        width={viewport.w}
        height={viewport.h}
        fill="#38bdf8"
        fillOpacity={0.12}
        stroke="#38bdf8"
        strokeWidth={2}
        vectorEffect="non-scaling-stroke"
        pointerEvents="none"
      />
    </svg>
  )
}
