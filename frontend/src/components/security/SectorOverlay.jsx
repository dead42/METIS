import { useEffect, useRef } from 'react'

const SHIP_COUNT = 14
const SHIP_HIT_RADIUS = 30
const SHOT_SPEED = 5.5

const rand = (a, b) => a + Math.random() * (b - a)

function makeShip(w, h, i) {
  const angle = Math.random() * Math.PI * 2
  const speed = rand(1.2, 2.3)
  return {
    id: i,
    x: rand(60, Math.max(120, w - 60)),
    y: rand(60, Math.max(120, h - 60)),
    vx: Math.cos(angle) * speed,
    vy: Math.sin(angle) * speed,
    turn: rand(120, 300),
    fire: rand(80, 300),
    hue: [110, 150, 280, 190, 320][i % 5],
  }
}

function drawShip(ctx, s, frame) {
  const bob = Math.sin(frame / 15 + s.id) * 3
  ctx.save()
  ctx.translate(s.x, s.y + bob)
  ctx.rotate(Math.max(-0.35, Math.min(0.35, s.vx * 0.12)))
  const col = `hsl(${s.hue},80%,55%)`
  ctx.shadowColor = col
  ctx.shadowBlur = 14

  ctx.fillStyle = `hsla(${s.hue},90%,60%,0.12)`
  ctx.beginPath()
  ctx.moveTo(-8, 8)
  ctx.lineTo(8, 8)
  ctx.lineTo(16, 30)
  ctx.lineTo(-16, 30)
  ctx.closePath()
  ctx.fill()

  ctx.fillStyle = `hsla(${s.hue + 120},80%,70%,0.85)`
  ctx.beginPath()
  ctx.ellipse(0, -5, 10, 11, 0, Math.PI, 0)
  ctx.fill()
  ctx.shadowBlur = 0
  ctx.fillStyle = '#052e16'
  ctx.beginPath()
  ctx.ellipse(-3.5, -8, 2, 3, -0.4, 0, Math.PI * 2)
  ctx.ellipse(3.5, -8, 2, 3, 0.4, 0, Math.PI * 2)
  ctx.fill()

  ctx.shadowBlur = 14
  const grad = ctx.createLinearGradient(0, -4, 0, 8)
  grad.addColorStop(0, '#cbd5e1')
  grad.addColorStop(1, '#475569')
  ctx.fillStyle = grad
  ctx.beginPath()
  ctx.ellipse(0, 0, 26, 8, 0, 0, Math.PI * 2)
  ctx.fill()
  ctx.shadowBlur = 0

  for (let k = -2; k <= 2; k++) {
    const on = (Math.floor(frame / 8) + k) % 2 === 0
    ctx.fillStyle = on ? col : '#1e293b'
    ctx.beginPath()
    ctx.arc(k * 9, 2 - Math.abs(k) * 0.4, 2, 0, Math.PI * 2)
    ctx.fill()
  }
  ctx.restore()
}

function drawGun(ctx, x, y) {
  ctx.save()
  ctx.translate(x, y)
  ctx.strokeStyle = '#4ade80'
  ctx.lineWidth = 1.5
  ctx.shadowColor = '#4ade80'
  ctx.shadowBlur = 8
  ctx.beginPath()
  ctx.arc(0, 0, 14, 0, Math.PI * 2)
  ctx.moveTo(-22, 0); ctx.lineTo(-8, 0)
  ctx.moveTo(8, 0); ctx.lineTo(22, 0)
  ctx.moveTo(0, -22); ctx.lineTo(0, -8)
  ctx.moveTo(0, 8); ctx.lineTo(0, 22)
  ctx.stroke()
  ctx.fillStyle = '#16a34a'
  ctx.fillRect(10, 10, 22, 7)
  ctx.fillRect(26, 6, 6, 15)
  ctx.restore()
}

export default function SectorOverlay({ graphRef, destroyedRef, onDestroyNode, onEnd }) {
  const canvasRef = useRef(null)
  const endRef = useRef(onEnd)
  const destroyRef = useRef(onDestroyNode)
  endRef.current = onEnd
  destroyRef.current = onDestroyNode

  useEffect(() => {
    const canvas = canvasRef.current
    const parent = canvas.parentElement
    const ctx = canvas.getContext('2d')
    let w = 0
    let h = 0
    let raf = 0
    let frame = 0
    let clearedAt = 0
    let seeded = false
    const mouse = { x: -100, y: -100 }
    let stars = []
    let ships = []
    const bolts = []
    const beams = []
    const sparks = []

    const resize = () => {
      w = parent.clientWidth
      h = parent.clientHeight
      canvas.width = w
      canvas.height = h
      if (!stars.length) {
        stars = Array.from({ length: 140 }, () => ({
          x: Math.random() * w, y: Math.random() * h, z: rand(0.2, 1), t: Math.random() * 6,
        }))
      }
      if (!seeded) { seeded = true; ships = Array.from({ length: SHIP_COUNT }, (_, i) =>       makeShip(w, h, i)) }
    }
    resize()
    const ro = new ResizeObserver(resize)
    ro.observe(parent)

    const explode = (x, y, hue, n = 26) => {
      for (let i = 0; i < n; i++) {
        const a = Math.random() * Math.PI * 2
        const sp = rand(0.8, 4.5)
        sparks.push({ x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: rand(25, 55), hue })
      }
    }

    let screenMap = new Map()
    const refreshScreenMap = () => {
      const g = graphRef.current
      const next = new Map()
      if (g) {
        for (const n of g.graphData().nodes) {
          if (destroyedRef.current.has(n.id) || n.x == null) continue
          const p = g.graph2ScreenCoords(n.x, n.y, n.z || 0)
          if (Number.isFinite(p.x) && Number.isFinite(p.y)) next.set(n.id, { id: n.id, x: p.x, y: p.y })
        }
      }
      screenMap = next
    }

    const liveTargets = () => [...screenMap.values()].filter(p => p.x > 0 && p.x < w && p.y > 0 && p.y < h)

    const nodeScreen = (id) => screenMap.get(id) || null

    const onMove = (e) => {
      const r = canvas.getBoundingClientRect()
      mouse.x = e.clientX - r.left
      mouse.y = e.clientY - r.top
    }

    const onDown = (e) => {
      e.preventDefault()
      onMove(e)
      beams.push({ x1: w / 2, y1: h, x2: mouse.x, y2: mouse.y, life: 8 })
      const hit = ships.find(s => Math.hypot(s.x - mouse.x, s.y - mouse.y) < SHIP_HIT_RADIUS)
      if (hit) {
        ships = ships.filter(s => s !== hit)
        explode(hit.x, hit.y, hit.hue, 40)
        if (!ships.length) clearedAt = frame
      }
    }

    canvas.addEventListener('mousemove', onMove)
    canvas.addEventListener('mousedown', onDown)
    canvas.addEventListener('contextmenu', (e) => e.preventDefault())

    const step = () => {
      frame++
      if (frame % 5 === 1) refreshScreenMap()
      ctx.clearRect(0, 0, w, h)
      ctx.fillStyle = 'rgba(2,4,18,0.55)'
      ctx.fillRect(0, 0, w, h)

      for (const s of stars) {
        s.x -= 0.15 * s.z
        if (s.x < 0) s.x = w
        const tw = 0.5 + 0.5 * Math.sin(frame / 20 + s.t)
        ctx.fillStyle = `rgba(255,255,255,${0.25 + 0.6 * tw * s.z})`
        ctx.fillRect(s.x, s.y, 1 + s.z, 1 + s.z)
      }

      let targets = null
      for (const s of ships) {
        s.turn--
        if (s.turn <= 0) {
          const a = Math.atan2(s.vy, s.vx) + rand(-1.1, 1.1)
          const sp = rand(1.2, 2.6)
          s.vx = Math.cos(a) * sp
          s.vy = Math.sin(a) * sp
          s.turn = rand(90, 260)
        }
        s.x += s.vx
        s.y += s.vy
        if (s.x < 30 || s.x > w - 30) { s.vx *= -1; s.x = Math.min(Math.max(s.x, 30), w - 30) }
        if (s.y < 30 || s.y > h - 30) { s.vy *= -1; s.y = Math.min(Math.max(s.y, 30), h - 30) }

        s.fire--
        if (s.fire <= 0) {
          s.fire = rand(170, 400)
          if (!targets) targets = liveTargets()
          if (targets.length) {
            const t = targets[Math.floor(Math.random() * targets.length)]
            bolts.push({ x: s.x, y: s.y, id: t.id, hue: s.hue })
          }
        }
        drawShip(ctx, s, frame)
      }

      for (let i = bolts.length - 1; i >= 0; i--) {
        const b = bolts[i]
        const p = nodeScreen(b.id)
        if (!p || destroyedRef.current.has(b.id)) { bolts.splice(i, 1); continue }
        const dx = p.x - b.x
        const dy = p.y - b.y
        const d = Math.hypot(dx, dy)
        if (d < 10) {
          bolts.splice(i, 1)
          explode(p.x, p.y, b.hue, 30)
          destroyRef.current(b.id)
          continue
        }
        b.x += (dx / d) * SHOT_SPEED
        b.y += (dy / d) * SHOT_SPEED
        ctx.strokeStyle = `hsl(${b.hue},100%,65%)`
        ctx.shadowColor = `hsl(${b.hue},100%,65%)`
        ctx.shadowBlur = 10
        ctx.lineWidth = 3
        ctx.beginPath()
        ctx.moveTo(b.x, b.y)
        ctx.lineTo(b.x - (dx / d) * 12, b.y - (dy / d) * 12)
        ctx.stroke()
        ctx.shadowBlur = 0
      }

      for (let i = beams.length - 1; i >= 0; i--) {
        const b = beams[i]
        ctx.strokeStyle = `rgba(74,222,128,${b.life / 8})`
        ctx.shadowColor = '#4ade80'
        ctx.shadowBlur = 12
        ctx.lineWidth = 2.5
        ctx.beginPath()
        ctx.moveTo(b.x1, b.y1)
        ctx.lineTo(b.x2, b.y2)
        ctx.stroke()
        ctx.shadowBlur = 0
        if (--b.life <= 0) beams.splice(i, 1)
      }

      for (let i = sparks.length - 1; i >= 0; i--) {
        const p = sparks[i]
        p.x += p.vx
        p.y += p.vy
        p.vx *= 0.97
        p.vy *= 0.97
        ctx.fillStyle = `hsla(${p.hue},100%,65%,${Math.max(p.life / 55, 0)})`
        ctx.fillRect(p.x, p.y, 2.5, 2.5)
        if (--p.life <= 0) sparks.splice(i, 1)
      }

      drawGun(ctx, mouse.x, mouse.y)

      if (!ships.length && clearedAt) {
        ctx.fillStyle = '#4ade80'
        ctx.font = 'bold 28px monospace'
        ctx.textAlign = 'center'
        ctx.fillText('SECTOR CLEARED', w / 2, h / 2)
        if (frame - clearedAt > 150) { endRef.current(); return false }
      }
      return true
    }

    const loop = () => {
      let keepGoing = true
      try {
        keepGoing = step()
      } catch (err) {
        console.error(err)
      }
      if (keepGoing) raf = requestAnimationFrame(loop)
    }
    raf = requestAnimationFrame(loop)

    return () => {
      cancelAnimationFrame(raf)
      ro.disconnect()
      canvas.removeEventListener('mousemove', onMove)
      canvas.removeEventListener('mousedown', onDown)
    }
  }, [graphRef, destroyedRef])

  return <canvas ref={canvasRef} className="absolute inset-0 z-20" style={{ cursor: 'none' }} />
}
