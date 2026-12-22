import { useEffect, useRef } from 'react'
import type { Phase } from './coin/engine'
import type { Level } from './lib/analyze'

// The hundred eyes of Argus Panoptes, as the hero's background. Closed, they are a quiet grid of
// dashes. Near the mouse they open and look at it; a scan wakes all of them in a wave that starts
// at the input box; the verdict sends one wave back in its own colour and they fall asleep again.

const GAP = 38
const REACH = 170
const WAVE = 1150            // px per second
const TINT: Record<Level, string> = { safe: '74,222,128', suspicious: '250,204,21', danger: '248,113,113', unknown: '161,161,170' }

interface Eye { x: number; y: number; open: number; dim: number; wakeAt: number; sleepAt: number }

export default function EyeField({ phase, level }: { phase: Phase; level: Level | null }) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const state = useRef({ phase, level, since: -1e9 })

  useEffect(() => { state.current = { phase, level, since: performance.now() } }, [phase, level])

  useEffect(() => {
    const el = canvas.current, ctx = el?.getContext('2d'), hero = el?.parentElement
    if (!el || !ctx || !hero) return
    const still = matchMedia('(prefers-reduced-motion: reduce)')
    let eyes: Eye[] = [], w = 0, h = 0, raf = 0, last = 0, visible = true
    let box = { x: 0, y: 0 }, coin = { x: 0, y: 0 }
    const mouse = { x: -1e4, y: -1e4 }

    const centre = (selector: string) => {
      const a = hero.querySelector(selector)?.getBoundingClientRect(), b = el.getBoundingClientRect()
      return a ? { x: a.left - b.left + a.width / 2, y: a.top - b.top + a.height / 2, r: Math.min(a.width, a.height) / 2 } : { x: w / 2, y: h / 2, r: 0 }
    }

    const layout = () => {
      const ratio = Math.min(devicePixelRatio, 2)
      w = el.clientWidth; h = el.clientHeight
      el.width = w * ratio; el.height = h * ratio
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0)
      const stage = centre('.stage'), top = el.getBoundingClientRect()
      // Text the eyes keep clear of: headline, lede, input and verdict; the logo and the menu.
      const words = [...hero.querySelectorAll('.copy > *'), ...document.querySelectorAll('.brand, .nav-links')]
        .map(n => n.getBoundingClientRect()).filter(r => r.width && r.height)
        .map(r => ({ l: r.left - top.left - 14, r: r.right - top.left + 14, t: r.top - top.top - 10, b: r.bottom - top.top + 10 }))
      box = centre('.box'); coin = stage
      const old = eyes
      eyes = []
      const cols = Math.floor(w / GAP), rows = Math.floor(h / GAP), left = (w - (cols - 1) * GAP) / 2
      for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) {
        const x = left + c * GAP + (r % 2 ? GAP / 2 : 0), y = GAP / 2 + r * GAP
        // Absent behind words and the coin, fading out toward the fold.
        const onWords = words.some(b => x > b.l && x < b.r && y > b.t && y < b.b)
        const nearCoin = Math.min(1, Math.max(0, (Math.hypot(x - stage.x, y - stage.y) / (stage.r || 1) - 0.62) * 2.2))
        const dim = nearCoin * (onWords ? 0 : 1) * Math.min(1, (h - y) / 170)
        if (dim > 0.03) eyes.push({ x, y, dim, open: old[eyes.length]?.open ?? 0, wakeAt: performance.now() + Math.random() * 14000, sleepAt: 0 })
      }
    }

    const draw = (now: number, dt: number) => {
      ctx.clearRect(0, 0, w, h)
      const { level, since } = state.current
      // Reduced motion: one still frame of a sleeping field, no waves.
      const phase = still.matches ? 'idle' : state.current.phase
      const front = (now - since) / 1000 * WAVE
      const ease = still.matches ? 1 : Math.min(dt * 7, 1)
      ctx.lineCap = 'round'
      for (const e of eyes) {
        const near = Math.max(0, 1 - Math.hypot(e.x - mouse.x, e.y - mouse.y) / REACH)
        const reached = front - Math.hypot(e.x - box.x, e.y - box.y)
        let want = Math.min(1, near * 1.7), band = 0
        if (now > e.wakeAt) { e.sleepAt = now + 1800 + Math.random() * 2600; e.wakeAt = e.sleepAt + 6000 + Math.random() * 16000 }
        if (now < e.sleepAt || (still.matches && (e.x * 7 + e.y * 3) % 11 < 1)) want = Math.max(want, 0.75)
        if (phase === 'scanning' && reached > 0) want = 1
        if (phase === 'result') {
          if (reached < 0) want = 1
          band = reached > -90 && reached < 160 ? 1 - Math.abs(reached - 35) / 125 : 0
        }
        e.open += (want - e.open) * ease
        const alpha = Math.min(1, (0.17 + 0.5 * e.open + 0.4 * band) * e.dim)
        const colour = band > 0 && level ? TINT[level] : '237,237,239'
        ctx.strokeStyle = `rgba(${colour},${alpha})`
        ctx.lineWidth = 1
        const half = 4 + 4.5 * e.open, lid = 6.2 * e.open
        ctx.beginPath()
        ctx.moveTo(e.x - half, e.y)
        ctx.quadraticCurveTo(e.x, e.y - lid * 1.7, e.x + half, e.y)
        ctx.quadraticCurveTo(e.x, e.y + lid * 1.5, e.x - half, e.y)
        ctx.stroke()
        if (e.open < 0.25) continue
        const at = phase === 'scanning' ? coin : mouse.x > -1e3 ? mouse : coin
        const angle = Math.atan2(at.y - e.y, at.x - e.x), far = Math.min(1, Math.hypot(at.x - e.x, at.y - e.y) / 60)
        ctx.fillStyle = ctx.strokeStyle
        ctx.beginPath()
        ctx.arc(e.x + Math.cos(angle) * 3.4 * far, e.y + Math.sin(angle) * 1.5 * far, 1.9 * e.open, 0, Math.PI * 2)
        ctx.fill()
      }
    }

    const frame = (now: number) => {
      raf = 0
      if (now - last > 15) { draw(now, Math.min((now - last) / 1000, 0.1)); last = now }
      if (visible && !still.matches) raf = requestAnimationFrame(frame)
    }
    const wake = () => { if (!raf) { last = performance.now(); raf = requestAnimationFrame(frame) } }
    const move = (e: PointerEvent) => {
      if (e.pointerType === 'touch') return
      const r = el.getBoundingClientRect()
      mouse.x = e.clientX - r.left; mouse.y = e.clientY - r.top
    }
    const leave = () => { mouse.x = mouse.y = -1e4 }

    const size = new ResizeObserver(() => { layout(); wake() })
    size.observe(el)
    // The copy column grows with its content (verdict, attachment): keep the quiet zone under it.
    const copy = hero.querySelector('.copy')
    if (copy) size.observe(copy)
    const seen = new IntersectionObserver(([x]) => { visible = x.isIntersecting; if (visible) wake() })
    seen.observe(el)
    addEventListener('pointermove', move, { passive: true })
    document.documentElement.addEventListener('pointerleave', leave)
    return () => {
      cancelAnimationFrame(raf); size.disconnect(); seen.disconnect()
      removeEventListener('pointermove', move)
      document.documentElement.removeEventListener('pointerleave', leave)
    }
  }, [])

  return <canvas ref={canvas} className="eyes" aria-hidden="true" />
}
