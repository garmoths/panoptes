import { useEffect, useRef } from 'react'
import type { Phase } from './coin/engine'
import { FRAGMENT, VERTEX } from './eyes.glsl'
import type { Level } from './lib/analyze'

// The hundred eyes of Argus Panoptes, as the hero's background: rings of eyes struck into black
// metal around the coin. A few open now and then, those near the mouse look at it; a scan wakes
// all of them in a wave from the input box; the verdict sends one wave back in its own colour and
// they fall asleep again. Without WebGL2 the background simply stays black.

const WAVE = 1150            // px per second
const TINT: Record<Level, [number, number, number]> = {
  safe: [0.29, 0.87, 0.5], suspicious: [0.98, 0.8, 0.08], danger: [0.97, 0.44, 0.44], unknown: [0.63, 0.63, 0.67],
}
const PHASE: Record<Phase, number> = { idle: 0, scanning: 1, result: 2 }

function build(gl: WebGL2RenderingContext) {
  const program = gl.createProgram()
  for (const [type, source] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]] as const) {
    const shader = gl.createShader(type)
    if (!shader) return null
    gl.shaderSource(shader, source); gl.compileShader(shader); gl.attachShader(program, shader)
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS) && !gl.isContextLost()) console.error(gl.getShaderInfoLog(shader))
  }
  gl.bindAttribLocation(program, 0, 'at')
  gl.linkProgram(program)
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return null
  gl.useProgram(program)
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer())
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW)
  gl.enableVertexAttribArray(0)
  gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0)
  const cache = new Map<string, WebGLUniformLocation | null>()
  return (name: string) => {
    if (!cache.has(name)) cache.set(name, gl.getUniformLocation(program, name))
    return cache.get(name) ?? null
  }
}

export default function EyeField({ phase, level }: { phase: Phase; level: Level | null }) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const state = useRef({ phase, level, since: -1e9 })

  useEffect(() => { state.current = { phase, level, since: performance.now() } }, [phase, level])

  useEffect(() => {
    const el = canvas.current, hero = el?.parentElement
    const gl = el?.getContext('webgl2', { alpha: false, antialias: false, powerPreference: 'low-power' })
    if (!el || !gl || !hero) return
    let at = build(gl)
    const still = matchMedia('(prefers-reduced-motion: reduce)')
    const mouse = { x: 0, y: 0, toX: 0, toY: 0, near: 0, on: false }
    let raf = 0, last = 0, visible = true

    const layout = () => {
      if (!at) return
      const w = el.clientWidth, h = el.clientHeight, wide = w > 860
      const ratio = Math.min(devicePixelRatio, wide ? 1.5 : 2)
      el.width = Math.round(w * ratio); el.height = Math.round(h * ratio)
      gl.viewport(0, 0, el.width, el.height)
      const top = el.getBoundingClientRect()
      const rect = (n: Element | null) => {
        const r = n?.getBoundingClientRect()
        return r ? { x: r.left - top.left + r.width / 2, y: r.top - top.top + r.height / 2, w: r.width / 2, h: r.height / 2 } : { x: w / 2, y: h / 2, w: 1, h: 1 }
      }
      const stage = rect(hero.querySelector('.stage')), box = rect(hero.querySelector('.box'))
      gl.uniform2f(at('size'), w, el.height / ratio)
      gl.uniform1f(at('ratio'), ratio)
      // The scene sets the coin a little right of centre on wide screens.
      gl.uniform2f(at('coin'), stage.x + (wide ? stage.w * 0.085 : 0), stage.y)
      gl.uniform1f(at('clear'), Math.min(stage.w, stage.h))
      gl.uniform1f(at('count'), wide ? 40 : 26)
      gl.uniform2f(at('box'), box.x, box.y)
      const words = rect(hero.querySelector('.copy'))
      // On wide screens the padding above the headline belongs to the fade.
      gl.uniform4f(at('words'), words.x, words.y + (wide ? 50 : 0), words.w, words.h - (wide ? 50 : 0))
      gl.uniform1f(at('feather'), wide ? 200 : 70)
    }

    const draw = (now: number, dt: number) => {
      if (!at) return
      const { phase, level, since } = state.current
      const k = 1 - Math.exp(-dt * 9)
      mouse.x += (mouse.toX - mouse.x) * k; mouse.y += (mouse.toY - mouse.y) * k
      mouse.near += ((mouse.on ? 1 : 0) - mouse.near) * k
      gl.uniform2f(at('mouse'), mouse.x, mouse.y)
      gl.uniform1f(at('near'), mouse.near)
      // Reduced motion: one still frame, no waves.
      gl.uniform1f(at('time'), still.matches ? 40 : 40 + (now / 1000) % 7200)
      gl.uniform1i(at('phase'), still.matches ? 0 : PHASE[phase])
      gl.uniform1f(at('front'), Math.min((now - since) / 1000 * WAVE, 1e5))
      gl.uniform3fv(at('tint'), TINT[level ?? 'unknown'])
      gl.drawArrays(gl.TRIANGLES, 0, 3)
    }

    const frame = (now: number) => {
      raf = 0
      draw(now, Math.min((now - last) / 1000, 0.1)); last = now
      if (visible && !still.matches) raf = requestAnimationFrame(frame)
    }
    const wake = () => { if (!raf) { last = performance.now(); raf = requestAnimationFrame(frame) } }
    const move = (e: PointerEvent) => {
      if (e.pointerType === 'touch') return
      const r = el.getBoundingClientRect()
      mouse.toX = e.clientX - r.left; mouse.toY = e.clientY - r.top
      if (!mouse.on && mouse.near < 0.05) { mouse.x = mouse.toX; mouse.y = mouse.toY }
      mouse.on = true
    }
    const leave = () => { mouse.on = false }
    const lost = (e: Event) => { e.preventDefault(); at = null }
    const restored = () => { at = build(gl); layout(); wake() }

    const size = new ResizeObserver(() => { layout(); wake() })
    size.observe(el)
    // The copy column grows with its content (verdict, attachment): keep the quiet zone under it.
    const copy = hero.querySelector('.copy')
    if (copy) size.observe(copy)
    const seen = new IntersectionObserver(([x]) => { visible = x.isIntersecting; if (visible) wake() })
    seen.observe(el)
    addEventListener('pointermove', move, { passive: true })
    document.documentElement.addEventListener('pointerleave', leave)
    el.addEventListener('webglcontextlost', lost)
    el.addEventListener('webglcontextrestored', restored)
    return () => {
      cancelAnimationFrame(raf); size.disconnect(); seen.disconnect()
      removeEventListener('pointermove', move)
      document.documentElement.removeEventListener('pointerleave', leave)
      el.removeEventListener('webglcontextlost', lost)
      el.removeEventListener('webglcontextrestored', restored)
    }
  }, [])

  return <canvas ref={canvas} className="eyes" aria-hidden="true" />
}
