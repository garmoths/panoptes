/**
 * Procedural coin faces drawn on a 2D canvas. Each face yields a colour map
 * and a softened height map (dark strokes read as engraved, light as raised),
 * plus one shared roughness map with micro scratches so highlights break up
 * like real struck metal.
 */
import { CanvasTexture, RepeatWrapping, SRGBColorSpace, type Texture } from 'three'
import type { Level } from '../lib/analyze'

const S = 1024
const C = S / 2
const METAL = '#c9c9cd'
const ENGRAVE = '#2b2b30'

export interface Face { map: Texture; bump: Texture }

/**
 * Cylinder cap UVs run sideways once the coin is stood up (u points down the
 * screen, v points right), so every face is drawn rotated -90° to read upright.
 */
function canvas(rotate = true): [HTMLCanvasElement, CanvasRenderingContext2D] {
  const el = document.createElement('canvas')
  el.width = el.height = S
  const ctx = el.getContext('2d')!
  if (rotate) {
    ctx.translate(C, C)
    ctx.rotate(-Math.PI / 2)
    ctx.translate(-C, -C)
  }
  return [el, ctx]
}

function base(ctx: CanvasRenderingContext2D) {
  const g = ctx.createRadialGradient(C * 0.8, C * 0.7, 0, C, C, C)
  g.addColorStop(0, '#dedee2')
  g.addColorStop(1, '#a4a4a9')
  ctx.fillStyle = g
  ctx.fillRect(0, 0, S, S)
  // Raised rim, engraved inner bevel, then a ring of beads like a struck coin.
  ctx.lineWidth = 40
  ctx.strokeStyle = '#ececf0'
  ctx.beginPath(); ctx.arc(C, C, C - 22, 0, Math.PI * 2); ctx.stroke()
  ctx.lineWidth = 7
  ctx.strokeStyle = ENGRAVE
  ctx.beginPath(); ctx.arc(C, C, C - 48, 0, Math.PI * 2); ctx.stroke()
  ctx.fillStyle = '#f0f0f3'
  const beads = 120
  for (let i = 0; i < beads; i++) {
    const a = (i / beads) * Math.PI * 2
    ctx.beginPath(); ctx.arc(C + Math.cos(a) * (C - 66), C + Math.sin(a) * (C - 66), 6, 0, Math.PI * 2); ctx.fill()
  }
  // Fine guilloche field behind the motif.
  ctx.strokeStyle = '#8d8d93'
  ctx.lineWidth = 1.4
  for (let r = 90; r < C * 0.56; r += 9) {
    ctx.beginPath()
    for (let i = 0; i <= 360; i += 2) {
      const a = (i * Math.PI) / 180
      const rr = r + Math.sin(a * 12 + r * 0.05) * 3
      const x = C + Math.cos(a) * rr, y = C + Math.sin(a) * rr
      if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y)
    }
    ctx.stroke()
  }
}

/** Almond-shaped eye centred on (x, y) with half-width w. */
function eye(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, line: number, lashes = false) {
  const h = w * 0.55
  ctx.lineWidth = line
  ctx.strokeStyle = ENGRAVE
  ctx.beginPath()
  ctx.moveTo(x - w, y)
  ctx.quadraticCurveTo(x, y - h * 1.5, x + w, y)
  ctx.quadraticCurveTo(x, y + h * 1.5, x - w, y)
  ctx.closePath()
  ctx.stroke()
  if (lashes) {
    for (let i = -4; i <= 4; i++) {
      const t = i / 5
      const px = x + t * w * 0.9, py = y - h * 0.75 * (1 - t * t) - line
      ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(px + t * w * 0.12, py - w * 0.16); ctx.stroke()
    }
  }
  ctx.beginPath(); ctx.arc(x, y, h * 0.62, 0, Math.PI * 2); ctx.stroke()
  ctx.fillStyle = ENGRAVE
  ctx.beginPath(); ctx.arc(x, y, h * 0.26, 0, Math.PI * 2); ctx.fill()
}

function ringText(ctx: CanvasRenderingContext2D, text: string, radius: number, size: number) {
  ctx.save()
  ctx.translate(C, C)
  ctx.fillStyle = ENGRAVE
  ctx.font = `600 ${size}px "IBM Plex Mono", ui-monospace, monospace`
  ctx.textAlign = 'center'
  ctx.textBaseline = 'middle'
  const step = (Math.PI * 2) / text.length
  for (let i = 0; i < text.length; i++) {
    ctx.save()
    ctx.rotate(i * step)
    ctx.translate(0, -radius)
    ctx.fillText(text[i], 0, 0)
    ctx.restore()
  }
  ctx.restore()
}

function texture(el: HTMLCanvasElement, srgb = true) {
  const t = new CanvasTexture(el)
  if (srgb) t.colorSpace = SRGBColorSpace
  t.anisotropy = 8
  return t
}

/** Colour map plus a blurred copy as height: soft relief instead of hard steps. */
function face(el: HTMLCanvasElement): Face {
  const h = document.createElement('canvas')
  h.width = el.width
  h.height = el.height
  const hc = h.getContext('2d')!
  hc.filter = 'blur(2.2px)'
  hc.drawImage(el, 0, 0)
  return { map: texture(el), bump: texture(h, false) }
}

/** Front: one large eye ringed by the hundred watchers of Argus Panoptes. */
export function frontFace(): Face {
  const [el, ctx] = canvas()
  base(ctx)
  ringText(ctx, 'PANOPTES · ΠΑΝΟΠΤΗΣ · SEES ALL · ', C * 0.8, 34)
  const n = 20
  for (let i = 0; i < n; i++) {
    const a = (i / n) * Math.PI * 2
    eye(ctx, C + Math.cos(a) * C * 0.66, C + Math.sin(a) * C * 0.66, 30, 5)
  }
  ctx.lineWidth = 6
  ctx.strokeStyle = ENGRAVE
  ctx.beginPath(); ctx.arc(C, C, C * 0.56, 0, Math.PI * 2); ctx.stroke()
  // Raised disc under the main eye so it reads as a separate struck relief.
  ctx.fillStyle = '#e4e4e8'
  ctx.beginPath(); ctx.ellipse(C, C, 250, 150, 0, 0, Math.PI * 2); ctx.fill()
  // Iris rays.
  for (let i = 0; i < 64; i++) {
    const a = (i / 64) * Math.PI * 2
    ctx.lineWidth = 3
    ctx.beginPath()
    ctx.moveTo(C + Math.cos(a) * 62, C + Math.sin(a) * 62)
    ctx.lineTo(C + Math.cos(a) * 108, C + Math.sin(a) * 108)
    ctx.stroke()
  }
  eye(ctx, C, C, 220, 14, true)
  ctx.fillStyle = '#f6f6f8'
  ctx.beginPath(); ctx.arc(C - 18, C - 22, 12, 0, Math.PI * 2); ctx.fill()
  return face(el)
}

const MARK: Record<Level, string> = { safe: '✓', suspicious: '!', danger: '✕', unknown: '?' }
const WORD: Record<Level, string> = { safe: 'GÜVENLİ', suspicious: 'ŞÜPHELİ', danger: 'TEHLİKE', unknown: 'BELİRSİZ' }

/** Back: blank seal while idle, the verdict once the coin lands. */
export function backFace(level?: Level, risk?: number | null): Face {
  const [el, ctx] = canvas()
  base(ctx)
  ctx.fillStyle = ENGRAVE
  ctx.textAlign = 'center'
  ctx.textBaseline = 'middle'
  if (!level) {
    ringText(ctx, '· VERDICT · HÜKÜM · VERDICT · HÜKÜM ', C * 0.8, 34)
    ctx.font = '600 300px "Schibsted Grotesk", system-ui, sans-serif'
    ctx.fillText('Π', C, C + 10)
    return face(el)
  }
  ringText(ctx, `· ${WORD[level]} · ${WORD[level]} · ${WORD[level]} `, C * 0.8, 38)
  ctx.font = '700 300px "Schibsted Grotesk", system-ui, sans-serif'
  ctx.fillText(risk == null ? MARK[level] : String(risk), C, C - 30)
  ctx.font = '600 52px "IBM Plex Mono", ui-monospace, monospace'
  ctx.fillText(risk == null ? WORD[level] : 'RİSK / 100', C, C + 170)
  return face(el)
}

/**
 * Faces the coin flicks through while scanning, one per half turn: each reads
 * like a different identity being checked (a hash grid, a fingerprint).
 */
export function scanFaces(): Face[] {
  const hexFace = (() => {
    const [el, ctx] = canvas()
    base(ctx)
    ringText(ctx, '· SHA256 · HASH · DIGEST · SHA256 · HASH ', C * 0.8, 32)
    ctx.fillStyle = ENGRAVE
    ctx.font = '600 30px "IBM Plex Mono", ui-monospace, monospace'
    ctx.textAlign = 'center'
    const hex = '0123456789ABCDEF'
    let seed = 7
    for (let row = -6; row <= 6; row++) {
      let line = ''
      for (let i = 0; i < 10; i++) { seed = (seed * 9301 + 49297) % 233280; line += hex[seed % 16] }
      if (Math.abs(row) * 52 < C * 0.55) ctx.fillText(line.replace(/(.{2})/g, '$1 ').trim(), C, C + row * 46)
    }
    ctx.lineWidth = 5
    ctx.strokeStyle = ENGRAVE
    ctx.strokeRect(C - 120, C - 120, 240, 240)
    return face(el)
  })()
  const printFace = (() => {
    const [el, ctx] = canvas()
    base(ctx)
    ringText(ctx, '· IDENTITY · KİMLİK · IDENTITY · KİMLİK ', C * 0.8, 32)
    ctx.strokeStyle = ENGRAVE
    ctx.lineWidth = 6
    for (let r = 24; r < 260; r += 18) {
      ctx.beginPath()
      for (let i = 0; i <= 300; i += 3) {
        const a = ((i - 60) * Math.PI) / 180
        const rr = r + Math.sin(a * 5 + r * 0.09) * 6
        const x = C + Math.cos(a) * rr * 0.8, y = C - 20 + Math.sin(a) * rr
        if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y)
      }
      ctx.stroke()
    }
    return face(el)
  })()
  return [hexFace, printFace]
}

/** Flat card canvas (no rotation: extruded shapes get planar UVs). */
function card(w: number, h: number, tone: string): [HTMLCanvasElement, CanvasRenderingContext2D] {
  const el = document.createElement('canvas')
  el.width = w; el.height = h
  const ctx = el.getContext('2d')!
  const g = ctx.createLinearGradient(0, 0, w, h)
  g.addColorStop(0, tone)
  g.addColorStop(1, '#8e8e94')
  ctx.fillStyle = g
  ctx.fillRect(0, 0, w, h)
  // Brushed finish: faint horizontal streaks.
  let seed = 3
  for (let y = 0; y < h; y += 2) {
    seed = (seed * 16807) % 2147483647
    ctx.fillStyle = `rgba(255,255,255,${(seed / 2147483647) * 0.06})`
    ctx.fillRect(0, y, w, 1)
  }
  return [el, ctx]
}

function chip(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number) {
  ctx.fillStyle = '#d9d9de'
  ctx.beginPath(); ctx.roundRect(x, y, w, h, w * 0.14); ctx.fill()
  ctx.strokeStyle = ENGRAVE
  ctx.lineWidth = 4
  ctx.beginPath()
  ctx.moveTo(x + w * 0.33, y); ctx.lineTo(x + w * 0.33, y + h)
  ctx.moveTo(x + w * 0.67, y); ctx.lineTo(x + w * 0.67, y + h)
  ctx.moveTo(x, y + h * 0.5); ctx.lineTo(x + w * 0.33, y + h * 0.5)
  ctx.moveTo(x + w * 0.67, y + h * 0.5); ctx.lineTo(x + w, y + h * 0.5)
  ctx.moveTo(x + w * 0.33, y + h * 0.3); ctx.lineTo(x + w * 0.67, y + h * 0.3)
  ctx.moveTo(x + w * 0.33, y + h * 0.7); ctx.lineTo(x + w * 0.67, y + h * 0.7)
  ctx.stroke()
}

/**
 * The other things a phisher is after, which the coin morphs into mid-flip:
 * a bank card, a SIM (SMS) and an envelope (e-mail). Numbers are fake.
 */
export function bankCard(): Face {
  const [el, ctx] = card(1024, 646, '#c6c6cb')
  chip(ctx, 110, 210, 150, 116)
  ctx.strokeStyle = '#2b2b30'; ctx.lineWidth = 7
  for (let i = 0; i < 3; i++) { ctx.beginPath(); ctx.arc(330, 268, 26 + i * 20, -0.7, 0.7); ctx.stroke() }
  ctx.fillStyle = '#ececf0'
  ctx.font = '600 70px "IBM Plex Mono", ui-monospace, monospace'
  ctx.fillText('0000 0000 0000 0000', 110, 450)
  ctx.font = '600 34px "IBM Plex Mono", ui-monospace, monospace'
  ctx.fillText('PANOPTES · TEST', 110, 545)
  ctx.fillText('00/00', 700, 545)
  ctx.strokeStyle = '#ececf0'; ctx.lineWidth = 6
  ctx.beginPath(); ctx.arc(830, 130, 52, 0, Math.PI * 2); ctx.stroke()
  ctx.beginPath(); ctx.arc(900, 130, 52, 0, Math.PI * 2); ctx.stroke()
  return face(el)
}

export function simCard(): Face {
  const [el, ctx] = card(1024, 682, '#d0d0d5')
  chip(ctx, 300, 170, 424, 340)
  ctx.fillStyle = ENGRAVE
  ctx.font = '600 40px "IBM Plex Mono", ui-monospace, monospace'
  ctx.fillText('SMS · 0000', 80, 620)
  ctx.fillText('SIM', 860, 110)
  return face(el)
}

export function envelope(): Face {
  const [el, ctx] = card(1024, 682, '#d6d6db')
  ctx.strokeStyle = ENGRAVE
  ctx.lineWidth = 10
  ctx.beginPath(); ctx.moveTo(40, 40); ctx.lineTo(512, 400); ctx.lineTo(984, 40); ctx.stroke()
  ctx.lineWidth = 6
  ctx.beginPath(); ctx.moveTo(40, 642); ctx.lineTo(400, 320); ctx.moveTo(984, 642); ctx.lineTo(624, 320); ctx.stroke()
  ctx.fillStyle = ENGRAVE
  ctx.font = '700 150px "Schibsted Grotesk", system-ui, sans-serif'
  ctx.textAlign = 'center'
  ctx.fillText('@', 512, 600)
  return face(el)
}

/** Micro scratches and pitting for the roughness channel (not colour). */
export function roughness(): Texture {
  const [el, ctx] = canvas(false)
  ctx.fillStyle = '#4a4a4a'
  ctx.fillRect(0, 0, S, S)
  let seed = 11
  const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647
  for (let i = 0; i < 9000; i++) {
    const v = 40 + rnd() * 70
    ctx.fillStyle = `rgb(${v},${v},${v})`
    ctx.fillRect(rnd() * S, rnd() * S, 2, 2)
  }
  ctx.lineWidth = 1
  for (let i = 0; i < 260; i++) {
    const v = 110 + rnd() * 90
    ctx.strokeStyle = `rgba(${v},${v},${v},0.55)`
    const x = rnd() * S, y = rnd() * S, a = rnd() * Math.PI, l = 30 + rnd() * 160
    ctx.beginPath(); ctx.moveTo(x, y); ctx.lineTo(x + Math.cos(a) * l, y + Math.sin(a) * l); ctx.stroke()
  }
  return texture(el, false)
}

/** Reeded edge. */
export function edge() {
  const el = document.createElement('canvas')
  el.width = 64; el.height = 8
  const ctx = el.getContext('2d')!
  ctx.fillStyle = METAL
  ctx.fillRect(0, 0, 64, 8)
  ctx.fillStyle = '#76767c'
  for (let x = 0; x < 64; x += 8) ctx.fillRect(x, 0, 3, 8)
  const t = texture(el)
  t.wrapS = RepeatWrapping
  t.repeat.set(48, 1)
  return t
}
