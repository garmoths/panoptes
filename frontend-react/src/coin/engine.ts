/**
 * The coin scene. A struck-metal object is lit like a studio product shot and
 * choreographed in snaps: hold, whip-flip, hold. Mid-flip, edge-on, it can
 * morph into the other things a phisher is after (a bank card, a SIM, an
 * envelope); it always lands back on the coin, whose back face is the verdict.
 * Gyro rings and metal debris orbit it.
 *
 * Each frame renders off-screen, feeds a decaying trail buffer (fast flips
 * leave rings of light) and is composited through one shader: bloom, glitch
 * (band shifts, tears, blocks, negative flashes), colour grades during flips
 * (cyan duotone, thermal), a scan line and the dot-matrix dissolve.
 *
 * HUD tags are pinned to points on the visible face and turn with it; the
 * stage draws link lines between them and corner marks around the object.
 */
import {
  ACESFilmicToneMapping, BoxGeometry, Color, CylinderGeometry, ExtrudeGeometry, Group, InstancedMesh,
  LinearMipmapLinearFilter, Mesh, MeshBasicMaterial, MeshStandardMaterial, Object3D, OrthographicCamera,
  PerspectiveCamera, PlaneGeometry, PMREMGenerator, PointLight, Scene, ShaderMaterial, Shape, SpotLight,
  SRGBColorSpace, TetrahedronGeometry, TorusGeometry, Vector3, WebGLRenderer, WebGLRenderTarget, type Texture,
} from 'three'
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js'
import type { Level } from '../lib/analyze'
import { backFace, bankCard, edge, envelope, frontFace, roughness, scanFaces, simCard, type Face } from './textures'

export type Phase = 'idle' | 'scanning' | 'result'

const TINT: Record<Level | 'idle', [number, number, number]> = {
  idle: [1, 1, 1],
  safe: [0.29, 0.87, 0.5],
  suspicious: [0.98, 0.8, 0.08],
  danger: [0.97, 0.29, 0.29],
  unknown: [0.63, 0.63, 0.67],
}

const RADIUS = 1.45
const HALF_DEPTH = 0.08
const TAU = Math.PI * 2
const CAMERA_Z = 8

const VERT = /* glsl */`
varying vec2 vUv;
void main() { vUv = uv; gl_Position = vec4(position.xy, 0.0, 1.0); }`

/** Trail: keep the brighter of this frame and a fading copy of the last. */
const TRAIL = /* glsl */`
precision highp float;
uniform sampler2D tScene, tPrev;
uniform float uDecay;
varying vec2 vUv;
void main() {
  vec3 s = texture2D(tScene, vUv).rgb;
  vec3 p = texture2D(tPrev, vUv).rgb * uDecay;
  gl_FragColor = vec4(max(s, p), 1.0);
}`

const FRAG = /* glsl */`
precision highp float;
uniform sampler2D tScene;
uniform vec2 uRes;
uniform float uTime, uGlitch, uScan, uDot, uSplit, uBloom, uGrade, uGradeAmt;
uniform vec3 uTint;
varying vec2 vUv;

float hash(vec2 p) { return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453); }
float luma(vec3 c) { return dot(c, vec3(0.299, 0.587, 0.114)); }

vec3 cyanGrade(float x) {
  return mix(vec3(0.0, 0.025, 0.04), vec3(0.45, 0.9, 1.0), smoothstep(0.02, 0.9, x)) + smoothstep(0.85, 1.0, x) * 0.35;
}
vec3 thermalGrade(float x) {
  vec3 c = mix(vec3(0.02, 0.0, 0.07), vec3(0.32, 0.04, 0.55), smoothstep(0.0, 0.25, x));
  c = mix(c, vec3(0.92, 0.16, 0.5), smoothstep(0.22, 0.5, x));
  c = mix(c, vec3(1.0, 0.52, 0.1), smoothstep(0.48, 0.78, x));
  return mix(c, vec3(1.0, 0.96, 0.78), smoothstep(0.8, 1.0, x));
}

vec3 photoAt(vec2 uv, float split) {
  vec3 c = vec3(
    texture2D(tScene, uv + vec2(split, 0.0)).r,
    texture2D(tScene, uv).g,
    texture2D(tScene, uv - vec2(split, 0.0)).b);
  // Cheap bloom from the trail buffer's mip chain.
  vec3 b = max(texture2D(tScene, uv, 2.0).rgb - 0.55, 0.0) * 0.55
         + max(texture2D(tScene, uv, 3.5).rgb - 0.45, 0.0) * 0.8
         + max(texture2D(tScene, uv, 5.0).rgb - 0.4, 0.0) * 1.1;
  return c + b * uBloom;
}

void main() {
  vec2 uv = vUv;
  float tick = floor(uTime * 20.0);
  // Glitch 1: shift random horizontal bands.
  float band = floor(uv.y * 34.0);
  if (hash(vec2(band, tick)) < uGlitch * 0.5) uv.x += (hash(vec2(band, tick + 7.0)) - 0.5) * 0.28 * uGlitch;
  // Glitch 2: a tear, a whole slab of the frame jumps up or down.
  float slab = floor(uv.y * 6.0);
  if (hash(vec2(slab, tick * 0.5)) < uGlitch * 0.12) uv.y += (hash(vec2(slab, tick + 3.0)) - 0.5) * 0.08;
  // Glitch 3: blocky pixelation in random tiles.
  vec2 tile = floor(uv * uRes / 64.0);
  if (hash(tile + tick * 0.13) < uGlitch * 0.2) {
    vec2 px = vec2(12.0 + 10.0 * hash(tile)) / uRes;
    uv = (floor(uv / px) + 0.5) * px;
  }
  float split = 0.0012 + 0.022 * uGlitch;
  vec3 photo = photoAt(uv, split);
  // Studio grade: crush blacks, lift highlights.
  photo = pow(max(photo, 0.0), vec3(1.1)) * 1.1;
  // Colour grades that flash in while the object whips round.
  float L = clamp(luma(photo), 0.0, 1.0);
  vec3 graded = uGrade < 0.5 ? photo : uGrade < 1.5 ? cyanGrade(L) : thermalGrade(L);
  photo = mix(photo, graded, uGradeAmt);
  // Glitch 4: rare negative flashes.
  float neg = step(hash(vec2(tick * 0.37, 3.0)), uGlitch * 0.08);
  photo = mix(photo, vec3(1.0) - photo, neg);

  // Dot matrix: sample the scene per cell, draw a disc sized by brightness.
  vec2 cell = vec2(uDot) / uRes;
  vec2 c = (floor(uv / cell) + 0.5) * cell;
  float l = luma(texture2D(tScene, c).rgb);
  float pulse = 0.72 + 0.28 * sin(uTime * 2.4 - c.x * 14.0 + c.y * 5.0);
  float r = 0.5 * sqrt(l) * pulse;
  float d = length((uv - c) / cell);
  vec3 dotTint = mix(uTint, graded / max(L, 0.2) * 0.6, uGradeAmt * 0.6);
  vec3 dots = dotTint * smoothstep(r, r - 0.12, d) * (0.35 + 0.9 * l);

  float edge = uSplit + 0.035 * sin(uv.y * 7.0 + uTime * 0.9) + 0.015 * sin(uv.y * 23.0 - uTime * 1.7);
  float m = smoothstep(edge - 0.05, edge + 0.05, uv.x);
  vec3 col = mix(photo * mix(vec3(1.0), uTint, 0.35), dots, m);

  // Scan line sweeping top to bottom.
  float sy = fract(uTime * 0.7);
  col += uScan * uTint * 0.5 * smoothstep(0.012, 0.0, abs(uv.y - (1.0 - sy)));
  // Vignette keeps the eye on the object.
  vec2 q = vUv - 0.5;
  col *= 1.0 - dot(q, q) * 0.9;
  gl_FragColor = vec4(col, 1.0);
}`

const easeOutCubic = (t: number) => 1 - Math.pow(1 - t, 3)
/** Snappy in-out: slow start, a fast whip through the middle, hard stop. */
const easeInOutSine = (t: number) => (1 - Math.cos(Math.PI * t)) / 2
const FADE_DUR = 0.45 // seconds for the object crossfade
const easeSnap = (t: number) => (t < 0.5 ? 16 * t ** 5 : 1 - Math.pow(-2 * t + 2, 5) / 2)

/** A HUD tag pinned to a point on the face, in units of the coin radius. */
export interface Anchor { el: HTMLElement; x: number; y: number }
export interface Overlay { lines: SVGLineElement[]; corners: SVGPathElement[] }

interface Flip {
  fromX: number; toX: number; fromY: number; toY: number; t: number; dur: number; lift: number; land: boolean
  /** Object to morph into once the flip is edge-on. */
  morph: number | null
}

interface Shaped { mesh: Mesh; outline: Vector3[] }

/** Rounded rectangle (optionally with one clipped corner, like a SIM). */
function cardShape(w: number, h: number, r: number, clip = 0) {
  const s = new Shape()
  const x = -w / 2, y = -h / 2
  s.moveTo(x + r, y)
  s.lineTo(x + w - r, y); s.quadraticCurveTo(x + w, y, x + w, y + r)
  if (clip) { s.lineTo(x + w, y + h - clip); s.lineTo(x + w - clip, y + h) }
  else { s.lineTo(x + w, y + h - r); s.quadraticCurveTo(x + w, y + h, x + w - r, y + h) }
  s.lineTo(x + r, y + h); s.quadraticCurveTo(x, y + h, x, y + h - r)
  s.lineTo(x, y + r); s.quadraticCurveTo(x, y, x + r, y)
  return s
}

export class CoinEngine {
  private renderer: WebGLRenderer
  private scene = new Scene()
  private camera = new PerspectiveCamera(30, 1, 0.1, 60)
  private quad = new Mesh(new PlaneGeometry(2, 2))
  private postScene = new Scene()
  private postCamera = new OrthographicCamera(-1, 1, 1, -1, 0, 1)
  private trailMat: ShaderMaterial
  private postMat: ShaderMaterial
  private sceneRT = new WebGLRenderTarget(1, 1)
  private trailRT = [0, 1].map(() => new WebGLRenderTarget(1, 1, { generateMipmaps: true, minFilter: LinearMipmapLinearFilter }))
  private ping = 0
  private coin = new Group()
  private objects: Shaped[] = []
  private current = 0
  /** Object fading out while `current` fades in (scale crossfade), and its progress. */
  private leaving: number | null = null
  private fade = 1
  private back: MeshStandardMaterial
  private key: SpotLight
  private rim: PointLight
  private rings = new Group()
  private ringMats: MeshBasicMaterial[] = []
  private debris: InstancedMesh
  private debrisSeed: { r: number; incl: number; node: number; phase: number; speed: number; spin: number; size: number }[] = []
  private dummy = new Object3D()
  private orbit = 0
  private textures: Texture[] = []
  private scan: Face[]
  private scanIndex = 0
  private raf = 0
  private last = 0
  private time = 0
  // Rotation is the flip state plus a gentle sway layered on top.
  private flipX = 0
  private flipY = 0
  private flip: Flip | null = null
  private nextFlip = 1.2
  private angularSpeed = 0
  private glitch = 0
  private grade = 0
  private gradeAmt = 0
  private scanAmt = 0
  private split = 0.56
  private tint = new Color(1, 1, 1)
  private tintGoal = new Color(1, 1, 1)
  private phase: Phase = 'idle'
  private visible = true
  private anchors: Anchor[] = []
  private overlay: Overlay | null = null
  private observer: ResizeObserver
  private io: IntersectionObserver
  private reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  // The object leans toward the mouse; smoothed so it reads as weight, not jitter.
  private pointer = { x: 0, y: 0 }
  private tilt = { x: 0, y: 0 }
  private onPointer = (e: PointerEvent) => {
    if (e.pointerType !== 'mouse') return
    const r = this.canvas.getBoundingClientRect()
    this.pointer.x = Math.max(-1, Math.min(1, (e.clientX - (r.left + r.width / 2)) / (r.width / 2)))
    this.pointer.y = Math.max(-1, Math.min(1, (e.clientY - (r.top + r.height / 2)) / (r.height / 2)))
  }

  constructor(private canvas: HTMLCanvasElement) {
    this.renderer = new WebGLRenderer({ canvas, antialias: true, powerPreference: 'high-performance' })
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 1.75))
    this.renderer.toneMapping = ACESFilmicToneMapping
    this.renderer.toneMappingExposure = 1.3
    this.renderer.outputColorSpace = SRGBColorSpace
    this.scene.background = new Color(0x000000)
    const pmrem = new PMREMGenerator(this.renderer)
    this.scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture
    pmrem.dispose()
    this.camera.position.set(0, 0, CAMERA_Z)

    // Hard key light near the lens that slowly sweeps across the relief.
    this.key = new SpotLight(0xffffff, 520, 26, 0.5, 0.6, 1)
    this.key.position.set(-1.8, 2.6, 6.5)
    this.key.target = this.coin
    this.rim = new PointLight(0xffffff, 55, 12)
    this.rim.position.set(3, 1.5, -2.5)
    this.scene.add(this.key, this.rim)

    const rough = roughness()
    const metal = { metalness: 1, roughness: 0.4, roughnessMap: rough, envMapIntensity: 0.85 }
    const front = frontFace(), back = backFace(), side = edge()
    this.scan = scanFaces()
    this.textures.push(front.map, front.bump, back.map, back.bump, side, rough, ...this.scan.flatMap(f => [f.map, f.bump]))

    // 0: the coin.
    this.back = new MeshStandardMaterial({ ...metal, map: back.map, bumpMap: back.bump, bumpScale: 3.2 })
    const coinGeo = new CylinderGeometry(RADIUS, RADIUS, HALF_DEPTH * 2, 180, 1)
    coinGeo.rotateX(Math.PI / 2)
    const ring = Array.from({ length: 24 }, (_, i) => new Vector3(Math.cos((i / 24) * TAU) * RADIUS, Math.sin((i / 24) * TAU) * RADIUS, 0))
    this.objects.push({
      mesh: new Mesh(coinGeo, [
        new MeshStandardMaterial({ ...metal, map: side, bumpMap: side, bumpScale: 1.5 }),
        new MeshStandardMaterial({ ...metal, map: front.map, bumpMap: front.bump, bumpScale: 3.2 }),
        this.back,
      ]),
      outline: ring,
    })
    // 1-3: card, SIM, envelope (extruded, bevelled slabs).
    const slab = (face: Face, w: number, h: number, r: number, clip = 0): Shaped => {
      this.textures.push(face.map, face.bump)
      const geo = new ExtrudeGeometry(cardShape(w, h, r, clip), { depth: 0.07, bevelEnabled: true, bevelThickness: 0.025, bevelSize: 0.025, bevelSegments: 3, curveSegments: 10 })
      geo.center()
      // Planar UVs across the face so the canvas maps edge to edge.
      const pos = geo.attributes.position, uv = geo.attributes.uv
      for (let i = 0; i < pos.count; i++) uv.setXY(i, pos.getX(i) / w + 0.5, pos.getY(i) / h + 0.5)
      uv.needsUpdate = true
      const mesh = new Mesh(geo, [
        new MeshStandardMaterial({ ...metal, map: face.map, bumpMap: face.bump, bumpScale: 2.4 }),
        new MeshStandardMaterial({ ...metal, color: 0x9a9aa0 }),
      ])
      const hw = w / 2 + 0.03, hh = h / 2 + 0.03
      return { mesh, outline: [new Vector3(-hw, -hh, 0), new Vector3(hw, -hh, 0), new Vector3(hw, hh, 0), new Vector3(-hw, hh, 0)] }
    }
    this.objects.push(slab(bankCard(), 3.3, 2.08, 0.18), slab(simCard(), 2.6, 1.73, 0.12, 0.42), slab(envelope(), 3.1, 2.07, 0.06))
    this.objects.forEach((o, i) => { o.mesh.visible = i === 0; this.coin.add(o.mesh) })
    this.scene.add(this.coin)

    // Gyro rings with tick marks: white, unlit, so they streak in the trail.
    const ringDefs = [{ r: 2.15, tube: 0.007, tiltX: 1.22, tiltY: 0.25 }, { r: 2.45, tube: 0.005, tiltX: -1.05, tiltY: -0.5 }]
    for (const def of ringDefs) {
      const g = new Group()
      const mat = new MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.55 })
      this.ringMats.push(mat)
      g.add(new Mesh(new TorusGeometry(def.r, def.tube, 6, 240), mat))
      const ticks = new InstancedMesh(new BoxGeometry(0.018, 0.09, 0.018), mat, 36)
      for (let i = 0; i < 36; i++) {
        const a = (i / 36) * TAU
        this.dummy.position.set(Math.cos(a) * def.r, Math.sin(a) * def.r, 0)
        this.dummy.rotation.set(0, 0, a)
        this.dummy.scale.setScalar(i % 9 === 0 ? 2.2 : 1)
        this.dummy.updateMatrix()
        ticks.setMatrixAt(i, this.dummy.matrix)
      }
      g.add(ticks)
      g.rotation.set(def.tiltX, def.tiltY, 0)
      this.rings.add(g)
    }
    this.scene.add(this.rings)

    // Metal debris orbiting on tilted paths.
    const N = this.reduced ? 24 : 70
    this.debris = new InstancedMesh(new TetrahedronGeometry(1), new MeshStandardMaterial({ ...metal, roughness: 0.3 }), N)
    for (let i = 0; i < N; i++) {
      this.debrisSeed.push({
        r: 1.85 + Math.random() * 1.1, incl: (Math.random() - 0.5) * 1.4, node: Math.random() * TAU,
        phase: Math.random() * TAU, speed: 0.5 + Math.random() * 0.9, spin: Math.random() * 4, size: 0.018 + Math.random() * 0.05,
      })
    }
    this.scene.add(this.debris)

    this.trailMat = new ShaderMaterial({
      vertexShader: VERT, fragmentShader: TRAIL,
      uniforms: { tScene: { value: this.sceneRT.texture }, tPrev: { value: null }, uDecay: { value: 0 } },
    })
    this.postMat = new ShaderMaterial({
      vertexShader: VERT, fragmentShader: FRAG,
      uniforms: {
        tScene: { value: null }, uRes: { value: [1, 1] }, uTime: { value: 0 }, uGlitch: { value: 0 }, uScan: { value: 0 },
        uDot: { value: 7 }, uSplit: { value: 0.56 }, uBloom: { value: 0.9 }, uGrade: { value: 0 }, uGradeAmt: { value: 0 },
        uTint: { value: this.tint },
      },
    })
    this.postScene.add(this.quad)

    this.observer = new ResizeObserver(() => this.resize())
    this.observer.observe(canvas)
    this.io = new IntersectionObserver(([e]) => { this.visible = e.isIntersecting })
    this.io.observe(canvas)
    this.resize()
    if (!this.reduced) window.addEventListener('pointermove', this.onPointer, { passive: true })
    this.raf = requestAnimationFrame(this.frame)
  }

  setAnchors(anchors: Anchor[], overlay?: Overlay) {
    this.anchors = anchors
    this.overlay = overlay ?? null
  }

  setPhase(phase: Phase, level?: Level, risk?: number | null) {
    if (phase === this.phase && phase !== 'result') return
    this.phase = phase
    if (phase === 'result' && level) {
      this.setBack(backFace(level, risk), true)
      this.tintGoal.setRGB(...TINT[level])
      this.back.color.setRGB(...TINT[level]).lerp(new Color(1, 1, 1), 0.55).multiplyScalar(0.85)
      // Land on the coin's back face after two more turns, upright, a little
      // off-axis so the key light does not blow the verdict out.
      const rest = Math.PI - 0.32
      const toY = Math.ceil((this.flipY - rest) / TAU) * TAU + rest + TAU * 2
      const toX = Math.round(this.flipX / TAU) * TAU
      this.flip = { fromX: this.flipX, toX, fromY: this.flipY, toY, t: 0, dur: this.reduced ? 0.6 : 1.5, lift: this.reduced ? 0 : 0.4, land: true, morph: 0 }
    } else {
      this.tintGoal.setRGB(...TINT.idle)
      if (phase === 'idle') {
        this.setBack(backFace(), true)
        this.back.color.setRGB(1, 1, 1)
        const toY = Math.round(this.flipY / TAU) * TAU, toX = Math.round(this.flipX / TAU) * TAU
        this.flip = { fromX: this.flipX, toX, fromY: this.flipY, toY, t: 0, dur: 0.8, lift: 0, land: true, morph: 0 }
        this.nextFlip = this.time + 2
      } else {
        this.flip = null
        this.nextFlip = this.time
      }
    }
  }

  /** Swap the coin's back face; `own` faces are disposed when replaced. */
  private ownedBack: Face | null = null
  private setBack(face: Face, own: boolean) {
    this.back.map = face.map
    this.back.bumpMap = face.bump
    this.back.needsUpdate = true
    if (this.ownedBack && this.ownedBack !== face) { this.ownedBack.map.dispose(); this.ownedBack.bump.dispose() }
    this.ownedBack = own ? face : null
  }

  private show(i: number) {
    if (i === this.current) return
    if (this.leaving !== null) this.endFade()
    this.leaving = this.current
    this.current = i
    this.fade = 0
    const m = this.objects[i].mesh
    m.scale.setScalar(0.001)
    m.visible = true
  }

  private endFade() {
    if (this.leaving !== null) {
      const m = this.objects[this.leaving].mesh
      m.visible = false
      m.scale.setScalar(1)
      this.leaving = null
    }
    this.objects[this.current].mesh.scale.setScalar(1)
    this.fade = 1
  }

  /** Smooth swap: the old object shrinks away while the new one grows in. */
  private stepFade(dt: number) {
    if (this.leaving === null) return
    this.fade = Math.min(this.fade + dt / FADE_DUR, 1)
    const e = easeInOutSine(this.fade)
    this.objects[this.current].mesh.scale.setScalar(Math.max(e, 0.001))
    this.objects[this.leaving].mesh.scale.setScalar(Math.max(1 - e, 0.001))
    if (this.fade >= 1) this.endFade()
  }

  private resize() {
    const { clientWidth: w, clientHeight: h } = this.canvas
    if (!w || !h) return
    this.renderer.setSize(w, h, false)
    const pr = this.renderer.getPixelRatio()
    this.sceneRT.setSize(w * pr, h * pr)
    this.trailRT.forEach(t => t.setSize(w * pr, h * pr))
    this.postMat.uniforms.uRes.value = [w * pr, h * pr]
    this.postMat.uniforms.uDot.value = Math.round((w < 520 ? 6 : 8) * pr)
    this.camera.aspect = w / h
    // Keep the object and its rings in frame on narrow screens.
    this.camera.position.z = w / h < 1 ? CAMERA_Z / Math.max(w / h, 0.62) : CAMERA_Z
    this.camera.updateProjectionMatrix()
  }

  /** Which face looks at the camera: +1 front, -1 back, 0 edge-on. */
  private facing() {
    return new Vector3(0, 0, 1).applyQuaternion(this.coin.quaternion).z
  }

  private startFlip(scanning: boolean) {
    const r = Math.random()
    const alongX = scanning ? Math.random() < 0.4 : r < 0.3
    // Scanning whips one to three and a half turns; idle does one or two full turns.
    const turn = scanning ? Math.PI * [1, 3][Math.floor(Math.random() * 2)] : TAU
    const dir = Math.random() < 0.5 ? -1 : 1
    if (scanning && this.current === 0 && this.facing() > 0) {
      // The coin's back is hidden: give it the next identity to reveal.
      this.setBack(this.scan[this.scanIndex % this.scan.length], false)
      this.scanIndex++
    }
    // Every flip moves to the next object in order: coin → card → SIM → mail → coin.
    const morph: number | null = (this.current + 1) % this.objects.length
    // Pick a colour grade for this flip (or none).
    const g = Math.random()
    this.grade = scanning ? (g < 0.4 ? 2 : g < 0.8 ? 1 : 0) : g < 0.35 ? 1 : g < 0.5 ? 2 : 0
    this.flip = {
      fromX: this.flipX, toX: this.flipX + (alongX ? turn * dir : 0),
      fromY: this.flipY, toY: this.flipY + (alongX ? 0 : turn * dir),
      t: 0, dur: scanning ? 0.6 + Math.random() * 0.2 : 1.4, lift: scanning ? 0.12 : 0.28, land: false, morph,
    }
  }

  private frame = (now: number) => {
    this.raf = requestAnimationFrame(this.frame)
    const dt = Math.min((now - (this.last || now)) / 1000, 0.05)
    this.last = now
    if (!this.visible || document.hidden) return
    this.time += dt
    const scanning = this.phase === 'scanning'
    const prevX = this.flipX, prevY = this.flipY

    if (this.reduced && scanning) {
      // No snaps for reduced motion: a slow, steady turn.
      this.flipY += 0.7 * dt
    } else if (this.flip) {
      const F = this.flip
      F.t = Math.min(F.t + dt / F.dur, 1)
      const e = F.land ? easeOutCubic(F.t) : scanning ? easeSnap(F.t) : easeInOutSine(F.t)
      this.flipX = F.fromX + (F.toX - F.fromX) * e
      this.flipY = F.fromY + (F.toY - F.fromY) * e
      this.coin.position.y = Math.sin(F.t * Math.PI) * F.lift
      // Morph while edge-on, so the swap hides inside the motion.
      if (F.morph !== null && (Math.abs(this.facing()) < 0.5 || F.t > 0.45)) { this.show(F.morph); F.morph = null }
      if (F.t >= 1) {
        this.flip = null
        this.coin.position.y = 0
        this.nextFlip = this.time + (scanning ? 0.15 + Math.random() * 0.15 : 2.6 + Math.random() * 1.4)
      }
    } else if (!this.reduced && this.phase !== 'result' && this.time >= this.nextFlip) {
      this.startFlip(scanning)
    }

    this.stepFade(dt)

    const turned = Math.hypot(this.flipX - prevX, this.flipY - prevY) / Math.max(dt, 1e-3)
    this.angularSpeed += (turned - this.angularSpeed) * Math.min(dt * 12, 1)
    // Sway: a slow drift so the object never looks frozen while holding.
    const ease = Math.min(dt * 4, 1)
    this.tilt.x += (this.pointer.y * 0.22 - this.tilt.x) * ease
    this.tilt.y += (this.pointer.x * 0.3 - this.tilt.y) * ease
    this.coin.rotation.x = this.flipX + Math.sin(this.time * 0.6) * 0.1 - 0.06 + this.tilt.x
    this.coin.rotation.y = this.flipY + Math.sin(this.time * 0.45) * 0.16 + 0.22 + this.tilt.y
    this.coin.rotation.z = Math.sin(this.time * 0.4) * 0.05
    this.key.position.x = -1.8 + Math.sin(this.time * 0.35) * 1.4
    this.key.position.y = 2.6 + Math.cos(this.time * 0.27) * 0.7

    const flipping = this.angularSpeed > 3
    // Orbits: rings precess, debris circles; both speed up with the action.
    const pace = this.reduced ? 0.3 : scanning ? 3.2 : flipping ? 1.8 : 0.6
    this.orbit += dt * pace
    this.rings.children.forEach((g, i) => { g.rotation.z = this.orbit * (i ? -0.7 : 0.5); g.rotation.y += dt * pace * 0.05 * (i ? 1 : -1) })
    this.rings.position.y = this.coin.position.y * 0.5
    // Rings lean less than the object: a hint of depth between the layers.
    this.rings.rotation.set(this.tilt.x * 0.45, this.tilt.y * 0.45, 0)
    this.debrisSeed.forEach((d, i) => {
      const a = d.phase + this.orbit * d.speed
      const x = Math.cos(a) * d.r, y = Math.sin(a) * d.r * 0.35, z = Math.sin(a) * d.r
      // Tilt each path around its own node.
      const cy = Math.cos(d.incl), sy = Math.sin(d.incl), cn = Math.cos(d.node), sn = Math.sin(d.node)
      const ty = y * cy - z * sy, tz = y * sy + z * cy
      this.dummy.position.set(x * cn - ty * sn, x * sn + ty * cn, tz)
      this.dummy.rotation.set(this.orbit * d.spin, this.orbit * d.spin * 0.7, 0)
      this.dummy.scale.setScalar(d.size)
      this.dummy.updateMatrix()
      this.debris.setMatrixAt(i, this.dummy.matrix)
    })
    this.debris.instanceMatrix.needsUpdate = true

    const burst = this.reduced ? 0 : scanning ? (flipping ? 1 : Math.sin(this.time * 11) > 0.5 ? 0.7 : 0.25) : flipping ? 0.45 : 0
    this.glitch += (burst - this.glitch) * Math.min(dt * 12, 1)
    const gradeGoal = this.reduced || this.phase === 'result' ? 0 : flipping ? 1 : scanning ? 0.25 : 0
    this.gradeAmt += (gradeGoal - this.gradeAmt) * Math.min(dt * (gradeGoal > this.gradeAmt ? 14 : 4), 1)
    this.scanAmt += ((scanning ? 1 : 0) - this.scanAmt) * Math.min(dt * 4, 1)
    this.tint.lerp(this.tintGoal, Math.min(dt * 3, 1))
    const splitGoal = this.phase === 'result' && !this.flip ? 0.8 : 0.56
    this.split += (splitGoal - this.split) * Math.min(dt * 2, 1)
    this.rim.color.copy(this.tint)
    this.ringMats.forEach(m => { m.color.copy(this.tint); m.opacity = scanning ? 0.85 : 0.5 })

    // Trails only while the object whips round; holds stay crisp.
    const decay = this.reduced ? 0 : Math.min(this.angularSpeed / 12, 1) * 0.9

    this.renderer.setRenderTarget(this.sceneRT)
    this.renderer.render(this.scene, this.camera)

    const prev = this.trailRT[this.ping], next = this.trailRT[1 - this.ping]
    this.trailMat.uniforms.tPrev.value = prev.texture
    this.trailMat.uniforms.uDecay.value = decay
    this.quad.material = this.trailMat
    this.renderer.setRenderTarget(next)
    this.renderer.render(this.postScene, this.postCamera)
    this.ping = 1 - this.ping

    const u = this.postMat.uniforms
    u.tScene.value = next.texture
    u.uTime.value = this.time
    u.uGlitch.value = this.glitch
    u.uScan.value = this.scanAmt
    u.uSplit.value = this.split
    u.uGrade.value = this.grade
    u.uGradeAmt.value = this.gradeAmt
    this.quad.material = this.postMat
    this.renderer.setRenderTarget(null)
    this.renderer.render(this.postScene, this.postCamera)
    this.placeHud()
  }

  /** Pin tags to the visible face, link them, and frame the object. */
  private placeHud() {
    const w = this.canvas.clientWidth, h = this.canvas.clientHeight
    const toScreen = (v: Vector3): [number, number] => {
      v.project(this.camera)
      return [(v.x * 0.5 + 0.5) * w, (-v.y * 0.5 + 0.5) * h]
    }
    this.coin.updateMatrixWorld()
    const facing = this.facing()
    const side = facing >= 0 ? 1 : -1
    const show = Math.max(0, Math.min(1, (Math.abs(facing) - 0.12) / 0.3))
    const centre = toScreen(this.coin.localToWorld(new Vector3(0, 0, 0)))

    const points = this.anchors.map(a => {
      // On the back the face is mirrored, so mirror x to stay on the motif.
      const p = toScreen(this.coin.localToWorld(new Vector3(a.x * RADIUS * side, a.y * RADIUS * 0.68, (HALF_DEPTH + 0.02) * side)))
      a.el.style.transform = `translate3d(${p[0].toFixed(1)}px, ${p[1].toFixed(1)}px, 0)`
      a.el.style.opacity = show.toFixed(2)
      a.el.dataset.side = p[0] > w - 150 ? 'left' : p[0] < 150 ? 'right' : p[0] >= centre[0] ? 'right' : 'left'
      return p
    })

    if (!this.overlay) return
    this.overlay.lines.forEach((line, i) => {
      const a = points[i], b = points[i + 1]
      if (!a || !b) return
      line.setAttribute('x1', a[0].toFixed(1)); line.setAttribute('y1', a[1].toFixed(1))
      line.setAttribute('x2', b[0].toFixed(1)); line.setAttribute('y2', b[1].toFixed(1))
      line.style.opacity = (show * 0.55).toFixed(2)
    })
    // Corner marks around the current object's on-screen bounds.
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity
    for (const o of this.objects[this.current].outline) {
      for (const z of [-HALF_DEPTH, HALF_DEPTH]) {
        const [x, y] = toScreen(this.coin.localToWorld(new Vector3(o.x, o.y, z)))
        x0 = Math.min(x0, x); y0 = Math.min(y0, y); x1 = Math.max(x1, x); y1 = Math.max(y1, y)
      }
    }
    const pad = 16, L = 16
    x0 -= pad; y0 -= pad; x1 += pad; y1 += pad
    const d = [
      `M${x0},${y0 + L} V${y0} H${x0 + L}`, `M${x1 - L},${y0} H${x1} V${y0 + L}`,
      `M${x1},${y1 - L} V${y1} H${x1 - L}`, `M${x0 + L},${y1} H${x0} V${y1 - L}`,
    ]
    this.overlay.corners.forEach((c, i) => c.setAttribute('d', d[i]))
  }

  dispose() {
    cancelAnimationFrame(this.raf)
    window.removeEventListener('pointermove', this.onPointer)
    this.observer.disconnect()
    this.io.disconnect()
    this.textures.forEach(t => t.dispose())
    if (this.ownedBack) { this.ownedBack.map.dispose(); this.ownedBack.bump.dispose() }
    this.scene.traverse(o => {
      if (o instanceof Mesh) {
        o.geometry.dispose()
        ;(Array.isArray(o.material) ? o.material : [o.material]).forEach(m => m.dispose())
      }
    })
    this.quad.geometry.dispose()
    this.trailMat.dispose()
    this.postMat.dispose()
    this.sceneRT.dispose()
    this.trailRT.forEach(t => t.dispose())
    this.renderer.dispose()
  }
}
