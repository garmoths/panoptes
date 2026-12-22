/**
 * The scene on the right. At rest the coin does not turn: its eye follows the
 * mouse and blinks, light drifts over the relief, and small versions of what can
 * be checked wait around it. The one matching the text being typed steps forward.
 * A scan flies it to the centre, turns the coin once and, edge-on, swaps it for the thing being checked (see lib/subject.ts): chain
 * links, a message bubble, an envelope, a parcel, a bank card, or the user's own
 * picture. A scanner bar sweeps that object while gyro rings and metal debris
 * circle it. The verdict turns it back into the coin, struck with the score.
 *
 * Each frame renders off-screen, feeds a decaying trail buffer (fast turns leave
 * rings of light) and is composited through one shader: bloom, glitch and a
 * colour grade during turns, the scanner bar and the dot-matrix dissolve.
 */
import {
  BoxGeometry, CapsuleGeometry, Color, Curve, CylinderGeometry, DoubleSide, ExtrudeGeometry, Group,
  HalfFloatType, InstancedMesh, LinearMipmapLinearFilter, Mesh, MeshBasicMaterial, MeshStandardMaterial, Object3D,
  OrthographicCamera, PerspectiveCamera, PlaneGeometry, PMREMGenerator, PointLight, Scene, ShaderMaterial, Shape, SpotLight,
  SphereGeometry, SRGBColorSpace, TetrahedronGeometry, TorusGeometry, TubeGeometry, Vector3, WebGLRenderer, WebGLRenderTarget,
  type CanvasTexture, type Texture,
} from 'three'
import { RoundedBoxGeometry } from 'three/addons/geometries/RoundedBoxGeometry.js'
import type { Level } from '../lib/analyze'
import type { Subject } from '../lib/subject'
import { backFace, bankCard, edge, frontFace, halo, iris, parcelLabel, picture, roughness, type Face } from './textures'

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
/** The coin is smaller at rest, to leave room for the things around it. */
const REST_SCALE = 0.8

/** Where each small object waits: angle on the ellipse, size, and a fixed pose. */
const WAITING: { name: Subject; angle: number; size: number; pose: [number, number, number] }[] = [
  { name: 'message', angle: 1.98, size: 0.24, pose: [0.1, 0.45, 0.06] },
  { name: 'mail', angle: 0.88, size: 0.24, pose: [0.15, -0.5, -0.1] },
  { name: 'card', angle: -0.62, size: 0.23, pose: [0.12, -0.3, 0.16] },
  { name: 'parcel', angle: -1.85, size: 0.27, pose: [0, 0, 0] },
  { name: 'link', angle: 3.5, size: 0.24, pose: [0, 0.3, 0] },
]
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
  // Off-screen targets are not tone mapped by three.js; without this, highlights clip to flat white.
  vec3 s = texture2D(tScene, vUv).rgb * 0.62;
  s = clamp(s * (2.51 * s + 0.03) / (s * (2.43 * s + 0.59) + 0.14), 0.0, 1.0);
  vec3 p = texture2D(tPrev, vUv).rgb * uDecay;
  gl_FragColor = vec4(max(s, p), 1.0);
}`

const FRAG = /* glsl */`
precision highp float;
uniform sampler2D tScene;
uniform vec2 uRes;
uniform float uTime, uGlitch, uScan, uDot, uSplit, uBloom, uGrade, uGradeAmt, uSweep, uAlive, uLens;
uniform vec2 uPointer;
// Frame around the object in uv: left, bottom, right, top.
uniform vec4 uBox;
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
  // Dot matrix: sample the scene per cell, draw a disc sized by brightness.
  vec2 cell = vec2(uDot) / uRes;
  vec2 c = (floor(uv / cell) + 0.5) * cell;
  float l = luma(texture2D(tScene, c).rgb);
  // The dots only ripple during a scan; at rest they hold still and swell under the pointer.
  float pulse = 0.86 + 0.28 * uAlive * sin(uTime * 2.4 - c.x * 14.0 + c.y * 5.0);
  float lens = uLens * smoothstep(0.2, 0.0, length((c - uPointer) * vec2(uRes.x / uRes.y, 1.0)));
  float r = min(0.5 * sqrt(clamp(l, 0.0, 1.0)) * pulse * (1.0 + lens * 0.9), 0.5);
  float d = length((uv - c) / cell);
  vec3 dotTint = mix(uTint, graded / max(L, 0.2) * 0.6, uGradeAmt * 0.6);
  vec3 dots = dotTint * smoothstep(r, r - 0.12, d) * (0.35 + 0.9 * min(l, 1.0) + lens * 0.35);

  float edge = uSplit + 0.035 * sin(uv.y * 7.0 + uTime * 0.9 * uAlive) + 0.015 * sin(uv.y * 23.0 - uTime * 1.7 * uAlive);
  float m = smoothstep(edge - 0.05, edge + 0.05, uv.x);
  vec3 col = mix(photo * mix(vec3(1.0), uTint, 0.35), dots, m);

  // Scanner bar: sweeps up and down inside the corner marks and lights what it passes.
  float inX = smoothstep(uBox.x, uBox.x + 0.02, vUv.x) * smoothstep(uBox.z, uBox.z - 0.02, vUv.x);
  float sy = mix(uBox.w, uBox.y, 0.5 - 0.5 * cos(uSweep));
  float behind = (vUv.y - sy) * (sin(uSweep) > 0.0 ? 1.0 : -1.0);
  float wake = behind > 0.0 ? exp(-behind * 14.0) : 0.0;
  col += uScan * inX * uTint * (0.85 * smoothstep(0.0035, 0.0, abs(vUv.y - sy)) + wake * (0.05 + 0.55 * min(l, 1.0)));
  // Vignette keeps the eye on the object.
  vec2 q = vUv - 0.5;
  col *= 1.0 - dot(q, q) * 0.9;
  gl_FragColor = vec4(col, 1.0);
}`

const easeInOutSine = (t: number) => (1 - Math.cos(Math.PI * t)) / 2
const FADE_DUR = 0.45 // seconds for the object crossfade
/** Quick wind-up, long settle: reads as weight. */
const easeTurn = (t: number) => (t < 0.35 ? 0.5 * (t / 0.35) ** 2.4 : 1 - 0.5 * Math.pow(1 - (t - 0.35) / 0.65, 3.2))

interface Flip {
  fromX: number; toX: number; fromY: number; toY: number; t: number; dur: number; lift: number
  /** Object to swap in once the turn is edge-on. */
  morph: Subject | null
}

/** `outline` is what the corner marks frame. */
interface Shaped { mesh: Object3D; outline: Vector3[] }

const outlineOf = (w: number, h: number, d = HALF_DEPTH) =>
  [-1, 1].flatMap(x => [-1, 1].flatMap(y => [-1, 1].map(z => new Vector3((x * w) / 2, (y * h) / 2, z * d))))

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

/** A speech bubble with its tail at the bottom left. */
function bubbleShape(w: number, h: number, r: number) {
  const s = new Shape(), x = -w / 2, y = -h / 2
  s.moveTo(x + 1.02, y)
  s.lineTo(x + w - r, y); s.quadraticCurveTo(x + w, y, x + w, y + r)
  s.lineTo(x + w, y + h - r); s.quadraticCurveTo(x + w, y + h, x + w - r, y + h)
  s.lineTo(x + r, y + h); s.quadraticCurveTo(x, y + h, x, y + h - r)
  s.lineTo(x, y + r); s.quadraticCurveTo(x, y, x + r, y)
  s.lineTo(x + 0.48, y); s.quadraticCurveTo(x + 0.46, y - 0.28, x + 0.24, y - 0.46)
  s.quadraticCurveTo(x + 0.78, y - 0.42, x + 1.02, y)
  return s
}

/** Centre line of one chain link: two half circles joined by straights. */
class LinkCurve extends Curve<Vector3> {
  constructor(private half: number, private r: number) { super() }
  getPoint(t: number, out = new Vector3()) {
    const straight = 2 * this.half, arc = Math.PI * this.r
    let d = t * 2 * (straight + arc)
    if (d < straight) return out.set(-this.half + d, -this.r, 0)
    d -= straight
    if (d < arc) return out.set(this.half + Math.sin(d / this.r) * this.r, -Math.cos(d / this.r) * this.r, 0)
    d -= arc
    if (d < straight) return out.set(this.half - d, this.r, 0)
    d -= straight
    return out.set(-this.half - Math.sin(d / this.r) * this.r, Math.cos(d / this.r) * this.r, 0)
  }
}

/** Softboxes and strip lights around a black room: clean, long reflections on metal. */
function studio() {
  const room = new Scene()
  const panel = (w: number, h: number, power: number, x: number, y: number, z: number) => {
    const m = new Mesh(new PlaneGeometry(w, h), new MeshBasicMaterial({ color: new Color().setScalar(power), side: DoubleSide }))
    m.position.set(x, y, z)
    m.lookAt(0, 0, 0)
    room.add(m)
  }
  panel(9, 3, 7, 0, 6, 1.5)
  panel(1.4, 8, 9, -6, 0.5, 2)
  panel(0.7, 8, 12, 6, 0, -1)
  // Behind the camera, high: flat faces fall off from light to dark instead of reading as one grey.
  panel(7, 2.6, 1.5, -1, 3.6, 7.5)
  panel(20, 5, 0.95, 0, 0, 8)
  panel(12, 12, 0.12, 0, -6, 0)
  return room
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
  private sceneRT = new WebGLRenderTarget(1, 1, { type: HalfFloatType, samples: 4 })
  private trailRT = [0, 1].map(() => new WebGLRenderTarget(1, 1, { type: HalfFloatType, generateMipmaps: true, minFilter: LinearMipmapLinearFilter }))
  private ping = 0
  private coin = new Group()
  private objects!: Record<Subject, Shaped>
  private current: Subject = 'coin'
  /** Object fading out while `current` fades in (scale crossfade), and its progress. */
  private leaving: Subject | null = null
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
  private photo!: { frame: Mesh; print: Mesh<PlaneGeometry, MeshBasicMaterial> }
  private photoTex: CanvasTexture | null = null
  private photoJob = 0
  private raf = 0
  private last = 0
  private time = 0
  // Rotation is the turn state plus the lean toward the mouse.
  private flipX = 0
  private flipY = 0
  private flip: Flip | null = null
  /** 0 at rest, 1 while an object is under the scanner: drives its slow look-around, the rings and the debris. */
  private inspect = 0
  private inspectTime = 0
  private sweep = 0
  private around = 0
  private rest = 1
  private sway = 1
  private waiting: { name: Subject; body: Group; home: Vector3; size: number; grow: number; fly: number }[] = []
  /** What the typed text looks like, before any scan. */
  private hint: Subject | null = null
  private subject: Subject = 'coin'
  private eye!: Mesh
  private gaze = { x: 0, y: 0 }
  private nextBlink = 3
  private glints: Mesh[] = []
  private lens = 0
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
  private box = [0, 0, 1, 1]
  private observer: ResizeObserver
  private io: IntersectionObserver
  private reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  // The object leans toward the mouse; smoothed so it reads as weight, not jitter.
  private pointer = { x: 0, y: 0 }
  private pointerUv = [-1, -1]
  private tilt = { x: 0, y: 0 }
  private onPointer = (e: PointerEvent) => {
    if (e.pointerType !== 'mouse') return
    const r = this.canvas.getBoundingClientRect()
    this.pointer.x = Math.max(-1, Math.min(1, (e.clientX - (r.left + r.width / 2)) / (r.width / 2)))
    this.pointerUv = [(e.clientX - r.left) / r.width, 1 - (e.clientY - r.top) / r.height]
    this.pointer.y = Math.max(-1, Math.min(1, (e.clientY - (r.top + r.height / 2)) / (r.height / 2)))
  }

  constructor(private canvas: HTMLCanvasElement, private corners: SVGPathElement[] = []) {
    this.renderer = new WebGLRenderer({ canvas, antialias: true, powerPreference: 'high-performance' })
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2))
    this.renderer.outputColorSpace = SRGBColorSpace
    this.scene.background = new Color(0x000000)
    const pmrem = new PMREMGenerator(this.renderer)
    this.scene.environment = pmrem.fromScene(studio(), 0.015).texture
    pmrem.dispose()
    this.camera.position.set(0, 0, CAMERA_Z)

    // Hard key light near the lens that slowly sweeps across the relief.
    this.key = new SpotLight(0xffffff, 75, 26, 0.5, 0.6, 1)
    this.key.position.set(-1.8, 2.6, 6.5)
    this.key.target = this.coin
    this.rim = new PointLight(0xffffff, 55, 12)
    this.rim.position.set(3, 1.5, -2.5)
    this.scene.add(this.key, this.rim)

    const rough = roughness()
    const metal = { metalness: 1, roughness: 0.34, roughnessMap: rough, envMapIntensity: 1 }
    const dark = () => new MeshStandardMaterial({ metalness: 1, roughness: 0.42, color: 0x4a4a50 })
    const bright = () => new MeshStandardMaterial({ metalness: 1, roughness: 0.2, color: 0xf2f2f5 })
    const front = frontFace(false), stamp = frontFace(true), pupil = iris(), glow = halo(), back = backFace(), side = edge(), bank = bankCard(), label = parcelLabel()
    this.textures.push(side, rough, pupil, glow, ...[front, stamp, back, bank, label].flatMap(f => [f.map, f.bump]))

    // The coin. Its edge is bevelled, so the rim catches a line of light.
    this.back = new MeshStandardMaterial({ ...metal, map: back.map, bumpMap: back.bump, bumpScale: 3.2 })
    const frontMat = new MeshStandardMaterial({ ...metal, map: front.map, bumpMap: front.bump, bumpScale: 3.2 })
    const stampMat = new MeshStandardMaterial({ ...metal, map: stamp.map, bumpMap: stamp.bump, bumpScale: 3.2 })
    const coinGeo = new CylinderGeometry(RADIUS, RADIUS, HALF_DEPTH * 2, 180, 1)
    coinGeo.rotateX(Math.PI / 2)
    const coin = new Group()
    coin.add(new Mesh(coinGeo, [new MeshStandardMaterial({ ...metal, map: side, bumpMap: side, bumpScale: 1.5 }), frontMat, this.back]))
    for (const z of [-HALF_DEPTH, HALF_DEPTH]) {
      const lip = new Mesh(new TorusGeometry(RADIUS - 0.012, 0.022, 10, 180), bright())
      lip.position.z = z
      coin.add(lip)
    }

    // A domed iris on the engraved eye; it moves, the coin does not.
    this.eye = new Mesh(new SphereGeometry(0.235, 48, 32).rotateX(Math.PI / 2), new MeshStandardMaterial({ metalness: 0.85, roughness: 0.22, map: pupil }))
    this.eye.position.z = HALF_DEPTH - 0.01
    this.eye.scale.z = 0.4
    coin.add(this.eye)

    const extrude = (shape: Shape, depth: number, bevel = 0.03) => {
      const geo = new ExtrudeGeometry(shape, { depth, bevelEnabled: true, bevelThickness: bevel, bevelSize: bevel, bevelSegments: 5, curveSegments: 24 })
      geo.translate(0, 0, -depth / 2)
      return geo
    }
    // Large flat faces: darker and softer than the edges, so they keep their shape under the key light.
    const slab = () => new MeshStandardMaterial({ metalness: 1, roughness: 0.46, color: 0x68686f, bumpMap: rough, bumpScale: 0.25 })
    const plain = () => new MeshStandardMaterial({ ...metal, roughnessMap: null, roughness: 0.36, color: 0xb9b9bf })

    // Link: two interlocked chain links on the diagonal.
    const link = new Group()
    for (const i of [-1, 1]) {
      const m = new Mesh(new TubeGeometry(new LinkCurve(0.42, 0.46), 160, 0.165, 28, true), plain())
      m.position.x = i * 0.7
      m.rotation.x = i * 0.72
      link.add(m)
    }
    link.rotation.z = 0.6

    // SMS: a bubble with raised lines of text; the last one is the link everyone is asked to tap.
    const message = new Group()
    message.add(new Mesh(extrude(bubbleShape(3, 1.95, 0.42), 0.16, 0.05), [slab(), bright()]))
    const line = (x: number, y: number, w: number, mat: MeshStandardMaterial) => {
      const m = new Mesh(new CapsuleGeometry(0.075, w, 8, 20), mat)
      m.rotation.z = Math.PI / 2
      m.scale.z = 0.7
      m.position.set(x + w / 2, y, 0.13)
      message.add(m)
    }
    line(-1.05, 0.5, 2.1, dark()); line(-1.05, 0.13, 1.6, dark()); line(-1.05, -0.42, 1.25, bright())

    // E-mail: an envelope with a real flap, sealed with a small Panoptes coin.
    const mail = new Group()
    mail.add(new Mesh(extrude(cardShape(3.2, 2.1, 0.1), 0.1, 0.03), [slab(), bright()]))
    const flap = new Shape()
    flap.moveTo(-1.56, 1.03); flap.lineTo(1.56, 1.03); flap.lineTo(0.12, -0.2); flap.quadraticCurveTo(0, -0.3, -0.12, -0.2); flap.closePath()
    const flapMesh = new Mesh(extrude(flap, 0.03, 0.022), new MeshStandardMaterial({ metalness: 1, roughness: 0.28, color: 0x9c9ca3 }))
    flapMesh.position.z = 0.115
    mail.add(flapMesh)
    for (const i of [-1, 1]) {
      const fold = new Mesh(new BoxGeometry(1.75, 0.018, 0.02), dark())
      fold.position.set(i * 0.93, -0.52, 0.083)
      fold.rotation.z = i * -0.66
      mail.add(fold)
    }
    const seal = new Mesh(new CylinderGeometry(0.34, 0.34, 0.08, 72).rotateX(Math.PI / 2), [bright(), stampMat, stampMat])
    seal.position.set(0, -0.16, 0.2)
    mail.add(seal)

    // Bank card.
    const cardGeo = extrude(cardShape(3.3, 2.08, 0.18), 0.05, 0.02)
    const pos = cardGeo.attributes.position, uv = cardGeo.attributes.uv
    for (let i = 0; i < pos.count; i++) uv.setXY(i, pos.getX(i) / 3.34 + 0.5, pos.getY(i) / 2.12 + 0.5)
    const card = new Mesh(cardGeo, [new MeshStandardMaterial({ ...metal, map: bank.map, bumpMap: bank.bump, bumpScale: 2.4, emissive: 0x3a3a40, emissiveMap: bank.map }), bright()])

    // Parcel: taped box with a shipping label, seen from a corner.
    const parcel = new Group()
    parcel.add(new Mesh(new RoundedBoxGeometry(2.1, 1.5, 1.6, 5, 0.05), new MeshStandardMaterial({ metalness: 1, roughness: 0.5, color: 0xa2a2a8 })))
    const tape = new Mesh(new RoundedBoxGeometry(0.34, 1.52, 1.62, 3, 0.05), bright())
    const labelMesh = new Mesh(new PlaneGeometry(0.72, 0.52), new MeshStandardMaterial({ metalness: 0.2, roughness: 0.6, map: label.map }))
    labelMesh.position.set(0.6, -0.32, 0.805)
    parcel.add(tape, labelMesh)
    parcel.rotation.set(0.42, -0.62, 0)

    // The user's own picture in a thin metal frame. Its texture arrives with setPicture().
    const image = new Group()
    const frame = new Mesh(extrude(cardShape(2.4, 2.4, 0.08), 0.06), bright())
    const print = new Mesh(new PlaneGeometry(1, 1), new MeshBasicMaterial({ color: 0x2a2a2e }))
    print.position.z = 0.066
    image.add(frame, print)
    this.photo = { frame, print }

    this.objects = {
      coin: { mesh: coin, outline: Array.from({ length: 24 }, (_, i) => new Vector3(Math.cos((i / 24) * TAU) * RADIUS, Math.sin((i / 24) * TAU) * RADIUS, 0)) },
      link: { mesh: link, outline: outlineOf(2.9, 2.5, 0.3) },
      message: { mesh: message, outline: outlineOf(3.1, 2.75) },
      mail: { mesh: mail, outline: outlineOf(3.26, 2.16) },
      card: { mesh: card, outline: outlineOf(3.34, 2.12) },
      parcel: { mesh: parcel, outline: outlineOf(2.7, 2.5, 0.5) },
      image: { mesh: image, outline: outlineOf(2.46, 2.46) },
    }
    message.position.y = 0.18
    for (const [name, o] of Object.entries(this.objects)) { o.mesh.visible = name === 'coin'; this.coin.add(o.mesh) }
    this.scene.add(this.coin)

    // Small copies around the coin; they share geometry and materials with the full-size objects.
    for (const w of WAITING) {
      const body = new Group(), copy = this.objects[w.name].mesh.clone()
      copy.visible = true
      // The right-hand ones dissolve into dots, which need more light to draw the shape.
      // Small and off-axis, they catch little of the studio light; a touch of their own keeps them legible.
      const lift = (m: MeshStandardMaterial) => { const c = m.clone(); c.emissive.setScalar(Math.cos(w.angle) > 0 ? 0.3 : 0.09); return c }
      copy.traverse(o => { if (o instanceof Mesh) o.material = Array.isArray(o.material) ? o.material.map(lift) : lift(o.material) })
      copy.position.set(0, 0, 0)
      body.add(copy)
      body.rotation.set(...w.pose)
      this.scene.add(body)
      this.waiting.push({ name: w.name, body, home: new Vector3(Math.cos(w.angle) * 1.58, Math.sin(w.angle) * 1.66, 0.35), size: w.size, grow: 1, fly: 0 })
    }
    // A faint light behind everything, so the dots on the right have a field to live in.
    const back3d = new Mesh(new PlaneGeometry(11, 11), new MeshBasicMaterial({ map: glow, depthWrite: false }))
    back3d.position.z = -3.4
    this.scene.add(back3d)

    // Gyro rings with tick marks: white, unlit, so they streak in the trail.
    const ringDefs = [{ r: 2.15, tube: 0.007, tiltX: 1.22, tiltY: 0.25 }, { r: 2.45, tube: 0.005, tiltX: -1.05, tiltY: -0.5 }]
    for (const def of ringDefs) {
      const g = new Group()
      const mat = new MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0 })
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
      // A spark patrols each ring; the ring itself holds still at rest.
      const glint = new Mesh(new SphereGeometry(0.028, 12, 8), new MeshBasicMaterial({ color: 0xffffff }))
      glint.userData.r = def.r
      this.glints.push(glint)
      g.add(glint)
      g.rotation.set(def.tiltX, def.tiltY, 0)
      this.rings.add(g)
    }
    this.scene.add(this.rings)

    // Metal debris orbiting on tilted paths.
    const N = this.reduced ? 16 : 40
    this.debris = new InstancedMesh(new TetrahedronGeometry(1), new MeshStandardMaterial({ ...metal, roughness: 0.3 }), N)
    for (let i = 0; i < N; i++) {
      this.debrisSeed.push({
        r: 2.1 + Math.random() * 0.95, incl: (Math.random() - 0.5) * 1.4, node: Math.random() * TAU,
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
        uTint: { value: this.tint }, uBox: { value: this.box }, uSweep: { value: 0 }, uAlive: { value: 0 },
        uPointer: { value: this.pointerUv }, uLens: { value: 0 },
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

  setPhase(phase: Phase, subject: Subject, level?: Level, risk?: number | null) {
    if (phase === this.phase && phase !== 'result') return
    this.phase = phase
    const upright = Math.round(this.flipX / TAU) * TAU
    if (phase === 'result' && level) {
      this.setBack(backFace(level, risk))
      this.tintGoal.setRGB(...TINT[level])
      this.back.color.setRGB(...TINT[level]).lerp(new Color(1, 1, 1), 0.55).multiplyScalar(0.85)
      // Land on the coin's back, a little off-axis so the key light does not blow the verdict out.
      const rest = Math.PI - 0.32
      this.turn(Math.ceil((this.flipY - rest) / TAU) * TAU + rest + (this.reduced ? 0 : TAU), upright, this.reduced ? 0.6 : 1.3, 'coin')
      return
    }
    this.tintGoal.setRGB(...TINT.idle)
    if (phase === 'scanning') {
      this.subject = subject
      // One decisive turn from wherever the coin rests; the object faces the camera at the end.
      this.turn((Math.floor(this.flipY / TAU + 0.25) + 1) * TAU, upright, this.reduced ? 0.6 : 0.95, subject)
      this.grade = Math.random() < 0.5 ? 1 : 2
      this.inspectTime = 0
      this.sweep = 0
    } else {
      this.setBack(backFace())
      this.back.color.setRGB(1, 1, 1)
      if (this.current !== 'coin' || Math.abs(this.flipY - Math.round(this.flipY / TAU) * TAU) > 0.01) {
        this.turn(Math.round(this.flipY / TAU) * TAU, upright, 0.8, 'coin')
      }
    }
  }

  /** The kind of thing in the input box while nothing is being scanned; null when it is empty. */
  setHint(hint: Subject | null) { this.hint = hint }

  private turn(toY: number, toX: number, dur: number, morph: Subject) {
    this.flip = { fromX: this.flipX, toX, fromY: this.flipY, toY, t: 0, dur, lift: this.reduced ? 0 : 0.22, morph }
  }

  /** The user's picture, drawn locally; it is never uploaded from here. */
  setPicture(file: Blob | null) {
    const job = ++this.photoJob
    if (!file) return
    void picture(file).then(tex => {
      if (job !== this.photoJob) { tex?.dispose(); return }
      if (!tex) return
      this.photoTex?.dispose()
      this.photoTex = tex
      const { width, height } = tex.image as HTMLCanvasElement
      const k = Math.min(2.9 / width, 2.7 / height), w = Math.max(width * k, 0.5), h = Math.max(height * k, 0.5)
      this.photo.print.material.map = tex
      // Below full white, so a bright screenshot does not bloom away its own text.
      this.photo.print.material.color.setScalar(0.62)
      this.photo.print.material.needsUpdate = true
      this.photo.print.scale.set(w, h, 1)
      this.photo.frame.scale.set((w + 0.1) / 2.4, (h + 0.1) / 2.4, 1)
      this.objects.image.outline = outlineOf(w + 0.16, h + 0.16)
    })
  }

  /** Swap the coin's back face and free the previous one. */
  private ownedBack: Face | null = null
  private setBack(face: Face) {
    this.back.map = face.map
    this.back.bumpMap = face.bump
    this.back.needsUpdate = true
    if (this.ownedBack) { this.ownedBack.map.dispose(); this.ownedBack.bump.dispose() }
    this.ownedBack = face
  }

  private show(i: Subject) {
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

  private frame = (now: number) => {
    this.raf = requestAnimationFrame(this.frame)
    const dt = Math.min((now - (this.last || now)) / 1000, 0.05)
    this.last = now
    if (!this.visible || document.hidden) return
    this.time += dt
    const scanning = this.phase === 'scanning'
    const prevX = this.flipX, prevY = this.flipY

    if (this.flip) {
      const F = this.flip
      F.t = Math.min(F.t + dt / F.dur, 1)
      const e = easeTurn(F.t)
      this.flipX = F.fromX + (F.toX - F.fromX) * e
      this.flipY = F.fromY + (F.toY - F.fromY) * e
      this.coin.position.y = Math.sin(F.t * Math.PI) * F.lift
      // Swap while edge-on, so it hides inside the motion.
      if (F.morph !== null && (Math.abs(this.facing()) < 0.4 || F.t > 0.5)) { this.show(F.morph); F.morph = null }
      if (F.t >= 1) { this.flip = null; this.coin.position.y = 0 }
    }

    this.stepFade(dt)

    const turned = Math.hypot(this.flipX - prevX, this.flipY - prevY) / Math.max(dt, 1e-3)
    this.angularSpeed += (turned - this.angularSpeed) * Math.min(dt * 12, 1)
    const ease = Math.min(dt * 4, 1)
    // The verdict barely leans and gets steady light: the score must stay readable wherever the mouse is.
    const lean = this.phase === 'result' ? 0.2 : 1
    this.tilt.x += (this.pointer.y * 0.14 * lean - this.tilt.x) * ease
    this.tilt.y += (this.pointer.x * 0.2 * lean - this.tilt.y) * ease
    // Under the scanner the object shows both its sides, slowly; at rest nothing moves by itself.
    const looking = scanning && !this.flip
    this.inspect += ((looking ? 1 : 0) - this.inspect) * Math.min(dt * 3, 1)
    if (looking) { this.inspectTime += dt; this.sweep += dt * (this.reduced ? 1.2 : 2.6) }
    const look = this.reduced ? 0 : this.inspect
    this.coin.rotation.x = this.flipX - 0.06 + this.tilt.x + Math.sin(this.inspectTime * 1.1) * 0.1 * look
    this.coin.rotation.y = this.flipY + 0.22 + this.tilt.y + (Math.cos(this.inspectTime * 1.3) - 1) * 0.17 * look
    this.sway += ((this.phase === 'result' ? 0 : 1) - this.sway) * ease
    const drift = this.reduced ? 0 : this.time
    this.key.position.x = -1.8 + this.tilt.y * 3 + Math.sin(drift * 0.5) * 1.5 * this.sway
    this.key.position.y = 2.6 - this.tilt.x * 3 + Math.cos(drift * 0.37) * 0.8 * this.sway
    this.rest += ((this.phase === 'idle' ? 1 : 0) - this.rest) * Math.min(dt * 5, 1)
    this.coin.scale.setScalar(1 - (1 - REST_SCALE) * this.rest)
    this.stepEye(dt)
    this.stepWaiting(dt)

    const flipping = this.angularSpeed > 3
    // Debris belongs to the scan. The rings are always there, but only turn with it.
    this.around += ((scanning ? 1 : 0) - this.around) * Math.min(dt * 3.5, 1)
    const pace = this.reduced ? 0.2 : 1.5
    this.orbit += dt * pace * this.around
    this.debris.visible = this.around > 0.01
    const ringAmt = Math.max(this.around, this.rest * 0.4)
    this.rings.visible = ringAmt > 0.01
    this.rings.scale.setScalar(0.88 + 0.12 * this.around)
    this.glints.forEach((g, i) => {
      const a = (i ? -1 : 1) * drift * 0.45 + this.orbit + i * 2
      g.position.set(Math.cos(a) * g.userData.r, Math.sin(a) * g.userData.r, 0)
      g.scale.setScalar(Math.max(ringAmt * 1.6, 0.001))
    })
    this.rings.children.forEach((g, i) => { g.rotation.z = this.orbit * (i ? -0.7 : 0.5) })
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
      this.dummy.scale.setScalar(Math.max(d.size * this.around, 1e-4))
      this.dummy.updateMatrix()
      this.debris.setMatrixAt(i, this.dummy.matrix)
    })
    this.debris.instanceMatrix.needsUpdate = true

    const burst = this.reduced ? 0 : flipping && scanning ? 0.38 : 0
    this.glitch += (burst - this.glitch) * Math.min(dt * 12, 1)
    const gradeGoal = this.reduced || this.phase === 'result' ? 0 : flipping && scanning ? 0.85 : 0
    this.gradeAmt += (gradeGoal - this.gradeAmt) * Math.min(dt * (gradeGoal > this.gradeAmt ? 14 : 5), 1)
    this.scanAmt += ((looking ? 1 : 0) - this.scanAmt) * Math.min(dt * 6, 1)
    this.lens += ((this.pointerUv[0] >= 0 && this.pointerUv[0] <= 1 && this.pointerUv[1] >= 0 && this.pointerUv[1] <= 1 ? 1 : 0) - this.lens) * ease
    this.tint.lerp(this.tintGoal, Math.min(dt * 3, 1))
    const splitGoal = this.phase === 'result' && !this.flip ? 0.8 : scanning ? 0.74 : 0.62
    this.split += (splitGoal - this.split) * Math.min(dt * 2, 1)
    this.rim.color.copy(this.tint)
    this.ringMats.forEach(m => { m.color.copy(this.tint); m.opacity = 0.7 * ringAmt })

    // Trails only while the object whips round; holds stay crisp.
    const decay = this.reduced ? 0 : Math.min(this.angularSpeed / 12, 1) * 0.9

    this.frameObject()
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
    u.uBox.value = this.box
    u.uSweep.value = this.sweep
    u.uAlive.value = this.reduced ? 0 : Math.max(this.around, 0.45)
    u.uPointer.value = this.pointerUv
    u.uLens.value = this.lens
    this.quad.material = this.postMat
    this.renderer.setRenderTarget(null)
    this.renderer.render(this.postScene, this.postCamera)
  }

  /** The eye looks at the mouse and blinks now and then. */
  private stepEye(dt: number) {
    const k = Math.min(dt * 9, 1)
    this.gaze.x += (this.pointer.x * 0.24 - this.gaze.x) * k
    this.gaze.y += (-this.pointer.y * 0.05 - this.gaze.y) * k
    this.eye.position.x = this.gaze.x
    this.eye.position.y = this.gaze.y
    if (this.reduced) return
    if (this.time > this.nextBlink + 0.18) this.nextBlink = this.time + 3.5 + Math.random() * 4
    const b = Math.max(0, Math.min(1, (this.time - this.nextBlink) / 0.18))
    this.eye.scale.y = 1 - 0.94 * Math.sin(b * Math.PI)
  }

  /** Small objects: the hinted one steps forward, and on a scan it flies to the centre while the others leave. */
  private stepWaiting(dt: number) {
    const chosen = this.phase === 'idle' ? this.hint : this.subject
    this.waiting.forEach((w, i) => {
      const picked = w.name === chosen
      const flying = this.phase !== 'idle' && picked && this.current === 'coin' && this.phase === 'scanning'
      const goal = this.phase === 'idle' ? (picked ? 1.45 : chosen ? 0.8 : 1) : flying ? 2.6 : 0
      w.grow += (goal - w.grow) * Math.min(dt * (this.phase === 'idle' ? 7 : 12), 1)
      w.fly += ((flying ? 1 : 0) - w.fly) * Math.min(dt * 9, 1)
      w.body.visible = w.grow > 0.02
      w.body.scale.setScalar(Math.max(w.size * w.grow, 1e-3))
      const bob = this.reduced ? 0 : Math.sin(this.time * 0.9 + i * 1.7) * 0.03
      w.body.position.set(
        w.home.x * (1 - w.fly) + this.tilt.y * 0.35, (w.home.y + bob) * (1 - w.fly) - this.tilt.x * 0.35, w.home.z + w.fly * 1.6)
    })
  }

  /** Corner marks around the current object; the scanner bar stays inside them. */
  private frameObject() {
    const w = this.canvas.clientWidth, h = this.canvas.clientHeight
    if (!w || !h) return
    this.coin.updateMatrixWorld()
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity
    for (const o of this.objects[this.current].outline) {
      const v = this.coin.localToWorld(o.clone()).project(this.camera)
      const x = (v.x * 0.5 + 0.5) * w, y = (-v.y * 0.5 + 0.5) * h
      x0 = Math.min(x0, x); y0 = Math.min(y0, y); x1 = Math.max(x1, x); y1 = Math.max(y1, y)
    }
    const pad = 16, L = 16
    x0 -= pad; y0 -= pad; x1 += pad; y1 += pad
    this.box = [x0 / w, 1 - y1 / h, x1 / w, 1 - y0 / h]
    const d = [
      `M${x0},${y0 + L} V${y0} H${x0 + L}`, `M${x1 - L},${y0} H${x1} V${y0 + L}`,
      `M${x1},${y1 - L} V${y1} H${x1 - L}`, `M${x0 + L},${y1} H${x0} V${y1 - L}`,
    ]
    this.corners.forEach((c, i) => c.setAttribute('d', d[i]))
  }

  dispose() {
    cancelAnimationFrame(this.raf)
    window.removeEventListener('pointermove', this.onPointer)
    this.observer.disconnect()
    this.io.disconnect()
    this.photoJob++
    this.photoTex?.dispose()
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
