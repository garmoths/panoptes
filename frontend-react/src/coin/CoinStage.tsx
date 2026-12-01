import { useEffect, useRef, useState } from 'react'
import type { Verdict } from '../lib/analyze'
import { CoinEngine, type Phase } from './engine'

interface Props { phase: Phase; verdict?: Verdict | null }

export default function CoinStage({ phase, verdict }: Props) {
  const level = verdict?.level
  const risk = verdict?.risk
  const canvas = useRef<HTMLCanvasElement>(null)
  const engine = useRef<CoinEngine | null>(null)
  const corners = useRef<(SVGPathElement | null)[]>([])
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    if (!canvas.current) return
    try {
      const e = new CoinEngine(canvas.current)
      engine.current = e
      // No HUD tags: only the corner marks framing the coin.
      e.setAnchors([], {
        lines: [],
        corners: corners.current.filter((c): c is SVGPathElement => !!c),
      })
      return () => { e.dispose(); engine.current = null }
    } catch {
      // No WebGL (old device, disabled GPU): fall back to the static mark.
      queueMicrotask(() => setFailed(true))
    }
  }, [])

  useEffect(() => { engine.current?.setPhase(phase, level, risk) }, [phase, level, risk])

  return (
    <div className="stage" data-phase={phase} data-level={level ?? 'idle'}>
      {failed
        ? <img className="stage-fallback" src="/favicon.svg" alt="" />
        : <canvas ref={canvas} className="stage-canvas" aria-hidden="true" />}
      {!failed && (
        <svg className="hud" aria-hidden="true">
          {[0, 1, 2, 3].map(i => <path key={i} ref={el => { corners.current[i] = el }} />)}
        </svg>
      )}
    </div>
  )
}
