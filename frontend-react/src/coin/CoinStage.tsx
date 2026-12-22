import { useEffect, useRef, useState } from 'react'
import type { Verdict } from '../lib/analyze'
import type { Subject } from '../lib/subject'
import { CoinEngine, type Phase } from './engine'

interface Props { phase: Phase; subject: Subject; hint: Subject | null; picture: Blob | null; verdict?: Verdict | null }

export default function CoinStage({ phase, subject, hint, picture, verdict }: Props) {
  const level = verdict?.level
  const risk = verdict?.risk
  const canvas = useRef<HTMLCanvasElement>(null)
  const engine = useRef<CoinEngine | null>(null)
  const corners = useRef<(SVGPathElement | null)[]>([])
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    if (!canvas.current) return
    try {
      const e = new CoinEngine(canvas.current, corners.current.filter((c): c is SVGPathElement => !!c))
      engine.current = e
      return () => { e.dispose(); engine.current = null }
    } catch {
      // No WebGL (old device, disabled GPU): fall back to the static mark.
      queueMicrotask(() => setFailed(true))
    }
  }, [])

  useEffect(() => { engine.current?.setPhase(phase, subject, level, risk) }, [phase, subject, level, risk])
  useEffect(() => { engine.current?.setHint(hint) }, [hint])
  useEffect(() => { engine.current?.setPicture(picture) }, [picture])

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
