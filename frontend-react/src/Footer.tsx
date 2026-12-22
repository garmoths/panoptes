import { useEffect, useRef, useState } from 'react'
import { LINKS, REPO } from './links'

const LETTERS = [...'panoptes']

/** The name across the whole page; its "o" is an eye that follows the mouse and blinks. */
function BigWordmark() {
  const root = useRef<HTMLDivElement>(null)
  const eye = useRef<HTMLSpanElement>(null)
  const [shown, setShown] = useState(false)

  useEffect(() => {
    const el = root.current
    if (!el) return
    let near = false
    const seen = new IntersectionObserver(([x]) => { near = x.isIntersecting; if (x.intersectionRatio > 0.25) setShown(true) }, { threshold: [0, 0.3] })
    seen.observe(el)
    const look = (e: PointerEvent) => {
      const o = eye.current
      if (!near || !o) return
      const r = o.getBoundingClientRect()
      const dx = e.clientX - (r.left + r.width / 2), dy = e.clientY - (r.top + r.height / 2), d = Math.hypot(dx, dy) || 1
      const pull = Math.min(1, d / 160)
      o.style.setProperty('--x', String(dx / d * pull)); o.style.setProperty('--y', String(dy / d * pull))
    }
    addEventListener('pointermove', look, { passive: true })
    return () => { seen.disconnect(); removeEventListener('pointermove', look) }
  }, [])

  return (
    <div className="big" ref={root} data-shown={shown} aria-hidden="true">
      {LETTERS.map((c, i) => (
        <span key={i} className="big-slot"><span className="big-letter" style={{ transitionDelay: `${i * 55}ms` }}>
          {c}{c === 'o' && <span className="big-eye" ref={eye}><i /></span>}
        </span></span>
      ))}
    </div>
  )
}

export default function Footer({ onCheck }: { onCheck: () => void }) {
  return (
    <footer className="foot">
      <div className="foot-top">
        <div>
          <p className="foot-line">Emin değil misin? <em>Önce sor.</em></p>
          <button type="button" className="foot-check" onClick={onCheck}>Bir mesajı kontrol et<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 13V3M3.5 7.5 8 3l4.5 4.5" /></svg></button>
        </div>
        <nav className="foot-links" aria-label="Alt menü">
          {[...LINKS, { label: 'MIT lisansı', href: `${REPO}/blob/main/LICENSE` }].map(l => (
            <a key={l.href} href={l.href} {...(l.href.startsWith('http') ? { target: '_blank', rel: 'noreferrer' } : {})}>{l.label}</a>
          ))}
        </nav>
      </div>
      <BigWordmark />
      <p className="foot-note">Sonuçlar bir güvenlik garantisi değildir.</p>
    </footer>
  )
}
