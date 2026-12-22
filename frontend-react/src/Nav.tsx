import { useEffect, useRef, useState } from 'react'
import Wordmark from './Wordmark'
import { LINKS } from './links'

/** Full width at the top; once the page moves it draws in to a floating bar with a way back to the tool. */
export default function Nav({ onCheck }: { onCheck: () => void }) {
  const [floating, setFloating] = useState(false)
  const pill = useRef<HTMLSpanElement>(null)

  useEffect(() => {
    const onScroll = () => setFloating(scrollY > 48)
    onScroll()
    addEventListener('scroll', onScroll, { passive: true })
    return () => removeEventListener('scroll', onScroll)
  }, [])

  // One highlight glides between the links instead of each link lighting up on its own.
  const glide = (link: HTMLElement | null) => {
    const el = pill.current
    if (!el) return
    if (!link) { el.style.opacity = '0'; return }
    if (el.style.opacity !== '1') el.style.transition = 'opacity .2s'   // first link: appear in place
    el.style.width = `${link.offsetWidth}px`
    el.style.transform = `translateX(${link.offsetLeft}px)`
    void el.offsetWidth
    el.style.transition = ''
    el.style.opacity = '1'
  }

  return (
    <header className="nav" data-floating={floating}>
      <div className="nav-bar">
        <a className="brand" href="/" aria-label="Panoptes ana sayfa"><Wordmark className="wordmark" /></a>
        <nav className="nav-links" aria-label="Ana menü" onPointerLeave={() => glide(null)}>
          <span className="nav-pill" ref={pill} aria-hidden="true" />
          {LINKS.map(l => (
            <a key={l.href} href={l.href} className={l.href.startsWith('#') ? 'on-page' : undefined}
              {...(l.href.startsWith('http') ? { target: '_blank', rel: 'noreferrer' } : {})}
              onPointerEnter={e => glide(e.currentTarget)} onFocus={e => glide(e.currentTarget)} onBlur={() => glide(null)}>{l.label}</a>
          ))}
        </nav>
        <button type="button" className="nav-check" onClick={onCheck} tabIndex={floating ? 0 : -1} aria-hidden={!floating}>Kontrol et</button>
      </div>
    </header>
  )
}
