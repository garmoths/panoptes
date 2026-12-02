import { lazy, Suspense, useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import type { Phase } from './coin/engine'
import { analyze, detectKind, type InputKind, type Verdict } from './lib/analyze'
import Wordmark from './Wordmark'

// three.js is the heaviest dependency; load it after the first paint.
const CoinStage = lazy(() => import('./coin/CoinStage'))

const KIND_LABEL: Record<InputKind, string> = { url: 'LİNK', sms: 'SMS', email: 'E-POSTA' }

const EXAMPLES: { label: string; text: string }[] = [
  { label: 'Link', text: 'paypa1-hesap-dogrulama.top/login' },
  { label: 'SMS', text: 'PTT: Kargonuz adres eksikligi nedeniyle teslim edilemedi. 24 saat icinde guncelleyin: http://ptt-kargo-tr.xyz/a' },
  { label: 'E-posta', text: 'Kimden: Guvenlik Ekibi <noreply@hesap-dogrulama.top>\nKonu: Hesabiniz askiya alindi\n\nSayin musterimiz, hesabinizda supheli giris tespit edildi. Hesabiniz 24 saat icinde kapatilacak. Hemen dogrulayin: http://hesap-dogrulama.top/login' },
]

const REPO = 'https://github.com/garmoths/panoptes'
/** Reasons shown before "+N more": enough to explain, short enough to fit one screen. */
const TOP_REASONS = 3

export default function App() {
  const [text, setText] = useState('')
  const [phase, setPhase] = useState<Phase>('idle')
  const [result, setResult] = useState<Verdict | null>(null)
  const [error, setError] = useState('')
  const [allReasons, setAllReasons] = useState(false)
  const abort = useRef<AbortController | null>(null)
  const input = useRef<HTMLTextAreaElement>(null)
  const card = useRef<HTMLElement>(null)

  useEffect(() => () => abort.current?.abort(), [])

  // If the verdict still lands below the fold (short screens), bring it into view.
  useEffect(() => {
    if (!result) return
    const t = setTimeout(() => card.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }), 380)
    return () => clearTimeout(t)
  }, [result])

  // Grow the box with its content.
  useEffect(() => {
    const el = input.current
    if (!el) return
    el.style.height = 'auto'
    el.style.height = `${Math.min(el.scrollHeight, 260)}px`
  }, [text])

  const reset = () => {
    abort.current?.abort()
    setResult(null); setError(''); setPhase('idle')
  }

  const submit = async (e?: FormEvent) => {
    e?.preventDefault()
    if (!text.trim() || phase === 'scanning') return
    abort.current?.abort()
    const ctrl = new AbortController()
    abort.current = ctrl
    setResult(null); setError(''); setAllReasons(false); setPhase('scanning')
    const started = performance.now()
    try {
      const v = await analyze(text, ctrl.signal)
      // Let the scan read as a scan even when the answer is instant.
      await new Promise(r => setTimeout(r, Math.max(0, 1400 - (performance.now() - started))))
      if (ctrl.signal.aborted) return
      setResult(v); setPhase('result')
    } catch (err) {
      if (ctrl.signal.aborted) return
      setError(err instanceof Error ? err.message : 'Bir şeyler ters gitti.')
      setPhase('idle')
    }
  }

  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); void submit() }
  }

  const kind = text.trim() ? detectKind(text) : null

  return (
    <div className="page">
      <header className="nav">
        <a className="brand" href="/" aria-label="Panoptes ana sayfa">
          <Wordmark className="wordmark" height={52} />
        </a>
        <nav className="nav-links">
          <a href="/docs">API</a>
          <a href={REPO} target="_blank" rel="noreferrer">GitHub</a>
        </nav>
      </header>

      <main className="hero">
        <section className="copy" data-phase={phase}>
          <h1>Oltaya düşmeden<br />önce gör.</h1>
          <p className="lede">Şüpheli bir link, SMS ya da e-posta mı geldi? Yapıştır, Panoptes saniyeler içinde tek bir hüküm versin.</p>

          <form className="box" data-busy={phase === 'scanning'} onSubmit={submit}>
            <label htmlFor="q" className="sr-only">İncelenecek içerik</label>
            <textarea
              id="q" ref={input} rows={1} maxLength={20000} value={text} spellCheck={false}
              placeholder="Link, SMS ya da e-posta yapıştır…"
              onChange={e => { setText(e.target.value); if (phase === 'result' || error) reset() }}
              onKeyDown={onKey}
            />
            <div className="box-bar">
              <span className="kind">{kind ? KIND_LABEL[kind] : ''}</span>
              <button type="submit" disabled={!text.trim() || phase === 'scanning'}>
                {phase === 'scanning' ? 'Taranıyor…' : 'Kontrol et'}
              </button>
            </div>
          </form>

          {!result && !error && (
            <p className="examples">
              Örnekle dene
              {EXAMPLES.map(ex => <button key={ex.label} type="button" onClick={() => { reset(); setText(ex.text); input.current?.focus() }}>{ex.label}</button>)}
            </p>
          )}

          {error && <p className="error" role="alert">{error}</p>}

          <div aria-live="polite">
            {result && (
              <article className="verdict" data-level={result.level} ref={card}>
                <div className="verdict-head">
                  <h2>{result.headline}</h2>
                  {result.risk != null && <span className="score"><b>{result.risk}</b>/100</span>}
                </div>
                {result.risk != null && <div className="meter"><span style={{ width: `${Math.max(result.risk, 2)}%` }} /></div>}
                {result.listedIn.length > 0
                  ? <p className="confirm" data-hit="true"><b>{result.listedIn.length} oltalama listesinde kayıtlı:</b> {result.listedIn.join(', ')}</p>
                  : result.kind === 'url' || result.target ? <p className="confirm">Bilinen oltalama listelerinde kaydı yok. Hüküm Panoptes'in kendi incelemesine dayanıyor.</p> : null}
                {result.reasons.length > 0 && (
                  <ul>
                    {(allReasons ? result.reasons : result.reasons.slice(0, TOP_REASONS)).map(r => <li key={r}>{r}</li>)}
                    {!allReasons && result.reasons.length > TOP_REASONS && (
                      <li className="more"><button type="button" onClick={() => setAllReasons(true)}>+{result.reasons.length - TOP_REASONS} gerekçe daha</button></li>
                    )}
                  </ul>
                )}
                {result.reasons.length === 0 && result.reassurances.length > 0 && <ul className="good">{result.reassurances.map(r => <li key={r}>{r}</li>)}</ul>}
                {result.level === 'unknown' && <p className="summary">Sayfaya ulaşılamadı ve adreste belirgin bir işaret yok.</p>}
                <p className="advice">
                  {result.level === 'safe'
                    ? 'Yine de emin değilsen kurumu resmî uygulamasından ya da bilinen numarasından doğrula.'
                    : 'Bağlantıya tıklama, bilgi girme. Kurumu resmî kanalından ara; bilgi paylaştıysan şifreni hemen değiştir.'}
                </p>
              </article>
            )}
          </div>

        </section>

        <Suspense fallback={<div className="stage" />}>
          <CoinStage phase={phase} verdict={result} />
        </Suspense>
      </main>

      <footer className="foot">
        <span>Sonuçlar bir güvenlik garantisi değildir.</span>
      </footer>
    </div>
  )
}
