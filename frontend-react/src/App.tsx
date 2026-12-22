import { lazy, Suspense, useEffect, useRef, useState, type CSSProperties, type DragEvent, type FormEvent, type KeyboardEvent } from 'react'
import { isMail } from './lib/file'
import { subjectFor } from './lib/subject'
import type { Phase } from './coin/engine'
import { analyze, analyzeFile, authLine, detectKind, pastedFile, readClipboard, type InputKind, type Verdict } from './lib/analyze'
import Attachment from './Attachment'
import Feedback from './Feedback'
import Sections from './Sections'
import EyeField from './EyeField'
import Footer from './Footer'
import Nav from './Nav'

// three.js is the heaviest dependency; load it after the first paint.
const CoinStage = lazy(() => import('./coin/CoinStage'))

const KIND_LABEL: Record<InputKind, string> = { url: 'LİNK', sms: 'SMS', email: 'E-POSTA' }

const EXAMPLES: { label: string; text: string }[] = [
  { label: 'Link', text: 'paypa1-hesap-dogrulama.top/login' },
  { label: 'SMS', text: 'PTT: Kargonuz adres eksikligi nedeniyle teslim edilemedi. 24 saat icinde guncelleyin: http://ptt-kargo-tr.xyz/a' },
  { label: 'E-posta', text: 'Kimden: Guvenlik Ekibi <noreply@hesap-dogrulama.top>\nKonu: Hesabiniz askiya alindi\n\nSayin musterimiz, hesabinizda supheli giris tespit edildi. Hesabiniz 24 saat icinde kapatilacak. Hemen dogrulayin: http://hesap-dogrulama.top/login' },
]

/** Reasons shown before "+N more": enough to explain, short enough to fit one screen. */
const TOP_REASONS = 3

/** Risk out of 100 as a ring that fills in the verdict colour. */
function ScoreRing({ value }: { value: number }) {
  const r = 26, c = 2 * Math.PI * r
  return (
    <div className="ring" role="img" aria-label={`Risk ${value} / 100`}>
      <svg viewBox="0 0 64 64" aria-hidden="true">
        <circle cx="32" cy="32" r={r} className="ring-track" />
        <circle cx="32" cy="32" r={r} className="ring-fill" strokeDasharray={c}
          style={{ '--off': c * (1 - Math.min(Math.max(value, 2), 100) / 100), '--full': c } as CSSProperties} />
      </svg>
      <span><b>{value}</b><i>/100</i></span>
    </div>
  )
}

/** SPF/DKIM/DMARC of an e-mail; without the headers, how to get them. */
function SenderCheck({ verdict }: { verdict: Verdict }) {
  const line = authLine(verdict.sender)
  if (line) return <p className="sender">Gönderen: <b>{verdict.sender?.address}</b><br />{line}. Geçmesi e-postanın güvenli olduğu anlamına gelmez.</p>
  return (
    <details className="sender">
      <summary>Gönderenin kimliği kontrol edilemedi. Nasıl kontrol ettirebilirim?</summary>
      <p>E-postayı dosya olarak indir ve buraya bırak. <b>Gmail:</b> üç nokta, “Orijinali göster”, “Orijinali indir”. <b>Outlook:</b> üç nokta, “Kaydet” ya da “İndir”. Dosya .eml olmalı.</p>
    </details>
  )
}

export default function App() {
  const [text, setText] = useState('')
  const [phase, setPhase] = useState<Phase>('idle')
  const [result, setResult] = useState<Verdict | null>(null)
  const [error, setError] = useState('')
  const [allReasons, setAllReasons] = useState(false)
  const [file, setFile] = useState<Blob | null>(null)
  const [over, setOver] = useState(false)
  const picker = useRef<HTMLInputElement>(null)
  const go = useRef<HTMLButtonElement>(null)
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

  const empty = !file && !text.trim()

  const reset = () => {
    abort.current?.abort()
    setResult(null); setError(''); setPhase('idle')
  }

  const submit = async (e?: FormEvent) => {
    e?.preventDefault()
    if (empty || phase === 'scanning') return
    abort.current?.abort()
    const ctrl = new AbortController()
    abort.current = ctrl
    setResult(null); setError(''); setAllReasons(false); setPhase('scanning')
    const started = performance.now()
    try {
      const v = await (file ? analyzeFile(file, ctrl.signal) : analyze(text, ctrl.signal))
      // Let the scan read as a scan even when the answer is instant.
      await new Promise(r => setTimeout(r, Math.max(0, 1400 - (performance.now() - started))))
      if (ctrl.signal.aborted) return
      setResult(v); setPhase('result')
      // Let the box fold to three lines so the verdict has the room.
      input.current?.blur()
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
  const canPaste = typeof navigator !== 'undefined' && !!navigator.clipboard?.readText

  const paste = async () => {
    try {
      const clip = await readClipboard(navigator.clipboard)
      if (typeof clip !== 'string') { attach(clip); return }
      if (clip.trim()) { reset(); setFile(null); setText(clip) }
    } catch { /* permission denied: the user can still paste by hand */ }
    input.current?.focus()
  }

  const attach = (next: Blob | undefined) => {
    if (!next) return
    reset(); setText(''); setFile(next)
    // The text field is gone while a file is attached; keep Enter working.
    requestAnimationFrame(() => go.current?.focus())
  }

  // On the whole page: a copied screenshot should work without clicking into the box first.
  useEffect(() => {
    const onPaste = (e: ClipboardEvent) => {
      const file = e.clipboardData && pastedFile(e.clipboardData)
      if (!file) return
      e.preventDefault(); attach(file)
    }
    document.addEventListener('paste', onPaste)
    return () => document.removeEventListener('paste', onPaste)
  })

  const toTool = () => {
    scrollTo({ top: 0, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
    input.current?.focus({ preventScroll: true })
  }

  const onDrop = (e: DragEvent<HTMLFormElement>) => {
    setOver(false)
    if (!e.dataTransfer.files.length) return
    e.preventDefault(); attach(e.dataTransfer.files[0])
  }

  return (
    <div className="page">
      <Nav onCheck={toTool} />

      <main className="hero">
        <EyeField phase={phase} level={result?.level ?? null} />
        <section className="copy" data-phase={phase}>
          <h1>Oltaya düşmeden<br /><em>önce gör.</em></h1>
          <p className="lede">Şüpheli bir link, SMS ya da e-posta mı geldi? Yapıştır ya da ekran görüntüsünü bırak; Panoptes saniyeler içinde tek bir hüküm versin.</p>

          <form className="box" data-busy={phase === 'scanning'} data-over={over} onSubmit={submit}
            onDragOver={e => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); setOver(true) } }}
            onDragLeave={() => setOver(false)} onDrop={onDrop}>
            <label htmlFor="q" className="sr-only">İncelenecek içerik</label>
            {file && <Attachment file={file} onRemove={phase === 'scanning' ? undefined : () => { reset(); setFile(null) }} />}
            <textarea hidden={!!file}
              id="q" ref={input} rows={1} maxLength={20000} value={text} spellCheck={false}
              placeholder="Link, mesaj ya da ekran görüntüsü yapıştır…"
              onChange={e => { setText(e.target.value); if (phase === 'result' || error) reset() }}
              onKeyDown={onKey}
            />
            <div className="box-bar">
              {file ? <span className="kind">{isMail(file) ? 'E-POSTA' : 'GÖRSEL'}</span> : kind
                ? <span className="kind">{KIND_LABEL[kind]}</span>
                : (
                  <span className="sources">
                    {canPaste && (
                      <button type="button" className="paste" onClick={paste} aria-label="Panodan yapıştır">
                        <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="3.5" y="2.5" width="9" height="11.5" rx="1.5" /><path d="M6 2.5h4v2H6z" /></svg>
                        Yapıştır
                      </button>
                    )}
                    <button type="button" className="paste" onClick={() => picker.current?.click()} aria-label="QR kod, ekran görüntüsü ya da e-posta dosyası seç">
                      <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="2.5" y="3" width="11" height="10" rx="1.5" /><circle cx="6" cy="6.5" r="1" /><path d="M3 11.5l3-2.5 2 1.5 2.5-3 3 3" /></svg>
                      QR / dosya
                    </button>
                  </span>
                )}
              <input ref={picker} type="file" hidden accept="image/png,image/jpeg,image/webp,.eml,message/rfc822"
                onChange={e => { attach(e.target.files?.[0]); e.target.value = '' }} />
              <span className="actions">
                {!empty && phase !== 'scanning' && <kbd aria-hidden="true">Enter ↵</kbd>}
                <button ref={go} type="submit" disabled={empty || phase === 'scanning'}>
                  {phase === 'scanning' ? 'Taranıyor…' : 'Kontrol et'}
                </button>
              </span>
            </div>
          </form>

          {!result && !error && !file && (
            <p className="examples">
              Örnekle dene
              {EXAMPLES.map(ex => <button key={ex.label} type="button" onClick={() => { reset(); setFile(null); setText(ex.text); input.current?.focus() }}>{ex.label}</button>)}
            </p>
          )}

          {error && <p className="error" role="alert">{error}</p>}

          <div aria-live="polite">
            {result && (
              <article className="verdict" data-level={result.level} ref={card}>
                <div className="verdict-head">
                  <div>
                    <p className="verdict-kicker">{file && !isMail(file) ? 'GÖRSEL' : KIND_LABEL[result.kind]} · HÜKÜM</p>
                    <h2>{result.headline}</h2>
                  </div>
                  {result.risk != null && <ScoreRing value={result.risk} />}
                </div>
                {file && !isMail(file) && result.url && <p className="sender">Görseldeki adres: <b>{result.url}</b></p>}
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
                {result.kind === 'email' && <SenderCheck verdict={result} />}
                {result.reasons.length === 0 && result.reassurances.length > 0 && <ul className="good">{result.reassurances.map(r => <li key={r}>{r}</li>)}</ul>}
                {result.level === 'unknown' && <p className="summary">{result.blocked
                  ? 'Site bot korumasıyla bizi içeri almadı, sayfanın içini göremedik. Sayfa sende açıksa ekran görüntüsünü buraya bırak, onu inceleyelim.'
                  : 'Sayfaya ulaşılamadı ve adreste belirgin bir işaret yok.'}</p>}
                <p className="advice">
                  {result.level === 'safe'
                    ? 'Yine de emin değilsen kurumu resmî uygulamasından ya da bilinen numarasından doğrula.'
                    : 'Bağlantıya tıklama, bilgi girme. Kurumu resmî kanalından ara; bilgi paylaştıysan şifreni hemen değiştir.'}
                </p>
                <Feedback verdict={result} />
              </article>
            )}
          </div>

        </section>

        <Suspense fallback={<div className="stage" />}>
          <CoinStage phase={phase} subject={subjectFor(text, file)} hint={empty ? null : subjectFor(text, file)} picture={file && !isMail(file) ? file : null} verdict={result} />
        </Suspense>
      </main>

      <Sections />

      <Footer onCheck={toTool} />
    </div>
  )
}
