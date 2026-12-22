import { useState } from 'react'
import { claimsFor, sendFeedback, type Claim, type Verdict } from './lib/analyze'

const LABEL: Record<Claim, string> = { safe: 'Yanlış alarm', dangerous: 'Bu dolandırıcı' }

/** One click to dispute the verdict. Mounted per verdict, so it starts fresh with every scan. */
export default function Feedback({ verdict }: { verdict: Verdict }) {
  const [state, setState] = useState<'idle' | 'sending' | 'sent'>('idle')
  const [error, setError] = useState('')
  const claims = claimsFor(verdict)
  if (!claims.length) return null

  const send = async (claim: Claim) => {
    setState('sending'); setError('')
    try { await sendFeedback(verdict, claim); setState('sent') }
    catch (err) { setError(err instanceof Error ? err.message : 'Gönderilemedi. Yeniden dene.'); setState('idle') }
  }

  if (state === 'sent') return <p className="feedback" role="status">Teşekkürler. Bildirimin incelendikten sonra dikkate alınacak.</p>
  return (
    <div className="feedback">
      <span>Sonuç yanlış mı?</span>
      {claims.map(c => <button key={c} type="button" disabled={state === 'sending'} title="Yalnızca adres gönderilir, mesajın gönderilmez" onClick={() => void send(c)}>{LABEL[c]}</button>)}
      {error && <span role="alert">{error}</span>}
    </div>
  )
}
