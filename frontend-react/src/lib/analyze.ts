/**
 * The single backend call: POST /api/v2/check runs Panoptes' own engine (no API
 * keys) and reports which public phishing feeds also list the URL.
 */

export type InputKind = 'url' | 'sms' | 'email'
export type Level = 'safe' | 'suspicious' | 'danger' | 'unknown'
export type Group = 'url' | 'brand' | 'content' | 'age'

export interface Signal { code: string; weight: number; reason: string; group: Group }

export type AuthResult = 'pass' | 'fail' | 'none' | 'unknown'
export interface Sender { name: string; address: string; reply_to: string; spf: AuthResult; dkim: AuthResult; dmarc: AuthResult }

const AUTH_LABEL: Record<AuthResult, string> = { pass: 'geçti', fail: 'başarısız', none: 'kayıt yok', unknown: 'kontrol edilemedi' }

/** "SPF geçti · DKIM geçti · DMARC başarısız", or null when the headers are missing altogether. */
export function authLine(s: Sender | null): string | null {
  if (!s || (s.spf === 'unknown' && s.dkim === 'unknown' && s.dmarc === 'unknown')) return null
  return (['spf', 'dkim', 'dmarc'] as const).map(k => `${k.toUpperCase()} ${AUTH_LABEL[s[k]]}`).join(' · ')
}

export interface Verdict {
  kind: InputKind
  level: Level
  risk: number
  headline: string
  /** Evidence that raised the score, strongest first. */
  reasons: string[]
  /** Evidence that lowered it (trusted domain, old domain). */
  reassurances: string[]
  signals: Signal[]
  /** Public feeds that list the URL: independent confirmation. */
  listedIn: string[]
  checked: Group[]
  target: string
  /** The judged address, as written; '' when the message has no link. */
  url: string
  reachable: boolean | null
  /** A bot wall kept us out: the page was not seen. */
  blocked: boolean
  /** Only for an e-mail with a From header. */
  sender: Sender | null
}

export interface CheckResponse {
  kind: InputKind; risk: number; level: Exclude<Level, 'unknown'>; signals: Signal[]
  listed_in: string[]; target: string; url?: string; sender?: Sender | null; reachable: boolean | null; blocked?: boolean; title: string; checked: Group[]
}

const API = import.meta.env.VITE_API_BASE_URL || '/api/v2'
const URL_RE = /^(https?:\/\/)?([a-z0-9-]+\.)+[a-z]{2,}(:\d+)?(\/\S*)?$/i

export const FEEDS = ['OpenPhish', 'PhishTank', 'Phishing Army'] as const

export function detectKind(text: string): InputKind {
  const t = text.trim()
  if (!/\s/.test(t) && URL_RE.test(t)) return 'url'
  if (/^(delivered-to|return-path|received|authentication-results|reply-to):/i.test(t) || /^(from|subject|kimden|konu|to|date):/im.test(t) || t.length > 400 || t.split('\n').length > 6) return 'email'
  return 'sms'
}

const HEADLINES: Record<Level, string> = {
  safe: 'Belirgin bir tehdit yok',
  suspicious: 'Dikkatli ol',
  danger: 'Bu bir tuzak olabilir',
  unknown: 'Kesin karar verilemedi',
}

export function toVerdict(d: CheckResponse): Verdict {
  // A page we could not see is "unknown", never "safe".
  const level: Level = d.level === 'safe' && d.reachable === false ? 'unknown' : d.level
  return {
    kind: d.kind, level, risk: d.risk, headline: HEADLINES[level],
    reasons: d.signals.filter(s => s.weight > 0).map(s => s.reason).slice(0, 6),
    reassurances: d.signals.filter(s => s.weight < 0).map(s => s.reason),
    signals: d.signals, listedIn: d.listed_in, checked: d.checked, target: d.target, url: d.url ?? '', sender: d.sender ?? null, reachable: d.reachable, blocked: d.blocked ?? false,
  }
}

async function parse<T>(r: Response): Promise<T> {
  const data = await r.json().catch(() => ({}))
  if (!r.ok) {
    const detail = (data as { detail?: unknown }).detail
    throw new Error(r.status === 429 ? 'Çok fazla istek gönderildi. Biraz bekleyip yeniden dene.' : typeof detail === 'string' ? detail : 'Sunucuya ulaşılamadı.')
  }
  return data as T
}

export async function analyze(text: string, signal?: AbortSignal): Promise<Verdict> {
  const r = await fetch(`${API}/check`, {
    method: 'POST', credentials: 'include', signal,
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text: text.trim() }),
  })
  return toVerdict(await parse<CheckResponse>(r))
}

export interface Extracted { text: string; source: 'qr' | 'image' | 'email'; truncated: boolean }

const MAX_FILE = 8_000_000

/** Read a QR code, a screenshot or a saved e-mail. */
async function readFile(file: Blob, signal?: AbortSignal): Promise<Extracted> {
  if (file.size > MAX_FILE) throw new Error('Dosya çok büyük. En fazla 8 MB olabilir.')
  return parse(await fetch(`${API}/check/extract`, {
    method: 'POST', credentials: 'include', signal,
    headers: { 'Content-Type': 'application/octet-stream' }, body: file,
  }))
}

/** Check a file directly: what was read from it is not shown, only the verdict and the judged address. */
export async function analyzeFile(file: Blob, signal?: AbortSignal): Promise<Verdict> {
  const { text } = await readFile(file, signal)
  return analyze(text, signal)
}

/** The file in a paste, or null when the text next to it is what the user meant. */
export function pastedFile(data: Pick<DataTransfer, 'files' | 'getData'>): File | null {
  const file = data.files[0]
  if (!file) return null
  const text = data.getData('text/plain').trim()
  // Office apps put a picture next to copied text; Finder puts the file's own name there.
  return !text || text.includes(file.name) ? file : null
}

/** What the paste button finds: an image when there is no text, otherwise the text. */
export async function readClipboard(clipboard: Clipboard): Promise<Blob | string> {
  if (typeof clipboard.read !== 'function') return clipboard.readText()
  const items = await clipboard.read()
  for (const item of items) {
    if (!item.types.includes('text/plain')) continue
    const text = await (await item.getType('text/plain')).text()
    if (text.trim()) return text
  }
  for (const item of items) {
    const type = item.types.find(t => t.startsWith('image/'))
    if (type) return item.getType(type)
  }
  return ''
}

export type Claim = 'safe' | 'dangerous'

/** Which corrections make sense: a red verdict can only be a false alarm, a green one only a miss. */
export function claimsFor(v: Verdict): Claim[] {
  if (!v.url) return []
  return v.level === 'danger' ? ['safe'] : v.level === 'suspicious' ? ['safe', 'dangerous'] : ['dangerous']
}

/** Report a wrong verdict. Only the address leaves the page, never the pasted message. */
export async function sendFeedback(v: Verdict, claim: Claim): Promise<void> {
  // Tokens and names live in the query string; the server drops it too.
  await parse(await fetch(`${API}/check/feedback`, {
    method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: v.url.split(/[?#]/)[0], verdict: claim, risk: v.risk }),
  }))
}

/** Total entries across the mirrored public feeds. */
export async function fetchStats(): Promise<{ known: number } | null> {
  try {
    const d = await parse<{ feeds: Record<string, number> }>(await fetch(`${API}/check/feeds`))
    const known = Object.values(d.feeds).reduce((a, b) => a + b, 0)
    return known > 0 ? { known } : null
  } catch { return null }
}

/** A recent phishing host as the API returns it: already masked server-side. */
export interface RecentCatch { host: string; target: string; source: string }

/** Newest known phishing hosts for the "Son yakalananlar" list; empty on any failure. */
export async function fetchRecent(limit = 6): Promise<RecentCatch[]> {
  try {
    const d = await parse<RecentCatch[]>(await fetch(`${API}/check/recent?limit=${limit}`))
    return Array.isArray(d) ? d.map(({ host, target, source }) => ({ host, target, source })) : []
  } catch { return [] }
}
