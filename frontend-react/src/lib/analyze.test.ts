import { afterEach, describe, expect, it, vi } from 'vitest'
import { authLine, claimsFor, detectKind, pastedFile, readClipboard, analyzeFile, sendFeedback, toVerdict, type CheckResponse } from './analyze'

const base: CheckResponse = { kind: 'url', risk: 0, level: 'safe', signals: [], listed_in: [], target: 'x.com', reachable: true, title: '', checked: ['url', 'brand'] }

describe('detectKind', () => {
  it('treats a bare domain or link as a URL', () => {
    expect(detectKind('google.com')).toBe('url')
    expect(detectKind('  https://ptt-kargo.xyz/a?b=1 ')).toBe('url')
  })
  it('treats a short message containing a link as SMS', () => {
    expect(detectKind('Kargonuz bekliyor: http://x.co/a')).toBe('sms')
  })
  it('treats headers or long text as e-mail', () => {
    expect(detectKind('From: bank@x.com\nSubject: Hesap\n\nMerhaba')).toBe('email')
    expect(detectKind('a '.repeat(250))).toBe('email')
  })
})

describe('toVerdict', () => {
  it('splits evidence into reasons and reassurances', () => {
    const v = toVerdict({ ...base, risk: 88, level: 'danger', listed_in: ['OpenPhish'], signals: [
      { code: 'brand_in_host', weight: 45, reason: 'marka', group: 'brand' },
      { code: 'old_domain', weight: -4, reason: 'eski', group: 'age' },
    ] })
    expect(v).toMatchObject({ level: 'danger', risk: 88, reasons: ['marka'], reassurances: ['eski'], listedIn: ['OpenPhish'], headline: 'Bu bir tuzak olabilir' })
  })
  it('does not call an unreachable, signal-free link safe', () => {
    expect(toVerdict({ ...base, reachable: false }).level).toBe('unknown')
    expect(toVerdict(base).level).toBe('safe')
  })
})

describe('feedback', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('offers only the corrections that make sense for the verdict', () => {
    const url = 'https://x.top/a'
    expect(claimsFor(toVerdict({ ...base, url, level: 'danger', risk: 90 }))).toEqual(['safe'])
    expect(claimsFor(toVerdict({ ...base, url, level: 'suspicious', risk: 40 }))).toEqual(['safe', 'dangerous'])
    expect(claimsFor(toVerdict({ ...base, url }))).toEqual(['dangerous'])
    expect(claimsFor(toVerdict(base))).toEqual([])
  })
  it('sends the address without its query string, and no message text', async () => {
    const fetch = vi.fn(async (_url: string, _init: RequestInit) => new Response('{"status":"received"}', { status: 202 }))
    vi.stubGlobal('fetch', fetch)
    await sendFeedback(toVerdict({ ...base, url: 'https://x.top/a?token=secret#me', risk: 12 }), 'dangerous')
    expect(fetch.mock.calls[0]![0]).toContain('/check/feedback')
    expect(JSON.parse(String(fetch.mock.calls[0]![1].body))).toEqual({ url: 'https://x.top/a', verdict: 'dangerous', risk: 12 })
  })
})

describe('analyzeFile', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('sends the raw file, then checks what was read from it', async () => {
    const fetch = vi.fn(async (url: string, _init: RequestInit) =>
      new Response(JSON.stringify(url.endsWith('/extract') ? { text: 'x.top/a', source: 'qr', truncated: false } : { ...base, url: 'x.top/a', risk: 70, level: 'danger' })))
    vi.stubGlobal('fetch', fetch)
    const file = new Blob(['png'])
    expect(await analyzeFile(file)).toMatchObject({ level: 'danger', url: 'x.top/a' })
    expect(fetch.mock.calls[0]![1].body).toBe(file)
    expect(JSON.parse(String(fetch.mock.calls[1]![1].body))).toEqual({ text: 'x.top/a' })
  })
  it('rejects a large file without uploading it', async () => {
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    await expect(analyzeFile({ size: 8_000_001 } as Blob)).rejects.toThrow('8 MB')
    expect(fetch).not.toHaveBeenCalled()
  })
})

describe('authLine', () => {
  const sender = { name: '', address: 'a@b.top', reply_to: '', spf: 'pass', dkim: 'none', dmarc: 'unknown' } as const
  it('names what could not be checked instead of calling it a failure', () => {
    expect(authLine(sender)).toBe('SPF geçti · DKIM kayıt yok · DMARC kontrol edilemedi')
  })
  it('is empty without headers', () => {
    expect(authLine(null)).toBeNull()
    expect(authLine({ ...sender, spf: 'unknown', dkim: 'unknown' })).toBeNull()
  })
  it('recognises raw e-mail source', () => {
    expect(detectKind('Delivered-To: a@b.com')).toBe('email')
  })
})

describe('pasting', () => {
  const file = new File(['x'], 'ekran.png', { type: 'image/png' })
  const data = (files: File[], text = '') => ({ files: files as unknown as FileList, getData: () => text })
  const item = (parts: Record<string, string>) => ({ types: Object.keys(parts), getType: async (t: string) => ({ type: t, text: async () => parts[t] }) })
  const clipboard = (...items: unknown[]) => ({ read: async () => items }) as unknown as Clipboard

  it('takes a copied image or a file copied in Finder, but not the picture next to Office text', () => {
    expect(pastedFile(data([file]))).toBe(file)
    expect(pastedFile(data([file], 'ekran.png'))).toBe(file)
    expect(pastedFile(data([file], 'Kargonuz bekliyor'))).toBeNull()
    expect(pastedFile(data([], 'x.top'))).toBeNull()
  })
  it('lets the button read an image too', async () => {
    expect(await readClipboard(clipboard(item({ 'image/png': '' })))).toMatchObject({ type: 'image/png' })
    expect(await readClipboard(clipboard(item({ 'image/png': '', 'text/plain': 'x.top' })))).toBe('x.top')
    expect(await readClipboard(clipboard())).toBe('')
    expect(await readClipboard({ readText: async () => 'eski' } as unknown as Clipboard)).toBe('eski')
  })
})
