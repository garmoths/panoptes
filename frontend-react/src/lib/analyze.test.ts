import { afterEach, describe, expect, it, vi } from 'vitest'
import { authLine, claimsFor, detectKind, readFile, sendFeedback, toVerdict, type CheckResponse } from './analyze'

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

describe('readFile', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('sends the raw file and returns the text without checking it', async () => {
    const fetch = vi.fn(async (_url: string, _init: RequestInit) => new Response('{"text":"x.top","source":"qr","truncated":false}'))
    vi.stubGlobal('fetch', fetch)
    const file = new Blob(['png'])
    expect((await readFile(file)).text).toBe('x.top')
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(fetch.mock.calls[0]![0]).toContain('/check/extract')
    expect(fetch.mock.calls[0]![1].body).toBe(file)
  })
  it('rejects a large file without uploading it', async () => {
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    await expect(readFile({ size: 8_000_001 } as Blob)).rejects.toThrow('8 MB')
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
