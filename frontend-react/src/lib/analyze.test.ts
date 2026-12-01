import { describe, expect, it } from 'vitest'
import { detectKind, toVerdict, type CheckResponse } from './analyze'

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
