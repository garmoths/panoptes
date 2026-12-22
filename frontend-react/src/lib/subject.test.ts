import { describe, expect, it } from 'vitest'
import { subjectFor } from './subject'

describe('subjectFor', () => {
  it('follows the form of the input', () => {
    expect(subjectFor('garanti-guvenlik.top/kart', null)).toBe('link')
    expect(subjectFor('Kimden: PTT <a@b.top>\nKonu: Kargonuz\n\nx', null)).toBe('mail')
    expect(subjectFor('', new Blob([], { type: 'image/png' }))).toBe('image')
    expect(subjectFor('', new Blob([]))).toBe('mail')
  })
  it('shows what an SMS is about', () => {
    expect(subjectFor('PTT: Kargonuz teslim edilemedi http://x.top', null)).toBe('parcel')
    expect(subjectFor('Kartiniz bloke edildi, arayin', null)).toBe('card')
    expect(subjectFor('Tebrikler, hediye kazandiniz!', null)).toBe('message')
  })
})
