import { detectKind } from './analyze'
import { isMail } from './file'

/** What the scene shows during a scan. The coin is the resting state and the verdict. */
export type Subject = 'coin' | 'link' | 'message' | 'mail' | 'image' | 'card' | 'parcel'

const PARCEL = /kargo|g[öo]nderi|teslimat|paketiniz|\bptt\b|\bdhl\b|\bups\b|parcel|shipment/i
const CARD = /\bkart|banka|bank\b|\biban|havale|\bcvv\b|garanti|akbank|ziraat|yap[ıi] ?kredi|credit card/i

/** The object that stands for what is being checked: its form first, for an SMS also what it is about. */
export function subjectFor(text: string, file: Blob | null): Subject {
  if (file) return isMail(file) ? 'mail' : 'image'
  const kind = detectKind(text)
  if (kind === 'url') return 'link'
  if (kind === 'email') return 'mail'
  return PARCEL.test(text) ? 'parcel' : CARD.test(text) ? 'card' : 'message'
}
