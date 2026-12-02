// "panoptes" wordmark: plain text in Instrument Serif (OFL, self-hosted in
// public/fonts), the same family as the headline's italic accent, so the brand
// reads as one voice. Flat and monochrome (see panoptes-frontend skill).

export default function Wordmark({ className }: { className?: string }) {
  return <span className={className} role="img" aria-label="Panoptes">panoptes</span>
}
