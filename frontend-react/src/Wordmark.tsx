import { useId, useLayoutEffect, useRef, useState } from 'react'

// "panoptes" logotype set in Ngetic Modern (public/fonts, personal-use licence,
// not committed). An SVG lighting filter turns the flat glyphs into bevelled,
// grainy gunmetal with a drop shadow. No colour (see panoptes-frontend skill).
// The viewBox is measured from the rendered text once the font has loaded.

const FONT_SIZE = 100
const PAD = 10 // room for the bevel and the drop shadow
const FALLBACK = { x: -PAD, y: -82, w: 420, h: 120 }

export default function Wordmark({ height = 28, className }: { height?: number; className?: string }) {
  const id = useId().replace(/:/g, '')
  const base = `wm-base-${id}`
  const metal = `wm-metal-${id}`
  const textRef = useRef<SVGTextElement>(null)
  const [vb, setVb] = useState(FALLBACK)

  useLayoutEffect(() => {
    let alive = true
    // Fit the viewBox to the ink, not the line box, so the glyphs fill the height.
    const measure = () => {
      const el = textRef.current
      if (!alive || !el) return
      const ctx = document.createElement('canvas').getContext('2d')
      const font = getComputedStyle(el).fontFamily
      if (!ctx) return
      ctx.font = `${FONT_SIZE}px ${font}`
      const m = ctx.measureText(el.textContent ?? '')
      const w = el.getComputedTextLength() || m.width
      const left = m.actualBoundingBoxLeft, asc = m.actualBoundingBoxAscent, desc = m.actualBoundingBoxDescent
      if (w > 0 && asc > 0) setVb({ x: -left - PAD, y: -asc - PAD, w: w + left + PAD * 2, h: asc + desc + PAD * 2 })
    }
    measure()
    void document.fonts?.load(`${FONT_SIZE}px 'Ngetic Modern'`).then(measure, () => undefined)
    return () => { alive = false }
  }, [])

  return (
    <svg className={className} role="img" aria-label="Panoptes" height={height}
      viewBox={`${vb.x} ${vb.y} ${vb.w} ${vb.h}`} fill="none">
      <defs>
        {/* Base tone before lighting: mid gunmetal, a touch lighter on top. */}
        <linearGradient id={base} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#c4c4ca" />
          <stop offset="0.5" stopColor="#8a8a91" />
          <stop offset="1" stopColor="#66666d" />
        </linearGradient>
        <filter id={metal} x="-5%" y="-20%" width="110%" height="150%" colorInterpolationFilters="sRGB">
          {/* Height map: blurred silhouette (the bevel) plus fine noise (pitted surface). */}
          <feGaussianBlur in="SourceAlpha" stdDeviation="1.6" result="blur" />
          <feTurbulence type="fractalNoise" baseFrequency="0.18" numOctaves="2" seed="4" result="pits" />
          <feComposite in="pits" in2="blur" operator="arithmetic" k1="0" k2="0.04" k3="1" k4="-0.01" result="height" />
          {/* Key light from the upper left. */}
          <feDiffuseLighting in="height" surfaceScale="4" diffuseConstant="1.1" lightingColor="#ffffff" result="diffuse">
            <feDistantLight azimuth="235" elevation="50" />
          </feDiffuseLighting>
          <feSpecularLighting in="height" surfaceScale="4" specularConstant="1.1" specularExponent="24"
            lightingColor="#ffffff" result="spec">
            <feDistantLight azimuth="235" elevation="40" />
          </feSpecularLighting>
          <feBlend in="SourceGraphic" in2="diffuse" mode="multiply" result="lit" />
          <feComposite in="spec" in2="SourceAlpha" operator="in" result="specIn" />
          <feComposite in="lit" in2="specIn" operator="arithmetic" k1="0" k2="1" k3="0.8" k4="0" result="shiny" />
          {/* Fine grain over the metal. */}
          <feTurbulence type="fractalNoise" baseFrequency="1.4" numOctaves="1" seed="9" result="grainRaw" />
          <feColorMatrix in="grainRaw" type="matrix"
            values="0 0 0 0 0.5  0 0 0 0 0.5  0 0 0 0 0.5  0.33 0.33 0.33 0 -0.35" result="grain" />
          <feBlend in="grain" in2="shiny" mode="overlay" result="textured" />
          <feComposite in="textured" in2="SourceAlpha" operator="in" result="metalOut" />
          {/* Drop shadow so the letters sit above the page. */}
          <feGaussianBlur in="SourceAlpha" stdDeviation="3" result="shBlur" />
          <feOffset in="shBlur" dx="1" dy="3" result="shOff" />
          <feFlood floodColor="#000000" floodOpacity="0.85" />
          <feComposite in2="shOff" operator="in" result="shadow" />
          <feMerge>
            <feMergeNode in="shadow" />
            <feMergeNode in="metalOut" />
          </feMerge>
        </filter>
      </defs>
      <text ref={textRef} className="wordmark-text" x="0" y="0" fontSize={FONT_SIZE}
        fill={`url(#${base})`} filter={`url(#${metal})`}>panoptes</text>
    </svg>
  )
}
