// AegisNexus tasarım token'ları — tek kaynak (kurallar: .claude/skills/aegis-frontend).
// Renkler 6 haneli hex olmalı: kodda `theme.primary + '33'` gibi alfa eklemeleri var.
// Sakin, nötr bir konsol: `primary` açık nötr (ana aksiyon), renk yalnızca durum anlatır.
// `src/index.css` :root değişkenleri aynı değerleri taşır; birini değiştirirsen diğerini de değiştir.
export const theme = {
  bg: '#09090b',
  bgDeep: '#09090b',
  surface: '#0f0f11',
  surface2: '#141416',
  surface3: '#111113',
  border: '#232327',
  borderSoft: '#1b1b1f',
  borderLight: '#23232799',

  primary: '#ededef',
  primaryDim: 'rgba(237,237,239,0.05)',
  primarySoft: 'rgba(237,237,239,0.09)',
  accent: '#f87171',
  accentDim: 'rgba(248,113,113,0.10)',
  accentSoft: 'rgba(248,113,113,0.16)',
  violet: '#a1a1aa',
  info: '#60a5fa',
  success: '#4ade80',
  warning: '#facc15',
  danger: '#f87171',

  text: '#ededef',
  textMuted: '#a1a1aa',
  textSubtle: '#71717a',
  textDim: '#71717a',
  textSecondary: '#d4d4d8',

  font: "'Geist', 'Inter', sans-serif",
  display: "'Geist', 'Inter', sans-serif",
  mono: "'Geist Mono', 'JetBrains Mono', monospace",
  navFont: "'Geist', 'Inter', sans-serif",

  radius: { sm: '8px', md: '10px', lg: '12px', xl: '12px' },
  radiusSm: '8px',
  radiusMd: '10px',
  radiusLg: '12px',
  radiusXl: '12px',

  glow: 'none',
  cardShadow: '0 1px 2px rgba(0,0,0,0.4)',
  cardShadowHover: '0 1px 2px rgba(0,0,0,0.4)',

  gradientHero: 'none',
  gradientPrimary: '#ededef',
  gradientAccent: '#f87171',
  gradientSurface: '#0f0f11',
  gradientGlow: 'transparent',
  gridPattern: 'none',
  gridPatternSize: '48px 48px',

  shadow: {
    card: '0 1px 2px rgba(0,0,0,0.4)',
    glow: 'none',
    glowStrong: 'none',
  },

  // framer-motion kübik bezier kontrol noktaları ister, CSS metni değil.
  ease: {
    out: [0.16, 1, 0.3, 1] as [number, number, number, number],
    spring: [0.16, 1, 0.3, 1] as [number, number, number, number],
  },
}
