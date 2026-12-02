---
name: panoptes-frontend
description: Panoptes frontend (frontend-react) design rules. Load BEFORE writing or changing any UI, style, copy, animation or the three.js coin scene in this project. Covers the single-screen layout, the coin/dot-matrix/HUD concept, tokens, typography, motion and what not to add.
---

# Panoptes frontend

The first screen is the whole tool: paste a link, SMS or e-mail, get one verdict. Below the fold, four short sections explain and build trust (how it works, recent catches, self-host, FAQ); they never add a second tool. The page is black and monochrome; the only colour is the verdict. Reference feel: the Vercel Store hero (headline left, product right dissolving into a dot matrix) crossed with a "coin flip" motion study (a metal coin with corner marks and glitch while it is scanned).

Stack: React 19, Vite, TypeScript, plain CSS (`src/styles.css`), three.js. No router, no state library, no component kit, no Tailwind. User-facing copy is Turkish.

## Structure

- `src/App.tsx`: nav, headline, the input box (paste button, kind label, Enter hint), example chips, the verdict card (score ring, reason icons), footer.
- `src/Sections.tsx`: below the fold. "Nasıl çalışır" (3 steps), "Şu an dolaşımdaki tuzaklar" (`GET /api/v2/check/recent`: hosts masked server-side, known brands first, no timestamps because PhishTank import times are not report times; the section hides itself when the list is empty), "Senin sunucunda" (install command with copy) and an FAQ in `<details>`. Every FAQ claim must match the code (e.g. checked text is not stored; only RDAP domain data is cached).
- `src/lib/analyze.ts`: detects the input type and calls `/phishing/check-url` (polls queued scans), `/sms/analyze` or `/ai-analyzer/analyze`, then normalises every answer into one `Verdict`. Every backend call goes here, with a test in `analyze.test.ts`.
- `src/coin/engine.ts`: the scene. The coin renders into an off-screen target; one composite shader dissolves the right side into a pulsing dot matrix, adds glitch slices and a scan line while scanning, and recedes the dots once the verdict lands.
- `src/coin/textures.ts`: procedural coin faces on canvas (front: one large eye ringed by twenty small ones; back: the verdict). Faces are drawn rotated -90° because cylinder cap UVs run sideways.
- `src/coin/CoinStage.tsx`: mounts the engine (lazy-loaded from App) and the corner marks framing the coin. No HUD tags, source names or link lines on the coin (removed on purpose).

## The coin is the story

- Rhythm is hold → whip-flip → hold (snappy ease, trail buffer leaves rings of light on fast flips), never a constant spin. Gyro rings and metal debris orbit the object and speed up with the action.
- Mid-flip, edge-on, the coin may morph into a bank card, a SIM (SMS) or an envelope (e-mail) and back. It always lands on the coin, because the verdict lives on its back face.
- **idle**: a flip every 1.5–3 s, light glitch on flips.
- **scanning**: back-to-back fast flips, heavy glitch (band shifts, tears, blocks, negative flashes), scan line, the coin's back flicks through identity faces.
- **result**: the coin flips twice and lands on its back face showing the score, tinted by level; the dot matrix pulls back so the score is readable.

## Tokens

- Background `#000`, surface `#0b0b0d`, line `#1f1f23`. Text `#ededef`, soft `#c2c2c8` (lede, verdict body), muted `#a1a1a8`, faint `#74747c` (placeholders, disabled). Keep body copy at soft or brighter: dark greys on black read as broken.
- Verdict colours, used only for the verdict card, the coin tint and the corner marks on a result: safe `#4ade80`, suspicious `#facc15`, danger `#f87171`, unknown `#a1a1aa`. Keep the values in `styles.css` and `TINT` in `engine.ts` in sync.
- Radius: controls 9px, cards 14px, pills 999px. 1px hairlines, no glow shadows.

## Typography

Schibsted Grotesk for UI, headlines and the input text; IBM Plex Mono for tags, labels, kickers and small numbers (coin textures too). The headline's promise (`<em>önce gör.</em>`) is set in Instrument Serif italic at 1.12em in the soft tone: the only other serif use besides the logo. The logo (`Wordmark`) is plain text in Instrument Serif regular, 34px (28px on phones), in the foreground colour: flat, no filter, the same family as the headline accent so the brand reads as one voice. All fonts are self-hosted OFL woff2 in `public/fonts/` (latin + latin-ext for Turkish) and declared in `src/fonts.css`; no Google Fonts CDN, and never a font whose licence keeps it out of git. Do not bring back Geist, Inter or other default "AI" fonts. Headline 40–68px / 600 / -0.045em (it shrinks to 28–38px and the lede hides once a verdict is on screen, so the card fits without scrolling). Lede 17px, body 14–16px, secondary 13px. Numbers `tabular-nums`. No eyebrow pill above the headline; the footer only carries the disclaimer.

## Motion

- Motion explains state: spin speed, glitch and scan line mean "scanning"; the flip means "decided". The left column only animates the verdict card's 350ms rise and the meter fill.
- Respect `prefers-reduced-motion`: no glitch, slow spin.
- The engine pauses when the canvas is off-screen or the tab is hidden.

## Don't add

- More screens, tabs, sidebars, dashboards or tables. Admin, account, report and crawler features stay API-only (`/docs`); the public page may only show their results read-only and masked, like the recent-catches list.
- Colour outside the verdict, except the cyan/thermal grade that flashes in the coin scene only while the object is flipping (the user asked for it; it never touches the page UI). Also no gradient borders, neon glows, cursor spotlights, sound.
- New heavy dependencies. three.js is the one exception and stays behind `React.lazy`.

## Before finishing

- `npm run typecheck && npm run lint && npm test && npm run build` inside `frontend-react`.
- Look at 1280×800 and 375×812: no horizontal scroll (`scrollWidth === clientWidth`), the coin stays inside the stage, the verdict is readable on the landed coin.
