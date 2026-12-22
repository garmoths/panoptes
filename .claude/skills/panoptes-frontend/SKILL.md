---
name: panoptes-frontend
description: Panoptes frontend (frontend-react) design rules. Load BEFORE writing or changing any UI, style, copy, animation or the three.js coin scene in this project. Covers the single-screen layout, the coin/dot-matrix/HUD concept, tokens, typography, motion and what not to add.
---

# Panoptes frontend

The first screen is the whole tool: paste a link, SMS or e-mail, get one verdict. Below the fold, four short sections explain and build trust (how it works, recent catches, self-host, FAQ); they never add a second tool. The page is black and monochrome; the only colour is the verdict. Reference feel: the Vercel Store hero (headline left, product right dissolving into a dot matrix) crossed with a "coin flip" motion study (a metal coin with corner marks and glitch while it is scanned).

Stack: React 19, Vite, TypeScript, plain CSS (`src/styles.css`), three.js. No router, no state library, no component kit, no Tailwind. User-facing copy is Turkish.

## Structure

- `src/EyeField.tsx`: the hero background (raw WebGL2, shader in `src/eyes.glsl.ts`): rings of eyes struck into black metal, growing outward from the coin like a peacock's tail (Argus Panoptes). Same material as the coin, lit by one slow softbox; engraved contour lines, never hair-like rays. It fades into black toward the copy and the menu, with no visible box edges. The canvas is opaque, so it stays at `z-index: -1`. See Motion.
- `src/Nav.tsx`: transparent and full width at the top; after 48px of scroll it draws in to a floating pill with a "Kontrol et" button back to the tool. One highlight glides between links. `src/links.ts` feeds nav and footer; in-page links hide on phones.
- `src/Footer.tsx`: one line, the way back to the tool, real links only, the giant wordmark whose "o" is an eye that follows the mouse, and the disclaimer.
- `src/App.tsx`: headline, the input box (paste button, kind label, Enter hint), example chips, the verdict card (score ring, reason icons).
- `src/Sections.tsx`: below the fold. "Nasıl çalışır" (3 steps), "Şu an dolaşımdaki tuzaklar" (`GET /api/v2/check/recent`: hosts masked server-side, known brands first, no timestamps because PhishTank import times are not report times; the section hides itself when the list is empty), "Senin sunucunda" (install command with copy) and an FAQ in `<details>`. Every FAQ claim must match the code (e.g. checked text is not stored; only RDAP domain data is cached).
- `src/lib/analyze.ts`: detects the input type and calls `/phishing/check-url` (polls queued scans), `/sms/analyze` or `/ai-analyzer/analyze`, then normalises every answer into one `Verdict`. Every backend call goes here, with a test in `analyze.test.ts`.
- `src/coin/engine.ts`: the scene, lit by a small softbox studio. It renders into an off-screen target; one composite shader dissolves the right side into a dot matrix, adds the glitch and colour grade of a turn and the scanner bar, and recedes the dots once the verdict lands.
- `src/lib/subject.ts`: which object a scan shows, with a test.
- `src/coin/textures.ts`: procedural faces on canvas (coin front and verdict, bank card, parcel label) and the user's own picture. Coin faces are drawn rotated -90° because cylinder cap UVs run sideways.
- `src/coin/CoinStage.tsx`: mounts the engine (lazy-loaded from App) and the corner marks framing the coin. No HUD tags, source names or link lines on the coin (removed on purpose).

## The coin is the story

- **idle**: the coin does not turn, flip or orbit by itself (the user asked for this), but the scene must not feel empty (a bare coin was "too plain"): its eye follows the mouse and blinks, light drifts over the relief, a spark patrols the rings, and small copies of the checkable objects wait around it. The one matching the typed text steps forward.
- **scanning**: one decisive turn swaps the coin, edge-on, for the thing being checked: chain links (link), bubble (SMS), parcel (cargo SMS), bank card (bank SMS), envelope (e-mail), or the user's own picture. A scanner bar sweeps it inside the corner marks; the rings turn and debris appears only now.
- **result**: the object turns back into the coin and lands on its back face showing the score, tinted by level; the dot matrix pulls back so the score is readable.

## Tokens

- Background `#000`, surface `#0b0b0d`, line `#1f1f23`. Text `#ededef`, soft `#c2c2c8` (lede, verdict body), muted `#a1a1a8`, faint `#74747c` (placeholders, disabled). Keep body copy at soft or brighter: dark greys on black read as broken.
- Verdict colours, used only for the verdict card, the coin tint and the corner marks on a result: safe `#4ade80`, suspicious `#facc15`, danger `#f87171`, unknown `#a1a1aa`. Keep the values in `styles.css` and `TINT` in `engine.ts` in sync.
- Radius: controls 9px, cards 14px, pills 999px. 1px hairlines, no glow shadows.

## Typography

Schibsted Grotesk for UI, headlines and the input text; IBM Plex Mono for tags, labels, kickers and small numbers (coin textures too). The headline's promise (`<em>önce gör.</em>`) is set in Instrument Serif italic at 1.12em in the soft tone; the footer line's accent repeats it. No other serif use besides the logo. The logo (`Wordmark`) is plain text in Instrument Serif regular, 34px (28px on phones), in the foreground colour: flat, no filter, the same family as the headline accent so the brand reads as one voice. All fonts are self-hosted OFL woff2 in `public/fonts/` (latin + latin-ext for Turkish) and declared in `src/fonts.css`; no Google Fonts CDN, and never a font whose licence keeps it out of git. Do not bring back Geist, Inter or other default "AI" fonts. Headline 40–68px / 600 / -0.045em (it shrinks to 28–38px and the lede hides once a verdict is on screen, so the card fits without scrolling). Lede 17px, body 14–16px, secondary 13px. Numbers `tabular-nums`. No eyebrow pill above the headline.

## Motion

- Motion explains state: the object and its scanner bar mean "scanning"; the flip means "decided". The left column only animates the verdict card's 350ms rise and the meter fill.
- The eye field follows the same states: half asleep at rest (a few open now and then, those near the mouse open and look at it), a scan wakes them in a wave from the input box, the verdict sends back one wave in its colour. It never draws behind text or the coin; the stage sits on it with `mix-blend-mode: screen`.
- Respect `prefers-reduced-motion`: no glitch, slow spin, a still eye field.
- The engine pauses when the canvas is off-screen or the tab is hidden.

## Don't add

- More screens, tabs, sidebars, dashboards or tables. Admin, account, report and crawler features stay API-only (`/docs`); the public page may only show their results read-only and masked, like the recent-catches list.
- Colour outside the verdict, except the cyan/thermal grade that flashes in the coin scene only while the object is flipping (the user asked for it; it never touches the page UI). Also no gradient borders, neon glows, cursor spotlights, sound.
- New heavy dependencies. three.js is the one exception and stays behind `React.lazy`.

## Before finishing

- `npm run typecheck && npm run lint && npm test && npm run build` inside `frontend-react`.
- Look at 1280×800 and 375×812: no horizontal scroll (`scrollWidth === clientWidth`), the coin stays inside the stage, the verdict is readable on the landed coin.
