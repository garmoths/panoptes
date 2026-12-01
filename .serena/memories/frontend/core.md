# Frontend core (`frontend-react/`)

- Single screen, no router/state library, TS strict. Entry `src/main.tsx` → `src/App.tsx`; styles in `src/styles.css`; tests are colocated (`*.test.ts`, e.g. `src/lib/analyze.test.ts`).
- All backend calls go through `src/lib/analyze.ts`, which normalises module responses into one `Verdict`; a new input type needs a normaliser + test there.
- three.js coin scene in `src/coin/`, loaded via `React.lazy` so first paint doesn't wait for WebGL.
- Design rules (layout, coin/dot-matrix/HUD concept, tokens, motion, what not to add) live in the project skill `.claude/skills/panoptes-frontend/SKILL.md`; load it before any UI change.
- API base `/api/v2`, cookie or `X-API-Key` auth. Prod build output `dist/` is served by FastAPI as SPA.
