# Tech stack

## Backend
- Python `>=3.11,<3.14` (run.sh prefers 3.12; mypy targets 3.12, ruff targets py311). venv at `.venv`.
- Runtime deps pinned in `requirements.txt`, dev tools in `requirements-dev.txt` (pyproject has no deps).
- FastAPI 0.128, uvicorn, Pydantic 2.12 + pydantic-settings, SQLAlchemy 2.0 (typed models) + Alembic, Celery 5.5 [redis], httpx/requests, Playwright 1.52 (rendering/screenshots), openai + google-genai (optional LLM), reportlab (PDF), rapidfuzz, numpy; OCR (easyocr/opencv) optional extra.
- Tooling: ruff (line-length 140, rules E,F,W,I,B,UP,S,LOG,T20), mypy over `app/` only (`modules.*` ignore_errors; pydantic plugin), pytest (+cov), pre-commit (ruff --fix + hygiene hooks).

## Frontend (`frontend-react/`)
- React 19, TypeScript 5.9 strict, Vite 8, three.js 0.181, Vitest 4 + jsdom, ESLint 9 (typescript-eslint, react-hooks). No router, no state library, no UI kit.
