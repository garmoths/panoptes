# Task completion

- Full gate: `make check` = `make lint` (ruff + eslint) → `make typecheck` (mypy app/ + tsc) → `make test` (pytest + vitest) → `make frontend` (prod build). All must pass.
- Backend-only change: at least `.venv/bin/ruff check .`, `.venv/bin/python -m mypy`, `.venv/bin/python -m pytest -q`.
- Frontend-only change: `cd frontend-react && npm run lint && npm run typecheck && npm test && npm run build`.
- New behaviour needs tests. New setting → `.env.example`. Schema change → reviewed Alembic migration.
