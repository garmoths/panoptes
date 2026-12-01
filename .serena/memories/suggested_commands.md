# Suggested commands

Run from repo root; Makefile wraps `.venv/bin/*`.

- `./run.sh setup` – create `.venv`, install deps, build frontend. `make dev` – plus dev tools + pre-commit hooks.
- `./run.sh` / `make run` – start API, Redis, Celery worker+beat. `./run.sh stop`, `./run.sh status`.
- `make test` – pytest + vitest. Single test: `.venv/bin/python -m pytest -q tests/test_x.py -k name`.
- `make cov`, `make lint`, `make format` (ruff --fix), `make typecheck` (mypy + tsc), `make frontend` (prod build).
- `make migrate` (`alembic upgrade head`); new migration: `.venv/bin/alembic revision --autogenerate -m "..."` then review the file.
- `make create-admin` – create admin user, print API key (`python -m app.cli create-admin`).
- Frontend only: `cd frontend-react && npm run dev|build|test|lint|typecheck`.

## Darwin notes
- BSD userland: `sed -i ''` (empty suffix required), no `grep -P`, `readlink -f` absent on older macOS.
- Python via Homebrew (`brew install python@3.12`) if run.sh can't find 3.11–3.13.
