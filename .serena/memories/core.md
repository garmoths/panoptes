# Core

- Product name is **Panoptes** (pyproject `panoptes`, v2.1.0); GitHub repo `garmoths/panoptes` (renamed from AegisNexus); local folder and some internals still say "AegisNexus"/"aegis" (e.g. `data/aegis.db`, STIX identity seed — keep the seed, it fixes existing IDs).
- Single-machine deploy: FastAPI API + Celery worker + Celery beat, shared SQLite (`data/aegis.db`, runtime state `data/runtime.db`) and private Redis over Unix socket. `./run.sh` → `scripts/run_local.py` supervises all.
- User-facing strings are Turkish; keep them Turkish.
- No hosted CI: `make check` is the gate (see `mem:task_completion`).
- Architecture doc: `ARCHITECTURE.md`; contributor rules: `CONTRIBUTING.md`.

## Source map
- `app/` platform core: `main.py` (`create_app`, `ROUTERS` mount list under `/api/v2/<name>`), `config.py` (only env reader), `auth.py`, `errors.py`, `models.py`, `celery_app.py`, `workflow_tasks.py`, `routers/`, `discovery/` (phishing crawler + CertStream), `middleware/rate_limit.py`.
- `modules/<name>/` security modules: `phishing_detector`, `honeypot`, `ai_analyzer`, `sms_guard`, `engine`, `shared` (event bus/outbox).
- `alembic/versions/` is the only schema authority.
- `frontend-react/` single-screen Vite/React SPA → `mem:frontend/core`.
- `tests/` pytest suite.

## Further memories
- Language/framework versions and tooling: `mem:tech_stack`
- Backend layering, config, logging, error and frontend rules: `mem:conventions`
- Dev/run/migrate commands and Darwin specifics: `mem:suggested_commands`
- Checks required before a task is done: `mem:task_completion`
