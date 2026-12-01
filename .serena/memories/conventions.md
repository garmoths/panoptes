# Conventions

## Backend
- Config only via `app.config.get_settings()`. Every new setting must be documented in `.env.example` (enforced by a test).
- Module layering: `router.py` = HTTP only (validation, auth deps, response_model, no SQL/business logic); `service.py` = use cases taking `Session` + plain values; `schemas.py` = I/O models.
- Services raise `app.errors.AppError` subclasses (`NotFound`, `Conflict`, `Unprocessable`, `ServiceUnavailable`…), never `HTTPException`. Error envelope: `{detail, error: {code, status, request_id}}`.
- Auth deps: `resolve_api_key`, `resolve_optional_api_key`, `require_role(...)` (cookie session or `X-API-Key`).
- Bound list endpoints with `Query(ge=1, le=...)`; add `response_model` when shape is stable.
- Blocking network handlers are plain `def`, not `async def`.
- Logging: `logging.getLogger(__name__)`, no `print` (ruff T20). Never log secrets, tokens, query strings or user-submitted content.
- Schema changes require an Alembic migration.
- New module: `modules/<name>/{router,service,schemas}.py`, mount in `ROUTERS` in `app/main.py`, background tasks in `celery_tasks.py` registered in `include=` of `app/celery_app.py` (+ beat entry if periodic), cross-module events via `modules.shared.events.publish(..., durable=True)` (transactional outbox), add README module table row.
- Tests: services directly or via `TestClient(app)`; throwaway SQLite built with real migrations; never hit paid/external services — mock them.

## Frontend
- Details in `mem:frontend/core`.

## Commits
- Conventional Commits, one logical change per commit.
