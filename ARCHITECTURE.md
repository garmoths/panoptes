# Architecture

Panoptes runs as a single deployable unit on one machine: an API process, a Celery worker and Celery beat, which share a SQLite database and a private Redis instance. `./run.sh` (`scripts/run_local.py`) supervises all of them.

```mermaid
flowchart LR
    UI["React + TypeScript SPA<br/>frontend-react/"] -->|"/api/v2 (cookie or X-API-Key)"| API
    subgraph API["FastAPI app (app/main.py)"]
        MW["RequestContext → CORS → RateLimit<br/>middleware"] --> R["Routers<br/>modules/*/router.py"]
        R --> S["Services<br/>modules/*/service.py"]
    end
    S --> DB[("SQLite<br/>data/panoptes.db")]
    S --> RT[("Runtime store<br/>data/runtime.db")]
    S -->|enqueue| Q[("Redis<br/>Unix socket")]
    Q --> W["Celery worker<br/>phishing + default queues"]
    B["Celery beat"] --> Q
    W --> DB
    W --> F["Public phishing feeds<br/>OpenPhish · PhishTank · Phishing Army<br/>(keyless, mirrored to data/engine/feeds)"]
    S -->|"page fetch, RDAP"| WEB["The checked site<br/>(SSRF-safe client)"]
```

No step needs an API key. The only outbound traffic is the page being checked, its domain's RDAP record and the periodic feed downloads.

## Layout

```
app/                 platform core
  main.py            create_app(): middleware, routers, error handlers, SPA
  config.py          typed Settings, the only place that reads the environment
  auth.py            API key / session → APIKey principal; role dependencies
  errors.py          error envelope and AppError hierarchy for services
  observability.py   logging setup, X-Request-ID, access log
  database.py        engine, session factory, DeclarativeBase
  models.py          SQLAlchemy 2.0 typed models
  migrations.py      Alembic helpers (head check, upgrade/stamp)
  celery_app.py      Celery app, queues and beat schedule
  workflow_tasks.py  outbox delivery, watchlist checks, report PDFs, credential purge
  routers/           auth, admin, reports, workspace
  discovery/         phishing discovery crawler (router, service, worker, CertStream)
modules/
  engine/            the detection engine behind POST /api/v2/check (see below)
  honeypot/          decoy login page, local IOC store, IOC API and STIX export
  shared/            in-process event bus and listeners
scripts/benchmark.py measure the engine on live phishing and legitimate sites
alembic/versions/    schema history, the only schema authority
frontend-react/      Vite + React 19 + TypeScript single-screen UI (three.js coin scene in src/coin/)
tests/               pytest suite (unit, API contract, migrations, workflows)
```

## Layering

Each module follows the same split:

- **`router.py`** handles HTTP only: parameter validation (`Query(ge=…, le=…)`, Pydantic bodies), auth dependencies and response models. It holds no SQL and no business rules.
- **`service.py`** holds the use cases. Services take a `Session` and plain values and return plain data. They raise `app.errors.AppError` subclasses (`NotFound`, `Conflict`, `Unprocessable`, `ServiceUnavailable`, …), which the app maps to the standard error envelope. This keeps services free of HTTP imports and testable on their own.
- **`schemas.py`** holds request and response models. Where a payload is produced by a scorer and evolves with it (for example scan verdicts), the endpoint documents it instead of pinning it in a model.

## Request lifecycle

1. `RequestContextMiddleware` accepts or creates `X-Request-ID`, binds it to every log record, writes one access-log line (method, path, status, duration, never the query string) and turns unhandled exceptions into a `500` envelope.
2. `CORSMiddleware`.
3. `RateLimitMiddleware` applies a per-IP cap and per-user/role budgets for mutating requests. It also blocks cross-origin cookie-authenticated writes (CSRF).
4. The router dependencies `resolve_api_key`, `resolve_optional_api_key` or `require_role(...)` resolve the principal.
5. The service runs. Errors become `{detail, error: {code, status, request_id}}`.

## Detection engine (`modules/engine/`)

`POST /api/v2/check` takes whatever the user pasted. `detect_kind` decides between URL, SMS and e-mail, and `score.py` collects **signals**: each one has a stable code, a weight and one Turkish sentence that the UI shows as a reason.

| File | Looks at | Examples |
|---|---|---|
| `url_signals.py` | the URL alone, no network | brand in a host the brand does not own, look-alike (`paypa1`, `garantibbva-com.top`), punycode, shared hosting (blogspot, pages.dev, …), random labels, hidden kit paths |
| `redirects.py` | the link itself | the real destination inside google.com/url, youtube.com/redirect, l.facebook.com, AMP, Safe Links |
| `page_signals.py` | the fetched HTML (`app/outbound.py`, SSRF-safe) | brand login form off-brand, card fields, form posting to another site, Telegram/Discord exfiltration, homoglyph titles, wallet-drain wording, redirect stubs |
| `domain_signals.py` | RDAP registration date (IANA bootstrap, cached) | domain registered days ago |
| `text_signals.py` | the words of an SMS or e-mail | cargo/penalty/reward scenarios, urgency, requests for passwords or codes, brand named while the link goes elsewhere |
| `sender.py` | e-mail headers | brand name on a foreign address, spoofed brand domain (DMARC fail), Reply-To elsewhere; missing headers are `unknown`, a pass never lowers the score |
| `extract.py` | an uploaded image or `.eml` | QR codes (zxing-cpp), Turkish OCR (Tesseract), decoded mail; returns text for `/check`, never a verdict |
| `feedback.py` | wrong-verdict reports | address only; reaches the dataset as `user_report` after an admin approves it |
| `brands.py` | ~140 brands with the domains they own, the shared-host list and the trusted-domain list | |

The weights are summed and squashed into 0-100 (`risk = 100·(1 − e^(−Σ/K))`). A domain on the trusted list short-circuits to 0 without being fetched. `feeds.py` then looks the URL up in the mirrored public feeds and in crawler-confirmed URLs. A listing is reported as **confirmation** and lifts the score to at least 85, but the engine's own score is computed first and reported either way.

`scripts/benchmark.py collect` snapshots fresh OpenPhish URLs and Tranco-ranked legitimate sites. `score` replays them with the feeds switched off and prints detection and false-positive rates on a hash-split held-out half. K and the weights are tuned on the other half only.

## Background work

| Beat entry | Task | Purpose |
|---|---|---|
| every 10 s | `app.discovery.tasks.tick` | discovery crawler step |
| every 30 s | `app.workflow_tasks.deliver_outbox` | durable event delivery (transactional outbox) |
| hourly | `app.workflow_tasks.check_watchlist` | notify users when a watched domain's IOC status changes |
| every 6 h | `modules.engine.tasks.refresh_feeds` | download OpenPhish; PhishTank and Phishing Army once a day (about 5 MB) |
| daily | `modules.dataset.tasks.collect_daily` | new pages for the dataset, at most `DATASET_WEEKLY_MB` (40) a week |
| every 3 h | `modules.dataset.tasks.learn` | retrain once a day from files on disk (`self_learning.py`) |
| daily | `app.workflow_tasks.purge_expired_credentials` | housekeeping |

Tasks are idempotent and use leases in the runtime store, so overlapping runs and multiple workers are safe. `acks_late` together with `task_reject_on_worker_lost` redelivers work after a crash.

## Data

- `data/panoptes.db` is the application database (users, keys, reports, IOCs, crawler state and crawler-confirmed URLs). SQLite runs in WAL mode with foreign keys on.
- `data/engine/` holds the mirrored feeds and the RDAP cache. `data/benchmark/` holds benchmark snapshots. Both can be deleted and rebuilt.
- `data/runtime.db` holds short-lived coordination data: rate-limit counters, leases and worker heartbeats. It can be deleted at any time.
- **Migrations:** Alembic is authoritative. The API never creates tables. `/ready` returns 503 until the schema is at head. A test compares the models with `alembic upgrade head`.

## Security model (summary)

- API keys and session/recovery tokens are random 256-bit values, stored only as SHA-256 hashes.
- One role-based authorization model. Admins are created with `make create-admin`. No shared admin secret exists.
- Outbound requests made on a user's behalf go through `app/outbound.py`. It resolves the target and rejects private, loopback and reserved addresses on every redirect (SSRF protection).
- Error responses never include exception text. Correlate failures through `request_id`.

See [SECURITY.md](SECURITY.md).

## Design decisions

- **SQLite + local Redis instead of Postgres/RabbitMQ.** The target is a single self-hosted machine with no Docker. WAL mode and short transactions are enough for the write volume, and the Redis Unix socket keeps the broker off the network.
- **Transactional outbox for cross-module events.** Modules publish `honeypot.ioc_collected` and `report.pdf_requested` in the same transaction as their data. A periodic task delivers them, so no event is lost when a process dies.
- **Human-in-the-loop discovery.** The crawler only suggests candidates. A URL becomes a "Panoptes Keşif" confirmation only after an operator confirms a fresh (≤48 h), complete, live observation.
- **Own score first, lists second.** Blocklists only know yesterday's phishing. The engine scores every input from evidence it can explain, and treats public feeds as independent confirmation. Anonymous checks never write to any list, so nobody can poison the database by submitting content.
- **No API keys.** Every external service the old pipeline used (VirusTotal, Safe Browsing, AbuseIPDB, Spamhaus, ThreatFox, OTX, Gemini, Groq) was removed. A self-hosted tool should work the moment it is cloned.
