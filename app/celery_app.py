"""
Panoptes — Merkezi Celery Uygulaması
========================================
Tüm modüller bu tek Celery instance'ını kullanır.

Broker : Yerel Redis (run.sh tarafından yönetilir; CELERY_BROKER_URL)
Backend: Redis (CELERY_RESULT_BACKEND)
Cache  : Shared SQLite file (scan sonuçları, AI sayacı)
Jobs   : Shared SQLite file under data/ (API/worker polling)

Queue'lar:
  phishing  → prefork pool, 1 worker  (Playwright thread-safety gerektirir)
  default   → prefork pool, 2 worker (honeypot + rapor PDF görevleri)

Beat schedule tüm modüller için burada tek noktada tanımlıdır.
"""

from celery import Celery
from celery.schedules import crontab

from app.config import get_settings

_settings = get_settings()
BROKER_URL = _settings.celery_broker_url
RESULT_BACKEND = _settings.result_backend
TIMEZONE = _settings.celery_timezone

celery_app = Celery(
    "panoptes",
    broker=BROKER_URL,
    backend=RESULT_BACKEND,
    include=[
        "app.workflow_tasks",
        "app.discovery.tasks",
        "modules.engine.tasks",
        "modules.dataset.tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone=TIMEZONE,
    enable_utc=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    broker_connection_retry_on_startup=True,
    broker_connection_timeout=3,
    task_publish_retry=False,
    broker_transport_options={'visibility_timeout': 900},
    result_expires=3600,
    worker_max_tasks_per_child=50,
    task_time_limit=600,
    task_soft_time_limit=480,

    # ── Queue yönlendirme ────────────────────────────────────────────────
    task_default_queue="default",
    task_routes={
        "app.discovery.tasks.tick": {"queue": "phishing"},
    },

    # Feed intervals are configurable; the UI reports actual freshness.
    beat_schedule={
        "discovery-tick": {"task": "app.discovery.tasks.tick", "schedule": 10.0, "options": {"queue": "phishing"}},
        'engine-feeds-refresh': {'task': 'modules.engine.tasks.refresh_feeds', 'schedule': crontab(minute=20, hour='*/6')},
        'outbox-delivery': {'task': 'app.workflow_tasks.deliver_outbox', 'schedule': 30.0},
        'watchlist-check': {'task': 'app.workflow_tasks.check_watchlist', 'schedule': 3600.0},
        'dataset-collect-daily': {'task': 'modules.dataset.tasks.collect_daily', 'schedule': crontab(minute=40, hour='4,16')},
        'self-learning': {'task': 'modules.dataset.tasks.learn', 'schedule': crontab(minute=50, hour='*/3')},
        'dataset-propose-weekly': {'task': 'modules.dataset.tasks.propose_weekly', 'schedule': crontab(minute=30, hour=5, day_of_week=1)},
        'purge-expired-credentials': {'task': 'app.workflow_tasks.purge_expired_credentials', 'schedule': crontab(minute=15, hour=3)},

    },
)
