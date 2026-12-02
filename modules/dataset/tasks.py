"""Daily dataset collection (beat schedule in app/celery_app.py)."""
from app.celery_app import celery_app
from app.config import get_settings

from . import collect


@celery_app.task(name='modules.dataset.tasks.collect_daily', ignore_result=True, time_limit=3600, soft_time_limit=3300)
def collect_daily() -> dict[str, int] | None:
    s = get_settings()
    if not s.dataset_enabled:
        return None
    return collect.run(s.dataset_phish_per_run, s.dataset_legit_per_run, screenshots=s.dataset_screenshots)
