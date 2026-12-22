"""Periodic refresh of the mirrored public phishing feeds."""
from app.celery_app import celery_app
from app.config import get_settings

from . import feeds


@celery_app.task(name='modules.engine.tasks.refresh_feeds', ignore_result=True)
def refresh_feeds() -> dict[str, int]:
    return feeds.refresh(feeds.due(get_settings().feeds_max_age_hours))
