"""Periodic refresh of the mirrored public phishing feeds."""
from app.celery_app import celery_app

from . import feeds


@celery_app.task(name='modules.engine.tasks.refresh_feeds', ignore_result=True)
def refresh_feeds() -> dict[str, int]:
    return feeds.refresh()
