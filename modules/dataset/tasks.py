"""Dataset jobs (beat schedule in app/celery_app.py): collection once a day within a weekly download budget, a weekly proposal."""
from app import outbound
from app.celery_app import celery_app
from app.config import get_settings

from . import budget, collect, evaluate, loop, self_learning
from .store import Store


@celery_app.task(name='modules.dataset.tasks.collect_daily', ignore_result=True, time_limit=3600, soft_time_limit=3300)
def collect_daily() -> dict[str, int] | None:
    s = get_settings()
    if not s.dataset_enabled:
        return None
    left = budget.left(s.dataset_weekly_mb)
    if left <= 0:
        return None
    before = outbound.received()
    try:
        result = collect.run(s.dataset_phish_per_run, s.dataset_legit_per_run, screenshots=s.dataset_screenshots, max_bytes=left)
    finally:
        budget.spend(outbound.received() - before)
    # Measure the engine on the grown set every run and raise the alarm if it got clearly worse;
    # training stays a reviewed, manual step.
    loop.check_drift(evaluate.run(record=True))
    loop.prune(Store(), s.dataset_max_mb * 1024 * 1024)
    return result


@celery_app.task(name='modules.dataset.tasks.propose_weekly', ignore_result=True, time_limit=3600, soft_time_limit=3300)
def propose_weekly() -> str | None:
    """Fit new weights; write a proposal for a human to review (never applied automatically)."""
    s = get_settings()
    if not s.dataset_enabled:
        return None
    if s.dataset_update_readme:
        loop.refresh_readme()
    path = loop.weekly_proposal()
    return str(path) if path else None


@celery_app.task(name='modules.dataset.tasks.learn', ignore_result=True, time_limit=1800, soft_time_limit=1700)
def learn() -> str | None:
    """Once a day, but tried every few hours: a laptop that sleeps at night still learns. Uses only files on disk."""
    if not get_settings().self_learning or not self_learning.due():
        return None
    return self_learning.describe(self_learning.run())
