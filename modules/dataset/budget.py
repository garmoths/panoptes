"""How much the automatic collection has downloaded this week: many people pay for their internet by the megabyte."""
import json
from datetime import UTC, datetime

from . import store


def _week() -> str:
    year, week, _ = datetime.now(UTC).isocalendar()
    return f'{year}-W{week:02d}'


def used() -> int:
    """Bytes spent in the current week."""
    try:
        data = json.loads((store.DATASET_DIR / 'usage.json').read_text())
        return int(data['bytes']) if data['week'] == _week() else 0
    except (OSError, ValueError, KeyError, TypeError):
        return 0


def left(weekly_mb: int) -> int:
    return weekly_mb * 1_000_000 - used()


def spend(size: int) -> None:
    path = store.DATASET_DIR / 'usage.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({'week': _week(), 'bytes': used() + size}))
