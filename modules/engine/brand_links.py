"""A brand vouches for its own side sites by linking to them.

turktelekombasketbol.com.tr carries the brand's name and logo on a domain we do not list, exactly like an
imitation. The difference is that turktelekom.com.tr links to it, and a scammer cannot add a link to a
bank's home page. ``self_learning`` reads those links from the brand pages in the dataset, so the list grows
by itself; ``data/brand_links.json`` in the repository is the start for a new installation.

A vouched site is only no imitation *of that brand*. It is not trusted: every other check still applies.
"""
import json
import logging
from pathlib import Path

from app.config import DATA_DIR

logger = logging.getLogger(__name__)

SHIPPED = Path(__file__).parent / 'data' / 'brand_links.json'
LEARNED = DATA_DIR / 'engine' / 'brand_links.json'

_loaded: dict[Path, tuple[tuple[int, int], dict[str, frozenset[str]]]] = {}


def _load(path: Path) -> dict[str, frozenset[str]]:
    try:
        stat = path.stat()
    except OSError:
        return {}
    stamp = (stat.st_mtime_ns, stat.st_size)
    if path not in _loaded or _loaded[path][0] != stamp:
        try:
            links = {str(b): frozenset(map(str, d)) for b, d in json.loads(path.read_text(encoding='utf-8')).items()}
        except (OSError, ValueError, TypeError, AttributeError):
            logger.warning('Ignoring unreadable %s', path, exc_info=True)
            links = {}
        _loaded[path] = (stamp, links)
    return _loaded[path][1]


def vouched(brand: str, domain: str) -> bool:
    return any(domain in _load(path).get(brand, ()) for path in (SHIPPED, LEARNED))


def save(links: dict[str, set[str]], path: Path | None = None) -> None:
    path = path or LEARNED
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({b: sorted(d) for b, d in sorted(links.items()) if d}, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
