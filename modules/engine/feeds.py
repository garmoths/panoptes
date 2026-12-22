"""Keyless public phishing feeds, mirrored locally and used only as confirmation.

Each source is downloaded to data/engine/feeds/<name>.txt (one URL or domain per
line) and indexed in memory. A verdict reports which sources list the URL.
"""
import bz2
import json
import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from app.config import DATA_DIR
from app.outbound import safe_get

from .brands import SHARED_HOSTS, USER_CONTENT_HOSTS
from .signals import parse
from .url_signals import is_trusted

logger = logging.getLogger(__name__)

FEED_DIR = DATA_DIR / 'engine' / 'feeds'
HEADERS = {'User-Agent': 'Panoptes/1.0 (+https://github.com/garmoths/panoptes)'}


@dataclass(frozen=True)
class Feed:
    name: str
    title: str
    url: str
    kind: str  # 'urls' or 'domains'


FEEDS = (
    Feed('openphish', 'OpenPhish', 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt', 'urls'),
    Feed('phishtank', 'PhishTank', 'http://data.phishtank.com/data/online-valid.json.bz2', 'urls'),
    Feed('phishing_army', 'Phishing Army', 'https://phishing.army/download/phishing_army_blocklist.txt', 'domains'),
)


def _norm_url(url: str) -> str:
    t = parse(url)
    return (t.host.removeprefix('www.') + t.path).rstrip('/')


def _lines(feed: Feed, body: bytes) -> list[str]:
    if feed.name == 'phishtank':
        return [e['url'] for e in json.loads(bz2.decompress(body)) if e.get('url')]
    text = body.decode('utf-8', 'ignore')
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith('#')]


def _fresh(feed: Feed, hours: float) -> bool:
    try:
        return time.time() - (FEED_DIR / f'{feed.name}.txt').stat().st_mtime < hours * 3600
    except OSError:
        return False


def due(hours: float) -> tuple[Feed, ...]:
    """OpenPhish is 15 KB and changes all day; the big lists only once they are ``hours`` old."""
    return tuple(f for f in FEEDS if f.name == 'openphish' or not _fresh(f, hours - 1))


def refresh(feeds: tuple[Feed, ...] = FEEDS) -> dict[str, int]:
    """Download these feeds; a failing source keeps its previous copy."""
    FEED_DIR.mkdir(parents=True, exist_ok=True)
    counts = {}
    for feed in feeds:
        try:
            body = safe_get(feed.url, headers=HEADERS, timeout=30, max_bytes=40_000_000).content
            lines = _lines(feed, body)
            if lines:
                tmp = FEED_DIR / f'{feed.name}.tmp'
                tmp.write_text('\n'.join(lines))
                tmp.replace(FEED_DIR / f'{feed.name}.txt')
            counts[feed.name] = len(lines)
        except Exception:
            logger.warning('Feed %s could not be refreshed', feed.name, exc_info=True)
            counts[feed.name] = -1
    _INDEX.clear()
    return counts


class _Index:
    def __init__(self, feed: Feed, path: Path):
        self.mtime = path.stat().st_mtime
        self.urls: set[str] = set()
        self.hosts: set[str] = set()
        for line in path.read_text(encoding='utf-8', errors='ignore').splitlines():
            t = parse(line)
            # A listed page on a shared or trusted host says nothing about the rest of that host.
            host_ok = t.registrable not in SHARED_HOSTS and t.host not in USER_CONTENT_HOSTS and not is_trusted(t)
            if feed.kind == 'urls':
                self.urls.add(_norm_url(line))
                if host_ok:
                    self.hosts.add(t.host.removeprefix('www.'))
            elif host_ok:
                self.hosts.add(t.host.removeprefix('www.'))


_INDEX: dict[str, _Index] = {}
_LOCK = threading.Lock()


def _index(feed: Feed) -> _Index | None:
    path = FEED_DIR / f'{feed.name}.txt'
    if not path.exists():
        return None
    with _LOCK:
        cur = _INDEX.get(feed.name)
        if cur is None or cur.mtime != path.stat().st_mtime:
            cur = _INDEX[feed.name] = _Index(feed, path)
    return cur


CRAWLER_TITLE = 'Panoptes Keşif'


def crawler_confirmed(url: str) -> bool:
    """URLs an operator confirmed through the discovery crawler (app/discovery)."""
    try:
        from app.database import SessionLocal
        from app.models import PhishingURL

        from .url_normalize import normalize_url_record
        url_hash = normalize_url_record(url if '://' in url else 'https://' + url)['url_hash']
        with SessionLocal() as db:
            return db.query(PhishingURL.id).filter(PhishingURL.url_hash == url_hash, PhishingURL.phish_id.like('CRAWL-%')).first() is not None
    except Exception:
        logger.debug('Crawler lookup failed', exc_info=True)
        return False


def listed_in(url: str) -> list[str]:
    """Titles of the feeds that list this exact URL or its (non-shared) host."""
    t = parse(url)
    key, host = _norm_url(url), t.host.removeprefix('www.')
    hits = []
    for feed in FEEDS:
        idx = _index(feed)
        if idx and (key in idx.urls or host in idx.hosts):
            hits.append(feed.title)
    if crawler_confirmed(url):
        hits.append(CRAWLER_TITLE)
    return hits


def sizes() -> dict[str, int]:
    return {f.title: len(i.urls) or len(i.hosts) for f in FEEDS if (i := _index(f))}
