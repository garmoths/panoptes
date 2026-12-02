"""One collection run: pick new candidates, snapshot them, store them.

Pages are fetched with the engine's own fetcher (SSRF-guarded ``safe_get``), so the
stored HTML is exactly what the scorer would see. Screenshots come from the
disposable, form-blocking browser in ``app.discovery.render`` run as a subprocess.
"""
import json
import logging
import os
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from modules.engine.domain_signals import domain_created
from modules.engine.score import fetch_page
from modules.engine.signals import parse

from . import sources
from .store import Sample, Store, url_hash

logger = logging.getLogger(__name__)


def screenshot(store: Store, key: str, url: str) -> bool:
    """Capture ``url`` as a viewport PNG stored under the sample ``key``; False when it does not render."""
    try:
        process = subprocess.run([sys.executable, '-m', 'app.discovery.render', url, key[:32], '[]'],
                                 capture_output=True, text=True, timeout=45,
                                 env={**os.environ, 'CRAWLER_DATA_DIR': str(store.shot_dir)})
        result = json.loads(process.stdout or '{}') if process.returncode == 0 else {}
    except (subprocess.TimeoutExpired, ValueError):
        return False
    return bool(result.get('screenshot')) and store.shot_path(key).exists()


def snapshot(url: str, label: int, source: str) -> Sample:
    sample = Sample(url, label, source, datetime.now(UTC).isoformat(timespec='seconds'))
    try:
        page = fetch_page(parse(url).url)
    except Exception:
        logger.debug('Snapshot fetch failed for a candidate', exc_info=True)
        page = None
    if page is not None:
        sample.status, sample.final_url, sample.html = page.status, page.url, page.html
        try:
            created = domain_created(parse(page.url).registrable)
            sample.created = created.isoformat() if created else None
        except Exception:
            logger.debug('RDAP lookup failed', exc_info=True)
    return sample


def pick(candidates: list[tuple[str, str]], known: set[str], n: int, *, shuffle: bool) -> list[tuple[str, str]]:
    fresh = list({url: src for url, src in candidates if url_hash(url) not in known}.items())
    if shuffle:
        random.shuffle(fresh)
    return fresh[:n]


def run(n_phish: int, n_legit: int, *, screenshots: bool = True, store: Store | None = None) -> dict[str, int]:
    store = store or Store()
    known = store.known()
    # Feeds list newest first; legit pages are stable, so sample them at random.
    rows = [(u, 1, s) for u, s in pick(sources.phishing_candidates(), known, n_phish, shuffle=False)]
    rows += [(u, 0, s) for u, s in pick(sources.legit_candidates(), known, n_legit, shuffle=True)]
    logger.info('Dataset run: %d phishing and %d legitimate candidates', sum(r[1] for r in rows), sum(1 - r[1] for r in rows))

    with ThreadPoolExecutor(16) as pool:
        samples = list(pool.map(lambda r: snapshot(*r), rows))
    if screenshots:
        live = [s for s in samples if s.alive]
        with ThreadPoolExecutor(3) as pool:
            for s, ok in zip(live, pool.map(lambda s: screenshot(store, s.key, s.final_url or s.url), live), strict=True):
                s.screenshot = ok
    for s in samples:
        store.add(s)
    added = {'captured': len(samples), 'alive': sum(s.alive for s in samples), 'screenshots': sum(s.screenshot for s in samples)}
    logger.info('Dataset run stored %s', added)
    return {**added, **store.stats()}
