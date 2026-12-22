"""One collection run: pick new candidates, snapshot them, store them.

Pages are fetched with the engine's own fetcher (SSRF-guarded ``safe_get``), so the
stored HTML is exactly what the scorer would see. Screenshots come from the
disposable, form-blocking browser in ``app.discovery.render`` run as a subprocess.
"""
import json
import logging
import math
import os
import random
import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

from app import outbound
from modules.engine import visual
from modules.engine.cloaking import asks_secrets
from modules.engine.domain_signals import domain_created
from modules.engine.score import fetch_mobile_page, fetch_page, live_network
from modules.engine.signals import parse

from . import sources
from .store import Sample, Store, url_hash

logger = logging.getLogger(__name__)


def screenshot(store: Store, key: str, url: str, profile: str = 'desktop') -> bool:
    """Capture ``url`` as a viewport PNG stored under the sample ``key``; False when it does not render."""
    try:
        process = subprocess.run([sys.executable, '-m', 'app.discovery.render', url, key[:32], '[]', profile],
                                 capture_output=True, text=True, timeout=45,
                                 env={**os.environ, 'CRAWLER_DATA_DIR': str(store.shot_dir)})
        result = json.loads(process.stdout or '{}') if process.returncode == 0 else {}
        outbound.count_received(int(result.get('bytes') or 0))
    except (subprocess.TimeoutExpired, ValueError):
        return False
    return bool(result.get('screenshot')) and store.shot_path(key).exists()


def _get(fetcher, url: str):
    try:
        return fetcher(url)
    except Exception:
        logger.debug('Snapshot fetch failed for a candidate', exc_info=True)
        return None


def snapshot(url: str, label: int, source: str) -> Sample:
    """Desktop and Turkish-mobile views of ``url`` (the second one exposes cloaking kits)."""
    sample = Sample(url, label, source, datetime.now(UTC).isoformat(timespec='seconds'))
    target = parse(url).url
    page, mobile = _get(fetch_page, target), _get(fetch_mobile_page, target)
    if mobile is not None:
        sample.mobile_status, sample.mobile_final_url, sample.mobile_html = mobile.status, mobile.url, mobile.html
    if page is not None:
        sample.status, sample.final_url, sample.html = page.status, page.url, page.html
    landed = page if page is not None else mobile
    if landed is not None:
        target_landed = parse(landed.url)
        try:
            created = domain_created(target_landed.registrable)
            sample.created = created.isoformat() if created else None
        except Exception:
            logger.debug('RDAP lookup failed', exc_info=True)
        if sample.alive:
            # After the RDAP call, so the registrar from that answer is in the cache.
            try:
                info = live_network(target_landed)
                sample.network = info.to_dict() if info else None
            except Exception:
                logger.debug('Network lookup failed', exc_info=True)
            judged = page if sample.desktop_alive else mobile
            if judged is not None:
                try:
                    sample.visual = visual.VisualInfo(icons=visual.page_icons(judged)).to_dict()
                except Exception:
                    logger.debug('Icon lookup failed', exc_info=True)
    return sample


def shot_hash(store: Store, s: Sample) -> None:
    """Add the stored screenshot's perceptual hash to the sample's visual data (issue #9)."""
    path = store.shot_path(s.key)
    if not path.exists():
        return
    h = visual.hash_image(path.read_bytes(), colours=True)
    info = visual.VisualInfo.from_dict(s.visual)
    info.shot = h
    s.visual = info.to_dict()


#: A page shot later than this after capture may show a takedown notice instead of what was labelled.
SHOT_MAX_AGE_HOURS = 24


def missing_shots(store: Store, *, now: datetime | None = None, shoot: Callable[..., bool] | None = None) -> int:
    """Screenshots for fresh live samples whose capture-time shot failed (the renderer can be
    unavailable for a run). Older samples are left alone: their page may have changed since."""
    now = now or datetime.now(UTC)
    shoot = shoot or screenshot
    todo = [s for s in store.load() if not s.screenshot and s.alive
            and now - datetime.fromisoformat(s.captured_at) <= timedelta(hours=SHOT_MAX_AGE_HOURS)]
    done = 0
    with ThreadPoolExecutor(3) as pool:
        for s, ok in zip(todo, pool.map(lambda s: shoot(store, s.key, *shot_target(s)), todo), strict=True):
            if not ok:
                continue
            store.set_screenshot(s.url)
            if s.visual is not None:
                shot_hash(store, s)
                store.set_visual(s.url, s.visual)
            done += 1
    return done


#: No source may fill more than this share of a run while others still have candidates.
MAX_SOURCE_SHARE = 0.4
#: Copies of one kit across throwaway hosts would swamp the set: cap samples per operator.
DOMAIN_CAP_RUN = 2
DOMAIN_CAP_TOTAL = 8
HARD_NEGATIVE_SOURCES = frozenset({'login'})


def cloaked(s: Sample) -> bool:
    """The mobile view asks for secrets that the desktop view hides (or the desktop view is dead)."""
    return s.mobile_alive and asks_secrets(s.mobile_html) and not (s.desktop_alive and asks_secrets(s.html))


def shot_target(s: Sample) -> tuple[str, str]:
    """(url, browser profile) for the screenshot: the mobile view when that is what victims see."""
    if cloaked(s) or not s.desktop_alive:
        return s.mobile_final_url or s.url, 'mobile_tr'
    return s.final_url or s.url, 'desktop'


def pick(candidates: list[tuple[str, str]], known: set[str], n: int, *, shuffle: bool) -> list[tuple[str, str]]:
    fresh = list({url: src for url, src in candidates if url_hash(url) not in known}.items())
    if shuffle:
        random.shuffle(fresh)
    return fresh[:n]


def allocate(candidates: list[tuple[str, str]], known: set[str], n: int,
             existing: Counter | None = None) -> list[tuple[str, str]]:
    """Up to ``n`` new phishing candidates, round-robin across sources (each kept newest first).

    A source gets at most ``MAX_SOURCE_SHARE`` of the run until the others run dry, and no
    operator (``sources.cap_key``) gets more than ``DOMAIN_CAP_RUN`` rows in this run or
    ``DOMAIN_CAP_TOTAL`` in the whole set (``existing`` counts what the set already holds).
    """
    by_source: dict[str, list[str]] = {}
    for url, src in candidates:
        by_source.setdefault(src, []).append(url)
    quota = max(1, math.ceil(n * MAX_SOURCE_SHARE))
    total = Counter(existing or {})
    this_run: Counter = Counter()
    taken: Counter = Counter()
    cursor = dict.fromkeys(by_source, 0)
    seen: set[str] = set()
    out: list[tuple[str, str]] = []

    def next_from(src: str) -> str | None:
        urls = by_source[src]
        while cursor[src] < len(urls):
            url = urls[cursor[src]]
            cursor[src] += 1
            key = sources.cap_key(url)
            if url in seen or url_hash(url) in known or this_run[key] >= DOMAIN_CAP_RUN or total[key] >= DOMAIN_CAP_TOTAL:
                continue
            return url
        return None

    # The one Turkey-targeted list gets two turns a round: the global lists hold almost no Turkish phishing.
    turns = [s for s in by_source for _ in range(2 if s == 'usom' else 1)]
    for relaxed in (False, True):
        progress = True
        while len(out) < n and progress:
            progress = False
            for src in turns:
                if len(out) >= n:
                    break
                if not relaxed and taken[src] >= quota:
                    continue
                found = next_from(src)
                if found is None:
                    continue
                key = sources.cap_key(found)
                seen.add(found)
                this_run[key] += 1
                total[key] += 1
                taken[src] += 1
                out.append((found, src))
                progress = True
    return out


def pick_legit(candidates: list[tuple[str, str]], known: set[str], n: int) -> list[tuple[str, str]]:
    """Hard negatives (real login pages) first, then a random draw of the rest."""
    fresh = pick(candidates, known, len(candidates), shuffle=False)
    # Confirmed false alarms are the hardest negatives of all; Turkish sites are who we must not accuse.
    first = HARD_NEGATIVE_SOURCES | {'user_report', 'turkish'}
    hard = [r for r in fresh if r[1] in first]
    rest = [r for r in fresh if r[1] not in first]
    random.shuffle(rest)
    return (hard + rest)[:n]


def run(n_phish: int, n_legit: int, *, screenshots: bool = True, store: Store | None = None, max_bytes: int | None = None) -> dict[str, int]:
    """``max_bytes``: start no further page once this much was downloaded (pages already being read are finished)."""
    store = store or Store()
    start = outbound.received()

    def spent() -> bool:
        return max_bytes is not None and outbound.received() - start >= max_bytes
    known = store.known()
    # Feeds list newest first: take the freshest, spread across sources and operators.
    rows = [(u, 1, s) for u, s in allocate(sources.phishing_candidates(), known, n_phish, store.cap_counts(label=1))]
    rows += [(u, 0, s) for u, s in pick_legit(sources.legit_candidates(), known, n_legit)]
    random.shuffle(rows)   # a run that stops early still has both kinds
    logger.info('Dataset run: %d phishing and %d legitimate candidates', sum(r[1] for r in rows), sum(1 - r[1] for r in rows))

    with ThreadPoolExecutor(16) as pool:
        samples = [s for s in pool.map(lambda r: None if spent() else snapshot(*r), rows) if s is not None]
    if screenshots:
        live = [s for s in samples if s.alive]
        with ThreadPoolExecutor(3) as pool:
            for s, ok in zip(live, pool.map(lambda s: not spent() and screenshot(store, s.key, *shot_target(s)), live), strict=True):
                s.screenshot = ok
                if ok:
                    shot_hash(store, s)
    for s in samples:
        store.add(s)
    added = {'captured': len(samples), 'alive': sum(s.alive for s in samples), 'screenshots': sum(s.screenshot for s in samples)}
    logger.info('Dataset run stored %s', added)
    return {**added, **store.stats()}
