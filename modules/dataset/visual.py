"""Visual brand references and dataset backfill (issue #9).

``build_refs`` renders the real login pages in ``data/login_pages.txt`` (desktop and Turkish
mobile), fetches their icons and logos, and keeps only perceptual hashes in
``modules/engine/data/brand_visuals.json``. A reference is dropped when it is ambiguous:

* it also matches another brand's reference (shared CMS icon, two white login boxes), or
* it matches a legitimate dataset page that is not on the brand's domains (a generic icon).

``backfill`` hashes icons and stored screenshots for samples captured before issue #9.
"""
import json
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from modules.engine import visual
from modules.engine.brands import BRANDS, Brand
from modules.engine.page_signals import Page
from modules.engine.score import fetch_page
from modules.engine.signals import parse

from .sources import login_pages
from .store import Sample, Store

PROFILES = ('desktop', 'mobile_tr')


def brand_for(url: str) -> Brand | None:
    reg = parse(url).registrable
    return next((b for b in BRANDS if reg in b.domains), None)


def _close(a: visual.Ref, b: visual.Ref) -> bool:
    if a.kind != b.kind:
        return False
    d = visual.hamming(a.hash.phash, b.hash.phash)
    if a.kind == 'icon':
        return d <= visual.ICON_HAMMING
    return d <= visual.PAGE_HAMMING and visual.colour_distance(a.hash.colours, b.hash.colours) <= visual.PAGE_COLOUR


def prune(refs: list[visual.Ref], legit: list[tuple[str, visual.VisualInfo]] | None = None) -> tuple[list[visual.Ref], dict]:
    """Drop references shared between brands or seen on unrelated legitimate pages."""
    shared = {i for i, a in enumerate(refs) for j, b in enumerate(refs) if i != j and a.brand != b.brand and _close(a, b)}
    generic: set[int] = set()
    for url, info in legit or []:
        reg = parse(url).registrable
        for i, r in enumerate(refs):
            b = visual.brand(r.brand)
            if b is None or reg in b.domains:
                continue
            if visual.match(info, [r]) is not None:
                generic.add(i)
    kept, seen = [], set()
    for i, r in enumerate(refs):
        key = (r.brand, r.kind, r.hash.phash)
        if i in shared or i in generic or key in seen:
            continue
        seen.add(key)
        kept.append(r)
    return kept, {'shared_between_brands': len(shared), 'seen_on_legit_pages': len(generic - shared)}


def collect_refs(urls: list[str], *, fetch: Callable[[str], Page | None] = fetch_page,
                 shoot: Callable[[str, str], bytes | None] = visual.screenshot,
                 fetch_image: Callable[[str], bytes | None] | None = None) -> tuple[list[visual.Ref], dict]:
    targets = [(u, b) for u in urls if (b := brand_for(u)) is not None]
    timings: dict[str, list[float]] = {'icons': [], 'screenshot': []}

    def icons(item: tuple[str, Brand]) -> list[visual.Ref]:
        url, b = item
        page = fetch(url)
        if page is None or not page.html:
            return []
        started = time.monotonic()
        hashes = visual.page_icons(page, fetch_image)
        timings['icons'].append(time.monotonic() - started)
        return [visual.Ref(b.name, 'icon', h, url) for h in hashes]

    def pages(item: tuple[str, Brand, str]) -> list[visual.Ref]:
        url, b, profile = item
        started = time.monotonic()
        png = shoot(url, profile)
        timings['screenshot'].append(time.monotonic() - started)
        h = visual.hash_image(png, colours=True) if png else None
        return [visual.Ref(b.name, 'page', h, f'{url} [{profile}]')] if h else []

    refs: list[visual.Ref] = []
    with ThreadPoolExecutor(8) as pool:
        for found in pool.map(icons, targets):
            refs += found
    with ThreadPoolExecutor(3) as pool:
        for found in pool.map(pages, [(u, b, p) for u, b in targets for p in PROFILES]):
            refs += found

    def avg(xs: list[float]) -> float | None:
        return round(sum(xs) / len(xs), 2) if xs else None
    return refs, {'pages': len(targets), 'brands': len({b.name for _, b in targets}),
                  'seconds_icons': avg(timings['icons']), 'seconds_screenshot': avg(timings['screenshot'])}


def build_refs(store: Store | None = None, urls: list[str] | None = None, **kw) -> dict:
    refs, stats = collect_refs(urls if urls is not None else login_pages(), **kw)
    legit = [(s.final_url or s.url, visual.VisualInfo.from_dict(s.visual))
             for s in (store or Store()).load() if s.label == 0 and s.visual]
    kept, dropped = prune(refs, legit)
    visual.REFS_FILE.parent.mkdir(parents=True, exist_ok=True)
    visual.REFS_FILE.write_text(json.dumps({
        'built_at': datetime.now(UTC).isoformat(timespec='seconds'),
        'note': 'Perceptual hashes only; no brand image is stored. Rebuild: python -m app.cli brand-refs',
        'refs': [r.to_dict() for r in sorted(kept, key=lambda r: (r.brand, r.kind, r.source))],
    }, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
    by_kind = {k: sum(r.kind == k for r in kept) for k in ('page', 'icon')}
    return {**stats, 'refs': len(kept), **by_kind, 'dropped': dropped, 'file': str(visual.REFS_FILE)}


def backfill(store: Store, limit: int = 2000, *, fetch_image: Callable[[str], bytes | None] | None = None) -> int:
    """Icon hashes (fetched now) and screenshot hashes (from disk) for samples that have none."""
    from .collect import shot_hash
    todo = [s for s in store.load() if s.visual is None][:limit]

    def one(s: Sample) -> Sample:
        page = Page(s.final_url or s.url, s.status or 0, s.html) if s.desktop_alive else \
            Page(s.mobile_final_url or s.url, s.mobile_status or 0, s.mobile_html)
        try:
            s.visual = visual.VisualInfo(icons=visual.page_icons(page, fetch_image)).to_dict()
        except Exception:
            s.visual = visual.VisualInfo().to_dict()
        shot_hash(store, s)
        return s
    done = 0
    with ThreadPoolExecutor(8) as pool:
        for s in pool.map(one, todo):
            if s.visual is not None:
                store.set_visual(s.url, s.visual)
                done += 1
    return done
