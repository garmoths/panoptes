"""Visual brand references and dataset backfill (issue #9).

``build_refs`` renders the real login pages in ``data/login_pages.txt`` (desktop and Turkish
mobile), fetches their icons and logos, and keeps only perceptual hashes in
``modules/engine/data/brand_visuals.json``. A reference is dropped when it is ambiguous:

* it also matches another brand's reference (shared CMS icon, two white login boxes), or
* it matches a legitimate dataset page that is not on the brand's domains (a generic icon).

``backfill`` hashes icons and stored screenshots for samples captured before issue #9.

``learn`` finds clone looks: a screenshot or icon on phishing samples that imitate one brand,
seen on at least two unrelated registrable domains (so a hosting platform's default favicon,
like every blogspot.com page sharing Blogger's, never becomes a brand), never on samples of
another brand and never on a legitimate page off the brand's own domains.

``measure`` checks the acceptance bar: among phishing samples that impersonate a brand with
references (the brand named in the host or the page title, off the brand's own domains), how
many get ``visual_brand``; and how many legitimate samples do (should be none).
"""
import json
import re
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from modules.engine import visual
from modules.engine.brands import BRANDS, Brand
from modules.engine.cloaking import asks_secrets
from modules.engine.page_signals import Page
from modules.engine.score import fetch_page
from modules.engine.signals import parse
from modules.engine.url_signals import brand_owned, brands_in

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


def collect_refs(urls: list[str], *, profiles: tuple[str, ...] = PROFILES, fetch: Callable[[str], Page | None] = fetch_page,
                 shoot: Callable[[str, str], bytes | None] | None = None,
                 fetch_image: Callable[[str], bytes | None] | None = None) -> tuple[list[visual.Ref], dict]:
    targets = [(u, b) for u in urls if (b := brand_for(u)) is not None]
    shoot = shoot or (lambda u, profile: visual.screenshot(u, profile, brand_ref=True))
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
        for found in pool.map(pages, [(u, b, p) for u, b in targets for p in profiles]):
            refs += found

    def avg(xs: list[float]) -> float | None:
        return round(sum(xs) / len(xs), 2) if xs else None
    return refs, {'pages': len(targets), 'brands': len({b.name for _, b in targets}),
                  'seconds_icons': avg(timings['icons']), 'seconds_screenshot': avg(timings['screenshot'])}


def pages_of(brands: list[str]) -> list[str]:
    """The listed login pages of the named brands (name or domain, any case)."""
    wanted = {b.strip().casefold() for b in brands if b.strip()}
    urls = [u for u in login_pages() if (b := brand_for(u)) and wanted & {b.name.casefold(), *b.domains}]
    if not urls:
        raise ValueError('Bu markalar için kayıtlı giriş sayfası yok: ' + ', '.join(brands))
    return urls


def build_refs(store: Store | None = None, urls: list[str] | None = None, *, add: bool = False, **kw) -> dict:
    """``add`` keeps the existing references and only renews the ones that were captured again."""
    refs, stats = collect_refs(urls if urls is not None else login_pages(), **kw)
    if add:
        renewed = {(r.kind, r.source) for r in refs}
        refs += [r for r in visual.references(visual.REFS_FILE) if (r.kind, r.source) not in renewed]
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


TITLE = re.compile(r'<title[^>]*>(.*?)</title>', re.I | re.S)


def impersonated(sample: Sample, with_refs: set[str]) -> Brand | None:
    """The referenced brand a phishing sample pretends to be: named in its host or page title."""
    url = sample.final_url or sample.url
    t = parse(url)
    if brand_owned(t):
        return None
    html = sample.html if sample.desktop_alive else sample.mobile_html
    m = TITLE.search(html[:200_000] or '')
    text = ' '.join([t.host, m.group(1) if m else ''])
    found = [b for b in brands_in(text.lower(), strict=True) if b.name in with_refs]
    return found[0] if found else None


MIN_DOMAINS = 2


def _named(sample: Sample) -> Brand | None:
    return impersonated(sample, {b.name for b in BRANDS})


def learn(samples: list[Sample]) -> list[visual.Ref]:
    """Clone looks from phishing samples (see the module docstring)."""
    cands: list[tuple[visual.Ref, str]] = []      # (ref, registrable)
    legit: list[tuple[str, visual.VisualInfo]] = []
    for s in samples:
        if not s.visual:
            continue
        info = visual.VisualInfo.from_dict(s.visual)
        url = s.final_url or s.url
        if s.label == 0:
            legit.append((url, info))
            continue
        b = _named(s)
        if b is None:
            continue
        reg = parse(url).registrable
        cands += [(visual.Ref(b.name, 'icon', h, url), reg) for h in info.icons]
        if info.shot is not None and info.shot.colours:
            cands.append((visual.Ref(b.name, 'page', info.shot, url), reg))
    kept: list[visual.Ref] = []
    for ref, _ in cands:
        if any(k.brand == ref.brand and _close(k, ref) for k in kept):
            continue
        near = [(r, reg) for r, reg in cands if _close(r, ref)]
        if any(r.brand != ref.brand for r, _ in near):
            continue                                  # looks like another brand's clones too
        domains = {reg for _, reg in near}
        if len(domains) < MIN_DOMAINS:
            continue
        kept.append(visual.Ref(ref.brand, ref.kind, ref.hash, f'phishing-clones:{len(domains)}'))
    kept, _ = prune(kept, legit)
    return kept


def build_learned(store: Store | None = None) -> dict:
    """Learn clone looks from every usable sample and save them for the engine."""
    from .evaluate import usable
    refs = learn(usable(store or Store()))
    visual.LEARNED_FILE.parent.mkdir(parents=True, exist_ok=True)
    visual.LEARNED_FILE.write_text(json.dumps({
        'built_at': datetime.now(UTC).isoformat(timespec='seconds'),
        'note': 'Perceptual hashes of phishing clones seen on 2+ domains. Rebuild: python -m app.cli dataset-visual --learn',
        'refs': [r.to_dict() for r in refs],
    }, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
    return {'refs': len(refs), 'brands': len({r.brand for r in refs}),
            'page': sum(r.kind == 'page' for r in refs), 'icon': sum(r.kind == 'icon' for r in refs),
            'file': str(visual.LEARNED_FILE)}


def measure(store: Store | None = None) -> dict:
    """Coverage of visual_brand on impersonating phishing samples and its false alarms on legit ones."""
    from .evaluate import held_out, signals_for, usable
    samples = [s for s in usable(store or Store()) if s.visual]
    tuning = learn([s for s in samples if not held_out(s.url)])
    with_refs = {r.brand for r in visual.references()} | {r.brand for r in tuning}
    rows: dict[str, dict[str, list]] = {'tune': {'hit': [], 'miss': [], 'legit': []},
                                        'held_out': {'hit': [], 'miss': [], 'legit': []}}
    with visual.using(tuning):
        for s in samples:
            part = rows['held_out' if held_out(s.url) else 'tune']
            fired = any(g.code == 'visual_brand' for g in signals_for(s))
            if s.label == 0:
                if fired:
                    part['legit'].append(s.url)
                continue
            b = impersonated(s, with_refs)
            if b is not None:
                clone = asks_secrets(s.html if s.desktop_alive else s.mobile_html)
                part['hit' if fired else 'miss'].append((s.url, b.name, clone))

    def summary(part: dict[str, list]) -> dict:
        total = len(part['hit']) + len(part['miss'])
        clones = [r for r in part['hit'] + part['miss'] if r[2]]
        caught_clones = sum(r[2] for r in part['hit'])
        return {'impersonating': total, 'caught': len(part['hit']),
                'coverage': round(len(part['hit']) / total, 3) if total else None,
                # The subset that actually asks for a password, card or code: real login clones.
                'login_clones': len(clones), 'login_clones_caught': caught_clones,
                'login_clone_coverage': round(caught_clones / len(clones), 3) if clones else None,
                'legit_false_alarms': len(part['legit']), 'legit_examples': part['legit'][:5],
                'missed_by_brand': dict(Counter(b for _, b, _ in part['miss']).most_common(8))}
    return {'hashed_samples': len(samples), 'brands_with_refs': len(with_refs),
            'learned_from_tune': {'refs': len(tuning), 'page': sum(r.kind == 'page' for r in tuning)},
            'tune': summary(rows['tune']), 'held_out': summary(rows['held_out'])}
