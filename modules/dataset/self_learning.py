"""Panoptes trains itself: new phishing is learned from data, without a new rule or a release.

``run()`` (daily, or ``python -m app.cli learn``) uses only what is already on disk:

1. rebuild the kit and source-code indexes from the dataset, and the side sites brands link to;
2. fit a new address model (``modules/engine/url_model.py``) on the current phishing lists;
3. let *no model*, *the current model* and *the new model* compete on the dataset, and keep the winner;
4. refit the page model (``model.py``) on top, and keep it only if it beats the rules on folds it has not seen.

Steps 3 and 4 are both the gate and the way back. A candidate that raises false alarms cannot win, and a model that
has gone bad loses to an earlier choice on the next run without anybody noticing first.

Labels come from outside: verified public lists, honest sites, and reports an admin approved. The engine's own
verdicts are never used, or one mistake would confirm itself. Every model also sits an exam of
ordinary honest pages the lists leave out (``honest_pages.py``). Domains in the dataset are left out of training,
so the comparison and ``dataset-eval`` always judge the model on sites it has not seen. The comparison looks at
the tuning half only; the held-out half stays untouched for the published numbers.
"""
import hashlib
import html
import json
import logging
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin

import numpy as np
from bs4 import BeautifulSoup

from app.config import DATA_DIR
from modules.engine import brand_links as vouching
from modules.engine import feeds, url_model
from modules.engine import model as engine_page_model
from modules.engine.brands import BRANDS, known_good
from modules.engine.signals import parse
from modules.engine.url_model import SIZE, TIERS, UrlModel, on_shared_host, pieces
from modules.engine.url_signals import SHORTENERS, brand_owned, is_trusted

from . import honest_pages, sources
from . import model as page_model
from .store import Sample, Store

logger = logging.getLogger(__name__)

HISTORY_FILE = DATA_DIR / 'engine' / 'learning_history.json'
HISTORY = 200
EVERY = timedelta(hours=20)
PER_LIST = 15_000        # newest addresses taken from one list
PER_SITE = {1: 3, 0: 8}  # addresses per operator / honest site: one busy site must not dominate
MIN_SITES = 500          # per class; fewer sites teach nothing reliable
FOLDS = 5
EPOCHS = 6
RATE = 0.15
DECAY = 3e-6
FALSE_ALARM_COST = 3.0   # one more false alarm outweighs three more catches


def site(url: str) -> str:
    """Who runs the address: the host on shared hosting, the registered domain elsewhere."""
    t = parse(url)
    return t.host if on_shared_host(t) else t.registrable


def _order(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def phishing_urls() -> dict[str, list[str]]:
    out: dict[str, list[str]] = defaultdict(list)
    for feed in feeds.FEEDS:
        try:
            lines = (feeds.FEED_DIR / f'{feed.name}.txt').read_text(encoding='utf-8').splitlines()
        except OSError:
            continue
        if feed.kind == 'domains':      # alphabetical: an even pick instead of everything starting with "0"
            lines.sort(key=_order)
        for line in lines[:PER_LIST]:
            url = html.unescape(line.strip())
            try:
                t = parse(url)
            except ValueError:
                continue
            if t.suffix and not is_trusted(t) and t.registrable not in SHORTENERS and t.registrable not in known_good():
                out[site(url)].append(url)
    return out


def honest_urls(samples: list[Sample]) -> dict[str, list[str]]:
    """Popular domains, and the links on the honest pages we keep: real deep addresses, not only front pages."""
    out: dict[str, list[str]] = defaultdict(list)
    urls = [f'https://{d}/' for d in known_good()]
    if sources.TRANCO_CACHE.exists():
        urls += [f'https://{d}/' for d in sources.TRANCO_CACHE.read_text(encoding='utf-8').split()]
    for s in samples:
        if s.label == 0:
            for a in BeautifulSoup(s.html, 'html.parser').find_all('a', href=True):
                try:
                    urls.append(urljoin(s.final_url or s.url, str(a['href']).strip()).split('#')[0])
                except ValueError:
                    continue
    for url in urls:
        if url.startswith(('http://', 'https://')):
            try:
                out[site(url)].append(url)
            except ValueError:
                continue
    return out


def brand_links(samples: list[Sample]) -> dict[str, set[str]]:
    """The sites each brand links to from its own pages (engine/brand_links.py).

    Only links to a domain itself count: a link to shop.azurefd.net must not vouch for a service where anybody can
    open a subdomain. Domains several brands link to are suppliers (analytics, regulators), not side sites."""
    listed = phishing_urls()
    out: dict[str, set[str]] = defaultdict(set)
    for s in samples:
        base = s.final_url or s.url
        home = parse(base)
        brand = next((b for b in BRANDS if home.registrable in b.domains), None) if s.label == 0 and brand_owned(home) else None
        if brand is None:
            continue
        for a in BeautifulSoup(s.html, 'html.parser').find_all('a', href=True):
            try:
                link = urljoin(base, str(a['href']).strip())
                t = parse(link)
            except ValueError:
                continue
            if link.startswith(('http://', 'https://')) and t.suffix and t.subdomain in ('', 'www') and not on_shared_host(t) and not is_trusted(t) \
                    and t.registrable not in SHORTENERS and t.registrable not in listed:
                out[brand.name].add(t.registrable)
    times = Counter(d for domains in out.values() for d in domains)
    return {b: {d for d in domains if times[d] == 1} for b, domains in out.items()}


def _fit(rows: list[np.ndarray], y: np.ndarray) -> tuple[np.ndarray, float]:
    """Logistic regression by AdaGrad, both classes weighing the same."""
    w, seen, bias = np.zeros(SIZE), np.full(SIZE, 1e-6), 0.0
    share = {1.0: len(y) / 2 / max(y.sum(), 1), 0.0: len(y) / 2 / max(len(y) - y.sum(), 1)}
    for epoch in range(EPOCHS):
        for i in np.random.default_rng(epoch).permutation(len(rows)):
            x = rows[i]
            p = 1 / (1 + np.exp(-np.clip(w[x].sum() + bias, -30, 30)))
            error = (p - y[i]) * share[float(y[i])]
            g = error + DECAY * w[x]
            seen[x] += g * g
            w[x] -= RATE * g / np.sqrt(seen[x])
            bias -= 0.01 * error
    return w, bias


def train(samples: list[Sample]) -> UrlModel | None:
    """A model from the lists on disk; None when there is too little to learn from. Deterministic."""
    tested = {site(u) for s in samples for u in (s.url, s.final_url) if u}
    honest, phish = honest_urls(samples), phishing_urls()
    rows: list[tuple[str, str, float]] = []
    for label, groups in ((1.0, phish), (0.0, honest)):
        kept = {g: urls for g, urls in groups.items() if g and g not in tested and not (label and g in honest)}
        if len(kept) < MIN_SITES:
            logger.info('Address model not trained: %d sites with label %d', len(kept), label)
            return None
        rows += [(g, u, label) for g, urls in kept.items() for u in sorted(set(urls), key=_order)[:PER_SITE[int(label)]]]
    x = [np.array(pieces(parse(u))) for _, u, _ in rows]
    y = np.array([label for *_, label in rows])
    folds = np.array([int(_order(g)[:8], 16) % FOLDS for g, *_ in rows])   # a site is never on both sides
    unseen = np.zeros(len(rows))
    for k in range(FOLDS):
        inside = np.flatnonzero(folds != k)
        w, b = _fit([x[i] for i in inside], y[inside])
        for i in np.flatnonzero(folds == k):
            unseen[i] = w[x[i]].sum() + b
    limits = [float(np.quantile(unseen[y == 0], 1 - share, method='higher')) for share, _ in TIERS]
    w, b = _fit(x, y)
    meta = {'trained_at': datetime.now(UTC).isoformat(timespec='seconds'), 'phishing': int(y.sum()), 'honest': int(len(y) - y.sum()),
            'unseen_detection': {str(share): round(float((unseen[y == 1] > limit).mean()), 4)
                                 for limit, (share, _) in zip(limits, TIERS, strict=True)}}
    return UrlModel(w, b, limits, meta)


def cost(r: dict) -> float:
    """What the user feels: missed phishing, weak warnings and, above all, false alarms."""
    return (1 - r['detection_30']) + 0.5 * (1 - r['detection_60']) + FALSE_ALARM_COST * (r['false_positive_30'] + r['false_positive_60'])


def choose(scores: dict[str, dict]) -> str:
    """The cheapest candidate that raises no false alarm compared with having no model; ties keep what is simpler or in use."""
    base = scores['none']
    fair = [n for n in ('none', 'current', 'new') if n in scores
            and all(scores[n].get(k, 0) <= base.get(k, 0) for k in ('false_positive_30', 'false_positive_60', 'honest_alarms'))]
    return min(fair, key=lambda n: round(cost(scores[n]), 6))


def history() -> list[dict]:
    try:
        return json.loads(HISTORY_FILE.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return []


def due(now: datetime | None = None) -> bool:
    last = history()[-1:]
    return not last or (now or datetime.now(UTC)) - datetime.fromisoformat(last[0]['at']) >= EVERY


def _page_model(store: Store) -> dict:
    report = page_model.build(store)
    keep = report.model is not None and page_model.helps(report.model)
    if keep:
        with engine_page_model.using(None):
            without = len(honest_pages.alarms())
        with engine_page_model.using(report.model):
            keep = len(honest_pages.alarms()) <= without
    if keep and report.model is not None:
        page_model.save(report.model)
    else:
        engine_page_model.MODEL_FILE.unlink(missing_ok=True)
    return {'used': keep, 'blend': report.model.blend if report.model else None, 'held_out': report.held_out}


def run(store: Store | None = None) -> dict:
    from . import evaluate, kits
    store = store or Store()
    samples = evaluate.usable(store)
    result: dict = {'at': datetime.now(UTC).isoformat(timespec='seconds'), 'samples': len(samples)}
    if any(s.label == 1 for s in samples):
        built = kits.build_and_save(store)
        result |= {'kits': built['kits'], 'known_sources': built['known_sources']}
    links = brand_links(samples)
    vouching.save(links)
    result['vouched_sites'] = sum(map(len, links.values()))
    new, current = train(samples), url_model.load()
    result['url_model'] = new.meta if new else None
    tuning = [s for s in samples if not evaluate.held_out(s.url)]
    if new is not None and {s.label for s in tuning} == {0, 1}:
        candidates = {'none': None, 'new': new} | ({'current': current} if current else {})
        scores = {}
        with evaluate.learned_from_tuning(samples, address=False), engine_page_model.using(None):
            for name, model in candidates.items():
                with url_model.using(model):
                    scores[name] = evaluate.rates(evaluate.score_all(tuning)) | {'honest_alarms': len(honest_pages.alarms())}
        winner = choose(scores)
        result |= {'scores': scores, 'winner': winner}
        if winner == 'new':
            new.save()
        elif winner == 'none':
            url_model.MODEL_FILE.unlink(missing_ok=True)
    result['page_model'] = _page_model(store)
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    HISTORY_FILE.write_text(json.dumps([*history(), result][-HISTORY:], indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
    return result


def describe(r: dict) -> str:
    names = {'none': 'modelsiz', 'current': 'eski model', 'new': 'yeni model'}
    lines = [f"{r['samples']} örnek; {r.get('kits', 0)} kit, {r.get('known_sources', 0)} kaynak kodu izi, {r.get('vouched_sites', 0)} marka yan sitesi yenilendi."]
    if r['url_model'] is None:
        return '\n'.join([*lines, 'Adres modeli eğitilmedi: listelerde yeterli adres yok (önce listeleri indir: ./run.sh).'])
    m = r['url_model']
    lines.append(f"Adres modeli {m['phishing']} oltalama ve {m['honest']} meşru adresle eğitildi; görmediği oltalama adreslerinin "
                 f"%{100 * m['unseen_detection']['0.005']:.0f}'ini yalnızca yazılışından tanıyor (binde 5 yanlış alarmla).")
    for name, s in r.get('scores', {}).items():
        lines.append(f"  {names[name]:11} yakalama %{100 * s['detection_30']:.1f}, tehlikeli %{100 * s['detection_60']:.1f}, "
                     f"yanlış alarm %{100 * s['false_positive_30']:.1f}")
    lines.append(f"Kullanılan: {names[r['winner']]}." if 'winner' in r else 'Karşılaştırma için yeterli örnek yok; model değişmedi.')
    lines.append('Sayfa modeli: ' + ('kullanımda.' if r['page_model']['used'] else 'kuralları geçemedi, kapalı.'))
    return '\n'.join(lines)


