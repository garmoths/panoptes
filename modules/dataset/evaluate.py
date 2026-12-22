"""Score the collected dataset offline and keep a history of the results.

Every sample is re-scored from its stored page (no network: the stored final URL,
HTML and RDAP date stand in for live lookups), with the public feeds switched off,
so the numbers measure the engine alone. Rows are split by URL hash into a tuning
half (what training may look at) and a held-out half (what we report).
"""
import hashlib
import json
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime

from modules.engine import chain, learning
from modules.engine import kits as engine_kits
from modules.engine import network_signals as engine_net
from modules.engine import score as engine
from modules.engine import source_match as engine_source
from modules.engine import url_model as engine_url
from modules.engine import visual as engine_visual
from modules.engine.features import extract as extract_features
from modules.engine.kits import KitIndex
from modules.engine.page_signals import Page
from modules.engine.signals import Signal, parse
from modules.engine.visual import VisualInfo

from . import store
from .store import Sample, Store

#: Hosting "site suspended / not found" pages, registrar parking and browser-vendor warning
#: interstitials: a feed still lists the URL, but the kit is gone.
TAKEDOWN = re.compile(
    r'site (is )?(temporarily )?unavailable|account (has been )?suspended|this (site|page|account) (has been|was) (suspended|disabled|removed)'
    r'|site not found|deployment not found|no such app|page not found|404 not found|domain (is )?(for sale|parked)'
    r'|this site can.?t be reached|web page blocked|phishing (site|page) (detected|removed)|violat\w+ (our|the) terms'
    r'|suspected phishing site|this website has been reported for|deceptive site ahead|reported (as )?(unsafe|phishing)'
    r"|there isn.?t a github pages site here|firebase hosting setup complete|project not found|application error"
    r'|website (is )?(expired|suspended|disabled)|this domain (name )?(has expired|is expired|may be for sale)|buy this domain'
    r'|parked (free|domain)|courtesy of (godaddy|namecheap)|apache2 (ubuntu|debian) default page|index of /'
    r"|store is currently unavailable|form is unpublished|iis windows server|plan doesn.?t support public website"
    r"|web server's default page|domain default page|<title>plesk obsidian|it is gone! so be gone|upload your website into the public_html"
    r'|временно недоступен|закончилась подписка|bu site askıya alındı|sayfa bulunamadı|alan adı satılıktır|bu alan adı satılık', re.I)

#: Plesk sends an address without a site to its own panel login.
SERVER_LOGIN = re.compile(r'/login_up\.php(\?|$)')


def disputed() -> frozenset[str]:
    """Sites a list calls phishing although a person looked and found an honest one (``data/dataset/disputed.txt``,
    one domain per line). Lists sweep up name-alikes; training on them would teach the engine to accuse honest sites."""
    try:
        lines = (store.DATASET_DIR / 'disputed.txt').read_text(encoding='utf-8').splitlines()
    except OSError:
        return frozenset()
    return frozenset(line.split('#')[0].strip().lower() for line in lines) - {''}


#: Real login / payment pages: scored with the trusted-list shortcut off (see collect.HARD_NEGATIVE_SOURCES).
HARD_NEGATIVE_SOURCES = frozenset({'login'})


def held_out(url: str) -> bool:
    return int(hashlib.sha256(url.encode()).hexdigest(), 16) % 2 == 1


def is_takedown(sample: Sample) -> bool:
    head = sample.html[:20000]
    if sample.status == 410 or SERVER_LOGIN.search(sample.final_url or ''):
        return True   # "gone", or only the hosting panel's own login is left
    return bool(TAKEDOWN.search(head)) and '<input' not in head.lower()


@dataclass
class Scored:
    sample: Sample
    signals: list[Signal]
    risk: int = 0
    held_out: bool = False
    meta: dict = field(default_factory=dict)


def _collect(sample: Sample, *, learned: bool = True, model: bool = True, chained: bool = True):
    page = Page(sample.final_url or sample.url, sample.status or 0, sample.html) if sample.desktop_alive or not sample.mobile_html else None
    created = datetime.fromisoformat(sample.created) if sample.created else None
    trust = sample.source not in HARD_NEGATIVE_SOURCES
    # Older samples have no mobile view: skip the cloaking comparison for them rather than guess.
    mobile = Page(sample.mobile_final_url or sample.url, sample.mobile_status or 0, sample.mobile_html) if sample.mobile_html else None
    # Infrastructure as it was at capture time; older samples without it simply have none.
    info = engine_net.NetInfo.from_dict(sample.network) if sample.network else None
    # Icons and screenshot hashed at capture time (issue #9); older samples have none.
    seen = VisualInfo.from_dict(sample.visual) if sample.visual else None
    t, signals, judged, _ = engine.collect_url(sample.url, fetch=lambda _u: page, rdap=lambda _r: created, learned=learned, trust=trust,
                                               fetch_mobile=(lambda _u: mobile) if mobile else None,
                                               network=(lambda _t: info) if info else None, model=model, chained=chained,
                                               visual=(lambda _p: seen) if seen else None)
    return t, signals, judged, created


def signals_for(sample: Sample, *, learned: bool = True, model: bool = True, chained: bool = True) -> list[Signal]:
    return _collect(sample, learned=learned, model=model, chained=chained)[1]


def features_for(sample: Sample) -> tuple[dict[str, float], int, bool]:
    """The learned model's features for a stored sample (rules without the model), the rule-only risk, and whether
    the evidence is only circumstantial (then the model may not raise the risk)."""
    t, signals, page, created = _collect(sample, model=False)
    now = datetime.fromisoformat(sample.captured_at)
    x = extract_features(t, page, signals, created=created, redirected=t.registrable != parse(sample.url).registrable, now=now)
    return x, engine.squash(sum(s.weight for s in signals)), chain.circumstantial(signals)


def usable(db: Store) -> list[Sample]:
    """Reachable samples, minus phishing URLs whose page is now a hosting takedown notice and disputed listings."""
    honest = disputed()
    return [s for s in db.load() if not (s.label == 1 and (is_takedown(s) or parse(s.url).registrable in honest))]


def score_all(samples: list[Sample], *, learned: bool = True) -> list[Scored]:
    out = []
    for s in samples:
        sig = signals_for(s, learned=learned)
        out.append(Scored(s, sig, engine.squash(sum(x.weight for x in sig)), held_out(s.url)))
    return out


def rates(rows: list[Scored]) -> dict[str, float | int]:
    p = [r.risk for r in rows if r.sample.label == 1]
    n = [r.risk for r in rows if r.sample.label == 0]
    def frac(xs: list[int], thr: int) -> float:
        return round(sum(x >= thr for x in xs) / len(xs), 4) if xs else 0.0
    return {'phishing': len(p), 'legit': len(n),
            'detection_30': frac(p, 30), 'false_positive_30': frac(n, 30),
            'detection_60': frac(p, 60), 'false_positive_60': frac(n, 60)}


def report(rows: list[Scored]) -> dict:
    by_source: dict[str, list[Scored]] = {}
    for r in rows:
        by_source.setdefault(r.sample.source, []).append(r)
    support: dict[str, list[int]] = {}
    for r in rows:
        for sig in r.signals:
            support.setdefault(sig.code, [0, 0])[r.sample.label] += 1
    by_day: dict[str, list[Scored]] = {}
    for r in rows:
        by_day.setdefault(r.sample.captured_at[:10], []).append(r)
    return {'tune': rates([r for r in rows if not r.held_out]), 'held_out': rates([r for r in rows if r.held_out]),
            'all': rates(rows), 'by_source': {src: rates(rs) for src, rs in sorted(by_source.items())},
            'by_day': {day: rates(rs) for day, rs in sorted(by_day.items())[-30:]},
            # How often each signal fires on legitimate vs phishing samples: a signal that does not
            # separate them is a candidate for removal.
            'signal_support': {code: {'legit': n[0], 'phishing': n[1]} for code, n in sorted(support.items())}}


def misses(rows: list[Scored], limit: int = 20) -> dict[str, list[dict]]:
    def row(r: Scored) -> dict:
        return {'risk': r.risk, 'url': r.sample.url, 'signals': [s.code for s in r.signals]}
    missed = sorted((r for r in rows if r.sample.label == 1 and r.risk < 30), key=lambda r: r.risk)
    false_alarms = sorted((r for r in rows if r.sample.label == 0 and r.risk >= 30), key=lambda r: -r.risk)
    return {'missed_phishing': [row(r) for r in missed[:limit]], 'false_alarms': [row(r) for r in false_alarms[:limit]]}


def tuning_kits(samples: list[Sample]) -> KitIndex:
    """Kits learned from the tuning half only, so held-out pages are never matched against themselves."""
    from . import kits
    return kits.build([s for s in samples if not held_out(s.url)])


def tuning_networks(samples: list[Sample]) -> tuple[dict[str, dict], dict[str, dict]]:
    """Risky hosting networks and DNS providers learned from the tuning half only (no held-out leakage)."""
    from .network import risky_dns, risky_networks
    tuning = [s for s in samples if not held_out(s.url)]
    return risky_networks(tuning), risky_dns(tuning)


def tuning_visuals(samples: list[Sample]) -> list:
    """Clone looks learned from the tuning half only (the learned file would leak held-out pages)."""
    from .visual import learn
    return learn([s for s in samples if not held_out(s.url)])


def tuning_sources(samples: list[Sample]) -> list:
    """Known phishing sources from the tuning half only (the file would leak held-out pages)."""
    from .source_match import build
    return build([s for s in samples if not held_out(s.url)])


@contextmanager
def learned_from_tuning(samples: list[Sample], *, address: bool = True):
    """Everything the engine learns from samples, learned from the tuning half only. When an address model is in use,
    it is trained afresh without these samples' sites (``address=False``: the caller brings its own)."""
    from .self_learning import train as train_addresses
    model = train_addresses(samples) if address and engine_url.load() is not None else None
    with engine_kits.using(tuning_kits(samples)), engine_net.using_risky(*tuning_networks(samples)), \
            engine_visual.using(tuning_visuals(samples)), engine_source.using(tuning_sources(samples)), learning.paused(), engine_url.using(model):
        yield


def run(store: Store | None = None, *, record: bool = True) -> dict:
    from . import kits
    store = store or Store()
    samples = usable(store)
    with learned_from_tuning(samples):
        rows = score_all(samples)
        kit_index, clone_looks, known_sources = engine_kits.index(), engine_visual.learned(), len(engine_source.index())
    held = [s for s in samples if held_out(s.url)]
    result = {'at': datetime.now(UTC).isoformat(timespec='seconds'), 'samples': len(samples),
              'takedowns_skipped': sum(1 for s in store.load() if s.label == 1 and is_takedown(s)), **report(rows),
              'kits': {'learned_from': 'tune', 'kits': len(kit_index.kits), 'held_out': kits.coverage(held, kit_index).as_dict()},
              'visual_clone_looks': len(clone_looks), 'known_sources': known_sources}
    from .loop import drift
    result['drift'] = drift(result, store.history(60))
    if record:
        store.record_run(result['at'], json.dumps(result))
    return {**result, **misses(rows)}
