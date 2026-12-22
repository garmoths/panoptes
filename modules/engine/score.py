"""Combine signals into one risk score.

Weights are additive evidence; the sum is squashed into 0-100 so that one strong
signal reads as "suspicious" and two independent strong signals read as
"dangerous". Feed listings are reported separately as confirmation.

Weights learned from the collected dataset (``python -m app.cli dataset-train --apply``)
are read from ``data/weights.json`` and override the hand-set defaults per signal code.
"""
import json
import logging
import math
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from pathlib import Path

from app.outbound import UnsafeTarget, safe_get

from . import cloaking, feeds, kits
from . import model as learned_model
from .domain_signals import domain_created, domain_registrar, domain_signals
from .features import extract as extract_features
from .network_signals import NetInfo, network_info, network_signals
from .page_signals import Page, page_signals
from .sender import parse_email, sender_signals
from .signals import Signal, Target, extract_urls, parse  # noqa: F401
from .text_signals import text_signals
from .url_signals import brand_owned, is_trusted, url_signals
from .visual import VisualInfo, live_visual, visual_signals

logger = logging.getLogger(__name__)

#: Page signals that describe every login or payment page, so they say nothing on a brand's own domain.
#: Exfiltration (Telegram, wallet drain, homoglyph titles, offsite forms) still counts there.
OWN_PAGE_EXEMPT = frozenset({'card_form', 'password_form', 'bare_login', 'redirect_stub', 'brand_on_page',
                             'brand_login_title', 'document_lure', 'hidden_from_search'})

#: Higher K = more evidence needed for the same score. Calibrated by scripts/benchmark.py.
K = 34.0
BROWSER_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8',
    'Accept-Language': 'tr-TR,tr;q=0.9,en;q=0.8',
}

#: Learned per-signal weights (code -> weight); written by modules/dataset/train.py.
WEIGHTS_FILE = Path(__file__).parent / 'data' / 'weights.json'
_learned: tuple[float, dict[str, float]] = (-1.0, {})


def learned_weights() -> dict[str, float]:
    global _learned
    try:
        mtime = WEIGHTS_FILE.stat().st_mtime
    except OSError:
        return {}
    if mtime != _learned[0]:
        try:
            data = json.loads(WEIGHTS_FILE.read_text())
            _learned = (mtime, {str(k): float(v) for k, v in data.get('weights', {}).items()})
        except (OSError, ValueError, AttributeError):
            logger.warning('Ignoring unreadable %s', WEIGHTS_FILE, exc_info=True)
            _learned = (mtime, {})
    return _learned[1]


def apply_learned(signals: list[Signal]) -> list[Signal]:
    w = learned_weights()
    return [replace(s, weight=w[s.code]) if s.code in w else s for s in signals]


Fetcher = Callable[[str], Page | None]
Rdap = Callable[[str], datetime | None]
NetLookup = Callable[[Target], NetInfo | None]
VisualLookup = Callable[[Page], VisualInfo | None]


def live_network(t: Target) -> NetInfo | None:
    return network_info(t, domain_registrar(t.registrable))


@dataclass
class Result:
    kind: str                      # url | sms | email
    risk: int                      # 0-100
    level: str                     # safe | suspicious | danger
    signals: list[dict] = field(default_factory=list)
    listed_in: list[str] = field(default_factory=list)
    target: str = ''
    reachable: bool | None = None
    title: str = ''
    checked: list[str] = field(default_factory=list)  # engine groups that actually ran
    url: str = ''                  # the address that was judged, as it was written
    sender: dict[str, str] | None = None   # e-mails with a From header: who sent it and SPF/DKIM/DMARC

    def to_dict(self) -> dict:
        return asdict(self)


def squash(total: float) -> int:
    return round(100 * (1 - math.exp(-max(total, 0.0) / K)))


def level_for(risk: int) -> str:
    return 'danger' if risk >= 60 else 'suspicious' if risk >= 30 else 'safe'


def fetch_page(url: str, headers: dict[str, str] | None = None) -> Page | None:
    for candidate in (url, url.replace('https://', 'http://', 1)) if url.startswith('https://') else (url,):
        try:
            r = safe_get(candidate, headers=headers or BROWSER_HEADERS, timeout=8, max_bytes=2_000_000)
        except UnsafeTarget:
            return None
        except Exception:
            logger.debug('Fetch failed for %s', candidate, exc_info=True)
            continue
        ctype = r.headers.get('content-type', '')
        return Page(url=r.url, status=r.status_code, html=r.text if 'html' in ctype or not ctype else '')
    return None


def fetch_mobile_page(url: str) -> Page | None:
    """The page as a Turkish iPhone user would get it (see cloaking.py)."""
    return fetch_page(url, cloaking.MOBILE_HEADERS)


def _fetch_views(url: str, fetch: Fetcher, fetch_mobile: Fetcher | None) -> tuple[Page | None, Page | None]:
    if fetch_mobile is None:
        return fetch(url), None
    with ThreadPoolExecutor(2) as pool:
        desktop, mobile = pool.submit(fetch, url), pool.submit(fetch_mobile, url)
        return desktop.result(), mobile.result()


def _safe_net(lookup: NetLookup, t: Target) -> NetInfo | None:
    try:
        return lookup(t)
    except Exception:
        logger.debug('Network lookup failed', exc_info=True)
        return None


def _safe_visual(lookup: VisualLookup, page: Page) -> VisualInfo | None:
    try:
        return lookup(page)
    except Exception:
        logger.debug('visual lookup failed for %s', page.url, exc_info=True)
        return None


def _dedupe(signals: list[Signal]) -> list[Signal]:
    seen: dict[str, Signal] = {}
    for s in signals:
        if s.code not in seen or s.weight > seen[s.code].weight:
            seen[s.code] = s
    return sorted(seen.values(), key=lambda s: -s.weight)


def collect_url(url: str, *, fetch: Fetcher = fetch_page, rdap: Rdap = domain_created,
                learned: bool = True, trust: bool = True, fetch_mobile: Fetcher | None | bool = True,
                network: NetLookup | None | bool = True, model: bool = True,
                visual: VisualLookup | None | bool = True) -> tuple[Target, list[Signal], Page | None, list[str]]:
    """Every signal for ``url``. ``trust=False`` ignores the trusted list so a real brand page is
    judged on its content (used to measure false alarms on hard negatives, never for users).

    ``fetch_mobile`` fetches the Turkish mobile view for the cloaking check. Left at True it is
    the real mobile fetcher only when ``fetch`` is the real fetcher too, so callers that pass a
    stub ``fetch`` never reach the network by accident; pass None to skip the second view.
    ``network`` (certificate, DNS, hosting) follows the same rule and runs alongside the fetch.
    ``visual`` (the page's favicon/logo images, a screenshot when enabled) follows the same rule.
    ``model`` adds the learned model's ``ml_model`` signal when a trained model file exists
    (training passes False so the model never learns from itself).
    """
    t = parse(url)
    signals = url_signals(t, trust=trust)
    page = None
    checked = ['url', 'brand']
    if fetch_mobile is True:
        mobile_fetcher: Fetcher | None = fetch_mobile_page if fetch is fetch_page else None
    else:
        mobile_fetcher = fetch_mobile or None
    if network is True:
        net_lookup: NetLookup | None = live_network if fetch is fetch_page else None
    else:
        net_lookup = network or None
    if visual is True:
        visual_lookup: VisualLookup | None = live_visual if fetch is fetch_page else None
    else:
        visual_lookup = visual or None
    if not trust or not is_trusted(t):
        net_future = None
        pool = ThreadPoolExecutor(1) if net_lookup else None
        if pool is not None and net_lookup is not None:
            net_future = pool.submit(_safe_net, net_lookup, t)
        first = t
        page, mobile = _fetch_views(t.url, fetch, mobile_fetcher)
        cloaked = cloaking.compare(page, mobile)
        if cloaked is not None:
            # Judge what the victim sees.
            signals.append(cloaked)
            page = mobile
        elif not cloaking.usable(page) and cloaking.usable(mobile):
            page = mobile
        if page is not None:
            final = parse(page.url)
            if final.registrable != t.registrable:
                # Judge where the visitor actually lands.
                signals += url_signals(final, trust=trust)
                t = final
            if page.html:
                found = page_signals(t, page)
                if brand_owned(t):
                    # Core rule: a brand's own login or card page asking for a login or a card is the brand.
                    found = [x for x in found if x.code not in OWN_PAGE_EXEMPT]
                signals += found
                signals += kits.kit_signals(page.html, page.url)
                checked.append('content')
        visual_pool = ThreadPoolExecutor(1) if visual_lookup is not None and page is not None and page.html else None
        visual_future = visual_pool.submit(_safe_visual, visual_lookup, page) if visual_pool and visual_lookup and page else None
        created = rdap(t.registrable)
        if created is not None:
            checked.append('age')
        signals += domain_signals(t, created)
        if net_lookup is not None and pool is not None and net_future is not None:
            info = net_future.result()
            pool.shutdown(wait=False)
            if t.registrable != first.registrable:
                info = _safe_net(net_lookup, t)  # judge the landing site's infrastructure
            signals += network_signals(info, t=t)
        if visual_pool is not None and visual_future is not None:
            signals += visual_signals(t, visual_future.result())
            visual_pool.shutdown(wait=False)
        out = _dedupe(apply_learned(signals) if learned else signals)
        trained = learned_model.load() if model else None
        if trained is not None:
            x = extract_features(t, page, out, created=created, redirected=t.registrable != first.registrable)
            out = _dedupe([*out, learned_model.model_signal(trained, x, sum(s.weight for s in out), K)])
        return t, out, page, checked
    return t, _dedupe(apply_learned(signals) if learned else signals), page, checked


def analyze_url(url: str, *, fetch: Fetcher = fetch_page, rdap: Rdap = domain_created, use_lists: bool = True) -> Result:
    t, signals, page, checked = collect_url(url, fetch=fetch, rdap=rdap)
    risk = squash(sum(s.weight for s in signals))
    hits = feeds.listed_in(url) if use_lists else []
    if hits:
        risk = max(risk, min(99, 85 + 5 * len(hits)))
    return Result('url', risk, level_for(risk), [asdict(s) for s in signals], hits, t.host,
                  None if is_trusted(t) else page is not None, page.title if page else '', checked, url)


def analyze_text(text: str, kind: str, **kw) -> Result:
    mail = parse_email(text) if kind == 'email' else None
    if mail:
        # Headers are not the message: relay hosts and the recipient's address are no evidence.
        text, urls = f'{mail.name}\n{mail.subject}\n{mail.body}', mail.urls
        own = apply_learned(text_signals(text, urls) + sender_signals(mail))
        urls = [*urls[:3], mail.domain]
    else:
        urls = extract_urls(text)
        own = apply_learned(text_signals(text, urls))
        urls = urls[:3]
    best: Result | None = None
    for u in urls:
        r = analyze_url(u, **kw)
        if best is None or r.risk > best.risk:
            best = r
    text_total = sum(s.weight for s in own)
    url_total = -K * math.log(1 - best.risk / 100) if best and best.risk < 100 else (300 if best else 0)
    # A malicious link decides alone; words add evidence on top of the link.
    risk = squash(max(url_total, 0) + text_total)
    signals = [asdict(s) for s in own] + (best.signals if best else [])
    listed = best.listed_in if best else []
    if best and listed:
        risk = max(risk, best.risk)
    checked = sorted({'content', 'brand', *(best.checked if best else [])})
    return Result(kind, risk, level_for(risk), signals, listed, best.target if best else '', best.reachable if best else None,
                  best.title if best else '', checked, best.url if best else '', mail.summary() if mail else None)
