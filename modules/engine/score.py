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
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from pathlib import Path

from app.outbound import UnsafeTarget, safe_get

from . import browser as live
from . import chain, cloaking, feeds, kits, learning
from . import model as learned_model
from .domain_signals import domain_created, domain_registrar, domain_signals
from .features import extract as extract_features
from .network_signals import NetInfo, network_info, network_signals
from .page_signals import Page, investment_signals, official_title_signals, page_signals
from .redirects import destination
from .sender import parse_email, sender_signals
from .signals import Signal, Target, extract_urls, parse  # noqa: F401
from .source_match import source_signals
from .text_signals import text_signals
from .url_model import address_signals
from .url_signals import SHORTENERS, brand_owned, is_trusted, url_signals
from .visual import VisualInfo, hash_image, live_visual, visual_signals
from .walls import is_blocked, wall_signals

logger = logging.getLogger(__name__)

#: Page signals that describe every login or payment page, so they say nothing on a brand's own domain.
#: Exfiltration (Telegram, wallet drain, homoglyph titles, offsite forms) still counts there.
OWN_PAGE_EXEMPT = frozenset({'card_form', 'password_form', 'bare_login', 'redirect_stub', 'brand_on_page',
                             'brand_login_title', 'document_lure', 'hidden_from_search', 'investment_lure', 'plain_password'})
#: URL evidence that a link was dressed up as a login or service page.
BAIT = frozenset({'lure_words', 'service_subdomain', 'token_path', 'hidden_path', 'brand_in_host', 'brand_in_path', 'lookalike'})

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
BrowserLookup = Callable[[str], live.Rendered | None]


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
    reachable: bool | None = None  # False: we did not see the page (dead, or blocked)
    blocked: bool = False          # a bot wall or an access block stood in front of it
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
        return Page(url=r.url, status=r.status_code, html=page_text(r) if 'html' in ctype or not ctype else '')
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


def _content_signals(t: Target, page: Page) -> list[Signal]:
    found = page_signals(t, page) + official_title_signals(t, page)
    if brand_owned(t):
        # Core rule: a brand's own login or card page asking for a login or a card is the brand.
        found = [x for x in found if x.code not in OWN_PAGE_EXEMPT]
    # An exact kit match says the same as a similar source, only surer: count one of them.
    return found + (kits.kit_signals(page.html, page.url) or source_signals(t, page.html)) + learning.actor_signals(t, page.html)


#: Where kits send scanners and unwanted visitors: a site nobody would doubt.
DECOYS = frozenset({'google.com', 'wikipedia.org', 'bing.com', 'yahoo.com', 'duckduckgo.com', 'baidu.com', 'example.com'})
CHARSET = re.compile(rb'<meta[^>]{0,200}charset\s*=\s*["\']?\s*([a-z0-9_-]+)', re.I)


def page_text(r) -> str:
    """The HTML as a browser reads it. Without a charset header ``requests`` assumes Latin-1, which turns
    'şifre' into 'ÅŸifre'; browsers look at the meta tag, and today's pages are UTF-8."""
    if 'charset' not in r.headers.get('content-type', '').lower():
        found = CHARSET.search(r.content[:4096])
        encoding = found.group(1).decode() if found else 'utf-8'
        try:
            return r.content.decode(encoding, 'replace')
        except LookupError:
            return r.content.decode('utf-8', 'replace')
    return r.text


def _landing(first: Target, final: Target, signals: list[Signal], trust: bool) -> list[Signal]:
    """Signals of the site a link ends up on. Landing on a trusted site must not clear a deceptive link."""
    s = url_signals(final, trust=trust)
    front = not final.path.strip('/')
    codes = {x.code for x in signals}
    if front and final.registrable in DECOYS and first.label != final.label and first.registrable not in SHORTENERS:
        s.append(Signal('decoy_redirect', 30, f'Link, ziyaretçiyi ilgisiz bir sitenin ({final.registrable}) ana sayfasına atıyor: '
                                              'gerçek içeriğini kontrol araçlarından gizleyen sitelerin sık yaptığı bir hareket.'))
    else:
        s += _bait_redirect(first, final, signals)
    # A brand's spare spelling that forwards to its own front page is the brand protecting its name.
    own_spare = front and brand_owned(final) and codes & BAIT <= {'lookalike', 'brand_in_host'}
    # An address the learned model finds clearly phishing-like is no better for where it forwards to.
    typical = any(x.code == 'url_model' and x.weight >= 11 for x in signals)
    if typical or any(x.code in ('decoy_redirect', 'bait_redirect') for x in s) or (codes & BAIT and not own_spare):
        s = [x for x in s if x.code != 'trusted_domain']
    return s


def _bait_redirect(first: Target, final: Target, signals: list[Signal]) -> list[Signal]:
    """A login-looking deep link that lands on some other site's front page: the kit was closed or hides from us."""
    path = final.path.strip('/')
    if final.registrable == first.registrable or path or not first.path.strip('/') or not BAIT & {s.code for s in signals}:
        return []
    return [Signal('bait_redirect', 18, f'Giriş sayfası gibi görünen link, ilgisiz bir sitenin ({final.registrable}) ana sayfasına atıyor: '
                                        'sahte sayfa kapatılmış ya da bizden gizleniyor olabilir.')]


def _safe_browser(lookup: BrowserLookup, url: str) -> live.Rendered | None:
    try:
        return lookup(url)
    except Exception:
        logger.debug('Browser lookup failed', exc_info=True)
        return None


def _browser_signals(first: Target, t: Target, page: Page, seen: live.Rendered, trust: bool) -> tuple[Target, Page, list[Signal]]:
    """Judge the page as it looks after its scripts ran."""
    s: list[Signal] = []
    final = parse(seen.url or page.url)
    if final.registrable != t.registrable:
        s += _landing(first, final, url_signals(first, trust=trust), trust)
        if trust and is_trusted(final):
            # The script sent us to a well-known site; that is no praise for the link that did it.
            return t, page, [x for x in s if x.weight > 0]
        t = final
    drawn = Page(seen.url or page.url, 200, seen.html)   # the renderer returns successful pages only
    if is_blocked(drawn):
        return t, page, s + wall_signals(drawn)
    if seen.html:
        s += _content_signals(t, drawn)
        page = drawn
    if not brand_owned(t):
        s += live.screen_signals(t, drawn, seen.text) + investment_signals(seen.text)
    shot = hash_image(seen.shot, colours=True) if seen.shot else None
    if shot:
        s += visual_signals(t, VisualInfo(shot=shot))
    return t, page, s


def _dedupe(signals: list[Signal]) -> list[Signal]:
    seen: dict[str, Signal] = {}
    for s in signals:
        if s.code not in seen or s.weight > seen[s.code].weight:
            seen[s.code] = s
    return sorted(seen.values(), key=lambda s: -s.weight)


def collect_url(url: str, *, fetch: Fetcher = fetch_page, rdap: Rdap = domain_created,
                learned: bool = True, trust: bool = True, chained: bool = True, fetch_mobile: Fetcher | None | bool = True,
                network: NetLookup | None | bool = True, model: bool = True,
                visual: VisualLookup | None | bool = True,
                browser: BrowserLookup | None | bool = True) -> tuple[Target, list[Signal], Page | None, list[str]]:
    """Every signal for ``url``. ``trust=False`` ignores the trusted list so a real brand page is
    judged on its content (used to measure false alarms on hard negatives, never for users).

    ``fetch_mobile`` fetches the Turkish mobile view for the cloaking check. Left at True it is
    the real mobile fetcher only when ``fetch`` is the real fetcher too, so callers that pass a
    stub ``fetch`` never reach the network by accident; pass None to skip the second view.
    ``network`` (certificate, DNS, hosting) follows the same rule and runs alongside the fetch.
    ``visual`` (the page's favicon/logo images) follows the same rule, and so does ``browser``: the page
    opened in the guarded browser, only when the other signals have not already settled the verdict.
    ``chained=False`` leaves out ``chain.combine`` (weight training needs every signal's own weight).
    ``model`` adds the learned model's ``ml_model`` signal when a trained model file exists
    (training passes False so the model never learns from itself).
    """
    def settle(found: list[Signal]) -> list[Signal]:
        found = _dedupe(apply_learned(found) if learned else found)
        return chain.combine(found) if chained else found

    wrapper = parse(url)
    t = parse(destination(url))
    signals = url_signals(t, trust=trust)
    if t.registrable != wrapper.registrable and not is_trusted(t):
        signals.append(Signal('hidden_destination', 8, f'Link {wrapper.registrable} gibi görünüyor ama {t.registrable} adresine gidiyor.'))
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
    if browser is True:
        browser_lookup: BrowserLookup | None = live.live_browser if fetch is fetch_page else None
    else:
        browser_lookup = browser or None
    if not trust or not is_trusted(t):
        signals += address_signals(t)
        net_future = None
        pool = ThreadPoolExecutor(1) if net_lookup else None
        if pool is not None and net_lookup is not None:
            net_future = pool.submit(_safe_net, net_lookup, t)
        first = t
        page, mobile = _fetch_views(t.url, fetch, mobile_fetcher)
        signals += wall_signals(page, mobile)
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
                signals += _landing(t, final, signals, trust)
                if not trust or not is_trusted(final):
                    signals += address_signals(final)
                t = final
            if page.html and not is_blocked(page):   # a wall's words say nothing about the site behind it
                signals += _content_signals(t, page)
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
                signals += network_signals(info, t=first)  # a days-old certificate on the link itself still counts
                info = _safe_net(net_lookup, t)  # judge the landing site's infrastructure
            signals += network_signals(info, t=t)
        if visual_pool is not None and visual_future is not None:
            signals += visual_signals(t, visual_future.result())
            visual_pool.shutdown(wait=False)
        if browser_lookup is not None and page is not None and not (trust and is_trusted(t)) and \
                squash(sum(s.weight for s in settle(signals))) < live.SETTLED:
            seen = _safe_browser(browser_lookup, first.url)  # the link itself: a phone may be sent elsewhere
            if seen is not None:
                before = t.registrable
                t, page, found = _browser_signals(first, t, page, seen, trust)
                signals += found
                checked.append('browser')
                if 'content' not in checked and page.html and not is_blocked(page):
                    checked.append('content')
                if t.registrable != before:
                    created = rdap(t.registrable)
                    signals += domain_signals(t, created)
        out = settle(signals)
        trained = learned_model.load() if model else None
        if trained is not None:
            x = extract_features(t, page, out, created=created, redirected=t.registrable != first.registrable)
            opinion = learned_model.model_signal(trained, x, sum(s.weight for s in out), K)
            # The model may calm any verdict, but not raise one where there is no evidence to weigh.
            if opinion.weight < 0 or not (chained and chain.circumstantial(out)):
                out = _dedupe([*out, opinion])
        return t, out, page, checked
    return t, settle(signals), page, checked


def analyze_url(url: str, *, fetch: Fetcher = fetch_page, rdap: Rdap = domain_created, use_lists: bool = True) -> Result:
    t, signals, page, checked = collect_url(url, fetch=fetch, rdap=rdap)
    risk = squash(sum(s.weight for s in signals))
    hits = feeds.listed_in(destination(url)) if use_lists else []
    if hits:
        risk = max(risk, min(99, 85 + 5 * len(hits)))
    blocked = is_blocked(page)
    return Result('url', risk, level_for(risk), [asdict(s) for s in signals], hits, t.host,
                  None if is_trusted(t) else page is not None and not blocked, blocked and not is_trusted(t),
                  page.title if page and not blocked else '', checked, url)


#: Links of one message that are opened.
OPENED = 3


def most_suspicious(urls: list[str]) -> list[str]:
    """The links worth opening, judged by their addresses alone: harmless links in front must not hide a bad one."""
    def look(url: str) -> float:
        t = parse(destination(url))
        return sum(s.weight for s in [*url_signals(t), *(() if is_trusted(t) else address_signals(t))])
    return sorted(urls, key=look, reverse=True)[:OPENED]


def analyze_text(text: str, kind: str, **kw) -> Result:
    mail = parse_email(text) if kind == 'email' else None
    if mail:
        # Headers are not the message: relay hosts and the recipient's address are no evidence.
        text, urls = f'{mail.name}\n{mail.subject}\n{mail.body}', mail.urls
        own = apply_learned(text_signals(text, urls) + sender_signals(mail))
        urls = [*most_suspicious(urls), mail.domain]
    else:
        urls = extract_urls(text)
        own = apply_learned(text_signals(text, urls))
        urls = most_suspicious(urls)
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
                  best.blocked if best else False, best.title if best else '', checked, best.url if best else '', mail.summary() if mail else None)
