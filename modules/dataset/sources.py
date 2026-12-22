"""Where candidates come from.

Phishing, newest first, per source:
  * the feeds the engine already mirrors (OpenPhish, PhishTank, Phishing Army);
  * dataset-only feeds: Phishunt (keyless "suspicious" feed, so judge it by its
    per-source numbers), Phishing.Database (MIT, new links of the day) and PhishStats
    (public API; anonymous use allows 50 requests a day, ``PHISHSTATS_API_KEY`` raises it;
    only entries it scores >= 5 of 10 are kept);
  * USOM / Siber Güvenlik Başkanlığı, Turkey-targeted, **off by default**
    (``DATASET_USOM=1``): its terms forbid reproducing or redistributing the list
    without written permission, so it only ever feeds the local dataset and is
    never mirrored into the engine, the public API or the repository.

Dataset-only sources are deliberately not used by the engine's "listed in" check:
a list that labels the training data must not also confirm verdicts in evaluation.

  * ``user_report``: addresses reported on the public page that an admin approved.
    Unreviewed reports never get here.

Legitimate: approved false-alarm reports (``user_report``), popular Turkish sites, Tranco ranks 500-5000 minus the engine's trusted
list (so the whitelist cannot inflate results) and hand-checked login / payment
pages (``data/login_pages.txt``), the hard negatives behind most false alarms.
"""
import io
import json
import logging
import time
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

from app.config import get_settings
from app.outbound import safe_get
from modules.engine import feeds
from modules.engine.brands import SHARED_HOSTS, USER_CONTENT_HOSTS, known_good
from modules.engine.signals import parse

from .store import DATASET_DIR

logger = logging.getLogger(__name__)

TRANCO_URL = 'https://tranco-list.eu/top-1m.csv.zip'
TRANCO_CACHE = DATASET_DIR / 'tranco-500-5000.txt'
TRANCO_MAX_AGE = 60 * 86400     # a 10 MB download for a list of popular sites that hardly changes
HEADERS = {'User-Agent': 'Panoptes-dataset/1.0 (+https://github.com/garmoths/panoptes)'}
SOURCE_CACHE = DATASET_DIR / 'sources'
LOGIN_PAGES = Path(__file__).with_name('data') / 'login_pages.txt'

PHISHUNT_URL = 'https://phishunt.io/feed.txt'
PHISHING_DATABASE_URLS = (
    'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt',
    'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-NEW-today.txt',
)
PHISHSTATS_URL = 'https://api.phishstats.info/api/phishing'
PHISHSTATS_PAGES = 3          # x 100 records; two runs a day stay far under the anonymous 50 requests
PHISHSTATS_MIN_SCORE = 5
USOM_URL = 'https://siberguvenlik.gov.tr/api/address/index'
#: USOM descriptions kept: PH phishing, BP financial phishing (MD/MU/MC malware and CA attacks are not phishing).
USOM_KINDS = ('PH', 'BP')
USOM_DAYS = 3

# Popular Turkish sites with login or payment pages, outside the trusted list on purpose.
TURKISH = '''sahibinden.com yemeksepeti.com ciceksepeti.com morhipo.com boyner.com.tr lcwaikiki.com koton.com mavi.com
defacto.com.tr gittigidiyor.com teknosa.com vatanbilgisayar.com mediamarkt.com.tr kitapyurdu.com dr.com.tr idefix.com
biletix.com obilet.com enuygun.com pegasus.com.tr ajet.com sozcu.com.tr hurriyet.com.tr milliyet.com.tr ntv.com.tr
eksisozluk.com donanimhaber.com technopat.net webtekno.com shiftdelete.net bein.com.tr exxen.com blutv.com
gain.tv tod.tv iyzico.com param.com.tr tosla.com colendi.com bigpara.hurriyet.com.tr letgo.com arabam.com
emlakjet.com hepsiemlak.com zingat.com kariyer.net yenibiris.com secretcv.com armut.com marti.tech bitaksi.com
bim.com.tr sokmarket.com.tr tkkoop.com.tr carrefoursa.com btcturk.com paribu.com icrypex.com bitci.com paytr.com kocfinans.com.tr
avis.com.tr garenta.com.tr enterprise.com.tr budget.com.tr sixt.com.tr yolcu360.com etstur.com jollytur.com tatilbudur.com
togg.com.tr tuvturk.com.tr hmb.gov.tr toki.gov.tr mhrs.gov.tr tcmb.gov.tr aselsan.com spk.gov.tr iskur.gov.tr
'''.split()


def as_url(entry: str) -> str | None:
    """A feed line as a fetchable http(s) URL, or None (ftp://, comments, IPs with ports are kept as given)."""
    entry = entry.strip()
    if not entry or entry.startswith('#'):
        return None
    url = entry if '://' in entry else 'https://' + entry
    return url if url.startswith(('http://', 'https://')) else None


def cap_key(url: str) -> str:
    """What one operator controls: the host on shared hosting (vercel.app, weebly.com...), else the registrable domain."""
    t = parse(url)
    shared = t.registrable in SHARED_HOSTS or t.host in USER_CONTENT_HOSTS or any(t.host.endswith('.' + h) for h in SHARED_HOSTS)
    return t.host if shared else t.registrable


def _remote_text(name: str, url: str, *, max_bytes: int = 20_000_000, params: dict | None = None,
                 headers: dict | None = None) -> str | None:
    """Body of ``url``; the last good copy is kept on disk and returned when the source is down."""
    cache = SOURCE_CACHE / f'{name}.txt'
    try:
        r = safe_get(url + ('?' + urlencode(params) if params else ''), headers={**HEADERS, **(headers or {})},
                     timeout=30, max_bytes=max_bytes)
        if r.status_code == 200 and r.text.strip():
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(r.text, encoding='utf-8')
            return r.text
        logger.warning('Dataset source %s answered %s', name, r.status_code)
    except Exception:
        logger.warning('Dataset source %s unavailable', name, exc_info=True)
    try:
        return cache.read_text(encoding='utf-8')
    except OSError:
        return None


def _engine_feed(feed: feeds.Feed) -> Callable[[], list[str]]:
    def read() -> list[str]:
        path = feeds.FEED_DIR / f'{feed.name}.txt'
        if not path.exists():
            return []
        return [u for u in map(as_url, path.read_text(encoding='utf-8', errors='ignore').splitlines()) if u]
    return read


def phishunt() -> list[str]:
    text = _remote_text('phishunt', PHISHUNT_URL)
    return [u for u in map(as_url, (text or '').splitlines()) if u]


def phishing_database() -> list[str]:
    out: list[str] = []
    for i, url in enumerate(PHISHING_DATABASE_URLS):
        out += [u for u in map(as_url, (_remote_text(f'phishing_database_{i}', url) or '').splitlines()) if u]
    return out


def phishstats_rows(payload: object) -> list[str]:
    """URLs PhishStats scores as phishing (score >= 5 of 10), newest first."""
    rows = payload if isinstance(payload, list) else []
    rows = sorted((r for r in rows if isinstance(r, dict)), key=lambda r: str(r.get('date', '')), reverse=True)
    out = []
    for r in rows:
        try:
            score = float(r.get('score') or 0)
        except (TypeError, ValueError):
            continue
        if score >= PHISHSTATS_MIN_SCORE and (u := as_url(str(r.get('url') or ''))):
            out.append(u)
    return out


def phishstats() -> list[str]:
    key = get_settings().phishstats_api_key
    headers = {'X-API-Key': key} if key else None
    out: list[str] = []
    for page in range(PHISHSTATS_PAGES):
        text = _remote_text(f'phishstats_{page}', PHISHSTATS_URL, headers=headers,
                            params={'_sort': '-id', '_p': page, '_size': 100})
        try:
            out += phishstats_rows(json.loads(text or '[]'))
        except ValueError:
            logger.warning('PhishStats answered something that is not JSON')
    return out


def usom_rows(payload: dict) -> list[str]:
    """Phishing URLs from one USOM API page, newest first (IP entries are skipped: no page to judge)."""
    rows = sorted(payload.get('models') or [], key=lambda m: str(m.get('date', '')), reverse=True)
    return [u for m in rows if m.get('desc') in USOM_KINDS and m.get('type') in ('domain', 'url')
            and (u := as_url(str(m.get('url', ''))))]


def usom() -> list[str]:
    since = (datetime.now(UTC) - timedelta(days=USOM_DAYS)).strftime('%Y-%m-%d')
    out: list[str] = []
    for kind in USOM_KINDS:
        text = _remote_text(f'usom_{kind}', USOM_URL, params={'desc': kind, 'date_gte': since, 'per-page': 2000, 'page': 1})
        try:
            out += usom_rows(json.loads(text or '{}'))
        except ValueError:
            logger.warning('USOM answered something that is not JSON')
    return out


def user_reports(verdict: str) -> list[str]:
    """Addresses an admin approved from user feedback; ``verdict`` is what the reporter said: dangerous | safe."""
    from app.database import SessionLocal
    from app.models import AnalysisFeedback
    try:
        with SessionLocal() as db:
            rows = (db.query(AnalysisFeedback.url)
                    .filter_by(status='resolved', expected_verdict=verdict).filter(AnalysisFeedback.url.isnot(None))
                    .order_by(AnalysisFeedback.id.desc()).limit(2000).all())
    except Exception:
        logger.warning('Approved user reports are unavailable', exc_info=True)
        return []
    return [u for (raw,) in rows if (u := as_url(raw))]


@dataclass(frozen=True)
class Source:
    name: str
    read: Callable[[], list[str]]
    enabled: Callable[[], bool] = lambda: True


def phishing_sources() -> list[Source]:
    engine = [Source(f.name, _engine_feed(f)) for f in feeds.FEEDS]
    return engine + [
        Source('phishunt', phishunt),
        Source('phishing_database', phishing_database),
        Source('phishstats', phishstats),
        Source('user_report', lambda: user_reports('dangerous')),
        Source('usom', usom, lambda: get_settings().dataset_usom),
    ]


def phishing_by_source() -> dict[str, list[str]]:
    """Every enabled source's URLs, newest first. A source that fails contributes nothing."""
    if not any((feeds.FEED_DIR / f'{f.name}.txt').exists() for f in feeds.FEEDS):
        feeds.refresh()
    out: dict[str, list[str]] = {}
    for src in phishing_sources():
        if not src.enabled():
            continue
        try:
            out[src.name] = list(dict.fromkeys(src.read()))
        except Exception:
            logger.warning('Dataset source %s failed', src.name, exc_info=True)
    return out


def phishing_candidates() -> list[tuple[str, str]]:
    """(url, source) interleaved across sources so no single feed dominates a run."""
    per = list(phishing_by_source().items())
    out: list[tuple[str, str]] = []
    for i in range(max((len(urls) for _, urls in per), default=0)):
        out += [(urls[i], name) for name, urls in per if i < len(urls)]
    return out


def _tranco_domains() -> list[str]:
    try:
        if time.time() - TRANCO_CACHE.stat().st_mtime < TRANCO_MAX_AGE:
            return TRANCO_CACHE.read_text().split()
    except OSError:
        pass
    try:
        body = safe_get(TRANCO_URL, headers=HEADERS, timeout=60, max_bytes=50_000_000).content
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            lines = z.read(z.namelist()[0]).decode().splitlines()[500:5000]
        domains = [line.split(',')[1].strip() for line in lines if ',' in line]
        TRANCO_CACHE.parent.mkdir(parents=True, exist_ok=True)
        TRANCO_CACHE.write_text('\n'.join(domains))
        return domains
    except Exception:
        logger.warning('Tranco list unavailable; using the cached copy if any', exc_info=True)
        return TRANCO_CACHE.read_text().split() if TRANCO_CACHE.exists() else []


def login_pages() -> list[str]:
    """Hand-checked real login / payment pages (banks, e-Devlet, cargo, telcos, shops, global SaaS)."""
    return [u for u in map(as_url, LOGIN_PAGES.read_text(encoding='utf-8').splitlines()) if u]


def legit_candidates() -> list[tuple[str, str]]:
    good = known_good()
    ranked = [('https://' + d, 'tranco') for d in _tranco_domains() if parse(d).registrable not in good]
    # Hard negatives first: they are few, stable and the reason false alarms happen.
    return [(u, 'user_report') for u in user_reports('safe')] + [(u, 'login') for u in login_pages()] + [('https://' + d, 'turkish') for d in TURKISH] + ranked
