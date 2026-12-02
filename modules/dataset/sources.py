"""Where candidates come from.

Phishing: the public feeds the engine already mirrors (OpenPhish, PhishTank, Phishing Army).
Legitimate: Tranco ranks 500-5000 minus the engine's trusted list (so the whitelist cannot
inflate results), plus popular Turkish sites with login or payment pages.
"""
import io
import logging
import time
import zipfile

from app.outbound import safe_get
from modules.engine import feeds
from modules.engine.brands import known_good
from modules.engine.signals import parse

from .store import DATASET_DIR

logger = logging.getLogger(__name__)

TRANCO_URL = 'https://tranco-list.eu/top-1m.csv.zip'
TRANCO_CACHE = DATASET_DIR / 'tranco-500-5000.txt'
TRANCO_MAX_AGE = 7 * 86400
HEADERS = {'User-Agent': 'Panoptes-dataset/1.0 (+https://github.com/garmoths/panoptes)'}

# Popular Turkish sites with login or payment pages, outside the trusted list on purpose.
TURKISH = '''sahibinden.com yemeksepeti.com ciceksepeti.com morhipo.com boyner.com.tr lcwaikiki.com koton.com mavi.com
defacto.com.tr gittigidiyor.com teknosa.com vatanbilgisayar.com mediamarkt.com.tr kitapyurdu.com dr.com.tr idefix.com
biletix.com obilet.com enuygun.com pegasus.com.tr ajet.com sozcu.com.tr hurriyet.com.tr milliyet.com.tr ntv.com.tr
eksisozluk.com donanimhaber.com technopat.net webtekno.com shiftdelete.net bein.com.tr exxen.com blutv.com
gain.tv tod.tv iyzico.com param.com.tr tosla.com colendi.com bigpara.hurriyet.com.tr letgo.com arabam.com
emlakjet.com hepsiemlak.com zingat.com kariyer.net yenibiris.com secretcv.com armut.com marti.tech bitaksi.com
'''.split()


def phishing_candidates() -> list[tuple[str, str]]:
    """(url, source) from the mirrored feeds, interleaved so no single feed dominates a run."""
    if not any((feeds.FEED_DIR / f'{f.name}.txt').exists() for f in feeds.FEEDS):
        feeds.refresh()
    per_feed: list[list[tuple[str, str]]] = []
    for feed in feeds.FEEDS:
        path = feeds.FEED_DIR / f'{feed.name}.txt'
        if not path.exists():
            continue
        rows = []
        for line in path.read_text(encoding='utf-8', errors='ignore').splitlines():
            line = line.strip()
            if not line:
                continue
            url = line if '://' in line else 'https://' + line
            if url.startswith(('http://', 'https://')):
                rows.append((url, feed.name))
        per_feed.append(rows)
    out: list[tuple[str, str]] = []
    for i in range(max((len(r) for r in per_feed), default=0)):
        out += [rows[i] for rows in per_feed if i < len(rows)]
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


def legit_candidates() -> list[tuple[str, str]]:
    good = known_good()
    ranked = [('https://' + d, 'tranco') for d in _tranco_domains() if parse(d).registrable not in good]
    return [('https://' + d, 'turkish') for d in TURKISH] + ranked
