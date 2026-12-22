"""Domain age from RDAP, the keyless successor of WHOIS.

The RDAP server for each TLD comes from IANA's bootstrap file. Answers are
cached on disk so the benchmark and repeated scans do not hammer registries.
"""
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path

from app.config import DATA_DIR
from app.outbound import UnsafeTarget, safe_get

from .signals import Signal, Target
from .url_signals import FINANCE_NAME

logger = logging.getLogger(__name__)

CACHE_DIR = DATA_DIR / 'engine'
BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json'
HEADERS = {'User-Agent': 'Panoptes/1.0 (+https://github.com/garmoths/panoptes)', 'Accept': 'application/rdap+json'}
DAY = 86400


def _cached_json(path: Path, max_age: float):
    try:
        if time.time() - path.stat().st_mtime < max_age:
            return json.loads(path.read_text())
    except (OSError, ValueError):
        pass
    return None


def _bootstrap() -> dict[str, str]:
    path = CACHE_DIR / 'rdap-bootstrap.json'
    data = _cached_json(path, 30 * DAY)
    if data is None:
        try:
            data = safe_get(BOOTSTRAP_URL, headers=HEADERS, timeout=8).json()
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data))
        except Exception:
            logger.info('RDAP bootstrap unavailable', exc_info=True)
            return {}
    return {tld: urls[0] for tlds, urls in data.get('services', []) for tld in tlds if urls}


def domain_created(registrable: str) -> datetime | None:
    """Registration date of a domain, or None when the registry has no RDAP (.tr) or does not answer."""
    cache = CACHE_DIR / 'rdap' / f'{registrable}.json'
    hit = _cached_json(cache, 7 * DAY)
    if hit is None:
        tld = registrable.rsplit('.', 1)[-1]
        base = _bootstrap().get(tld)
        if not base:
            return None
        try:
            r = safe_get(base.rstrip('/') + '/domain/' + registrable, headers=HEADERS, timeout=6)
            hit = r.json() if r.status_code == 200 else {}
        except (UnsafeTarget, ValueError, Exception):
            hit = {}
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({'events': hit.get('events', []), 'registrar': _registrar(hit)}))
    for event in hit.get('events', []):
        if event.get('eventAction') == 'registration':
            try:
                return datetime.fromisoformat(event['eventDate'].replace('Z', '+00:00'))
            except (KeyError, ValueError):
                return None
    return None


def _registrar(rdap: dict) -> str | None:
    """The registrar's name from an RDAP domain answer (the vCard 'fn' of the entity with role 'registrar')."""
    for entity in rdap.get('entities', []) or []:
        if 'registrar' in (entity.get('roles') or []):
            for item in (entity.get('vcardArray') or [None, []])[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == 'fn':
                    return str(item[3])[:120]
    return None


def domain_registrar(registrable: str) -> str | None:
    """Registrar from the cached RDAP answer (filled by ``domain_created``); None when unknown."""
    hit = _cached_json(CACHE_DIR / 'rdap' / f'{registrable}.json', 7 * DAY)
    return (hit or {}).get('registrar')


def domain_signals(t: Target, created: datetime | None) -> list[Signal]:
    if created is None:
        return []
    days = (datetime.now(UTC) - created).days
    if days < 30:
        return [Signal('new_domain', 35, f'Alan adı yalnızca {max(days, 0)} gün önce alınmış.')]
    if days < 180:
        return [Signal('young_domain', 15, f'Alan adı {days} günlük; yeni sayılır.')]
    if days < 365 and FINANCE_NAME.search(t.label):
        return [Signal('young_finance', 14, f'Yatırım çağrıştıran bir ad ama alan adı yalnızca {days} günlük.')]
    if days > 3 * 365:
        # Weak: many phishing pages live on compromised old sites.
        return [Signal('old_domain', -4, f'Alan adı {days // 365} yıldır kayıtlı.')]
    return []
