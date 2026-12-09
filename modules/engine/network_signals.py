"""Infrastructure signals: certificates, hosting network, DNS and registrar (issue #11).

Phishers make cheap, fast infrastructure choices that a page cannot hide:

* **Certificate** (Certificate Transparency via crt.sh, CertSpotter as fallback): when the
  domain's first certificate was issued, and how many unrelated domains share one
  certificate (bulk registrations).
* **Hosting**: IP -> AS number/name from the free offline iptoasn.com table
  (``python -m app.cli network-update``); networks that host phishing far more often than
  legitimate sites are learned from the dataset (``dataset-network``).
* **DNS**: name servers and the address record's TTL, from a minimal stub resolver
  (no extra dependency). Free/dynamic DNS services and providers learned from the dataset
  become signals.
* **Registrar**: from the RDAP answer the age signal already fetches.

Every lookup is cached on disk and silently skipped when a service does not answer, so the
engine works offline exactly as before. Lookups run alongside the page fetch.
"""
import bisect
import gzip
import ipaddress
import json
import logging
import random
import re
import socket
import struct
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from app.config import DATA_DIR
from app.outbound import safe_get

from .signals import Signal, Target, parse

logger = logging.getLogger(__name__)

NET_DIR = DATA_DIR / 'engine' / 'net'
ASN_TABLE = DATA_DIR / 'engine' / 'ip2asn-v4.tsv.gz'
ASN_TABLE_URL = 'https://iptoasn.com/data/ip2asn-v4.tsv.gz'
RISKY_ASN_FILE = DATA_DIR / 'engine' / 'risky_asn.json'
CRTSH_URL = 'https://crt.sh/?q={domain}&output=json'
CERTSPOTTER_URL = 'https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names&expand=issuer'
HEADERS = {'User-Agent': 'Panoptes/1.0 (+https://github.com/garmoths/panoptes)'}
HIT_TTL = 3 * 86400
MISS_TTL = 3600
NEW_CERT_DAYS = 14
BULK_NAMES = 10
# Below this the address record is fast-flux territory. Measured, not a signal: on 2026-12-09 it marked
# 40% of legitimate pages (CDNs) and 4% of phishing pages, so it stays in the distributions only.
FAST_FLUX_TTL = 60
# Free or dynamic DNS services: anyone can point a name at any address in minutes, no payment trail.
FREE_DNS = ('afraid', 'duckdns', 'no-ip', 'noip', 'dynu', 'changeip', 'ydns', 'nsupdate', 'dnsexit', 'now-dns', 'freedns',
            'dynv6', 'dns-dynamic')


@dataclass
class NetInfo:
    cert_first: str | None = None        # ISO date of the earliest certificate seen for the domain
    cert_issuer: str | None = None
    cert_bulk: int = 0                    # most distinct registrable domains on one of its certificates
    ip: str | None = None
    asn: int | None = None
    as_name: str | None = None
    ns: list[str] = field(default_factory=list)
    ttl: int | None = None
    registrar: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict | None) -> 'NetInfo':
        data = data or {}
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})


# ── cache ────────────────────────────────────────────────────────────

def _cached(name: str, compute, *, hit_ttl: float = HIT_TTL, miss_ttl: float = MISS_TTL):
    path = NET_DIR / name
    try:
        entry = json.loads(path.read_text())
        if time.time() - entry['t'] < (hit_ttl if entry['ok'] else miss_ttl):
            return entry['v']
    except (OSError, ValueError, KeyError):
        pass
    try:
        value, ok = compute(), True
    except Exception:
        logger.debug('Network lookup %s failed', name, exc_info=True)
        value, ok = None, False
    ok = ok and value is not None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({'t': time.time(), 'ok': ok, 'v': value}))
    return value


# ── certificates ─────────────────────────────────────────────────────

def summarize_certs(entries: list[dict], registrable: str) -> dict | None:
    """Earliest issue date, its issuer and the bulk size from CT log entries (crt.sh or CertSpotter shape)."""
    first: tuple[str, str] | None = None
    bulk = 0
    for e in entries:
        start = str(e.get('not_before') or '')[:19]
        names = e.get('dns_names') or str(e.get('name_value') or '').split('\n')
        issuer = e.get('issuer_name') or (e.get('issuer') or {}).get('friendly_name') or (e.get('issuer') or {}).get('name') or ''
        if start and (first is None or start < first[0]):
            first = (start, str(issuer))
        domains = {parse(n.lstrip('*.')).registrable for n in names if n}
        if registrable in domains:
            bulk = max(bulk, len(domains))
    if first is None:
        return None
    return {'first': first[0], 'issuer': first[1], 'bulk': bulk}


def certificates(registrable: str) -> dict | None:
    def lookup():
        for url in (CRTSH_URL, CERTSPOTTER_URL):
            r = safe_get(url.format(domain=registrable), headers=HEADERS, timeout=5, max_bytes=3_000_000)
            if r.status_code == 200:
                data = r.json()
                if isinstance(data, list):
                    return summarize_certs(data, registrable) or {}
        return None
    found = _cached(f'cert-{registrable}.json', lookup)
    return found or None


# ── DNS (stub resolver) ──────────────────────────────────────────────

def _resolver() -> str:
    try:
        for line in Path('/etc/resolv.conf').read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == 'nameserver':
                ipaddress.ip_address(parts[1])
                return parts[1]
    except (OSError, ValueError):
        pass
    return '1.1.1.1'


def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped, end = False, pos
    for _ in range(64):
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            if not jumped:
                end = pos + 2
            pos, jumped = ((length & 0x3F) << 8) | msg[pos + 1], True
            continue
        if length == 0:
            return '.'.join(labels), (end if jumped else pos + 1)
        labels.append(msg[pos + 1:pos + 1 + length].decode('ascii', 'replace'))
        pos += 1 + length
    raise ValueError('DNS name too long')


def parse_answers(msg: bytes, qtype: int) -> list[tuple[str, int]]:
    """(value, ttl) records of ``qtype`` in a DNS response: IPv4 text for A, host names for NS."""
    _, flags, qd, an, _, _ = struct.unpack('!HHHHHH', msg[:12])
    if flags & 0x000F:
        return []  # NXDOMAIN / SERVFAIL
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(msg, pos)
        pos += 4
    out = []
    for _ in range(an):
        _, pos = _read_name(msg, pos)
        rtype, _, ttl, size = struct.unpack('!HHIH', msg[pos:pos + 10])
        pos += 10
        if rtype == qtype == 1 and size == 4:
            out.append((socket.inet_ntoa(msg[pos:pos + 4]), ttl))
        elif rtype == qtype == 2:
            out.append((_read_name(msg, pos)[0].lower(), ttl))
        pos += size
    return out


def dns_query(name: str, qtype: int, server: str | None = None, timeout: float = 2.0, port: int = 53) -> list[tuple[str, int]]:
    tid = random.randint(0, 0xFFFF)
    question = b''.join(bytes([len(p)]) + p.encode('idna') for p in name.rstrip('.').split('.')) + b'\0'
    packet = struct.pack('!HHHHHH', tid, 0x0100, 1, 0, 0, 0) + question + struct.pack('!HH', qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server or _resolver(), port))
        msg, _ = sock.recvfrom(4096)
    if struct.unpack('!H', msg[:2])[0] != tid:
        raise ValueError('DNS answer for another query')
    return parse_answers(msg, qtype)


def dns(host: str, registrable: str) -> dict | None:
    def lookup():
        a = dns_query(host, 1)
        ns = dns_query(registrable, 2)
        return {'ip': a[0][0] if a else None, 'ttl': min(t for _, t in a) if a else None, 'ns': sorted({n for n, _ in ns})}
    return _cached(f'dns-{host}.json', lookup, hit_ttl=86400)


# ── hosting network ──────────────────────────────────────────────────

_asn: tuple[float, list[int], list[tuple[int, int, str]]] = (-1.0, [], [])


def _asn_rows(path: Path) -> tuple[list[int], list[tuple[int, int, str]]]:
    starts, rows = [], []
    with gzip.open(path, 'rt', encoding='utf-8', errors='replace') as f:
        for line in f:
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 5 or parts[2] == '0':
                continue
            starts.append(int(ipaddress.IPv4Address(parts[0])))
            rows.append((int(ipaddress.IPv4Address(parts[1])), int(parts[2]), parts[4]))
    return starts, rows


def asn_for(ip: str, path: Path | None = None) -> tuple[int, str] | None:
    """(AS number, AS name) for an IPv4 address from the offline table, or None without it."""
    global _asn
    path = path or ASN_TABLE
    try:
        mtime = path.stat().st_mtime
        address = int(ipaddress.IPv4Address(ip))
    except (OSError, ValueError):
        return None
    if mtime != _asn[0]:
        _asn = (mtime, *_asn_rows(path))
    _, starts, rows = _asn
    i = bisect.bisect_right(starts, address) - 1
    if i >= 0 and address <= rows[i][0]:
        return rows[i][1], rows[i][2]
    return None


def update_asn_table() -> int:
    """Download the free iptoasn.com IPv4 table (about 9 MB); returns the number of ranges."""
    body = safe_get(ASN_TABLE_URL, headers=HEADERS, timeout=120, max_bytes=60_000_000).content
    ASN_TABLE.parent.mkdir(parents=True, exist_ok=True)
    tmp = ASN_TABLE.with_suffix('.tmp')
    tmp.write_bytes(body)
    starts, _ = _asn_rows(tmp)
    tmp.replace(ASN_TABLE)
    return len(starts)


def ns_provider(name: str) -> str:
    """The organisation behind a name server: ns1.cloudflare.com -> cloudflare, ns-1.awsdns-59.org -> awsdns.

    Providers spread customers over numbered shards and TLDs (awsdns-01.com ... awsdns-63.co.uk,
    vercel-dns-3.com); a shard says nothing, the provider does.
    """
    if not name:
        return ''
    return re.sub(r'-\d+$', '', parse('http://' + name.rstrip('.')).label)


_risky: tuple[float, dict[str, dict[str, dict]]] = (-1.0, {})
_risky_override: dict[str, dict[str, dict]] | None = None


@contextmanager
def using_risky(asns: dict[str, dict], ns: dict[str, dict] | None = None):
    """Score with this risky-network set (evaluation learns it from the tuning half only)."""
    global _risky_override
    previous, _risky_override = _risky_override, {'asns': asns, 'ns': ns or {}}
    try:
        yield
    finally:
        _risky_override = previous


def _risky_file(path: Path | None = None) -> dict[str, dict[str, dict]]:
    global _risky
    if _risky_override is not None:
        return _risky_override
    path = path or RISKY_ASN_FILE
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return {}
    if mtime != _risky[0]:
        try:
            data = json.loads(path.read_text())
            _risky = (mtime, {key: {str(k): v for k, v in (data.get(key) or {}).items()} for key in ('asns', 'ns')})
        except (OSError, ValueError, AttributeError):
            _risky = (mtime, {})
    return _risky[1]


def risky_asns(path: Path | None = None) -> dict[str, dict]:
    return _risky_file(path).get('asns', {})


def risky_ns(path: Path | None = None) -> dict[str, dict]:
    """DNS providers that serve phishing far more often than legitimate sites (``dataset-network``)."""
    return _risky_file(path).get('ns', {})


# ── putting it together ──────────────────────────────────────────────

def network_info(t: Target, registrar: str | None = None) -> NetInfo:
    """Everything above for one target, each part cached and optional."""
    info = NetInfo(registrar=registrar)
    try:
        cert = certificates(t.registrable)
    except Exception:
        cert = None
    if cert:
        info.cert_first, info.cert_issuer, info.cert_bulk = cert['first'], cert['issuer'], int(cert['bulk'])
    try:
        d = dns(t.host, t.registrable)
    except Exception:
        d = None
    if d:
        info.ip, info.ttl, info.ns = d.get('ip'), d.get('ttl'), list(d.get('ns') or [])
    if info.ip:
        asn = asn_for(info.ip)
        if asn:
            info.asn, info.as_name = asn
    return info


def network_signals(info: NetInfo | None, *, now: datetime | None = None, t: Target | None = None) -> list[Signal]:
    """Infrastructure evidence. With ``t``, a brand on its own domain never gets the learned
    hosting/DNS signals: Google on Google's network is Google, not abuse of it."""
    if info is None:
        return []
    from .brands import BRANDS
    own = t is not None and any(t.registrable in b.domains for b in BRANDS)
    s: list[Signal] = []
    if info.cert_first:
        try:
            first = datetime.fromisoformat(info.cert_first).replace(tzinfo=UTC)
            days = ((now or datetime.now(UTC)) - first).days
            if days < NEW_CERT_DAYS:
                s.append(Signal('new_certificate', 12, f'Sitenin ilk TLS sertifikası yalnızca {max(days, 0)} gün önce alınmış.'))
        except ValueError:
            pass
    if info.cert_bulk >= BULK_NAMES:
        s.append(Signal('bulk_certificate', 10, f'Aynı sertifika {info.cert_bulk} farklı alan adını kapsıyor (toplu kayıt kalıbı).'))
    if info.asn is not None and not own and str(info.asn) in risky_asns():
        s.append(Signal('risky_hosting', 10, f'Site, oltalamada sık görülen bir barındırma ağında ({info.as_name or "AS" + str(info.asn)}).'))
    providers = {ns_provider(n) for n in info.ns} - {''}
    free = sorted(p for p in providers if p in FREE_DNS)
    if free:
        s.append(Signal('free_dns', 8, f'Alan adının DNS\'i ücretsiz/dinamik bir serviste ({free[0]}): kimlik bırakmadan dakikalar içinde kurulabiliyor.'))
    else:
        own_ns = {t.label} if t is not None else set()
        risky = [] if own else sorted(p for p in providers - own_ns if p in risky_ns())
        if risky:
            s.append(Signal('risky_dns', 8, f'Alan adının DNS sağlayıcısı ({risky[0]}) oltalama sitelerinde orantısız sık görülüyor.'))
    return s
