"""Infrastructure features of the dataset (issue #11).

* ``risky_networks``: AS numbers that host phishing far more often than legitimate sites.
  A network counts when it hosts at least ``MIN_OPERATORS`` distinct phishing operators,
  at least ``MIN_SHARE`` of its samples are phishing, and at most ``MAX_LEGIT`` legitimate
  samples sit on it (big clouds host both and never qualify).
* ``distributions``: per label, how often each infrastructure feature appears, so a
  signal is kept only if it separates phishing from legitimate pages.
* ``backfill``: look up samples captured before network data existed (live, now).
"""
import json
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from modules.engine import network_signals as net
from modules.engine.score import live_network
from modules.engine.signals import parse

from .sources import cap_key
from .store import Sample, Store

MIN_OPERATORS = 5
MIN_SHARE = 0.9
MAX_LEGIT = 1
SHORT_TTL = 300


def risky_networks(samples: list[Sample]) -> dict[str, dict]:
    ops: dict[int, set[str]] = defaultdict(set)
    phish: Counter = Counter()
    legit: Counter = Counter()
    names: dict[int, str] = {}
    for s in samples:
        info = net.NetInfo.from_dict(s.network)
        if info.asn is None:
            continue
        names[info.asn] = info.as_name or ''
        if s.label == 1:
            phish[info.asn] += 1
            ops[info.asn].add(cap_key(s.final_url or s.url))
        else:
            legit[info.asn] += 1
    out = {}
    for asn, operators in ops.items():
        total = phish[asn] + legit[asn]
        if len(operators) >= MIN_OPERATORS and phish[asn] / total >= MIN_SHARE and legit[asn] <= MAX_LEGIT:
            out[str(asn)] = {'name': names[asn], 'phishing': phish[asn], 'operators': len(operators), 'legit': legit[asn]}
    return out


def distributions(samples: list[Sample], *, now: datetime | None = None) -> dict:
    """Share of phishing and legitimate samples (with network data) showing each feature."""
    now = now or datetime.now(UTC)
    rows: dict[int, list[net.NetInfo]] = {0: [], 1: []}
    for s in samples:
        if s.network:
            rows[s.label].append(net.NetInfo.from_dict(s.network))

    def share(label: int, test) -> float:
        xs = rows[label]
        return round(sum(1 for x in xs if test(x)) / len(xs), 4) if xs else 0.0

    def new_cert(x: net.NetInfo) -> bool:
        try:
            return bool(x.cert_first) and (now - datetime.fromisoformat(str(x.cert_first)).replace(tzinfo=UTC)).days < net.NEW_CERT_DAYS
        except ValueError:
            return False

    features = {
        'new_certificate': new_cert,
        'bulk_certificate': lambda x: x.cert_bulk >= net.BULK_NAMES,
        'short_ttl': lambda x: x.ttl is not None and x.ttl < SHORT_TTL,
        'cert_known': lambda x: bool(x.cert_first),
        'asn_known': lambda x: x.asn is not None,
    }
    out = {'samples_with_network': {'phishing': len(rows[1]), 'legit': len(rows[0])},
           'features': {k: {'phishing': share(1, f), 'legit': share(0, f)} for k, f in features.items()}}
    for field in ('as_name', 'registrar', 'cert_issuer'):
        out['top_' + field] = {lab: Counter(str(getattr(x, field) or '?') for x in rows[label]).most_common(8)
                               for lab, label in (('phishing', 1), ('legit', 0))}
    ns = {lab: Counter(n.split('.', 1)[-1] for x in rows[label] for n in x.ns[:1]).most_common(8)
          for lab, label in (('phishing', 1), ('legit', 0))}
    out['top_ns_provider'] = ns
    return out


def backfill(store: Store, limit: int = 2000) -> int:
    """Network data for samples captured before it existed (looked up now; hosting may have moved)."""
    todo = [s for s in store.load() if s.network is None][:limit]

    def one(s: Sample) -> tuple[Sample, dict | None]:
        try:
            info = live_network(parse(s.final_url or s.url))
            return s, info.to_dict() if info else None
        except Exception:
            return s, None
    done = 0
    with ThreadPoolExecutor(8) as pool:
        for s, info in pool.map(one, todo):
            if info:
                store.set_network(s.url, info)
                done += 1
    return done


def build_and_save(store: Store | None = None) -> dict:
    """Write data/engine/risky_asn.json from every usable sample and report the distributions."""
    from . import evaluate
    samples = evaluate.usable(store or Store())
    risky = risky_networks(samples)
    net.RISKY_ASN_FILE.parent.mkdir(parents=True, exist_ok=True)
    net.RISKY_ASN_FILE.write_text(json.dumps({'built_at': datetime.now(UTC).isoformat(timespec='seconds'), 'asns': risky},
                                             indent=1, ensure_ascii=False))
    return {'risky_networks': risky, **distributions(samples), 'file': str(net.RISKY_ASN_FILE)}
