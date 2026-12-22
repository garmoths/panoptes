"""Build the kit index from the dataset (issue #7).

A fingerprint token (``modules.engine.kits.fingerprint``) is a kit marker when it was
seen on at least ``MIN_SITES`` distinct phishing operators (``sources.cap_key``, so 50
copies on one throwaway domain count once) and on no legitimate page at all. Phishing
samples that share a marker are merged into one kit (union-find), so a kit is a group of
sites built from the same template, with every marker its copies share.
"""
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime

from modules.engine import kits as engine_kits
from modules.engine import source_match as engine_source
from modules.engine.kits import Kit, KitIndex

from .sources import cap_key
from .store import Sample, Store

MIN_SITES = 3
#: A Telegram bot or Discord webhook is one criminal's mailbox: two sites are enough.
MIN_EXFIL_SITES = 2


@dataclass
class Coverage:
    phishing: int
    phishing_in_kit: int
    legit: int
    legit_in_kit: int

    @property
    def share(self) -> float:
        return round(self.phishing_in_kit / self.phishing, 4) if self.phishing else 0.0

    def as_dict(self) -> dict:
        return {'phishing': self.phishing, 'phishing_in_kit': self.phishing_in_kit, 'share': self.share,
                'legit': self.legit, 'legit_in_kit': self.legit_in_kit}


def _tokens(sample: Sample) -> list[str]:
    return engine_kits.fingerprint(sample.html, sample.final_url or sample.url)


def _own_tokens(sample: Sample) -> list[str]:
    """Tokens that can mark a kit. On a site-builder page (Blogger, Weebly...) the skeleton and the theme
    files belong to the builder and are on every honest site it hosts; only the form and where it reports count."""
    tokens = _tokens(sample)
    return [t for t in tokens if t.startswith(('form:', 'exfil:'))] if engine_source.is_template(sample.html) else tokens


def build(samples: list[Sample]) -> KitIndex:
    tokens = {id(s): _own_tokens(s) if s.label == 1 else _tokens(s) for s in samples}
    operators: dict[str, set[str]] = defaultdict(set)
    in_legit: set[str] = set()
    for s in samples:
        for t in tokens[id(s)]:
            if s.label == 1:
                operators[t].add(cap_key(s.final_url or s.url))
            else:
                in_legit.add(t)
    markers = {t for t, ops in operators.items()
               if t not in in_legit and len(ops) >= (MIN_EXFIL_SITES if t.startswith('exfil:') else MIN_SITES)}

    # Union-find over phishing samples that share a marker.
    phish = [s for s in samples if s.label == 1 and set(tokens[id(s)]) & markers]
    parent = list(range(len(phish)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    first_with: dict[str, int] = {}
    for i, s in enumerate(phish):
        for t in set(tokens[id(s)]) & markers:
            if t in first_with:
                parent[find(i)] = find(first_with[t])
            else:
                first_with[t] = i
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(phish)):
        groups[find(i)].append(i)
    kits = []
    for members in groups.values():
        kit_tokens = sorted({t for i in members for t in tokens[id(phish[i])] if t in markers})
        sites = len({cap_key(phish[i].final_url or phish[i].url) for i in members})
        kits.append(Kit('kit-' + engine_kits._h('\n'.join(kit_tokens)), sites, kit_tokens))
    kits.sort(key=lambda k: -k.sites)
    return KitIndex(kits, datetime.now(UTC).isoformat(timespec='seconds'))


def coverage(samples: list[Sample], kit_index: KitIndex) -> Coverage:
    phish = [s for s in samples if s.label == 1]
    legit = [s for s in samples if s.label == 0]
    return Coverage(len(phish), sum(kit_index.match(_tokens(s)) is not None for s in phish),
                    len(legit), sum(kit_index.match(_tokens(s)) is not None for s in legit))


def build_and_save(store: Store | None = None, *, brand_sources: bool = False) -> dict:
    """Rebuild kits.json and source_index.json from every usable sample; the engine picks them up at once."""
    from . import evaluate, source_match
    samples = evaluate.usable(store or Store())
    kit_index = build(samples)
    engine_kits.KITS_FILE.parent.mkdir(parents=True, exist_ok=True)
    engine_kits.KITS_FILE.write_text(kit_index.to_json(), encoding='utf-8')
    sources = source_match.build(samples)
    engine_source.INDEX_FILE.write_text(engine_source.dump(sources), encoding='utf-8')
    if brand_sources:
        engine_source.BRAND_FILE.write_text(engine_source.dump(source_match.brand_pages(samples)), encoding='utf-8')
    return {'kits': len(kit_index.kits), 'known_sources': len(sources), 'coverage': coverage(samples, kit_index).as_dict(),
            'largest': [{'id': k.id, 'sites': k.sites, 'tokens': len(k.tokens)} for k in kit_index.kits[:10]],
            'file': str(engine_kits.KITS_FILE)}
