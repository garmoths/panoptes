"""Build the source-similarity references from the dataset (see modules/engine/source_match.py)."""
from modules.engine import source_match as engine
from modules.engine.brands import BRANDS
from modules.engine.signals import parse
from modules.engine.source_match import Known

from .sources import cap_key
from .store import Sample

#: A phishing sample this close to a legitimate page is that page (a redirect, a copied brand): not a reference.
TOO_LEGIT = 0.5


def _html(s: Sample) -> str:
    return s.html if s.desktop_alive else s.mobile_html


def build(samples: list[Sample]) -> list[Known]:
    """One reference per distinct phishing source, with the number of operators that used it."""
    legit = [k for k in (engine.sketch(_html(s)) for s in samples if s.label == 0) if k]
    known: list[tuple[Known, set[str]]] = []
    for s in sorted((s for s in samples if s.label == 1), key=lambda s: s.captured_at):
        html = _html(s)
        if engine.is_template(html):
            continue
        mine = engine.sketch(html)
        if not mine or any(engine.similarity(mine, k) >= TOO_LEGIT for k in legit):
            continue
        operator = cap_key(s.final_url or s.url)
        same = next((ops for k, ops in known if engine.similarity(mine, k.sketch) >= engine.SAME), None)
        if same is None:
            known.append((Known(mine), {operator}))
        else:
            same.add(operator)
    return [Known(k.sketch, len(ops)) for k, ops in known]


def brand_pages(samples: list[Sample]) -> list[Known]:
    """The brands' own login pages, from the legitimate ``login`` samples."""
    out = []
    for s in samples:
        if s.label != 0 or s.source != 'login':
            continue
        domain = parse(s.final_url or s.url).registrable
        brand = next((b.name for b in BRANDS if domain in b.domains), None)
        mine = engine.sketch(_html(s))
        if brand and mine and not engine.is_template(_html(s)):
            out.append(Known(mine, brand=brand))
    return sorted(out, key=lambda k: k.brand)
