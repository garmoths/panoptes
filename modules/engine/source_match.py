"""Source-code similarity: "87% of this page's code is a phishing page we have already seen".

``kits.py`` needs exact copies: one added <div> and the skeleton hash changes. Here every page is
a set of short runs of elements (tag, input type, id, field name, classes) and two pages are
compared by how many runs they share, so an edited copy still matches. Text, links and image
addresses are ignored: translating a kit or renaming its victim changes nothing.

Each page is kept as a bottom-k sketch (its ``SKETCH`` smallest run hashes): enough to estimate the
overlap within a few percent, and nothing of the original page can be read back from it.

* ``data/engine/source_index.json``: pages from confirmed phishing samples. Local only, like
  kits.json; rebuilt by ``python -m app.cli dataset-kits``.
* ``data/brand_sources.json`` (in the repository): real login pages of the brands, so a clone is
  recognised by the code it copied (``dataset-kits --brand-sources``).

Pages made with a site builder or a public theme are never references: every honest blog on the
same theme would look like the phishing one.
"""
import hashlib
import json
import logging
import re
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from bs4 import BeautifulSoup, Tag

from app.config import DATA_DIR

from .signals import Signal, Target
from .url_signals import brand_owned

logger = logging.getLogger(__name__)

INDEX_FILE = DATA_DIR / 'engine' / 'source_index.json'
BRAND_FILE = Path(__file__).parent / 'data' / 'brand_sources.json'

RUN = 3               # elements per run
SKETCH = 128          # run hashes kept per page
MIN_RUNS = 30         # fewer distinct runs: too simple a page to prove anything
MAX_TAGS = 1500
SIMILAR = 0.70        # edited copy
SAME = 0.85           # practically the same source

#: Site builders and public themes, by the traces they leave in the HTML.
TEMPLATE = re.compile(
    r'wp-(content|includes)/|blogger\.com|blogblog\.com|static\.wixstatic|parastorage\.com|editmysite\.com|weebly|squarespace'
    r'|cdn\.shopify|website-files\.com|data-wf-|tildacdn|craftum|godaddysites|img1\.wsimg\.com|sites/default/files|/_nuxt/builds/meta'
    r'|<meta[^>]{0,80}generator[^>]{0,40}(wordpress|blogger|joomla|drupal|wix|webflow|hugo|jekyll|ghost|elementor|prestashop|shopify)', re.I)


def _attr(tag: Tag, name: str) -> str:
    value = tag.get(name)
    return (' '.join(value) if isinstance(value, list) else str(value or '')).lower()


def _element(tag: Tag) -> str:
    # Digits vary between copies (row-12, id_83741): keep the shape of a name, not its counter.
    classes = '.'.join(sorted(re.sub(r'\d+', '0', c) for c in _attr(tag, 'class').split())[:6])
    field = f"{_attr(tag, 'type')}/{_attr(tag, 'name')[:30]}" if tag.name in ('input', 'select', 'textarea') else ''
    return f"{tag.name}|{re.sub(r'[0-9]+', '0', _attr(tag, 'id'))[:40]}|{field}|{classes}"


def sketch(html: str) -> list[int]:
    """The page's source as sorted run hashes; empty when the page is too simple to compare."""
    if not html:
        return []
    soup = BeautifulSoup(html[:1_000_000], 'html.parser')
    elements = [_element(t) for t in soup.find_all(True, limit=MAX_TAGS)]
    runs = {int.from_bytes(hashlib.blake2b('\n'.join(elements[i:i + RUN]).encode(), digest_size=6).digest())
            for i in range(len(elements) - RUN + 1)}
    return sorted(runs)[:SKETCH] if len(runs) >= MIN_RUNS else []


def similarity(a: list[int], b: list[int]) -> float:
    """Estimated share of runs two pages have in common (Jaccard), 0..1."""
    if not a or not b:
        return 0.0
    left, right = set(a), set(b)
    # Of the smallest hashes of both pages together, how many are in both?
    union = sorted(left | right)[:min(SKETCH, len(left | right))]
    return sum(h in left and h in right for h in union) / len(union)


def is_template(html: str) -> bool:
    return bool(TEMPLATE.search(html[:300_000]))


@dataclass
class Known:
    sketch: list[int]
    sites: int = 1        # phishing operators seen with this source
    brand: str = ''       # set for a brand's real login page

    def to_dict(self) -> dict:
        return {'brand': self.brand, 'sites': self.sites, 'sketch': ' '.join(f'{h:x}' for h in self.sketch)}

    @classmethod
    def from_dict(cls, d: dict) -> 'Known':
        return cls([int(h, 16) for h in str(d['sketch']).split()], int(d.get('sites', 1)), str(d.get('brand', '')))


def dump(known: list[Known]) -> str:
    return json.dumps({'pages': [k.to_dict() for k in known]}, indent=1, ensure_ascii=False) + '\n'


_loaded: dict[Path, tuple[float, list[Known]]] = {}
_override: list[Known] | None = None


def _load(path: Path) -> list[Known]:
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return []
    if path not in _loaded or _loaded[path][0] != mtime:
        try:
            pages = [Known.from_dict(d) for d in json.loads(path.read_text(encoding='utf-8')).get('pages', [])]
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            logger.warning('Ignoring unreadable %s', path, exc_info=True)
            pages = []
        _loaded[path] = (mtime, pages)
    return _loaded[path][1]


def index() -> list[Known]:
    """Known phishing pages (from the dataset and from human confirmations) and brand login pages; re-read when they change."""
    from .learning import known_sources
    return (_load(INDEX_FILE) if _override is None else _override) + known_sources() + _load(BRAND_FILE)


@contextmanager
def using(known: list[Known]):
    """Match with these phishing pages instead of the file (offline evaluation learns from the tuning half)."""
    global _override
    previous, _override = _override, known
    try:
        yield
    finally:
        _override = previous


def match(html: str, known: list[Known] | None = None) -> tuple[Known, float] | None:
    """The known page whose source is closest to this one, if it is close enough."""
    known = index() if known is None else known
    mine = sketch(html) if known else []
    if not mine:
        return None
    # A phishing page that copied a brand matches both; the phishing one says more.
    score, _, best = max(((similarity(mine, k.sketch), not k.brand, i) for i, k in enumerate(known)))
    return (known[best], score) if score >= SIMILAR else None


def source_signals(t: Target, html: str) -> list[Signal]:
    found = None if brand_owned(t) else match(html)   # a copied brand page is no evidence against the brand
    if found is None:
        return []
    known, score = found
    percent = min(99, int(score * 100))
    if known.brand:
        return [Signal('source_brand_copy', 35, f'Sayfanın kaynak kodu gerçek {known.brand} giriş sayfasından kopyalanmış (%{percent} benzer) '
                                                f'ama site {known.brand} kurumuna ait değil.')]
    where = f'{known.sites} oltalama sitesinde görülen' if known.sites > 1 else 'bilinen'
    return [Signal('source_clone', 40 if score >= SAME else 24, f'Sayfanın kaynak kodu {where} bir oltalama sayfasıyla %{percent} aynı.')]
