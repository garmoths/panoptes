"""Visual brand matching (issue #9): "looks like Garanti's login page, but is not on Garanti's domain".

Catches pages that carry no brand name in text or URL, only the brand's look.

* **References** (``data/brand_visuals.json``, built by ``python -m app.cli brand-refs`` from the
  real login pages in ``modules/dataset/data/login_pages.txt``): perceptual hashes only, never
  the brands' images, so no logo or screenshot is redistributed with the code.
* **Page**: 64-bit DCT perceptual hash (pHash) of the viewport screenshot plus an 8x8 colour
  layout. Both must be close: the hash catches the layout, the colours stop two white login
  forms of different brands from matching.
* **Logo / favicon**: kits copy the brand's favicon and logo files byte for byte or re-encoded;
  their pHash survives re-encoding and resizing. Flat images and hashes shared by several
  brands are never used (a blank icon is no evidence).

The page's own icons are cheap to fetch and checked on every live scan; a screenshot needs a
headless browser, so live scans take one only with ``VISUAL_SCREENSHOTS=true``. The dataset
always has screenshots.
"""
import io
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from app.config import DATA_DIR
from app.outbound import safe_get

from .brands import BRANDS, Brand
from .page_signals import Page
from .signals import Signal, Target

logger = logging.getLogger(__name__)

IMAGE_TIMEOUT = 3         # seconds per icon; icons are fetched in parallel, beside RDAP
REFS_FILE = Path(__file__).parent / 'data' / 'brand_visuals.json'
#: Clone looks learned from the dataset (``dataset-visual --learn``): the same brand-imitating
#: screenshot or icon on two or more unrelated phishing domains. Local only, like kits.json.
LEARNED_FILE = DATA_DIR / 'engine' / 'visual_kits.json'
PAGE_HAMMING = 10        # of 64 bits
PAGE_COLOUR = 0.10       # mean absolute difference of the worst 10% of the 8x8 colour layout, 0..1
LAYOUT = 8
ICON_HAMMING = 6
MIN_CONTRAST = 12.0      # grey-level std below this: a flat image, no evidence
MAX_IMAGE_BYTES = 300_000
MAX_IMAGES = 4
HEADERS = {'User-Agent': 'Mozilla/5.0 (compatible; Panoptes/1.0)'}
LOGO_HINT = re.compile(r'logo|brand', re.I)


# ── hashing ──────────────────────────────────────────────────────────

@lru_cache(maxsize=1)
def _dct_matrix(n: int = 32):
    import numpy as np
    k = np.arange(n)[:, None]
    m = np.cos(np.pi * (2 * np.arange(n)[None, :] + 1) * k / (2 * n))
    m[0] /= np.sqrt(2)
    return m


def _open(data: bytes):
    from PIL import Image
    img: Image.Image = Image.open(io.BytesIO(data))
    img.load()
    if getattr(img, 'n_frames', 1) > 1:
        img.seek(0)
    if img.mode in ('P', 'LA', 'RGBA', 'PA') or 'transparency' in img.info:
        rgba = img.convert('RGBA')
        bg = Image.new('RGBA', rgba.size, (255, 255, 255, 255))   # transparent icons on white, like browsers draw them
        img = Image.alpha_composite(bg, rgba)
    return img.convert('RGB')


def phash(img) -> int:
    import numpy as np
    from PIL import Image
    grey = np.asarray(img.convert('L').resize((32, 32), Image.Resampling.LANCZOS), dtype=float)
    c = _dct_matrix()
    low = (c @ grey @ c.T)[:8, :8].flatten()
    median = np.median(low[1:])
    return int(''.join('1' if v > median else '0' for v in low), 2)


def colour_layout(img) -> list[float]:
    import numpy as np
    from PIL import Image
    small = np.asarray(img.resize((LAYOUT, LAYOUT), Image.Resampling.BOX), dtype=float) / 255
    return [round(float(v), 4) for v in small.flatten()]


def contrast(img) -> float:
    import numpy as np
    return float(np.asarray(img.convert('L').resize((32, 32)), dtype=float).std())


def hamming(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def colour_distance(a: list[float], b: list[float]) -> float:
    """Mean of the worst 10% cell differences: a brand's coloured header or button cannot hide in an average."""
    if not a or not b or len(a) != len(b):
        return 1.0
    diffs = sorted((abs(x - y) for x, y in zip(a, b, strict=True)), reverse=True)
    worst = diffs[:max(len(diffs) // 10, 1)]
    return sum(worst) / len(worst)


@dataclass
class Hash:
    phash: int
    colours: list[float] = field(default_factory=list)   # 8x8 RGB layout, 0..1

    def to_dict(self) -> dict:
        return {'phash': f'{self.phash:016x}', 'colours': self.colours}

    @classmethod
    def from_dict(cls, d: dict) -> 'Hash':
        return cls(int(d['phash'], 16), list(d.get('colours') or []))


def hash_image(data: bytes, *, colours: bool = False) -> Hash | None:
    """pHash (and optionally the colour layout) of an image; None for unreadable or flat images."""
    try:
        img = _open(data)
    except Exception:
        return None
    if min(img.size) < 8 or contrast(img) < MIN_CONTRAST:
        return None
    return Hash(phash(img), colour_layout(img) if colours else [])


# ── what a page shows ────────────────────────────────────────────────

@dataclass
class VisualInfo:
    icons: list[Hash] = field(default_factory=list)   # favicon / touch icon / logo images of the page
    shot: Hash | None = None                           # viewport screenshot

    def to_dict(self) -> dict:
        return {'icons': [h.to_dict() for h in self.icons], 'shot': self.shot.to_dict() if self.shot else None}

    @classmethod
    def from_dict(cls, d: dict | None) -> 'VisualInfo':
        d = d or {}
        return cls([Hash.from_dict(h) for h in d.get('icons') or []], Hash.from_dict(d['shot']) if d.get('shot') else None)


def image_urls(page: Page) -> list[str]:
    """The page's icons, then images that look like a logo; /favicon.ico when it declares no icon."""
    soup = BeautifulSoup(page.html[:500_000], 'html.parser')
    def rel(tag) -> str:
        value = tag.get('rel')
        return (' '.join(value) if isinstance(value, list) else str(value or '')).lower()
    icons = [str(link.get('href') or '') for link in soup.find_all('link') if 'icon' in rel(link)]
    logos = [str(img.get('src') or '') for img in soup.find_all('img')
             if LOGO_HINT.search(' '.join(str(img.get(a) or '') for a in ('src', 'alt', 'class', 'id')))]
    urls = [urljoin(page.url, u) for u in icons + logos if u and not u.startswith('data:')]
    if not icons:
        urls.insert(0, urljoin(page.url, '/favicon.ico'))
    out: list[str] = []
    for u in urls:
        if u.startswith(('http://', 'https://')) and u not in out:
            out.append(u)
    return out[:MAX_IMAGES]


def fetch_image(url: str) -> bytes | None:
    try:
        r = safe_get(url, headers=HEADERS, timeout=IMAGE_TIMEOUT)
    except Exception:
        return None
    body = getattr(r, 'content', b'') or b''
    if getattr(r, 'status_code', 200) >= 400 or not body or len(body) > MAX_IMAGE_BYTES:
        return None
    return body


def page_icons(page: Page, fetch: Callable[[str], bytes | None] | None = None) -> list[Hash]:
    from concurrent.futures import ThreadPoolExecutor
    fetch = fetch or fetch_image
    urls = image_urls(page)
    if not urls:
        return []
    with ThreadPoolExecutor(len(urls)) as pool:
        bodies = list(pool.map(fetch, urls))
    return [h for h in (hash_image(b) for b in bodies if b) if h is not None]


def screenshot(url: str, profile: str = 'desktop', *, brand_ref: bool = False) -> bytes | None:
    """A viewport PNG through the guarded render subprocess (no forms, downloads or websockets).
    ``brand_ref`` lets a brand's own login page be shot despite robots.txt (see render.ignores_robots)."""
    token = uuid.uuid4().hex   # the renderer accepts only a 32-character alphanumeric identity
    with tempfile.TemporaryDirectory(prefix='panoptes-shot-') as tmp:
        try:
            process = subprocess.run([sys.executable, '-m', 'app.discovery.render', url, token, '[]', profile,
                                      'brand_ref' if brand_ref else ''],
                                     capture_output=True, text=True, timeout=90 if brand_ref else 45,
                                     env={**os.environ, 'CRAWLER_DATA_DIR': tmp})
            result = json.loads(process.stdout or '{}') if process.returncode == 0 else {}
        except (subprocess.TimeoutExpired, ValueError, OSError):
            return None
        path = Path(tmp) / f'{token}.png'
        return path.read_bytes() if result.get('screenshot') and path.exists() else None


def live_visual(page: Page) -> VisualInfo:
    from app.config import get_settings
    info = VisualInfo(icons=page_icons(page))
    if get_settings().visual_screenshots:
        shot = screenshot(page.url)
        info.shot = hash_image(shot, colours=True) if shot else None
    return info


# ── references and matching ──────────────────────────────────────────

@dataclass
class Ref:
    brand: str
    kind: str      # page | icon
    hash: Hash
    source: str = ''

    def to_dict(self) -> dict:
        return {'brand': self.brand, 'kind': self.kind, **self.hash.to_dict(), 'source': self.source}

    @classmethod
    def from_dict(cls, d: dict) -> 'Ref':
        return cls(d['brand'], d['kind'], Hash.from_dict(d), d.get('source', ''))


_refs: tuple[float, list[Ref]] = (-1.0, [])


def references(path: Path | None = None) -> list[Ref]:
    global _refs
    path = path or REFS_FILE
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return []
    if mtime != _refs[0]:
        try:
            _refs = (mtime, [Ref.from_dict(r) for r in json.loads(path.read_text(encoding='utf-8')).get('refs', [])])
        except (OSError, ValueError, KeyError, TypeError):
            _refs = (mtime, [])
    return _refs[1]


_learned: tuple[float, list[Ref]] = (-1.0, [])
_override: list[Ref] | None = None


def learned(path: Path | None = None) -> list[Ref]:
    """Clone looks learned from the dataset; empty when there is no file."""
    global _learned
    if _override is not None:
        return _override
    path = path or LEARNED_FILE
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return []
    if mtime != _learned[0]:
        try:
            _learned = (mtime, [Ref.from_dict(r) for r in json.loads(path.read_text(encoding='utf-8')).get('refs', [])])
        except (OSError, ValueError, KeyError, TypeError):
            logger.warning('Ignoring unreadable %s', path, exc_info=True)
            _learned = (mtime, [])
    return _learned[1]


@contextmanager
def using(refs: list[Ref]):
    """Match with these learned refs instead of the file (offline evaluation learns from the tuning half)."""
    global _override
    previous, _override = _override, refs
    try:
        yield
    finally:
        _override = previous


def brand(name: str) -> Brand | None:
    return next((b for b in BRANDS if b.name == name), None)


def match(info: VisualInfo, refs: list[Ref] | None = None) -> tuple[Ref, str] | None:
    """The closest reference this page looks like, and what matched (page | icon)."""
    refs = references() + learned() if refs is None else refs
    best: tuple[float, Ref, str] | None = None
    if info.shot is not None:
        for r in refs:
            if r.kind != 'page':
                continue
            d = hamming(info.shot.phash, r.hash.phash)
            c = colour_distance(info.shot.colours, r.hash.colours)
            if d <= PAGE_HAMMING and c <= PAGE_COLOUR and (best is None or d / 64 + c < best[0]):
                best = (d / 64 + c, r, 'page')
    for icon in info.icons:
        for r in refs:
            if r.kind == 'icon':
                d = hamming(icon.phash, r.hash.phash)
                if d <= ICON_HAMMING and (best is None or d / 64 < best[0]):
                    best = (d / 64, r, 'icon')
    return (best[1], best[2]) if best else None


def visual_signals(t: Target, info: VisualInfo | None) -> list[Signal]:
    if info is None:
        return []
    found = match(info)
    if found is None:
        return []
    ref, what = found
    b = brand(ref.brand)
    if b is None or t.registrable in b.domains:
        return []   # the brand on its own domain
    looks = 'giriş sayfasına' if what == 'page' else 'logosunu/simgesini kullanıyor ve'
    if what == 'page':
        reason = f'Sayfa görsel olarak {b.name} {looks} benziyor ama alan adı {b.name} kurumuna ait değil.'
    else:
        reason = f'Sayfa {b.name} {looks} alan adı {b.name} kurumuna ait değil.'
    return [Signal('visual_brand', 35, reason)]
