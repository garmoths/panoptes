"""Phishing-kit fingerprints: recognise copies of the same kit.

Most phishing pages are copied from a few dozen ready-made kits. A kit leaves
the same traces on every copy, whatever the domain:

* ``dom:``     the tag skeleton (tag names and input types in document order; text,
               attribute values and ids dropped), hashed;
* ``assets:``  the set of the site's own script / stylesheet / image paths, hashed,
               plus ``asset:`` tokens for distinctive single paths;
* ``form:``    the shape of each credential form: where it posts (offsite, which PHP
               drop, same site) and its field names in order;
* ``exfil:``   Telegram bot ids and Discord webhook ids the page reports to.

A token becomes a kit marker only when it was seen on several phishing operators
and on **no** legitimate page (``modules/dataset/kits.py`` builds that index from
the dataset). Shared building blocks (WordPress, jQuery, Bootstrap, CDNs) are
never tokens, so a common theme cannot look like a kit.

The index lives in ``data/engine/kits.json``. Without it the engine runs as before.
"""
import hashlib
import json
import logging
import re
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from bs4 import BeautifulSoup, Tag

from app.config import DATA_DIR

from .signals import Signal, parse

logger = logging.getLogger(__name__)

KITS_FILE = DATA_DIR / 'engine' / 'kits.json'

#: Building blocks shared by countless legitimate sites: never evidence of a kit.
COMMON_ASSET = re.compile(
    r'wp-(includes|content|json|admin)|jquery|bootstrap|font-?awesome|fontawesome|popper|modernizr|polyfill|analytics|gtag|gtm\.js'
    r'|googletagmanager|recaptcha|hcaptcha|cloudflare|cdn-cgi|/cdn/|cdnjs|jsdelivr|unpkg|swiper|slick|owl\.carousel|lodash'
    r'|react(-dom)?(\.production)?(\.min)?\.js|vue(\.min)?\.js|angular|tailwind|/favicon\.ico$|/static/js/main\.[0-9a-f]+\.js', re.I)
SECRET_FIELD = re.compile(r'pass|sifre|parola|card|kart|cvv|cvc|expir|otp|pin|tckn|kimlik|ssn|user|login|email|e-posta|phone|gsm', re.I)
TELEGRAM_BOT = re.compile(r'api\.telegram\.org/bot(\d{6,12}):', re.I)
DISCORD_HOOK = re.compile(r'discord(?:app)?\.com/api/webhooks/(\d{15,22})', re.I)
#: Pages smaller than this have too little structure for a meaningful skeleton.
MIN_SKELETON_TAGS = 25
SKELETON_TAGS = 600
#: Files of one kit a page must share when nothing else matches.
MIN_FILES = 3


def _h(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _attr(tag: Tag, name: str) -> str:
    value = tag.get(name)
    return ' '.join(value) if isinstance(value, list) else str(value or '')


def _skeleton(soup: BeautifulSoup) -> list[str]:
    out = []
    for tag in soup.find_all(True)[:SKELETON_TAGS]:
        name = tag.name
        if name == 'input':
            name += ':' + (_attr(tag, 'type') or 'text').lower()
        out.append(name)
    return out


def _own_assets(soup: BeautifulSoup, page_host: str) -> list[str]:
    """Paths of the site's own scripts, stylesheets and images (query strings and hosts dropped)."""
    paths = set()
    refs = [_attr(t, 'src') for t in soup.find_all(['script', 'img'])]
    refs += [_attr(t, 'href') for t in soup.find_all('link') if 'stylesheet' in _attr(t, 'rel').lower() or 'icon' in _attr(t, 'rel').lower()]
    for ref in refs:
        ref = ref.strip()
        if not ref or ref.startswith(('data:', 'javascript:', '#')):
            continue
        parts = urlsplit(ref if not ref.startswith('//') else 'https:' + ref)
        if parts.hostname and parts.hostname.lower() != page_host:
            continue  # third-party files are shared by many unrelated sites
        path = re.sub(r'/+', '/', parts.path or '').lower()
        if len(path) < 4 or COMMON_ASSET.search(path):
            continue
        paths.add(path)
    return sorted(paths)


def _form_shape(form: Tag, page: str) -> str | None:
    fields = []
    for i in form.find_all(['input', 'select', 'textarea']):
        kind = (_attr(i, 'type') or i.name).lower()
        if kind in ('hidden', 'submit', 'button', 'image', 'reset'):
            continue
        fields.append(f'{kind}:{(_attr(i, "name") or _attr(i, "id")).lower()}')
    if not any(SECRET_FIELD.search(f) or f.startswith('password:') for f in fields):
        return None
    action = _attr(form, 'action').strip().lower()
    if action.startswith(('http://', 'https://', '//')):
        dest = parse(action if not action.startswith('//') else 'https:' + action)
        target = 'same' if dest.registrable == parse(page).registrable else 'offsite'
    elif action.endswith('.php') or '.php?' in action:
        target = 'php:' + action.rsplit('/', 1)[-1].split('?')[0]
    else:
        target = 'same' if action else 'none'
    return target + '|' + ','.join(fields)


def fingerprint(html: str, url: str) -> list[str]:
    """Kit tokens for one page. Deterministic: the same kit on another domain gives the same tokens."""
    if not html:
        return []
    soup = BeautifulSoup(html[:1_000_000], 'html.parser')
    host = (urlsplit(url).hostname or '').lower()
    tokens: list[str] = []
    skeleton = _skeleton(soup)
    if len(skeleton) >= MIN_SKELETON_TAGS:
        tokens.append('dom:' + _h(' '.join(skeleton)))
    assets = _own_assets(soup, host)
    if len(assets) >= 2:
        tokens.append('assets:' + _h('\n'.join(assets)))
    # Distinctive single paths: deep enough to be a kit's own folder, not '/style.css'.
    tokens += ['asset:' + p for p in assets if p.count('/') >= 3]
    for form in soup.find_all('form')[:5]:
        shape = _form_shape(form, url)
        if shape:
            tokens.append('form:' + _h(shape))
    tokens += ['exfil:tg:' + m for m in TELEGRAM_BOT.findall(html)]
    tokens += ['exfil:discord:' + m for m in DISCORD_HOOK.findall(html)]
    return list(dict.fromkeys(tokens))


@dataclass
class Kit:
    id: str
    sites: int                       # distinct phishing operators the kit was seen on
    tokens: list[str] = field(default_factory=list)


@dataclass
class KitIndex:
    kits: list[Kit] = field(default_factory=list)
    built_at: str = ''
    by_token: dict[str, Kit] = field(default_factory=dict)

    def __post_init__(self):
        self.by_token = {t: k for k in self.kits for t in k.tokens}

    def match(self, tokens: list[str]) -> Kit | None:
        """One shared skeleton, file set, form or mailbox is enough. Single file paths are not: any site can have an
        /assets/js/index.js, so several of one kit's own files must be there."""
        hits = [(t, self.by_token[t]) for t in tokens if t in self.by_token]
        files = Counter(k.id for t, k in hits if t.startswith('asset:'))
        sure = [k for t, k in hits if not t.startswith('asset:') or files[k.id] >= MIN_FILES]
        return max(sure, key=lambda k: k.sites) if sure else None

    def to_json(self) -> str:
        return json.dumps({'built_at': self.built_at, 'kits': [{'id': k.id, 'sites': k.sites, 'tokens': k.tokens} for k in self.kits]},
                          indent=1, ensure_ascii=False)

    @classmethod
    def from_json(cls, text: str) -> 'KitIndex':
        data = json.loads(text)
        return cls([Kit(str(k['id']), int(k['sites']), [str(t) for t in k['tokens']]) for k in data.get('kits', [])],
                   str(data.get('built_at', '')))


_loaded: tuple[float, KitIndex] = (-1.0, KitIndex())
_override: KitIndex | None = None


def index(path: Path | None = None) -> KitIndex:
    """The kit index the engine uses (re-read when the file changes); empty when there is none."""
    global _loaded
    if _override is not None:
        return _override
    path = path or KITS_FILE
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return KitIndex()
    if mtime != _loaded[0]:
        try:
            _loaded = (mtime, KitIndex.from_json(path.read_text(encoding='utf-8')))
        except (OSError, ValueError, KeyError, TypeError):
            logger.warning('Ignoring unreadable %s', path, exc_info=True)
            _loaded = (mtime, KitIndex())
    return _loaded[1]


@contextmanager
def using(kit_index: KitIndex):
    """Score with this index instead of the file (offline evaluation builds one from the tuning half)."""
    global _override
    previous, _override = _override, kit_index
    try:
        yield
    finally:
        _override = previous


def kit_signals(html: str, url: str) -> list[Signal]:
    kit = index().match(fingerprint(html, url)) if html else None
    if kit is None:
        return []
    return [Signal('kit_match', 45, f'Bu sayfa, {kit.sites} oltalama sitesinde görülen aynı hazır kitle kurulmuş.')]
