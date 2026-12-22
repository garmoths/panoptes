"""Shared types for the detection engine."""
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import urlsplit

import tldextract

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # bundled PSL snapshot, never fetched


#: Which of the engine's "eyes" produced a signal; the UI shows one tag per group.
GROUPS = {
    'brand': {'brand_in_host', 'brand_in_path', 'lookalike', 'brand_other_tld', 'brand_login_offsite', 'brand_on_page',
              'brand_login_title', 'mirrors_brand', 'brand_text_offsite', 'fake_authority', 'homoglyph_title', 'visual_brand',
              'sender_brand', 'sender_spoofed', 'source_brand_copy', 'brand_on_screen', 'brand_misspelled'},
    'content': {'card_form', 'password_form', 'form_offsite', 'form_php_drop', 'telegram_exfil', 'obfuscated_js', 'bare_login',
                'hidden_from_search', 'crypto_drain', 'document_lure', 'redirect_stub', 'urgency', 'threat', 'reward', 'cargo',
                'payment', 'credential_ask', 'click_to', 'kit_match', 'cloaking', 'ml_model',
                'dmarc_fail', 'reply_to_differs', 'source_clone', 'known_actor', 'plain_password', 'cloudflare_warning', 'investment_lure'},
    # Domain age and infrastructure (certificate, hosting network): one 'eye' in the UI.
    'age': {'new_domain', 'young_domain', 'old_domain', 'new_certificate', 'risky_hosting',
            'free_dns', 'risky_dns'},
}


@dataclass(frozen=True)
class Signal:
    code: str      # stable identifier, used by the benchmark and the UI
    weight: float  # positive raises risk, negative lowers it
    reason: str    # one Turkish sentence shown to the user
    group: str = ''

    def __post_init__(self):
        if not self.group:
            object.__setattr__(self, 'group', next((g for g, codes in GROUPS.items() if self.code in codes), 'url'))


@dataclass
class Target:
    """A URL split into the parts every signal looks at."""
    url: str
    host: str
    registrable: str   # e.g. secure-login.top for paypal.com.secure-login.top
    subdomain: str
    suffix: str
    path: str          # path + query, lowercase
    signals: list[Signal] = field(default_factory=list)

    @property
    def label(self) -> str:
        """The registrable domain without its public suffix: secure-login."""
        return self.registrable[: -len(self.suffix) - 1] if self.suffix and self.registrable.endswith('.' + self.suffix) else self.registrable


def fold(text: str) -> str:
    """Lowercase ASCII fold so 'Garanti BBVA', 'GARANTİ' and 'garanti' compare equal."""
    text = text.replace('İ', 'i').replace('ı', 'i')
    return unicodedata.normalize('NFKD', text).encode('ascii', 'ignore').decode().lower()


URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"'\]\)]+|(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,18}\b(?:/[^\s<>"']*)?""", re.I)
#: Country endings accepted without http:// in front. The others are too often Turkish words after a missing space ("geldi.de").
BARE_COUNTRIES = frozenset('tr io me co ru cn tk ml ga cf gq cc tv ai gg vc ws pw su'.split())
FILE_ENDINGS = frozenset({'zip', 'mov'})


def _is_link(found: str) -> bool:
    if found.lower().startswith(('http://', 'https://', 'www.')):
        return True
    host, slash, _ = found.partition('/')
    ending = host.rpartition('.')[2]
    if ending != ending.lower() and host != host.upper():
        return False   # "geldi.Son" is a sentence without a space
    suffix = parse(found).suffix
    return bool(suffix) and ending.lower() not in FILE_ENDINGS and (len(ending) > 2 or ending.lower() in BARE_COUNTRIES or bool(slash))


@lru_cache(maxsize=4096)
def parse(url: str) -> Target:
    raw = url.strip()
    if '://' not in raw:
        raw = 'https://' + raw
    parts = urlsplit(raw)
    host = (parts.hostname or '').rstrip('.').lower()
    try:
        host_ascii = host.encode('idna').decode('ascii')
    except UnicodeError:
        host_ascii = host
    ex = _extract(host_ascii)
    registrable = ex.top_domain_under_public_suffix or host_ascii
    path = (parts.path or '/') + ('?' + parts.query if parts.query else '')
    return Target(url=raw, host=host_ascii, registrable=registrable, subdomain=ex.subdomain, suffix=ex.suffix, path=path.lower())


def extract_urls(text: str) -> list[str]:
    seen: dict[str, None] = {}
    for m in URL_RE.finditer(text or ''):
        u = m.group(0).rstrip('.,;:!?')
        if _is_link(u):
            seen.setdefault(u, None)
    return list(seen)[:50]
