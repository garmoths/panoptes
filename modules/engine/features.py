"""Numeric features for the learned model (issue #8).

The same function runs on a live check and on a stored dataset sample, so the model
sees exactly what it was trained on. Every feature has a Turkish label: the model's
explanation names features, never opaque indices.

Groups:

* **URL**: lengths, subdomain depth, digit/hyphen share, character entropy, IP host,
  suspicious TLD, how many phishing words the URL carries.
* **Page**: forms, password and card fields, where forms post (another site, a .php
  drop, Telegram), share of external resources and links, scripts, iframes, text
  length, whether the title names the site it is on.
* **Infrastructure**: domain age (days, -1 when unknown), cross-site redirect.
* **Rules**: one 0/1 feature per rule signal (``sig:<code>``), so the model learns on
  top of the rules rather than instead of them.
"""
import math
import re
from collections import Counter
from datetime import UTC, datetime

from bs4 import BeautifulSoup

from .page_signals import Page
from .signals import Signal, Target, fold, parse
from .url_signals import SUSPICIOUS_TLDS

UNKNOWN = -1.0
URL_WORDS = re.compile(r'login|signin|verify|verif|secure|account|update|confirm|wallet|bank|payment|support|unlock|recover'
                       r'|giris|dogrula|onay|hesap|guncelle|odeme|kargo|ceza|iade|destek|sifre|musteri', re.I)
CARD = re.compile(r'card|kart|cvv|cvc|cc-?(number|exp)|expir|son kullanma|ccnum', re.I)

LABELS: dict[str, str] = {
    'url_length': 'adresin uzunluğu',
    'host_length': 'alan adının uzunluğu',
    'path_length': 'yolun uzunluğu',
    'subdomain_depth': 'alt alan adı derinliği',
    'host_digit_share': 'alan adındaki rakam oranı',
    'host_hyphens': 'alan adındaki tire sayısı',
    'host_entropy': 'alan adının rastgeleliği',
    'ip_host': 'alan adı yerine IP adresi',
    'suspicious_tld': 'oltalamada sık görülen uzantı',
    'url_words': 'adresteki oltalama kelimeleri',
    'forms': 'form sayısı',
    'inputs': 'giriş alanı sayısı',
    'password_fields': 'şifre alanı',
    'card_fields': 'kart bilgisi alanı',
    'form_offsite': 'formun başka siteye gönderilmesi',
    'form_php': 'formun bir .php dosyasına gönderilmesi',
    'form_telegram': 'verinin Telegram\'a gönderilmesi',
    'external_resources': 'dış kaynak oranı',
    'external_links': 'başka sitelere giden bağlantı oranı',
    'empty_links': 'boş (#) bağlantı oranı',
    'scripts': 'script sayısı',
    'iframes': 'iframe sayısı',
    'text_length': 'sayfadaki metin miktarı',
    'title_names_site': 'başlığın sitenin adını içermesi',
    'page_missing': 'sayfanın açılmaması',
    'domain_age_days': 'alan adının yaşı (gün)',
    'cross_site_redirect': 'başka siteye yönlendirme',
}


def label(name: str) -> str:
    if name.startswith('sig:'):
        return f'“{name[4:]}” kuralı'
    return LABELS.get(name, name)


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def _url(t: Target) -> dict[str, float]:
    host = t.host
    label_part = t.registrable.split('.')[0] if t.registrable else host
    return {
        'url_length': float(len(t.url)),
        'host_length': float(len(host)),
        'path_length': float(len(t.path)),
        'subdomain_depth': float(len([p for p in t.subdomain.split('.') if p])),
        'host_digit_share': sum(c.isdigit() for c in host) / max(len(host), 1),
        'host_hyphens': float(host.count('-')),
        'host_entropy': round(entropy(label_part), 3),
        'ip_host': float(bool(re.fullmatch(r'[\d.]+', host))),
        'suspicious_tld': float(t.suffix.split('.')[-1] in SUSPICIOUS_TLDS),
        'url_words': float(len(URL_WORDS.findall(fold(t.url)))),
    }


def _registrable(href: str) -> str:
    try:
        return parse(href).registrable
    except Exception:
        return ''


def _page(t: Target, page: Page | None) -> dict[str, float]:
    if page is None or not page.html:
        return {'page_missing': 1.0}
    soup = BeautifulSoup(page.html[:1_000_000], 'html.parser')
    forms = soup.find_all('form')
    fields = [i for i in soup.find_all(['input', 'select', 'textarea'])
              if str(i.get('type') or '').lower() not in ('hidden', 'submit', 'button', 'checkbox', 'radio')]

    def described(tag) -> str:
        return ' '.join(str(tag.get(a) or '') for a in ('name', 'id', 'placeholder', 'autocomplete', 'aria-label'))
    actions = [str(f.get('action') or '').strip() for f in forms]
    offsite = [a for a in actions if a.startswith(('http://', 'https://', '//')) and _registrable(a if '://' in a else 'https:' + a) != t.registrable]
    refs = [str(x.get('src') or '') for x in soup.find_all(['script', 'img', 'iframe'])] + \
           [str(x.get('href') or '') for x in soup.find_all('link')]
    refs = [r for r in refs if r]
    external = [r for r in refs if r.startswith(('http://', 'https://', '//'))
                and _registrable(r if '://' in r else 'https:' + r) != t.registrable]
    links = [str(a.get('href') or '').strip() for a in soup.find_all('a')]
    out_links = [h for h in links if h.startswith(('http://', 'https://')) and _registrable(h) != t.registrable]
    empty = [h for h in links if h in ('', '#') or h.lower().startswith('javascript:')]
    text = soup.get_text(' ', strip=True)
    title = fold(page.title or (soup.title.string if soup.title and soup.title.string else ''))
    name = t.label.replace('-', '')
    return {
        'page_missing': 0.0,
        'forms': float(len(forms)),
        'inputs': float(len(fields)),
        'password_fields': float(sum(str(i.get('type') or '').lower() == 'password' for i in fields)),
        'card_fields': float(sum(bool(CARD.search(described(i))) for i in fields)),
        'form_offsite': float(bool(offsite)),
        'form_php': float(any(re.search(r'\.php(\?|$)', a, re.I) for a in actions)),
        'form_telegram': float('api.telegram.org' in page.html),
        'external_resources': round(len(external) / len(refs), 3) if refs else 0.0,
        'external_links': round(len(out_links) / len(links), 3) if links else 0.0,
        'empty_links': round(len(empty) / len(links), 3) if links else 0.0,
        'scripts': float(len(soup.find_all('script'))),
        'iframes': float(len(soup.find_all('iframe'))),
        'text_length': round(math.log1p(len(text)), 3),
        'title_names_site': float(bool(name) and len(name) >= 3 and name in title.replace(' ', '').replace('-', '')),
    }


def extract(t: Target, page: Page | None, signals: list[Signal], *, created: datetime | None = None,
            redirected: bool = False, now: datetime | None = None) -> dict[str, float]:
    """Features of one check: the final target, the page judged, the rule signals and the domain's age."""
    out = _url(t) | _page(t, page)
    if created is not None:
        when = created if created.tzinfo else created.replace(tzinfo=UTC)
        out['domain_age_days'] = float(max(((now or datetime.now(UTC)) - when).days, 0))
    else:
        out['domain_age_days'] = UNKNOWN
    out['cross_site_redirect'] = float(redirected)
    for s in signals:
        if s.code != 'ml_model':
            out['sig:' + s.code] = 1.0
    return out
