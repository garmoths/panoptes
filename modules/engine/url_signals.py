"""Signals read from the URL alone: no network."""
import ipaddress
import math
import re
from collections import Counter

from rapidfuzz.distance import Levenshtein

from .brand_links import vouched
from .brands import BRANDS, FREE_NAMES, SHARED_HOSTS, USER_CONTENT_HOSTS, Brand, known_good
from .signals import Signal, Target

SUSPICIOUS_TLDS = frozenset('top xyz tk ml ga cf gq icu cyou click buzz rest monster sbs cfd bond lol zip mov work gdn quest support help'.split())
#: Brand keywords that are also everyday words; they never count in a host on their own.
AMBIGUOUS = frozenset('orange zoom slack ledger exodus kraken fidelity booking apple steam discord telegram target caixa irs aol okx seur interac itau vodafone uphold getir avis'.split())
SHORTENERS = frozenset('bit.ly tinyurl.com t.co goo.gl is.gd cutt.ly rb.gy shorturl.at ow.ly lnkd.in s.id rebrand.ly tiny.cc v.gd t.ly bitly.ws'.split())
LURE_WORDS = ('login', 'signin', 'sign-in', 'verify', 'verification', 'secure', 'account', 'update', 'confirm', 'unlock',
              'suspend', 'billing', 'wallet', 'recover', 'support', 'auth', 'session', 'webscr', 'giris', 'dogrula',
              'guncelle', 'odeme', 'sifre', 'hesap', 'onay', 'iade', 'kargo', 'teslimat', 'ceza', 'borc', 'aidat')
#: Words an attacker strings together in a subdomain of a hijacked or throwaway site: app-service-check-rinnovi.example.art
SERVICE_WORDS = frozenset('app service services check rinnovi rinnovo rinnova renew renewal verify verifica verification support secure '
                          'security update aggiorna login signin account accounts billing konto kunden client clients portal validate '
                          'confirm conferma auth online help alert notice giris dogrula guncelle hesap odeme destek musteri'.split())
#: /Mylogin/45cc037b5fc46a93c: a login path carrying a per-victim token.
TOKEN_PATH = re.compile(r'/[a-z_-]*(?:login|signin|verify|account|auth|secure|giris)[a-z_-]*/[0-9a-f]{16,}(?:[/.?]|$)', re.I)
#: The hosting platform's own pages, which customers cannot claim.
PLATFORM_HOSTS = frozenset({'users.wix.com', 'manage.wix.com', 'support.wix.com'})
#: Names that promise an investment; only counts for a domain under a year old (domain_signals).
FINANCE_NAME = re.compile(r'invest|(?<!live)(?<!wood)stock(?!holm|ing|ist)|forex|crypto|kripto|yatirim|borsa|trading|trader|broker|vest$|kazanc|finans|fonu|coin|cuzdan')
HOMOGLYPHS = str.maketrans({'0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's'})


#: Turkish offices that scams speak for ("MASAK ceza sorgulama", "e-Maliye", TOKİ applications). All of them live under .gov.tr.
STATE = r'e?maliye|hazine|masak|msk|hmb|gib|uyap|mhrs|toki|tcmb|iskur|edevlet|sgk|vergi|eidari|eceza|egm'
OFFICE = r'gov|sorgu|bilgi|form|basvuru|portal|vatandas|kurum|kamu|idar[ei]|bakanlig|randevu|destek|ceza|bildiri'
FAKE_STATE = re.compile(rf'(?:{STATE})\w{{0,4}}(?:{OFFICE})|(?:{OFFICE})\w{{0,4}}(?:{STATE})|gov-?v?tr+(?![a-z])')


def _entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values()) if s else 0.0


def _brand_tokens(text: str) -> list[str]:
    return [t for t in re.split(r'[^a-z0-9]+', text) if t]


#: Endings only verified institutions get; e-Nabız naming e-Devlet on its login screen is not an imitation.
RESTRICTED = ('.gov.tr', '.edu.tr', '.bel.tr', '.pol.tr', '.tsk.tr', '.k12.tr', '.gov', '.mil', '.edu')
#: Mail software under its usual name on a company's own domain (webmail.company.com) is that company's.
MAIL_HOSTS = frozenset({'webmail', 'mail', 'cpanel', 'roundcube', 'zimbra', 'posta', 'eposta'})
MAIL_SOFTWARE = 'Webmail / cPanel'   # the entry in BRANDS


def own_mail(t: Target) -> bool:
    return t.subdomain in MAIL_HOSTS and t.registrable not in SHARED_HOSTS and t.suffix.split('.')[-1] not in SUSPICIOUS_TLDS


def brands_in(text: str, *, strict: bool = False) -> list[Brand]:
    """Brands whose keyword appears as a token, or glued inside a longer token (paypalsecure).

    strict skips keywords that are ordinary words (used for hostnames).
    """
    tokens = _brand_tokens(text)
    joined = ''.join(tokens)
    found = []
    for b in BRANDS:
        for k in b.keywords:
            if strict and k in AMBIGUOUS:
                continue
            # Glued matches only for longer names, so 'steam' does not hit 'mainstream'.
            if k in tokens or (len(k) >= 6 and k in joined):
                found.append(b)
                break
    return found


def is_trusted(t: Target) -> bool:
    return t.registrable in known_good() and t.registrable not in SHARED_HOSTS and t.host not in USER_CONTENT_HOSTS


def belongs(t: Target, b: Brand) -> bool:
    """The site is the brand's own, or a side site the brand itself links to (brand_links.py)."""
    return t.registrable in b.domains or vouched(b.name, t.registrable)


def brand_owned(t: Target) -> bool:
    """The host is one of a brand's own domains (core rule: a brand on its own domain is never abuse).
    Shared hosting never counts: a page on vercel.app is not Vercel's."""
    shared = t.registrable in SHARED_HOSTS or t.host in USER_CONTENT_HOSTS
    return not shared and any(t.registrable in b.domains for b in BRANDS)


def url_signals(t: Target, *, trust: bool = True) -> list[Signal]:
    """URL-only evidence. ``trust=False`` skips the trusted-list shortcut (evaluation of hard negatives)."""
    s: list[Signal] = []
    host_part = t.host.removesuffix(t.registrable).rstrip('.')
    shared = t.registrable in SHARED_HOSTS or t.host in USER_CONTENT_HOSTS

    try:
        ipaddress.ip_address(t.host)
        s.append(Signal('ip_host', 30, 'Adres bir alan adı yerine çıplak IP kullanıyor.'))
        return s
    except ValueError:
        pass

    if trust and is_trusted(t):
        s.append(Signal('trusted_domain', -60, f'{t.registrable} bilinen ve güvenilir bir alan adı.'))
        return s

    # A brand on one of its own domains is the brand itself, trusted list or not (core rule, see brands.py).
    own = brand_owned(t)

    # Brand named in the host but the host is not the brand's.
    host_text = host_part + '.' + (t.label if not shared else '')
    named = [] if own else brands_in(host_text, strict=True)
    in_host = [b for b in named if not belongs(t, b) and not (b.name == MAIL_SOFTWARE and own_mail(t))]
    # A brand that only appears after undoing digit-for-letter swaps (paypa1) is a look-alike.
    disguised = [] if own else [b for b in brands_in(host_text.translate(HOMOGLYPHS), strict=True) if b not in named]
    for b in disguised:
        s.append(Signal('lookalike', 45, f'Alan adı "{b.name}" adını harf yerine rakam koyarak taklit ediyor.'))
    for b in in_host:
        official_labels = {d.split('.')[0] for d in b.domains}
        if t.label in official_labels and not host_part and t.suffix.split('.')[-1] not in SUSPICIOUS_TLDS:
            # amazon.com.au, apple.news: the brand's name on another TLD, often the brand itself.
            s.append(Signal('brand_other_tld', 12, f'"{b.name}" adı, kurumun bilinen alan adlarından farklı bir uzantıda.'))
        else:
            s.append(Signal('brand_in_host', 45, f'Alan adında "{b.name}" geçiyor ama site {b.name} kurumuna ait değil.'))
    if not in_host and not own:
        for b in brands_in(t.path, strict=True):
            s.append(Signal('brand_in_path', 15, f'Adreste "{b.name}" geçiyor ama site {b.name} kurumuna ait değil.'))
            break

    # Look-alike of an official domain: garantibbva-com.top, paypa1.com, ziraatbnk.com.
    if not in_host and not disguised and not own and len(t.label) >= 4:
        raw_label = t.label.replace('-', '')
        folded = raw_label.translate(HOMOGLYPHS)
        swapped = folded.replace('i', 'l')   # robiox, paypai: a capital I reads as l

        def near(official: str) -> bool:
            if raw_label == official:
                return False
            if folded == official:  # paypa1 -> paypal
                return True
            if len(official) >= 5 and swapped == official.replace('i', 'l'):
                return True
            d = Levenshtein.distance(folded, official)
            return (len(official) >= 7 and d == 1) or (len(official) >= 10 and d == 2)

        for b in BRANDS:
            hit = next((d for d in b.domains if near(d.split('.')[0])), None)
            if hit and not belongs(t, b):
                s.append(Signal('lookalike', 45, f'{t.registrable}, {hit} adresine çok benziyor (taklit alan adı).'))
                break

    if not own and t.registrable != 'gov.tr' and not t.host.endswith(RESTRICTED) and not any(vouched(b.name, t.registrable) for b in BRANDS) \
            and FAKE_STATE.search(host_text.replace('.', ' ').replace('-', '')):
        s.append(Signal('fake_authority', 35, 'Adres bir devlet kurumunu çağrıştırıyor ama devlet siteleri .gov.tr ile biter.'))

    if t.host.startswith('xn--') or '.xn--' in t.host:
        s.append(Signal('punycode', 25, 'Alan adı, Latin harflerine benzeyen yabancı karakterler içeriyor (punycode).'))
    if t.suffix.split('.')[-1] in SUSPICIOUS_TLDS:
        s.append(Signal('suspicious_tld', 10, f'.{t.suffix} uzantısı oltalama sitelerinde sık kullanılıyor.'))
    if shared and t.host not in (t.registrable, 'www.' + t.registrable) and t.host not in PLATFORM_HOSTS:
        if t.registrable in FREE_NAMES:
            s.append(Signal('free_name', 22, f'Site, herkesin kimlik göstermeden bir dakikada ad alabildiği {t.registrable} üzerinde; kurumlar bunu kullanmaz.'))
        else:
            s.append(Signal('shared_host', 18, f'Site, herkesin ücretsiz sayfa açabildiği {t.registrable} platformunda.'))
    if t.registrable in SHORTENERS:
        s.append(Signal('shortener', 12, 'Kısaltılmış link; gerçek hedef gizleniyor.'))
    if '@' in t.url.split('://', 1)[-1].split('/', 1)[0]:
        s.append(Signal('at_sign', 25, 'Adreste "@" var; tarayıcı "@" öncesini yok sayar, bu bir gizleme tekniği.'))
    if t.subdomain.count('.') >= 3:
        s.append(Signal('deep_subdomain', 10, 'Çok sayıda alt alan adı var; gerçek alan adı gizlenmeye çalışılıyor olabilir.'))
    if t.label.count('-') >= 2:
        s.append(Signal('hyphenated', 8, 'Alan adında çok sayıda tire var.'))
    # A year is no random number: ders-notlari-2024.
    random_label = max((re.sub(r'(?<!\d)(19|20)\d\d(?!\d)', '', p) for p in [t.label, *t.subdomain.split('.')] if p), key=len, default='')
    if len(random_label) >= 10 and _entropy(random_label) > 3.4 and sum(ch.isdigit() for ch in random_label) >= 2:
        s.append(Signal('random_label', 18, 'Alan adı rastgele üretilmiş gibi görünüyor.'))
    lures = [] if own else [w for w in LURE_WORDS if w in t.host or w in t.path]
    if lures:
        s.append(Signal('lure_words', min(16, 6 * len(lures)), f'Adreste oltalama kelimeleri var: {", ".join(lures[:4])}.'))
    if not own and any(len(SERVICE_WORDS.intersection(part.split('-'))) >= 2 for part in t.subdomain.split('.')):
        s.append(Signal('service_subdomain', 14, 'Alt alan adı, resmî bir servis izlenimi veren kelimelerin dizilmesiyle oluşturulmuş.'))
    if not own and TOKEN_PATH.search(t.path):
        s.append(Signal('token_path', 10, 'Adres, giriş sayfası yolunda kişiye özel bir kod taşıyor.'))
    if any(p in t.path for p in ('/.well-known/', '/wp-content/', '/wp-includes/', '/wp-admin/', '/cgi-bin/')) and \
            any(w in t.path for w in ('login', 'signin', 'verify', 'account', 'secure', 'update', 'auth', '.html', '.php')):
        s.append(Signal('hidden_path', 20, 'Sayfa, ele geçirilmiş sitelerde kullanılan gizli bir dizinde duruyor.'))
    if t.url.startswith('http://'):
        s.append(Signal('no_tls', 6, 'Bağlantı şifrelenmemiş (HTTP).'))
    return s
