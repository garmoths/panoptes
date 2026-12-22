"""Signals read from the page itself, fetched once through the SSRF-safe client."""
import re
import unicodedata
from dataclasses import dataclass, field

from bs4 import BeautifulSoup, Tag
from rapidfuzz.distance import Levenshtein

from .brands import BRANDS, Brand
from .signals import Signal, Target, fold, parse
from .url_signals import MAIL_SOFTWARE, RESTRICTED, belongs, brands_in, is_trusted, own_mail

CREDENTIAL = re.compile(r'pass|sifre|parola|e-?mail|e-?posta|user|kullanici|login|tc|kimlik|phone|telefon|gsm|otp|sms|pin|dogrulama', re.I)
#: Fields no newsletter or contact form asks for.
SECRET = re.compile(r'pass|sifre|parola|\btc\b|tckn|kimlik|\bssn\b|otp|sms.?kod|verification.?code|dogrulama.?kod|\bpin\b|user.?name|kullanici.?ad|login|account.?(id|no)', re.I)
CARD = re.compile(r'card|kart|cvv|cvc|ccv|expir|son.?kullanma|skt|iban', re.I)
TELEGRAM_EXFIL = re.compile(r'api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks', re.I)
# "Sign in with Google", "Download on the App Store": brand names that legitimate sites show.
THIRD_PARTY = re.compile(r'(sign(?:ed)? ?in|log(?:ged)? ?in|continue|sign(?:ed)? ?up|register(?:ed)?|giris yap|devam et|kayit ol|baglan)\s+(with|using|ile)\s+\w+|\w+\s+ile\s+(giris|devam|baglan)|app ?store|google ?play|get it on|download on|powered by \w+|(share|paylas)\w*\s+\w+', re.I)
LOGIN_TITLE = re.compile(r'(log ?in|sign ?in|giris|oturum|verify|verification|dogrula|access (your )?(account|document)|account|hesab|webmail|secure)', re.I)
CRYPTO_DRAIN = re.compile(r'(seed phrase|recovery phrase|secret phrase|mnemonic|12.word|24.word|private key|connect (your )?wallet|wallet ?connect|claim (your )?airdrop|validate wallet)', re.I)
DOC_LURE = re.compile(r'(shared (a )?(file|document)|view (the )?document|access document|secure document|document is ready|invoice (attached|available)|download (the )?file|onedrive|sharepoint)', re.I)
#: What fake investment sites promise. Two different kinds of promise plus an asset name are needed.
INVEST_ASSET = re.compile(r'\b(crypto\w*|bitcoin|btc|forex|stocks?|shares|kripto\w*|borsa|hisse)\b')
INVEST_PROMISES = tuple(re.compile(p) for p in (
    r'guaranteed (profit|return|income)|daily (profit|return|roi|interest)|\d+(\.\d+)?\s?% (daily|weekly|hourly|roi|profit|return)|garantili (kazanc|getiri)|gunluk (kazanc|getiri|kar)\b|risk.?free',
    r'(investment|trading|mining) (plan|package)s?\b|yatirim (plan|paket)\w*|min(imum)?\.? deposit|(starter|gold|premium|vip) plan\b',
    r'(instant|fast|quick) withdraw\w*|withdraw(al)? (your )?(funds|profit|earnings)|(total|last|latest) (deposit|withdraw\w*)|start (investing|earning|trading) (now|today)',
    r'(active|happy|registered) (investors|traders|users)|copy trad\w+|account manager|referral (bonus|commission|program)'))
#: A field label that asks for a password, misspelt ones included (Passworcl, Passwórd). ``fold`` drops the Polish ł.
PASSWORD_LABEL = re.compile(r'\W*((enter|your|email|e-mail|account|current|confirm|votre|e-posta|mail)\W+)*'
                            r'(passw[o0]\w{2,4}|pass ?code|sifre(niz)?|parola(niz)?|hasl?o|mot de passe|contrasena|passwort|kennwort|senha|jelszo|wachtwoord|heslo)\W*')
JS_REDIRECT = re.compile(r'(window\.)?location(\.href)?\s*=|location\.replace\(|http-equiv=["\']?refresh', re.I)
OBFUSCATION = re.compile(r'eval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)|document\.write\s*\(\s*(?:atob|unescape)', re.I)


#: Unicode styles that only exist to dodge filters: 𝐋𝐨𝐠𝐢𝐧, Ⓛogin, Ｌｏｇｉｎ, ᴸᵒᵍⁱⁿ.
STYLED = ('MATHEMATICAL', 'FULLWIDTH', 'CIRCLED', 'PARENTHESIZED', 'SQUARED', 'NEGATIVE SQUARED', 'NEGATIVE CIRCLED',
          'SUBSCRIPT', 'SUPERSCRIPT', 'MODIFIER LETTER', 'LATIN LETTER SMALL CAPITAL', 'ROMAN NUMERAL')
#: Cyrillic and Greek letters drawn like Latin ones (а е о р с у х і ј ѕ / Α Β Ε Κ Μ Ο Ρ Τ ...).
CONFUSABLE = set('аеорсухіјѕԁӏһԛԝАВЕКМНОРСТХІЈЅԜαβεικμνορτυχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ')


_TO_LATIN = str.maketrans('аеорсуххіјѕԁӏһԛԝАВЕКМНОРСТХІЈЅԜαβεικμνορτυχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ',
                          'aeopcyxxijsdlhqwABEKMHOPCTXIJSWabeikmvoptyxABEZHIKMNOPTYX')


def _latin_lookalike(c: str) -> str:
    """Read a look-alike letter as the Latin letter it imitates (styled letters fold via NFKD)."""
    return c.translate(_TO_LATIN)


def disguised(title: str) -> bool:
    """True when a title hides Latin words behind look-alike characters.

    Ordinary non-ASCII text is fine: Turkish (Giriş, Hesabım), accented Latin, or a title
    written entirely in Cyrillic or Greek. Only styled letters, or Cyrillic/Greek letters
    mixed *inside* a Latin word, count.
    """
    if any(ord(c) > 127 and unicodedata.name(c, '').startswith(STYLED) for c in title):
        return True
    return any(any(c in CONFUSABLE for c in word) and re.search(r'[A-Za-z]', word) for word in re.findall(r'\w+', title))


@dataclass
class Page:
    url: str                # final URL after redirects
    status: int
    html: str
    title: str = ''
    brands: list[Brand] = field(default_factory=list)


def _attr(tag: Tag, name: str) -> str:
    """An HTML attribute as text (class-like attributes come back as lists)."""
    value = tag.get(name)
    return ' '.join(value) if isinstance(value, list) else str(value or '')


def _inputs(soup: Tag) -> list[str]:
    out = []
    for i in soup.find_all(['input', 'select', 'textarea']):
        if (_attr(i, 'type') or '').lower() in ('hidden', 'submit', 'button', 'checkbox', 'radio'):
            continue
        out.append(' '.join(str(_attr(i, a)) for a in ('type', 'name', 'id', 'placeholder', 'autocomplete', 'aria-label')))
    return out


def misspelled_brand(title: str) -> Brand | None:
    """'Mcrosoft Login': a brand one letter off, a trick against filters that look for the exact name."""
    words = [w for w in re.findall(r'[a-z]+', fold(title)) if len(w) >= 6]
    for b in BRANDS:
        for k in b.keywords:
            if len(k) >= 7 and any(w != k and Levenshtein.distance(w, k) == 1 for w in words):
                return b
    return None


def investment_signals(text: str) -> list[Signal]:
    """Fake investment platforms ask for no brand or password at first; their promises give them away."""
    folded = fold(text)
    if INVEST_ASSET.search(folded) and sum(bool(p.search(folded)) for p in INVEST_PROMISES) >= 2:
        return [Signal('investment_lure', 25, 'Sayfa yatırım vaadi kalıpları kullanıyor (garantili/günlük kazanç, yatırım paketleri, anında çekim gibi).')]
    return []


def asks_password_in_plain_text(soup: BeautifulSoup) -> bool:
    """A password asked for in an ordinary text box. Site builders forbid password fields to stop phishing;
    kits built on them ask anyway, and the visitor sees the password while typing it."""
    if soup.find('input', attrs={'type': re.compile('^password$', re.I)}):
        return False
    for form in soup.find_all('form')[:5]:
        boxes = [i for i in form.find_all(['input', 'textarea']) if (_attr(i, 'type') or 'text').lower() in ('text', 'email')]
        labels = [*(str(x) for x in form.find_all(string=True)), *(_attr(i, 'placeholder') or '' for i in boxes)]
        if boxes and any(PASSWORD_LABEL.fullmatch(fold(x.strip())) for x in labels if 0 < len(x.strip()) <= 40):
            return True
    return False


#: How Turkish state sites title themselves. News about a ministry does not start with "T.C.".
OFFICIAL_TITLE = re.compile(r'^\W*t\W{0,2}c\W{1,3}.{3,60}(bakanligi|baskanligi|mudurlugu|idaresi)\b|^\W*(merkezi hekim randevu sistemi|uyap (vatandas|bilisim)|e-?devlet kapisi)')


def official_title_signals(t: Target, page: Page) -> list[Signal]:
    if t.host.endswith(RESTRICTED) or is_trusted(t) or not OFFICIAL_TITLE.search(fold(page.title)):
        return []
    return [Signal('fake_authority', 35, 'Sayfa kendini bir devlet kurumu olarak tanıtıyor ama devlet siteleri .gov.tr ile biter.')]


def page_signals(t: Target, page: Page) -> list[Signal]:
    s: list[Signal] = []
    soup = BeautifulSoup(page.html[:1_000_000], 'html.parser')
    title = soup.title.get_text(' ', strip=True) if soup.title else ''
    page.title = title[:200]
    for tag in soup(['script', 'style', 'noscript']):
        tag.extract()
    text = soup.get_text(' ', strip=True)
    # Brand only counts where a page names *itself*: title, site name, logo, headings, the form.
    logos = ' '.join(f"{_attr(i, 'alt')} {_attr(i, 'src')}" for i in soup.find_all('img')
                     if 'logo' in f"{_attr(i, 'alt')} {_attr(i, 'src')} {_attr(i, 'class')} {_attr(i, 'id')}".lower())
    meta = ' '.join(_attr(m, 'content') for m in soup.find_all('meta') if _attr(m, 'property') in ('og:site_name', 'og:title') or _attr(m, 'name') == 'application-name')
    heads = ' '.join(h.get_text(' ', strip=True) for h in soup.find_all(['h1', 'h2'])[:6])
    forms = ' '.join(f.get_text(' ', strip=True)[:600] for f in soup.find_all('form')[:3])
    def offsite(text: str):
        named = brands_in(THIRD_PARTY.sub(' ', fold(text)))
        if any(belongs(t, b) for b in named):
            return []   # the brand itself ("Garanti BBVA" also reads as BBVA)
        return [b for b in named if not (b.name == MAIL_SOFTWARE and own_mail(t))]
    # The page's own name decides. Otherwise one brand must recur in at least two of logo,
    # headings and form: kits brand the whole page, a partner-logo wall names many once.
    zones = [set(offsite(z)) for z in (logos, heads, forms)]
    recurring = {b for b in set().union(*zones) if sum(b in z for z in zones) >= 2}
    page.brands = offsite(f'{title} {meta}') or (list(recurring) if len(recurring) == 1 else [])
    raw = page.html

    fields = _inputs(soup)
    has_password = bool(soup.find('input', attrs={'type': re.compile('^password$', re.I)}))
    secrets = [f for f in fields if SECRET.search(f)]
    cards = [f for f in fields if CARD.search(f)]
    asks_secrets = has_password or bool(secrets) or bool(cards)

    if page.brands and asks_secrets:
        b = page.brands[0]
        s.append(Signal('brand_login_offsite', 50, f'Sayfa {b.name} gibi görünüp bilgi istiyor ama {b.name} sitesinde değil.'))
    elif page.brands:
        s.append(Signal('brand_on_page', 10, f'Sayfada "{page.brands[0].name}" geçiyor ama site ona ait değil.'))
    if has_password and not page.brands:
        fake = misspelled_brand(title)
        if fake and not belongs(t, fake):
            s.append(Signal('brand_misspelled', 30, f'Başlıkta "{fake.name}" adı bir harf farkla yazılmış ve sayfa şifre istiyor.'))
    if cards:
        s.append(Signal('card_form', 12, 'Sayfa kart numarası / CVV gibi ödeme bilgileri istiyor.'))
    elif has_password and not page.brands:
        s.append(Signal('password_form', 6, 'Sayfada şifre alanı var.'))

    if asks_password_in_plain_text(soup):
        s.append(Signal('plain_password', 28, 'Sayfa şifreyi gizlenmeyen düz bir metin kutusuna yazdırıyor; gerçek giriş sayfaları bunu yapmaz.'))

    # Where the form sends what it collects.
    for form in soup.find_all('form'):
        action = (_attr(form, 'action') or '').strip()
        form_secret = form.find('input', attrs={'type': re.compile('^password$', re.I)}) or any(SECRET.search(f) or CARD.search(f) for f in _inputs(form))
        if action.startswith(('http://', 'https://', '//')) and form_secret:
            dest = parse(action if not action.startswith('//') else 'https:' + action)
            if dest.registrable != t.registrable and not is_trusted(dest):
                s.append(Signal('form_offsite', 25, f'Form girilen bilgileri başka bir siteye ({dest.registrable}) gönderiyor.'))
                break
        if action.lower().endswith(('.php', 'mail.php', 'send.php', 'next.php', 'post.php')) and asks_secrets:
            s.append(Signal('form_php_drop', 8, 'Form bilgileri bir PHP betiğine gönderiyor (oltalama kitlerinde yaygın).'))
            break

    if TELEGRAM_EXFIL.search(raw):
        s.append(Signal('telegram_exfil', 45, 'Sayfa girilen bilgileri Telegram/Discord botuna gönderiyor.'))
    if OBFUSCATION.search(raw):
        s.append(Signal('obfuscated_js', 10, 'Sayfada gizlenmiş JavaScript kodu var.'))

    # Kits copy the real site: most links point back to the brand's own domain.
    if page.brands:
        official = set(page.brands[0].domains)
        hrefs = [_attr(a, 'href') or '' for a in soup.find_all(['a', 'link'])] + [_attr(i, 'src') or '' for i in soup.find_all(['img', 'script'])]
        absolute = [h for h in hrefs if h.startswith(('http://', 'https://', '//'))]
        to_brand = sum(1 for h in absolute if parse(h if not h.startswith('//') else 'https:' + h).registrable in official)
        if len(absolute) >= 4 and to_brand / len(absolute) >= 0.4:
            s.append(Signal('mirrors_brand', 20, f'Sayfadaki bağlantıların çoğu gerçek {page.brands[0].name} sitesine gidiyor (kopya sayfa).'))

    folded_title = fold(title)
    readable = fold(''.join(_latin_lookalike(c) for c in title))
    if disguised(title) and LOGIN_TITLE.search(readable) and re.search(r'[a-z]{3}', readable):
        s.append(Signal('homoglyph_title', 30, 'Başlıkta Latin harflerine benzeyen süslü karakterler var (filtrelerden kaçma hilesi).'))
    elif LOGIN_TITLE.search(folded_title) and page.brands:
        s.append(Signal('brand_login_title', 15, f'Başlık bir {page.brands[0].name} giriş sayfası olduğunu söylüyor.'))
    if CRYPTO_DRAIN.search(text) and (asks_secrets or soup.find('textarea')):
        s.append(Signal('crypto_drain', 30, 'Sayfa cüzdan kurtarma kelimeleri ya da cüzdan bağlantısı istiyor.'))
    s += investment_signals(f'{title} {text}')
    if DOC_LURE.search(fold(f'{title} {text[:2000]}')):
        s.append(Signal('document_lure', 14, 'Sayfa "sizinle bir belge paylaşıldı" senaryosu kullanıyor.'))
    if len(raw) < 6000 and len(text) < 300 and JS_REDIRECT.search(raw):
        s.append(Signal('redirect_stub', 15, 'Sayfa neredeyse boş; ziyaretçiyi hemen başka bir yere yönlendiriyor.'))
    if asks_secrets and len(text) < 600:
        s.append(Signal('bare_login', 8, 'Neredeyse yalnızca bir giriş formundan oluşan sayfa.'))
    if re.search(r'<meta[^>]+robots[^>]+noindex', raw, re.I) and asks_secrets:
        s.append(Signal('hidden_from_search', 6, 'Giriş sayfası arama motorlarından gizlenmiş.'))
    return s
