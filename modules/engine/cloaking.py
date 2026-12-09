"""Cloaking: kits that show bots a blank or harmless page and victims the real one.

The engine asks for every page twice, in parallel: once as a desktop browser and once
as a Turkish mobile browser (iPhone Safari, ``tr-TR``). When only the mobile view asks
for a password, a card or other secrets, or sends the visitor somewhere else, the page
is cloaking and the mobile view (what a victim sees) is the one that gets judged.

IP-based cloaking (only residential Turkish IPs see the kit) is out of scope on purpose:
it needs residential proxies, which bring cost and legal questions.
"""
import re

from bs4 import BeautifulSoup

from .page_signals import CARD, SECRET, Page
from .signals import Signal, parse
from .url_signals import brand_owned, is_trusted

MOBILE_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) '
                  'Version/18.1 Mobile/15E148 Safari/604.1',
    'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8',
    'Accept-Language': 'tr-TR,tr;q=0.9',
}


def asks_secrets(html: str) -> bool:
    """A password field, or a visible field asking for a card, an ID number, an OTP or a login name."""
    if not html or '<input' not in html.lower():
        return False
    soup = BeautifulSoup(html[:1_000_000], 'html.parser')
    if soup.find('input', attrs={'type': re.compile('^password$', re.I)}):
        return True
    for field in soup.find_all(['input', 'select', 'textarea']):
        kind = str(field.get('type') or '').lower()
        if kind in ('hidden', 'submit', 'button', 'checkbox', 'radio', 'search'):
            continue
        text = ' '.join(str(field.get(a) or '') for a in ('name', 'id', 'placeholder', 'autocomplete', 'aria-label'))
        if SECRET.search(text) or CARD.search(text):
            return True
    return False


def usable(page: Page | None) -> bool:
    return page is not None and 200 <= page.status < 400 and bool(page.html)


def compare(desktop: Page | None, mobile: Page | None) -> Signal | None:
    """The cloaking signal when the mobile view reveals what the desktop view hides."""
    if not usable(mobile):
        return None
    assert mobile is not None
    if brand_owned(parse(mobile.url)):
        # What the victim sees is the brand's own site. Its login page often blocks the desktop bot
        # (eBay answers 403) or builds its form in script (Yahoo): the brand, not a kit hiding.
        # The desktop URL is not checked: kits send bots to the real brand, which is the evidence.
        return None
    if asks_secrets(mobile.html) and not (usable(desktop) and desktop is not None and asks_secrets(desktop.html)):
        return Signal('cloaking', 30, 'Sayfa bota farklı, mobil kullanıcıya farklı içerik gösteriyor: yalnızca telefondan açınca bilgi isteyen bir form çıkıyor.')
    if usable(desktop) and desktop is not None:
        to_mobile, to_desktop = parse(mobile.url), parse(desktop.url)
        if to_mobile.registrable != to_desktop.registrable and not is_trusted(to_mobile):
            return Signal('cloaking', 30, f'Sayfa mobil ziyaretçiyi başka bir siteye ({to_mobile.registrable}) yönlendiriyor; masaüstünde göstermiyor.')
    return None
