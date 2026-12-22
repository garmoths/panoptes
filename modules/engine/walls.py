"""Pages that stand between us and the site: bot challenges, blocks and Cloudflare's phishing warning.

Walls are recognised, never solved or bypassed. Two different things follow from them:

* **Cloudflare's own phishing warning** is evidence. Cloudflare shows it in place of a site that was
  reported and reviewed; in our dataset 17 phishing links and no legitimate one led to it.
* **A challenge or a block** ("Just a moment...", 403) is no evidence at all: far more legitimate
  sites than phishing ones answer us that way. It only means we did not see the page, so its text is
  not judged and a low score must not read as "safe".
"""
import re

from .page_signals import Page
from .signals import Signal

PHISHING_WARNING = re.compile(r'/cdn-cgi/phish-bypass|<title>\s*suspected phishing[^<]{0,20}\|\s*cloudflare', re.I)
CHALLENGE = re.compile(r'_cf_chl_opt|<title>\s*(just a moment|attention required! \| cloudflare)|captcha-delivery\.com|px-captcha'
                       r'|_Incapsula_Resource|awsWafCookieDomainList', re.I)
BLOCKED_STATUS = frozenset({401, 403, 429, 503})
#: A real page may load one of these scripts too; a wall has almost no text of its own.
MAX_WALL_TEXT = 600
_MARKUP = re.compile(r'<(script|style)\b.*?</\1>|<[^>]+>', re.I | re.S)


def is_warning(page: Page | None) -> bool:
    return page is not None and bool(PHISHING_WARNING.search(page.html[:20_000]))


def is_blocked(page: Page | None) -> bool:
    """We reached a server, but it did not show us the page."""
    if page is None:
        return False
    if page.status in BLOCKED_STATUS or is_warning(page):
        return True
    head = page.html[:100_000]
    return bool(CHALLENGE.search(head)) and len(' '.join(_MARKUP.sub(' ', head).split())) < MAX_WALL_TEXT


def wall_signals(*views: Page | None) -> list[Signal]:
    if not any(is_warning(v) for v in views):
        return []
    return [Signal('cloudflare_warning', 60, 'Cloudflare bu siteyi oltalama şüphesiyle engellemiş ve ziyaretçilere uyarı gösteriyor.')]
