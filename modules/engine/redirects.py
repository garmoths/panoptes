"""Links that hide their destination behind a well-known site.

google.com/url?q=https://fake.top and youtube.com/redirect?q=... show a name everybody trusts and open
something else. Judged by the visible name they were "safe" without a look. These sites write the destination
into the link itself, so it is read from there and judged instead; nothing is fetched for it.
"""
import base64
import binascii
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from .signals import parse

#: Names under which redirect pages carry their destination.
PARAMS = ('url', 'u', 'q', 'to', 'dest', 'destination', 'target', 'adurl', 'uddg', 'redirect', 'redirect_url', 'redirect_uri', 'link', 'goto')
#: Paths of redirect pages. Sharing (sharer.php, intent/tweet) and sign-in (?continue=) pages are left alone:
#: they show a page of the well-known site first.
PATHS = re.compile(r'^/(?:url|redirect|redir(?:/redirect|/general-malware-page)?|l\.php|away(?:\.php)?|aclk|pagead/aclk|linkfilter/?|linkredirect'
                   r'|safety/go|l/?|link|out|goto|ck/a|leaving)/?$', re.I)
#: Hosts whose front page is the redirect.
HOSTS = ('safelinks.protection.outlook.com', 'slack-redir.net', 'out.reddit.com', 'href.li')
AMP = re.compile(r'^/amp/(s/)?(.+)$', re.I)


def _web(value: str) -> str | None:
    value = unquote(value) if re.match(r'https?%3a', value, re.I) else value
    if value.startswith('a1'):   # Bing: base64 behind an "a1" marker
        try:
            value = base64.urlsafe_b64decode(value[2:] + '=' * (-len(value[2:]) % 4)).decode()
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
    if not value.lower().startswith(('http://', 'https://')):
        return None
    try:
        return value if parse(value).suffix else None
    except ValueError:
        return None


def _inside(url: str) -> str | None:
    try:
        parts = urlsplit(url if '://' in url else 'https://' + url)
        t = parse(url)
    except ValueError:
        return None
    amp = AMP.match(parts.path) if t.label == 'google' else None
    if amp:
        return _web(('https://' if amp.group(1) else 'http://') + amp.group(2) + ('?' + parts.query if parts.query else ''))
    if not PATHS.match(parts.path) and not any(t.host == h or t.host.endswith('.' + h) for h in HOSTS):
        return None
    query = {k.lower(): v for k, v in parse_qsl(parts.query)}
    found = next((w for p in PARAMS if (w := _web(query.get(p, '')))), None)
    return found if found and parse(found).registrable != t.registrable else None


def destination(url: str) -> str:
    """Where the link really leads as far as the link itself says; ``url`` when it hides nothing."""
    for _ in range(4):
        inner = _inside(url)
        if inner is None:
            break
        url = inner
    return url
