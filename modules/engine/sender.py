"""Who really sent an e-mail: the From name against its domain, Reply-To and SPF/DKIM/DMARC.

The receiving server already did the DNS checks and wrote them into ``Authentication-Results``.
Only the topmost one is read: headers below it travelled with the message and can be forged.
A pass proves the domain, not the intent (scammers pass on their own domains), so it never
lowers the score. A missing header is reported as unknown, never as a failure.
"""
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.message import Message
from email.utils import parseaddr

from bs4 import BeautifulSoup

from .brands import Brand
from .signals import Signal, Target, extract_urls, fold, parse
from .url_signals import brand_owned, brands_in, is_trusted

logger = logging.getLogger(__name__)

HEADER_LINE = re.compile(r'^(from|kimden|reply-to|return-path|delivered-to|received|authentication-results|arc-[a-z-]+|'
                         r'dkim-signature|message-id|mime-version|x-[a-z-]+|to|kime|date|tarih|subject|konu)\s*:', re.I)
FREEMAIL = frozenset({
    'gmail.com', 'googlemail.com', 'outlook.com', 'outlook.com.tr', 'hotmail.com', 'hotmail.com.tr', 'live.com', 'msn.com', 'yahoo.com',
    'yahoo.com.tr', 'icloud.com', 'me.com', 'proton.me', 'protonmail.com', 'yandex.com', 'yandex.com.tr', 'yandex.ru', 'mail.ru', 'mail.com',
    'gmx.com', 'gmx.net', 'aol.com', 'mynet.com', 'zoho.com', 'tutanota.com',
})
#: Brand keywords that are also everyday words ("Garanti Belgesi", "Ziraat Odası", "Yurtiçi Turlar"): in a From name
#: they mean the brand only on their own or next to one of BRAND_CONTEXT.
WORDS = frozenset({'garanti', 'ziraat', 'maximum', 'gelirler', 'yurtici'})
BRAND_CONTEXT = re.compile(r'bank|bbva|kart|kargo|mobil|internet|musteri|destek|guvenlik|bildirim|hizmet|bilgilendirme')
_RESULT = {'pass': 'pass', 'bestguesspass': 'pass', 'fail': 'fail', 'hardfail': 'fail', 'softfail': 'fail', 'permerror': 'fail',
           'none': 'none', 'neutral': 'none', 'temperror': 'unknown'}


@dataclass
class Email:
    name: str = ''
    address: str = ''
    reply_to: str = ''
    subject: str = ''
    auth_header: str = ''
    body: str = ''
    spf: str = 'unknown'      # pass | fail | none (sender publishes no record) | unknown (header missing)
    dkim: str = 'unknown'
    dmarc: str = 'unknown'
    urls: list[str] = field(default_factory=list)

    @property
    def domain(self) -> str:
        return self.address.rpartition('@')[2].lower()

    def summary(self) -> dict[str, str]:
        return {'name': self.name, 'address': self.address, 'reply_to': self.reply_to,
                'spf': self.spf, 'dkim': self.dkim, 'dmarc': self.dmarc}

    def as_text(self) -> str:
        """Readable form that ``parse_email`` reads back to the same message."""
        head = [f'From: "{self.name}" <{self.address}>' if self.name else f'From: {self.address}']
        if self.reply_to:
            head.append(f'Reply-To: {self.reply_to}')
        head.append(f'Subject: {self.subject}')
        if self.auth_header:
            head.append(f'Authentication-Results: {self.auth_header}')
        return '\n'.join(head) + '\n\n' + self.body


def looks_like_email(text: str) -> bool:
    return bool(HEADER_LINE.match(text.lstrip()))


def _header(msg: Message, *names: str) -> str:
    for name in names:
        # raw_items: msg.get() replaces unencoded UTF-8 (pasted text) with question marks.
        raw = next((v for k, v in msg.raw_items() if k.lower() == name.lower()), None)
        if raw is None:
            continue
        raw = str(raw).encode('utf-8', 'surrogateescape').decode('utf-8', 'replace')
        try:
            raw = str(make_header(decode_header(raw)))
        except Exception:   # unknown charset or broken encoding
            logger.debug('Undecodable %s header; keeping the raw form', name)
        return ' '.join(raw.split())   # one line, so a decoded name cannot smuggle in another header
    return ''


def _address(msg: Message, *names: str) -> tuple[str, str]:
    raw = _header(msg, *names)
    # The last <...> is the address; '"PayPal <service@paypal.com>" <x@evil.top>' hides it from naive readers.
    m = re.search(r'^(.*)<\s*(?:mailto:)?([^<>\s]+@[^<>\s]+?)\s*>[^<>]*$', raw)
    name, address = m.groups() if m else parseaddr(raw)
    if '@' not in address:
        found = re.search(r'[^\s<>"\[\]():,;]+@[\w.-]+', raw)
        address = found.group(0) if found else ''
    return re.sub(r'["\\]', '', name).strip()[:200], address.strip().rstrip('.')[:320]


def _decode(part: Message) -> str:
    data = part.get_payload(decode=True)
    if not isinstance(data, bytes):
        return ''
    for charset in ('utf-8', part.get_content_charset() or 'latin-1', 'latin-1'):
        try:
            return data.decode(charset)
        except (LookupError, UnicodeDecodeError):
            continue
    return ''


def _html_text(html: str) -> str:
    soup = BeautifulSoup(html, 'html.parser')
    for tag in soup(['script', 'style', 'head', 'title']):
        tag.decompose()
    for a in soup.find_all('a', href=True):
        href = str(a['href']).strip()
        if href.lower().startswith(('http://', 'https://')) and href not in a.get_text():
            a.append(f' {href} ')   # the text of a link says nothing about where it goes
    lines = (' '.join(line.split()) for line in soup.get_text('\n').splitlines())
    return '\n'.join(line for line in lines if line)


def _body(msg: Message) -> str:
    plain, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_filename():
            continue
        if part.get_content_type() == 'text/html':
            html.append(_decode(part))
        elif part.get_content_type() == 'text/plain':
            plain.append(_decode(part))
    # The HTML part is what the reader sees; phishers leave harmless words in the plain one.
    text = '\n'.join(map(_html_text, html)) if any(html) else '\n'.join(plain)
    return text.strip()


def _auth(header: str) -> dict[str, str]:
    header = re.sub(r'\([^()]*\)', ' ', header)
    out = {}
    for method in ('spf', 'dkim', 'dmarc'):
        found = [_RESULT.get(v.lower(), 'unknown') for v in re.findall(rf'(?:^|[\s;]){method}\s*=\s*(\w+)', header, re.I)]
        # Several DKIM signatures are normal; one valid signature is enough.
        out[method] = 'pass' if 'pass' in found else found[0] if found else 'unknown'
    return out


def _by_suspicion(urls: Iterable[str]) -> list[str]:
    """Only the first few links are opened, so links to well-known sites must not use up the places."""
    return sorted(urls, key=lambda u: is_trusted(parse(u)))


def parse_email(raw: str | bytes) -> Email | None:
    """None when the text has no usable From/Kimden header."""
    data = raw.encode('utf-8', 'replace') if isinstance(raw, str) else raw
    msg = message_from_bytes(data.lstrip(), policy=policy.compat32)
    name, address = _address(msg, 'From', 'Kimden')
    if not address:
        return None
    auth_header = _header(msg, 'Authentication-Results')[:2000]
    body = _body(msg)
    return Email(name=name, address=address, reply_to=_address(msg, 'Reply-To')[1], subject=_header(msg, 'Subject', 'Konu')[:500],
                 auth_header=auth_header, body=body, urls=_by_suspicion(extract_urls(body)), **_auth(auth_header))


def _domain(name: str) -> Target:
    return parse('https://' + (re.sub(r'[^\w.-]', '', name) or 'invalid'))


def _named_brands(name: str) -> list[Brand]:
    folded = fold(name)
    found = brands_in(folded, strict=True)
    if len(folded.split()) > 1 and not BRAND_CONTEXT.search(folded):
        found = [b for b in found if not WORDS & set(b.keywords)]
    return [b for b in found if b.name != 'Webmail / cPanel']   # any company may call its own mail that


def _belongs(sender: Target, brand: Brand) -> bool:
    return any(sender.host == d or sender.host.endswith('.' + d) for d in brand.domains)


def sender_signals(mail: Email) -> list[Signal]:
    """The weak signals (reply_to_differs + dmarc_fail) stay below the "suspicious" line together:
    mailing lists and newsletters cause both without any fraud."""
    s: list[Signal] = []
    sender = _domain(mail.domain)
    freemail = sender.registrable in FREEMAIL
    owned = brand_owned(sender) and not freemail
    named = _named_brands(mail.name)
    if named and (freemail or not (owned or is_trusted(sender) or any(_belongs(sender, b) for b in named))):
        s.append(Signal('sender_brand', 24, f'Gönderen adı {named[0].name} diyor ama adres {mail.domain}.'))
    if mail.dmarc == 'fail':
        if owned:
            s.append(Signal('sender_spoofed', 24, f'E-posta {mail.domain} adresinden gelmiş gibi görünüyor ama kimlik doğrulaması (DMARC) başarısız.'))
        else:
            s.append(Signal('dmarc_fail', 7, 'Gönderen adresinin kimlik doğrulaması (DMARC) başarısız.'))
    if mail.reply_to:
        reply = _domain(mail.reply_to.rpartition('@')[2])
        if reply.registrable != sender.registrable and not (brand_owned(reply) and reply.registrable not in FREEMAIL):
            s.append(Signal('reply_to_differs', 4, f'Yanıtlar gönderene değil {reply.host} adresine gidiyor.'))
    return s
