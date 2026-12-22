"""What the engines teach each other between checks, carried by events.

    a person confirms a phishing page ──> threat.confirmed ──> remember its source code and its mailboxes
    a person takes that back          ──> threat.withdrawn ──> forget them

After one confirmation the next copy of that page is recognised whatever its address, brand or look:
``source_match`` compares its code, and ``known_actor`` recognises the same Telegram bot, Discord
webhook or credential server.

Only human decisions are published. An engine verdict never teaches another engine: one false alarm
would become evidence for the next, and the score would feed on itself.

Events go through the durable outbox (``modules/shared/events.py``) and are handled by the worker, the
only process that writes ``data/engine/learned_threats.json``. Handling an event twice changes nothing.
"""
import hashlib
import json
import logging
import os
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime

from bs4 import BeautifulSoup

from app.config import DATA_DIR

from . import source_match
from .kits import DISCORD_HOOK, TELEGRAM_BOT
from .page_signals import CARD, SECRET
from .signals import Signal, Target, parse
from .source_match import Known
from .url_signals import brand_owned, is_trusted

logger = logging.getLogger(__name__)

CONFIRMED, WITHDRAWN = 'threat.confirmed', 'threat.withdrawn'
LEARNED_FILE = DATA_DIR / 'engine' / 'learned_threats.json'
MAX_LEARNED = 5000      # oldest first out


def _mailboxes(html: str, url: str) -> list[str]:
    """Where the page sends what it collects: bot ids, webhook ids, a foreign form server. All belong to the operator."""
    out = ['tg:' + m for m in TELEGRAM_BOT.findall(html)] + ['discord:' + m for m in DISCORD_HOOK.findall(html)]
    if '<form' in html.lower():
        own = parse(url).registrable
        for form in BeautifulSoup(html[:1_000_000], 'html.parser').find_all('form')[:5]:
            action = str(form.get('action') or '').strip()
            fields = ' '.join(f"{i.get('type')} {i.get('name')} {i.get('id')} {i.get('placeholder')}" for i in form.find_all('input'))
            if not action.startswith(('http://', 'https://', '//')) or not (SECRET.search(fields) or CARD.search(fields)):
                continue
            dest = parse('https:' + action if action.startswith('//') else action)
            # Form services and shared hosts serve honest sites too: only a server of its own is an operator's.
            if dest.registrable != own and '.' in dest.host and not is_trusted(dest) and not _shared(dest):
                out.append('form:' + dest.registrable)
    return list(dict.fromkeys(out))


#: Form backends, payment pages and sign-in services that many honest sites post to.
FORM_SERVICES = frozenset({'formspree.io', 'formsubmit.co', 'getform.io', 'web3forms.com', 'formcarry.com', 'basin.com', 'usebasin.com',
                           'jotform.com', 'typeform.com', 'hsforms.com', 'mailchimp.com', 'list-manage.com',
                           'iyzipay.com', 'iyzico.com', 'paytr.com', 'param.com.tr', 'sipay.com.tr', 'payu.com', 'payu.com.tr', 'shopier.com',
                           'est.com.tr', 'asseco-see.com.tr', 'bkm.com.tr', 'adyen.com', 'checkout.com', 'auth0.com', 'okta.com'})


def _shared(t: Target) -> bool:
    from .brands import SHARED_HOSTS
    return t.registrable in FORM_SERVICES or t.registrable in SHARED_HOSTS or any(t.host.endswith('.' + h) for h in SHARED_HOSTS)


@dataclass
class Learned:
    id: str                          # hash of the confirmed address; the address itself is not kept
    at: str
    sketch: list[int] = field(default_factory=list)
    mailboxes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {'id': self.id, 'at': self.at, 'sketch': ' '.join(f'{h:x}' for h in self.sketch), 'mailboxes': self.mailboxes}

    @classmethod
    def from_dict(cls, d: dict) -> 'Learned':
        return cls(str(d['id']), str(d.get('at', '')), [int(h, 16) for h in str(d.get('sketch', '')).split()],
                   [str(m) for m in d.get('mailboxes', [])])


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec='microseconds')


def threat_id(url: str) -> str:
    t = parse(url)
    return hashlib.sha256(f"{t.host}{t.path.split('?')[0].rstrip('/')}".encode()).hexdigest()[:32]


_loaded: tuple[tuple[int, int] | None, list[Learned]] = (None, [])


def learned() -> list[Learned]:
    global _loaded
    try:
        stat = LEARNED_FILE.stat()
    except OSError:
        return []
    stamp = (stat.st_mtime_ns, stat.st_size)
    if stamp != _loaded[0]:
        try:
            _loaded = (stamp, [Learned.from_dict(d) for d in json.loads(LEARNED_FILE.read_text(encoding='utf-8'))['threats']])
        except (OSError, ValueError, KeyError, TypeError):
            logger.warning('Ignoring unreadable %s', LEARNED_FILE, exc_info=True)
            _loaded = (stamp, [])
    return _loaded[1]


_paused = False


@contextmanager
def paused():
    """Ignore what people confirmed: a confirmed page may be in the held-out half, and would then recognise itself."""
    global _paused
    previous, _paused = _paused, True
    try:
        yield
    finally:
        _paused = previous


def _save(threats: list[Learned]) -> None:
    LEARNED_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = LEARNED_FILE.with_suffix('.tmp')
    tmp.write_text(json.dumps({'threats': [t.to_dict() for t in threats[-MAX_LEARNED:]]}, indent=1) + '\n', encoding='utf-8')
    os.replace(tmp, LEARNED_FILE)


def confirmed(url: str, html: str, page_url: str = '') -> dict:
    """The event's body: hashes and mailbox ids only, taken from the page the person actually looked at."""
    sketch = [] if source_match.is_template(html) else source_match.sketch(html)
    return Learned(threat_id(url), _now(), sketch, _mailboxes(html, page_url or url)).to_dict()


def withdrawn(url: str) -> dict:
    return Learned(threat_id(url), _now()).to_dict()


def _record(event: dict) -> None:
    """The latest decision about an address wins, even when a failed event is delivered late."""
    new = Learned.from_dict(event)
    before = next((t for t in learned() if t.id == new.id), None)
    if before is None or new.at > before.at:
        _save([t for t in learned() if t.id != new.id] + [new])


def on_confirmed(event: dict) -> None:
    _record(event)


def on_withdrawn(event: dict) -> None:
    _record(event)   # an entry with nothing in it: matches no page, and outlives a late confirmation


def known_sources() -> list[Known]:
    """Confirmed pages for ``source_match`` to compare with."""
    return [] if _paused else [Known(t.sketch) for t in learned() if t.sketch]


def actor_signals(t: Target, html: str) -> list[Signal]:
    """The same mailbox as a confirmed phishing page: the same operator."""
    known = set() if _paused else {m for threat in learned() for m in threat.mailboxes}
    if not known or brand_owned(t) or not known & set(_mailboxes(html, t.url)):
        return []
    return [Signal('known_actor', 50, 'Sayfa, girilen bilgileri onaylanmış bir oltalama sitesiyle aynı adrese gönderiyor (aynı dolandırıcı).')]
