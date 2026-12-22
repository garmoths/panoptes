"""Open a suspicious page in the guarded browser and read what a visitor would really see.

Almost half of the live phishing pages in our dataset are nearly empty until their script
runs, so the plain HTML fetch sees nothing in them. For links the cheaper signals have not
already settled, the page is opened as a Turkish phone in ``app.discovery.render`` (a throwaway
subprocess: no form submits, downloads, websockets or private addresses) and judged on

* the HTML after its scripts ran, and where the visitor ended up;
* the screenshot: its look (``visual``) and the words in it (OCR), for pages drawn as images.

CAPTCHAs and bot walls are never solved or bypassed; such a page simply stays unread.
"""
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path

from .page_signals import THIRD_PARTY, Page
from .signals import Signal, Target, fold
from .url_signals import brands_in

logger = logging.getLogger(__name__)

#: Rule risk from which the verdict is already "dangerous": no browser needed.
SETTLED = 60
#: A browser costs hundreds of MB of memory: a burst of checks skips it instead of piling up.
_slots = threading.BoundedSemaphore(2)
SLOT_WAIT = 5
#: A login screen is short; a long article that mentions a brand and a password is not one.
MAX_SCREEN_WORDS = 100
#: Endings only verified institutions get; e-Nabız naming e-Devlet on its login screen is not an imitation.
RESTRICTED = ('.gov.tr', '.edu.tr', '.bel.tr', '.pol.tr', '.tsk.tr', '.k12.tr', '.gov', '.mil', '.edu')

#: Words that ask the visitor for something secret, as they appear on screen.
ASKS = re.compile(r'\b(password|passcode|sifre\w*|parola\w*|t\.?c\.? kimlik|kart numara\w*|card number|cvv|cvc|sign ?in|log ?in'
                  r'|giris yap|pin code|recovery phrase|seed phrase|connect wallet)\b')


@dataclass
class Rendered:
    url: str = ''
    html: str = ''
    shot: bytes | None = None
    text: str = ''      # words read from the screenshot


def render(url: str, profile: str = 'mobile_tr', *, mode: str = '', timeout: int = 45) -> Rendered | None:
    """Final URL, rendered HTML and a viewport PNG; None when the page did not open."""
    token = uuid.uuid4().hex   # the renderer accepts only a 32-character alphanumeric identity
    with tempfile.TemporaryDirectory(prefix='panoptes-shot-') as tmp:
        try:
            process = subprocess.run([sys.executable, '-m', 'app.discovery.render', url, token, '[]', profile, mode],
                                     capture_output=True, text=True, timeout=timeout,
                                     env={**os.environ, 'CRAWLER_DATA_DIR': tmp})
            result = json.loads(process.stdout or '{}') if process.returncode == 0 else {}
        except (subprocess.TimeoutExpired, ValueError, OSError):
            return None
        if not result:
            return None
        path = Path(tmp) / f'{token}.png'
        shot = path.read_bytes() if result.get('screenshot') and path.exists() else None
        return Rendered(result.get('url', url), result.get('html', ''), shot)


def _words(shot: bytes | None) -> str:
    from . import extract
    if not shot or not extract.ocr_ready():
        return ''
    try:
        return extract.read_text(extract.open_image(shot))
    except Exception:
        logger.debug('Screenshot OCR failed', exc_info=True)
        return ''


def live_browser(url: str) -> Rendered | None:
    """What a phone visitor sees at ``url``; None when switched off, busy or unreachable."""
    from app.config import get_settings
    if not get_settings().visual_screenshots or not _slots.acquire(timeout=SLOT_WAIT):
        return None
    try:
        seen = render(url, mode='user_check', timeout=20)
        if seen is not None:
            seen.text = _words(seen.shot)
        return seen
    finally:
        _slots.release()


def screen_signals(t: Target, page: Page | None, text: str) -> list[Signal]:
    """A brand and a request for secrets visible on screen but absent from the page's own brand names."""
    seen = fold(text)
    if t.host.endswith(RESTRICTED) or len(seen.split()) > MAX_SCREEN_WORDS or not ASKS.search(seen):
        return []
    brands = brands_in(THIRD_PARTY.sub(' ', seen), strict=True)
    if any(t.registrable in b.domains for b in brands):
        return []   # the brand itself ("Garanti BBVA" also reads as BBVA)
    # A wall of partner or "sign in with" logos names many brands; a copy of a login page names one.
    if not brands or len(brands) > 2 or (page is not None and page.brands):
        return []
    return [Signal('brand_on_screen', 20, f'Ekranda {brands[0].name} adıyla bilgi isteniyor ama site {brands[0].name} kurumuna ait değil.')]
