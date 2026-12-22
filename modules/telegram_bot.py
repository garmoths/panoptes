"""Telegram bot: forward a suspicious message, get the same verdict as the web page.

Off unless ``TELEGRAM_BOT_TOKEN`` is set (from @BotFather). ``./run.sh`` starts it next to the API;
``python -m app.cli telegram-bot`` runs it alone. Long polling, so no public address or webhook is needed.

Privacy: messages and files are read in memory, never stored or logged; the per-user limit keeps
only a hash that expires within a day. The bot answers private chats only, so it never reads groups.
"""
import hashlib
import json
import logging
import re
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from app import runtime_store as store
from app.outbound import safe_get, safe_request

from .engine import Result, analyze, extract

logger = logging.getLogger(__name__)

API = 'https://api.telegram.org'
POLL_SECONDS = 25
PER_MINUTE, PER_DAY = 6, 200
WORKERS = 4

WELCOME = ('Şüpheli bir mesajı bana ilet ya da yapıştır: link, SMS, e-posta, ekran görüntüsü, QR kod veya .eml dosyası.\n\n'
           'Mesajın saklanmaz: yalnızca kontrol sırasında bellekte tutulur, sonra silinir. '
           'İçindeki linkler kontrol için açılır.\n\nSonuçlar bir güvenlik garantisi değildir.')
FAILED = 'Şu an kontrol edemedim. Bu, mesajın güvenli olduğu anlamına gelmez. Biraz sonra yeniden dene, o zamana kadar linke dokunma.'
UNSUPPORTED = 'Bunu okuyamıyorum. Metin, link, ekran görüntüsü, QR kod ya da .eml dosyası gönder.'
TOO_MANY = 'Çok sık gönderdin. Biraz bekleyip yeniden dene.'
TOO_BIG = 'Dosya çok büyük. En fazla 8 MB olabilir.'

HEADLINE = {'danger': '🔴 Bu bir tuzak olabilir', 'suspicious': '🟡 Dikkatli ol',
            'safe': '🟢 Belirgin bir tehdit yok', 'unknown': '⚪ Kesin karar verilemedi'}
ADVICE = {'danger': 'Linke tıklama, bilgi girme.', 'suspicious': 'Emin olmadan bilgi girme; kurumun resmî uygulamasından kontrol et.',
          'safe': 'Yine de bilgi girmeden önce adresi kontrol et.', 'unknown': 'Sayfa açılamadı; güvenli sayma.'}


class TelegramError(RuntimeError):
    """The Bot API refused a call. Never carries the address, which contains the token."""

    def __init__(self, status: int):
        super().__init__(f'Telegram API {status}')
        self.status = status


class Client:
    def __init__(self, token: str):
        self._token = token

    def call(self, method: str, /, *, _wait: float = 15, **params):
        try:
            r = safe_request('POST', f'{API}/bot{self._token}/{method}', json_body=params, timeout=_wait, allow_redirects=False)
        except Exception:
            raise TelegramError(0) from None   # the original error may quote the address
        if r.status_code != 200:
            raise TelegramError(r.status_code)
        return json.loads(r.content)['result']

    def download(self, file_id: str) -> bytes:
        path = self.call('getFile', file_id=file_id)['file_path']
        try:
            r = safe_get(f'{API}/file/bot{self._token}/{path}', timeout=20, max_bytes=extract.MAX_BYTES, allow_redirects=False)
        except Exception:
            raise TelegramError(0) from None
        if r.status_code != 200:
            raise TelegramError(r.status_code)
        return r.content


def defang(text: str) -> str:
    """Telegram turns anything like a domain into a link: 'kotu.com' -> 'kotu[.]com'."""
    text = re.sub(r'\bhttp(s?)://', r'hxxp\1://', text, flags=re.I)
    return re.sub(r'(?<=\w)\.(?=\w*[^\W\d_])', '[.]', text)


def reply_for(result: Result) -> str:
    positive = [s for s in result.signals if s['weight'] > 0]
    # Same rule as the web page: a page we could not see is "unknown", never "safe".
    level = 'unknown' if result.level == 'safe' and result.reachable is False else result.level
    reasons = [s['reason'] for s in positive[:3]]
    if result.listed_in:
        reasons = [f'Oltalama listelerinde kayıtlı: {", ".join(result.listed_in)}.', *reasons][:3]
    lines = [HEADLINE[level], f'Risk: {result.risk}/100']
    if result.target:
        lines.append(f'Adres: {result.target}')
    if result.blocked and level == 'unknown':
        lines.append('Site bot korumasıyla bizi içeri almadı. Sayfa sende açıksa ekran görüntüsünü gönder.')
    if reasons:
        lines += ['', *(f'• {r}' for r in reasons)]
    return defang('\n'.join([*lines, '', ADVICE[level]]))


def message_text(message: dict) -> str:
    """The words plus the addresses hidden behind them ("buraya tıkla")."""
    text = message.get('text') or message.get('caption') or ''
    entities = message.get('entities') or message.get('caption_entities') or []
    hidden = [e['url'] for e in entities if e.get('type') == 'text_link' and e.get('url') and e['url'] not in text]
    return '\n'.join([text, *hidden]).strip()


def attachment(message: dict) -> dict | None:
    if message.get('photo'):
        return max(message['photo'], key=lambda p: p.get('width', 0) * p.get('height', 0))
    document = message.get('document')
    if document and (str(document.get('mime_type', '')).startswith(('image/', 'message/rfc822'))
                     or str(document.get('file_name', '')).lower().endswith('.eml')):
        return document
    return None


def allowed(user_id: int) -> bool:
    who = hashlib.sha256(f'telegram|{user_id}'.encode()).hexdigest()
    return (store.increment('telegram:minute:' + who, ttl=60, limit=PER_MINUTE)[1]
            and store.increment('telegram:day:' + who, ttl=86400, limit=PER_DAY)[1])


def answer(message: dict, client: Client, judge: Callable[[str], Result] = analyze) -> str:
    text = message_text(message)
    if text.split('@')[0].split(' ')[0] in ('/start', '/help'):
        return WELCOME
    if not allowed(message['chat']['id']):
        return TOO_MANY
    file = attachment(message)
    if file is None and not text:
        return UNSUPPORTED
    try:
        if file is not None:
            if file.get('file_size', 0) > extract.MAX_BYTES:
                return TOO_BIG
            read = extract.from_file(client.download(file['file_id'])).text
            text = f'{read}\n{text}'.strip()
        return reply_for(judge(text[:extract.MAX_TEXT]))
    except extract.Unreadable as exc:
        return str(exc)
    except Exception as exc:
        logger.warning('Telegram check failed: %s', type(exc).__name__)   # never the message itself
        return FAILED


def handle(update: dict, client: Client, judge: Callable[[str], Result] = analyze) -> None:
    message = update.get('message') or {}
    chat = message.get('chat') or {}
    if chat.get('type') != 'private':
        return
    try:
        client.call('sendChatAction', chat_id=chat['id'], action='typing')
    except TelegramError:
        logger.debug('Typing indicator failed')
    try:
        client.call('sendMessage', chat_id=chat['id'], text=answer(message, client, judge),
                    reply_parameters={'message_id': message['message_id'], 'allow_sending_without_reply': True},
                    link_preview_options={'is_disabled': True})
    except TelegramError as exc:
        logger.warning('Telegram reply failed: %s', exc.status)


def run(token: str, stop: threading.Event | None = None, client: Client | None = None) -> None:
    """Poll until stopped. Problems are waited out: this process must not take the API down with it."""
    stop, client = stop or threading.Event(), client or Client(token)
    offset, pause = 0, 1
    logger.info('Telegram bot is listening')
    with ThreadPoolExecutor(WORKERS) as pool:
        while not stop.is_set():
            try:
                updates = client.call('getUpdates', _wait=POLL_SECONDS + 10, timeout=POLL_SECONDS, offset=offset, limit=20,
                                      allowed_updates=['message'])
                pause = 1
            except TelegramError as exc:
                if exc.status in (401, 404):
                    logger.error('Telegram token is not valid; check TELEGRAM_BOT_TOKEN')
                    pause = 600
                elif exc.status == 409:
                    logger.error('Another copy of this bot is already running')
                    pause = 60
                stop.wait(pause)
                pause = min(pause * 2, 600)
                continue
            for update in updates:
                offset = update['update_id'] + 1
                pool.submit(handle, update, client)
