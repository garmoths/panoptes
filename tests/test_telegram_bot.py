"""Issue #16: the Telegram bot (no network: a fake client stands in for the Bot API)."""
import itertools
import logging
import threading

import pytest

from app import cli
from modules import telegram_bot as bot
from modules.engine import Result, extract

_ids = itertools.count(1000)


class Fake:
    def __init__(self, file=b'', updates=()):
        self.sent, self.calls, self.file, self.updates = [], [], file, list(updates)

    def call(self, method, /, *, _wait=15, **params):
        self.calls.append((method, params))
        if method == 'sendMessage':
            self.sent.append(params['text'])
        if method == 'getUpdates':
            item = self.updates.pop(0)
            if isinstance(item, Exception):
                raise item
            return item() if callable(item) else item

    def download(self, _file_id):
        return self.file


def message(text='', kind='private', **extra):
    return {'message_id': 1, 'chat': {'id': next(_ids), 'type': kind}, **({'text': text} if text else {}), **extra}


def verdict(level='danger', risk=90, **kw):
    kw.setdefault('signals', [{'weight': 45, 'reason': f'Neden {i}'} for i in range(5)])
    return Result('url', risk, level, **kw)


def test_reply_is_short_and_shows_score_and_top_reasons():
    text = bot.reply_for(verdict(target='garanti-giris.top'))
    assert 'Risk: 90/100' in text and text.count('•') == 3


def test_suspicious_addresses_cannot_be_tapped():
    text = bot.reply_for(verdict(target='garanti-giris.top', signals=[{'weight': 5, 'reason': 'Form http://kotu.com/a.php adresine gidiyor.'}]))
    assert 'garanti-giris[.]top' in text and 'hxxp://kotu[.]com/a[.]php' in text
    assert 'garanti-giris.top' not in text and 'http://' not in text
    assert bot.defang('Alan adı 3.5 yıllık. Yeni sayılır.') == 'Alan adı 3.5 yıllık. Yeni sayılır.'


def test_unreachable_and_empty_is_unknown_not_safe():
    assert 'Kesin karar verilemedi' in bot.reply_for(verdict('safe', 0, signals=[], reachable=False))
    assert 'Belirgin bir tehdit yok' in bot.reply_for(verdict('safe', 0, signals=[], reachable=True))


def test_same_engine_and_same_text_as_the_web_page():
    from modules.engine.router import analyze as web_analyze
    seen = []
    assert bot.answer.__defaults__ == (web_analyze,)
    bot.answer(message('https://ornek.com/a'), Fake(), lambda t: seen.append(t) or verdict())
    assert seen == ['https://ornek.com/a']


def test_a_failed_check_is_never_called_safe(caplog):
    def boom(_text):
        raise RuntimeError('gizli mesaj')
    text = bot.answer(message('gizli mesaj'), Fake(), boom)
    assert text == bot.FAILED and 'güvenli olduğu anlamına gelmez' in text
    assert 'gizli mesaj' not in caplog.text


def test_links_hidden_behind_words_are_judged():
    m = message('buraya tıkla', entities=[{'type': 'text_link', 'url': 'https://kotu.top/x'}])
    assert bot.message_text(m) == 'buraya tıkla\nhttps://kotu.top/x'


def test_picture_and_caption_are_read_together(monkeypatch):
    monkeypatch.setattr(extract, 'from_file', lambda data: extract.Extracted('https://kotu.top/' + data.decode(), 'qr'))
    seen = []
    m = message(photo=[{'file_id': 's', 'width': 10, 'height': 10}, {'file_id': 'b', 'width': 90, 'height': 90}], caption='Bu ne?')
    assert bot.attachment(m)['file_id'] == 'b'
    bot.answer(m, Fake(b'qr'), lambda t: seen.append(t) or verdict())
    assert seen == ['https://kotu.top/qr\nBu ne?']


def test_unreadable_large_and_unsupported_files_get_a_clear_answer():
    doc = {'file_id': 'x', 'file_name': 'posta.eml'}
    assert bot.answer(message(document=doc), Fake(b''), None) == 'Dosya boş.'
    assert bot.answer(message(document={**doc, 'file_size': 9_000_000}), Fake(), None) == bot.TOO_BIG
    assert bot.answer(message(document={'file_id': 'x', 'mime_type': 'application/zip'}), Fake(), None) == bot.UNSUPPORTED
    assert bot.answer(message(sticker={}), Fake(), None) == bot.UNSUPPORTED


def test_start_says_nothing_is_stored():
    assert 'saklanmaz' in bot.answer(message('/start'), Fake(), None)


def test_each_user_has_a_limit():
    m = message('merhaba')
    answers = [bot.answer(m, Fake(), lambda _t: verdict()) for _ in range(bot.PER_MINUTE + 1)]
    assert answers[-1] == bot.TOO_MANY and bot.TOO_MANY not in answers[:-1]
    assert bot.answer(message('merhaba'), Fake(), lambda _t: verdict()) != bot.TOO_MANY


def test_groups_are_ignored():
    client = Fake()
    bot.handle({'message': message('x', 'group')}, client)
    bot.handle({'edited_message': {}}, client)
    assert client.calls == []


def test_polling_survives_errors_and_acknowledges_updates():
    stop = threading.Event()
    update = {'update_id': 7, 'message': message('/start')}

    def last():
        stop.set()
        return []
    client = Fake(updates=[bot.TelegramError(0), [update], last])
    stop.wait = lambda _seconds: None
    bot.run('t', stop, client)
    polls = [p for m, p in client.calls if m == 'getUpdates']
    assert polls[-1]['offset'] == 8 and polls[0]['timeout'] == bot.POLL_SECONDS and client.sent == [bot.WELCOME]


@pytest.mark.parametrize('call', [lambda c: c.call('getMe'), lambda c: c.download('f')])
def test_the_token_never_reaches_errors_or_logs(monkeypatch, caplog, call):
    caplog.set_level(logging.DEBUG)

    def fail(_method, url, **_kw):
        raise OSError('cannot open ' + url)
    monkeypatch.setattr(bot, 'safe_request', fail)
    with pytest.raises(bot.TelegramError) as err:
        call(bot.Client('123:GIZLI'))
    assert 'GIZLI' not in repr(err.value) + caplog.text and err.value.__suppress_context__


def test_bot_stays_off_without_a_token(capsys):
    assert cli.main(['telegram-bot']) == 1
    assert 'başlatılmadı' in capsys.readouterr().err
