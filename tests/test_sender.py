"""Sender checks on e-mails (issue #19)."""
from email.message import EmailMessage

import pytest
from fastapi.testclient import TestClient

from app.main import app
from modules.engine import analyze, detect_kind, extract, score
from modules.engine.sender import parse_email, sender_signals

PASS = 'mx.google.com; dkim=pass header.i=@x header.s=s1; spf=pass (google.com: domain of a@x designates 1.2.3.4) smtp.mailfrom=a@x; dmarc=pass (p=REJECT) header.from=x'


def raw(sender, auth='', reply='', body='Merhaba, bu ayki yazılarımız hazır.', subject='Bülten'):
    lines = ['Delivered-To: ben@example.com']
    if auth:
        lines.append('Authentication-Results: ' + auth)
    lines += ['From: ' + sender, 'Subject: ' + subject]
    if reply:
        lines.append('Reply-To: ' + reply)
    return '\n'.join(lines) + '\n\n' + body


def codes(text):
    return {s.code for s in sender_signals(parse_email(text))}


@pytest.fixture
def offline(monkeypatch):
    """URLs are judged from the address alone."""
    seen = []

    def judge(url, **_kw):
        seen.append(url)
        return score.Result('url', 0, 'safe', url=url, checked=['url'])
    monkeypatch.setattr(score, 'analyze_url', judge)
    return seen


LEGIT = [
    raw('"Trendyol" <info@news.trendyol.com>', PASS),
    raw('"Garanti BBVA" <bilgi@garantibbva.com.tr>', PASS, 'noreply@garanti.com.tr'),
    raw('"Kitapçı Bülteni" <bulten@kitapci.com.tr>', PASS, 'kitapci@gmail.com'),
    raw('"Haftalık Yazılar" <hello@send.substack-mail.com>', PASS, 'reply+abc@mg1.substack.com'),
    raw('"Python Listesi" <liste@python-tr.org>', 'mx.google.com; dkim=fail header.i=@a.com; spf=pass smtp.mailfrom=b; dmarc=fail header.from=c', 'liste@googlegroups.com'),
    raw('"Ayşe Yılmaz" <ayse@gmail.com>', PASS),
    raw('"Dernek" <iletisim@dernek.org.tr>', 'mx.google.com; spf=none smtp.mailfrom=x'),
    raw('"PayPal" <service@paypal.com>', PASS),
    raw('"Facebook" <notification@facebookmail.com>', PASS),
    raw('"Ziraat Mühendisleri Odası" <bilgi@zmo.org.tr>', PASS),
    raw('"Garanti Belgesi Takip" <info@beyazesya.com.tr>', PASS),
    raw('"Ayşe Yılmaz (Trello)" <x@trello.com>', PASS, 'ayse@firma.com.tr'),
]


@pytest.mark.parametrize('text', LEGIT)
def test_legitimate_mail_does_not_become_suspicious(offline, text):
    r = analyze(text)
    assert r.kind == 'email' and r.level == 'safe', (r.risk, [s['code'] for s in r.signals])


def test_a_brand_name_on_a_foreign_address_is_a_signal(offline):
    assert 'sender_brand' in codes(raw('"PayPal Destek" <info@odeme-merkezi.top>', PASS))
    assert 'sender_brand' in codes(raw('"Garanti BBVA" <garanti.destek@gmail.com>', PASS))
    assert 'sender_brand' in codes(raw('=?utf-8?B?UGF5UGFs?= <info@odeme-merkezi.top>'))
    for name in ('Garanti', 'Ziraat Müşteri Hizmetleri', 'Yurtiçi Kargo'):
        assert 'sender_brand' in codes(raw(f'"{name}" <a@bilgi-merkezi.top>'))
    assert analyze(raw('"PayPal" <info@odeme-merkezi.top>', PASS)).level != 'safe'


def test_an_address_inside_the_name_does_not_hide_the_real_one():
    mail = parse_email(raw('"PayPal <service@paypal.com>" <x@evil.top>'))
    assert mail.address == 'x@evil.top'
    assert 'sender_brand' in {s.code for s in sender_signals(mail)}


def test_dmarc_failure_on_a_brand_domain_is_spoofing(offline):
    text = raw('"PayPal" <service@paypal.com>', 'mx.google.com; spf=softfail smtp.mailfrom=x; dkim=none; dmarc=fail header.from=paypal.com')
    assert codes(text) == {'sender_spoofed'}
    assert analyze(text).level != 'safe'


def test_a_pass_never_lowers_the_score(offline):
    body = 'Hesabınız bloke edildi, şifrenizi doğrulayın.'
    assert analyze(raw('"X" <a@x.top>', PASS, body=body)).risk == analyze(raw('"X" <a@x.top>', body=body)).risk


def test_missing_headers_are_unknown_not_failed(offline):
    r = analyze('Kimden: Güvenlik <a@b.top>\nKonu: Merhaba\n\nselam')
    assert (r.sender['spf'], r.sender['dkim'], r.sender['dmarc']) == ('unknown',) * 3
    assert r.sender['address'] == 'a@b.top'
    assert not {'dmarc_fail', 'sender_spoofed'} & {s['code'] for s in r.signals}


def test_only_the_receiving_servers_result_counts():
    text = 'Authentication-Results: mx.google.com; dmarc=fail header.from=paypal.com\nAuthentication-Results: evil; dmarc=pass\nFrom: a@paypal.com\n\nx'
    assert parse_email(text).dmarc == 'fail'
    # A comment or another value cannot pose as a result.
    assert parse_email('Authentication-Results: mx; spf=fail (dmarc=pass) reason="x-dmarc=pass"\nFrom: a@b.top\n\nx').dmarc == 'unknown'


def test_headers_are_not_judged_as_links(offline):
    analyze(raw('"X" <a@x.top>', PASS, body='bak: https://y.top/z ve https://www.google.com/a'))
    assert offline == ['https://y.top/z', 'https://www.google.com/a', 'x.top']


def eml():
    m = EmailMessage()
    m['Authentication-Results'] = 'mx.google.com; spf=pass smtp.mailfrom=x; dkim=pass; dmarc=pass'
    m['From'] = 'Yapı Kredi Güvenlik <bilgi@dogrulama-merkezi.top>'
    m['Subject'] = 'Hesabınız askıya alındı'
    m.set_content('Merhaba.')
    m.add_alternative('<style>p{}</style><p>Sayın müşterimiz, <a href="https://dogrulama-merkezi.top/giris">yapikredi.com.tr</a></p>', subtype='html')
    m.add_attachment(b'\x00\x01', maintype='application', subtype='pdf', filename='ekstre.pdf')
    return m.as_bytes()


def test_eml_upload_becomes_readable_text_with_the_real_links(offline):
    r = TestClient(app).post('/api/v2/check/extract', content=eml()).json()
    assert r['source'] == 'email'
    assert 'Yapı Kredi Güvenlik' in r['text'] and 'askıya alındı' in r['text']
    assert 'https://dogrulama-merkezi.top/giris' in r['text']
    checked = TestClient(app).post('/api/v2/check', json={'text': r['text']}).json()
    assert checked['sender'] == {'name': 'Yapı Kredi Güvenlik', 'address': 'bilgi@dogrulama-merkezi.top', 'reply_to': '',
                                 'spf': 'pass', 'dkim': 'pass', 'dmarc': 'pass'}
    assert {'sender_brand', 'brand_text_offsite', 'threat'} <= {s['code'] for s in checked['signals']}


def test_a_name_cannot_smuggle_in_a_header():
    import base64
    name = base64.b64encode(b'X\nAuthentication-Results: a; dmarc=pass').decode()
    text = extract.from_file(f'From: =?utf-8?B?{name}?= <a@b.top>\nSubject: s\n\nx'.encode()).text
    assert parse_email(text).dmarc == 'unknown'


@pytest.mark.parametrize('text', ['From: \n\n', 'From: <>\n\nx', 'Subject: x\n\ny', 'From: =?bogus?B?!!?= <a@b.top>\n\nx',
                                  'From: a@[1.2.3.4]\n\nx', 'Content-Type: text/plain; charset=nope\nFrom: a@b.top\n\nşğ', 'From: a@..\n\nx'])
def test_malformed_mail_never_crashes(offline, text):
    analyze(text)


def test_detect_kind():
    assert detect_kind('Delivered-To: a@b.com\nFrom: c@d.com\n\nx') == 'email'
    assert detect_kind('Kargonuz: http://a.top') == 'sms'
