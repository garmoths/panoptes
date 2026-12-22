"""Reading QR codes and screenshots (issue #15)."""
import hashlib
import io
import struct
import tempfile
import zlib

import pytest
import zxingcpp
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFont

from app.main import app
from modules.engine import extract

URL = '/api/v2/check/extract'


def encode(img, fmt='PNG', **kw):
    buf = io.BytesIO()
    img.save(buf, fmt, **kw)
    return buf.getvalue()


def qr(text, size=300):
    code = Image.fromarray(zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode).to_image(scale=4))
    return code.convert('RGB').resize((size, size), Image.Resampling.NEAREST)


@pytest.fixture
def no_ocr(monkeypatch, tmp_path):
    monkeypatch.setattr(extract, 'MODEL_DIR', tmp_path)


def test_qr_codes_are_read_in_twenty_shapes():
    """The issue asks for 95%; sizes, rotations, inversion and JPEG noise."""
    link = 'https://ptt-kargo-tr.xyz/a?id=48213'
    good = 0
    for size in (120, 200, 300, 600, 900):
        for change in ('plain', 'rotated', 'inverted', 'jpeg'):
            canvas = Image.new('RGB', (size * 2, size * 2), 'white')
            canvas.paste(qr(link, size), (size // 2, size // 2))
            if change == 'rotated':
                canvas = canvas.rotate(17, fillcolor='white')
            if change == 'inverted':
                canvas = Image.eval(canvas, lambda v: 255 - v)
            data = encode(canvas, 'JPEG', quality=40) if change == 'jpeg' else encode(canvas)
            good += extract.from_image(data).text == link
    assert good >= 19


def test_endpoint_reads_a_qr_code_without_judging_it():
    r = TestClient(app).post(URL, content=encode(qr('https://garanti-x.top/giris')))
    assert r.status_code == 200
    assert r.json() == {'text': 'https://garanti-x.top/giris', 'source': 'qr', 'truncated': False}


def test_upload_never_touches_the_disk(monkeypatch):
    def forbidden(*_a, **_kw):
        raise AssertionError('an upload was written to a temporary file')
    for name in ('SpooledTemporaryFile', 'NamedTemporaryFile', 'TemporaryFile', 'mkstemp'):
        monkeypatch.setattr(tempfile, name, forbidden)
    noise = Image.effect_noise((1400, 1400), 90).convert('RGB')
    noise.paste(qr('https://a.top/x', 500), (100, 100))
    data = encode(noise)
    assert len(data) > 1_500_000
    assert TestClient(app).post(URL, content=data).json()['text'] == 'https://a.top/x'


def test_too_many_bytes_are_refused():
    assert TestClient(app).post(URL, content=b'x' * (extract.MAX_BYTES + 1)).status_code == 413


def test_a_decompression_bomb_is_refused_from_its_header():
    def chunk(kind, body):
        return struct.pack('>I', len(body)) + kind + body + struct.pack('>I', zlib.crc32(kind + body))
    bomb = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 60000, 60000, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(b'\0' * 1000)) + chunk(b'IEND', b''))
    r = TestClient(app).post(URL, content=bomb)
    assert r.status_code == 422


@pytest.mark.parametrize('data', [b'', b'not an image', b'<svg xmlns="http://www.w3.org/2000/svg"/>', encode(Image.new('RGB', (5, 5)), 'GIF'),
                                  encode(Image.new('RGB', (50, 50)))[:60]])
def test_other_files_get_a_clear_error(data):
    r = TestClient(app).post(URL, content=data)
    assert r.status_code == 422 and r.json()


def test_without_ocr_a_screenshot_gets_a_clear_error_and_qr_still_works(no_ocr):
    with pytest.raises(extract.Unreadable, match='yazı okuma kurulu değil'):
        extract.from_image(encode(Image.new('RGB', (300, 300), 'white')))
    assert extract.from_image(encode(qr('https://a.top/x'))).source == 'qr'


def test_address_repairs():
    assert extract._tidy_address('hitps://yurtici-kargo.info/pay') == 'https://yurtici-kargo.info/pay'
    assert extract._tidy_address('http;//islem-ıptal.online/k') == 'http://islem-iptal.online/k'
    assert extract._tidy_address('Kartınız bloke edildi') == 'Kartınız bloke edildi'
    assert extract._merge('için: https://a.comj/b', 'igin: https://a.com/b') == 'için: https://a.com/b'
    assert extract._merge('https://a.comj/b', 'https:// a.com/b') == 'https://a.com/b'


def test_a_model_with_a_wrong_checksum_is_not_installed(monkeypatch, tmp_path):
    from types import SimpleNamespace

    import app.outbound
    monkeypatch.setattr(app.outbound, 'safe_get', lambda *a, **kw: SimpleNamespace(content=b'tampered'))
    with pytest.raises(RuntimeError, match='sağlama'):
        extract.download_models(tmp_path)
    assert list(tmp_path.iterdir()) == []
    monkeypatch.setattr(extract, 'MODELS', {'tur': hashlib.sha256(b'tampered').hexdigest()})
    extract.download_models(tmp_path)
    assert (tmp_path / 'tur.traineddata').read_bytes() == b'tampered'


@pytest.mark.skipif(not extract.ocr_ready(), reason='OCR models not installed (python -m app.cli ocr-models)')
@pytest.mark.parametrize('dark', [False, True])
def test_a_turkish_sms_screenshot_is_read(dark):
    bg, fg = ('#111', 'white') if dark else ('white', 'black')
    img = Image.new('RGB', (1100, 420), bg)
    draw = ImageDraw.Draw(img)
    for i, line in enumerate(('Kargonuz teslim edilemedi.', 'Bilgilerinizi güncelleyin:', 'https://ptt-kargo-tr.xyz/a')):
        draw.text((50, 60 + i * 90), line, font=ImageFont.load_default(46), fill=fg)
    got = extract.from_image(encode(img))
    assert got.source == 'image'
    assert 'teslim edilemedi' in got.text and 'https://ptt-kargo-tr.xyz/a' in got.text
