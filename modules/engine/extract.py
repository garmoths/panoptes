"""Turn a file into text the engine can judge: a QR code, a screenshot or a saved e-mail.

The caller shows the text before checking it, because OCR can confuse l/1 or o/0 and the user
knows what the message said. Files are handled in memory and never written to disk.

OCR uses Tesseract through ``tesserocr`` with two small models (``python -m app.cli ocr-models``,
9 MB). Without the package or the models QR codes still work and screenshots get a clear error.
"""
import hashlib
import io
import logging
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, ImageOps, ImageStat

from app.config import DATA_DIR

from .sender import looks_like_email, parse_email

logger = logging.getLogger(__name__)

MAX_BYTES = 8_000_000
#: Checked from the header, before a single pixel is decoded (decompression bombs).
MAX_PIXELS = 25_000_000
#: Same limit as the text box, so what is extracted can always be checked.
MAX_TEXT = 20_000
IMAGE_FORMATS = ('PNG', 'JPEG', 'WEBP')
OCR_TIMEOUT_MS = 15_000
LINE_HEIGHT = 32

MODEL_DIR = DATA_DIR / 'engine' / 'ocr'
MODEL_URL = 'https://github.com/tesseract-ocr/tessdata_fast/raw/4.1.0/{}.traineddata'
#: Turkish reads the message; English re-reads the address lines, where Turkish takes '/' for 'j' and '=' for '-'.
MODELS = {
    'tur': '7393381111e1152420fc4092cb44eef4237580d21b92bf30d7d221aad192c6b7',
    'eng': '7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2',
}

#: OCR is CPU-bound: a burst of uploads queues here instead of starving the API.
_ocr_slots = threading.Semaphore(2)


class Unreadable(ValueError):
    """The file cannot be turned into text; the message is shown to the user."""


@dataclass
class Extracted:
    text: str
    source: str            # qr | image | email
    truncated: bool = False


def _limited(text: str, source: str) -> Extracted:
    text = text.strip()
    return Extracted(text[:MAX_TEXT], source, len(text) > MAX_TEXT)


def open_image(data: bytes) -> Image.Image:
    try:
        img = Image.open(io.BytesIO(data), formats=IMAGE_FORMATS)
        if img.width * img.height > MAX_PIXELS:
            raise Unreadable('Görüntü çok büyük. Yalnızca mesajın olduğu kısmı kırpıp yeniden dene.')
        img.load()
        return ImageOps.exif_transpose(img).convert('RGB')
    except Unreadable:
        raise
    except Exception as exc:
        raise Unreadable('Görüntü açılamadı. PNG, JPEG, WebP ya da .eml dosyası yükle.') from exc


def read_qr(img: Image.Image) -> list[str]:
    import zxingcpp
    found = zxingcpp.read_barcodes(img, formats=zxingcpp.BarcodeFormats(zxingcpp.BarcodeFormat.QRCode))
    return list(dict.fromkeys(b.text.strip() for b in found if b.text.strip()))


def ocr_ready() -> bool:
    try:
        import tesserocr  # noqa: F401
    except ImportError:
        return False
    return all((MODEL_DIR / f'{lang}.traineddata').is_file() for lang in MODELS)


_ADDRESS = re.compile(r'\w[/:;.]{1,3}/|www\.|[a-z0-9-]{2,}\.[a-zı]{2,}', re.I)
#: 'hitps:/', 'http;//', 'https:/J': the scheme is the most predictable part of the line, so repair it.
_SCHEME = re.compile(r'(?<!\w)h[a-z]{1,2}[tl1]p(s?)\s?[:;]\s?[/lJjI]{1,2}/?(?=[a-z0-9])')


def _tidy_address(line: str) -> str:
    line = _SCHEME.sub(r'http\1://', line)
    return ' '.join(w.replace('ı', 'i').replace('İ', 'i') if _ADDRESS.search(w) else w for w in line.split())


def _prepare(img: Image.Image) -> Image.Image:
    grey = ImageOps.grayscale(img)
    if ImageStat.Stat(grey).mean[0] < 110:   # dark mode: Tesseract expects dark letters on light
        grey = ImageOps.invert(grey)
    if grey.width < 1000:
        scale = min(1600 / grey.width, 4)
        if grey.width * grey.height * scale * scale <= MAX_PIXELS:
            grey = grey.resize((round(grey.width * scale), round(grey.height * scale)), Image.Resampling.LANCZOS)
    return grey


def _is_address_only(line: str) -> bool:
    return len(line.split()) == 1 and bool(_ADDRESS.search(line))


def read_text(img: Image.Image) -> str:
    import tesserocr
    grey = _prepare(img)
    lines: list[str] = []
    with (_ocr_slots, tesserocr.PyTessBaseAPI(path=str(MODEL_DIR), lang='tur') as tur,
          tesserocr.PyTessBaseAPI(path=str(MODEL_DIR), lang='eng', psm=tesserocr.PSM.SINGLE_LINE) as eng):
        tur.SetImage(grey)
        if not tur.Recognize(OCR_TIMEOUT_MS):
            raise Unreadable('Görüntüdeki yazı zamanında okunamadı. Daha küçük bir kısmını kırpıp dene.')
        rereads = 0
        for item in tesserocr.iterate_level(tur.GetIterator(), tesserocr.RIL.TEXTLINE):
            if item.Empty(tesserocr.RIL.TEXTLINE):
                continue
            line = ' '.join(item.GetUTF8Text(tesserocr.RIL.TEXTLINE).split())
            if not line:
                continue
            if _ADDRESS.search(line) and rereads < 40:
                rereads += 1
                line = _merge(line, _reread(eng, grey, item.BoundingBox(tesserocr.RIL.TEXTLINE)))
            lines.append(_tidy_address(line))
    return '\n'.join(lines)


def _reread(eng, grey: Image.Image, box: tuple[int, int, int, int]) -> str:
    """Read one line again at the size the English model reads addresses best (measured, 32 px)."""
    left, top, right, bottom = box
    height = max(1, bottom - top)
    pad = max(3, height // 3)
    crop = grey.crop((max(0, left - pad), max(0, top - pad), min(grey.width, right + pad), min(grey.height, bottom + pad)))
    scale = LINE_HEIGHT / height
    if crop.width * scale > 8000:
        return ''
    crop = crop.resize((max(1, round(crop.width * scale)), max(1, round(crop.height * scale))), Image.Resampling.LANCZOS)
    eng.SetImage(ImageOps.expand(crop, 10, fill=255))
    return ' '.join(eng.GetUTF8Text().split())


def _merge(turkish: str, english: str) -> str:
    """Turkish words from one reading, the address from the other, when both split the line alike."""
    if _is_address_only(turkish):
        return english.replace(' ', '') if english else turkish
    tr, en = turkish.split(), english.split()
    if len(tr) != len(en):
        return turkish
    return ' '.join(e if _ADDRESS.search(t) else t for t, e in zip(tr, en, strict=True))


def from_image(data: bytes) -> Extracted:
    img = open_image(data)
    codes = read_qr(img)
    if codes:
        return _limited('\n'.join(codes), 'qr')
    if not ocr_ready():
        raise Unreadable('Görüntüde QR kod bulunamadı. Bu sunucuda yazı okuma kurulu değil; metni elle yapıştır.')
    text = read_text(img)
    if len(re.sub(r'\W', '', text)) < 4:
        raise Unreadable('Görüntüde okunabilir bir yazı ya da QR kod bulunamadı.')
    return _limited(text, 'image')


def from_file(data: bytes) -> Extracted:
    if not data:
        raise Unreadable('Dosya boş.')
    head = data[:4096]
    if b'\0' not in head and looks_like_email(head.decode('utf-8', 'replace').lstrip('\ufeff')):
        mail = parse_email(data.removeprefix(b'\xef\xbb\xbf'))
        if mail is None:
            raise Unreadable('E-postada gönderen bilgisi bulunamadı.')
        return _limited(mail.as_text(), 'email')
    return from_image(data)


def download_models(directory: Path | None = None) -> Path:
    """Fetch the pinned models (9 MB); a file with another checksum is never installed."""
    from app.outbound import safe_get
    directory = directory or MODEL_DIR
    for lang, digest in MODELS.items():
        path = directory / f'{lang}.traineddata'
        if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == digest:
            continue
        body = safe_get(MODEL_URL.format(lang), timeout=60, max_bytes=10_000_000).content
        if hashlib.sha256(body).hexdigest() != digest:
            raise RuntimeError(f'{lang} OCR modelinin sağlama toplamı tutmuyor; dosya kurulmadı.')
        directory.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix('.tmp')
        tmp.write_bytes(body)
        os.replace(tmp, path)
    return directory
