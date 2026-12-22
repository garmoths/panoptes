"""An exam for learned models: ordinary honest pages of the kinds public lists of popular sites leave out.

The legitimate half of the dataset is big, well-known sites, so a model can look perfect there and still
frighten the visitors of a village school or a food blog. These pages are written by hand: small shops,
clubs, personal pages on free hosts, plain login pages. ``self_learning`` refuses any model that makes one
of them "suspicious". They are an exam, never training data, and not part of the published accuracy.
"""
from datetime import UTC, datetime, timedelta

from modules.engine import score
from modules.engine.page_signals import Page

_MENU = '<nav><a href="/">Ana sayfa</a><a href="/hakkimizda">Hakkımızda</a><a href="/iletisim">İletişim</a></nav>'
_LOGIN = ('<form action="/oturum" method="post"><label>E-posta</label><input name="email" type="email"><label>Şifre</label>'
          '<input type="password" name="password"><button>Giriş yap</button></form>')


def _text(line: str) -> str:
    return _MENU + ''.join(f'<p>{line} {i}</p>' for i in range(15))


#: (address, title, body, age of the domain in days or None when unknown)
PAGES: tuple[tuple[str, str, str, int | None], ...] = (
    ('https://ahmet-portfolyo.vercel.app/', 'Ahmet | Portfolyo', _text('Projelerim burada'), None),
    ('https://ahmetyilmaz.github.io/', 'Ahmet Yılmaz', _text('Yazılarım'), None),
    ('https://zeynepinmutfagi.blogspot.com/2024/05/mercimek-corbasi.html', "Zeynep'in Mutfağı", _text('Mercimek çorbası tarifi'), None),
    ('https://my-saas-demo.netlify.app/', 'Demo', _text('Try our demo'), None),
    ('https://ders-notlari-2024.web.app/', 'Ders notları', _text('Fizik ders notları'), None),
    ('https://dugun-davetiyesi.pages.dev/', 'Elif & Mert', _text('Düğünümüze bekleriz'), None),
    ('https://koyumuz.weebly.com/', 'Köyümüz', _text('Köyümüzden haberler'), None),
    ('https://www.kucukesnafkirtasiye.com.tr/', 'Küçük Esnaf Kırtasiye', _text('Defter, kalem, silgi'), 2000),
    ('https://www.kucukesnafkirtasiye.com.tr/uye-girisi', 'Üye Girişi', _MENU + _LOGIN, 2000),
    ('https://www.kucukesnafkirtasiye.com.tr/sepet/odeme-bilgileri', 'Sepetim', _text('Kargo ve ödeme seçenekleri'), 2000),
    ('https://berberali.com/', 'Berber Ali', _text('Randevu için arayın'), 200),
    ('https://portal.anadolulisesi.k12.tr/login', 'Öğrenci Portalı', _LOGIN, None),
    ('https://obs.ornekuniversitesi.edu.tr/giris', 'Öğrenci Bilgi Sistemi', _LOGIN, None),
    ('https://ebelediye.ornekilce.bel.tr/', 'e-Belediye', _text('Emlak vergisi ve su faturası işlemleri'), None),
    ('https://app.takvimim.io/login', 'Takvimim giriş', _LOGIN, 900),
    ('https://dernek-ornek.org.tr/bagis', 'Bağış yap', _text('Bağışlarınız için'), 3000),
    ('https://webmail.kobi-firma.com.tr/', 'Webmail', _LOGIN, 1500),
    ('https://nakliyat-istanbul-ankara.com.tr/iletisim', 'Nakliyat', _text('Evden eve nakliyat'), 1200),
    ('https://dr-aysedemir.com/randevu', 'Dr. Ayşe Demir', _text('Randevu ve muayenehane bilgileri'), 700),
    ('https://forum.eskimotorlar.net/viewtopic.php?f=12&t=48211', 'Eski Motorlar Forumu', _text('Karbüratör ayarı'), 5000),
)


def _risk(url: str, page: str, created: datetime | None) -> int:
    _, signals, *_ = score.collect_url(url, fetch=lambda u: Page(u, 200, page), rdap=lambda d: created)
    return score.squash(sum(s.weight for s in signals))


def alarms(threshold: int = 30) -> list[tuple[str, int]]:
    """The exam pages the engine, with whatever models are in use now, calls suspicious or worse."""
    now = datetime.now(UTC)
    out: list[tuple[str, int]] = []
    for url, title, body, age in PAGES:
        page = f'<html><head><title>{title}</title></head><body><h1>{title}</h1>{body}</body></html>'
        risk = _risk(url, page, now - timedelta(days=age) if age else None)
        if risk >= threshold:
            out.append((url, risk))
    return out
