"""Signals read from the words of an SMS or e-mail (Turkish and English)."""
import re

from .redirects import destination
from .signals import Signal, fold, parse
from .url_signals import belongs, brands_in, is_trusted

# Each pattern runs on ASCII-folded, lowercase text.
PATTERNS: tuple[tuple[str, float, str, str], ...] = (
    ('urgency', 12, 'Aciliyet baskısı kuruyor.',
     r'\b(acil|hemen|derhal|son gun|24 saat|48 saat|bugun icinde|urgent|immediately|within 24 hours|final notice|son uyari)\b'),
    ('threat', 18, 'Hesabın kapatılacağı, ceza ya da yasal işlem tehdidi var.',
     r'(askiya al|bloke|kapatilacak|kapanacak|iptal edilecek|silinecek|kisitlan|ceza|icra|haciz|yasal islem|suspended|locked|will be closed|deactivat)'),
    ('reward', 14, 'Ödül, hediye ya da para iadesi vaat ediyor.',
     r'(kazandiniz|hediye|odul|bedava|ucretsiz .{0,20}(kazan|hediye)|iade (edilecek|tutari|hakki)|puan(iniz)? (yuklendi|sona)|you (have )?won|refund|gift card|prize)'),
    ('cargo', 18, 'Teslim edilemeyen kargo senaryosu kullanıyor.',
     r'(kargo|gonderi|paket|teslimat|shipment|parcel|package).{0,60}(teslim edilemedi|bekliyor|adres|guncelle|eksik|gumruk|delivery failed|could not be delivered|customs)'),
    ('payment', 12, 'Ödenmemiş borç / fatura / ödeme talebi var.',
     r'(borcunuz|odenmemis|fatura(niz)?|aidat|gecikme|odeme (yapin|bekleniyor|alinamadi)|unpaid|overdue|payment (failed|required))'),
    ('credential_ask', 25, 'Şifre, TC kimlik, kart ya da doğrulama kodu istiyor.',
     r'(sifre(nizi)?|parola|tc kimlik|kimlik no|kart (bilgi|numara)|cvv|dogrulama kodu|sms kodu|tek kullanimlik|password|verification code|card number|ssn)'),
    ('click_to', 10, 'Bir linke tıklayıp işlem yapmaya yönlendiriyor.',
     r'(tiklayin|tiklayiniz|linke|baglantiya|giris yapin|giris yapiniz|dogrulayin|guncelleyin|onaylayin|click (here|the link)|log ?in|verify (your|now)|update your)'),
)


def text_signals(text: str, urls: list[str]) -> list[Signal]:
    t = fold(text)
    s = [Signal(code, w, reason) for code, w, reason, rx in PATTERNS if re.search(rx, t)]
    # A brand named in the message while the link goes elsewhere is the classic smishing shape.
    named = brands_in(t)
    if named and urls:
        for u in map(destination, urls):
            if not is_trusted(parse(u)) and not any(belongs(parse(u), b) for b in named):
                s.append(Signal('brand_text_offsite', 30, f'Mesaj {named[0].name} adına yazılmış ama link {parse(u).registrable} adresine gidiyor.'))
                break
    return s
