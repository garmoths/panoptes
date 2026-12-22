# Panoptes tarayıcı eklentisi

Açık sayfayı ya da sağ tıkladığın linki kontrol eder. **Sürekli izleme yoktur:** eklenti yalnızca düğmesine bastığında ya da sağ tık menüsünü kullandığında bir adrese bakar.

## Ne gönderilir?

- Yalnızca adresin alan adı ve yolu. Soru işaretinden sonrası (`?token=…`), `#` sonrası ve kullanıcı bilgisi silinir.
- Bilinen güvenilir siteler (`trusted.json`), yerel ağ adresleri ve tarayıcı sayfaları hiç gönderilmez.
- Gönderilen yer ayarlardaki sunucudur; varsayılan `http://localhost:8000`.

## Kurulum

Önce Panoptes'i çalıştır (`./run.sh`).

- **Chrome / Edge (121+):** `chrome://extensions` → Geliştirici modu → "Paketlenmemiş öğe yükle" → bu klasör.
- **Firefox (140+):** `about:debugging#/runtime/this-firefox` → "Geçici eklenti yükle" → `manifest.json`. Geçici eklenti Firefox kapanınca silinir.

## Geliştirme

`node --test extension/lib.test.js` testleri çalıştırır. Güvenilir liste motordan üretilir: `.venv/bin/python scripts/build_extension_data.py`.

Otomatik uyarı bilerek yok: yanlış alarm oranı 1.000'den fazla meşru sayfada %0,5'in altına inmeden eklenmeyecek ([garmoths/panoptes#17](https://github.com/garmoths/panoptes/issues/17)).
