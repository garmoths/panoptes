---
name: aegis-frontend
description: AegisNexus frontend (frontend-react) tasarım sistemi ve bileşen kaynakları. Bu projede herhangi bir UI ekranı, bileşen, stil, tema veya animasyon yazarken/değiştirirken ÖNCE bunu yükle. Hangi registry'den (Kobra, Aceternity, EasyUI, Rare UI, Amicro, Pin UI) ne alınacağını, neyin "AI slop" sayılıp kullanılmayacağını ve token/tipografi/hareket kurallarını içerir.
---

# AegisNexus frontend

AegisNexus bir güvenlik analiz konsolu: kullanıcı URL tarar, IOC arar, sonuç okur. Arayüz **sakin, yoğun ve okunaklı** olmalı. Gösteriş değil, güven veren bir araç.
Hedef his: Linear / Vercel dashboard / Kobra "quiet by default". Landing page değil.

Proje: `frontend-react/` — React 19, Vite, Tailwind v4, shadcn (`new-york`, `components.json`), `framer-motion`, `lucide-react`. Kullanıcıya görünen metinler **Türkçe kalır**.

## 1. Slop yasakları (bunları ekleme, görürsen kaldır)

- Tam ekran animasyonlu arka planlar: aurora, beams, meteors, shooting stars, vortex, sparkles, shader, grain/noise overlay, büyük radial glow.
- Harf karıştıran / şifre çözen başlıklar (DecryptedText, Encrypted Text, Text Scramble, Glitch, Matrix rain). Başlık düz metindir.
- Neon glow gölgeler (`box-shadow: 0 0 24px <accent>`), gradient border, moving/hover-border-gradient, border-beam.
- Fare takip eden spotlight kartlar, 3D tilt, magnetic button, wobble/glare kart.
- Köşe bracket'ları (`panel-corners`), `// EYEBROW` önekli mono etiketler, sürekli nabız atan (ping) noktalar.
- Her şeyi vurgu rengine boyamak. Vurgu rengi bir ekranda **en fazla 1–2 yerde** (ana aksiyon, aktif sekme).
- Sayfa geçişlerinde y-kaydırmalı fade, kartların sırayla "stagger" ile girmesi, sayı sayaçları (counter roll).
- Gereksiz ikon: her başlığın yanına ikon koyma. İkon bir şey anlatıyorsa kullan.
- Ses efektleri (Kobra Sound, Aceternity Keyboard, Pin UI sound cues) — güvenlik aracında yok.

## 2. Token'lar

Tek kaynak: `src/theme.ts` (inline style'lar) + `src/index.css` `:root` değişkenleri (Tailwind/shadcn). İkisi aynı değerleri taşır; birini değiştirirsen diğerini de değiştir.

- **Nötrler:** zinc tabanlı gri skala. Arka plan `#09090b`, yüzey `#0f0f11` / `#141416`, kenar `#232327`, yumuşak kenar `#1b1b1f`.
- **Metin:** `#ededef` (ana), `#a1a1aa` (ikincil), `#71717a` (soluk). Saf beyaz yok.
- **Ana aksiyon:** `primary` = açık nötr `#ededef`, üstünde koyu metin (`theme.bg`). Ana buton ve seçili durum. Aktif gezinme `bg-muted`, odak halkası `#71717a`. Ekranda renkli "marka" vurgusu yok.
- **Durum renkleri:** success `#4ade80` / warning `#facc15` / danger `#f87171` / info `#60a5fa` — sadece anlam taşıyan yerde (risk skoru, rozet, uyarı, istatistik değeri). Arka plan için %10 alfa, metin için tam renk. Nötr bilgi (toplam sayı vb.) `text` renginde kalır.
- **Radius:** tek aile. Kontroller `8px`, kartlar `12px`. 16px+ kullanma.
- **Kenar:** 1px hairline. Derinlik gerekirse çok hafif gölge; glow yok.
- `theme.ts` renkleri 6 haneli hex kalmalı (kodda `theme.primary + '33'` gibi alfa ekleme var).

## 3. Tipografi

- Tek aile: **Geist** (UI) + **Geist Mono** (URL, hash, IP, IOC değeri, kod). Space Grotesk vb. display font yok.
- Boyutlar: gövde 14px, ikincil 13px, etiket 12px. Sayfa başlığı 20–24px, kart başlığı 14–15px/600.
- Ağırlık: 400 ve 600 (gerekirse 500). 700'ü sadece büyük sayılarda.
- Değişen sayılar `font-variant-numeric: tabular-nums`.
- Büyük harf + geniş letter-spacing sadece küçük tablo başlıklarında (11px, `.06em`), gerisi normal case.

## 4. Düzen

- Sol sabit sidebar (modüller) + içerik + isteğe bağlı sağ panel (canlı olaylar). İçerik max ~1120px.
- Boşluk ölçeği 4'ün katları: 4, 8, 12, 16, 24, 32. Kart içi padding 16–20px.
- Kartları iç içe koyma; bir kart içinde bölümleri `border-top` ile ayır.
- Boş durumlar tasarlanmış olmalı: kısa başlık + bir cümle + (varsa) aksiyon. "Yükleniyor…" yerine Skeleton.
- Mobil (375px): sidebar menüye döner, yatay scroll olmaz, tablolar kart listesine iner ya da kendi içinde kayar.

## 5. Hareket

- Süre 120–200ms, `ease-out`. Spring sadece küçük öğelerde (toggle, popover).
- Hareket bir durumu anlatır: açılma/kapanma, yükleniyor, eklendi/silindi. Dekor için hareket yok.
- Basılı durum: `scale(0.98)` yeterli. Hover: renk/arka plan değişimi, translateY yok.
- `MotionConfig reducedMotion="user"` açık kalır; CSS animasyonları `prefers-reduced-motion` altında kapanır.

## 6. Bileşen seçerken sıra

1. Projede var mı? `src/components/ui/*` (shadcn: button, input, card, badge, tabs, dialog, alert, skeleton, label, separator, textarea). Önce bunları kullan/genişlet.
2. Yoksa shadcn çekirdeği: `npx shadcn@latest add <name>` (table, select, dropdown-menu, tooltip, sheet, sonner, scroll-area…).
3. Hâlâ yoksa harici registry — **sadece `references/catalog.md` içinde "uygun" listesinde olanlar**. Eklerken:
   - Bileşeni bu dosyadaki token'lara çevir (renkleri `var(--…)`/`theme` ile değiştir, glow/gradient'leri sök).
   - Yeni bağımlılık getiriyorsa (`motion`, `@base-ui/react`, `@tabler/icons-react`…) önce mevcut eşdeğerini kullan: `framer-motion` ≈ `motion/react`, ikonlar `lucide-react`.
   - Ücretli/token isteyen bileşen ekleme (Kobra Pro, Aceternity Pro) — kullanıcı açıkça isterse.
4. Katalogda yoksa kendin yaz; bu dosyadaki kurallara göre.

Kurulum komutları ve kütüphane bazında "uygun / kaçın" listesi: **`references/catalog.md`**.

## 7. Bitirmeden önce

- `npm run typecheck && npm run lint && npm test && npm run build` (frontend-react içinde).
- Tarayıcıda masaüstü + 375px mobil kontrol; `scrollWidth === clientWidth`.
- Ekrana bak ve sor: "Bunu bir güvenlik analisti 8 saat açık tutar mı?" Göz yoruyorsa sadeleştir.
