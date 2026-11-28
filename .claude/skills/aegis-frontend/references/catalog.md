# Bileşen kaynakları kataloğu

Kullanıcının verdiği altı kütüphane. Hepsi shadcn CLI ile kaynak kodu projeye kopyalar (npm bağımlılığı değil).
Komutlar `frontend-react/` içinde çalıştırılır. Bilgiler 2026-11-28'de sitelerden okundu; kurulumdan önce bileşen sayfasını kontrol et.

Genel kural: bu kütüphanelerin çoğu **landing page / gösteri** odaklı. AegisNexus için sadece aşağıdaki "uygun" listelerinden al ve SKILL.md token'larına çevir.

---

## Kobra — kobra.systems (en uygun kaynak: tasarım dili bizimle aynı)

- Kurulum: `components.json` → `registries`:
  ```json
  "@kobra": { "url": "https://kobra.systems/r/{name}.json", "headers": { "Authorization": "Bearer ${KOBRA_TOKEN}" } }
  ```
  `npx shadcn@latest add @kobra/<name>`. Bileşen sayfası: `https://kobra.systems/components/<name>`, ajan dökümanı: `https://kobra.systems/r/<name>.md`.
- Lisans: **11 bileşen ücretsiz ama "Personal use only"**; geri kalanı ücretli (token gerekir). Ücretsizler: `input-otp`, `navigation-menu`, `video`, `carousel`, `ai-editor`, `morphing-icons`, `command-menu`, `toast`, `conversation`, `halftone-dots`, `sound`.
- Bağımlılıklar: `motion/react`, `@base-ui/react`, `@tabler/icons-react`, Tailwind v4.
- Uygun (ücretsiz): **command-menu** (⌘K arama: modül/IOC/geçmiş), **toast** (mevcut Toast yerine), **input-otp** (MFA olursa).
- Uygun (ücretli, sadece istenirse): table, grouped-table, empty, item, sidebar, tabs, select, combobox, filter-chips, chart, code-block, trace-waterfall, badge, kbd.
- Kaçın: halftone-dots, morphing-icons, sound, video, carousel, payment-card, magnetic-dropzone, input-dissolve.
- **Tasarım kuralları kaynağı**: Kobra'nın "quiet" prensipleri (gri nötrler, tek radius, 150–250ms hareket, tabular-nums, tasarlanmış boş durumlar) SKILL.md'nin temelidir.

## EasyUI — easyui.site (dashboard parçaları için ikinci kaynak)

- Kurulum: `npx shadcn@latest add Surajmaurya1/easyui/<slug>` (GitHub kısa yolu). Katalog: `https://easyui.site/llms.txt`, sayfa: `https://easyui.site/components/<slug>`.
- Lisans: açık kaynak (lisans adı sitede yazmıyor; repo LICENSE'a bak). Ücretsiz.
- Bağımlılıklar: `framer-motion`, `lucide-react` (projede zaten var). Grafikler el yazımı SVG, kütüphanesiz.
- Uygun: **stat-card**, **data-table**, **advanced-data-table**, **expandable-data-row**, **activity-feed** (canlı olaylar paneli), **interactive-timeline** (tarama geçmişi), **bar-chart**, **donut-chart**, **live-line-chart**, **activity-heatmap**, **command-menu**, **breadcrumb**, **skeleton**, **alert**, **undo-toast**, **sheet**, **otp-input**, **date-picker**, **combobox**, **not-found**.
- Dikkat: animasyon yoğun. Eklerken spring/stagger girişlerini kısalt ya da kaldır.
- Kaçın: glyph-matrix, glitch-text, text-scramble-decoder, shooting-stars, meteors, sparkles-core, speed-warp, rainbow-button, neon-edge-button, magnetic-button, liquid-ripple-button, cursor-follower, butterfly, evil-eye, rocket-party-popper, intro-loader.

## Aceternity UI — ui.aceternity.com (çoğu yasak listede; az şey alınır)

- Kurulum: `components.json` → `"@aceternity": "https://ui.aceternity.com/registry/{name}.json"`, sonra `npx shadcn@latest add @aceternity/<slug>`. Arama: `npx shadcn@latest search @aceternity -q "<kelime>"`.
- Lisans: ~118 bileşen ücretsiz ("any React or Next.js project"); bloklar/şablonlar Pro.
- Bağımlılıklar: React 19, Tailwind v4, `motion`, `clsx`, `tailwind-merge`. React 19 peer-dep hatasında `--legacy-peer-deps`.
- Uygun (sadeleştirerek): **stateful-button** (tara → yükleniyor → tamam), **multi-step-loader** (çok aşamalı analiz adımları), **file-upload**, **timeline**, **codeblock**, **sidebar**.
- Kaçın (neredeyse hepsi): aurora-background, background-beams*, meteors, shooting-stars, vortex, wavy-background, lamp, sparkles, spotlight, glowing-stars, encrypted-text, typewriter/text-generate, card-spotlight, 3d-card, glare/wobble/comet card, moving-border, hover-border-gradient, magnetic-button, globe, world-map, hero-parallax, macbook-scroll, floating-dock, keyboard, terminal (typewriter efektiyle).
- Not: projedeki eski `Aurora` arka planı bu tarzın örneğiydi ve kaldırıldı.

## Rare UI — rareui.com

- Kurulum: `npx shadcn@latest add swamimalode07/rare-ui/<slug>` (örn. `.../fluid-orb`). MCP de var.
- Lisans: ücretsiz, açık kaynak. Motion tabanlı, tek dosya bileşenler (31+).
- Uygun: **password-input**, **otp-input**, **code-block**, **toast**, **notification-bell**, **scroll-progress**, **task-list**, **animated-counter** (sadece sayı değiştiğinde, ilk yüklemede sayma efekti olmadan).
- Kaçın: fluid-orb, matrix-orb, grid-reveal, gravity-letters, gooey-nav, bounce/proximity sidebar, emoji-reaction, folder-component.

## Amicro — amicro.dev

- Kurulum: `npx shadcn@latest add @amicro/<name>` (örn. `@amicro/pulse-dots`). `@amicro` çözülmezse bileşen sayfasındaki registry URL'ini `components.json`'a ekle.
- Lisans: ücretsiz, açık kaynak. 160+ mikro etkileşim (butonlar, loader'lar, mono grafikler, metin animasyonları).
- Uygun: **loader**'lar (küçük, satır içi yükleme göstergesi), **mono charts** (sparkline tarzı küçük grafikler), ikon butonlarda çok hafif morph (copy → check gibi geri bildirim veren).
- Kaçın: card spreads, 3D carousels, 3D, text animations, sparkle/magnetic/glare interaction'lar.

## Pin UI — pinui.xyz (bu proje için zayıf uyum)

- Kurulum: **registry yok**, kopyala-yapıştır (TS + düz CSS dosyası) + `motion`. Repo: `github.com/shadcn-labs/Pin-UI`. MIT.
- Tailwind kullanmaz; eklenirse CSS'i token'lara çevirmek gerekir.
- Belki: chips (filtre etiketleri), search-card, session-list (oturum zaman aşımı sayacı), dynamic-drop-zone.
- Kaçın: neredeyse hepsi (oyuncaksı: egg-otp, lamp-switch, joystick, taxi, add-to-cart, liquid-voice, ses efektleri).

---

## AegisNexus ihtiyacı → kaynak eşlemesi

| İhtiyaç | İlk tercih | Alternatif |
|---|---|---|
| Buton, input, kart, rozet, sekme, dialog | `src/components/ui` (shadcn) | — |
| Tablo (son taramalar, IOC listesi) | shadcn `table` | EasyUI data-table / advanced-data-table |
| İstatistik kartı | Kendi `StatCard` (token'larla) | EasyUI stat-card |
| Canlı olay akışı | Kendi `LiveEventsPanel` sadeleştirilmiş | EasyUI activity-feed |
| Tarama geçmişi zaman çizelgesi | EasyUI interactive-timeline | Aceternity timeline |
| Tara butonu durumları | Kendi buton + spinner | Aceternity stateful-button |
| Çok aşamalı analiz | Kendi adım listesi | Aceternity multi-step-loader |
| Bildirim/toast | shadcn `sonner` | Kobra toast (free, kişisel kullanım) / Rare UI toast |
| ⌘K arama | Kobra command-menu (free) | EasyUI command-menu |
| Boş durum | Kendi `EmptyState` | Kobra empty (ücretli) |
| Yükleniyor | `ui/skeleton` | Amicro loader (satır içi) |
| Şifre / OTP | Rare UI password-input, otp-input | Kobra input-otp |
| Küçük trend grafiği | Amicro mono charts | EasyUI live-line-chart |
