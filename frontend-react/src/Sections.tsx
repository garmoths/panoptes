import { useEffect, useState } from 'react'
import { REPO } from './links'
import { fetchRecent, type RecentCatch } from './lib/analyze'

// Below the fold: why trust the verdict. The tool above stays complete on its
// own; these sections only explain, show live evidence and invite self-hosting.

const INSTALL = 'git clone https://github.com/garmoths/panoptes && cd panoptes && ./run.sh'

const STEPS = [
  { n: '01', title: 'Yapıştır', body: 'Şüpheli linki, SMS\'i, e-postayı ya da ekran görüntüsünü olduğu gibi kutuya bırak. Ne olduğunu Panoptes kendisi anlar.' },
  { n: '02', title: 'Onlarca gözle bakar', body: 'Adresi, taklit edilen markayı, sayfanın içeriğini ve alan adının yaşını inceler; bilinen oltalama listeleriyle karşılaştırır.' },
  { n: '03', title: 'Tek hüküm verir', body: '0–100 arası bir risk skoru ve gerekçeleriyle net bir karar: güvenli, şüpheli ya da tehlikeli.' },
]

const FAQ = [
  { q: 'Yapıştırdığım metin kaydediliyor mu?', a: 'Hayır. Metin yalnızca incelenir ve saklanmaz. Yanlış bir sonucu bildirirsen sadece incelenen adres kaydedilir. Hız için sadece alan adlarının kayıt bilgisi önbelleğe alınır.' },
  { q: 'Ekran görüntüm nereye gidiyor?', a: 'Yalnızca Panoptes\'in sunucusuna. Görüntü bellekte okunur, diske yazılmaz ve başka bir servise gönderilmez. Sonuçta görselde okunan adresi de gösteririz; farklıysa adresi elle yazıp yeniden dene.' },
  { q: 'Linke tıklamadan nasıl inceliyor?', a: 'Sayfayı senin yerine Panoptes\'in sunucusu açar. Senin tarayıcın şüpheli siteye hiç bağlanmaz.' },
  { q: 'Ne kadar güvenebilirim?', a: 'Hiçbir araç kusursuz değildir. Panoptes her kararın gerekçesini gösterir; şüphen sürüyorsa kurumu resmî uygulamasından ya da bilinen numarasından doğrula.' },
  { q: 'Kurumum kullanabilir mi?', a: 'Evet. Kendi sunucunuza kurup API ile kendi sistemlerinize bağlayabilirsiniz. Belgeler /docs adresinde.' },
]

function Recent() {
  const [items, setItems] = useState<RecentCatch[] | null>(null)
  useEffect(() => { fetchRecent(6).then(setItems) }, [])
  // No data (offline, empty database): the section simply is not there.
  if (!items?.length) return null
  return (
    <section className="section" aria-labelledby="recent-h">
      <p className="section-kicker">Canlı</p>
      <h2 id="recent-h">Şu an dolaşımdaki tuzaklar</h2>
      <p className="section-lede">Panoptes'in bildiği en yeni oltalama adresleri. Yanlışlıkla açılmasınlar diye adresler maskelendi.</p>
      <ul className="catches">
        {items.map(c => (
          <li key={c.host + c.source}>
            <code>{c.host}</code>
            <span className={c.target ? 'catch-brand' : 'catch-brand unknown'}>{c.target || 'Marka bilinmiyor'}</span>
            <span className="catch-source">{c.source}</span>
          </li>
        ))}
      </ul>
    </section>
  )
}

function SelfHost() {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try { await navigator.clipboard.writeText(INSTALL); setCopied(true); setTimeout(() => setCopied(false), 1600) } catch { /* no clipboard: the command stays selectable */ }
  }
  return (
    <section className="section split" id="kurulum" aria-labelledby="host-h">
      <div>
        <p className="section-kicker">Açık kaynak</p>
        <h2 id="host-h">Senin sunucunda, senin verinle.</h2>
        <ul className="ticks">
          <li>API anahtarı ya da üçüncü taraf hesap gerekmez.</li>
          <li>Mesajların başka bir servise gönderilmez; analiz senin sunucunda yapılır.</li>
          <li>MIT lisanslı. İncele, değiştir, kendi ürününe ekle.</li>
        </ul>
      </div>
      <div className="terminal">
        <div className="terminal-bar">
          <span>kurulum</span>
          <button type="button" onClick={copy}>{copied ? 'Kopyalandı' : 'Kopyala'}</button>
        </div>
        <pre><code><span className="prompt">$</span> git clone {REPO}{'\n'}<span className="prompt">$</span> cd panoptes{'\n'}<span className="prompt">$</span> ./run.sh</code></pre>
      </div>
    </section>
  )
}

export default function Sections() {
  return (
    <div className="sections">
      <section className="section" id="nasil" aria-labelledby="how-h">
        <p className="section-kicker">Nasıl çalışır</p>
        <h2 id="how-h">Üç adımda, saniyeler içinde.</h2>
        <ol className="steps">
          {STEPS.map(s => (
            <li key={s.n}>
              <span className="step-n">{s.n}</span>
              <h3>{s.title}</h3>
              <p>{s.body}</p>
            </li>
          ))}
        </ol>
      </section>

      <Recent />
      <SelfHost />

      <section className="section" id="sss" aria-labelledby="faq-h">
        <p className="section-kicker">SSS</p>
        <h2 id="faq-h">Sık sorulanlar</h2>
        <div className="faq">
          {FAQ.map(f => (
            <details key={f.q}>
              <summary>{f.q}</summary>
              <p>{f.a}</p>
            </details>
          ))}
        </div>
      </section>
    </div>
  )
}
