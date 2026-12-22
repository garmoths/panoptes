import { DEFAULT_SERVER, check, originPattern, plan, reportFalseAlarm } from './lib.js'

const api = globalThis.browser ?? globalThis.chrome
const $ = id => document.getElementById(id)

/** Texts come from servers and web addresses: always textContent, never HTML. */
function show({ level = '', headline, reasons = [], text = '', risk = null }) {
  $('result').dataset.level = level
  $('headline').textContent = headline
  $('risk').hidden = risk === null
  $('risk').textContent = risk === null ? '' : `Risk ${risk} / 100`
  $('reasons').replaceChildren(...reasons.map(r => Object.assign(document.createElement('li'), { textContent: r })))
  $('text').textContent = text
  $('action').hidden = true
}

function offer(label, run) {
  const button = $('action')
  button.textContent = label
  button.disabled = false
  button.hidden = false
  button.onclick = run
}

async function target() {
  if (location.hash.length > 1) return decodeURIComponent(location.hash.slice(1))   // right-clicked link
  const [tab] = await api.tabs.query({ active: true, currentWindow: true })         // activeTab: this click only
  return tab?.url ?? ''
}

async function run() {
  const lists = await (await fetch(api.runtime.getURL('trusted.json'))).json()
  const todo = plan(await target(), lists)
  $('host').textContent = todo.host ?? ''
  if (todo.action === 'refuse') return show({ headline: 'Bu sayfa kontrol edilemez', text: 'Tarayıcı sayfaları, dosyalar ve yerel ağ adresleri sunucuya gönderilmez.' })
  if (todo.action === 'trusted') return show({ level: 'safe', headline: 'Bilinen bir site', text: 'Adres güvenilir siteler listesinde. Sunucuya sorulmadı.' })

  const { server = DEFAULT_SERVER } = await api.storage.local.get('server')
  const access = { origins: [originPattern(server)] }
  if (!await api.permissions.contains(access)) {
    show({ headline: 'Sunucuya erişim izni gerekiyor', text: `Adres ${new URL(server).host} sunucusuna gönderilecek.` })
    return offer('İzin ver', async () => { if (await api.permissions.request(access)) await start() })
  }

  show({ headline: 'Kontrol ediliyor…' })
  try {
    const verdict = await check(server, todo.url)
    show(verdict)
    if (verdict.level === 'danger' || verdict.level === 'suspicious') {
      offer('Yanlış alarm', async () => {
        $('action').disabled = true
        try { await reportFalseAlarm(server, todo.url, verdict.risk); $('text').textContent = 'Teşekkürler. Bildirimin incelenecek.'; $('action').hidden = true }
        catch (err) { $('text').textContent = err.message; $('action').disabled = false }
      })
    }
  } catch (err) {
    const offline = err instanceof TypeError
    show({ headline: 'Kontrol edilemedi', text: offline ? `${new URL(server).host} adresine ulaşılamadı. Panoptes açık mı?` : err.name === 'TimeoutError' ? 'Sunucu zamanında yanıt vermedi.' : err.message })
    offer('Yeniden dene', start)
  }
}

const start = () => run().catch(() => show({ headline: 'Bir şeyler ters gitti', text: 'Pencereyi kapatıp yeniden dene.' }))

$('options').onclick = () => api.runtime.openOptionsPage()
void start()
