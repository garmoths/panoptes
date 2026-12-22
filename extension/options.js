import { DEFAULT_SERVER, cleanServer, originPattern } from './lib.js'

const api = globalThis.browser ?? globalThis.chrome
const input = document.getElementById('server')
const status = document.getElementById('status')

api.storage.local.get('server').then(({ server }) => { input.value = server ?? DEFAULT_SERVER })

document.getElementById('form').addEventListener('submit', async e => {
  e.preventDefault()
  const server = cleanServer(input.value)
  if (!server) { status.textContent = 'Geçerli bir https adresi yaz. http yalnızca localhost için kabul edilir.'; return }
  // Must be the first await: the permission prompt needs the click.
  if (!await api.permissions.request({ origins: [originPattern(server)] })) { status.textContent = 'İzin verilmedi, adres kaydedilmedi.'; return }
  await api.storage.local.set({ server })
  input.value = server
  status.textContent = 'Kaydedildi.'
})
