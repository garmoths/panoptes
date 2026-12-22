// Everything that decides what leaves the browser. No extension APIs here, so `node --test` covers it.

export const DEFAULT_SERVER = 'http://localhost:8000'

const under = (host, domains) => domains.some(d => host === d || host.endsWith('.' + d))

const isIp = host => /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith('[')

function parse(raw) {
  try { return new URL(raw) } catch { return null }
}

/** Trusted sites whose links only forward to another address: google.com/url?q=..., l.facebook.com/l.php?u=... */
function forwardedTo(url) {
  for (const value of url.searchParams.values()) {
    if (/^https?:\/\//i.test(value) && parse(value)) return value
  }
  return null
}

/**
 * What to do with an address:
 *   { action: 'refuse' }            browser pages, files, local network: never sent
 *   { action: 'trusted', host }     on the bundled list: never sent
 *   { action: 'send', host, url }   url has no query, fragment or credentials
 * `lists` is trusted.json: { trusted, userContent }.
 */
export function plan(raw, lists, depth = 0) {
  const url = parse(raw)
  if (!url || !/^https?:$/.test(url.protocol)) return { action: 'refuse' }
  const host = url.hostname.toLowerCase().replace(/\.$/, '')
  if (isIp(host) || !host.includes('.') || /\.(local|localhost|internal|lan|home|test|arpa)$/.test(host)) return { action: 'refuse' }
  if (under(host, lists.trusted) && !under(host, lists.userContent)) {
    const next = depth < 3 ? forwardedTo(url) : null
    return next ? plan(next, lists, depth + 1) : { action: 'trusted', host }
  }
  return { action: 'send', host, url: `${url.protocol}//${url.host}${url.pathname}` }
}

/** The configured server as an origin plus optional path, or null when it is not a web address. */
export function cleanServer(raw) {
  const url = parse(/^[a-z]+:\/\//i.test(raw.trim()) ? raw.trim() : 'https://' + raw.trim())
  if (!url || !/^https?:$/.test(url.protocol) || url.username || url.password) return null
  // Visited addresses must not cross a network in clear text.
  if (url.protocol === 'http:' && !['localhost', '127.0.0.1'].includes(url.hostname)) return null
  return (url.origin + url.pathname).replace(/\/+$/, '')
}

/** Match pattern for the permission request; patterns carry no port. */
export const originPattern = server => { const u = new URL(server); return `${u.protocol}//${u.hostname}/*` }

const HEADLINE = {
  safe: 'Belirgin bir tehdit yok', suspicious: 'Dikkatli ol', danger: 'Bu bir tuzak olabilir', unknown: 'Kesin karar verilemedi',
}

export function toVerdict(d) {
  // Same rule as the web page: unreachable and nothing found is "unknown", not "safe".
  const level = d.level === 'safe' && d.reachable === false && d.signals.every(s => s.weight <= 0) ? 'unknown' : d.level
  const reasons = d.signals.filter(s => s.weight > 0).map(s => s.reason).slice(0, 4)
  if (d.listed_in.length) reasons.unshift(`Oltalama listelerinde kayıtlı: ${d.listed_in.join(', ')}`)
  return { level, risk: d.risk, headline: HEADLINE[level], reasons }
}

async function post(server, path, body, fetchFn) {
  const r = await fetchFn(server + '/api/v2/check' + path, {
    method: 'POST', credentials: 'omit', referrerPolicy: 'no-referrer',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(60_000),
  })
  if (r.status === 429) throw new Error('Çok sık kontrol ettin. Bir dakika sonra yeniden dene.')
  if (!r.ok) throw new Error('Sunucu bu adresi kontrol edemedi.')
  return r.json()
}

export const check = async (server, url, fetchFn = fetch) => toVerdict(await post(server, '', { text: url }, fetchFn))

export const reportFalseAlarm = (server, url, risk, fetchFn = fetch) =>
  post(server, '/feedback', { url, verdict: 'safe', risk }, fetchFn)
