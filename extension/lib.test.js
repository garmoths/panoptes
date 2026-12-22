import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { check, cleanServer, originPattern, plan, reportFalseAlarm, toVerdict } from './lib.js'

const file = name => JSON.parse(readFileSync(new URL(name, import.meta.url)))
const lists = file('./trusted.json')
const base = { level: 'safe', risk: 0, signals: [], listed_in: [], reachable: true }

test('query, fragment and credentials never leave the browser', () => {
  assert.deepEqual(plan('https://u:p@kotu.top:8443/a/b?token=gizli#x', lists), { action: 'send', host: 'kotu.top', url: 'https://kotu.top:8443/a/b' })
})

test('trusted sites are not sent, look-alikes and user content are', () => {
  for (const u of ['https://www.garantibbva.com.tr/giris', 'https://github.com/a', 'https://sube.garantibbva.com.tr'])
    assert.equal(plan(u, lists).action, 'trusted', u)
  for (const u of ['https://garantibbva.com.tr.kotu.top/', 'https://xgithub.com/', 'https://sites.google.com/view/x', 'https://abc.vercel.app/', 'https://x.blogspot.com/'])
    assert.equal(plan(u, lists).action, 'send', u)
})

test('a forwarding link on a trusted site is judged by where it goes', () => {
  assert.equal(plan('https://www.google.com/url?q=https%3A%2F%2Fkotu.top%2Fgiris%3Fa%3D1&sa=D', lists).url, 'https://kotu.top/giris')
})

test('browser pages and the local network are refused', () => {
  for (const u of ['', 'about:blank', 'chrome://settings', 'file:///etc/passwd', 'javascript:alert(1)', 'http://localhost:3000/', 'http://192.168.1.1/', 'http://[::1]/', 'http://modem/', 'http://nas.local/'])
    assert.equal(plan(u, lists).action, 'refuse', u)
})

test('server address: https only, except on this machine', () => {
  assert.equal(cleanServer('panoptes.example.com/'), 'https://panoptes.example.com')
  assert.equal(cleanServer('http://localhost:8000'), 'http://localhost:8000')
  for (const bad of ['http://panoptes.example.com', 'ftp://a.com', 'https://u:p@a.com', '']) assert.equal(cleanServer(bad), null, bad)
  assert.equal(originPattern('http://localhost:8000'), 'http://localhost/*')
})

test('requests carry the address only, without cookies', async () => {
  const calls = []
  const fetchFn = async (url, init) => { calls.push([url, init]); return new Response(JSON.stringify({ ...base, level: 'danger', risk: 90 })) }
  assert.equal((await check('https://s.example', 'https://kotu.top/a', fetchFn)).level, 'danger')
  await reportFalseAlarm('https://s.example', 'https://kotu.top/a', 90, fetchFn)
  assert.deepEqual(calls.map(([u, i]) => [u, i.credentials, JSON.parse(i.body)]), [
    ['https://s.example/api/v2/check', 'omit', { text: 'https://kotu.top/a' }],
    ['https://s.example/api/v2/check/feedback', 'omit', { url: 'https://kotu.top/a', verdict: 'safe', risk: 90 }],
  ])
  await assert.rejects(check('https://s.example', 'x', async () => new Response('', { status: 429 })), /dakika/)
})

test('an unreachable page without evidence is unknown, not safe', () => {
  assert.equal(toVerdict({ ...base, reachable: false }).level, 'unknown')
  assert.equal(toVerdict(base).level, 'safe')
})

test('stage 1 permissions: no browsing history, no access to pages', () => {
  const m = file('./manifest.json')
  assert.deepEqual(m.permissions, ['activeTab', 'contextMenus', 'storage'])
  assert.deepEqual(m.host_permissions, ['http://localhost/*', 'http://127.0.0.1/*'])
  assert.equal(m.content_scripts, undefined)
})
