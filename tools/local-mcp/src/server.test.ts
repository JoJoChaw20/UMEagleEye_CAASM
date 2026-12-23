import { test } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import http from 'node:http'
import { createLocalServer } from './server'
import { signGrant, type Grant } from '../../../workers/src/lib/solveGrant'

const ORIGIN = 'https://umeagleeye.pages.dev'
const kp = generateKeyPairSync('ed25519')
const pub = kp.publicKey.export({ type: 'spki', format: 'pem' }) as string
const priv = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string

async function setup(clock = { t: Date.parse('2026-12-23T10:00:00.000Z') }) {
  const calls: string[][] = []
  const s = createLocalServer({
    port: 0, publicKeyPem: pub, allowedOrigins: [ORIGIN], hostname: 'box', os: 'linux', isElevated: true,
    now: () => new Date(clock.t),
    run: async (_f, a) => { calls.push(a); return { code: 0, text: 'ok' } },
  })
  const { port, token } = await s.listen()
  const base = `http://127.0.0.1:${port}`
  const call = (path: string, init: RequestInit & { headers?: Record<string, string> } = {}) =>
    fetch(base + path, { ...init, headers: { origin: ORIGIN, 'x-eagleeye-token': token, ...(init.headers ?? {}) } })
  return { s, port, token, base, calls, call, clock }
}
const rawStatus = (port: number, host: string, token: string) => new Promise<number>((resolve, reject) => {
  const r = http.request({ host: '127.0.0.1', port, path: '/health', headers: { host, origin: ORIGIN, 'x-eagleeye-token': token } }, (res) => { res.resume(); resolve(res.statusCode ?? 0) })
  r.on('error', reject); r.end()
})
const grant = async (nonce = 'n1', over: Partial<Grant> = {}) => signGrant({
  run_id: 'r1', step_id: 's1', action_key: 'check.port', params: { port: 8080 }, target: { hostname: 'box', agent_id: 'a' },
  catalog_version: 1, issued_at: '2026-12-23T10:00:00.000Z', expires_at: '2026-12-23T10:05:00.000Z', nonce, ...over,
}, priv)
const rpc = (method: string, params?: unknown, id = 1) => ({ method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id, method, params }) })
const toolCall = (g: string) => rpc('tools/call', { name: 'run_catalog_action', arguments: { grant: g } })
const result = async (r: Response) => JSON.parse(((await r.json()) as any).result.content[0].text)

test('wrong Host, wrong Origin, no Origin, no token, wrong token: refused, nothing runs', async () => {
  const t = await setup()
  try {
    const g = await grant()
    assert.equal(await rawStatus(t.port, 'evil.example', t.token), 403)
    assert.equal((await t.call('/mcp', { ...toolCall(g), headers: { origin: 'https://evil.example' } })).status, 403)
    assert.equal((await fetch(t.base + '/mcp', { ...toolCall(g), headers: { 'x-eagleeye-token': t.token } })).status, 403)
    assert.equal((await fetch(t.base + '/mcp', { ...toolCall(g), headers: { origin: ORIGIN } })).status, 401)
    assert.equal((await t.call('/mcp', { ...toolCall(g), headers: { 'x-eagleeye-token': 'nope' } })).status, 401)
    assert.equal(t.calls.length, 0)
  } finally { await t.s.close() }
})

test('idle for 30 minutes: 401 expired, nothing runs', async () => {
  const t = await setup()
  try {
    assert.equal((await t.call('/health')).status, 200)
    t.clock.t += 31 * 60 * 1000
    const r = await t.call('/mcp', toolCall(await grant()))
    assert.equal(r.status, 401)
    assert.match(JSON.stringify(await r.json()), /token expired: restart the local tool/)
    assert.equal(t.calls.length, 0)
  } finally { await t.s.close() }
})

test('preflight: CORS + private-network only for allowed origin, no token needed', async () => {
  const t = await setup()
  try {
    const ok = await fetch(t.base + '/mcp', { method: 'OPTIONS', headers: { origin: ORIGIN } })
    assert.equal(ok.status, 204)
    assert.equal(ok.headers.get('access-control-allow-origin'), ORIGIN)
    assert.equal(ok.headers.get('access-control-allow-private-network'), 'true')
    assert.equal(ok.headers.get('vary'), 'Origin')
    const bad = await fetch(t.base + '/mcp', { method: 'OPTIONS', headers: { origin: 'https://evil.example' } })
    assert.equal(bad.status, 403)
    assert.equal(bad.headers.get('access-control-allow-origin'), null)
    assert.equal(bad.headers.get('access-control-allow-private-network'), null)
  } finally { await t.s.close() }
})

test('health needs token, then answers hostname and elevation', async () => {
  const t = await setup()
  try {
    assert.equal((await fetch(t.base + '/health', { headers: { origin: ORIGIN } })).status, 401)
    assert.deepEqual(await (await t.call('/health')).json(), { ok: true, hostname: 'box', elevated: true })
  } finally { await t.s.close() }
})

test('MCP handshake: initialize, initialized, tools/list, unknown method', async () => {
  const t = await setup()
  try {
    const init = await (await t.call('/mcp', rpc('initialize', { protocolVersion: '2025-03-26' }))).json() as any
    assert.equal(init.result.serverInfo.name, 'eagleeye-local-mcp')
    const n = await t.call('/mcp', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) })
    assert.equal(n.status, 202)
    const list = await (await t.call('/mcp', rpc('tools/list'))).json() as any
    assert.deepEqual(list.result.tools.map((x: any) => x.name), ['run_catalog_action'])
    assert.deepEqual(Object.keys(list.result.tools[0].inputSchema.properties), ['grant'])
    const bad = await (await t.call('/mcp', rpc('nope'))).json() as any
    assert.equal(bad.error.code, -32601)
  } finally { await t.s.close() }
})

test('valid grant runs once; same nonce again says already ran', async () => {
  const t = await setup()
  try {
    const g = await grant('nonce-A')
    const first = await result(await t.call('/mcp', toolCall(g)))
    assert.equal(first.status, 'done')
    assert.equal(t.calls.length, 1)
    const second = await result(await t.call('/mcp', toolCall(g)))
    assert.deepEqual(second, { status: 'refused', detail: 'already ran' })
    assert.equal(t.calls.length, 1)
  } finally { await t.s.close() }
})

test('bad signature and expired grants are refused, nothing runs', async () => {
  const t = await setup()
  try {
    const g = await grant('n2')
    const tampered = g.slice(0, -4) + (g.endsWith('AAAA') ? 'BBBB' : 'AAAA')
    const a = await result(await t.call('/mcp', toolCall(tampered)))
    assert.equal(a.status, 'refused')
    t.clock.t += 6 * 60 * 1000
    const e = await result(await t.call('/mcp', toolCall(g)))
    assert.deepEqual(e, { status: 'refused', detail: 'grant expired' })
    assert.equal(t.calls.length, 0)
  } finally { await t.s.close() }
})

test('body over 64 KiB is 413', async () => {
  const t = await setup()
  try {
    const r = await t.call('/mcp', { method: 'POST', body: 'x'.repeat(65 * 1024) })
    assert.equal(r.status, 413)
  } finally { await t.s.close() }
})

test('replay verified just before expiry is not pruned by a later clock read', async () => {
  const clock = { t: Date.parse('2026-12-23T10:00:00.000Z'), step: 0 }
  const calls: string[][] = []
  const s = createLocalServer({
    port: 0, publicKeyPem: pub, allowedOrigins: [ORIGIN], hostname: 'box', os: 'linux', isElevated: true,
    now: () => { const v = clock.t; clock.t += clock.step; return new Date(v) },
    run: async (_f, a) => { calls.push(a); return { code: 0, text: 'ok' } },
  })
  const { port, token } = await s.listen()
  const post = (g: string) => fetch(`http://127.0.0.1:${port}/mcp`, { ...toolCall(g), headers: { origin: ORIGIN, 'x-eagleeye-token': token } })
  try {
    const g = await grant('edge')
    assert.equal((await result(await post(g))).status, 'done')
    const exp = Date.parse('2026-12-23T10:05:00.000Z')
    clock.t = exp - 1001; clock.step = 1000 // handle reads exp-1001, verify reads exp-1, a later read would be past exp
    assert.deepEqual(await result(await post(g)), { status: 'refused', detail: 'already ran' })
    assert.equal(calls.length, 1)
  } finally { await s.close() }
})

test('Host with wrong port or localhost.evil.example is refused', async () => {
  const t = await setup()
  try {
    assert.equal(await rawStatus(t.port, `127.0.0.1:${t.port + 1}`, t.token), 403)
    assert.equal(await rawStatus(t.port, `localhost.evil.example:${t.port}`, t.token), 403)
    assert.equal(await rawStatus(t.port, `localhost:${t.port}`, t.token), 200)
    assert.equal(t.calls.length, 0)
  } finally { await t.s.close() }
})

test('JSON-RPC batch array is refused, nothing runs', async () => {
  const t = await setup()
  try {
    const g = await grant('batch')
    const body = JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'run_catalog_action', arguments: { grant: g } } }])
    const r = await (await t.call('/mcp', { method: 'POST', body })).json() as any
    assert.equal(r.error.code, -32600)
    assert.equal(t.calls.length, 0)
  } finally { await t.s.close() }
})

test('two concurrent calls with the same grant run once', async () => {
  const t = await setup()
  try {
    const g = await grant('race')
    const rs = await Promise.all([t.call('/mcp', toolCall(g)), t.call('/mcp', toolCall(g))])
    const out = await Promise.all(rs.map(result))
    assert.equal(t.calls.length, 1)
    assert.deepEqual(out.map((o) => o.status).sort(), ['done', 'refused'])
    assert.ok(out.some((o) => o.detail === 'already ran'))
  } finally { await t.s.close() }
})

test('M6: a grant for an unknown catalog version says to update the local tool, nothing runs', async () => {
  const t = await setup()
  try {
    const r = await result(await t.call('/mcp', toolCall(await grant('n-cat', { catalog_version: 2 as never }))))
    assert.deepEqual(r, { status: 'refused', detail: 'Update your local tool: this grant needs a newer catalog.' })
    assert.equal(t.calls.length, 0)
  } finally { await t.s.close() }
})
