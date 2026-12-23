import test from 'node:test'
import assert from 'node:assert/strict'
import { normalizeAddress, connectLocal, runGrant, DEFAULT_ADDRESS } from './localMcp.js'

const reply = (status, body) => ({ status, ok: status >= 200 && status < 300, json: async () => body })
const stub = (fn) => { const calls = []; const f = async (url, init) => { calls.push({ url, init }); return fn(url, init) }; f.calls = calls; return f }
const rpcDone = (status, detail) => reply(200, { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: JSON.stringify({ status, detail }) }] } })

test('normalizeAddress keeps loopback only', () => {
  assert.equal(normalizeAddress(''), DEFAULT_ADDRESS)
  assert.equal(normalizeAddress('127.0.0.1:47831'), 'http://127.0.0.1:47831')
  assert.equal(normalizeAddress('http://localhost:5000/'), 'http://localhost:5000')
  assert.equal(normalizeAddress('http://evil.example:47831'), null)
  assert.equal(normalizeAddress('https://127.0.0.1:47831'), null)
  assert.equal(normalizeAddress('127.0.0.1.evil.com:80'), null)
  assert.equal(normalizeAddress('http://127.0.0.1:47831@evil.com'), null)
})

test('connectLocal sends the token header only and reads health', async () => {
  const f = stub(() => reply(200, { ok: true, hostname: 'PC1', elevated: true }))
  const r = await connectLocal({ address: DEFAULT_ADDRESS, token: 'tok', fetch: f })
  assert.deepEqual(r, { ok: true, hostname: 'PC1', elevated: true })
  assert.equal(f.calls[0].url, 'http://127.0.0.1:47831/health')
  assert.equal(f.calls[0].init.headers['x-eagleeye-token'], 'tok')
  assert.equal(f.calls[0].init.headers.Authorization, undefined)
})

test('connectLocal maps 401, 403 and network errors', async () => {
  const mk = (fn) => connectLocal({ address: DEFAULT_ADDRESS, token: 't', fetch: stub(fn) })
  assert.equal((await mk(() => reply(401, { error: 'bad token' }))).kind, 'token_rejected')
  assert.equal((await mk(() => reply(401, { error: 'token expired: restart the local tool' }))).kind, 'token_expired')
  assert.equal((await mk(() => reply(403, { error: 'origin not allowed' }))).kind, 'origin_not_allowed')
  assert.equal((await mk(() => { throw new TypeError('Failed to fetch') })).kind, 'not_connected')
  assert.equal((await mk(() => reply(500, {}))).kind, 'not_connected')
})

test('connectLocal refuses a non-local address and an empty token without calling', async () => {
  const f = stub(() => reply(200, {}))
  assert.equal((await connectLocal({ address: 'http://evil.example', token: 't', fetch: f })).kind, 'bad_address')
  assert.equal((await connectLocal({ address: DEFAULT_ADDRESS, token: '  ', fetch: f })).kind, 'token_rejected')
  assert.equal(f.calls.length, 0)
})

test('runGrant sends only the grant as a tools/call', async () => {
  const f = stub(() => rpcDone('done', 'ok'))
  const r = await runGrant({ address: DEFAULT_ADDRESS, token: 'tok', grant: 'G.S', fetch: f })
  assert.deepEqual(r, { ok: true, status: 'done', detail: 'ok' })
  const body = JSON.parse(f.calls[0].init.body)
  assert.equal(f.calls[0].url, 'http://127.0.0.1:47831/mcp')
  assert.equal(body.method, 'tools/call')
  assert.equal(body.params.name, 'run_catalog_action')
  assert.deepEqual(body.params.arguments, { grant: 'G.S' })
  assert.equal(f.calls[0].init.headers['x-eagleeye-token'], 'tok')
})

test('runGrant passes failed and refused through', async () => {
  const mk = (s) => runGrant({ address: DEFAULT_ADDRESS, token: 't', grant: 'g', fetch: stub(() => rpcDone(s, 'why')) })
  assert.equal((await mk('failed')).status, 'failed')
  assert.equal((await mk('refused')).status, 'refused')
})

test('runGrant: 401 and 403 mean it did not run; a lost reply is unconfirmed', async () => {
  const mk = (fn) => runGrant({ address: DEFAULT_ADDRESS, token: 't', grant: 'g', fetch: stub(fn) })
  const a = await mk(() => reply(401, { error: 'token expired: restart the local tool' }))
  assert.deepEqual([a.ok, a.kind, a.ran], [false, 'token_expired', false])
  const b = await mk(() => reply(403, { error: 'origin not allowed' }))
  assert.deepEqual([b.kind, b.ran], ['origin_not_allowed', false])
  const c = await mk(() => { throw new TypeError('Failed to fetch') })
  assert.deepEqual([c.kind, c.ran], ['unconfirmed', 'unknown'])
  const d = await mk(() => reply(500, {}))
  assert.equal(d.kind, 'unconfirmed')
  const e = await mk(() => ({ status: 200, ok: true, json: async () => { throw new Error('bad json') } }))
  assert.equal(e.kind, 'unconfirmed')
  const g = await mk(() => reply(200, { jsonrpc: '2.0', id: 1, error: { code: -32602, message: 'Unknown tool' } }))
  assert.deepEqual([g.kind, g.ran], ['rpc_error', false])
})

test('N1: not_connected also names a dashboard address missing from --origin (a 403 without CORS looks like no answer)', async () => {
  const r = await connectLocal({ address: '127.0.0.1:47831', token: 't', fetch: async () => { throw new TypeError('Failed to fetch') } })
  assert.equal(r.kind, 'not_connected')
  assert.match(r.message, /^Could not reach the local tool\./)
  assert.match(r.message, /or this dashboard address is not in the tool's --origin list\.$/)
})
