import test from 'node:test'
import assert from 'node:assert/strict'
import { lookupGraphIdentity, searchGraph, searchGraphDetailed } from './retrieve'
import type { Access } from './access'
import type { Env } from '../types'
import type { Q } from './store'

const TENANT = '11111111-1111-4111-8111-111111111111'
const ID = '22222222-2222-4222-8222-222222222222'
const access: Access = { tenantId: TENANT, platform: false, analyst: true, none: false }
const noAi = {} as Env
const node = (key: string) => ({ key, type: 'asset', title: key, body: 'Recorded observation', props: {} })
const ai = () => ({ AI: { run: async () => ({ data: [[0.1, 0.2]] }) } }) as unknown as Env

test('healthy keyword evidence survives a failed vector query', async () => {
  const q: Q = async text => {
    if (text.includes('<=>')) throw new Error('vector index unavailable')
    return [node('asset:keyword')]
  }
  const r = await searchGraphDetailed(q, ai(), access, 'web server')
  assert.deepEqual(r.results.map(n => n.key), ['asset:keyword'])
  assert.equal(r.status, 'degraded')
  assert.deepEqual(r.branches, { keyword: 'ok', semantic: 'unavailable' })
  assert.equal((await searchGraph(q, ai(), access, 'web server')).length, 1, 'existing array API retains partial results')
})

test('healthy semantic evidence survives a failed keyword query', async () => {
  const q: Q = async text => {
    if (text.includes('ts_rank')) throw new Error('text search unavailable')
    return [node('asset:semantic')]
  }
  const r = await searchGraphDetailed(q, ai(), access, 'web server')
  assert.deepEqual(r.results.map(n => n.key), ['asset:semantic'])
  assert.equal(r.status, 'degraded')
  assert.deepEqual(r.branches, { keyword: 'unavailable', semantic: 'ok' })
})

test('both failed searches are unavailable, not an authoritative empty result', async () => {
  const q: Q = async () => { throw new Error('database unavailable') }
  const r = await searchGraphDetailed(q, ai(), access, 'web server')
  assert.equal(r.status, 'unavailable')
  assert.deepEqual(r.results, [])
  await assert.rejects(searchGraph(q, ai(), access, 'web server'), /temporarily unavailable/)
})

test('a successful empty search is distinguished from unavailable search', async () => {
  const q: Q = async () => []
  const r = await searchGraphDetailed(q, noAi, access, 'missing host')
  assert.equal(r.status, 'no_match')
  assert.deepEqual(r.branches, { keyword: 'empty', semantic: 'skipped' })
})

test('keyword-only retrieval makes no embedding or vector call', async () => {
  let embeddings = 0
  const env = { AI: { run: async () => { embeddings++; throw new Error('must not run') } } } as unknown as Env
  const queries: string[] = []
  const q: Q = async text => { queries.push(text); return [node('asset:keyword')] }
  const r = await searchGraphDetailed(q, env, access, 'web server', { mode: 'keyword' })
  assert.equal(embeddings, 0)
  assert.equal(queries.length, 1)
  assert.ok(queries.every(sql => !sql.includes('<=>')))
  assert.equal(r.status, 'ok')
  assert.equal(r.branches.semantic, 'skipped')
})

test('a slow embedding cannot hold healthy keyword evidence or start a late vector query', async () => {
  let finishEmbedding!: (value: { data: number[][] }) => void
  const env = { AI: { run: () => new Promise(resolve => { finishEmbedding = resolve }) } } as unknown as Env
  const queries: string[] = []
  const q: Q = async text => { queries.push(text); return [node('asset:keyword')] }
  const r = await searchGraphDetailed(q, env, access, 'web server', { semanticTimeoutMs: 5 })
  assert.equal(r.status, 'degraded')
  assert.equal(r.branches.semantic, 'timeout')
  assert.deepEqual(r.results.map(n => n.key), ['asset:keyword'])
  finishEmbedding({ data: [[0.1]] })
  await new Promise(resolve => setTimeout(resolve, 0))
  assert.equal(queries.length, 1, 'expired semantic branch never starts its database query')
  assert.deepEqual(r.results.map(n => n.key), ['asset:keyword'], 'late completion cannot modify the returned answer')
})

test('a late database rejection is consumed after its bounded wait', async () => {
  let rejectQuery!: (reason: Error) => void
  const q: Q = () => new Promise((_resolve, reject) => { rejectQuery = reject })
  const r = await searchGraphDetailed(q, noAi, access, 'web server', { timeoutMs: 5 })
  assert.equal(r.status, 'unavailable')
  assert.equal(r.branches.keyword, 'timeout')
  rejectQuery(new Error('late failure'))
  await new Promise(resolve => setTimeout(resolve, 0))
  assert.equal(r.results.length, 0)
})

test('reciprocal-rank fusion still deduplicates results and honors requested limits', async () => {
  const q: Q = async text => text.includes('<=>')
    ? [node('asset:shared'), node('asset:semantic')]
    : [node('asset:shared'), node('asset:keyword')]
  const r = await searchGraphDetailed(q, ai(), access, 'web server', { limit: 2 })
  assert.equal(r.status, 'ok')
  assert.equal(r.results.length, 2)
  assert.equal(r.results[0]?.key, 'asset:shared')
})

test('denied access and pre-aborted searches make no database or AI calls', async () => {
  let calls = 0
  const q: Q = async () => { calls++; return [] }
  const env = { AI: { run: async () => { calls++; return { data: [[0.1]] } } } } as unknown as Env
  await searchGraphDetailed(q, env, { ...access, none: true }, 'web server')
  const ctl = new AbortController()
  ctl.abort()
  const r = await searchGraphDetailed(q, env, access, 'web server', { signal: ctl.signal })
  assert.equal(r.status, 'unavailable')
  assert.equal(calls, 0)
})

test('exact hostnames use scoped equality and return ambiguity without choosing a winner', async () => {
  let seen = { text: '', params: [] as unknown[] }
  const q: Q = async (text, params = []) => { seen = { text, params }; return [node('asset:a'), node('asset:b')] }
  const r = await lookupGraphIdentity(q, access, 'WEB-01.Example')
  assert.equal(r.status, 'ambiguous')
  assert.equal(r.kind, 'hostname')
  assert.equal(r.results.length, 2)
  assert.match(seen.text, /lower\(n\.props ->> 'hostname'\) = \$1/)
  assert.doesNotMatch(seen.text, /ILIKE|LIKE /)
  assert.equal(seen.params[0], 'web-01.example')
  assert.ok(seen.params.includes(TENANT), 'ordinary tenant boundary is retained')
})

test('exact record UUIDs and graph keys are parameterized', async () => {
  const calls: Array<{ text: string; params: unknown[] }> = []
  const q: Q = async (text, params = []) => { calls.push({ text, params }); return [node(`asset:${ID}`)] }
  assert.equal((await lookupGraphIdentity(q, access, ID)).status, 'ok')
  assert.deepEqual(calls[0]?.params[0], [`asset:${ID}`, `event:${ID}`, `advisory:${ID}`])
  await lookupGraphIdentity(q, access, `ADVISORY:${ID}`)
  assert.equal(calls[1]?.params[0], `advisory:${ID}`)
  assert.ok(calls.every(c => !c.text.includes(ID)))
})

test('exact IP and CVE lookups use the proper node property and respect type filters', async () => {
  const calls: Array<{ text: string; params: unknown[] }> = []
  const q: Q = async (text, params = []) => { calls.push({ text, params }); return [] }
  const ip = await lookupGraphIdentity(q, access, '10.20.30.40', { types: ['asset'] })
  assert.equal(ip.kind, 'ip')
  assert.equal(ip.status, 'no_match')
  assert.match(calls[0]!.text, /n\.type = 'asset'.*'ip'/)
  assert.ok(calls[0]!.params.some(p => Array.isArray(p) && p[0] === 'asset'))
  assert.equal((await lookupGraphIdentity(q, access, 'cve-2026-12345')).kind, 'cve')
  assert.equal(calls[1]!.params[0], 'CVE-2026-12345')
  assert.match(calls[1]!.text, /n\.type = 'cve'.*'cve'/)
})

test('phrases, injection fragments, invalid addresses and denied identities never query', async () => {
  let queried = false
  const q: Q = async () => { queried = true; return [] }
  for (const value of ['show all assets', "web' OR true --", '999.20.30.40', 'https://host.example/path', '']) {
    assert.equal((await lookupGraphIdentity(q, access, value)).status, 'unsupported', value)
  }
  assert.equal((await lookupGraphIdentity(q, { ...access, none: true }, 'web-01')).status, 'no_match')
  assert.equal(queried, false)
})

test('exact lookup reports a timeout separately from no match', async () => {
  const q: Q = () => new Promise(() => {})
  const r = await lookupGraphIdentity(q, access, 'web-01', { timeoutMs: 5 })
  assert.equal(r.status, 'timeout')
  assert.deepEqual(r.results, [])
})
