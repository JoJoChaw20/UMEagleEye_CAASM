import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { pickModel } from './catalog'
import { Meter, estimateTokens } from './meter'

function fakeKv(init: Record<string, string> = {}) {
  const store = new Map(Object.entries(init))
  const puts: { key: string; value: string; ttl?: number }[] = []
  const kv = {
    get: async (k: string) => store.get(k) ?? null,
    put: async (k: string, v: string, o?: { expirationTtl?: number }) => { store.set(k, v); puts.push({ key: k, value: v, ttl: o?.expirationTtl }) },
  }
  return { kv: kv as unknown as KVNamespace, store, puts }
}
const env = (over: Record<string, unknown> = {}) => ({ AI: {}, GROQ_API_KEY: 'g', ...over }) as unknown as Env
const NOW = Date.UTC(2026, 11, 4, 10, 0, 0)
const clock = () => NOW

test('meter: Workers AI cap 7000 neurons, checked before the call', async () => {
  const { kv } = fakeKv({ 'llm:use:workers-ai:2026-12-04': JSON.stringify({ requests: 30, neurons: 6950 }) })
  const m = await Meter.load(kv, env(), clock)
  const wa = pickModel(env(), 'wa:gpt-oss-20b')!
  // 1,000 in + 1,000 out tokens on gpt-oss-20b = 18.2 + 27.3 = 45.5 neurons: fits; 2,000 + 1,000 = 63.6: does not
  assert.equal(m.allows(wa, { inTokens: 1000, outTokens: 1000 }), true)
  assert.equal(m.allows(wa, { inTokens: 2000, outTokens: 1000 }), false)
})

test('meter: Groq cap 400 requests, env override', async () => {
  const { kv } = fakeKv({ 'llm:use:groq:2026-12-04': JSON.stringify({ requests: 400, neurons: 0 }) })
  const groq = pickModel(env(), 'groq:gpt-oss-20b')!
  assert.equal((await Meter.load(kv, env(), clock)).allows(groq, { inTokens: 1, outTokens: 1 }), false)
  assert.equal((await Meter.load(kv, env({ GROQ_DAILY_REQUESTS_CAP: '500' }), clock)).allows(groq, { inTokens: 1, outTokens: 1 }), true)
})

test('meter: a cap of 0 blocks the provider', async () => {
  const { kv } = fakeKv()
  const m = await Meter.load(kv, env({ WA_DAILY_NEURONS_CAP: '0' }), clock)
  assert.equal(m.allows(pickModel(env(), 'wa:gpt-oss-20b')!, { inTokens: 1, outTokens: 1 }), false)
})

test('meter: cool-down blocks the provider in a later chat, at least 60 s', async () => {
  const { kv } = fakeKv()
  const groq = pickModel(env(), 'groq:gpt-oss-20b')!
  await (await Meter.load(kv, env(), clock)).coolDown('groq', 30)
  assert.equal((await Meter.load(kv, env(), clock)).allows(groq, { inTokens: 1, outTokens: 1 }), false)
  assert.equal((await Meter.load(kv, env(), () => NOW + 59_000)).allows(groq, { inTokens: 1, outTokens: 1 }), false)
  assert.equal((await Meter.load(kv, env(), () => NOW + 61_000)).allows(groq, { inTokens: 1, outTokens: 1 }), true)
})

test('meter: flush writes once per provider recorded, nothing when idle', async () => {
  const { kv, puts } = fakeKv()
  const m = await Meter.load(kv, env(), clock)
  await m.flush()
  assert.equal(puts.length, 0)
  m.record(pickModel(env(), 'wa:gpt-oss-20b')!, { inTokens: 1_000_000, outTokens: 0 })
  m.record(pickModel(env(), 'wa:gpt-oss-20b')!, { inTokens: 0, outTokens: 0 })
  m.record(pickModel(env(), 'groq:gpt-oss-20b')!, { inTokens: 10, outTokens: 10 })
  await m.flush()
  assert.equal(puts.length, 2)
  const wa = JSON.parse(puts.find((p) => p.key === 'llm:use:workers-ai:2026-12-04')!.value)
  assert.deepEqual({ requests: wa.requests, neurons: Math.round(wa.neurons) }, { requests: 2, neurons: 18182 })
  assert.equal(puts[0]!.ttl, 172800)
})

test('meter: the day key is the UTC date', async () => {
  const { kv, puts } = fakeKv()
  const m = await Meter.load(kv, env(), () => Date.UTC(2026, 11, 4, 23, 59, 59))
  m.record(pickModel(env(), 'groq:gpt-oss-20b')!, { inTokens: 1, outTokens: 1 })
  await m.flush()
  assert.equal(puts[0]!.key, 'llm:use:groq:2026-12-04')
  assert.equal(m.untilUtcMidnightS(), 60) // 1 s to midnight, never less than 60
})

test('meter: about N answers left today', async () => {
  const { kv } = fakeKv({ 'llm:use:workers-ai:2026-12-04': JSON.stringify({ requests: 0, neurons: 3000 }), 'llm:use:groq:2026-12-04': JSON.stringify({ requests: 398, neurons: 0 }) })
  const m = await Meter.load(kv, env(), clock)
  assert.equal(m.leftEstimate(pickModel(env(), 'wa:gpt-oss-20b')!), 20) // (7000 - 3000) / 200
  assert.equal(m.leftEstimate(pickModel(env(), 'groq:gpt-oss-20b')!), 0) // 2 requests left, an answer takes about 4
})

test('estimateTokens: characters / 4, rounded up', () => {
  assert.equal(estimateTokens([{ role: 'user', content: 'abcde' }, { role: 'assistant', content: null }]), 2)
})
