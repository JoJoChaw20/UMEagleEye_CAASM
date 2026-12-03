import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { pickModel, type CatalogModel } from './catalog'
import { Meter } from './meter'
import type { Outcome } from './providers'
import { NoModelAvailable, routedModel } from './router'

const env = (over: Record<string, unknown> = {}) => ({ AI: {}, GROQ_API_KEY: 'g', ...over }) as unknown as Env
const MSGS = [{ role: 'user' as const, content: 'hi' }]
const OK = (text: string): Outcome => ({ kind: 'ok', reply: { text, toolCalls: [], truncated: false }, usage: { inTokens: 10, outTokens: 5 } })

function fakeKv() {
  const store = new Map<string, string>()
  return { get: async (k: string) => store.get(k) ?? null, put: async (k: string, v: string) => { store.set(k, v) }, store } as unknown as KVNamespace & { store: Map<string, string> }
}

function fakeCall(plan: Record<string, Outcome | Outcome[]>) {
  const calls: string[] = []
  const call = async (m: CatalogModel): Promise<Outcome> => {
    calls.push(m.id)
    const p = plan[m.id] ?? OK(`from ${m.id}`)
    return Array.isArray(p) ? (p.shift() ?? OK(`from ${m.id}`)) : p
  }
  return { call: call as any, calls }
}

test('router: chosen model answers; no switch', async () => {
  const e = env()
  const meter = await Meter.load(fakeKv(), e)
  const { call, calls } = fakeCall({})
  const r = routedModel(e, meter, pickModel(e, 'wa:gpt-oss-20b')!, undefined, call)
  assert.equal((await r.ai(MSGS)).text, 'from wa:gpt-oss-20b')
  assert.equal(r.answeredBy()?.id, 'wa:gpt-oss-20b')
  assert.deepEqual(r.switches(), [])
  assert.deepEqual(calls, ['wa:gpt-oss-20b'])
})

test('router: quota switches to the next free model, cools down until midnight, and sticks', async () => {
  const e = env()
  const kv = fakeKv()
  const meter = await Meter.load(kv, e)
  const { call, calls } = fakeCall({ 'wa:gpt-oss-20b': { kind: 'quota', detail: '3036 daily' } })
  const r = routedModel(e, meter, pickModel(e, 'wa:gpt-oss-20b')!, undefined, call)
  assert.equal((await r.ai(MSGS)).text, 'from groq:gpt-oss-20b')
  assert.equal(r.switches().length, 1)
  assert.match(r.switches()[0]!, /^Switched from GPT-OSS 20B \(Cloudflare\) to GPT-OSS 20B \(Groq\): the free daily limit was reached\.$/)
  const saved = JSON.parse(kv.store.get(`llm:use:workers-ai:${new Date().toISOString().slice(0, 10)}`)!)
  assert.ok(saved.coolUntil > Date.now() + 59_000)
  await r.ai(MSGS)
  assert.equal(calls.at(-1), 'groq:gpt-oss-20b')
  assert.equal(r.switches().length, 1)
})

test('router: Workers AI quota cools every Workers AI model, so Groq answers next', async () => {
  const e = env()
  const meter = await Meter.load(fakeKv(), e)
  const { call, calls } = fakeCall({ 'wa:gpt-oss-20b': { kind: 'quota', detail: 'x' } })
  const r = routedModel(e, meter, pickModel(e, 'wa:gpt-oss-20b')!, undefined, call)
  await r.ai(MSGS)
  assert.deepEqual(calls, ['wa:gpt-oss-20b', 'groq:gpt-oss-20b'])
})

test('router: rate limit uses retry-after (at least 60 s) and falls back', async () => {
  const e = env()
  const kv = fakeKv()
  const meter = await Meter.load(kv, e)
  const { call } = fakeCall({ 'groq:gpt-oss-20b': { kind: 'rate', retryAfterS: 30, detail: 'rpm' } })
  const r = routedModel(e, meter, pickModel(e, 'groq:gpt-oss-20b')!, undefined, call)
  assert.equal((await r.ai(MSGS)).text, 'from wa:gpt-oss-20b')
  const saved = JSON.parse(kv.store.get(`llm:use:groq:${new Date().toISOString().slice(0, 10)}`)!)
  assert.ok(saved.coolUntil >= Date.now() + 59_000)
})

test('router: every model refusing ends in NoModelAvailable; paid never called', async () => {
  const e = env({ DEEPSEEK_API_KEY: 'd', OPENROUTER_API_KEY: 'p' })
  const meter = await Meter.load(fakeKv(), e)
  const quota: Outcome = { kind: 'quota', detail: 'x' }
  const { call, calls } = fakeCall(Object.fromEntries(['wa:gpt-oss-20b', 'wa:gpt-oss-120b', 'wa:llama-3.3-70b', 'groq:gpt-oss-20b', 'groq:gpt-oss-120b', 'groq:llama-3.3-70b'].map((id) => [id, quota])))
  const r = routedModel(e, meter, pickModel(e, undefined)!, undefined, call)
  await assert.rejects(r.ai(MSGS), NoModelAvailable)
  assert.ok(!calls.some((id) => id.startsWith('paid:')))
})

test('router: a model over its cap is never called', async () => {
  const e = env({ WA_DAILY_NEURONS_CAP: '0' })
  const meter = await Meter.load(fakeKv(), e)
  const { call, calls } = fakeCall({})
  const r = routedModel(e, meter, pickModel(e, 'wa:gpt-oss-20b')!, undefined, call)
  assert.equal((await r.ai(MSGS)).text, 'from groq:gpt-oss-20b')
  assert.ok(!calls.some((id) => id.startsWith('wa:')))
  assert.match(r.switches()[0]!, /free daily limit/)
})

test('router: timeout or error tries the next model', async () => {
  const e = env()
  const meter = await Meter.load(fakeKv(), e)
  const { call } = fakeCall({ 'wa:gpt-oss-20b': { kind: 'timeout', detail: 't' } })
  const r = routedModel(e, meter, pickModel(e, 'wa:gpt-oss-20b')!, undefined, call)
  assert.equal((await r.ai(MSGS)).text, 'from groq:gpt-oss-20b')
  assert.match(r.switches()[0]!, /did not answer in time/)
})

test('router: a timeout cools the provider down briefly, so the next chat does not wait on it again', async () => {
  const e = env()
  const kv = fakeKv()
  const { call } = fakeCall({ 'wa:gpt-oss-20b': { kind: 'timeout', detail: 't' } })
  await routedModel(e, await Meter.load(kv, e), pickModel(e, 'wa:gpt-oss-20b')!, undefined, call).ai(MSGS)
  const next = fakeCall({})
  await routedModel(e, await Meter.load(kv, e), pickModel(e, 'wa:gpt-oss-20b')!, undefined, next.call).ai(MSGS)
  assert.deepEqual(next.calls, ['groq:gpt-oss-20b'])
  const saved = JSON.parse(kv.store.get(`llm:use:workers-ai:${new Date().toISOString().slice(0, 10)}`)!)
  assert.ok(saved.coolUntil <= Date.now() + 10 * 60_000)
})

test('router: the first try leaves time for one fallback when the limit allows', async () => {
  const e = env()
  const meter = await Meter.load(fakeKv(), e)
  const given: Record<string, number> = {}
  let t = 0
  const realNow = Date.now
  Date.now = () => realNow() + t
  try {
    const call = async (m: CatalogModel, _e: Env, _m: unknown, _t: unknown, o: { timeoutMs?: number }): Promise<Outcome> => {
      given[m.id] = o.timeoutMs ?? -1
      if (m.provider === 'workers-ai') { t += o.timeoutMs ?? 0; return { kind: 'timeout', detail: 'hung' } }
      return OK('from groq')
    }
    const r = routedModel(e, meter, pickModel(e, 'wa:gpt-oss-20b')!, undefined, call as any)
    assert.equal((await r.ai(MSGS, undefined, { timeoutMs: 100_000 })).text, 'from groq')
    assert.ok(given['wa:gpt-oss-20b']! <= 70_000)
    assert.ok(given['groq:gpt-oss-20b']! >= 25_000)
  } finally { Date.now = realNow }
})

test('router: an aborted chat stops without trying other models', async () => {
  const e = env()
  const meter = await Meter.load(fakeKv(), e)
  const ctl = new AbortController()
  const { call, calls } = fakeCall({ 'wa:gpt-oss-20b': { kind: 'timeout', detail: 'aborted' } })
  const r = routedModel(e, meter, pickModel(e, 'wa:gpt-oss-20b')!, ctl.signal, async (m: CatalogModel) => { ctl.abort(); return call(m) })
  await assert.rejects(r.ai(MSGS), (err: Error) => err.name === 'AbortError')
  assert.deepEqual(calls, ['wa:gpt-oss-20b'])
})

test('router: switch notices never carry status codes or provider text', async () => {
  const e = env()
  const meter = await Meter.load(fakeKv(), e)
  const { call } = fakeCall({ 'wa:gpt-oss-20b': { kind: 'error', detail: 'HTTP 503 upstream exploded' } })
  const r = routedModel(e, meter, pickModel(e, 'wa:gpt-oss-20b')!, undefined, call)
  await r.ai(MSGS)
  assert.ok(!/503|upstream|HTTP/.test(r.switches().join(' ')))
})

test('router: flush saves the usage of the models that answered', async () => {
  const e = env()
  const kv = fakeKv()
  const meter = await Meter.load(kv, e)
  const r = routedModel(e, meter, pickModel(e, 'groq:gpt-oss-20b')!, undefined, fakeCall({}).call)
  await r.ai(MSGS)
  await r.flush()
  assert.equal(JSON.parse(kv.store.get(`llm:use:groq:${new Date().toISOString().slice(0, 10)}`)!).requests, 1)
})

test('router: fallbacks share one time limit, so a chain never outlasts the call it serves', async () => {
  const e = env()
  const meter = await Meter.load(fakeKv(), e)
  const given: number[] = []
  let t = 0
  const realNow = Date.now
  Date.now = () => realNow() + t
  try {
    const call = async (m: CatalogModel, _e: Env, _m: unknown, _t: unknown, o: { timeoutMs?: number }): Promise<Outcome> => {
      given.push(o.timeoutMs ?? -1)
      t += o.timeoutMs ?? 0 // each model uses its whole allowance, then times out
      return { kind: 'timeout', detail: m.id }
    }
    const r = routedModel(e, meter, pickModel(e, 'wa:gpt-oss-20b')!, undefined, call as any)
    await assert.rejects(r.ai(MSGS, undefined, { timeoutMs: 30_000 }), NoModelAvailable)
    assert.equal(given.reduce((a, b) => a + b, 0) <= 30_000, true)
    assert.ok(given.every((ms) => ms >= 5_000))
  } finally { Date.now = realNow }
})
