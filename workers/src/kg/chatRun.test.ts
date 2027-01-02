import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import type { GraphCtx } from './agent'
import { runGraphAgent } from './agent'
import { IDK, type ChatMessage } from './guard'
import { EVIDENCE_ONLY_BANNER } from './evidenceOnly'
import type { CatalogModel } from './llm/catalog'
import { Meter } from './llm/meter'
import type { Outcome } from './llm/providers'
import { chatJson, chatStream, deadlineFrom, modelList, nameSession, titleFor, type ChatRun } from './chatRun'

const TENANT_A = '11111111-1111-4111-8111-111111111111'
const TENANT_B = '22222222-2222-4222-8222-222222222222'
const OK = (text: string): Outcome => ({ kind: 'ok', reply: { text, toolCalls: [], truncated: false }, usage: { inTokens: 10, outTokens: 5 } })
const QUOTA: Outcome = { kind: 'quota', detail: 'HTTP 429 3036 daily free allocation' }

function fakeKv() {
  const store = new Map<string, string>()
  return { get: async (k: string) => store.get(k) ?? null, put: async (k: string, v: string) => { store.set(k, v) }, delete: async (k: string) => { store.delete(k) }, store } as unknown as KVNamespace & { store: Map<string, string> }
}
const env = (over: Record<string, unknown> = {}) => ({ AI: {}, GROQ_API_KEY: 'g', KV_CACHE: fakeKv(), ...over }) as unknown as Env

/** A provider that answers each call with the next outcome (then the last one again). Counts the calls. */
function fakeCall(outcomes: Array<Outcome | ((messages: ChatMessage[]) => Outcome)>) {
  const calls: string[] = []
  let i = 0
  const call = async (m: CatalogModel, _e: Env, messages: ChatMessage[]): Promise<Outcome> => {
    calls.push(m.id)
    const o = outcomes[Math.min(i++, outcomes.length - 1)]!
    return typeof o === 'function' ? o(messages) : o
  }
  return { call: call as any, calls }
}

function fakeQ(rows: Record<string, unknown>[] = []) {
  const seen: { text: string; params: unknown[] }[] = []
  const q = (async (text: string, params: unknown[] = []) => { seen.push({ text, params }); return rows }) as any
  return { q, seen }
}

const user = (tenantId: string) => ({ userId: 'u1', role: 'tenant_user', tenantId, actions: ['chatbot.use', 'kg.query', 'asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'] as readonly string[] })

async function runOf(e: Env, call: unknown, over: Partial<ChatRun> = {}, q = fakeQ().q): Promise<ChatRun> {
  return {
    ctx: { query: q, env: e, user: user(TENANT_A), pickedTenant: null } as Omit<GraphCtx, 'ai'>,
    meter: await Meter.load(e.KV_CACHE, e),
    call: call as ChatRun['call'],
    ...over,
  }
}

async function events(res: Response): Promise<Array<Record<string, unknown> | '[DONE]'>> {
  const raw = await res.text()
  return raw.split('\n\n').filter(Boolean).map((l) => l.replace(/^data: /, '')).map((d) => (d === '[DONE]' ? '[DONE]' : JSON.parse(d)))
}

test('titleFor: a CVE id names the session', () => {
  assert.deepEqual(titleFor('Critical CVE-2026-1234 in OpenSSL on web-01'), { name: 'CVE-2026-1234', category: 'CVE Vulnerability', emoji: '🔴' })
})

test('titleFor: no CVE id: the first four words, category Other', () => {
  assert.deepEqual(titleFor('  Open RDP port exposed to the internet '), { name: 'Open RDP port exposed', category: 'Other', emoji: '🔴' })
  assert.equal(titleFor('').name, 'Security Advisory')
})

test('chat: every model at its daily limit gives the evidence-only answer, never an error', async () => {
  const e = env()
  const { call } = fakeCall([QUOTA])
  const run = await runOf(e, call, {}, fakeQ([{ key: 'asset:web-01', type: 'asset', title: 'web-01', body: 'Ubuntu 22.04', props: {}, source_ref: null }]).q)
  const ev = await events(chatStream(run, 'Which CVEs affect web-01?', []))
  const tokenAt = ev.findIndex((x) => x !== '[DONE]' && 'token' in x)
  const sourcesAt = ev.findIndex((x) => x !== '[DONE]' && 'sources' in x)
  assert.ok(tokenAt >= 0 && sourcesAt > tokenAt)
  assert.ok(String((ev[tokenAt] as { token: string }).token).includes(EVIDENCE_ONLY_BANNER))
  assert.equal(ev.at(-1), '[DONE]')
  assert.ok(!ev.some((x) => x !== '[DONE]' && 'error' in x))
  assert.ok(!/429|3036|HTTP|daily free allocation/.test(JSON.stringify(ev)))
})

test('chat: the JSON reply also falls back to the evidence-only answer', async () => {
  const e = env()
  const { call } = fakeCall([QUOTA])
  const { body, status } = await chatJson(await runOf(e, call), 'Which CVEs affect web-01?', [])
  assert.equal(status, 200)
  assert.ok(String(body.content).includes(EVIDENCE_ONLY_BANNER))
})

test('chat: a paid model id without CHAT_ALLOW_PAID is answered by the default free model', async () => {
  const e = env({ DEEPSEEK_API_KEY: 'd' })
  const { call, calls } = fakeCall([OK('general'), OK('A CVE is a public id for a known flaw.')])
  const ev = await events(chatStream(await runOf(e, call, { model: 'paid:deepseek-chat' }), 'What is a CVE?', []))
  assert.ok(calls.every((id) => id === 'wa:gpt-oss-20b'))
  const m = ev.find((x) => x !== '[DONE]' && 'model' in x) as { model: { id: string } }
  assert.equal(m.model.id, 'wa:gpt-oss-20b')
})

test('chat: the model and any switch notices come before the sources', async () => {
  const e = env()
  const { call } = fakeCall([QUOTA, OK('general'), OK('A CVE is a public id for a known flaw.')])
  const ev = (await events(chatStream(await runOf(e, call), 'What is a CVE?', []))).filter((x) => x !== '[DONE]') as Record<string, unknown>[]
  const modelAt = ev.findIndex((x) => 'model' in x)
  const sourcesAt = ev.findIndex((x) => 'sources' in x)
  assert.ok(modelAt >= 0 && modelAt < sourcesAt)
  assert.equal((ev[modelAt]!.model as { id: string }).id, 'groq:gpt-oss-20b')
  assert.match((ev[modelAt]!.notices as string[])[0]!, /free daily limit/)
})

test('chat: when the client goes away, no further model calls are made', async () => {
  const e = env()
  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null
  const { call, calls } = fakeCall([
    OK('system'),
    // the first lookup round asks for a tool: its progress event is the first thing the client reads
    { kind: 'ok', reply: { text: '', toolCalls: [{ id: 'c1', type: 'function', function: { name: 'search_graph', arguments: '{"query":"web-01"}' } }], truncated: false }, usage: { inTokens: 1, outTokens: 1 } },
    OK('web-01 runs Ubuntu.'),
  ])
  let finished: Promise<unknown> = Promise.resolve()
  const run = await runOf(e, call, { waitUntil: (p) => { finished = p } })
  const res = chatStream(run, 'What runs on web-01?', [])
  reader = res.body!.getReader()
  await reader.read() // the first event
  const before = calls.length
  await reader.cancel()
  await finished
  assert.ok(calls.length <= before + 1, `calls after abort: ${calls.slice(before).join(',')}`)
})

test('chat: the evidence-only answer for tenant A never searches tenant B', async () => {
  const e = env()
  const { call } = fakeCall([QUOTA])
  const { q, seen } = fakeQ()
  const run = await runOf(e, call, { ctx: { query: q, env: e, user: user(TENANT_A), pickedTenant: TENANT_B } as Omit<GraphCtx, 'ai'> }, q)
  await events(chatStream(run, 'Which CVEs affect web-01?', []))
  const search = seen.filter((s) => /SELECT n\.key, n\.type/.test(s.text))
  assert.ok(search.length > 0)
  assert.ok(search.every((s) => s.params.includes(TENANT_A)))
  assert.ok(!JSON.stringify(seen).includes(TENANT_B))
})

test('chat: usage is saved once the answer is done', async () => {
  const e = env()
  const { call } = fakeCall([OK('general'), OK('A CVE is a public id for a known flaw.')])
  let finished: Promise<unknown> = Promise.resolve()
  await events(chatStream(await runOf(e, call, { waitUntil: (p) => { finished = p } }), 'What is a CVE?', []))
  await finished
  const day = new Date().toISOString().slice(0, 10)
  assert.ok(JSON.parse((e.KV_CACHE as unknown as { store: Map<string, string> }).store.get(`llm:use:workers-ai:${day}`)!).requests >= 2)
})

test('deadlineFrom: CHAT_DEADLINE_MS sets the whole-answer limit; unset or invalid keeps the default', () => {
  assert.equal(deadlineFrom(env({ CHAT_DEADLINE_MS: '60000' })), 60_000)
  assert.equal(deadlineFrom(env()), undefined)
  assert.equal(deadlineFrom(env({ CHAT_DEADLINE_MS: 'soon' })), undefined)
  assert.equal(deadlineFrom(env({ CHAT_DEADLINE_MS: '1000' })), undefined)
})

test('agent: a whole-answer limit from the route ends the answer by it', async () => {
  let t = 0
  const seen: number[] = []
  const ctx = {
    query: fakeQ().q, env: env(), user: user(TENANT_A), pickedTenant: null, now: () => t, deadlineMs: 60_000,
    ai: async (_m: ChatMessage[], _tools?: unknown[], o?: { timeoutMs?: number }) => {
      seen.push(o?.timeoutMs ?? -1)
      t += 58_000 // the model takes most of the time left
      return { text: seen.length === 1 ? 'general' : 'An answer.', toolCalls: [], truncated: false }
    },
  } as unknown as GraphCtx
  const r = await runGraphAgent(ctx, 'What is a CVE?', [], async () => {})
  assert.equal(seen[0], 60_000)
  assert.equal(r.content, IDK)
})

test('models: each configured model with its availability and about how many answers are left', async () => {
  const e = env({ WA_DAILY_NEURONS_CAP: '2000' })
  const list = modelList(e, await Meter.load(e.KV_CACHE, e))
  const wa = list.find((m) => m.id === 'wa:gpt-oss-20b')!
  assert.deepEqual({ available: wa.available, default: wa.default, left: wa.left_estimate }, { available: true, default: true, left: 10 })
  assert.ok(list.some((m) => m.id === 'groq:gpt-oss-20b'))
  assert.ok(!list.some((m) => m.provider === 'paid'))
})

test('models: a model at its daily limit is listed as unavailable with the reason', async () => {
  const e = env({ WA_DAILY_NEURONS_CAP: '0' })
  const wa = modelList(e, await Meter.load(e.KV_CACHE, e)).find((m) => m.id === 'wa:gpt-oss-20b')!
  assert.deepEqual({ available: wa.available, reason: wa.reason, left: wa.left_estimate }, { available: false, reason: 'daily_limit', left: 0 })
})

test('nameSession: a model reply in the expected shape names the session', async () => {
  const e = env()
  const { call } = fakeCall([OK('{"name":"OpenSSH RCE","category":"CVE Vulnerability","emoji":"🔴"}')])
  assert.deepEqual(await nameSession(e, 'regreSSHion in OpenSSH', 'Upgrade', call), { name: 'OpenSSH RCE', category: 'CVE Vulnerability', emoji: '🔴' })
})

test('nameSession: no model left: named from the summary, no error', async () => {
  const e = env()
  const { call } = fakeCall([QUOTA])
  assert.deepEqual(await nameSession(e, 'Critical CVE-2026-1234 in OpenSSL', 'Upgrade', call), { name: 'CVE-2026-1234', category: 'CVE Vulnerability', emoji: '🔴' })
})

test('chat stream: with no model left, an off-topic question still gets the fixed refusal, not the evidence answer', async () => {
  const e = env()
  const { call } = fakeCall([QUOTA])
  const { q, seen } = fakeQ([{ key: 'asset:web-01', type: 'asset', title: 'web-01', body: 'Ubuntu 22.04', props: {}, source_ref: null }])
  const ev = (await events(chatStream(await runOf(e, call, {}, q), 'where is the nearest ayam gepuk near me', []))).filter((x) => x !== '[DONE]') as Record<string, unknown>[]
  const tokens = ev.filter((x) => 'token' in x).map((x) => String(x.token))
  assert.deepEqual(tokens, ["I can only help with UMEagleEye, your company's environment, and general security questions."])
  assert.ok(!ev.some((x) => x.evidence_only === true))
  assert.ok(!seen.some((s) => /SELECT n\.key, n\.type/.test(s.text)), 'no record search')
})
