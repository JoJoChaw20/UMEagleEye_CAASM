import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { pickModel } from './catalog'
import { callModel, readWorkersAiReply } from './providers'

const MSGS = [{ role: 'user' as const, content: 'hi' }]
const envWith = (over: Record<string, unknown> = {}) => ({ GROQ_API_KEY: 'gk', OPENROUTER_FREE_API_KEY: 'ok', OPENROUTER_FREE_MODELS: 'y/ok:free', OPENROUTER_API_KEY: 'paid-key', ...over }) as unknown as Env
const aiEnv = (run: (model: string, input: unknown) => Promise<unknown>) => envWith({ AI: { run } })

function fakeFetch(res: () => Response | Promise<Response>) {
  const calls: { url: string; init: RequestInit }[] = []
  const f = (async (url: unknown, init: RequestInit = {}) => { calls.push({ url: String(url), init }); return res() }) as typeof fetch
  return { f, calls }
}
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers })

test('readWorkersAiReply: OpenAI chat shape', () => {
  const r = readWorkersAiReply({ choices: [{ message: { content: 'A [S1].' }, finish_reason: 'stop' }], usage: { prompt_tokens: 10, completion_tokens: 5 } })
  assert.deepEqual(r, { reply: { text: 'A [S1].', toolCalls: [], truncated: false }, usage: { inTokens: 10, outTokens: 5 } })
})

test('readWorkersAiReply: native response + tool_calls shape', () => {
  const r = readWorkersAiReply({ response: '', tool_calls: [{ name: 'search_graph', arguments: { query: 'x' } }], usage: { prompt_tokens: 7, completion_tokens: 3 } })!
  assert.equal(r.reply.toolCalls[0]!.function.name, 'search_graph')
  assert.equal(r.reply.toolCalls[0]!.function.arguments, '{"query":"x"}')
  assert.deepEqual(r.usage, { inTokens: 7, outTokens: 3 })
})

test('readWorkersAiReply: Responses output shape', () => {
  const r = readWorkersAiReply({ output: [
    { type: 'reasoning', content: [{ type: 'reasoning_text', text: 'think' }] },
    { type: 'message', content: [{ type: 'output_text', text: 'Hello' }] },
    { type: 'function_call', name: 'get_node', arguments: '{"key":"a"}', call_id: 'c1' },
  ], usage: { input_tokens: 4, output_tokens: 2 } })!
  assert.equal(r.reply.text, 'Hello')
  assert.equal(r.reply.toolCalls[0]!.id, 'c1')
  assert.deepEqual(r.usage, { inTokens: 4, outTokens: 2 })
})

test('readWorkersAiReply: unknown shape is null', () => {
  assert.equal(readWorkersAiReply({ weird: true }), null)
  assert.equal(readWorkersAiReply(null), null)
})

test('callModel Workers AI: sends messages, tools and max_tokens; ok with usage', async () => {
  let seen: { model: string; input: any } | null = null
  const env = aiEnv(async (model, input) => { seen = { model, input }; return { response: 'Hi', usage: { prompt_tokens: 3, completion_tokens: 1 } } })
  const out = await callModel(pickModel(env, 'wa:gpt-oss-20b')!, env, MSGS, [{ type: 'function' }], { maxTokens: 900, temperature: 0 })
  assert.equal(out.kind, 'ok')
  assert.equal(seen!.model, '@cf/openai/gpt-oss-20b')
  assert.deepEqual(seen!.input.messages, MSGS)
  assert.equal(seen!.input.max_tokens, 900)
  assert.equal(seen!.input.tools.length, 1)
})

test('callModel Workers AI: daily allocation error 3036 is quota, 3040 is rate', async () => {
  const quota = aiEnv(async () => { throw new Error('3036: You have used up your daily free allocation of 10,000 neurons.') })
  assert.equal((await callModel(pickModel(quota, undefined)!, quota, MSGS, undefined, {})).kind, 'quota')
  const cap = aiEnv(async () => { throw new Error('3040: Capacity temporarily exceeded, please try again.') })
  const out = await callModel(pickModel(cap, undefined)!, cap, MSGS, undefined, {})
  assert.equal(out.kind, 'rate')
  assert.equal(out.kind === 'rate' && out.retryAfterS, 60)
})

test('callModel Workers AI: unknown shape and empty reply are errors', async () => {
  const weird = aiEnv(async () => ({ weird: 1 }))
  assert.equal((await callModel(pickModel(weird, undefined)!, weird, MSGS, undefined, {})).kind, 'error')
  const empty = aiEnv(async () => ({ response: '' }))
  assert.equal((await callModel(pickModel(empty, undefined)!, empty, MSGS, undefined, {})).kind, 'error')
})

test('callModel Workers AI: a call slower than the timeout is timeout', async () => {
  const slow = aiEnv(() => new Promise((r) => setTimeout(() => r({ response: 'late' }), 200)))
  assert.equal((await callModel(pickModel(slow, undefined)!, slow, MSGS, undefined, { timeoutMs: 20 })).kind, 'timeout')
})

test('callModel Groq: bearer key, ok with usage', async () => {
  const env = envWith()
  const { f, calls } = fakeFetch(() => json({ choices: [{ message: { content: 'Yo' }, finish_reason: 'stop' }], usage: { prompt_tokens: 8, completion_tokens: 2 } }))
  const out = await callModel(pickModel(env, 'groq:gpt-oss-20b')!, env, MSGS, undefined, {}, f)
  assert.deepEqual(out, { kind: 'ok', reply: { text: 'Yo', toolCalls: [], truncated: false }, usage: { inTokens: 8, outTokens: 2 } })
  assert.equal(calls[0]!.url, 'https://api.groq.com/openai/v1/chat/completions')
  assert.equal((calls[0]!.init.headers as Record<string, string>).Authorization, 'Bearer gk')
  assert.equal(JSON.parse(String(calls[0]!.init.body)).model, 'openai/gpt-oss-20b')
})

test('callModel OpenRouter: uses the free key, never the general key', async () => {
  const env = envWith()
  const { f, calls } = fakeFetch(() => json({ choices: [{ message: { content: 'x' }, finish_reason: 'stop' }] }))
  await callModel(pickModel(env, 'or:y/ok:free')!, env, MSGS, undefined, {}, f)
  assert.equal(calls[0]!.url, 'https://openrouter.ai/api/v1/chat/completions')
  assert.equal((calls[0]!.init.headers as Record<string, string>).Authorization, 'Bearer ok')
})

test('callModel: 429 rate with retry-after, 429 daily quota, 402 quota, 500 error, empty 200 error', async () => {
  const env = envWith()
  const m = pickModel(env, 'groq:gpt-oss-20b')!
  const rate = await callModel(m, env, MSGS, undefined, {}, fakeFetch(() => json({ error: { message: 'Rate limit reached on requests per minute' } }, 429, { 'retry-after': '30' })).f)
  assert.equal(rate.kind === 'rate' && rate.retryAfterS, 30)
  const daily = await callModel(m, env, MSGS, undefined, {}, fakeFetch(() => json({ error: { message: 'Rate limit reached on tokens per day (TPD)' } }, 429)).f)
  assert.equal(daily.kind, 'quota')
  const orDaily = await callModel(m, env, MSGS, undefined, {}, fakeFetch(() => json({ error: { message: 'Rate limit exceeded: free-models-per-day' } }, 429)).f)
  assert.equal(orDaily.kind, 'quota')
  assert.equal((await callModel(m, env, MSGS, undefined, {}, fakeFetch(() => json({}, 402)).f)).kind, 'quota')
  assert.equal((await callModel(m, env, MSGS, undefined, {}, fakeFetch(() => json({}, 500)).f)).kind, 'error')
  assert.equal((await callModel(m, env, MSGS, undefined, {}, fakeFetch(() => new Response('', { status: 200 })).f)).kind, 'error')
})

test('callModel: fetch timeout is timeout; detail is short', async () => {
  const env = envWith()
  const m = pickModel(env, 'groq:gpt-oss-20b')!
  const f = (async () => { throw new DOMException('timed out', 'TimeoutError') }) as typeof fetch
  assert.equal((await callModel(m, env, MSGS, undefined, {}, f)).kind, 'timeout')
  const long = await callModel(m, env, MSGS, undefined, {}, fakeFetch(() => new Response('x'.repeat(5000), { status: 500 })).f)
  assert.ok(long.kind === 'error' && long.detail.length <= 200)
})

test('callModel: with no maxTokens the agent\'s 4096 is sent, not a smaller default', async () => {
  let sent: any = null
  await callModel(pickModel(aiEnv(async () => ({})), 'wa:gpt-oss-20b')!, aiEnv(async (_m, i) => { sent = i; return { choices: [{ message: { content: 'ok' }, finish_reason: 'stop' }] } }), MSGS, undefined, {})
  assert.equal(sent.max_tokens, 4096)
  const { f, calls } = fakeFetch(() => json({ choices: [{ message: { content: 'ok' }, finish_reason: 'stop' }] }))
  await callModel(pickModel(envWith(), 'groq:gpt-oss-20b')!, envWith(), MSGS, undefined, {}, f)
  assert.equal(JSON.parse(String(calls[0]!.init.body)).max_tokens, 4096)
})

test('callModel: an empty reply cut off at the token limit is ok and truncated, so the agent can continue it', async () => {
  const wa = aiEnv(async () => ({ choices: [{ message: { content: '' }, finish_reason: 'length' }], usage: { prompt_tokens: 5, completion_tokens: 4096 } }))
  const a = await callModel(pickModel(wa, 'wa:gpt-oss-20b')!, wa, MSGS, undefined, {})
  assert.equal(a.kind, 'ok')
  assert.equal(a.kind === 'ok' && a.reply.truncated, true)
  const { f } = fakeFetch(() => json({ choices: [{ message: { content: '' }, finish_reason: 'length' }] }))
  const g = await callModel(pickModel(envWith(), 'groq:gpt-oss-20b')!, envWith(), MSGS, undefined, {}, f)
  assert.equal(g.kind, 'ok')
})
