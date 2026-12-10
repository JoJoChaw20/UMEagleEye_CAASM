import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { catalogFor, fallbackOrder, pickModel } from './catalog'
import { callModel } from './providers'

// CHAT_PAID_MODELS adds paid OpenRouter models to the picker (with CHAT_ALLOW_PAID=1 and the paid OpenRouter
// key). CHAT_HIDDEN_MODELS takes models out of the picker and out of the fallbacks.
const BASE = {
  AI: {}, GROQ_API_KEY: 'g', OPENROUTER_API_KEY: 'or', OPENROUTER_MODEL: 'deepseek/deepseek-v4-pro',
  CHAT_ALLOW_PAID: '1', CHAT_DEFAULT_MODEL: 'paid:deepseek-chat',
  CHAT_PAID_MODELS: 'anthropic/claude-haiku-5.5, openai/gpt-6-luna,bad id,x/free-one:free',
}
const env = (over: Record<string, unknown> = {}) => ({ ...BASE, ...over }) as unknown as Env
const ids = (e: Env) => catalogFor(e).map(m => m.id)

test('paid models: CHAT_PAID_MODELS lists valid paid OpenRouter ids, with a readable label', () => {
  const list = catalogFor(env())
  const haiku = list.find(m => m.id === 'paid:anthropic/claude-haiku-5.5')
  assert.equal(haiku?.label, 'Claude Haiku 5.5')
  assert.equal(haiku?.free, false)
  assert.ok(ids(env()).includes('paid:openai/gpt-6-luna'))
  assert.ok(!ids(env()).some(id => id.includes('bad id') || id.includes(':free') && id.startsWith('paid:')))
})

test('paid models: the DeepSeek V4 Pro release (0813) has a readable label', () => {
  const pro = catalogFor(env({ CHAT_PAID_MODELS: 'deepseek/deepseek-v4-pro-0813' })).find(m => m.id === 'paid:deepseek/deepseek-v4-pro-0813')
  assert.equal(pro?.label, 'DeepSeek V4 Pro 0813')
})

test('paid models: not listed without CHAT_ALLOW_PAID or without the paid OpenRouter key', () => {
  assert.ok(!ids(env({ CHAT_ALLOW_PAID: undefined })).some(id => id.startsWith('paid:')))
  assert.ok(!ids(env({ OPENROUTER_API_KEY: undefined })).includes('paid:anthropic/claude-haiku-5.5'))
})

test('paid models: called through paid OpenRouter with their own model id', async () => {
  const e = env()
  let url = '', body: any
  const f = (async (u: unknown, init: RequestInit = {}) => {
    url = String(u); body = JSON.parse(String(init.body))
    return new Response(JSON.stringify({ choices: [{ message: { content: 'Hi.' }, finish_reason: 'stop' }], usage: {} }), { status: 200 })
  }) as typeof fetch
  const out = await callModel(pickModel(e, 'paid:anthropic/claude-haiku-5.5')!, e, [{ role: 'user', content: 'hi' }], undefined, {}, f)
  assert.equal(out.kind, 'ok')
  assert.equal(url, 'https://openrouter.ai/api/v1/chat/completions')
  assert.equal(body.model, 'anthropic/claude-haiku-5.5')
})

test('paid models: with a paid base, paid models back each other up before the free ones', () => {
  const e = env()
  const fromBase = fallbackOrder(e, pickModel(e, undefined)!).map(m => m.id)
  assert.deepEqual(fromBase.slice(0, 3), ['paid:deepseek-chat', 'paid:anthropic/claude-haiku-5.5', 'paid:openai/gpt-6-luna'])
  assert.ok(fromBase.includes('wa:gpt-oss-20b'))
  const fromHaiku = fallbackOrder(e, pickModel(e, 'paid:anthropic/claude-haiku-5.5')!).map(m => m.id)
  assert.deepEqual(fromHaiku.slice(0, 3), ['paid:anthropic/claude-haiku-5.5', 'paid:deepseek-chat', 'paid:openai/gpt-6-luna'])
  const fromFree = fallbackOrder(e, pickModel(e, 'groq:gpt-oss-20b')!).map(m => m.id)
  assert.equal(fromFree[0], 'groq:gpt-oss-20b')
  assert.deepEqual(fromFree.slice(-3), ['paid:deepseek-chat', 'paid:anthropic/claude-haiku-5.5', 'paid:openai/gpt-6-luna'])
})

test('hidden models: CHAT_HIDDEN_MODELS removes them from the picker and the fallbacks', () => {
  const e = env({ CHAT_HIDDEN_MODELS: 'wa:gpt-oss-120b, groq:llama-3.3-70b' })
  assert.ok(!ids(e).includes('wa:gpt-oss-120b'))
  assert.ok(!ids(e).includes('groq:llama-3.3-70b'))
  assert.ok(ids(e).includes('wa:gpt-oss-20b'))
  assert.ok(!fallbackOrder(e, pickModel(e, 'wa:gpt-oss-20b')!).some(m => m.id === 'wa:gpt-oss-120b'))
  assert.equal(pickModel(e, 'wa:gpt-oss-120b')?.id, 'paid:deepseek-chat')
})

// 10 Dec 2026: no model name in the picker ends in "(paid)", including DeepSeek's own key.
test('no model label says (paid)', () => {
  const all = env({ DEEPSEEK_API_KEY: 'd' })
  const labels = catalogFor(all).map(m => m.label)
  assert.ok(labels.includes('DeepSeek'))
  assert.deepEqual(labels.filter(l => l.includes('(paid)')), [])
})
