import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { catalogFor, pickModel } from './catalog'
import { callModel } from './providers'

// The picker's DeepSeek goes the way the original chatbot did (agent.ts endpointFor): DeepSeek's own API when
// DEEPSEEK_API_KEY is set, otherwise DeepSeek through paid OpenRouter (OPENROUTER_API_KEY, OPENROUTER_MODEL).
const env = (over: Record<string, unknown>) => ({ CHAT_ALLOW_PAID: '1', ...over }) as unknown as Env
const OK = () => new Response(JSON.stringify({ choices: [{ message: { content: 'Hi.' }, finish_reason: 'stop' }], usage: {} }), { status: 200 })
function capture() {
  const calls: { url: string; body: any; auth: string }[] = []
  const f = (async (url: unknown, init: RequestInit = {}) => {
    calls.push({ url: String(url), body: JSON.parse(String(init.body)), auth: String((init.headers as Record<string, string>).Authorization) })
    return OK()
  }) as typeof fetch
  return { f, calls }
}

test('paid DeepSeek: listed with only the paid OpenRouter key', () => {
  assert.ok(catalogFor(env({ OPENROUTER_API_KEY: 'or' })).some(m => m.id === 'paid:deepseek-chat'))
  assert.ok(!catalogFor({ OPENROUTER_API_KEY: 'or' } as unknown as Env).some(m => m.provider === 'paid'))
})

test('paid DeepSeek: through OpenRouter with OPENROUTER_MODEL when there is no DeepSeek key', async () => {
  const e = env({ OPENROUTER_API_KEY: 'or', OPENROUTER_MODEL: 'deepseek/deepseek-v4-pro' })
  const { f, calls } = capture()
  const out = await callModel(pickModel(e, 'paid:deepseek-chat')!, e, [{ role: 'user', content: 'hi' }], undefined, {}, f)
  assert.equal(out.kind, 'ok')
  assert.equal(calls[0]!.url, 'https://openrouter.ai/api/v1/chat/completions')
  assert.equal(calls[0]!.body.model, 'deepseek/deepseek-v4-pro')
  assert.equal(calls[0]!.auth, 'Bearer or')
})

test('paid DeepSeek: DeepSeek\'s own API first when its key is set', async () => {
  const e = env({ DEEPSEEK_API_KEY: 'ds', OPENROUTER_API_KEY: 'or' })
  const { f, calls } = capture()
  await callModel(pickModel(e, 'paid:deepseek-chat')!, e, [{ role: 'user', content: 'hi' }], undefined, {}, f)
  assert.equal(calls[0]!.url, 'https://api.deepseek.com/chat/completions')
  assert.equal(calls[0]!.body.model, 'deepseek-chat')
  assert.equal(calls[0]!.auth, 'Bearer ds')
})
