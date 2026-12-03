import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { DEFAULT_MODEL_ID, catalogFor, fallbackOrder, pickModel } from './catalog'

const env = (over: Partial<Record<keyof Env, unknown>> = {}) => ({ AI: {}, ...over }) as unknown as Env

test('catalog: Workers AI only when no keys, default first', () => {
  const ids = catalogFor(env()).map((m) => m.id)
  assert.equal(ids[0], DEFAULT_MODEL_ID)
  assert.equal(DEFAULT_MODEL_ID, 'wa:gpt-oss-20b')
  assert.ok(ids.length > 0 && ids.every((id) => id.startsWith('wa:')))
})

test('catalog: no AI binding means no Workers AI models', () => {
  assert.deepEqual(catalogFor(env({ AI: undefined })).map((m) => m.id), [])
})

test('catalog: Groq and OpenRouter free models when their keys are set', () => {
  const ids = catalogFor(env({ GROQ_API_KEY: 'g', OPENROUTER_FREE_API_KEY: 'o', OPENROUTER_FREE_MODELS: 'google/gemma-4-26b-a4b-it:free' })).map((m) => m.id)
  assert.ok(ids.includes('groq:gpt-oss-20b'))
  assert.ok(ids.includes('or:google/gemma-4-26b-a4b-it:free'))
})

test('catalog: OpenRouter ids without :free are ignored', () => {
  const ids = catalogFor(env({ OPENROUTER_FREE_API_KEY: 'o', OPENROUTER_FREE_MODELS: 'x/paid-model, y/ok:free ,' })).map((m) => m.id)
  assert.deepEqual(ids.filter((id) => id.startsWith('or:')), ['or:y/ok:free'])
})

test('catalog: OpenRouter needs the free key, never the general key', () => {
  const ids = catalogFor(env({ OPENROUTER_API_KEY: 'paid-key', OPENROUTER_FREE_MODELS: 'y/ok:free' })).map((m) => m.id)
  assert.ok(!ids.some((id) => id.startsWith('or:')))
})

test('catalog: paid models blocked unless CHAT_ALLOW_PAID=1', () => {
  const e = env({ DEEPSEEK_API_KEY: 'd', OPENROUTER_API_KEY: 'p' })
  assert.ok(!catalogFor(e).some((m) => m.provider === 'paid'))
  assert.equal(pickModel(e, 'paid:deepseek-chat')?.id, DEFAULT_MODEL_ID)
})

test('catalog: allowed paid model is never a fallback', () => {
  const e = env({ DEEPSEEK_API_KEY: 'd', CHAT_ALLOW_PAID: '1', GROQ_API_KEY: 'g' })
  const paid = pickModel(e, 'paid:deepseek-chat')!
  assert.equal(paid.provider, 'paid')
  assert.equal(paid.free, false)
  const groq = pickModel(e, 'groq:gpt-oss-20b')!
  assert.ok(!fallbackOrder(e, groq).some((m) => m.provider === 'paid'))
  assert.deepEqual(fallbackOrder(e, paid).map((m) => m.id), ['paid:deepseek-chat'])
})

test('catalog: fallback order starts with the chosen model, then the other free ones', () => {
  const e = env({ GROQ_API_KEY: 'g' })
  const groq = pickModel(e, 'groq:gpt-oss-20b')!
  const order = fallbackOrder(e, groq).map((m) => m.id)
  assert.equal(order[0], 'groq:gpt-oss-20b')
  assert.equal(order[1], DEFAULT_MODEL_ID)
  assert.equal(new Set(order).size, order.length)
})

test('catalog: unknown or missing id picks the default', () => {
  assert.equal(pickModel(env(), 'nope')?.id, DEFAULT_MODEL_ID)
  assert.equal(pickModel(env(), undefined)?.id, DEFAULT_MODEL_ID)
  assert.equal(pickModel(env({ AI: undefined }), undefined), null)
})

test('catalog: Workers AI entries carry neuron rates', () => {
  const m = pickModel(env(), 'wa:gpt-oss-20b')!
  assert.equal(m.neuronsPerMIn, 18182)
  assert.equal(m.neuronsPerMOut, 27273)
})
