import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { DEFAULT_MODEL_ID, fallbackOrder, pickModel } from './catalog'

// CHAT_DEFAULT_MODEL picks the base model. Set to the paid DeepSeek model (with CHAT_ALLOW_PAID=1), DeepSeek
// answers first, the free models stay in the picker as alternatives and behind it, and a chat on a free model
// ends on DeepSeek when the free ones have run out.
const env = (over: Record<string, unknown> = {}) => ({ AI: {}, GROQ_API_KEY: 'g', ...over }) as unknown as Env
const PAID_BASE = { CHAT_ALLOW_PAID: '1', DEEPSEEK_API_KEY: 'd', CHAT_DEFAULT_MODEL: 'paid:deepseek-chat' }

test('default model: CHAT_DEFAULT_MODEL makes DeepSeek the base when paid is allowed', () => {
  assert.equal(pickModel(env(PAID_BASE), undefined)?.id, 'paid:deepseek-chat')
  assert.equal(pickModel(env(PAID_BASE), 'nope')?.id, 'paid:deepseek-chat')
  assert.equal(pickModel(env(PAID_BASE), 'groq:gpt-oss-20b')?.id, 'groq:gpt-oss-20b')
})

test('default model: a paid default without CHAT_ALLOW_PAID falls back to the free default', () => {
  assert.equal(pickModel(env({ DEEPSEEK_API_KEY: 'd', CHAT_DEFAULT_MODEL: 'paid:deepseek-chat' }), undefined)?.id, DEFAULT_MODEL_ID)
})

test('default model: an unknown CHAT_DEFAULT_MODEL is ignored', () => {
  assert.equal(pickModel(env({ CHAT_DEFAULT_MODEL: 'x:nope' }), undefined)?.id, DEFAULT_MODEL_ID)
})

test('default model: with DeepSeek as base, it falls back to the free models', () => {
  const order = fallbackOrder(env(PAID_BASE), pickModel(env(PAID_BASE), undefined)!).map(m => m.id)
  assert.equal(order[0], 'paid:deepseek-chat')
  assert.ok(order.includes('wa:gpt-oss-20b') && order.includes('groq:gpt-oss-20b'))
})

test('default model: with DeepSeek as base, a chat on a free model ends on DeepSeek', () => {
  const order = fallbackOrder(env(PAID_BASE), pickModel(env(PAID_BASE), 'groq:gpt-oss-20b')!).map(m => m.id)
  assert.equal(order[0], 'groq:gpt-oss-20b')
  assert.equal(order[order.length - 1], 'paid:deepseek-chat')
})
