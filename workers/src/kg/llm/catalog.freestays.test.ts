import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { fallbackOrder, pickModel } from './catalog'

// 9 Dec 2026: the paid OpenRouter key is the lecturer's. With CHAT_FREE_STAYS_FREE=1 a user who picked a
// free model is never moved to a paid one; the paid base model still falls back to the free ones.
const env = (extra: Record<string, string> = {}) => ({
  AI: {}, GROQ_API_KEY: 'g', OPENROUTER_API_KEY: 'or',
  CHAT_ALLOW_PAID: '1', CHAT_DEFAULT_MODEL: 'paid:anthropic/claude-sonnet-5.5',
  CHAT_PAID_MODELS: 'anthropic/claude-sonnet-5.5',
  CHAT_HIDDEN_MODELS: 'paid:deepseek-chat',
  ...extra,
}) as unknown as Env

test('free stays free: a chat on a free model never falls back to a paid model', () => {
  const e = env({ CHAT_FREE_STAYS_FREE: '1' })
  const order = fallbackOrder(e, pickModel(e, 'groq:gpt-oss-20b')!).map(m => m.id)
  assert.equal(order[0], 'groq:gpt-oss-20b')
  assert.ok(order.length > 1)
  assert.ok(order.every(id => !id.startsWith('paid:')), order.join(' > '))
})

test('free stays free: the paid base model still falls back to the free models', () => {
  const e = env({ CHAT_FREE_STAYS_FREE: '1' })
  const order = fallbackOrder(e, pickModel(e, undefined)!).map(m => m.id)
  assert.equal(order[0], 'paid:anthropic/claude-sonnet-5.5')
  assert.ok(order.includes('wa:gpt-oss-20b') && order.includes('groq:gpt-oss-20b'))
})

test('free stays free: unset keeps the free-to-paid fallback', () => {
  const e = env()
  const order = fallbackOrder(e, pickModel(e, 'groq:gpt-oss-20b')!).map(m => m.id)
  assert.equal(order[order.length - 1], 'paid:anthropic/claude-sonnet-5.5')
})
