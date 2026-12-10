import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { catalogFor, fallbackOrder, pickModel } from './catalog'

// 9 Dec 2026: the lecturer's paid OpenRouter key is to be used with Claude Sonnet 5.5 instead of DeepSeek
// on the staging chatbot. Sonnet is the base model, DeepSeek is hidden, the free models stay its fallbacks.
const env = {
  AI: {}, GROQ_API_KEY: 'g', OPENROUTER_API_KEY: 'or', OPENROUTER_MODEL: 'deepseek/deepseek-v4-pro',
  CHAT_ALLOW_PAID: '1', CHAT_DEFAULT_MODEL: 'paid:anthropic/claude-sonnet-5.5',
  CHAT_PAID_MODELS: 'anthropic/claude-sonnet-5.5,deepseek/deepseek-v4-pro-0813',
  CHAT_HIDDEN_MODELS: 'paid:deepseek-chat,paid:deepseek/deepseek-v4-pro-0813',
} as unknown as Env

// 10 Dec 2026: Sonnet is the base model the lecturer pays for; the picker shows it without "(paid)".
test('claude sonnet 5.5 has a readable label without (paid)', () => {
  const sonnet = catalogFor(env).find(m => m.id === 'paid:anthropic/claude-sonnet-5.5')
  assert.equal(sonnet?.label, 'Claude Sonnet 5.5')
})

test('sonnet is the base model and deepseek is not offered', () => {
  assert.equal(pickModel(env, undefined)?.id, 'paid:anthropic/claude-sonnet-5.5')
  const ids = catalogFor(env).map(m => m.id)
  assert.ok(!ids.includes('paid:deepseek-chat'))
  assert.ok(!ids.includes('paid:deepseek/deepseek-v4-pro-0813'))
})

test('a failed sonnet answer falls back to the free models only', () => {
  const sonnet = pickModel(env, undefined)!
  const order = fallbackOrder(env, sonnet).map(m => m.id)
  assert.equal(order[0], 'paid:anthropic/claude-sonnet-5.5')
  assert.ok(order.slice(1).every(id => !id.startsWith('paid:')))
  assert.ok(order.length > 1)
})
