import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../../types'
import { pickModel } from './catalog'
import { callModel } from './providers'

// OpenRouter answers 429 "temporarily rate-limited upstream" when the one host of a :free model is busy. Only
// that model is busy: the outcome is an error (try the next model), not a rate limit that cools all of OpenRouter.
const env = { OPENROUTER_FREE_API_KEY: 'k', OPENROUTER_FREE_MODELS: 'google/gemma-4-31b-it:free' } as unknown as Env
const gemma = pickModel(env, 'or:google/gemma-4-31b-it:free')!
const reply = (status: number, body: unknown) => (async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch

test('OpenRouter: one model rate-limited upstream is an error for that model, not a provider rate limit', async () => {
  const out = await callModel(gemma, env, [{ role: 'user', content: 'hi' }], undefined, {},
    reply(429, { error: { message: 'Provider returned error', code: 429, metadata: { raw: 'google/gemma-4-31b-it:free is temporarily rate-limited upstream. Please retry shortly' } } }))
  assert.equal(out.kind, 'error')
})

test('OpenRouter: its own per-minute limit is still a rate limit', async () => {
  const out = await callModel(gemma, env, [{ role: 'user', content: 'hi' }], undefined, {},
    reply(429, { error: { message: 'Rate limit exceeded: free-models-per-min.', code: 429 } }))
  assert.equal(out.kind, 'rate')
})
